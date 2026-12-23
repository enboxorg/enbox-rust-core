//! Connect envelope seal/open: a signed EdDSA JWT sealed inside a Compact
//! JWE (`XC20P`), with channel-pinned algorithm allow-lists and value
//! checks on open.

use super::error::{ConnectError, ConnectResult, KEY_BYTE_LENGTH};
use super::jwe::{
    b64u_encode, decrypt_compact, encrypt_compact, validate_response_secret, JweDecryptKey,
    JweEncryptKey, ALG_DIR, ALG_ECDH_ES,
};
use super::jwt::{sign_jwt, verify_jwt, JwtSigner};
use super::types::{
    validate_connect_request, validate_connect_response, ConnectRequest, ConnectResponse,
    X25519PrivateJwk, X25519PublicJwk,
};
use serde_json::{Map, Value};

/// JWE `typ` identifying a sealed connect request.
pub const CONNECT_REQUEST_JWE_TYP: &str = "enbox-connect-req";
/// JWE `typ` identifying a sealed connect response.
pub const CONNECT_RESPONSE_JWE_TYP: &str = "enbox-connect-res";
/// Required length of the single-use symmetric request key.
pub const REQUEST_KEY_BYTE_LENGTH: usize = KEY_BYTE_LENGTH;
/// Required length of the redirect response fragment secret (256 bits).
pub const RESPONSE_SECRET_BYTE_LENGTH: usize = KEY_BYTE_LENGTH;
/// Clock-skew allowance (seconds) for response `iat` on open.
pub const CONNECT_RESPONSE_MAX_CLOCK_SKEW_SECONDS: i64 = 60;

/// Current Unix time in seconds. Time-dependent openings take an explicit
/// `now_unix_seconds`; this is the convenience seam for production callers.
pub fn now_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

/// Channel-specific encryption input for sealing a connect request.
pub enum ConnectRequestEncryption<'a> {
    /// Relay/QR/deep-link: single-use symmetric key.
    Dir {
        request_key: &'a [u8; KEY_BYTE_LENGTH],
    },
    /// Popup: wallet ephemeral public key with the wallet origin bound in `apv`.
    EcdhEs {
        wallet_epk: &'a X25519PublicJwk,
        wallet_origin: &'a str,
    },
}

/// Channel-specific decryption input for opening a sealed connect request.
pub enum ConnectRequestDecryption<'a> {
    Dir {
        request_key: &'a [u8; KEY_BYTE_LENGTH],
    },
    EcdhEs {
        recipient_private_key: &'a X25519PrivateJwk,
        wallet_origin: &'a str,
    },
}

/// Expected values a connect response is bound to on open.
pub struct ExpectedResponse<'a> {
    pub client_did: &'a str,
    pub nonce: &'a str,
    pub state: &'a str,
    pub provider_did: Option<&'a str>,
    pub handshake_key: Option<&'a X25519PublicJwk>,
}

fn base_header(alg: &str, typ: &str) -> Map<String, Value> {
    serde_json::json!({"alg": alg, "cty": "JWT", "enc": "XC20P", "typ": typ})
        .as_object()
        .expect("header object")
        .clone()
}

fn assert_envelope_header(header: &Map<String, Value>, expected_typ: &str) -> ConnectResult<()> {
    if header.get("typ").and_then(Value::as_str) != Some(expected_typ) {
        return Err(ConnectError::HeaderMismatch("typ"));
    }
    if header.get("cty").and_then(Value::as_str) != Some("JWT") {
        return Err(ConnectError::HeaderMismatch("cty"));
    }
    Ok(())
}

/// Signs a connect request as a JWT with the client DID and seals it as a
/// Compact JWE for the given channel. The signer must be the request's
/// `clientDid`.
pub fn seal_request(
    request: &ConnectRequest,
    signer: &JwtSigner,
    encryption: &ConnectRequestEncryption<'_>,
) -> ConnectResult<String> {
    if signer.did() != request.client_did {
        return Err(ConnectError::SignerMismatch);
    }
    let payload = serde_json::to_value(request)
        .map_err(|_| ConnectError::InvalidRequest("request must serialize"))?;
    let jwt = sign_jwt(signer, &payload)?;
    match encryption {
        ConnectRequestEncryption::Dir { request_key } => {
            let mut header = base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP);
            encrypt_compact(
                jwt.as_bytes(),
                &mut header,
                &JweEncryptKey::Dir(request_key),
            )
        }
        ConnectRequestEncryption::EcdhEs {
            wallet_epk,
            wallet_origin,
        } => {
            let mut header = base_header(ALG_ECDH_ES, CONNECT_REQUEST_JWE_TYP);
            header.insert(
                "apv".to_string(),
                Value::String(b64u_encode(wallet_origin.as_bytes())),
            );
            encrypt_compact(
                jwt.as_bytes(),
                &mut header,
                &JweEncryptKey::EcdhEs {
                    peer_public_x: &wallet_epk.x_bytes(),
                    response_secret: None,
                },
            )
        }
    }
}

/// Opens a sealed connect request: decrypts with the channel-pinned
/// allow-list, checks header/origin binding, verifies the JWT, validates
/// the request shape, and checks `signer == clientDid`.
pub fn open_request(
    jwe: &str,
    decryption: &ConnectRequestDecryption<'_>,
) -> ConnectResult<ConnectRequest> {
    let (plaintext, header) = match decryption {
        ConnectRequestDecryption::Dir { request_key } => {
            decrypt_compact(jwe, &JweDecryptKey::Dir(request_key), &[ALG_DIR])?
        }
        ConnectRequestDecryption::EcdhEs {
            recipient_private_key,
            wallet_origin,
        } => {
            let (plaintext, header) = decrypt_compact(
                jwe,
                &JweDecryptKey::EcdhEs {
                    private_key: &recipient_private_key.d_bytes(),
                    response_secret: None,
                },
                &[ALG_ECDH_ES],
            )?;
            if header.get("apv").and_then(Value::as_str)
                != Some(b64u_encode(wallet_origin.as_bytes()).as_str())
            {
                return Err(ConnectError::HeaderMismatch("apv"));
            }
            (plaintext, header)
        }
    };
    assert_envelope_header(&header, CONNECT_REQUEST_JWE_TYP)?;
    let jwt = std::str::from_utf8(&plaintext)
        .map_err(|_| ConnectError::MalformedJwt("payload must be UTF-8"))?;
    let verified = verify_jwt(jwt)?;
    let request: ConnectRequest = serde_json::from_value(verified.payload).map_err(|_| {
        ConnectError::InvalidRequest("payload does not match the ConnectRequest shape")
    })?;
    validate_connect_request(&request)?;
    if verified.signer_did != request.client_did {
        return Err(ConnectError::SignerMismatch);
    }
    Ok(request)
}

/// Signs a connect response as a JWT and seals it to the request's
/// `responseKey` with `apu = b64u(state)`, optionally binding
/// `handshakeKey.x` into `apv` or mixing a `response_secret` into the CEK.
pub fn seal_response(
    response: &ConnectResponse,
    signer: &JwtSigner,
    response_key: &X25519PublicJwk,
    handshake_key: Option<&X25519PublicJwk>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
) -> ConnectResult<String> {
    if handshake_key.is_some() && response_secret.is_some() {
        return Err(ConnectError::CombinedHandshakeAndSecret);
    }
    let validated_secret = response_secret
        .map(|secret| validate_response_secret(secret))
        .transpose()?;
    let payload = serde_json::to_value(response)
        .map_err(|_| ConnectError::InvalidResponse("response must serialize"))?;
    let jwt = sign_jwt(signer, &payload)?;
    let mut header = base_header(ALG_ECDH_ES, CONNECT_RESPONSE_JWE_TYP);
    header.insert(
        "apu".to_string(),
        Value::String(b64u_encode(response.state.as_bytes())),
    );
    if let Some(handshake_key) = handshake_key {
        header.insert(
            "apv".to_string(),
            Value::String(handshake_key.x().to_string()),
        );
    }
    encrypt_compact(
        jwt.as_bytes(),
        &mut header,
        &JweEncryptKey::EcdhEs {
            peer_public_x: &response_key.x_bytes(),
            response_secret: validated_secret.as_ref(),
        },
    )
}

/// Opens a sealed connect response: decrypts (ECDH-ES/XC20P only), checks
/// `typ`/`cty`/`apu`/`apv` binding, verifies the JWT and response shape,
/// then enforces `aud`/`nonce`/`state`/provider equality and the
/// `exp > iat`, `iat <= now + 60`, `now < exp` window. There is no
/// open-time maximum-lifetime check.
pub fn open_response(
    jwe: &str,
    recipient_private_key: &X25519PrivateJwk,
    expected: &ExpectedResponse<'_>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
    now_unix_seconds: i64,
) -> ConnectResult<ConnectResponse> {
    if expected.handshake_key.is_some() && response_secret.is_some() {
        return Err(ConnectError::CombinedHandshakeAndSecret);
    }
    let validated_secret = response_secret
        .map(|secret| validate_response_secret(secret))
        .transpose()?;
    let (plaintext, header) = decrypt_compact(
        jwe,
        &JweDecryptKey::EcdhEs {
            private_key: &recipient_private_key.d_bytes(),
            response_secret: validated_secret.as_ref(),
        },
        &[ALG_ECDH_ES],
    )?;
    assert_envelope_header(&header, CONNECT_RESPONSE_JWE_TYP)?;
    if header.get("apu").and_then(Value::as_str)
        != Some(b64u_encode(expected.state.as_bytes()).as_str())
    {
        return Err(ConnectError::HeaderMismatch("apu"));
    }
    match expected.handshake_key {
        Some(handshake_key) => {
            if header.get("apv").and_then(Value::as_str) != Some(handshake_key.x()) {
                return Err(ConnectError::HeaderMismatch("apv"));
            }
        }
        None => {
            if header.contains_key("apv") {
                return Err(ConnectError::HeaderMismatch("apv"));
            }
        }
    }
    let jwt = std::str::from_utf8(&plaintext)
        .map_err(|_| ConnectError::MalformedJwt("payload must be UTF-8"))?;
    let verified = verify_jwt(jwt)?;
    let response: ConnectResponse = serde_json::from_value(verified.payload).map_err(|_| {
        ConnectError::InvalidResponse("payload does not match the ConnectResponse shape")
    })?;
    validate_connect_response(&response)?;
    if response.aud != expected.client_did {
        return Err(ConnectError::AudienceMismatch);
    }
    if response.nonce != expected.nonce {
        return Err(ConnectError::NonceMismatch);
    }
    if response.state != expected.state {
        return Err(ConnectError::StateMismatch);
    }
    if let Some(provider_did) = expected.provider_did {
        if response.provider_did != provider_did {
            return Err(ConnectError::ProviderMismatch);
        }
    }
    if response.exp <= response.iat {
        return Err(ConnectError::InvalidTimeWindow);
    }
    if response.iat > now_unix_seconds + CONNECT_RESPONSE_MAX_CLOCK_SKEW_SECONDS {
        return Err(ConnectError::IssuedInFuture);
    }
    if now_unix_seconds >= response.exp {
        return Err(ConnectError::Expired);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::types::ConnectRequestType;
    use serde_json::json;

    const NOW: i64 = 1_700_000_000;

    fn client_signer() -> JwtSigner {
        JwtSigner::from_seed([5u8; 32])
    }

    fn response_key_pair() -> X25519PrivateJwk {
        X25519PrivateJwk::from_bytes([0x22u8; 32])
    }

    fn valid_request() -> ConnectRequest {
        let signer = client_signer();
        serde_json::from_value(json!({
            "clientDid": signer.did(),
            "appName": "Test App",
            "permissionRequests": [{
                "moduleDefinition": {
                    "module": "https://example.com/modules/notes",
                    "published": true,
                    "types": {"note": {"dataFormats": ["text/plain"]}},
                    "structure": {"note": {}}
                },
                "permissionScopes": []
            }],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1",
            "state": "state_1",
            "responseKey": response_key_pair().to_public().to_value(),
            "reply": {"mode": "direct_post", "callbackUrl": "https://relay.example/callback"}
        }))
        .unwrap()
    }

    fn valid_response(request: &ConnectRequest) -> ConnectResponse {
        serde_json::from_value(json!({
            "providerDid": "did:jwk:provider",
            "delegateDid": "did:jwk:delegate",
            "aud": request.client_did,
            "iat": NOW,
            "exp": NOW + 600,
            "nonce": request.nonce,
            "state": request.state,
            "delegateGrants": [],
            "sessionRevocations": []
        }))
        .unwrap()
    }

    fn expected<'a>(request: &'a ConnectRequest) -> ExpectedResponse<'a> {
        ExpectedResponse {
            client_did: &request.client_did,
            nonce: &request.nonce,
            state: &request.state,
            provider_did: None,
            handshake_key: None,
        }
    }

    #[test]
    fn dir_request_round_trip() {
        // Covers: ENBOX-CONNECT-001
        let request = valid_request();
        let key = [7u8; 32];
        let jwe = seal_request(
            &request,
            &client_signer(),
            &ConnectRequestEncryption::Dir { request_key: &key },
        )
        .unwrap();
        let opened =
            open_request(&jwe, &ConnectRequestDecryption::Dir { request_key: &key }).unwrap();
        assert_eq!(opened, request);
        // Wrong key and wrong channel both fail.
        assert!(open_request(
            &jwe,
            &ConnectRequestDecryption::Dir {
                request_key: &[8u8; 32]
            }
        )
        .is_err());
    }

    #[test]
    fn ecdh_es_popup_request_round_trip_and_origin_binding() {
        // Covers: ENBOX-CONNECT-001
        let request = valid_request();
        let wallet_key = X25519PrivateJwk::from_bytes([0x33u8; 32]);
        let wallet_epk = wallet_key.to_public();
        let jwe = seal_request(
            &request,
            &client_signer(),
            &ConnectRequestEncryption::EcdhEs {
                wallet_epk: &wallet_epk,
                wallet_origin: "https://wallet.example",
            },
        )
        .unwrap();
        let opened = open_request(
            &jwe,
            &ConnectRequestDecryption::EcdhEs {
                recipient_private_key: &wallet_key,
                wallet_origin: "https://wallet.example",
            },
        )
        .unwrap();
        assert_eq!(opened, request);
        // Wrong wallet origin is rejected by the apv binding.
        assert_eq!(
            open_request(
                &jwe,
                &ConnectRequestDecryption::EcdhEs {
                    recipient_private_key: &wallet_key,
                    wallet_origin: "https://evil.example"
                },
            ),
            Err(ConnectError::HeaderMismatch("apv"))
        );
    }

    #[test]
    fn authenticate_request_is_rejected_on_open() {
        // Covers: ENBOX-CONNECT-013
        let mut request = valid_request();
        request.request_type = Some(ConnectRequestType::Authenticate);
        let key = [7u8; 32];
        let jwe = seal_request(
            &request,
            &client_signer(),
            &ConnectRequestEncryption::Dir { request_key: &key },
        )
        .unwrap();
        assert_eq!(
            open_request(&jwe, &ConnectRequestDecryption::Dir { request_key: &key }),
            Err(ConnectError::UnsupportedAuthentication)
        );
    }

    #[test]
    fn signer_mismatch_is_rejected() {
        let request = valid_request();
        // Seal with a different signer than clientDid requires the raw path:
        // seal_request refuses, so craft directly.
        let other = JwtSigner::from_seed([6u8; 32]);
        assert_eq!(
            seal_request(
                &request,
                &other,
                &ConnectRequestEncryption::Dir {
                    request_key: &[7u8; 32]
                }
            ),
            Err(ConnectError::SignerMismatch)
        );
        let payload = serde_json::to_value(&request).unwrap();
        let jwt = sign_jwt(&other, &payload).unwrap();
        let mut header = base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP);
        let jwe =
            encrypt_compact(jwt.as_bytes(), &mut header, &JweEncryptKey::Dir(&[7u8; 32])).unwrap();
        assert_eq!(
            open_request(
                &jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &[7u8; 32]
                }
            ),
            Err(ConnectError::SignerMismatch)
        );
    }

    #[test]
    fn direct_post_response_round_trip_with_handshake_apv() {
        // Covers: ENBOX-CONNECT-002
        let request = valid_request();
        let response = valid_response(&request);
        let handshake = X25519PrivateJwk::from_bytes([0x44u8; 32]).to_public();
        let provider_signer = JwtSigner::from_seed([9u8; 32]);
        let jwe = seal_response(
            &response,
            &provider_signer,
            &request.response_key,
            Some(&handshake),
            None,
        )
        .unwrap();
        let mut expect = expected(&request);
        expect.handshake_key = Some(&handshake);
        let opened = open_response(&jwe, &response_key_pair(), &expect, None, NOW).unwrap();
        assert_eq!(opened, response);
        // Without the expected handshake key, the apv header is rejected.
        assert_eq!(
            open_response(&jwe, &response_key_pair(), &expected(&request), None, NOW),
            Err(ConnectError::HeaderMismatch("apv"))
        );
        // Combining handshake key and response secret is rejected on both sides.
        assert_eq!(
            seal_response(
                &response,
                &provider_signer,
                &request.response_key,
                Some(&handshake),
                Some(&[1u8; 32])
            ),
            Err(ConnectError::CombinedHandshakeAndSecret)
        );
        assert_eq!(
            open_response(&jwe, &response_key_pair(), &expect, Some(&[1u8; 32]), NOW),
            Err(ConnectError::CombinedHandshakeAndSecret)
        );
    }

    #[test]
    fn redirect_and_post_message_response_round_trips() {
        // Covers: ENBOX-CONNECT-002
        let request = valid_request();
        let response = valid_response(&request);
        let provider_signer = JwtSigner::from_seed([9u8; 32]);
        let secret = [0x55u8; 32];

        let redirect_jwe = seal_response(
            &response,
            &provider_signer,
            &request.response_key,
            None,
            Some(&secret),
        )
        .unwrap();
        let opened = open_response(
            &redirect_jwe,
            &response_key_pair(),
            &expected(&request),
            Some(&secret),
            NOW,
        )
        .unwrap();
        assert_eq!(opened.state, request.state);
        assert!(open_response(
            &redirect_jwe,
            &response_key_pair(),
            &expected(&request),
            None,
            NOW
        )
        .is_err());
        assert!(open_response(
            &redirect_jwe,
            &response_key_pair(),
            &expected(&request),
            Some(&[6u8; 32]),
            NOW
        )
        .is_err());

        let post_message_jwe = seal_response(
            &response,
            &provider_signer,
            &request.response_key,
            None,
            None,
        )
        .unwrap();
        assert!(open_response(
            &post_message_jwe,
            &response_key_pair(),
            &expected(&request),
            None,
            NOW
        )
        .is_ok());
    }

    #[test]
    fn response_context_and_time_window_matrix() {
        // Covers: ENBOX-CONNECT-002
        let request = valid_request();
        let provider_signer = JwtSigner::from_seed([9u8; 32]);
        let seal = |response: &ConnectResponse| {
            seal_response(
                response,
                &provider_signer,
                &request.response_key,
                None,
                None,
            )
            .unwrap()
        };

        // 3600 s lifetime MUST open: the 600 s TTL is mint-side only.
        let mut long_lived = valid_response(&request);
        long_lived.exp = long_lived.iat + 3600;
        assert!(open_response(
            &seal(&long_lived),
            &response_key_pair(),
            &expected(&request),
            None,
            NOW + 600
        )
        .is_ok());

        // exp <= iat.
        let mut bad_window = valid_response(&request);
        bad_window.exp = bad_window.iat;
        assert_eq!(
            open_response(
                &seal(&bad_window),
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::InvalidTimeWindow)
        );
        // iat more than 60 s in the future; exactly +60 is valid.
        let mut future = valid_response(&request);
        future.iat = NOW + 61;
        future.exp = NOW + 661;
        assert_eq!(
            open_response(
                &seal(&future),
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::IssuedInFuture)
        );
        let mut boundary = valid_response(&request);
        boundary.iat = NOW + 60;
        boundary.exp = NOW + 660;
        assert!(open_response(
            &seal(&boundary),
            &response_key_pair(),
            &expected(&request),
            None,
            NOW
        )
        .is_ok());
        // now == exp is expired; now == exp - 1 is valid.
        let response = valid_response(&request);
        let jwe = seal(&response);
        assert_eq!(
            open_response(
                &jwe,
                &response_key_pair(),
                &expected(&request),
                None,
                NOW + 600
            ),
            Err(ConnectError::Expired)
        );
        assert!(open_response(
            &jwe,
            &response_key_pair(),
            &expected(&request),
            None,
            NOW + 599
        )
        .is_ok());

        // aud / nonce / state / provider mismatches.
        let mut wrong_aud = valid_response(&request);
        wrong_aud.aud = "did:jwk:other".to_string();
        assert_eq!(
            open_response(
                &seal(&wrong_aud),
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::AudienceMismatch)
        );
        let mut wrong_nonce = valid_response(&request);
        wrong_nonce.nonce = "other".to_string();
        assert_eq!(
            open_response(
                &seal(&wrong_nonce),
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::NonceMismatch)
        );
        // A payload state that differs from the expected state, with the
        // apu header forged to match the expected state, fails the state echo.
        let mut wrong_state = valid_response(&request);
        wrong_state.state = "other".to_string();
        let payload = serde_json::to_value(&wrong_state).unwrap();
        let jwt = sign_jwt(&provider_signer, &payload).unwrap();
        let mut forged_header = base_header(ALG_ECDH_ES, CONNECT_RESPONSE_JWE_TYP);
        forged_header.insert(
            "apu".to_string(),
            Value::String(b64u_encode(request.state.as_bytes())),
        );
        let forged = encrypt_compact(
            jwt.as_bytes(),
            &mut forged_header,
            &JweEncryptKey::EcdhEs {
                peer_public_x: &request.response_key.x_bytes(),
                response_secret: None,
            },
        )
        .unwrap();
        assert_eq!(
            open_response(
                &forged,
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::StateMismatch)
        );
        let mut expect = expected(&request);
        expect.provider_did = Some("did:jwk:expected-provider");
        assert_eq!(
            open_response(
                &seal(&valid_response(&request)),
                &response_key_pair(),
                &expect,
                None,
                NOW
            ),
            Err(ConnectError::ProviderMismatch)
        );
        // Authentication responses are not delegation responses.
        let mut auth_response = valid_response(&request);
        auth_response.response_type = Some("authentication".to_string());
        assert!(matches!(
            open_response(
                &seal(&auth_response),
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::InvalidResponse(_))
        ));
    }
}

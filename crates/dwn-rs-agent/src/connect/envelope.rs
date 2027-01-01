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
    validate_connect_authentication_response, validate_connect_request, validate_connect_response,
    ConnectAuthenticationResponse, ConnectRequest, ConnectResponse, X25519PrivateJwk,
    X25519PublicJwk,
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

/// Strict `moduleDefinition.metadata` validation: an object whose keys are
/// a subset of `title`/`description`/`agentGuidance`, at least one present,
/// each a non-whitespace string free of control characters (multiline
/// whitespace allowed only in `agentGuidance`).
fn validate_raw_module_metadata(definition: &Map<String, Value>) -> ConnectResult<()> {
    let Some(metadata) = definition.get("metadata") else {
        return Ok(());
    };
    let invalid = || {
        ConnectError::InvalidModuleDefinition("moduleDefinition metadata is invalid".to_string())
    };
    let Some(object) = metadata.as_object() else {
        return Err(invalid());
    };
    const FIELDS: [&str; 3] = ["title", "description", "agentGuidance"];
    if object.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        return Err(invalid());
    }
    let mut has_field = false;
    for field in FIELDS {
        let Some(value) = object.get(field) else {
            continue;
        };
        has_field = true;
        let Some(text) = value.as_str() else {
            return Err(invalid());
        };
        if text.trim().is_empty() {
            return Err(invalid());
        }
        let multiline = field == "agentGuidance";
        let disallowed = text.chars().any(|ch| {
            if multiline && matches!(ch, '\t' | '\n' | '\r') {
                return false;
            }
            let code = ch as u32;
            code <= 0x1f || code == 0x7f || (!multiline && (code == 0x2028 || code == 0x2029))
        });
        if disallowed {
            return Err(invalid());
        }
    }
    if !has_field {
        return Err(invalid());
    }
    Ok(())
}

/// Raw-payload checks that typed deserialization cannot express: explicit
/// `null` where an optional field is absent-or-typed, authentication request
/// validation on the untyped payload, and the strict top-level key set plus
/// reserved `$encryption` namespace on each raw `moduleDefinition`.
fn check_raw_request_payload(payload: &Value) -> ConnectResult<()> {
    let has_authentication = payload.get("authentication").is_some();
    let is_authenticate_type =
        payload.get("requestType").and_then(Value::as_str) == Some("authenticate");
    if has_authentication || is_authenticate_type {
        super::owner_authentication::assert_connect_request_authentication(payload)
            .map_err(|_| ConnectError::InvalidRequest("invalid connect authentication request"))?;
    }
    for field in [
        "appIcon",
        "applicationId",
        "clientMetadata",
        "requestedSessionTtlSeconds",
        "delegateDid",
        "requestType",
        "expectedProviderDid",
    ] {
        if payload.get(field).is_some_and(Value::is_null) {
            return Err(ConnectError::InvalidRequest(match field {
                "appIcon" => "appIcon must not be null",
                "applicationId" => "applicationId must not be null",
                "clientMetadata" => "clientMetadata must not be null",
                "requestedSessionTtlSeconds" => "requestedSessionTtlSeconds must not be null",
                "delegateDid" => "delegateDid must not be null",
                "expectedProviderDid" => "expectedProviderDid must not be null",
                _ => "requestType must not be null",
            }));
        }
    }
    const ALLOWED_DEFINITION_KEYS: [&str; 7] = [
        "module",
        "published",
        "types",
        "structure",
        "uses",
        "$keyAgreement",
        "metadata",
    ];
    if let Some(requests) = payload.get("permissionRequests").and_then(Value::as_array) {
        for permission_request in requests {
            let Some(definition) = permission_request.get("moduleDefinition") else {
                continue;
            };
            if let Some(object) = definition.as_object() {
                if object
                    .keys()
                    .any(|key| !ALLOWED_DEFINITION_KEYS.contains(&key.as_str()))
                {
                    return Err(ConnectError::InvalidModuleDefinition(
                        "moduleDefinition contains an unknown top-level key".to_string(),
                    ));
                }
                validate_raw_module_metadata(object)?;
            }
            dwn_rs_core::interfaces::messages::modules::validate_reserved_control_namespace(
                definition,
            )
            .map_err(|error| ConnectError::InvalidModuleDefinition(error.to_string()))?;
        }
    }
    Ok(())
}

/// Raw-payload checks for responses: any `responseType` key (even `null`)
/// marks an authentication-only response, never a delegation response.
fn check_raw_response_payload(payload: &Value) -> ConnectResult<()> {
    if payload.get("responseType").is_some() {
        return Err(ConnectError::InvalidResponse(
            "responseType is not a delegation response",
        ));
    }
    if payload
        .get("delegatePortableDid")
        .is_some_and(Value::is_null)
    {
        return Err(ConnectError::InvalidResponse(
            "delegatePortableDid must not be null",
        ));
    }
    if payload
        .get("authenticationProof")
        .is_some_and(Value::is_null)
    {
        return Err(ConnectError::InvalidResponse(
            "authenticationProof must not be null",
        ));
    }
    Ok(())
}

/// An opened request together with the raw verified JWT payload, which
/// preserves unknown keys needed by the canonical authentication digest.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenedConnectRequest {
    pub request: ConnectRequest,
    pub raw_payload: Value,
}

/// Opens a sealed connect request: decrypts with the channel-pinned
/// allow-list, checks header/origin binding, verifies the JWT, validates
/// the request shape, and checks `signer == clientDid`.
pub fn open_request(
    jwe: &str,
    decryption: &ConnectRequestDecryption<'_>,
) -> ConnectResult<ConnectRequest> {
    Ok(open_request_with_raw(jwe, decryption)?.request)
}

/// Opens a sealed connect request and returns the raw signed payload
/// alongside the typed request.
pub fn open_request_with_raw(
    jwe: &str,
    decryption: &ConnectRequestDecryption<'_>,
) -> ConnectResult<OpenedConnectRequest> {
    let (plaintext, header, wallet_origin) = match decryption {
        ConnectRequestDecryption::Dir { request_key } => {
            let (plaintext, header) =
                decrypt_compact(jwe, &JweDecryptKey::Dir(request_key), &[ALG_DIR])?;
            (plaintext, header, None)
        }
        ConnectRequestDecryption::EcdhEs {
            recipient_private_key,
            wallet_origin,
        } => {
            let recipient_key = recipient_private_key.d_bytes();
            let (plaintext, header) = decrypt_compact(
                jwe,
                &JweDecryptKey::EcdhEs {
                    private_key: &recipient_key,
                    response_secret: None,
                },
                &[ALG_ECDH_ES],
            )?;
            (plaintext, header, Some(*wallet_origin))
        }
    };
    assert_envelope_header(&header, CONNECT_REQUEST_JWE_TYP)?;
    if let Some(wallet_origin) = wallet_origin {
        if header.get("apv").and_then(Value::as_str)
            != Some(b64u_encode(wallet_origin.as_bytes()).as_str())
        {
            return Err(ConnectError::HeaderMismatch("apv"));
        }
    }
    let jwt = std::str::from_utf8(&plaintext)
        .map_err(|_| ConnectError::MalformedJwt("payload must be UTF-8"))?;
    let verified = verify_jwt(jwt)?;
    check_raw_request_payload(&verified.payload)?;
    let raw_payload = verified.payload;
    let request: ConnectRequest = serde_json::from_value(raw_payload.clone()).map_err(|_| {
        ConnectError::InvalidRequest("payload does not match the ConnectRequest shape")
    })?;
    validate_connect_request(&request)?;
    if verified.signer_did != request.client_did {
        return Err(ConnectError::SignerMismatch);
    }
    Ok(OpenedConnectRequest {
        request,
        raw_payload,
    })
}

/// Raw-payload checks for authentication-only responses: the exact 8-key
/// shape with no delegation fields.
fn check_raw_authentication_response_payload(payload: &Value) -> ConnectResult<()> {
    const RESPONSE_KEYS: [&str; 8] = [
        "responseType",
        "providerDid",
        "aud",
        "iat",
        "exp",
        "nonce",
        "state",
        "authenticationProof",
    ];
    let invalid = || {
        ConnectError::InvalidResponse("payload does not match the authentication response shape")
    };
    let object = payload.as_object().ok_or_else(invalid)?;
    if object.len() != RESPONSE_KEYS.len()
        || !RESPONSE_KEYS.iter().all(|key| object.contains_key(*key))
        || object.get("responseType").and_then(Value::as_str) != Some("authentication")
    {
        return Err(invalid());
    }
    for key in [
        "providerDid",
        "aud",
        "nonce",
        "state",
        "authenticationProof",
    ] {
        if !object.get(key).is_some_and(Value::is_string) {
            return Err(invalid());
        }
    }
    for key in ["iat", "exp"] {
        let valid = object
            .get(key)
            .and_then(Value::as_f64)
            .is_some_and(|number| {
                number.is_finite()
                    && number.fract() == 0.0
                    && number.abs() <= 9_007_199_254_740_991.0
            });
        if !valid {
            return Err(invalid());
        }
    }
    Ok(())
}

fn seal_response_payload<T: serde::Serialize>(
    response: &T,
    state: &str,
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
        Value::String(b64u_encode(state.as_bytes())),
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
    seal_response_payload(
        response,
        &response.state,
        signer,
        response_key,
        handshake_key,
        response_secret,
    )
}

/// Seals an authentication-only response with the same channel encryption,
/// without delegation fields.
pub fn seal_authentication_response(
    response: &ConnectAuthenticationResponse,
    signer: &JwtSigner,
    response_key: &X25519PublicJwk,
    handshake_key: Option<&X25519PublicJwk>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
) -> ConnectResult<String> {
    validate_connect_authentication_response(response)?;
    seal_response_payload(
        response,
        &response.state,
        signer,
        response_key,
        handshake_key,
        response_secret,
    )
}

fn open_response_payload(
    jwe: &str,
    recipient_private_key: &X25519PrivateJwk,
    expected: &ExpectedResponse<'_>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
) -> ConnectResult<Value> {
    if expected.handshake_key.is_some() && response_secret.is_some() {
        return Err(ConnectError::CombinedHandshakeAndSecret);
    }
    let validated_secret = response_secret
        .map(|secret| validate_response_secret(secret))
        .transpose()?;
    let recipient_key = recipient_private_key.d_bytes();
    let (plaintext, header) = decrypt_compact(
        jwe,
        &JweDecryptKey::EcdhEs {
            private_key: &recipient_key,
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
    Ok(verified.payload)
}

#[allow(clippy::too_many_arguments)]
fn assert_response_context_and_time(
    aud: &str,
    nonce: &str,
    state: &str,
    response_provider_did: &str,
    iat: i64,
    exp: i64,
    expected: &ExpectedResponse<'_>,
    now_unix_seconds: i64,
) -> ConnectResult<()> {
    if aud != expected.client_did {
        return Err(ConnectError::AudienceMismatch);
    }
    if nonce != expected.nonce {
        return Err(ConnectError::NonceMismatch);
    }
    if state != expected.state {
        return Err(ConnectError::StateMismatch);
    }
    if let Some(provider_did) = expected.provider_did {
        if response_provider_did != provider_did {
            return Err(ConnectError::ProviderMismatch);
        }
    }
    if exp <= iat {
        return Err(ConnectError::InvalidTimeWindow);
    }
    if iat > now_unix_seconds.saturating_add(CONNECT_RESPONSE_MAX_CLOCK_SKEW_SECONDS) {
        return Err(ConnectError::IssuedInFuture);
    }
    if now_unix_seconds >= exp {
        return Err(ConnectError::Expired);
    }
    Ok(())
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
    let payload = open_response_payload(jwe, recipient_private_key, expected, response_secret)?;
    check_raw_response_payload(&payload)?;
    let response: ConnectResponse = serde_json::from_value(payload).map_err(|_| {
        ConnectError::InvalidResponse("payload does not match the ConnectResponse shape")
    })?;
    validate_connect_response(&response)?;
    assert_response_context_and_time(
        &response.aud,
        &response.nonce,
        &response.state,
        &response.provider_did,
        response.iat,
        response.exp,
        expected,
        now_unix_seconds,
    )?;
    Ok(response)
}

/// Opens only the authentication response variant. Owner proof verification
/// is a separate mandatory client step.
pub fn open_authentication_response(
    jwe: &str,
    recipient_private_key: &X25519PrivateJwk,
    expected: &ExpectedResponse<'_>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
    now_unix_seconds: i64,
) -> ConnectResult<ConnectAuthenticationResponse> {
    let payload = open_response_payload(jwe, recipient_private_key, expected, response_secret)?;
    check_raw_authentication_response_payload(&payload)?;
    let response: ConnectAuthenticationResponse =
        serde_json::from_value(payload).map_err(|_| {
            ConnectError::InvalidResponse(
                "payload does not match the authentication response shape",
            )
        })?;
    validate_connect_authentication_response(&response)?;
    assert_response_context_and_time(
        &response.aud,
        &response.nonce,
        &response.state,
        &response.provider_did,
        response.iat,
        response.exp,
        expected,
        now_unix_seconds,
    )?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::types::{ConnectAuthenticationParams, ConnectRequestType};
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
        // A wrong key fails.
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

    fn authenticate_request() -> ConnectRequest {
        let mut request = valid_request();
        request.permission_requests.clear();
        request.nonce = "abcdefghijklmnopqrstuv".to_string();
        request.state = "zyxwvutsrqponmlkjihgfea".to_string();
        request.request_type = Some(ConnectRequestType::Authenticate);
        request.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        request
    }

    #[test]
    fn authentication_requests_open_by_validation() {
        // Covers: ENBOX-CONNECT-013
        let key = [7u8; 32];
        let open_dir =
            |jwe: &str| open_request(jwe, &ConnectRequestDecryption::Dir { request_key: &key });
        let authenticate = authenticate_request();
        let jwe = seal_request(
            &authenticate,
            &client_signer(),
            &ConnectRequestEncryption::Dir { request_key: &key },
        )
        .unwrap();
        let opened =
            open_request_with_raw(&jwe, &ConnectRequestDecryption::Dir { request_key: &key })
                .unwrap();
        assert_eq!(opened.request, authenticate);
        assert_eq!(
            opened.raw_payload,
            serde_json::to_value(&authenticate).unwrap()
        );

        // Hybrid: permission request plus valid authentication params opens.
        let mut hybrid = valid_request();
        hybrid.nonce = "abcdefghijklmnopqrstuv".to_string();
        hybrid.state = "zyxwvutsrqponmlkjihgfea".to_string();
        hybrid.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        let jwe = seal_request(
            &hybrid,
            &client_signer(),
            &ConnectRequestEncryption::Dir { request_key: &key },
        )
        .unwrap();
        assert_eq!(open_dir(&jwe).unwrap(), hybrid);

        // Malformed authentication params fail closed.
        let mut bad = authenticate;
        bad.authentication.as_mut().unwrap().challenge = "short".to_string();
        let jwe = seal_request(
            &bad,
            &client_signer(),
            &ConnectRequestEncryption::Dir { request_key: &key },
        )
        .unwrap();
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidRequest(_))
        ));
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
        // exp < iat is the same invalid window.
        let mut bad_window = valid_response(&request);
        bad_window.exp = bad_window.iat - 1;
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

    fn seal_raw(
        payload: Value,
        signer: &JwtSigner,
        mut header: Map<String, Value>,
        key: &JweEncryptKey<'_>,
    ) -> String {
        let jwt = sign_jwt(signer, &payload).unwrap();
        encrypt_compact(jwt.as_bytes(), &mut header, key).unwrap()
    }

    fn mutated_request_payload(mutate: impl FnOnce(&mut Value)) -> Value {
        let mut payload = serde_json::to_value(valid_request()).unwrap();
        mutate(&mut payload);
        payload
    }

    #[test]
    fn open_request_rejection_matrix() {
        // Covers: ENBOX-CONNECT-001, ENBOX-CONNECT-013
        let request = valid_request();
        let signer = client_signer();
        let dir_key = [7u8; 32];
        let open_dir = |jwe: &str| {
            open_request(
                jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &dir_key,
                },
            )
        };
        let payload = serde_json::to_value(&request).unwrap();

        // Header pins: wrong enc, typ, cty.
        for (field, value) in [("enc", "A256GCM"), ("typ", "other"), ("cty", "other")] {
            let mut header = base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP);
            header.insert(field.to_string(), Value::String(value.to_string()));
            let jwe = seal_raw(
                payload.clone(),
                &signer,
                header,
                &JweEncryptKey::Dir(&dir_key),
            );
            assert!(open_dir(&jwe).is_err(), "{field}");
        }
        // Cross-channel alg: a dir JWE opened on the ECDH-ES channel.
        let wallet_key = X25519PrivateJwk::from_bytes([0x33u8; 32]);
        let dir_jwe = seal_raw(
            payload.clone(),
            &signer,
            base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP),
            &JweEncryptKey::Dir(&dir_key),
        );
        assert!(matches!(
            open_request(
                &dir_jwe,
                &ConnectRequestDecryption::EcdhEs {
                    recipient_private_key: &wallet_key,
                    wallet_origin: "https://wallet.example"
                }
            ),
            Err(ConnectError::UnsupportedAlg(_))
        ));
        // Non-did:jwk kid and fragment mismatch, validly signed.
        let bad_kid_signer = JwtSigner::with_kid("did:key:z6Mk#0".to_string(), [5u8; 32]);
        let jwe = seal_raw(
            payload.clone(),
            &bad_kid_signer,
            base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP),
            &JweEncryptKey::Dir(&dir_key),
        );
        assert_eq!(open_dir(&jwe), Err(ConnectError::UnsupportedKidMethod));
        let frag_signer = JwtSigner::with_kid(format!("{}#1", signer.did()), [5u8; 32]);
        let jwe = seal_raw(
            payload.clone(),
            &frag_signer,
            base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP),
            &JweEncryptKey::Dir(&dir_key),
        );
        assert_eq!(open_dir(&jwe), Err(ConnectError::KidFragmentMismatch));

        let seal_mutated = |mutate: &dyn Fn(&mut Value)| {
            let payload = mutated_request_payload(mutate);
            seal_raw(
                payload,
                &signer,
                base_header(ALG_DIR, CONNECT_REQUEST_JWE_TYP),
                &JweEncryptKey::Dir(&dir_key),
            )
        };
        // Bad permission scope (selector without module) and bad module URL.
        let jwe = seal_mutated(&|p: &mut Value| {
            p["permissionRequests"][0]["permissionScopes"] =
                json!([{"interface": "Messages", "method": "Read", "modulePath": "note"}]);
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidPermissionScope(_)) | Err(ConnectError::InvalidRequest(_))
        ));
        let jwe = seal_mutated(&|p: &mut Value| {
            p["permissionRequests"][0]["moduleDefinition"]["module"] = json!("not a url");
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidModuleDefinition(_))
        ));
        // Reserved $encryption type and legacy unknown definition key.
        let jwe = seal_mutated(&|p: &mut Value| {
            p["permissionRequests"][0]["moduleDefinition"]["types"]["$encryption"] = json!({});
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidModuleDefinition(_))
        ));
        let jwe = seal_mutated(&|p: &mut Value| {
            p["permissionRequests"][0]["moduleDefinition"]["structure"]["$encryption"] = json!({});
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidModuleDefinition(_))
        ));
        let jwe = seal_mutated(&|p: &mut Value| {
            p["permissionRequests"][0]["moduleDefinition"]["protocol"] =
                json!("https://example.com/modules/notes");
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidModuleDefinition(_))
        ));
        // Valid metadata opens (multiline agentGuidance included).
        let jwe = seal_mutated(&|p: &mut Value| {
            p["permissionRequests"][0]["moduleDefinition"]["metadata"] =
                json!({"title": "Notes", "agentGuidance": "line one\nline two"});
        });
        assert!(open_dir(&jwe).is_ok());
        // Invalid metadata is rejected: non-object, empty, whitespace-only,
        // control characters, and unknown keys.
        for metadata in [
            json!("not-an-object"),
            json!({}),
            json!({"title": "   "}),
            json!({"title": "bad\u{1}title"}),
            json!({"title": "bad\ntitle"}),
            json!({"agentGuidance": "bad\u{7f}guidance"}),
            json!({"bogus": "value"}),
            json!({"title": 42}),
        ] {
            let jwe = seal_mutated(&|p: &mut Value| {
                p["permissionRequests"][0]["moduleDefinition"]["metadata"] = metadata.clone();
            });
            assert!(
                matches!(
                    open_dir(&jwe),
                    Err(ConnectError::InvalidModuleDefinition(_))
                ),
                "metadata {metadata}"
            );
        }
        // Hybrid authentication, null authentication, malformed authentication.
        let jwe = seal_mutated(&|p: &mut Value| {
            p["authentication"] =
                json!({"version": 1, "audience": "https://identity.example", "challenge": "c"});
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidRequest(_))
        ));
        let jwe = seal_mutated(&|p: &mut Value| {
            p["authentication"] = Value::Null;
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidRequest(_))
        ));
        let jwe = seal_mutated(&|p: &mut Value| {
            p["authentication"] = json!({"version": 2});
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidRequest(_))
        ));
        // delegateDid null on a redirect request.
        let jwe = seal_mutated(&|p: &mut Value| {
            p["reply"] = json!({"mode": "redirect", "callbackUrl": "https://relay.example/cb", "redirectUri": "https://app.example/return"});
            p["delegateDid"] = Value::Null;
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidRequest(_))
        ));
        // Pre-supplied delegateDid on a fresh redirect request.
        let jwe = seal_mutated(&|p: &mut Value| {
            p["reply"] = json!({"mode": "redirect", "callbackUrl": "https://relay.example/cb", "redirectUri": "https://app.example/return"});
            p["delegateDid"] = json!("did:example:delegate");
        });
        assert!(matches!(
            open_dir(&jwe),
            Err(ConnectError::InvalidRequest(_))
        ));
    }

    #[test]
    fn open_response_rejection_matrix() {
        // Covers: ENBOX-CONNECT-002
        let request = valid_request();
        let response = valid_response(&request);
        let signer = JwtSigner::from_seed([9u8; 32]);
        let payload = serde_json::to_value(&response).unwrap();
        let recipient = response_key_pair();
        let peer_x = request.response_key.x_bytes();
        let ecdh_key = JweEncryptKey::EcdhEs {
            peer_public_x: &peer_x,
            response_secret: None,
        };
        let open = |jwe: &str, expect: &ExpectedResponse<'_>| {
            open_response(jwe, &recipient, expect, None, NOW)
        };

        // Wrong apu header.
        let mut header = base_header(ALG_ECDH_ES, CONNECT_RESPONSE_JWE_TYP);
        header.insert(
            "apu".to_string(),
            Value::String(b64u_encode(b"other-state")),
        );
        let jwe = seal_raw(payload.clone(), &signer, header, &ecdh_key);
        assert_eq!(
            open(&jwe, &expected(&request)),
            Err(ConnectError::HeaderMismatch("apu"))
        );
        // Wrong (non-matching) apv when a handshake key is expected.
        let expected_handshake = X25519PrivateJwk::from_bytes([0x44u8; 32]).to_public();
        let other_handshake = X25519PrivateJwk::from_bytes([0x45u8; 32]).to_public();
        let sealed_jwe = seal_response(
            &response,
            &signer,
            &request.response_key,
            Some(&other_handshake),
            None,
        )
        .unwrap();
        let mut expect = expected(&request);
        expect.handshake_key = Some(&expected_handshake);
        assert_eq!(
            open(&sealed_jwe, &expect),
            Err(ConnectError::HeaderMismatch("apv"))
        );
        // Wrong alg / enc / typ / cty headers.
        for (field, value) in [
            ("alg", "dir"),
            ("enc", "A256GCM"),
            ("typ", "other"),
            ("cty", "other"),
        ] {
            let mut header = base_header(ALG_ECDH_ES, CONNECT_RESPONSE_JWE_TYP);
            header.insert(
                "apu".to_string(),
                Value::String(b64u_encode(request.state.as_bytes())),
            );
            header.insert(field.to_string(), Value::String(value.to_string()));
            let jwe = seal_raw(payload.clone(), &signer, header, &ecdh_key);
            assert!(open(&jwe, &expected(&request)).is_err(), "{field}");
        }
        // responseType null is still an authentication response, never delegation.
        let mut null_type_payload = payload.clone();
        null_type_payload["responseType"] = Value::Null;
        let mut header = base_header(ALG_ECDH_ES, CONNECT_RESPONSE_JWE_TYP);
        header.insert(
            "apu".to_string(),
            Value::String(b64u_encode(request.state.as_bytes())),
        );
        let jwe = seal_raw(null_type_payload, &signer, header, &ecdh_key);
        assert!(matches!(
            open(&jwe, &expected(&request)),
            Err(ConnectError::InvalidResponse(_))
        ));
    }

    fn valid_authentication_response(request: &ConnectRequest) -> ConnectAuthenticationResponse {
        ConnectAuthenticationResponse {
            response_type: "authentication".to_string(),
            provider_did: "did:jwk:provider".to_string(),
            aud: request.client_did.clone(),
            iat: NOW,
            exp: NOW + 600,
            nonce: request.nonce.clone(),
            state: request.state.clone(),
            authentication_proof: "proof".to_string(),
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn authentication_response_round_trip_and_rejection_matrix() {
        // Covers: ENBOX-CONNECT-013
        let request = valid_request();
        let response = valid_authentication_response(&request);
        let provider_signer = JwtSigner::from_seed([9u8; 32]);
        let jwe = seal_authentication_response(
            &response,
            &provider_signer,
            &request.response_key,
            None,
            None,
        )
        .unwrap();
        let opened = open_authentication_response(
            &jwe,
            &response_key_pair(),
            &expected(&request),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(opened, response);

        // A delegation response is not an authentication response, and an
        // authentication response is never a delegation response.
        let delegation = valid_response(&request);
        let delegation_jwe = seal_response(
            &delegation,
            &provider_signer,
            &request.response_key,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            open_authentication_response(
                &delegation_jwe,
                &response_key_pair(),
                &expected(&request),
                None,
                NOW,
            ),
            Err(ConnectError::InvalidResponse(_))
        ));
        assert!(matches!(
            open_response(&jwe, &response_key_pair(), &expected(&request), None, NOW),
            Err(ConnectError::InvalidResponse(_))
        ));

        // Wrong typed responseType fails on seal.
        let mut wrong_type = response.clone();
        wrong_type.response_type = "connect".to_string();
        assert!(matches!(
            seal_authentication_response(
                &wrong_type,
                &provider_signer,
                &request.response_key,
                None,
                None
            ),
            Err(ConnectError::InvalidResponse(_))
        ));

        // Raw payload rejection matrix: extra keys, delegate fields, nulls,
        // wrong type, missing keys, and non-integer timestamps.
        let payload = serde_json::to_value(&response).unwrap();
        let ecdh_key = JweEncryptKey::EcdhEs {
            peer_public_x: &request.response_key.x_bytes(),
            response_secret: None,
        };
        let seal_raw_auth = |payload: Value| {
            let mut header = base_header(ALG_ECDH_ES, CONNECT_RESPONSE_JWE_TYP);
            header.insert(
                "apu".to_string(),
                Value::String(b64u_encode(request.state.as_bytes())),
            );
            seal_raw(payload, &provider_signer, header, &ecdh_key)
        };
        let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
            ("extra key", Box::new(|p| p["extra"] = json!(true))),
            (
                "delegateDid",
                Box::new(|p| p["delegateDid"] = json!("did:jwk:delegate")),
            ),
            (
                "delegateGrants",
                Box::new(|p| p["delegateGrants"] = json!([])),
            ),
            (
                "delegatePortableDid",
                Box::new(|p| p["delegatePortableDid"] = Value::Null),
            ),
            (
                "sessionRevocations",
                Box::new(|p| p["sessionRevocations"] = json!([])),
            ),
            (
                "null proof",
                Box::new(|p| p["authenticationProof"] = Value::Null),
            ),
            (
                "missing proof",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("authenticationProof");
                }),
            ),
            (
                "responseType connect",
                Box::new(|p| p["responseType"] = json!("connect")),
            ),
            (
                "responseType null",
                Box::new(|p| p["responseType"] = Value::Null),
            ),
            ("fractional iat", Box::new(|p| p["iat"] = json!(1.5))),
            ("string exp", Box::new(|p| p["exp"] = json!("later"))),
            (
                "missing state",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("state");
                }),
            ),
        ];
        for (label, mutate) in cases {
            let mut changed = payload.clone();
            mutate(&mut changed);
            let jwe = seal_raw_auth(changed);
            assert!(
                matches!(
                    open_authentication_response(
                        &jwe,
                        &response_key_pair(),
                        &expected(&request),
                        None,
                        NOW,
                    ),
                    Err(ConnectError::InvalidResponse(_))
                ),
                "{label}"
            );
        }

        // Channel binding and time-window rejections for the same variant.
        let mut wrong_apu = expected(&request);
        wrong_apu.state = "other-state";
        assert_eq!(
            open_authentication_response(&jwe, &response_key_pair(), &wrong_apu, None, NOW),
            Err(ConnectError::HeaderMismatch("apu"))
        );
        let handshake = X25519PrivateJwk::from_bytes([0x44u8; 32]).to_public();
        let other_handshake = X25519PrivateJwk::from_bytes([0x45u8; 32]).to_public();
        let handshake_jwe = seal_authentication_response(
            &response,
            &provider_signer,
            &request.response_key,
            Some(&handshake),
            None,
        )
        .unwrap();
        assert_eq!(
            open_authentication_response(
                &jwe,
                &response_key_pair(),
                &expected(&request),
                Some(&[3u8; 32]),
                NOW
            ),
            Err(ConnectError::DecryptionFailed)
        );
        let mut expect_other = expected(&request);
        expect_other.handshake_key = Some(&other_handshake);
        assert_eq!(
            open_authentication_response(
                &handshake_jwe,
                &response_key_pair(),
                &expect_other,
                None,
                NOW
            ),
            Err(ConnectError::HeaderMismatch("apv"))
        );
        let mut expect_handshake = expected(&request);
        expect_handshake.handshake_key = Some(&handshake);
        assert_eq!(
            open_authentication_response(
                &handshake_jwe,
                &response_key_pair(),
                &expect_handshake,
                Some(&[0x55u8; 32]),
                NOW
            ),
            Err(ConnectError::CombinedHandshakeAndSecret)
        );

        // Context and time window checks apply to the authentication variant.
        let mut wrong_aud = response.clone();
        wrong_aud.aud = "did:jwk:other".to_string();
        let jwe = seal_authentication_response(
            &wrong_aud,
            &provider_signer,
            &request.response_key,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            open_authentication_response(
                &jwe,
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::AudienceMismatch)
        );
        let expired_jwe = {
            let mut expired = response.clone();
            expired.iat = NOW;
            expired.exp = NOW + 1;
            seal_raw_auth(serde_json::to_value(&expired).unwrap())
        };
        assert_eq!(
            open_authentication_response(
                &expired_jwe,
                &response_key_pair(),
                &expected(&request),
                None,
                NOW + 1
            ),
            Err(ConnectError::Expired)
        );
        let skewed_jwe = {
            let mut skewed = response.clone();
            skewed.iat = NOW + 61;
            skewed.exp = NOW + 661;
            seal_authentication_response(
                &skewed,
                &provider_signer,
                &request.response_key,
                None,
                None,
            )
            .unwrap()
        };
        assert_eq!(
            open_authentication_response(
                &skewed_jwe,
                &response_key_pair(),
                &expected(&request),
                None,
                NOW
            ),
            Err(ConnectError::IssuedInFuture)
        );
    }
}

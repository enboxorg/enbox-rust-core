//! Wallet-side provider operations: opening requests, sealing an approved
//! response with channel binding, and the deny token.

use super::envelope::{
    open_request, open_request_with_raw, seal_authentication_response, seal_response,
    ConnectRequestDecryption, OpenedConnectRequest,
};
use super::error::{ConnectError, ConnectResult, KEY_BYTE_LENGTH};
use super::jwt::JwtSigner;
use super::types::{
    ConnectAuthenticationResponse, ConnectRequest, ConnectRequestType, ConnectResponse,
    ReplyDescriptor, SealedDelegateDid, SessionRevocation, CONNECT_DENIED_TOKEN,
};
use serde_json::Value;

/// Lifetime, in seconds, of a sealed connect response (`exp = iat + 600`).
/// Mint-side only: opening imposes no maximum lifetime.
pub const CONNECT_RESPONSE_TTL_SECONDS: i64 = 600;

/// Output of the wallet-side approval ceremony, sealed into a response.
pub struct ConnectApproval {
    pub delegate_did: String,
    pub delegate_portable_did: Option<SealedDelegateDid>,
    pub delegate_grants: Vec<Value>,
    pub session_revocations: Vec<SessionRevocation>,
    pub authentication_proof: Option<String>,
}

/// Verifies that an approval uses the wallet profile requested by the client.
pub fn assert_expected_provider_did(
    request: &ConnectRequest,
    provider_did: &str,
) -> ConnectResult<()> {
    if request
        .expected_provider_did
        .as_deref()
        .is_some_and(|expected| expected != provider_did)
    {
        return Err(ConnectError::ProviderMismatch);
    }
    Ok(())
}

fn assert_channel_binding(
    request: &ConnectRequest,
    handshake_key: Option<&super::types::X25519PublicJwk>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
) -> ConnectResult<()> {
    match &request.reply {
        ReplyDescriptor::DirectPost { .. } => {
            if handshake_key.is_none() || response_secret.is_some() {
                return Err(ConnectError::ChannelBinding);
            }
        }
        ReplyDescriptor::Redirect { .. } => {
            if response_secret.is_none() || handshake_key.is_some() {
                return Err(ConnectError::ChannelBinding);
            }
        }
        ReplyDescriptor::PostMessage => {
            if handshake_key.is_some() || response_secret.is_some() {
                return Err(ConnectError::ChannelBinding);
            }
        }
    }
    Ok(())
}

/// Wallet-side envelope operations.
pub struct ConnectProvider;

impl ConnectProvider {
    /// Opens a sealed connect request for display in the consent UI.
    pub fn open_request(
        jwe: &str,
        decryption: &ConnectRequestDecryption<'_>,
    ) -> ConnectResult<ConnectRequest> {
        open_request(jwe, decryption)
    }

    /// Opens a sealed connect request and returns the raw signed payload
    /// needed to digest the authentication proof input.
    pub fn open_request_with_raw(
        jwe: &str,
        decryption: &ConnectRequestDecryption<'_>,
    ) -> ConnectResult<OpenedConnectRequest> {
        open_request_with_raw(jwe, decryption)
    }

    /// Seals an approved ceremony's output into a response envelope:
    /// stamps `aud`/`nonce`/`state` echoes and the `iat`/`exp` window
    /// (`exp = iat + 600`), enforcing channel binding by reply mode.
    pub fn seal_approved_response(
        request: &ConnectRequest,
        provider_did: &str,
        approval: ConnectApproval,
        signer: &JwtSigner,
        handshake_key: Option<&super::types::X25519PublicJwk>,
        response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
        now_unix_seconds: i64,
    ) -> ConnectResult<String> {
        assert_expected_provider_did(request, provider_did)?;
        assert_channel_binding(request, handshake_key, response_secret)?;
        if request.request_type == Some(ConnectRequestType::Authenticate) {
            return Err(ConnectError::UnsupportedAuthentication);
        }
        if request.authentication.is_some() != approval.authentication_proof.is_some() {
            return Err(ConnectError::InvalidResponse(
                "authenticationProof must match the authentication request",
            ));
        }
        match &request.delegate_did {
            Some(delegate_did) => {
                if &approval.delegate_did != delegate_did
                    || approval.delegate_portable_did.is_some()
                {
                    return Err(ConnectError::DelegateMismatch);
                }
            }
            None => {
                if approval.delegate_portable_did.is_none() {
                    return Err(ConnectError::DelegateMismatch);
                }
            }
        }
        let response = ConnectResponse {
            provider_did: provider_did.to_string(),
            delegate_did: approval.delegate_did,
            aud: request.client_did.clone(),
            iat: now_unix_seconds,
            exp: now_unix_seconds
                .checked_add(CONNECT_RESPONSE_TTL_SECONDS)
                .ok_or(ConnectError::InvalidTimeWindow)?,
            nonce: request.nonce.clone(),
            state: request.state.clone(),
            delegate_grants: approval.delegate_grants,
            delegate_portable_did: approval.delegate_portable_did,
            session_revocations: approval.session_revocations,
            authentication_proof: approval.authentication_proof,
            response_type: None,
        };
        seal_response(
            &response,
            signer,
            &request.response_key,
            handshake_key,
            response_secret,
        )
    }

    /// Seals an authentication-only approval's proof into the exact 8-key
    /// authentication response variant.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_authentication_response(
        request: &ConnectRequest,
        provider_did: &str,
        authentication_proof: &str,
        signer: &JwtSigner,
        handshake_key: Option<&super::types::X25519PublicJwk>,
        response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
        now_unix_seconds: i64,
    ) -> ConnectResult<String> {
        assert_expected_provider_did(request, provider_did)?;
        assert_channel_binding(request, handshake_key, response_secret)?;
        let raw = serde_json::to_value(request)
            .map_err(|_| ConnectError::InvalidRequest("request must serialize"))?;
        super::owner_authentication::assert_connect_authentication_request(&raw)
            .map_err(|_| ConnectError::InvalidRequest("invalid connect authentication request"))?;
        if authentication_proof.is_empty() {
            return Err(ConnectError::InvalidResponse(
                "authenticationProof must not be empty",
            ));
        }
        let response = ConnectAuthenticationResponse {
            response_type: "authentication".to_string(),
            provider_did: provider_did.to_string(),
            aud: request.client_did.clone(),
            iat: now_unix_seconds,
            exp: now_unix_seconds
                .checked_add(CONNECT_RESPONSE_TTL_SECONDS)
                .ok_or(ConnectError::InvalidTimeWindow)?,
            nonce: request.nonce.clone(),
            state: request.state.clone(),
            authentication_proof: authentication_proof.to_string(),
        };
        seal_authentication_response(
            &response,
            signer,
            &request.response_key,
            handshake_key,
            response_secret,
        )
    }

    /// The opaque deny token delivered in place of a sealed response.
    pub fn deny_token() -> &'static str {
        CONNECT_DENIED_TOKEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::envelope::{seal_request, ConnectRequestEncryption, ExpectedResponse};
    use crate::connect::types::X25519PrivateJwk;
    use serde_json::json;

    const NOW: i64 = 1_700_000_000;

    fn request(reply: Value) -> ConnectRequest {
        serde_json::from_value(json!({
            "clientDid": JwtSigner::from_seed([5u8; 32]).did(),
            "appName": "Test App",
            "permissionRequests": [],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1",
            "state": "state_1",
            "responseKey": X25519PrivateJwk::from_bytes([0x22u8; 32]).to_public().to_value(),
            "reply": reply
        }))
        .unwrap()
    }

    fn approval(with_portable: bool) -> ConnectApproval {
        ConnectApproval {
            delegate_did: "did:jwk:delegate".to_string(),
            delegate_portable_did: with_portable.then(|| {
                serde_json::from_value(json!({
                    "uri": "did:jwk:delegate",
                    "document": {"id": "did:jwk:delegate"},
                    "metadata": {},
                    "privateKeys": [{"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "d": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]
                }))
                .unwrap()
            }),
            delegate_grants: vec![],
            session_revocations: vec![],
            authentication_proof: None,
        }
    }

    #[test]
    fn seal_approved_response_stamps_window_and_opens() {
        // Covers: ENBOX-CONNECT-002
        let req = request(json!({"mode": "post_message"}));
        let signer = JwtSigner::from_seed([9u8; 32]);
        let jwe = ConnectProvider::seal_approved_response(
            &req,
            "did:jwk:provider",
            approval(true),
            &signer,
            None,
            None,
            NOW,
        )
        .unwrap();
        let opened = crate::connect::envelope::open_response(
            &jwe,
            &X25519PrivateJwk::from_bytes([0x22u8; 32]),
            &ExpectedResponse {
                client_did: &req.client_did,
                nonce: &req.nonce,
                state: &req.state,
                provider_did: Some("did:jwk:provider"),
                handshake_key: None,
            },
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(opened.iat, NOW);
        assert_eq!(opened.exp, NOW + CONNECT_RESPONSE_TTL_SECONDS);
        assert_eq!(opened.aud, req.client_did);
        assert!(opened.delegate_portable_did.is_some());
        assert_eq!(ConnectProvider::deny_token(), "DENIED");
    }

    #[test]
    fn channel_and_delegate_binding_rejections() {
        // Covers: ENBOX-CONNECT-002
        let signer = JwtSigner::from_seed([9u8; 32]);
        let handshake = X25519PrivateJwk::from_bytes([0x44u8; 32]).to_public();
        let secret = [0x55u8; 32];

        // direct_post requires a handshake key.
        let direct =
            request(json!({"mode": "direct_post", "callbackUrl": "https://relay.example/cb"}));
        assert_eq!(
            ConnectProvider::seal_approved_response(
                &direct,
                "did:jwk:provider",
                approval(true),
                &signer,
                None,
                None,
                NOW
            ),
            Err(ConnectError::ChannelBinding)
        );
        assert!(ConnectProvider::seal_approved_response(
            &direct,
            "did:jwk:provider",
            approval(true),
            &signer,
            Some(&handshake),
            None,
            NOW
        )
        .is_ok());

        // redirect requires a response secret, forbids a handshake key.
        let redirect = request(
            json!({"mode": "redirect", "callbackUrl": "https://relay.example/cb", "redirectUri": "https://app.example/return"}),
        );
        assert_eq!(
            ConnectProvider::seal_approved_response(
                &redirect,
                "did:jwk:provider",
                approval(true),
                &signer,
                Some(&handshake),
                None,
                NOW
            ),
            Err(ConnectError::ChannelBinding)
        );
        assert!(ConnectProvider::seal_approved_response(
            &redirect,
            "did:jwk:provider",
            approval(true),
            &signer,
            None,
            Some(&secret),
            NOW
        )
        .is_ok());

        // post_message forbids both.
        let post_message = request(json!({"mode": "post_message"}));
        assert_eq!(
            ConnectProvider::seal_approved_response(
                &post_message,
                "did:jwk:provider",
                approval(true),
                &signer,
                Some(&handshake),
                None,
                NOW
            ),
            Err(ConnectError::ChannelBinding)
        );

        // expectedProviderDid mismatch.
        let mut profiled = request(json!({"mode": "post_message"}));
        profiled.expected_provider_did = Some("did:jwk:expected".to_string());
        assert_eq!(
            ConnectProvider::seal_approved_response(
                &profiled,
                "did:jwk:provider",
                approval(true),
                &signer,
                None,
                None,
                NOW
            ),
            Err(ConnectError::ProviderMismatch)
        );

        // Wallet-minted sessions must return delegatePortableDid.
        assert_eq!(
            ConnectProvider::seal_approved_response(
                &post_message,
                "did:jwk:provider",
                approval(false),
                &signer,
                None,
                None,
                NOW
            ),
            Err(ConnectError::DelegateMismatch)
        );

        // Authentication requests never seal a delegation response.
        let mut authenticate = request(json!({"mode": "post_message"}));
        authenticate.request_type = Some(ConnectRequestType::Authenticate);
        assert_eq!(
            ConnectProvider::seal_approved_response(
                &authenticate,
                "did:jwk:provider",
                approval(true),
                &signer,
                None,
                None,
                NOW
            ),
            Err(ConnectError::UnsupportedAuthentication)
        );
    }

    #[test]
    fn provider_open_request_round_trip() {
        let req = request(json!({"mode": "post_message"}));
        let key = [7u8; 32];
        let jwe = seal_request(
            &req,
            &JwtSigner::from_seed([5u8; 32]),
            &ConnectRequestEncryption::Dir { request_key: &key },
        )
        .unwrap();
        let opened = ConnectProvider::open_request(
            &jwe,
            &ConnectRequestDecryption::Dir { request_key: &key },
        )
        .unwrap();
        assert_eq!(opened.client_did, req.client_did);
    }

    #[test]
    fn channel_binding_completion_matrix() {
        // Covers: ENBOX-CONNECT-002, ENBOX-CONNECT-013
        let signer = JwtSigner::from_seed([9u8; 32]);
        let handshake = X25519PrivateJwk::from_bytes([0x44u8; 32]).to_public();
        let secret = [0x55u8; 32];
        let seal = |req: &ConnectRequest,
                    approval: ConnectApproval,
                    handshake: Option<&crate::connect::types::X25519PublicJwk>,
                    secret: Option<&[u8; 32]>| {
            ConnectProvider::seal_approved_response(
                req,
                "did:jwk:provider",
                approval,
                &signer,
                handshake,
                secret,
                NOW,
            )
        };

        // direct_post forbids a response secret; redirect requires one;
        // post_message forbids one.
        let direct =
            request(json!({"mode": "direct_post", "callbackUrl": "https://relay.example/cb"}));
        assert_eq!(
            seal(&direct, approval(true), Some(&handshake), Some(&secret)),
            Err(ConnectError::ChannelBinding)
        );
        let redirect = request(
            json!({"mode": "redirect", "callbackUrl": "https://relay.example/cb", "redirectUri": "https://app.example/return"}),
        );
        assert_eq!(
            seal(&redirect, approval(true), None, None),
            Err(ConnectError::ChannelBinding)
        );
        let post_message = request(json!({"mode": "post_message"}));
        assert_eq!(
            seal(&post_message, approval(true), None, Some(&secret)),
            Err(ConnectError::ChannelBinding)
        );

        // Refresh: matching pre-supplied delegate without portable keys seals;
        // a different delegate or returned key material does not.
        let mut refresh = request(json!({"mode": "post_message"}));
        refresh.request_type = Some(ConnectRequestType::Refresh);
        refresh.delegate_did = Some("did:jwk:delegate".to_string());
        assert!(seal(&refresh, approval(false), None, None).is_ok());
        let mut mismatched = approval(false);
        mismatched.delegate_did = "did:jwk:other".to_string();
        assert_eq!(
            seal(&refresh, mismatched, None, None),
            Err(ConnectError::DelegateMismatch)
        );
        assert_eq!(
            seal(&refresh, approval(true), None, None),
            Err(ConnectError::DelegateMismatch)
        );

        // Hybrid requests need exactly one proof; stray proofs never seal.
        let mut authenticated = request(json!({"mode": "post_message"}));
        authenticated.nonce = "abcdefghijklmnopqrstuv".to_string();
        authenticated.state = "zyxwvutsrqponmlkjihgfea".to_string();
        authenticated.authentication = Some(crate::connect::types::ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        assert!(matches!(
            seal(&authenticated, approval(true), None, None),
            Err(ConnectError::InvalidResponse(_))
        ));
        let mut with_proof = approval(true);
        with_proof.authentication_proof = Some("proof".to_string());
        let jwe = seal(&authenticated, with_proof, None, None).expect("hybrid response seals");
        let opened = crate::connect::envelope::open_response(
            &jwe,
            &X25519PrivateJwk::from_bytes([0x22u8; 32]),
            &crate::connect::envelope::ExpectedResponse {
                client_did: &authenticated.client_did,
                nonce: &authenticated.nonce,
                state: &authenticated.state,
                provider_did: Some("did:jwk:provider"),
                handshake_key: None,
            },
            None,
            NOW,
        )
        .expect("hybrid response opens");
        assert_eq!(opened.authentication_proof.as_deref(), Some("proof"));
        let mut stray = approval(true);
        stray.authentication_proof = Some("proof".to_string());
        assert!(matches!(
            seal(&post_message, stray, None, None),
            Err(ConnectError::InvalidResponse(_))
        ));
    }

    #[test]
    fn authentication_only_response_seals_and_opens() {
        // Covers: ENBOX-CONNECT-013
        let signer = JwtSigner::from_seed([9u8; 32]);
        let handshake = X25519PrivateJwk::from_bytes([0x44u8; 32]).to_public();
        let secret = [0x55u8; 32];
        let recipient = X25519PrivateJwk::from_bytes([0x22u8; 32]);
        let mut authenticate = request(json!({"mode": "post_message"}));
        authenticate.nonce = "abcdefghijklmnopqrstuv".to_string();
        authenticate.state = "zyxwvutsrqponmlkjihgfea".to_string();
        authenticate.request_type = Some(ConnectRequestType::Authenticate);
        authenticate.authentication = Some(crate::connect::types::ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        let jwe = ConnectProvider::seal_authentication_response(
            &authenticate,
            "did:jwk:provider",
            "proof",
            &signer,
            None,
            None,
            NOW,
        )
        .expect("authentication response seals");
        let opened = crate::connect::envelope::open_authentication_response(
            &jwe,
            &recipient,
            &ExpectedResponse {
                client_did: &authenticate.client_did,
                nonce: &authenticate.nonce,
                state: &authenticate.state,
                provider_did: Some("did:jwk:provider"),
                handshake_key: None,
            },
            None,
            NOW,
        )
        .expect("authentication response opens");
        assert_eq!(opened.authentication_proof, "proof");
        assert_eq!(opened.iat, NOW);
        assert_eq!(opened.exp, NOW + CONNECT_RESPONSE_TTL_SECONDS);

        // Empty proof, non-authenticate requests, and provider mismatch reject.
        assert!(matches!(
            ConnectProvider::seal_authentication_response(
                &authenticate,
                "did:jwk:provider",
                "",
                &signer,
                None,
                None,
                NOW,
            ),
            Err(ConnectError::InvalidResponse(_))
        ));
        let mut plain = authenticate.clone();
        plain.request_type = Some(ConnectRequestType::Connect);
        assert!(matches!(
            ConnectProvider::seal_authentication_response(
                &plain,
                "did:jwk:provider",
                "proof",
                &signer,
                None,
                None,
                NOW,
            ),
            Err(ConnectError::InvalidRequest(_))
        ));
        let mut with_expected = authenticate.clone();
        with_expected.expected_provider_did = Some("did:jwk:provider".to_string());
        assert_eq!(
            ConnectProvider::seal_authentication_response(
                &with_expected,
                "did:jwk:other",
                "proof",
                &signer,
                None,
                None,
                NOW,
            ),
            Err(ConnectError::ProviderMismatch)
        );

        // Channel binding applies to the authentication variant too.
        let mut direct = authenticate.clone();
        direct.reply = ReplyDescriptor::DirectPost {
            callback_url: "https://relay.example/cb".to_string(),
        };
        assert_eq!(
            ConnectProvider::seal_authentication_response(
                &direct,
                "did:jwk:provider",
                "proof",
                &signer,
                None,
                None,
                NOW,
            ),
            Err(ConnectError::ChannelBinding)
        );
        assert!(ConnectProvider::seal_authentication_response(
            &direct,
            "did:jwk:provider",
            "proof",
            &signer,
            Some(&handshake),
            None,
            NOW,
        )
        .is_ok());
        let mut redirect = authenticate.clone();
        redirect.reply = ReplyDescriptor::Redirect {
            callback_url: "https://relay.example/cb".to_string(),
            redirect_uri: "https://identity.example/return".to_string(),
        };
        assert!(ConnectProvider::seal_authentication_response(
            &redirect,
            "did:jwk:provider",
            "proof",
            &signer,
            None,
            Some(&secret),
            NOW,
        )
        .is_ok());
    }
}

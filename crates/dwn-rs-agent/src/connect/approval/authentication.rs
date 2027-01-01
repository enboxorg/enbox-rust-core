//! Wallet-side owner authentication approval: identity-only execution and
//! the hybrid proof prepared before delegation side effects.

use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use crate::agent::{IdentityMetadata, PortableDid};
use crate::connect::approval::delegate::fresh_response_signer;
use crate::connect::approval::is_canonical_http_origin;
use crate::connect::jwt::JwtSigner;
use crate::connect::owner_authentication::{
    assert_connect_authentication_params, prepare_owner_authentication_proof,
    ConnectAuthenticationError, ConnectAuthenticationFailure, OwnerAuthenticationSigner,
    PreparedOwnerAuthenticationProof,
};
use crate::connect::types::{ConnectRequest, ConnectRequestType};

/// Wallet-side owner authentication failures with fixed public messages.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectWalletAuthenticationError {
    #[error(
        "Connect authentication: verified requester origin must be a canonical http(s) origin."
    )]
    InvalidVerifiedRequesterOrigin,
    #[error("Connect authentication: the request did not ask for an owner authentication proof.")]
    AuthenticationNotRequested,
    #[error("Connect authentication: the audience does not match the verified requester origin.")]
    AudienceOriginMismatch,
    #[error("Connect authentication: the selected DID is not a locally owned identity.")]
    IdentityNotLocallyOwned,
    #[error(
        "Connect authentication: identity-only approval requires an authentication-only request."
    )]
    AuthenticationOnlyRequestRequired,
    #[error("Connect authentication: a verified requester origin is required.")]
    VerifiedOriginRequired,
    #[error("Connect authentication: owner authentication parameters are required.")]
    OwnerAuthenticationRequired,
    #[error(transparent)]
    Proof(ConnectAuthenticationError),
}

impl ConnectWalletAuthenticationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidVerifiedRequesterOrigin => "invalid-verified-requester-origin",
            Self::AuthenticationNotRequested => "authentication-not-requested",
            Self::AudienceOriginMismatch => "audience-origin-mismatch",
            Self::IdentityNotLocallyOwned => "identity-not-locally-owned",
            Self::AuthenticationOnlyRequestRequired => "authentication-only-request-required",
            Self::VerifiedOriginRequired => "verified-origin-required",
            Self::OwnerAuthenticationRequired => "owner-authentication-required",
            Self::Proof(error) => error.code(),
        }
    }
}

impl From<ConnectAuthenticationError> for ConnectWalletAuthenticationError {
    fn from(error: ConnectAuthenticationError) -> Self {
        Self::Proof(error)
    }
}

impl From<ConnectAuthenticationFailure> for ConnectWalletAuthenticationError {
    fn from(failure: ConnectAuthenticationFailure) -> Self {
        Self::Proof(failure.into())
    }
}

/// Raw payload and local identity inputs needed to sign a hybrid proof.
pub struct OwnerAuthenticationApprovalParams {
    /// The original request opened by the transport, without metadata rewriting.
    pub request_payload: Value,
    /// Locally selected identity; `connected_did` must be absent.
    pub identity_metadata: IdentityMetadata,
    /// Owner authentication key signer; never exports keys.
    pub signer: Arc<dyn OwnerAuthenticationSigner>,
    pub method_id: Option<String>,
}

impl fmt::Debug for OwnerAuthenticationApprovalParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnerAuthenticationApprovalParams")
            .field("identity_metadata", &self.identity_metadata)
            .field("method_id", &self.method_id)
            .finish_non_exhaustive()
    }
}

/// Inputs shared by the wallet authentication proof preparation helpers.
pub struct PrepareConnectAuthenticationProofParams<'a> {
    pub owner: &'a PortableDid,
    pub identity_metadata: &'a IdentityMetadata,
    pub request_payload: &'a Value,
    pub signer: Arc<dyn OwnerAuthenticationSigner>,
    pub method_id: Option<&'a str>,
    pub verified_requester_origin: &'a str,
}

/// Identity-only approval output: the proof and an ephemeral response signer.
pub struct ConnectAuthenticationApprovalResult {
    pub authentication_proof: String,
    pub response_signer: JwtSigner,
}

impl fmt::Debug for ConnectAuthenticationApprovalResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectAuthenticationApprovalResult")
            .field("response_signer", &self.response_signer)
            .finish_non_exhaustive()
    }
}

/// Inputs for an identity-only Connect authentication approval.
pub struct ExecuteConnectAuthenticationParams {
    pub owner: PortableDid,
    pub identity_metadata: IdentityMetadata,
    pub request_payload: Value,
    pub signer: Arc<dyn OwnerAuthenticationSigner>,
    pub method_id: Option<String>,
    pub verified_requester_origin: String,
    pub now_unix_seconds: i64,
}

/// Validate and snapshot authentication before any combined delegation
/// mutation.
pub fn prepare_connect_authentication_proof(
    params: PrepareConnectAuthenticationProofParams<'_>,
) -> Result<PreparedOwnerAuthenticationProof, ConnectWalletAuthenticationError> {
    let PrepareConnectAuthenticationProofParams {
        owner,
        identity_metadata,
        request_payload,
        signer,
        method_id,
        verified_requester_origin,
    } = params;
    if request_payload
        .get("expectedProviderDid")
        .is_some_and(|expected| expected.as_str() != Some(owner.uri.as_str()))
    {
        return Err(ConnectAuthenticationFailure::ContextMismatch.into());
    }
    let authentication = request_payload
        .get("authentication")
        .ok_or(ConnectWalletAuthenticationError::AuthenticationNotRequested)?;
    assert_connect_authentication_params(authentication)?;
    if !is_canonical_http_origin(verified_requester_origin) {
        return Err(ConnectWalletAuthenticationError::InvalidVerifiedRequesterOrigin);
    }
    let audience = authentication
        .get("audience")
        .and_then(Value::as_str)
        .ok_or(ConnectAuthenticationFailure::InvalidRequest)?;
    let parsed_audience =
        url::Url::parse(audience).map_err(|_| ConnectAuthenticationFailure::InvalidRequest)?;
    if parsed_audience.origin().ascii_serialization() != verified_requester_origin {
        return Err(ConnectWalletAuthenticationError::AudienceOriginMismatch);
    }
    if identity_metadata.uri != owner.uri || identity_metadata.connected_did.is_some() {
        return Err(ConnectWalletAuthenticationError::IdentityNotLocallyOwned);
    }
    let prepared = prepare_owner_authentication_proof(
        crate::connect::owner_authentication::PrepareOwnerAuthenticationProofParams {
            request_payload,
            subject: &owner.uri,
            document: &owner.document,
            method_id,
            signer,
        },
    )?;
    Ok(prepared)
}

/// Sign a requested authentication proof using the selected locally owned
/// identity's authentication key. No private keys are exported or delegated.
pub async fn create_connect_authentication_proof(
    params: PrepareConnectAuthenticationProofParams<'_>,
    now_unix_seconds: i64,
) -> Result<String, ConnectWalletAuthenticationError> {
    prepare_connect_authentication_proof(params)?
        .sign(now_unix_seconds)
        .await
        .map_err(Into::into)
}

/// Approve an identity-only Connect request without creating a delegate,
/// installing modules, writing DWN grants, or opening an AgentSession.
pub async fn execute_connect_authentication(
    params: ExecuteConnectAuthenticationParams,
) -> Result<ConnectAuthenticationApprovalResult, ConnectWalletAuthenticationError> {
    let ExecuteConnectAuthenticationParams {
        owner,
        identity_metadata,
        request_payload,
        signer,
        method_id,
        verified_requester_origin,
        now_unix_seconds,
    } = params;
    let object = request_payload
        .as_object()
        .ok_or(ConnectWalletAuthenticationError::AuthenticationOnlyRequestRequired)?;
    let permission_requests_empty = object
        .get("permissionRequests")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if object.get("requestType").and_then(Value::as_str) != Some("authenticate")
        || !permission_requests_empty
        || object.contains_key("delegateDid")
        || object.contains_key("requestedSessionTtlSeconds")
    {
        return Err(ConnectWalletAuthenticationError::AuthenticationOnlyRequestRequired);
    }
    let prepared = prepare_connect_authentication_proof(PrepareConnectAuthenticationProofParams {
        owner: &owner,
        identity_metadata: &identity_metadata,
        request_payload: &request_payload,
        signer,
        method_id: method_id.as_deref(),
        verified_requester_origin: &verified_requester_origin,
    })?;
    let authentication_proof = prepared.sign(now_unix_seconds).await?;
    // This key signs only the transport envelope; it never becomes a data
    // delegate, is not imported into the agent, and is never returned as
    // credentials.
    let response_signer = fresh_response_signer();
    Ok(ConnectAuthenticationApprovalResult {
        authentication_proof,
        response_signer,
    })
}

/// Validate and snapshot optional owner authentication before delegation
/// begins. Returns `None` when the request did not ask for authentication.
pub fn prepare_connect_approval_authentication(
    owner: &PortableDid,
    request: &ConnectRequest,
    verified_requester_origin: Option<&str>,
    owner_authentication: Option<OwnerAuthenticationApprovalParams>,
) -> Result<Option<PreparedOwnerAuthenticationProof>, ConnectWalletAuthenticationError> {
    if request.request_type == Some(ConnectRequestType::Authenticate) {
        return Err(ConnectWalletAuthenticationError::AuthenticationOnlyRequestRequired);
    }
    if let Some(origin) = verified_requester_origin {
        if !is_canonical_http_origin(origin) {
            return Err(ConnectWalletAuthenticationError::InvalidVerifiedRequesterOrigin);
        }
    }
    if request.authentication.is_none() {
        return Ok(None);
    }
    let origin = verified_requester_origin
        .ok_or(ConnectWalletAuthenticationError::VerifiedOriginRequired)?;
    let options = owner_authentication
        .ok_or(ConnectWalletAuthenticationError::OwnerAuthenticationRequired)?;
    let prepared = prepare_connect_authentication_proof(PrepareConnectAuthenticationProofParams {
        owner,
        identity_metadata: &options.identity_metadata,
        request_payload: &options.request_payload,
        signer: options.signer,
        method_id: options.method_id.as_deref(),
        verified_requester_origin: origin,
    })?;
    Ok(Some(prepared))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;

    use dwn_rs_core::auth::resolver::{DidResolver, Resolution, ResolverError, ResolverFuture};
    use serde_json::json;
    use ssi_dids_core::Document;
    use ssi_jwk::JWK;

    use crate::connect::owner_authentication::{
        verify_owner_authentication_proof, ConnectAuthenticationFailure,
        ConnectAuthenticationReplayBinding, ConnectAuthenticationReplayStore,
        ExpectedAuthentication, SigningAlgorithm,
    };
    use crate::connect::provider::ConnectProvider;

    const OWNER_URI: &str = "did:example:owner";
    const AUDIENCE: &str = "https://identity.example";
    const ORIGIN: &str = "https://identity.example";
    const NOW: i64 = 1_800_000_000;

    struct TestSigner {
        key_id: String,
        jwk: JWK,
    }

    impl OwnerAuthenticationSigner for TestSigner {
        fn algorithm(&self) -> SigningAlgorithm {
            SigningAlgorithm::EdDsa
        }

        fn key_id(&self) -> &str {
            &self.key_id
        }

        fn sign<'a>(
            &'a self,
            signing_input: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ConnectAuthenticationError>> + Send + 'a>>
        {
            Box::pin(async move {
                ssi_jws::sign_bytes(ssi_jwk::Algorithm::EdDSA, signing_input, &self.jwk)
                    .map_err(|_| ConnectAuthenticationFailure::InvalidSignature.into())
            })
        }
    }

    struct StaticResolver(Document);

    impl DidResolver for StaticResolver {
        fn resolve<'a>(
            &'a self,
            _did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            let document = self.0.clone();
            Box::pin(async move { Ok(Resolution::new(document)) })
        }
    }

    struct AcceptingStore;

    impl ConnectAuthenticationReplayStore for AcceptingStore {
        fn consume<'a>(
            &'a self,
            _binding: ConnectAuthenticationReplayBinding,
        ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
            Box::pin(async { true })
        }
    }

    fn owner() -> (PortableDid, Arc<TestSigner>, IdentityMetadata) {
        let jwk = JWK::generate_ed25519().unwrap();
        let method_id = format!("{OWNER_URI}#login");
        let document: Document = serde_json::from_value(json!({
            "id": OWNER_URI,
            "verificationMethod": [{
                "id": method_id,
                "type": "JsonWebKey2020",
                "controller": OWNER_URI,
                "publicKeyJwk": serde_json::to_value(jwk.to_public()).unwrap(),
            }],
            "authentication": [method_id]
        }))
        .unwrap();
        let signer = Arc::new(TestSigner {
            key_id: method_id,
            jwk,
        });
        let metadata = IdentityMetadata {
            name: "Owner".to_string(),
            tenant: "tenant".to_string(),
            uri: OWNER_URI.to_string(),
            connected_did: None,
        };
        let owner = PortableDid {
            uri: OWNER_URI.to_string(),
            document,
            metadata: Default::default(),
            private_keys: None,
        };
        (owner, signer, metadata)
    }

    fn authenticate_request() -> Value {
        json!({
            "clientDid": "did:jwk:eyJr",
            "appName": "Test identity provider",
            "permissionRequests": [],
            "requestType": "authenticate",
            "authentication": {
                "version": 1,
                "audience": AUDIENCE,
                "challenge": "ABCDEFGHIJKLMNOPQRSTUV"
            },
            "nonce": "abcdefghijklmnopqrstuv",
            "state": "zyxwvutsrqponmlkjihgfea",
            "supportedDidMethods": ["did:example"],
            "responseKey": crate::connect::types::X25519PrivateJwk::from_bytes([0x22u8; 32]).to_public().to_value(),
            "reply": {"mode": "post_message"}
        })
    }

    fn hybrid_request() -> Value {
        let mut request = authenticate_request();
        request["requestType"] = json!("connect");
        request
    }

    #[tokio::test]
    async fn auth_only_execution_mints_proof_and_ephemeral_signer_with_no_delegate() {
        // Covers: ENBOX-CONNECT-013
        let (owner, signer, metadata) = owner();
        let payload = authenticate_request();
        let result = execute_connect_authentication(ExecuteConnectAuthenticationParams {
            owner: owner.clone(),
            identity_metadata: metadata.clone(),
            request_payload: payload.clone(),
            signer,
            method_id: None,
            verified_requester_origin: ORIGIN.to_string(),
            now_unix_seconds: NOW,
        })
        .await
        .unwrap();
        assert_ne!(result.response_signer.did(), OWNER_URI);
        assert!(result.response_signer.did().starts_with("did:jwk:"));
        assert_ne!(result.response_signer.did(), "did:jwk:eyJr");

        let resolver = StaticResolver(owner.document.clone());
        let clock = || NOW;
        let verified = verify_owner_authentication_proof(
            &result.authentication_proof,
            &payload,
            ExpectedAuthentication {
                audience: AUDIENCE,
                challenge: "ABCDEFGHIJKLMNOPQRSTUV",
            },
            OWNER_URI,
            &resolver,
            &clock,
            &AcceptingStore,
        )
        .await
        .unwrap();
        assert_eq!(verified.subject, OWNER_URI);
        assert_eq!(verified.issued_at, NOW);

        // The ephemeral signer seals the exact 8-key authentication response.
        let request: ConnectRequest = serde_json::from_value(payload).unwrap();
        let jwe = ConnectProvider::seal_authentication_response(
            &request,
            OWNER_URI,
            &result.authentication_proof,
            &result.response_signer,
            None,
            None,
            NOW,
        )
        .unwrap();
        let opened = crate::connect::envelope::open_authentication_response(
            &jwe,
            &crate::connect::types::X25519PrivateJwk::from_bytes([0x22u8; 32]),
            &crate::connect::envelope::ExpectedResponse {
                client_did: &request.client_did,
                nonce: &request.nonce,
                state: &request.state,
                provider_did: Some(OWNER_URI),
                handshake_key: None,
            },
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(opened.response_type, "authentication");
        assert_eq!(opened.provider_did, OWNER_URI);
        assert_eq!(opened.authentication_proof, result.authentication_proof);
        assert_eq!(opened.aud, request.client_did);
        assert_eq!(opened.nonce, request.nonce);
        assert_eq!(opened.state, request.state);
        assert_eq!(opened.iat, NOW);
        assert_eq!(
            opened.exp,
            NOW + crate::connect::provider::CONNECT_RESPONSE_TTL_SECONDS
        );
    }

    #[tokio::test]
    async fn auth_only_execution_rejects_request_shape_origin_and_ownership() {
        // Covers: ENBOX-CONNECT-013
        let (owner, signer, metadata) = owner();
        let payload = authenticate_request();

        // Delegated identity is refused even with local keys.
        let delegated = IdentityMetadata {
            connected_did: Some("did:example:delegator".to_string()),
            ..metadata.clone()
        };
        let error = execute_connect_authentication(ExecuteConnectAuthenticationParams {
            owner: owner.clone(),
            identity_metadata: delegated,
            request_payload: payload.clone(),
            signer: signer.clone(),
            method_id: None,
            verified_requester_origin: ORIGIN.to_string(),
            now_unix_seconds: NOW,
        })
        .await
        .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::IdentityNotLocallyOwned
        );

        // Identity metadata uri must match the selected owner DID.
        let wrong_uri = IdentityMetadata {
            uri: "did:example:someone-else".to_string(),
            ..metadata.clone()
        };
        let error = prepare_connect_authentication_proof(PrepareConnectAuthenticationProofParams {
            owner: &owner,
            identity_metadata: &wrong_uri,
            request_payload: &payload,
            signer: signer.clone(),
            method_id: None,
            verified_requester_origin: ORIGIN,
        })
        .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::IdentityNotLocallyOwned
        );

        // Non-canonical origin and audience-origin mismatch.
        let error = prepare_connect_authentication_proof(PrepareConnectAuthenticationProofParams {
            owner: &owner,
            identity_metadata: &metadata,
            request_payload: &payload,
            signer: signer.clone(),
            method_id: None,
            verified_requester_origin: "https://identity.example/",
        })
        .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::InvalidVerifiedRequesterOrigin
        );
        let error = prepare_connect_authentication_proof(PrepareConnectAuthenticationProofParams {
            owner: &owner,
            identity_metadata: &metadata,
            request_payload: &payload,
            signer: signer.clone(),
            method_id: None,
            verified_requester_origin: "https://other.example",
        })
        .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::AudienceOriginMismatch
        );

        // Requests without authentication params are refused.
        let mut no_auth = payload.clone();
        no_auth.as_object_mut().unwrap().remove("authentication");
        let error = prepare_connect_authentication_proof(PrepareConnectAuthenticationProofParams {
            owner: &owner,
            identity_metadata: &metadata,
            request_payload: &no_auth,
            signer: signer.clone(),
            method_id: None,
            verified_requester_origin: ORIGIN,
        })
        .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::AuthenticationNotRequested
        );

        // Identity-only execution requires an authenticate-only shape.
        type Mutation = Box<dyn Fn(&mut Value)>;
        for mutate in [
            Box::new(|request: &mut Value| request["requestType"] = json!("connect")) as Mutation,
            Box::new(|request: &mut Value| request["permissionRequests"] = json!([{}])),
            Box::new(|request: &mut Value| request["delegateDid"] = json!("did:example:d")),
            Box::new(|request: &mut Value| request["requestedSessionTtlSeconds"] = json!(60)),
        ] {
            let mut changed = payload.clone();
            mutate(&mut changed);
            let error = execute_connect_authentication(ExecuteConnectAuthenticationParams {
                owner: owner.clone(),
                identity_metadata: metadata.clone(),
                request_payload: changed,
                signer: signer.clone(),
                method_id: None,
                verified_requester_origin: ORIGIN.to_string(),
                now_unix_seconds: NOW,
            })
            .await
            .unwrap_err();
            assert_eq!(
                error,
                ConnectWalletAuthenticationError::AuthenticationOnlyRequestRequired
            );
        }
    }

    #[tokio::test]
    async fn hybrid_preparation_requires_origin_and_authentication_params() {
        // Covers: ENBOX-CONNECT-013
        let (owner, signer, metadata) = owner();
        let payload = hybrid_request();
        let request: ConnectRequest = serde_json::from_value(payload.clone()).unwrap();
        let options = || OwnerAuthenticationApprovalParams {
            request_payload: payload.clone(),
            identity_metadata: metadata.clone(),
            signer: signer.clone(),
            method_id: None,
        };

        let prepared = prepare_connect_approval_authentication(
            &owner,
            &request,
            Some(ORIGIN),
            Some(options()),
        )
        .unwrap()
        .expect("hybrid request prepares a proof");
        let proof = prepared.sign(NOW).await.unwrap();
        let resolver = StaticResolver(owner.document.clone());
        let clock = || NOW;
        let verified = verify_owner_authentication_proof(
            &proof,
            &payload,
            ExpectedAuthentication {
                audience: AUDIENCE,
                challenge: "ABCDEFGHIJKLMNOPQRSTUV",
            },
            OWNER_URI,
            &resolver,
            &clock,
            &AcceptingStore,
        )
        .await
        .unwrap();
        assert_eq!(verified.subject, OWNER_URI);

        // A verified origin is required whenever authentication is present.
        let error =
            prepare_connect_approval_authentication(&owner, &request, None, Some(options()))
                .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::VerifiedOriginRequired
        );
        let error = prepare_connect_approval_authentication(&owner, &request, Some(ORIGIN), None)
            .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::OwnerAuthenticationRequired
        );
        // Requests without authentication prepare nothing.
        let mut no_auth_request = request.clone();
        no_auth_request.authentication = None;
        assert!(prepare_connect_approval_authentication(
            &owner,
            &no_auth_request,
            Some(ORIGIN),
            Some(options())
        )
        .unwrap()
        .is_none());
        // Authentication-only requests are refused by the delegation path.
        let auth_only: ConnectRequest = serde_json::from_value(authenticate_request()).unwrap();
        let error = prepare_connect_approval_authentication(
            &owner,
            &auth_only,
            Some(ORIGIN),
            Some(options()),
        )
        .unwrap_err();
        assert_eq!(
            error,
            ConnectWalletAuthenticationError::AuthenticationOnlyRequestRequired
        );
    }
}

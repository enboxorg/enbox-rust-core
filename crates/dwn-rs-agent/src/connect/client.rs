//! App-side connect orchestration.
//!
//! `ConnectClient` drives one handshake end-to-end over any
//! [`ConnectTransport`]: it mints the ephemeral client DID and a fresh X25519
//! response key, builds and seals the request with the transport's channel
//! profile, delivers it, awaits the wallet's ciphertext, verifies the
//! pre-approval SAS handshake, opens the response with the value checks, and
//! maps it to a [`ConnectResult`].

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use dwn_rs_core::auth::resolver::DidResolver;
use serde_json::Value;

use super::envelope::{
    now_unix_seconds, open_authentication_response, open_response, seal_request,
    ConnectRequestEncryption, ExpectedResponse,
};
use super::error::ConnectError;
use super::jwe::b64u_encode;
use super::jwt::JwtSigner;
use super::owner_authentication::{
    uncached_authentication_resolver, verify_owner_authentication_proof,
    ConnectAuthenticationError, ConnectAuthenticationFailure, ConnectAuthenticationReplayBinding,
    ConnectAuthenticationReplayStore, ExpectedAuthentication, VerifiedConnectAuthentication,
};
use super::sas::{
    derive_verification_symbols, DeriveSasParams, VerificationSymbol,
    CONNECT_VERIFICATION_SYMBOL_COUNT,
};
use super::transport::{
    ConnectRequestProfile, ConnectTransport, ConnectTransportError, HandshakeCallback,
    RequestProfileEncryption, WalletUriHandoff,
};
use super::types::{
    validate_connect_request, ConnectAuthenticationParams, ConnectClientMetadata,
    ConnectPermissionRequest, ConnectRequest, ConnectRequestType, SealedDelegateDid,
    SessionRevocation, X25519PrivateJwk, X25519PublicJwk, CONNECT_DENIED_TOKEN,
};
use crate::agent::PortableDid;

/// DID methods a connect client accepts for the connected identity by default.
const DEFAULT_SUPPORTED_DID_METHODS: [&str; 2] = ["did:dht", "did:jwk"];

/// Returns a fresh random token: 16 random bytes, base64url-encoded. Used for
/// the protocol-level correlators the client owns (`nonce`, `state`).
pub fn random_token() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random source available");
    b64u_encode(&bytes)
}

pub type OnWalletUriReady =
    Arc<dyn Fn(&WalletUriHandoff) -> Result<(), ConnectClientError> + Send + Sync>;
pub type OnVerificationReady = Arc<
    dyn Fn(
            &[VerificationSymbol; CONNECT_VERIFICATION_SYMBOL_COUNT],
        ) -> Result<(), ConnectClientError>
        + Send
        + Sync,
>;
pub type OnAuthenticationRequest =
    Arc<dyn Fn(&ConnectRequest) -> Result<(), ConnectClientError> + Send + Sync>;

/// Parameters for a single [`ConnectClient::connect`] handshake.
#[derive(Clone, Debug, Default)]
pub struct ConnectClientParams {
    /// User-friendly name of the app, displayed in the wallet consent UI.
    pub app_name: String,
    pub app_icon: Option<String>,
    pub application_id: Option<String>,
    pub client_metadata: Option<ConnectClientMetadata>,
    /// Owner authentication params; rejected when a delegation response carries a proof.
    pub authentication: Option<ConnectAuthenticationParams>,
    /// DWN modules and permission scopes being requested.
    pub permission_requests: Vec<ConnectPermissionRequest>,
    /// Advisory preferred session TTL in seconds.
    pub requested_session_ttl_seconds: Option<u64>,
    /// Existing local delegate DID to request grants for.
    pub delegate_portable_did: Option<PortableDid>,
    /// User-facing request purpose.
    pub request_type: Option<ConnectRequestType>,
    /// Wallet profile DID that a refresh must renew.
    pub expected_provider_did: Option<String>,
    /// Supported DID methods for the connected identity.
    pub supported_did_methods: Option<Vec<String>>,
}

/// Parameters for a single [`ConnectClient::authenticate`] handshake.
#[derive(Clone, Debug)]
pub struct ConnectClientAuthenticateParams {
    pub app_name: String,
    pub app_icon: Option<String>,
    pub application_id: Option<String>,
    pub client_metadata: Option<ConnectClientMetadata>,
    pub authentication: ConnectAuthenticationParams,
    pub expected_provider_did: Option<String>,
    pub supported_did_methods: Option<Vec<String>>,
}

/// The delegated credentials a successful connect yields.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectResult {
    /// The delegate's portable DID: the local one when pre-supplied, otherwise
    /// the wallet-minted one carried in the opened response.
    pub delegate_portable_did: SealedDelegateDid,
    pub delegate_grants: Vec<Value>,
    pub connected_did: String,
    pub session_revocations: Vec<SessionRevocation>,
}

/// The verified owner authentication a successful authenticate yields.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectAuthenticationResult {
    pub connected_did: String,
    pub authentication: VerifiedConnectAuthentication,
}

/// Typed failures for the app-side connect client. Every variant carries a
/// stable [`Self::code`]; protocol and transport failures keep their inner
/// codes.
#[derive(Debug, thiserror::Error)]
pub enum ConnectClientError {
    #[error(transparent)]
    Transport(ConnectTransportError),
    #[error(transparent)]
    Protocol(ConnectError),
    #[error("connect: {0}")]
    InvalidRequest(&'static str),
    #[error("connect: transport requires an `on_verification_ready` callback")]
    MissingVerificationReady,
    #[error("connect: transport produced a wallet URI but no `on_wallet_uri_ready` callback was provided")]
    MissingWalletUriReady,
    #[error("connect: conflicting wallet handshake key received")]
    ConflictingHandshakeKey,
    #[error("connect: relay response arrived without a verified wallet handshake")]
    UnverifiedHandshake,
    #[error("connect: wallet returned delegate DID '{actual}', but '{expected}' was requested. Revoke the just-approved session in the wallet and try again.")]
    DelegateMismatch { actual: String, expected: String },
    #[error("connect: wallet response omitted `delegatePortableDid`")]
    MissingDelegatePortableDid,
    #[error("connect: response carries an `authenticationProof` without an authenticated request")]
    UnexpectedAuthenticationProof,
    #[error(transparent)]
    Authentication(ConnectAuthenticationError),
    #[error("connect: callback failed: {0}")]
    Callback(String),
}

impl ConnectClientError {
    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Transport(error) => error.code(),
            Self::Protocol(error) => error.code(),
            Self::InvalidRequest(_) => "invalid_request",
            Self::MissingVerificationReady => "missing_verification_callback",
            Self::MissingWalletUriReady => "missing_wallet_uri_callback",
            Self::ConflictingHandshakeKey => "conflicting_handshake_key",
            Self::UnverifiedHandshake => "unverified_handshake",
            Self::DelegateMismatch { .. } => "delegate_did_mismatch",
            Self::MissingDelegatePortableDid => "missing_delegate_portable_did",
            Self::UnexpectedAuthenticationProof => "unexpected_authentication_proof",
            Self::Authentication(error) => error.code(),
            Self::Callback(_) => "callback_failed",
        }
    }
}

impl From<ConnectAuthenticationError> for ConnectClientError {
    fn from(error: ConnectAuthenticationError) -> Self {
        Self::Authentication(error)
    }
}

impl From<ConnectAuthenticationFailure> for ConnectClientError {
    fn from(failure: ConnectAuthenticationFailure) -> Self {
        Self::Authentication(failure.into())
    }
}

impl From<ConnectTransportError> for ConnectClientError {
    fn from(error: ConnectTransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<ConnectError> for ConnectClientError {
    fn from(error: ConnectError) -> Self {
        Self::Protocol(error)
    }
}

#[derive(Default)]
struct HandshakeState {
    pinned_wallet_epk: Option<X25519PublicJwk>,
    verified_wallet_epk: Option<X25519PublicJwk>,
}

/// Drives the app side of the connect handshake over a channel transport.
pub struct ConnectClient<T: ConnectTransport> {
    transport: T,
    on_wallet_uri_ready: Option<OnWalletUriReady>,
    on_verification_ready: Option<OnVerificationReady>,
    authentication_resolver: Option<Arc<dyn DidResolver>>,
}

impl<T: ConnectTransport> ConnectClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            on_wallet_uri_ready: None,
            on_verification_ready: None,
            authentication_resolver: None,
        }
    }

    /// Overrides the DID resolver used to verify an owner authentication proof.
    /// Defaults to the uncached `did:dht`/`did:jwk` resolver.
    pub fn with_authentication_resolver(mut self, resolver: Arc<dyn DidResolver>) -> Self {
        self.authentication_resolver = Some(resolver);
        self
    }

    /// Called when the transport hands back a wallet URI (QR/deep-link
    /// channels).
    pub fn with_on_wallet_uri_ready(
        mut self,
        callback: impl Fn(&WalletUriHandoff) -> Result<(), ConnectClientError> + Send + Sync + 'static,
    ) -> Self {
        self.on_wallet_uri_ready = Some(Arc::new(callback));
        self
    }

    /// Called on relay channels once the wallet publishes its ephemeral
    /// handshake key and the 3 pre-approval SAS verification symbols are
    /// derived.
    pub fn with_on_verification_ready(
        mut self,
        callback: impl Fn(
                &[VerificationSymbol; CONNECT_VERIFICATION_SYMBOL_COUNT],
            ) -> Result<(), ConnectClientError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.on_verification_ready = Some(Arc::new(callback));
        self
    }
}

impl<T: ConnectTransport + Clone + Send + 'static> ConnectClient<T> {
    /// Executes one connect handshake and returns the delegated credentials,
    /// or `None` when the user denied the request in the wallet. A transport
    /// that requires the pre-approval SAS handshake must have an
    /// `on_verification_ready` callback, and a response arriving without that
    /// verified handshake is refused. After a successful open the completion
    /// marker is fired on a detached task so `connect()` returns promptly; its
    /// failures are swallowed.
    pub async fn connect(
        &mut self,
        params: ConnectClientParams,
    ) -> Result<Option<ConnectResult>, ConnectClientError> {
        if params.request_type == Some(ConnectRequestType::Authenticate) {
            return Err(ConnectClientError::InvalidRequest(
                "use authenticate() for an authentication-only request",
            ));
        }
        if params.request_type == Some(ConnectRequestType::Refresh)
            && params.delegate_portable_did.is_none()
        {
            return Err(ConnectClientError::InvalidRequest(
                "refresh requests require an existing `delegatePortableDid`",
            ));
        }
        if self.transport.requires_handshake() && self.on_verification_ready.is_none() {
            return Err(ConnectClientError::MissingVerificationReady);
        }
        let Some(result) = self.exchange(params).await? else {
            return Ok(None);
        };
        spawn_completion_signal(self.transport.clone());
        Ok(Some(result))
    }

    /// Executes one authentication-only handshake and returns the verified
    /// owner authentication, or `None` when the user denied the request. After
    /// a successful open the completion marker is fired on a detached task so
    /// `authenticate()` returns promptly; its failures are swallowed.
    pub async fn authenticate(
        &mut self,
        params: ConnectClientAuthenticateParams,
    ) -> Result<Option<ConnectAuthenticationResult>, ConnectClientError> {
        if self.transport.requires_handshake() && self.on_verification_ready.is_none() {
            return Err(ConnectClientError::MissingVerificationReady);
        }
        let expected_provider_did = params.expected_provider_did.clone();
        let input = ConnectRequestInput {
            app_name: params.app_name,
            app_icon: params.app_icon,
            application_id: params.application_id,
            client_metadata: params.client_metadata,
            authentication: Some(params.authentication),
            permission_requests: Vec::new(),
            requested_session_ttl_seconds: None,
            delegate_did: None,
            request_type: Some(ConnectRequestType::Authenticate),
            expected_provider_did: params.expected_provider_did,
            supported_did_methods: params.supported_did_methods,
        };
        let assembled = create_and_seal_connect_request(
            input,
            |state| {
                self.transport
                    .request_profile(state)
                    .map_err(ConnectClientError::from)
            },
            None,
        )
        .await?;
        let Some((response_ciphertext, verified_wallet_epk)) =
            self.deliver_and_await(&assembled).await?
        else {
            return Ok(None);
        };
        let response = open_authentication_response(
            &response_ciphertext,
            &assembled.response_private_key,
            &ExpectedResponse {
                client_did: &assembled.client_did,
                nonce: &assembled.nonce,
                state: &assembled.state,
                provider_did: expected_provider_did.as_deref(),
                handshake_key: verified_wallet_epk.as_ref(),
            },
            None,
            now_unix_seconds(),
        )?;
        let authentication = verify_response_authentication(
            &assembled.request,
            Some(&response.authentication_proof),
            &response.provider_did,
            self.authentication_resolver.as_deref(),
        )
        .await?
        .ok_or(ConnectClientError::Authentication(
            ConnectAuthenticationFailure::InvalidProof.into(),
        ))?;
        spawn_completion_signal(self.transport.clone());
        Ok(Some(ConnectAuthenticationResult {
            connected_did: response.provider_did,
            authentication,
        }))
    }

    async fn exchange(
        &mut self,
        params: ConnectClientParams,
    ) -> Result<Option<ConnectResult>, ConnectClientError> {
        let local_delegate = params.delegate_portable_did.clone();
        let expected_provider_did = params.expected_provider_did.clone();
        let assembled = create_and_seal_connect_request(
            ConnectRequestInput {
                app_name: params.app_name,
                app_icon: params.app_icon,
                application_id: params.application_id,
                client_metadata: params.client_metadata,
                authentication: params.authentication,
                permission_requests: params.permission_requests,
                requested_session_ttl_seconds: params.requested_session_ttl_seconds,
                delegate_did: local_delegate.as_ref().map(|portable| portable.uri.clone()),
                request_type: params.request_type,
                expected_provider_did: params.expected_provider_did,
                supported_did_methods: params.supported_did_methods,
            },
            |state| {
                self.transport
                    .request_profile(state)
                    .map_err(ConnectClientError::from)
            },
            None,
        )
        .await?;
        let Some((response_ciphertext, verified_wallet_epk)) =
            self.deliver_and_await(&assembled).await?
        else {
            return Ok(None);
        };
        let response = open_response(
            &response_ciphertext,
            &assembled.response_private_key,
            &ExpectedResponse {
                client_did: &assembled.client_did,
                nonce: &assembled.nonce,
                state: &assembled.state,
                provider_did: expected_provider_did.as_deref(),
                handshake_key: verified_wallet_epk.as_ref(),
            },
            None,
            now_unix_seconds(),
        )?;
        if response.authentication_proof.is_some() {
            return Err(ConnectClientError::UnexpectedAuthenticationProof);
        }

        let delegate_portable_did = match &local_delegate {
            Some(local) => {
                if response.delegate_did != local.uri {
                    return Err(ConnectClientError::DelegateMismatch {
                        actual: response.delegate_did.clone(),
                        expected: local.uri.clone(),
                    });
                }
                portable_to_sealed(local)?
            }
            None => response
                .delegate_portable_did
                .ok_or(ConnectClientError::MissingDelegatePortableDid)?,
        };

        Ok(Some(ConnectResult {
            delegate_portable_did,
            delegate_grants: response.delegate_grants,
            connected_did: response.provider_did,
            session_revocations: response.session_revocations,
        }))
    }

    async fn deliver_and_await(
        &mut self,
        assembled: &AssembledConnectRequest,
    ) -> Result<Option<(String, Option<X25519PublicJwk>)>, ConnectClientError> {
        if let Some(handoff) = self
            .transport
            .deliver_request(&assembled.request_jwe)
            .await?
        {
            let Some(on_wallet_uri_ready) = &self.on_wallet_uri_ready else {
                return Err(ConnectClientError::MissingWalletUriReady);
            };
            on_wallet_uri_ready(&handoff)?;
        }

        let requires_handshake = self.transport.requires_handshake();
        let (response_ciphertext, verified_wallet_epk) = if requires_handshake {
            let handshake_state = Arc::new(Mutex::new(HandshakeState::default()));
            let failure = Arc::new(Mutex::new(None::<ConnectClientError>));
            let on_verification_ready = self.on_verification_ready.clone();
            let on_handshake = |wallet_epk: &X25519PublicJwk| -> Result<(), ConnectTransportError> {
                let mut state_guard = handshake_state.lock().expect("handshake state lock");
                if let Some(pinned) = &state_guard.pinned_wallet_epk {
                    if pinned != wallet_epk {
                        *failure.lock().expect("failure lock") =
                            Some(ConnectClientError::ConflictingHandshakeKey);
                        return Err(ConnectTransportError::HandshakeRejected(
                            "conflicting wallet handshake key received",
                        ));
                    }
                    return Ok(());
                }
                state_guard.pinned_wallet_epk = Some(wallet_epk.clone());
                let symbols = match derive_verification_symbols(&DeriveSasParams {
                    private_key: &assembled.response_private_key,
                    request_jwe: &assembled.request_jwe,
                    state: &assembled.state,
                    nonce: &assembled.nonce,
                    response_key: &assembled.response_public_key,
                    wallet_epk,
                }) {
                    Ok(symbols) => symbols,
                    Err(error) => {
                        *failure.lock().expect("failure lock") =
                            Some(ConnectClientError::Protocol(error));
                        return Err(ConnectTransportError::HandshakeRejected(
                            "SAS derivation failed",
                        ));
                    }
                };
                if let Some(on_verification_ready) = &on_verification_ready {
                    if let Err(error) = on_verification_ready(&symbols) {
                        *failure.lock().expect("failure lock") = Some(error);
                        return Err(ConnectTransportError::HandshakeRejected(
                            "verification callback failed",
                        ));
                    }
                }
                state_guard.verified_wallet_epk = Some(wallet_epk.clone());
                Ok(())
            };
            let response = match self
                .transport
                .await_response(Some(&on_handshake as HandshakeCallback<'_>))
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    if let Some(client_error) = failure.lock().expect("failure lock").take() {
                        return Err(client_error);
                    }
                    return Err(ConnectClientError::Transport(error));
                }
            };
            let verified = handshake_state
                .lock()
                .expect("handshake state lock")
                .verified_wallet_epk
                .clone();
            (response, verified)
        } else {
            let response = self.transport.await_response(None).await?;
            (response, None)
        };

        if response_ciphertext == CONNECT_DENIED_TOKEN {
            return Ok(None);
        }
        if requires_handshake && verified_wallet_epk.is_none() {
            return Err(ConnectClientError::UnverifiedHandshake);
        }
        Ok(Some((response_ciphertext, verified_wallet_epk)))
    }
}

/// Fields shared by the delegation and authentication request assembly paths.
pub(crate) struct ConnectRequestInput {
    pub app_name: String,
    pub app_icon: Option<String>,
    pub application_id: Option<String>,
    pub client_metadata: Option<ConnectClientMetadata>,
    pub authentication: Option<ConnectAuthenticationParams>,
    pub permission_requests: Vec<ConnectPermissionRequest>,
    pub requested_session_ttl_seconds: Option<u64>,
    pub delegate_did: Option<String>,
    pub request_type: Option<ConnectRequestType>,
    pub expected_provider_did: Option<String>,
    pub supported_did_methods: Option<Vec<String>>,
}

/// The ephemeral handshake state and sealed request produced by
/// [`create_and_seal_connect_request`].
pub(crate) struct AssembledConnectRequest {
    pub client_did: String,
    pub response_private_key: X25519PrivateJwk,
    pub response_public_key: X25519PublicJwk,
    pub nonce: String,
    pub state: String,
    pub request: ConnectRequest,
    pub request_jwe: String,
}

/// Mints the ephemeral client DID, X25519 response key, and correlators,
/// validates the request, runs the authentication registration hook when the
/// request authenticates the owner, and seals the JWE.
pub(crate) async fn create_and_seal_connect_request(
    input: ConnectRequestInput,
    resolve_profile: impl FnOnce(&str) -> Result<ConnectRequestProfile, ConnectClientError>,
    on_authentication_request: Option<&OnAuthenticationRequest>,
) -> Result<AssembledConnectRequest, ConnectClientError> {
    let signer = JwtSigner::from_seed(random_bytes_32()?);
    let client_did = signer.did().to_string();
    let response_private_key = X25519PrivateJwk::from_bytes(random_bytes_32()?);
    let response_public_key = response_private_key.to_public();
    let nonce = random_token();
    let state = random_token();
    let ConnectRequestProfile { encryption, reply } = resolve_profile(&state)?;

    let request = ConnectRequest {
        client_did: client_did.clone(),
        app_name: input.app_name,
        app_icon: input.app_icon,
        application_id: input.application_id,
        client_metadata: input.client_metadata,
        authentication: input.authentication,
        permission_requests: input.permission_requests,
        requested_session_ttl_seconds: input
            .requested_session_ttl_seconds
            .map(serde_json::Number::from),
        delegate_did: input.delegate_did,
        request_type: input.request_type,
        expected_provider_did: input.expected_provider_did,
        supported_did_methods: input.supported_did_methods.unwrap_or_else(|| {
            DEFAULT_SUPPORTED_DID_METHODS
                .iter()
                .map(|method| method.to_string())
                .collect()
        }),
        nonce: nonce.clone(),
        state: state.clone(),
        response_key: response_public_key.clone(),
        reply,
    };
    validate_connect_request(&request)?;
    if request.authentication.is_some() {
        if let Some(on_authentication_request) = on_authentication_request {
            on_authentication_request(&request)?;
        }
    }
    let request_jwe = match encryption {
        RequestProfileEncryption::Dir { request_key } => seal_request(
            &request,
            &signer,
            &ConnectRequestEncryption::Dir {
                request_key: &request_key,
            },
        )?,
        RequestProfileEncryption::EcdhEs {
            wallet_epk,
            wallet_origin,
        } => seal_request(
            &request,
            &signer,
            &ConnectRequestEncryption::EcdhEs {
                wallet_epk: &wallet_epk,
                wallet_origin: &wallet_origin,
            },
        )?,
    };
    Ok(AssembledConnectRequest {
        client_did,
        response_private_key,
        response_public_key,
        nonce,
        state,
        request,
        request_jwe,
    })
}

/// Shared response authentication proof check for connect and redirect
/// completion. The app owns no issued challenge transaction, so replay
/// protection matches TS: none is applied.
pub(crate) async fn verify_response_authentication(
    request: &ConnectRequest,
    authentication_proof: Option<&str>,
    provider_did: &str,
    resolver: Option<&dyn DidResolver>,
) -> Result<Option<VerifiedConnectAuthentication>, ConnectClientError> {
    let Some(authentication) = &request.authentication else {
        if authentication_proof.is_some() {
            return Err(ConnectAuthenticationFailure::ContextMismatch.into());
        }
        return Ok(None);
    };
    let Some(proof) = authentication_proof else {
        return Err(ConnectAuthenticationFailure::InvalidProof.into());
    };
    let request_payload = serde_json::to_value(request)
        .map_err(|_| ConnectClientError::InvalidRequest("request must serialize"))?;
    let default_resolver = uncached_authentication_resolver();
    let resolver: &dyn DidResolver = match resolver {
        Some(resolver) => resolver,
        None => &default_resolver,
    };
    let clock = || now_unix_seconds();
    let store = NoReplayProtection;
    let verified = verify_owner_authentication_proof(
        proof,
        &request_payload,
        ExpectedAuthentication {
            audience: &authentication.audience,
            challenge: &authentication.challenge,
        },
        provider_did,
        resolver,
        &clock,
        &store,
    )
    .await?;
    Ok(Some(verified))
}

struct NoReplayProtection;

impl ConnectAuthenticationReplayStore for NoReplayProtection {
    fn consume<'a>(
        &'a self,
        _binding: ConnectAuthenticationReplayBinding,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
}

/// Fires the observational completion marker on a detached task so a slow or
/// hung relay cannot delay returning the opened session. Failures are ignored:
/// the marker proves nothing beyond liveness.
fn spawn_completion_signal<T>(mut transport: T)
where
    T: ConnectTransport + Send + 'static,
{
    tokio::spawn(async move {
        let _ = transport.confirm_complete().await;
    });
}

fn random_bytes_32() -> Result<[u8; 32], ConnectClientError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| {
        ConnectClientError::Protocol(ConnectError::InvalidKey("random generation failed"))
    })?;
    Ok(bytes)
}

fn portable_to_sealed(portable: &PortableDid) -> Result<SealedDelegateDid, ConnectClientError> {
    let document = serde_json::to_value(&portable.document)
        .map_err(|_| ConnectClientError::InvalidRequest("delegate document must serialize"))?;
    let metadata = serde_json::to_value(&portable.metadata)
        .map_err(|_| ConnectClientError::InvalidRequest("delegate metadata must serialize"))?;
    let private_keys = match &portable.private_keys {
        Some(keys) => Some(
            keys.iter()
                .map(serde_json::to_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    ConnectClientError::InvalidRequest("delegate private keys must serialize")
                })?,
        ),
        None => None,
    };
    SealedDelegateDid::new(portable.uri.clone(), document, metadata, private_keys)
        .map_err(ConnectClientError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use ssi_dids_core::Document;
    use ssi_jwk::JWK;

    use crate::agent::{DidMetadata, PortableDid};
    use zeroize::Zeroizing;

    use crate::connect::envelope::{open_request, ConnectRequestDecryption};
    use crate::connect::owner_authentication::{
        prepare_owner_authentication_proof, ConnectAuthenticationFailure,
        OwnerAuthenticationSigner, PrepareOwnerAuthenticationProofParams,
        SigningAlgorithm as AuthSigningAlgorithm,
    };
    use crate::connect::provider::{ConnectApproval, ConnectProvider};
    use crate::connect::sas::{create_verification_handshake, VerificationSymbol};
    use crate::connect::transport::{
        ConnectRequestProfile, ConnectTransportFuture, ConnectTransportResult,
        RequestProfileEncryption,
    };
    use crate::connect::types::{
        ConnectAuthenticationParams, ConnectRequestType, ReplyDescriptor, X25519PrivateJwk,
    };

    const PROVIDER_DID: &str = "did:example:provider";
    const RELAY_CALLBACK_URL: &str = "https://relay.example/connect/callback";

    async fn yield_spawned_tasks() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    fn test_grants() -> Vec<Value> {
        vec![
            json!({"recordId": "grant-1", "encodedData": "ZW5jb2RlZC1ncmFudC0x"}),
            json!({"recordId": "grant-2", "encodedData": "ZW5jb2RlZC1ncmFudC0y"}),
        ]
    }

    fn test_revocations() -> Vec<SessionRevocation> {
        vec![
            SessionRevocation {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "revocation-1".to_string(),
            },
            SessionRevocation {
                grant_id: "grant-2".to_string(),
                revocation_grant_id: "revocation-2".to_string(),
            },
        ]
    }

    type WalletHandler = Arc<dyn Fn(&str) -> (String, Vec<X25519PublicJwk>) + Send + Sync>;
    type ProfileFactory = Arc<dyn Fn() -> ConnectRequestProfile + Send + Sync>;

    #[derive(Clone)]
    struct LoopbackTransport {
        requires_handshake: bool,
        profile: ProfileFactory,
        handler: WalletHandler,
        handoff: Option<WalletUriHandoff>,
        pending: Option<(String, Vec<X25519PublicJwk>)>,
        confirm_complete_calls: Arc<AtomicUsize>,
        confirm_complete_hangs: bool,
    }

    impl LoopbackTransport {
        fn new(
            requires_handshake: bool,
            profile: impl Fn() -> ConnectRequestProfile + Send + Sync + 'static,
            handler: impl Fn(&str) -> (String, Vec<X25519PublicJwk>) + Send + Sync + 'static,
        ) -> (Self, Arc<AtomicUsize>) {
            let counter = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    requires_handshake,
                    profile: Arc::new(profile),
                    handler: Arc::new(handler),
                    handoff: None,
                    pending: None,
                    confirm_complete_calls: counter.clone(),
                    confirm_complete_hangs: false,
                },
                counter,
            )
        }
    }

    impl ConnectTransport for LoopbackTransport {
        fn requires_handshake(&self) -> bool {
            self.requires_handshake
        }

        fn request_profile(
            &mut self,
            _state: &str,
        ) -> ConnectTransportResult<ConnectRequestProfile> {
            Ok((self.profile)())
        }

        fn deliver_request<'a>(
            &'a mut self,
            jwe: &'a str,
        ) -> ConnectTransportFuture<'a, ConnectTransportResult<Option<WalletUriHandoff>>> {
            let result = (self.handler)(jwe);
            self.pending = Some(result);
            let handoff = self.handoff.clone();
            Box::pin(async move { Ok(handoff) })
        }

        fn await_response<'a>(
            &'a mut self,
            on_handshake: Option<HandshakeCallback<'a>>,
        ) -> ConnectTransportFuture<'a, ConnectTransportResult<String>> {
            Box::pin(async move {
                let (response, keys) = self.pending.take().expect("no request delivered");
                if let Some(callback) = on_handshake {
                    for key in &keys {
                        callback(key)?;
                    }
                }
                Ok(response)
            })
        }

        fn confirm_complete<'a>(
            &'a mut self,
        ) -> ConnectTransportFuture<'a, ConnectTransportResult<()>> {
            self.confirm_complete_calls.fetch_add(1, Ordering::SeqCst);
            let hangs = self.confirm_complete_hangs;
            Box::pin(async move {
                if hangs {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }
    }

    fn relay_loopback(
        wallet: impl Fn(&str, &[u8; 32]) -> (String, Vec<X25519PublicJwk>) + Send + Sync + 'static,
    ) -> (LoopbackTransport, Arc<AtomicUsize>) {
        let request_key = Arc::new(Mutex::new(None::<Zeroizing<[u8; 32]>>));
        let profile_key = request_key.clone();
        let handler_key = request_key.clone();
        LoopbackTransport::new(
            true,
            move || {
                let key = Zeroizing::new([7u8; 32]);
                *profile_key.lock().unwrap() = Some(key.clone());
                ConnectRequestProfile {
                    encryption: RequestProfileEncryption::Dir { request_key: key },
                    reply: ReplyDescriptor::DirectPost {
                        callback_url: RELAY_CALLBACK_URL.to_string(),
                    },
                }
            },
            move |jwe| {
                let key = handler_key
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("profile ran first");
                wallet(jwe, &key)
            },
        )
    }

    struct Approved {
        response_jwe: String,
        request: ConnectRequest,
        delegate_uri: String,
        wallet_symbols: [VerificationSymbol; 3],
        wallet_epk: X25519PublicJwk,
    }

    fn approve_with_minted_delegate(
        jwe: &str,
        request_key: &[u8; 32],
        provider_did: &str,
        handshake_key_override: Option<&X25519PublicJwk>,
    ) -> Approved {
        let request = open_request(jwe, &ConnectRequestDecryption::Dir { request_key }).unwrap();
        let handshake = create_verification_handshake(&request, jwe).unwrap();
        let delegate_signer = JwtSigner::from_seed([9u8; 32]);
        let delegate_uri = delegate_signer.did().to_string();
        let delegate_portable = SealedDelegateDid::new(
            delegate_uri.clone(),
            json!({"id": delegate_uri}),
            json!({"published": false}),
            Some(vec![json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"})]),
        )
        .unwrap();
        let approval = ConnectApproval {
            delegate_did: delegate_uri.clone(),
            delegate_portable_did: Some(delegate_portable),
            delegate_grants: test_grants(),
            session_revocations: test_revocations(),
            authentication_proof: None,
        };
        let response_jwe = ConnectProvider::seal_approved_response(
            &request,
            provider_did,
            approval,
            &delegate_signer,
            Some(handshake_key_override.unwrap_or(handshake.wallet_epk())),
            None,
            now_unix_seconds(),
        )
        .unwrap();
        Approved {
            response_jwe,
            request,
            delegate_uri,
            wallet_symbols: *handshake.symbols(),
            wallet_epk: handshake.wallet_epk().clone(),
        }
    }

    struct OwnerAuthSigner {
        key_id: String,
        jwk: JWK,
    }

    impl OwnerAuthenticationSigner for OwnerAuthSigner {
        fn algorithm(&self) -> AuthSigningAlgorithm {
            AuthSigningAlgorithm::EdDsa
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

    fn owner_identity() -> (String, Document, Arc<dyn OwnerAuthenticationSigner>) {
        let jwk = JWK::generate_ed25519().unwrap();
        let public = jwk.to_public();
        let did = format!(
            "did:jwk:{}",
            crate::connect::jwe::b64u_encode(&serde_json::to_vec(&public).unwrap())
        );
        let method_id = format!("{did}#0");
        let document: Document = serde_json::from_value(json!({
            "id": did.clone(),
            "verificationMethod": [{
                "id": method_id.clone(),
                "type": "JsonWebKey2020",
                "controller": did.clone(),
                "publicKeyJwk": serde_json::to_value(&public).unwrap(),
            }],
            "authentication": [method_id.clone()],
        }))
        .unwrap();
        let signer: Arc<dyn OwnerAuthenticationSigner> = Arc::new(OwnerAuthSigner {
            key_id: method_id,
            jwk,
        });
        (did, document, signer)
    }

    fn poll_ready<F: Future>(future: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => panic!("test signer future must be immediately ready"),
        }
    }

    fn approve_authentication(
        jwe: &str,
        request_key: &[u8; 32],
        owner_did: &str,
        document: &Document,
        signer: &Arc<dyn OwnerAuthenticationSigner>,
    ) -> (String, Vec<X25519PublicJwk>) {
        let request = open_request(jwe, &ConnectRequestDecryption::Dir { request_key }).unwrap();
        let handshake = create_verification_handshake(&request, jwe).unwrap();
        let request_payload = serde_json::to_value(&request).unwrap();
        let prepared = prepare_owner_authentication_proof(PrepareOwnerAuthenticationProofParams {
            request_payload: &request_payload,
            subject: owner_did,
            document,
            method_id: None,
            signer: signer.clone(),
        })
        .unwrap();
        let proof = poll_ready(prepared.sign(now_unix_seconds())).unwrap();
        let response_signer = JwtSigner::from_seed([41u8; 32]);
        let response_jwe = ConnectProvider::seal_authentication_response(
            &request,
            owner_did,
            &proof,
            &response_signer,
            Some(handshake.wallet_epk()),
            None,
            now_unix_seconds(),
        )
        .unwrap();
        (response_jwe, vec![handshake.wallet_epk().clone()])
    }

    fn local_delegate() -> (PortableDid, String) {
        let uri = "did:jwk:local-delegate".to_string();
        (
            PortableDid {
                uri: uri.clone(),
                document: serde_json::from_value(json!({"id": uri})).unwrap(),
                metadata: DidMetadata::default(),
                private_keys: None,
            },
            uri,
        )
    }

    #[tokio::test]
    async fn completes_a_relay_profile_handshake_with_matching_sas_symbols() {
        // Covers: ENBOX-CONNECT-003
        let observed = Arc::new(Mutex::new(None::<(ConnectRequest, String)>));
        let wallet_symbols = Arc::new(Mutex::new(None::<[VerificationSymbol; 3]>));
        let observed_handler = observed.clone();
        let symbols_handler = wallet_symbols.clone();
        let (transport, confirm_calls) = relay_loopback(move |jwe, request_key| {
            let approved = approve_with_minted_delegate(jwe, request_key, PROVIDER_DID, None);
            *observed_handler.lock().unwrap() =
                Some((approved.request.clone(), approved.delegate_uri.clone()));
            *symbols_handler.lock().unwrap() = Some(approved.wallet_symbols);
            (approved.response_jwe, vec![approved.wallet_epk])
        });
        let app_symbols = Arc::new(Mutex::new(None::<[VerificationSymbol; 3]>));
        let app_symbols_callback = app_symbols.clone();
        let mut client = ConnectClient::new(transport).with_on_verification_ready(move |symbols| {
            *app_symbols_callback.lock().unwrap() = Some(*symbols);
            Ok(())
        });

        let result = client
            .connect(ConnectClientParams {
                app_name: "Loopback App".to_string(),
                app_icon: Some("https://app.example/icon.png".to_string()),
                application_id: Some("https://app.example".to_string()),
                client_metadata: Some(ConnectClientMetadata {
                    origin: Some("https://app.example".to_string()),
                    platform: Some("test".to_string()),
                    ..Default::default()
                }),
                requested_session_ttl_seconds: Some(3600),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("approved connect");

        // Both sides independently derived the exact same 3 SAS symbols.
        assert_eq!(
            *app_symbols.lock().unwrap(),
            *wallet_symbols.lock().unwrap()
        );

        let (request, delegate_uri) = observed.lock().unwrap().clone().unwrap();
        assert_eq!(request.app_name, "Loopback App");
        assert_eq!(
            request.app_icon.as_deref(),
            Some("https://app.example/icon.png")
        );
        assert_eq!(
            request.application_id.as_deref(),
            Some("https://app.example")
        );
        assert_eq!(
            request.client_metadata.unwrap().origin.as_deref(),
            Some("https://app.example")
        );
        assert_eq!(
            request
                .requested_session_ttl_seconds
                .and_then(|value| value.as_u64()),
            Some(3600)
        );
        assert_eq!(request.supported_did_methods, vec!["did:dht", "did:jwk"]);
        assert_eq!(
            request.reply,
            ReplyDescriptor::DirectPost {
                callback_url: RELAY_CALLBACK_URL.to_string()
            }
        );
        assert_eq!(request.delegate_did, None);

        assert_eq!(result.connected_did, PROVIDER_DID);
        assert_eq!(result.delegate_portable_did.uri(), delegate_uri);
        assert_eq!(result.delegate_grants, test_grants());
        assert_eq!(result.session_revocations, test_revocations());
        yield_spawned_tasks().await;
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn completes_a_popup_profile_handshake_without_a_sas_handshake() {
        let wallet_private = Arc::new(X25519PrivateJwk::from_bytes([3u8; 32]));
        let wallet_public = wallet_private.to_public();
        let profile = {
            let wallet_public = wallet_public.clone();
            move || ConnectRequestProfile {
                encryption: RequestProfileEncryption::EcdhEs {
                    wallet_epk: wallet_public.clone(),
                    wallet_origin: "https://wallet.example".to_string(),
                },
                reply: ReplyDescriptor::PostMessage,
            }
        };
        let handler_private = wallet_private.clone();
        let (transport, _) = LoopbackTransport::new(false, profile, move |jwe| {
            let request = open_request(
                jwe,
                &ConnectRequestDecryption::EcdhEs {
                    recipient_private_key: &handler_private,
                    wallet_origin: "https://wallet.example",
                },
            )
            .unwrap();
            assert_eq!(request.reply, ReplyDescriptor::PostMessage);
            let delegate_signer = JwtSigner::from_seed([9u8; 32]);
            let delegate_uri = delegate_signer.did().to_string();
            let response = ConnectProvider::seal_approved_response(
                &request,
                PROVIDER_DID,
                ConnectApproval {
                    delegate_did: delegate_uri.clone(),
                    delegate_portable_did: Some(
                        SealedDelegateDid::new(
                            delegate_uri,
                            json!({"id": "did:jwk:popup-delegate"}),
                            json!({}),
                            None,
                        )
                        .unwrap(),
                    ),
                    delegate_grants: test_grants(),
                    session_revocations: Vec::new(),
                    authentication_proof: None,
                },
                &delegate_signer,
                None,
                None,
                now_unix_seconds(),
            )
            .unwrap();
            (response, vec![])
        });
        let mut client = ConnectClient::new(transport);
        let result = client
            .connect(ConnectClientParams {
                app_name: "Popup App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("approved connect");
        assert_eq!(result.connected_did, PROVIDER_DID);
        assert_eq!(result.delegate_grants, test_grants());
        assert!(result.session_revocations.is_empty());
    }

    #[tokio::test]
    async fn rejects_a_conflicting_second_handshake_key() {
        // Covers: ENBOX-CONNECT-003
        let rogue = X25519PublicJwk::from_bytes([0x44u8; 32]);
        let (transport, confirm_calls) = relay_loopback(move |jwe, request_key| {
            let approved = approve_with_minted_delegate(jwe, request_key, PROVIDER_DID, None);
            (
                approved.response_jwe,
                vec![approved.wallet_epk, rogue.clone()],
            )
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Conflicting Handshake App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(error, ConnectClientError::ConflictingHandshakeKey));
        assert_eq!(error.code(), "conflicting_handshake_key");
        assert!(error
            .to_string()
            .contains("conflicting wallet handshake key"));
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn requires_on_verification_ready_for_a_handshake_transport() {
        let (transport, _) = relay_loopback(|_, _| (CONNECT_DENIED_TOKEN.to_string(), Vec::new()));
        let mut client = ConnectClient::new(transport);
        let error = client
            .connect(ConnectClientParams {
                app_name: "No Callback App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ConnectClientError::MissingVerificationReady
        ));
        assert_eq!(error.code(), "missing_verification_callback");
        assert!(error.to_string().contains("on_verification_ready"));
    }

    #[tokio::test]
    async fn resolves_none_when_the_wallet_denies_without_a_handshake() {
        let (transport, confirm_calls) =
            relay_loopback(|_, _| (CONNECT_DENIED_TOKEN.to_string(), Vec::new()));
        let verification_fired = Arc::new(AtomicUsize::new(0));
        let fired_callback = verification_fired.clone();
        let mut client = ConnectClient::new(transport).with_on_verification_ready(move |_| {
            fired_callback.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let result = client
            .connect(ConnectClientParams {
                app_name: "Denied App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(result.is_none());
        assert_eq!(verification_fired.load(Ordering::SeqCst), 0);
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn fails_closed_when_the_response_apv_does_not_match_the_handshake_key() {
        // Covers: ENBOX-CONNECT-003
        let attacker_key = X25519PublicJwk::from_bytes([0x55u8; 32]);
        let (transport, confirm_calls) = relay_loopback(move |jwe, request_key| {
            let approved =
                approve_with_minted_delegate(jwe, request_key, PROVIDER_DID, Some(&attacker_key));
            (approved.response_jwe, vec![approved.wallet_epk])
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Split-View Attack App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "header_mismatch");
        assert!(error.to_string().contains("apv"));
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn fails_closed_when_a_relay_response_arrives_without_a_verified_handshake() {
        // Covers: ENBOX-CONNECT-003
        let (transport, confirm_calls) = relay_loopback(|jwe, request_key| {
            let approved = approve_with_minted_delegate(jwe, request_key, PROVIDER_DID, None);
            (approved.response_jwe, Vec::new())
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Missing Handshake App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(error, ConnectClientError::UnverifiedHandshake));
        assert_eq!(error.code(), "unverified_handshake");
        assert!(error
            .to_string()
            .contains("without a verified wallet handshake"));
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn honors_a_pre_supplied_delegate_for_refresh_requests() {
        let (local, local_uri) = local_delegate();
        let observed_provider = Arc::new(Mutex::new(None::<String>));
        let observed_provider_handler = observed_provider.clone();
        let (transport, confirm_calls) = relay_loopback(move |jwe, request_key| {
            let request =
                open_request(jwe, &ConnectRequestDecryption::Dir { request_key }).unwrap();
            assert_eq!(request.delegate_did.as_deref(), Some(local_uri.as_str()));
            assert_eq!(request.request_type, Some(ConnectRequestType::Refresh));
            assert_eq!(request.expected_provider_did.as_deref(), Some(PROVIDER_DID));
            *observed_provider_handler.lock().unwrap() = request.expected_provider_did.clone();
            let handshake = create_verification_handshake(&request, jwe).unwrap();
            let response_signer = JwtSigner::from_seed([12u8; 32]);
            let response = ConnectProvider::seal_approved_response(
                &request,
                PROVIDER_DID,
                ConnectApproval {
                    delegate_did: local_uri.clone(),
                    delegate_portable_did: None,
                    delegate_grants: test_grants(),
                    session_revocations: test_revocations(),
                    authentication_proof: None,
                },
                &response_signer,
                Some(handshake.wallet_epk()),
                None,
                now_unix_seconds(),
            )
            .unwrap();
            (response, vec![handshake.wallet_epk().clone()])
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let result = client
            .connect(ConnectClientParams {
                app_name: "Pre-supplied App".to_string(),
                delegate_portable_did: Some(local.clone()),
                request_type: Some(ConnectRequestType::Refresh),
                expected_provider_did: Some(PROVIDER_DID.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("approved refresh");
        assert_eq!(
            observed_provider.lock().unwrap().clone(),
            Some(PROVIDER_DID.to_string())
        );
        assert_eq!(result.connected_did, PROVIDER_DID);
        assert_eq!(result.delegate_portable_did.uri(), local.uri);
        assert_eq!(
            result.delegate_portable_did.document(),
            &serde_json::to_value(&local.document).unwrap()
        );
        yield_spawned_tasks().await;
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn rejects_a_refresh_request_without_a_pre_supplied_delegate() {
        let (transport, _) = relay_loopback(|_, _| {
            panic!("wallet must not be reached for an invalid refresh request");
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Invalid Refresh App".to_string(),
                request_type: Some(ConnectRequestType::Refresh),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "invalid_request");
        assert!(error
            .to_string()
            .contains("refresh requests require an existing `delegatePortableDid`"));
    }

    #[tokio::test]
    async fn rejects_an_authenticate_request_type() {
        let (transport, _) = relay_loopback(|_, _| {
            panic!("wallet must not be reached for an authenticate request");
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Auth App".to_string(),
                request_type: Some(ConnectRequestType::Authenticate),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "invalid_request");
        assert!(error
            .to_string()
            .contains("use authenticate() for an authentication-only request"));
    }

    #[tokio::test]
    async fn rejects_a_wallet_delegate_different_from_the_pre_supplied_one() {
        let (local, _local_uri) = local_delegate();
        let (transport, confirm_calls) = relay_loopback(move |jwe, request_key| {
            let request =
                open_request(jwe, &ConnectRequestDecryption::Dir { request_key }).unwrap();
            let handshake = create_verification_handshake(&request, jwe).unwrap();
            let rogue_signer = JwtSigner::from_seed([13u8; 32]);
            let rogue_uri = rogue_signer.did().to_string();
            // Bypass the provider's own guard by lying about the request's delegateDid.
            let mut lying_request = request.clone();
            lying_request.delegate_did = Some(rogue_uri.clone());
            let response = ConnectProvider::seal_approved_response(
                &lying_request,
                PROVIDER_DID,
                ConnectApproval {
                    delegate_did: rogue_uri,
                    delegate_portable_did: None,
                    delegate_grants: test_grants(),
                    session_revocations: Vec::new(),
                    authentication_proof: None,
                },
                &rogue_signer,
                Some(handshake.wallet_epk()),
                None,
                now_unix_seconds(),
            )
            .unwrap();
            (response, vec![handshake.wallet_epk().clone()])
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Delegate Mismatch App".to_string(),
                delegate_portable_did: Some(local),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(error, ConnectClientError::DelegateMismatch { .. }));
        assert_eq!(error.code(), "delegate_did_mismatch");
        assert!(error
            .to_string()
            .contains("Revoke the just-approved session"));
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rejects_a_wallet_minted_response_that_omits_the_portable_delegate() {
        let (transport, confirm_calls) = relay_loopback(|jwe, request_key| {
            let request =
                open_request(jwe, &ConnectRequestDecryption::Dir { request_key }).unwrap();
            let handshake = create_verification_handshake(&request, jwe).unwrap();
            let delegate_signer = JwtSigner::from_seed([14u8; 32]);
            let delegate_uri = delegate_signer.did().to_string();
            // Bypass the provider guard by pretending the request pre-supplied the delegate.
            let mut lying_request = request.clone();
            lying_request.delegate_did = Some(delegate_uri.clone());
            let response = ConnectProvider::seal_approved_response(
                &lying_request,
                PROVIDER_DID,
                ConnectApproval {
                    delegate_did: delegate_uri,
                    delegate_portable_did: None,
                    delegate_grants: test_grants(),
                    session_revocations: Vec::new(),
                    authentication_proof: None,
                },
                &delegate_signer,
                Some(handshake.wallet_epk()),
                None,
                now_unix_seconds(),
            )
            .unwrap();
            (response, vec![handshake.wallet_epk().clone()])
        });
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));
        let error = client
            .connect(ConnectClientParams {
                app_name: "Missing Portable App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ConnectClientError::MissingDelegatePortableDid
        ));
        assert_eq!(error.code(), "missing_delegate_portable_did");
        assert!(error.to_string().contains("omitted `delegatePortableDid`"));
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn delivers_a_wallet_uri_handoff_only_with_a_callback() {
        let handoff = WalletUriHandoff {
            wallet_uri: "https://wallet.example/connect#request_uri=x&encryption_key=y".to_string(),
            request_uri: "https://relay.example/connect/authorize/x.jwt".to_string(),
            expires_in: 600.0,
        };
        let make_transport = |handoff: WalletUriHandoff| -> LoopbackTransport {
            let (mut transport, _) = relay_loopback(|jwe, request_key| {
                let approved = approve_with_minted_delegate(jwe, request_key, PROVIDER_DID, None);
                (approved.response_jwe, vec![approved.wallet_epk])
            });
            transport.handoff = Some(handoff);
            transport
        };

        let mut missing = ConnectClient::new(make_transport(handoff.clone()))
            .with_on_verification_ready(|_| Ok(()));
        let error = missing
            .connect(ConnectClientParams {
                app_name: "Handoff App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(error, ConnectClientError::MissingWalletUriReady));
        assert_eq!(error.code(), "missing_wallet_uri_callback");
        assert!(error
            .to_string()
            .contains("no `on_wallet_uri_ready` callback was provided"));

        let received_handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
        let received_callback = received_handoff.clone();
        let mut client = ConnectClient::new(make_transport(handoff.clone()))
            .with_on_verification_ready(|_| Ok(()))
            .with_on_wallet_uri_ready(move |value| {
                *received_callback.lock().unwrap() = Some(value.clone());
                Ok(())
            });
        let result = client
            .connect(ConnectClientParams {
                app_name: "Handoff App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("approved connect");
        assert_eq!(result.connected_did, PROVIDER_DID);
        assert_eq!(*received_handoff.lock().unwrap(), Some(handoff));
    }

    #[tokio::test]
    async fn connect_returns_without_waiting_for_a_hung_completion_signal() {
        let (mut transport, confirm_calls) = relay_loopback(|jwe, request_key| {
            let approved = approve_with_minted_delegate(jwe, request_key, PROVIDER_DID, None);
            (approved.response_jwe, vec![approved.wallet_epk])
        });
        transport.confirm_complete_hangs = true;
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));

        let started = std::time::Instant::now();
        let result = client
            .connect(ConnectClientParams {
                app_name: "Hung Completion App".to_string(),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("approved connect");
        assert_eq!(result.connected_did, PROVIDER_DID);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "connect must not wait for the completion signal"
        );
        yield_spawned_tasks().await;
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn authenticate_returns_without_waiting_for_a_hung_completion_signal() {
        let (owner_did, document, signer) = owner_identity();
        let document = Arc::new(document);
        let owner_for_wallet = owner_did.clone();
        let document_for_wallet = document.clone();
        let signer_for_wallet = signer.clone();
        let (mut transport, confirm_calls) = relay_loopback(move |jwe, request_key| {
            approve_authentication(
                jwe,
                request_key,
                &owner_for_wallet,
                &document_for_wallet,
                &signer_for_wallet,
            )
        });
        transport.confirm_complete_hangs = true;
        let mut client = ConnectClient::new(transport).with_on_verification_ready(|_| Ok(()));

        let started = std::time::Instant::now();
        let result = client
            .authenticate(ConnectClientAuthenticateParams {
                app_name: "Hung Auth Completion App".to_string(),
                app_icon: None,
                application_id: None,
                client_metadata: None,
                authentication: ConnectAuthenticationParams {
                    version: 1,
                    audience: "https://app.example".to_string(),
                    challenge: random_token(),
                },
                expected_provider_did: Some(owner_did.clone()),
                supported_did_methods: Some(vec!["did:jwk".to_string()]),
            })
            .await
            .unwrap()
            .expect("owner authenticated");
        assert_eq!(result.connected_did, owner_did);
        assert_eq!(result.authentication.subject, owner_did);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "authenticate must not wait for the completion signal"
        );
        yield_spawned_tasks().await;
        assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
    }
}

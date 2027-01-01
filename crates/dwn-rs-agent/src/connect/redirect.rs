//! Same-device hybrid redirect channel for Enbox Connect.
//!
//! Split-phase flow for browsers where popups and `window.opener` are
//! unreliable across OS navigations:
//!
//! 1. The app prepares a request with `reply.mode = 'redirect'`, seals it with
//!    a 32-byte fragment `requestKey`, pushes it to `POST /connect/par`, and
//!    persists the pending session across the navigation. It never polls
//!    `/connect/token/{state}.jwt` while away.
//! 2. The wallet validates `redirectUri`, seals the response with a fresh
//!    256-bit `responseSecret`, POSTs it to `callbackUrl`, and navigates to
//!    `redirectUri#enbox_state=<state>&enbox_key=<base64url(secret)>` (or
//!    `enbox_error=denied`).
//! 3. Back on the app, completion parses the fragment, checks the state and
//!    exact return URL, fetches the single-use ciphertext once, and opens it
//!    with both the pending response private key and the fragment secret.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use dwn_rs_core::auth::resolver::DidResolver;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::client::{
    create_and_seal_connect_request, verify_response_authentication, ConnectAuthenticationResult,
    ConnectClientError, ConnectRequestInput, ConnectResult, OnAuthenticationRequest,
};
use super::envelope::{
    now_unix_seconds, open_authentication_response, open_response, ExpectedResponse,
};
use super::error::ConnectError;
use super::jwe::{b64u_encode, decode_canonical_32, is_all_zero, validate_response_secret};
use super::jwt::JwtSigner;
use super::owner_authentication::{ConnectAuthenticationError, ConnectAuthenticationFailure};
use super::provider::{ConnectApproval, ConnectProvider};
use super::transport::relay::{post_relay_complete, post_relay_response, push_par_request};
use super::transport::{
    concatenate_url, encode_relay_state, send_relay_request, ConnectRequestProfile,
    ConnectTransportError, RelayHttp, RelayHttpMethod, RelayHttpRequest, RequestProfileEncryption,
    RELAY_HTTP_TIMEOUT,
};
use super::types::{
    is_safe_connect_origin, validate_redirect_uri, ConnectAuthenticationParams,
    ConnectClientMetadata, ConnectPermissionRequest, ConnectRequest, ConnectRequestType,
    ReplyDescriptor, SealedDelegateDid, X25519PrivateJwk, CONNECT_DENIED_TOKEN,
};
use crate::agent::PortableDid;

/// Well-known path an app origin publishes to allowlist its exact `redirectUri` values.
pub const APP_MANIFEST_WELL_KNOWN_PATH: &str = "/.well-known/enbox-app";

/// Default maximum age (10 minutes) of a pending redirect session.
pub const DEFAULT_REDIRECT_SESSION_MAX_AGE_MS: i64 = 10 * 60 * 1_000;

const PENDING_SESSION_FUTURE_SKEW_MS: i64 = 60_000;
const APP_MANIFEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_APP_MANIFEST_BYTES: usize = 65_536;
const MAX_APP_MANIFEST_REDIRECT_URIS: usize = 32;
const RETRYABLE_TOKEN_HTTP_STATUSES: [u16; 6] = [204, 404, 429, 502, 503, 504];
const REDIRECT_RETURN_STATE_PARAM: &str = "enbox_state";
const REDIRECT_RETURN_KEY_PARAM: &str = "enbox_key";
const REDIRECT_RETURN_ERROR_PARAM: &str = "enbox_error";

/// Typed failures for the redirect channel.
#[derive(Debug, thiserror::Error)]
pub enum RedirectError {
    #[error("connect: {0}")]
    Invalid(&'static str),
    #[error("connect: redirect token fetch failed with HTTP {status}")]
    TokenHttp { status: u16 },
    #[error(
        "connect: redirect response was not found on the relay (it may have expired or already been consumed)"
    )]
    TokenNotFound,
    #[error(transparent)]
    Transport(#[from] ConnectTransportError),
    #[error(transparent)]
    Client(#[from] ConnectClientError),
    #[error(transparent)]
    Protocol(#[from] ConnectError),
    #[error(transparent)]
    Authentication(#[from] ConnectAuthenticationError),
}

impl RedirectError {
    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_request",
            Self::TokenHttp { .. } => "redirect_token_failed",
            Self::TokenNotFound => "redirect_token_not_found",
            Self::Transport(error) => error.code(),
            Self::Client(error) => error.code(),
            Self::Protocol(error) => error.code(),
            Self::Authentication(error) => error.code(),
        }
    }
}

impl From<ConnectAuthenticationFailure> for RedirectError {
    fn from(failure: ConnectAuthenticationFailure) -> Self {
        Self::Authentication(failure.into())
    }
}

/// Parsed return payload extracted strictly from a redirect return URL's fragment.
#[derive(Clone, PartialEq, Eq)]
pub enum RedirectReturnPayload {
    Response {
        state: String,
        response_secret: Zeroizing<[u8; 32]>,
    },
    Denied {
        state: String,
    },
}

impl fmt::Debug for RedirectReturnPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response { state, .. } => formatter
                .debug_struct("Response")
                .field("state", state)
                .field("response_secret", &"<redacted>")
                .finish(),
            Self::Denied { state } => formatter
                .debug_struct("Denied")
                .field("state", state)
                .finish(),
        }
    }
}

impl RedirectReturnPayload {
    /// The echoed `enbox_state` correlator.
    pub fn state(&self) -> &str {
        match self {
            Self::Response { state, .. } | Self::Denied { state } => state,
        }
    }
}

/// Verified subset of `https://<origin>/.well-known/enbox-app`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectAppManifest {
    pub redirect_uris: Vec<String>,
}

/// Serializable pending state held by the requesting app across the wallet
/// redirect.
///
/// Carries only ephemeral per-handshake state (the response private key, nonce,
/// state, and sealed request source). For `refresh` flows the caller re-supplies
/// its local delegate DID from the vault on return.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRedirectConnectSession {
    pub client_did: String,
    pub response_private_key: X25519PrivateJwk,
    pub nonce: String,
    pub state: String,
    pub connect_server_url: String,
    pub redirect_uri: String,
    pub request: ConnectRequest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_provider_did: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at_ms: i64,
}

/// Returns whether the session's creation time is outside the allowed age or
/// clock-skew window. Rust millisecond timestamps are integers, so the TS
/// non-finite guard is structurally impossible here.
pub fn is_pending_redirect_session_expired(
    session: &PendingRedirectConnectSession,
    now_ms: i64,
    max_session_age_ms: i64,
) -> bool {
    now_ms.saturating_sub(session.created_at_ms) > max_session_age_ms
        || session.created_at_ms > now_ms.saturating_add(PENDING_SESSION_FUTURE_SKEW_MS)
}

/// Parameters for [`prepare_redirect_connect_request`].
pub struct PrepareRedirectConnectParams {
    pub app_name: String,
    pub app_icon: Option<String>,
    pub application_id: Option<String>,
    pub client_metadata: Option<ConnectClientMetadata>,
    pub authentication: Option<ConnectAuthenticationParams>,
    pub permission_requests: Vec<ConnectPermissionRequest>,
    pub requested_session_ttl_seconds: Option<u64>,
    pub expected_provider_did: Option<String>,
    pub supported_did_methods: Option<Vec<String>>,
    /// Base URL of the relay's connect routes (e.g. `https://dwn.example/connect`).
    pub connect_server_url: String,
    /// Wallet app URI carrying the request pointer.
    pub wallet_uri: String,
    /// Exact URL the wallet redirects back to with the fragment return.
    pub redirect_uri: String,
    /// Existing delegate DID URI, allowed only when `request_type` is `refresh`.
    pub delegate_did: Option<String>,
    pub request_type: Option<ConnectRequestType>,
    /// Durable registration hook for authentication-bearing requests; runs
    /// before the PAR push.
    pub on_authentication_request: Option<OnAuthenticationRequest>,
    /// Per-request HTTP timeout; defaults to the relay's 30 s budget.
    pub timeout: Option<Duration>,
    pub cancellation: Option<CancellationToken>,
}

/// Output of [`prepare_redirect_connect_request`].
#[derive(Clone, Debug, PartialEq)]
pub struct PreparedRedirectConnect {
    pub wallet_uri: String,
    pub request_uri: String,
    pub expires_in: f64,
    pub pending_session: PendingRedirectConnectSession,
}

fn now_unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Builds the wallet-to-app return URI with `enbox_state` plus either a
/// canonical non-zero 32-byte `enbox_key` or `enbox_error=denied`, strictly in
/// the fragment (the secret never travels over HTTP).
pub fn build_redirect_return_uri(
    redirect_uri: &str,
    state: &str,
    response_secret: Option<&[u8]>,
) -> Result<String, RedirectError> {
    validate_redirect_uri(redirect_uri)
        .map_err(|_| RedirectError::Invalid("invalid redirect return URI"))?;
    if state.is_empty() {
        return Err(RedirectError::Invalid(
            "redirect return `state` must be a non-empty string",
        ));
    }
    let mut fragment = url::form_urlencoded::Serializer::new(String::new());
    fragment.append_pair(REDIRECT_RETURN_STATE_PARAM, state);
    match response_secret {
        Some(secret) => {
            let secret = validate_response_secret(secret).map_err(|_| {
                RedirectError::Invalid(
                    "redirect return `enbox_key` must be a non-zero 32-byte secret",
                )
            })?;
            fragment.append_pair(REDIRECT_RETURN_KEY_PARAM, &b64u_encode(&secret));
        }
        None => {
            fragment.append_pair(REDIRECT_RETURN_ERROR_PARAM, "denied");
        }
    }
    Ok(format!("{redirect_uri}#{}", fragment.finish()))
}

/// Parses a redirect return payload strictly from `url`'s fragment.
///
/// Returns `None` when the URL carries no Enbox return parameters. Query-string
/// parameters are deliberately ignored so a secret cannot be accepted over HTTP.
pub fn parse_redirect_return_uri(
    url: &str,
) -> Result<Option<RedirectReturnPayload>, RedirectError> {
    let Ok(parsed) = url::Url::parse(url) else {
        return Ok(None);
    };
    let Some(raw_hash) = parsed.fragment() else {
        return Ok(None);
    };
    if raw_hash.is_empty() {
        return Ok(None);
    }

    let mut states: Vec<String> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for (name, value) in url::form_urlencoded::parse(raw_hash.as_bytes()) {
        match name.as_ref() {
            REDIRECT_RETURN_STATE_PARAM => states.push(value.into_owned()),
            REDIRECT_RETURN_KEY_PARAM => keys.push(value.into_owned()),
            REDIRECT_RETURN_ERROR_PARAM => errors.push(value.into_owned()),
            _ => {}
        }
    }
    if states.is_empty() && keys.is_empty() && errors.is_empty() {
        return Ok(None);
    }
    if states.len() > 1 || keys.len() > 1 || errors.len() > 1 {
        return Err(RedirectError::Invalid(
            "redirect return fragment must not contain duplicate Enbox parameters",
        ));
    }

    let state = states
        .into_iter()
        .next()
        .filter(|state| !state.is_empty())
        .ok_or(RedirectError::Invalid(
            "redirect return fragment is missing `enbox_state`",
        ))?;
    if !keys.is_empty() && !errors.is_empty() {
        return Err(RedirectError::Invalid(
            "redirect return fragment cannot carry both `enbox_key` and `enbox_error`",
        ));
    }
    if let Some(error) = errors.into_iter().next() {
        if error != "denied" {
            return Err(RedirectError::Invalid("unsupported redirect return error"));
        }
        return Ok(Some(RedirectReturnPayload::Denied { state }));
    }
    let encoded_key = keys
        .into_iter()
        .next()
        .filter(|key| !key.is_empty())
        .ok_or(RedirectError::Invalid(
            "redirect return fragment is missing `enbox_key`",
        ))?;
    let secret = decode_canonical_32(&encoded_key).map_err(|_| {
        RedirectError::Invalid("redirect return `enbox_key` must be canonical 32-byte base64url")
    })?;
    if is_all_zero(&secret) {
        return Err(RedirectError::Invalid(
            "redirect return `enbox_key` must not be all zeros",
        ));
    }
    Ok(Some(RedirectReturnPayload::Response {
        state,
        response_secret: Zeroizing::new(secret),
    }))
}

fn parse_connect_app_manifest_text(
    text: &str,
    expected_origin: &str,
) -> Option<ConnectAppManifest> {
    let parsed: Value = serde_json::from_str(text).ok()?;
    let object = parsed.as_object()?;
    let redirect_uris = object.get("redirectUris")?.as_array()?;
    if redirect_uris.len() > MAX_APP_MANIFEST_REDIRECT_URIS {
        return None;
    }

    let mut verified_uris = Vec::new();
    for candidate in redirect_uris {
        let Some(candidate) = candidate.as_str() else {
            continue;
        };
        if validate_redirect_uri(candidate).is_err() {
            continue;
        }
        let Ok(parsed_uri) = url::Url::parse(candidate) else {
            continue;
        };
        if parsed_uri.origin().ascii_serialization() == expected_origin {
            verified_uris.push(parsed_uri.to_string());
        }
    }
    Some(ConnectAppManifest {
        redirect_uris: verified_uris,
    })
}

/// Fetches an app origin's optional `/.well-known/enbox-app` manifest.
///
/// Rejects non-2xx responses (including redirects; the host must not follow
/// redirects for this request), bodies over 64 KiB, invalid JSON, and
/// manifests listing more than 32 URIs. Only entries that pass
/// [`validate_redirect_uri`] and share the queried origin are kept. Any failure
/// returns `None`.
pub async fn fetch_connect_app_manifest(
    http: &dyn RelayHttp,
    origin: &str,
) -> Option<ConnectAppManifest> {
    if !is_safe_connect_origin(origin) {
        return None;
    }
    let response = send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Get,
            url: format!("{origin}{APP_MANIFEST_WELL_KNOWN_PATH}"),
            headers: Vec::new(),
            body: None,
            follow_redirects: false,
            timeout: APP_MANIFEST_TIMEOUT,
        },
        None,
    )
    .await
    .ok()?;
    if !response.is_success() {
        return None;
    }
    let declared_length = response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok());
    if declared_length.is_some_and(|length| length > MAX_APP_MANIFEST_BYTES)
        || response.body.len() > MAX_APP_MANIFEST_BYTES
    {
        return None;
    }
    let text = std::str::from_utf8(&response.body).ok()?;
    parse_connect_app_manifest_text(text, origin)
}

/// Returns `true` iff `redirect_uri` is explicitly allowlisted (exact match,
/// same origin) by `manifest` fetched from the redirect URI's origin.
pub fn is_redirect_uri_verified_in_manifest(
    redirect_uri: &str,
    manifest: Option<&ConnectAppManifest>,
) -> bool {
    let Some(manifest) = manifest else {
        return false;
    };
    if validate_redirect_uri(redirect_uri).is_err() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(redirect_uri) else {
        return false;
    };
    let href = parsed.to_string();
    manifest
        .redirect_uris
        .iter()
        .any(|candidate| candidate == &href)
}

/// Phase 1 of the same-device redirect flow: mints ephemeral handshake keys,
/// seals the `reply.mode = 'redirect'` request with a fresh 32-byte fragment
/// key, pushes it via `POST /connect/par`, and returns the wallet URI plus the
/// serializable pending session. Never polls `/connect/token/{state}.jwt`.
pub async fn prepare_redirect_connect_request(
    http: &dyn RelayHttp,
    params: PrepareRedirectConnectParams,
) -> Result<PreparedRedirectConnect, RedirectError> {
    if params
        .cancellation
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
    {
        return Err(ConnectTransportError::Cancelled.into());
    }
    let PrepareRedirectConnectParams {
        app_name,
        app_icon,
        application_id,
        client_metadata,
        authentication,
        permission_requests,
        requested_session_ttl_seconds,
        expected_provider_did,
        supported_did_methods,
        connect_server_url,
        wallet_uri,
        redirect_uri,
        delegate_did,
        request_type,
        on_authentication_request,
        timeout,
        cancellation,
    } = params;
    let callback_url = concatenate_url(&connect_server_url, "callback")?;
    let mut request_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *request_key)
        .map_err(|_| RedirectError::Invalid("request key generation failed"))?;
    let profile_request_key = request_key.clone();
    let profile_redirect_uri = redirect_uri.clone();
    let assembled = create_and_seal_connect_request(
        ConnectRequestInput {
            app_name,
            app_icon,
            application_id,
            client_metadata,
            authentication,
            permission_requests,
            requested_session_ttl_seconds,
            delegate_did,
            request_type,
            expected_provider_did: expected_provider_did.clone(),
            supported_did_methods,
        },
        |_state| {
            Ok(ConnectRequestProfile {
                encryption: RequestProfileEncryption::Dir {
                    request_key: profile_request_key,
                },
                reply: ReplyDescriptor::Redirect {
                    callback_url,
                    redirect_uri: profile_redirect_uri,
                },
            })
        },
        on_authentication_request.as_ref(),
    )
    .await?;
    if cancellation
        .as_ref()
        .is_some_and(CancellationToken::is_cancelled)
    {
        return Err(ConnectTransportError::Cancelled.into());
    }
    let handoff = push_par_request(
        http,
        &connect_server_url,
        &wallet_uri,
        &assembled.request_jwe,
        &request_key,
        timeout.unwrap_or(RELAY_HTTP_TIMEOUT),
        cancellation.as_ref(),
    )
    .await?;
    let pending_session = PendingRedirectConnectSession {
        client_did: assembled.client_did,
        response_private_key: assembled.response_private_key,
        nonce: assembled.nonce,
        state: assembled.state,
        connect_server_url,
        redirect_uri,
        request: assembled.request,
        expected_provider_did,
        created_at_ms: now_unix_millis(),
    };
    Ok(PreparedRedirectConnect {
        wallet_uri: handoff.wallet_uri,
        request_uri: handoff.request_uri,
        expires_in: handoff.expires_in,
        pending_session,
    })
}

/// Options shared by [`complete_redirect_connect`] and
/// [`complete_redirect_authentication`].
pub struct CompleteRedirectOptions {
    /// Pending session persisted before navigating to the wallet.
    pub pending_session: PendingRedirectConnectSession,
    /// Full return URL carrying `#enbox_state=...&enbox_key=...` (or
    /// `#enbox_error=denied`).
    pub return_url: String,
    /// Host HTTP client used for the token fetch and completion marker.
    pub http: Arc<dyn RelayHttp>,
    /// Local delegate credentials re-supplied from the vault when completing
    /// a `refresh` redirect.
    pub local_delegate_portable_did: Option<PortableDid>,
    /// Optional provider DID guard that must agree with the pending session.
    pub expected_provider_did: Option<String>,
    /// DID resolver used to verify an owner authentication proof.
    pub authentication_resolver: Option<Arc<dyn DidResolver>>,
    /// Per-request HTTP timeout; defaults to the relay's 30 s budget.
    pub timeout: Option<Duration>,
    /// Maximum session lifetime; defaults to
    /// [`DEFAULT_REDIRECT_SESSION_MAX_AGE_MS`].
    pub max_session_age_ms: Option<i64>,
}

enum RedirectOutcome {
    Connect(ConnectResult),
    Authentication(ConnectAuthenticationResult),
}

enum TokenAttempt {
    Token(String),
    Status(u16),
    Error(ConnectTransportError),
}

fn notify_redirect_complete(http: Arc<dyn RelayHttp>, connect_server_url: String, state: String) {
    tokio::spawn(async move {
        let _ = post_relay_complete(
            http.as_ref(),
            &connect_server_url,
            &state,
            RELAY_HTTP_TIMEOUT,
            None,
        )
        .await;
    });
}

fn assert_pending_redirect_session_mode(
    session: &PendingRedirectConnectSession,
    authentication_only: bool,
) -> Result<(), RedirectError> {
    let is_authentication = session.request.request_type == Some(ConnectRequestType::Authenticate);
    if !authentication_only {
        if is_authentication {
            return Err(RedirectError::Invalid(
                "use completeRedirectAuthentication() for an authentication-only redirect session.",
            ));
        }
        return Ok(());
    }
    if !is_authentication || session.request.authentication.is_none() {
        return Err(ConnectAuthenticationFailure::InvalidRequest.into());
    }
    Ok(())
}

fn validate_redirect_return(
    options: &CompleteRedirectOptions,
    now_ms: i64,
) -> Result<RedirectReturnPayload, RedirectError> {
    let session = &options.pending_session;
    let max_session_age_ms = options
        .max_session_age_ms
        .unwrap_or(DEFAULT_REDIRECT_SESSION_MAX_AGE_MS);
    if is_pending_redirect_session_expired(session, now_ms, max_session_age_ms) {
        return Err(RedirectError::Invalid(
            "pending redirect session has expired.",
        ));
    }
    let Some(parsed) = parse_redirect_return_uri(&options.return_url)? else {
        return Err(RedirectError::Invalid(
            "return URL does not contain Enbox redirect parameters.",
        ));
    };
    let parsed_return_url = url::Url::parse(&options.return_url)
        .map_err(|_| RedirectError::Invalid("return URL is not a valid URL."))?;
    let expected_return_url = url::Url::parse(&session.redirect_uri).map_err(|_| {
        RedirectError::Invalid("pending redirect `redirectUri` is not a valid URL.")
    })?;
    let pre_hash = options
        .return_url
        .split('#')
        .next()
        .unwrap_or(&options.return_url);
    if parsed_return_url.origin().ascii_serialization()
        != expected_return_url.origin().ascii_serialization()
        || parsed_return_url.path() != expected_return_url.path()
        || pre_hash.contains('?')
    {
        return Err(RedirectError::Invalid(
            "redirect return URL does not match the requested `redirectUri`.",
        ));
    }
    if parsed.state() != session.state {
        return Err(RedirectError::Invalid(
            "redirect return `enbox_state` does not match the pending session.",
        ));
    }
    Ok(parsed)
}

fn resolve_expected_provider_did(
    session: &PendingRedirectConnectSession,
    expected_provider_did: Option<&str>,
) -> Result<Option<String>, RedirectError> {
    if let (Some(expected), Some(pending)) = (
        expected_provider_did,
        session.expected_provider_did.as_deref(),
    ) {
        if expected != pending {
            return Err(RedirectError::Invalid(
                "`expectedProviderDid` does not match the pending redirect session.",
            ));
        }
    }
    Ok(expected_provider_did
        .or(session.expected_provider_did.as_deref())
        .map(str::to_string))
}

fn assert_refresh_delegate_matches(
    session: &PendingRedirectConnectSession,
    local_delegate: Option<&PortableDid>,
) -> Result<(), RedirectError> {
    match (&session.request.delegate_did, local_delegate) {
        (Some(delegate_did), Some(local)) if &local.uri == delegate_did => Ok(()),
        (Some(_), _) => Err(RedirectError::Invalid(
            "completing a refresh redirect requires the matching `localDelegatePortableDid`.",
        )),
        (None, Some(_)) => Err(RedirectError::Invalid(
            "`localDelegatePortableDid` must only be supplied when completing a refresh redirect.",
        )),
        (None, None) => Ok(()),
    }
}

async fn try_fetch_redirect_token_attempt(
    http: &dyn RelayHttp,
    token_url: &str,
    timeout: Duration,
) -> Result<TokenAttempt, RedirectError> {
    let response = match send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Get,
            url: token_url.to_string(),
            headers: Vec::new(),
            body: None,
            follow_redirects: true,
            timeout,
        },
        None,
    )
    .await
    {
        Ok(response) => response,
        Err(error) => return Ok(TokenAttempt::Error(error)),
    };
    if response.is_success() && response.status != 204 {
        let body = String::from_utf8_lossy(&response.body).into_owned();
        if !body.is_empty() {
            return Ok(TokenAttempt::Token(body));
        }
        return Ok(TokenAttempt::Status(response.status));
    }
    if !RETRYABLE_TOKEN_HTTP_STATUSES.contains(&response.status) {
        return Err(RedirectError::TokenHttp {
            status: response.status,
        });
    }
    Ok(TokenAttempt::Status(response.status))
}

/// Fetches the single-use relay token once on redirect return, retrying only
/// transient propagation failures (three attempts, 250 ms backoff, shared
/// deadline).
async fn fetch_redirect_token_once(
    http: &dyn RelayHttp,
    connect_server_url: &str,
    state: &str,
    timeout: Duration,
) -> Result<String, RedirectError> {
    let encoded_state = encode_relay_state(state)?;
    let token_url = concatenate_url(connect_server_url, &format!("token/{encoded_state}.jwt"))?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_status: Option<u16> = None;
    let mut last_error: Option<ConnectTransportError> = None;
    for attempt in 0..3 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let attempt_timeout = remaining.max(Duration::from_millis(1));
        match try_fetch_redirect_token_attempt(http, &token_url, attempt_timeout).await? {
            TokenAttempt::Token(token) => return Ok(token),
            TokenAttempt::Error(error) => {
                last_error = Some(error);
                last_status = None;
            }
            TokenAttempt::Status(status) => {
                last_status = Some(status);
                last_error = None;
            }
        }
        if attempt < 2 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let backoff = remaining.min(Duration::from_millis(250));
            if backoff.is_zero() {
                break;
            }
            tokio::time::sleep(backoff).await;
        }
    }
    if let Some(error) = last_error {
        return Err(RedirectError::Transport(error));
    }
    if let Some(status) = last_status {
        if status != 204 && status != 404 && !(200..300).contains(&status) {
            return Err(RedirectError::TokenHttp { status });
        }
    }
    Err(RedirectError::TokenNotFound)
}

fn sealed_delegate_from_portable(
    portable: &PortableDid,
) -> Result<SealedDelegateDid, RedirectError> {
    let document = serde_json::to_value(&portable.document)
        .map_err(|_| RedirectError::Invalid("delegate document must serialize"))?;
    let metadata = serde_json::to_value(&portable.metadata)
        .map_err(|_| RedirectError::Invalid("delegate metadata must serialize"))?;
    let private_keys = match &portable.private_keys {
        Some(keys) => Some(
            keys.iter()
                .map(serde_json::to_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| RedirectError::Invalid("delegate private keys must serialize"))?,
        ),
        None => None,
    };
    SealedDelegateDid::new(portable.uri.clone(), document, metadata, private_keys)
        .map_err(RedirectError::Protocol)
}

async fn complete_redirect_flow(
    options: &CompleteRedirectOptions,
    authentication_only: bool,
    now_ms: i64,
) -> Result<Option<RedirectOutcome>, RedirectError> {
    let session = &options.pending_session;
    assert_pending_redirect_session_mode(session, authentication_only)?;
    let parsed = validate_redirect_return(options, now_ms)?;
    let effective_expected_provider_did =
        resolve_expected_provider_did(session, options.expected_provider_did.as_deref())?;
    if !authentication_only {
        assert_refresh_delegate_matches(session, options.local_delegate_portable_did.as_ref())?;
    }
    let RedirectReturnPayload::Response {
        response_secret, ..
    } = parsed
    else {
        return Ok(None);
    };
    let token = fetch_redirect_token_once(
        options.http.as_ref(),
        &session.connect_server_url,
        &session.state,
        options.timeout.unwrap_or(RELAY_HTTP_TIMEOUT),
    )
    .await?;
    if token == CONNECT_DENIED_TOKEN {
        return Ok(None);
    }
    let expected = ExpectedResponse {
        client_did: &session.client_did,
        nonce: &session.nonce,
        state: &session.state,
        provider_did: effective_expected_provider_did.as_deref(),
        handshake_key: None,
    };
    if authentication_only {
        let response = open_authentication_response(
            &token,
            &session.response_private_key,
            &expected,
            Some(&response_secret),
            now_unix_seconds(),
        )?;
        let authentication = verify_response_authentication(
            &session.request,
            Some(&response.authentication_proof),
            &response.provider_did,
            options.authentication_resolver.as_deref(),
        )
        .await?;
        let Some(authentication) = authentication else {
            return Err(ConnectAuthenticationFailure::InvalidProof.into());
        };
        notify_redirect_complete(
            options.http.clone(),
            session.connect_server_url.clone(),
            session.state.clone(),
        );
        return Ok(Some(RedirectOutcome::Authentication(
            ConnectAuthenticationResult {
                connected_did: response.provider_did,
                authentication,
            },
        )));
    }
    let response = open_response(
        &token,
        &session.response_private_key,
        &expected,
        Some(&response_secret),
        now_unix_seconds(),
    )?;
    if response.authentication_proof.is_some() {
        return Err(RedirectError::Client(
            ConnectClientError::UnexpectedAuthenticationProof,
        ));
    }
    let delegate_portable_did = match &options.local_delegate_portable_did {
        Some(local) => {
            if response.delegate_did != local.uri {
                return Err(RedirectError::Client(
                    ConnectClientError::DelegateMismatch {
                        actual: response.delegate_did.clone(),
                        expected: local.uri.clone(),
                    },
                ));
            }
            sealed_delegate_from_portable(local)?
        }
        None => response.delegate_portable_did.ok_or(RedirectError::Client(
            ConnectClientError::MissingDelegatePortableDid,
        ))?,
    };
    notify_redirect_complete(
        options.http.clone(),
        session.connect_server_url.clone(),
        session.state.clone(),
    );
    Ok(Some(RedirectOutcome::Connect(ConnectResult {
        delegate_portable_did,
        delegate_grants: response.delegate_grants,
        connected_did: response.provider_did,
        session_revocations: response.session_revocations,
    })))
}

/// Phase 2 of the same-device redirect connect flow (delegation / combined):
/// parses `enbox_state` + `enbox_key` (or `enbox_error=denied`) from
/// `return_url`, fetches the single-use response JWE from the relay, opens it
/// with both the pending response private key and the fragment secret, and
/// resolves the delegate portable DID. Returns `None` on denial. Fires the
/// completion marker best-effort after a successful open.
pub async fn complete_redirect_connect(
    options: CompleteRedirectOptions,
    now_ms: i64,
) -> Result<Option<ConnectResult>, RedirectError> {
    match complete_redirect_flow(&options, false, now_ms).await? {
        Some(RedirectOutcome::Connect(result)) => Ok(Some(result)),
        Some(RedirectOutcome::Authentication(_)) => unreachable!("connect flow yields delegation"),
        None => Ok(None),
    }
}

/// Phase 2 of the same-device redirect connect flow (authentication-only).
/// Returns `None` on denial.
pub async fn complete_redirect_authentication(
    options: CompleteRedirectOptions,
    now_ms: i64,
) -> Result<Option<ConnectAuthenticationResult>, RedirectError> {
    match complete_redirect_flow(&options, true, now_ms).await? {
        Some(RedirectOutcome::Authentication(result)) => Ok(Some(result)),
        Some(RedirectOutcome::Connect(_)) => {
            unreachable!("authentication flow yields an authentication result")
        }
        None => Ok(None),
    }
}

/// Generates a fresh 256-bit (32-byte), non-zero redirect response secret.
pub fn generate_redirect_response_secret() -> Result<Zeroizing<[u8; 32]>, RedirectError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *secret)
        .map_err(|_| RedirectError::Invalid("response secret generation failed"))?;
    validate_response_secret(&secret[..])?;
    Ok(secret)
}

/// Advisory flag for the wallet consent UI: whether `redirect_uri` is
/// explicitly allowlisted by the manifest published at its origin's
/// `/.well-known/enbox-app`. Any manifest failure yields `false`.
pub async fn verify_redirect_uri_manifest(http: &dyn RelayHttp, redirect_uri: &str) -> bool {
    if validate_redirect_uri(redirect_uri).is_err() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(redirect_uri) else {
        return false;
    };
    let origin = parsed.origin().ascii_serialization();
    let manifest = fetch_connect_app_manifest(http, &origin).await;
    is_redirect_uri_verified_in_manifest(redirect_uri, manifest.as_ref())
}

/// The wallet's decision for an opened redirect request.
pub enum RedirectWalletDecision {
    /// Approve a delegation or combined request.
    Approved(ConnectApproval),
    /// Approve an authentication-only request with the owner proof.
    Authenticated(String),
    /// Deny the request.
    Denied,
}

/// Wallet-side redirect response: seals the approved response (or the literal
/// `DENIED` token) with the redirect channel binding — a fresh 256-bit
/// `responseSecret` and never a handshake key — posts it to the request's
/// `callbackUrl`, and builds the fragment-only return URI. Returns the return
/// URI for the wallet to navigate to.
pub async fn respond_to_redirect_request(
    http: &dyn RelayHttp,
    request: &ConnectRequest,
    provider_did: &str,
    response_signer: &JwtSigner,
    decision: RedirectWalletDecision,
    now_unix_seconds: i64,
) -> Result<String, RedirectError> {
    let ReplyDescriptor::Redirect {
        callback_url,
        redirect_uri,
    } = &request.reply
    else {
        return Err(RedirectError::Invalid(
            "wallet redirect helper requires a redirect request",
        ));
    };
    let response_secret = match decision {
        RedirectWalletDecision::Denied => None,
        _ => Some(generate_redirect_response_secret()?),
    };
    let id_token = match decision {
        RedirectWalletDecision::Denied => CONNECT_DENIED_TOKEN.to_string(),
        RedirectWalletDecision::Approved(approval) => {
            let secret = response_secret.as_ref().expect("secret generated");
            ConnectProvider::seal_approved_response(
                request,
                provider_did,
                approval,
                response_signer,
                None,
                Some(&**secret),
                now_unix_seconds,
            )?
        }
        RedirectWalletDecision::Authenticated(proof) => {
            let secret = response_secret.as_ref().expect("secret generated");
            ConnectProvider::seal_authentication_response(
                request,
                provider_did,
                &proof,
                response_signer,
                None,
                Some(&**secret),
                now_unix_seconds,
            )?
        }
    };
    post_relay_response(http, callback_url, &request.state, &id_token).await?;
    let secret_slice = response_secret.as_ref().map(|secret| &secret[..]);
    build_redirect_return_uri(redirect_uri, &request.state, secret_slice)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use ssi_dids_core::Document;
    use ssi_jwk::JWK;
    use tokio::sync::Notify;

    use super::*;
    use crate::agent::{DidMetadata, PortableDid};
    use crate::connect::client::{random_token, OnAuthenticationRequest};
    use crate::connect::envelope::{
        now_unix_seconds, open_request, seal_response, ConnectRequestDecryption,
    };
    use crate::connect::jwt::JwtSigner;
    use crate::connect::owner_authentication::{
        create_owner_authentication_proof, OwnerAuthenticationSigner,
        PrepareOwnerAuthenticationProofParams, SigningAlgorithm,
    };
    use crate::connect::provider::{ConnectApproval, ConnectProvider};
    use crate::connect::transport::{RelayHttpFuture, RelayHttpResponse, RELAY_HTTP_TIMEOUT};
    use crate::connect::types::{ConnectResponse, ReplyDescriptor};
    use crate::connect::uri::parse_wallet_connect_uri;

    const REDIRECT_URI: &str = "https://app.example/connect/callback";

    type Responder = Box<
        dyn Fn(&RelayHttpRequest) -> Result<RelayHttpResponse, ConnectTransportError> + Send + Sync,
    >;

    struct FakeHttp {
        calls: std::sync::Mutex<Vec<RelayHttpRequest>>,
        responder: Responder,
    }

    impl FakeHttp {
        fn new(
            responder: impl Fn(&RelayHttpRequest) -> Result<RelayHttpResponse, ConnectTransportError>
                + Send
                + Sync
                + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                calls: std::sync::Mutex::new(Vec::new()),
                responder: Box::new(responder),
            })
        }
    }

    impl RelayHttp for FakeHttp {
        fn request<'a>(
            &'a self,
            request: RelayHttpRequest,
        ) -> RelayHttpFuture<'a, Result<RelayHttpResponse, ConnectTransportError>> {
            self.calls.lock().unwrap().push(request.clone());
            let result = (self.responder)(&request);
            Box::pin(async move { result })
        }
    }

    fn response(status: u16, body: &str) -> RelayHttpResponse {
        RelayHttpResponse {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn secret(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    // Covers: ENBOX-CONNECT-012
    #[test]
    fn round_trips_state_secret_and_denial_through_the_fragment() {
        let response_secret = secret(7);
        let state = "state_abc";
        let return_url =
            build_redirect_return_uri(REDIRECT_URI, state, Some(&response_secret)).unwrap();
        let parsed_url = url::Url::parse(&return_url).unwrap();
        assert_eq!(parsed_url.query(), None);
        let hash = parsed_url.fragment().unwrap();
        assert!(hash.contains("enbox_state="));
        assert!(hash.contains("enbox_key="));
        assert_eq!(
            parse_redirect_return_uri(&return_url).unwrap(),
            Some(RedirectReturnPayload::Response {
                state: state.to_string(),
                response_secret: Zeroizing::new(response_secret),
            })
        );

        let denied_url = build_redirect_return_uri(REDIRECT_URI, state, None).unwrap();
        assert_eq!(
            parse_redirect_return_uri(&denied_url).unwrap(),
            Some(RedirectReturnPayload::Denied {
                state: state.to_string(),
            })
        );

        for no_params in [
            "https://app.example/callback",
            "https://app.example/callback#section=1",
            "https://app.example/callback?enbox_state=abc&enbox_key=xyz",
            "not-a-url",
        ] {
            assert_eq!(
                parse_redirect_return_uri(no_params).unwrap(),
                None,
                "{no_params}"
            );
        }
        // A secret in the query string is not a valid fragment return.
        assert_eq!(
            parse_redirect_return_uri(&format!(
                "https://app.example/callback?enbox_key={}",
                b64u_encode(&response_secret)
            ))
            .unwrap(),
            None
        );
    }

    // Covers: ENBOX-CONNECT-012
    #[test]
    fn rejects_malformed_return_uris_and_secrets() {
        let valid_encoded_key = b64u_encode(&secret(9));
        assert!(build_redirect_return_uri(REDIRECT_URI, "", Some(&secret(7))).is_err());
        assert!(build_redirect_return_uri(REDIRECT_URI, "abc", Some(&[7u8; 16])).is_err());
        assert!(build_redirect_return_uri(REDIRECT_URI, "abc", Some(&[0u8; 32])).is_err());
        assert!(build_redirect_return_uri("not-a-uri", "abc", Some(&secret(7))).is_err());

        let bad_cases: Vec<(String, &str)> = vec![
            (
                format!("{REDIRECT_URI}#enbox_key={valid_encoded_key}"),
                "missing `enbox_state`",
            ),
            (
                format!("{REDIRECT_URI}#enbox_state=abc"),
                "missing `enbox_key`",
            ),
            (
                format!("{REDIRECT_URI}#enbox_state=abc&enbox_key=xyz&enbox_error=denied"),
                "cannot carry both",
            ),
            (
                format!("{REDIRECT_URI}#enbox_state=abc&enbox_error=unknown"),
                "unsupported redirect return error",
            ),
            (
                format!(
                    "{REDIRECT_URI}#enbox_state=abc&enbox_key={}",
                    b64u_encode(&[7u8; 16])
                ),
                "canonical 32-byte base64url",
            ),
            (
                format!("{REDIRECT_URI}#enbox_state=abc&enbox_key=***not-b64***"),
                "canonical 32-byte base64url",
            ),
            (
                format!("{REDIRECT_URI}#enbox_state=a&enbox_state=b&enbox_key={valid_encoded_key}"),
                "duplicate Enbox parameters",
            ),
            (
                format!(
                    "{REDIRECT_URI}#enbox_state=abc&enbox_key={}9",
                    &valid_encoded_key[..42]
                ),
                "canonical 32-byte base64url",
            ),
            (
                format!(
                    "{REDIRECT_URI}#enbox_state=abc&enbox_key={}",
                    b64u_encode(&[0u8; 32])
                ),
                "must not be all zeros",
            ),
        ];
        for (uri, expected) in bad_cases {
            let error = parse_redirect_return_uri(&uri).unwrap_err();
            assert!(error.to_string().contains(expected), "{uri}: {error}");
        }
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn fetches_manifest_and_filters_cross_origin_or_invalid_entries() {
        let http = FakeHttp::new(|request| {
            assert_eq!(request.method, RelayHttpMethod::Get);
            assert_eq!(request.timeout, APP_MANIFEST_TIMEOUT);
            assert!(
                !request.follow_redirects,
                "manifest fetch must not follow redirects"
            );
            Ok(response(
                200,
                &serde_json::json!({
                    "redirectUris": [
                        "https://app.example",
                        "https://app.example/connect/callback",
                        "https://evil.example/steal",
                        "https://app.example/callback?next=evil",
                        42
                    ]
                })
                .to_string(),
            ))
        });

        let manifest = fetch_connect_app_manifest(http.as_ref(), "https://app.example")
            .await
            .expect("manifest");
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].url,
            format!("https://app.example{APP_MANIFEST_WELL_KNOWN_PATH}")
        );
        assert_eq!(calls[0].timeout, Duration::from_secs(5));
        assert_eq!(
            manifest.redirect_uris,
            vec![
                "https://app.example/".to_string(),
                "https://app.example/connect/callback".to_string()
            ]
        );

        assert!(is_redirect_uri_verified_in_manifest(
            "https://app.example",
            Some(&manifest)
        ));
        assert!(is_redirect_uri_verified_in_manifest(
            "https://app.example/",
            Some(&manifest)
        ));
        assert!(is_redirect_uri_verified_in_manifest(
            "https://app.example/connect/callback",
            Some(&manifest)
        ));
        assert!(!is_redirect_uri_verified_in_manifest(
            "https://app.example/other",
            Some(&manifest)
        ));
        assert!(!is_redirect_uri_verified_in_manifest(
            "https://evil.example/steal",
            Some(&manifest)
        ));
        assert!(!is_redirect_uri_verified_in_manifest(
            "not-a-url",
            Some(&manifest)
        ));
        assert!(!is_redirect_uri_verified_in_manifest(
            "https://app.example/connect/callback",
            None
        ));
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn manifest_failures_return_none_without_fetching_unsafe_origins() {
        let unused = FakeHttp::new(|_| panic!("must not fetch"));
        assert!(fetch_connect_app_manifest(unused.as_ref(), "not-a-url")
            .await
            .is_none());
        assert!(
            fetch_connect_app_manifest(unused.as_ref(), "https://app.example/with-path")
                .await
                .is_none()
        );
        assert!(
            fetch_connect_app_manifest(unused.as_ref(), "http://app.example")
                .await
                .is_none()
        );
        assert!(unused.calls.lock().unwrap().is_empty());

        for status in [302, 404, 500] {
            let http = FakeHttp::new(move |_| Ok(response(status, "nope")));
            assert!(
                fetch_connect_app_manifest(http.as_ref(), "https://app.example")
                    .await
                    .is_none(),
                "status {status}"
            );
        }

        let failing = FakeHttp::new(|_| Err(ConnectTransportError::HttpTimeout));
        assert!(
            fetch_connect_app_manifest(failing.as_ref(), "https://app.example")
                .await
                .is_none()
        );

        let not_array = FakeHttp::new(|_| Ok(response(200, r#"{"redirectUris":"nope"}"#)));
        assert!(
            fetch_connect_app_manifest(not_array.as_ref(), "https://app.example")
                .await
                .is_none()
        );

        let oversized_body = FakeHttp::new(|_| {
            let mut body = String::from(r#"{"redirectUris":["#);
            body.push_str(&" ".repeat(MAX_APP_MANIFEST_BYTES + 1));
            body.push_str("]}");
            Ok(response(200, &body))
        });
        assert!(
            fetch_connect_app_manifest(oversized_body.as_ref(), "https://app.example")
                .await
                .is_none()
        );

        let oversized_header = FakeHttp::new(|_| {
            Ok(RelayHttpResponse {
                status: 200,
                headers: vec![(
                    "Content-Length".to_string(),
                    (MAX_APP_MANIFEST_BYTES + 1).to_string(),
                )],
                body: br#"{"redirectUris":[]}"#.to_vec(),
            })
        });
        assert!(
            fetch_connect_app_manifest(oversized_header.as_ref(), "https://app.example")
                .await
                .is_none()
        );

        let too_many = FakeHttp::new(|_| {
            let uris: Vec<String> = (0..MAX_APP_MANIFEST_REDIRECT_URIS + 1)
                .map(|index| format!("\"https://app.example/{index}\""))
                .collect();
            Ok(response(
                200,
                &format!("{{\"redirectUris\":[{}]}}", uris.join(",")),
            ))
        });
        assert!(
            fetch_connect_app_manifest(too_many.as_ref(), "https://app.example")
                .await
                .is_none()
        );
        // The relay timeout constant is untouched by the 5 s manifest budget.
        assert!(RELAY_HTTP_TIMEOUT > APP_MANIFEST_TIMEOUT);
    }

    const CONNECT_SERVER_URL: &str = "https://relay.example/connect";
    const WALLET_URI: &str = "https://wallet.example/connect/app";
    const REQUEST_URI: &str = "https://relay.example/connect/authorize/req-1.jwt";

    fn par_response() -> RelayHttpResponse {
        RelayHttpResponse {
            status: 201,
            headers: Vec::new(),
            body: serde_json::json!({
                "request_uri": REQUEST_URI,
                "expires_in": 600
            })
            .to_string()
            .into_bytes(),
        }
    }

    fn base_prepare_params() -> PrepareRedirectConnectParams {
        PrepareRedirectConnectParams {
            app_name: "Mobile App".to_string(),
            app_icon: None,
            application_id: None,
            client_metadata: None,
            authentication: None,
            permission_requests: Vec::new(),
            requested_session_ttl_seconds: None,
            expected_provider_did: None,
            supported_did_methods: None,
            connect_server_url: CONNECT_SERVER_URL.to_string(),
            wallet_uri: WALLET_URI.to_string(),
            redirect_uri: REDIRECT_URI.to_string(),
            delegate_did: None,
            request_type: None,
            on_authentication_request: None,
            timeout: None,
            cancellation: None,
        }
    }

    fn par_http() -> Arc<FakeHttp> {
        FakeHttp::new(|request| {
            assert_eq!(request.method, RelayHttpMethod::Post);
            assert_eq!(request.url, format!("{CONNECT_SERVER_URL}/par"));
            Ok(par_response())
        })
    }

    fn open_pushed_request(http: &FakeHttp, wallet_uri: &str) -> ConnectRequest {
        let calls = http.calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "only the PAR push runs while away");
        let body: Value = serde_json::from_slice(calls[0].body.as_deref().unwrap()).unwrap();
        let wallet_params = parse_wallet_connect_uri(wallet_uri).expect("wallet URI parses");
        assert_eq!(wallet_params.request_uri, REQUEST_URI);
        open_request(
            body["request"].as_str().unwrap(),
            &ConnectRequestDecryption::Dir {
                request_key: &wallet_params.encryption_key,
            },
        )
        .unwrap()
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn prepare_pushes_par_and_builds_a_redirect_pending_session() {
        let http = par_http();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        assert_eq!(prepared.request_uri, REQUEST_URI);
        assert_eq!(prepared.pending_session.redirect_uri, REDIRECT_URI);
        assert_eq!(
            prepared.pending_session.connect_server_url,
            CONNECT_SERVER_URL
        );
        assert!(prepared.pending_session.created_at_ms > 0);

        let request = open_pushed_request(http.as_ref(), &prepared.wallet_uri);
        assert_eq!(
            request.reply,
            ReplyDescriptor::Redirect {
                callback_url: format!("{CONNECT_SERVER_URL}/callback"),
                redirect_uri: REDIRECT_URI.to_string(),
            }
        );
        assert_eq!(request.client_did, prepared.pending_session.client_did);
        assert_eq!(request.state, prepared.pending_session.state);
        assert_eq!(request.nonce, prepared.pending_session.nonce);

        let session_json = serde_json::to_string(&prepared.pending_session).unwrap();
        assert!(!session_json.contains("requestJwe"));
        assert!(session_json.contains("createdAt"));
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn prepare_refresh_keeps_delegate_private_keys_out_of_the_pending_session() {
        let http = par_http();
        let mut params = base_prepare_params();
        params.request_type = Some(ConnectRequestType::Refresh);
        params.delegate_did = Some("did:jwk:local-delegate".to_string());
        params.expected_provider_did = Some("did:example:provider".to_string());
        let prepared = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap();
        assert_eq!(
            prepared.pending_session.expected_provider_did.as_deref(),
            Some("did:example:provider")
        );

        let request = open_pushed_request(http.as_ref(), &prepared.wallet_uri);
        assert_eq!(
            request.delegate_did.as_deref(),
            Some("did:jwk:local-delegate")
        );
        assert_eq!(request.request_type, Some(ConnectRequestType::Refresh));
        assert_eq!(
            request.expected_provider_did.as_deref(),
            Some("did:example:provider")
        );

        let session_json = serde_json::to_string(&prepared.pending_session).unwrap();
        assert!(!session_json.contains("privateKeys"));
        let encoded_private =
            b64u_encode(&*prepared.pending_session.response_private_key.d_bytes());
        assert!(!format!("{:?}", prepared.pending_session).contains(&encoded_private));
    }

    // Covers: ENBOX-CONNECT-012, ENBOX-CONNECT-013
    #[tokio::test]
    async fn prepare_runs_the_authentication_hook_before_pushing_par() {
        let events = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let http = FakeHttp::new({
            let events = events.clone();
            move |_| {
                events.lock().unwrap().push("par");
                Ok(par_response())
            }
        });
        let mut params = base_prepare_params();
        params.request_type = Some(ConnectRequestType::Authenticate);
        params.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://app.example".to_string(),
            challenge: random_token(),
        });
        let hook_events = events.clone();
        let hook: OnAuthenticationRequest = Arc::new(move |request: &ConnectRequest| {
            assert_eq!(request.request_type, Some(ConnectRequestType::Authenticate));
            hook_events.lock().unwrap().push("register");
            Ok(())
        });
        params.on_authentication_request = Some(hook);
        let prepared = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap();
        assert_eq!(*events.lock().unwrap(), vec!["register", "par"]);
        assert_eq!(
            prepared.pending_session.request.request_type,
            Some(ConnectRequestType::Authenticate)
        );

        let events = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let http = FakeHttp::new({
            let events = events.clone();
            move |_| {
                events.lock().unwrap().push("par");
                Ok(par_response())
            }
        });
        let mut params = base_prepare_params();
        params.request_type = Some(ConnectRequestType::Authenticate);
        params.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://app.example".to_string(),
            challenge: random_token(),
        });
        let hook_events = events.clone();
        params.on_authentication_request = Some(Arc::new(move |_: &ConnectRequest| {
            hook_events.lock().unwrap().push("register-fail");
            Err(ConnectClientError::Callback(
                "registration store unavailable".to_string(),
            ))
        }));
        let error = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("registration store unavailable"));
        assert_eq!(*events.lock().unwrap(), vec!["register-fail"]);
        assert!(http.calls.lock().unwrap().is_empty());
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn prepare_rejects_invalid_redirect_uri_and_a_pre_aborted_request() {
        let http = FakeHttp::new(|_| panic!("must not push PAR"));
        let mut params = base_prepare_params();
        params.redirect_uri = format!("{REDIRECT_URI}?bad=1");
        let error = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("redirectUri"), "{error}");
        assert_eq!(error.code(), "invalid_request");

        let mut params = base_prepare_params();
        params.request_type = Some(ConnectRequestType::Authenticate);
        params.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://app.example".to_string(),
            challenge: random_token(),
        });
        params.redirect_uri = format!("{REDIRECT_URI}?bad=1");
        let error = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "invalid_request");
        assert!(http.calls.lock().unwrap().is_empty());

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let unused = FakeHttp::new(|_| panic!("must not fetch"));
        let mut params = base_prepare_params();
        params.cancellation = Some(cancellation);
        let error = prepare_redirect_connect_request(unused.as_ref(), params)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "cancelled");
        assert!(unused.calls.lock().unwrap().is_empty());
    }

    fn session_with_created_at(created_at_ms: i64) -> PendingRedirectConnectSession {
        let response_private_key = X25519PrivateJwk::from_bytes([7u8; 32]);
        PendingRedirectConnectSession {
            client_did: "did:jwk:client".to_string(),
            response_private_key: response_private_key.clone(),
            nonce: "nonce".to_string(),
            state: "state_1".to_string(),
            connect_server_url: CONNECT_SERVER_URL.to_string(),
            redirect_uri: REDIRECT_URI.to_string(),
            request: serde_json::from_value(serde_json::json!({
                "clientDid": "did:jwk:client",
                "appName": "App",
                "permissionRequests": [],
                "supportedDidMethods": ["did:jwk"],
                "nonce": "nonce",
                "state": "state_1",
                "responseKey": response_private_key.to_public().to_value(),
                "reply": {"mode": "post_message"}
            }))
            .unwrap(),
            expected_provider_did: None,
            created_at_ms,
        }
    }

    // Covers: ENBOX-CONNECT-012
    #[test]
    fn pending_redirect_session_expiry_covers_age_and_future_skew() {
        let created = 1_700_000_000_000;
        let session = session_with_created_at(created);
        assert!(!is_pending_redirect_session_expired(
            &session,
            created + 1_000,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
        assert!(!is_pending_redirect_session_expired(
            &session,
            created + DEFAULT_REDIRECT_SESSION_MAX_AGE_MS,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
        assert!(is_pending_redirect_session_expired(
            &session,
            created + DEFAULT_REDIRECT_SESSION_MAX_AGE_MS + 1,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
        assert!(!is_pending_redirect_session_expired(
            &session,
            created - 60_000,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
        assert!(is_pending_redirect_session_expired(
            &session,
            created - 60_001,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
        assert!(is_pending_redirect_session_expired(
            &session_with_created_at(i64::MAX),
            0,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
        assert!(is_pending_redirect_session_expired(
            &session_with_created_at(i64::MIN),
            0,
            DEFAULT_REDIRECT_SESSION_MAX_AGE_MS
        ));
    }

    enum TokenAnswer {
        Body(String),
        Status(u16),
        Error(ConnectTransportError),
    }

    #[derive(Default)]
    struct RedirectRelayState {
        request_jwe: String,
        token_answers: VecDeque<TokenAnswer>,
        callback_tokens: Vec<String>,
        token_gets: usize,
        complete_posts: usize,
    }

    struct RedirectRelay {
        http: Arc<FakeHttp>,
        state: Arc<std::sync::Mutex<RedirectRelayState>>,
        complete_notify: Arc<Notify>,
    }

    impl RedirectRelay {
        fn new() -> Self {
            let state = Arc::new(std::sync::Mutex::new(RedirectRelayState::default()));
            let complete_notify = Arc::new(Notify::new());
            let responder_state = state.clone();
            let responder_notify = complete_notify.clone();
            let http = FakeHttp::new(move |request| {
                if request.url == format!("{CONNECT_SERVER_URL}/par") {
                    let body: Value =
                        serde_json::from_slice(request.body.as_deref().unwrap()).unwrap();
                    responder_state.lock().unwrap().request_jwe =
                        body["request"].as_str().unwrap().to_string();
                    Ok(par_response())
                } else if request
                    .url
                    .starts_with(&format!("{CONNECT_SERVER_URL}/token/"))
                {
                    let mut guard = responder_state.lock().unwrap();
                    guard.token_gets += 1;
                    let answer = guard.token_answers.pop_front();
                    drop(guard);
                    match answer {
                        Some(TokenAnswer::Body(body)) => Ok(RelayHttpResponse {
                            status: 200,
                            headers: Vec::new(),
                            body: body.into_bytes(),
                        }),
                        Some(TokenAnswer::Status(status)) => Ok(RelayHttpResponse {
                            status,
                            headers: Vec::new(),
                            body: Vec::new(),
                        }),
                        Some(TokenAnswer::Error(error)) => Err(error),
                        None => Ok(RelayHttpResponse {
                            status: 204,
                            headers: Vec::new(),
                            body: Vec::new(),
                        }),
                    }
                } else if request.url == format!("{CONNECT_SERVER_URL}/complete") {
                    responder_state.lock().unwrap().complete_posts += 1;
                    responder_notify.notify_one();
                    Ok(RelayHttpResponse {
                        status: 201,
                        headers: Vec::new(),
                        body: br#"{"ok":true}"#.to_vec(),
                    })
                } else if request.url == format!("{CONNECT_SERVER_URL}/callback") {
                    let body = String::from_utf8_lossy(request.body.as_deref().unwrap_or(&[]))
                        .into_owned();
                    let mut id_token = None;
                    for (name, value) in url::form_urlencoded::parse(body.as_bytes()) {
                        if name == "id_token" {
                            id_token = Some(value.into_owned());
                        }
                    }
                    let id_token = id_token.expect("callback carries id_token");
                    let mut guard = responder_state.lock().unwrap();
                    guard.callback_tokens.push(id_token.clone());
                    guard.token_answers.push_back(TokenAnswer::Body(id_token));
                    Ok(RelayHttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    })
                } else if request.url
                    == format!("https://app.example{APP_MANIFEST_WELL_KNOWN_PATH}")
                {
                    Ok(RelayHttpResponse {
                        status: 200,
                        headers: Vec::new(),
                        body: serde_json::json!({"redirectUris": [REDIRECT_URI]})
                            .to_string()
                            .into_bytes(),
                    })
                } else {
                    panic!("unexpected URL {}", request.url);
                }
            });
            Self {
                http,
                state,
                complete_notify,
            }
        }

        fn http_arc(&self) -> Arc<dyn RelayHttp> {
            self.http.clone()
        }

        fn set_token(&self, answer: TokenAnswer) {
            let mut guard = self.state.lock().unwrap();
            guard.token_answers.clear();
            guard.token_answers.push_back(answer);
        }

        fn request_jwe(&self) -> String {
            self.state.lock().unwrap().request_jwe.clone()
        }

        fn token_gets(&self) -> usize {
            self.state.lock().unwrap().token_gets
        }

        fn complete_posts(&self) -> usize {
            self.state.lock().unwrap().complete_posts
        }

        async fn wait_complete(&self) {
            tokio::time::timeout(Duration::from_secs(1), self.complete_notify.notified())
                .await
                .expect("completion marker posted");
        }
    }

    fn open_stored_request(relay: &RedirectRelay, wallet_uri: &str) -> ConnectRequest {
        let wallet_params = parse_wallet_connect_uri(wallet_uri).expect("wallet URI parses");
        let request_jwe = relay.request_jwe();
        open_request(
            &request_jwe,
            &ConnectRequestDecryption::Dir {
                request_key: &wallet_params.encryption_key,
            },
        )
        .unwrap()
    }

    fn complete_options(
        relay: &RedirectRelay,
        session: &PendingRedirectConnectSession,
        return_url: &str,
    ) -> CompleteRedirectOptions {
        CompleteRedirectOptions {
            pending_session: session.clone(),
            return_url: return_url.to_string(),
            http: relay.http_arc(),
            local_delegate_portable_did: None,
            expected_provider_did: None,
            authentication_resolver: None,
            timeout: None,
            max_session_age_ms: None,
        }
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn completes_a_delegation_redirect_handshake() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        assert_eq!(relay.token_gets(), 0, "phase 1 never polls the token");
        let request = open_stored_request(&relay, &prepared.wallet_uri);
        assert_eq!(
            request.reply,
            ReplyDescriptor::Redirect {
                callback_url: format!("{CONNECT_SERVER_URL}/callback"),
                redirect_uri: REDIRECT_URI.to_string(),
            }
        );

        let owner = "did:example:owner";
        let delegate_signer = JwtSigner::from_seed([9u8; 32]);
        let delegate_uri = delegate_signer.did().to_string();
        let response_secret = [7u8; 32];
        let delegate_portable = SealedDelegateDid::new(
            delegate_uri.clone(),
            serde_json::json!({"id": delegate_uri}),
            serde_json::json!({"published": false}),
            Some(vec![serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
            })]),
        )
        .unwrap();
        let response_jwe = ConnectProvider::seal_approved_response(
            &request,
            owner,
            ConnectApproval {
                delegate_did: delegate_uri.clone(),
                delegate_portable_did: Some(delegate_portable),
                delegate_grants: Vec::new(),
                session_revocations: Vec::new(),
                authentication_proof: None,
            },
            &delegate_signer,
            None,
            Some(&response_secret),
            now_unix_seconds(),
        )
        .unwrap();
        let return_url =
            build_redirect_return_uri(REDIRECT_URI, &request.state, Some(&response_secret))
                .unwrap();
        let wrong_secret_url =
            build_redirect_return_uri(REDIRECT_URI, &request.state, Some(&[8u8; 32])).unwrap();
        let now = prepared.pending_session.created_at_ms + 1_000;

        relay.set_token(TokenAnswer::Body(response_jwe.clone()));
        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &wrong_secret_url),
            now,
        )
        .await
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        assert_eq!(relay.complete_posts(), 0);

        let missing_portable_response = ConnectResponse {
            provider_did: owner.to_string(),
            delegate_did: delegate_uri.clone(),
            aud: request.client_did.clone(),
            iat: now_unix_seconds(),
            exp: now_unix_seconds() + 300,
            nonce: request.nonce.clone(),
            state: request.state.clone(),
            delegate_grants: Vec::new(),
            delegate_portable_did: None,
            session_revocations: Vec::new(),
            authentication_proof: None,
            response_type: None,
        };
        let missing_portable_jwe = seal_response(
            &missing_portable_response,
            &delegate_signer,
            &request.response_key,
            None,
            Some(&response_secret),
        )
        .unwrap();
        relay.set_token(TokenAnswer::Body(missing_portable_jwe));
        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("omitted `delegatePortableDid`"));
        assert_eq!(relay.complete_posts(), 0);

        relay.set_token(TokenAnswer::Body(response_jwe));
        let result = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now,
        )
        .await
        .unwrap()
        .expect("approved redirect");
        assert_eq!(result.connected_did, owner);
        assert_eq!(result.delegate_portable_did.uri(), delegate_uri);
        relay.wait_complete().await;
        assert_eq!(relay.complete_posts(), 1);
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn returns_none_on_denial_and_rejects_state_mismatch() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        let state = prepared.pending_session.state.clone();
        let now = prepared.pending_session.created_at_ms + 1_000;

        let denied_url = build_redirect_return_uri(REDIRECT_URI, &state, None).unwrap();
        assert!(complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &denied_url),
            now
        )
        .await
        .unwrap()
        .is_none());
        assert_eq!(relay.token_gets(), 0);
        assert_eq!(relay.complete_posts(), 0);

        relay.set_token(TokenAnswer::Body(CONNECT_DENIED_TOKEN.to_string()));
        let secret_url = build_redirect_return_uri(REDIRECT_URI, &state, Some(&[7u8; 32])).unwrap();
        assert!(complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &secret_url),
            now
        )
        .await
        .unwrap()
        .is_none());
        assert_eq!(relay.complete_posts(), 0);

        let wrong_state_url =
            build_redirect_return_uri(REDIRECT_URI, "other-state", Some(&[7u8; 32])).unwrap();
        let token_gets_before_mismatch = relay.token_gets();
        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &wrong_state_url),
            now,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("enbox_state"));
        assert_eq!(relay.token_gets(), token_gets_before_mismatch);
    }

    // Covers: ENBOX-CONNECT-012, ENBOX-CONNECT-013
    #[tokio::test]
    async fn completes_authentication_redirect_and_enforces_expected_provider_did() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let owner = owner_identity();
        let challenge = random_token();
        let mut params = base_prepare_params();
        params.request_type = Some(ConnectRequestType::Authenticate);
        params.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://app.example".to_string(),
            challenge: challenge.clone(),
        });
        params.expected_provider_did = Some(owner.did.clone());
        params.supported_did_methods = Some(vec!["did:jwk".to_string()]);
        let prepared = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap();
        let request = open_stored_request(&relay, &prepared.wallet_uri);
        let request_payload = serde_json::to_value(&request).unwrap();
        let proof = create_owner_authentication_proof(
            PrepareOwnerAuthenticationProofParams {
                request_payload: &request_payload,
                subject: &owner.did,
                document: &owner.document,
                method_id: None,
                signer: owner.signer.clone(),
            },
            now_unix_seconds(),
        )
        .await
        .unwrap();
        let response_signer = JwtSigner::from_seed([13u8; 32]);
        let return_url = respond_to_redirect_request(
            http.as_ref(),
            &request,
            &owner.did,
            &response_signer,
            RedirectWalletDecision::Authenticated(proof),
            now_unix_seconds(),
        )
        .await
        .unwrap();
        let now = prepared.pending_session.created_at_ms + 1_000;

        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("completeRedirectAuthentication"));

        let mut mismatch = complete_options(&relay, &prepared.pending_session, &return_url);
        mismatch.expected_provider_did = Some("did:example:other-provider".to_string());
        let error = complete_redirect_authentication(mismatch, now)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("expectedProviderDid"));
        assert_eq!(relay.token_gets(), 0);

        let result = complete_redirect_authentication(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now,
        )
        .await
        .unwrap()
        .expect("authenticated redirect");
        assert_eq!(result.connected_did, owner.did);
        assert_eq!(result.authentication.subject, owner.did);
        assert_eq!(result.authentication.challenge, challenge);
        relay.wait_complete().await;
        assert_eq!(relay.complete_posts(), 1);
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn completes_a_refresh_redirect_with_the_re_supplied_local_delegate() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let delegate_signer = JwtSigner::from_seed([9u8; 32]);
        let delegate_uri = delegate_signer.did().to_string();
        let local_delegate = PortableDid {
            uri: delegate_uri.clone(),
            document: serde_json::from_value(serde_json::json!({"id": delegate_uri})).unwrap(),
            metadata: DidMetadata::default(),
            private_keys: None,
        };
        let mut params = base_prepare_params();
        params.request_type = Some(ConnectRequestType::Refresh);
        params.delegate_did = Some(delegate_uri.clone());
        params.expected_provider_did = Some("did:example:provider".to_string());
        let prepared = prepare_redirect_connect_request(http.as_ref(), params)
            .await
            .unwrap();
        let request = open_stored_request(&relay, &prepared.wallet_uri);
        let response_secret = [7u8; 32];
        let response_jwe = ConnectProvider::seal_approved_response(
            &request,
            "did:example:provider",
            ConnectApproval {
                delegate_did: delegate_uri.clone(),
                delegate_portable_did: None,
                delegate_grants: Vec::new(),
                session_revocations: Vec::new(),
                authentication_proof: None,
            },
            &delegate_signer,
            None,
            Some(&response_secret),
            now_unix_seconds(),
        )
        .unwrap();
        let return_url =
            build_redirect_return_uri(REDIRECT_URI, &request.state, Some(&response_secret))
                .unwrap();
        let now = prepared.pending_session.created_at_ms + 1_000;

        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("localDelegatePortableDid"));
        assert_eq!(relay.token_gets(), 0);

        relay.set_token(TokenAnswer::Body(response_jwe));
        let mut options = complete_options(&relay, &prepared.pending_session, &return_url);
        options.local_delegate_portable_did = Some(local_delegate);
        let result = complete_redirect_connect(options, now)
            .await
            .unwrap()
            .expect("refreshed redirect");
        assert_eq!(result.connected_did, "did:example:provider");
        assert_eq!(result.delegate_portable_did.uri(), delegate_uri);
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn enforces_session_expiry_and_exact_return_url_match() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        let created = prepared.pending_session.created_at_ms;
        let secret = [7u8; 32];
        let valid_return_url =
            build_redirect_return_uri(REDIRECT_URI, &prepared.pending_session.state, Some(&secret))
                .unwrap();
        let fragment = url::Url::parse(&valid_return_url)
            .unwrap()
            .fragment()
            .unwrap()
            .to_string();

        let mut expired_options =
            complete_options(&relay, &prepared.pending_session, &valid_return_url);
        expired_options.max_session_age_ms = Some(60_000);
        let error = complete_redirect_connect(expired_options, created + 60_001)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("expired"));

        for bad_return_url in [
            format!("https://app.example/other/path#{fragment}"),
            format!("{REDIRECT_URI}?#{fragment}"),
            format!("{REDIRECT_URI}?injected=1#{fragment}"),
        ] {
            let error = complete_redirect_connect(
                complete_options(&relay, &prepared.pending_session, &bad_return_url),
                created + 1_000,
            )
            .await
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("does not match the requested `redirectUri`"),
                "{bad_return_url}: {error}"
            );
        }
        assert_eq!(relay.token_gets(), 0);
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test(start_paused = true)]
    async fn retries_transient_token_errors_and_fast_fails_4xx() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        let return_url = build_redirect_return_uri(
            REDIRECT_URI,
            &prepared.pending_session.state,
            Some(&[7u8; 32]),
        )
        .unwrap();
        let now = prepared.pending_session.created_at_ms + 1_000;

        relay.set_token(TokenAnswer::Status(403));
        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("HTTP 403"), "{error}");
        assert_eq!(relay.token_gets(), 1);

        {
            let mut guard = relay.state.lock().unwrap();
            guard.token_gets = 0;
            guard.token_answers.clear();
            guard
                .token_answers
                .push_back(TokenAnswer::Error(ConnectTransportError::HttpTimeout));
            guard.token_answers.push_back(TokenAnswer::Status(503));
            guard
                .token_answers
                .push_back(TokenAnswer::Body(CONNECT_DENIED_TOKEN.to_string()));
        }
        assert!(complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_url),
            now
        )
        .await
        .unwrap()
        .is_none());
        assert_eq!(relay.token_gets(), 3);

        {
            let mut guard = relay.state.lock().unwrap();
            guard.token_gets = 0;
            guard.token_answers.clear();
            guard
                .token_answers
                .push_back(TokenAnswer::Error(ConnectTransportError::HttpTimeout));
        }
        let mut options = complete_options(&relay, &prepared.pending_session, &return_url);
        options.timeout = Some(Duration::from_millis(100));
        let error = complete_redirect_connect(options, now).await.unwrap_err();
        assert_eq!(error.code(), "http_timeout", "{error}");
        assert_eq!(relay.token_gets(), 1, "deadline exhausted before attempt 2");
    }

    struct OwnerKeySigner {
        key_id: String,
        jwk: JWK,
    }

    impl OwnerAuthenticationSigner for OwnerKeySigner {
        fn algorithm(&self) -> SigningAlgorithm {
            SigningAlgorithm::EdDsa
        }

        fn key_id(&self) -> &str {
            &self.key_id
        }

        fn sign<'a>(
            &'a self,
            signing_input: &'a [u8],
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            Vec<u8>,
                            crate::connect::owner_authentication::ConnectAuthenticationError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                ssi_jws::sign_bytes(ssi_jwk::Algorithm::EdDSA, signing_input, &self.jwk).map_err(
                    |_| {
                        ConnectAuthenticationError::from(
                            ConnectAuthenticationFailure::InvalidSignature,
                        )
                    },
                )
            })
        }
    }

    struct OwnerIdentity {
        did: String,
        document: Document,
        signer: Arc<dyn OwnerAuthenticationSigner>,
    }

    fn owner_identity() -> OwnerIdentity {
        let jwk = JWK::generate_ed25519().unwrap();
        let public = jwk.to_public();
        let did = format!(
            "did:jwk:{}",
            b64u_encode(&serde_json::to_vec(&public).unwrap())
        );
        let method_id = format!("{did}#0");
        let document: Document = serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": method_id,
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": serde_json::to_value(&public).unwrap(),
            }],
            "authentication": [method_id],
        }))
        .unwrap();
        let signer: Arc<dyn OwnerAuthenticationSigner> = Arc::new(OwnerKeySigner {
            key_id: method_id,
            jwk,
        });
        OwnerIdentity {
            did,
            document,
            signer,
        }
    }

    // Covers: ENBOX-CONNECT-012
    #[test]
    fn generates_non_zero_redirect_response_secrets() {
        let first = generate_redirect_response_secret().unwrap();
        let second = generate_redirect_response_secret().unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.iter().any(|byte| *byte != 0));
        assert_ne!(*first, *second);
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn wallet_manifest_flag_returns_false_when_manifest_is_absent() {
        let http = FakeHttp::new(|_| {
            Ok(RelayHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: Vec::new(),
            })
        });
        assert!(!verify_redirect_uri_manifest(http.as_ref(), REDIRECT_URI).await);
        assert!(!verify_redirect_uri_manifest(http.as_ref(), "not-a-url").await);
        assert_eq!(http.calls.lock().unwrap().len(), 1);
    }

    // Covers: ENBOX-CONNECT-012
    #[tokio::test]
    async fn wallet_helper_round_trips_through_prepare_and_complete() {
        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        let request = open_stored_request(&relay, &prepared.wallet_uri);

        assert!(verify_redirect_uri_manifest(http.as_ref(), REDIRECT_URI).await);
        assert!(!verify_redirect_uri_manifest(http.as_ref(), "https://app.example/other").await);

        let delegate_signer = JwtSigner::from_seed([9u8; 32]);
        let delegate_uri = delegate_signer.did().to_string();
        let delegate_portable = SealedDelegateDid::new(
            delegate_uri.clone(),
            serde_json::json!({"id": delegate_uri}),
            serde_json::json!({"published": false}),
            Some(vec![serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
            })]),
        )
        .unwrap();
        let response_signer = JwtSigner::from_seed([21u8; 32]);
        let return_uri = respond_to_redirect_request(
            http.as_ref(),
            &request,
            "did:example:owner",
            &response_signer,
            RedirectWalletDecision::Approved(ConnectApproval {
                delegate_did: delegate_uri.clone(),
                delegate_portable_did: Some(delegate_portable),
                delegate_grants: Vec::new(),
                session_revocations: Vec::new(),
                authentication_proof: None,
            }),
            now_unix_seconds(),
        )
        .await
        .unwrap();
        assert!(return_uri.contains("#enbox_state="));
        assert!(return_uri.contains("&enbox_key="));
        assert!(!return_uri.contains('?'));

        let sealed_token = relay
            .state
            .lock()
            .unwrap()
            .callback_tokens
            .last()
            .cloned()
            .expect("callback posted the sealed response");
        let now = prepared.pending_session.created_at_ms + 1_000;

        let wrong_secret_uri = {
            let parsed = parse_redirect_return_uri(&return_uri).unwrap().unwrap();
            let RedirectReturnPayload::Response { state, .. } = parsed else {
                panic!("wallet response return URI");
            };
            build_redirect_return_uri(REDIRECT_URI, &state, Some(&[8u8; 32])).unwrap()
        };
        let error = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &wrong_secret_uri),
            now,
        )
        .await
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        assert_eq!(relay.complete_posts(), 0);
        assert_eq!(relay.token_gets(), 1);

        relay.set_token(TokenAnswer::Body(sealed_token));
        let result = complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &return_uri),
            now,
        )
        .await
        .unwrap()
        .expect("wallet-assisted redirect opens");
        assert_eq!(result.connected_did, "did:example:owner");
        assert_eq!(result.delegate_portable_did.uri(), delegate_uri);
        relay.wait_complete().await;
        assert_eq!(relay.complete_posts(), 1);

        let relay = RedirectRelay::new();
        let http = relay.http_arc();
        let prepared = prepare_redirect_connect_request(http.as_ref(), base_prepare_params())
            .await
            .unwrap();
        let request = open_stored_request(&relay, &prepared.wallet_uri);
        let denied_uri = respond_to_redirect_request(
            http.as_ref(),
            &request,
            "did:example:owner",
            &response_signer,
            RedirectWalletDecision::Denied,
            now_unix_seconds(),
        )
        .await
        .unwrap();
        assert!(denied_uri.contains("enbox_error=denied"));
        assert!(!denied_uri.contains("enbox_key="));
        assert_eq!(
            relay.state.lock().unwrap().callback_tokens,
            vec![CONNECT_DENIED_TOKEN.to_string()]
        );
        let now = prepared.pending_session.created_at_ms + 1_000;
        assert!(complete_redirect_connect(
            complete_options(&relay, &prepared.pending_session, &denied_uri),
            now
        )
        .await
        .unwrap()
        .is_none());
        assert_eq!(relay.token_gets(), 0);
        assert_eq!(relay.complete_posts(), 0);
    }
}

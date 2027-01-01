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
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::client::{
    create_and_seal_connect_request, ConnectClientError, ConnectRequestInput,
    OnAuthenticationRequest,
};
use super::error::ConnectError;
use super::jwe::{b64u_encode, decode_canonical_32, is_all_zero, validate_response_secret};
use super::transport::relay::push_par_request;
use super::transport::{
    concatenate_url, send_relay_request, ConnectRequestProfile, ConnectTransportError, RelayHttp,
    RelayHttpMethod, RelayHttpRequest, RequestProfileEncryption, RELAY_HTTP_TIMEOUT,
};
use super::types::{
    is_safe_connect_origin, validate_redirect_uri, ConnectAuthenticationParams,
    ConnectClientMetadata, ConnectPermissionRequest, ConnectRequest, ConnectRequestType,
    ReplyDescriptor, X25519PrivateJwk,
};

/// Well-known path an app origin publishes to allowlist its exact `redirectUri` values.
pub const APP_MANIFEST_WELL_KNOWN_PATH: &str = "/.well-known/enbox-app";

/// Default maximum age (10 minutes) of a pending redirect session.
pub const DEFAULT_REDIRECT_SESSION_MAX_AGE_MS: i64 = 10 * 60 * 1_000;

const PENDING_SESSION_FUTURE_SKEW_MS: i64 = 60_000;
const APP_MANIFEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_APP_MANIFEST_BYTES: usize = 65_536;
const MAX_APP_MANIFEST_REDIRECT_URIS: usize = 32;
const REDIRECT_RETURN_STATE_PARAM: &str = "enbox_state";
const REDIRECT_RETURN_KEY_PARAM: &str = "enbox_key";
const REDIRECT_RETURN_ERROR_PARAM: &str = "enbox_error";

/// Typed failures for the redirect channel.
#[derive(Debug, thiserror::Error)]
pub enum RedirectError {
    #[error("connect: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Transport(#[from] ConnectTransportError),
    #[error(transparent)]
    Client(#[from] ConnectClientError),
    #[error(transparent)]
    Protocol(#[from] ConnectError),
}

impl RedirectError {
    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_request",
            Self::Transport(error) => error.code(),
            Self::Client(error) => error.code(),
            Self::Protocol(error) => error.code(),
        }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::connect::client::{random_token, OnAuthenticationRequest};
    use crate::connect::envelope::{open_request, ConnectRequestDecryption};
    use crate::connect::transport::{RelayHttpFuture, RelayHttpResponse, RELAY_HTTP_TIMEOUT};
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
}

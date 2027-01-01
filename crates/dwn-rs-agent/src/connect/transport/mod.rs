//! Channel transports for the connect handshake.
//!
//! Transports carry sealed envelopes only: the relay is an untrusted
//! store-and-forward server that never sees plaintext. HTTP is host-owned
//! ([`RelayHttp`]), matching the agent crate's transport-seam doctrine; hosts
//! supply the concrete client (reqwest, FFI bridge, or an in-process fake in
//! tests).
//!
//! # Popup and `postMessage` channels are host-owned
//!
//! There is no Rust popup transport. A browser or webview host that carries a
//! connect request over a popup or `postMessage` must enforce the channel's
//! origin pinning itself, mirroring `dweb-connect-messages.ts`:
//!
//! - Every outbound message sets an explicit `targetOrigin` and never `"*"`.
//! - Every inbound message is dropped unless both `event.origin` matches the
//!   approved wallet origin and `event.source` matches the popup window the
//!   host opened.
//!
//! The agent crate only supplies the envelope side for that channel
//! (`ReplyDescriptor::PostMessage` and the `ecdh-es` request encryption that
//! binds the wallet origin into `apv`).

pub mod relay;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use url::Url;
use zeroize::Zeroizing;

use super::types::{is_relay_state, ReplyDescriptor};

/// Per-request abort budget applied to every relay HTTP call.
pub const RELAY_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on any single relay HTTP request or response body.
///
/// A sealed request carries its module definitions and permission scopes and a
/// sealed response carries the delegate grants; both fit comfortably under a
/// mebibyte, while a hostile relay must not be able to make the agent buffer
/// an unbounded body.
pub const RELAY_HTTP_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default interval between response poll attempts.
pub const RELAY_DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Default total budget for awaiting the wallet response.
pub const RELAY_DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// Default total budget for awaiting the client's completion signal.
pub const RELAY_COMPLETE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default interval between completion-marker polls.
pub const RELAY_COMPLETE_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub type RelayHttpFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// HTTP methods used by the relay routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayHttpMethod {
    Get,
    Post,
}

impl RelayHttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// One relay HTTP request handed to a host [`RelayHttp`] implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayHttpRequest {
    pub method: RelayHttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// Whether the host may follow HTTP redirects for this request. Hosts must
    /// not follow redirects when this is `false`: the app-manifest fetch relies
    /// on it so a redirect cannot escape the origin pin.
    pub follow_redirects: bool,
    /// Per-request abort budget the host must honour.
    pub timeout: Duration,
}

/// One relay HTTP response. Headers are passed through for hosts that expose
/// them; the relay protocol itself inspects only status and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RelayHttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Host-owned HTTP client seam for the connect relay routes. Implementations
/// must honour [`RelayHttpRequest::follow_redirects`].
pub trait RelayHttp: Send + Sync {
    fn request<'a>(
        &'a self,
        request: RelayHttpRequest,
    ) -> RelayHttpFuture<'a, Result<RelayHttpResponse, ConnectTransportError>>;
}

/// Typed failures for the connect transports. Every variant carries a stable
/// [`Self::code`] so callers can branch without matching on message text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectTransportError {
    #[error("invalid transport request: {0}")]
    InvalidRequest(&'static str),
    #[error("invalid relay state: {0}")]
    InvalidState(&'static str),
    #[error("relay HTTP request failed: {0}")]
    Http(String),
    #[error("relay HTTP request timed out")]
    HttpTimeout,
    #[error("timed out after {timeout_ms}ms waiting for the wallet response")]
    ResponseTimeout { timeout_ms: u64 },
    #[error("connect transport was cancelled")]
    Cancelled,
    #[error("failed to fetch the pushed request (HTTP {status}); request pointers are single-use and expire")]
    RequestFetchFailed { status: u16 },
    #[error("pushed authorization request failed with HTTP {status}")]
    ParFailed { status: u16 },
    #[error("pushed authorization response is missing `request_uri` or `expires_in`")]
    ParMalformed,
    #[error("handshake POST failed with HTTP {status}")]
    HandshakeFailed { status: u16 },
    #[error("relay server does not support the pre-approval SAS handshake route")]
    HandshakeUnsupported,
    #[error("handshake callback rejected the wallet key: {0}")]
    HandshakeRejected(&'static str),
    #[error("callback POST failed with HTTP {status}")]
    CallbackFailed { status: u16 },
    #[error("completion signal failed with HTTP {status}")]
    CompletionFailed { status: u16 },
    #[error("relay response is malformed: {0}")]
    MalformedResponse(&'static str),
    #[error("invalid X25519 public JWK: {0}")]
    InvalidKey(&'static str),
    #[error("HTTP body exceeds the {limit} byte limit")]
    BodyTooLarge { limit: usize },
    #[error("call `request_profile()` before `{0}()`")]
    ProfileRequired(&'static str),
}

impl ConnectTransportError {
    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidState(_) => "invalid_state",
            Self::Http(_) => "http_failed",
            Self::HttpTimeout => "http_timeout",
            Self::ResponseTimeout { .. } => "response_timeout",
            Self::Cancelled => "cancelled",
            Self::RequestFetchFailed { .. } => "request_fetch_failed",
            Self::ParFailed { .. } => "par_failed",
            Self::ParMalformed => "par_malformed",
            Self::HandshakeFailed { .. } => "handshake_failed",
            Self::HandshakeUnsupported => "handshake_unsupported",
            Self::HandshakeRejected(_) => "handshake_rejected",
            Self::CallbackFailed { .. } => "callback_failed",
            Self::CompletionFailed { .. } => "completion_failed",
            Self::MalformedResponse(_) => "malformed_response",
            Self::InvalidKey(_) => "invalid_key",
            Self::BodyTooLarge { .. } => "body_too_large",
            Self::ProfileRequired(_) => "request_profile_required",
        }
    }
}

pub type ConnectTransportResult<T> = Result<T, ConnectTransportError>;

/// Channel profile a transport supplies before the request is sealed: the
/// encryption input and the reply descriptor.
pub struct ConnectRequestProfile {
    pub encryption: RequestProfileEncryption,
    pub reply: ReplyDescriptor,
}

/// Channel-specific encryption input supplied by a transport.
pub enum RequestProfileEncryption {
    Dir {
        request_key: Zeroizing<[u8; 32]>,
    },
    EcdhEs {
        wallet_epk: super::types::X25519PublicJwk,
        wallet_origin: String,
    },
}

/// Wallet URI handoff produced by transports that hand the request pointer to
/// the user out-of-band (QR code or deep link).
#[derive(Clone, Debug, PartialEq)]
pub struct WalletUriHandoff {
    /// Wallet URI carrying the `request_uri` and `encryption_key` fragment parameters.
    pub wallet_uri: String,
    /// The relay `request_uri` where the wallet fetches the sealed request.
    pub request_uri: String,
    /// Seconds until the pushed request expires on the relay.
    pub expires_in: f64,
}

pub type ConnectTransportFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// App-side transport contract mirroring the TypeScript `ConnectTransport`.
pub trait ConnectTransport {
    /// Whether responses on this channel carry a pre-approval SAS handshake.
    fn requires_handshake(&self) -> bool;

    /// Supplies the channel profile for the given client `state` correlator.
    fn request_profile(&mut self, state: &str) -> ConnectTransportResult<ConnectRequestProfile>;

    /// Delivers the sealed request JWE, returning a handoff when the user must
    /// carry the pointer to the wallet out-of-band.
    fn deliver_request<'a>(
        &'a mut self,
        jwe: &'a str,
    ) -> ConnectTransportFuture<'a, ConnectTransportResult<Option<WalletUriHandoff>>>;

    /// Awaits the wallet response ciphertext, or the literal `DENIED` token.
    fn await_response<'a>(
        &'a mut self,
        on_handshake: Option<HandshakeCallback<'a>>,
    ) -> ConnectTransportFuture<'a, ConnectTransportResult<String>>;

    /// Best-effort completion signal; callers swallow failures.
    fn confirm_complete<'a>(&'a mut self)
        -> ConnectTransportFuture<'a, ConnectTransportResult<()>>;
}

/// Callback a transport invokes when the wallet publishes its ephemeral
/// handshake public key.
pub type HandshakeCallback<'a> =
    &'a (dyn Fn(&super::types::X25519PublicJwk) -> ConnectTransportResult<()> + Send + Sync);

/// Concatenates a base URL and a pure pathname, rejecting raw queries,
/// fragments, parent-directory segments, and malformed percent-encoding.
pub fn concatenate_url(base_url: &str, path: &str) -> ConnectTransportResult<String> {
    if path.contains('?') || path.contains('#') {
        return Err(ConnectTransportError::InvalidRequest(
            "path must not contain a raw query string or fragment",
        ));
    }
    let sanitized = path.trim_start_matches('/');
    for segment in sanitized.split('/') {
        if is_unsafe_path_segment(segment) {
            return Err(ConnectTransportError::InvalidRequest(
                "path must not contain parent directory segments",
            ));
        }
    }
    let mut url = Url::parse(base_url).map_err(|_| {
        ConnectTransportError::InvalidRequest("base URL must be a valid absolute URL")
    })?;
    let base_path = if url.path().ends_with('/') {
        url.path().to_string()
    } else {
        format!("{}/", url.path())
    };
    let mut combined = format!("{base_path}{sanitized}");
    while combined.contains("//") {
        combined = combined.replace("//", "/");
    }
    if combined.contains("/../") || combined.ends_with("/..") {
        return Err(ConnectTransportError::InvalidRequest(
            "path must not escape the base URL path",
        ));
    }
    url.set_path(&combined);
    if url.path().contains("/../") || url.path().ends_with("/..") {
        return Err(ConnectTransportError::InvalidRequest(
            "path must not escape the base URL path",
        ));
    }
    Ok(url.to_string())
}

/// Resolves a relative reference (`handshake`, `complete/{state}`) against an
/// origin URL, keeping the same scheme, host, and port. The reference must be
/// a relative path without a scheme, host, or parent-directory segments.
pub fn resolve_relative_url(base_url: &str, relative: &str) -> ConnectTransportResult<String> {
    if relative.contains('?') || relative.contains('#') {
        return Err(ConnectTransportError::InvalidRequest(
            "relative reference must not contain a raw query string or fragment",
        ));
    }
    for segment in relative.trim_start_matches('/').split('/') {
        if is_unsafe_path_segment(segment) {
            return Err(ConnectTransportError::InvalidRequest(
                "relative reference must not contain parent directory segments",
            ));
        }
    }
    let base = Url::parse(base_url).map_err(|_| {
        ConnectTransportError::InvalidRequest("base URL must be a valid absolute URL")
    })?;
    if !matches!(base.scheme(), "https" | "http") {
        return Err(ConnectTransportError::InvalidRequest(
            "base URL must use HTTP or HTTPS",
        ));
    }
    let resolved = base.join(relative).map_err(|_| {
        ConnectTransportError::InvalidRequest(
            "relative reference must resolve against the base URL",
        )
    })?;
    if resolved.origin() != base.origin() {
        return Err(ConnectTransportError::InvalidRequest(
            "relative reference must stay on the base URL origin",
        ));
    }
    Ok(resolved.to_string())
}

/// Validates a relay state correlator (1-256 URL-safe characters).
pub fn validate_relay_state(state: &str) -> ConnectTransportResult<()> {
    if !is_relay_state(state) {
        return Err(ConnectTransportError::InvalidState(
            "state must contain 1-256 URL-safe characters",
        ));
    }
    Ok(())
}

/// Returns the state encoded for a URL path segment. Relay states are
/// restricted to unreserved characters, so percent-encoding is the identity.
pub fn encode_relay_state(state: &str) -> ConnectTransportResult<String> {
    validate_relay_state(state)?;
    Ok(state.to_string())
}

fn is_unsafe_path_segment(segment: &str) -> bool {
    if segment == ".." {
        return true;
    }
    match percent_decode_utf8(segment) {
        None => true,
        Some(decoded) => decoded == ".." || decoded.contains('/') || decoded.contains('\\'),
    }
}

fn percent_decode_utf8(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_value(bytes[index + 1])?;
            let low = hex_value(bytes[index + 2])?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Sends one relay request through a host [`RelayHttp`], enforcing the body
/// cap, the per-request timeout, and an optional cancellation token.
pub(crate) async fn send_relay_request(
    http: &dyn RelayHttp,
    request: RelayHttpRequest,
    cancellation: Option<&tokio_util::sync::CancellationToken>,
) -> ConnectTransportResult<RelayHttpResponse> {
    if let Some(body) = &request.body {
        if body.len() > RELAY_HTTP_MAX_BODY_BYTES {
            return Err(ConnectTransportError::BodyTooLarge {
                limit: RELAY_HTTP_MAX_BODY_BYTES,
            });
        }
    }
    let timeout = request.timeout;
    let call = async move {
        match tokio::time::timeout(timeout, http.request(request)).await {
            Ok(result) => result,
            Err(_) => Err(ConnectTransportError::HttpTimeout),
        }
    };
    let response = match cancellation {
        Some(token) => {
            if token.is_cancelled() {
                return Err(ConnectTransportError::Cancelled);
            }
            tokio::select! {
                biased;
                _ = token.cancelled() => return Err(ConnectTransportError::Cancelled),
                result = call => result?,
            }
        }
        None => call.await?,
    };
    if response.body.len() > RELAY_HTTP_MAX_BODY_BYTES {
        return Err(ConnectTransportError::BodyTooLarge {
            limit: RELAY_HTTP_MAX_BODY_BYTES,
        });
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concatenate_url_matches_base_and_path_rules() {
        assert_eq!(
            concatenate_url("https://relay.example/connect", "par").unwrap(),
            "https://relay.example/connect/par"
        );
        assert_eq!(
            concatenate_url("https://relay.example/connect/", "/par").unwrap(),
            "https://relay.example/connect/par"
        );
        assert_eq!(
            concatenate_url("https://relay.example/api", "v1/resource").unwrap(),
            "https://relay.example/api/v1/resource"
        );
        assert_eq!(
            concatenate_url("https://relay.example", "path").unwrap(),
            "https://relay.example/path"
        );
        for unsafe_path in [
            "../admin",
            "%2e%2e/admin",
            "..%2fadmin",
            "..%5cadmin",
            "%E0%A4",
            "par?x=1",
            "par#f",
        ] {
            let error = concatenate_url("https://relay.example/api", unsafe_path).unwrap_err();
            assert_eq!(error.code(), "invalid_request", "{unsafe_path}");
        }
        assert!(concatenate_url("not a url", "par").is_err());
    }

    #[test]
    fn resolve_relative_url_keeps_origin_and_replaces_last_segment() {
        assert_eq!(
            resolve_relative_url("https://relay.example/connect/callback", "handshake").unwrap(),
            "https://relay.example/connect/handshake"
        );
        assert_eq!(
            resolve_relative_url("https://relay.example/connect/callback", "complete/abc").unwrap(),
            "https://relay.example/connect/complete/abc"
        );
        for unsafe_relative in [
            "//evil.example/handshake",
            "../handshake",
            "https://evil.example",
        ] {
            let result =
                resolve_relative_url("https://relay.example/connect/callback", unsafe_relative);
            assert!(result.is_err(), "{unsafe_relative}");
        }
        assert!(resolve_relative_url("ftp://relay.example/callback", "handshake").is_err());
    }

    #[test]
    fn relay_state_validation_and_encoding() {
        assert_eq!(encode_relay_state("abc_123-XYZ").unwrap(), "abc_123-XYZ");
        for invalid in ["", "has space", "a/b", "a?b", &"a".repeat(257)] {
            assert_eq!(
                validate_relay_state(invalid).unwrap_err().code(),
                "invalid_state"
            );
        }
        assert!(validate_relay_state(&"a".repeat(256)).is_ok());
    }
}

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

use serde_json::Value;
use zeroize::Zeroizing;

use super::error::ConnectError;
use super::jwe::{b64u_encode, decode_canonical_32, is_all_zero, validate_response_secret};
use super::transport::{
    send_relay_request, ConnectTransportError, RelayHttp, RelayHttpMethod, RelayHttpRequest,
};
use super::types::{is_safe_connect_origin, validate_redirect_uri};

/// Well-known path an app origin publishes to allowlist its exact `redirectUri` values.
pub const APP_MANIFEST_WELL_KNOWN_PATH: &str = "/.well-known/enbox-app";

/// Default maximum age (10 minutes) of a pending redirect session.
pub const DEFAULT_REDIRECT_SESSION_MAX_AGE_MS: i64 = 10 * 60 * 1_000;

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
    Protocol(#[from] ConnectError),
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::connect::transport::{RelayHttpFuture, RelayHttpResponse, RELAY_HTTP_TIMEOUT};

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
}

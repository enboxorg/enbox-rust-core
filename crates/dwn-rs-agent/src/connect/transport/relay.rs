//! Relay channel helpers: the wallet-side routes and the app-side relay
//! transport.
//!
//! The relay is an untrusted store-and-forward server that only ever sees
//! ciphertext. Wallet helpers fetch the sealed request, publish the ephemeral
//! handshake key, post the sealed response (or the literal `DENIED` token),
//! and poll the observational completion marker.

use std::time::Duration;

use serde_json::{json, Value};

use super::{
    encode_relay_state, resolve_relative_url, send_relay_request, validate_relay_state,
    ConnectTransportError, ConnectTransportResult, RelayHttp, RelayHttpMethod, RelayHttpRequest,
    RELAY_HTTP_TIMEOUT,
};
use crate::connect::types::X25519PublicJwk;

fn json_headers() -> Vec<(String, String)> {
    vec![("Content-Type".to_string(), "application/json".to_string())]
}

fn form_headers() -> Vec<(String, String)> {
    vec![(
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    )]
}

fn validate_relay_http_url(url: &str) -> ConnectTransportResult<()> {
    let parsed = url::Url::parse(url)
        .map_err(|_| ConnectTransportError::InvalidRequest("URL must be a valid absolute URL"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(ConnectTransportError::InvalidRequest(
            "URL must use HTTP or HTTPS",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectTransportError::InvalidRequest(
            "URL must not contain credentials",
        ));
    }
    Ok(())
}

fn form_urlencode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", form_encode(name), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn form_encode(part: &str) -> String {
    let mut out = String::new();
    for byte in part.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Fetches the sealed request JWE from the relay `request_uri` carried by the
/// wallet connect URI fragment. The pointer is single-use; a non-OK status
/// means it was already consumed or has expired.
pub async fn fetch_relay_request(
    http: &dyn RelayHttp,
    request_uri: &str,
) -> ConnectTransportResult<String> {
    validate_relay_http_url(request_uri)?;
    let response = send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Get,
            url: request_uri.to_string(),
            headers: Vec::new(),
            body: None,
            timeout: RELAY_HTTP_TIMEOUT,
        },
        None,
    )
    .await?;
    if !response.is_success() {
        return Err(ConnectTransportError::RequestFetchFailed {
            status: response.status,
        });
    }
    Ok(String::from_utf8_lossy(&response.body).into_owned())
}

/// Publishes the wallet's ephemeral X25519 handshake public key to the relay
/// at the `handshake` route derived from the request's `callback_url`.
pub async fn post_relay_handshake(
    http: &dyn RelayHttp,
    callback_url: &str,
    state: &str,
    wallet_epk: &X25519PublicJwk,
) -> ConnectTransportResult<()> {
    validate_relay_state(state)?;
    let handshake_url = resolve_relative_url(callback_url, "handshake")?;
    let body = serde_json::to_vec(&json!({"state": state, "walletEpk": wallet_epk.to_value()}))
        .map_err(|_| ConnectTransportError::InvalidRequest("handshake body must serialize"))?;
    let response = send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Post,
            url: handshake_url,
            headers: json_headers(),
            body: Some(body),
            timeout: RELAY_HTTP_TIMEOUT,
        },
        None,
    )
    .await?;
    if !response.is_success() {
        return Err(ConnectTransportError::HandshakeFailed {
            status: response.status,
        });
    }
    Ok(())
}

/// Posts the sealed response JWE, or the literal `DENIED` token, to the
/// request's `callback_url` as a form-encoded `id_token` and `state` body.
pub async fn post_relay_response(
    http: &dyn RelayHttp,
    callback_url: &str,
    state: &str,
    id_token: &str,
) -> ConnectTransportResult<()> {
    validate_relay_state(state)?;
    validate_relay_http_url(callback_url)?;
    let body = form_urlencode(&[("id_token", id_token), ("state", state)]);
    let response = send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Post,
            url: callback_url.to_string(),
            headers: form_headers(),
            body: Some(body.into_bytes()),
            timeout: RELAY_HTTP_TIMEOUT,
        },
        None,
    )
    .await?;
    if !response.is_success() {
        return Err(ConnectTransportError::CallbackFailed {
            status: response.status,
        });
    }
    Ok(())
}

/// Polls the relay's completion marker at the `complete/{state}` route derived
/// from `callback_url` until the app signals completion, the budget lapses,
/// or the relay answers 404 (a relay that predates the completion route
/// short-circuits immediately). Transient failures degrade to `false`.
pub async fn poll_relay_complete(
    http: &dyn RelayHttp,
    callback_url: &str,
    state: &str,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let Ok(encoded_state) = encode_relay_state(state) else {
        return false;
    };
    let Ok(complete_url) = resolve_relative_url(callback_url, &format!("complete/{encoded_state}"))
    else {
        return false;
    };
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let result = send_relay_request(
            http,
            RelayHttpRequest {
                method: RelayHttpMethod::Get,
                url: complete_url.clone(),
                headers: Vec::new(),
                body: None,
                timeout: RELAY_HTTP_TIMEOUT,
            },
            None,
        )
        .await;
        if let Ok(response) = result {
            if response.is_success() {
                if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&response.body) {
                    if map.get("completed").and_then(Value::as_bool) == Some(true) {
                        return true;
                    }
                }
            } else if response.status == 404 {
                return false;
            }
        }
        tokio::time::sleep(interval).await;
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    use serde_json::json;

    use super::super::{
        RelayHttpFuture, RelayHttpResponse, RELAY_COMPLETE_POLL_INTERVAL, RELAY_COMPLETE_TIMEOUT,
    };

    pub(crate) const CONNECT_SERVER_URL: &str = "https://relay.example/connect";
    pub(crate) const REQUEST_URI: &str = "https://relay.example/connect/authorize/8b2f.jwt";
    pub(crate) const STATE: &str = "client-state-correlator";
    pub(crate) const TEST_WALLET_EPK_X: &str = "ZakEQ3d82ak4Vawhuarto4jHVubZwVBUz6fJXP9xIk8";

    /// Scriptable host HTTP fake: records every request and answers via a
    /// closure indexed by call number.
    pub(crate) struct FakeRelayHttp {
        requests: Mutex<Vec<RelayHttpRequest>>,
        responder: Box<
            dyn Fn(usize, &RelayHttpRequest) -> ConnectTransportResult<RelayHttpResponse>
                + Send
                + Sync,
        >,
    }

    impl FakeRelayHttp {
        pub(crate) fn new(
            responder: impl Fn(usize, &RelayHttpRequest) -> ConnectTransportResult<RelayHttpResponse>
                + Send
                + Sync
                + 'static,
        ) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                requests: Mutex::new(Vec::new()),
                responder: Box::new(responder),
            })
        }

        pub(crate) fn requests(&self) -> Vec<RelayHttpRequest> {
            self.requests.lock().unwrap().clone()
        }

        pub(crate) fn urls(&self) -> Vec<String> {
            self.requests()
                .into_iter()
                .map(|request| request.url)
                .collect()
        }

        pub(crate) fn call_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    impl RelayHttp for FakeRelayHttp {
        fn request<'a>(
            &'a self,
            request: RelayHttpRequest,
        ) -> RelayHttpFuture<'a, ConnectTransportResult<RelayHttpResponse>> {
            Box::pin(async move {
                let index = {
                    let mut requests = self.requests.lock().unwrap();
                    let index = requests.len();
                    requests.push(request.clone());
                    index
                };
                (self.responder)(index, &request)
            })
        }
    }

    pub(crate) fn json_response(
        status: u16,
        value: Value,
    ) -> ConnectTransportResult<RelayHttpResponse> {
        Ok(RelayHttpResponse {
            status,
            headers: Vec::new(),
            body: serde_json::to_vec(&value).unwrap(),
        })
    }

    pub(crate) fn text_response(
        status: u16,
        body: &str,
    ) -> ConnectTransportResult<RelayHttpResponse> {
        Ok(RelayHttpResponse {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        })
    }

    pub(crate) fn test_wallet_epk() -> X25519PublicJwk {
        X25519PublicJwk::from_canonical_x(TEST_WALLET_EPK_X).unwrap()
    }

    #[tokio::test]
    async fn fetch_relay_request_returns_the_sealed_request_body() {
        let http = FakeRelayHttp::new(|_, _| text_response(200, "SEALED_REQUEST_JWE"));
        let jwe = fetch_relay_request(http.as_ref(), REQUEST_URI)
            .await
            .unwrap();
        assert_eq!(jwe, "SEALED_REQUEST_JWE");
        let requests = http.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, REQUEST_URI);
        assert_eq!(requests[0].method, RelayHttpMethod::Get);
        assert_eq!(requests[0].timeout, RELAY_HTTP_TIMEOUT);
    }

    #[tokio::test]
    async fn fetch_relay_request_fails_when_the_single_use_pointer_is_consumed() {
        let http = FakeRelayHttp::new(|_, _| text_response(404, "Not Found"));
        let error = fetch_relay_request(http.as_ref(), REQUEST_URI)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "request_fetch_failed");
        assert!(error.to_string().contains("single-use"));
        assert_eq!(
            error,
            ConnectTransportError::RequestFetchFailed { status: 404 }
        );
    }

    #[tokio::test]
    async fn post_relay_response_posts_a_form_encoded_id_token_and_state() {
        let http = FakeRelayHttp::new(|_, _| json_response(201, json!({"ok": true})));
        post_relay_response(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            "abc123",
            "SEALED_RESPONSE_JWE",
        )
        .await
        .unwrap();
        let requests = http.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, format!("{CONNECT_SERVER_URL}/callback"));
        assert_eq!(requests[0].method, RelayHttpMethod::Post);
        assert_eq!(requests[0].headers, form_headers());
        let body = String::from_utf8(requests[0].body.clone().unwrap()).unwrap();
        let parsed: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert!(parsed.contains(&("id_token".to_string(), "SEALED_RESPONSE_JWE".to_string())));
        assert!(parsed.contains(&("state".to_string(), "abc123".to_string())));
        assert_eq!(parsed.len(), 2);
    }

    #[tokio::test]
    async fn post_relay_response_fails_on_a_non_ok_status() {
        let http = FakeRelayHttp::new(|_, _| text_response(400, "Bad Request"));
        let error = post_relay_response(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            "abc123",
            "DENIED",
        )
        .await
        .unwrap_err();
        assert_eq!(error, ConnectTransportError::CallbackFailed { status: 400 });
        assert!(error
            .to_string()
            .contains("callback POST failed with HTTP 400"));
    }

    #[tokio::test(start_paused = true)]
    async fn poll_relay_complete_polls_the_marker_derived_from_the_callback_url_until_completed() {
        let http = FakeRelayHttp::new(|index, _| {
            if index == 0 {
                json_response(200, json!({"completed": false}))
            } else {
                json_response(200, json!({"completed": true}))
            }
        });
        let started = tokio::time::Instant::now();
        let completed = poll_relay_complete(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            STATE,
            RELAY_COMPLETE_TIMEOUT,
            RELAY_COMPLETE_POLL_INTERVAL,
        )
        .await;
        assert!(completed);
        assert_eq!(
            http.urls(),
            vec![format!("{CONNECT_SERVER_URL}/complete/{STATE}"); 2]
        );
        assert_eq!(started.elapsed(), Duration::from_millis(1000));
    }

    #[tokio::test(start_paused = true)]
    async fn poll_relay_complete_short_circuits_to_false_on_relays_without_the_route() {
        let http = FakeRelayHttp::new(|_, _| text_response(404, "Not Found"));
        let started = tokio::time::Instant::now();
        let completed = poll_relay_complete(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            STATE,
            RELAY_COMPLETE_TIMEOUT,
            RELAY_COMPLETE_POLL_INTERVAL,
        )
        .await;
        assert!(!completed);
        assert_eq!(http.call_count(), 1);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn poll_relay_complete_returns_false_when_the_budget_lapses_without_the_marker() {
        let http = FakeRelayHttp::new(|_, _| json_response(200, json!({"completed": false})));
        let completed = poll_relay_complete(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            STATE,
            Duration::from_secs(3),
            Duration::from_secs(1),
        )
        .await;
        assert!(!completed);
        // 3 s budget / 1 s poll interval
        assert_eq!(http.call_count(), 3);
    }

    #[tokio::test]
    async fn post_relay_handshake_posts_state_and_public_wallet_epk_to_handshake() {
        let http = FakeRelayHttp::new(|_, _| json_response(201, json!({"ok": true})));
        let wallet_epk = test_wallet_epk();
        post_relay_handshake(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            "abc123",
            &wallet_epk,
        )
        .await
        .unwrap();
        let requests = http.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, format!("{CONNECT_SERVER_URL}/handshake"));
        assert_eq!(requests[0].method, RelayHttpMethod::Post);
        assert_eq!(requests[0].headers, json_headers());
        let body: Value = serde_json::from_slice(&requests[0].body.clone().unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"state": "abc123", "walletEpk": wallet_epk.to_value()})
        );
    }

    #[tokio::test]
    async fn post_relay_handshake_rejects_private_keys_and_non_ok_relay_responses() {
        let private = json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": TEST_WALLET_EPK_X,
            "d": "vxvvbso9-Eo1mJZR_oCc6hIoh72EmWKBc0i_21c5LwQ"
        });
        assert!(serde_json::from_value::<X25519PublicJwk>(private).is_err());
        assert!(serde_json::from_value::<X25519PublicJwk>(
            json!({"kty": "OKP", "crv": "X25519", "x": "abc"})
        )
        .is_err());

        let http = FakeRelayHttp::new(|_, _| text_response(409, "Conflict"));
        let error = post_relay_handshake(
            http.as_ref(),
            &format!("{CONNECT_SERVER_URL}/callback"),
            "abc123",
            &test_wallet_epk(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            ConnectTransportError::HandshakeFailed { status: 409 }
        );
        assert!(error
            .to_string()
            .contains("handshake POST failed with HTTP 409"));
    }
}

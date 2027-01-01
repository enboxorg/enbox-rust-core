//! Relay channel helpers: the wallet-side routes and the app-side relay
//! transport.
//!
//! The relay is an untrusted store-and-forward server that only ever sees
//! ciphertext. Wallet helpers fetch the sealed request, publish the ephemeral
//! handshake key, post the sealed response (or the literal `DENIED` token),
//! and poll the observational completion marker.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::{
    concatenate_url, encode_relay_state, resolve_relative_url, send_relay_request,
    validate_relay_state, ConnectTransportError, ConnectTransportResult, HandshakeCallback,
    RelayHttp, RelayHttpMethod, RelayHttpRequest, RelayHttpResponse, WalletUriHandoff,
    RELAY_DEFAULT_POLL_INTERVAL, RELAY_DEFAULT_TIMEOUT, RELAY_HTTP_TIMEOUT,
};
use crate::connect::types::{ReplyDescriptor, X25519PublicJwk, CONNECT_DENIED_TOKEN};
use crate::connect::uri::build_wallet_connect_uri;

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

/// Pushes the sealed request to `POST /connect/par` and returns the wallet URI
/// handoff carrying the returned `request_uri` and the fragment `request_key`.
pub async fn push_par_request(
    http: &dyn RelayHttp,
    connect_server_url: &str,
    wallet_uri: &str,
    request_jwe: &str,
    request_key: &Zeroizing<[u8; 32]>,
    timeout: Duration,
    cancellation: Option<&CancellationToken>,
) -> ConnectTransportResult<WalletUriHandoff> {
    let par_url = concatenate_url(connect_server_url, "par")?;
    let body = serde_json::to_vec(&json!({"request": request_jwe}))
        .map_err(|_| ConnectTransportError::InvalidRequest("PAR body must serialize"))?;
    let response = send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Post,
            url: par_url,
            headers: json_headers(),
            body: Some(body),
            follow_redirects: true,
            timeout,
        },
        cancellation,
    )
    .await?;
    if !response.is_success() {
        return Err(ConnectTransportError::ParFailed {
            status: response.status,
        });
    }
    let parsed: Value =
        serde_json::from_slice(&response.body).map_err(|_| ConnectTransportError::ParMalformed)?;
    let request_uri = parsed
        .get("request_uri")
        .and_then(Value::as_str)
        .ok_or(ConnectTransportError::ParMalformed)?
        .to_string();
    let expires_in = parsed
        .get("expires_in")
        .and_then(Value::as_f64)
        .ok_or(ConnectTransportError::ParMalformed)?;
    let wallet_uri =
        build_wallet_connect_uri(wallet_uri, &request_uri, request_key).map_err(|_| {
            ConnectTransportError::InvalidRequest("wallet URI or request URI is invalid")
        })?;
    Ok(WalletUriHandoff {
        wallet_uri,
        request_uri,
        expires_in,
    })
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
            follow_redirects: true,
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
            follow_redirects: true,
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

/// Posts the observational completion marker for `state` to the relay's
/// `complete` route derived from `connect_server_url`.
pub async fn post_relay_complete(
    http: &dyn RelayHttp,
    connect_server_url: &str,
    state: &str,
    timeout: Duration,
    cancellation: Option<&CancellationToken>,
) -> ConnectTransportResult<()> {
    let complete_url = concatenate_url(connect_server_url, "complete")?;
    let body = serde_json::to_vec(&json!({"state": state}))
        .map_err(|_| ConnectTransportError::InvalidRequest("completion body must serialize"))?;
    let response = send_relay_request(
        http,
        RelayHttpRequest {
            method: RelayHttpMethod::Post,
            url: complete_url,
            headers: json_headers(),
            body: Some(body),
            follow_redirects: true,
            timeout,
        },
        cancellation,
    )
    .await?;
    if !response.is_success() {
        return Err(ConnectTransportError::CompletionFailed {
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
            follow_redirects: true,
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
                follow_redirects: true,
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

/// App-side connect transport over the relay HTTP channel.
///
/// `request_profile()` mints the single-use fragment key and records the
/// client-supplied `state` correlator; `deliver_request()` pushes the sealed
/// request and returns the wallet URI handoff; `await_response()` polls the
/// handshake and token routes until the wallet publishes its ephemeral
/// `walletEpk` and later responds, the user denies, or the poll budget is
/// exhausted.
#[derive(Clone)]
pub struct RelayClientTransport {
    connect_server_url: String,
    wallet_uri: String,
    poll_interval: Duration,
    timeout: Duration,
    http: Arc<dyn RelayHttp>,
    cancellation: Option<CancellationToken>,
    on_claimed: Option<Arc<dyn Fn() + Send + Sync>>,
    request_key: Option<Zeroizing<[u8; 32]>>,
    state: Option<String>,
    request_uri: Option<String>,
}

struct PollState {
    token_url: String,
    handshake_url: String,
    status_url: Option<String>,
    deadline: Instant,
    claimed: bool,
    handshake_done: bool,
}

impl RelayClientTransport {
    pub fn new(
        connect_server_url: impl Into<String>,
        wallet_uri: impl Into<String>,
        http: Arc<dyn RelayHttp>,
    ) -> Self {
        Self {
            connect_server_url: connect_server_url.into(),
            wallet_uri: wallet_uri.into(),
            poll_interval: RELAY_DEFAULT_POLL_INTERVAL,
            timeout: RELAY_DEFAULT_TIMEOUT,
            http,
            cancellation: None,
            on_claimed: None,
            request_key: None,
            state: None,
            request_uri: None,
        }
    }

    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    pub fn with_on_claimed(mut self, on_claimed: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_claimed = Some(Arc::new(on_claimed));
        self
    }

    /// Mints the single-use 32-byte fragment key and returns it with the
    /// `direct_post` reply descriptor pointing at the relay callback route.
    pub fn request_profile(
        &mut self,
        state: &str,
    ) -> ConnectTransportResult<(Zeroizing<[u8; 32]>, ReplyDescriptor)> {
        validate_relay_state(state)?;
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key)
            .map_err(|_| ConnectTransportError::InvalidRequest("request key generation failed"))?;
        let callback_url = concatenate_url(&self.connect_server_url, "callback")?;
        self.request_key = Some(key.clone());
        self.state = Some(state.to_string());
        self.request_uri = None;
        Ok((key, ReplyDescriptor::DirectPost { callback_url }))
    }

    /// Pushes the sealed request to `POST /connect/par` and returns the wallet
    /// URI handoff carrying the returned `request_uri` and the fragment key.
    pub async fn deliver_request(&mut self, jwe: &str) -> ConnectTransportResult<WalletUriHandoff> {
        let request_key = self
            .request_key
            .as_ref()
            .ok_or(ConnectTransportError::ProfileRequired("deliver_request"))?
            .clone();
        let handoff = push_par_request(
            self.http.as_ref(),
            &self.connect_server_url,
            &self.wallet_uri,
            jwe,
            &request_key,
            RELAY_HTTP_TIMEOUT,
            self.cancellation.as_ref(),
        )
        .await?;
        self.request_uri = Some(handoff.request_uri.clone());
        Ok(handoff)
    }

    /// Polls `GET /connect/handshake/{state}` and `GET /connect/token/{state}.jwt`
    /// until the wallet responds, the user denies, or the timeout budget is
    /// exhausted.
    pub async fn await_response(
        &mut self,
        on_handshake: Option<HandshakeCallback<'_>>,
    ) -> ConnectTransportResult<String> {
        let state = self
            .state
            .clone()
            .ok_or(ConnectTransportError::ProfileRequired("await_response"))?;
        let encoded_state = encode_relay_state(&state)?;
        let token_url = concatenate_url(
            &self.connect_server_url,
            &format!("token/{encoded_state}.jwt"),
        )?;
        let handshake_url = concatenate_url(
            &self.connect_server_url,
            &format!("handshake/{encoded_state}"),
        )?;
        let status_url = self.resolve_claimed_status_url()?;
        let mut poll = PollState {
            token_url,
            handshake_url,
            status_url,
            deadline: Instant::now() + self.timeout,
            claimed: false,
            handshake_done: false,
        };

        self.check_cancelled()?;
        while Instant::now() < poll.deadline {
            self.check_cancelled()?;
            if let Some(body) = self.poll_response_cycle(&mut poll, on_handshake).await? {
                return Ok(body);
            }
        }
        Err(ConnectTransportError::ResponseTimeout {
            timeout_ms: self.timeout.as_millis() as u64,
        })
    }

    /// Posts the observational completion marker keyed by this handshake's
    /// `state`. The per-call timeout applies; the session cancellation token
    /// does not, so a post-success cancellation cannot abort the beacon.
    pub async fn confirm_complete(&mut self) -> ConnectTransportResult<()> {
        let state = self
            .state
            .clone()
            .ok_or(ConnectTransportError::ProfileRequired("confirm_complete"))?;
        post_relay_complete(
            self.http.as_ref(),
            &self.connect_server_url,
            &state,
            RELAY_HTTP_TIMEOUT,
            None,
        )
        .await
    }

    async fn poll_response_cycle(
        &self,
        poll: &mut PollState,
        on_handshake: Option<HandshakeCallback<'_>>,
    ) -> ConnectTransportResult<Option<String>> {
        let deadline = poll.deadline;
        self.try_handshake(poll, on_handshake, Some(deadline))
            .await?;
        if Instant::now() >= deadline {
            return Ok(None);
        }

        let body = self.poll_token(&poll.token_url, Some(deadline)).await?;
        if let Some(body) = body {
            if body != CONNECT_DENIED_TOKEN && !poll.handshake_done {
                // One final check handles the race where the wallet posted handshake
                // and response back-to-back between the two polls. Do not clip this
                // recovery lookup to an already-exhausted polling deadline now that
                // the single-use response token has been consumed.
                self.try_handshake(poll, on_handshake, None).await?;
            }
            return Ok(Some(body));
        }

        if Instant::now() >= deadline {
            return Ok(None);
        }

        if let Some(status_url) = poll.status_url.clone() {
            if !poll.claimed && !poll.handshake_done {
                let claimed = self
                    .poll_claimed_status(&status_url, Some(deadline))
                    .await?;
                if claimed {
                    poll.claimed = true;
                    if let Some(on_claimed) = &self.on_claimed {
                        on_claimed();
                    }
                }
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            self.sleep_until_next_poll(self.poll_interval.min(remaining))
                .await?;
        }
        Ok(None)
    }

    async fn try_handshake(
        &self,
        poll: &mut PollState,
        on_handshake: Option<HandshakeCallback<'_>>,
        deadline: Option<Instant>,
    ) -> ConnectTransportResult<()> {
        if poll.handshake_done {
            return Ok(());
        }
        let Some(callback) = on_handshake else {
            return Ok(());
        };
        let Some(wallet_epk) = self.poll_handshake(&poll.handshake_url, deadline).await? else {
            return Ok(());
        };
        poll.handshake_done = true;
        callback(&wallet_epk)?;
        Ok(())
    }

    /// Fetches the relay's handshake key once. A 404 means the relay predates
    /// the route and is a hard error; transient failures are not ready yet.
    async fn poll_handshake(
        &self,
        handshake_url: &str,
        deadline: Option<Instant>,
    ) -> ConnectTransportResult<Option<X25519PublicJwk>> {
        let Some(response) = self.fetch_poll(handshake_url, deadline).await? else {
            return Ok(None);
        };
        if response.status == 404 {
            return Err(ConnectTransportError::HandshakeUnsupported);
        }
        if response.is_success() {
            let Ok(Value::Object(payload)) = serde_json::from_slice::<Value>(&response.body) else {
                return Ok(None);
            };
            if payload.get("ready").and_then(Value::as_bool) == Some(true) {
                let Some(wallet_epk) = payload.get("walletEpk") else {
                    return Ok(None);
                };
                let parsed: X25519PublicJwk =
                    serde_json::from_value(wallet_epk.clone()).map_err(|_| {
                        ConnectTransportError::InvalidKey(
                            "walletEpk must be an X25519 public JWK without private key material",
                        )
                    })?;
                return Ok(Some(parsed));
            }
        }
        Ok(None)
    }

    /// Polls the token route once. A non-empty 2xx body ends the wait; empty
    /// 2xx (204) and non-2xx statuses are steady not-ready states.
    async fn poll_token(
        &self,
        token_url: &str,
        deadline: Option<Instant>,
    ) -> ConnectTransportResult<Option<String>> {
        let Some(response) = self.fetch_poll(token_url, deadline).await? else {
            return Ok(None);
        };
        if response.is_success() {
            let body = String::from_utf8_lossy(&response.body);
            if !body.is_empty() {
                return Ok(Some(body.into_owned()));
            }
        }
        Ok(None)
    }

    /// Polls the claimed marker once. Older relays without the status route
    /// and transient failures degrade silently.
    async fn poll_claimed_status(
        &self,
        status_url: &str,
        deadline: Option<Instant>,
    ) -> ConnectTransportResult<bool> {
        let response = match self.fetch_poll(status_url, deadline).await {
            Ok(Some(response)) => response,
            Ok(None) => return Ok(false),
            Err(ConnectTransportError::Cancelled) => return Err(ConnectTransportError::Cancelled),
            Err(_) => return Ok(false),
        };
        if !response.is_success() {
            return Ok(false);
        }
        let Ok(Value::Object(status)) = serde_json::from_slice::<Value>(&response.body) else {
            return Ok(false);
        };
        Ok(status.get("claimed").and_then(Value::as_bool) == Some(true))
    }

    /// Executes one abort-aware poll fetch, returning `None` on transient
    /// network errors and per-request timeouts.
    async fn fetch_poll(
        &self,
        url: &str,
        deadline: Option<Instant>,
    ) -> ConnectTransportResult<Option<RelayHttpResponse>> {
        let request = RelayHttpRequest {
            method: RelayHttpMethod::Get,
            url: url.to_string(),
            headers: Vec::new(),
            body: None,
            follow_redirects: true,
            timeout: request_timeout(deadline),
        };
        match send_relay_request(self.http.as_ref(), request, self.cancellation.as_ref()).await {
            Ok(response) => Ok(Some(response)),
            Err(ConnectTransportError::Cancelled) => Err(ConnectTransportError::Cancelled),
            Err(error @ ConnectTransportError::BodyTooLarge { .. }) => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Resolves the claimed-status URL from the `request_uri` captured by
    /// `deliver_request()` when status observation was requested. The request
    /// ID rides in the `request_uri` returned by the PAR.
    fn resolve_claimed_status_url(&self) -> ConnectTransportResult<Option<String>> {
        if self.on_claimed.is_none() {
            return Ok(None);
        }
        let Some(request_uri) = &self.request_uri else {
            return Ok(None);
        };
        let Some(request_id) = authorize_request_id(request_uri) else {
            return Ok(None);
        };
        Ok(Some(concatenate_url(
            &self.connect_server_url,
            &format!("status/{request_id}"),
        )?))
    }

    fn check_cancelled(&self) -> ConnectTransportResult<()> {
        match &self.cancellation {
            Some(token) if token.is_cancelled() => Err(ConnectTransportError::Cancelled),
            _ => Ok(()),
        }
    }

    async fn sleep_until_next_poll(&self, delay: Duration) -> ConnectTransportResult<()> {
        match &self.cancellation {
            None => {
                tokio::time::sleep(delay).await;
                Ok(())
            }
            Some(token) => {
                if token.is_cancelled() {
                    return Err(ConnectTransportError::Cancelled);
                }
                tokio::select! {
                    biased;
                    _ = token.cancelled() => Err(ConnectTransportError::Cancelled),
                    _ = tokio::time::sleep(delay) => Ok(()),
                }
            }
        }
    }
}

/// Per-request abort budget: the 30 s default clipped to the remaining poll
/// budget, never below 1 ms.
fn request_timeout(deadline: Option<Instant>) -> Duration {
    match deadline {
        None => RELAY_HTTP_TIMEOUT,
        Some(deadline) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            remaining
                .min(RELAY_HTTP_TIMEOUT)
                .max(Duration::from_millis(1))
        }
    }
}

/// Extracts the request ID from a relay `request_uri` shaped like
/// `.../connect/authorize/{requestId}.jwt`.
fn authorize_request_id(request_uri: &str) -> Option<&str> {
    let trimmed = request_uri.strip_suffix(".jwt")?;
    let (_, request_id) = trimmed.rsplit_once("/connect/authorize/")?;
    if request_id.is_empty() || request_id.contains('/') {
        return None;
    }
    Some(request_id)
}

impl super::ConnectTransport for RelayClientTransport {
    fn requires_handshake(&self) -> bool {
        true
    }

    fn request_profile(
        &mut self,
        state: &str,
    ) -> ConnectTransportResult<super::ConnectRequestProfile> {
        let (request_key, reply) = RelayClientTransport::request_profile(self, state)?;
        Ok(super::ConnectRequestProfile {
            encryption: super::RequestProfileEncryption::Dir { request_key },
            reply,
        })
    }

    fn deliver_request<'a>(
        &'a mut self,
        jwe: &'a str,
    ) -> super::ConnectTransportFuture<'a, ConnectTransportResult<Option<WalletUriHandoff>>> {
        Box::pin(async move {
            Ok(Some(
                RelayClientTransport::deliver_request(self, jwe).await?,
            ))
        })
    }

    fn await_response<'a>(
        &'a mut self,
        on_handshake: Option<HandshakeCallback<'a>>,
    ) -> super::ConnectTransportFuture<'a, ConnectTransportResult<String>> {
        Box::pin(async move { RelayClientTransport::await_response(self, on_handshake).await })
    }

    fn confirm_complete<'a>(
        &'a mut self,
    ) -> super::ConnectTransportFuture<'a, ConnectTransportResult<()>> {
        Box::pin(async move { RelayClientTransport::confirm_complete(self).await })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    use serde_json::json;

    use super::super::{
        RelayHttpFuture, RelayHttpResponse, RELAY_COMPLETE_POLL_INTERVAL, RELAY_COMPLETE_TIMEOUT,
    };
    use crate::connect::uri::parse_wallet_connect_uri;

    pub(crate) const CONNECT_SERVER_URL: &str = "https://relay.example/connect";
    pub(crate) const WALLET_URI: &str = "https://wallet.example/connect/app";
    pub(crate) const REQUEST_URI: &str = "https://relay.example/connect/authorize/8b2f.jwt";
    pub(crate) const STATE: &str = "client-state-correlator";
    pub(crate) const TEST_WALLET_EPK_X: &str = "ZakEQ3d82ak4Vawhuarto4jHVubZwVBUz6fJXP9xIk8";

    type SyncResponder = Box<
        dyn Fn(usize, &RelayHttpRequest) -> ConnectTransportResult<RelayHttpResponse> + Send + Sync,
    >;
    type AsyncResponder = Box<
        dyn Fn(
                usize,
                RelayHttpRequest,
            ) -> RelayHttpFuture<'static, ConnectTransportResult<RelayHttpResponse>>
            + Send
            + Sync,
    >;

    enum Responder {
        Sync(SyncResponder),
        Async(AsyncResponder),
    }

    /// Scriptable host HTTP fake: records every request and answers via a
    /// closure indexed by call number.
    pub(crate) struct FakeRelayHttp {
        requests: Mutex<Vec<RelayHttpRequest>>,
        responder: Responder,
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
                responder: Responder::Sync(Box::new(responder)),
            })
        }

        pub(crate) fn new_async(
            responder: impl Fn(
                    usize,
                    RelayHttpRequest,
                )
                    -> RelayHttpFuture<'static, ConnectTransportResult<RelayHttpResponse>>
                + Send
                + Sync
                + 'static,
        ) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                requests: Mutex::new(Vec::new()),
                responder: Responder::Async(Box::new(responder)),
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
                match &self.responder {
                    Responder::Sync(responder) => responder(index, &request),
                    Responder::Async(responder) => responder(index, request).await,
                }
            })
        }
    }

    pub(crate) fn network_error() -> ConnectTransportResult<RelayHttpResponse> {
        Err(ConnectTransportError::Http("Failed to fetch".to_string()))
    }

    fn par_ok() -> ConnectTransportResult<RelayHttpResponse> {
        json_response(201, json!({"request_uri": REQUEST_URI, "expires_in": 600}))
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

    #[tokio::test]
    async fn pushes_the_sealed_request_via_par_and_hands_off_a_wallet_uri() {
        let http = FakeRelayHttp::new(|_, _| par_ok());
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone());
        let (request_key, reply) = transport.request_profile(STATE).unwrap();
        assert_eq!(
            reply,
            ReplyDescriptor::DirectPost {
                callback_url: format!("{CONNECT_SERVER_URL}/callback")
            }
        );
        let handoff = transport
            .deliver_request("SEALED_REQUEST_JWE")
            .await
            .unwrap();
        let requests = http.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url, format!("{CONNECT_SERVER_URL}/par"));
        assert_eq!(requests[0].method, RelayHttpMethod::Post);
        assert_eq!(requests[0].headers, json_headers());
        let body: Value = serde_json::from_slice(requests[0].body.as_ref().unwrap()).unwrap();
        assert_eq!(body, json!({"request": "SEALED_REQUEST_JWE"}));
        assert_eq!(handoff.request_uri, REQUEST_URI);
        assert_eq!(handoff.expires_in, 600.0);
        let parsed = parse_wallet_connect_uri(&handoff.wallet_uri).unwrap();
        assert_eq!(parsed.request_uri, REQUEST_URI);
        assert_eq!(*parsed.encryption_key, *request_key);
    }

    #[tokio::test(start_paused = true)]
    async fn polls_the_token_route_until_the_wallet_response_arrives() {
        let http = FakeRelayHttp::new(|index, _| {
            if index < 2 {
                text_response(404, "Not Found")
            } else {
                text_response(200, "SEALED_RESPONSE_JWE")
            }
        });
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone());
        transport.request_profile(STATE).unwrap();
        let started = tokio::time::Instant::now();
        let response = transport.await_response(None).await.unwrap();
        assert_eq!(response, "SEALED_RESPONSE_JWE");
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert_eq!(http.call_count(), 3);
        assert_eq!(
            http.urls()[0],
            format!("{CONNECT_SERVER_URL}/token/{STATE}.jwt")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn treats_a_204_empty_body_as_not_ready_and_keeps_polling() {
        let http = FakeRelayHttp::new(|index, _| {
            if index < 2 {
                text_response(204, "")
            } else {
                text_response(200, "SEALED_RESPONSE_JWE")
            }
        });
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone());
        transport.request_profile(STATE).unwrap();
        let started = tokio::time::Instant::now();
        let response = transport.await_response(None).await.unwrap();
        assert_eq!(response, "SEALED_RESPONSE_JWE");
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert_eq!(http.call_count(), 3);
    }

    #[tokio::test]
    async fn surfaces_the_denied_token_verbatim() {
        let http = FakeRelayHttp::new(|_, _| text_response(200, "DENIED"));
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http);
        transport.request_profile(STATE).unwrap();
        assert_eq!(transport.await_response(None).await.unwrap(), "DENIED");
    }

    #[tokio::test(start_paused = true)]
    async fn times_out_after_the_poll_budget() {
        let http = FakeRelayHttp::new(|_, _| text_response(404, "Not Found"));
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone());
        transport.request_profile(STATE).unwrap();
        let error = transport.await_response(None).await.unwrap_err();
        assert_eq!(
            error,
            ConnectTransportError::ResponseTimeout {
                timeout_ms: 300_000
            }
        );
        assert!(error.to_string().contains("timed out after 300000ms"));
        // 300 s budget / 3 s poll interval
        assert_eq!(http.call_count(), 100);
    }

    #[tokio::test]
    async fn stops_polling_while_sleeping_when_the_session_is_aborted() {
        let polled = Arc::new(tokio::sync::Notify::new());
        let polled_in_http = polled.clone();
        let http = FakeRelayHttp::new(move |_, _| {
            polled_in_http.notify_one();
            text_response(404, "Not Found")
        });
        let cancellation = CancellationToken::new();
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone())
            .with_poll_interval(Duration::from_secs(60))
            .with_cancellation(cancellation.clone());
        transport.request_profile(STATE).unwrap();

        let handle = tokio::spawn(async move { transport.await_response(None).await });
        polled.notified().await;
        cancellation.cancel();

        let error = handle.await.unwrap().unwrap_err();
        assert_eq!(error, ConnectTransportError::Cancelled);
        assert_eq!(http.call_count(), 1);
    }

    #[tokio::test]
    async fn aborts_an_in_flight_relay_request_with_the_session_signal() {
        struct PendingHttp {
            requests: Mutex<usize>,
            started: Arc<tokio::sync::Notify>,
        }
        impl RelayHttp for PendingHttp {
            fn request<'a>(
                &'a self,
                _request: RelayHttpRequest,
            ) -> RelayHttpFuture<'a, ConnectTransportResult<RelayHttpResponse>> {
                Box::pin(async move {
                    *self.requests.lock().unwrap() += 1;
                    self.started.notify_one();
                    std::future::pending::<ConnectTransportResult<RelayHttpResponse>>().await
                })
            }
        }
        let started = Arc::new(tokio::sync::Notify::new());
        let http = Arc::new(PendingHttp {
            requests: Mutex::new(0),
            started: started.clone(),
        });
        let cancellation = CancellationToken::new();
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone())
            .with_cancellation(cancellation.clone());
        transport.request_profile(STATE).unwrap();

        let handle = tokio::spawn(async move { transport.await_response(None).await });
        started.notified().await;
        cancellation.cancel();

        let error = handle.await.unwrap().unwrap_err();
        assert_eq!(error, ConnectTransportError::Cancelled);
        assert_eq!(*http.requests.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn rejects_out_of_order_relay_transport_calls() {
        let http = FakeRelayHttp::new(|_, _| par_ok());
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http);
        for error in [
            transport
                .deliver_request("SEALED_REQUEST_JWE")
                .await
                .unwrap_err(),
            transport.await_response(None).await.unwrap_err(),
            transport.confirm_complete().await.unwrap_err(),
        ] {
            assert_eq!(error.code(), "request_profile_required");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reports_claimed_once_via_on_claimed_while_polling_for_the_response() {
        let status_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let status_calls_counter = status_calls.clone();
        let token_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let token_calls_counter = token_calls.clone();
        let http = FakeRelayHttp::new(move |_, request| {
            if request.url.ends_with("/par") {
                return par_ok();
            }
            if request.url.contains("/status/") {
                let call = status_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return json_response(200, json!({"claimed": call >= 1}));
            }
            if request.url.contains("/token/") {
                let call = token_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return if call < 3 {
                    text_response(404, "Not Found")
                } else {
                    text_response(200, "SEALED_RESPONSE_JWE")
                };
            }
            Err(ConnectTransportError::InvalidRequest("unexpected URL"))
        });
        let claims = Arc::new(Mutex::new(Vec::new()));
        let claims_in_callback = claims.clone();
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone())
            .with_on_claimed(move || claims_in_callback.lock().unwrap().push(1));
        transport.request_profile(STATE).unwrap();
        transport
            .deliver_request("SEALED_REQUEST_JWE")
            .await
            .unwrap();

        let response = transport.await_response(None).await.unwrap();
        assert_eq!(response, "SEALED_RESPONSE_JWE");
        assert_eq!(*claims.lock().unwrap(), vec![1]);
        assert_eq!(http.call_count(), 7);
        let urls = http.urls();
        assert_eq!(urls[2], format!("{CONNECT_SERVER_URL}/status/8b2f"));
        assert_eq!(urls[4], format!("{CONNECT_SERVER_URL}/status/8b2f"));
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_poll_the_status_route_when_on_claimed_is_not_provided() {
        let http = FakeRelayHttp::new(|index, _| match index {
            0 => par_ok(),
            1 => text_response(404, "Not Found"),
            _ => text_response(200, "SEALED_RESPONSE_JWE"),
        });
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone());
        transport.request_profile(STATE).unwrap();
        transport
            .deliver_request("SEALED_REQUEST_JWE")
            .await
            .unwrap();
        transport.await_response(None).await.unwrap();
        assert_eq!(http.call_count(), 3);
        for url in http.urls().iter().skip(1) {
            assert!(!url.contains("/status/"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn polls_the_handshake_until_wallet_epk_arrives_and_invokes_on_handshake_before_returning(
    ) {
        let handshake_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshake_calls_counter = handshake_calls.clone();
        let token_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let token_calls_counter = token_calls.clone();
        let http = FakeRelayHttp::new(move |_, request| {
            if request.url.contains("/handshake/") {
                let call =
                    handshake_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return if call == 0 {
                    json_response(200, json!({"ready": false}))
                } else {
                    json_response(
                        200,
                        json!({"ready": true, "walletEpk": test_wallet_epk().to_value()}),
                    )
                };
            }
            if request.url.contains("/token/") {
                let call = token_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return if call < 2 {
                    text_response(204, "")
                } else {
                    text_response(200, "SEALED_RESPONSE_JWE")
                };
            }
            Err(ConnectTransportError::InvalidRequest("unexpected URL"))
        });
        let received = Mutex::new(Vec::new());
        let on_handshake = |wallet_epk: &X25519PublicJwk| -> ConnectTransportResult<()> {
            received.lock().unwrap().push(wallet_epk.clone());
            Ok(())
        };
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http);
        transport.request_profile(STATE).unwrap();
        let response = transport.await_response(Some(&on_handshake)).await.unwrap();
        assert_eq!(response, "SEALED_RESPONSE_JWE");
        assert_eq!(*received.lock().unwrap(), vec![test_wallet_epk()]);
        assert_eq!(handshake_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(token_calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn performs_a_final_handshake_check_when_the_token_arrives_before_the_handshake() {
        let handshake_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshake_calls_counter = handshake_calls.clone();
        let token_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let token_calls_counter = token_calls.clone();
        let http = FakeRelayHttp::new(move |_, request| {
            if request.url.contains("/handshake/") {
                let call =
                    handshake_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return if call == 0 {
                    json_response(200, json!({"ready": false}))
                } else {
                    json_response(
                        200,
                        json!({"ready": true, "walletEpk": test_wallet_epk().to_value()}),
                    )
                };
            }
            if request.url.contains("/token/") {
                token_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return text_response(200, "SEALED_RESPONSE_JWE");
            }
            Err(ConnectTransportError::InvalidRequest("unexpected URL"))
        });
        let received = Mutex::new(Vec::new());
        let on_handshake = |wallet_epk: &X25519PublicJwk| -> ConnectTransportResult<()> {
            received.lock().unwrap().push(wallet_epk.clone());
            Ok(())
        };
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http);
        transport.request_profile(STATE).unwrap();
        let response = transport.await_response(Some(&on_handshake)).await.unwrap();
        assert_eq!(response, "SEALED_RESPONSE_JWE");
        assert_eq!(*received.lock().unwrap(), vec![test_wallet_epk()]);
        assert_eq!(handshake_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(token_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fast_fails_on_404_or_private_handshake_payload_and_retries_transient_errors() {
        let on_handshake = |_: &X25519PublicJwk| -> ConnectTransportResult<()> { Ok(()) };

        let handshake_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshake_counter = handshake_calls.clone();
        let unsupported = FakeRelayHttp::new(move |_, _| {
            handshake_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            text_response(404, "Not Found")
        });
        let mut unsupported_transport =
            RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, unsupported.clone());
        unsupported_transport.request_profile(STATE).unwrap();
        let error = unsupported_transport
            .await_response(Some(&on_handshake))
            .await
            .unwrap_err();
        assert_eq!(error, ConnectTransportError::HandshakeUnsupported);
        assert_eq!(handshake_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let bad_key = FakeRelayHttp::new(|_, _| {
            json_response(
                200,
                json!({
                    "ready": true,
                    "walletEpk": {
                        "kty": "OKP",
                        "crv": "X25519",
                        "x": TEST_WALLET_EPK_X,
                        "d": "vxvvbso9-Eo1mJZR_oCc6hIoh72EmWKBc0i_21c5LwQ"
                    }
                }),
            )
        });
        let mut bad_key_transport =
            RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, bad_key);
        bad_key_transport.request_profile(STATE).unwrap();
        let error = bad_key_transport
            .await_response(Some(&on_handshake))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "invalid_key");
        assert!(error.to_string().contains("X25519 public JWK"));

        let handshake_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshake_calls_counter = handshake_calls.clone();
        let token_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let token_calls_counter = token_calls.clone();
        let transient = FakeRelayHttp::new(move |_, request| {
            if request.url.contains("/handshake/") {
                let call =
                    handshake_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return if call == 0 {
                    network_error()
                } else {
                    json_response(
                        200,
                        json!({"ready": true, "walletEpk": test_wallet_epk().to_value()}),
                    )
                };
            }
            if request.url.contains("/token/") {
                let call = token_calls_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return if call == 0 {
                    network_error()
                } else {
                    text_response(200, "SEALED_RESPONSE_JWE")
                };
            }
            Err(ConnectTransportError::InvalidRequest("unexpected URL"))
        });
        let received = Mutex::new(Vec::new());
        let on_handshake = |wallet_epk: &X25519PublicJwk| -> ConnectTransportResult<()> {
            received.lock().unwrap().push(wallet_epk.clone());
            Ok(())
        };
        let mut retry_transport =
            RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, transient);
        retry_transport.request_profile(STATE).unwrap();
        let response = retry_transport
            .await_response(Some(&on_handshake))
            .await
            .unwrap();
        assert_eq!(response, "SEALED_RESPONSE_JWE");
        assert_eq!(*received.lock().unwrap(), vec![test_wallet_epk()]);
        assert_eq!(handshake_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(token_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn posts_the_completion_marker_keyed_by_state() {
        let http = FakeRelayHttp::new(|index, _| {
            if index == 0 {
                par_ok()
            } else {
                json_response(
                    201,
                    json!({"ok": true, "status": {"code": 201, "message": "Created"}}),
                )
            }
        });
        let cancellation = CancellationToken::new();
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone())
            .with_cancellation(cancellation.clone());
        transport.request_profile(STATE).unwrap();
        transport
            .deliver_request("SEALED_REQUEST_JWE")
            .await
            .unwrap();
        // Post-success cancellation must not abort the completion beacon.
        cancellation.cancel();
        transport.confirm_complete().await.unwrap();
        let requests = http.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].url, format!("{CONNECT_SERVER_URL}/complete"));
        assert_eq!(requests[1].method, RelayHttpMethod::Post);
        let body: Value = serde_json::from_slice(requests[1].body.as_ref().unwrap()).unwrap();
        assert_eq!(body, json!({"state": STATE}));
    }

    #[tokio::test]
    async fn fails_the_completion_marker_on_relays_without_the_route() {
        let http = FakeRelayHttp::new(|_, _| text_response(404, "Not Found"));
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http);
        transport.request_profile(STATE).unwrap();
        let error = transport.confirm_complete().await.unwrap_err();
        assert_eq!(
            error,
            ConnectTransportError::CompletionFailed { status: 404 }
        );
        assert!(error
            .to_string()
            .contains("completion signal failed with HTTP 404"));
    }

    #[tokio::test]
    async fn fails_the_par_push_on_http_errors_and_malformed_responses() {
        let failing = FakeRelayHttp::new(|_, _| text_response(500, "Server Error"));
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, failing);
        transport.request_profile(STATE).unwrap();
        let error = transport
            .deliver_request("SEALED_REQUEST_JWE")
            .await
            .unwrap_err();
        assert_eq!(error, ConnectTransportError::ParFailed { status: 500 });
        assert!(error.to_string().contains("HTTP 500"));

        for malformed in [
            json!({}),
            json!({"request_uri": REQUEST_URI}),
            json!({"request_uri": REQUEST_URI, "expires_in": "600"}),
        ] {
            let http = FakeRelayHttp::new(move |_, _| json_response(201, malformed.clone()));
            let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http);
            transport.request_profile(STATE).unwrap();
            assert_eq!(
                transport
                    .deliver_request("SEALED_REQUEST_JWE")
                    .await
                    .unwrap_err(),
                ConnectTransportError::ParMalformed
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_clip_post_token_handshake_recovery_and_does_not_oversleep_the_deadline() {
        let handshake_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshake_counter = handshake_calls.clone();
        let http = FakeRelayHttp::new_async(move |_, request| {
            if request.url.contains("/handshake/") {
                let handshake_counter = handshake_counter.clone();
                return Box::pin(async move {
                    let call = handshake_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if call == 0 {
                        json_response(200, json!({"ready": false}))
                    } else {
                        json_response(
                            200,
                            json!({"ready": true, "walletEpk": test_wallet_epk().to_value()}),
                        )
                    }
                });
            }
            if request.url.contains("/token/") {
                return Box::pin(async move {
                    tokio::time::advance(Duration::from_secs(5)).await;
                    text_response(200, "sealed-response-jwe")
                });
            }
            Box::pin(async { Err(ConnectTransportError::InvalidRequest("unexpected URL")) })
        });
        let received = Mutex::new(Vec::new());
        let on_handshake = |wallet_epk: &X25519PublicJwk| -> ConnectTransportResult<()> {
            received.lock().unwrap().push(wallet_epk.clone());
            Ok(())
        };
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone())
            .with_poll_interval(Duration::from_secs(3))
            .with_timeout(Duration::from_secs(5));
        transport.request_profile(STATE).unwrap();
        let started = tokio::time::Instant::now();
        let response = transport.await_response(Some(&on_handshake)).await.unwrap();
        assert_eq!(response, "sealed-response-jwe");
        assert_eq!(*received.lock().unwrap(), vec![test_wallet_epk()]);
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        let requests = http.requests();
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[2].url,
            format!("{CONNECT_SERVER_URL}/handshake/{STATE}")
        );
        assert_eq!(requests[2].timeout, RELAY_HTTP_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn stops_immediately_when_a_poll_exhausts_the_deadline_without_a_token() {
        let http = FakeRelayHttp::new_async(move |_, request| {
            Box::pin(async move {
                assert!(request.url.contains("/token/"));
                tokio::time::advance(Duration::from_secs(5)).await;
                text_response(204, "")
            })
        });
        let mut transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, http.clone())
            .with_poll_interval(Duration::from_secs(3))
            .with_timeout(Duration::from_secs(5));
        transport.request_profile(STATE).unwrap();
        let started = tokio::time::Instant::now();
        let error = transport.await_response(None).await.unwrap_err();
        assert_eq!(
            error,
            ConnectTransportError::ResponseTimeout { timeout_ms: 5_000 }
        );
        assert_eq!(http.call_count(), 1);
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }
}

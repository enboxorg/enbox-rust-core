//! In-process fake Connect relay implementing the dwn-server connect routes.
//!
//! Mirrors the observable relay contract: the request pointer is single-use
//! (200 once, then 404), the response token route answers 204 until the
//! wallet posts and 204 again after the one read, the handshake key is
//! write-once per state (identical re-post is idempotent, a different key is
//! a conflict, and a completed state rejects further handshakes), and the
//! claimed/completion markers are observational and non-consuming. TTLs are
//! generous (600 s) and never evicted so no test depends on expiry.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dwn_rs_agent::connect::transport::{
    ConnectTransportError, RelayHttp, RelayHttpFuture, RelayHttpMethod, RelayHttpRequest,
    RelayHttpResponse,
};
use serde_json::{json, Value};

/// Connect server base URL the fake hands out in `request_uri`s.
pub const FAKE_CONNECT_SERVER_URL: &str = "https://relay.example/connect";

/// Seconds advertised as the request pointer TTL. Entries are never evicted.
pub const FAKE_RELAY_TTL_SECONDS: u32 = 600;

#[derive(Default)]
pub struct RelayState {
    /// Pushed request JWEs keyed by request id, consumed by the first fetch.
    pub requests: HashMap<String, String>,
    pub next_request_id: usize,
    /// Request ids a wallet has fetched at least once.
    pub claimed: HashSet<String>,
    /// Published wallet handshake keys keyed by state.
    pub handshakes: HashMap<String, Value>,
    /// Posted response tokens keyed by state, consumed by the first token GET.
    pub tokens: HashMap<String, String>,
    /// States the app reported as completed.
    pub completed: HashSet<String>,
    pub complete_posts: usize,
    pub par_count: usize,
}

pub struct FakeRelay {
    pub state: Mutex<RelayState>,
}

impl FakeRelay {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RelayState::default()),
        })
    }

    pub fn route(
        &self,
        request: RelayHttpRequest,
    ) -> Result<RelayHttpResponse, ConnectTransportError> {
        let parsed = url::Url::parse(&request.url)
            .map_err(|_| ConnectTransportError::InvalidRequest("invalid URL"))?;
        let path = parsed
            .path()
            .strip_prefix("/connect")
            .unwrap_or(parsed.path());
        let mut state = self.state.lock().unwrap();
        match (request.method, path) {
            (RelayHttpMethod::Post, "/par") => {
                let body: Value = serde_json::from_slice(request.body.as_deref().unwrap_or(&[]))
                    .map_err(|_| ConnectTransportError::InvalidRequest("bad PAR body"))?;
                let Some(jwe) = body.get("request").and_then(Value::as_str) else {
                    return Ok(json_response(
                        400,
                        json!({"ok": false, "status": {"code": 400, "message": "Missing 'request'"}}),
                    ));
                };
                state.par_count += 1;
                state.next_request_id += 1;
                let request_id = format!("r{}", state.next_request_id);
                state.requests.insert(request_id.clone(), jwe.to_string());
                Ok(json_response(
                    201,
                    json!({
                        "request_uri": format!("{FAKE_CONNECT_SERVER_URL}/authorize/{request_id}.jwt"),
                        "expires_in": FAKE_RELAY_TTL_SECONDS
                    }),
                ))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/authorize/") => {
                let request_id = path
                    .trim_start_matches("/authorize/")
                    .trim_end_matches(".jwt");
                match state.requests.remove(request_id) {
                    Some(jwe) => {
                        state.claimed.insert(request_id.to_string());
                        Ok(text_response(200, &jwe))
                    }
                    None => Ok(json_response(
                        404,
                        json!({"ok": false, "status": {"code": 404, "message": "Not Found"}}),
                    )),
                }
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/status/") => {
                let request_id = path.trim_start_matches("/status/");
                Ok(json_response(
                    200,
                    json!({"claimed": state.claimed.contains(request_id)}),
                ))
            }
            (RelayHttpMethod::Post, "/handshake") => {
                let body: Value = serde_json::from_slice(request.body.as_deref().unwrap_or(&[]))
                    .map_err(|_| ConnectTransportError::InvalidRequest("bad handshake body"))?;
                let Some(correlator) = body
                    .get("state")
                    .and_then(Value::as_str)
                    .filter(|s| is_state(s))
                else {
                    return Ok(json_response(
                        400,
                        json!({"ok": false, "status": {"code": 400, "message": "Invalid or missing 'state'"}}),
                    ));
                };
                let Some(epk) = body.get("walletEpk").and_then(normalize_wallet_epk) else {
                    return Ok(json_response(
                        400,
                        json!({"ok": false, "status": {"code": 400, "message": "walletEpk must be a public X25519 OKP JWK"}}),
                    ));
                };
                if state.completed.contains(correlator) {
                    return Ok(conflict());
                }
                match state.handshakes.get(correlator) {
                    Some(existing) if existing["x"] == epk["x"] => Ok(json_response(
                        200,
                        json!({"ok": true, "status": {"code": 200}}),
                    )),
                    Some(_) => Ok(conflict()),
                    None => {
                        state.handshakes.insert(correlator.to_string(), epk);
                        Ok(json_response(
                            201,
                            json!({"ok": true, "status": {"code": 201}}),
                        ))
                    }
                }
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/handshake/") => {
                let correlator = path.trim_start_matches("/handshake/");
                match state.handshakes.get(correlator) {
                    Some(wallet_epk) => Ok(json_response(
                        200,
                        json!({"ready": true, "walletEpk": wallet_epk}),
                    )),
                    None => Ok(json_response(200, json!({"ready": false}))),
                }
            }
            (RelayHttpMethod::Post, "/callback") => {
                let Some((state_value, id_token)) = parse_callback(request.body.as_deref()) else {
                    return Ok(json_response(
                        400,
                        json!({"ok": false, "status": {"code": 400, "message": "Bad Request"}}),
                    ));
                };
                state.tokens.insert(state_value, id_token);
                Ok(json_response(
                    201,
                    json!({"ok": true, "status": {"code": 201}}),
                ))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/token/") => {
                let correlator = path.trim_start_matches("/token/").trim_end_matches(".jwt");
                match state.tokens.remove(correlator) {
                    Some(token) => Ok(text_response(200, &token)),
                    None => Ok(RelayHttpResponse {
                        status: 204,
                        headers: Vec::new(),
                        body: Vec::new(),
                    }),
                }
            }
            (RelayHttpMethod::Post, "/complete") => {
                let body: Value = serde_json::from_slice(request.body.as_deref().unwrap_or(&[]))
                    .map_err(|_| ConnectTransportError::InvalidRequest("bad complete body"))?;
                let Some(correlator) = body
                    .get("state")
                    .and_then(Value::as_str)
                    .filter(|s| is_state(s))
                else {
                    return Ok(json_response(
                        400,
                        json!({"ok": false, "status": {"code": 400, "message": "Invalid or missing 'state'"}}),
                    ));
                };
                state.completed.insert(correlator.to_string());
                state.handshakes.remove(correlator);
                state.complete_posts += 1;
                Ok(json_response(
                    201,
                    json!({"ok": true, "status": {"code": 201}}),
                ))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/complete/") => {
                let correlator = path.trim_start_matches("/complete/");
                Ok(json_response(
                    200,
                    json!({"completed": state.completed.contains(correlator)}),
                ))
            }
            _ => Ok(json_response(
                404,
                json!({"ok": false, "status": {"code": 404, "message": "Not Found"}}),
            )),
        }
    }

    pub fn handshake_count(&self) -> usize {
        self.state.lock().unwrap().handshakes.len()
    }

    pub fn complete_posts(&self) -> usize {
        self.state.lock().unwrap().complete_posts
    }

    pub fn par_count(&self) -> usize {
        self.state.lock().unwrap().par_count
    }
}

impl RelayHttp for FakeRelay {
    fn request<'a>(
        &'a self,
        request: RelayHttpRequest,
    ) -> RelayHttpFuture<'a, Result<RelayHttpResponse, ConnectTransportError>> {
        Box::pin(async move { self.route(request) })
    }
}

fn is_state(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn normalize_wallet_epk(value: &Value) -> Option<Value> {
    let object = value.as_object()?;
    let x = object.get("x")?.as_str()?;
    if object.get("kty")?.as_str()? != "OKP"
        || object.get("crv")?.as_str()? != "X25519"
        || x.is_empty()
    {
        return None;
    }
    Some(json!({"kty": "OKP", "crv": "X25519", "x": x}))
}

fn parse_callback(body: Option<&[u8]>) -> Option<(String, String)> {
    let raw = std::str::from_utf8(body?).ok()?;
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed).ok()?;
        return Some((
            value.get("state")?.as_str()?.to_string(),
            value.get("id_token")?.as_str()?.to_string(),
        ));
    }
    let mut state_value = None;
    let mut id_token = None;
    for (name, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        match name.as_ref() {
            "state" => state_value = Some(value.into_owned()),
            "id_token" => id_token = Some(value.into_owned()),
            _ => {}
        }
    }
    Some((state_value?, id_token?))
}

fn conflict() -> RelayHttpResponse {
    json_response(
        409,
        json!({"ok": false, "status": {"code": 409, "message": "Conflict"}}),
    )
}

pub fn json_response(status: u16, value: Value) -> RelayHttpResponse {
    RelayHttpResponse {
        status,
        headers: Vec::new(),
        body: serde_json::to_vec(&value).unwrap(),
    }
}

pub fn text_response(status: u16, body: &str) -> RelayHttpResponse {
    RelayHttpResponse {
        status,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
    }
}

/// Default poll interval for fake-relay tests (fast, generous timeout).
pub const FAST_POLL_INTERVAL: Duration = Duration::from_millis(2);
/// Default response wait budget for fake-relay tests.
pub const GENEROUS_TIMEOUT: Duration = Duration::from_secs(10);

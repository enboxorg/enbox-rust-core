//! Local DWN pairing records, passive revalidation, and bounded probes.
//!
//! Hosts supply the HTTP transport; the crate owns record validation, endpoint
//! normalization, timeout enforcement, and the probe state machine.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::storage::{
    StorageAdapter, StorageError, STORAGE_KEY_LOCAL_DWN_EJECTION, STORAGE_KEY_LOCAL_DWN_ENDPOINT,
};

pub const DEFAULT_LOCAL_DWN_PROBE_TIMEOUT_MS: u64 = 2_000;
pub const MAX_LOCAL_DWN_PROBE_TIMEOUT_MS: u64 = 2_147_483_647;
pub const LOCAL_DWN_SERVER_NAME: &str = "@enbox/dwn-server";
pub const LOCAL_DWN_PORT_CANDIDATES: &[u16] = &[
    55500, 55501, 55502, 55503, 55504, 55505, 55506, 55507, 55508, 55509, 3000,
];

pub type LocalDwnTransportFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, LocalDwnTransportError>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("LocalDwnDiscovery: transport request failed: {detail}")]
pub struct LocalDwnTransportError {
    pub detail: String,
}

impl LocalDwnTransportError {
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

/// One bounded HTTP GET issued by the local DWN discovery probe.
#[derive(Clone)]
pub struct LocalDwnGetRequest {
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub timeout_ms: u64,
}

impl fmt::Debug for LocalDwnGetRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        formatter
            .debug_struct("LocalDwnGetRequest")
            .field("url", &self.url)
            .field("header_names", &header_names)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDwnHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Host-supplied HTTP transport for local DWN discovery.
pub trait LocalDwnTransport: Send + Sync + 'static {
    fn get<'a>(
        &'a self,
        request: LocalDwnGetRequest,
    ) -> LocalDwnTransportFuture<'a, LocalDwnHttpResponse>;
}

impl<T: LocalDwnTransport + ?Sized> LocalDwnTransport for Arc<T> {
    fn get<'a>(
        &'a self,
        request: LocalDwnGetRequest,
    ) -> LocalDwnTransportFuture<'a, LocalDwnHttpResponse> {
        (**self).get(request)
    }
}

pub type LocalDwnEndpointSinkFuture<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;

/// Host seam accepting a validated local-node endpoint into the agent's discovery cache.
pub trait LocalDwnEndpointSink: Send + Sync + 'static {
    fn set_cached_local_dwn_endpoint<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> LocalDwnEndpointSinkFuture<'a>;
}

impl<T: LocalDwnEndpointSink + ?Sized> LocalDwnEndpointSink for Arc<T> {
    fn set_cached_local_dwn_endpoint<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> LocalDwnEndpointSinkFuture<'a> {
        (**self).set_cached_local_dwn_endpoint(endpoint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LocalDwnError {
    #[error("LocalDwnDiscovery: probeTimeoutMs must be a positive integer <= {max}.")]
    InvalidProbeTimeout { max: u64 },
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl LocalDwnError {
    pub fn code(&self) -> &str {
        match self {
            Self::InvalidProbeTimeout { .. } => "LocalDwnDiscoveryInvalidOptions",
            Self::Storage(error) => error.code(),
        }
    }
}

/// Persisted pairing record for a local DWN node.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDwnPairingRecord {
    pub endpoint: String,
    pub token: String,
    pub paired_origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_node_id: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for LocalDwnPairingRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalDwnPairingRecord")
            .field("endpoint", &self.endpoint)
            .field("has_token", &!self.token.is_empty())
            .field("paired_origin", &self.paired_origin)
            .field("local_node_id", &self.local_node_id)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Marker allowing a paired local node to become the next session's DWN.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDwnEjectionRecord {
    pub endpoint: String,
    pub completed_at: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalDwnServerInfo {
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_node: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalDwnUnsupportedReason {
    NoTransport,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LocalDwnProbeResult {
    Unsupported {
        reason: LocalDwnUnsupportedReason,
    },
    NotFound,
    FoundUnpaired {
        endpoint: String,
        server_info: LocalDwnServerInfo,
    },
    Paired {
        endpoint: String,
        pairing: LocalDwnPairingRecord,
        server_info: LocalDwnServerInfo,
    },
}

pub struct LocalDwnProbeOptions {
    pub transport: Option<Arc<dyn LocalDwnTransport>>,
    pub hostname: Option<String>,
    pub origin: Option<String>,
    pub port_candidates: Option<Vec<u16>>,
    pub probe_timeout_ms: Option<u64>,
    pub scan_ports: bool,
    pub storage: Option<Arc<dyn StorageAdapter>>,
}

impl Default for LocalDwnProbeOptions {
    fn default() -> Self {
        Self {
            transport: None,
            hostname: None,
            origin: None,
            port_candidates: None,
            probe_timeout_ms: None,
            scan_ports: true,
            storage: None,
        }
    }
}

impl fmt::Debug for LocalDwnProbeOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalDwnProbeOptions")
            .field("has_transport", &self.transport.is_some())
            .field("hostname", &self.hostname)
            .field("origin", &self.origin)
            .field("port_candidates", &self.port_candidates)
            .field("probe_timeout_ms", &self.probe_timeout_ms)
            .field("scan_ports", &self.scan_ports)
            .field("has_storage", &self.storage.is_some())
            .finish()
    }
}

/// Strips a trailing slash from an endpoint URL.
pub fn normalize_base_url(url: &str) -> String {
    url.strip_suffix('/').unwrap_or(url).to_string()
}

/// Validates and resolves the probe timeout.
pub fn resolve_probe_timeout_ms(probe_timeout_ms: Option<u64>) -> Result<u64, LocalDwnError> {
    let timeout_ms = probe_timeout_ms.unwrap_or(DEFAULT_LOCAL_DWN_PROBE_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_LOCAL_DWN_PROBE_TIMEOUT_MS {
        return Err(LocalDwnError::InvalidProbeTimeout {
            max: MAX_LOCAL_DWN_PROBE_TIMEOUT_MS,
        });
    }
    Ok(timeout_ms)
}

/// Reads and validates the persisted pairing record, clearing malformed values.
pub async fn read_local_dwn_pairing_record<S>(
    storage: &S,
) -> Result<Option<LocalDwnPairingRecord>, LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let Some(raw) = storage.get(STORAGE_KEY_LOCAL_DWN_ENDPOINT).await? else {
        return Ok(None);
    };
    let record = parse_local_dwn_pairing_record(&raw);
    if record.is_none() {
        clear_local_dwn_endpoint(storage).await?;
    }
    Ok(record)
}

fn parse_local_dwn_pairing_record(raw: &str) -> Option<LocalDwnPairingRecord> {
    let mut record: LocalDwnPairingRecord = serde_json::from_str(raw).ok()?;
    record.endpoint = normalize_base_url(&record.endpoint);
    Some(record)
}

/// Persists the pairing record with a normalized endpoint.
pub async fn persist_local_dwn_pairing_record<S>(
    storage: &S,
    record: &LocalDwnPairingRecord,
) -> Result<(), LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let mut normalized = record.clone();
    normalized.endpoint = normalize_base_url(&normalized.endpoint);
    let json = serde_json::to_string(&normalized).map_err(|error| {
        LocalDwnError::Storage(StorageError::failed(format!(
            "could not serialize local DWN pairing record: {error}"
        )))
    })?;
    storage.set(STORAGE_KEY_LOCAL_DWN_ENDPOINT, &json).await?;
    Ok(())
}

/// Reads and validates the persisted ejection marker, clearing malformed values.
pub async fn read_local_dwn_ejection_record<S>(
    storage: &S,
) -> Result<Option<LocalDwnEjectionRecord>, LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let Some(raw) = storage.get(STORAGE_KEY_LOCAL_DWN_EJECTION).await? else {
        return Ok(None);
    };
    let record = parse_local_dwn_ejection_record(&raw);
    if record.is_none() {
        clear_local_dwn_ejection(storage).await?;
    }
    Ok(record)
}

fn parse_local_dwn_ejection_record(raw: &str) -> Option<LocalDwnEjectionRecord> {
    let mut record: LocalDwnEjectionRecord = serde_json::from_str(raw).ok()?;
    record.endpoint = normalize_base_url(&record.endpoint);
    Some(record)
}

/// Persists the ejection marker with a normalized endpoint.
pub async fn persist_local_dwn_ejection_record<S>(
    storage: &S,
    record: &LocalDwnEjectionRecord,
) -> Result<(), LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let mut normalized = record.clone();
    normalized.endpoint = normalize_base_url(&normalized.endpoint);
    let json = serde_json::to_string(&normalized).map_err(|error| {
        LocalDwnError::Storage(StorageError::failed(format!(
            "could not serialize local DWN ejection record: {error}"
        )))
    })?;
    storage.set(STORAGE_KEY_LOCAL_DWN_EJECTION, &json).await?;
    Ok(())
}

/// Clears the ejection marker while leaving the pairing intact.
pub async fn clear_local_dwn_ejection<S>(storage: &S) -> Result<(), LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    storage.remove(STORAGE_KEY_LOCAL_DWN_EJECTION).await?;
    Ok(())
}

/// Clears the persisted pairing and any ejection marker.
pub async fn clear_local_dwn_endpoint<S>(storage: &S) -> Result<(), LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    storage.remove(STORAGE_KEY_LOCAL_DWN_ENDPOINT).await?;
    clear_local_dwn_ejection(storage).await
}

/// Returns the ejection marker only when it belongs to the validated pairing.
pub async fn read_local_dwn_ejection_record_for_pairing<S>(
    storage: &S,
    pairing: &LocalDwnPairingRecord,
) -> Result<Option<LocalDwnEjectionRecord>, LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let Some(ejection) = read_local_dwn_ejection_record(storage).await? else {
        return Ok(None);
    };
    if !is_same_endpoint(&ejection.endpoint, &pairing.endpoint) {
        clear_local_dwn_ejection(storage).await?;
        return Ok(None);
    }
    Ok(Some(ejection))
}

fn is_same_endpoint(left: &str, right: &str) -> bool {
    match (
        normalize_comparable_endpoint(left),
        normalize_comparable_endpoint(right),
    ) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn normalize_comparable_endpoint(value: &str) -> Option<String> {
    let mut url = Url::parse(value).ok()?;
    match url.scheme() {
        "ws" => {
            url.set_scheme("http").ok()?;
        }
        "wss" => {
            url.set_scheme("https").ok()?;
        }
        _ => {}
    }
    url.set_fragment(None);
    url.set_query(None);
    Some(normalize_base_url(url.as_ref()))
}

/// Passively revalidates a stored pairing without sweeping localhost ports.
pub async fn discover_local_dwn_pairing<S>(
    storage: &S,
    transport: Option<&dyn LocalDwnTransport>,
    probe_timeout_ms: Option<u64>,
) -> Result<Option<LocalDwnPairingRecord>, LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let timeout_ms = resolve_probe_timeout_ms(probe_timeout_ms)?;
    let Some(pairing) = read_local_dwn_pairing_record(storage).await? else {
        return Ok(None);
    };
    let Some(transport) = transport else {
        clear_local_dwn_ejection(storage).await?;
        return Ok(None);
    };
    match validate_local_dwn_pairing(&pairing, transport, None, timeout_ms).await {
        PairingValidation::Paired { .. } => Ok(Some(pairing)),
        PairingValidation::Revoked => {
            clear_local_dwn_endpoint(storage).await?;
            Ok(None)
        }
        PairingValidation::Unavailable => {
            clear_local_dwn_ejection(storage).await?;
            Ok(None)
        }
    }
}

/// Returns the validated pairing only when a matching ejection marker exists.
pub async fn discover_ejected_local_dwn_pairing<S>(
    storage: &S,
    transport: Option<&dyn LocalDwnTransport>,
    probe_timeout_ms: Option<u64>,
) -> Result<Option<LocalDwnPairingRecord>, LocalDwnError>
where
    S: StorageAdapter + ?Sized,
{
    let Some(pairing) = discover_local_dwn_pairing(storage, transport, probe_timeout_ms).await?
    else {
        clear_local_dwn_ejection(storage).await?;
        return Ok(None);
    };
    let Some(_ejection) = read_local_dwn_ejection_record_for_pairing(storage, &pairing).await?
    else {
        return Ok(None);
    };
    Ok(Some(pairing))
}

/// Explicitly probes localhost for a local-node profile.
pub async fn probe_local_dwn(
    options: LocalDwnProbeOptions,
) -> Result<LocalDwnProbeResult, LocalDwnError> {
    let timeout_ms = resolve_probe_timeout_ms(options.probe_timeout_ms)?;
    let Some(transport) = options.transport.as_deref() else {
        if let Some(storage) = options.storage.as_deref() {
            clear_local_dwn_ejection(storage).await?;
        }
        return Ok(LocalDwnProbeResult::Unsupported {
            reason: LocalDwnUnsupportedReason::NoTransport,
        });
    };

    if let Some(storage) = options.storage.as_deref() {
        if let Some(pairing) = read_local_dwn_pairing_record(storage).await? {
            match validate_local_dwn_pairing(
                &pairing,
                transport,
                options.origin.as_deref(),
                timeout_ms,
            )
            .await
            {
                PairingValidation::Paired { server_info } => {
                    return Ok(LocalDwnProbeResult::Paired {
                        endpoint: pairing.endpoint.clone(),
                        pairing,
                        server_info,
                    });
                }
                PairingValidation::Unavailable => {
                    clear_local_dwn_ejection(storage).await?;
                    return Ok(LocalDwnProbeResult::NotFound);
                }
                PairingValidation::Revoked => {
                    clear_local_dwn_endpoint(storage).await?;
                }
            }
        }
    }

    if !options.scan_ports {
        return Ok(LocalDwnProbeResult::NotFound);
    }

    let hostname = options.hostname.as_deref().unwrap_or("127.0.0.1");
    let ports = options
        .port_candidates
        .as_deref()
        .unwrap_or(LOCAL_DWN_PORT_CANDIDATES);
    for port in ports {
        let endpoint = format!("http://{hostname}:{port}");
        if let ServerInfoResult::Found(server_info) =
            fetch_local_dwn_server_info_result(transport, &endpoint, timeout_ms).await
        {
            if server_info.local_node == Some(true) {
                return Ok(LocalDwnProbeResult::FoundUnpaired {
                    endpoint: normalize_base_url(&endpoint),
                    server_info,
                });
            }
        }
    }

    Ok(LocalDwnProbeResult::NotFound)
}

enum PairingValidation {
    Paired { server_info: LocalDwnServerInfo },
    Revoked,
    Unavailable,
}

enum ServerInfoResult {
    Found(LocalDwnServerInfo),
    Invalid,
    Unavailable,
}

enum JsonResult {
    Ok(serde_json::Map<String, Value>),
    Invalid,
    Unavailable,
}

async fn validate_local_dwn_pairing(
    pairing: &LocalDwnPairingRecord,
    transport: &dyn LocalDwnTransport,
    origin: Option<&str>,
    timeout_ms: u64,
) -> PairingValidation {
    let info = fetch_local_dwn_server_info_result(transport, &pairing.endpoint, timeout_ms).await;
    let server_info = match info {
        ServerInfoResult::Unavailable => return PairingValidation::Unavailable,
        ServerInfoResult::Invalid => return PairingValidation::Revoked,
        ServerInfoResult::Found(server_info) => server_info,
    };
    if server_info.local_node != Some(true) {
        return PairingValidation::Revoked;
    }
    match fetch_local_dwn_status(pairing, transport, origin, timeout_ms).await {
        PairingStatus::Paired => PairingValidation::Paired { server_info },
        PairingStatus::Revoked => PairingValidation::Revoked,
        PairingStatus::Unavailable => PairingValidation::Unavailable,
    }
}

enum PairingStatus {
    Paired,
    Revoked,
    Unavailable,
}

async fn fetch_local_dwn_status(
    pairing: &LocalDwnPairingRecord,
    transport: &dyn LocalDwnTransport,
    origin: Option<&str>,
    timeout_ms: u64,
) -> PairingStatus {
    let Some(url) = endpoint_url(&pairing.endpoint, "/local/status") else {
        return PairingStatus::Revoked;
    };
    let mut headers = BTreeMap::new();
    headers.insert(
        "authorization".to_string(),
        format!("Bearer {}", pairing.token),
    );
    if let Some(origin) = origin {
        headers.insert("origin".to_string(), origin.to_string());
    }
    match fetch_local_dwn_json(transport, &url, headers, timeout_ms).await {
        JsonResult::Unavailable => PairingStatus::Unavailable,
        JsonResult::Invalid => PairingStatus::Revoked,
        JsonResult::Ok(body) => {
            let local_node = body.get("localNode").and_then(Value::as_bool) == Some(true);
            let paired = body.get("paired").and_then(Value::as_bool) == Some(true);
            if local_node && paired {
                PairingStatus::Paired
            } else {
                PairingStatus::Revoked
            }
        }
    }
}

async fn fetch_local_dwn_server_info_result(
    transport: &dyn LocalDwnTransport,
    endpoint: &str,
    timeout_ms: u64,
) -> ServerInfoResult {
    let Some(url) = endpoint_url(endpoint, "/info") else {
        return ServerInfoResult::Invalid;
    };
    match fetch_local_dwn_json(transport, &url, BTreeMap::new(), timeout_ms).await {
        JsonResult::Unavailable => ServerInfoResult::Unavailable,
        JsonResult::Invalid => ServerInfoResult::Invalid,
        JsonResult::Ok(body) => {
            let info: LocalDwnServerInfo = match serde_json::from_value(Value::Object(body)) {
                Ok(info) => info,
                Err(_) => return ServerInfoResult::Invalid,
            };
            if info.server == LOCAL_DWN_SERVER_NAME {
                ServerInfoResult::Found(info)
            } else {
                ServerInfoResult::Invalid
            }
        }
    }
}

async fn fetch_local_dwn_json(
    transport: &dyn LocalDwnTransport,
    url: &str,
    headers: BTreeMap<String, String>,
    timeout_ms: u64,
) -> JsonResult {
    let request = LocalDwnGetRequest {
        url: url.to_string(),
        headers,
        timeout_ms,
    };
    let response =
        match tokio::time::timeout(Duration::from_millis(timeout_ms), transport.get(request)).await
        {
            Ok(Ok(response)) => response,
            _ => return JsonResult::Unavailable,
        };
    let status = response.status;
    if !(200..300).contains(&status) {
        return if is_transient_http_status(status) {
            JsonResult::Unavailable
        } else {
            JsonResult::Invalid
        };
    }
    let value: Value = match serde_json::from_slice(&response.body) {
        Ok(value) => value,
        Err(_) => return JsonResult::Invalid,
    };
    match value {
        Value::Object(body) => JsonResult::Ok(body),
        _ => JsonResult::Invalid,
    }
}

fn is_transient_http_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || status >= 500
}

fn endpoint_url(endpoint: &str, path: &str) -> Option<String> {
    let base = format!("{}/", normalize_base_url(endpoint));
    let base = Url::parse(&base).ok()?;
    base.join(path.trim_start_matches('/'))
        .ok()
        .map(|url| url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::MemoryStorage;
    use serde_json::json;
    use std::sync::Mutex;

    struct FakeTransport {
        responses: Mutex<BTreeMap<String, LocalDwnHttpResponse>>,
        requests: Mutex<Vec<LocalDwnGetRequest>>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                responses: Mutex::new(BTreeMap::new()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn respond(&self, url: &str, status: u16, body: Value) {
            self.responses.lock().unwrap().insert(
                url.to_string(),
                LocalDwnHttpResponse {
                    status,
                    body: serde_json::to_vec(&body).unwrap(),
                },
            );
        }

        fn request(&self, url: &str) -> Option<LocalDwnGetRequest> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .find(|request| request.url == url)
                .cloned()
        }
    }

    impl LocalDwnTransport for FakeTransport {
        fn get<'a>(
            &'a self,
            request: LocalDwnGetRequest,
        ) -> LocalDwnTransportFuture<'a, LocalDwnHttpResponse> {
            Box::pin(async move {
                let response = self.responses.lock().unwrap().get(&request.url).cloned();
                self.requests.lock().unwrap().push(request.clone());
                response.ok_or_else(|| LocalDwnTransportError::new("connection refused"))
            })
        }
    }

    struct PendingTransport;

    impl LocalDwnTransport for PendingTransport {
        fn get<'a>(
            &'a self,
            _request: LocalDwnGetRequest,
        ) -> LocalDwnTransportFuture<'a, LocalDwnHttpResponse> {
            Box::pin(std::future::pending())
        }
    }

    const ENDPOINT: &str = "http://127.0.0.1:55500";

    async fn stored_pairing(storage: &MemoryStorage) {
        persist_local_dwn_pairing_record(
            storage,
            &LocalDwnPairingRecord {
                endpoint: format!("{ENDPOINT}/"),
                token: "pair-token".to_string(),
                paired_origin: "https://app.example".to_string(),
                local_node_id: Some("node-1".to_string()),
                created_at: 1_700_000_000_000,
            },
        )
        .await
        .unwrap();
    }

    fn paired_transport() -> FakeTransport {
        let transport = FakeTransport::new();
        transport.respond(
            &format!("{ENDPOINT}/info"),
            200,
            json!({"server": LOCAL_DWN_SERVER_NAME, "localNode": true}),
        );
        transport.respond(
            &format!("{ENDPOINT}/local/status"),
            200,
            json!({"localNode": true, "paired": true}),
        );
        transport
    }

    #[test]
    fn probe_timeout_validation_matches_bounds() {
        assert_eq!(resolve_probe_timeout_ms(None).unwrap(), 2_000);
        assert_eq!(resolve_probe_timeout_ms(Some(1)).unwrap(), 1);
        assert_eq!(
            resolve_probe_timeout_ms(Some(MAX_LOCAL_DWN_PROBE_TIMEOUT_MS)).unwrap(),
            MAX_LOCAL_DWN_PROBE_TIMEOUT_MS
        );
        for invalid in [0, MAX_LOCAL_DWN_PROBE_TIMEOUT_MS + 1] {
            let error = resolve_probe_timeout_ms(Some(invalid)).unwrap_err();
            assert_eq!(error.code(), "LocalDwnDiscoveryInvalidOptions");
            assert_eq!(
                error.to_string(),
                format!(
                    "LocalDwnDiscovery: probeTimeoutMs must be a positive integer <= {}.",
                    MAX_LOCAL_DWN_PROBE_TIMEOUT_MS
                )
            );
        }
    }

    #[tokio::test]
    async fn pairing_record_roundtrip_normalizes_and_hides_the_token() {
        let storage = MemoryStorage::new();
        stored_pairing(&storage).await;
        let record = read_local_dwn_pairing_record(&storage)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.endpoint, ENDPOINT);
        assert_eq!(record.token, "pair-token");
        assert_eq!(record.paired_origin, "https://app.example");
        assert_eq!(record.local_node_id.as_deref(), Some("node-1"));
        assert!(!format!("{record:?}").contains("pair-token"));

        storage
            .set(STORAGE_KEY_LOCAL_DWN_ENDPOINT, "{\"endpoint\":")
            .await
            .unwrap();
        assert_eq!(read_local_dwn_pairing_record(&storage).await.unwrap(), None);
        assert_eq!(
            storage.get(STORAGE_KEY_LOCAL_DWN_ENDPOINT).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn passive_revalidation_accepts_a_paired_node_with_bounded_request() {
        let storage = MemoryStorage::new();
        stored_pairing(&storage).await;
        let transport = paired_transport();
        let pairing = discover_local_dwn_pairing(&storage, Some(&transport), Some(250))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pairing.endpoint, ENDPOINT);
        let info_request = transport.request(&format!("{ENDPOINT}/info")).unwrap();
        assert_eq!(info_request.timeout_ms, 250);
        let status_request = transport
            .request(&format!("{ENDPOINT}/local/status"))
            .unwrap();
        assert_eq!(status_request.timeout_ms, 250);
        assert_eq!(
            status_request
                .headers
                .get("authorization")
                .map(String::as_str),
            Some("Bearer pair-token")
        );
    }

    #[tokio::test]
    async fn passive_revalidation_keeps_pairing_when_unavailable_and_clears_when_revoked() {
        let storage = MemoryStorage::new();
        stored_pairing(&storage).await;
        persist_local_dwn_ejection_record(
            &storage,
            &LocalDwnEjectionRecord {
                endpoint: ENDPOINT.to_string(),
                completed_at: 42,
            },
        )
        .await
        .unwrap();
        let unavailable = FakeTransport::new();
        assert_eq!(
            discover_local_dwn_pairing(&storage, Some(&unavailable), None)
                .await
                .unwrap(),
            None
        );
        assert!(read_local_dwn_pairing_record(&storage)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            read_local_dwn_ejection_record(&storage).await.unwrap(),
            None
        );

        let revoked = FakeTransport::new();
        revoked.respond(
            &format!("{ENDPOINT}/info"),
            200,
            json!({"server": "other-server", "localNode": true}),
        );
        assert_eq!(
            discover_local_dwn_pairing(&storage, Some(&revoked), None)
                .await
                .unwrap(),
            None
        );
        assert!(read_local_dwn_pairing_record(&storage)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            read_local_dwn_ejection_record(&storage).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn passive_revalidation_aborts_at_the_probe_timeout() {
        let storage = MemoryStorage::new();
        stored_pairing(&storage).await;
        let pairing = discover_local_dwn_pairing(&storage, Some(&PendingTransport), Some(5))
            .await
            .unwrap();
        assert_eq!(pairing, None);
    }

    #[tokio::test]
    async fn ejection_record_only_matches_the_same_endpoint() {
        let storage = MemoryStorage::new();
        stored_pairing(&storage).await;
        let transport = paired_transport();
        let pairing = discover_local_dwn_pairing(&storage, Some(&transport), None)
            .await
            .unwrap()
            .unwrap();
        persist_local_dwn_ejection_record(
            &storage,
            &LocalDwnEjectionRecord {
                endpoint: "http://127.0.0.1:55501".to_string(),
                completed_at: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            read_local_dwn_ejection_record_for_pairing(&storage, &pairing)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            read_local_dwn_ejection_record(&storage).await.unwrap(),
            None
        );

        persist_local_dwn_ejection_record(
            &storage,
            &LocalDwnEjectionRecord {
                endpoint: format!("{ENDPOINT}/"),
                completed_at: 7,
            },
        )
        .await
        .unwrap();
        let ejected = discover_ejected_local_dwn_pairing(&storage, Some(&transport), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ejected.endpoint, ENDPOINT);
        assert_eq!(
            read_local_dwn_ejection_record_for_pairing(&storage, &ejected)
                .await
                .unwrap()
                .unwrap()
                .completed_at,
            7
        );
    }

    #[tokio::test]
    async fn probe_reports_existing_paired_endpoint_and_origin() {
        let storage = Arc::new(MemoryStorage::new());
        stored_pairing(&storage).await;
        let transport = Arc::new(paired_transport());
        let result = probe_local_dwn(LocalDwnProbeOptions {
            transport: Some(transport.clone()),
            origin: Some("https://app.example".to_string()),
            storage: Some(storage.clone()),
            probe_timeout_ms: Some(100),
            ..Default::default()
        })
        .await
        .unwrap();
        match result {
            LocalDwnProbeResult::Paired {
                endpoint,
                pairing,
                server_info,
            } => {
                assert_eq!(endpoint, ENDPOINT);
                assert_eq!(pairing.token, "pair-token");
                assert_eq!(server_info.local_node, Some(true));
            }
            other => panic!("expected paired result, got {other:?}"),
        }
        let status_request = transport
            .request(&format!("{ENDPOINT}/local/status"))
            .unwrap();
        assert_eq!(
            status_request.headers.get("origin").map(String::as_str),
            Some("https://app.example")
        );
    }

    #[tokio::test]
    async fn probe_scans_ports_when_unpaired_and_validates_timeout_without_transport() {
        let storage = Arc::new(MemoryStorage::new());
        persist_local_dwn_ejection_record(
            &storage,
            &LocalDwnEjectionRecord {
                endpoint: ENDPOINT.to_string(),
                completed_at: 1,
            },
        )
        .await
        .unwrap();
        let result = probe_local_dwn(LocalDwnProbeOptions {
            storage: Some(storage.clone()),
            scan_ports: false,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            result,
            LocalDwnProbeResult::Unsupported {
                reason: LocalDwnUnsupportedReason::NoTransport
            }
        );
        assert_eq!(
            read_local_dwn_ejection_record(&storage).await.unwrap(),
            None
        );

        let transport = Arc::new(FakeTransport::new());
        transport.respond(
            "http://127.0.0.1:55501/info",
            200,
            json!({"server": LOCAL_DWN_SERVER_NAME, "localNode": true}),
        );
        let result = probe_local_dwn(LocalDwnProbeOptions {
            transport: Some(transport),
            port_candidates: Some(vec![55500, 55501]),
            scan_ports: true,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(matches!(
            result,
            LocalDwnProbeResult::FoundUnpaired { endpoint, server_info }
                if endpoint == "http://127.0.0.1:55501" && server_info.local_node == Some(true)
        ));

        let error = probe_local_dwn(LocalDwnProbeOptions {
            probe_timeout_ms: Some(0),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), "LocalDwnDiscoveryInvalidOptions");
    }
}

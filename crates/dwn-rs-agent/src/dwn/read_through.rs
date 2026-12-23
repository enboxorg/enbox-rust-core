//! Local-first read-through and the remote DWN transport seam.
//!
//! The local executor is always consulted first. The remote leg runs only when
//! the caller's usability predicate rejects the local reply, and its reply is
//! returned only after client-side artifact verification.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use dwn_rs_core::auth::resolver::ResolverError;
use dwn_rs_core::replies::Status;
use serde_json::Value;

use crate::agent::is_dwn_status_did_resolution_unavailable;

use super::RemoteResponseVerifier;

pub type DwnFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One signed DWN request addressed to a tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct DwnRequest {
    pub tenant: String,
    pub message: Value,
    /// Record payload sent alongside the message when the transport carries
    /// data out of band.
    pub data: Option<Bytes>,
}

impl DwnRequest {
    pub fn new(tenant: impl Into<String>, message: Value) -> Self {
        Self {
            tenant: tenant.into(),
            message,
            data: None,
        }
    }

    /// Attaches record payload bytes to the request.
    pub fn with_data(mut self, data: Bytes) -> Self {
        self.data = Some(data);
        self
    }
}

/// Failure to resolve the remote endpoints a target DID advertises.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DwnEndpointError {
    /// The DID resolved but advertises no canonical `#dwn` service.
    #[error("DID '{did}' does not advertise a #dwn service")]
    ServiceMissing { did: String },
    /// The DID resolved but its `#dwn` service is not usable.
    #[error("DID '{did}' has a malformed #dwn service: {detail}")]
    ServiceMalformed { did: String, detail: String },
    /// The DID could not be resolved. A [`ResolverError::NetworkUnavailable`]
    /// here is transient, never authoritative absence.
    #[error(transparent)]
    Resolution(#[from] ResolverError),
}

impl DwnEndpointError {
    pub fn is_service_missing(&self) -> bool {
        matches!(self, Self::ServiceMissing { .. })
    }

    pub fn is_network_unavailable(&self) -> bool {
        matches!(self, Self::Resolution(error) if error.is_network_unavailable())
    }
}

/// A remote transport failure for one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DwnTransportError {
    #[error("remote DWN transport failed: {0}")]
    Transport(String),
    #[error("remote DWN RPC failed: {0}")]
    Rpc(String),
}

/// A remote DWN reply awaiting verification.
pub struct DwnResponse {
    pub status: Status,
    /// Reply body without `status`: `entries`, `entry`, `cursor`, and so on.
    pub body: Value,
    /// Reply payload bytes when the transport carries them outside the body.
    pub data: Option<DwnData>,
    /// Open subscription handle for a `RecordsSubscribe` snapshot.
    pub subscription: Option<Box<dyn DwnSubscription>>,
}

impl fmt::Debug for DwnResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DwnResponse")
            .field("status", &self.status)
            .field("body", &self.body)
            .field(
                "data",
                &self.data.as_ref().map(|data| match data {
                    DwnData::Buffered(bytes) => format!("buffered {} bytes", bytes.len()),
                    DwnData::Stream(_) => "stream".to_string(),
                }),
            )
            .field("subscription", &self.subscription.is_some())
            .finish()
    }
}

impl DwnResponse {
    pub fn new(status: Status, body: Value) -> Self {
        Self {
            status,
            body,
            data: None,
            subscription: None,
        }
    }

    pub fn with_data(mut self, data: DwnData) -> Self {
        self.data = Some(data);
        self
    }
}

/// Record payload bytes, buffered or streamed by the transport.
pub enum DwnData {
    Buffered(Bytes),
    Stream(Box<dyn DwnDataStream>),
}

/// One-chunk-at-a-time record payload source.
///
/// Dropping the stream cancels the underlying source, matching the crate's
/// per-operation cancellation convention.
pub trait DwnDataStream: Send {
    fn next_chunk<'a>(&'a mut self) -> DwnFuture<'a, Result<Option<Bytes>, DwnTransportError>>;
}

/// A subscription handle the verifier closes when its snapshot fails.
pub trait DwnSubscription: Send {
    fn close(self: Box<Self>) -> DwnFuture<'static, ()>;
}

/// The local DWN executor.
pub trait DwnReadThroughExecutor: Send + Sync {
    fn process<'a>(
        &'a self,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>>;
}

/// The remote DWN seam.
///
/// Implementations resolve the target's advertised `#dwn` URLs and send one
/// request to one endpoint; read-through owns ordered failover.
pub trait RemoteDwnTransport: Send + Sync {
    fn resolve_endpoints<'a>(
        &'a self,
        target_did: &'a str,
    ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>>;

    fn send<'a>(
        &'a self,
        endpoint: &'a str,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>>;
}

/// Why a read-through did not consult the remote DWN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSkipReason {
    LocalReplyUsable,
    NoRemoteTransport,
    NoEndpoint,
}

/// What happened on the remote leg of a read-through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteReadOutcome {
    /// The remote was never consulted.
    Skipped,
    /// The remote replied authoritatively.
    Ok,
    /// The remote was unreachable or replied non-authoritatively.
    Failed,
}

/// Failure class for one endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteFailureKind {
    Endpoint,
    Transport,
    Verification,
    DidOutage,
}

/// One failed endpoint, surfaced only when every endpoint failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEndpointFailure {
    pub endpoint: String,
    pub kind: RemoteFailureKind,
    pub detail: String,
}

/// Outcome of a read-through.
pub struct ReadThroughResult {
    pub response: DwnResponse,
    pub remote: RemoteReadOutcome,
    /// Set when `remote` is [`RemoteReadOutcome::Skipped`].
    pub skipped_because: Option<RemoteSkipReason>,
    /// Empty unless every advertised endpoint failed.
    pub failures: Vec<RemoteEndpointFailure>,
}

impl fmt::Debug for ReadThroughResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReadThroughResult")
            .field("response", &self.response)
            .field("remote", &self.remote)
            .field("skipped_because", &self.skipped_because)
            .field("failures", &self.failures)
            .finish()
    }
}

/// A local executor failure or a read-through contract error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DwnReadThroughError {
    #[error("local DWN request failed: {0}")]
    Local(String),
    #[error("invalid read-through request: {0}")]
    Request(String),
}

/// Local-first read-through with verified remote fallback.
pub struct DwnReadThrough {
    local: Arc<dyn DwnReadThroughExecutor>,
    remote: Option<Arc<dyn RemoteDwnTransport>>,
    verifier: RemoteResponseVerifier,
}

impl DwnReadThrough {
    pub fn new(
        local: Arc<dyn DwnReadThroughExecutor>,
        remote: Option<Arc<dyn RemoteDwnTransport>>,
        verifier: RemoteResponseVerifier,
    ) -> Self {
        Self {
            local,
            remote,
            verifier,
        }
    }

    /// Processes `request` locally, then falls through to the target's remote
    /// DWN when `has_usable_reply` rejects the local reply.
    ///
    /// A remote reply that verifies is returned; otherwise the local reply is
    /// returned with [`RemoteReadOutcome::Failed`]. A target with no advertised
    /// `#dwn` service yields [`RemoteReadOutcome::Skipped`]. Remote material is
    /// never admitted as local state.
    pub async fn process(
        &self,
        target_did: &str,
        request: &DwnRequest,
        has_usable_reply: &(dyn Fn(&DwnResponse) -> bool + Send + Sync),
    ) -> Result<ReadThroughResult, DwnReadThroughError> {
        let local = self
            .local
            .process(request)
            .await
            .map_err(|error| DwnReadThroughError::Local(error.to_string()))?;
        if has_usable_reply(&local) {
            return Ok(ReadThroughResult {
                response: local,
                remote: RemoteReadOutcome::Skipped,
                skipped_because: Some(RemoteSkipReason::LocalReplyUsable),
                failures: Vec::new(),
            });
        }

        let Some(remote) = &self.remote else {
            return Ok(ReadThroughResult {
                response: local,
                remote: RemoteReadOutcome::Skipped,
                skipped_because: Some(RemoteSkipReason::NoRemoteTransport),
                failures: Vec::new(),
            });
        };

        let endpoints = match remote.resolve_endpoints(target_did).await {
            Ok(endpoints) if !endpoints.is_empty() => endpoints,
            Ok(_) => {
                return Ok(ReadThroughResult {
                    response: local,
                    remote: RemoteReadOutcome::Skipped,
                    skipped_because: Some(RemoteSkipReason::NoEndpoint),
                    failures: Vec::new(),
                })
            }
            Err(error) if error.is_service_missing() => {
                return Ok(ReadThroughResult {
                    response: local,
                    remote: RemoteReadOutcome::Skipped,
                    skipped_because: Some(RemoteSkipReason::NoEndpoint),
                    failures: Vec::new(),
                })
            }
            Err(error) => {
                return Ok(ReadThroughResult {
                    response: local,
                    remote: RemoteReadOutcome::Failed,
                    skipped_because: None,
                    failures: vec![RemoteEndpointFailure {
                        endpoint: target_did.to_string(),
                        kind: if error.is_network_unavailable() {
                            RemoteFailureKind::DidOutage
                        } else {
                            RemoteFailureKind::Endpoint
                        },
                        detail: error.to_string(),
                    }],
                })
            }
        };

        let mut failures = Vec::new();
        for endpoint in endpoints {
            let response = match remote.send(&endpoint, request).await {
                Ok(response) => response,
                Err(error) => {
                    failures.push(RemoteEndpointFailure {
                        endpoint,
                        kind: RemoteFailureKind::Transport,
                        detail: error.to_string(),
                    });
                    continue;
                }
            };
            match self.verifier.verify(request, target_did, response).await {
                Ok(response) => {
                    let authoritative = has_usable_reply(&response) || response.status.code == 200;
                    // A non-authoritative reply that reports a DID-resolution
                    // outage is a transient failure, not a verified absence.
                    let failures = if !authoritative
                        && is_dwn_status_did_resolution_unavailable(&response.status)
                    {
                        vec![RemoteEndpointFailure {
                            endpoint,
                            kind: RemoteFailureKind::DidOutage,
                            detail: response.status.detail.clone(),
                        }]
                    } else {
                        Vec::new()
                    };
                    return Ok(ReadThroughResult {
                        response,
                        remote: if authoritative {
                            RemoteReadOutcome::Ok
                        } else {
                            RemoteReadOutcome::Failed
                        },
                        skipped_because: None,
                        failures,
                    });
                }
                Err(error) => failures.push(RemoteEndpointFailure {
                    endpoint,
                    kind: if error.is_network_unavailable() {
                        RemoteFailureKind::DidOutage
                    } else {
                        RemoteFailureKind::Verification
                    },
                    detail: error.to_string(),
                }),
            }
        }

        Ok(ReadThroughResult {
            response: local,
            remote: RemoteReadOutcome::Failed,
            skipped_because: None,
            failures,
        })
    }
}

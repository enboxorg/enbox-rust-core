//! Local-first read-through and the remote DWN transport seam.
//!
//! The local executor is always consulted first. The remote leg runs only when
//! the caller's usability predicate rejects the local reply, and its reply is
//! returned only after client-side artifact verification.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use dwn_rs_core::auth::resolver::ResolverError;
use dwn_rs_core::replies::Status;
use serde_json::Value;

pub type DwnFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One signed DWN request addressed to a tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct DwnRequest {
    pub tenant: String,
    pub message: Value,
}

impl DwnRequest {
    pub fn new(tenant: impl Into<String>, message: Value) -> Self {
        Self {
            tenant: tenant.into(),
            message,
        }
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

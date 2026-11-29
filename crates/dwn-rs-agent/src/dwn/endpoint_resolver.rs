//! Endpoint resolution for the remote DWN transport seam.
//!
//! Full HTTP/WebSocket transport is host-owned. This module only turns an
//! agent DID network into normalized endpoint URLs and keeps resolver outages
//! distinct from a DID that advertises no `#dwn` service.

use std::sync::Arc;

use dwn_rs_core::auth::resolver::ResolverError;

use crate::agent::{
    resolve_dwn_endpoint_status, AgentDidNetwork, DidResolutionFailureCause, DwnEndpointStatus,
};

use super::read_through::{
    DwnEndpointError, DwnFuture, DwnRequest, DwnResponse, DwnTransportError, RemoteDwnTransport,
};

/// Host-owned sender for one remote DWN endpoint.
pub trait RemoteDwnSender: Send + Sync {
    fn send<'a>(
        &'a self,
        endpoint: &'a str,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>>;
}

/// Resolves a DID's advertised `#dwn` URLs through an [`AgentDidNetwork`].
#[derive(Clone)]
pub struct AgentDwnEndpointResolver {
    network: Arc<dyn AgentDidNetwork>,
}

impl AgentDwnEndpointResolver {
    pub fn new(network: Arc<dyn AgentDidNetwork>) -> Self {
        Self { network }
    }

    /// Covers: DID-DHT-006
    pub async fn resolve(&self, did: &str) -> Result<Vec<String>, DwnEndpointError> {
        match resolve_dwn_endpoint_status(self.network.as_ref(), did).await {
            DwnEndpointStatus::Ready(endpoints) => Ok(endpoints),
            DwnEndpointStatus::ServiceMissing(_) => Err(DwnEndpointError::ServiceMissing {
                did: did.to_string(),
            }),
            DwnEndpointStatus::ServiceMalformed(message) => {
                Err(DwnEndpointError::ServiceMalformed {
                    did: did.to_string(),
                    detail: message,
                })
            }
            DwnEndpointStatus::ResolutionFailed { cause, detail } => {
                Err(DwnEndpointError::Resolution(match cause {
                    DidResolutionFailureCause::NetworkUnavailable => {
                        ResolverError::NetworkUnavailable(detail)
                    }
                    DidResolutionFailureCause::NotFound => ResolverError::NotFound,
                    DidResolutionFailureCause::InvalidDid => ResolverError::InvalidDid,
                    DidResolutionFailureCause::Other => ResolverError::Internal(detail),
                }))
            }
        }
    }
}

/// Combines DID endpoint resolution with a host sender.
pub struct AgentRemoteDwnTransport {
    endpoints: AgentDwnEndpointResolver,
    sender: Arc<dyn RemoteDwnSender>,
}

impl AgentRemoteDwnTransport {
    pub fn new(network: Arc<dyn AgentDidNetwork>, sender: Arc<dyn RemoteDwnSender>) -> Self {
        Self {
            endpoints: AgentDwnEndpointResolver::new(network),
            sender,
        }
    }
}

impl RemoteDwnTransport for AgentRemoteDwnTransport {
    fn resolve_endpoints<'a>(
        &'a self,
        target_did: &'a str,
    ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
        Box::pin(self.endpoints.resolve(target_did))
    }

    fn send<'a>(
        &'a self,
        endpoint: &'a str,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        self.sender.send(endpoint, request)
    }
}

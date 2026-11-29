//! Agent-side DWN access: local-first read-through, remote reply
//! authentication, and scoped module-definition caching.
//!
//! Remote material never counts as admitted local state. Callers that want to
//! persist it submit it through normal DWN admission.

mod endpoint_resolver;
mod read_through;
mod response;

pub use self::endpoint_resolver::{
    AgentDwnEndpointResolver, AgentRemoteDwnTransport, RemoteDwnSender,
};
pub use self::read_through::{
    DwnData, DwnDataStream, DwnEndpointError, DwnFuture, DwnReadThrough, DwnReadThroughError,
    DwnReadThroughExecutor, DwnRequest, DwnResponse, DwnSubscription, DwnTransportError,
    ReadThroughResult, RemoteDwnTransport, RemoteEndpointFailure, RemoteFailureKind,
    RemoteReadOutcome, RemoteSkipReason,
};
pub use self::response::{RemoteResponseError, RemoteResponseVerifier};

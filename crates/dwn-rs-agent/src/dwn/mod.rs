//! Agent-side DWN access: local-first read-through, remote reply
//! authentication, and scoped module-definition caching.
//!
//! Remote material never counts as admitted local state. Callers that want to
//! persist it submit it through normal DWN admission.

mod read_through;
mod response;

pub use self::read_through::{
    DwnData, DwnDataStream, DwnFuture, DwnReadThroughExecutor, DwnRequest, DwnResponse,
    DwnSubscription, DwnTransportError, RemoteDwnTransport,
};
pub use self::response::{RemoteResponseError, RemoteResponseVerifier};

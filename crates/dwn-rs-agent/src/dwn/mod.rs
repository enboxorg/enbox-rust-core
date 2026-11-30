//! Agent-side DWN access: local-first read-through, remote reply
//! authentication, and scoped module-definition caching.
//!
//! Remote material never counts as admitted local state. Callers that want to
//! persist it submit it through normal DWN admission.

mod endpoint_resolver;
mod module_cache;
mod module_graph;
mod read_through;
mod response;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

pub use self::endpoint_resolver::{
    AgentDwnEndpointResolver, AgentRemoteDwnTransport, RemoteDwnSender,
};
pub use self::module_cache::{
    module_authorization_scope, CachedModule, ModuleAuthorizationScope, ModuleCacheKey,
    ModuleDefinitionCache, ModuleLookupError, ModuleLookupSource,
};
pub use self::module_graph::{
    AgentModuleGraphError, AgentModuleGraphLoader, ModuleFuture, ModuleGraphRequest,
    ModulePermissionGrants, ModuleQueryRequestBuilder, ReplicatedModuleOutcome,
};
pub use self::read_through::{
    DwnData, DwnDataStream, DwnEndpointError, DwnFuture, DwnReadThrough, DwnReadThroughError,
    DwnReadThroughExecutor, DwnRequest, DwnResponse, DwnSubscription, DwnTransportError,
    ReadThroughResult, RemoteDwnTransport, RemoteEndpointFailure, RemoteFailureKind,
    RemoteReadOutcome, RemoteSkipReason,
};
pub use self::response::{RemoteResponseError, RemoteResponseVerifier};

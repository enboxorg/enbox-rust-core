use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use dwn_rs_core::auth::resolver::ResolverError;
use dwn_rs_core::modules::graph::ModuleGraphLoadError;
use dwn_rs_core::modules::Definition;
use dwn_rs_core::replies::Status;
use serde_json::Value;

use crate::agent::AgentClock;
use crate::dwn::module_cache::{ModuleDefinitionCache, ModuleLookupError};
use crate::dwn::module_graph::{
    AgentModuleGraphError, AgentModuleGraphLoader, ModuleFuture, ModuleGraphRequest,
    ModulePermissionGrants, ModuleQueryRequestBuilder, ReplicatedModuleOutcome,
};
use crate::dwn::read_through::{
    DwnEndpointError, DwnFuture, DwnReadThrough, DwnReadThroughExecutor, DwnRequest, DwnResponse,
    DwnTransportError, RemoteDwnTransport, RemoteFailureKind, RemoteReadOutcome,
};
use crate::dwn::test_support::{
    modules_body, modules_query_request, native_definition, signed_modules_configure, ALICE, BOB,
    MODULE,
};
use crate::dwn::RemoteResponseVerifier;

const B: &str = "https://modules.example/b";
const C: &str = "https://modules.example/c";

struct LocalModules {
    definitions: BTreeMap<String, Value>,
    calls: Arc<AtomicUsize>,
}

impl DwnReadThroughExecutor for LocalModules {
    fn process<'a>(
        &'a self,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let module = requested_module(request);
        let body = match module.and_then(|module| self.definitions.get(&module)) {
            Some(config) => modules_body(vec![config.clone()]),
            None => modules_body(vec![]),
        };
        Box::pin(async move { Ok(DwnResponse::new(Status::new(200, "OK"), body)) })
    }
}

struct RemoteModules {
    definitions: BTreeMap<String, Value>,
}

impl RemoteDwnTransport for RemoteModules {
    fn resolve_endpoints<'a>(
        &'a self,
        _target_did: &'a str,
    ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
        Box::pin(async { Ok(vec!["https://remote.example".to_string()]) })
    }

    fn send<'a>(
        &'a self,
        _endpoint: &'a str,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        let body = match requested_module(request).and_then(|module| self.definitions.get(&module))
        {
            Some(config) => modules_body(vec![config.clone()]),
            None => modules_body(vec![]),
        };
        Box::pin(async move { Ok(DwnResponse::new(Status::new(200, "OK"), body)) })
    }
}

fn requested_module(request: &DwnRequest) -> Option<String> {
    request.message["descriptor"]["filter"]["module"]
        .as_str()
        .map(str::to_string)
}

fn network_unavailable_response() -> DwnResponse {
    let mut status = Status::new(500, "DID resolution unavailable");
    status.info = Some(BTreeMap::from([(
        "errorCause".to_string(),
        serde_json::json!("networkUnavailable"),
    )]));
    DwnResponse::new(status, modules_body(vec![]))
}

struct NetworkUnavailableLocal;

impl DwnReadThroughExecutor for NetworkUnavailableLocal {
    fn process<'a>(
        &'a self,
        _request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        Box::pin(async { Ok(network_unavailable_response()) })
    }
}

struct NetworkUnavailableRemote;

impl RemoteDwnTransport for NetworkUnavailableRemote {
    fn resolve_endpoints<'a>(
        &'a self,
        _target_did: &'a str,
    ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
        Box::pin(async { Ok(vec!["https://remote.example".to_string()]) })
    }

    fn send<'a>(
        &'a self,
        _endpoint: &'a str,
        _request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        Box::pin(async { Ok(network_unavailable_response()) })
    }
}

struct Builder;

impl ModuleQueryRequestBuilder for Builder {
    fn modules_query<'a>(
        &'a self,
        target_did: &'a str,
        module_uri: &'a str,
        signer_did: &'a str,
        _permission_grant_id: Option<&'a str>,
    ) -> ModuleFuture<'a, DwnRequest> {
        Box::pin(async move {
            DwnRequest::new(
                target_did,
                modules_query_request(target_did, module_uri, Some(signer_did)).await,
            )
        })
    }
}

struct Grants {
    grants: Mutex<BTreeMap<String, Result<Option<String>, ModuleLookupError>>>,
    calls: AtomicUsize,
}

impl Grants {
    fn empty() -> Self {
        Self::new(Vec::new())
    }

    fn new(
        grants: impl IntoIterator<Item = (&'static str, Result<Option<String>, ModuleLookupError>)>,
    ) -> Self {
        Self {
            grants: Mutex::new(
                grants
                    .into_iter()
                    .map(|(module, grant)| (module.to_string(), grant))
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
        }
    }
}

impl ModulePermissionGrants for Grants {
    fn modules_query_grant<'a>(
        &'a self,
        _target_did: &'a str,
        _signer_did: &'a str,
        module_uri: &'a str,
    ) -> ModuleFuture<'a, Result<Option<String>, ModuleLookupError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let grant = self
            .grants
            .lock()
            .unwrap()
            .get(module_uri)
            .cloned()
            .unwrap_or(Ok(None));
        Box::pin(async move { grant })
    }
}

fn clock() -> AgentClock {
    Arc::new(Utc::now)
}

fn chained_definitions() -> (Definition, Definition, Definition) {
    let mut a = native_definition(MODULE, true);
    a.uses = Some(BTreeMap::from([
        ("b".to_string(), B.to_string()),
        ("c".to_string(), C.to_string()),
    ]));
    let mut b = native_definition(B, true);
    b.uses = Some(BTreeMap::from([("c".to_string(), C.to_string())]));
    let c = native_definition(C, true);
    (a, b, c)
}

async fn loader(
    local: BTreeMap<String, Value>,
    remote: BTreeMap<String, Value>,
    grants: Grants,
) -> (AgentModuleGraphLoader, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let local = LocalModules {
        definitions: local,
        calls: calls.clone(),
    };
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(Arc::new(RemoteModules {
            definitions: remote,
        })),
        RemoteResponseVerifier::new(crate::dwn::test_support::resolver_for(&[ALICE])),
    );
    (
        AgentModuleGraphLoader::new(
            Arc::new(read_through),
            Arc::new(Builder),
            Arc::new(grants),
            Arc::new(ModuleDefinitionCache::new(clock())),
        ),
        calls,
    )
}

#[tokio::test]
async fn loads_a_local_composed_graph_and_caches_it() {
    let (a, b, c) = chained_definitions();
    let local = BTreeMap::from([
        (MODULE.to_string(), signed_modules_configure(ALICE, a).await),
        (B.to_string(), signed_modules_configure(ALICE, b).await),
        (C.to_string(), signed_modules_configure(ALICE, c).await),
    ]);
    let (loader, local_calls) = loader(local, BTreeMap::new(), Grants::empty()).await;
    let request = ModuleGraphRequest::new(ALICE, MODULE, ALICE);

    let graph = loader.load(&request).await.unwrap();
    assert_eq!(graph.definitions_by_uri.len(), 3);
    assert_eq!(local_calls.load(Ordering::SeqCst), 3);

    loader.load(&request).await.unwrap();
    assert_eq!(local_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn reads_a_remote_only_dependency_through_read_through() {
    let (a, b, c) = chained_definitions();
    let local = BTreeMap::from([
        (MODULE.to_string(), signed_modules_configure(ALICE, a).await),
        (C.to_string(), signed_modules_configure(ALICE, c).await),
    ]);
    let remote = BTreeMap::from([(B.to_string(), signed_modules_configure(ALICE, b).await)]);
    let (loader, _) = loader(local, remote, Grants::empty()).await;

    let graph = loader
        .load(&ModuleGraphRequest::new(ALICE, MODULE, ALICE))
        .await
        .unwrap();
    assert!(graph.definitions_by_uri.contains_key(B));
}

#[tokio::test]
async fn a_missing_composed_module_fails_the_load() {
    let (a, _, _) = chained_definitions();
    let local = BTreeMap::from([(MODULE.to_string(), signed_modules_configure(ALICE, a).await)]);
    let (loader, _) = loader(local, BTreeMap::new(), Grants::empty()).await;

    let error = loader
        .load(&ModuleGraphRequest::new(ALICE, MODULE, ALICE))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        AgentModuleGraphError::Graph(ModuleGraphLoadError::Definition(_))
    ));
}

#[tokio::test]
async fn a_permission_lookup_failure_is_not_swallowed() {
    let (a, _, _) = chained_definitions();
    let local = BTreeMap::from([(MODULE.to_string(), signed_modules_configure(ALICE, a).await)]);
    let grants = Grants::new([(
        MODULE,
        Err(ModuleLookupError::Transport(
            "permissions offline".to_string(),
        )),
    )]);
    let (loader, _) = loader(local, BTreeMap::new(), grants).await;

    assert!(matches!(
        loader
            .load(&ModuleGraphRequest::new(ALICE, MODULE, ALICE))
            .await
            .unwrap_err(),
        AgentModuleGraphError::Lookup(ModuleLookupError::Transport(_))
    ));
}

#[tokio::test]
async fn a_revoked_grant_is_not_swallowed_as_a_missing_grant() {
    let (a, _, _) = chained_definitions();
    let local = BTreeMap::from([(MODULE.to_string(), signed_modules_configure(ALICE, a).await)]);
    let grants = Grants::new([(
        MODULE,
        Err(ModuleLookupError::Rejected {
            status_code: 401,
            detail: "grant revoked".to_string(),
        }),
    )]);
    let (loader, local_calls) = loader(local, BTreeMap::new(), grants).await;

    let error = loader
        .load(&ModuleGraphRequest::new(ALICE, MODULE, ALICE))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        AgentModuleGraphError::Lookup(ModuleLookupError::Rejected {
            status_code: 401,
            ..
        })
    ));
    assert_eq!(local_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_missing_grant_falls_back_to_owner_authority() {
    let (a, _, _) = chained_definitions();
    let local = BTreeMap::from([(MODULE.to_string(), signed_modules_configure(ALICE, a).await)]);
    let grants = Grants::new([(MODULE, Ok(None))]);
    let (loader, _) = loader(local, BTreeMap::new(), grants).await;

    let mut request = ModuleGraphRequest::new(ALICE, MODULE, ALICE);
    request.grantee_did = Some(BOB.to_string());
    // Bob is not the target, so the definition is still signed by Alice.
    loader.definition(&request, MODULE).await.unwrap();
}

#[tokio::test]
async fn configure_and_replication_invalidate_the_cached_module() {
    let (a, _, _) = chained_definitions();
    let local = BTreeMap::from([(MODULE.to_string(), signed_modules_configure(ALICE, a).await)]);
    let (loader, local_calls) = loader(local, BTreeMap::new(), Grants::empty()).await;
    let request = ModuleGraphRequest::new(ALICE, MODULE, ALICE);

    loader.definition(&request, MODULE).await.unwrap();
    assert_eq!(local_calls.load(Ordering::SeqCst), 1);
    loader.definition(&request, MODULE).await.unwrap();
    assert_eq!(local_calls.load(Ordering::SeqCst), 1);

    assert_eq!(loader.on_modules_configure(500, ALICE, MODULE), 0);
    loader.definition(&request, MODULE).await.unwrap();
    assert_eq!(local_calls.load(Ordering::SeqCst), 1);

    assert_eq!(loader.on_modules_configure(202, ALICE, MODULE), 1);
    loader.definition(&request, MODULE).await.unwrap();
    assert_eq!(local_calls.load(Ordering::SeqCst), 2);

    loader.definition(&request, MODULE).await.unwrap();
    assert_eq!(
        loader.on_replicated_modules_configure(ReplicatedModuleOutcome::Superseded, ALICE, MODULE),
        1
    );
    loader.definition(&request, MODULE).await.unwrap();
    assert_eq!(local_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_no_endpoint_target_is_a_typed_module_lookup_error() {
    let (a, _, _) = chained_definitions();
    let local = BTreeMap::from([(MODULE.to_string(), signed_modules_configure(ALICE, a).await)]);
    let local_modules = LocalModules {
        definitions: local,
        calls: Arc::new(AtomicUsize::new(0)),
    };
    struct NoEndpoint;
    impl RemoteDwnTransport for NoEndpoint {
        fn resolve_endpoints<'a>(
            &'a self,
            did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            let did = did.to_string();
            Box::pin(async move { Err(DwnEndpointError::ServiceMissing { did }) })
        }

        fn send<'a>(
            &'a self,
            _endpoint: &'a str,
            _request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            Box::pin(async { Err(DwnTransportError::Transport("unused".to_string())) })
        }
    }
    let read_through = DwnReadThrough::new(
        Arc::new(local_modules),
        Some(Arc::new(NoEndpoint)),
        RemoteResponseVerifier::new(crate::dwn::test_support::resolver_for(&[ALICE])),
    );
    let loader = AgentModuleGraphLoader::new(
        Arc::new(read_through),
        Arc::new(Builder),
        Arc::new(Grants::empty()),
        Arc::new(ModuleDefinitionCache::new(clock())),
    );

    assert!(matches!(
        loader
            .fetch_with_read_through(ALICE, "https://modules.example/absent", ALICE, None)
            .await
            .unwrap_err(),
        ModuleLookupError::NoEndpoint { .. }
    ));
}

#[tokio::test]
async fn a_did_outage_preserves_the_typed_failure() {
    let local_modules = LocalModules {
        definitions: BTreeMap::new(),
        calls: Arc::new(AtomicUsize::new(0)),
    };
    struct Offline;
    impl RemoteDwnTransport for Offline {
        fn resolve_endpoints<'a>(
            &'a self,
            _did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            Box::pin(async {
                Err(DwnEndpointError::Resolution(
                    ResolverError::NetworkUnavailable("offline".to_string()),
                ))
            })
        }

        fn send<'a>(
            &'a self,
            _endpoint: &'a str,
            _request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            Box::pin(async { Err(DwnTransportError::Transport("unused".to_string())) })
        }
    }
    let read_through = DwnReadThrough::new(
        Arc::new(local_modules),
        Some(Arc::new(Offline)),
        RemoteResponseVerifier::new(crate::dwn::test_support::resolver_for(&[ALICE])),
    );
    let loader = AgentModuleGraphLoader::new(
        Arc::new(read_through),
        Arc::new(Builder),
        Arc::new(Grants::empty()),
        Arc::new(ModuleDefinitionCache::new(clock())),
    );

    let error = loader
        .fetch_with_read_through(ALICE, MODULE, ALICE, None)
        .await
        .unwrap_err();
    assert!(matches!(error, ModuleLookupError::DidResolution(_)));
    assert!(matches!(
        error,
        ModuleLookupError::DidResolution(ref cause) if cause.is_network_unavailable()
    ));
}

#[tokio::test]
async fn a_network_unavailable_status_is_a_did_outage_not_an_absence() {
    let request = DwnRequest::new(
        ALICE,
        modules_query_request(ALICE, MODULE, Some(ALICE)).await,
    );
    let usable = |response: &DwnResponse| {
        response.status.code == 200
            && response.body["entries"]
                .as_array()
                .is_some_and(|entries| !entries.is_empty())
    };

    let read_through = DwnReadThrough::new(
        Arc::new(LocalModules {
            definitions: BTreeMap::new(),
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        Some(Arc::new(NetworkUnavailableRemote)),
        RemoteResponseVerifier::new(crate::dwn::test_support::resolver_for(&[ALICE])),
    );
    let result = read_through
        .process(ALICE, &request, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Failed);
    assert!(result
        .failures
        .iter()
        .any(|failure| failure.kind == RemoteFailureKind::DidOutage));

    let loader = AgentModuleGraphLoader::new(
        Arc::new(read_through),
        Arc::new(Builder),
        Arc::new(Grants::empty()),
        Arc::new(ModuleDefinitionCache::new(clock())),
    );
    let remote_error = loader
        .fetch_with_read_through(ALICE, MODULE, ALICE, None)
        .await
        .unwrap_err();
    assert!(matches!(&remote_error, ModuleLookupError::DidResolution(_)));
    assert!(remote_error.is_network_unavailable());
    assert!(!matches!(
        &remote_error,
        ModuleLookupError::NoEndpoint { .. }
    ));
    assert!(!matches!(&remote_error, ModuleLookupError::NotFound { .. }));

    let read_through = DwnReadThrough::new(
        Arc::new(NetworkUnavailableLocal),
        None,
        RemoteResponseVerifier::new(crate::dwn::test_support::resolver_for(&[ALICE])),
    );
    let loader = AgentModuleGraphLoader::new(
        Arc::new(read_through),
        Arc::new(Builder),
        Arc::new(Grants::empty()),
        Arc::new(ModuleDefinitionCache::new(clock())),
    );
    let local_error = loader
        .fetch_with_read_through(ALICE, MODULE, ALICE, None)
        .await
        .unwrap_err();
    assert!(matches!(&local_error, ModuleLookupError::DidResolution(_)));
    assert!(local_error.is_network_unavailable());
    assert!(!matches!(
        &local_error,
        ModuleLookupError::NoEndpoint { .. }
    ));
    assert!(!matches!(&local_error, ModuleLookupError::NotFound { .. }));
}

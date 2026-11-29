//! Read-through module graph loading for an agent target.
//!
//! The root module and every transitive `uses` dependency are fetched through
//! local-first read-through using the caller's actual signer. Delegate lookups
//! resolve the per-provider `ModulesQuery` grant; only a missing grant is
//! swallowed.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dwn_rs_core::auth::resolver::ResolverError;
use dwn_rs_core::descriptors::{Descriptor, Modules};
use dwn_rs_core::modules::graph::{
    preload_module_definitions, resolve_module_graph, ModuleGraphLoadError, ResolvedModuleGraph,
};
use dwn_rs_core::modules::Definition;
use dwn_rs_core::replies::modules;
use serde_json::Value;

use crate::agent::is_dwn_status_did_resolution_unavailable;

use super::module_cache::{
    module_authorization_scope, ModuleCacheKey, ModuleDefinitionCache, ModuleLookupError,
    ModuleLookupSource,
};
use super::read_through::{
    DwnReadThrough, DwnRequest, DwnResponse, RemoteFailureKind, RemoteReadOutcome, RemoteSkipReason,
};

pub type ModuleFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Builds the signed `ModulesQuery` message for one provider.
pub trait ModuleQueryRequestBuilder: Send + Sync {
    fn modules_query<'a>(
        &'a self,
        target_did: &'a str,
        module_uri: &'a str,
        signer_did: &'a str,
        permission_grant_id: Option<&'a str>,
    ) -> ModuleFuture<'a, DwnRequest>;
}

/// Resolves the delegate grant authorizing a `ModulesQuery`.
///
/// Implementations return `Ok(None)` only for an authoritative absence of a
/// grant. Storage, network, revocation, and parsing failures are `Err`.
pub trait ModulePermissionGrants: Send + Sync {
    fn modules_query_grant<'a>(
        &'a self,
        target_did: &'a str,
        signer_did: &'a str,
        module_uri: &'a str,
    ) -> ModuleFuture<'a, Result<Option<String>, ModuleLookupError>>;
}

/// One graph load request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleGraphRequest {
    pub target_did: String,
    pub root_module: String,
    pub author_did: String,
    pub grantee_did: Option<String>,
    pub lookup_source: ModuleLookupSource,
}

impl ModuleGraphRequest {
    pub fn new(
        target_did: impl Into<String>,
        root_module: impl Into<String>,
        author_did: impl Into<String>,
    ) -> Self {
        Self {
            target_did: target_did.into(),
            root_module: root_module.into(),
            author_did: author_did.into(),
            grantee_did: None,
            lookup_source: ModuleLookupSource::Local,
        }
    }

    pub fn with_grantee(mut self, grantee_did: impl Into<String>) -> Self {
        self.grantee_did = Some(grantee_did.into());
        self
    }

    pub fn with_lookup_source(mut self, source: ModuleLookupSource) -> Self {
        self.lookup_source = source;
        self
    }

    fn signer_did(&self) -> &str {
        self.grantee_did
            .as_deref()
            .unwrap_or(self.author_did.as_str())
    }
}

/// Replication disposition of a `ModulesConfigure` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicatedModuleOutcome {
    Applied,
    Duplicate,
    Superseded,
    Rejected,
}

/// Failure modes of agent module graph loading.
#[derive(Debug, thiserror::Error)]
pub enum AgentModuleGraphError {
    #[error(transparent)]
    Lookup(#[from] ModuleLookupError),
    #[error(transparent)]
    Graph(#[from] ModuleGraphLoadError),
    #[error("module '{module_uri}' is not installed for '{target_did}'")]
    NotInstalled {
        target_did: String,
        module_uri: String,
    },
}

/// Caches module definitions and resolves their composed graph through
/// local-first read-through.
pub struct AgentModuleGraphLoader {
    read_through: Arc<DwnReadThrough>,
    requests: Arc<dyn ModuleQueryRequestBuilder>,
    grants: Arc<dyn ModulePermissionGrants>,
    cache: Arc<ModuleDefinitionCache>,
}

impl AgentModuleGraphLoader {
    pub fn new(
        read_through: Arc<DwnReadThrough>,
        requests: Arc<dyn ModuleQueryRequestBuilder>,
        grants: Arc<dyn ModulePermissionGrants>,
        cache: Arc<ModuleDefinitionCache>,
    ) -> Self {
        Self {
            read_through,
            requests,
            grants,
            cache,
        }
    }

    pub fn cache(&self) -> &ModuleDefinitionCache {
        &self.cache
    }
    /// Loads and resolves the root module's complete dependency closure.
    ///
    /// Covers: DWN-PROTO-005
    pub async fn load(
        &self,
        request: &ModuleGraphRequest,
    ) -> Result<ResolvedModuleGraph, AgentModuleGraphError> {
        let Some(root) = self.definition(request, &request.root_module).await? else {
            return Err(AgentModuleGraphError::NotInstalled {
                target_did: request.target_did.clone(),
                module_uri: request.root_module.clone(),
            });
        };

        let definitions = preload_module_definitions(root.clone(), |module_uri| {
            let request = request.clone();
            async move {
                self.definition(&request, &module_uri)
                    .await
                    .map_err(|error| ModuleGraphLoadError::Store(error.to_string()))
            }
        })
        .await?;

        let lookup = |uri: &str| definitions.get(uri).cloned();
        Ok(resolve_module_graph(root, &lookup, true).map_err(ModuleGraphLoadError::from)?)
    }

    /// Returns one cached or freshly verified definition.
    ///
    /// `Ok(None)` is an authoritative absence; transient and verification
    /// failures are `Err` and never cached.
    pub async fn definition(
        &self,
        request: &ModuleGraphRequest,
        module_uri: &str,
    ) -> Result<Option<Definition>, ModuleLookupError> {
        let signer_did = request.signer_did();
        let permission_grant_id = self
            .grants
            .modules_query_grant(&request.target_did, signer_did, module_uri)
            .await?;
        let key = ModuleCacheKey::new(
            request.lookup_source.clone(),
            module_authorization_scope(
                &request.target_did,
                Some(signer_did),
                permission_grant_id.as_deref(),
            ),
            &request.target_did,
            module_uri,
        );
        let source = request.lookup_source.clone();
        let target_did = request.target_did.clone();
        self.cache
            .get_or_load(key, || async {
                self.fetch_with_read_through(
                    &source,
                    &target_did,
                    module_uri,
                    signer_did,
                    permission_grant_id.as_deref(),
                )
                .await
            })
            .await
    }

    /// One uncached read-through module lookup.
    pub async fn fetch_with_read_through(
        &self,
        _source: &ModuleLookupSource,
        target_did: &str,
        module_uri: &str,
        signer_did: &str,
        permission_grant_id: Option<&str>,
    ) -> Result<Option<Definition>, ModuleLookupError> {
        let request = self
            .requests
            .modules_query(target_did, module_uri, signer_did, permission_grant_id)
            .await;
        let has_usable = |response: &DwnResponse| {
            response.status.code == 200
                && module_entries(&response.body).is_some_and(|e| !e.is_empty())
        };
        let result = self
            .read_through
            .process(target_did, &request, &has_usable)
            .await
            .map_err(|error| ModuleLookupError::Transport(error.to_string()))?;

        match result.remote {
            RemoteReadOutcome::Failed => {
                if let Some(failure) = result
                    .failures
                    .iter()
                    .find(|failure| failure.kind == RemoteFailureKind::DidOutage)
                {
                    return Err(ModuleLookupError::DidResolution(
                        ResolverError::NetworkUnavailable(failure.detail.clone()),
                    ));
                }
                let verification = result
                    .failures
                    .iter()
                    .find(|failure| failure.kind == RemoteFailureKind::Verification);
                match verification {
                    Some(failure) => Err(ModuleLookupError::Verification(failure.detail.clone())),
                    None => Err(ModuleLookupError::Transport(
                        result
                            .failures
                            .iter()
                            .map(|failure| failure.detail.as_str())
                            .collect::<Vec<_>>()
                            .join("; "),
                    )),
                }
            }
            RemoteReadOutcome::Skipped
                if matches!(result.skipped_because, Some(RemoteSkipReason::NoEndpoint)) =>
            {
                Err(ModuleLookupError::NoEndpoint {
                    did: target_did.to_string(),
                })
            }
            _ => {
                if result.response.status.code != 200 {
                    if is_dwn_status_did_resolution_unavailable(&result.response.status) {
                        return Err(ModuleLookupError::DidResolution(
                            ResolverError::NetworkUnavailable(
                                result.response.status.detail.clone(),
                            ),
                        ));
                    }
                    return Err(ModuleLookupError::Rejected {
                        status_code: result.response.status.code,
                        detail: result.response.status.detail.clone(),
                    });
                }
                let entries = module_entries(&result.response.body).unwrap_or_default();
                let Some(entry) = entries.into_iter().next() else {
                    return Ok(None);
                };
                match entry.descriptor {
                    Descriptor::Modules(modules) => match *modules {
                        Modules::Configure(descriptor) => Ok(Some(descriptor.definition)),
                        _ => Err(ModuleLookupError::Verification(
                            "module query entry is not a ModulesConfigure message".to_string(),
                        )),
                    },
                    _ => Err(ModuleLookupError::Verification(
                        "module query entry is not a Modules message".to_string(),
                    )),
                }
            }
        }
    }

    /// Invalidates cached definitions after an accepted local or remote
    /// `ModulesConfigure`.
    ///
    /// Covers: DWN-PROTO-004
    pub fn on_modules_configure(
        &self,
        status_code: i32,
        target_did: &str,
        module_uri: &str,
    ) -> usize {
        if !matches!(status_code, 202 | 204 | 409) {
            return 0;
        }
        self.cache.invalidate(target_did, module_uri)
    }

    /// Invalidates cached definitions after a replicated `ModulesConfigure`.
    ///
    /// Covers: DWN-PROTO-004
    pub fn on_replicated_modules_configure(
        &self,
        outcome: ReplicatedModuleOutcome,
        target_did: &str,
        module_uri: &str,
    ) -> usize {
        match outcome {
            ReplicatedModuleOutcome::Applied
            | ReplicatedModuleOutcome::Duplicate
            | ReplicatedModuleOutcome::Superseded => self.cache.invalidate(target_did, module_uri),
            ReplicatedModuleOutcome::Rejected => 0,
        }
    }

    /// Lifecycle hook for vault lock, disconnect, and identity replacement.
    pub fn clear_caches(&self) -> usize {
        self.cache.clear()
    }

    /// A locked vault leaves no session-scoped definitions.
    ///
    /// Covers: ENBOX-AGENT-011
    pub fn on_vault_lock(&self) -> usize {
        self.cache.on_vault_lock()
    }

    /// A full disconnect drops every cached definition.
    pub fn on_disconnect(&self) -> usize {
        self.cache.on_disconnect()
    }

    /// A disconnect of one delegate session drops that session's definitions.
    pub fn on_delegate_disconnect(
        &self,
        signer_did: &str,
        permission_grant_id: Option<&str>,
    ) -> usize {
        self.cache
            .on_delegate_disconnect(signer_did, permission_grant_id)
    }

    /// A restored or replaced identity cannot inherit definitions.
    pub fn on_identity_replacement(&self) -> usize {
        self.cache.on_identity_replacement()
    }
}

fn module_entries(body: &Value) -> Option<Vec<dwn_rs_core::Message<Descriptor>>> {
    serde_json::from_value::<modules::Query>(body.clone())
        .ok()
        .and_then(|reply| reply.entries)
}

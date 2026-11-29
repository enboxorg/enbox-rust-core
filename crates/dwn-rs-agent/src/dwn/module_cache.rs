//! Scoped, TTL-bounded module-definition caching.
//!
//! Cache identity is `(lookup source, authorization scope, target DID, module
//! URI)`, so owner, delegate, and anonymous views never share entries. Misses
//! are coalesced per identity; only an authoritative absence is cached, and
//! only for a short negative TTL.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Duration, Utc};
use dwn_rs_core::auth::resolver::ResolverError;
use dwn_rs_core::modules::Definition;
use tokio::sync::watch;

use crate::agent::AgentClock;

/// Where a module definition was looked up.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModuleLookupSource {
    Local,
    Remote(String),
}

/// Whose authority a module lookup used.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModuleAuthorizationScope {
    Anonymous,
    Owner {
        tenant_did: String,
    },
    Delegate {
        signer_did: String,
        permission_grant_id: Option<String>,
    },
}

/// Build the authorization scope for a lookup.
pub fn module_authorization_scope(
    target_did: &str,
    signer_did: Option<&str>,
    permission_grant_id: Option<&str>,
) -> ModuleAuthorizationScope {
    match signer_did {
        None => ModuleAuthorizationScope::Anonymous,
        Some(signer) if signer == target_did => ModuleAuthorizationScope::Owner {
            tenant_did: target_did.to_string(),
        },
        Some(signer) => ModuleAuthorizationScope::Delegate {
            signer_did: signer.to_string(),
            permission_grant_id: permission_grant_id.map(str::to_string),
        },
    }
}

/// Fully scoped module-definition cache identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleCacheKey {
    pub lookup_source: ModuleLookupSource,
    pub authorization_scope: ModuleAuthorizationScope,
    pub target_did: String,
    pub module_uri: String,
}

impl ModuleCacheKey {
    pub fn new(
        lookup_source: ModuleLookupSource,
        authorization_scope: ModuleAuthorizationScope,
        target_did: impl Into<String>,
        module_uri: impl Into<String>,
    ) -> Self {
        Self {
            lookup_source,
            authorization_scope,
            target_did: target_did.into(),
            module_uri: module_uri.into(),
        }
    }
}

/// A cached view of one module lookup.
#[derive(Debug, Clone, PartialEq)]
pub enum CachedModule {
    Found(Box<Definition>),
    Absent,
}

/// Typed module lookup failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModuleLookupError {
    #[error("module '{module_uri}' is not installed for '{target_did}'")]
    NotFound {
        target_did: String,
        module_uri: String,
    },
    #[error("DID '{did}' does not advertise a #dwn service")]
    NoEndpoint { did: String },
    #[error("remote DWN rejected the module query: ({status_code}) {detail}")]
    Rejected { status_code: i32, detail: String },
    #[error("module lookup transport failed: {0}")]
    Transport(String),
    #[error("module lookup verification failed: {0}")]
    Verification(String),
    #[error(transparent)]
    DidResolution(#[from] ResolverError),
}

impl ModuleLookupError {
    /// Whether the failure is a transient DID resolution outage.
    pub fn is_network_unavailable(&self) -> bool {
        matches!(self, Self::DidResolution(error) if error.is_network_unavailable())
    }
}

struct CacheEntry {
    value: CachedModule,
    expires_at: DateTime<Utc>,
}

type LoadResult = Result<Option<Definition>, ModuleLookupError>;

/// Scoped module-definition cache with positive TTL, bounded negative TTL, and
/// single-flight coalescing.
pub struct ModuleDefinitionCache {
    clock: AgentClock,
    positive_ttl: Duration,
    negative_ttl: Duration,
    entries: Mutex<BTreeMap<ModuleCacheKey, CacheEntry>>,
    in_flight: Mutex<BTreeMap<ModuleCacheKey, watch::Sender<Option<LoadResult>>>>,
}

impl std::fmt::Debug for ModuleDefinitionCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ModuleDefinitionCache")
            .field("positive_ttl", &self.positive_ttl)
            .field("negative_ttl", &self.negative_ttl)
            .field(
                "entries",
                &self
                    .entries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}

impl ModuleDefinitionCache {
    /// A cache with the 30-minute positive and 30-second negative defaults.
    pub fn new(clock: AgentClock) -> Self {
        Self::with_ttls(clock, Duration::minutes(30), Duration::seconds(30))
    }

    pub fn with_ttls(clock: AgentClock, positive_ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            clock,
            positive_ttl,
            negative_ttl,
            entries: Mutex::new(BTreeMap::new()),
            in_flight: Mutex::new(BTreeMap::new()),
        }
    }

    fn entries(&self) -> MutexGuard<'_, BTreeMap<ModuleCacheKey, CacheEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn in_flight(
        &self,
    ) -> MutexGuard<'_, BTreeMap<ModuleCacheKey, watch::Sender<Option<LoadResult>>>> {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns a live cached entry, evicting it first when expired.
    pub fn get(&self, key: &ModuleCacheKey) -> Option<CachedModule> {
        let now = (self.clock)();
        let mut entries = self.entries();
        match entries.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.value.clone()),
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Returns the cached definition, or loads and caches it.
    ///
    /// `load` returning `Ok(None)` means the lookup answered authoritatively
    /// that the module is absent; that result is negative-cached for the short
    /// TTL. Every `Err` is transient or non-authoritative and is never cached.
    /// Concurrent misses for `key` coalesce on one `load` invocation.
    pub async fn get_or_load<F, Fut>(&self, key: ModuleCacheKey, mut load: F) -> LoadResult
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = LoadResult>,
    {
        loop {
            if let Some(cached) = self.get(&key) {
                return Ok(match cached {
                    CachedModule::Found(definition) => Some(*definition),
                    CachedModule::Absent => None,
                });
            }

            enum Role {
                Leader(watch::Sender<Option<LoadResult>>),
                Follower(watch::Receiver<Option<LoadResult>>),
            }

            let role = {
                let mut in_flight = self.in_flight();
                match in_flight.get(&key) {
                    Some(sender) => Role::Follower(sender.subscribe()),
                    None => {
                        let (sender, _) = watch::channel(None);
                        in_flight.insert(key.clone(), sender.clone());
                        Role::Leader(sender)
                    }
                }
            };

            match role {
                Role::Follower(mut receiver) => {
                    // A cancelled leader drops its sender; loop and retry rather
                    // than stranding the follower.
                    while receiver.changed().await.is_ok() {
                        if let Some(result) = receiver.borrow_and_update().clone() {
                            return result;
                        }
                    }
                }
                Role::Leader(sender) => {
                    let guard = LeaderGuard {
                        cache: self,
                        key: key.clone(),
                        sender: sender.clone(),
                    };
                    let result = load().await;
                    self.record(&key, &result);
                    guard.finish(result.clone());
                    return result;
                }
            }
        }
    }

    fn record(&self, key: &ModuleCacheKey, result: &LoadResult) {
        let now = (self.clock)();
        let (value, ttl) = match result {
            Ok(Some(definition)) => (
                CachedModule::Found(Box::new(definition.clone())),
                self.positive_ttl,
            ),
            Ok(None) => (CachedModule::Absent, self.negative_ttl),
            Err(_) => return,
        };
        self.entries().insert(
            key.clone(),
            CacheEntry {
                value,
                expires_at: now + ttl,
            },
        );
    }

    /// Evicts positive and negative entries for `(target_did, module_uri)`
    /// across every source and authorization scope.
    pub fn invalidate(&self, target_did: &str, module_uri: &str) -> usize {
        let mut entries = self.entries();
        let before = entries.len();
        entries.retain(|key, _| !(key.target_did == target_did && key.module_uri == module_uri));
        before - entries.len()
    }

    /// Evicts entries for one authorization scope.
    pub fn clear_scope(&self, scope: &ModuleAuthorizationScope) -> usize {
        let mut entries = self.entries();
        let before = entries.len();
        entries.retain(|key, _| &key.authorization_scope != scope);
        before - entries.len()
    }

    /// Evicts every cached definition and negative entry.
    pub fn clear(&self) -> usize {
        std::mem::take(&mut *self.entries()).len()
    }

    /// Lifecycle hook: a locked vault leaves no session-scoped definitions.
    pub fn on_vault_lock(&self) -> usize {
        self.clear()
    }

    /// Lifecycle hook: full disconnect drops every cached definition.
    pub fn on_disconnect(&self) -> usize {
        self.clear()
    }

    /// Lifecycle hook: disconnect of one delegate session.
    pub fn on_delegate_disconnect(
        &self,
        signer_did: &str,
        permission_grant_id: Option<&str>,
    ) -> usize {
        self.clear_scope(&ModuleAuthorizationScope::Delegate {
            signer_did: signer_did.to_string(),
            permission_grant_id: permission_grant_id.map(str::to_string),
        })
    }

    /// Lifecycle hook: a restored or replaced identity cannot inherit entries.
    pub fn on_identity_replacement(&self) -> usize {
        self.clear()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries().len()
    }
}

struct LeaderGuard<'a> {
    cache: &'a ModuleDefinitionCache,
    key: ModuleCacheKey,
    sender: watch::Sender<Option<LoadResult>>,
}

impl LeaderGuard<'_> {
    fn finish(self, result: LoadResult) {
        {
            let mut in_flight = self.cache.in_flight();
            in_flight.remove(&self.key);
        }
        let _ = self.sender.send(Some(result));
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        let mut in_flight = self.cache.in_flight();
        if let Some(sender) = in_flight.remove(&self.key) {
            // Wakes followers with no value; they retry and may lead.
            drop(sender);
        }
    }
}

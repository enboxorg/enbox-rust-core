//! Out-of-band remote delegate grant discovery seams and sync-scope derivation.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dwn_rs_core::permissions::{
    ContextId, PermissionGrant, PermissionScope, RecordsMethod, RecordsSelector,
    PERMISSIONS_MODULE_URI,
};

use crate::agent::AgentIdentityError;
use crate::permissions::PermissionGrantEntry;

use super::session_state::RevocationEntry;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncRemoteGrantsOptions {
    pub cooldown_ms: u64,
    pub force: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncRemoteGrantsResult {
    pub imported_count: usize,
    pub added_modules: Vec<String>,
    pub added_revocations: usize,
    pub sync_scope_updated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteGrantFetchRequest {
    pub connected_did: String,
    pub delegate_did: String,
    /// Whether local grant reads exclude grants with a local revocation record.
    pub check_revoked: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteGrantImportRequest {
    pub connected_did: String,
    pub delegate_did: String,
    pub grants: Vec<PermissionGrantEntry>,
}

pub type RemoteGrantsFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, AgentIdentityError>> + Send + 'a>>;

/// Host seam for remote grant discovery and local grant import.
pub trait RemoteGrantSource: Send + Sync + 'static {
    fn fetch_remote_grants<'a>(
        &'a self,
        request: RemoteGrantFetchRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>>;

    fn fetch_local_grants<'a>(
        &'a self,
        request: RemoteGrantFetchRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>>;

    fn import_grants<'a>(
        &'a self,
        request: RemoteGrantImportRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>>;
}

impl<T: RemoteGrantSource + ?Sized> RemoteGrantSource for Arc<T> {
    fn fetch_remote_grants<'a>(
        &'a self,
        request: RemoteGrantFetchRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
        (**self).fetch_remote_grants(request)
    }

    fn fetch_local_grants<'a>(
        &'a self,
        request: RemoteGrantFetchRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
        (**self).fetch_local_grants(request)
    }

    fn import_grants<'a>(
        &'a self,
        request: RemoteGrantImportRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
        (**self).import_grants(request)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncScopeModules {
    All,
    Modules(Vec<String>),
}

impl SyncScopeModules {
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Modules(modules) if modules.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnsureIdentityOptionsRequest {
    pub connected_did: String,
    pub delegate_did: String,
    pub modules: SyncScopeModules,
}

pub type SyncScopeFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, AgentIdentityError>> + Send + 'a>>;

/// Sync-engine seam for updating a delegate's registered sync scope.
pub trait SyncScopeController: Send + Sync + 'static {
    fn ensure_identity_options<'a>(
        &'a self,
        request: EnsureIdentityOptionsRequest,
    ) -> SyncScopeFuture<'a, bool>;
}

impl<T: SyncScopeController + ?Sized> SyncScopeController for Arc<T> {
    fn ensure_identity_options<'a>(
        &'a self,
        request: EnsureIdentityOptionsRequest,
    ) -> SyncScopeFuture<'a, bool> {
        (**self).ensure_identity_options(request)
    }
}

/// Derives the sync scope from active grants: only `Messages.Read` authorizes
/// feed sync, unscoped grants mean all modules, and expired grants are ignored.
pub fn derive_sync_scope_from_grants<'a>(
    grants: impl IntoIterator<Item = &'a PermissionGrant>,
    now_ms: i64,
) -> SyncScopeModules {
    let mut modules = BTreeSet::new();
    for grant in grants {
        let PermissionScope::Messages(scope) = &grant.scope else {
            continue;
        };
        if grant.date_expires.timestamp_millis() <= now_ms {
            continue;
        }
        let Some(module) = &scope.module else {
            return SyncScopeModules::All;
        };
        if module == PERMISSIONS_MODULE_URI {
            continue;
        }
        if scope.selector.is_some() {
            continue;
        }
        modules.insert(module.clone());
    }
    SyncScopeModules::Modules(modules.into_iter().collect())
}

/// Extracts session revocation mappings from imported permission grants.
pub fn extract_session_revocations(
    entries: &[PermissionGrantEntry],
    known_grant_ids: &BTreeSet<String>,
) -> Vec<RevocationEntry> {
    let mut revocations = Vec::new();
    let mut seen_grant_ids = BTreeSet::new();
    let mut seen_revocation_grant_ids = BTreeSet::new();
    for entry in entries {
        let PermissionScope::Records(scope) = &entry.grant.scope else {
            continue;
        };
        if scope.method != RecordsMethod::Write || scope.module != PERMISSIONS_MODULE_URI {
            continue;
        }
        let Some(RecordsSelector::ContextId(ContextId(context_id))) = &scope.selector else {
            continue;
        };
        if context_id.is_empty() || !known_grant_ids.contains(context_id.as_str()) {
            continue;
        }
        if !seen_grant_ids.insert(context_id.clone())
            || !seen_revocation_grant_ids.insert(entry.grant.id.clone())
        {
            continue;
        }
        revocations.push(RevocationEntry {
            grant_id: context_id.clone(),
            revocation_grant_id: entry.grant.id.clone(),
        });
    }
    revocations
}

/// Sorted, deduplicated non-permissions module URIs present in `entries`.
pub fn collect_added_modules(entries: &[PermissionGrantEntry]) -> Vec<String> {
    let mut modules = BTreeSet::new();
    for entry in entries {
        let module = match &entry.grant.scope {
            PermissionScope::Records(scope) => Some(scope.module.as_str()),
            PermissionScope::Messages(scope) => scope.module.as_deref(),
            PermissionScope::Modules(scope) => scope.module.as_deref(),
        };
        if let Some(module) = module {
            if module != PERMISSIONS_MODULE_URI {
                modules.insert(module.to_string());
            }
        }
    }
    modules.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::DataEncodedRecord;
    use chrono::{Duration, Utc};
    use dwn_rs_core::permissions::{MessagesScope, MessagesSelector, ModulePath, RecordsScope};
    use serde_json::json;

    fn grant(
        id: &str,
        scope: PermissionScope,
        expires: chrono::DateTime<Utc>,
    ) -> PermissionGrantEntry {
        PermissionGrantEntry {
            grant: PermissionGrant {
                id: id.to_string(),
                grantor: "did:example:owner".to_string(),
                grantee: "did:example:delegate".to_string(),
                date_granted: Utc::now(),
                date_expires: expires,
                delegated: Some(true),
                scope,
                conditions: None,
                description: None,
                request_id: None,
                connect_session: None,
            },
            message: DataEncodedRecord {
                record_id: id.to_string(),
                message: json!({"encodedData": "e30"}),
            },
        }
    }

    fn messages(module: Option<&str>, selector: Option<MessagesSelector>) -> PermissionScope {
        PermissionScope::Messages(MessagesScope {
            module: module.map(str::to_string),
            selector,
        })
    }

    #[test]
    fn derives_sync_scope_from_messages_read_grants_only() {
        let now = Utc::now();
        let future = now + Duration::minutes(5);
        let past = now - Duration::minutes(5);
        let entries = [
            grant(
                "records",
                PermissionScope::Records(RecordsScope {
                    method: RecordsMethod::Read,
                    module: "https://module.example/records".to_string(),
                    selector: None,
                }),
                future,
            ),
            grant(
                "scoped-b",
                messages(Some("https://module.example/b"), None),
                future,
            ),
            grant(
                "scoped-a",
                messages(Some("https://module.example/a"), None),
                future,
            ),
            grant(
                "scoped-a-dup",
                messages(Some("https://module.example/a"), None),
                future,
            ),
            grant(
                "expired",
                messages(Some("https://module.example/expired"), None),
                past,
            ),
            grant(
                "selector",
                messages(
                    Some("https://module.example/selector"),
                    Some(MessagesSelector::ModulePath(ModulePath("path".to_string()))),
                ),
                future,
            ),
            grant(
                "permissions-module",
                messages(Some(PERMISSIONS_MODULE_URI), None),
                future,
            ),
        ];
        assert_eq!(
            derive_sync_scope_from_grants(
                entries.iter().map(|entry| &entry.grant),
                now.timestamp_millis()
            ),
            SyncScopeModules::Modules(vec![
                "https://module.example/a".to_string(),
                "https://module.example/b".to_string(),
            ])
        );

        let unscoped = grant("all", messages(None, None), future);
        assert_eq!(
            derive_sync_scope_from_grants([&unscoped.grant], now.timestamp_millis()),
            SyncScopeModules::All
        );
        assert!(
            derive_sync_scope_from_grants([&entries[4].grant], now.timestamp_millis()).is_empty()
        );
    }

    #[test]
    fn extracts_matching_session_revocations_and_modules() {
        let future = Utc::now() + Duration::minutes(5);
        let revocation = grant(
            "revocation-grant",
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: PERMISSIONS_MODULE_URI.to_string(),
                selector: Some(RecordsSelector::ContextId(ContextId(
                    "known-grant".to_string(),
                ))),
            }),
            future,
        );
        let unknown = grant(
            "unknown-revocation",
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: PERMISSIONS_MODULE_URI.to_string(),
                selector: Some(RecordsSelector::ContextId(ContextId("unknown".to_string()))),
            }),
            future,
        );
        let duplicate = grant(
            "revocation-grant-2",
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: PERMISSIONS_MODULE_URI.to_string(),
                selector: Some(RecordsSelector::ContextId(ContextId(
                    "known-grant".to_string(),
                ))),
            }),
            future,
        );
        let module_grant = grant(
            "module-grant",
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Read,
                module: "https://module.example/z".to_string(),
                selector: None,
            }),
            future,
        );
        let entries = vec![revocation, unknown, duplicate, module_grant];
        let known = BTreeSet::from(["known-grant".to_string()]);
        let revocations = extract_session_revocations(&entries, &known);
        assert_eq!(
            revocations,
            vec![RevocationEntry {
                grant_id: "known-grant".to_string(),
                revocation_grant_id: "revocation-grant".to_string(),
            }]
        );
        assert_eq!(
            collect_added_modules(&entries),
            vec!["https://module.example/z".to_string()]
        );
    }
}

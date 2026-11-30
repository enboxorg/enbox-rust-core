use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use crate::agent::test_support::offline_vault;
use crate::agent::{
    AgentIdentityError, AgentIdentityFuture, DeterministicDidJwkProvider, MemorySecretStore,
};
use crate::dwn::ModuleDefinitionCache;
use crate::permissions::{
    DataEncodedRecord, PermissionFuture, PermissionQuery, PermissionRecordBackend,
    PermissionRecordRead, PermissionWrite, PermissionWriteOutcome, PermissionsApi,
    PermissionsError,
};

#[derive(Clone, Default)]
struct FakeCredentials {
    values: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    failing: Arc<BTreeSet<String>>,
    deletes: Arc<AtomicUsize>,
}

impl FakeCredentials {
    fn with(values: &[(&str, &[u8])]) -> Self {
        Self {
            values: Arc::new(Mutex::new(
                values
                    .iter()
                    .map(|(key, value)| (key.to_string(), value.to_vec()))
                    .collect(),
            )),
            failing: Arc::new(BTreeSet::new()),
            deletes: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn with_failure(keys: &[&str]) -> Self {
        Self {
            failing: Arc::new(keys.iter().map(|key| key.to_string()).collect()),
            ..Self::default()
        }
    }

    fn contains(&self, key: &str) -> bool {
        self.values.lock().unwrap().contains_key(key)
    }

    fn delete_count(&self) -> usize {
        self.deletes.load(Ordering::SeqCst)
    }
}

impl CredentialStore for FakeCredentials {
    fn put<'a>(
        &'a self,
        key: &'a str,
        value: Vec<u8>,
        _expires_at: Option<String>,
    ) -> AgentIdentityFuture<'a, ()> {
        Box::pin(async move {
            self.values.lock().unwrap().insert(key.to_string(), value);
            Ok(())
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> AgentIdentityFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move { Ok(self.values.lock().unwrap().get(key).cloned()) })
    }

    fn delete<'a>(&'a self, key: &'a str) -> AgentIdentityFuture<'a, bool> {
        Box::pin(async move {
            self.deletes.fetch_add(1, Ordering::SeqCst);
            if self.failing.contains(key) {
                return Err(AgentIdentityError::Backend {
                    code: "TestCleanupFailure".to_string(),
                    detail: key.to_string(),
                });
            }
            Ok(self.values.lock().unwrap().remove(key).is_some())
        })
    }
}

#[derive(Default)]
struct CountingBackend {
    queries: AtomicUsize,
    writes: AtomicUsize,
}

impl PermissionRecordBackend for CountingBackend {
    fn query<'a>(
        &'a self,
        _request: PermissionQuery,
    ) -> PermissionFuture<'a, Vec<DataEncodedRecord>> {
        Box::pin(async move {
            self.queries.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })
    }

    fn read<'a>(
        &'a self,
        _request: PermissionRecordRead,
    ) -> PermissionFuture<'a, Option<DataEncodedRecord>> {
        Box::pin(async move { Ok(None) })
    }

    fn write<'a>(
        &'a self,
        _request: PermissionWrite,
    ) -> PermissionFuture<'a, PermissionWriteOutcome> {
        Box::pin(async move {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Err(PermissionsError::Backend {
                operation: "write",
                detail: "session test backend".to_string(),
            })
        })
    }
}

async fn unlocked_vault() -> Arc<IdentityVault> {
    let vault = offline_vault(
        Arc::new(MemorySecretStore::default()),
        Arc::new(DeterministicDidJwkProvider::default()),
        1,
    );
    vault
        .initialize("password", None, Vec::new())
        .await
        .unwrap();
    Arc::new(vault)
}

fn params(
    did: &str,
    delegate: Option<&str>,
    runtime: SessionRuntime,
    credential_keys: &[&str],
) -> AgentSessionParams {
    AgentSessionParams {
        did: did.to_string(),
        delegate_did: delegate.map(str::to_string),
        identity: AgentSessionIdentity {
            did_uri: did.to_string(),
            name: "Test".to_string(),
            connected_did: delegate.map(|_| did.to_string()),
        },
        recovery_phrase: None,
        credential_keys: credential_keys.iter().map(|key| key.to_string()).collect(),
        retained_credential_keys: Vec::new(),
        runtime,
    }
}

#[test]
fn session_data_supports_agent_only_and_delegate_shapes() {
    let agent_only = AgentSession::new(params(
        "did:example:agent",
        None,
        SessionRuntime::default(),
        &[],
    ));
    assert_eq!(agent_only.delegate_did(), None);
    assert_eq!(agent_only.identity().did_uri, "did:example:agent");
    assert_eq!(agent_only.recovery_phrase(), None);

    let delegate = AgentSession::new(AgentSessionParams {
        recovery_phrase: Some("abandon abandon".to_string()),
        ..params(
            "did:example:owner",
            Some("did:example:delegate"),
            SessionRuntime::default(),
            &[],
        )
    });
    assert_eq!(delegate.delegate_did(), Some("did:example:delegate"));
    assert_eq!(delegate.recovery_phrase(), Some("abandon abandon"));
    assert!(!format!("{delegate:?}").contains("abandon abandon"));
}

#[tokio::test]
async fn end_is_idempotent_and_all_handles_observe_it() {
    let lifecycle = SessionLifecycle::new();
    let handle = lifecycle.clone();
    assert!(!lifecycle.is_ended());
    lifecycle.end();
    lifecycle.end();
    assert!(handle.is_ended());

    let session = AgentSession::with_lifecycle(
        params("did:example:agent", None, SessionRuntime::default(), &[]),
        lifecycle,
        1,
    );
    let error = session.ensure_active().await.unwrap_err();
    assert_eq!(error.code(), "AgentSessionEnded");
}

#[tokio::test]
async fn locked_vault_rejects_retained_session_handles() {
    let vault = unlocked_vault().await;
    let runtime = SessionRuntime {
        vault: Some(vault.clone()),
        ..Default::default()
    };
    let session = AgentSession::new(params("did:example:agent", None, runtime, &[]));
    session.ensure_active().await.unwrap();

    vault.lock().await.unwrap();
    let error = session.ensure_active().await.unwrap_err();
    assert_eq!(error.code(), "AgentSessionVaultLocked");
}

#[tokio::test]
async fn guarded_operations_reject_before_dispatch() {
    let backend = Arc::new(CountingBackend::default());
    let runtime = SessionRuntime {
        permissions: Some(Arc::new(PermissionsApi::new(backend.clone()))),
        ..Default::default()
    };
    let lifecycle = SessionLifecycle::new();
    let session = AgentSession::with_lifecycle(
        params("did:example:agent", None, runtime, &[]),
        lifecycle.clone(),
        1,
    );
    lifecycle.end();

    let error = session
        .permissions()
        .unwrap()
        .fetch_grants(crate::permissions::FetchGrantsParams {
            author: "did:example:agent".to_string(),
            target: "did:example:agent".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "AgentSessionEnded");
    assert_eq!(backend.queries.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn owner_lock_ends_the_session_and_preserves_credentials() {
    let vault = unlocked_vault().await;
    let credentials = Arc::new(FakeCredentials::with(&[("session-key", b"value")]));
    let owner = AgentSessionOwner::new(vault.clone());
    let start = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["session-key"],
        ))
        .await;
    let session = start.session;
    session.ensure_active().await.unwrap();

    owner.lock().await.unwrap();
    assert!(vault.is_locked().await);
    assert_eq!(
        session.ensure_active().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert!(credentials.contains("session-key"));
    assert_eq!(credentials.delete_count(), 0);
    assert!(owner.current().await.is_none());
}

#[tokio::test]
async fn failed_unlock_leaves_no_usable_session() {
    let vault = unlocked_vault().await;
    let owner = AgentSessionOwner::new(vault.clone());
    let start = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime::default(),
            &[],
        ))
        .await;
    let session = start.session;
    vault.lock().await.unwrap();

    assert!(owner.unlock("wrong-password").await.is_err());
    assert!(vault.is_locked().await);
    assert_eq!(
        session.ensure_active().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert!(owner.current().await.is_none());
}

#[tokio::test]
async fn successful_unlock_does_not_reactivate_an_old_handle() {
    let vault = unlocked_vault().await;
    let owner = AgentSessionOwner::new(vault.clone());
    vault.lock().await.unwrap();
    let old = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime::default(),
            &[],
        ))
        .await;

    owner.unlock("password").await.unwrap();
    assert!(!vault.is_locked().await);
    assert_eq!(
        old.session.ensure_active().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert!(owner.current().await.is_none());
    let new = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime::default(),
            &[],
        ))
        .await;
    new.session.ensure_active().await.unwrap();
}

#[tokio::test]
async fn replacement_fences_the_old_result_and_protects_new_credentials() {
    let vault = unlocked_vault().await;
    let credentials = Arc::new(FakeCredentials::with(&[
        ("old-key", b"old"),
        ("new-key", b"new"),
    ]));
    let backend = Arc::new(CountingBackend::default());
    let owner = AgentSessionOwner::new(vault);
    let old = owner
        .start(params(
            "did:example:old",
            Some("did:example:delegate-a"),
            SessionRuntime {
                credentials: Some(credentials.clone()),
                permissions: Some(Arc::new(PermissionsApi::new(backend.clone()))),
                ..Default::default()
            },
            &["old-key", "new-key"],
        ))
        .await;
    let replacement = owner
        .start(params(
            "did:example:new",
            Some("did:example:delegate-b"),
            SessionRuntime {
                credentials: Some(credentials.clone()),
                permissions: Some(Arc::new(PermissionsApi::new(backend.clone()))),
                ..Default::default()
            },
            &["new-key"],
        ))
        .await;
    assert!(replacement.cleanup_error.is_none());

    assert_eq!(
        old.session
            .permissions()
            .unwrap()
            .fetch_grants(crate::permissions::FetchGrantsParams {
                author: "did:example:old".to_string(),
                target: "did:example:old".to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        "AgentSessionEnded"
    );
    assert_eq!(backend.queries.load(Ordering::SeqCst), 0);
    assert!(!credentials.contains("old-key"));
    assert!(credentials.contains("new-key"));
    replacement.session.ensure_active().await.unwrap();
}

#[tokio::test]
async fn cleanup_failure_is_typed_and_leaves_unrelated_credentials() {
    let vault = unlocked_vault().await;
    let credentials = Arc::new(FakeCredentials {
        ..FakeCredentials::with_failure(&["bad-key"])
    });
    credentials
        .values
        .lock()
        .unwrap()
        .insert("bad-key".to_string(), b"bad".to_vec());
    credentials
        .values
        .lock()
        .unwrap()
        .insert("ok-key".to_string(), b"ok".to_vec());
    credentials
        .values
        .lock()
        .unwrap()
        .insert("unrelated".to_string(), b"keep".to_vec());

    let owner = AgentSessionOwner::new(vault);
    let start = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["bad-key", "ok-key"],
        ))
        .await;

    let error = owner.disconnect().await.unwrap_err();
    assert_eq!(error.code(), "AgentSessionCleanupFailed");
    assert!(error.to_string().contains("bad-key"));
    assert_eq!(
        start.session.ensure_active().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert!(!credentials.contains("ok-key"));
    assert!(credentials.contains("unrelated"));
}

#[tokio::test]
async fn shutdown_and_disconnect_are_repeatable_and_end_the_lifetime() {
    let vault = unlocked_vault().await;
    let owner = AgentSessionOwner::new(vault);
    let start = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime::default(),
            &[],
        ))
        .await;
    owner.shutdown().await.unwrap();
    owner.shutdown().await.unwrap();
    assert_eq!(
        start.session.ensure_active().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    owner.disconnect().await.unwrap();
    owner.disconnect().await.unwrap();
}

#[tokio::test]
async fn a_new_owner_restart_has_no_active_lifetime() {
    let vault = unlocked_vault().await;
    let owner = AgentSessionOwner::new(vault.clone());
    owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime::default(),
            &[],
        ))
        .await;
    owner.lock().await.unwrap();

    let reopened = AgentSessionOwner::new(
        offline_vault(
            Arc::new(MemorySecretStore::default()),
            Arc::new(DeterministicDidJwkProvider::default()),
            1,
        )
        .into(),
    );
    assert!(reopened.current().await.is_none());
    assert!(reopened.end(SessionEndReason::Shutdown).await.is_ok());
}

#[tokio::test]
async fn sync_parking_targets_the_current_binding_only() {
    let vault = unlocked_vault().await;
    let control = Arc::new(MemorySessionSyncControl::new());
    let owner = AgentSessionOwner::new(vault);
    let old = owner
        .start(params(
            "did:example:agent",
            Some("did:example:delegate-a"),
            SessionRuntime {
                sync: Some(control.clone()),
                ..Default::default()
            },
            &[],
        ))
        .await;
    let old_binding = old.session.sync_binding();
    control.register(old_binding.clone()).unwrap();
    old.session.sync().unwrap().park().await.unwrap();
    old.session.sync().unwrap().park().await.unwrap();
    assert!(control.is_parked(&old_binding).unwrap());

    let new = owner
        .start(params(
            "did:example:agent",
            Some("did:example:delegate-b"),
            SessionRuntime {
                sync: Some(control.clone()),
                ..Default::default()
            },
            &[],
        ))
        .await;
    let new_binding = new.session.sync_binding();
    control.register(new_binding.clone()).unwrap();
    control.park(old_binding.clone()).await.unwrap();

    assert!(!control.is_parked(&new_binding).unwrap());
    new.session.sync().unwrap().park().await.unwrap();
    assert!(control.is_parked(&new_binding).unwrap());
    new.session.sync().unwrap().resume().await.unwrap();
    assert!(!control.is_parked(&new_binding).unwrap());
    new.session
        .sync()
        .unwrap()
        .refresh_registration()
        .await
        .unwrap();
    assert_eq!(control.state(&new_binding).unwrap().unwrap().refreshes, 1);
    assert!(old.session.sync().unwrap().park().await.is_err());
}

#[tokio::test]
async fn session_end_clears_permission_and_module_caches() {
    let vault = unlocked_vault().await;
    let backend = Arc::new(CountingBackend::default());
    let permissions = Arc::new(PermissionsApi::new(backend));
    let cache = Arc::new(ModuleDefinitionCache::new(Arc::new(chrono::Utc::now)));
    let runtime = SessionRuntime {
        vault: Some(vault.clone()),
        permissions: Some(permissions.clone()),
        module_cache: Some(cache.clone()),
        ..Default::default()
    };
    let definition = dwn_rs_core::modules::Definition {
        module: "https://example.com/notes".to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::new(),
        structure: BTreeMap::new(),
    };
    cache
        .get_or_load(
            crate::dwn::ModuleCacheKey::new(
                crate::dwn::ModuleLookupSource::Local,
                crate::dwn::ModuleAuthorizationScope::Owner {
                    tenant_did: "did:example:agent".to_string(),
                },
                "did:example:agent",
                "https://example.com/notes",
            ),
            || {
                let definition = definition.clone();
                async move { Ok(Some(definition)) }
            },
        )
        .await
        .unwrap();
    assert_eq!(cache.len(), 1);

    let session = AgentSession::new(params("did:example:agent", None, runtime, &[]));
    session
        .retire(SessionEndReason::Shutdown, &BTreeSet::new())
        .await
        .unwrap();
    assert_eq!(cache.len(), 0);
    assert!(permissions
        .get_permission_for_request(crate::permissions::GetPermissionParams {
            connected_did: "did:example:owner".to_string(),
            delegate_did: "did:example:delegate".to_string(),
            message_type: dwn_rs_core::MessageKind::from_parts("Records", "Read").unwrap(),
            module: Some("https://example.com/notes".to_string()),
            module_path: None,
            context_id: None,
            force_refresh: false,
            delegate: false,
        })
        .await
        .is_err());
}

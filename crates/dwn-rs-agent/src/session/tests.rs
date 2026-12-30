use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use super::*;
use crate::agent::test_support::offline_vault;
use crate::agent::{
    AgentIdentityError, AgentIdentityFuture, DeterministicDidJwkProvider, MemorySecretStore,
    SecretStore, SecretWrite,
};
use crate::dwn::ModuleDefinitionCache;
use crate::permissions::{
    DataEncodedRecord, PermissionFuture, PermissionQuery, PermissionRecordBackend,
    PermissionRecordRead, PermissionWrite, PermissionWriteOutcome, PermissionsApi,
    PermissionsError,
};

#[derive(Clone)]
struct PutGate {
    blocked: Arc<AtomicBool>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl PutGate {
    fn new() -> Self {
        Self {
            blocked: Arc::new(AtomicBool::new(true)),
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }
}

#[derive(Clone, Default)]
struct FakeCredentials {
    values: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    failing: Arc<BTreeSet<String>>,
    deletes: Arc<AtomicUsize>,
    put_gate: Arc<Mutex<Option<PutGate>>>,
    /// Gate before the value lands, modelling a store that dispatches late.
    gate_before_apply: Arc<AtomicBool>,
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
            put_gate: Arc::new(Mutex::new(None)),
            gate_before_apply: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn wait_for_put_gate(&self) {
        let gate = self.put_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            if gate.blocked.swap(false, Ordering::SeqCst) {
                gate.started.notify_one();
                gate.release.notified().await;
            }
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

    fn value(&self, key: &str) -> Option<Vec<u8>> {
        self.values.lock().unwrap().get(key).cloned()
    }

    fn delete_count(&self) -> usize {
        self.deletes.load(Ordering::SeqCst)
    }

    fn set_put_gate(&self, gate: Option<PutGate>) {
        *self.put_gate.lock().unwrap() = gate;
    }

    fn gate_puts_before_apply(&self) {
        self.gate_before_apply.store(true, Ordering::SeqCst);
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
            if self.gate_before_apply.load(Ordering::SeqCst) {
                self.wait_for_put_gate().await;
            }
            self.values.lock().unwrap().insert(key.to_string(), value);
            if !self.gate_before_apply.load(Ordering::SeqCst) {
                self.wait_for_put_gate().await;
            }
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

#[derive(Clone)]
struct GatedSecretStore {
    inner: Arc<MemorySecretStore>,
    gate: Arc<Mutex<Option<PutGate>>>,
}

impl GatedSecretStore {
    fn new() -> Self {
        Self {
            inner: Arc::new(MemorySecretStore::default()),
            gate: Arc::new(Mutex::new(None)),
        }
    }

    fn arm(&self) -> PutGate {
        let gate = PutGate::new();
        *self.gate.lock().unwrap() = Some(gate.clone());
        gate
    }
}

impl SecretStore for GatedSecretStore {
    fn get<'a>(&'a self, key: &'a str) -> AgentIdentityFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                if gate.blocked.swap(false, Ordering::SeqCst) {
                    gate.started.notify_one();
                    gate.release.notified().await;
                }
            }
            self.inner.get(key).await
        })
    }

    fn put<'a>(&'a self, key: &'a str, value: Vec<u8>) -> AgentIdentityFuture<'a, ()> {
        self.inner.put(key, value)
    }

    fn delete<'a>(&'a self, key: &'a str) -> AgentIdentityFuture<'a, bool> {
        self.inner.delete(key)
    }

    fn apply<'a>(&'a self, writes: Vec<SecretWrite>) -> AgentIdentityFuture<'a, ()> {
        self.inner.apply(writes)
    }
}

#[derive(Default)]
struct CountingBackend {
    queries: AtomicUsize,
    writes: AtomicUsize,
    gate: Mutex<Option<PutGate>>,
}

impl CountingBackend {
    fn set_gate(&self, gate: Option<PutGate>) {
        *self.gate.lock().unwrap() = gate;
    }
}

impl PermissionRecordBackend for CountingBackend {
    fn query<'a>(
        &'a self,
        _request: PermissionQuery,
    ) -> PermissionFuture<'a, Vec<DataEncodedRecord>> {
        Box::pin(async move {
            self.queries.fetch_add(1, Ordering::SeqCst);
            let gate = self.gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                if gate.blocked.swap(false, Ordering::SeqCst) {
                    gate.started.notify_one();
                    gate.release.notified().await;
                }
            }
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

#[tokio::test]
async fn retained_credentials_are_out_of_scope_and_survive_replacement() {
    let vault = unlocked_vault().await;
    let credentials = Arc::new(FakeCredentials::with(&[
        ("owned-key", b"owned"),
        ("retained-key", b"retained"),
        ("replacement-key", b"replacement"),
    ]));
    let owner = AgentSessionOwner::new(vault);
    let mut old_params = params(
        "did:example:old",
        None,
        SessionRuntime {
            credentials: Some(credentials.clone()),
            ..Default::default()
        },
        &["owned-key", "retained-key"],
    );
    old_params.retained_credential_keys = vec!["retained-key".to_string()];
    let old = owner.start(old_params).await;
    let old_credentials = old.session.credentials().unwrap();
    assert_eq!(
        old_credentials.get("owned-key").await.unwrap(),
        Some(b"owned".to_vec())
    );
    assert_eq!(
        old_credentials
            .get("retained-key")
            .await
            .unwrap_err()
            .code(),
        "AgentSessionCredentialOutOfScope"
    );
    assert_eq!(
        old_credentials
            .put("retained-key", b"overwrite".to_vec(), None)
            .await
            .unwrap_err()
            .code(),
        "AgentSessionCredentialOutOfScope"
    );
    assert!(old_credentials.delete("retained-key").await.is_err());

    let replacement = owner
        .start(params(
            "did:example:new",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["replacement-key"],
        ))
        .await;
    assert_eq!(
        replacement
            .session
            .credentials()
            .unwrap()
            .get("retained-key")
            .await
            .unwrap_err()
            .code(),
        "AgentSessionCredentialOutOfScope"
    );
    assert!(!credentials.contains("owned-key"));
    assert!(credentials.contains("retained-key"));
    assert!(credentials.contains("replacement-key"));
}

#[tokio::test]
async fn stale_put_cannot_overwrite_a_replacement_credential() {
    let vault = unlocked_vault().await;
    let credentials = Arc::new(FakeCredentials::with(&[("shared-key", b"original")]));
    let owner = AgentSessionOwner::new(vault);
    let old = owner
        .start(params(
            "did:example:old",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["shared-key"],
        ))
        .await;
    let gate = PutGate::new();
    credentials.set_put_gate(Some(gate.clone()));
    let stale_session = old.session.clone();
    let mut stale = tokio::spawn(async move {
        stale_session
            .credentials()
            .unwrap()
            .put("shared-key", b"stale".to_vec(), None)
            .await
    });
    tokio::select! {
        _ = gate.started.notified() => {}
        result = &mut stale => panic!("put completed before the gate opened: {result:?}"),
    }

    let replacement = owner
        .start(params(
            "did:example:new",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["shared-key"],
        ))
        .await;
    assert!(replacement.cleanup_error.is_none());
    replacement
        .session
        .credentials()
        .unwrap()
        .put("shared-key", b"replacement".to_vec(), None)
        .await
        .unwrap();

    assert_eq!(
        stale.await.unwrap().unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert_eq!(
        credentials.value("shared-key"),
        Some(b"replacement".to_vec())
    );
    assert_eq!(credentials.delete_count(), 0);
}

async fn assert_equal_valued_replacement_survives(existing: Option<&'static [u8]>) {
    let credentials = Arc::new(match existing {
        Some(value) => FakeCredentials::with(&[("shared-key", value)]),
        None => FakeCredentials::default(),
    });
    let owner = AgentSessionOwner::new(unlocked_vault().await);
    let old = owner
        .start(params(
            "did:example:old",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["shared-key"],
        ))
        .await;
    let gate = PutGate::new();
    credentials.set_put_gate(Some(gate.clone()));
    let stale_session = old.session.clone();
    let mut stale = tokio::spawn(async move {
        stale_session
            .credentials()
            .unwrap()
            .put("shared-key", b"replacement".to_vec(), None)
            .await
    });
    tokio::select! {
        _ = gate.started.notified() => {}
        result = &mut stale => panic!("put completed before the gate opened: {result:?}"),
    }

    let replacement = owner
        .start(params(
            "did:example:new",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["shared-key"],
        ))
        .await;
    assert!(replacement.cleanup_error.is_none());
    replacement
        .session
        .credentials()
        .unwrap()
        .put("shared-key", b"replacement".to_vec(), None)
        .await
        .unwrap();

    assert_eq!(
        stale.await.unwrap().unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert_eq!(
        credentials.value("shared-key"),
        Some(b"replacement".to_vec()),
        "a retired write must not restore or delete an equal-valued replacement"
    );
    assert_eq!(credentials.delete_count(), 0);
}

#[tokio::test]
async fn stale_put_cannot_delete_an_equal_valued_replacement_credential() {
    assert_equal_valued_replacement_survives(None).await;
}

#[tokio::test]
async fn stale_put_cannot_restore_over_an_equal_valued_replacement_credential() {
    assert_equal_valued_replacement_survives(Some(b"original")).await;
}

#[tokio::test]
async fn stale_put_is_removed_by_teardown_instead_of_restored() {
    let credentials = Arc::new(FakeCredentials::with(&[("owned-key", b"previous")]));
    let owner = AgentSessionOwner::new(unlocked_vault().await);
    let start = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["owned-key"],
        ))
        .await;
    let gate = PutGate::new();
    credentials.set_put_gate(Some(gate.clone()));
    let stale_session = start.session.clone();
    let mut stale = tokio::spawn(async move {
        stale_session
            .credentials()
            .unwrap()
            .put("owned-key", b"stale".to_vec(), None)
            .await
    });
    tokio::select! {
        _ = gate.started.notified() => {}
        result = &mut stale => panic!("put completed before the gate opened: {result:?}"),
    }

    owner.disconnect().await.unwrap();

    assert_eq!(
        stale.await.unwrap().unwrap_err().code(),
        "AgentSessionEnded"
    );
    assert_eq!(credentials.value("owned-key"), None);
    assert_eq!(credentials.delete_count(), 1);
}

#[tokio::test]
async fn teardown_removes_an_in_flight_credential_write_after_it_settles() {
    let credentials = Arc::new(FakeCredentials::default());
    credentials.gate_puts_before_apply();
    let owner = AgentSessionOwner::new(unlocked_vault().await);
    let start = owner
        .start(params(
            "did:example:agent",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["owned-key"],
        ))
        .await;
    let facade = start.session.credentials().unwrap();
    let gate = PutGate::new();
    credentials.set_put_gate(Some(gate.clone()));
    let mut write = Box::pin(facade.put("owned-key", b"stale".to_vec(), None));
    tokio::select! {
        _ = gate.started.notified() => {}
        result = &mut write => panic!("write completed before the gate opened: {result:?}"),
    }

    gate.release.notify_one();
    let mut teardown = Box::pin(owner.disconnect());
    tokio::select! {
        biased;
        _ = &mut teardown => panic!("teardown passed the in-flight write's key"),
        _ = tokio::task::yield_now() => {}
    }

    assert_eq!(
        write.as_mut().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    teardown.await.unwrap();
    assert_eq!(credentials.value("owned-key"), None);
    assert_eq!(credentials.delete_count(), 1);
}

#[tokio::test]
async fn replacement_is_published_only_after_the_retired_write_settles() {
    let credentials = Arc::new(FakeCredentials::default());
    credentials.gate_puts_before_apply();
    let owner = AgentSessionOwner::new(unlocked_vault().await);
    let old = owner
        .start(params(
            "did:example:old",
            None,
            SessionRuntime {
                credentials: Some(credentials.clone()),
                ..Default::default()
            },
            &["old-key"],
        ))
        .await;
    let facade = old.session.credentials().unwrap();
    let gate = PutGate::new();
    credentials.set_put_gate(Some(gate.clone()));
    let mut write = Box::pin(facade.put("old-key", b"stale".to_vec(), None));
    tokio::select! {
        _ = gate.started.notified() => {}
        result = &mut write => panic!("write completed before the gate opened: {result:?}"),
    }

    gate.release.notify_one();
    let mut start = Box::pin(owner.start(params(
        "did:example:new",
        None,
        SessionRuntime {
            credentials: Some(credentials.clone()),
            ..Default::default()
        },
        &["new-key"],
    )));
    tokio::select! {
        biased;
        _ = &mut start => panic!("replacement was published before the retired write settled"),
        _ = tokio::task::yield_now() => {}
    }
    assert!(owner.current().await.is_none());

    assert_eq!(
        write.as_mut().await.unwrap_err().code(),
        "AgentSessionEnded"
    );
    let replacement = start.await;
    assert!(replacement.cleanup_error.is_none());
    assert!(owner.current().await.is_some());
    replacement.session.ensure_active().await.unwrap();
    assert_eq!(credentials.value("old-key"), None);
    assert_eq!(credentials.delete_count(), 1);
}

#[tokio::test]
async fn in_flight_permission_read_is_discarded_after_replacement() {
    let vault = unlocked_vault().await;
    let backend = Arc::new(CountingBackend::default());
    let gate = PutGate::new();
    backend.set_gate(Some(gate.clone()));
    let owner = AgentSessionOwner::new(vault);
    let old = owner
        .start(params(
            "did:example:old",
            None,
            SessionRuntime {
                permissions: Some(Arc::new(PermissionsApi::new(backend.clone()))),
                ..Default::default()
            },
            &[],
        ))
        .await;
    let old_permissions = old.session.permissions().unwrap();
    let mut in_flight = Box::pin(old_permissions.fetch_grants(
        crate::permissions::FetchGrantsParams {
            author: "did:example:old".to_string(),
            target: "did:example:old".to_string(),
            ..Default::default()
        },
    ));
    tokio::select! {
        _ = &mut in_flight => panic!("read completed before the gate opened"),
        _ = gate.started.notified() => {}
    }

    let replacement = owner
        .start(params(
            "did:example:new",
            None,
            SessionRuntime {
                permissions: Some(Arc::new(PermissionsApi::new(backend.clone()))),
                ..Default::default()
            },
            &[],
        ))
        .await;
    replacement.session.ensure_active().await.unwrap();
    gate.release.notify_one();

    assert_eq!(in_flight.await.unwrap_err().code(), "AgentSessionEnded");
    assert_eq!(backend.queries.load(Ordering::SeqCst), 1);
    replacement.session.ensure_active().await.unwrap();
}

#[tokio::test]
async fn late_sync_registration_for_an_ended_lifetime_starts_stopped() {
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

    let replacement = owner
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
    let new_binding = replacement.session.sync_binding();
    control.register(new_binding.clone()).unwrap();
    control.register(old_binding.clone()).unwrap();

    assert!(control.state(&old_binding).unwrap().unwrap().stopped);
    assert!(!control.state(&new_binding).unwrap().unwrap().stopped);
    assert!(!control.is_parked(&new_binding).unwrap());
}

#[tokio::test]
async fn unlock_serializes_with_start() {
    let store = GatedSecretStore::new();
    let vault = offline_vault(
        Arc::new(store.clone()) as Arc<dyn SecretStore>,
        Arc::new(DeterministicDidJwkProvider::default()),
        1,
    );
    vault
        .initialize("password", None, Vec::new())
        .await
        .unwrap();
    vault.lock().await.unwrap();
    let gate = store.arm();

    let owner = Arc::new(AgentSessionOwner::new(Arc::new(vault)));
    let unlock_owner = owner.clone();
    let mut unlock = tokio::spawn(async move { unlock_owner.unlock("password").await });
    tokio::select! {
        _ = gate.started.notified() => {}
        result = &mut unlock => panic!("unlock settled before the gate: {result:?}"),
    }

    let start_owner = owner.clone();
    let mut start = tokio::spawn(async move {
        start_owner
            .start(params(
                "did:example:agent",
                None,
                SessionRuntime::default(),
                &[],
            ))
            .await
    });
    tokio::select! {
        _ = &mut start => panic!("start completed while unlock was still serialized"),
        _ = tokio::task::yield_now() => {}
    }

    gate.release.notify_one();
    unlock.await.unwrap().unwrap();
    let started = start.await.unwrap();
    started.session.ensure_active().await.unwrap();
    assert!(owner.current().await.is_some());
}

struct HangingSyncStop;

impl SessionSyncControl for HangingSyncStop {
    fn stop<'a>(&'a self, _binding: SessionSyncBinding) -> super::sync::SessionSyncFuture<'a, ()> {
        Box::pin(async { std::future::pending().await })
    }

    fn park<'a>(&'a self, _binding: SessionSyncBinding) -> super::sync::SessionSyncFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn resume<'a>(
        &'a self,
        _binding: SessionSyncBinding,
    ) -> super::sync::SessionSyncFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn refresh_registration<'a>(
        &'a self,
        _binding: SessionSyncBinding,
    ) -> super::sync::SessionSyncFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test(start_paused = true)]
async fn session_end_bounds_a_hanging_sync_stop_at_two_seconds() {
    let vault = unlocked_vault().await;
    let sync: Arc<dyn SessionSyncControl> = Arc::new(HangingSyncStop);
    let runtime = SessionRuntime {
        vault: Some(vault),
        sync: Some(sync),
        ..Default::default()
    };
    let session = AgentSession::new(params("did:example:agent", None, runtime, &[]));
    let started = tokio::time::Instant::now();

    let error = session
        .retire(SessionEndReason::Shutdown, &BTreeSet::new())
        .await
        .unwrap_err();

    assert_eq!(error.code(), "AgentSessionSyncFailed");
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(2));
}

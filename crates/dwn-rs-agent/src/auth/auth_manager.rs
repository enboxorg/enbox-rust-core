//! Headless auth manager over the vault, stores, and generic agent sessions.
//!
//! The manager owns auth state transitions, password resolution, session
//! lifetime, identity selection, and persisted session bindings. Private keys
//! and portable identities returned here are always key-free.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::agent::{normalize_dwn_endpoints, AgentIdentityError, IdentityMetadata, IdentityVault};
use crate::session::{
    AgentSession, AgentSessionIdentity, AgentSessionOwner, AgentSessionParams, SessionEndReason,
    SessionError, SessionRuntime,
};

use super::delegate_keys::{DelegateKeyCleaner, NoopDelegateKeyCleaner};
use super::discovery::{
    clear_local_dwn_endpoint, discover_local_dwn_pairing, LocalDwnEndpointSink, LocalDwnError,
    LocalDwnTransport,
};
use super::identity::{
    resolve_identity_dids, select_identity, IdentityDiscovery, IdentityDiscoveryError,
    ResolvedIdentityDids,
};
use super::password_provider::{
    PasswordContext, PasswordProvider, PasswordProviderError, PasswordReason,
};
use super::recovery::{
    AuthSyncStatus, RecoveryPullRequest, RecoveryPullStatus, RemoteIdentityPull,
    RestoreFromPhraseOptions, RestoreFromPhraseOutcome, RestoreSessionOptions,
    RestoreSessionOutcome, RestoreStatus,
};
use super::session_state::{
    has_session_binding, parse_revocation_retry_entries, persist_session_binding,
    read_persisted_session, read_revocation_retry_entries, stage_revocation_retry_entry,
    PendingSyncAction, PersistedSession, RetryEntry, SessionStateError,
};
use super::storage::{
    StorageAdapter, StorageError, STORAGE_KEY_REVOCATION_RETRY_CONTEXT, STORAGE_KEY_SESSION,
};

/// Auth lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthState {
    Uninitialized,
    Locked,
    Unlocked,
    Connected,
}

/// Lifecycle events emitted by [`AuthManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthEvent {
    StateChange {
        previous: AuthState,
        current: AuthState,
    },
    SessionStart,
    SessionEnd {
        did: String,
    },
    IdentityAdded {
        identity: AgentSessionIdentity,
    },
    IdentityRemoved {
        did_uri: String,
    },
    VaultLocked,
    VaultUnlocked,
    LocalDwnAvailable {
        endpoint: String,
        paired: bool,
    },
    LocalDwnUnavailable,
}

/// Auth manager failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthManagerError {
    #[error("AuthManagerShutDown: {detail}")]
    ShutDown { detail: String },
    #[error("AuthManagerConnectionInProgress: {detail}")]
    ConnectionInProgress { detail: String },
    #[error("AuthManagerConnectionInvalidated: {detail}")]
    ConnectionInvalidated { detail: String },
    #[error("AuthManagerPasswordRequired: {detail}")]
    PasswordRequired { detail: String },
    #[error("AuthManagerNoIdentities: {detail}")]
    NoIdentities { detail: String },
    #[error("AuthManagerIdentityNotFound: {did}")]
    IdentityNotFound { did: String },
    #[error("AuthManagerVaultLocked: {detail}")]
    VaultLocked { detail: String },
    #[error("AuthManagerPendingRevocations: {detail}")]
    PendingRevocations { detail: String },
    #[error("AuthManagerLifecycleChanged: {detail}")]
    LifecycleChanged { detail: String },
    #[error("AuthManagerInvalidOptions: {detail}")]
    InvalidOptions { detail: String },
    #[error("AuthManagerSessionIdentityMismatch: {detail}")]
    SessionIdentityMismatch { detail: String },
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error(transparent)]
    Vault(#[from] AgentIdentityError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    SessionState(#[from] SessionStateError),
    #[error(transparent)]
    Identity(#[from] IdentityDiscoveryError),
    #[error(transparent)]
    PasswordProvider(#[from] PasswordProviderError),
    #[error(transparent)]
    LocalDwn(#[from] LocalDwnError),
}

impl AuthManagerError {
    pub fn code(&self) -> &str {
        match self {
            Self::ShutDown { .. } => "AuthManagerShutDown",
            Self::ConnectionInProgress { .. } => "AuthManagerConnectionInProgress",
            Self::ConnectionInvalidated { .. } => "AuthManagerConnectionInvalidated",
            Self::PasswordRequired { .. } => "AuthManagerPasswordRequired",
            Self::NoIdentities { .. } => "AuthManagerNoIdentities",
            Self::IdentityNotFound { .. } => "AuthManagerIdentityNotFound",
            Self::VaultLocked { .. } => "AuthManagerVaultLocked",
            Self::PendingRevocations { .. } => "AuthManagerPendingRevocations",
            Self::LifecycleChanged { .. } => "AuthManagerLifecycleChanged",
            Self::InvalidOptions { .. } => "AuthManagerInvalidOptions",
            Self::SessionIdentityMismatch { .. } => "AuthManagerSessionIdentityMismatch",
            Self::Session(error) => error.code(),
            Self::Vault(error) => error.code(),
            Self::Storage(error) => error.code(),
            Self::SessionState(error) => error.code(),
            Self::Identity(error) => error.code(),
            Self::PasswordProvider(error) => error.code(),
            Self::LocalDwn(error) => error.code(),
        }
    }
}

type AuthEventHandler = Arc<dyn Fn(&AuthEvent) + Send + Sync + 'static>;

struct EventBus {
    next_id: AtomicU64,
    handlers: Mutex<BTreeMap<u64, AuthEventHandler>>,
}

impl EventBus {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            handlers: Mutex::new(BTreeMap::new()),
        }
    }

    fn emit(&self, event: &AuthEvent) {
        let handlers: Vec<AuthEventHandler> =
            lock_unpoisoned(&self.handlers).values().cloned().collect();
        for handler in handlers {
            handler(event);
        }
    }
}

/// Handle keeping an event subscription active; dropping it unsubscribes.
pub struct AuthSubscription {
    bus: Arc<EventBus>,
    id: u64,
}

impl Drop for AuthSubscription {
    fn drop(&mut self) {
        lock_unpoisoned(&self.bus.handlers).remove(&self.id);
    }
}

impl fmt::Debug for AuthSubscription {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthSubscription")
            .field("id", &self.id)
            .finish()
    }
}

/// Options for [`AuthManager::connect_headless`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HeadlessConnectOptions {
    pub password: Option<String>,
}

impl HeadlessConnectOptions {
    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            password: Some(password.into()),
        }
    }
}

impl fmt::Debug for HeadlessConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeadlessConnectOptions")
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

/// Options for [`AuthManager::disconnect`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisconnectOptions {
    pub clear_storage: bool,
}

/// Construction options for [`AuthManager`].
pub struct AuthManagerOptions {
    pub vault: Arc<IdentityVault>,
    pub storage: Arc<dyn StorageAdapter>,
    pub identity_discovery: IdentityDiscovery,
    pub session_runtime: SessionRuntime,
    pub password_provider: Option<Arc<dyn PasswordProvider>>,
    pub default_password: Option<String>,
    pub delegate_key_cleaner: Option<Arc<dyn DelegateKeyCleaner>>,
    pub remote_identity_pull: Option<Arc<dyn RemoteIdentityPull>>,
    pub local_dwn_transport: Option<Arc<dyn LocalDwnTransport>>,
    pub local_dwn_endpoint_sink: Option<Arc<dyn LocalDwnEndpointSink>>,
    pub local_dwn_probe_timeout_ms: Option<u64>,
}

impl AuthManagerOptions {
    pub fn new(
        vault: Arc<IdentityVault>,
        storage: Arc<dyn StorageAdapter>,
        identity_discovery: IdentityDiscovery,
    ) -> Self {
        Self {
            vault,
            storage,
            identity_discovery,
            session_runtime: SessionRuntime::default(),
            password_provider: None,
            default_password: None,
            delegate_key_cleaner: None,
            remote_identity_pull: None,
            local_dwn_transport: None,
            local_dwn_endpoint_sink: None,
            local_dwn_probe_timeout_ms: None,
        }
    }
}

impl fmt::Debug for AuthManagerOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthManagerOptions")
            .field("vault", &self.vault)
            .field("storage", &"StorageAdapter")
            .field("identity_discovery", &"IdentityDiscovery")
            .field("session_runtime", &self.session_runtime)
            .field("has_password_provider", &self.password_provider.is_some())
            .field("has_default_password", &self.default_password.is_some())
            .field(
                "has_delegate_key_cleaner",
                &self.delegate_key_cleaner.is_some(),
            )
            .field(
                "has_remote_identity_pull",
                &self.remote_identity_pull.is_some(),
            )
            .field(
                "has_local_dwn_transport",
                &self.local_dwn_transport.is_some(),
            )
            .field(
                "has_local_dwn_endpoint_sink",
                &self.local_dwn_endpoint_sink.is_some(),
            )
            .field(
                "local_dwn_probe_timeout_ms",
                &self.local_dwn_probe_timeout_ms,
            )
            .finish()
    }
}

struct ManagerState {
    auth_state: AuthState,
    session: Option<AgentSession>,
    pending_sync_actions: Vec<PendingSyncAction>,
    is_connecting: bool,
    shutting_down: bool,
    shut_down: bool,
}

/// Headless auth manager.
pub struct AuthManager {
    vault: Arc<IdentityVault>,
    sessions: AgentSessionOwner,
    identity_discovery: IdentityDiscovery,
    storage: Arc<dyn StorageAdapter>,
    password_provider: Option<Arc<dyn PasswordProvider>>,
    default_password: Option<Zeroizing<String>>,
    session_runtime: SessionRuntime,
    delegate_key_cleaner: Arc<dyn DelegateKeyCleaner>,
    remote_identity_pull: Option<Arc<dyn RemoteIdentityPull>>,
    local_dwn_transport: Option<Arc<dyn LocalDwnTransport>>,
    local_dwn_endpoint_sink: Option<Arc<dyn LocalDwnEndpointSink>>,
    local_dwn_probe_timeout_ms: Option<u64>,
    inner: Mutex<ManagerState>,
    generation: AtomicU64,
    operations: tokio::sync::Mutex<()>,
    shutdown_lock: tokio::sync::Mutex<()>,
    events: Arc<EventBus>,
}

impl fmt::Debug for AuthManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock_unpoisoned(&self.inner);
        formatter
            .debug_struct("AuthManager")
            .field("state", &state.auth_state)
            .field("has_session", &state.session.is_some())
            .field("is_connecting", &state.is_connecting)
            .field("shutting_down", &state.shutting_down)
            .field("shut_down", &state.shut_down)
            .field("pending_sync_actions", &state.pending_sync_actions.len())
            .finish_non_exhaustive()
    }
}

struct ConnectionAttempt<'a> {
    manager: &'a AuthManager,
    generation: u64,
}

impl Drop for ConnectionAttempt<'_> {
    fn drop(&mut self) {
        lock_unpoisoned(&self.manager.inner).is_connecting = false;
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn find_interrupted_disconnect(
    session: Option<&PersistedSession>,
    entries: &[RetryEntry],
) -> Result<Option<RetryEntry>, SessionStateError> {
    let Some(session) = session else {
        return Ok(None);
    };
    let Some(delegate_did) = &session.delegate_did else {
        return Ok(None);
    };
    let Some(entry) = entries
        .iter()
        .find(|entry| &entry.delegate_did == delegate_did)
    else {
        return Ok(None);
    };
    if entry.connected_did != session.connected_did {
        return Err(SessionStateError::InconsistentRevocationBinding {
            detail: "Revocation retry binding is inconsistent.".to_string(),
        });
    }
    if session.revocations.is_empty() {
        return Ok(None);
    }
    let staged: BTreeMap<&str, &str> = entry
        .revocations
        .iter()
        .map(|entry| (entry.grant_id.as_str(), entry.revocation_grant_id.as_str()))
        .collect();
    let matches = session.revocations.iter().all(|revocation| {
        staged.get(revocation.grant_id.as_str()).copied()
            == Some(revocation.revocation_grant_id.as_str())
    });
    Ok(matches.then(|| entry.clone()))
}

impl AuthManager {
    /// Builds a manager and derives its initial state from the vault.
    pub async fn create(options: AuthManagerOptions) -> Result<Self, AuthManagerError> {
        let status = options.vault.status().await?;
        let auth_state = if !status.initialized {
            AuthState::Uninitialized
        } else if options.vault.is_locked().await {
            AuthState::Locked
        } else {
            AuthState::Unlocked
        };
        let sessions = AgentSessionOwner::new(options.vault.clone());
        let delegate_key_cleaner = options
            .delegate_key_cleaner
            .unwrap_or_else(|| Arc::new(NoopDelegateKeyCleaner));
        let default_password = options
            .default_password
            .filter(|password| !password.is_empty())
            .map(Zeroizing::new);
        Ok(Self {
            vault: options.vault,
            sessions,
            identity_discovery: options.identity_discovery,
            storage: options.storage,
            password_provider: options.password_provider,
            default_password,
            session_runtime: options.session_runtime,
            delegate_key_cleaner,
            remote_identity_pull: options.remote_identity_pull,
            local_dwn_transport: options.local_dwn_transport,
            local_dwn_endpoint_sink: options.local_dwn_endpoint_sink,
            local_dwn_probe_timeout_ms: options.local_dwn_probe_timeout_ms,
            inner: Mutex::new(ManagerState {
                auth_state,
                session: None,
                pending_sync_actions: Vec::new(),
                is_connecting: false,
                shutting_down: false,
                shut_down: false,
            }),
            generation: AtomicU64::new(0),
            operations: tokio::sync::Mutex::new(()),
            shutdown_lock: tokio::sync::Mutex::new(()),
            events: Arc::new(EventBus::new()),
        })
    }

    /// Current auth state.
    pub fn state(&self) -> AuthState {
        lock_unpoisoned(&self.inner).auth_state
    }

    /// Current active session, if any.
    pub fn session(&self) -> Option<AgentSession> {
        lock_unpoisoned(&self.inner).session.clone()
    }

    pub fn is_connected(&self) -> bool {
        self.state() == AuthState::Connected
    }

    pub fn is_connecting(&self) -> bool {
        lock_unpoisoned(&self.inner).is_connecting
    }

    /// Whether the vault is currently locked or uninitialized.
    pub async fn is_locked(&self) -> bool {
        self.vault.is_locked().await
    }

    /// The underlying identity vault.
    pub fn vault(&self) -> &Arc<IdentityVault> {
        &self.vault
    }

    /// Subscribe to auth lifecycle events; dropping the handle unsubscribes.
    pub fn on<F>(&self, handler: F) -> AuthSubscription
    where
        F: Fn(&AuthEvent) + Send + Sync + 'static,
    {
        let id = self.events.next_id.fetch_add(1, Ordering::Relaxed);
        lock_unpoisoned(&self.events.handlers).insert(id, Arc::new(handler));
        AuthSubscription {
            bus: self.events.clone(),
            id,
        }
    }

    /// Sync actions deferred because the sync engine is not present.
    pub fn pending_sync_actions(&self) -> Vec<PendingSyncAction> {
        lock_unpoisoned(&self.inner).pending_sync_actions.clone()
    }

    /// Takes and clears the surfaced pending sync actions.
    pub fn take_pending_sync_actions(&self) -> Vec<PendingSyncAction> {
        std::mem::take(&mut lock_unpoisoned(&self.inner).pending_sync_actions)
    }

    /// Creates or reconnects the local vault and starts a headless session.
    ///
    /// This does not write a persisted session, register tenants, emit
    /// session-start, or start sync.
    pub async fn connect_headless(
        &self,
        options: HeadlessConnectOptions,
    ) -> Result<AgentSession, AuthManagerError> {
        let attempt = self.begin_attempt()?;
        let status = self.vault.status().await?;
        self.assert_attempt_active(&attempt)?;
        let is_first_launch = !status.initialized;
        let password = self
            .resolve_password(options.password.as_deref(), is_first_launch)
            .await?;
        self.assert_attempt_active(&attempt)?;

        let _operations = self.operations.lock().await;
        self.assert_attempt_active(&attempt)?;
        let is_first_launch = !self.vault.status().await?.initialized;
        if is_first_launch {
            if let Err(error) = self
                .vault
                .initialize(password.as_str(), None, Vec::new())
                .await
            {
                self.on_auth_failure().await;
                return Err(error.into());
            }
        } else if let Err(error) = self.vault.unlock(password.as_str()).await {
            self.on_auth_failure().await;
            return Err(error.into());
        }
        self.assert_attempt_active(&attempt)?;
        self.emit(AuthEvent::VaultUnlocked);

        let tenant = self.vault.get_did().await?.uri;
        let identities = match self.identity_discovery.list(&tenant).await {
            Ok(identities) => identities,
            Err(error) => {
                self.update_state_after_unlock_failure().await;
                return Err(error.into());
            }
        };
        if identities.is_empty() {
            self.update_state_after_unlock_failure().await;
            return Err(AuthManagerError::NoIdentities {
                detail: "No identities found in vault.".to_string(),
            });
        }
        let persisted = match read_persisted_session(self.storage.as_ref()).await {
            Ok(persisted) => persisted,
            Err(error) => {
                self.update_state_after_unlock_failure().await;
                return Err(error.into());
            }
        };
        let Some(identity) = select_identity(&identities, persisted.as_ref()) else {
            self.update_state_after_unlock_failure().await;
            return Err(AuthManagerError::NoIdentities {
                detail: "No identities found in vault.".to_string(),
            });
        };
        let dids = resolve_identity_dids(identity);
        self.assert_attempt_active(&attempt)?;
        let session = match self.commit_session(identity, dids).await {
            Ok(session) => session,
            Err(error) => {
                self.update_state_after_unlock_failure().await;
                return Err(error);
            }
        };
        Ok(session)
    }

    /// Restores a previously persisted session.
    ///
    /// Sync repair and orphaned revocation retries are reported as skipped or
    /// pending because the sync engine is not present.
    pub async fn restore_session(
        &self,
        options: RestoreSessionOptions,
    ) -> Result<RestoreSessionOutcome, AuthManagerError> {
        let attempt = self.begin_attempt()?;
        let persisted = read_persisted_session(self.storage.as_ref()).await?;
        let retry_context_json = self
            .storage
            .get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT)
            .await?;
        let has_retry_context = retry_context_json.is_some();
        let initial_entries = match &retry_context_json {
            Some(json) => parse_revocation_retry_entries(json)?,
            None => Vec::new(),
        };
        self.assert_attempt_active(&attempt)?;
        if persisted.is_none() && !has_retry_context {
            return Ok(RestoreSessionOutcome::without_session(
                RestoreStatus::NoPersistedSession,
                false,
            ));
        }
        let status = self.vault.status().await?;
        self.assert_attempt_active(&attempt)?;
        if !status.initialized {
            let had_session = persisted.is_some();
            if let Some(expected) = persisted.as_ref() {
                if !self.restore_snapshot_current(expected).await? {
                    return Ok(RestoreSessionOutcome::without_session(
                        RestoreStatus::SnapshotChanged,
                        !initial_entries.is_empty(),
                    ));
                }
                self.storage.remove(STORAGE_KEY_SESSION).await?;
            }
            return Ok(RestoreSessionOutcome::without_session(
                if had_session {
                    RestoreStatus::StaleSessionCleared
                } else {
                    RestoreStatus::NoPersistedSession
                },
                !initial_entries.is_empty(),
            ));
        }
        let password = self
            .resolve_password(options.password.as_deref(), false)
            .await?;
        self.assert_attempt_active(&attempt)?;
        let _operations = self.operations.lock().await;
        self.assert_attempt_active(&attempt)?;
        if let Err(error) = self.vault.unlock(password.as_str()).await {
            self.on_auth_failure().await;
            return Err(error.into());
        }
        self.assert_attempt_active(&attempt)?;
        self.emit(AuthEvent::VaultUnlocked);
        self.apply_local_dwn_discovery().await?;
        self.assert_attempt_active(&attempt)?;
        let tenant = self.vault.get_did().await?.uri;

        let mut revocation_retry_pending = false;
        let mut interrupted = false;
        if has_retry_context {
            let entries = read_revocation_retry_entries(self.storage.as_ref()).await?;
            revocation_retry_pending = !entries.is_empty();
            let current = read_persisted_session(self.storage.as_ref()).await?;
            if let Some(entry) = find_interrupted_disconnect(current.as_ref(), &entries)? {
                self.storage.remove(STORAGE_KEY_SESSION).await?;
                self.delegate_key_cleaner
                    .clear_delegate_decryption_keys(&entry.delegate_did);
                interrupted = true;
                revocation_retry_pending = true;
            }
        }
        if interrupted {
            self.update_state_after_unlock_failure().await;
            return Ok(RestoreSessionOutcome::without_session(
                RestoreStatus::InterruptedDisconnect,
                revocation_retry_pending,
            ));
        }

        let Some(snapshot) = read_persisted_session(self.storage.as_ref()).await? else {
            self.update_state_after_unlock_failure().await;
            return Ok(RestoreSessionOutcome::without_session(
                RestoreStatus::NoPersistedSession,
                revocation_retry_pending,
            ));
        };
        let lookup_did = snapshot
            .delegate_did
            .clone()
            .unwrap_or_else(|| snapshot.connected_did.clone());
        let identity = self.identity_discovery.get(&tenant, &lookup_did).await?;
        if let Some(identity) = identity {
            let dids = resolve_identity_dids(&identity);
            if !has_session_binding(
                Some(&snapshot),
                Some(dids.connected_did.as_str()),
                dids.delegate_did.as_deref(),
            ) {
                self.update_state_after_unlock_failure().await;
                return Err(AuthManagerError::SessionIdentityMismatch {
                    detail: "AuthManager: Stored identity does not match the persisted session."
                        .to_string(),
                });
            }
            if !self.restore_snapshot_current(&snapshot).await? {
                self.update_state_after_unlock_failure().await;
                return Ok(RestoreSessionOutcome::without_session(
                    RestoreStatus::SnapshotChanged,
                    revocation_retry_pending,
                ));
            }
            let binding = self
                .persist_restored_binding(&dids.connected_did, dids.delegate_did.as_deref())
                .await?;
            self.push_pending_sync_actions(binding.pending_sync_actions.clone());
            self.assert_attempt_active(&attempt)?;
            if !self.restore_snapshot_current(&snapshot).await? {
                self.update_state_after_unlock_failure().await;
                return Ok(RestoreSessionOutcome::without_session(
                    RestoreStatus::SnapshotChanged,
                    revocation_retry_pending,
                ));
            }
            let session = self.commit_session(&identity, dids).await?;
            self.emit(AuthEvent::SessionStart);
            return Ok(RestoreSessionOutcome {
                session: Some(session),
                status: RestoreStatus::Restored,
                sync_repair: AuthSyncStatus::SkippedNoSyncEngine,
                revocation_retry_pending,
                pending_sync_actions: binding.pending_sync_actions,
            });
        }

        let is_agent_only = snapshot.delegate_did.is_none() && snapshot.connected_did == tenant;
        if !is_agent_only {
            if self.restore_snapshot_current(&snapshot).await? {
                self.storage.remove(STORAGE_KEY_SESSION).await?;
                self.update_state_after_unlock_failure().await;
                return Ok(RestoreSessionOutcome::without_session(
                    RestoreStatus::StaleSessionCleared,
                    revocation_retry_pending,
                ));
            }
            self.update_state_after_unlock_failure().await;
            return Ok(RestoreSessionOutcome::without_session(
                RestoreStatus::SnapshotChanged,
                revocation_retry_pending,
            ));
        }
        if !self.restore_snapshot_current(&snapshot).await? {
            self.update_state_after_unlock_failure().await;
            return Ok(RestoreSessionOutcome::without_session(
                RestoreStatus::SnapshotChanged,
                revocation_retry_pending,
            ));
        }
        let binding = self.persist_restored_binding(&tenant, None).await?;
        self.push_pending_sync_actions(binding.pending_sync_actions.clone());
        self.assert_attempt_active(&attempt)?;
        if !self.restore_snapshot_current(&snapshot).await? {
            self.update_state_after_unlock_failure().await;
            return Ok(RestoreSessionOutcome::without_session(
                RestoreStatus::SnapshotChanged,
                revocation_retry_pending,
            ));
        }
        let dids = ResolvedIdentityDids {
            connected_did: tenant.clone(),
            delegate_did: None,
        };
        let session_identity = AgentSessionIdentity {
            did_uri: tenant.clone(),
            name: "Agent".to_string(),
            connected_did: None,
        };
        let session = self.commit_session_identity(session_identity, dids).await?;
        self.emit(AuthEvent::SessionStart);
        Ok(RestoreSessionOutcome {
            session: Some(session),
            status: RestoreStatus::Restored,
            sync_repair: AuthSyncStatus::SkippedNoSyncEngine,
            revocation_retry_pending,
            pending_sync_actions: binding.pending_sync_actions,
        })
    }

    /// Restores the local vault from a BIP-39 recovery phrase.
    ///
    /// Remote identity recovery is delegated to the injected
    /// [`RemoteIdentityPull`] seam and reported pending when absent. The
    /// recovery callback runs only after the password change commits.
    pub async fn restore_from_phrase(
        &self,
        options: RestoreFromPhraseOptions,
    ) -> Result<RestoreFromPhraseOutcome, AuthManagerError> {
        if options.recovery_phrase.trim().is_empty() {
            return Err(AuthManagerError::InvalidOptions {
                detail: "AuthManager.restoreFromPhrase: recoveryPhrase must be a non-empty string."
                    .to_string(),
            });
        }
        let dwn_endpoints = match &options.dwn_endpoints {
            Some(values) => Some(normalize_dwn_endpoints(values).ok_or_else(|| {
                AuthManagerError::InvalidOptions {
                    detail: "AuthManager.restoreFromPhrase: dwnEndpoints must be a non-empty array of HTTP(S) URLs without queries or fragments."
                        .to_string(),
                }
            })?),
            None => None,
        };
        let attempt = self.begin_attempt()?;
        let status = self.vault.status().await?;
        self.assert_attempt_active(&attempt)?;
        let is_first_launch = !status.initialized;
        let password = self
            .resolve_password(Some(&options.password), is_first_launch)
            .await?;
        self.assert_attempt_active(&attempt)?;
        let _operations = self.operations.lock().await;
        self.assert_attempt_active(&attempt)?;
        let is_first_launch = !self.vault.status().await?.initialized;
        let vault_result = if is_first_launch {
            self.vault
                .initialize(
                    password.as_str(),
                    Some(&options.recovery_phrase),
                    dwn_endpoints.clone().unwrap_or_default(),
                )
                .await
                .map(|_| ())
        } else {
            self.vault
                .reset_password_with_recovery_phrase(
                    &options.recovery_phrase,
                    password.as_str(),
                    dwn_endpoints.clone(),
                )
                .await
        };
        if let Err(error) = vault_result {
            self.on_auth_failure().await;
            return Err(error.into());
        }
        if let Some(callback) = &options.on_vault_password_committed {
            callback();
        }
        self.assert_attempt_active(&attempt)?;
        self.emit(AuthEvent::VaultUnlocked);
        self.apply_local_dwn_discovery().await?;
        self.assert_attempt_active(&attempt)?;
        let tenant = self.vault.get_did().await?.uri;

        let recovery_pull = match &self.remote_identity_pull {
            Some(pull) => {
                if let Err(error) = pull
                    .pull_identities(RecoveryPullRequest {
                        agent_did: tenant.clone(),
                    })
                    .await
                {
                    self.update_state_after_unlock_failure().await;
                    return Err(error.into());
                }
                RecoveryPullStatus::Completed
            }
            None => RecoveryPullStatus::PendingNoSyncEngine,
        };
        let identities = match self.identity_discovery.list(&tenant).await {
            Ok(identities) => identities,
            Err(error) => {
                self.update_state_after_unlock_failure().await;
                return Err(error.into());
            }
        };
        let identity = identities.into_iter().next();
        let (dids, session_identity, emit_identity_added) = match identity {
            Some(identity) => {
                let dids = resolve_identity_dids(&identity);
                let session_identity = AgentSessionIdentity {
                    did_uri: dids.connected_did.clone(),
                    name: identity.name.clone(),
                    connected_did: identity.connected_did.clone(),
                };
                (dids, session_identity, true)
            }
            None => (
                ResolvedIdentityDids {
                    connected_did: tenant.clone(),
                    delegate_did: None,
                },
                AgentSessionIdentity {
                    did_uri: tenant.clone(),
                    name: "Agent".to_string(),
                    connected_did: None,
                },
                false,
            ),
        };
        let binding = self
            .persist_restored_binding(&dids.connected_did, dids.delegate_did.as_deref())
            .await?;
        self.push_pending_sync_actions(binding.pending_sync_actions.clone());
        self.assert_attempt_active(&attempt)?;
        let session = self
            .commit_session_identity(session_identity.clone(), dids)
            .await?;
        if emit_identity_added {
            self.emit(AuthEvent::IdentityAdded {
                identity: session_identity,
            });
        }
        self.emit(AuthEvent::SessionStart);
        Ok(RestoreFromPhraseOutcome {
            session,
            recovery_pull,
            sync_registration: AuthSyncStatus::PendingNoSyncEngine,
            pending_sync_actions: binding.pending_sync_actions,
        })
    }

    /// Locks the vault, ending the active session but preserving persisted state.
    pub async fn lock(&self) -> Result<(), AuthManagerError> {
        if self.is_shutting_down_or_down() {
            let _guard = self.shutdown_lock.lock().await;
            return Ok(());
        }
        self.invalidate_connection_attempts();
        let _operations = self.operations.lock().await;
        if self.is_shutting_down_or_down() {
            return Ok(());
        }
        let session = self.current_session();
        let did = session.as_ref().map(|session| session.did().to_string());
        let lock_result = self.sessions.lock().await;
        lock_unpoisoned(&self.inner).session = None;
        match lock_result {
            Ok(()) => {
                self.emit(AuthEvent::VaultLocked);
                self.set_state(AuthState::Locked);
                if let Some(did) = did {
                    self.emit(AuthEvent::SessionEnd { did });
                }
                Ok(())
            }
            Err(error) => {
                let next = self.vault_state().await;
                self.set_state(next);
                if let Some(did) = did {
                    self.emit(AuthEvent::SessionEnd { did });
                }
                Err(error.into())
            }
        }
    }

    /// Ends the active session and clears or stages its persisted binding.
    pub async fn disconnect(&self, options: DisconnectOptions) -> Result<(), AuthManagerError> {
        if self.is_shutting_down_or_down() {
            let _guard = self.shutdown_lock.lock().await;
            return Ok(());
        }
        self.invalidate_connection_attempts();
        let _operations = self.operations.lock().await;
        if self.is_shutting_down_or_down() {
            return Ok(());
        }
        self.disconnect_inner(&options).await
    }

    /// Shuts the manager down; idempotent and final.
    pub async fn shutdown(&self) -> Result<(), AuthManagerError> {
        let _shutdown_guard = self.shutdown_lock.lock().await;
        {
            let mut inner = lock_unpoisoned(&self.inner);
            if inner.shut_down {
                return Ok(());
            }
            inner.shutting_down = true;
        }
        self.invalidate_connection_attempts();
        let _operations = self.operations.lock().await;
        let session = self.current_session();
        let did = session.as_ref().map(|session| session.did().to_string());
        let delegate = session
            .as_ref()
            .and_then(|session| session.delegate_did().map(str::to_string));
        let _ = self.sessions.shutdown().await;
        let vault_lock_result = self.vault.lock().await;
        let _ = self.storage.close().await;
        if let Some(delegate) = &delegate {
            self.delegate_key_cleaner
                .clear_delegate_decryption_keys(delegate);
        }
        {
            let mut inner = lock_unpoisoned(&self.inner);
            inner.session = None;
            inner.shutting_down = false;
            inner.shut_down = true;
        }
        if vault_lock_result.is_ok() {
            self.emit(AuthEvent::VaultLocked);
        }
        self.set_state(AuthState::Locked);
        if let Some(did) = did {
            self.emit(AuthEvent::SessionEnd { did });
        }
        Ok(())
    }

    /// Lists stored identities as session identity metadata.
    pub async fn list_identities(&self) -> Result<Vec<AgentSessionIdentity>, AuthManagerError> {
        self.guard_shutdown()?;
        self.ensure_vault_unlocked().await?;
        let tenant = self.vault.get_did().await?.uri;
        let identities = self.identity_discovery.list(&tenant).await?;
        Ok(identities
            .into_iter()
            .map(|metadata| AgentSessionIdentity {
                did_uri: metadata.uri,
                name: metadata.name,
                connected_did: metadata.connected_did,
            })
            .collect())
    }

    /// Switches the active identity, disconnecting any current session.
    pub async fn switch_identity(&self, did_uri: &str) -> Result<AgentSession, AuthManagerError> {
        let attempt = self.begin_attempt()?;
        let _operations = self.operations.lock().await;
        self.assert_attempt_active(&attempt)?;
        if self.current_session().is_some() {
            self.disconnect_inner(&DisconnectOptions::default()).await?;
        }
        self.assert_attempt_active(&attempt)?;
        self.ensure_vault_unlocked().await?;
        let tenant = self.vault.get_did().await?.uri;
        let identity = self
            .identity_discovery
            .get(&tenant, did_uri)
            .await?
            .ok_or_else(|| AuthManagerError::IdentityNotFound {
                did: did_uri.to_string(),
            })?;
        let dids = resolve_identity_dids(&identity);
        let outcome = persist_session_binding(
            self.storage.as_ref(),
            &dids.connected_did,
            dids.delegate_did.as_deref(),
            None,
        )
        .await?;
        self.push_pending_sync_actions(outcome.pending_sync_actions);
        self.assert_attempt_active(&attempt)?;
        let session = self.commit_session(&identity, dids).await?;
        self.emit(AuthEvent::SessionStart);
        Ok(session)
    }

    /// Deletes an identity after disconnecting it and applying revocation guards.
    pub async fn delete_identity(&self, did_uri: &str) -> Result<(), AuthManagerError> {
        self.guard_shutdown()?;
        let _operations = self.operations.lock().await;
        self.guard_shutdown()?;
        let lifecycle = self.generation.load(Ordering::Acquire);
        self.ensure_vault_unlocked().await?;
        let tenant = self.vault.get_did().await?.uri;
        let identity = self
            .identity_discovery
            .get(&tenant, did_uri)
            .await?
            .ok_or_else(|| AuthManagerError::IdentityNotFound {
                did: did_uri.to_string(),
            })?;
        if lifecycle != self.generation.load(Ordering::Acquire) {
            return Err(AuthManagerError::LifecycleChanged {
                detail: "identity deletion was invalidated by a lifecycle change".to_string(),
            });
        }
        self.invalidate_connection_attempts();
        let dids = resolve_identity_dids(&identity);
        let sync_action = match &dids.delegate_did {
            Some(delegate_did) => PendingSyncAction::RemoveIdentity {
                connected_did: dids.connected_did.clone(),
                delegate_did: delegate_did.clone(),
            },
            None => PendingSyncAction::RemoveOwnerIdentity {
                connected_did: dids.connected_did.clone(),
            },
        };
        self.push_pending_sync_actions(vec![sync_action]);

        let is_active = self.current_session().is_some_and(|session| {
            session.did() == did_uri || session.delegate_did() == Some(did_uri)
        });
        let is_active_delegate = self
            .current_session()
            .is_some_and(|session| session.delegate_did() == Some(did_uri));
        if is_active {
            self.disconnect_inner(&DisconnectOptions::default()).await?;
        }

        let retry_entries = read_revocation_retry_entries(self.storage.as_ref()).await?;
        if retry_entries
            .iter()
            .any(|entry| entry.delegate_did == did_uri)
        {
            return Err(AuthManagerError::PendingRevocations {
                detail: "AuthManager.deleteIdentity: delegate keys are required by pending grant revocations."
                    .to_string(),
            });
        }
        if is_active_delegate
            && self
                .identity_discovery
                .get(&tenant, did_uri)
                .await?
                .is_none()
        {
            // The delegated disconnect already retired the identity.
        } else {
            self.identity_discovery.delete(&tenant, did_uri).await?;
        }
        self.invalidate_connection_attempts();
        self.emit(AuthEvent::IdentityRemoved {
            did_uri: did_uri.to_string(),
        });
        Ok(())
    }

    /// Exports a key-free portable identity.
    pub async fn export_identity(
        &self,
        did_uri: &str,
    ) -> Result<crate::agent::PortableIdentity, AuthManagerError> {
        self.guard_shutdown()?;
        self.ensure_vault_unlocked().await?;
        let tenant = self.vault.get_did().await?.uri;
        let mut exported = self.identity_discovery.export(&tenant, did_uri).await?;
        exported.portable_did.private_keys = None;
        Ok(exported)
    }

    fn guard_shutdown(&self) -> Result<(), AuthManagerError> {
        let inner = lock_unpoisoned(&self.inner);
        if inner.shutting_down || inner.shut_down {
            return Err(AuthManagerError::ShutDown {
                detail: "AuthManager is shutting down or has been shut down and cannot be reused."
                    .to_string(),
            });
        }
        Ok(())
    }

    fn is_shutting_down_or_down(&self) -> bool {
        let inner = lock_unpoisoned(&self.inner);
        inner.shutting_down || inner.shut_down
    }

    fn begin_attempt(&self) -> Result<ConnectionAttempt<'_>, AuthManagerError> {
        self.guard_shutdown()?;
        let mut inner = lock_unpoisoned(&self.inner);
        if inner.is_connecting {
            return Err(AuthManagerError::ConnectionInProgress {
                detail: "A connection attempt is already in progress.".to_string(),
            });
        }
        inner.is_connecting = true;
        drop(inner);
        Ok(ConnectionAttempt {
            manager: self,
            generation: self.generation.load(Ordering::Acquire),
        })
    }

    fn assert_attempt_active(
        &self,
        attempt: &ConnectionAttempt<'_>,
    ) -> Result<(), AuthManagerError> {
        let invalidated = attempt.generation != self.generation.load(Ordering::Acquire) || {
            let inner = lock_unpoisoned(&self.inner);
            inner.shutting_down || inner.shut_down
        };
        if invalidated {
            return Err(AuthManagerError::ConnectionInvalidated {
                detail: "Connection attempt was invalidated by a session lifecycle change."
                    .to_string(),
            });
        }
        Ok(())
    }

    fn invalidate_connection_attempts(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    async fn resolve_password(
        &self,
        explicit: Option<&str>,
        is_first_launch: bool,
    ) -> Result<Zeroizing<String>, AuthManagerError> {
        let candidate = match explicit {
            Some(password) => Some(password),
            None => self.default_password.as_deref().map(String::as_str),
        };
        if let Some(password) = candidate.filter(|password| !password.is_empty()) {
            return Ok(Zeroizing::new(password.to_string()));
        }
        if let Some(provider) = &self.password_provider {
            let password = provider
                .get_password(PasswordContext {
                    reason: if is_first_launch {
                        PasswordReason::Create
                    } else {
                        PasswordReason::Unlock
                    },
                })
                .await?;
            if !password.is_empty() {
                return Ok(Zeroizing::new(password));
            }
        }
        Err(AuthManagerError::PasswordRequired {
            detail: "A password is required. Provide one via options.password, a passwordProvider, or the AuthManager default."
                .to_string(),
        })
    }

    async fn restore_snapshot_current(
        &self,
        expected: &PersistedSession,
    ) -> Result<bool, AuthManagerError> {
        let current = read_persisted_session(self.storage.as_ref()).await?;
        if current.as_ref() != Some(expected) {
            return Ok(false);
        }
        if expected.delegate_did.is_none() {
            return Ok(true);
        }
        let entries = read_revocation_retry_entries(self.storage.as_ref()).await?;
        Ok(find_interrupted_disconnect(Some(expected), &entries)?.is_none())
    }

    async fn apply_local_dwn_discovery(&self) -> Result<bool, AuthManagerError> {
        let pairing = discover_local_dwn_pairing(
            self.storage.as_ref(),
            self.local_dwn_transport.as_deref(),
            self.local_dwn_probe_timeout_ms,
        )
        .await?;
        if let Some(pairing) = pairing {
            if let Some(sink) = &self.local_dwn_endpoint_sink {
                if sink.set_cached_local_dwn_endpoint(&pairing.endpoint).await {
                    self.emit(AuthEvent::LocalDwnAvailable {
                        endpoint: pairing.endpoint.clone(),
                        paired: true,
                    });
                    return Ok(true);
                }
                clear_local_dwn_endpoint(self.storage.as_ref()).await?;
            }
        }
        self.emit(AuthEvent::LocalDwnUnavailable);
        Ok(false)
    }

    async fn ensure_vault_unlocked(&self) -> Result<(), AuthManagerError> {
        if self.vault.is_locked().await {
            return Err(AuthManagerError::VaultLocked {
                detail: "the vault must be unlocked".to_string(),
            });
        }
        Ok(())
    }

    async fn vault_state(&self) -> AuthState {
        match self.vault.status().await {
            Ok(status) if !status.initialized => AuthState::Uninitialized,
            Ok(_) if self.vault.is_locked().await => AuthState::Locked,
            Ok(_) => AuthState::Unlocked,
            Err(_) => {
                if self.vault.is_locked().await {
                    AuthState::Locked
                } else {
                    AuthState::Unlocked
                }
            }
        }
    }

    async fn update_state_after_unlock_failure(&self) {
        if self.current_session().is_none() {
            let next = self.vault_state().await;
            self.set_state(next);
        }
    }

    async fn on_auth_failure(&self) {
        let did = self
            .current_session()
            .map(|session| session.did().to_string());
        let _ = self.sessions.end(SessionEndReason::Failure).await;
        lock_unpoisoned(&self.inner).session = None;
        let next = self.vault_state().await;
        self.set_state(next);
        if let Some(did) = did {
            self.emit(AuthEvent::SessionEnd { did });
        }
    }

    async fn persist_restored_binding(
        &self,
        connected_did: &str,
        delegate_did: Option<&str>,
    ) -> Result<super::session_state::PersistSessionBindingOutcome, AuthManagerError> {
        match persist_session_binding(self.storage.as_ref(), connected_did, delegate_did, None)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                self.update_state_after_unlock_failure().await;
                Err(error.into())
            }
        }
    }

    async fn commit_session(
        &self,
        identity: &IdentityMetadata,
        dids: ResolvedIdentityDids,
    ) -> Result<AgentSession, AuthManagerError> {
        let session_identity = AgentSessionIdentity {
            did_uri: dids.connected_did.clone(),
            name: identity.name.clone(),
            connected_did: identity.connected_did.clone(),
        };
        self.commit_session_identity(session_identity, dids).await
    }

    async fn commit_session_identity(
        &self,
        session_identity: AgentSessionIdentity,
        dids: ResolvedIdentityDids,
    ) -> Result<AgentSession, AuthManagerError> {
        let previous_delegate = self
            .current_session()
            .and_then(|session| session.delegate_did().map(str::to_string));
        let params = AgentSessionParams {
            did: dids.connected_did.clone(),
            delegate_did: dids.delegate_did.clone(),
            identity: session_identity,
            recovery_phrase: None,
            credential_keys: Vec::new(),
            retained_credential_keys: Vec::new(),
            runtime: self.session_runtime.clone(),
        };
        let start = self.sessions.start(params).await;
        if previous_delegate.as_deref() != start.session.delegate_did() {
            if let Some(previous_delegate) = &previous_delegate {
                self.delegate_key_cleaner
                    .clear_delegate_decryption_keys(previous_delegate);
            }
        }
        if let Some(error) = start.cleanup_error {
            let _ = self.sessions.end(SessionEndReason::Failure).await;
            lock_unpoisoned(&self.inner).session = None;
            let next = self.vault_state().await;
            self.set_state(next);
            return Err(error.into());
        }
        lock_unpoisoned(&self.inner).session = Some(start.session.clone());
        self.set_state(AuthState::Connected);
        Ok(start.session)
    }

    async fn disconnect_inner(&self, options: &DisconnectOptions) -> Result<(), AuthManagerError> {
        let session = self.current_session();
        let did = session.as_ref().map(|session| session.did().to_string());
        let delegate = session
            .as_ref()
            .and_then(|session| session.delegate_did().map(str::to_string));
        let connected = did.clone();
        let mut first_error: Option<AuthManagerError> =
            self.sessions.disconnect().await.err().map(Into::into);
        let mut stored_error: Option<AuthManagerError> = None;
        let mut pending = Vec::new();

        if options.clear_storage {
            let _ = self
                .persist_disconnect_teardown(connected.as_deref(), delegate.as_deref())
                .await;
            if let Err(error) = self.storage.clear().await {
                stored_error = Some(error.into());
            }
            if let Some(delegate) = &delegate {
                self.retire_delegate_best_effort(delegate, &mut pending)
                    .await;
            }
        } else {
            match self
                .persist_disconnect_teardown(connected.as_deref(), delegate.as_deref())
                .await
            {
                Ok(has_pending) => {
                    if let Some(delegate) = &delegate {
                        if !has_pending {
                            self.retire_delegate_best_effort(delegate, &mut pending)
                                .await;
                        }
                    }
                }
                Err(error) => stored_error = Some(error),
            }
        }
        if !pending.is_empty() {
            self.push_pending_sync_actions(pending);
        }
        if let Some(delegate) = &delegate {
            self.delegate_key_cleaner
                .clear_delegate_decryption_keys(delegate);
        }
        lock_unpoisoned(&self.inner).session = None;
        let next = self.vault_state().await;
        self.set_state(next);
        if let Some(did) = did {
            self.emit(AuthEvent::SessionEnd { did });
        }
        if let Some(error) = first_error.take() {
            return Err(error);
        }
        if let Some(error) = stored_error {
            return Err(error);
        }
        Ok(())
    }

    async fn persist_disconnect_teardown(
        &self,
        connected_did: Option<&str>,
        delegate_did: Option<&str>,
    ) -> Result<bool, AuthManagerError> {
        let persisted = read_persisted_session(self.storage.as_ref()).await?;
        let owns = has_session_binding(persisted.as_ref(), connected_did, delegate_did);
        let mut entries = read_revocation_retry_entries(self.storage.as_ref()).await?;
        if let Some(session) = &persisted {
            if owns {
                if let Some(session_delegate) = &session.delegate_did {
                    if !session.revocations.is_empty() {
                        let entry = RetryEntry {
                            delegate_did: session_delegate.clone(),
                            connected_did: session.connected_did.clone(),
                            revocations: session.revocations.clone(),
                        };
                        entries =
                            stage_revocation_retry_entry(self.storage.as_ref(), entries, entry)
                                .await?;
                    }
                }
                self.storage.remove(STORAGE_KEY_SESSION).await?;
            }
        }
        Ok(delegate_did
            .is_some_and(|delegate| entries.iter().any(|entry| entry.delegate_did == delegate)))
    }

    async fn retire_delegate_best_effort(
        &self,
        delegate_did: &str,
        pending: &mut Vec<PendingSyncAction>,
    ) {
        if let Ok(Some(persisted)) = read_persisted_session(self.storage.as_ref()).await {
            if persisted.delegate_did.as_deref() == Some(delegate_did) {
                return;
            }
        }
        if self.vault.is_locked().await {
            return;
        }
        let Ok(agent_did) = self.vault.get_did().await else {
            return;
        };
        let tenant = agent_did.uri;
        let Ok(Some(identity)) = self.identity_discovery.get(&tenant, delegate_did).await else {
            return;
        };
        let dids = resolve_identity_dids(&identity);
        pending.push(PendingSyncAction::RemoveIdentity {
            connected_did: dids.connected_did,
            delegate_did: delegate_did.to_string(),
        });
        let _ = self.identity_discovery.delete(&tenant, delegate_did).await;
    }

    fn set_state(&self, next: AuthState) {
        let previous = {
            let mut inner = lock_unpoisoned(&self.inner);
            if inner.auth_state == next {
                return;
            }
            let previous = inner.auth_state;
            inner.auth_state = next;
            previous
        };
        self.emit(AuthEvent::StateChange {
            previous,
            current: next,
        });
    }

    fn emit(&self, event: AuthEvent) {
        self.events.emit(&event);
    }

    fn push_pending_sync_actions(&self, actions: Vec<PendingSyncAction>) {
        if actions.is_empty() {
            return;
        }
        let mut inner = lock_unpoisoned(&self.inner);
        for action in actions {
            if !inner.pending_sync_actions.contains(&action) {
                inner.pending_sync_actions.push(action);
            }
        }
    }

    fn current_session(&self) -> Option<AgentSession> {
        lock_unpoisoned(&self.inner).session.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::test_support::offline_vault;
    use crate::agent::{
        DeterministicDidJwkProvider, DidMetadata, MemorySecretStore, PortableDid, PortableIdentity,
    };
    use crate::auth::{
        persist_local_dwn_ejection_record, persist_local_dwn_pairing_record,
        read_local_dwn_pairing_record, LocalDwnEjectionRecord, LocalDwnEndpointSink,
        LocalDwnEndpointSinkFuture, LocalDwnGetRequest, LocalDwnHttpResponse,
        LocalDwnPairingRecord, LocalDwnTransport, LocalDwnTransportError, LocalDwnTransportFuture,
        MemoryStorage, StorageAdapter, StorageFuture,
    };
    use crate::stores::{
        AgentDataStore, InMemoryDidStore, InMemoryIdentityStore, InMemoryKeyStore, SetOptions,
        KEY_URI_PREFIX_JWK,
    };
    use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use tokio::sync::Notify;

    use crate::agent::RECOVERY_PHRASE;
    use crate::auth::RemoteIdentityPullFuture;

    const PASSWORD: &str = "correct horse battery staple";
    const TENANT_FALLBACK: &str = "did:example:agent";

    struct RecordingCleaner {
        cleared: Mutex<Vec<String>>,
    }

    impl RecordingCleaner {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                cleared: Mutex::new(Vec::new()),
            })
        }

        fn cleared(&self) -> Vec<String> {
            lock_unpoisoned(&self.cleared).clone()
        }
    }

    impl DelegateKeyCleaner for RecordingCleaner {
        fn clear_delegate_decryption_keys(&self, delegate_did: &str) {
            lock_unpoisoned(&self.cleared).push(delegate_did.to_string());
        }
    }

    struct Fixture {
        manager: AuthManager,
        vault: Arc<IdentityVault>,
        storage: Arc<MemoryStorage>,
        identities: Arc<InMemoryIdentityStore>,
        dids: Arc<InMemoryDidStore>,
        keys: Arc<InMemoryKeyStore>,
        tenant: String,
        events: Arc<Mutex<Vec<AuthEvent>>>,
        cleaner: Arc<RecordingCleaner>,
        _subscription: AuthSubscription,
    }

    async fn fixture_with_vault(initialized: bool) -> Fixture {
        let vault = offline_vault(
            Arc::new(MemorySecretStore::default()),
            Arc::new(DeterministicDidJwkProvider::default()),
            1,
        );
        let tenant = if initialized {
            let init = vault.initialize(PASSWORD, None, Vec::new()).await.unwrap();
            init.portable_did.uri
        } else {
            TENANT_FALLBACK.to_string()
        };
        let vault = Arc::new(vault);
        finish_fixture(vault, tenant).await
    }

    async fn finish_fixture(vault: Arc<IdentityVault>, tenant: String) -> Fixture {
        let storage = Arc::new(MemoryStorage::new());
        let identities = Arc::new(InMemoryIdentityStore::default());
        let dids = Arc::new(InMemoryDidStore::default());
        let keys = Arc::new(InMemoryKeyStore::default());
        let discovery = IdentityDiscovery::new(identities.clone(), dids.clone(), keys.clone());
        let mut options = AuthManagerOptions::new(vault.clone(), storage.clone(), discovery);
        let cleaner = RecordingCleaner::new();
        options.delegate_key_cleaner = Some(cleaner.clone());
        let manager = AuthManager::create(options).await.unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));
        Fixture {
            manager,
            vault,
            storage,
            identities,
            dids,
            keys,
            tenant,
            events,
            cleaner,
            _subscription: subscription,
        }
    }

    fn public_jwk(seed: u8) -> ssi_jwk::JWK {
        let x = base64url.encode([seed; 32]);
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
        }))
        .unwrap()
    }

    fn private_jwk(seed: u8) -> ssi_jwk::JWK {
        let x = base64url.encode([seed; 32]);
        let d = base64url.encode([seed.wrapping_add(1); 32]);
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
            "d": d,
        }))
        .unwrap()
    }

    fn portable_did(uri: &str, seed: u8) -> (PortableDid, ssi_jwk::JWK) {
        let public = public_jwk(seed);
        let document = json!({
            "id": uri,
            "verificationMethod": [{
                "id": format!("{uri}#0"),
                "type": "JsonWebKey2020",
                "controller": uri,
                "publicKeyJwk": serde_json::to_value(&public).unwrap(),
            }],
        });
        let portable = PortableDid {
            uri: uri.to_string(),
            document: serde_json::from_value(document).unwrap(),
            metadata: DidMetadata::default(),
            private_keys: None,
        };
        (portable, private_jwk(seed))
    }

    impl Fixture {
        async fn add_identity(
            &self,
            uri: &str,
            name: &str,
            connected_did: Option<&str>,
            seed: u8,
        ) -> ssi_jwk::JWK {
            let metadata = IdentityMetadata {
                name: name.to_string(),
                tenant: self.tenant.clone(),
                uri: uri.to_string(),
                connected_did: connected_did.map(str::to_string),
            };
            let (portable, key) = portable_did(uri, seed);
            let portable_uri = portable.uri.clone();
            let metadata_uri = metadata.uri.clone();
            let key_id = format!("{KEY_URI_PREFIX_JWK}{}", key.thumbprint().unwrap());
            self.keys
                .set(
                    Some(&self.tenant),
                    &key_id,
                    key.clone(),
                    SetOptions::default(),
                )
                .await
                .unwrap();
            self.dids
                .set(
                    Some(&self.tenant),
                    &portable_uri,
                    portable,
                    SetOptions::default(),
                )
                .await
                .unwrap();
            self.identities
                .set(
                    Some(&self.tenant),
                    &metadata_uri,
                    metadata,
                    SetOptions::default(),
                )
                .await
                .unwrap();
            let mut stored = key;
            stored.key_id = Some(key_id);
            stored
        }

        fn events(&self) -> Vec<AuthEvent> {
            lock_unpoisoned(&self.events).clone()
        }

        fn clear_events(&self) {
            lock_unpoisoned(&self.events).clear();
        }
    }

    struct BlockingProvider {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        password: String,
    }

    impl PasswordProvider for BlockingProvider {
        fn get_password<'a>(
            &'a self,
            _context: PasswordContext,
        ) -> crate::auth::PasswordProviderFuture<'a, String> {
            Box::pin(async move {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(self.password.clone())
            })
        }
    }

    #[tokio::test]
    async fn create_reports_vault_state() {
        let fixture = fixture_with_vault(false).await;
        assert_eq!(fixture.manager.state(), AuthState::Uninitialized);
        assert!(fixture.manager.is_locked().await);

        fixture
            .vault
            .initialize(PASSWORD, None, Vec::new())
            .await
            .unwrap();
        fixture.vault.lock().await.unwrap();
        let storage: Arc<dyn StorageAdapter> = Arc::new(MemoryStorage::new());
        let identities = Arc::new(InMemoryIdentityStore::default());
        let dids = Arc::new(InMemoryDidStore::default());
        let keys = Arc::new(InMemoryKeyStore::default());
        let manager = AuthManager::create(AuthManagerOptions::new(
            fixture.vault.clone(),
            storage,
            IdentityDiscovery::new(identities, dids, keys),
        ))
        .await
        .unwrap();
        assert_eq!(manager.state(), AuthState::Locked);

        fixture.vault.unlock(PASSWORD).await.unwrap();
        let identities = Arc::new(InMemoryIdentityStore::default());
        let dids = Arc::new(InMemoryDidStore::default());
        let keys = Arc::new(InMemoryKeyStore::default());
        let storage: Arc<dyn StorageAdapter> = Arc::new(MemoryStorage::new());
        let manager = AuthManager::create(AuthManagerOptions::new(
            fixture.vault.clone(),
            storage,
            IdentityDiscovery::new(identities, dids, keys),
        ))
        .await
        .unwrap();
        assert_eq!(manager.state(), AuthState::Unlocked);
    }

    #[tokio::test]
    async fn connect_headless_unlocks_selects_persisted_identity_without_side_effects() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![]),
        )
        .await
        .unwrap();
        fixture.clear_events();

        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(session.did(), "did:example:owner");
        assert_eq!(session.delegate_did(), Some("did:example:delegate"));
        assert_eq!(session.identity().name, "Delegate");
        assert_eq!(fixture.manager.state(), AuthState::Connected);
        assert!(!fixture.vault.is_locked().await);
        assert_eq!(
            fixture
                .manager
                .session()
                .map(|current| current.did().to_string()),
            Some("did:example:owner".to_string())
        );
        let emitted = fixture.events();
        assert!(emitted.contains(&AuthEvent::VaultUnlocked));
        assert!(emitted.contains(&AuthEvent::StateChange {
            previous: AuthState::Locked,
            current: AuthState::Connected,
        }));
        assert!(!emitted
            .iter()
            .any(|event| matches!(event, AuthEvent::SessionStart)));
        assert!(!emitted
            .iter()
            .any(|event| matches!(event, AuthEvent::IdentityAdded { .. })));

        // Headless connect does not write a session record or start one.
        fixture.manager.lock().await.unwrap();
        fixture.storage.remove(STORAGE_KEY_SESSION).await.unwrap();
        fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(
            fixture.storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn connect_headless_requires_a_password_without_insecure_fallback() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        let error = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerPasswordRequired");
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Locked);

        let unavailable = Arc::new(crate::auth::from_callback(|_| async {
            Err(PasswordProviderError::unavailable("no input"))
        }));
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.password_provider = Some(unavailable);
        let manager = AuthManager::create(options).await.unwrap();
        let error = manager
            .connect_headless(HeadlessConnectOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "PasswordProviderUnavailable");
        assert!(manager.session().is_none());
        assert!(fixture.vault.is_locked().await);
    }

    #[tokio::test]
    async fn failed_unlock_ends_an_existing_session() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let old = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert!(old.ensure_active().await.is_ok());

        let error = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password("wrong password"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AgentVaultInvalidPassword");
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Locked);
        assert_eq!(
            old.ensure_active().await.unwrap_err().code(),
            "AgentSessionEnded"
        );
    }

    #[tokio::test]
    async fn lock_preserves_persisted_session_and_unlock_can_reconnect() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        fixture.clear_events();
        fixture.manager.lock().await.unwrap();
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Locked);
        assert_eq!(
            session.ensure_active().await.unwrap_err().code(),
            "AgentSessionEnded"
        );
        assert!(fixture
            .storage
            .get(STORAGE_KEY_SESSION)
            .await
            .unwrap()
            .is_some());
        let emitted = fixture.events();
        assert!(emitted.contains(&AuthEvent::VaultLocked));
        assert!(emitted.contains(&AuthEvent::StateChange {
            previous: AuthState::Connected,
            current: AuthState::Locked,
        }));
        assert!(emitted.contains(&AuthEvent::SessionEnd {
            did: "did:example:local".to_string(),
        }));

        let restored = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(restored.did(), "did:example:local");
    }

    #[tokio::test]
    async fn disconnect_stages_revocations_and_keeps_delegate_until_retry_settles() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![crate::auth::RevocationEntry {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "revocation-1".to_string(),
            }]),
        )
        .await
        .unwrap();
        fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        fixture.clear_events();
        fixture
            .manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();
        assert_eq!(fixture.manager.state(), AuthState::Unlocked);
        assert!(fixture.manager.session().is_none());
        assert_eq!(
            fixture.storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            None
        );
        let entries = read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].delegate_did, "did:example:delegate");
        assert!(
            fixture
                .manager
                .identity_discovery
                .get(&fixture.tenant, "did:example:delegate")
                .await
                .unwrap()
                .is_some(),
            "delegate needed by pending revocations must be retained"
        );
        assert_eq!(fixture.cleaner.cleared(), vec!["did:example:delegate"]);
        assert!(fixture.events().contains(&AuthEvent::SessionEnd {
            did: "did:example:owner".to_string(),
        }));
    }

    #[tokio::test]
    async fn disconnect_retires_unneeded_delegate_and_surfaces_pending_sync_action() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![]),
        )
        .await
        .unwrap();
        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        fixture
            .manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();
        assert!(session.ensure_active().await.is_err());
        assert_eq!(fixture.cleaner.cleared(), vec!["did:example:delegate"]);
        assert_eq!(
            fixture.manager.take_pending_sync_actions(),
            vec![PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:delegate".to_string(),
            }]
        );
        assert!(fixture
            .manager
            .identity_discovery
            .get(&fixture.tenant, "did:example:delegate")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn switch_identity_surfaces_persisted_binding_pending_actions() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:old-delegate",
                "Old",
                Some("did:example:owner"),
                2,
            )
            .await;
        fixture
            .add_identity("did:example:new", "New", None, 3)
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:old-delegate"),
            Some(vec![crate::auth::RevocationEntry {
                grant_id: "g".to_string(),
                revocation_grant_id: "r".to_string(),
            }]),
        )
        .await
        .unwrap();
        fixture.clear_events();
        let session = fixture
            .manager
            .switch_identity("did:example:new")
            .await
            .unwrap();
        assert_eq!(session.did(), "did:example:new");
        assert_eq!(session.delegate_did(), None);
        assert_eq!(fixture.manager.state(), AuthState::Connected);
        assert!(fixture.events().contains(&AuthEvent::SessionStart));
        assert_eq!(
            fixture.manager.take_pending_sync_actions(),
            vec![PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:old-delegate".to_string(),
            }]
        );
        assert!(fixture.manager.pending_sync_actions().is_empty());
        let entries = read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[tokio::test]
    async fn switch_identity_replaces_active_session() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:first", "First", None, 1)
            .await;
        fixture
            .add_identity("did:example:second", "Second", None, 2)
            .await;
        let first = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(first.did(), "did:example:first");
        fixture.clear_events();
        let second = fixture
            .manager
            .switch_identity("did:example:second")
            .await
            .unwrap();
        assert_eq!(second.did(), "did:example:second");
        assert!(first.ensure_active().await.is_err());
        assert!(fixture.manager.is_connected());
        assert!(fixture.events().contains(&AuthEvent::SessionEnd {
            did: "did:example:first".to_string(),
        }));
        assert!(fixture.events().contains(&AuthEvent::SessionStart));
    }

    #[tokio::test]
    async fn connect_headless_first_launch_initializes_vault_then_requires_identities() {
        let fixture = fixture_with_vault(false).await;
        let error = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerNoIdentities");
        assert!(!fixture.vault.is_locked().await);
        assert_eq!(fixture.manager.state(), AuthState::Unlocked);
        assert!(fixture.manager.session().is_none());
        assert!(!fixture
            .events()
            .iter()
            .any(|event| matches!(event, AuthEvent::SessionStart)));
    }

    #[tokio::test]
    async fn delete_active_delegate_with_pending_revocations_ends_session_and_refuses() {
        let fixture = fixture_with_vault(true).await;
        let stored_key = fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![crate::auth::RevocationEntry {
                grant_id: "g".to_string(),
                revocation_grant_id: "r".to_string(),
            }]),
        )
        .await
        .unwrap();
        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(session.delegate_did(), Some("did:example:delegate"));
        let error = fixture
            .manager
            .delete_identity("did:example:delegate")
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerPendingRevocations");
        assert!(session.ensure_active().await.is_err());
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Unlocked);
        assert!(fixture
            .manager
            .identity_discovery
            .get(&fixture.tenant, "did:example:delegate")
            .await
            .unwrap()
            .is_some());
        assert!(fixture
            .keys
            .get(Some(&fixture.tenant), &stored_key.key_id.unwrap(), false)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            fixture.manager.take_pending_sync_actions(),
            vec![PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:delegate".to_string(),
            }]
        );
    }

    #[tokio::test]
    async fn export_identity_is_key_free() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let exported: PortableIdentity = fixture
            .manager
            .export_identity("did:example:local")
            .await
            .unwrap();
        assert_eq!(exported.portable_did.uri, "did:example:local");
        assert!(exported.portable_did.private_keys.is_none());
        assert!(format!("{exported:?}").contains("PortableDid"));
        let listed = fixture.manager.list_identities().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].did_uri, "did:example:local");
        assert_eq!(listed[0].name, "Local");
    }

    #[tokio::test]
    async fn delete_identity_checks_vault_and_missing_identity() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        let error = fixture
            .manager
            .delete_identity("did:example:local")
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerVaultLocked");
        fixture.vault.unlock(PASSWORD).await.unwrap();
        let error = fixture
            .manager
            .delete_identity("did:example:missing")
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerIdentityNotFound");
    }

    #[tokio::test]
    async fn delete_identity_refuses_while_delegate_has_pending_revocations() {
        let fixture = fixture_with_vault(true).await;
        let stored_key = fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        let entry = RetryEntry {
            delegate_did: "did:example:delegate".to_string(),
            connected_did: "did:example:owner".to_string(),
            revocations: vec![crate::auth::RevocationEntry {
                grant_id: "g".to_string(),
                revocation_grant_id: "r".to_string(),
            }],
        };
        let entries = stage_revocation_retry_entry(fixture.storage.as_ref(), Vec::new(), entry)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let error = fixture
            .manager
            .delete_identity("did:example:delegate")
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerPendingRevocations");
        assert_eq!(error.to_string(), "AuthManagerPendingRevocations: AuthManager.deleteIdentity: delegate keys are required by pending grant revocations.");
        assert!(fixture
            .manager
            .identity_discovery
            .get(&fixture.tenant, "did:example:delegate")
            .await
            .unwrap()
            .is_some());
        assert!(fixture
            .keys
            .get(Some(&fixture.tenant), &stored_key.key_id.unwrap(), false)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            fixture.manager.pending_sync_actions(),
            vec![PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:delegate".to_string(),
            }]
        );
    }

    #[tokio::test]
    async fn delete_active_identity_ends_session_and_removes_did_keys_and_metadata() {
        let fixture = fixture_with_vault(true).await;
        let key = fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        fixture.clear_events();
        fixture
            .manager
            .delete_identity("did:example:local")
            .await
            .unwrap();
        assert!(session.ensure_active().await.is_err());
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Unlocked);
        assert!(fixture.manager.list_identities().await.unwrap().is_empty());
        assert!(fixture
            .dids
            .get(Some(&fixture.tenant), "did:example:local", false)
            .await
            .unwrap()
            .is_none());
        assert!(fixture
            .keys
            .get(Some(&fixture.tenant), &key.key_id.unwrap(), false)
            .await
            .unwrap()
            .is_none());
        assert!(fixture.events().contains(&AuthEvent::IdentityRemoved {
            did_uri: "did:example:local".to_string(),
        }));
        assert_eq!(
            fixture.manager.take_pending_sync_actions(),
            vec![PendingSyncAction::RemoveOwnerIdentity {
                connected_did: "did:example:local".to_string(),
            }]
        );
    }

    #[tokio::test]
    async fn shutdown_is_idempotent_locks_vault_closes_storage_and_rejects_reuse() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        fixture.clear_events();
        fixture.manager.shutdown().await.unwrap();
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Locked);
        assert_eq!(
            session.ensure_active().await.unwrap_err().code(),
            "AgentSessionEnded"
        );
        assert_eq!(
            fixture.storage.get("any").await.unwrap_err().code(),
            "AuthStorageClosed"
        );
        let emitted = fixture.events();
        assert!(emitted.contains(&AuthEvent::VaultLocked));
        assert!(emitted.contains(&AuthEvent::SessionEnd {
            did: "did:example:local".to_string(),
        }));
        fixture.manager.shutdown().await.unwrap();
        fixture.manager.shutdown().await.unwrap();
        let error = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerShutDown");
        let error = fixture.manager.list_identities().await.unwrap_err();
        assert_eq!(error.code(), "AuthManagerShutDown");
        fixture.manager.lock().await.unwrap();
        fixture
            .manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn concurrent_connect_is_rejected_and_lock_invalidates_in_flight_attempt() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let provider = Arc::new(BlockingProvider {
            entered: entered.clone(),
            release: release.clone(),
            password: PASSWORD.to_string(),
        });
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.password_provider = Some(provider);
        let manager = Arc::new(AuthManager::create(options).await.unwrap());

        let first = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .connect_headless(HeadlessConnectOptions::default())
                    .await
            })
        };
        entered.notified().await;
        let error = manager
            .connect_headless(HeadlessConnectOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInProgress");
        assert!(manager.is_connecting());

        let lock = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.lock().await })
        };
        release.notify_one();
        let error = first.await.unwrap().unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInvalidated");
        lock.await.unwrap().unwrap();
        assert!(fixture.vault.is_locked().await);
        assert!(manager.session().is_none());
        assert!(!manager.is_connecting());
    }

    const MISMATCH_RECOVERY_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    async fn fixture_from_phrase() -> Fixture {
        let vault = offline_vault(
            Arc::new(MemorySecretStore::default()),
            Arc::new(DeterministicDidJwkProvider::default()),
            1,
        );
        let initialization = vault
            .initialize(PASSWORD, Some(RECOVERY_PHRASE), Vec::new())
            .await
            .unwrap();
        let tenant = initialization.portable_did.uri;
        finish_fixture(Arc::new(vault), tenant).await
    }

    #[tokio::test]
    async fn restore_session_without_persisted_state_returns_no_session_without_password() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::default())
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::NoPersistedSession);
        assert!(outcome.session.is_none());
        assert_eq!(outcome.sync_repair, AuthSyncStatus::NotRequired);
        assert!(!outcome.revocation_retry_pending);
        assert!(outcome.pending_sync_actions.is_empty());
        assert!(fixture.vault.is_locked().await);
    }

    #[tokio::test]
    async fn restore_session_restores_identity_and_reports_sync_repair_skipped() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        fixture.manager.lock().await.unwrap();
        let error = fixture
            .manager
            .restore_session(RestoreSessionOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerPasswordRequired");
        assert!(!error.to_string().contains("connect_headless"));
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        let error = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password("wrong password"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AgentVaultInvalidPassword");
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Locked);

        fixture.clear_events();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert_eq!(outcome.sync_repair, AuthSyncStatus::SkippedNoSyncEngine);
        assert!(!outcome.revocation_retry_pending);
        assert!(outcome.pending_sync_actions.is_empty());
        let session = outcome.session.unwrap();
        assert_eq!(session.did(), "did:example:local");
        assert_eq!(session.identity().name, "Local");
        assert_eq!(fixture.manager.state(), AuthState::Connected);
        assert!(!fixture.vault.is_locked().await);
        let events = fixture.events();
        assert!(events.contains(&AuthEvent::VaultUnlocked));
        assert!(events.contains(&AuthEvent::SessionStart));
        assert!(!events
            .iter()
            .any(|event| matches!(event, AuthEvent::IdentityAdded { .. })));
    }

    #[tokio::test]
    async fn restore_session_agent_only_persisted_session_restores_agent_context() {
        let fixture = fixture_with_vault(true).await;
        persist_session_binding(fixture.storage.as_ref(), &fixture.tenant, None, None)
            .await
            .unwrap();
        fixture.manager.lock().await.unwrap();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::Restored);
        let session = outcome.session.unwrap();
        assert_eq!(session.did(), fixture.tenant);
        assert_eq!(session.delegate_did(), None);
        assert_eq!(session.identity().name, "Agent");
        assert_eq!(outcome.sync_repair, AuthSyncStatus::SkippedNoSyncEngine);
    }

    #[tokio::test]
    async fn restore_session_clears_stale_session_and_preserves_retry_journal() {
        let fixture = fixture_with_vault(true).await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:missing", None, None)
            .await
            .unwrap();
        let entry = RetryEntry {
            delegate_did: "did:example:other".to_string(),
            connected_did: "did:example:owner".to_string(),
            revocations: vec![crate::auth::RevocationEntry {
                grant_id: "g".to_string(),
                revocation_grant_id: "r".to_string(),
            }],
        };
        stage_revocation_retry_entry(fixture.storage.as_ref(), Vec::new(), entry)
            .await
            .unwrap();
        fixture.manager.lock().await.unwrap();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::StaleSessionCleared);
        assert!(outcome.session.is_none());
        assert_eq!(outcome.sync_repair, AuthSyncStatus::NotRequired);
        assert!(outcome.revocation_retry_pending);
        assert_eq!(
            fixture.storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            None
        );
        assert_eq!(
            read_revocation_retry_entries(fixture.storage.as_ref())
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(fixture.manager.state(), AuthState::Unlocked);
    }

    #[tokio::test]
    async fn restore_session_stale_when_vault_never_initialized_does_not_need_password() {
        let fixture = fixture_with_vault(false).await;
        fixture
            .storage
            .set(
                STORAGE_KEY_SESSION,
                r#"{"connectedDid":"did:example:local","revocations":[]}"#,
            )
            .await
            .unwrap();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::default())
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::StaleSessionCleared);
        assert!(outcome.session.is_none());
        assert_eq!(
            fixture.storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            None
        );
        assert_eq!(fixture.manager.state(), AuthState::Uninitialized);
    }

    #[tokio::test]
    async fn restore_session_holds_back_interrupted_disconnect_and_reports_retry_pending() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        let revocation = crate::auth::RevocationEntry {
            grant_id: "g".to_string(),
            revocation_grant_id: "r".to_string(),
        };
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![revocation.clone()]),
        )
        .await
        .unwrap();
        stage_revocation_retry_entry(
            fixture.storage.as_ref(),
            Vec::new(),
            RetryEntry {
                delegate_did: "did:example:delegate".to_string(),
                connected_did: "did:example:owner".to_string(),
                revocations: vec![revocation],
            },
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();
        fixture.clear_events();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::InterruptedDisconnect);
        assert!(outcome.session.is_none());
        assert_eq!(outcome.sync_repair, AuthSyncStatus::NotRequired);
        assert!(outcome.revocation_retry_pending);
        assert_eq!(
            fixture.storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            None
        );
        assert_eq!(
            read_revocation_retry_entries(fixture.storage.as_ref())
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(fixture.cleaner.cleared(), vec!["did:example:delegate"]);
        assert!(!fixture
            .events()
            .iter()
            .any(|event| matches!(event, AuthEvent::SessionStart)));
    }

    #[tokio::test]
    async fn restore_session_rejects_inconsistent_interrupted_retry_binding() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![crate::auth::RevocationEntry {
                grant_id: "g".to_string(),
                revocation_grant_id: "r".to_string(),
            }]),
        )
        .await
        .unwrap();
        stage_revocation_retry_entry(
            fixture.storage.as_ref(),
            Vec::new(),
            RetryEntry {
                delegate_did: "did:example:delegate".to_string(),
                connected_did: "did:example:other-owner".to_string(),
                revocations: vec![crate::auth::RevocationEntry {
                    grant_id: "g".to_string(),
                    revocation_grant_id: "r".to_string(),
                }],
            },
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();
        let error = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthRevocationBindingInconsistent");
        assert!(fixture
            .storage
            .get(STORAGE_KEY_SESSION)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn restore_session_reports_other_delegate_retry_pending_but_restores() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        stage_revocation_retry_entry(
            fixture.storage.as_ref(),
            Vec::new(),
            RetryEntry {
                delegate_did: "did:example:other".to_string(),
                connected_did: "did:example:owner".to_string(),
                revocations: vec![crate::auth::RevocationEntry {
                    grant_id: "g".to_string(),
                    revocation_grant_id: "r".to_string(),
                }],
            },
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();
        let outcome = fixture
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert_eq!(outcome.session.unwrap().did(), "did:example:local");
        assert!(outcome.revocation_retry_pending);
        assert_eq!(
            read_revocation_retry_entries(fixture.storage.as_ref())
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn restore_from_phrase_initializes_fresh_vault_and_reports_remote_pull_pending() {
        let fixture = fixture_with_vault(false).await;
        let committed = Arc::new(AtomicUsize::new(0));
        let counter = committed.clone();
        let outcome = fixture
            .manager
            .restore_from_phrase(
                RestoreFromPhraseOptions::new(RECOVERY_PHRASE, PASSWORD)
                    .with_on_vault_password_committed(Arc::new(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                    })),
            )
            .await
            .unwrap();
        assert_eq!(committed.load(Ordering::SeqCst), 1);
        assert_eq!(
            outcome.recovery_pull,
            RecoveryPullStatus::PendingNoSyncEngine
        );
        assert_eq!(
            outcome.sync_registration,
            AuthSyncStatus::PendingNoSyncEngine
        );
        let agent_did = fixture.vault.get_did().await.unwrap().uri;
        assert_eq!(outcome.session.did(), agent_did);
        assert_eq!(outcome.session.identity().name, "Agent");
        assert!(!fixture.vault.is_locked().await);
        assert_eq!(fixture.manager.state(), AuthState::Connected);
        let events = fixture.events();
        assert!(events.contains(&AuthEvent::VaultUnlocked));
        assert!(events.contains(&AuthEvent::SessionStart));
        assert!(!events
            .iter()
            .any(|event| matches!(event, AuthEvent::IdentityAdded { .. })));
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.connected_did, agent_did);
        assert!(persisted.delegate_did.is_none());
    }

    #[tokio::test]
    async fn restore_from_phrase_same_vault_resets_password_and_keeps_identities() {
        let fixture = fixture_from_phrase().await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let committed = Arc::new(AtomicUsize::new(0));
        let counter = committed.clone();
        let new_password = "new vault password";
        fixture.clear_events();
        let outcome = fixture
            .manager
            .restore_from_phrase(
                RestoreFromPhraseOptions::new(RECOVERY_PHRASE, new_password)
                    .with_on_vault_password_committed(Arc::new(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                    })),
            )
            .await
            .unwrap();
        assert_eq!(committed.load(Ordering::SeqCst), 1);
        assert_eq!(outcome.session.did(), "did:example:local");
        assert_eq!(
            outcome.recovery_pull,
            RecoveryPullStatus::PendingNoSyncEngine
        );
        let events = fixture.events();
        assert!(events.contains(&AuthEvent::IdentityAdded {
            identity: outcome.session.identity().clone(),
        }));
        assert!(events.contains(&AuthEvent::SessionStart));

        fixture.manager.shutdown().await.unwrap();
        assert_eq!(
            fixture.vault.unlock(PASSWORD).await.unwrap_err().code(),
            "AgentVaultInvalidPassword"
        );
        fixture.vault.unlock(new_password).await.unwrap();
    }

    #[tokio::test]
    async fn restore_from_phrase_mismatch_locks_vault_ends_session_and_skips_callback() {
        let fixture = fixture_from_phrase().await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let session = fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let committed = Arc::new(AtomicUsize::new(0));
        let counter = committed.clone();
        let error = fixture
            .manager
            .restore_from_phrase(
                RestoreFromPhraseOptions::new(MISMATCH_RECOVERY_PHRASE, PASSWORD)
                    .with_on_vault_password_committed(Arc::new(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                    })),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH");
        assert_eq!(committed.load(Ordering::SeqCst), 0);
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
        assert_eq!(fixture.manager.state(), AuthState::Locked);
        assert_eq!(
            session.ensure_active().await.unwrap_err().code(),
            "AgentSessionEnded"
        );
    }

    struct RecoveryHook {
        identities: Arc<InMemoryIdentityStore>,
        dids: Arc<InMemoryDidStore>,
        keys: Arc<InMemoryKeyStore>,
        calls: Arc<Mutex<Vec<RecoveryPullRequest>>>,
        fail: bool,
        add_identity: bool,
    }

    impl RemoteIdentityPull for RecoveryHook {
        fn pull_identities<'a>(
            &'a self,
            request: RecoveryPullRequest,
        ) -> RemoteIdentityPullFuture<'a, ()> {
            Box::pin(async move {
                lock_unpoisoned(&self.calls).push(request.clone());
                if self.fail {
                    return Err(crate::agent::AgentIdentityError::new(
                        "RecoveryPullFailed",
                        "remote unavailable",
                    ));
                }
                if self.add_identity {
                    let tenant = request.agent_did;
                    let metadata = IdentityMetadata {
                        name: "Recovered".to_string(),
                        tenant: tenant.clone(),
                        uri: "did:example:recovered".to_string(),
                        connected_did: None,
                    };
                    let (portable, key) = portable_did("did:example:recovered", 5);
                    let portable_uri = portable.uri.clone();
                    let metadata_uri = metadata.uri.clone();
                    let key_id = format!("{KEY_URI_PREFIX_JWK}{}", key.thumbprint().unwrap());
                    self.keys
                        .set(Some(&tenant), &key_id, key, SetOptions::default())
                        .await
                        .unwrap();
                    self.dids
                        .set(
                            Some(&tenant),
                            &portable_uri,
                            portable,
                            SetOptions::default(),
                        )
                        .await
                        .unwrap();
                    self.identities
                        .set(
                            Some(&tenant),
                            &metadata_uri,
                            metadata,
                            SetOptions::default(),
                        )
                        .await
                        .unwrap();
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn restore_from_phrase_calls_remote_pull_seam_and_restores_recovered_identity() {
        let fixture = fixture_with_vault(false).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let hook = Arc::new(RecoveryHook {
            identities: fixture.identities.clone(),
            dids: fixture.dids.clone(),
            keys: fixture.keys.clone(),
            calls: calls.clone(),
            fail: false,
            add_identity: true,
        });
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.remote_identity_pull = Some(hook);
        let manager = AuthManager::create(options).await.unwrap();
        let outcome = manager
            .restore_from_phrase(RestoreFromPhraseOptions::new(RECOVERY_PHRASE, PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.recovery_pull, RecoveryPullStatus::Completed);
        assert_eq!(outcome.session.did(), "did:example:recovered");
        assert_eq!(outcome.session.identity().name, "Recovered");
        let agent_did = fixture.vault.get_did().await.unwrap().uri;
        let calls = lock_unpoisoned(&calls);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].agent_did, agent_did);
    }

    #[tokio::test]
    async fn restore_from_phrase_commits_password_before_remote_pull_failure() {
        let fixture = fixture_with_vault(false).await;
        let committed = Arc::new(AtomicUsize::new(0));
        let counter = committed.clone();
        let hook = Arc::new(RecoveryHook {
            identities: fixture.identities.clone(),
            dids: fixture.dids.clone(),
            keys: fixture.keys.clone(),
            calls: Arc::new(Mutex::new(Vec::new())),
            fail: true,
            add_identity: false,
        });
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.remote_identity_pull = Some(hook);
        let manager = AuthManager::create(options).await.unwrap();
        let error = manager
            .restore_from_phrase(
                RestoreFromPhraseOptions::new(RECOVERY_PHRASE, PASSWORD)
                    .with_on_vault_password_committed(Arc::new(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                    })),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "RecoveryPullFailed");
        assert_eq!(committed.load(Ordering::SeqCst), 1);
        assert!(manager.session().is_none());
        assert_eq!(manager.state(), AuthState::Unlocked);
        assert!(!fixture.vault.is_locked().await);
        fixture.vault.lock().await.unwrap();
        fixture.vault.unlock(PASSWORD).await.unwrap();
    }

    #[tokio::test]
    async fn restore_from_phrase_validates_options_and_requires_password_without_fallback() {
        let fixture = fixture_with_vault(false).await;
        let error = fixture
            .manager
            .restore_from_phrase(RestoreFromPhraseOptions::new("   ", PASSWORD))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerInvalidOptions");
        let error = fixture
            .manager
            .restore_from_phrase(
                RestoreFromPhraseOptions::new(RECOVERY_PHRASE, PASSWORD)
                    .with_dwn_endpoints(vec!["ftp://invalid.example".to_string()]),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerInvalidOptions");
        let error = fixture
            .manager
            .restore_from_phrase(RestoreFromPhraseOptions::new(RECOVERY_PHRASE, ""))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerPasswordRequired");
        assert!(!error.to_string().contains("connect_headless"));
        assert_eq!(fixture.manager.state(), AuthState::Uninitialized);
        assert!(fixture.vault.is_locked().await);
        assert!(fixture.manager.session().is_none());
    }

    struct RestorableDwnTransport {
        responses: Mutex<BTreeMap<String, LocalDwnHttpResponse>>,
        requests: Mutex<Vec<LocalDwnGetRequest>>,
    }

    impl RestorableDwnTransport {
        fn new() -> Self {
            Self {
                responses: Mutex::new(BTreeMap::new()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn respond(&self, url: &str, status: u16, body: serde_json::Value) {
            self.responses.lock().unwrap().insert(
                url.to_string(),
                LocalDwnHttpResponse {
                    status,
                    body: serde_json::to_vec(&body).unwrap(),
                },
            );
        }
    }

    impl LocalDwnTransport for RestorableDwnTransport {
        fn get<'a>(
            &'a self,
            request: LocalDwnGetRequest,
        ) -> LocalDwnTransportFuture<'a, LocalDwnHttpResponse> {
            Box::pin(async move {
                let response = self.responses.lock().unwrap().get(&request.url).cloned();
                self.requests.lock().unwrap().push(request.clone());
                response.ok_or_else(|| LocalDwnTransportError::new("connection refused"))
            })
        }
    }

    struct RecordingEndpointSink {
        accept: bool,
        endpoints: Mutex<Vec<String>>,
    }

    impl LocalDwnEndpointSink for RecordingEndpointSink {
        fn set_cached_local_dwn_endpoint<'a>(
            &'a self,
            endpoint: &'a str,
        ) -> LocalDwnEndpointSinkFuture<'a> {
            let accept = self.accept;
            Box::pin(async move {
                lock_unpoisoned(&self.endpoints).push(endpoint.to_string());
                accept
            })
        }
    }

    struct HookedStorage {
        inner: Arc<MemoryStorage>,
        session_reads: AtomicUsize,
        retry_reads: AtomicUsize,
        session_flip_at: Option<(usize, String)>,
        retry_inject_at: Option<(usize, String)>,
    }

    impl HookedStorage {
        fn new(
            inner: Arc<MemoryStorage>,
            session_flip_at: Option<(usize, String)>,
            retry_inject_at: Option<(usize, String)>,
        ) -> Self {
            Self {
                inner,
                session_reads: AtomicUsize::new(0),
                retry_reads: AtomicUsize::new(0),
                session_flip_at,
                retry_inject_at,
            }
        }
    }

    impl StorageAdapter for HookedStorage {
        fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
            Box::pin(async move {
                if key == STORAGE_KEY_SESSION {
                    let read = self.session_reads.fetch_add(1, Ordering::SeqCst) + 1;
                    if let Some((at, replacement)) = &self.session_flip_at {
                        if read == *at {
                            self.inner.set(key, replacement).await?;
                        }
                    }
                } else if key == STORAGE_KEY_REVOCATION_RETRY_CONTEXT {
                    let read = self.retry_reads.fetch_add(1, Ordering::SeqCst) + 1;
                    if let Some((at, value)) = &self.retry_inject_at {
                        if read == *at {
                            self.inner.set(key, value).await?;
                        }
                    }
                }
                self.inner.get(key).await
            })
        }

        fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
            self.inner.set(key, value)
        }

        fn remove<'a>(&'a self, key: &'a str) -> StorageFuture<'a, ()> {
            self.inner.remove(key)
        }

        fn clear(&self) -> StorageFuture<'_, ()> {
            self.inner.clear()
        }

        fn close(&self) -> StorageFuture<'_, ()> {
            self.inner.close()
        }
    }

    async fn store_local_dwn_pairing(storage: &MemoryStorage) {
        persist_local_dwn_pairing_record(
            storage,
            &LocalDwnPairingRecord {
                endpoint: "http://127.0.0.1:55500".to_string(),
                token: "pair-token".to_string(),
                paired_origin: "https://app.example".to_string(),
                local_node_id: None,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    }

    fn manager_options(fixture: &Fixture) -> AuthManagerOptions {
        AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        )
    }

    #[tokio::test]
    async fn restore_session_applies_passive_local_dwn_discovery_without_port_scan() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        store_local_dwn_pairing(&fixture.storage).await;
        persist_local_dwn_ejection_record(
            &fixture.storage,
            &LocalDwnEjectionRecord {
                endpoint: "http://127.0.0.1:55500".to_string(),
                completed_at: 1,
            },
        )
        .await
        .unwrap();
        fixture.vault.lock().await.unwrap();

        let transport = Arc::new(RestorableDwnTransport::new());
        transport.respond(
            "http://127.0.0.1:55500/info",
            200,
            json!({"server": "@enbox/dwn-server", "localNode": true}),
        );
        transport.respond(
            "http://127.0.0.1:55500/local/status",
            200,
            json!({"localNode": true, "paired": true}),
        );
        let sink = Arc::new(RecordingEndpointSink {
            accept: true,
            endpoints: Mutex::new(Vec::new()),
        });
        let mut options = manager_options(&fixture);
        options.local_dwn_transport = Some(transport.clone());
        options.local_dwn_endpoint_sink = Some(sink.clone());
        options.local_dwn_probe_timeout_ms = Some(250);
        let manager = AuthManager::create(options).await.unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));

        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert_eq!(
            *sink.endpoints.lock().unwrap(),
            vec!["http://127.0.0.1:55500".to_string()]
        );
        assert!(events
            .lock()
            .unwrap()
            .contains(&AuthEvent::LocalDwnAvailable {
                endpoint: "http://127.0.0.1:55500".to_string(),
                paired: true,
            }));
        let requests = transport.requests.lock().unwrap().clone();
        let urls: Vec<&str> = requests
            .iter()
            .map(|request| request.url.as_str())
            .collect();
        assert_eq!(
            urls,
            vec![
                "http://127.0.0.1:55500/info",
                "http://127.0.0.1:55500/local/status"
            ]
        );
        assert!(requests.iter().all(|request| request.timeout_ms == 250));
        assert!(read_local_dwn_pairing_record(&fixture.storage)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn restore_session_local_dwn_discovery_emits_unavailable_on_revoked_pairing() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        store_local_dwn_pairing(&fixture.storage).await;
        fixture.vault.lock().await.unwrap();

        let transport = Arc::new(RestorableDwnTransport::new());
        transport.respond(
            "http://127.0.0.1:55500/info",
            200,
            json!({"server": "@enbox/dwn-server", "localNode": true}),
        );
        transport.respond(
            "http://127.0.0.1:55500/local/status",
            401,
            json!({"error": "revoked"}),
        );
        let sink = Arc::new(RecordingEndpointSink {
            accept: true,
            endpoints: Mutex::new(Vec::new()),
        });
        let mut options = manager_options(&fixture);
        options.local_dwn_transport = Some(transport);
        options.local_dwn_endpoint_sink = Some(sink.clone());
        let manager = AuthManager::create(options).await.unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));

        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert!(sink.endpoints.lock().unwrap().is_empty());
        assert!(events
            .lock()
            .unwrap()
            .contains(&AuthEvent::LocalDwnUnavailable));
        assert!(read_local_dwn_pairing_record(&fixture.storage)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn restore_session_skips_stale_removal_when_persisted_snapshot_changed() {
        let fixture = fixture_with_vault(true).await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:missing", None, None)
            .await
            .unwrap();
        fixture.vault.lock().await.unwrap();
        let replacement = r#"{"connectedDid":"did:example:newer","revocations":[]}"#.to_string();
        let storage = Arc::new(HookedStorage::new(
            fixture.storage.clone(),
            Some((3, replacement.clone())),
            None,
        ));
        let mut options = manager_options(&fixture);
        options.storage = storage.clone();
        let manager = AuthManager::create(options).await.unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));
        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::SnapshotChanged);
        assert!(outcome.session.is_none());
        assert_eq!(
            storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            Some(replacement)
        );
        assert!(!events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, AuthEvent::SessionStart)));
    }

    #[tokio::test]
    async fn restore_session_skips_commit_when_restored_snapshot_changed() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        fixture.vault.lock().await.unwrap();
        let replacement = r#"{"connectedDid":"did:example:newer","revocations":[]}"#.to_string();
        let storage = Arc::new(HookedStorage::new(
            fixture.storage.clone(),
            Some((3, replacement.clone())),
            None,
        ));
        let mut options = manager_options(&fixture);
        options.storage = storage.clone();
        let manager = AuthManager::create(options).await.unwrap();
        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::SnapshotChanged);
        assert!(outcome.session.is_none());
        assert!(manager.session().is_none());
        assert_eq!(
            storage.get(STORAGE_KEY_SESSION).await.unwrap(),
            Some(replacement.clone())
        );
        assert_eq!(
            read_persisted_session(storage.as_ref())
                .await
                .unwrap()
                .unwrap()
                .connected_did,
            "did:example:newer"
        );
    }

    #[tokio::test]
    async fn restore_session_skips_commit_when_interrupted_disconnect_appears() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![crate::auth::RevocationEntry {
                grant_id: "g".to_string(),
                revocation_grant_id: "r".to_string(),
            }]),
        )
        .await
        .unwrap();
        let persisted_before = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap();
        fixture.vault.lock().await.unwrap();
        let retry_json = r#"[{"delegateDid":"did:example:delegate","connectedDid":"did:example:owner","revocations":[{"grantId":"g","revocationGrantId":"r"}]}]"#.to_string();
        let storage = Arc::new(HookedStorage::new(
            fixture.storage.clone(),
            None,
            Some((2, retry_json)),
        ));
        let mut options = manager_options(&fixture);
        options.storage = storage.clone();
        let manager = AuthManager::create(options).await.unwrap();
        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::SnapshotChanged);
        assert!(outcome.session.is_none());
        assert!(manager.session().is_none());
        assert_eq!(
            read_persisted_session(storage.as_ref()).await.unwrap(),
            persisted_before
        );
    }
}

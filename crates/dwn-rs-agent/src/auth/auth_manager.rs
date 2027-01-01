//! Headless auth manager over the vault, stores, and generic agent sessions.
//!
//! The manager owns auth state transitions, password resolution, session
//! lifetime, identity selection, and persisted session bindings. Private keys
//! and portable identities returned here are always key-free.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::agent::{
    normalize_dwn_endpoints, system_clock, AgentClock, AgentIdentityError, AgentIdentityResult,
    CredentialStore, IdentityMetadata, IdentityVault,
};
use crate::connect::client::VerifiedResponseAuthentication;
use crate::connect::status::{
    compute_connection_status, reconcile_connection_status_grants, ConnectionCheckOptions,
    ConnectionCheckResult, ConnectionState, ConnectionStatus, ConnectionStatusGrant,
    ConnectionStatusOptions,
};
use crate::connect::types::{ConnectRequest, ConnectRequestType, ConnectResponse};
use crate::connect::validate_grants::{
    validate_connect_grants, ValidateGrantsError, ValidatedGrant,
};
use crate::dwn::RemoteDwnTransport;
use crate::permissions::PermissionGrantEntry;
use crate::session::{
    AgentSession, AgentSessionIdentity, AgentSessionOwner, AgentSessionParams, SessionEndReason,
    SessionError, SessionRuntime,
};

use super::delegate_keys::DelegateKeyCleaner;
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
use super::registration::{
    load_validated_registration_tokens, normalize_registration_dids,
    normalize_registration_endpoints, persist_registration_tokens,
    resolve_provider_registration_token, validate_registration_token,
    validate_registration_tokens_map, DwnTenantRegistrationFailure, DwnTenantRegistrationOptions,
    DwnTenantRegistrationPair, DwnTenantRegistrationResult, TenantRegistrationOptions,
};
use super::remote_grants::{
    collect_added_modules, derive_sync_scope_from_grants, extract_session_revocations,
    EnsureIdentityOptionsRequest, RemoteGrantFetchRequest, RemoteGrantImportRequest,
    RemoteGrantSource, SyncRemoteGrantsOptions, SyncRemoteGrantsResult, SyncScopeController,
};
use super::revocation;
use super::session_state::{
    has_session_binding, merge_persisted_session_revocations, parse_revocation_retry_entries,
    persist_session_binding, read_persisted_session, read_revocation_retry_entries,
    stage_revocation_retry_entry, PendingSyncAction, PersistedSession, RetryEntry, RevocationEntry,
    SessionStateError,
};
use super::setup::{RegistrationTokenData, TenantRegistrationClient, REGISTRATION_TOKENS_KEY};
use super::storage::{
    StorageAdapter, StorageError, STORAGE_KEY_REVOCATION_RETRY_CONTEXT, STORAGE_KEY_SESSION,
};
use tokio::sync::watch;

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
    SessionCleanupFailed {
        error: SessionError,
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
    GrantsUpdated {
        connected_did: String,
        delegate_did: String,
        imported_count: usize,
        added_modules: Vec<String>,
    },
    ConnectionStatus {
        connect_session_id: Option<String>,
        connected_did: Option<String>,
        delegate_did: Option<String>,
        state: ConnectionState,
    },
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
    #[error("RegistrationOwnerError: DWN tenant registration requires a locally managed owner DID: '{did}'.")]
    RegistrationOwner { did: String },
    #[error("RegistrationTokenStorageError: {detail}")]
    RegistrationPersistence { detail: String },
    #[error("DwnTenantRegistrationError: {result}")]
    TenantRegistration {
        result: Box<DwnTenantRegistrationResult>,
    },
    #[error("AuthManagerRegistrationUnavailable: {detail}")]
    RegistrationUnavailable { detail: String },
    #[error(transparent)]
    ConnectGrants(#[from] ValidateGrantsError),
    #[error("AuthManagerConnectInvalid: {detail}")]
    ConnectInvalid { detail: String },
    #[error(transparent)]
    RemoteGrants(AgentIdentityError),
    #[error("AuthManagerRemoteGrantsUnavailable: {detail}")]
    RemoteGrantsUnavailable { detail: String },
    #[error("AuthManagerRemoteGrantsCancelled: {detail}")]
    RemoteGrantsCancelled { detail: String },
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
            Self::RegistrationOwner { .. } => "RegistrationOwnerError",
            Self::RegistrationPersistence { .. } => "RegistrationTokenStorageError",
            Self::TenantRegistration { .. } => "DwnTenantRegistrationError",
            Self::RegistrationUnavailable { .. } => "AuthManagerRegistrationUnavailable",
            Self::ConnectGrants(error) => error.code(),
            Self::ConnectInvalid { .. } => "AuthManagerConnectInvalid",
            Self::RemoteGrants(error) => error.code(),
            Self::RemoteGrantsUnavailable { .. } => "AuthManagerRemoteGrantsUnavailable",
            Self::RemoteGrantsCancelled { .. } => "AuthManagerRemoteGrantsCancelled",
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

/// Options for [`AuthManager::complete_connect`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CompleteConnectOptions {
    pub password: Option<String>,
}

impl CompleteConnectOptions {
    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            password: Some(password.into()),
        }
    }
}

impl fmt::Debug for CompleteConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompleteConnectOptions")
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

fn validate_completion_authentication(
    request: &ConnectRequest,
    provider_did: &str,
    authentication_proof: Option<&str>,
    witness: Option<VerifiedResponseAuthentication>,
) -> Result<(), AuthManagerError> {
    let invalid = |detail: &str| AuthManagerError::ConnectInvalid {
        detail: detail.to_string(),
    };
    match (&request.authentication, witness) {
        (None, None) => {
            if authentication_proof.is_some() {
                return Err(invalid(
                    "response carries an authenticationProof without an authentication request",
                ));
            }
            Ok(())
        }
        (None, Some(_)) => Err(invalid(
            "authentication witness supplied without an authentication request",
        )),
        (Some(_), None) => Err(invalid(
            "authentication proof verification is required for this request",
        )),
        (Some(authentication), Some(witness)) => {
            let verified = witness.verified();
            if verified.audience != authentication.audience
                || verified.challenge != authentication.challenge
                || verified.subject != provider_did
            {
                return Err(invalid(
                    "verified authentication does not match the request and provider",
                ));
            }
            if authentication_proof != Some(verified.proof.as_str()) {
                return Err(invalid(
                    "response authenticationProof does not match the verified proof",
                ));
            }
            Ok(())
        }
    }
}

/// An owned pending Connect attempt holding the lifecycle generation it began at.
pub struct PendingConnect<'a> {
    attempt: ConnectionAttempt<'a>,
}

impl fmt::Debug for PendingConnect<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingConnect")
            .field("generation", &self.attempt.generation)
            .finish()
    }
}

/// An owned pending refresh attempt bound to the current delegated session.
pub struct PendingRefresh<'a> {
    attempt: ConnectionAttempt<'a>,
    session: AgentSession,
    connected_did: String,
    delegate_did: String,
}

impl fmt::Debug for PendingRefresh<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingRefresh")
            .field("connected_did", &self.connected_did)
            .field("delegate_did", &self.delegate_did)
            .field("generation", &self.attempt.generation)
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
    pub registration_client: Option<Arc<dyn TenantRegistrationClient>>,
    pub remote_grant_source: Option<Arc<dyn RemoteGrantSource>>,
    pub remote_dwn_transport: Option<Arc<dyn RemoteDwnTransport>>,
    pub sync_scope_controller: Option<Arc<dyn SyncScopeController>>,
    pub clock: Option<AgentClock>,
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
            registration_client: None,
            remote_grant_source: None,
            remote_dwn_transport: None,
            sync_scope_controller: None,
            clock: None,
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
                "has_registration_client",
                &self.registration_client.is_some(),
            )
            .field(
                "has_remote_grant_source",
                &self.remote_grant_source.is_some(),
            )
            .field(
                "has_remote_dwn_transport",
                &self.remote_dwn_transport.is_some(),
            )
            .field(
                "has_sync_scope_controller",
                &self.sync_scope_controller.is_some(),
            )
            .field("has_custom_clock", &self.clock.is_some())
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
    last_connection_status_key: Option<String>,
}

type RemoteGrantSyncOutcome = Result<SyncRemoteGrantsResult, AuthManagerError>;

struct RemoteGrantFlight {
    outcome: watch::Sender<Option<RemoteGrantSyncOutcome>>,
}

impl RemoteGrantFlight {
    fn new() -> Self {
        let (outcome, _receiver) = watch::channel(None);
        Self { outcome }
    }

    fn publish(&self, result: RemoteGrantSyncOutcome) {
        self.outcome.send_replace(Some(result));
    }

    async fn wait(&self) -> RemoteGrantSyncOutcome {
        let mut receiver = self.outcome.subscribe();
        loop {
            if let Some(result) = receiver.borrow().clone() {
                return result;
            }
            if receiver.changed().await.is_err() {
                return Ok(SyncRemoteGrantsResult::default());
            }
        }
    }
}

#[derive(Default)]
struct RemoteGrantSyncState {
    in_flight: Option<(u64, Arc<RemoteGrantFlight>)>,
    last: Option<(u64, i64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegistrationPairOutcome {
    succeeded: bool,
    failure_code: Option<String>,
    failure_detail: Option<String>,
}

impl RegistrationPairOutcome {
    fn succeeded() -> Self {
        Self {
            succeeded: true,
            failure_code: None,
            failure_detail: None,
        }
    }

    fn failed(error: &AgentIdentityError) -> Self {
        Self {
            succeeded: false,
            failure_code: Some(error.code().to_string()),
            failure_detail: Some(error.detail().to_string()),
        }
    }

    fn failed_parts(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            succeeded: false,
            failure_code: Some(code.into()),
            failure_detail: Some(detail.into()),
        }
    }
}

struct RegistrationPairFlight {
    outcome: watch::Sender<Option<RegistrationPairOutcome>>,
}

impl RegistrationPairFlight {
    fn new() -> Self {
        let (outcome, _receiver) = watch::channel(None);
        Self { outcome }
    }

    fn publish(&self, outcome: RegistrationPairOutcome) {
        self.outcome.send_replace(Some(outcome));
    }

    async fn wait(&self) -> RegistrationPairOutcome {
        let mut receiver = self.outcome.subscribe();
        loop {
            if let Some(outcome) = receiver.borrow().clone() {
                return outcome;
            }
            if receiver.changed().await.is_err() {
                return RegistrationPairOutcome::failed_parts(
                    "RegistrationCancelled",
                    "registration was cancelled",
                );
            }
        }
    }
}

type RegistrationFlightMap = Arc<Mutex<BTreeMap<(String, String), Arc<RegistrationPairFlight>>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegistrationTokenStep {
    StoreWrite,
    CacheInsert,
}

#[cfg(test)]
struct RegistrationTokenStepGate {
    step: RegistrationTokenStep,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

struct RegistrationPairFlightGuard {
    flights: RegistrationFlightMap,
    key: (String, String),
    flight: Arc<RegistrationPairFlight>,
    completed: bool,
}

impl RegistrationPairFlightGuard {
    fn new(
        flights: RegistrationFlightMap,
        did: &str,
        endpoint: &str,
        flight: Arc<RegistrationPairFlight>,
    ) -> Self {
        Self {
            flights,
            key: (did.to_string(), endpoint.to_string()),
            flight,
            completed: false,
        }
    }

    fn complete(mut self, outcome: RegistrationPairOutcome) {
        self.completed = true;
        self.flight.publish(outcome);
        let mut flights = lock_unpoisoned(&self.flights);
        if flights
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
        {
            flights.remove(&self.key);
        }
    }
}

impl Drop for RegistrationPairFlightGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.flight.publish(RegistrationPairOutcome::failed_parts(
            "RegistrationCancelled",
            "registration was cancelled",
        ));
        let mut flights = lock_unpoisoned(&self.flights);
        if flights
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
        {
            flights.remove(&self.key);
        }
    }
}

struct RemoteGrantFlightGuard {
    state: Arc<Mutex<RemoteGrantSyncState>>,
    generation: u64,
    flight: Arc<RemoteGrantFlight>,
    completed: bool,
}

impl RemoteGrantFlightGuard {
    fn new(
        state: Arc<Mutex<RemoteGrantSyncState>>,
        generation: u64,
        flight: Arc<RemoteGrantFlight>,
    ) -> Self {
        Self {
            state,
            generation,
            flight,
            completed: false,
        }
    }

    fn complete(&mut self) {
        self.completed = true;
    }
}

impl Drop for RemoteGrantFlightGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.flight
            .publish(Err(AuthManagerError::RemoteGrantsCancelled {
                detail: "remote grant sync was cancelled".to_string(),
            }));
        let mut state = lock_unpoisoned(&self.state);
        if state
            .in_flight
            .as_ref()
            .is_some_and(|(in_flight_generation, in_flight)| {
                *in_flight_generation == self.generation && Arc::ptr_eq(in_flight, &self.flight)
            })
        {
            state.in_flight = None;
        }
    }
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
    registration_client: Option<Arc<dyn TenantRegistrationClient>>,
    remote_grant_source: Option<Arc<dyn RemoteGrantSource>>,
    remote_dwn_transport: Option<Arc<dyn RemoteDwnTransport>>,
    sync_scope_controller: Option<Arc<dyn SyncScopeController>>,
    clock: AgentClock,
    local_dwn_transport: Option<Arc<dyn LocalDwnTransport>>,
    local_dwn_endpoint_sink: Option<Arc<dyn LocalDwnEndpointSink>>,
    local_dwn_probe_timeout_ms: Option<u64>,
    registration_tokens: Mutex<BTreeMap<String, RegistrationTokenData>>,
    registration_token_write_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    registration_token_test_gate: Mutex<Option<Arc<RegistrationTokenStepGate>>>,
    registration_flights: RegistrationFlightMap,
    remote_grant_sync: Arc<Mutex<RemoteGrantSyncState>>,
    confirmed_remote_revocations: Mutex<Option<(u64, BTreeSet<String>)>>,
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

fn merge_refresh_revocations(
    new_revocations: &[RevocationEntry],
    old_revocations: &[RevocationEntry],
    expiry: &BTreeMap<String, chrono::DateTime<chrono::Utc>>,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<RevocationEntry> {
    let mut merged = new_revocations.to_vec();
    let mut grant_ids: BTreeSet<String> =
        merged.iter().map(|entry| entry.grant_id.clone()).collect();
    let mut revocation_ids: BTreeSet<String> = merged
        .iter()
        .map(|entry| entry.revocation_grant_id.clone())
        .collect();
    for old in old_revocations {
        if grant_ids.contains(&old.grant_id) || revocation_ids.contains(&old.revocation_grant_id) {
            continue;
        }
        if expiry
            .get(&old.grant_id)
            .is_some_and(|expires_at| *expires_at <= now)
        {
            continue;
        }
        grant_ids.insert(old.grant_id.clone());
        revocation_ids.insert(old.revocation_grant_id.clone());
        merged.push(old.clone());
    }
    merged
}

async fn restore_persisted_session(
    storage: &dyn StorageAdapter,
    previous: Option<&PersistedSession>,
    retry_context_before: Option<&str>,
) {
    match previous {
        Some(previous) => {
            let Ok(json) = serde_json::to_string(previous) else {
                return;
            };
            if storage.set(STORAGE_KEY_SESSION, &json).await.is_err() {
                return;
            }
        }
        None => {
            if storage.remove(STORAGE_KEY_SESSION).await.is_err() {
                return;
            }
        }
    }
    match retry_context_before {
        Some(value) => {
            let _ = storage
                .set(STORAGE_KEY_REVOCATION_RETRY_CONTEXT, value)
                .await;
        }
        None => {
            let _ = storage.remove(STORAGE_KEY_REVOCATION_RETRY_CONTEXT).await;
        }
    }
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
        let delegate_key_cleaner =
            options
                .delegate_key_cleaner
                .ok_or_else(|| AuthManagerError::InvalidOptions {
                    detail: "delegate_key_cleaner is required".to_string(),
                })?;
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
            registration_client: options.registration_client,
            remote_grant_source: options.remote_grant_source,
            remote_dwn_transport: options.remote_dwn_transport,
            sync_scope_controller: options.sync_scope_controller,
            clock: options.clock.unwrap_or_else(system_clock),
            local_dwn_transport: options.local_dwn_transport,
            local_dwn_endpoint_sink: options.local_dwn_endpoint_sink,
            local_dwn_probe_timeout_ms: options.local_dwn_probe_timeout_ms,
            registration_tokens: Mutex::new(BTreeMap::new()),
            registration_token_write_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            registration_token_test_gate: Mutex::new(None),
            registration_flights: Arc::new(Mutex::new(BTreeMap::new())),
            remote_grant_sync: Arc::new(Mutex::new(RemoteGrantSyncState::default())),
            confirmed_remote_revocations: Mutex::new(None),
            inner: Mutex::new(ManagerState {
                auth_state,
                session: None,
                pending_sync_actions: Vec::new(),
                is_connecting: false,
                shutting_down: false,
                shut_down: false,
                last_connection_status_key: None,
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

    /// Derives the current delegated Connect session status and optionally
    /// checks remote revocations. An expired or revoked status parks sync,
    /// clears caches, and reports the new state once for the still-current session.
    pub async fn check_connection(
        &self,
        options: ConnectionCheckOptions,
    ) -> Result<ConnectionCheckResult, AuthManagerError> {
        self.guard_shutdown()?;
        let none = || ConnectionCheckResult {
            status: ConnectionStatus {
                state: ConnectionState::None,
                connect_session_id: None,
                connected_did: None,
                delegate_did: None,
                expires_at: None,
                seconds_until_expiry: None,
            },
            parked: false,
            parking_pending: false,
            reported: false,
        };
        let Some(session) = self.current_session() else {
            return Ok(none());
        };
        if session.lifecycle().is_ended() {
            return Ok(none());
        }
        let Some(delegate) = session.delegate_did().map(str::to_string) else {
            return Ok(none());
        };
        let connected = session.did().to_string();
        let permissions = self.session_runtime.permissions.clone().ok_or_else(|| {
            AuthManagerError::RemoteGrantsUnavailable {
                detail: "permissions API is not configured".to_string(),
            }
        })?;
        let map_permissions_error = |error: crate::permissions::PermissionsError| {
            AuthManagerError::RemoteGrants(AgentIdentityError::new(error.code(), error.to_string()))
        };
        let owner_entries = permissions
            .fetch_grants(crate::permissions::FetchGrantsParams {
                author: delegate.clone(),
                target: connected.clone(),
                grantor: Some(connected.clone()),
                grantee: Some(delegate.clone()),
                module: None,
                remote: false,
                check_revoked: false,
            })
            .await
            .map_err(map_permissions_error)?;
        let delegate_entries = permissions
            .fetch_grants(crate::permissions::FetchGrantsParams {
                author: delegate.clone(),
                target: delegate.clone(),
                grantor: Some(connected.clone()),
                grantee: Some(delegate.clone()),
                module: None,
                remote: false,
                check_revoked: false,
            })
            .await
            .map_err(map_permissions_error)?;
        let local_active_owner_entries = permissions
            .fetch_grants(crate::permissions::FetchGrantsParams {
                author: delegate.clone(),
                target: connected.clone(),
                grantor: Some(connected.clone()),
                grantee: Some(delegate.clone()),
                module: None,
                remote: false,
                check_revoked: true,
            })
            .await
            .map_err(map_permissions_error)?;
        let local_active_owner_ids: BTreeSet<String> = local_active_owner_entries
            .iter()
            .map(|entry| entry.grant.id.clone())
            .collect();
        let mut revoked_ids: BTreeSet<String> = owner_entries
            .iter()
            .filter(|entry| !local_active_owner_ids.contains(&entry.grant.id))
            .map(|entry| entry.grant.id.clone())
            .collect();
        {
            let remembered = lock_unpoisoned(&self.confirmed_remote_revocations);
            if let Some((generation, ids)) = remembered.as_ref() {
                if *generation == session.generation() {
                    revoked_ids.extend(ids.iter().cloned());
                }
            }
        }
        if options.check_remote_revoked {
            let mut confirmed = Vec::new();
            for entry in &owner_entries {
                let revoked = permissions
                    .is_grant_revoked(crate::permissions::IsGrantRevokedParams {
                        author: delegate.clone(),
                        target: connected.clone(),
                        grant_record_id: entry.grant.id.clone(),
                        remote: true,
                    })
                    .await
                    .map_err(map_permissions_error)?;
                if revoked {
                    confirmed.push(entry.grant.id.clone());
                }
            }
            if !confirmed.is_empty() && self.is_session_current(&session) {
                let mut remembered = lock_unpoisoned(&self.confirmed_remote_revocations);
                match remembered.as_mut() {
                    Some((generation, ids)) if *generation == session.generation() => {
                        ids.extend(confirmed.iter().cloned());
                    }
                    _ => {
                        *remembered =
                            Some((session.generation(), confirmed.iter().cloned().collect()));
                    }
                }
            }
            revoked_ids.extend(confirmed);
        }
        let active_owner_ids: BTreeSet<String> = owner_entries
            .iter()
            .filter(|entry| !revoked_ids.contains(&entry.grant.id))
            .map(|entry| entry.grant.id.clone())
            .collect();
        let to_status_grants = |entries: &[PermissionGrantEntry]| -> Vec<ConnectionStatusGrant> {
            entries
                .iter()
                .map(|entry| ConnectionStatusGrant {
                    id: entry.grant.id.clone(),
                    grantor: entry.grant.grantor.clone(),
                    grantee: entry.grant.grantee.clone(),
                    date_expires: entry.grant.date_expires,
                    connect_session: entry.grant.connect_session.clone(),
                    revoked: false,
                })
                .collect()
        };
        let owner_status = to_status_grants(&owner_entries);
        let delegate_status = to_status_grants(&delegate_entries);
        let reconciled = reconcile_connection_status_grants(
            owner_status,
            &delegate_status,
            Some(&active_owner_ids),
        );
        let now = (self.clock)();
        let status = compute_connection_status(
            &reconciled,
            &ConnectionStatusOptions {
                expiring_soon_threshold_seconds: options.expiring_soon_threshold_seconds,
                now,
            },
        )
        .map_err(|error| AuthManagerError::ConnectInvalid {
            detail: error.to_string(),
        })?;
        let mut parked = false;
        let mut parking_pending = false;
        let mut reported = false;
        if matches!(
            status.state,
            ConnectionState::Expired | ConnectionState::Revoked
        ) && self.is_session_current(&session)
        {
            let mut park_error: Option<SessionError> = None;
            match session.sync() {
                Ok(sync) => match sync.park().await {
                    Ok(()) => parked = true,
                    Err(error) => park_error = Some(error),
                },
                Err(SessionError::Unavailable { capability: "sync" }) => {
                    parking_pending = true;
                }
                Err(error) => park_error = Some(error),
            }
            if self.is_session_current(&session) {
                if let Some(permissions) = &self.session_runtime.permissions {
                    permissions.clear();
                }
                self.delegate_key_cleaner
                    .clear_delegate_decryption_keys(&delegate);
                let key = format!(
                    "{}:{}:{}:{}",
                    session.generation(),
                    status.connect_session_id.as_deref().unwrap_or(""),
                    status.state.as_str(),
                    connected
                );
                let should_report = {
                    let mut inner = lock_unpoisoned(&self.inner);
                    if inner.last_connection_status_key.as_deref() == Some(key.as_str()) {
                        false
                    } else {
                        inner.last_connection_status_key = Some(key);
                        true
                    }
                };
                if should_report {
                    self.emit(AuthEvent::ConnectionStatus {
                        connect_session_id: status.connect_session_id.clone(),
                        connected_did: status.connected_did.clone(),
                        delegate_did: status.delegate_did.clone(),
                        state: status.state,
                    });
                    reported = true;
                }
            }
            if let Some(error) = park_error {
                return Err(error.into());
            }
        }
        Ok(ConnectionCheckResult {
            status,
            parked,
            parking_pending,
            reported,
        })
    }

    /// Begins a Connect approval attempt that will be completed with a wallet response.
    pub fn begin_connect(&self) -> Result<PendingConnect<'_>, AuthManagerError> {
        Ok(PendingConnect {
            attempt: self.begin_attempt()?,
        })
    }

    /// Completes a begun Connect attempt with the wallet's opened response.
    pub async fn complete_connect(
        &self,
        pending: PendingConnect<'_>,
        request: &ConnectRequest,
        response: ConnectResponse,
        authentication: Option<VerifiedResponseAuthentication>,
        options: CompleteConnectOptions,
    ) -> Result<AgentSession, AuthManagerError> {
        let PendingConnect { attempt } = pending;
        if !std::ptr::eq(attempt.manager, self) {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "pending Connect belongs to another manager".to_string(),
            });
        }
        self.assert_attempt_active(&attempt)?;
        if request
            .request_type
            .is_some_and(|request_type| request_type != ConnectRequestType::Connect)
        {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "Connect completion requires a connect request".to_string(),
            });
        }
        validate_completion_authentication(
            request,
            &response.provider_did,
            response.authentication_proof.as_deref(),
            authentication,
        )?;
        if request
            .expected_provider_did
            .as_deref()
            .is_some_and(|expected| expected != response.provider_did)
        {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "response providerDID does not match the expected provider".to_string(),
            });
        }
        if request
            .delegate_did
            .as_deref()
            .is_some_and(|delegate| delegate != response.delegate_did)
        {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "response delegateDID does not match the requested delegate".to_string(),
            });
        }
        let now = (self.clock)();
        let validated = validate_connect_grants(&response, &request.permission_requests, now)?;
        let provider_did = response.provider_did.clone();
        let delegate_did = response.delegate_did.clone();
        let revocations: Vec<RevocationEntry> = response
            .session_revocations
            .iter()
            .map(|mapping| RevocationEntry {
                grant_id: mapping.grant_id.clone(),
                revocation_grant_id: mapping.revocation_grant_id.clone(),
            })
            .collect();
        let portable = response.delegate_portable_did.clone();

        let _operations = self.operations.lock().await;
        self.assert_attempt_active(&attempt)?;
        let status = self.vault.status().await?;
        self.assert_attempt_active(&attempt)?;
        let is_first_launch = !status.initialized;
        let needs_unlock = is_first_launch || self.vault.is_locked().await;
        if needs_unlock {
            let password = self
                .resolve_password(options.password.as_deref(), is_first_launch)
                .await?;
            self.assert_attempt_active(&attempt)?;
            let unlock_result = if is_first_launch {
                self.vault
                    .initialize(password.as_str(), None, Vec::new())
                    .await
                    .map(|_| ())
            } else {
                self.vault.unlock(password.as_str()).await
            };
            if let Err(error) = unlock_result {
                self.on_auth_failure().await;
                return Err(error.into());
            }
            self.assert_attempt_active(&attempt)?;
        }
        let tenant = self.vault.get_did().await?.uri;
        let existing = self.identity_discovery.get(&tenant, &delegate_did).await?;
        let mut created_identity = false;
        let identity = match existing {
            Some(identity) => {
                if identity.connected_did.as_deref() != Some(provider_did.as_str()) {
                    return Err(AuthManagerError::ConnectInvalid {
                        detail: "stored delegate identity is bound to another owner".to_string(),
                    });
                }
                identity
            }
            None => {
                let Some(portable) = portable.as_ref() else {
                    return Err(AuthManagerError::ConnectInvalid {
                        detail: "first connect requires the delegate portable DID".to_string(),
                    });
                };
                let metadata = self
                    .identity_discovery
                    .import(&tenant, &provider_did, &delegate_did, "Default", portable)
                    .await?;
                created_identity = true;
                metadata
            }
        };
        self.finish_connect_import(
            &attempt,
            &tenant,
            &identity,
            &provider_did,
            &delegate_did,
            validated,
            revocations,
            created_identity,
        )
        .await
    }

    async fn cleanup_failed_first_connect(&self, tenant: &str, delegate_did: &str) {
        if self.current_session().is_some_and(|session| {
            !session.lifecycle().is_ended() && session.delegate_did() == Some(delegate_did)
        }) {
            return;
        }
        let binding_names_delegate = match read_persisted_session(self.storage.as_ref()).await {
            Ok(Some(session)) => session.delegate_did.as_deref() == Some(delegate_did),
            Ok(None) => false,
            Err(_) => true,
        };
        if binding_names_delegate {
            self.emit(AuthEvent::SessionCleanupFailed {
                error: SessionError::Cleanup {
                    operation: "restore persisted session binding",
                    target: delegate_did.to_string(),
                    detail: "binding still names the failed delegate; keeping its identity"
                        .to_string(),
                },
            });
            return;
        }
        if let Err(error) = self.identity_discovery.delete(tenant, delegate_did).await {
            self.emit(AuthEvent::SessionCleanupFailed {
                error: SessionError::Cleanup {
                    operation: "remove failed delegate identity",
                    target: delegate_did.to_string(),
                    detail: error.to_string(),
                },
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_connect_import(
        &self,
        attempt: &ConnectionAttempt<'_>,
        tenant: &str,
        identity: &IdentityMetadata,
        connected_did: &str,
        delegate_did: &str,
        validated: Vec<ValidatedGrant>,
        revocations: Vec<RevocationEntry>,
        created_identity: bool,
    ) -> Result<AgentSession, AuthManagerError> {
        let result = self
            .drive_connect_import(
                attempt,
                identity,
                connected_did,
                delegate_did,
                validated,
                revocations,
                created_identity,
            )
            .await;
        if result.is_err() && created_identity {
            self.cleanup_failed_first_connect(tenant, delegate_did)
                .await;
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn drive_connect_import(
        &self,
        attempt: &ConnectionAttempt<'_>,
        identity: &IdentityMetadata,
        connected_did: &str,
        delegate_did: &str,
        validated: Vec<ValidatedGrant>,
        revocations: Vec<RevocationEntry>,
        created_identity: bool,
    ) -> Result<AgentSession, AuthManagerError> {
        let source = self.remote_grant_source.clone().ok_or_else(|| {
            AuthManagerError::RemoteGrantsUnavailable {
                detail: "remote grant source is not configured".to_string(),
            }
        })?;
        self.assert_attempt_active(attempt)?;
        let grants: Vec<PermissionGrantEntry> = validated
            .into_iter()
            .map(|validated| PermissionGrantEntry {
                grant: validated.grant,
                message: validated.message,
            })
            .collect();
        source
            .import_grants(RemoteGrantImportRequest {
                connected_did: connected_did.to_string(),
                delegate_did: delegate_did.to_string(),
                grants,
            })
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        self.assert_attempt_active(attempt)?;

        let previous = read_persisted_session(self.storage.as_ref()).await?;
        let retry_context_before = self
            .storage
            .get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT)
            .await?;
        let previous_delegate = previous
            .as_ref()
            .and_then(|session| session.delegate_did.clone());
        let outcome = persist_session_binding(
            self.storage.as_ref(),
            connected_did,
            Some(delegate_did),
            Some(revocations),
        )
        .await?;
        if let Err(error) = self.assert_attempt_active(attempt) {
            restore_persisted_session(
                self.storage.as_ref(),
                previous.as_ref(),
                retry_context_before.as_deref(),
            )
            .await;
            return Err(error);
        }
        self.push_pending_sync_actions(outcome.pending_sync_actions);
        if previous_delegate
            .as_deref()
            .is_some_and(|previous| previous != delegate_did)
        {
            if let Some(previous) = previous_delegate.as_deref() {
                self.delegate_key_cleaner
                    .clear_delegate_decryption_keys(previous);
            }
        }

        let session_identity = AgentSessionIdentity {
            did_uri: connected_did.to_string(),
            name: identity.name.clone(),
            connected_did: identity.connected_did.clone(),
        };
        let session = self
            .commit_session_identity(
                session_identity.clone(),
                ResolvedIdentityDids {
                    connected_did: connected_did.to_string(),
                    delegate_did: Some(delegate_did.to_string()),
                },
            )
            .await?;
        if created_identity {
            self.emit(AuthEvent::IdentityAdded {
                identity: session_identity,
            });
        }
        Ok(session)
    }

    /// Begins a refresh of the active delegated Connect session.
    pub async fn begin_refresh(&self) -> Result<PendingRefresh<'_>, AuthManagerError> {
        let attempt = self.begin_attempt()?;
        let Some(session) = self.current_session() else {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh requires an active delegated session".to_string(),
            });
        };
        if session.lifecycle().is_ended() {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh requires an active session lifetime".to_string(),
            });
        }
        let Some(delegate_did) = session.delegate_did().map(str::to_string) else {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh requires an active delegated session".to_string(),
            });
        };
        let connected_did = session.did().to_string();
        let tenant = self.vault.get_did().await?.uri;
        let identity = self
            .identity_discovery
            .get(&tenant, &delegate_did)
            .await?
            .ok_or_else(|| AuthManagerError::ConnectInvalid {
                detail: "active delegate identity is not stored".to_string(),
            })?;
        if identity.connected_did.as_deref() != Some(connected_did.as_str()) {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "active delegate identity is bound to another owner".to_string(),
            });
        }
        Ok(PendingRefresh {
            attempt,
            session,
            connected_did,
            delegate_did,
        })
    }

    /// Completes a refresh with the wallet's opened response, replacing the session.
    pub async fn complete_refresh(
        &self,
        pending: PendingRefresh<'_>,
        request: &ConnectRequest,
        response: ConnectResponse,
        authentication: Option<VerifiedResponseAuthentication>,
    ) -> Result<AgentSession, AuthManagerError> {
        let PendingRefresh {
            attempt,
            session,
            connected_did,
            delegate_did,
        } = pending;
        if !std::ptr::eq(attempt.manager, self) {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "pending refresh belongs to another manager".to_string(),
            });
        }
        self.assert_attempt_active(&attempt)?;
        if !self.is_session_current(&session) {
            return Err(AuthManagerError::ConnectionInvalidated {
                detail: "Refresh was invalidated by a session lifecycle change.".to_string(),
            });
        }
        if request.request_type != Some(ConnectRequestType::Refresh) {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh requires a refresh request".to_string(),
            });
        }
        validate_completion_authentication(
            request,
            &response.provider_did,
            response.authentication_proof.as_deref(),
            authentication,
        )?;
        if request.delegate_did.as_deref() != Some(delegate_did.as_str()) {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh request delegate does not match the active delegate".to_string(),
            });
        }
        if request.expected_provider_did.as_deref() != Some(connected_did.as_str()) {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh request provider does not match the active owner".to_string(),
            });
        }
        if response.provider_did != connected_did {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh response provider does not match the active owner".to_string(),
            });
        }
        if response.delegate_did != delegate_did {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh response delegate does not match the active delegate".to_string(),
            });
        }
        if response
            .delegate_portable_did
            .as_ref()
            .is_some_and(|portable| portable.uri() != delegate_did)
        {
            return Err(AuthManagerError::ConnectInvalid {
                detail: "refresh response delegate DID does not match the active delegate"
                    .to_string(),
            });
        }
        let now = (self.clock)();
        let validated = validate_connect_grants(&response, &request.permission_requests, now)?;
        let revocations: Vec<RevocationEntry> = response
            .session_revocations
            .iter()
            .map(|mapping| RevocationEntry {
                grant_id: mapping.grant_id.clone(),
                revocation_grant_id: mapping.revocation_grant_id.clone(),
            })
            .collect();

        let _operations = self.operations.lock().await;
        self.assert_attempt_active(&attempt)?;
        if !self.is_session_current(&session) {
            return Err(AuthManagerError::ConnectionInvalidated {
                detail: "Refresh was invalidated by a session lifecycle change.".to_string(),
            });
        }
        let source = self.remote_grant_source.clone().ok_or_else(|| {
            AuthManagerError::RemoteGrantsUnavailable {
                detail: "remote grant source is not configured".to_string(),
            }
        })?;
        let entries: Vec<PermissionGrantEntry> = validated
            .into_iter()
            .map(|validated| PermissionGrantEntry {
                grant: validated.grant,
                message: validated.message,
            })
            .collect();
        let imported = source
            .import_grants(RemoteGrantImportRequest {
                connected_did: connected_did.clone(),
                delegate_did: delegate_did.clone(),
                grants: entries,
            })
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        self.assert_attempt_active(&attempt)?;
        if !self.is_session_current(&session) {
            return Err(AuthManagerError::ConnectionInvalidated {
                detail: "Refresh was invalidated by a session lifecycle change.".to_string(),
            });
        }
        if let Some(permissions) = &self.session_runtime.permissions {
            permissions.clear();
        }

        let previous = read_persisted_session(self.storage.as_ref()).await?;
        let retry_context_before = self
            .storage
            .get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT)
            .await?;
        let old_revocations = previous
            .as_ref()
            .filter(|persisted| {
                has_session_binding(
                    Some(persisted),
                    Some(connected_did.as_str()),
                    Some(delegate_did.as_str()),
                )
            })
            .map(|persisted| persisted.revocations.clone())
            .unwrap_or_default();
        let local = source
            .fetch_local_grants(RemoteGrantFetchRequest {
                connected_did: connected_did.clone(),
                delegate_did: delegate_did.clone(),
                check_revoked: false,
            })
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        let mut expiry = BTreeMap::new();
        for entry in local.iter().chain(imported.iter()) {
            expiry.insert(entry.grant.id.clone(), entry.grant.date_expires);
        }
        let merged = merge_refresh_revocations(&revocations, &old_revocations, &expiry, now);
        let outcome = persist_session_binding(
            self.storage.as_ref(),
            &connected_did,
            Some(&delegate_did),
            Some(merged),
        )
        .await?;
        if let Err(error) = self.assert_attempt_active(&attempt) {
            restore_persisted_session(
                self.storage.as_ref(),
                previous.as_ref(),
                retry_context_before.as_deref(),
            )
            .await;
            return Err(error);
        }
        if !self.is_session_current(&session) {
            restore_persisted_session(
                self.storage.as_ref(),
                previous.as_ref(),
                retry_context_before.as_deref(),
            )
            .await;
            return Err(AuthManagerError::ConnectionInvalidated {
                detail: "Refresh was invalidated by a session lifecycle change.".to_string(),
            });
        }
        self.push_pending_sync_actions(outcome.pending_sync_actions);
        let session_identity = session.identity().clone();
        let new_session = self
            .commit_session_identity(
                session_identity,
                ResolvedIdentityDids {
                    connected_did,
                    delegate_did: Some(delegate_did),
                },
            )
            .await?;
        Ok(new_session)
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
            let current = read_persisted_session(self.storage.as_ref()).await?;
            if let Some(entry) = find_interrupted_disconnect(current.as_ref(), &entries)? {
                self.storage.remove(STORAGE_KEY_SESSION).await?;
                self.delegate_key_cleaner
                    .clear_delegate_decryption_keys(&entry.delegate_did);
                interrupted = true;
            }
            self.run_revocation_pass().await;
            revocation_retry_pending = read_revocation_retry_entries(self.storage.as_ref())
                .await
                .map(|entries| !entries.is_empty())
                .unwrap_or(true);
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
        self.clear_registration_tokens_cache().await;
        let session = self.current_session();
        let did = session.as_ref().map(|session| session.did().to_string());
        let lock_result = self.sessions.lock().await;
        self.delegate_key_cleaner
            .clear_all_delegate_decryption_keys();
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
        self.clear_registration_tokens_cache().await;
        let session = self.current_session();
        let did = session.as_ref().map(|session| session.did().to_string());
        let delegate = session
            .as_ref()
            .and_then(|session| session.delegate_did().map(str::to_string));
        let _ = self.sessions.shutdown().await;
        let vault_lock_result = self.vault.lock().await;
        let _ = self.storage.close().await;
        self.clear_registration_tokens_cache().await;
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

    /// Registers exactly the requested managed owner DIDs at the requested
    /// DWN endpoints.
    pub async fn register_dwn_tenants(
        &self,
        request: DwnTenantRegistrationOptions,
        registration: TenantRegistrationOptions,
    ) -> Result<DwnTenantRegistrationResult, AuthManagerError> {
        self.guard_shutdown()?;
        let dids = normalize_registration_dids(&request.dids)
            .map_err(|detail| AuthManagerError::InvalidOptions { detail })?;
        let endpoints = normalize_registration_endpoints(&request.dwn_endpoints)
            .map_err(|detail| AuthManagerError::InvalidOptions { detail })?;
        let generation = self.generation.load(Ordering::Acquire);
        self.ensure_registration_active(generation).await?;
        let tenant = self.vault.get_did().await?.uri;
        self.ensure_registration_active(generation).await?;
        for did in &dids {
            if did == &tenant {
                continue;
            }
            let identity = self.identity_discovery.get(&tenant, did).await?;
            self.ensure_registration_active(generation).await?;
            let is_owner = identity
                .is_some_and(|identity| identity.uri == *did && identity.connected_did.is_none());
            if !is_owner {
                return Err(AuthManagerError::RegistrationOwner { did: did.clone() });
            }
        }
        let client = self.registration_client.clone().ok_or_else(|| {
            AuthManagerError::RegistrationUnavailable {
                detail: "tenant registration client is not configured".to_string(),
            }
        })?;
        let credential_store = self.session_runtime.credentials.clone();
        let mut tokens: BTreeMap<String, RegistrationTokenData> = if registration.persist_tokens {
            if let Some(store) = credential_store.as_deref() {
                let stored = load_validated_registration_tokens(store)
                    .await
                    .map_err(|error| AuthManagerError::RegistrationPersistence {
                        detail: error.to_string(),
                    })?;
                self.ensure_registration_active(generation).await?;
                stored
            } else {
                lock_unpoisoned(&self.registration_tokens).clone()
            }
        } else {
            let mut tokens = lock_unpoisoned(&self.registration_tokens).clone();
            let seeds = validate_registration_tokens_map(&registration.registration_tokens)
                .map_err(|error| AuthManagerError::RegistrationPersistence {
                    detail: error.to_string(),
                })?;
            for (endpoint, token) in seeds {
                tokens.entry(endpoint).or_insert(token);
            }
            tokens
        };
        *lock_unpoisoned(&self.registration_tokens) = tokens.clone();

        struct ReservedRegistrationPair {
            did: String,
            endpoint: String,
            flight: Arc<RegistrationPairFlight>,
            guard: Option<RegistrationPairFlightGuard>,
        }

        let mut reservations = Vec::new();
        {
            let mut flights = lock_unpoisoned(&self.registration_flights);
            for endpoint in &endpoints {
                for did in &dids {
                    let key = (did.clone(), endpoint.clone());
                    if let Some(existing) = flights.get(&key).cloned() {
                        reservations.push(ReservedRegistrationPair {
                            did: did.clone(),
                            endpoint: endpoint.clone(),
                            flight: existing,
                            guard: None,
                        });
                    } else {
                        let flight = Arc::new(RegistrationPairFlight::new());
                        flights.insert(key, flight.clone());
                        reservations.push(ReservedRegistrationPair {
                            did: did.clone(),
                            endpoint: endpoint.clone(),
                            guard: Some(RegistrationPairFlightGuard::new(
                                self.registration_flights.clone(),
                                did,
                                endpoint,
                                flight.clone(),
                            )),
                            flight,
                        });
                    }
                }
            }
        }

        let now_ms = (self.clock)().timestamp_millis();
        for endpoint in &endpoints {
            let owned_indices: Vec<usize> = reservations
                .iter()
                .enumerate()
                .filter(|(_, reserved)| &reserved.endpoint == endpoint && reserved.guard.is_some())
                .map(|(index, _)| index)
                .collect();
            if owned_indices.is_empty() {
                continue;
            }
            let complete_owned =
                |reservations: &mut Vec<ReservedRegistrationPair>,
                 outcome: RegistrationPairOutcome| {
                    for index in &owned_indices {
                        if let Some(guard) = reservations[*index].guard.take() {
                            guard.complete(outcome.clone());
                        }
                    }
                };
            let server_info = match client.server_info(endpoint).await {
                Ok(server_info) => {
                    self.ensure_registration_active(generation).await?;
                    server_info
                }
                Err(error) => {
                    self.ensure_registration_active(generation).await?;
                    complete_owned(&mut reservations, RegistrationPairOutcome::failed(&error));
                    continue;
                }
            };
            if server_info.registration_requirements.is_empty() {
                complete_owned(&mut reservations, RegistrationPairOutcome::succeeded());
                continue;
            }
            let has_provider_auth = server_info
                .registration_requirements
                .iter()
                .any(|requirement| requirement == "provider-auth-v0")
                && server_info.provider_auth.is_some();
            let has_proof_of_work = server_info
                .registration_requirements
                .iter()
                .any(|requirement| requirement == "proof-of-work-sha256-v0");
            if !has_provider_auth && !has_proof_of_work {
                let error = AgentIdentityError::new(
                    "UnsupportedRegistrationMethod",
                    format!("DWN '{endpoint}' advertises no supported tenant registration method."),
                );
                complete_owned(&mut reservations, RegistrationPairOutcome::failed(&error));
                continue;
            }
            let existing_token = tokens.get(endpoint).cloned();
            let assert_active = || self.registration_assert_active(generation);
            let token = match resolve_provider_registration_token(
                client.as_ref(),
                endpoint,
                &server_info,
                existing_token.as_ref(),
                &registration,
                now_ms,
                &assert_active,
            )
            .await
            {
                Ok(token) => {
                    self.ensure_registration_active(generation).await?;
                    token
                }
                Err(error) => {
                    if error.code() == "AuthManagerLifecycleChanged" {
                        return Err(AuthManagerError::LifecycleChanged {
                            detail: error.detail().to_string(),
                        });
                    }
                    self.ensure_registration_active(generation).await?;
                    complete_owned(&mut reservations, RegistrationPairOutcome::failed(&error));
                    continue;
                }
            };
            if let Some(token) = &token {
                if tokens.get(endpoint) != Some(token) {
                    tokens.insert(endpoint.clone(), token.clone());
                    tokens = self
                        .persist_registration_token_update(
                            generation,
                            endpoint,
                            token,
                            registration.persist_tokens,
                            credential_store.as_deref(),
                        )
                        .await?;
                    self.ensure_registration_active(generation).await?;
                }
            }
            for index in &owned_indices {
                let did = reservations[*index].did.clone();
                let outcome = if let Some(token) = &token {
                    client
                        .register_tenant_with_token(endpoint, &did, &token.registration_token)
                        .await
                } else {
                    client.register_tenant(endpoint, &did).await
                };
                self.ensure_registration_active(generation).await?;
                let pair_outcome = match outcome {
                    Ok(()) => RegistrationPairOutcome::succeeded(),
                    Err(error) => RegistrationPairOutcome::failed(&error),
                };
                if let Some(guard) = reservations[*index].guard.take() {
                    guard.complete(pair_outcome);
                }
            }
        }

        let mut result = DwnTenantRegistrationResult::default();
        for reserved in reservations {
            self.ensure_registration_active(generation).await?;
            let outcome = reserved.flight.wait().await;
            if outcome.succeeded {
                result.registered.push(DwnTenantRegistrationPair {
                    did: reserved.did,
                    endpoint: reserved.endpoint,
                });
            } else {
                result.failed.push(DwnTenantRegistrationFailure {
                    did: reserved.did,
                    endpoint: reserved.endpoint,
                    code: outcome
                        .failure_code
                        .unwrap_or_else(|| "RegistrationFailed".to_string()),
                    detail: outcome.failure_detail.unwrap_or_default(),
                });
            }
        }
        self.ensure_registration_active(generation).await?;
        let callback_tokens = if registration.persist_tokens {
            if let Some(store) = credential_store.as_deref() {
                let stored = load_validated_registration_tokens(store)
                    .await
                    .map_err(|error| AuthManagerError::RegistrationPersistence {
                        detail: error.to_string(),
                    })?;
                self.ensure_registration_active(generation).await?;
                stored
            } else {
                lock_unpoisoned(&self.registration_tokens).clone()
            }
        } else {
            lock_unpoisoned(&self.registration_tokens).clone()
        };
        if let Some(callback) = &registration.on_registration_tokens {
            self.ensure_registration_active(generation).await?;
            callback(callback_tokens).await.map_err(|error| {
                AuthManagerError::RegistrationPersistence {
                    detail: error.to_string(),
                }
            })?;
            self.ensure_registration_active(generation).await?;
        }
        if !result.failed.is_empty() {
            return Err(AuthManagerError::TenantRegistration {
                result: Box::new(result),
            });
        }
        Ok(result)
    }

    fn registration_active(&self, generation: u64) -> bool {
        self.generation.load(Ordering::Acquire) == generation && !self.is_shutting_down_or_down()
    }

    fn registration_lifecycle_error() -> AuthManagerError {
        AuthManagerError::LifecycleChanged {
            detail: "DWN registration was invalidated by a session lifecycle change.".to_string(),
        }
    }

    fn registration_assert_active(&self, generation: u64) -> AgentIdentityResult<()> {
        if self.registration_active(generation) {
            Ok(())
        } else {
            Err(AgentIdentityError::new(
                "AuthManagerLifecycleChanged",
                "DWN registration was invalidated by a session lifecycle change.",
            ))
        }
    }

    async fn ensure_registration_active(&self, generation: u64) -> Result<(), AuthManagerError> {
        if !self.registration_active(generation) {
            return Err(Self::registration_lifecycle_error());
        }
        if self.vault.is_locked().await {
            return Err(AuthManagerError::VaultLocked {
                detail: "DWN tenant registration requires an unlocked vault.".to_string(),
            });
        }
        Ok(())
    }

    async fn persist_registration_token_update(
        &self,
        generation: u64,
        endpoint: &str,
        token: &RegistrationTokenData,
        persist_tokens: bool,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<BTreeMap<String, RegistrationTokenData>, AuthManagerError> {
        let persistence_error =
            |error: AgentIdentityError| AuthManagerError::RegistrationPersistence {
                detail: error.to_string(),
            };
        if !self.registration_active(generation) {
            return Err(Self::registration_lifecycle_error());
        }
        let _write_guard = self.registration_token_write_lock.lock().await;
        if !self.registration_active(generation) {
            return Err(Self::registration_lifecycle_error());
        }
        if !persist_tokens {
            if !self.registration_active(generation) {
                return Err(Self::registration_lifecycle_error());
            }
            self.pause_registration_token_step(RegistrationTokenStep::CacheInsert)
                .await;
            if !self.registration_active(generation) {
                return Err(Self::registration_lifecycle_error());
            }
            let mut cache = lock_unpoisoned(&self.registration_tokens);
            if cache.get(endpoint) != Some(token) {
                cache.insert(endpoint.to_string(), token.clone());
            }
            return Ok(cache.clone());
        }
        if let Some(store) = credential_store {
            let mut stored = load_validated_registration_tokens(store)
                .await
                .map_err(persistence_error)?;
            if !self.registration_active(generation) {
                return Err(Self::registration_lifecycle_error());
            }
            if stored.get(endpoint) != Some(token) {
                validate_registration_token(token).map_err(persistence_error)?;
                stored.insert(endpoint.to_string(), token.clone());
                if !self.registration_active(generation) {
                    return Err(Self::registration_lifecycle_error());
                }
                self.pause_registration_token_step(RegistrationTokenStep::StoreWrite)
                    .await;
                if !self.registration_active(generation) {
                    return Err(Self::registration_lifecycle_error());
                }
                persist_registration_tokens(store, &stored)
                    .await
                    .map_err(persistence_error)?;
                if !self.registration_active(generation) {
                    return Err(Self::registration_lifecycle_error());
                }
            }
            if !self.registration_active(generation) {
                return Err(Self::registration_lifecycle_error());
            }
            self.pause_registration_token_step(RegistrationTokenStep::CacheInsert)
                .await;
            if !self.registration_active(generation) {
                return Err(Self::registration_lifecycle_error());
            }
            let mut cache = lock_unpoisoned(&self.registration_tokens);
            for (cached_endpoint, cached_token) in &stored {
                cache.insert(cached_endpoint.clone(), cached_token.clone());
            }
            return Ok(stored);
        }
        if !self.registration_active(generation) {
            return Err(Self::registration_lifecycle_error());
        }
        self.pause_registration_token_step(RegistrationTokenStep::CacheInsert)
            .await;
        if !self.registration_active(generation) {
            return Err(Self::registration_lifecycle_error());
        }
        let mut cache = lock_unpoisoned(&self.registration_tokens);
        if cache.get(endpoint) != Some(token) {
            cache.insert(endpoint.to_string(), token.clone());
        }
        Ok(cache.clone())
    }

    #[cfg(test)]
    async fn pause_registration_token_step(&self, step: RegistrationTokenStep) {
        let gate = lock_unpoisoned(&self.registration_token_test_gate).clone();
        if let Some(gate) = gate {
            if gate.step == step {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
        }
    }

    #[cfg(not(test))]
    async fn pause_registration_token_step(&self, _step: RegistrationTokenStep) {}

    async fn clear_registration_tokens_cache(&self) {
        let _write_guard = self.registration_token_write_lock.lock().await;
        lock_unpoisoned(&self.registration_tokens).clear();
    }

    /// Synchronizes out-of-band remote grants for the active delegated session.
    pub async fn sync_remote_grants(
        &self,
        options: SyncRemoteGrantsOptions,
    ) -> Result<SyncRemoteGrantsResult, AuthManagerError> {
        self.guard_shutdown()?;
        let Some(session) = self.current_session() else {
            return Ok(SyncRemoteGrantsResult::default());
        };
        let (Some(connected), Some(delegate)) = (
            Some(session.did().to_string()),
            session.delegate_did().map(str::to_string),
        ) else {
            return Ok(SyncRemoteGrantsResult::default());
        };
        if session.lifecycle().is_ended() {
            return Ok(SyncRemoteGrantsResult::default());
        }
        let generation = session.generation();
        let flight = 'sync: loop {
            let existing = {
                let state = lock_unpoisoned(&self.remote_grant_sync);
                state
                    .in_flight
                    .as_ref()
                    .filter(|(generation, _)| *generation == session.generation())
                    .map(|(_, flight)| flight.clone())
            };
            if let Some(existing) = existing {
                if !options.force {
                    return existing.wait().await;
                }
                let _ = existing.wait().await;
                if !self.is_session_current(&session) {
                    return Ok(SyncRemoteGrantsResult::default());
                }
                let next = {
                    let state = lock_unpoisoned(&self.remote_grant_sync);
                    state
                        .in_flight
                        .as_ref()
                        .filter(|(generation, _)| *generation == session.generation())
                        .map(|(_, flight)| flight.clone())
                };
                if let Some(next) = next {
                    return next.wait().await;
                }
                continue 'sync;
            }
            if !options.force && options.cooldown_ms > 0 {
                let now_ms = (self.clock)().timestamp_millis();
                let cooldown_ms = i64::try_from(options.cooldown_ms).unwrap_or(i64::MAX);
                let throttled = {
                    let state = lock_unpoisoned(&self.remote_grant_sync);
                    state.last.is_some_and(|(last_generation, at)| {
                        last_generation == generation && now_ms.saturating_sub(at) < cooldown_ms
                    })
                };
                if throttled {
                    return Ok(SyncRemoteGrantsResult::default());
                }
            }
            let (existing, new_flight) = {
                let mut state = lock_unpoisoned(&self.remote_grant_sync);
                if let Some(existing) = state
                    .in_flight
                    .as_ref()
                    .filter(|(in_flight_generation, _)| *in_flight_generation == generation)
                    .map(|(_, flight)| flight.clone())
                {
                    (Some(existing), None)
                } else {
                    let flight = Arc::new(RemoteGrantFlight::new());
                    state.in_flight = Some((generation, flight.clone()));
                    (None, Some(flight))
                }
            };
            if let Some(existing) = existing {
                if !options.force {
                    return existing.wait().await;
                }
                continue 'sync;
            }
            break 'sync new_flight.unwrap();
        };

        let mut flight_guard =
            RemoteGrantFlightGuard::new(self.remote_grant_sync.clone(), generation, flight.clone());
        let result = self
            .run_remote_grant_sync(&session, &connected, &delegate)
            .await;
        flight.publish(result.clone());
        flight_guard.complete();
        {
            let mut state = lock_unpoisoned(&self.remote_grant_sync);
            if state
                .in_flight
                .as_ref()
                .is_some_and(|(in_flight_generation, in_flight)| {
                    *in_flight_generation == generation && Arc::ptr_eq(in_flight, &flight)
                })
            {
                state.in_flight = None;
            }
        }
        let mut event = None;
        if let Ok(result) = &result {
            if self.is_session_current(&session) {
                let now_ms = (self.clock)().timestamp_millis();
                lock_unpoisoned(&self.remote_grant_sync).last = Some((generation, now_ms));
                if result.imported_count > 0 {
                    event = Some(AuthEvent::GrantsUpdated {
                        connected_did: connected,
                        delegate_did: delegate,
                        imported_count: result.imported_count,
                        added_modules: result.added_modules.clone(),
                    });
                }
            }
        }
        if let Some(event) = event {
            self.emit(event);
        }
        result
    }

    fn is_session_current(&self, session: &AgentSession) -> bool {
        let inner = lock_unpoisoned(&self.inner);
        if inner.shutting_down || inner.shut_down || session.lifecycle().is_ended() {
            return false;
        }
        inner.session.as_ref().is_some_and(|current| {
            current.generation() == session.generation()
                && current.did() == session.did()
                && current.delegate_did() == session.delegate_did()
        })
    }

    async fn run_remote_grant_sync(
        &self,
        session: &AgentSession,
        connected: &str,
        delegate: &str,
    ) -> Result<SyncRemoteGrantsResult, AuthManagerError> {
        let source = self.remote_grant_source.clone().ok_or_else(|| {
            AuthManagerError::RemoteGrantsUnavailable {
                detail: "remote grant source is not configured".to_string(),
            }
        })?;
        let fetch_request = RemoteGrantFetchRequest {
            connected_did: connected.to_string(),
            delegate_did: delegate.to_string(),
            check_revoked: false,
        };
        let remote_entries = source
            .fetch_remote_grants(fetch_request.clone())
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        if !self.is_session_current(session) {
            return Ok(SyncRemoteGrantsResult::default());
        }
        if remote_entries.is_empty() {
            return Ok(SyncRemoteGrantsResult::default());
        }
        let local_entries = source
            .fetch_local_grants(fetch_request.clone())
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        if !self.is_session_current(session) {
            return Ok(SyncRemoteGrantsResult::default());
        }
        let local_grant_ids: BTreeSet<String> = local_entries
            .iter()
            .map(|entry| entry.grant.id.clone())
            .collect();
        let now_ms = (self.clock)().timestamp_millis();
        let mut seen_remote_ids = BTreeSet::new();
        let mut candidates = Vec::new();
        for entry in remote_entries {
            if local_grant_ids.contains(&entry.grant.id)
                || !seen_remote_ids.insert(entry.grant.id.clone())
            {
                continue;
            }
            if entry.grant.grantor != connected || entry.grant.grantee != delegate {
                continue;
            }
            if entry.grant.date_expires.timestamp_millis() <= now_ms {
                continue;
            }
            if !entry
                .message
                .encoded_data()
                .is_some_and(|data| !data.is_empty())
            {
                continue;
            }
            candidates.push(entry);
        }
        if candidates.is_empty() {
            return Ok(SyncRemoteGrantsResult::default());
        }

        if !self.is_session_current(session) {
            return Ok(SyncRemoteGrantsResult::default());
        }
        let imported = source
            .import_grants(RemoteGrantImportRequest {
                connected_did: connected.to_string(),
                delegate_did: delegate.to_string(),
                grants: candidates,
            })
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        if !self.is_session_current(session) {
            return Ok(SyncRemoteGrantsResult::default());
        }
        if imported.is_empty() {
            return Ok(SyncRemoteGrantsResult::default());
        }
        if let Some(permissions) = &self.session_runtime.permissions {
            permissions.clear();
        }
        let mut known_grant_ids = local_grant_ids;
        for entry in &imported {
            known_grant_ids.insert(entry.grant.id.clone());
        }
        let revocations = extract_session_revocations(&imported, &known_grant_ids);
        let added_revocations = merge_persisted_session_revocations(
            self.storage.as_ref(),
            connected,
            delegate,
            &revocations,
        )
        .await?;
        if !self.is_session_current(session) {
            return Ok(SyncRemoteGrantsResult::default());
        }
        let active_entries = source
            .fetch_local_grants(RemoteGrantFetchRequest {
                check_revoked: true,
                ..fetch_request
            })
            .await
            .map_err(AuthManagerError::RemoteGrants)?;
        if !self.is_session_current(session) {
            return Ok(SyncRemoteGrantsResult::default());
        }
        let now_ms = (self.clock)().timestamp_millis();
        let scope =
            derive_sync_scope_from_grants(active_entries.iter().map(|entry| &entry.grant), now_ms);
        let mut sync_scope_updated = false;
        if !scope.is_empty() {
            if let Some(controller) = &self.sync_scope_controller {
                if !self.is_session_current(session) {
                    return Ok(SyncRemoteGrantsResult::default());
                }
                sync_scope_updated = controller
                    .ensure_identity_options(EnsureIdentityOptionsRequest {
                        connected_did: connected.to_string(),
                        delegate_did: delegate.to_string(),
                        modules: scope,
                    })
                    .await
                    .map_err(AuthManagerError::RemoteGrants)?;
                if !self.is_session_current(session) {
                    return Ok(SyncRemoteGrantsResult::default());
                }
            }
        }
        Ok(SyncRemoteGrantsResult {
            imported_count: imported.len(),
            added_modules: collect_added_modules(&imported),
            added_revocations,
            sync_scope_updated,
        })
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
            self.emit(AuthEvent::SessionCleanupFailed { error });
        }
        lock_unpoisoned(&self.inner).session = Some(start.session.clone());
        self.set_state(AuthState::Connected);
        Ok(start.session)
    }

    async fn disconnect_inner(&self, options: &DisconnectOptions) -> Result<(), AuthManagerError> {
        self.clear_registration_tokens_cache().await;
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

        let journal_ready = match self
            .persist_disconnect_teardown(connected.as_deref(), delegate.as_deref())
            .await
        {
            Ok(_) => true,
            Err(error) => {
                if !options.clear_storage {
                    stored_error = Some(error);
                }
                false
            }
        };
        if let Some(delegate) = &delegate {
            self.delegate_key_cleaner
                .clear_delegate_decryption_keys(delegate);
        }
        self.clear_registration_tokens_cache().await;
        lock_unpoisoned(&self.inner).session = None;
        let next = self.vault_state().await;
        self.set_state(next);
        if let Some(did) = did {
            self.emit(AuthEvent::SessionEnd { did });
        }

        if journal_ready {
            self.run_revocation_pass().await;
        }
        if options.clear_storage {
            if let Err(error) = self.storage.clear().await {
                stored_error = Some(error.into());
            }
            if let Some(store) = self.session_runtime.credentials.as_deref() {
                let _ = store.delete(REGISTRATION_TOKENS_KEY).await;
            }
        }
        if let Some(delegate) = &delegate {
            let has_pending = match read_revocation_retry_entries(self.storage.as_ref()).await {
                Ok(entries) => entries.iter().any(|entry| entry.delegate_did == *delegate),
                Err(_) => true,
            };
            if options.clear_storage || !has_pending {
                self.retire_delegate_best_effort(delegate, &mut pending)
                    .await;
            }
        }
        if !pending.is_empty() {
            self.push_pending_sync_actions(pending);
        }
        if let Some(error) = first_error.take() {
            return Err(error);
        }
        if let Some(error) = stored_error {
            return Err(error);
        }
        Ok(())
    }

    async fn run_revocation_pass(&self) {
        if self.vault.is_locked().await {
            return;
        }
        let Some(permissions) = self.session_runtime.permissions.clone() else {
            return;
        };
        let now = (self.clock)();
        if let Ok(outcome) = revocation::retry_pending_revocations(
            self.storage.as_ref(),
            Some(permissions.as_ref()),
            self.remote_dwn_transport.as_deref(),
            now,
        )
        .await
        {
            self.retire_settled_delegates(outcome.settled_delegates)
                .await;
        }
    }

    async fn retire_settled_delegates(&self, delegates: Vec<String>) {
        let mut pending = Vec::new();
        for delegate in delegates {
            self.retire_delegate_best_effort(&delegate, &mut pending)
                .await;
        }
        self.push_pending_sync_actions(pending);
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
        AgentClock, AgentIdentityFuture, CredentialStore, DeterministicDidJwkProvider, DidMetadata,
        MemorySecretStore, PortableDid, PortableIdentity,
    };
    use crate::auth::setup::{
        DwnServerInfo, ProviderAuthConfig, RegistrationTokenData, SetupFuture,
        TenantRegistrationClient, REGISTRATION_TOKENS_KEY,
    };
    use crate::auth::{
        load_validated_registration_tokens, persist_local_dwn_ejection_record,
        persist_local_dwn_pairing_record, persist_registration_tokens,
        read_local_dwn_pairing_record, LocalDwnEjectionRecord, LocalDwnEndpointSink,
        LocalDwnEndpointSinkFuture, LocalDwnGetRequest, LocalDwnHttpResponse,
        LocalDwnPairingRecord, LocalDwnTransport, LocalDwnTransportError, LocalDwnTransportFuture,
        MemoryStorage, ProviderAuthCallback, ProviderAuthResult, RegistrationTokensCallback,
        RemoteGrantsFuture, StorageAdapter, StorageFuture, SyncScopeFuture, SyncScopeModules,
    };
    use crate::delegate_decryption::DelegateDecryptionKeyCache;
    use crate::dwn::{
        DwnEndpointError, DwnFuture, DwnRequest, DwnResponse, DwnTransportError, RemoteDwnTransport,
    };
    use crate::permissions::{
        DataEncodedRecord, PermissionFuture, PermissionGrantEntry, PermissionQuery,
        PermissionRecordBackend, PermissionRecordRead, PermissionWrite, PermissionWriteOutcome,
    };
    use crate::stores::{
        AgentDataStore, DwnStatus, InMemoryDidStore, InMemoryIdentityStore, InMemoryKeyStore,
        SetOptions, KEY_URI_PREFIX_JWK,
    };
    use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
    use chrono::{DateTime, Utc};
    use dwn_rs_core::permissions::{
        ContextId, MessagesScope, PermissionGrant, PermissionScope, RecordsMethod, RecordsScope,
        RecordsSelector, PERMISSIONS_MODULE_URI,
    };
    use dwn_rs_core::replies::Status;
    use serde_json::json;
    use std::sync::atomic::{AtomicI64, AtomicUsize};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Notify;

    use crate::agent::RECOVERY_PHRASE;
    use crate::auth::RemoteIdentityPullFuture;

    const PASSWORD: &str = "correct horse battery staple";
    const TENANT_FALLBACK: &str = "did:example:agent";

    struct RecordingCleaner {
        cleared: Mutex<Vec<String>>,
        cleared_all: AtomicUsize,
    }

    impl RecordingCleaner {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                cleared: Mutex::new(Vec::new()),
                cleared_all: AtomicUsize::new(0),
            })
        }

        fn cleared(&self) -> Vec<String> {
            lock_unpoisoned(&self.cleared).clone()
        }

        fn cleared_all(&self) -> usize {
            self.cleared_all.load(Ordering::SeqCst)
        }
    }

    impl DelegateKeyCleaner for RecordingCleaner {
        fn clear_delegate_decryption_keys(&self, delegate_did: &str) {
            lock_unpoisoned(&self.cleared).push(delegate_did.to_string());
        }

        fn clear_all_delegate_decryption_keys(&self) {
            self.cleared_all.fetch_add(1, Ordering::SeqCst);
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
    async fn create_requires_a_delegate_key_cleaner() {
        let fixture = fixture_with_vault(false).await;
        let mut options = manager_options(&fixture);
        options.delegate_key_cleaner = None;
        let error = AuthManager::create(options).await.unwrap_err();
        assert_eq!(error.code(), "AuthManagerInvalidOptions");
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
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            storage,
            IdentityDiscovery::new(identities, dids, keys),
        );
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        let manager = AuthManager::create(options).await.unwrap();
        assert_eq!(manager.state(), AuthState::Locked);

        fixture.vault.unlock(PASSWORD).await.unwrap();
        let identities = Arc::new(InMemoryIdentityStore::default());
        let dids = Arc::new(InMemoryDidStore::default());
        let keys = Arc::new(InMemoryKeyStore::default());
        let storage: Arc<dyn StorageAdapter> = Arc::new(MemoryStorage::new());
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            storage,
            IdentityDiscovery::new(identities, dids, keys),
        );
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        let manager = AuthManager::create(options).await.unwrap();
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
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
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
    async fn lock_clears_all_delegate_decryption_keys() {
        let fixture = fixture_with_vault(true).await;
        fixture.manager.lock().await.unwrap();
        assert_eq!(fixture.cleaner.cleared_all(), 1);
        fixture.vault.unlock(PASSWORD).await.unwrap();
        let cache = Arc::new(DelegateDecryptionKeyCache::new(system_clock()));
        cache.seed_entry_for_test("did:example:first-delegate");
        cache.seed_entry_for_test("did:example:second-delegate");
        assert_eq!(cache.entry_count(), 2);
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.delegate_key_cleaner = Some(cache.clone());
        let manager = AuthManager::create(options).await.unwrap();
        manager.lock().await.unwrap();
        assert_eq!(cache.entry_count(), 0);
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
    async fn disconnect_clears_cached_delegate_decryption_keys() {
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
        let cache = Arc::new(DelegateDecryptionKeyCache::new(system_clock()));
        cache.seed_entry_for_test("did:example:delegate");
        assert_eq!(cache.entry_count(), 1);
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.delegate_key_cleaner = Some(cache.clone());
        let manager = AuthManager::create(options).await.unwrap();
        manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();
        assert_eq!(cache.entry_count(), 0);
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
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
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
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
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
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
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

    fn options_for(fixture: &Fixture) -> AuthManagerOptions {
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        options
    }

    fn at_millis(millis: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(
            millis.div_euclid(1_000),
            (millis.rem_euclid(1_000) as u32) * 1_000_000,
        )
        .unwrap()
    }

    fn fixed_clock(millis: i64) -> (AgentClock, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(millis));
        let read = now.clone();
        let clock: AgentClock = Arc::new(move || at_millis(read.load(Ordering::SeqCst)));
        (clock, now)
    }

    #[derive(Clone, Default)]
    struct MemoryCredentialStore {
        values: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        puts: Arc<AtomicUsize>,
    }

    impl MemoryCredentialStore {
        fn put_count(&self) -> usize {
            self.puts.load(Ordering::SeqCst)
        }
    }

    impl CredentialStore for MemoryCredentialStore {
        fn put<'a>(
            &'a self,
            key: &'a str,
            value: Vec<u8>,
            _expires_at: Option<String>,
        ) -> AgentIdentityFuture<'a, ()> {
            Box::pin(async move {
                self.puts.fetch_add(1, Ordering::SeqCst);
                self.values.lock().unwrap().insert(key.to_string(), value);
                Ok(())
            })
        }

        fn get<'a>(&'a self, key: &'a str) -> AgentIdentityFuture<'a, Option<Vec<u8>>> {
            Box::pin(async move { Ok(self.values.lock().unwrap().get(key).cloned()) })
        }

        fn delete<'a>(&'a self, key: &'a str) -> AgentIdentityFuture<'a, bool> {
            Box::pin(async move { Ok(self.values.lock().unwrap().remove(key).is_some()) })
        }
    }

    #[derive(Default)]
    struct RegistrationClientState {
        server_info: BTreeMap<String, DwnServerInfo>,
        failed_server_info: BTreeSet<String>,
        anonymous: Vec<(String, String)>,
        token_registrations: Vec<(String, String, String)>,
        failed_pairs: BTreeSet<(String, String)>,
        refresh_calls: Vec<(String, String)>,
        refresh_result: Option<RegistrationTokenData>,
        exchange_calls: Vec<(String, String, String)>,
        exchange_result: Option<RegistrationTokenData>,
        server_info_calls: usize,
    }

    #[derive(Clone, Default)]
    struct RegistrationClientMock {
        state: Arc<Mutex<RegistrationClientState>>,
    }

    impl RegistrationClientMock {
        fn set_server_info(&self, endpoint: &str, info: DwnServerInfo) {
            self.state
                .lock()
                .unwrap()
                .server_info
                .insert(endpoint.to_string(), info);
        }

        fn fail_pair(&self, endpoint: &str, did: &str) {
            self.state
                .lock()
                .unwrap()
                .failed_pairs
                .insert((endpoint.to_string(), did.to_string()));
        }

        fn set_exchange_result(&self, token: RegistrationTokenData) {
            self.state.lock().unwrap().exchange_result = Some(token);
        }

        fn set_refresh_result(&self, token: RegistrationTokenData) {
            self.state.lock().unwrap().refresh_result = Some(token);
        }

        fn server_info_calls(&self) -> usize {
            self.state.lock().unwrap().server_info_calls
        }

        fn exchange_calls(&self) -> Vec<(String, String, String)> {
            self.state.lock().unwrap().exchange_calls.clone()
        }

        fn refresh_calls(&self) -> Vec<(String, String)> {
            self.state.lock().unwrap().refresh_calls.clone()
        }

        fn anonymous(&self) -> Vec<(String, String)> {
            self.state.lock().unwrap().anonymous.clone()
        }

        fn token_registrations(&self) -> Vec<(String, String, String)> {
            self.state.lock().unwrap().token_registrations.clone()
        }
    }

    impl TenantRegistrationClient for RegistrationClientMock {
        fn server_info<'a>(&'a self, endpoint: &'a str) -> SetupFuture<'a, DwnServerInfo> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                state.server_info_calls += 1;
                if state.failed_server_info.contains(endpoint) {
                    return Err(AgentIdentityError::new(
                        "ServerInfoFailed",
                        format!("server info failed for {endpoint}"),
                    ));
                }
                Ok(state.server_info.get(endpoint).cloned().unwrap_or_default())
            })
        }

        fn register_tenant<'a>(&'a self, endpoint: &'a str, did: &'a str) -> SetupFuture<'a, ()> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                if state
                    .failed_pairs
                    .contains(&(endpoint.to_string(), did.to_string()))
                {
                    return Err(AgentIdentityError::new("RegisterFailed", "register failed"));
                }
                state
                    .anonymous
                    .push((endpoint.to_string(), did.to_string()));
                Ok(())
            })
        }

        fn register_tenant_with_token<'a>(
            &'a self,
            endpoint: &'a str,
            did: &'a str,
            registration_token: &'a str,
        ) -> SetupFuture<'a, ()> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                if state
                    .failed_pairs
                    .contains(&(endpoint.to_string(), did.to_string()))
                {
                    return Err(AgentIdentityError::new("RegisterFailed", "register failed"));
                }
                state.token_registrations.push((
                    endpoint.to_string(),
                    did.to_string(),
                    registration_token.to_string(),
                ));
                Ok(())
            })
        }

        fn refresh_registration_token<'a>(
            &'a self,
            refresh_url: &'a str,
            refresh_token: &'a str,
        ) -> SetupFuture<'a, RegistrationTokenData> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                state
                    .refresh_calls
                    .push((refresh_url.to_string(), refresh_token.to_string()));
                state.refresh_result.clone().ok_or_else(|| {
                    AgentIdentityError::new("RefreshFailed", "missing refresh result")
                })
            })
        }

        fn exchange_auth_code<'a>(
            &'a self,
            token_url: &'a str,
            code: &'a str,
            dwn_endpoint: &'a str,
        ) -> SetupFuture<'a, RegistrationTokenData> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                state.exchange_calls.push((
                    token_url.to_string(),
                    code.to_string(),
                    dwn_endpoint.to_string(),
                ));
                state.exchange_result.clone().ok_or_else(|| {
                    AgentIdentityError::new("ExchangeFailed", "missing exchange result")
                })
            })
        }
    }

    fn provider_server_info() -> DwnServerInfo {
        DwnServerInfo {
            registration_requirements: vec!["provider-auth-v0".to_string()],
            provider_auth: Some(ProviderAuthConfig {
                authorize_url: "https://auth.example/authorize".to_string(),
                token_url: "https://auth.example/token".to_string(),
                refresh_url: Some("https://auth.example/refresh".to_string()),
            }),
        }
    }

    fn registration_token(
        registration_token: &str,
        expires_at: Option<i64>,
        refresh_token: Option<&str>,
    ) -> RegistrationTokenData {
        RegistrationTokenData {
            registration_token: registration_token.to_string(),
            refresh_token: refresh_token.map(str::to_string),
            expires_at,
            token_url: String::new(),
            refresh_url: None,
        }
    }

    async fn registration_manager(
        fixture: &Fixture,
        client: Arc<RegistrationClientMock>,
        credentials: Option<Arc<MemoryCredentialStore>>,
    ) -> AuthManager {
        let mut options = options_for(fixture);
        options.registration_client = Some(client);
        options.session_runtime.credentials =
            credentials.map(|store| store as Arc<dyn CredentialStore>);
        AuthManager::create(options).await.unwrap()
    }

    #[tokio::test]
    async fn register_dwn_tenants_validates_options_and_rejects_non_owner_dids() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let client = Arc::new(RegistrationClientMock::default());
        let manager = registration_manager(&fixture, client.clone(), None).await;

        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    Vec::new(),
                    vec!["https://dwn.example".to_string()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerInvalidOptions");
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec!["ftp://bad.example".to_string()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerInvalidOptions");
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec!["did:example:delegate".to_string()],
                    vec!["https://dwn.example".to_string()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "RegistrationOwnerError");
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec!["did:example:missing".to_string()],
                    vec!["https://dwn.example".to_string()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "RegistrationOwnerError");
        assert_eq!(client.server_info_calls(), 0);

        let manager = AuthManager::create(options_for(&fixture)).await.unwrap();
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec!["https://dwn.example".to_string()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerRegistrationUnavailable");
    }

    #[tokio::test]
    async fn register_dwn_tenants_runs_provider_auth_and_persists_rotated_tokens() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let endpoint = "https://dwn.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-1",
            Some(Utc::now().timestamp_millis() + 60_000),
            Some("refresh-1"),
        ));
        let store = Arc::new(MemoryCredentialStore::default());
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;

        let auth_params = Arc::new(Mutex::new(Vec::new()));
        let captured_params = auth_params.clone();
        let provider_callback: ProviderAuthCallback = Arc::new(move |params| {
            captured_params.lock().unwrap().push(params.clone());
            let state = params.state;
            Box::pin(async move {
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        });
        let received_tokens = Arc::new(Mutex::new(Vec::new()));
        let captured_tokens = received_tokens.clone();
        let tokens_callback: RegistrationTokensCallback = Arc::new(move |tokens| {
            captured_tokens.lock().unwrap().push(tokens);
            Box::pin(async { Ok(()) })
        });
        let options = TenantRegistrationOptions {
            on_provider_auth_required: Some(provider_callback),
            on_registration_tokens: Some(tokens_callback),
            ..Default::default()
        };
        let dids = vec![fixture.tenant.clone(), "did:example:local".to_string()];
        let result = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(dids.clone(), vec![endpoint.clone()]),
                options,
            )
            .await
            .unwrap();
        assert_eq!(result.registered.len(), 2);
        assert!(result.failed.is_empty());
        assert_eq!(client.exchange_calls().len(), 1);
        assert_eq!(client.exchange_calls()[0].0, "https://auth.example/token");
        assert_eq!(client.exchange_calls()[0].1, "auth-code");
        assert_eq!(client.token_registrations().len(), 2);
        assert!(client
            .token_registrations()
            .iter()
            .all(|(_, _, token)| token == "token-1"));
        let params = auth_params.lock().unwrap().clone();
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].dwn_endpoint, endpoint);
        let url = url::Url::parse(&params[0].authorize_url).unwrap();
        let query: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query.get("state"), Some(&params[0].state));
        assert_eq!(query.get("redirect_uri"), Some(&endpoint));
        let stored = load_validated_registration_tokens(store.as_ref())
            .await
            .unwrap();
        assert_eq!(stored[&endpoint].registration_token, "token-1");
        assert_eq!(
            stored[&endpoint].refresh_token.as_deref(),
            Some("refresh-1")
        );
        assert_eq!(stored[&endpoint].token_url, "https://auth.example/token");
        assert_eq!(
            received_tokens.lock().unwrap()[0][&endpoint].registration_token,
            "token-1"
        );

        let result = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(dids, vec![endpoint]),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.registered.len(), 2);
        assert_eq!(client.exchange_calls().len(), 1);
        assert_eq!(client.token_registrations().len(), 4);
    }

    #[tokio::test]
    async fn register_dwn_tenants_reports_partial_failure_and_persists_tokens_first() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        let endpoint = "https://dwn.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-partial",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        client.fail_pair(&endpoint, "did:example:local");
        let store = Arc::new(MemoryCredentialStore::default());
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;
        let received = Arc::new(AtomicUsize::new(0));
        let counter = received.clone();
        let tokens_callback: RegistrationTokensCallback = Arc::new(move |_tokens| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        });
        let provider_callback: ProviderAuthCallback = Arc::new(|params| {
            let state = params.state;
            Box::pin(async move {
                Ok(ProviderAuthResult {
                    code: "code".to_string(),
                    state,
                })
            })
        });
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone(), "did:example:local".to_string()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions {
                    on_provider_auth_required: Some(provider_callback),
                    on_registration_tokens: Some(tokens_callback),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DwnTenantRegistrationError");
        let AuthManagerError::TenantRegistration { result } = error else {
            panic!("expected tenant registration partial failure");
        };
        assert_eq!(result.registered.len(), 1);
        assert_eq!(result.registered[0].did, fixture.tenant);
        assert_eq!(result.failed.len(), 1);
        assert_eq!(result.failed[0].did, "did:example:local");
        assert_eq!(result.failed[0].code, "RegisterFailed");
        assert_eq!(received.load(Ordering::SeqCst), 1);
        let stored = load_validated_registration_tokens(store.as_ref())
            .await
            .unwrap();
        assert_eq!(stored[&endpoint].registration_token, "token-partial");
    }

    #[tokio::test]
    async fn register_dwn_tenants_rejects_state_mismatch_and_unsupported_requirements() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        let manager = registration_manager(&fixture, client.clone(), None).await;
        let provider_callback: ProviderAuthCallback = Arc::new(|params| {
            let _state = params.state;
            Box::pin(async move {
                Ok(ProviderAuthResult {
                    code: "code".to_string(),
                    state: "wrong-state".to_string(),
                })
            })
        });
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions {
                    on_provider_auth_required: Some(provider_callback),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        let AuthManagerError::TenantRegistration { result } = error else {
            panic!("expected tenant registration failure");
        };
        assert_eq!(result.failed.len(), 1);
        assert_eq!(result.failed[0].code, "ProviderAuthStateMismatch");
        assert!(client.exchange_calls().is_empty());

        let unknown = "https://unknown.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(
            &unknown,
            DwnServerInfo {
                registration_requirements: vec!["mystery-v0".to_string()],
                provider_auth: None,
            },
        );
        let manager = registration_manager(&fixture, client, None).await;
        let error = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(vec![fixture.tenant.clone()], vec![unknown]),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap_err();
        let AuthManagerError::TenantRegistration { result } = error else {
            panic!("expected tenant registration failure");
        };
        assert_eq!(result.failed[0].code, "UnsupportedRegistrationMethod");
    }

    #[tokio::test]
    async fn register_dwn_tenants_refreshes_expired_tokens_and_uses_pow_when_available() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        persist_registration_tokens(
            store.as_ref(),
            &BTreeMap::from([(
                endpoint.clone(),
                RegistrationTokenData {
                    registration_token: "expired-token".to_string(),
                    refresh_token: Some("old-refresh".to_string()),
                    expires_at: Some(1),
                    token_url: "https://auth.example/token".to_string(),
                    refresh_url: Some("https://auth.example/refresh".to_string()),
                },
            )]),
        )
        .await
        .unwrap();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_refresh_result(registration_token(
            "fresh-token",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;
        let result = manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.registered.len(), 1);
        assert_eq!(
            client.refresh_calls(),
            vec![(
                "https://auth.example/refresh".to_string(),
                "old-refresh".to_string()
            )]
        );
        assert_eq!(
            client.token_registrations(),
            vec![(
                endpoint.clone(),
                fixture.tenant.clone(),
                "fresh-token".to_string()
            )]
        );
        let stored = load_validated_registration_tokens(store.as_ref())
            .await
            .unwrap();
        assert_eq!(stored[&endpoint].registration_token, "fresh-token");
        assert_eq!(
            stored[&endpoint].refresh_token.as_deref(),
            Some("old-refresh")
        );
        assert_eq!(stored[&endpoint].token_url, "https://auth.example/token");
        assert_eq!(
            stored[&endpoint].refresh_url.as_deref(),
            Some("https://auth.example/refresh")
        );

        let pow_endpoint = "https://pow.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(
            &pow_endpoint,
            DwnServerInfo {
                registration_requirements: vec![
                    "provider-auth-v0".to_string(),
                    "proof-of-work-sha256-v0".to_string(),
                ],
                provider_auth: Some(ProviderAuthConfig {
                    authorize_url: "https://auth.example/authorize".to_string(),
                    token_url: "https://auth.example/token".to_string(),
                    refresh_url: None,
                }),
            },
        );
        let manager = registration_manager(&fixture, client.clone(), None).await;
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![pow_endpoint.clone()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            client.anonymous(),
            vec![(pow_endpoint, fixture.tenant.clone())]
        );
        assert!(client.token_registrations().is_empty());
        assert!(client.exchange_calls().is_empty());
    }

    #[tokio::test]
    async fn register_dwn_tenants_caller_owned_tokens_skip_store_and_cache_rotations() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;
        let received = Arc::new(Mutex::new(Vec::new()));
        let captured = received.clone();
        let tokens_callback: RegistrationTokensCallback = Arc::new(move |tokens| {
            captured.lock().unwrap().push(tokens);
            Box::pin(async { Ok(()) })
        });
        let seed = RegistrationTokenData {
            registration_token: "seed-token".to_string(),
            refresh_token: None,
            expires_at: Some(Utc::now().timestamp_millis() + 60_000),
            token_url: "https://auth.example/token".to_string(),
            refresh_url: Some("https://auth.example/refresh".to_string()),
        };
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions {
                    persist_tokens: false,
                    registration_tokens: BTreeMap::from([(endpoint.clone(), seed)]),
                    on_registration_tokens: Some(tokens_callback.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            client.token_registrations(),
            vec![(
                endpoint.clone(),
                fixture.tenant.clone(),
                "seed-token".to_string()
            )]
        );
        assert_eq!(store.get(REGISTRATION_TOKENS_KEY).await.unwrap(), None);
        assert_eq!(received.lock().unwrap().len(), 1);
        assert_eq!(
            received.lock().unwrap()[0][&endpoint].registration_token,
            "seed-token"
        );
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions {
                    persist_tokens: false,
                    on_registration_tokens: Some(tokens_callback),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(client.token_registrations().len(), 2);
        assert_eq!(client.token_registrations()[1].2, "seed-token".to_string());
        assert_eq!(store.get(REGISTRATION_TOKENS_KEY).await.unwrap(), None);
    }

    fn test_scope(module: Option<&str>) -> PermissionScope {
        PermissionScope::Messages(MessagesScope {
            module: module.map(str::to_string),
            selector: None,
        })
    }

    fn test_revocation_scope(grant_id: &str) -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: PERMISSIONS_MODULE_URI.to_string(),
            selector: Some(RecordsSelector::ContextId(ContextId(grant_id.to_string()))),
        })
    }

    fn test_grant(
        id: &str,
        grantor: &str,
        grantee: &str,
        scope: PermissionScope,
        expires: DateTime<Utc>,
        encoded_data: Option<&str>,
    ) -> PermissionGrantEntry {
        PermissionGrantEntry {
            grant: PermissionGrant {
                id: id.to_string(),
                grantor: grantor.to_string(),
                grantee: grantee.to_string(),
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
                message: match encoded_data {
                    Some(data) => json!({"encodedData": data}),
                    None => json!({}),
                },
            },
        }
    }

    #[derive(Default)]
    struct MockGrantSourceState {
        remote: Vec<PermissionGrantEntry>,
        local: Vec<PermissionGrantEntry>,
        revoked_local: BTreeSet<String>,
        fetch_remote_calls: usize,
        fetch_local_calls: usize,
        import_calls: usize,
        block_next: bool,
    }

    #[derive(Clone)]
    struct MockGrantSource {
        state: Arc<Mutex<MockGrantSourceState>>,
        entered: Option<Arc<Notify>>,
        release: Option<Arc<Notify>>,
        import_entered: Option<Arc<Notify>>,
        import_release: Option<Arc<Notify>>,
    }

    impl MockGrantSource {
        fn new(remote: Vec<PermissionGrantEntry>, local: Vec<PermissionGrantEntry>) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockGrantSourceState {
                    remote,
                    local,
                    ..Default::default()
                })),
                entered: None,
                release: None,
                import_entered: None,
                import_release: None,
            }
        }

        fn gated(
            remote: Vec<PermissionGrantEntry>,
            local: Vec<PermissionGrantEntry>,
        ) -> (Self, Arc<Notify>, Arc<Notify>) {
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let source = Self {
                state: Arc::new(Mutex::new(MockGrantSourceState {
                    remote,
                    local,
                    block_next: true,
                    ..Default::default()
                })),
                entered: Some(entered.clone()),
                release: Some(release.clone()),
                import_entered: None,
                import_release: None,
            };
            (source, entered, release)
        }

        fn with_import_gate(mut self, entered: Arc<Notify>, release: Arc<Notify>) -> Self {
            self.import_entered = Some(entered);
            self.import_release = Some(release);
            self
        }

        fn set_remote(&self, remote: Vec<PermissionGrantEntry>) {
            self.state.lock().unwrap().remote = remote;
        }

        fn mark_revoked(&self, grant_id: &str) {
            self.state
                .lock()
                .unwrap()
                .revoked_local
                .insert(grant_id.to_string());
        }

        fn fetch_remote_calls(&self) -> usize {
            self.state.lock().unwrap().fetch_remote_calls
        }

        fn import_calls(&self) -> usize {
            self.state.lock().unwrap().import_calls
        }
    }

    impl RemoteGrantSource for MockGrantSource {
        fn fetch_remote_grants<'a>(
            &'a self,
            _request: RemoteGrantFetchRequest,
        ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
            let state = self.state.clone();
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                let (remote, gate) = {
                    let mut state = lock_unpoisoned(&state);
                    state.fetch_remote_calls += 1;
                    let remote = state.remote.clone();
                    let gate = if state.block_next {
                        state.block_next = false;
                        Some((entered, release))
                    } else {
                        None
                    };
                    (remote, gate)
                };
                if let Some((Some(entered), Some(release))) = gate {
                    entered.notify_one();
                    release.notified().await;
                }
                Ok(remote)
            })
        }

        fn fetch_local_grants<'a>(
            &'a self,
            request: RemoteGrantFetchRequest,
        ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
            Box::pin(async move {
                let mut state = lock_unpoisoned(&self.state);
                state.fetch_local_calls += 1;
                if !request.check_revoked {
                    return Ok(state.local.clone());
                }
                let revoked = &state.revoked_local;
                Ok(state
                    .local
                    .iter()
                    .filter(|entry| !revoked.contains(&entry.grant.id))
                    .cloned()
                    .collect())
            })
        }

        fn import_grants<'a>(
            &'a self,
            request: RemoteGrantImportRequest,
        ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
            let state = self.state.clone();
            let entered = self.import_entered.clone();
            let release = self.import_release.clone();
            Box::pin(async move {
                {
                    let mut state = lock_unpoisoned(&state);
                    state.import_calls += 1;
                }
                if let (Some(entered), Some(release)) = (entered, release) {
                    entered.notify_one();
                    release.notified().await;
                }
                let grants = request.grants;
                lock_unpoisoned(&state).local.extend(grants.clone());
                Ok(grants)
            })
        }
    }

    #[derive(Default)]
    struct RecordingSyncScope {
        calls: Mutex<Vec<EnsureIdentityOptionsRequest>>,
        updated: bool,
        entered: Option<Arc<Notify>>,
        release: Option<Arc<Notify>>,
    }

    impl RecordingSyncScope {
        fn new(updated: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                updated,
                entered: None,
                release: None,
            }
        }

        fn gated(updated: bool) -> (Self, Arc<Notify>, Arc<Notify>) {
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            (
                Self {
                    calls: Mutex::new(Vec::new()),
                    updated,
                    entered: Some(entered.clone()),
                    release: Some(release.clone()),
                },
                entered,
                release,
            )
        }

        fn take_calls(&self) -> Vec<EnsureIdentityOptionsRequest> {
            std::mem::take(&mut lock_unpoisoned(&self.calls))
        }
    }

    impl SyncScopeController for RecordingSyncScope {
        fn ensure_identity_options<'a>(
            &'a self,
            request: EnsureIdentityOptionsRequest,
        ) -> SyncScopeFuture<'a, bool> {
            let updated = self.updated;
            let entered = self.entered.clone();
            let release = self.release.clone();
            Box::pin(async move {
                lock_unpoisoned(&self.calls).push(request);
                if let (Some(entered), Some(release)) = (entered, release) {
                    entered.notify_one();
                    release.notified().await;
                }
                Ok(updated)
            })
        }
    }

    async fn delegated_manager(
        fixture: &Fixture,
        source: Option<Arc<MockGrantSource>>,
        scope: Option<Arc<RecordingSyncScope>>,
        clock: AgentClock,
    ) -> AuthManager {
        let mut options = options_for(fixture);
        options.remote_grant_source = source.map(|source| source as Arc<dyn RemoteGrantSource>);
        options.sync_scope_controller = scope.map(|scope| scope as Arc<dyn SyncScopeController>);
        options.clock = Some(clock);
        let manager = AuthManager::create(options).await.unwrap();
        manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        manager
    }

    async fn add_delegate_identity(fixture: &Fixture) {
        fixture
            .add_identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
                2,
            )
            .await;
    }

    #[tokio::test]
    async fn sync_remote_grants_imports_candidates_persists_revocations_expands_scope_and_emits() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, _time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let past = at_millis(1_699_999_940_000);
        let local_grant = test_grant(
            "local-grant",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/local")),
            future,
            Some("e30"),
        );
        let remote = vec![
            test_grant(
                "grant-a",
                "did:example:owner",
                "did:example:delegate",
                test_scope(Some("https://module.example/notes")),
                future,
                Some("e30"),
            ),
            test_grant(
                "revocation-r",
                "did:example:owner",
                "did:example:delegate",
                test_revocation_scope("grant-a"),
                future,
                Some("e30"),
            ),
            test_grant(
                "local-grant",
                "did:example:owner",
                "did:example:delegate",
                test_scope(Some("https://module.example/other")),
                future,
                Some("e30"),
            ),
            test_grant(
                "wrong-grantee",
                "did:example:owner",
                "did:example:someone-else",
                test_scope(Some("https://module.example/wrong")),
                future,
                Some("e30"),
            ),
            test_grant(
                "expired",
                "did:example:owner",
                "did:example:delegate",
                test_scope(Some("https://module.example/expired")),
                past,
                Some("e30"),
            ),
            test_grant(
                "no-data",
                "did:example:owner",
                "did:example:delegate",
                test_scope(Some("https://module.example/no-data")),
                future,
                None,
            ),
        ];
        let source = Arc::new(MockGrantSource::new(remote, vec![local_grant]));
        let scope = Arc::new(RecordingSyncScope::new(true));
        let manager =
            delegated_manager(&fixture, Some(source.clone()), Some(scope.clone()), clock).await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(Vec::new()),
        )
        .await
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));
        let result = manager
            .sync_remote_grants(SyncRemoteGrantsOptions::default())
            .await
            .unwrap();
        assert_eq!(result.imported_count, 2);
        assert_eq!(result.added_modules, vec!["https://module.example/notes"]);
        assert_eq!(result.added_revocations, 1);
        assert!(result.sync_scope_updated);
        assert_eq!(source.import_calls(), 1);
        assert_eq!(source.fetch_remote_calls(), 1);
        let calls = scope.take_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].connected_did, "did:example:owner");
        assert_eq!(calls[0].delegate_did, "did:example:delegate");
        assert_eq!(
            calls[0].modules,
            SyncScopeModules::Modules(vec![
                "https://module.example/local".to_string(),
                "https://module.example/notes".to_string(),
            ])
        );
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.revocations,
            vec![crate::auth::RevocationEntry {
                grant_id: "grant-a".to_string(),
                revocation_grant_id: "revocation-r".to_string(),
            }]
        );
        assert!(events.lock().unwrap().contains(&AuthEvent::GrantsUpdated {
            connected_did: "did:example:owner".to_string(),
            delegate_did: "did:example:delegate".to_string(),
            imported_count: 2,
            added_modules: vec!["https://module.example/notes".to_string()],
        }));
        drop(subscription);
    }

    #[tokio::test]
    async fn sync_remote_grants_is_single_flight_and_throttles_by_cooldown_unless_forced() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let grant_a = test_grant(
            "grant-a",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/notes")),
            future,
            Some("e30"),
        );
        let (source, entered, release) = MockGrantSource::gated(vec![grant_a.clone()], Vec::new());
        let source = Arc::new(source);
        let scope = Arc::new(RecordingSyncScope::new(true));
        let manager =
            Arc::new(delegated_manager(&fixture, Some(source.clone()), Some(scope), clock).await);
        let first = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .sync_remote_grants(SyncRemoteGrantsOptions::default())
                    .await
            })
        };
        entered.notified().await;
        let second = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .sync_remote_grants(SyncRemoteGrantsOptions::default())
                    .await
            })
        };
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        release.notify_one();
        let first = first.await.unwrap().unwrap();
        let second = second.await.unwrap().unwrap();
        assert_eq!(first.imported_count, 1);
        assert_eq!(second, first);
        assert_eq!(source.fetch_remote_calls(), 1);
        assert_eq!(source.import_calls(), 1);

        time.store(1_700_000_001_000, Ordering::SeqCst);
        let throttled = manager
            .sync_remote_grants(SyncRemoteGrantsOptions {
                cooldown_ms: 5_000,
                force: false,
            })
            .await
            .unwrap();
        assert_eq!(throttled, SyncRemoteGrantsResult::default());
        assert_eq!(source.fetch_remote_calls(), 1);

        time.store(1_700_000_008_000, Ordering::SeqCst);
        manager
            .sync_remote_grants(SyncRemoteGrantsOptions {
                cooldown_ms: 5_000,
                force: false,
            })
            .await
            .unwrap();
        assert_eq!(source.fetch_remote_calls(), 2);

        source.set_remote(vec![test_grant(
            "grant-e",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/notes")),
            future,
            Some("e30"),
        )]);
        let forced = manager
            .sync_remote_grants(SyncRemoteGrantsOptions {
                cooldown_ms: u64::MAX,
                force: true,
            })
            .await
            .unwrap();
        assert_eq!(forced.imported_count, 1);
        assert_eq!(source.fetch_remote_calls(), 3);
        assert_eq!(source.import_calls(), 2);
    }

    #[tokio::test]
    async fn sync_remote_grants_clears_in_flight_after_cancellation_and_resyncs() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, _time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let remote = vec![test_grant(
            "grant-a",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/notes")),
            future,
            Some("e30"),
        )];
        let (source, entered, _release) = MockGrantSource::gated(remote, Vec::new());
        let source = Arc::new(source);
        let manager =
            Arc::new(delegated_manager(&fixture, Some(source.clone()), None, clock).await);
        let first = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .sync_remote_grants(SyncRemoteGrantsOptions::default())
                    .await
            })
        };
        entered.notified().await;
        first.abort();
        let _ = first.await;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            manager.sync_remote_grants(SyncRemoteGrantsOptions::default()),
        )
        .await
        .expect("cancelled flight must not block later syncs")
        .unwrap();
        assert_eq!(result.imported_count, 1);
        assert_eq!(source.fetch_remote_calls(), 2);
        assert_eq!(source.import_calls(), 1);
    }

    #[tokio::test]
    async fn sync_remote_grants_lock_completes_while_import_is_pending() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, _time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let remote = vec![test_grant(
            "grant-a",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/notes")),
            future,
            Some("e30"),
        )];
        let import_entered = Arc::new(Notify::new());
        let import_release = Arc::new(Notify::new());
        let source = Arc::new(
            MockGrantSource::new(remote, Vec::new())
                .with_import_gate(import_entered.clone(), import_release.clone()),
        );
        let manager =
            Arc::new(delegated_manager(&fixture, Some(source.clone()), None, clock).await);
        let sync = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .sync_remote_grants(SyncRemoteGrantsOptions::default())
                    .await
            })
        };
        import_entered.notified().await;
        let lock = tokio::time::timeout(Duration::from_secs(1), manager.lock())
            .await
            .expect("lock must complete while import seam is pending");
        lock.unwrap();
        import_release.notify_one();
        let result = sync.await.unwrap().unwrap();
        assert_eq!(result, SyncRemoteGrantsResult::default());
        assert!(manager.session().is_none());
        assert_eq!(source.import_calls(), 1);
    }

    #[tokio::test]
    async fn sync_remote_grants_lock_completes_while_scope_update_is_pending() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, _time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let remote = vec![test_grant(
            "grant-a",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/notes")),
            future,
            Some("e30"),
        )];
        let source = Arc::new(MockGrantSource::new(remote, Vec::new()));
        let (scope, scope_entered, scope_release) = RecordingSyncScope::gated(true);
        let scope = Arc::new(scope);
        let manager = Arc::new(
            delegated_manager(&fixture, Some(source.clone()), Some(scope.clone()), clock).await,
        );
        let sync = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .sync_remote_grants(SyncRemoteGrantsOptions::default())
                    .await
            })
        };
        scope_entered.notified().await;
        let lock = tokio::time::timeout(Duration::from_secs(1), manager.lock())
            .await
            .expect("lock must complete while sync scope seam is pending");
        lock.unwrap();
        scope_release.notify_one();
        let result = sync.await.unwrap().unwrap();
        assert_eq!(result, SyncRemoteGrantsResult::default());
        assert!(manager.session().is_none());
        assert_eq!(source.import_calls(), 1);
        assert_eq!(scope.take_calls().len(), 1);
    }

    #[tokio::test]
    async fn sync_remote_grants_skips_scope_update_without_controller() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, _time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let remote = vec![test_grant(
            "grant-a",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/notes")),
            future,
            Some("e30"),
        )];
        let source = Arc::new(MockGrantSource::new(remote, Vec::new()));
        let manager = delegated_manager(&fixture, Some(source), None, clock).await;
        let result = manager
            .sync_remote_grants(SyncRemoteGrantsOptions::default())
            .await
            .unwrap();
        assert_eq!(result.imported_count, 1);
        assert!(!result.sync_scope_updated);
    }

    #[tokio::test]
    async fn register_dwn_tenants_persists_rotated_tokens_incrementally_and_merges_stored_map() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let other_endpoint = "https://other.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-1",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;
        let store_for_callback = store.clone();
        let other_endpoint_for_callback = other_endpoint.clone();
        let provider_callback: ProviderAuthCallback = Arc::new(move |params| {
            let state = params.state;
            let store = store_for_callback.clone();
            let other_endpoint = other_endpoint_for_callback.clone();
            Box::pin(async move {
                persist_registration_tokens(
                    store.as_ref(),
                    &BTreeMap::from([(
                        other_endpoint,
                        RegistrationTokenData {
                            registration_token: "other-token".to_string(),
                            refresh_token: None,
                            expires_at: Some(Utc::now().timestamp_millis() + 60_000),
                            token_url: "https://auth.example/token".to_string(),
                            refresh_url: None,
                        },
                    )]),
                )
                .await
                .unwrap();
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        });
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions {
                    on_provider_auth_required: Some(provider_callback),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let stored = load_validated_registration_tokens(store.as_ref())
            .await
            .unwrap();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[&endpoint].registration_token, "token-1");
        assert_eq!(stored[&other_endpoint].registration_token, "other-token");
        assert_eq!(store.put_count(), 2);

        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(vec![fixture.tenant.clone()], vec![endpoint]),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(store.put_count(), 2);
    }

    #[tokio::test]
    async fn lifecycle_clears_registration_token_cache_and_clear_storage_deletes_tokens() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-1",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;
        let provider_callback: ProviderAuthCallback = Arc::new(|params| {
            let state = params.state;
            Box::pin(async move {
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        });
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions {
                    on_provider_auth_required: Some(provider_callback),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(!lock_unpoisoned(&manager.registration_tokens).is_empty());
        manager.lock().await.unwrap();
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());

        fixture.vault.unlock(PASSWORD).await.unwrap();
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(
                    vec![fixture.tenant.clone()],
                    vec![endpoint.clone()],
                ),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap();
        assert!(!lock_unpoisoned(&manager.registration_tokens).is_empty());
        manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());
        assert!(!load_validated_registration_tokens(store.as_ref())
            .await
            .unwrap()
            .is_empty());
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(vec![fixture.tenant.clone()], vec![endpoint]),
                TenantRegistrationOptions::default(),
            )
            .await
            .unwrap();
        manager.shutdown().await.unwrap();
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());

        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-clear",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client, Some(store.clone())).await;
        let provider_callback: ProviderAuthCallback = Arc::new(|params| {
            let state = params.state;
            Box::pin(async move {
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        });
        manager
            .register_dwn_tenants(
                DwnTenantRegistrationOptions::new(vec![fixture.tenant.clone()], vec![endpoint]),
                TenantRegistrationOptions {
                    on_provider_auth_required: Some(provider_callback),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(!lock_unpoisoned(&manager.registration_tokens).is_empty());
        manager
            .disconnect(DisconnectOptions {
                clear_storage: true,
            })
            .await
            .unwrap();
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());
        assert_eq!(store.get(REGISTRATION_TOKENS_KEY).await.unwrap(), None);
    }

    fn install_registration_token_step_gate(
        manager: &AuthManager,
        step: RegistrationTokenStep,
    ) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *lock_unpoisoned(&manager.registration_token_test_gate) =
            Some(Arc::new(RegistrationTokenStepGate {
                step,
                entered: entered.clone(),
                release: release.clone(),
            }));
        (entered, release)
    }

    fn immediate_provider_auth_callback() -> ProviderAuthCallback {
        Arc::new(|params| {
            let state = params.state;
            Box::pin(async move {
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        })
    }

    #[tokio::test]
    async fn registration_cache_insert_skips_after_lock() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-cache-race",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client.clone(), None).await;
        let (entered, release) =
            install_registration_token_step_gate(&manager, RegistrationTokenStep::CacheInsert);
        let manager = Arc::new(manager);
        let generation = manager.generation.load(Ordering::Acquire);
        let tenant = fixture.tenant.clone();
        let registration = {
            let manager = manager.clone();
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                manager
                    .register_dwn_tenants(
                        DwnTenantRegistrationOptions::new(vec![tenant], vec![endpoint]),
                        TenantRegistrationOptions {
                            on_provider_auth_required: Some(immediate_provider_auth_callback()),
                            persist_tokens: false,
                            ..Default::default()
                        },
                    )
                    .await
            })
        };
        entered.notified().await;
        let lock = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.lock().await })
        };
        while manager.generation.load(Ordering::Acquire) == generation {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        assert!(
            !lock.is_finished(),
            "lock must wait for the registration token writer"
        );
        release.notify_one();
        let error = registration.await.unwrap().unwrap_err();
        assert_eq!(error.code(), "AuthManagerLifecycleChanged");
        lock.await.unwrap().unwrap();
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());
        assert!(client.token_registrations().is_empty());
    }

    #[tokio::test]
    async fn registration_store_write_skips_after_lock() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-store-race",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client.clone(), Some(store.clone())).await;
        let (entered, release) =
            install_registration_token_step_gate(&manager, RegistrationTokenStep::StoreWrite);
        let manager = Arc::new(manager);
        let generation = manager.generation.load(Ordering::Acquire);
        let tenant = fixture.tenant.clone();
        let registration = {
            let manager = manager.clone();
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                manager
                    .register_dwn_tenants(
                        DwnTenantRegistrationOptions::new(vec![tenant], vec![endpoint]),
                        TenantRegistrationOptions {
                            on_provider_auth_required: Some(immediate_provider_auth_callback()),
                            ..Default::default()
                        },
                    )
                    .await
            })
        };
        entered.notified().await;
        assert_eq!(store.put_count(), 0);
        let lock = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.lock().await })
        };
        while manager.generation.load(Ordering::Acquire) == generation {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        assert!(!lock.is_finished());
        release.notify_one();
        let error = registration.await.unwrap().unwrap_err();
        assert_eq!(error.code(), "AuthManagerLifecycleChanged");
        lock.await.unwrap().unwrap();
        assert_eq!(store.put_count(), 0);
        assert_eq!(store.get(REGISTRATION_TOKENS_KEY).await.unwrap(), None);
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());
    }

    #[tokio::test]
    async fn registration_store_write_skips_after_clear_storage_disconnect() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let other_endpoint = "https://other.example".to_string();
        let store = Arc::new(MemoryCredentialStore::default());
        persist_registration_tokens(
            store.as_ref(),
            &BTreeMap::from([(
                other_endpoint,
                RegistrationTokenData {
                    registration_token: "other-token".to_string(),
                    refresh_token: None,
                    expires_at: Some(Utc::now().timestamp_millis() + 60_000),
                    token_url: "https://auth.example/token".to_string(),
                    refresh_url: None,
                },
            )]),
        )
        .await
        .unwrap();
        let seeded_puts = store.put_count();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-clear-race",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = registration_manager(&fixture, client, Some(store.clone())).await;
        let (entered, release) =
            install_registration_token_step_gate(&manager, RegistrationTokenStep::StoreWrite);
        let manager = Arc::new(manager);
        let generation = manager.generation.load(Ordering::Acquire);
        let tenant = fixture.tenant.clone();
        let registration = {
            let manager = manager.clone();
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                manager
                    .register_dwn_tenants(
                        DwnTenantRegistrationOptions::new(vec![tenant], vec![endpoint]),
                        TenantRegistrationOptions {
                            on_provider_auth_required: Some(immediate_provider_auth_callback()),
                            ..Default::default()
                        },
                    )
                    .await
            })
        };
        entered.notified().await;
        let disconnect = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .disconnect(DisconnectOptions {
                        clear_storage: true,
                    })
                    .await
            })
        };
        while manager.generation.load(Ordering::Acquire) == generation {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        assert!(!disconnect.is_finished());
        release.notify_one();
        let error = registration.await.unwrap().unwrap_err();
        assert_eq!(error.code(), "AuthManagerLifecycleChanged");
        disconnect.await.unwrap().unwrap();
        assert_eq!(store.put_count(), seeded_puts);
        assert_eq!(store.get(REGISTRATION_TOKENS_KEY).await.unwrap(), None);
        assert!(lock_unpoisoned(&manager.registration_tokens).is_empty());
    }

    #[tokio::test]
    async fn register_dwn_tenants_dedupes_concurrent_pairs() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-dedup",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = Arc::new(registration_manager(&fixture, client.clone(), None).await);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_entered = entered.clone();
        let callback_release = release.clone();
        let callback_calls = calls.clone();
        let provider_callback: ProviderAuthCallback = Arc::new(move |params| {
            callback_calls.fetch_add(1, Ordering::SeqCst);
            let entered = callback_entered.clone();
            let release = callback_release.clone();
            let state = params.state;
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        });
        let tenant = fixture.tenant.clone();
        let first = {
            let manager = manager.clone();
            let endpoint = endpoint.clone();
            let provider_callback = provider_callback.clone();
            let tenant = tenant.clone();
            tokio::spawn(async move {
                manager
                    .register_dwn_tenants(
                        DwnTenantRegistrationOptions::new(vec![tenant], vec![endpoint]),
                        TenantRegistrationOptions {
                            on_provider_auth_required: Some(provider_callback),
                            ..Default::default()
                        },
                    )
                    .await
            })
        };
        entered.notified().await;
        let second = {
            let manager = manager.clone();
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                manager
                    .register_dwn_tenants(
                        DwnTenantRegistrationOptions::new(vec![tenant], vec![endpoint]),
                        TenantRegistrationOptions::default(),
                    )
                    .await
            })
        };
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        release.notify_one();
        let first = first.await.unwrap().unwrap();
        let second = second.await.unwrap().unwrap();
        assert_eq!(first.registered.len(), 1);
        assert_eq!(second.registered.len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(client.exchange_calls().len(), 1);
        assert_eq!(client.token_registrations().len(), 1);
        assert_eq!(client.server_info_calls(), 1);
    }

    #[tokio::test]
    async fn register_dwn_tenants_lock_completes_while_provider_callback_is_pending() {
        let fixture = fixture_with_vault(true).await;
        let endpoint = "https://dwn.example".to_string();
        let client = Arc::new(RegistrationClientMock::default());
        client.set_server_info(&endpoint, provider_server_info());
        client.set_exchange_result(registration_token(
            "token-unused",
            Some(Utc::now().timestamp_millis() + 60_000),
            None,
        ));
        let manager = Arc::new(registration_manager(&fixture, client.clone(), None).await);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let callback_entered = entered.clone();
        let callback_release = release.clone();
        let provider_callback: ProviderAuthCallback = Arc::new(move |params| {
            let entered = callback_entered.clone();
            let release = callback_release.clone();
            let state = params.state;
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
                Ok(ProviderAuthResult {
                    code: "auth-code".to_string(),
                    state,
                })
            })
        });
        let tenant = fixture.tenant.clone();
        let registration = {
            let manager = manager.clone();
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                manager
                    .register_dwn_tenants(
                        DwnTenantRegistrationOptions::new(vec![tenant], vec![endpoint]),
                        TenantRegistrationOptions {
                            on_provider_auth_required: Some(provider_callback),
                            ..Default::default()
                        },
                    )
                    .await
            })
        };
        entered.notified().await;
        let lock = tokio::time::timeout(Duration::from_secs(1), manager.lock())
            .await
            .expect("lock must complete while provider callback is pending");
        lock.unwrap();
        release.notify_one();
        let error = registration.await.unwrap().unwrap_err();
        assert_eq!(error.code(), "AuthManagerLifecycleChanged");
        assert!(client.exchange_calls().is_empty());
        assert!(client.token_registrations().is_empty());
        assert!(manager.session().is_none());
    }

    #[tokio::test]
    async fn sync_remote_grants_without_delegated_session_is_a_no_op() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:local", "Local", None, 1)
            .await;
        fixture.manager.lock().await.unwrap();
        fixture
            .manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let result = fixture
            .manager
            .sync_remote_grants(SyncRemoteGrantsOptions::default())
            .await
            .unwrap();
        assert_eq!(result, SyncRemoteGrantsResult::default());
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

    struct FailingSessionStorage {
        inner: Arc<MemoryStorage>,
        fail_session_sets: Arc<std::sync::atomic::AtomicBool>,
    }

    impl StorageAdapter for FailingSessionStorage {
        fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
            self.inner.get(key)
        }

        fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
            if key == STORAGE_KEY_SESSION
                && self
                    .fail_session_sets
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Box::pin(async { Err(StorageError::failed("injected session failure")) });
            }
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

    struct GatedStorage {
        inner: Arc<MemoryStorage>,
        gate_armed: std::sync::atomic::AtomicBool,
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl StorageAdapter for GatedStorage {
        fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
            self.inner.get(key)
        }

        fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
            if key == STORAGE_KEY_SESSION
                && self
                    .gate_armed
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let started = self.started.clone();
                let release = self.release.clone();
                let inner = self.inner.clone();
                let key = key.to_string();
                let value = value.to_string();
                return Box::pin(async move {
                    started.notify_one();
                    release.notified().await;
                    inner.set(&key, &value).await
                });
            }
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
        let mut options = AuthManagerOptions::new(
            fixture.vault.clone(),
            fixture.storage.clone(),
            IdentityDiscovery::new(
                fixture.identities.clone(),
                fixture.dids.clone(),
                fixture.keys.clone(),
            ),
        );
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        options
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

    struct RecordingGrantSource {
        fail_import: bool,
        imports: Mutex<Vec<RemoteGrantImportRequest>>,
        local_grants: Mutex<Vec<PermissionGrantEntry>>,
        revoked_local: Mutex<BTreeSet<String>>,
    }

    impl RecordingGrantSource {
        fn new(fail_import: bool) -> Arc<Self> {
            Arc::new(Self {
                fail_import,
                imports: Mutex::new(Vec::new()),
                local_grants: Mutex::new(Vec::new()),
                revoked_local: Mutex::new(BTreeSet::new()),
            })
        }

        fn set_local_grants(&self, grants: Vec<PermissionGrantEntry>) {
            *lock_unpoisoned(&self.local_grants) = grants;
        }

        fn mark_revoked(&self, grant_id: &str) {
            lock_unpoisoned(&self.revoked_local).insert(grant_id.to_string());
        }
    }

    impl RemoteGrantSource for RecordingGrantSource {
        fn fetch_remote_grants<'a>(
            &'a self,
            _request: RemoteGrantFetchRequest,
        ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn fetch_local_grants<'a>(
            &'a self,
            request: RemoteGrantFetchRequest,
        ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
            let local = &self.local_grants;
            let revoked = &self.revoked_local;
            Box::pin(async move {
                let grants = lock_unpoisoned(local).clone();
                if !request.check_revoked {
                    return Ok(grants);
                }
                let revoked = lock_unpoisoned(revoked);
                Ok(grants
                    .into_iter()
                    .filter(|entry| !revoked.contains(&entry.grant.id))
                    .collect())
            })
        }

        fn import_grants<'a>(
            &'a self,
            request: RemoteGrantImportRequest,
        ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
            let fail = self.fail_import;
            let imports = &self.imports;
            Box::pin(async move {
                if fail {
                    return Err(AgentIdentityError::new(
                        "TestImportFailed",
                        "grant import failed",
                    ));
                }
                lock_unpoisoned(imports).push(request.clone());
                Ok(request.grants)
            })
        }
    }

    fn connect_definition() -> dwn_rs_core::interfaces::messages::modules::Definition {
        serde_json::from_value(json!({
            "module": "https://example.com/notes",
            "published": false,
            "types": {},
            "structure": {}
        }))
        .unwrap()
    }

    fn connect_grant_value(
        id: &str,
        owner: &str,
        delegate: &str,
        expires: chrono::DateTime<Utc>,
    ) -> serde_json::Value {
        use dwn_rs_core::permissions::{PermissionScope, RecordsMethod, RecordsScope};
        connect_grant_value_with_scope(
            id,
            owner,
            delegate,
            expires,
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Read,
                module: "https://example.com/notes".to_string(),
                selector: None,
            }),
        )
    }

    fn connect_grant_value_with_scope(
        id: &str,
        owner: &str,
        delegate: &str,
        expires: chrono::DateTime<Utc>,
        scope: dwn_rs_core::permissions::PermissionScope,
    ) -> serde_json::Value {
        connect_grant_value_full(id, owner, delegate, expires, scope, None)
    }

    fn connect_grant_value_full(
        id: &str,
        owner: &str,
        delegate: &str,
        expires: chrono::DateTime<Utc>,
        scope: dwn_rs_core::permissions::PermissionScope,
        connect_session: Option<dwn_rs_core::permissions::ConnectSessionMetadata>,
    ) -> serde_json::Value {
        use dwn_rs_core::descriptors::records::WriteDescriptor;
        use dwn_rs_core::permissions::{
            PermissionGrantData, PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI,
        };
        let data = PermissionGrantData {
            date_expires: expires,
            scope,
            description: None,
            request_id: None,
            delegated: Some(true),
            conditions: None,
            connect_session,
        };
        let encoded = base64url.encode(serde_json::to_vec(&data).unwrap());
        let data_bytes = base64url.decode(encoded.as_bytes()).unwrap();
        let descriptor = WriteDescriptor {
            module: PERMISSIONS_MODULE_URI.to_string(),
            module_path: PERMISSIONS_GRANT_PATH.to_string(),
            recipient: Some(delegate.to_string()),
            schema: None,
            tags: Some(dwn_rs_core::MapValue::from([(
                "module".to_string(),
                dwn_rs_core::Value::String("https://example.com/notes".to_string()),
            )])),
            parent_id: None,
            data_cid: dwn_rs_core::cid::generate_dag_pb_cid_from_bytes(&data_bytes).to_string(),
            data_size: data_bytes.len() as u64,
            date_created: Utc::now() - chrono::Duration::hours(1),
            message_timestamp: Utc::now() - chrono::Duration::hours(1),
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let protected =
            base64url.encode(json!({ "kid": format!("{owner}#key1"), "alg": "EdDSA" }).to_string());
        json!({
            "recordId": id,
            "contextId": id,
            "descriptor": serde_json::to_value(&descriptor).unwrap(),
            "authorization": {
                "signature": {
                    "payload": base64url.encode("{}"),
                    "signatures": [{ "protected": protected, "signature": "AA" }]
                }
            },
            "encodedData": encoded,
        })
    }

    fn connect_grant_entry(
        id: &str,
        owner: &str,
        delegate: &str,
        expires: chrono::DateTime<Utc>,
    ) -> PermissionGrantEntry {
        let value = connect_grant_value(id, owner, delegate, expires);
        let parsed: dwn_rs_core::Message<dwn_rs_core::Descriptor> =
            serde_json::from_value(value.clone()).unwrap();
        let grant =
            dwn_rs_core::permissions::parse_permission_grant_record(&parsed, owner).unwrap();
        PermissionGrantEntry {
            grant,
            message: crate::permissions::DataEncodedRecord {
                record_id: id.to_string(),
                message: value,
            },
        }
    }

    fn refresh_response(
        delegate_did: &str,
        owner_did: &str,
        grant_id: &str,
        revocation_grant_id: &str,
    ) -> crate::connect::types::ConnectResponse {
        use crate::connect::types::{ConnectResponse, SessionRevocation};
        let now = Utc::now();
        let new_grant = connect_grant_value(
            grant_id,
            owner_did,
            delegate_did,
            now + chrono::Duration::hours(1),
        );
        let revocation_scope = dwn_rs_core::permissions::PermissionScope::Records(
            dwn_rs_core::permissions::RecordsScope {
                method: dwn_rs_core::permissions::RecordsMethod::Write,
                module: dwn_rs_core::permissions::PERMISSIONS_MODULE_URI.to_string(),
                selector: Some(dwn_rs_core::permissions::RecordsSelector::ContextId(
                    dwn_rs_core::permissions::ContextId(grant_id.to_string()),
                )),
            },
        );
        let revocation_grant = connect_grant_value_with_scope(
            revocation_grant_id,
            owner_did,
            delegate_did,
            now + chrono::Duration::hours(1),
            revocation_scope,
        );
        ConnectResponse {
            provider_did: owner_did.to_string(),
            delegate_did: delegate_did.to_string(),
            aud: "did:example:app".to_string(),
            iat: 10,
            exp: 1000,
            nonce: "nonce".to_string(),
            state: "state".to_string(),
            delegate_grants: vec![new_grant, revocation_grant],
            delegate_portable_did: None,
            session_revocations: vec![SessionRevocation {
                grant_id: grant_id.to_string(),
                revocation_grant_id: revocation_grant_id.to_string(),
            }],
            authentication_proof: None,
            response_type: None,
        }
    }

    fn refresh_request(
        delegate_did: &str,
        owner_did: &str,
    ) -> crate::connect::types::ConnectRequest {
        use crate::connect::types::ConnectRequestType;
        let (mut request, _) = connect_exchange(delegate_did, None, owner_did, "unused");
        request.request_type = Some(ConnectRequestType::Refresh);
        request.delegate_did = Some(delegate_did.to_string());
        request.expected_provider_did = Some(owner_did.to_string());
        request
    }

    async fn refresh_manager(
        fixture: &Fixture,
        source: Arc<RecordingGrantSource>,
    ) -> (AuthManager, AgentSession) {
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
            Some(vec![
                RevocationEntry {
                    grant_id: "old-grant-keep".to_string(),
                    revocation_grant_id: "old-rev-keep".to_string(),
                },
                RevocationEntry {
                    grant_id: "old-grant-expired".to_string(),
                    revocation_grant_id: "old-rev-expired".to_string(),
                },
            ]),
        )
        .await
        .unwrap();
        let mut options = manager_options(fixture);
        options.remote_grant_source = Some(source);
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        options.clock = Some(Arc::new(Utc::now));
        let manager = AuthManager::create(options).await.unwrap();
        let session = manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        (manager, session)
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-010
    async fn refresh_keeps_unexpired_earlier_mappings_and_prunes_expired() {
        let fixture = fixture_with_vault(true).await;
        let source = RecordingGrantSource::new(false);
        let now = Utc::now();
        source.set_local_grants(vec![
            connect_grant_entry(
                "old-grant-keep",
                "did:example:owner",
                "did:example:delegate",
                now + chrono::Duration::hours(1),
            ),
            connect_grant_entry(
                "old-grant-expired",
                "did:example:owner",
                "did:example:delegate",
                now - chrono::Duration::hours(1),
            ),
        ]);
        let (manager, old_session) = refresh_manager(&fixture, source.clone()).await;
        let request = refresh_request("did:example:delegate", "did:example:owner");
        let response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );

        let pending = manager.begin_refresh().await.unwrap();
        let new_session = manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap();

        assert_eq!(new_session.did(), "did:example:owner");
        assert_eq!(new_session.delegate_did(), Some("did:example:delegate"));
        assert_ne!(new_session.generation(), old_session.generation());
        assert!(old_session.ensure_active().await.is_err());
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.revocations,
            vec![
                RevocationEntry {
                    grant_id: "new-grant".to_string(),
                    revocation_grant_id: "new-rev".to_string(),
                },
                RevocationEntry {
                    grant_id: "old-grant-keep".to_string(),
                    revocation_grant_id: "old-rev-keep".to_string(),
                },
            ]
        );
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-010
    async fn refresh_persist_failure_leaves_the_old_session_unchanged() {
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
            Some(vec![RevocationEntry {
                grant_id: "old-grant".to_string(),
                revocation_grant_id: "old-rev".to_string(),
            }]),
        )
        .await
        .unwrap();
        let fail_session_sets = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let storage = Arc::new(FailingSessionStorage {
            inner: fixture.storage.clone(),
            fail_session_sets: fail_session_sets.clone(),
        });
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.storage = storage;
        options.remote_grant_source = Some(source);
        options.clock = Some(Arc::new(Utc::now));
        let manager = AuthManager::create(options).await.unwrap();
        let old_session = manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let persisted_before = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap();
        let keys_before = fixture
            .keys
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .len();
        let request = refresh_request("did:example:delegate", "did:example:owner");
        let response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );
        fail_session_sets.store(true, std::sync::atomic::Ordering::SeqCst);

        let pending = manager.begin_refresh().await.unwrap();
        let error = manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthStorageFailed");
        assert!(manager.session().is_some());
        assert!(old_session.ensure_active().await.is_ok());
        assert_eq!(
            read_persisted_session(fixture.storage.as_ref())
                .await
                .unwrap(),
            persisted_before
        );
        assert_eq!(
            fixture
                .keys
                .list(Some(&fixture.tenant))
                .await
                .unwrap()
                .len(),
            keys_before
        );
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-010
    async fn refresh_keeps_earlier_mapping_when_grant_is_not_found_locally() {
        let fixture = fixture_with_vault(true).await;
        let source = RecordingGrantSource::new(false);
        let now = Utc::now();
        source.set_local_grants(vec![connect_grant_entry(
            "old-grant-expired",
            "did:example:owner",
            "did:example:delegate",
            now - chrono::Duration::hours(1),
        )]);
        let (manager, _old_session) = refresh_manager(&fixture, source.clone()).await;
        let request = refresh_request("did:example:delegate", "did:example:owner");
        let response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );

        let pending = manager.begin_refresh().await.unwrap();
        manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap();

        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.revocations,
            vec![
                RevocationEntry {
                    grant_id: "new-grant".to_string(),
                    revocation_grant_id: "new-rev".to_string(),
                },
                RevocationEntry {
                    grant_id: "old-grant-keep".to_string(),
                    revocation_grant_id: "old-rev-keep".to_string(),
                },
            ]
        );
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-010
    async fn refresh_failures_leave_the_old_session_and_binding_unchanged() {
        let cases = [
            "request_type",
            "request_delegate",
            "response_provider",
            "invalid_grants",
            "import_failure",
        ];
        for case in cases {
            let fixture = fixture_with_vault(true).await;
            let source = RecordingGrantSource::new(case == "import_failure");
            let (manager, old_session) = refresh_manager(&fixture, source).await;
            let persisted_before = read_persisted_session(fixture.storage.as_ref())
                .await
                .unwrap();
            let mut request = refresh_request("did:example:delegate", "did:example:owner");
            let mut response = refresh_response(
                "did:example:delegate",
                "did:example:owner",
                "new-grant",
                "new-rev",
            );
            match case {
                "request_type" => request.request_type = None,
                "request_delegate" => request.delegate_did = Some("did:example:other".to_string()),
                "response_provider" => response.provider_did = "did:example:other".to_string(),
                "invalid_grants" => {
                    response.delegate_grants = vec![connect_grant_value(
                        "new-grant",
                        "did:example:owner",
                        "did:example:delegate",
                        Utc::now() + chrono::Duration::hours(1),
                    )];
                    response.session_revocations.clear();
                    // Replace with write scope outside the requested read scope.
                    response.delegate_grants = vec![connect_grant_value_with_scope(
                        "new-grant",
                        "did:example:owner",
                        "did:example:delegate",
                        Utc::now() + chrono::Duration::hours(1),
                        dwn_rs_core::permissions::PermissionScope::Records(
                            dwn_rs_core::permissions::RecordsScope {
                                method: dwn_rs_core::permissions::RecordsMethod::Write,
                                module: "https://example.com/notes".to_string(),
                                selector: None,
                            },
                        ),
                    )];
                }
                _ => {}
            }
            let pending = manager.begin_refresh().await.unwrap();
            let error = manager
                .complete_refresh(pending, &request, response, None)
                .await
                .unwrap_err();
            match case {
                "invalid_grants" => assert_eq!(error.code(), "ConnectGrantScopeNotRequested"),
                "import_failure" => assert_eq!(error.code(), "TestImportFailed"),
                _ => assert_eq!(error.code(), "AuthManagerConnectInvalid"),
            }
            assert_eq!(
                read_persisted_session(fixture.storage.as_ref())
                    .await
                    .unwrap(),
                persisted_before,
                "case {case}"
            );
            assert!(manager.session().is_some(), "case {case}");
            assert!(old_session.ensure_active().await.is_ok(), "case {case}");
        }
    }

    fn connect_delegate_portable(seed: u8) -> (String, crate::connect::types::SealedDelegateDid) {
        use crate::connect::types::SealedDelegateDid;
        let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let public = base64url.encode(signing.verifying_key().as_bytes());
        let private = base64url.encode(signing.as_bytes());
        let public_jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": public,
            "alg": "EdDSA"
        });
        let encoded = base64url.encode(serde_json::to_vec(&public_jwk).unwrap());
        let did = format!("did:jwk:{encoded}");
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#0"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": public_jwk
            }],
            "authentication": [format!("{did}#0")],
            "assertionMethod": [format!("{did}#0")],
            "keyAgreement": [format!("{did}#0")],
            "capabilityInvocation": [format!("{did}#0")],
            "capabilityDelegation": [format!("{did}#0")]
        });
        let private_jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": public,
            "d": private
        });
        let sealed =
            SealedDelegateDid::new(did.clone(), document, json!({}), Some(vec![private_jwk]))
                .unwrap();
        (did, sealed)
    }

    fn connect_exchange(
        delegate_did: &str,
        portable: Option<crate::connect::types::SealedDelegateDid>,
        owner: &str,
        grant_id: &str,
    ) -> (
        crate::connect::types::ConnectRequest,
        crate::connect::types::ConnectResponse,
    ) {
        use crate::connect::types::{
            ConnectPermissionRequest, ConnectRequest, ConnectResponse, ReplyDescriptor,
            X25519PublicJwk,
        };
        let scope = serde_json::from_value(json!({
            "interface": "Records",
            "method": "Read",
            "module": "https://example.com/notes"
        }))
        .unwrap();
        let request = ConnectRequest {
            client_did: "did:example:app".to_string(),
            app_name: "Test App".to_string(),
            app_icon: None,
            application_id: None,
            client_metadata: None,
            authentication: None,
            permission_requests: vec![ConnectPermissionRequest {
                module_definition: connect_definition(),
                permission_scopes: vec![scope],
            }],
            requested_session_ttl_seconds: None,
            delegate_did: None,
            request_type: None,
            expected_provider_did: None,
            supported_did_methods: vec!["did:jwk".to_string()],
            nonce: "nonce".to_string(),
            state: "state".to_string(),
            response_key: X25519PublicJwk::from_bytes([1u8; 32]),
            reply: ReplyDescriptor::PostMessage,
        };
        let response = ConnectResponse {
            provider_did: owner.to_string(),
            delegate_did: delegate_did.to_string(),
            aud: "did:example:app".to_string(),
            iat: 10,
            exp: 1000,
            nonce: "nonce".to_string(),
            state: "state".to_string(),
            delegate_grants: vec![connect_grant_value(
                grant_id,
                owner,
                delegate_did,
                Utc::now() + chrono::Duration::hours(1),
            )],
            delegate_portable_did: portable,
            session_revocations: Vec::new(),
            authentication_proof: None,
            response_type: None,
        };
        (request, response)
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn complete_connect_installs_delegated_session_and_persists_binding() {
        let fixture = fixture_with_vault(true).await;
        fixture.vault.lock().await.unwrap();
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source.clone());
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(21);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );

        let pending = manager.begin_connect().unwrap();
        let session = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap();

        assert_eq!(session.did(), "did:example:owner");
        assert_eq!(session.delegate_did(), Some(delegate_did.as_str()));
        assert_eq!(manager.state(), AuthState::Connected);
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.connected_did, "did:example:owner");
        assert_eq!(
            persisted.delegate_did.as_deref(),
            Some(delegate_did.as_str())
        );
        assert_eq!(lock_unpoisoned(&source.imports).len(), 1);
        assert!(fixture
            .manager
            .identity_discovery
            .get(&fixture.tenant, &delegate_did)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn complete_connect_invalidated_by_lock_changes_nothing() {
        let fixture = fixture_with_vault(true).await;
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source.clone());
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(22);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );

        let pending = manager.begin_connect().unwrap();
        manager.lock().await.unwrap();
        let error = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInvalidated");
        assert!(manager.session().is_none());
        assert!(fixture
            .storage
            .get(STORAGE_KEY_SESSION)
            .await
            .unwrap()
            .is_none());
        assert!(fixture
            .identities
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    // Covers: DWN-AUTH-006
    async fn complete_connect_import_failure_removes_first_connect_identity_and_keys() {
        let fixture = fixture_with_vault(true).await;
        let source = RecordingGrantSource::new(true);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(23);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );

        let pending = manager.begin_connect().unwrap();
        let error = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "TestImportFailed");
        assert!(manager.session().is_none());
        assert!(fixture
            .identities
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .is_empty());
        assert!(fixture
            .keys
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .is_empty());
        assert!(fixture
            .storage
            .get(STORAGE_KEY_SESSION)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn complete_connect_replacing_delegate_journals_revocations_and_clears_keys() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:old-delegate",
                "Old Delegate",
                Some("did:example:owner"),
                24,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:old-delegate"),
            Some(vec![RevocationEntry {
                grant_id: "old-grant".to_string(),
                revocation_grant_id: "old-revocation".to_string(),
            }]),
        )
        .await
        .unwrap();
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(25);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );

        let pending = manager.begin_connect().unwrap();
        manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::default(),
            )
            .await
            .unwrap();

        assert!(fixture
            .cleaner
            .cleared()
            .contains(&"did:example:old-delegate".to_string()));
        let entries = read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].delegate_did, "did:example:old-delegate");
        assert_eq!(entries[0].revocations[0].grant_id, "old-grant");
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.delegate_did.as_deref(),
            Some(delegate_did.as_str())
        );
    }

    #[derive(Default)]
    struct GrantBackend {
        owner: Mutex<Vec<crate::permissions::DataEncodedRecord>>,
        delegate: Mutex<Vec<crate::permissions::DataEncodedRecord>>,
        revoked_local: Mutex<BTreeSet<String>>,
        revoked_remote: Mutex<BTreeSet<String>>,
        remote_grants_missing: Mutex<bool>,
        fail_remote: Mutex<bool>,
        remote_started: Mutex<Option<Arc<Notify>>>,
        remote_release: Mutex<Option<Arc<Notify>>>,
    }

    impl crate::permissions::PermissionRecordBackend for GrantBackend {
        fn query<'a>(
            &'a self,
            request: crate::permissions::PermissionQuery,
        ) -> crate::permissions::PermissionFuture<'a, Vec<crate::permissions::DataEncodedRecord>>
        {
            let target = request.target.clone();
            let remote = request.remote;
            let fail_remote = *lock_unpoisoned(&self.fail_remote) && remote;
            let remote_grants_missing = remote && *lock_unpoisoned(&self.remote_grants_missing);
            let started = lock_unpoisoned(&self.remote_started).clone();
            let release = lock_unpoisoned(&self.remote_release).clone();
            Box::pin(async move {
                if remote {
                    if let Some(started) = started {
                        started.notify_one();
                    }
                    if let Some(release) = release {
                        release.notified().await;
                    }
                }
                if fail_remote {
                    return Err(crate::permissions::PermissionsError::ReadFailed {
                        operation: "remote check",
                        code: 500,
                        detail: "remote failure".to_string(),
                    });
                }
                if remote_grants_missing {
                    return Ok(Vec::new());
                }
                let source = if target == "did:example:owner" {
                    &self.owner
                } else {
                    &self.delegate
                };
                Ok(lock_unpoisoned(source).clone())
            })
        }

        fn read<'a>(
            &'a self,
            request: crate::permissions::PermissionRecordRead,
        ) -> crate::permissions::PermissionFuture<'a, Option<crate::permissions::DataEncodedRecord>>
        {
            let remote = request.remote;
            let fail_remote = remote && *lock_unpoisoned(&self.fail_remote);
            let revoked = if remote {
                self.revoked_remote.lock().unwrap()
            } else {
                self.revoked_local.lock().unwrap()
            }
            .clone();
            let started = lock_unpoisoned(&self.remote_started).clone();
            let release = lock_unpoisoned(&self.remote_release).clone();
            let parent = request.filter.parent_id.clone();
            Box::pin(async move {
                if remote {
                    if let Some(started) = started {
                        started.notify_one();
                    }
                    if let Some(release) = release {
                        release.notified().await;
                    }
                }
                if fail_remote {
                    return Err(crate::permissions::PermissionsError::ReadFailed {
                        operation: "remote revocation check",
                        code: 500,
                        detail: "remote failure".to_string(),
                    });
                }
                if parent.is_some_and(|id| revoked.contains(&id)) {
                    Ok(Some(crate::permissions::DataEncodedRecord {
                        record_id: "revocation".to_string(),
                        message: json!({}),
                    }))
                } else {
                    Ok(None)
                }
            })
        }

        fn write<'a>(
            &'a self,
            _request: crate::permissions::PermissionWrite,
        ) -> crate::permissions::PermissionFuture<'a, crate::permissions::PermissionWriteOutcome>
        {
            Box::pin(async {
                Err(crate::permissions::PermissionsError::Backend {
                    operation: "write",
                    detail: "read-only test backend".to_string(),
                })
            })
        }
    }

    fn status_grant_value(
        id: &str,
        created_at: chrono::DateTime<Utc>,
        expires: chrono::DateTime<Utc>,
    ) -> serde_json::Value {
        use dwn_rs_core::permissions::{
            ConnectSessionMetadata, ConnectSessionTransport, PermissionScope, RecordsMethod,
            RecordsScope,
        };
        connect_grant_value_full(
            id,
            "did:example:owner",
            "did:example:delegate",
            expires,
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Read,
                module: "https://example.com/notes".to_string(),
                selector: None,
            }),
            Some(ConnectSessionMetadata {
                id: "session-1".to_string(),
                application_id: None,
                app_name: Some("Test App".to_string()),
                app_icon: None,
                origin: None,
                user_agent: None,
                platform: None,
                language: None,
                languages: None,
                timezone: None,
                transport: Some(ConnectSessionTransport::PostMessage),
                created_at,
                expires_at: expires,
            }),
        )
    }

    fn status_record(value: serde_json::Value, id: &str) -> crate::permissions::DataEncodedRecord {
        crate::permissions::DataEncodedRecord {
            record_id: id.to_string(),
            message: value,
        }
    }

    struct ConnectionFixture {
        fixture: Fixture,
        manager: AuthManager,
        session: AgentSession,
        backend: Arc<GrantBackend>,
        sync: Arc<crate::session::MemorySessionSyncControl>,
    }

    async fn connection_fixture(
        now: chrono::DateTime<Utc>,
        grant_created: chrono::DateTime<Utc>,
        grant_expires: chrono::DateTime<Utc>,
        with_sync: bool,
    ) -> ConnectionFixture {
        let fixture = fixture_with_vault(true).await;
        let backend = Arc::new(GrantBackend::default());
        let grant_id = "grant-status";
        let record = status_record(
            status_grant_value(grant_id, grant_created, grant_expires),
            grant_id,
        );
        lock_unpoisoned(&backend.owner).push(record.clone());
        lock_unpoisoned(&backend.delegate).push(record);
        let permissions = Arc::new(crate::permissions::PermissionsApi::new(backend.clone()));
        let sync = Arc::new(crate::session::MemorySessionSyncControl::new());
        let sync_control: Option<Arc<dyn crate::session::SessionSyncControl>> =
            with_sync.then(|| sync.clone() as Arc<dyn crate::session::SessionSyncControl>);
        let runtime = SessionRuntime {
            permissions: Some(permissions.clone()),
            sync: sync_control,
            ..Default::default()
        };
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
        let mut options = manager_options(&fixture);
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        options.remote_grant_source = Some(RecordingGrantSource::new(false));
        options.clock = Some(Arc::new(move || now));
        options.session_runtime = runtime;
        let manager = AuthManager::create(options).await.unwrap();
        let session = manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let binding = session.sync_binding();
        let _ = sync.register(binding.clone());
        ConnectionFixture {
            fixture,
            manager,
            session,
            backend,
            sync,
        }
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_reports_expired_once_parks_and_clears_caches() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(2),
            now - chrono::Duration::hours(1),
            true,
        )
        .await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = fixture
            .manager
            .on(move |event| captured.lock().unwrap().push(event.clone()));

        let first = fixture
            .manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert_eq!(first.status.state, ConnectionState::Expired);
        assert!(first.parked);
        assert!(!first.parking_pending);
        assert!(first.reported);
        assert!(
            fixture
                .sync
                .state(&fixture.session.sync_binding())
                .unwrap()
                .unwrap()
                .parked
        );
        assert!(fixture
            .fixture
            .cleaner
            .cleared()
            .contains(&"did:example:delegate".to_string()));
        let second = fixture
            .manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert!(!second.reported);
        let status_events = events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, AuthEvent::ConnectionStatus { .. }))
            .count();
        assert_eq!(status_events, 1);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_without_sync_control_reports_parking_pending() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(2),
            now - chrono::Duration::hours(1),
            false,
        )
        .await;
        let result = fixture
            .manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert_eq!(result.status.state, ConnectionState::Expired);
        assert!(!result.parked);
        assert!(result.parking_pending);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_reports_remote_revocation_and_failed_remote_changes_nothing() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            true,
        )
        .await;
        let local = fixture
            .manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert_eq!(local.status.state, ConnectionState::Active);

        lock_unpoisoned(&fixture.backend.revoked_remote).insert("grant-status".to_string());
        let remote = fixture
            .manager
            .check_connection(ConnectionCheckOptions {
                expiring_soon_threshold_seconds: None,
                check_remote_revoked: true,
            })
            .await
            .unwrap();
        assert_eq!(remote.status.state, ConnectionState::Revoked);
        assert!(remote.parked);

        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = fixture
            .manager
            .on(move |event| captured.lock().unwrap().push(event.clone()));
        *lock_unpoisoned(&fixture.backend.fail_remote) = true;
        let error = fixture
            .manager
            .check_connection(ConnectionCheckOptions {
                expiring_soon_threshold_seconds: None,
                check_remote_revoked: true,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "PermissionsReadFailed");
        assert!(events.lock().unwrap().is_empty());

        let local_after = fixture
            .manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert_eq!(local_after.status.state, ConnectionState::Revoked);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_sees_local_revocation_with_remote_check_enabled() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            true,
        )
        .await;
        lock_unpoisoned(&fixture.backend.revoked_local).insert("grant-status".to_string());
        let check = fixture
            .manager
            .check_connection(ConnectionCheckOptions {
                expiring_soon_threshold_seconds: None,
                check_remote_revoked: true,
            })
            .await
            .unwrap();
        assert_eq!(check.status.state, ConnectionState::Revoked);
        assert!(check.parked);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_ignores_grants_absent_from_the_remote_list() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            true,
        )
        .await;
        *lock_unpoisoned(&fixture.backend.remote_grants_missing) = true;
        let check = fixture
            .manager
            .check_connection(ConnectionCheckOptions {
                expiring_soon_threshold_seconds: None,
                check_remote_revoked: true,
            })
            .await
            .unwrap();
        assert_eq!(check.status.state, ConnectionState::Active);
        assert!(!check.parked);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_remembers_confirmed_remote_revocation() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            true,
        )
        .await;
        lock_unpoisoned(&fixture.backend.revoked_remote).insert("grant-status".to_string());
        let remote = fixture
            .manager
            .check_connection(ConnectionCheckOptions {
                expiring_soon_threshold_seconds: None,
                check_remote_revoked: true,
            })
            .await
            .unwrap();
        assert_eq!(remote.status.state, ConnectionState::Revoked);
        assert!(remote.parked);

        let local = fixture
            .manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert_eq!(local.status.state, ConnectionState::Revoked);
        assert!(!local.reported);
    }

    type TestSyncFuture<'a> =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 'a>>;

    struct ParkFailsSync;

    impl crate::session::SessionSyncControl for ParkFailsSync {
        fn stop<'a>(&'a self, _binding: crate::session::SessionSyncBinding) -> TestSyncFuture<'a> {
            Box::pin(async { Ok(()) })
        }

        fn park<'a>(&'a self, _binding: crate::session::SessionSyncBinding) -> TestSyncFuture<'a> {
            Box::pin(async {
                Err(SessionError::Sync {
                    operation: "park",
                    detail: "park failed".to_string(),
                })
            })
        }

        fn resume<'a>(
            &'a self,
            _binding: crate::session::SessionSyncBinding,
        ) -> TestSyncFuture<'a> {
            Box::pin(async { Ok(()) })
        }

        fn refresh_registration<'a>(
            &'a self,
            _binding: crate::session::SessionSyncBinding,
        ) -> TestSyncFuture<'a> {
            Box::pin(async { Ok(()) })
        }
    }

    struct FailingStopSync;

    impl crate::session::SessionSyncControl for FailingStopSync {
        fn stop<'a>(&'a self, _binding: crate::session::SessionSyncBinding) -> TestSyncFuture<'a> {
            Box::pin(async {
                Err(SessionError::Sync {
                    operation: "stop sync",
                    detail: "stop failed".to_string(),
                })
            })
        }

        fn park<'a>(&'a self, _binding: crate::session::SessionSyncBinding) -> TestSyncFuture<'a> {
            Box::pin(async { Ok(()) })
        }

        fn resume<'a>(
            &'a self,
            _binding: crate::session::SessionSyncBinding,
        ) -> TestSyncFuture<'a> {
            Box::pin(async { Ok(()) })
        }

        fn refresh_registration<'a>(
            &'a self,
            _binding: crate::session::SessionSyncBinding,
        ) -> TestSyncFuture<'a> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_clears_caches_and_reports_when_parking_fails() {
        let now = Utc::now();
        let fixture = fixture_with_vault(true).await;
        let backend = Arc::new(GrantBackend::default());
        let record = status_record(
            status_grant_value(
                "grant-status",
                now - chrono::Duration::hours(2),
                now - chrono::Duration::hours(1),
            ),
            "grant-status",
        );
        lock_unpoisoned(&backend.owner).push(record.clone());
        lock_unpoisoned(&backend.delegate).push(record);
        let permissions = Arc::new(crate::permissions::PermissionsApi::new(backend));
        let runtime = SessionRuntime {
            permissions: Some(permissions),
            sync: Some(Arc::new(ParkFailsSync)),
            ..Default::default()
        };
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
        let mut options = manager_options(&fixture);
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        options.remote_grant_source = Some(RecordingGrantSource::new(false));
        options.clock = Some(Arc::new(move || now));
        options.session_runtime = runtime;
        let manager = AuthManager::create(options).await.unwrap();
        manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));

        let error = manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AgentSessionSyncFailed");
        assert!(fixture
            .cleaner
            .cleared()
            .contains(&"did:example:delegate".to_string()));
        assert!(manager.session().is_some());
        let status_events = events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, AuthEvent::ConnectionStatus { .. }))
            .count();
        assert_eq!(status_events, 1);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn check_connection_race_with_refresh_does_not_park_new_session() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            true,
        )
        .await;
        lock_unpoisoned(&fixture.backend.revoked_remote).insert("grant-status".to_string());
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *lock_unpoisoned(&fixture.backend.remote_started) = Some(started.clone());
        *lock_unpoisoned(&fixture.backend.remote_release) = Some(release.clone());
        let (request, response) = (
            refresh_request("did:example:delegate", "did:example:owner"),
            refresh_response(
                "did:example:delegate",
                "did:example:owner",
                "new-grant",
                "new-rev",
            ),
        );
        let manager = &fixture.manager;
        let check = manager.check_connection(ConnectionCheckOptions {
            expiring_soon_threshold_seconds: None,
            check_remote_revoked: true,
        });
        let refresh = async {
            started.notified().await;
            let pending = manager.begin_refresh().await.unwrap();
            let new_session = manager
                .complete_refresh(pending, &request, response, None)
                .await
                .unwrap();
            release.notify_one();
            new_session
        };
        let (check_result, new_session) = tokio::join!(check, refresh);
        let check_result = check_result.unwrap();
        assert_eq!(check_result.status.state, ConnectionState::Revoked);
        assert!(!check_result.parked);
        assert!(!check_result.reported);
        let binding = new_session.sync_binding();
        let _ = fixture.sync.register(binding.clone());
        assert!(!fixture.sync.is_parked(&binding).unwrap());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-010
    async fn refresh_keeps_new_session_active_when_old_sync_stop_fails() {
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
            Some(vec![RevocationEntry {
                grant_id: "old-grant".to_string(),
                revocation_grant_id: "old-rev".to_string(),
            }]),
        )
        .await
        .unwrap();
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        options.clock = Some(Arc::new(Utc::now));
        options.session_runtime.sync = Some(Arc::new(FailingStopSync));
        let manager = AuthManager::create(options).await.unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));
        let old_session = manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let request = refresh_request("did:example:delegate", "did:example:owner");
        let response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );

        let pending = manager.begin_refresh().await.unwrap();
        let new_session = manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap();

        assert_eq!(manager.state(), AuthState::Connected);
        assert!(new_session.ensure_active().await.is_ok());
        assert!(old_session.ensure_active().await.is_err());
        assert!(events.lock().unwrap().iter().any(|event| matches!(
            event,
            AuthEvent::SessionCleanupFailed { error }
                if error.code() == "AgentSessionSyncFailed"
        )));
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.delegate_did.as_deref(),
            Some("did:example:delegate")
        );
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn complete_connect_keeps_identity_and_session_when_old_sync_stop_fails() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity("did:example:owner", "Owner", None, 1)
            .await;
        fixture.manager.lock().await.unwrap();
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        options.session_runtime.sync = Some(Arc::new(FailingStopSync));
        let manager = AuthManager::create(options).await.unwrap();
        let old_session = manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let (delegate_did, portable) = connect_delegate_portable(33);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));

        let pending = manager.begin_connect().unwrap();
        let session = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap();

        assert_eq!(session.did(), "did:example:owner");
        assert_eq!(session.delegate_did(), Some(delegate_did.as_str()));
        assert_eq!(manager.state(), AuthState::Connected);
        assert!(session.ensure_active().await.is_ok());
        assert!(old_session.ensure_active().await.is_err());
        assert!(events.lock().unwrap().iter().any(|event| matches!(
            event,
            AuthEvent::SessionCleanupFailed { error }
                if error.code() == "AgentSessionSyncFailed"
        )));
        assert!(fixture
            .manager
            .identity_discovery
            .get(&fixture.tenant, &delegate_did)
            .await
            .unwrap()
            .is_some());
        assert!(!fixture
            .keys
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .is_empty());
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.delegate_did.as_deref(),
            Some(delegate_did.as_str())
        );
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn failed_delegate_replacement_restores_binding_and_journal() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:old-delegate",
                "Old Delegate",
                Some("did:example:owner"),
                41,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:old-delegate"),
            Some(vec![RevocationEntry {
                grant_id: "old-grant".to_string(),
                revocation_grant_id: "old-rev".to_string(),
            }]),
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let storage = Arc::new(GatedStorage {
            inner: fixture.storage.clone(),
            gate_armed: std::sync::atomic::AtomicBool::new(true),
            started: started.clone(),
            release: release.clone(),
        });
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.storage = storage;
        options.remote_grant_source = Some(source);
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(43);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        let pending = manager.begin_connect().unwrap();
        let mut complete = Box::pin(manager.complete_connect(
            pending,
            &request,
            response,
            None,
            CompleteConnectOptions::with_password(PASSWORD),
        ));
        tokio::select! {
            _ = &mut complete => panic!("connect completed before the binding write"),
            _ = started.notified() => {}
        }
        manager.invalidate_connection_attempts();
        release.notify_one();
        let error = complete.await.unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInvalidated");

        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.delegate_did.as_deref(),
            Some("did:example:old-delegate")
        );
        assert!(read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap()
            .is_empty());
        assert!(manager
            .identity_discovery
            .get(&fixture.tenant, &delegate_did)
            .await
            .unwrap()
            .is_none());

        manager.lock().await.unwrap();
        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();
        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert_eq!(
            outcome.session.unwrap().delegate_did(),
            Some("did:example:old-delegate")
        );
    }

    struct RollbackFailingStorage {
        inner: Arc<MemoryStorage>,
        gate_armed: std::sync::atomic::AtomicBool,
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl StorageAdapter for RollbackFailingStorage {
        fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
            self.inner.get(key)
        }

        fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
            if key == STORAGE_KEY_SESSION
                && self
                    .gate_armed
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let started = self.started.clone();
                let release = self.release.clone();
                let inner = self.inner.clone();
                let key = key.to_string();
                let value = value.to_string();
                return Box::pin(async move {
                    started.notify_one();
                    release.notified().await;
                    inner.set(&key, &value).await
                });
            }
            self.inner.set(key, value)
        }

        fn remove<'a>(&'a self, key: &'a str) -> StorageFuture<'a, ()> {
            if key == STORAGE_KEY_SESSION {
                return Box::pin(async { Err(StorageError::failed("injected rollback failure")) });
            }
            self.inner.remove(key)
        }

        fn clear(&self) -> StorageFuture<'_, ()> {
            self.inner.clear()
        }

        fn close(&self) -> StorageFuture<'_, ()> {
            self.inner.close()
        }
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn failed_first_connect_removes_identity_keys_and_binding() {
        let fixture = fixture_with_vault(true).await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let storage = Arc::new(GatedStorage {
            inner: fixture.storage.clone(),
            gate_armed: std::sync::atomic::AtomicBool::new(true),
            started: started.clone(),
            release: release.clone(),
        });
        let mut options = manager_options(&fixture);
        options.storage = storage;
        options.remote_grant_source = Some(RecordingGrantSource::new(false));
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(37);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        let pending = manager.begin_connect().unwrap();
        let mut complete = Box::pin(manager.complete_connect(
            pending,
            &request,
            response,
            None,
            CompleteConnectOptions::with_password(PASSWORD),
        ));
        tokio::select! {
            _ = &mut complete => panic!("connect completed before the binding write"),
            _ = started.notified() => {}
        }
        manager.invalidate_connection_attempts();
        release.notify_one();
        let error = complete.await.unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInvalidated");

        assert!(manager
            .identity_discovery
            .get(&fixture.tenant, &delegate_did)
            .await
            .unwrap()
            .is_none());
        assert!(fixture
            .keys
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .is_empty());
        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap();
        assert!(persisted
            .as_ref()
            .and_then(|session| session.delegate_did.as_deref())
            .is_none_or(|delegate| delegate != delegate_did));
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn failed_first_connect_keeps_identity_and_reports_when_binding_rollback_fails() {
        let fixture = fixture_with_vault(true).await;
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let storage = Arc::new(RollbackFailingStorage {
            inner: fixture.storage.clone(),
            gate_armed: std::sync::atomic::AtomicBool::new(true),
            started: started.clone(),
            release: release.clone(),
        });
        let mut options = manager_options(&fixture);
        options.storage = storage;
        options.remote_grant_source = Some(RecordingGrantSource::new(false));
        let manager = AuthManager::create(options).await.unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));
        let (delegate_did, portable) = connect_delegate_portable(38);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        let pending = manager.begin_connect().unwrap();
        let mut complete = Box::pin(manager.complete_connect(
            pending,
            &request,
            response,
            None,
            CompleteConnectOptions::with_password(PASSWORD),
        ));
        tokio::select! {
            _ = &mut complete => panic!("connect completed before the binding write"),
            _ = started.notified() => {}
        }
        manager.invalidate_connection_attempts();
        release.notify_one();
        let error = complete.await.unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInvalidated");

        assert!(manager
            .identity_discovery
            .get(&fixture.tenant, &delegate_did)
            .await
            .unwrap()
            .is_some());
        assert!(!fixture
            .keys
            .list(Some(&fixture.tenant))
            .await
            .unwrap()
            .is_empty());
        assert!(events.lock().unwrap().iter().any(|event| matches!(
            event,
            AuthEvent::SessionCleanupFailed { error }
                if error.code() == "AgentSessionCleanupFailed"
        )));
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-009
    async fn stale_check_after_refresh_preserves_new_lifetime_remembered_revocation() {
        let now = Utc::now();
        let fixture = connection_fixture(
            now,
            now - chrono::Duration::hours(1),
            now + chrono::Duration::hours(1),
            true,
        )
        .await;
        lock_unpoisoned(&fixture.backend.revoked_remote).insert("grant-status".to_string());
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *lock_unpoisoned(&fixture.backend.remote_started) = Some(started.clone());
        *lock_unpoisoned(&fixture.backend.remote_release) = Some(release.clone());
        let manager = &fixture.manager;
        let mut stale = Box::pin(manager.check_connection(ConnectionCheckOptions {
            expiring_soon_threshold_seconds: None,
            check_remote_revoked: true,
        }));
        tokio::select! {
            _ = &mut stale => panic!("stale check finished before the remote read gate"),
            _ = started.notified() => {}
        }

        let request = refresh_request("did:example:delegate", "did:example:owner");
        let response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );
        let pending = manager.begin_refresh().await.unwrap();
        let new_session = manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap();
        let _ = fixture.sync.register(new_session.sync_binding());
        *lock_unpoisoned(&fixture.backend.remote_started) = None;
        *lock_unpoisoned(&fixture.backend.remote_release) = None;

        let new_check = manager
            .check_connection(ConnectionCheckOptions {
                expiring_soon_threshold_seconds: None,
                check_remote_revoked: true,
            })
            .await
            .unwrap();
        assert_eq!(new_check.status.state, ConnectionState::Revoked);

        release.notify_one();
        let stale_result = stale.await.unwrap();
        assert_eq!(stale_result.status.state, ConnectionState::Revoked);
        assert!(!stale_result.parked);

        let local_check = manager
            .check_connection(ConnectionCheckOptions::default())
            .await
            .unwrap();
        assert_eq!(local_check.status.state, ConnectionState::Revoked);
    }

    struct RollbackSetFailingStorage {
        inner: Arc<MemoryStorage>,
        gate_armed: std::sync::atomic::AtomicBool,
        fail_session_sets: std::sync::atomic::AtomicBool,
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl StorageAdapter for RollbackSetFailingStorage {
        fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
            self.inner.get(key)
        }

        fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
            if key == STORAGE_KEY_SESSION {
                if self
                    .gate_armed
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    let started = self.started.clone();
                    let release = self.release.clone();
                    let inner = self.inner.clone();
                    let key = key.to_string();
                    let value = value.to_string();
                    return Box::pin(async move {
                        started.notify_one();
                        release.notified().await;
                        inner.set(&key, &value).await
                    });
                }
                if self
                    .fail_session_sets
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Box::pin(async {
                        Err(StorageError::failed("injected rollback set failure"))
                    });
                }
            }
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

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn failed_connect_rollback_keeps_staged_journal_when_session_restore_fails() {
        let fixture = fixture_with_vault(true).await;
        fixture
            .add_identity(
                "did:example:old-delegate",
                "Old Delegate",
                Some("did:example:owner"),
                41,
            )
            .await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:old-delegate"),
            Some(vec![RevocationEntry {
                grant_id: "old-grant".to_string(),
                revocation_grant_id: "old-rev".to_string(),
            }]),
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let storage = Arc::new(RollbackSetFailingStorage {
            inner: fixture.storage.clone(),
            gate_armed: std::sync::atomic::AtomicBool::new(true),
            fail_session_sets: std::sync::atomic::AtomicBool::new(false),
            started: started.clone(),
            release: release.clone(),
        });
        let mut options = manager_options(&fixture);
        options.storage = storage.clone();
        options.remote_grant_source = Some(RecordingGrantSource::new(false));
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(45);
        let (request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        let pending = manager.begin_connect().unwrap();
        let mut complete = Box::pin(manager.complete_connect(
            pending,
            &request,
            response,
            None,
            CompleteConnectOptions::with_password(PASSWORD),
        ));
        tokio::select! {
            _ = &mut complete => panic!("connect completed before the binding write"),
            _ = started.notified() => {}
        }
        manager.invalidate_connection_attempts();
        storage
            .fail_session_sets
            .store(true, std::sync::atomic::Ordering::SeqCst);
        release.notify_one();
        let error = complete.await.unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectionInvalidated");

        let entries = read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].delegate_did, "did:example:old-delegate");
        assert_eq!(
            entries[0].revocations,
            vec![RevocationEntry {
                grant_id: "old-grant".to_string(),
                revocation_grant_id: "old-rev".to_string(),
            }]
        );
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn sync_remote_grants_does_not_reimport_locally_revoked_grant() {
        let fixture = fixture_with_vault(true).await;
        add_delegate_identity(&fixture).await;
        let (clock, _time) = fixed_clock(1_700_000_000_000);
        let future = at_millis(1_700_000_060_000);
        let revoked_grant = test_grant(
            "local-revoked",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/revoked")),
            future,
            Some("e30"),
        );
        let active_local = test_grant(
            "local-active",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/active")),
            future,
            Some("e30"),
        );
        let new_remote = test_grant(
            "new-grant",
            "did:example:owner",
            "did:example:delegate",
            test_scope(Some("https://module.example/new")),
            future,
            Some("e30"),
        );
        let source = Arc::new(MockGrantSource::new(
            vec![revoked_grant.clone(), new_remote],
            vec![revoked_grant, active_local],
        ));
        source.mark_revoked("local-revoked");
        let scope = Arc::new(RecordingSyncScope::new(true));
        let manager =
            delegated_manager(&fixture, Some(source.clone()), Some(scope.clone()), clock).await;
        persist_session_binding(
            fixture.storage.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(Vec::new()),
        )
        .await
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let _subscription = manager.on(move |event| captured.lock().unwrap().push(event.clone()));

        let result = manager
            .sync_remote_grants(SyncRemoteGrantsOptions::default())
            .await
            .unwrap();
        assert_eq!(result.imported_count, 1);
        assert_eq!(result.added_modules, vec!["https://module.example/new"]);
        assert_eq!(source.import_calls(), 1);
        let calls = scope.take_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].modules,
            SyncScopeModules::Modules(vec![
                "https://module.example/active".to_string(),
                "https://module.example/new".to_string(),
            ])
        );
        assert!(events.lock().unwrap().contains(&AuthEvent::GrantsUpdated {
            connected_did: "did:example:owner".to_string(),
            delegate_did: "did:example:delegate".to_string(),
            imported_count: 1,
            added_modules: vec!["https://module.example/new".to_string()],
        }));
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-010
    async fn refresh_prunes_expired_mapping_for_locally_revoked_grant() {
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
            Some(vec![RevocationEntry {
                grant_id: "old-grant-revoked-expired".to_string(),
                revocation_grant_id: "old-rev".to_string(),
            }]),
        )
        .await
        .unwrap();
        let source = RecordingGrantSource::new(false);
        let now = Utc::now();
        source.set_local_grants(vec![connect_grant_entry(
            "old-grant-revoked-expired",
            "did:example:owner",
            "did:example:delegate",
            now - chrono::Duration::hours(1),
        )]);
        source.mark_revoked("old-grant-revoked-expired");
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        options.delegate_key_cleaner = Some(fixture.cleaner.clone());
        options.clock = Some(Arc::new(Utc::now));
        let manager = AuthManager::create(options).await.unwrap();
        manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        let request = refresh_request("did:example:delegate", "did:example:owner");
        let response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );

        let pending = manager.begin_refresh().await.unwrap();
        manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap();

        let persisted = read_persisted_session(fixture.storage.as_ref())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            persisted.revocations,
            vec![RevocationEntry {
                grant_id: "new-grant".to_string(),
                revocation_grant_id: "new-rev".to_string(),
            }]
        );
    }

    #[derive(Clone, Copy)]
    enum TestTransportBehavior {
        Accept,
        Conflict,
        Reject,
        Hang,
    }

    struct TestRevocationTransport {
        endpoints: Vec<String>,
        log: Arc<Mutex<Vec<String>>>,
        behavior: TestTransportBehavior,
        entered: Arc<Notify>,
        identities: Arc<InMemoryIdentityStore>,
        tenant: String,
        delegate: String,
        identity_present_at_send: Mutex<Option<bool>>,
    }

    impl std::fmt::Debug for TestRevocationTransport {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("TestRevocationTransport")
                .finish_non_exhaustive()
        }
    }

    impl RemoteDwnTransport for TestRevocationTransport {
        fn resolve_endpoints<'a>(
            &'a self,
            _target_did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            let endpoints = self.endpoints.clone();
            Box::pin(async move { Ok(endpoints) })
        }

        fn send<'a>(
            &'a self,
            endpoint: &'a str,
            request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            self.log.lock().unwrap().push(format!("send:{endpoint}"));
            Box::pin(async move {
                let present = self
                    .identities
                    .get(Some(&self.tenant), &self.delegate, false)
                    .await
                    .unwrap()
                    .is_some();
                *self.identity_present_at_send.lock().unwrap() = Some(present);
                self.entered.notify_one();
                let behavior = self.behavior;
                let has_data = request.data.is_some();
                if !has_data {
                    return Err(DwnTransportError::Transport("missing data".to_string()));
                }
                match behavior {
                    TestTransportBehavior::Accept => {
                        Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({})))
                    }
                    TestTransportBehavior::Conflict => {
                        Ok(DwnResponse::new(Status::new(409, "Conflict"), json!({})))
                    }
                    TestTransportBehavior::Reject => {
                        Ok(DwnResponse::new(Status::new(500, "Rejected"), json!({})))
                    }
                    TestTransportBehavior::Hang => {
                        std::future::pending::<Result<DwnResponse, DwnTransportError>>().await
                    }
                }
            })
        }
    }

    struct TestRevocationStorage {
        inner: Arc<MemoryStorage>,
        log: Arc<Mutex<Vec<String>>>,
        fail_retry_writes: bool,
    }

    impl StorageAdapter for TestRevocationStorage {
        fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
            self.inner.get(key)
        }

        fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
            self.log.lock().unwrap().push(format!("storage-set:{key}"));
            let fail = self.fail_retry_writes && key == STORAGE_KEY_REVOCATION_RETRY_CONTEXT;
            if fail {
                return Box::pin(async {
                    Err(crate::auth::storage::StorageError::failed(
                        "injected journal failure",
                    ))
                });
            }
            self.inner.set(key, value)
        }

        fn remove<'a>(&'a self, key: &'a str) -> StorageFuture<'a, ()> {
            self.log
                .lock()
                .unwrap()
                .push(format!("storage-remove:{key}"));
            self.inner.remove(key)
        }

        fn clear(&self) -> StorageFuture<'_, ()> {
            self.log.lock().unwrap().push("storage-clear".to_string());
            self.inner.clear()
        }

        fn close(&self) -> StorageFuture<'_, ()> {
            self.inner.close()
        }
    }

    struct LoggingCleaner {
        log: Arc<Mutex<Vec<String>>>,
    }

    impl DelegateKeyCleaner for LoggingCleaner {
        fn clear_delegate_decryption_keys(&self, delegate_did: &str) {
            self.log
                .lock()
                .unwrap()
                .push(format!("clear-keys:{delegate_did}"));
        }

        fn clear_all_delegate_decryption_keys(&self) {
            self.log.lock().unwrap().push("clear-all-keys".to_string());
        }
    }

    struct RevocationBackend {
        records: Mutex<Vec<DataEncodedRecord>>,
        writes: AtomicUsize,
        write_status: Mutex<i32>,
    }

    impl PermissionRecordBackend for RevocationBackend {
        fn query<'a>(
            &'a self,
            _request: PermissionQuery,
        ) -> PermissionFuture<'a, Vec<DataEncodedRecord>> {
            let records = self.records.lock().unwrap().clone();
            Box::pin(async move { Ok(records) })
        }

        fn read<'a>(
            &'a self,
            _request: PermissionRecordRead,
        ) -> PermissionFuture<'a, Option<DataEncodedRecord>> {
            Box::pin(async { Ok(None) })
        }

        fn write<'a>(
            &'a self,
            request: PermissionWrite,
        ) -> PermissionFuture<'a, PermissionWriteOutcome> {
            let index = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
            let status = if request.store {
                *self.write_status.lock().unwrap()
            } else {
                202
            };
            Box::pin(async move {
                Ok(PermissionWriteOutcome {
                    record: DataEncodedRecord {
                        record_id: format!("revocation-{index}"),
                        message: json!({
                            "recordId": format!("revocation-{index}"),
                            "encodedData": base64url.encode(&request.data),
                        }),
                    },
                    status: DwnStatus {
                        code: status,
                        detail: "test".to_string(),
                    },
                })
            })
        }
    }

    struct RevocationEnv {
        manager: Arc<AuthManager>,
        storage: Arc<MemoryStorage>,
        identities: Arc<InMemoryIdentityStore>,
        transport: Arc<TestRevocationTransport>,
        log: Arc<Mutex<Vec<String>>>,
        tenant: String,
        _subscription: AuthSubscription,
    }

    async fn store_identity_for_test(
        identities: &Arc<InMemoryIdentityStore>,
        dids: &Arc<InMemoryDidStore>,
        keys: &Arc<InMemoryKeyStore>,
        tenant: &str,
        uri: &str,
        connected_did: Option<&str>,
        seed: u8,
    ) {
        let metadata = IdentityMetadata {
            name: "Delegate".to_string(),
            tenant: tenant.to_string(),
            uri: uri.to_string(),
            connected_did: connected_did.map(str::to_string),
        };
        let (portable, key) = portable_did(uri, seed);
        let key_id = format!("{KEY_URI_PREFIX_JWK}{}", key.thumbprint().unwrap());
        keys.set(Some(tenant), &key_id, key, SetOptions::default())
            .await
            .unwrap();
        dids.set(Some(tenant), uri, portable, SetOptions::default())
            .await
            .unwrap();
        identities
            .set(Some(tenant), uri, metadata, SetOptions::default())
            .await
            .unwrap();
    }

    async fn revocation_env(
        behavior: TestTransportBehavior,
        fail_retry_writes: bool,
    ) -> RevocationEnv {
        let now = Utc::now();
        let vault = offline_vault(
            Arc::new(MemorySecretStore::default()),
            Arc::new(DeterministicDidJwkProvider::default()),
            1,
        );
        let init = vault.initialize(PASSWORD, None, Vec::new()).await.unwrap();
        let tenant = init.portable_did.uri;
        let vault = Arc::new(vault);
        let storage = Arc::new(MemoryStorage::new());
        let log = Arc::new(Mutex::new(Vec::new()));
        let storage_port: Arc<dyn StorageAdapter> = Arc::new(TestRevocationStorage {
            inner: storage.clone(),
            log: log.clone(),
            fail_retry_writes,
        });
        let identities = Arc::new(InMemoryIdentityStore::default());
        let dids = Arc::new(InMemoryDidStore::default());
        let keys = Arc::new(InMemoryKeyStore::default());
        store_identity_for_test(
            &identities,
            &dids,
            &keys,
            &tenant,
            "did:example:delegate",
            Some("did:example:owner"),
            2,
        )
        .await;
        persist_session_binding(
            storage_port.as_ref(),
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![RevocationEntry {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "revocation-1".to_string(),
            }]),
        )
        .await
        .unwrap();

        let owner_scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Read,
            module: "https://example.com/notes".to_string(),
            selector: None,
        });
        let revocation_scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: PERMISSIONS_MODULE_URI.to_string(),
            selector: Some(RecordsSelector::ContextId(ContextId("grant-1".to_string()))),
        });
        let expires = now + chrono::Duration::hours(1);
        let records = vec![
            DataEncodedRecord {
                record_id: "grant-1".to_string(),
                message: connect_grant_value_with_scope(
                    "grant-1",
                    "did:example:owner",
                    "did:example:delegate",
                    expires,
                    owner_scope,
                ),
            },
            DataEncodedRecord {
                record_id: "revocation-1".to_string(),
                message: connect_grant_value_with_scope(
                    "revocation-1",
                    "did:example:owner",
                    "did:example:delegate",
                    expires,
                    revocation_scope,
                ),
            },
        ];
        let backend = Arc::new(RevocationBackend {
            records: Mutex::new(records),
            writes: AtomicUsize::new(0),
            write_status: Mutex::new(202),
        });
        let permissions = Arc::new(crate::permissions::PermissionsApi::with_clock(
            backend,
            Arc::new(move || now),
        ));
        let transport = Arc::new(TestRevocationTransport {
            endpoints: vec![
                "https://a.example".to_string(),
                "https://b.example".to_string(),
            ],
            log: log.clone(),
            behavior,
            entered: Arc::new(Notify::new()),
            identities: identities.clone(),
            tenant: tenant.clone(),
            delegate: "did:example:delegate".to_string(),
            identity_present_at_send: Mutex::new(None),
        });
        let cleaner = Arc::new(LoggingCleaner { log: log.clone() });
        let mut options = AuthManagerOptions::new(
            vault,
            storage_port,
            IdentityDiscovery::new(identities.clone(), dids.clone(), keys.clone()),
        );
        options.delegate_key_cleaner = Some(cleaner);
        options.clock = Some(Arc::new(move || now));
        options.session_runtime.permissions = Some(permissions);
        options.remote_dwn_transport = Some(transport.clone());
        let manager = Arc::new(AuthManager::create(options).await.unwrap());
        let event_log = log.clone();
        let subscription = manager.on(move |event| match event {
            AuthEvent::StateChange { current, .. } => {
                event_log.lock().unwrap().push(format!("state:{current:?}"));
            }
            AuthEvent::SessionEnd { .. } => {
                event_log
                    .lock()
                    .unwrap()
                    .push("event:session-end".to_string());
            }
            _ => {}
        });
        manager
            .connect_headless(HeadlessConnectOptions::with_password(PASSWORD))
            .await
            .unwrap();
        log.lock().unwrap().clear();
        RevocationEnv {
            manager,
            storage,
            identities,
            transport,
            log,
            tenant,
            _subscription: subscription,
        }
    }

    fn position(log: &[String], predicate: impl Fn(&str) -> bool) -> usize {
        log.iter()
            .position(|entry| predicate(entry))
            .unwrap_or_else(|| panic!("missing log entry in {log:?}"))
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn disconnect_revokes_after_leaving_connected_state_and_before_retiring() {
        let env = revocation_env(TestTransportBehavior::Accept, false).await;
        env.manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();

        let log = env.log.lock().unwrap().clone();
        let journal = position(&log, |entry| {
            entry == format!("storage-set:{STORAGE_KEY_REVOCATION_RETRY_CONTEXT}")
        });
        let remove_session = position(&log, |entry| {
            entry == format!("storage-remove:{STORAGE_KEY_SESSION}")
        });
        let clear_keys = position(&log, |entry| entry.starts_with("clear-keys:"));
        let leave_connected = position(&log, |entry| entry == "state:Unlocked");
        let session_end = position(&log, |entry| entry == "event:session-end");
        let revoke = position(&log, |entry| entry.starts_with("send:"));
        assert!(journal < remove_session);
        assert!(remove_session < clear_keys);
        assert!(clear_keys < leave_connected);
        assert!(leave_connected < session_end);
        assert!(session_end < revoke);

        assert_eq!(
            *env.transport.identity_present_at_send.lock().unwrap(),
            Some(true)
        );
        assert!(env
            .manager
            .pending_sync_actions()
            .contains(&PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:delegate".to_string(),
            }));
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_none());
        assert!(read_revocation_retry_entries(env.storage.as_ref())
            .await
            .unwrap()
            .is_empty());
        assert_eq!(env.manager.state(), AuthState::Unlocked);
        assert!(env.manager.session().is_none());
        assert_eq!(env.storage.get(STORAGE_KEY_SESSION).await.unwrap(), None);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn disconnect_keeps_delegate_when_revocation_is_unconfirmed() {
        let env = revocation_env(TestTransportBehavior::Reject, false).await;
        env.manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();

        assert_eq!(
            read_revocation_retry_entries(env.storage.as_ref())
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_some());
        assert!(env.manager.pending_sync_actions().is_empty());
        assert!(!env.transport.log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn cancelling_disconnect_mid_revocation_leaves_journal_and_disconnected_state() {
        let env = revocation_env(TestTransportBehavior::Hang, false).await;
        let manager = env.manager.clone();
        let transport = env.transport.clone();
        let task =
            tokio::spawn(async move { manager.disconnect(DisconnectOptions::default()).await });
        transport.entered.notified().await;
        task.abort();
        let _ = task.await;

        assert_eq!(env.manager.state(), AuthState::Unlocked);
        assert!(env.manager.session().is_none());
        assert_eq!(env.storage.get(STORAGE_KEY_SESSION).await.unwrap(), None);
        let entries = read_revocation_retry_entries(env.storage.as_ref())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].delegate_did, "did:example:delegate");
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn disconnect_skips_revocation_when_vault_is_locked() {
        let env = revocation_env(TestTransportBehavior::Accept, false).await;
        stage_revocation_retry_entry(
            env.storage.as_ref(),
            Vec::new(),
            RetryEntry {
                delegate_did: "did:example:delegate".to_string(),
                connected_did: "did:example:owner".to_string(),
                revocations: vec![RevocationEntry {
                    grant_id: "grant-1".to_string(),
                    revocation_grant_id: "revocation-1".to_string(),
                }],
            },
        )
        .await
        .unwrap();
        env.manager.lock().await.unwrap();
        env.log.lock().unwrap().clear();
        env.manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap();

        assert!(!env
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.starts_with("send:")));
        assert_eq!(
            read_revocation_retry_entries(env.storage.as_ref())
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn disconnect_journal_failure_keeps_persisted_session_and_sends_nothing() {
        let env = revocation_env(TestTransportBehavior::Accept, true).await;
        let error = env
            .manager
            .disconnect(DisconnectOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthStorageFailed");
        assert!(!env
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.starts_with("send:")));
        assert!(env
            .storage
            .get(STORAGE_KEY_SESSION)
            .await
            .unwrap()
            .is_some());
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_some());
    }

    fn revocation_grant_records(expires: DateTime<Utc>) -> Vec<DataEncodedRecord> {
        let owner_scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Read,
            module: "https://example.com/notes".to_string(),
            selector: None,
        });
        let revocation_scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: PERMISSIONS_MODULE_URI.to_string(),
            selector: Some(RecordsSelector::ContextId(ContextId("grant-1".to_string()))),
        });
        vec![
            DataEncodedRecord {
                record_id: "grant-1".to_string(),
                message: connect_grant_value_with_scope(
                    "grant-1",
                    "did:example:owner",
                    "did:example:delegate",
                    expires,
                    owner_scope,
                ),
            },
            DataEncodedRecord {
                record_id: "revocation-1".to_string(),
                message: connect_grant_value_with_scope(
                    "revocation-1",
                    "did:example:owner",
                    "did:example:delegate",
                    expires,
                    revocation_scope,
                ),
            },
        ]
    }

    fn revocation_permissions(
        records: Vec<DataEncodedRecord>,
        now: DateTime<Utc>,
        write_status: i32,
    ) -> Arc<crate::permissions::PermissionsApi> {
        let backend = Arc::new(RevocationBackend {
            records: Mutex::new(records),
            writes: AtomicUsize::new(0),
            write_status: Mutex::new(write_status),
        });
        Arc::new(crate::permissions::PermissionsApi::with_clock(
            backend,
            Arc::new(move || now),
        ))
    }

    fn revocation_test_transport(
        behavior: TestTransportBehavior,
        log: Arc<Mutex<Vec<String>>>,
        identities: Arc<InMemoryIdentityStore>,
        tenant: String,
        delegate: &str,
    ) -> Arc<TestRevocationTransport> {
        Arc::new(TestRevocationTransport {
            endpoints: vec!["https://a.example".to_string()],
            log,
            behavior,
            entered: Arc::new(Notify::new()),
            identities,
            tenant,
            delegate: delegate.to_string(),
            identity_present_at_send: Mutex::new(None),
        })
    }

    fn one_mapping_entry(delegate: &str) -> RetryEntry {
        RetryEntry {
            delegate_did: delegate.to_string(),
            connected_did: "did:example:owner".to_string(),
            revocations: vec![RevocationEntry {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "revocation-1".to_string(),
            }],
        }
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn restore_after_journal_only_completes_interrupted_disconnect() {
        let env = revocation_env(TestTransportBehavior::Accept, false).await;
        stage_revocation_retry_entry(
            env.storage.as_ref(),
            Vec::new(),
            one_mapping_entry("did:example:delegate"),
        )
        .await
        .unwrap();
        env.manager.lock().await.unwrap();
        env.log.lock().unwrap().clear();

        let outcome = env
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();

        assert_eq!(outcome.status, RestoreStatus::InterruptedDisconnect);
        assert!(outcome.session.is_none());
        assert!(!outcome.revocation_retry_pending);
        assert_eq!(env.storage.get(STORAGE_KEY_SESSION).await.unwrap(), None);
        assert!(read_revocation_retry_entries(env.storage.as_ref())
            .await
            .unwrap()
            .is_empty());
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_none());
        let log = env.log.lock().unwrap().clone();
        let clear_keys = position(&log, |entry| entry == "clear-keys:did:example:delegate");
        let revoke = position(&log, |entry| entry.starts_with("send:"));
        assert!(clear_keys < revoke);
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn restore_after_session_removal_settles_journal_without_restoring() {
        let env = revocation_env(TestTransportBehavior::Accept, false).await;
        stage_revocation_retry_entry(
            env.storage.as_ref(),
            Vec::new(),
            one_mapping_entry("did:example:delegate"),
        )
        .await
        .unwrap();
        env.manager.lock().await.unwrap();
        env.storage.remove(STORAGE_KEY_SESSION).await.unwrap();
        env.log.lock().unwrap().clear();

        let outcome = env
            .manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();

        assert_eq!(outcome.status, RestoreStatus::NoPersistedSession);
        assert!(outcome.session.is_none());
        assert!(!outcome.revocation_retry_pending);
        assert!(read_revocation_retry_entries(env.storage.as_ref())
            .await
            .unwrap()
            .is_empty());
        assert!(env
            .identities
            .get(Some(&env.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn restore_reopens_confirmed_journal_row_and_settles_it() {
        let fixture = fixture_with_vault(true).await;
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
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        stage_revocation_retry_entry(
            fixture.storage.as_ref(),
            Vec::new(),
            one_mapping_entry("did:example:delegate"),
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();

        let now = Utc::now();
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = revocation_test_transport(
            TestTransportBehavior::Conflict,
            log.clone(),
            fixture.identities.clone(),
            fixture.tenant.clone(),
            "did:example:delegate",
        );
        let mut options = manager_options(&fixture);
        options.session_runtime.permissions = Some(revocation_permissions(
            revocation_grant_records(now + chrono::Duration::hours(1)),
            now,
            409,
        ));
        options.remote_dwn_transport = Some(transport);
        options.clock = Some(Arc::new(move || now));
        let manager = AuthManager::create(options).await.unwrap();

        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();

        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert_eq!(outcome.session.unwrap().did(), "did:example:local");
        assert!(!outcome.revocation_retry_pending);
        assert!(read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap()
            .is_empty());
        assert!(fixture
            .identities
            .get(Some(&fixture.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_none());
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.starts_with("send:")));
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn restore_other_delegate_retry_failure_does_not_block_current_session() {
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
            one_mapping_entry("did:example:other"),
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();

        let now = Utc::now();
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = revocation_test_transport(
            TestTransportBehavior::Reject,
            log.clone(),
            fixture.identities.clone(),
            fixture.tenant.clone(),
            "did:example:other",
        );
        let mut options = manager_options(&fixture);
        options.session_runtime.permissions = Some(revocation_permissions(
            revocation_grant_records(now + chrono::Duration::hours(1)),
            now,
            202,
        ));
        options.remote_dwn_transport = Some(transport);
        options.clock = Some(Arc::new(move || now));
        let manager = AuthManager::create(options).await.unwrap();

        let outcome = manager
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
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.starts_with("send:")));
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-011
    async fn restore_expired_journal_entry_settles_and_retires_delegate_without_sending() {
        let fixture = fixture_with_vault(true).await;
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
        persist_session_binding(fixture.storage.as_ref(), "did:example:local", None, None)
            .await
            .unwrap();
        stage_revocation_retry_entry(
            fixture.storage.as_ref(),
            Vec::new(),
            one_mapping_entry("did:example:delegate"),
        )
        .await
        .unwrap();
        fixture.manager.lock().await.unwrap();

        let now = Utc::now();
        let log = Arc::new(Mutex::new(Vec::new()));
        let transport = revocation_test_transport(
            TestTransportBehavior::Accept,
            log.clone(),
            fixture.identities.clone(),
            fixture.tenant.clone(),
            "did:example:delegate",
        );
        let mut options = manager_options(&fixture);
        options.session_runtime.permissions = Some(revocation_permissions(
            revocation_grant_records(now - chrono::Duration::hours(1)),
            now,
            202,
        ));
        options.remote_dwn_transport = Some(transport);
        options.clock = Some(Arc::new(move || now));
        let manager = AuthManager::create(options).await.unwrap();

        let outcome = manager
            .restore_session(RestoreSessionOptions::with_password(PASSWORD))
            .await
            .unwrap();

        assert_eq!(outcome.status, RestoreStatus::Restored);
        assert_eq!(outcome.session.unwrap().did(), "did:example:local");
        assert!(!outcome.revocation_retry_pending);
        assert!(read_revocation_retry_entries(fixture.storage.as_ref())
            .await
            .unwrap()
            .is_empty());
        assert!(fixture
            .identities
            .get(Some(&fixture.tenant), "did:example:delegate", false)
            .await
            .unwrap()
            .is_none());
        assert!(manager
            .pending_sync_actions()
            .contains(&PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:delegate".to_string(),
            }));
        assert!(!log
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.starts_with("send:")));
    }

    struct WitnessDocumentResolver(ssi_dids_core::Document);

    impl dwn_rs_core::auth::resolver::DidResolver for WitnessDocumentResolver {
        fn resolve<'a>(
            &'a self,
            _did: &'a str,
        ) -> dwn_rs_core::auth::resolver::ResolverFuture<
            'a,
            Result<
                dwn_rs_core::auth::resolver::Resolution,
                dwn_rs_core::auth::resolver::ResolverError,
            >,
        > {
            let document = self.0.clone();
            Box::pin(async move { Ok(dwn_rs_core::auth::resolver::Resolution::new(document)) })
        }
    }

    struct WitnessReplayStore;

    impl crate::connect::owner_authentication::ConnectAuthenticationReplayStore for WitnessReplayStore {
        fn consume<'a>(
            &'a self,
            _binding: crate::connect::owner_authentication::ConnectAuthenticationReplayBinding,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
            Box::pin(async { true })
        }
    }

    #[tokio::test]
    async fn complete_connect_rejects_missing_and_stray_authentication_proofs() {
        // Covers: ENBOX-CONNECT-013
        let fixture = fixture_with_vault(true).await;
        fixture.vault.lock().await.unwrap();
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        let manager = AuthManager::create(options).await.unwrap();
        let authentication = || crate::connect::types::ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        };

        // Request asks for authentication, but no proof or witness is supplied.
        let (delegate_did, portable) = connect_delegate_portable(31);
        let (mut request, response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        request.authentication = Some(authentication());
        let pending = manager.begin_connect().unwrap();
        let error = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectInvalid");
        assert!(manager.session().is_none());

        // Request asks for authentication, response carries a proof, but no
        // verified witness was supplied.
        let (delegate_did, portable) = connect_delegate_portable(32);
        let (mut request, mut response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        request.authentication = Some(authentication());
        response.authentication_proof = Some("proof".to_string());
        let pending = manager.begin_connect().unwrap();
        let error = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectInvalid");
        assert!(manager.session().is_none());

        // A stray proof without an authentication request is refused.
        let (delegate_did, portable) = connect_delegate_portable(33);
        let (request, mut response) = connect_exchange(
            &delegate_did,
            Some(portable),
            "did:example:owner",
            "grant-1",
        );
        response.authentication_proof = Some("stray".to_string());
        let pending = manager.begin_connect().unwrap();
        let error = manager
            .complete_connect(
                pending,
                &request,
                response,
                None,
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectInvalid");
        assert!(manager.session().is_none());
    }

    #[tokio::test]
    async fn complete_connect_accepts_verified_authentication_witness() {
        // Covers: ENBOX-CONNECT-013
        let fixture_value: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/interop/connect-owner-auth.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let now = fixture_value["inputs"]["now"].as_i64().unwrap();
        let request_payload = fixture_value["request"].clone();
        let vector = &fixture_value["vectors"]["edDsa"];
        let provider_did = vector["providerDid"].as_str().unwrap().to_string();
        let proof = vector["proof"].as_str().unwrap().to_string();
        let document: ssi_dids_core::Document =
            serde_json::from_value(vector["document"].clone()).unwrap();
        let resolver = WitnessDocumentResolver(document);
        let clock = || now;
        let witness = crate::connect::client::verify_response_authentication(
            &request_payload,
            Some(&proof),
            &provider_did,
            &resolver,
            &clock,
            &WitnessReplayStore,
        )
        .await
        .unwrap()
        .expect("verified witness");
        let authentication: crate::connect::types::ConnectAuthenticationParams =
            serde_json::from_value(fixture_value["request"]["authentication"].clone()).unwrap();

        let fixture = fixture_with_vault(true).await;
        fixture.vault.lock().await.unwrap();
        let source = RecordingGrantSource::new(false);
        let mut options = manager_options(&fixture);
        options.remote_grant_source = Some(source);
        let manager = AuthManager::create(options).await.unwrap();
        let (delegate_did, portable) = connect_delegate_portable(34);
        let (mut request, mut response) =
            connect_exchange(&delegate_did, Some(portable), &provider_did, "grant-1");
        request.authentication = Some(authentication);
        response.authentication_proof = Some(proof);
        let pending = manager.begin_connect().unwrap();
        let session = manager
            .complete_connect(
                pending,
                &request,
                response,
                Some(witness),
                CompleteConnectOptions::with_password(PASSWORD),
            )
            .await
            .unwrap();
        assert_eq!(session.did(), provider_did);
        assert_eq!(manager.state(), AuthState::Connected);
    }

    #[tokio::test]
    async fn complete_refresh_rejects_unverified_and_stray_authentication_proofs() {
        // Covers: ENBOX-CONNECT-013
        let fixture = fixture_with_vault(true).await;
        let source = RecordingGrantSource::new(false);
        let (manager, old_session) = refresh_manager(&fixture, source.clone()).await;

        // Stray proof with no authentication request.
        let request = refresh_request("did:example:delegate", "did:example:owner");
        let mut response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );
        response.authentication_proof = Some("stray".to_string());
        let pending = manager.begin_refresh().await.unwrap();
        let error = manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectInvalid");
        assert!(old_session.ensure_active().await.is_ok());

        // Authentication requested without a verified witness.
        let mut request = refresh_request("did:example:delegate", "did:example:owner");
        request.authentication = Some(crate::connect::types::ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        let mut response = refresh_response(
            "did:example:delegate",
            "did:example:owner",
            "new-grant",
            "new-rev",
        );
        response.authentication_proof = Some("proof".to_string());
        let pending = manager.begin_refresh().await.unwrap();
        let error = manager
            .complete_refresh(pending, &request, response, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthManagerConnectInvalid");
        assert!(old_session.ensure_active().await.is_ok());
    }
}

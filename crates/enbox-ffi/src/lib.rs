//! UniFFI facade for mobile and other foreign-language Enbox integrations.
//!
//! This crate exposes a small, stable boundary over the native Rust DWN core.
//! Internal crates remain idiomatic Rust; DTO translation happens here.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use dwn_rs_agent::agent::{
    derive_agent_keys, AgentDidNetwork, DidDhtProvider, IdentityVault, MemoryKeyManager,
    PortableDid, VaultBackedSecretStore, VaultDerivationVersion, DEFAULT_PBES2_ITERATIONS,
};
use dwn_rs_agent::auth::connect::{
    create_delegate_grant, create_grant_revocation, create_permission_request, derive_context_key,
    derive_delegate_keys, load_delegate_context_keys, load_delegate_decryption_keys,
    save_delegate_context_keys, save_delegate_decryption_keys, DelegateContextKey,
    DelegateDecryptionKey,
};
use dwn_rs_agent::auth::setup::{
    inject_module_encryption, install_module_if_needed, push_module_if_needed,
    register_with_dwn_endpoints, run_restore_flow, TenantRegistrationRequest,
};
use dwn_rs_agent::SqliteSecretStore;
use dwn_rs_core::auth::{PrivateJwkSigner, StaticPublicKeyResolver, JWK};
use dwn_rs_core::modules::Definition;
use dwn_rs_core::runtime::mobile::MobileInitializeRequest;
use dwn_rs_core::stores::MessageStore;
use dwn_rs_core::sync::endpoint::JwsSyncAuthorizer;
use dwn_rs_core::sync::ledger::SyncLedger;
use dwn_rs_core::sync::{
    SyncCheckpoint, SyncConnectivity, SyncDirection, SyncIdentityOptions, SyncOnceRequest,
    SyncOnceResult, SyncProtocols, SyncRunStatus,
};
use dwn_rs_stores::SqliteNativeDwn;
use serde::{Deserialize, Serialize};

pub mod connect;
pub mod http_registration;
pub mod setup;
use connect::{
    DelegateGrantInput, DeriveContextKeyInput, DeriveDelegateKeysInput, GrantRevocationInput,
    PermissionRequestInput,
};
use http_registration::HttpTenantRegistrationClient;
use setup::{signer_from_portable_did, HttpDwnModuleEndpoint, LocalDwnModuleEndpoint};
use ssi_jwk::Algorithm;

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnboxRuntimeStatus {
    pub initialized: bool,
    /// Whether the identity vault currently holds no in-memory key.
    pub locked: bool,
    pub database_path: Option<String>,
    /// Host-provided device identifier, set by `initialize_runtime`.
    pub device_id: Option<String>,
    /// iOS App Group / Android shared user id, when the host provides one.
    pub app_group: Option<String>,
    /// Whether the host has enabled background sync wake hooks.
    pub background_refresh_enabled: bool,
    /// Last reason supplied to `unlock_with_reason`.
    /// Recorded only after a successful password unlock; cleared on lock, a
    /// successful `unlock(password)`, `restore_vault`, or any vault operation
    /// that ends locked.
    pub last_unlock_reason: Option<String>,
    /// IDs of background tasks currently checked out via
    /// `begin_background_task`. Sorted for deterministic comparison.
    pub active_background_tasks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnboxSyncStatus {
    pub in_progress: bool,
    pub last_status: String,
    pub last_error_code: Option<String>,
    pub last_error_detail: Option<String>,
    pub records_pulled: u64,
    pub records_pushed: u64,
    pub last_pull_cursor_json: Option<String>,
}

/// The vault's persisted status together with its live lock state.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EnboxVaultStatus {
    pub initialized: bool,
    /// Whether the vault currently holds no in-memory key.
    pub locked: bool,
    pub last_backup: Option<String>,
    pub last_restore: Option<String>,
    /// HD derivation scheme; absent for legacy `V1` vaults.
    pub derivation_version: Option<u8>,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EnboxError {
    #[error("DWN processing failed: {detail}")]
    Dwn { detail: String },
    #[error("JSON error: {detail}")]
    Json { detail: String },
    #[error("Store error: {detail}")]
    Store { detail: String },
    #[error("Sync error: {detail}")]
    Sync { detail: String },
    #[error("Agent identity error ({code}): {detail}")]
    Agent { code: String, detail: String },
    #[error("Core is not initialized")]
    NotInitialized,
    #[error("Vault is locked")]
    Locked,
    #[error("Sync is already in progress")]
    SyncInProgress,
    #[error("Sync signer is not configured")]
    SyncSignerMissing,
    #[error("Operation was cancelled")]
    Cancelled,
    #[error("Operation deadline exceeded")]
    DeadlineExceeded,
}

impl From<dwn_rs_agent::agent::AgentIdentityError> for EnboxError {
    fn from(err: dwn_rs_agent::agent::AgentIdentityError) -> Self {
        EnboxError::Agent {
            code: err.code().to_owned(),
            detail: err.detail().to_owned(),
        }
    }
}

/// Database files currently owned by a live [`EnboxCore`] in this process.
///
/// Two cores on one file would each hold an independent in-memory vault key
/// over the same store, so locking or changing the password in one would
/// leave the other unlocked with a stale key.
static OPEN_DATABASE_PATHS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

struct CoreState {
    database_path: Option<String>,
    node: Option<Arc<SqliteNativeDwn>>,
    secret_store: Option<SqliteSecretStore>,
    sync_signer: Option<PrivateJwkSigner>,
    sync_in_progress: bool,
    last_sync: Option<SyncOnceResult>,
    last_sync_tenant: Option<String>,
    last_sync_remote: Option<String>,
    device_id: Option<String>,
    app_group: Option<String>,
    background_refresh_enabled: bool,
    last_unlock_reason: Option<String>,
    active_background_tasks: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentIdentityInitializeRequest {
    password: String,
    recovery_phrase: Option<String>,
    #[serde(default)]
    dwn_endpoints: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_optional_derivation_version")]
    derivation_version: Option<u8>,
}

/// Reject an explicit `null` version while still defaulting an absent one.
fn deserialize_optional_derivation_version<'de, D>(deserializer: D) -> Result<Option<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptionalVersion;

    impl<'de> serde::de::Visitor<'de> for OptionalVersion {
        type Value = Option<u8>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("derivation version 1 or 2")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Err(E::custom("derivationVersion must be 1 or 2"))
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Err(E::custom("derivationVersion must be 1 or 2"))
        }

        fn visit_some<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            u8::deserialize(deserializer).map(Some)
        }
    }

    deserializer.deserialize_option(OptionalVersion)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultResetPasswordRequest {
    recovery_phrase: String,
    password: String,
    dwn_endpoints: Option<Vec<String>>,
}

#[derive(uniffi::Object)]
pub struct EnboxCore {
    credential_vault: Arc<IdentityVault>,
    credentials: Arc<VaultBackedSecretStore>,
    credential_lifecycle: Mutex<()>,
    runtime: tokio::runtime::Runtime,
    state: Arc<Mutex<CoreState>>,
    /// Normalized database path reserved by this core, released on drop.
    database_path_key: Option<PathBuf>,
}

impl Drop for EnboxCore {
    fn drop(&mut self) {
        // Close through the store's lifecycle API rather than letting the
        // field drops close inline: the explicit path drains under the
        // per-file lock, so this teardown cannot interleave with the next
        // open of the same file. `run_vault` moves the work off an async
        // caller's runtime.
        let state = Arc::clone(&self.state);
        self.run_vault(async move {
            let node = state.lock().ok().and_then(|mut state| state.node.take());
            if let Some(node) = node {
                // One shared cell: closing through any handle drains every
                // clone, including the secret store's.
                let mut store = node.store().clone();
                MessageStore::close(&mut store).await;
            }
        });
        if let Ok(mut state) = self.state.lock() {
            state.node = None;
            state.secret_store = None;
        }
        // Release the path only after the teardown above drains the store.
        release_database_path(&self.database_path_key);
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SyncSignerConfig {
    key_id: String,
    algorithm: Algorithm,
    private_jwk: JWK,
}

/// Which `SqliteNativeDwn` HTTP entry point a sync invocation should
/// dispatch to. Kept private; `sync_once` and `poll_reconcile` are the
/// only callers.
#[derive(Debug, Clone, Copy)]
enum SyncBackend {
    SyncOnce,
    PollReconcile,
}

/// Optional filter for `list_pending_scopes` and `resume_pending`. A
/// missing field matches everything; supplying `module: null`
/// explicitly is treated identically to omitting it.
#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct FfiPendingScopesQuery {
    tenant: String,
    remote: Option<String>,
    module: Option<String>,
    direction: Option<SyncDirection>,
}

/// JSON entry returned by `list_pending_scopes`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FfiPendingScope {
    tenant: String,
    remote: String,
    /// Module URI when scoped, or `None` for the global scope.
    module: Option<String>,
    direction: SyncDirection,
    pending_pull_count: usize,
    pending_push_count: usize,
    /// True when either cursor still has more pages to fetch.
    has_cursor: bool,
    records_pulled: u64,
    records_pushed: u64,
    bytes_downloaded: u64,
    bytes_uploaded: u64,
}

impl FfiPendingScope {
    fn from_checkpoint(checkpoint: &SyncCheckpoint) -> Self {
        Self {
            tenant: checkpoint.tenant.clone(),
            remote: checkpoint.remote.clone(),
            module: module_from_scope_id(&checkpoint.scope_id),
            direction: checkpoint.direction,
            pending_pull_count: checkpoint.pending_pull_prefixes.len(),
            pending_push_count: checkpoint.pending_push_prefixes.len(),
            has_cursor: checkpoint.pull_cursor.is_some() || checkpoint.push_cursor.is_some(),
            records_pulled: checkpoint.records_pulled,
            records_pushed: checkpoint.records_pushed,
            bytes_downloaded: checkpoint.bytes_downloaded,
            bytes_uploaded: checkpoint.bytes_uploaded,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiResumePendingRequest {
    tenant: String,
    /// Native deadline budget for the entire resume batch (not per
    /// scope). Scopes that didn't get a turn stay pending in the
    /// ledger.
    deadline_ms: Option<u64>,
    connectivity: Option<SyncConnectivity>,
    remote: Option<String>,
    module: Option<String>,
    direction: Option<SyncDirection>,
    max_records: Option<usize>,
    max_bytes: Option<u64>,
    reason: Option<String>,
    /// Optional signer override; falls back to the configured
    /// `sync_signer` when omitted.
    signer: Option<SyncSignerConfig>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FfiResumePendingResult {
    attempted: usize,
    results: Vec<SyncOnceResult>,
    deadline_exceeded: bool,
}

/// Map a `SyncCheckpoint.scope_id` (`global` or `module:<uri>`) back
/// to the optional module filter used by [`SyncOnceRequest`].
fn module_from_scope_id(scope_id: &str) -> Option<String> {
    scope_id.strip_prefix("module:").map(str::to_string)
}

/// True when a checkpoint still has unfinished work (pending prefixes
/// to apply or a cursor to keep paging).
fn checkpoint_is_pending(checkpoint: &SyncCheckpoint) -> bool {
    !checkpoint.pending_pull_prefixes.is_empty()
        || !checkpoint.pending_push_prefixes.is_empty()
        || checkpoint.pull_cursor.is_some()
        || checkpoint.push_cursor.is_some()
}

/// Apply the `tenant` / `remote` / `module` / `direction` filter from
/// a `FfiPendingScopesQuery` to a single ledger checkpoint.
fn matches_scope_filter(checkpoint: &SyncCheckpoint, query: &FfiPendingScopesQuery) -> bool {
    if checkpoint.tenant != query.tenant {
        return false;
    }
    if let Some(remote) = query.remote.as_deref() {
        if checkpoint.remote != remote {
            return false;
        }
    }
    if let Some(direction) = query.direction {
        if checkpoint.direction != direction {
            return false;
        }
    }
    if let Some(module) = query.module.as_deref() {
        match module_from_scope_id(&checkpoint.scope_id) {
            Some(scope_module) if scope_module == module => {}
            _ => return false,
        }
    }
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiSyncOnceRequest {
    tenant: String,
    remote: String,
    #[serde(default = "default_sync_direction")]
    direction: SyncDirection,
    module: Option<String>,
    max_records: Option<usize>,
    max_bytes: Option<u64>,
    signer: Option<SyncSignerConfig>,
    /// Native deadline in milliseconds; when set, the sync run is wrapped
    /// in a [`tokio::time::timeout`] and returns a
    /// `SyncRunStatus::DeadlineExceeded` result if the budget elapses.
    /// Durable checkpoints written before the timeout are preserved so a
    /// follow-up call resumes from the same point.
    deadline_ms: Option<u64>,
    /// Caller-supplied connectivity snapshot. Omitting it keeps the
    /// permissive default (`online=true`, `allow_metered=true`,
    /// `allow_roaming=false`) so existing callers see no behaviour change.
    connectivity: Option<SyncConnectivity>,
    /// Caller-supplied reason label (`push_notification`, `periodic`,
    /// `manual`, `repair`, `startup_resume`, ...). Recorded for telemetry
    /// in the resulting checkpoints.
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiSyncStatusQuery {
    tenant: String,
    remote: Option<String>,
    #[allow(unused, dead_code)]
    module: Option<String>,
}

/// Sync identity input. The core sync layer still names the scope list
/// `protocols`; the FFI surface exposes it as `modules`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiSyncIdentityRequest {
    did: String,
    modules: FfiSyncModules,
    delegate_did: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", tag = "type", content = "values")]
enum FfiSyncModules {
    All,
    Modules(Vec<String>),
}

impl From<FfiSyncModules> for SyncProtocols {
    fn from(modules: FfiSyncModules) -> Self {
        match modules {
            FfiSyncModules::All => SyncProtocols::All,
            FfiSyncModules::Modules(modules) => SyncProtocols::Protocols(modules),
        }
    }
}

fn default_sync_direction() -> SyncDirection {
    SyncDirection::Bidirectional
}

#[uniffi::export]
impl EnboxCore {
    #[uniffi::constructor]
    pub fn open_in_memory() -> Result<Arc<Self>, EnboxError> {
        Self::open_in_memory_with_work_factor(DEFAULT_PBES2_ITERATIONS)
    }

    /// Open an in-memory node with an explicit PBES2 work factor for the
    /// credential vault.
    #[uniffi::constructor]
    pub fn open_in_memory_with_work_factor(work_factor: u32) -> Result<Arc<Self>, EnboxError> {
        Self::open_with_resolver(
            SqliteNativeDwn::open_in_memory,
            StaticPublicKeyResolver::default(),
            None,
            work_factor,
        )
    }

    /// Open a durable SQLite-backed DWN at `database_path`.
    #[uniffi::constructor]
    pub fn open(database_path: String) -> Result<Arc<Self>, EnboxError> {
        Self::open_with_work_factor(database_path, DEFAULT_PBES2_ITERATIONS)
    }

    /// Open a durable SQLite-backed DWN at `database_path` with an explicit
    /// PBES2 work factor for the credential vault.
    #[uniffi::constructor]
    pub fn open_with_work_factor(
        database_path: String,
        work_factor: u32,
    ) -> Result<Arc<Self>, EnboxError> {
        let path = database_path.clone();
        Self::open_with_resolver(
            move |resolver| SqliteNativeDwn::open_at(path, resolver),
            StaticPublicKeyResolver::default(),
            Some(database_path),
            work_factor,
        )
    }

    /// Initialize the shared password vault with a fresh or recovered agent
    /// identity.
    ///
    /// `request_json` accepts `{ "password": string, "recoveryPhrase"?:
    /// string, "dwnEndpoints"?: string[], "derivationVersion"?: 1 | 2 }`.
    /// Returns JSON [`VaultInitialization`] (`recoveryPhrase` and
    /// `portableDid`) and never raw vault keys. Succeeds on a fresh, locked
    /// core.
    pub fn initialize_vault(&self, request_json: String) -> Result<String, EnboxError> {
        let request: AgentIdentityInitializeRequest =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let derivation_version = match request.derivation_version {
            None => None,
            Some(1) => Some(VaultDerivationVersion::V1),
            Some(2) => Some(VaultDerivationVersion::V2),
            Some(_) => {
                return Err(EnboxError::Json {
                    detail: "derivationVersion must be 1 or 2".to_string(),
                })
            }
        };
        let _lifecycle = self.lifecycle_guard()?;
        let initialization = self.run_vault(self.credential_vault.initialize_with_version(
            &request.password,
            request.recovery_phrase.as_deref(),
            request.dwn_endpoints,
            derivation_version,
        ))?;
        serde_json::to_string(&initialization).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Unlock the vault with its password.
    ///
    /// A failed unlock ends locked and clears any recorded unlock reason.
    pub fn unlock(&self, password: String) -> Result<(), EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let result = self.run_vault(self.credential_vault.unlock(&password));
        self.set_unlock_reason(None);
        result?;
        Ok(())
    }

    /// Unlock the vault with its password and record the host-supplied
    /// `reason`.
    ///
    /// The reason is recorded only when the password unlocks the vault; a
    /// failed attempt ends locked and clears it.
    pub fn unlock_with_reason(&self, password: String, reason: String) -> Result<(), EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        match self.run_vault(self.credential_vault.unlock(&password)) {
            Ok(()) => {
                self.set_unlock_reason(Some(reason));
                Ok(())
            }
            Err(err) => {
                self.set_unlock_reason(None);
                Err(err.into())
            }
        }
    }

    /// Lock the vault, clearing its in-memory key and unlock reason.
    ///
    /// Idempotent when an initialized vault is already locked. An
    /// uninitialized vault returns `AgentVaultUninitialized` and stays
    /// locked. Safe to call from an async caller context.
    pub fn lock(&self) -> Result<(), EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let result = self.run_vault(self.credential_vault.lock());
        self.set_unlock_reason(None);
        result?;
        Ok(())
    }

    /// Re-wrap the vault key under `new_password`, requiring `old_password`.
    ///
    /// A wrong old password ends locked; a blank new password is rejected
    /// before the in-memory key is cleared.
    pub fn change_password(
        &self,
        old_password: String,
        new_password: String,
    ) -> Result<(), EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let result = self.run_vault(
            self.credential_vault
                .change_password(&old_password, &new_password),
        );
        if result.is_err() {
            self.clear_unlock_reason_if_locked();
        }
        result?;
        Ok(())
    }

    /// Reset the vault password from its recovery phrase.
    ///
    /// `request_json` accepts `{ "recoveryPhrase": string, "password":
    /// string, "dwnEndpoints"?: string[] }`. Any failure ends locked.
    pub fn reset_password_with_recovery_phrase(
        &self,
        request_json: String,
    ) -> Result<(), EnboxError> {
        let request: VaultResetPasswordRequest =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let _lifecycle = self.lifecycle_guard()?;
        let result = self.run_vault(self.credential_vault.reset_password_with_recovery_phrase(
            &request.recovery_phrase,
            &request.password,
            request.dwn_endpoints,
        ));
        if result.is_err() {
            self.clear_unlock_reason_if_locked();
        }
        result?;
        Ok(())
    }

    /// Export the initialized, unlocked vault as JSON
    /// [`IdentityVaultBackup`].
    pub fn backup_vault(&self) -> Result<String, EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let backup = self.run_vault(self.credential_vault.backup())?;
        serde_json::to_string(&backup).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Restore the vault from raw backup JSON and its password.
    ///
    /// Allowed on fresh or initialized stores. Every failure, including
    /// malformed JSON, returns a typed vault error and ends locked with the
    /// stored vault unchanged. Any recorded unlock reason is cleared.
    pub fn restore_vault(&self, backup_json: String, password: String) -> Result<(), EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let result = self.run_vault(
            self.credential_vault
                .restore_json(backup_json.as_bytes(), &password),
        );
        self.set_unlock_reason(None);
        result?;
        Ok(())
    }

    /// The vault's persisted status together with its live lock state.
    pub fn vault_status(&self) -> Result<EnboxVaultStatus, EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let (status, locked) = self.run_vault(async {
            let status = self.credential_vault.status().await?;
            let locked = self.credential_vault.is_locked().await;
            Ok::<_, dwn_rs_agent::agent::AgentIdentityError>((status, locked))
        })?;
        Ok(EnboxVaultStatus {
            initialized: status.initialized,
            locked,
            last_backup: status.last_backup,
            last_restore: status.last_restore,
            derivation_version: status.derivation_version.map(u8::from),
        })
    }

    /// Record host-supplied runtime metadata (`device_id`, `app_group`,
    /// optional override `database_path`, and `background_refresh_enabled`).
    ///
    /// `request_json` must match [`dwn_rs_core::runtime::mobile::MobileInitializeRequest`]
    /// (camelCase: `deviceId`, `appGroup`, `databasePath`,
    /// `backgroundRefreshEnabled`). Calling this does **not** open or
    /// migrate the SQLite database — use [`Self::open`] for that.
    pub fn initialize_runtime(
        &self,
        request_json: String,
    ) -> Result<EnboxRuntimeStatus, EnboxError> {
        let request: MobileInitializeRequest =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let locked = self.is_vault_locked();
        let mut state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        state.device_id = Some(request.device_id);
        state.app_group = request.app_group;
        if let Some(database_path) = request.database_path {
            state.database_path = Some(database_path);
        }
        state.background_refresh_enabled = request.background_refresh_enabled;
        Ok(status_from_state(&state, locked))
    }

    /// Register a background task id on the runtime status. Returns
    /// `true` if the id was newly inserted, `false` if it was already
    /// active (matching `dwn-sdk-js` / `MobileCore::track_background_task`
    /// idempotency semantics expected by WorkManager and BGTaskScheduler).
    pub fn begin_background_task(&self, task_id: String) -> Result<bool, EnboxError> {
        let mut state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        Ok(state.active_background_tasks.insert(task_id))
    }

    /// Remove a previously registered background task id. Returns `true`
    /// if the id was present, `false` if it was unknown. Safe to call
    /// from a `defer`-style cleanup path (e.g. iOS `BGTask` expiration
    /// handler) even if the task already completed normally.
    pub fn end_background_task(&self, task_id: String) -> Result<bool, EnboxError> {
        let mut state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        Ok(state.active_background_tasks.remove(&task_id))
    }

    pub fn status(&self) -> EnboxRuntimeStatus {
        // Read the vault before the state lock: a vault operation may take the
        // state lock to update its unlock reason.
        let locked = self.is_vault_locked();
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        status_from_state(&state, locked)
    }

    /// Install a local private JWK signer used to authorize HTTP sync requests.
    pub fn configure_sync_signer(&self, signer_json: String) -> Result<(), EnboxError> {
        let config: SyncSignerConfig =
            serde_json::from_str(&signer_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let signer = PrivateJwkSigner::new(config.key_id, config.algorithm, config.private_jwk);
        let mut state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        state.sync_signer = Some(signer);
        Ok(())
    }

    /// Register a tenant DID and module scope for subsequent sync runs.
    pub fn register_sync_identity(&self, identity_json: String) -> Result<(), EnboxError> {
        let request: FfiSyncIdentityRequest =
            serde_json::from_str(&identity_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let options = SyncIdentityOptions {
            did: request.did,
            protocols: request.modules.into(),
            delegate_did: request.delegate_did,
        };
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        let Some(node) = state.node.as_ref() else {
            return Err(EnboxError::NotInitialized);
        };
        self.runtime
            .block_on(node.register_sync_identity(options))
            .map_err(|err| EnboxError::Sync {
                detail: format!("{}: {}", err.code, err.detail),
            })
    }

    pub fn process_message(
        &self,
        tenant: String,
        message_json: String,
    ) -> Result<String, EnboxError> {
        if self.is_vault_locked() {
            return Err(EnboxError::Locked);
        }
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        let Some(node) = state.node.as_ref() else {
            return Err(EnboxError::NotInitialized);
        };
        let message: serde_json::Value =
            serde_json::from_str(&message_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let reply = self
            .runtime
            .block_on(node.dwn().process_message(&tenant, message));
        serde_json::to_string(&reply).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Run one sync cycle against the configured remote DWN URL.
    ///
    /// `request_json` follows [`SyncOnceRequest`] (`tenant`, `remote`, `direction`, …).
    /// HTTP remotes require a signer via [`Self::configure_sync_signer`] or inline `signer`.
    pub fn sync_once(&self, request_json: String) -> Result<String, EnboxError> {
        self.run_sync_request(request_json, "ffi_sync_once", SyncBackend::SyncOnce)
    }

    /// Pull-only poll reconciliation against an HTTP remote (live-degraded fallback).
    ///
    /// `request_json` matches [`Self::sync_once`]; uses [`SqliteNativeDwn::poll_reconcile_with_http`].
    pub fn poll_reconcile(&self, request_json: String) -> Result<String, EnboxError> {
        self.run_sync_request(
            request_json,
            "ffi_poll_reconcile",
            SyncBackend::PollReconcile,
        )
    }

    /// Enumerate pending sync scopes for a tenant without running any
    /// network work. Returns a JSON array of [`FfiPendingScope`] entries
    /// matching the optional `remote` / `module` / `direction` filter.
    ///
    /// `query_json` is camelCase:
    /// `{ "tenant": "did:example:alice", "remote": "https://dwn.example/" }`.
    pub fn list_pending_scopes(&self, query_json: String) -> Result<String, EnboxError> {
        let query: FfiPendingScopesQuery =
            serde_json::from_str(&query_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        let Some(node) = state.node.clone() else {
            return Err(EnboxError::NotInitialized);
        };
        drop(state);

        let snapshot = self
            .runtime
            .block_on(node.sync_ledger().load())
            .map_err(|err| EnboxError::Sync {
                detail: format!("{}: {}", err.code, err.detail),
            })?;
        let scopes: Vec<FfiPendingScope> = snapshot
            .checkpoints
            .values()
            .filter(|cp| matches_scope_filter(cp, &query))
            .filter(|cp| checkpoint_is_pending(cp))
            .map(FfiPendingScope::from_checkpoint)
            .collect();
        serde_json::to_string(&scopes).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Resume any pending sync work for a tenant under the supplied
    /// deadline + connectivity. Iterates the durable checkpoint ledger,
    /// filters by the optional `remote` / `module` / `direction`, and
    /// re-runs the sync engine on each pending scope until the work is
    /// drained or the deadline elapses. Scopes that didn't get a turn
    /// stay pending so the next call picks up where this one left off.
    ///
    /// `request_json` is camelCase and accepts the same connectivity /
    /// deadline / reason / signer fields as [`Self::sync_once`], plus an
    /// optional `direction` filter.
    pub fn resume_pending(&self, request_json: String) -> Result<String, EnboxError> {
        let request: FfiResumePendingRequest =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let deadline_ms = request.deadline_ms;
        let connectivity = request.connectivity.clone().unwrap_or_default();

        if self.is_vault_locked() {
            return Err(EnboxError::Locked);
        }
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        if state.sync_in_progress {
            return Err(EnboxError::SyncInProgress);
        }
        let Some(node) = state.node.clone() else {
            return Err(EnboxError::NotInitialized);
        };
        let signer = if let Some(config) = request.signer.clone() {
            PrivateJwkSigner::new(config.key_id, config.algorithm, config.private_jwk)
        } else {
            state
                .sync_signer
                .clone()
                .ok_or(EnboxError::SyncSignerMissing)?
        };
        drop(state);

        let snapshot = self
            .runtime
            .block_on(node.sync_ledger().load())
            .map_err(|err| EnboxError::Sync {
                detail: format!("{}: {}", err.code, err.detail),
            })?;

        let scope_query = FfiPendingScopesQuery {
            tenant: request.tenant.clone(),
            remote: request.remote.clone(),
            module: request.module.clone(),
            direction: request.direction,
        };
        let pending: Vec<SyncCheckpoint> = snapshot
            .checkpoints
            .into_values()
            .filter(|cp| matches_scope_filter(cp, &scope_query))
            .filter(checkpoint_is_pending)
            .collect();
        let attempted = pending.len();

        if pending.is_empty() {
            let response = FfiResumePendingResult {
                attempted: 0,
                results: Vec::new(),
                deadline_exceeded: false,
            };
            return serde_json::to_string(&response).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            });
        }

        {
            let mut state = self.state.lock().map_err(|err| EnboxError::Store {
                detail: format!("core state lock poisoned: {err}"),
            })?;
            state.sync_in_progress = true;
        }

        let reason = request
            .reason
            .clone()
            .unwrap_or_else(|| "ffi_resume_pending".to_string());
        let max_records = request.max_records;
        let max_bytes = request.max_bytes;
        let node_clone = node.clone();
        let signer_clone = signer.clone();
        let connectivity_clone = connectivity.clone();
        let last_remote = pending.last().map(|cp| cp.remote.clone());

        let run = async move {
            let mut results: Vec<SyncOnceResult> = Vec::with_capacity(attempted);
            for checkpoint in pending {
                let sync_request = SyncOnceRequest {
                    tenant: checkpoint.tenant.clone(),
                    remote: checkpoint.remote.clone(),
                    direction: checkpoint.direction,
                    // The core sync layer names the scoped module `protocol`.
                    protocol: module_from_scope_id(&checkpoint.scope_id),
                    max_records,
                    max_bytes,
                    connectivity: connectivity_clone.clone(),
                    reason: Some(reason.clone()),
                };
                let authorizer = JwsSyncAuthorizer::new(signer_clone.clone());
                let result = node_clone
                    .sync_once_with_http(&checkpoint.remote, authorizer, sync_request)
                    .await;
                results.push(result);
            }
            results
        };

        let (results, deadline_exceeded) = self.runtime.block_on(async move {
            match deadline_ms {
                Some(budget) => {
                    match tokio::time::timeout(std::time::Duration::from_millis(budget), run).await
                    {
                        Ok(results) => (results, false),
                        Err(_) => (Vec::new(), true),
                    }
                }
                None => (run.await, false),
            }
        });

        let mut state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        state.sync_in_progress = false;
        if let Some(last_result) = results.last().cloned() {
            state.last_sync = Some(last_result);
            state.last_sync_tenant = Some(request.tenant.clone());
            state.last_sync_remote = last_remote;
        }
        drop(state);

        let response = FfiResumePendingResult {
            attempted,
            results,
            deadline_exceeded,
        };
        serde_json::to_string(&response).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Return the shared vault's decrypted agent DID, or `None` before
    /// initialization.
    ///
    /// Requires a password unlock after opening or locking the vault; a locked
    /// initialized vault returns `AgentVaultLocked`.
    pub fn current_agent_identity(&self) -> Result<Option<String>, EnboxError> {
        let _lifecycle = self.lifecycle_guard()?;
        let portable_did = self.run_vault(async {
            if !self.credential_vault.status().await?.initialized {
                return Ok(None);
            }
            self.credential_vault.get_did().await.map(Some)
        })?;
        portable_did
            .map(|did| {
                serde_json::to_string(&did).map_err(|err| EnboxError::Json {
                    detail: err.to_string(),
                })
            })
            .transpose()
    }

    /// Derive the four-key set (vault, identity, signing, encryption) for the
    /// supplied recovery phrase **without** persisting anything. Useful for
    /// pre-flight validation on a recovery screen.
    ///
    /// Returns JSON-encoded [`AgentDerivedKeys`].
    pub fn derive_agent_keys_from_phrase(
        &self,
        recovery_phrase: String,
    ) -> Result<String, EnboxError> {
        let derived = derive_agent_keys(&recovery_phrase)?;
        serde_json::to_string(&derived).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Install a module definition on the local DWN for the supplied tenant.
    ///
    /// `tenant_did_json` is a JSON-encoded [`PortableDid`] (typically the
    /// value returned by [`Self::current_agent_identity`]). `definition_json`
    /// is a JSON-encoded [`Definition`]. If the module requires encryption,
    /// it is injected before the `ModulesConfigure` is signed and
    /// persisted; if the module is already installed, the call is a
    /// no-op (mirrors [`install_module_if_needed`]).
    ///
    /// Returns JSON-encoded [`ModuleInstallResult`].
    pub fn install_module(
        &self,
        tenant_did_json: String,
        definition_json: String,
    ) -> Result<String, EnboxError> {
        let portable_did: PortableDid =
            serde_json::from_str(&tenant_did_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let definition: Definition =
            serde_json::from_str(&definition_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;

        let (node, key_manager) = self.require_local_endpoint_components(&portable_did)?;
        let signer = signer_from_portable_did(&portable_did)?;
        let endpoint = LocalDwnModuleEndpoint::new(node, signer);
        let result = self.runtime.block_on(install_module_if_needed(
            &endpoint,
            &key_manager,
            &portable_did,
            definition,
        ))?;
        serde_json::to_string(&result).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Inject module-path encryption keys into a definition using the
    /// tenant's key-agreement root key.
    ///
    /// Pure function: does not touch the DWN or the vault. Useful for
    /// previewing what `install_module` will persist for an encrypted
    /// module, or for sharing a pre-augmented definition with another
    /// agent that needs to push the same module.
    ///
    /// Returns JSON-encoded [`Definition`] with `$keyAgreement` populated at
    /// the definition root and each locally governed rule set.
    pub fn inject_module_encryption(
        &self,
        tenant_did_json: String,
        definition_json: String,
    ) -> Result<String, EnboxError> {
        let portable_did: PortableDid =
            serde_json::from_str(&tenant_did_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let definition: Definition =
            serde_json::from_str(&definition_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let (_node, key_manager) = self.require_local_endpoint_components(&portable_did)?;
        let augmented = self.runtime.block_on(inject_module_encryption(
            &definition,
            &key_manager,
            &portable_did,
        ))?;
        serde_json::to_string(&augmented).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Register the supplied DIDs with one or more `@enbox/dwn-server`
    /// HTTP endpoints.
    ///
    /// Input is a `TenantRegistrationRequest`:
    /// `{dwnEndpoints, agentDid, connectedDid, registrationTokens?, persistTokens?}`.
    /// When `persistTokens: true`, the agent secret store is read first
    /// (overriding any inline `registrationTokens`) and written back at
    /// the end with any refreshed tokens, matching
    /// `dwn_rs_agent::auth::setup::register_with_dwn_endpoints`.
    ///
    /// Returns the JSON-serialized `TenantRegistrationResult` (per-endpoint
    /// `records` and the final `registrationTokens` map).
    pub fn register_tenant(&self, request_json: String) -> Result<String, EnboxError> {
        let request: TenantRegistrationRequest =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let secret_store = self.require_credential_store()?;
        let client = HttpTenantRegistrationClient::new()?;
        let secret_store_ref = if request.persist_tokens {
            Some(&secret_store)
        } else {
            None
        };
        let result = self.runtime.block_on(register_with_dwn_endpoints(
            &client,
            secret_store_ref,
            request,
        ))?;
        serde_json::to_string(&result).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Remove persisted registration tokens, including legacy plaintext values.
    /// Works while locked; returns whether an entry was removed.
    pub fn delete_registration_tokens(&self) -> Result<bool, EnboxError> {
        use dwn_rs_agent::agent::CredentialStore;
        self.runtime
            .block_on(
                self.credentials
                    .delete(dwn_rs_agent::auth::setup::REGISTRATION_TOKENS_KEY),
            )
            .map_err(Into::into)
    }

    /// Push a module to a remote `@enbox/dwn-server` HTTP endpoint.
    ///
    /// Input is `{tenantDid, remoteUrl, definition}`. The method signs a
    /// `ModulesQuery` against the remote first; when the module is
    /// already installed it returns `{installed: false, encryptionActive: …}`
    /// without sending a configure. Encryption injection mirrors the local
    /// `install_module` path: modules with `encryptionRequired: true`
    /// receive per-path key-agreement encryption derived from the tenant's
    /// `keyAgreement` verification method.
    pub fn push_module(&self, request_json: String) -> Result<String, EnboxError> {
        let input: setup::PushModuleInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let key_manager = self.require_key_manager(&input.tenant_did)?;
        let signer = signer_from_portable_did(&input.tenant_did)?;
        let endpoint = HttpDwnModuleEndpoint::new(input.remote_url, signer)?;
        let result = self.runtime.block_on(push_module_if_needed(
            &endpoint,
            &key_manager,
            &input.tenant_did,
            input.definition,
        ))?;
        serde_json::to_string(&result).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Replay module install + push across local and remote endpoints
    /// for a recovered agent.
    ///
    /// Input is `{agentDid, remoteUrl, modules}`. The method:
    /// 1. Signs and installs each module on the local SQLite DWN.
    /// 2. Signs and pushes each module to the remote HTTP endpoint.
    ///
    /// Returns the JSON-serialized `RestoreFlowResult` (ordered `steps`,
    /// `localInstalls`, `remotePushes`). Identity tenant restoration is
    /// out of scope (see `dwn_rs_agent::auth::setup::run_restore_flow` docs).
    pub fn run_restore_flow(&self, request_json: String) -> Result<String, EnboxError> {
        let input: setup::RunRestoreFlowInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let (node, key_manager) = self.require_local_endpoint_components(&input.agent_did)?;
        let signer = signer_from_portable_did(&input.agent_did)?;
        let local = LocalDwnModuleEndpoint::new(node, signer.clone());
        let remote = HttpDwnModuleEndpoint::new(input.remote_url, signer)?;
        let result = self.runtime.block_on(run_restore_flow(
            &local,
            &remote,
            &key_manager,
            &input.agent_did,
            input.modules,
        ))?;
        serde_json::to_string(&result).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Build a `PermissionRequestRecord` for a DWeb Connect request.
    ///
    /// Pure constructor: takes `{requester, scope, delegated, description?}`
    /// and returns the JSON-serialized `PermissionRequestRecord` (with a
    /// fresh ULID id). Mirrors `dwn-sdk-js`'s `PermissionRequest.create()`
    /// for the parts the agent needs to compose locally.
    pub fn create_permission_request(&self, request_json: String) -> Result<String, EnboxError> {
        let input: PermissionRequestInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let record = create_permission_request(
            input.requester,
            input.scope,
            input.delegated,
            input.description,
        );
        serde_json::to_string(&record).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Build a `DelegateGrant` for handing scoped access to another DID.
    ///
    /// Pure constructor: takes `{grantor, grantee, scope, dateExpires,
    /// description?}` and returns the JSON-serialized `DelegateGrant`
    /// (with a fresh ULID id and `dateGranted` set to now). The grant is
    /// always emitted with `delegated: true` to match the connect protocol
    /// contract.
    pub fn create_delegate_grant(&self, request_json: String) -> Result<String, EnboxError> {
        let input: DelegateGrantInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let grant = create_delegate_grant(
            input.grantor,
            input.grantee,
            input.scope,
            input.date_expires,
            input.description,
        );
        serde_json::to_string(&grant).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Build a `GrantRevocation` for an existing delegate grant.
    ///
    /// Pure constructor: takes `{grant, revocationGrantId}` and returns
    /// the JSON-serialized `GrantRevocation` (with `dateRevoked` set to
    /// now). Mobile hosts call this to revoke a delegated session before
    /// pushing the revocation through the DWN.
    pub fn create_grant_revocation(&self, request_json: String) -> Result<String, EnboxError> {
        let input: GrantRevocationInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let revocation = create_grant_revocation(&input.grant, input.revocation_grant_id);
        serde_json::to_string(&revocation).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Derive delegate decryption keys for a batch of connect requests.
    ///
    /// Takes `{ownerDid, requests}` where `ownerDid` is a
    /// `PortableDid` whose private keys will rehydrate a per-call
    /// `MemoryKeyManager`, and `requests` are the `ConnectPermissionRequest`
    /// objects the connecting app sent. Returns the JSON-serialized
    /// `DelegateKeyDerivationResult` (decryption keys + multi-party
    /// modules that still need context-key delivery).
    pub fn derive_delegate_keys(&self, request_json: String) -> Result<String, EnboxError> {
        let input: DeriveDelegateKeysInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let key_manager = self.require_key_manager(&input.owner_did)?;
        let result = self.runtime.block_on(derive_delegate_keys(
            &key_manager,
            &input.owner_did,
            &input.requests,
        ))?;
        serde_json::to_string(&result).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Derive a context-scoped delegate key for multi-party module records.
    ///
    /// Takes `{ownerDid, module, contextId}` and returns the
    /// JSON-serialized `DelegateContextKey`. The owner's private keys
    /// rehydrate a per-call `MemoryKeyManager`; the derivation path uses
    /// the `dataFormats` derivation scheme bound to `contextId`.
    pub fn derive_context_key(&self, request_json: String) -> Result<String, EnboxError> {
        let input: DeriveContextKeyInput =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let key_manager = self.require_key_manager(&input.owner_did)?;
        let key = self.runtime.block_on(derive_context_key(
            &key_manager,
            &input.owner_did,
            input.module,
            input.context_id,
        ))?;
        serde_json::to_string(&key).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Persist the agent's delegate decryption keys to the secret store.
    ///
    /// Input is a JSON array of `DelegateDecryptionKey`. The keys are
    /// encrypted under `enbox:auth:delegateDecryptionKeys` so
    /// subsequent `load_delegate_decryption_keys` calls return the same
    /// set. Replaces any previously stored keys.
    pub fn save_delegate_decryption_keys(&self, keys_json: String) -> Result<(), EnboxError> {
        let keys: Vec<DelegateDecryptionKey> =
            serde_json::from_str(&keys_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let secret_store = self.require_credential_store()?;
        self.runtime
            .block_on(save_delegate_decryption_keys(&secret_store, &keys))?;
        Ok(())
    }

    /// Load the agent's persisted delegate decryption keys.
    ///
    /// Returns a JSON-serialized `Vec<DelegateDecryptionKey>`; an empty
    /// vector is returned when nothing has been stored yet, matching the
    /// `dwn-rs-core::connect` helper contract.
    pub fn load_delegate_decryption_keys(&self) -> Result<String, EnboxError> {
        let secret_store = self.require_credential_store()?;
        let keys = self
            .runtime
            .block_on(load_delegate_decryption_keys(&secret_store))?;
        serde_json::to_string(&keys).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Persist the agent's delegate context keys to the secret store.
    ///
    /// Input is a JSON array of `DelegateContextKey`. Stored under the
    /// encrypted `enbox:auth:delegateContextKeys` slot. Replaces any previously
    /// stored keys.
    pub fn save_delegate_context_keys(&self, keys_json: String) -> Result<(), EnboxError> {
        let keys: Vec<DelegateContextKey> =
            serde_json::from_str(&keys_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let secret_store = self.require_credential_store()?;
        self.runtime
            .block_on(save_delegate_context_keys(&secret_store, &keys))?;
        Ok(())
    }

    /// Load the agent's persisted delegate context keys.
    ///
    /// Returns a JSON-serialized `Vec<DelegateContextKey>`; an empty
    /// vector is returned when nothing has been stored yet.
    pub fn load_delegate_context_keys(&self) -> Result<String, EnboxError> {
        let secret_store = self.require_credential_store()?;
        let keys = self
            .runtime
            .block_on(load_delegate_context_keys(&secret_store))?;
        serde_json::to_string(&keys).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Return the last sync outcome for the supplied tenant (and optional remote/module filter).
    pub fn sync_status(&self, query_json: String) -> Result<EnboxSyncStatus, EnboxError> {
        let query: FfiSyncStatusQuery =
            serde_json::from_str(&query_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        Ok(sync_status_from_state(&state, &query))
    }
}

impl EnboxCore {
    /// Borrow the shared SQLite node and rebuild a per-call [`MemoryKeyManager`]
    /// rehydrated from the supplied [`PortableDid`]'s private keys.
    ///
    /// Setup operations (install module, inject encryption) need both
    /// pieces: the node for DWN dispatch and the key manager for module-
    /// path encryption derivation. Keeping the key manager per-call mirrors
    /// the agent-identity FFI helper and keeps the only durable state in the
    /// SQLite secret store.
    fn require_local_endpoint_components(
        &self,
        portable_did: &PortableDid,
    ) -> Result<(Arc<SqliteNativeDwn>, MemoryKeyManager), EnboxError> {
        if self.is_vault_locked() {
            return Err(EnboxError::Locked);
        }
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        let node = state.node.clone().ok_or(EnboxError::NotInitialized)?;
        drop(state);

        let key_manager = MemoryKeyManager::default();
        self.runtime
            .block_on(import_private_keys(&key_manager, portable_did))?;
        Ok((node, key_manager))
    }

    /// Build a [`SyncOnceRequest`] from the FFI request, applying
    /// `default_reason` only when the caller didn't supply one.
    fn build_sync_once_request(
        request: &FfiSyncOnceRequest,
        default_reason: &str,
    ) -> SyncOnceRequest {
        SyncOnceRequest {
            tenant: request.tenant.clone(),
            remote: request.remote.clone(),
            direction: request.direction,
            // The core sync layer names the scoped module `protocol`.
            protocol: request.module.clone(),
            max_records: request.max_records,
            max_bytes: request.max_bytes,
            connectivity: request.connectivity.clone().unwrap_or_default(),
            reason: Some(
                request
                    .reason
                    .clone()
                    .unwrap_or_else(|| default_reason.to_string()),
            ),
        }
    }

    /// Common scaffolding for `sync_once` and `poll_reconcile`: parses the
    /// request, gates on lock/in-progress/initialised, applies the
    /// optional `deadline_ms` budget via [`tokio::time::timeout`], and
    /// records the result in `CoreState`.
    fn run_sync_request(
        &self,
        request_json: String,
        default_reason: &str,
        backend: SyncBackend,
    ) -> Result<String, EnboxError> {
        let request: FfiSyncOnceRequest =
            serde_json::from_str(&request_json).map_err(|err| EnboxError::Json {
                detail: err.to_string(),
            })?;
        let sync_request = Self::build_sync_once_request(&request, default_reason);
        let deadline_ms = request.deadline_ms;

        if self.is_vault_locked() {
            return Err(EnboxError::Locked);
        }
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        if state.sync_in_progress {
            return Err(EnboxError::SyncInProgress);
        }
        let Some(node) = state.node.clone() else {
            return Err(EnboxError::NotInitialized);
        };

        let signer = if let Some(config) = request.signer {
            PrivateJwkSigner::new(config.key_id, config.algorithm, config.private_jwk)
        } else {
            state
                .sync_signer
                .clone()
                .ok_or(EnboxError::SyncSignerMissing)?
        };
        drop(state);

        {
            let mut state = self.state.lock().map_err(|err| EnboxError::Store {
                detail: format!("core state lock poisoned: {err}"),
            })?;
            state.sync_in_progress = true;
        }

        let authorizer = JwsSyncAuthorizer::new(signer);
        let remote = request.remote.clone();
        let result = self.runtime.block_on(async move {
            let future = async {
                match backend {
                    SyncBackend::SyncOnce => {
                        node.sync_once_with_http(&remote, authorizer, sync_request)
                            .await
                    }
                    SyncBackend::PollReconcile => {
                        node.poll_reconcile_with_http(&remote, authorizer, sync_request)
                            .await
                    }
                }
            };
            match deadline_ms {
                Some(budget_ms) => {
                    match tokio::time::timeout(std::time::Duration::from_millis(budget_ms), future)
                        .await
                    {
                        Ok(result) => result,
                        Err(_) => SyncOnceResult {
                            status: SyncRunStatus::DeadlineExceeded,
                            checkpoints: Vec::new(),
                            records_pulled: 0,
                            records_pushed: 0,
                            bytes_downloaded: 0,
                            bytes_uploaded: 0,
                            next_recommended_delay_ms: Some(budget_ms),
                            error: None,
                        },
                    }
                }
                None => future.await,
            }
        });

        let mut state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        state.sync_in_progress = false;
        state.last_sync = Some(result.clone());
        state.last_sync_tenant = Some(request.tenant);
        state.last_sync_remote = Some(request.remote);

        serde_json::to_string(&result).map_err(|err| EnboxError::Json {
            detail: err.to_string(),
        })
    }

    /// Rehydrate a per-call [`MemoryKeyManager`] from the supplied
    /// [`PortableDid`]'s private keys, refusing if the core is locked.
    ///
    /// Connect operations (derive delegate keys, derive context keys)
    /// only need a key manager, not the DWN node, so we skip the
    /// `state.node.is_some()` check that `require_local_endpoint_components`
    /// imposes.
    fn require_key_manager(
        &self,
        portable_did: &PortableDid,
    ) -> Result<MemoryKeyManager, EnboxError> {
        if self.is_vault_locked() {
            return Err(EnboxError::Locked);
        }

        let key_manager = MemoryKeyManager::default();
        self.runtime
            .block_on(import_private_keys(&key_manager, portable_did))?;
        Ok(key_manager)
    }

    fn require_credential_store(&self) -> Result<Arc<VaultBackedSecretStore>, EnboxError> {
        if self.is_vault_locked() {
            return Err(EnboxError::Locked);
        }
        Ok(self.credentials.clone())
    }

    #[cfg(test)]
    fn require_secret_store(&self) -> Result<SqliteSecretStore, EnboxError> {
        let state = self.state.lock().map_err(|err| EnboxError::Store {
            detail: format!("core state lock poisoned: {err}"),
        })?;
        state.secret_store.clone().ok_or(EnboxError::NotInitialized)
    }

    fn lifecycle_guard(&self) -> Result<std::sync::MutexGuard<'_, ()>, EnboxError> {
        self.credential_lifecycle
            .lock()
            .map_err(|_| EnboxError::Store {
                detail: "credential lifecycle lock poisoned".into(),
            })
    }

    /// Whether the vault currently holds no in-memory key.
    ///
    /// Blocking on `self.runtime` panics inside an async context, so such
    /// callers drive the future on a scoped thread instead.
    fn is_vault_locked(&self) -> bool {
        self.run_vault(self.credential_vault.is_locked())
    }

    fn run_vault<T, F>(&self, future: F) -> T
    where
        F: std::future::Future<Output = T> + Send,
        T: Send,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|scope| {
                scope
                    .spawn(move || self.runtime.block_on(future))
                    .join()
                    .expect("vault worker panicked")
            })
        } else {
            self.runtime.block_on(future)
        }
    }

    fn set_unlock_reason(&self, reason: Option<String>) {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .last_unlock_reason = reason;
    }

    /// Keep the recorded reason consistent with a vault that ended locked.
    fn clear_unlock_reason_if_locked(&self) {
        if self.is_vault_locked() {
            self.set_unlock_reason(None);
        }
    }

    fn open_with_resolver<F, Fut, E>(
        dwn: F,
        resolver: StaticPublicKeyResolver,
        database_path: Option<String>,
        work_factor: u32,
    ) -> Result<Arc<Self>, EnboxError>
    where
        F: FnOnce(StaticPublicKeyResolver) -> Fut,
        Fut: std::future::Future<Output = Result<SqliteNativeDwn, E>>,
        E: std::fmt::Display,
    {
        if work_factor == 0 {
            return Err(dwn_rs_agent::agent::AgentIdentityError::new(
                "AgentVaultError",
                "invalid vault work factor",
            )
            .into());
        }
        let database_path_key = database_path.as_deref().map(normalize_database_path);
        reserve_database_path(&database_path_key)?;

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                release_database_path(&database_path_key);
                return Err(EnboxError::Store {
                    detail: err.to_string(),
                });
            }
        };
        let node = match runtime.block_on(dwn(resolver)) {
            Ok(node) => node,
            Err(err) => {
                release_database_path(&database_path_key);
                return Err(EnboxError::Store {
                    detail: err.to_string(),
                });
            }
        };
        let secret_store = SqliteSecretStore::new(node.store());
        let raw_store = Arc::new(secret_store.clone());
        let credential_vault = Arc::new(IdentityVault::with_did_network(
            raw_store.clone(),
            Arc::new(DidDhtProvider::default()),
            work_factor,
            default_did_network(),
        ));
        let credentials = Arc::new(VaultBackedSecretStore::new(
            credential_vault.clone(),
            raw_store,
        ));
        Ok(Arc::new(Self {
            credential_vault,
            credentials,
            credential_lifecycle: Mutex::new(()),
            runtime,
            state: Arc::new(Mutex::new(CoreState {
                database_path,
                node: Some(Arc::new(node)),
                secret_store: Some(secret_store),
                sync_signer: None,
                sync_in_progress: false,
                last_sync: None,
                last_sync_tenant: None,
                last_sync_remote: None,
                device_id: None,
                app_group: None,
                background_refresh_enabled: false,
                last_unlock_reason: None,
                active_background_tasks: BTreeSet::new(),
            })),
            database_path_key,
        }))
    }
}

/// Normalize a database path so equivalent spellings share one reservation.
///
/// Resolves a symlinked file and, for a path that does not exist yet, the
/// existing parent directory (which covers `.` / `..` segments and directory
/// symlinks).
fn normalize_database_path(path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if let Ok(resolved) = path.canonicalize() {
        return resolved;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            // A bare file name has an empty parent; resolve it against the
            // current directory so a later absolute spelling matches it.
            let parent = if parent.as_os_str().is_empty() {
                std::path::Path::new(".")
            } else {
                parent
            };
            parent
                .canonicalize()
                .map(|parent| parent.join(name))
                .unwrap_or(path)
        }
        _ => path,
    }
}

fn reserve_database_path(database_path_key: &Option<PathBuf>) -> Result<(), EnboxError> {
    let Some(key) = database_path_key else {
        return Ok(());
    };
    let inserted = OPEN_DATABASE_PATHS
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .insert(key.clone());
    if !inserted {
        return Err(dwn_rs_agent::agent::AgentIdentityError::new(
            "AgentVaultError",
            "database path is already open",
        )
        .into());
    }
    Ok(())
}

fn release_database_path(database_path_key: &Option<PathBuf>) {
    let Some(key) = database_path_key else {
        return;
    };
    OPEN_DATABASE_PATHS
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .remove(key);
}

fn default_did_network() -> Arc<dyn AgentDidNetwork> {
    #[cfg(test)]
    {
        Arc::new(TestDidNetwork)
    }
    #[cfg(not(test))]
    {
        Arc::new(dwn_rs_agent::agent::DidDhtNetwork::native())
    }
}

#[cfg(test)]
struct TestDidNetwork;

#[cfg(test)]
impl AgentDidNetwork for TestDidNetwork {
    fn resolve<'a>(
        &'a self,
        did_uri: &'a str,
    ) -> dwn_rs_agent::agent::AgentIdentityFuture<'a, dwn_rs_agent::agent::DidResolution> {
        Box::pin(async move {
            let document: ssi_dids_core::Document = serde_json::from_value(serde_json::json!({
                "id": did_uri,
                "service": [{
                    "id": format!("{did_uri}#dwn"),
                    "type": "DecentralizedWebNode",
                    "serviceEndpoint": ["https://dwn.example"],
                }],
            }))
            .expect("valid test DID document");
            Ok(dwn_rs_agent::agent::DidResolution::Found(Box::new(
                dwn_rs_agent::agent::ResolvedAgentDid {
                    document,
                    sequence: 1,
                    types: None,
                },
            )))
        })
    }

    fn publish<'a>(
        &'a self,
        _document: &'a ssi_dids_core::Document,
        _types: &'a [u64],
        _sequence: u64,
        _signer: &'a dyn dwn_rs_agent::agent::AgentDidSigner,
    ) -> dwn_rs_agent::agent::AgentIdentityFuture<'a, u64> {
        Box::pin(async move { Ok(1) })
    }
}

pub(crate) async fn import_private_keys(
    key_manager: &MemoryKeyManager,
    portable_did: &PortableDid,
) -> Result<(), dwn_rs_agent::agent::AgentIdentityError> {
    use dwn_rs_agent::agent::AgentKeyManager;
    for jwk in portable_did.private_keys.iter().flatten() {
        key_manager.import_private_jwk(jwk.clone()).await?;
    }
    Ok(())
}

/// Build an `EnboxRuntimeStatus` snapshot from the locked `CoreState` and the
/// vault's live lock state. Centralised so `status()`, `initialize_runtime()`,
/// and tests render the same view.
fn status_from_state(state: &CoreState, locked: bool) -> EnboxRuntimeStatus {
    EnboxRuntimeStatus {
        initialized: state.node.is_some(),
        locked,
        database_path: state.database_path.clone(),
        device_id: state.device_id.clone(),
        app_group: state.app_group.clone(),
        background_refresh_enabled: state.background_refresh_enabled,
        last_unlock_reason: state.last_unlock_reason.clone(),
        active_background_tasks: state.active_background_tasks.iter().cloned().collect(),
    }
}

fn sync_status_from_state(state: &CoreState, query: &FfiSyncStatusQuery) -> EnboxSyncStatus {
    let last = state.last_sync.as_ref().filter(|_| {
        state.last_sync_tenant.as_deref() == Some(query.tenant.as_str())
            && query
                .remote
                .as_ref()
                .is_none_or(|remote| state.last_sync_remote.as_deref() == Some(remote.as_str()))
    });

    let (records_pulled, records_pushed, last_status, last_error) = last
        .map(|result| {
            (
                result.records_pulled,
                result.records_pushed,
                Some(result.status.clone()),
                result.error.clone(),
            )
        })
        .unwrap_or((0, 0, None, None));

    let last_pull_cursor_json = last.and_then(|result| {
        result
            .checkpoints
            .iter()
            .filter(|checkpoint| checkpoint.tenant == query.tenant)
            .filter(|checkpoint| {
                query
                    .remote
                    .as_ref()
                    .is_none_or(|remote| checkpoint.remote == *remote)
            })
            .filter_map(|checkpoint| checkpoint.pull_cursor.as_ref())
            .max_by_key(|cursor| cursor.position.clone())
            .and_then(|cursor| serde_json::to_string(cursor).ok())
    });

    EnboxSyncStatus {
        in_progress: state.sync_in_progress,
        last_status: last_status
            .map(sync_run_status_label)
            .unwrap_or_else(|| "idle".to_string()),
        last_error_code: last_error.as_ref().map(|error| error.code.clone()),
        last_error_detail: last_error.map(|error| error.detail),
        records_pulled,
        records_pushed,
        last_pull_cursor_json,
    }
}

fn sync_run_status_label(status: SyncRunStatus) -> String {
    serde_json::to_value(status)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_scope_ids_map_to_the_module_filter() {
        assert_eq!(module_from_scope_id("global"), None);
        assert_eq!(
            module_from_scope_id("module:https://module.example/notes").as_deref(),
            Some("https://module.example/notes")
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ProcessMessageSmokeRequest {
        tenant: String,
        message: serde_json::Value,
    }

    #[test]
    fn process_message_roundtrips_unsigned_records_query() {
        let core = open_unlocked_test_core();
        let request = ProcessMessageSmokeRequest {
            tenant: "did:example:alice".to_string(),
            message: serde_json::json!({
                "descriptor": {
                    "interface": "Records",
                    "method": "Query",
                    "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                    "filter": {
                        "module": "https://example.com/test"
                    }
                }
            }),
        };
        let reply_json = core
            .process_message(
                request.tenant,
                serde_json::to_string(&request.message).expect("request json"),
            )
            .expect("process_message succeeds");
        let reply: serde_json::Value = serde_json::from_str(&reply_json).expect("reply json");
        assert_eq!(reply["status"]["code"], 200);
    }

    #[test]
    fn lock_blocks_process_message_with_typed_error() {
        let core = open_unlocked_test_core();
        core.lock().expect("lock initialized vault");
        let err = core
            .process_message("did:example:alice".to_string(), "{}".to_string())
            .expect_err("locked core rejects processing");
        assert!(matches!(err, EnboxError::Locked));
    }

    #[test]
    fn open_persists_at_filesystem_path() {
        // Serialize file-backed tests process-wide.
        // Plain `#[test]`: no runtime is running on this thread yet, so
        // blocking acquisition is safe.
        let temp = tempfile::tempdir().expect("tempdir");
        let db_path = temp.path().join("enbox.sqlite");
        let path = db_path.to_string_lossy().into_owned();

        {
            let core =
                EnboxCore::open_with_work_factor(path.clone(), 1).expect("open durable core");
            assert_eq!(core.status().database_path.as_deref(), Some(path.as_str()));
            core.initialize_vault(
                serde_json::json!({
                    "password": TEST_PASSWORD,
                    "recoveryPhrase": TEST_RECOVERY_PHRASE,
                    "dwnEndpoints": []
                })
                .to_string(),
            )
            .expect("initialize vault");
            let request = ProcessMessageSmokeRequest {
                tenant: "did:example:alice".to_string(),
                message: serde_json::json!({
                    "descriptor": {
                        "interface": "Records",
                        "method": "Query",
                        "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                        "filter": { "module": "https://example.com/test" }
                    }
                }),
            };
            core.process_message(
                request.tenant,
                serde_json::to_string(&request.message).expect("request json"),
            )
            .expect("process_message succeeds");
        }

        assert!(db_path.exists());
        let reopened = EnboxCore::open(path).expect("reopen durable core");
        assert!(reopened.status().initialized);
        assert!(reopened.status().locked, "a reopened core starts locked");
    }

    #[test]
    fn sync_once_requires_signer_and_reports_status_without_panic() {
        let core = open_unlocked_test_core();
        core.register_sync_identity(
            serde_json::json!({
                "did": "did:example:alice",
                "modules": { "type": "all" }
            })
            .to_string(),
        )
        .expect("register identity");

        let missing_signer = core.sync_once(
            serde_json::json!({
                "tenant": "did:example:alice",
                "remote": "http://127.0.0.1:9/",
                "direction": "pull"
            })
            .to_string(),
        );
        assert!(matches!(missing_signer, Err(EnboxError::SyncSignerMissing)));

        core.configure_sync_signer(
            serde_json::json!({
                "keyId": "did:example:alice#key1",
                "algorithm": "EdDSA",
                "privateJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
                    "d": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                    "kid": "did:example:alice#key1",
                    "alg": "EdDSA"
                }
            })
            .to_string(),
        )
        .expect("configure signer");

        let result_json = core
            .sync_once(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/",
                    "direction": "pull"
                })
                .to_string(),
            )
            .expect("sync_once returns json even when remote is unreachable");
        let result: SyncOnceResult = serde_json::from_str(&result_json).expect("sync result json");
        assert_eq!(result.status, SyncRunStatus::Failed);
        assert!(result.error.is_some());

        let status = core
            .sync_status(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/"
                })
                .to_string(),
            )
            .expect("sync_status");
        assert!(!status.in_progress);
        assert_eq!(status.last_status, "failed");
        assert!(status.last_error_code.is_some());

        let poll_json = core
            .poll_reconcile(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/",
                    "direction": "pull"
                })
                .to_string(),
            )
            .expect("poll_reconcile returns json even when remote is unreachable");
        let poll_result: SyncOnceResult =
            serde_json::from_str(&poll_json).expect("poll reconcile result json");
        assert_eq!(poll_result.status, SyncRunStatus::Failed);
    }

    fn configured_sync_core() -> Arc<EnboxCore> {
        let core = open_unlocked_test_core();
        core.register_sync_identity(
            serde_json::json!({
                "did": "did:example:alice",
                "modules": { "type": "all" }
            })
            .to_string(),
        )
        .expect("register identity");
        core.configure_sync_signer(
            serde_json::json!({
                "keyId": "did:example:alice#key1",
                "algorithm": "EdDSA",
                "privateJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
                    "d": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                    "kid": "did:example:alice#key1",
                    "alg": "EdDSA"
                }
            })
            .to_string(),
        )
        .expect("configure signer");
        core
    }

    #[test]
    fn sync_once_respects_connectivity_offline_short_circuits_before_network() {
        let core = configured_sync_core();
        let result_json = core
            .sync_once(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/",
                    "direction": "pull",
                    "connectivity": {
                        "online": false,
                        "expensive": false,
                        "roaming": false,
                        "backgroundRestricted": false,
                        "powerSave": false,
                        "allowMetered": true,
                        "allowRoaming": false
                    }
                })
                .to_string(),
            )
            .expect("sync_once returns json when offline");
        let result: SyncOnceResult = serde_json::from_str(&result_json).expect("sync result json");
        assert_eq!(result.status, SyncRunStatus::NoConnectivity);
    }

    #[test]
    fn sync_once_respects_metered_connectivity_when_not_allowed() {
        let core = configured_sync_core();
        let result_json = core
            .sync_once(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/",
                    "direction": "pull",
                    "connectivity": {
                        "online": true,
                        "expensive": true,
                        "roaming": false,
                        "backgroundRestricted": false,
                        "powerSave": false,
                        "allowMetered": false,
                        "allowRoaming": false
                    }
                })
                .to_string(),
            )
            .expect("sync_once returns json when metered");
        let result: SyncOnceResult = serde_json::from_str(&result_json).expect("sync result json");
        assert_eq!(result.status, SyncRunStatus::NoConnectivity);
    }

    #[test]
    fn sync_once_enforces_deadline_returns_deadline_exceeded() {
        let core = configured_sync_core();
        let result_json = core
            .sync_once(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://10.255.255.1:9/",
                    "direction": "pull",
                    "deadlineMs": 50
                })
                .to_string(),
            )
            .expect("sync_once returns even when deadline expires");
        let result: SyncOnceResult = serde_json::from_str(&result_json).expect("sync result json");
        assert_eq!(result.status, SyncRunStatus::DeadlineExceeded);
        assert_eq!(result.next_recommended_delay_ms, Some(50));
    }

    #[test]
    fn initialize_runtime_records_host_metadata_in_status() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let baseline = core.status();
        assert!(baseline.initialized);
        assert!(baseline.device_id.is_none());
        assert!(!baseline.background_refresh_enabled);
        assert!(baseline.active_background_tasks.is_empty());

        let status = core
            .initialize_runtime(
                serde_json::json!({
                    "deviceId": "device-123",
                    "appGroup": "group.com.enbox.app",
                    "backgroundRefreshEnabled": true
                })
                .to_string(),
            )
            .expect("initialize_runtime");
        assert_eq!(status.device_id.as_deref(), Some("device-123"));
        assert_eq!(status.app_group.as_deref(), Some("group.com.enbox.app"));
        assert!(status.background_refresh_enabled);
        // database_path is set by `open_in_memory` to None; the host did
        // not override it.
        assert!(status.database_path.is_none());

        let refreshed = core.status();
        assert_eq!(refreshed, status, "status() and initialize_runtime() agree");
    }

    #[test]
    fn unlock_with_reason_records_audit_label_and_lock_clears_it() {
        let core = open_unlocked_test_core();
        core.lock().expect("lock initialized vault");
        assert!(core.status().locked);

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "push_notification".to_string())
            .expect("unlock_with_reason");
        let status = core.status();
        assert!(!status.locked);
        assert_eq!(
            status.last_unlock_reason.as_deref(),
            Some("push_notification")
        );

        core.lock().expect("lock initialized vault");
        let after_lock = core.status();
        assert!(after_lock.locked);
        assert!(after_lock.last_unlock_reason.is_none());
    }

    #[test]
    fn background_task_tracking_is_idempotent_and_set_membership_based() {
        let core = EnboxCore::open_in_memory().expect("core opens");

        assert!(core.begin_background_task("task-1".to_string()).unwrap());
        assert!(core.begin_background_task("task-2".to_string()).unwrap());
        assert!(
            !core.begin_background_task("task-1".to_string()).unwrap(),
            "begin returns false when the task id is already active"
        );

        let active = core.status().active_background_tasks;
        assert_eq!(active, vec!["task-1".to_string(), "task-2".to_string()]);

        assert!(core.end_background_task("task-1".to_string()).unwrap());
        assert!(
            !core.end_background_task("task-1".to_string()).unwrap(),
            "end returns false when the task id is not active"
        );

        let remaining = core.status().active_background_tasks;
        assert_eq!(remaining, vec!["task-2".to_string()]);
    }

    #[test]
    fn list_pending_scopes_returns_empty_when_no_checkpoints_exist() {
        let core = configured_sync_core();
        let result = core
            .list_pending_scopes(serde_json::json!({ "tenant": "did:example:alice" }).to_string())
            .expect("list_pending_scopes returns json");
        let scopes: serde_json::Value = serde_json::from_str(&result).expect("json array");
        assert!(scopes.is_array());
        assert_eq!(scopes.as_array().unwrap().len(), 0);
    }

    #[test]
    fn resume_pending_returns_attempted_zero_when_no_work_is_pending() {
        let core = configured_sync_core();
        let result_json = core
            .resume_pending(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "deadlineMs": 5_000
                })
                .to_string(),
            )
            .expect("resume_pending returns json");
        let parsed: serde_json::Value =
            serde_json::from_str(&result_json).expect("response parses");
        assert_eq!(parsed["attempted"], 0);
        assert_eq!(parsed["deadlineExceeded"], false);
        assert!(parsed["results"].as_array().unwrap().is_empty());
    }

    #[test]
    fn resume_pending_rejects_missing_signer() {
        // No `configure_sync_signer` call, so the resume should fail
        // even when there's nothing to do — the lock guard runs before
        // the no-work short-circuit returns.
        let core = open_unlocked_test_core();
        core.register_sync_identity(
            serde_json::json!({
                "did": "did:example:alice",
                "modules": { "type": "all" }
            })
            .to_string(),
        )
        .expect("register identity");

        let err = core.resume_pending(
            serde_json::json!({
                "tenant": "did:example:alice"
            })
            .to_string(),
        );
        assert!(matches!(err, Err(EnboxError::SyncSignerMissing)));
    }

    #[test]
    fn resume_pending_rejects_locked_core() {
        let core = configured_sync_core();
        core.lock().expect("lock initialized vault");
        let err = core.resume_pending(
            serde_json::json!({
                "tenant": "did:example:alice"
            })
            .to_string(),
        );
        assert!(matches!(err, Err(EnboxError::Locked)));
    }

    #[test]
    fn list_pending_scopes_surfaces_seeded_checkpoint_and_resume_drains_it_against_unreachable_remote(
    ) {
        use dwn_rs_core::sync::ledger::SyncLedger;
        use dwn_rs_core::sync::{SyncCheckpoint, SyncDirection, SyncScope};

        let core = configured_sync_core();

        // Seed a pending checkpoint directly through the ledger so we
        // exercise the resume path without standing up a peer.
        {
            let state = core.state.lock().expect("state lock");
            let node = state.node.as_ref().expect("node initialised").clone();
            drop(state);
            let checkpoint = SyncCheckpoint {
                key: "did:example:alice|http://10.255.255.1:9/|global|Pull".to_string(),
                tenant: "did:example:alice".to_string(),
                remote: "http://10.255.255.1:9/".to_string(),
                scope_id: SyncScope::Full.id(),
                direction: SyncDirection::Pull,
                local_root: None,
                remote_root: None,
                pending_pull_prefixes: vec!["10".to_string()],
                pending_push_prefixes: Vec::new(),
                pull_cursor: None,
                push_cursor: None,
                records_pulled: 0,
                records_pushed: 0,
                bytes_downloaded: 0,
                bytes_uploaded: 0,
                last_error: None,
                updated_at: chrono::Utc::now(),
            };
            core.runtime
                .block_on(node.sync_ledger().upsert_checkpoint(&checkpoint))
                .expect("upsert seeded checkpoint");
        }

        let scopes_json = core
            .list_pending_scopes(serde_json::json!({ "tenant": "did:example:alice" }).to_string())
            .expect("list_pending_scopes returns json");
        let scopes: serde_json::Value = serde_json::from_str(&scopes_json).expect("scopes json");
        let array = scopes.as_array().expect("scopes is array");
        assert_eq!(array.len(), 1, "the seeded checkpoint shows up as pending");
        assert_eq!(array[0]["tenant"], "did:example:alice");
        assert_eq!(array[0]["remote"], "http://10.255.255.1:9/");
        assert_eq!(array[0]["module"], serde_json::Value::Null);
        assert_eq!(array[0]["direction"], "pull");
        assert_eq!(array[0]["pendingPullCount"], 1);

        // Tight deadline against an unreachable IP: the resume batch
        // must finish (returning a `failed`/`deadlineExceeded` per
        // scope) without panicking and without leaving the in-progress
        // flag set.
        let resume_json = core
            .resume_pending(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "deadlineMs": 250,
                })
                .to_string(),
            )
            .expect("resume_pending returns json even when remote is unreachable");
        let resume: serde_json::Value =
            serde_json::from_str(&resume_json).expect("resume result json");
        assert_eq!(resume["attempted"], 1);
        // Either the batch finishes (`results.len == attempted`,
        // `deadlineExceeded == false` with a per-scope failure) or the
        // deadline elapses (`results.len == 0`, `deadlineExceeded ==
        // true`). Both outcomes are acceptable; what matters is that we
        // never leave sync_in_progress true.
        let deadline_exceeded = resume["deadlineExceeded"].as_bool().unwrap();
        let results_len = resume["results"].as_array().unwrap().len();
        if deadline_exceeded {
            assert_eq!(results_len, 0);
        } else {
            assert_eq!(results_len, 1);
        }

        // Verify the sync_in_progress guard was released either way.
        let status_json = core
            .sync_status(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://10.255.255.1:9/"
                })
                .to_string(),
            )
            .expect("sync_status");
        assert!(!status_json.in_progress);
    }

    #[test]
    fn poll_reconcile_enforces_deadline_returns_deadline_exceeded() {
        let core = configured_sync_core();
        let result_json = core
            .poll_reconcile(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://10.255.255.1:9/",
                    "direction": "pull",
                    "deadlineMs": 50
                })
                .to_string(),
            )
            .expect("poll_reconcile returns even when deadline expires");
        let result: SyncOnceResult = serde_json::from_str(&result_json).expect("poll result json");
        assert_eq!(result.status, SyncRunStatus::DeadlineExceeded);
    }

    const TEST_RECOVERY_PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const TEST_PASSWORD: &str = "test-password";
    /// A valid BIP-39 phrase that derives a different identity.
    const MISMATCHED_RECOVERY_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const V1_DID: &str = "did:dht:qftx7z968xcpfy1a1diu75pg5meap3gdtg6ezagaw849wdh6oubo";
    const V2_DID: &str = "did:dht:3pcjxsbcm5py5xaffs4uppp8ywubyy9bw4erbicw7qrkue1t81uo";

    fn initialize_request(password: &str, recovery_phrase: Option<&str>) -> String {
        serde_json::json!({
            "password": password,
            "recoveryPhrase": recovery_phrase,
            "dwnEndpoints": []
        })
        .to_string()
    }

    fn agent_error_code(error: EnboxError) -> String {
        match error {
            EnboxError::Agent { code, .. } => code,
            other => panic!("expected agent error, got {other:?}"),
        }
    }

    fn open_error(result: Result<Arc<EnboxCore>, EnboxError>) -> EnboxError {
        result.err().expect("open must fail")
    }

    fn open_unlocked_test_core() -> Arc<EnboxCore> {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        core.initialize_vault(initialize_request(
            TEST_PASSWORD,
            Some(TEST_RECOVERY_PHRASE),
        ))
        .expect("initialize vault");
        core
    }

    #[test]
    fn fresh_core_starts_locked_with_an_uninitialized_vault() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        assert!(core.status().locked);
        assert_eq!(
            core.vault_status().expect("vault status"),
            EnboxVaultStatus {
                initialized: false,
                locked: true,
                last_backup: None,
                last_restore: None,
                derivation_version: None,
            }
        );
        assert!(core.current_agent_identity().unwrap().is_none());
        assert!(matches!(
            core.process_message("did:example:alice".to_string(), "{}".to_string()),
            Err(EnboxError::Locked)
        ));
        assert_eq!(
            agent_error_code(core.lock().unwrap_err()),
            "AgentVaultUninitialized"
        );
        assert_eq!(
            agent_error_code(core.unlock(TEST_PASSWORD.to_string()).unwrap_err()),
            "AgentVaultUninitialized"
        );
        assert!(core.status().last_unlock_reason.is_none());
    }

    // Covers: ENBOX-AGENT-005, ENBOX-AGENT-006
    #[test]
    // Covers: DID-DHT-006
    fn full_vault_lifecycle_backup_and_restore_across_reopen() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp
            .path()
            .join("agent.sqlite")
            .to_string_lossy()
            .into_owned();
        let core = EnboxCore::open_with_work_factor(path.clone(), 1).expect("open core");

        let init: serde_json::Value = serde_json::from_str(
            &core
                .initialize_vault(initialize_request(
                    TEST_PASSWORD,
                    Some(TEST_RECOVERY_PHRASE),
                ))
                .expect("initialize vault"),
        )
        .expect("init json");
        assert_eq!(init["recoveryPhrase"], TEST_RECOVERY_PHRASE);
        assert!(init.get("vaultContentEncryptionKey").is_none());
        assert!(init.get("vaultUnlockSalt").is_none());
        let original_did = init["portableDid"].clone();
        let did_uri = original_did["uri"].as_str().expect("did uri").to_string();
        assert!(did_uri.starts_with("did:dht:"), "got {did_uri}");
        let key_ids: Vec<&str> = original_did["document"]["verificationMethod"]
            .as_array()
            .expect("verification methods")
            .iter()
            .filter_map(|method| method["id"].as_str())
            .collect();
        for fragment in ["#0", "#sig", "#enc"] {
            assert!(
                key_ids.iter().any(|id| id.ends_with(fragment)),
                "missing {fragment} in {key_ids:?}"
            );
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &core.current_agent_identity().unwrap().expect("identity")
            )
            .unwrap(),
            original_did
        );

        core.lock().expect("lock");
        assert!(core.status().locked);
        assert_eq!(
            agent_error_code(core.current_agent_identity().unwrap_err()),
            "AgentVaultLocked"
        );
        assert_eq!(
            agent_error_code(core.unlock("wrong-password".to_string()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        assert_eq!(
            agent_error_code(
                core.unlock_with_reason("wrong-password".to_string(), "biometric".to_string())
                    .unwrap_err()
            ),
            "AgentVaultInvalidPassword"
        );
        assert!(core.status().last_unlock_reason.is_none());

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric".to_string())
            .expect("unlock with reason");
        assert_eq!(
            core.status().last_unlock_reason.as_deref(),
            Some("biometric")
        );

        core.change_password(TEST_PASSWORD.to_string(), "new-password".to_string())
            .expect("change password");
        let backup = core.backup_vault().expect("backup");
        let backup_json: serde_json::Value = serde_json::from_str(&backup).expect("backup json");
        assert!(backup_json["data"].is_string());
        assert!(backup_json["dateCreated"].is_string());
        assert!(backup_json["size"].is_number());
        let status = core.vault_status().expect("vault status");
        assert!(status.initialized);
        assert!(!status.locked);
        assert!(status.last_backup.is_some());

        let fresh = EnboxCore::open_in_memory_with_work_factor(1).expect("fresh core");
        fresh
            .restore_vault(backup, "new-password".to_string())
            .expect("restore onto fresh core");
        let restored_status = fresh.vault_status().expect("restored status");
        assert!(restored_status.initialized);
        assert!(!restored_status.locked);
        assert!(restored_status.last_restore.is_some());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &fresh
                    .current_agent_identity()
                    .unwrap()
                    .expect("restored identity")
            )
            .unwrap(),
            original_did
        );

        drop(core);
        let reopened = EnboxCore::open_with_work_factor(path, 1).expect("reopen");
        assert!(reopened.status().locked);
        assert_eq!(
            agent_error_code(reopened.unlock(TEST_PASSWORD.to_string()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        reopened
            .unlock("new-password".to_string())
            .expect("unlock with the changed password");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &reopened
                    .current_agent_identity()
                    .unwrap()
                    .expect("identity after reopen")
            )
            .unwrap()["uri"],
            serde_json::Value::String(did_uri)
        );
    }

    // Covers: ENBOX-AGENT-012
    #[test]
    fn vault_lifecycle_and_identity_accessor_share_one_vault() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        core.initialize_vault(initialize_request(
            TEST_PASSWORD,
            Some(TEST_RECOVERY_PHRASE),
        ))
        .expect("initialize vault");
        let expected = core
            .runtime
            .block_on(core.credential_vault.get_did())
            .unwrap();
        let actual: PortableDid =
            serde_json::from_str(&core.current_agent_identity().unwrap().unwrap()).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            agent_error_code(
                core.initialize_vault(initialize_request(
                    TEST_PASSWORD,
                    Some(TEST_RECOVERY_PHRASE)
                ))
                .unwrap_err()
            ),
            "AgentVaultAlreadyInitialized"
        );
        core.lock().expect("lock");
        assert_eq!(
            agent_error_code(core.current_agent_identity().unwrap_err()),
            "AgentVaultLocked"
        );
    }

    #[test]
    fn identity_initialization_requires_password_without_writing() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).unwrap();
        assert!(matches!(
            core.initialize_vault("{}".into()),
            Err(EnboxError::Json { .. })
        ));
        assert!(core.current_agent_identity().unwrap().is_none());
        assert_eq!(
            agent_error_code(
                core.initialize_vault(serde_json::json!({ "password": " " }).to_string())
                    .unwrap_err()
            ),
            "AgentVaultBlankPassword"
        );
        assert!(core.current_agent_identity().unwrap().is_none());
        assert!(!core.vault_status().unwrap().initialized);
    }

    // Covers: ENBOX-AGENT-003, ENBOX-AGENT-008
    #[test]
    fn vault_never_stores_plaintext_identity_material() {
        use dwn_rs_agent::agent::SecretStore;
        let core = open_unlocked_test_core();
        core.save_delegate_context_keys("[]".into()).unwrap();
        let raw = core.require_secret_store().unwrap();
        for key in [
            "agent:vault:portableDid",
            "agent:vault:contentEncryptionKey",
            "agent:vault:unlockSalt",
        ] {
            assert!(core.runtime.block_on(raw.get(key)).unwrap().is_none());
        }
        let envelope = core
            .runtime
            .block_on(raw.get("enbox:auth:delegateContextKeys"))
            .unwrap()
            .unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&envelope).unwrap()["jwe"].is_string());
        core.lock().expect("lock");
        core.unlock(TEST_PASSWORD.to_string()).expect("unlock");
        assert!(core.current_agent_identity().unwrap().is_some());
        assert_eq!(core.load_delegate_context_keys().unwrap(), "[]");
    }

    fn stored_vault_work_factor(core: &EnboxCore, password: &str) -> u32 {
        use dwn_rs_agent::agent::{unwrap_cek_typed, SecretStore, VAULT_CEK_JWE_KEY};
        let raw = core.require_secret_store().unwrap();
        let jwe = core
            .runtime
            .block_on(raw.get(VAULT_CEK_JWE_KEY))
            .unwrap()
            .expect("vault CEK entry");
        let (_, header) = unwrap_cek_typed(std::str::from_utf8(&jwe).unwrap(), password.as_bytes())
            .expect("stored CEK opens");
        header.p2c
    }

    #[test]
    fn host_selects_the_pbes2_work_factor_at_open() {
        let temp = tempfile::tempdir().expect("tempdir");
        let durable_path = temp
            .path()
            .join("agent.sqlite")
            .to_string_lossy()
            .into_owned();
        let cores = [
            (EnboxCore::open_in_memory().expect("core opens"), 210_000),
            (
                EnboxCore::open_in_memory_with_work_factor(1).expect("core opens"),
                1,
            ),
            (
                EnboxCore::open_with_work_factor(durable_path, 10_000).expect("core opens"),
                10_000,
            ),
        ];
        for (core, expected) in cores {
            core.initialize_vault(initialize_request(
                TEST_PASSWORD,
                Some(TEST_RECOVERY_PHRASE),
            ))
            .expect("initialize vault");
            assert_eq!(stored_vault_work_factor(&core, TEST_PASSWORD), expected);
        }
    }

    #[test]
    fn zero_work_factor_is_rejected_before_opening_the_database() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("agent.sqlite");
        let error = EnboxCore::open_with_work_factor(path.to_string_lossy().into_owned(), 0)
            .err()
            .expect("zero work factor rejected");
        assert!(matches!(error, EnboxError::Agent { ref code, .. } if code == "AgentVaultError"));
        assert!(!path.exists());
        EnboxCore::open_with_work_factor(path.to_string_lossy().into_owned(), 1)
            .expect("a failed open leaves no path reservation");
    }

    // Covers: ENBOX-AGENT-002, ENBOX-AGENT-009
    #[test]
    fn initialize_vault_without_phrase_generates_random_did() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        let raw = core
            .initialize_vault(initialize_request(TEST_PASSWORD, None))
            .expect("initialize vault");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("init json");
        let phrase = parsed["recoveryPhrase"].as_str().expect("generated phrase");
        assert_eq!(phrase.split_whitespace().count(), 12);
    }

    #[test]
    // Covers: ENBOX-AGENT-001, ENBOX-AGENT-005
    fn initialize_vault_defaults_to_v2_and_accepts_explicit_v1() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        let raw = core
            .initialize_vault(initialize_request(
                TEST_PASSWORD,
                Some(TEST_RECOVERY_PHRASE),
            ))
            .expect("initialize vault");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("init json");
        assert_eq!(parsed["portableDid"]["uri"], V2_DID);
        assert_eq!(
            core.vault_status().unwrap().derivation_version,
            Some(u8::from(VaultDerivationVersion::V2))
        );

        let core_v1 = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        core_v1
            .initialize_vault(
                serde_json::json!({
                    "password": TEST_PASSWORD,
                    "recoveryPhrase": TEST_RECOVERY_PHRASE,
                    "derivationVersion": 1,
                })
                .to_string(),
            )
            .expect("initialize v1 vault");
        assert_eq!(
            core_v1.vault_status().unwrap().derivation_version,
            Some(u8::from(VaultDerivationVersion::V1))
        );
        let identity: serde_json::Value =
            serde_json::from_str(&core_v1.current_agent_identity().unwrap().expect("identity"))
                .expect("identity json");
        assert_eq!(identity["uri"], V1_DID);
    }

    #[test]
    // Covers: ENBOX-AGENT-005
    fn initialize_vault_rejects_invalid_derivation_version_before_writes() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        for request in [
            serde_json::json!({
                "password": TEST_PASSWORD,
                "recoveryPhrase": TEST_RECOVERY_PHRASE,
                "derivationVersion": 0,
            }),
            serde_json::json!({
                "password": TEST_PASSWORD,
                "recoveryPhrase": TEST_RECOVERY_PHRASE,
                "derivationVersion": 3,
            }),
            serde_json::json!({
                "password": TEST_PASSWORD,
                "recoveryPhrase": TEST_RECOVERY_PHRASE,
                "derivationVersion": "2",
            }),
            serde_json::json!({
                "password": TEST_PASSWORD,
                "recoveryPhrase": TEST_RECOVERY_PHRASE,
                "derivationVersion": null,
            }),
        ] {
            let error = core.initialize_vault(request.to_string()).unwrap_err();
            assert!(matches!(error, EnboxError::Json { .. }), "{error:?}");
            assert_eq!(
                core.vault_status().unwrap(),
                EnboxVaultStatus {
                    initialized: false,
                    locked: true,
                    last_backup: None,
                    last_restore: None,
                    derivation_version: None,
                }
            );
            assert!(core.current_agent_identity().unwrap().is_none());
        }

        core.initialize_vault(initialize_request(
            TEST_PASSWORD,
            Some(TEST_RECOVERY_PHRASE),
        ))
        .expect("a rejected request leaves the core usable");
    }

    #[test]
    fn current_agent_identity_returns_none_before_initialize() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let identity = core.current_agent_identity().expect("current identity");
        assert!(identity.is_none());
    }

    #[test]
    fn derive_agent_keys_from_phrase_does_not_persist() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let derived_raw = core
            .derive_agent_keys_from_phrase(TEST_RECOVERY_PHRASE.to_string())
            .expect("derive keys");
        let derived: serde_json::Value =
            serde_json::from_str(&derived_raw).expect("derived keys json");
        assert_eq!(derived["identityPrivateJwk"]["kty"], "OKP");
        assert_eq!(derived["signingPrivateJwk"]["crv"], "Ed25519");
        assert_eq!(derived["encryptionPrivateJwk"]["crv"], "X25519");
        assert!(derived["vaultContentEncryptionKey"].is_array());

        let after = core.current_agent_identity().expect("current identity");
        assert!(
            after.is_none(),
            "deriving keys should not persist an identity"
        );
    }

    // Covers: ENBOX-AGENT-005, ENBOX-AGENT-011
    #[test]
    fn locked_vault_operations_surface_typed_errors() {
        let core = open_unlocked_test_core();
        let portable_did = core
            .current_agent_identity()
            .unwrap()
            .expect("initialized identity");
        core.lock().expect("lock");
        assert_eq!(
            agent_error_code(core.current_agent_identity().unwrap_err()),
            "AgentVaultLocked"
        );
        assert_eq!(
            agent_error_code(core.backup_vault().unwrap_err()),
            "AgentVaultLocked"
        );
        assert!(matches!(
            core.load_delegate_context_keys().unwrap_err(),
            EnboxError::Locked
        ));
        assert!(matches!(
            core.save_delegate_context_keys("[]".into()).unwrap_err(),
            EnboxError::Locked
        ));
        assert!(matches!(
            core.sync_once(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/",
                    "direction": "pull"
                })
                .to_string()
            ),
            Err(EnboxError::Locked)
        ));
        assert!(matches!(
            core.poll_reconcile(
                serde_json::json!({
                    "tenant": "did:example:alice",
                    "remote": "http://127.0.0.1:9/",
                    "direction": "pull"
                })
                .to_string()
            ),
            Err(EnboxError::Locked)
        ));
        assert!(matches!(
            core.inject_module_encryption(portable_did, plain_module_definition().to_string()),
            Err(EnboxError::Locked)
        ));
        // Metadata and pure surfaces stay available while locked.
        assert!(core.status().locked);
        assert!(core.vault_status().unwrap().locked);
        assert!(core.delete_registration_tokens().is_ok());
        assert!(core
            .derive_agent_keys_from_phrase(TEST_RECOVERY_PHRASE.to_string())
            .is_ok());
        assert!(core
            .create_permission_request(
                serde_json::json!({
                    "requester": "did:example:requester",
                    "scope": {
                        "interface": "Records",
                        "method": "Read",
                        "module": "https://module.example/notes",
                        "modulePath": "note"
                    },
                    "delegated": false
                })
                .to_string(),
            )
            .is_ok());
    }

    #[test]
    fn derive_agent_keys_is_pure_and_works_while_locked() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        assert!(core.status().locked);
        let raw = core
            .derive_agent_keys_from_phrase(TEST_RECOVERY_PHRASE.to_string())
            .expect("derive runs while locked (no vault access)");
        let derived: serde_json::Value = serde_json::from_str(&raw).expect("derived keys json");
        assert_eq!(derived["signingPrivateJwk"]["crv"], "Ed25519");
    }

    fn initialize_test_credential_vault(core: &EnboxCore) {
        use dwn_rs_agent::agent::{
            SecretStore, VAULT_CEK_JWE_KEY, VAULT_DID_JWE_KEY, VAULT_STATUS_KEY,
        };
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/interop/vault-jwe.json")).unwrap();
        let raw = core.require_secret_store().unwrap();
        core.runtime.block_on(async {
            for (key, value) in [
                (VAULT_CEK_JWE_KEY, "contentEncryptionKey"),
                (VAULT_DID_JWE_KEY, "did"),
                (VAULT_STATUS_KEY, "vaultStatus"),
            ] {
                raw.put(
                    key,
                    fixture["vector"][value]
                        .as_str()
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                )
                .await
                .unwrap();
            }
        });
        core.unlock(fixture["inputs"]["password"].as_str().unwrap().into())
            .unwrap();
    }

    // Covers: ENBOX-AGENT-005
    #[test]
    fn failed_password_unlock_clears_the_previous_reason() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).unwrap();
        initialize_test_credential_vault(&core);
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/interop/vault-jwe.json")).unwrap();
        let password = fixture["inputs"]["password"].as_str().unwrap().to_string();
        core.unlock_with_reason(password.clone(), "push_notification".to_string())
            .unwrap();
        assert_eq!(
            core.status().last_unlock_reason.as_deref(),
            Some("push_notification")
        );
        assert_eq!(
            agent_error_code(core.unlock("wrong".into()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        let status = core.status();
        assert!(status.locked);
        assert!(
            status.last_unlock_reason.is_none(),
            "a failed unlock clears the recorded reason"
        );
        core.unlock(password).unwrap();
        let status = core.status();
        assert!(!status.locked);
        assert!(status.last_unlock_reason.is_none());
        assert!(!core.runtime.block_on(core.credential_vault.is_locked()));
    }

    // Covers: ENBOX-AGENT-013
    #[test]
    fn vault_password_gate_controls_credential_access() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).unwrap();
        assert!(matches!(
            core.load_delegate_context_keys().unwrap_err(),
            EnboxError::Locked
        ));
        let init: serde_json::Value = serde_json::from_str(
            &core
                .initialize_vault(initialize_request(
                    TEST_PASSWORD,
                    Some(TEST_RECOVERY_PHRASE),
                ))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(init["recoveryPhrase"], TEST_RECOVERY_PHRASE);
        core.save_delegate_context_keys("[]".into()).unwrap();
        assert_eq!(core.load_delegate_context_keys().unwrap(), "[]");
        core.lock().unwrap();
        assert!(core.runtime.block_on(core.credential_vault.is_locked()));
        assert!(matches!(
            core.load_delegate_context_keys().unwrap_err(),
            EnboxError::Locked
        ));
        assert!(matches!(
            core.save_delegate_context_keys("[]".into()).unwrap_err(),
            EnboxError::Locked
        ));
        assert_eq!(
            agent_error_code(core.unlock("wrong".into()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        assert!(matches!(
            core.load_delegate_context_keys().unwrap_err(),
            EnboxError::Locked
        ));
        core.unlock(TEST_PASSWORD.to_string()).unwrap();
        assert_eq!(core.load_delegate_context_keys().unwrap(), "[]");
    }

    // Covers: ENBOX-AGENT-008
    #[test]
    fn host_credentials_persist_as_envelopes_and_legacy_errors_propagate() {
        use dwn_rs_agent::agent::SecretStore;
        use dwn_rs_agent::auth::{connect::*, setup::*};
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .join("credentials.sqlite")
            .to_string_lossy()
            .into_owned();
        let password = serde_json::from_str::<serde_json::Value>(include_str!(
            "../../../fixtures/interop/vault-jwe.json"
        ))
        .unwrap()["inputs"]["password"]
            .as_str()
            .unwrap()
            .to_string();
        let tokens = std::collections::BTreeMap::from([(
            "https://example.com".into(),
            RegistrationTokenData {
                registration_token: "private-token".into(),
                refresh_token: Some("private-refresh".into()),
                expires_at: None,
                token_url: "https://example.com/token".into(),
                refresh_url: None,
            },
        )]);
        let decryption;
        let context;
        {
            let core = EnboxCore::open(path.clone()).unwrap();
            initialize_test_credential_vault(&core);
            let did = core
                .runtime
                .block_on(core.credential_vault.get_did())
                .unwrap();
            let derived = serde_json::json!({"rootKeyId":"root", "derivationScheme":"modulePath", "derivedPrivateKey":did.private_keys.as_deref().unwrap_or_default().last().unwrap()});
            decryption = serde_json::json!([{"module":"https://example.com/module", "scope":{"kind":"module"}, "derivedPrivateKey":derived}]);
            context = serde_json::json!([{"module":"https://example.com/module", "contextId":"context", "derivedPrivateKey":derived}]);
            core.save_delegate_decryption_keys(decryption.to_string())
                .unwrap();
            core.save_delegate_context_keys(context.to_string())
                .unwrap();
            core.runtime
                .block_on(save_registration_tokens(&core.credentials, &tokens))
                .unwrap();
            core.register_tenant(serde_json::json!({"dwnEndpoints":[], "agentDid":"did:example:agent", "connectedDid":"did:example:owner", "persistTokens":true}).to_string()).unwrap();
            let raw = core.require_secret_store().unwrap();
            for key in [
                REGISTRATION_TOKENS_KEY,
                DELEGATE_DECRYPTION_KEYS_KEY,
                DELEGATE_CONTEXT_KEYS_KEY,
            ] {
                let bytes = core.runtime.block_on(raw.get(key)).unwrap().unwrap();
                let envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert!(envelope["jwe"].is_string());
                let plaintext = core
                    .runtime
                    .block_on(
                        core.credential_vault
                            .decrypt_data(envelope["jwe"].as_str().unwrap()),
                    )
                    .unwrap();
                assert_ne!(bytes, plaintext);
                assert!(!String::from_utf8(bytes).unwrap().contains("private-token"));
            }
            core.lock().unwrap();
        }
        let core = EnboxCore::open(path).unwrap();
        assert!(matches!(
            core.load_delegate_context_keys().unwrap_err(),
            EnboxError::Locked
        ));
        core.unlock(password).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&core.load_delegate_context_keys().unwrap())
                .unwrap(),
            context
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &core.load_delegate_decryption_keys().unwrap()
            )
            .unwrap(),
            decryption
        );
        assert_eq!(
            core.runtime
                .block_on(load_registration_tokens(&core.credentials))
                .unwrap(),
            tokens
        );
        let raw = core.require_secret_store().unwrap();
        for key in [
            REGISTRATION_TOKENS_KEY,
            DELEGATE_DECRYPTION_KEYS_KEY,
            DELEGATE_CONTEXT_KEYS_KEY,
        ] {
            core.runtime.block_on(raw.put(key, b"[]".to_vec())).unwrap();
        }
        assert!(
            matches!(core.load_delegate_context_keys().unwrap_err(), EnboxError::Agent { code, .. } if code == "AgentSecretInvalidEnvelope")
        );
        assert!(
            matches!(core.load_delegate_decryption_keys().unwrap_err(), EnboxError::Agent { code, .. } if code == "AgentSecretInvalidEnvelope")
        );
        let error = core.register_tenant(serde_json::json!({"dwnEndpoints":[], "agentDid":"did:example:agent", "connectedDid":"did:example:owner", "persistTokens":true}).to_string()).unwrap_err();
        assert!(
            matches!(error, EnboxError::Agent { code, .. } if code == "AgentSecretInvalidEnvelope")
        );
    }

    // Covers: ENBOX-AGENT-013
    #[test]
    fn host_can_delete_legacy_registration_tokens_while_locked() {
        use dwn_rs_agent::agent::SecretStore;
        use dwn_rs_agent::auth::setup::REGISTRATION_TOKENS_KEY;
        let core = EnboxCore::open_in_memory().unwrap();
        initialize_test_credential_vault(&core);
        let raw = core.require_secret_store().unwrap();
        core.runtime
            .block_on(raw.put(REGISTRATION_TOKENS_KEY, br#"{"legacy":"token"}"#.to_vec()))
            .unwrap();
        core.lock().unwrap();
        assert!(core.delete_registration_tokens().unwrap());
        assert!(!core.delete_registration_tokens().unwrap());
        assert!(core
            .runtime
            .block_on(raw.get(REGISTRATION_TOKENS_KEY))
            .unwrap()
            .is_none());
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/interop/vault-jwe.json")).unwrap();
        core.unlock(fixture["inputs"]["password"].as_str().unwrap().into())
            .unwrap();
        core.register_tenant(serde_json::json!({"dwnEndpoints":[], "agentDid":"did:example:agent", "connectedDid":"did:example:owner", "persistTokens":true}).to_string()).unwrap();
        let bytes = core
            .runtime
            .block_on(raw.get(REGISTRATION_TOKENS_KEY))
            .unwrap()
            .unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["jwe"].is_string());
        core.lock().unwrap();
        assert!(core.delete_registration_tokens().unwrap());
    }

    #[test]
    fn lock_and_status_are_safe_from_an_async_caller_context() {
        let core = open_unlocked_test_core();
        core.save_delegate_context_keys("[]".into()).unwrap();
        let caller = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        caller.block_on(async {
            core.lock().expect("lock from async context");
            assert!(core.status().locked);
            assert!(core.vault_status().unwrap().locked);
        });
        assert!(core.credential_lifecycle.lock().is_ok());
        assert!(core.runtime.block_on(core.credential_vault.is_locked()));
        assert!(matches!(
            core.load_delegate_context_keys().unwrap_err(),
            EnboxError::Locked
        ));
        core.unlock(TEST_PASSWORD.to_string()).unwrap();
        assert_eq!(core.load_delegate_context_keys().unwrap(), "[]");
    }

    #[test]
    fn host_lock_and_password_unlock_serialize() {
        let core = open_unlocked_test_core();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                core.lock().expect("lock");
            });
            scope.spawn(|| {
                barrier.wait();
                core.unlock(TEST_PASSWORD.to_string()).expect("unlock");
            });
        });
        assert_eq!(
            core.status().locked,
            core.runtime.block_on(core.credential_vault.is_locked())
        );
        core.lock().expect("lock");
        assert!(core.runtime.block_on(core.credential_vault.is_locked()));
    }

    fn initialized_core_with_did() -> (Arc<EnboxCore>, serde_json::Value) {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        // Local DWN dispatch verifies the tenant DID through the public
        // gateway; the legacy DID is published, so module tests stay on v1.
        let init_raw = core
            .initialize_vault(
                serde_json::json!({
                    "password": TEST_PASSWORD,
                    "recoveryPhrase": TEST_RECOVERY_PHRASE,
                    "derivationVersion": 1,
                })
                .to_string(),
            )
            .expect("initialize vault");
        let init: serde_json::Value = serde_json::from_str(&init_raw).expect("initialization json");
        let portable_did = init["portableDid"].clone();
        (core, portable_did)
    }

    fn stored_cek_entry(core: &EnboxCore) -> Vec<u8> {
        use dwn_rs_agent::agent::{SecretStore, VAULT_CEK_JWE_KEY};
        let raw = core.require_secret_store().unwrap();
        core.runtime
            .block_on(raw.get(VAULT_CEK_JWE_KEY))
            .unwrap()
            .expect("vault CEK entry")
    }

    /// Re-encode a backup with its decoded payload mutated.
    fn with_backup_payload(
        backup: &serde_json::Value,
        mutate: impl FnOnce(&mut serde_json::Value),
    ) -> String {
        use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
        let data = backup["data"].as_str().expect("backup data");
        let mut payload: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(data).expect("backup payload"))
                .expect("payload json");
        mutate(&mut payload);
        let encoded = BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        serde_json::json!({
            "dateCreated": backup["dateCreated"],
            "size": encoded.chars().count(),
            "data": encoded,
        })
        .to_string()
    }

    #[test]
    fn unlock_reason_tracks_only_successful_password_unlock() {
        let core = open_unlocked_test_core();
        core.lock().expect("lock");

        assert_eq!(
            agent_error_code(
                core.unlock_with_reason("wrong".to_string(), "biometric".to_string())
                    .unwrap_err()
            ),
            "AgentVaultInvalidPassword"
        );
        assert!(core.status().last_unlock_reason.is_none());

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric".to_string())
            .expect("unlock with reason");
        assert_eq!(
            core.status().last_unlock_reason.as_deref(),
            Some("biometric")
        );

        assert_eq!(
            agent_error_code(core.unlock("wrong".to_string()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        assert!(core.status().locked);
        assert!(core.status().last_unlock_reason.is_none());

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric-2".to_string())
            .expect("unlock with reason");
        core.unlock(TEST_PASSWORD.to_string()).expect("unlock");
        let status = core.status();
        assert!(!status.locked);
        assert!(status.last_unlock_reason.is_none());

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric-3".to_string())
            .expect("unlock with reason");
        core.lock().expect("lock");
        assert!(core.status().last_unlock_reason.is_none());
    }

    // Covers: ENBOX-AGENT-005
    #[test]
    fn change_password_enforces_the_vault_state_machine() {
        let fresh = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        assert_eq!(
            agent_error_code(
                fresh
                    .change_password("old".into(), "new".into())
                    .unwrap_err()
            ),
            "AgentVaultUninitialized"
        );

        let core = open_unlocked_test_core();
        assert_eq!(
            agent_error_code(
                core.change_password(TEST_PASSWORD.into(), "   ".into())
                    .unwrap_err()
            ),
            "AgentVaultBlankPassword"
        );
        assert!(
            !core.status().locked,
            "a blank new password leaves the vault unlocked"
        );

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric".to_string())
            .expect("unlock with reason");
        assert_eq!(
            agent_error_code(
                core.change_password("wrong".into(), "new-password".into())
                    .unwrap_err()
            ),
            "AgentVaultInvalidPassword"
        );
        assert!(core.status().locked);
        assert!(core.status().last_unlock_reason.is_none());

        core.change_password(TEST_PASSWORD.to_string(), "new-password".to_string())
            .expect("change password with the valid old password");
        assert!(!core.status().locked);
        assert_eq!(stored_vault_work_factor(&core, "new-password"), 1);
        assert_eq!(
            agent_error_code(core.unlock(TEST_PASSWORD.to_string()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        core.unlock("new-password".to_string()).expect("unlock new");
    }

    // Covers: ENBOX-AGENT-005
    #[test]
    fn reset_password_with_recovery_phrase_enforces_the_vault_contract() {
        let fresh = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        assert_eq!(
            agent_error_code(
                fresh
                    .reset_password_with_recovery_phrase(
                        serde_json::json!({
                            "recoveryPhrase": TEST_RECOVERY_PHRASE,
                            "password": "new-password",
                        })
                        .to_string(),
                    )
                    .unwrap_err()
            ),
            "AgentVaultUninitialized"
        );

        let core = open_unlocked_test_core();
        let cek_before = stored_cek_entry(&core);

        assert_eq!(
            agent_error_code(
                core.reset_password_with_recovery_phrase(
                    serde_json::json!({
                        "recoveryPhrase": TEST_RECOVERY_PHRASE,
                        "password": "  ",
                    })
                    .to_string(),
                )
                .unwrap_err()
            ),
            "AgentVaultBlankPassword"
        );
        assert!(core.status().locked);

        assert_eq!(
            agent_error_code(
                core.reset_password_with_recovery_phrase(
                    serde_json::json!({
                        "recoveryPhrase": "not a valid phrase",
                        "password": "new-password",
                    })
                    .to_string(),
                )
                .unwrap_err()
            ),
            "AgentIdentityInvalidMnemonic"
        );

        assert_eq!(
            agent_error_code(
                core.reset_password_with_recovery_phrase(
                    serde_json::json!({
                        "recoveryPhrase": MISMATCHED_RECOVERY_PHRASE,
                        "password": "new-password",
                    })
                    .to_string(),
                )
                .unwrap_err()
            ),
            "HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH"
        );
        assert_eq!(
            stored_cek_entry(&core),
            cek_before,
            "stored vault unchanged"
        );
        assert!(core.status().locked);
        assert!(core.status().last_unlock_reason.is_none());

        let attempts = [
            ("new-password", serde_json::Value::Null),
            (
                "final-password",
                serde_json::json!(["https://dwn.example/"]),
            ),
        ];
        for (password, endpoints) in attempts {
            let mut request = serde_json::json!({
                "recoveryPhrase": TEST_RECOVERY_PHRASE,
                "password": password,
            });
            if !endpoints.is_null() {
                request["dwnEndpoints"] = endpoints;
            }
            core.reset_password_with_recovery_phrase(request.to_string())
                .expect("reset from matching phrase");
            assert!(!core.status().locked);
            core.unlock(password.to_string())
                .expect("unlock with the reset password");
        }
        assert_eq!(
            agent_error_code(core.unlock(TEST_PASSWORD.to_string()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
    }

    // Covers: ENBOX-AGENT-007
    #[test]
    fn restore_vault_validates_the_backup_and_ends_locked_on_every_failure() {
        let core = open_unlocked_test_core();
        let backup: serde_json::Value =
            serde_json::from_str(&core.backup_vault().expect("backup")).expect("backup json");
        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric".to_string())
            .expect("unlock with reason");
        let cek_before = stored_cek_entry(&core);

        for candidate in [
            "not-json".to_string(),
            "{}".to_string(),
            serde_json::json!({
                "dateCreated": backup["dateCreated"],
                "size": 1,
                "data": "not-base64!",
            })
            .to_string(),
        ] {
            let error = core
                .restore_vault(candidate, TEST_PASSWORD.to_string())
                .unwrap_err();
            assert_eq!(agent_error_code(error), "AgentVaultInvalidBackup");
            assert!(core.status().locked);
            assert!(core.status().last_unlock_reason.is_none());
            assert_eq!(stored_cek_entry(&core), cek_before);
        }

        let uninitialized = with_backup_payload(&backup, |payload| {
            payload["status"]["initialized"] = serde_json::Value::Bool(false);
        });
        assert_eq!(
            agent_error_code(
                core.restore_vault(uninitialized, TEST_PASSWORD.to_string())
                    .unwrap_err()
            ),
            "AgentVaultInvalidBackup"
        );

        let corrupt_did = with_backup_payload(&backup, |payload| {
            payload["did"] = serde_json::Value::String("not-a-jwe".to_string());
        });
        assert_eq!(
            agent_error_code(
                core.restore_vault(corrupt_did, TEST_PASSWORD.to_string())
                    .unwrap_err()
            ),
            "AgentVaultInvalidBackup"
        );

        assert_eq!(
            agent_error_code(
                core.restore_vault(backup.to_string(), "wrong-password".to_string())
                    .unwrap_err()
            ),
            "AgentVaultInvalidPassword"
        );
        assert!(core.status().locked);
        assert_eq!(stored_cek_entry(&core), cek_before);

        core.unlock_with_reason(TEST_PASSWORD.to_string(), "biometric".to_string())
            .expect("unlock with reason");
        core.restore_vault(backup.to_string(), TEST_PASSWORD.to_string())
            .expect("valid restore");
        let status = core.vault_status().expect("vault status");
        assert!(status.initialized);
        assert!(!status.locked);
        assert!(status.last_restore.is_some());
        assert!(core.status().last_unlock_reason.is_none());
        assert!(core.current_agent_identity().unwrap().is_some());
    }

    // Covers: ENBOX-AGENT-007
    #[test]
    fn restore_vault_failures_leave_a_fresh_core_uninitialized_and_locked() {
        let source = open_unlocked_test_core();
        let backup: serde_json::Value =
            serde_json::from_str(&source.backup_vault().expect("backup")).expect("backup json");
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("fresh core");

        let uninitialized = with_backup_payload(&backup, |payload| {
            payload["status"]["initialized"] = serde_json::Value::Bool(false);
        });
        let corrupt_did = with_backup_payload(&backup, |payload| {
            payload["did"] = serde_json::Value::String("not-a-jwe".to_string());
        });
        let missing_fields =
            serde_json::json!({ "dateCreated": backup["dateCreated"] }).to_string();

        let failures = [
            (
                "not-json".to_string(),
                TEST_PASSWORD,
                "AgentVaultInvalidBackup",
            ),
            ("{}".to_string(), TEST_PASSWORD, "AgentVaultInvalidBackup"),
            (missing_fields, TEST_PASSWORD, "AgentVaultInvalidBackup"),
            (uninitialized, TEST_PASSWORD, "AgentVaultInvalidBackup"),
            (corrupt_did, TEST_PASSWORD, "AgentVaultInvalidBackup"),
            (
                backup.to_string(),
                "wrong-password",
                "AgentVaultInvalidPassword",
            ),
        ];
        for (candidate, password, expected) in failures {
            assert_eq!(
                agent_error_code(
                    core.restore_vault(candidate, password.to_string())
                        .unwrap_err()
                ),
                expected
            );
            assert_eq!(
                core.vault_status().expect("vault status"),
                EnboxVaultStatus {
                    initialized: false,
                    locked: true,
                    last_backup: None,
                    last_restore: None,
                    derivation_version: None,
                }
            );
            assert!(core.status().last_unlock_reason.is_none());
        }
    }

    #[test]
    fn vault_failures_pass_stable_agent_codes_through_the_ffi() {
        let temp = tempfile::tempdir().expect("tempdir");
        let zero = open_error(EnboxCore::open_with_work_factor(
            temp.path()
                .join("zero.sqlite")
                .to_string_lossy()
                .into_owned(),
            0,
        ));
        assert_eq!(agent_error_code(zero), "AgentVaultError");

        let fresh = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        assert_eq!(
            agent_error_code(fresh.lock().unwrap_err()),
            "AgentVaultUninitialized"
        );
        assert_eq!(
            agent_error_code(fresh.unlock(TEST_PASSWORD.to_string()).unwrap_err()),
            "AgentVaultUninitialized"
        );
        assert_eq!(
            agent_error_code(fresh.backup_vault().unwrap_err()),
            "AgentVaultUninitialized"
        );
        assert_eq!(
            agent_error_code(
                fresh
                    .initialize_vault(serde_json::json!({ "password": " " }).to_string())
                    .unwrap_err()
            ),
            "AgentVaultBlankPassword"
        );

        let did_endpoint_error = fresh
            .initialize_vault(
                serde_json::json!({
                    "password": TEST_PASSWORD,
                    "dwnEndpoints": ["https://dwn.example/?query=1"],
                })
                .to_string(),
            )
            .unwrap_err();
        assert_eq!(
            agent_error_code(did_endpoint_error),
            "AgentIdentityDidError"
        );

        fresh
            .initialize_vault(initialize_request(
                TEST_PASSWORD,
                Some(TEST_RECOVERY_PHRASE),
            ))
            .expect("initialize vault");
        assert_eq!(
            agent_error_code(
                fresh
                    .initialize_vault(initialize_request(
                        TEST_PASSWORD,
                        Some(TEST_RECOVERY_PHRASE)
                    ))
                    .unwrap_err()
            ),
            "AgentVaultAlreadyInitialized"
        );
        assert_eq!(
            agent_error_code(fresh.unlock("wrong".to_string()).unwrap_err()),
            "AgentVaultInvalidPassword"
        );
        assert_eq!(
            agent_error_code(fresh.current_agent_identity().unwrap_err()),
            "AgentVaultLocked"
        );
        assert_eq!(
            agent_error_code(
                fresh
                    .restore_vault("{}".to_string(), TEST_PASSWORD.to_string())
                    .unwrap_err()
            ),
            "AgentVaultInvalidBackup"
        );

        {
            use dwn_rs_agent::agent::{SecretStore, VAULT_DID_JWE_KEY};
            let raw = fresh.require_secret_store().unwrap();
            fresh
                .runtime
                .block_on(raw.put(VAULT_DID_JWE_KEY, b"not-a-jwe".to_vec()))
                .unwrap();
        }
        fresh
            .unlock(TEST_PASSWORD.to_string())
            .expect("unlock after restore failure");
        assert_eq!(
            agent_error_code(fresh.current_agent_identity().unwrap_err()),
            "AgentVaultCorrupt"
        );
        assert_eq!(
            agent_error_code(
                fresh
                    .reset_password_with_recovery_phrase(
                        serde_json::json!({
                            "recoveryPhrase": "not a valid phrase",
                            "password": "new-password",
                        })
                        .to_string(),
                    )
                    .unwrap_err()
            ),
            "AgentIdentityInvalidMnemonic"
        );
        assert_eq!(
            agent_error_code(
                fresh
                    .reset_password_with_recovery_phrase(
                        serde_json::json!({
                            "recoveryPhrase": MISMATCHED_RECOVERY_PHRASE,
                            "password": "new-password",
                        })
                        .to_string(),
                    )
                    .unwrap_err()
            ),
            "HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH"
        );
    }

    // Covers: ENBOX-AGENT-012
    #[test]
    fn one_live_core_per_database_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("enbox.sqlite");
        let path_string = path.to_string_lossy().into_owned();
        let core = EnboxCore::open_with_work_factor(path_string.clone(), 1).expect("open core");
        core.initialize_vault(initialize_request(
            TEST_PASSWORD,
            Some(TEST_RECOVERY_PHRASE),
        ))
        .expect("initialize vault");

        assert_eq!(
            agent_error_code(open_error(EnboxCore::open_with_work_factor(
                path_string.clone(),
                1
            ))),
            "AgentVaultError"
        );
        let dotted = temp.path().join(".").join("enbox.sqlite");
        assert_eq!(
            agent_error_code(open_error(EnboxCore::open_with_work_factor(
                dotted.to_string_lossy().into_owned(),
                1
            ))),
            "AgentVaultError"
        );
        #[cfg(unix)]
        {
            let alias = temp.path().join("alias.sqlite");
            std::os::unix::fs::symlink(&path, &alias).expect("symlink");
            assert_eq!(
                agent_error_code(open_error(EnboxCore::open_with_work_factor(
                    alias.to_string_lossy().into_owned(),
                    1
                ))),
                "AgentVaultError"
            );
        }
        assert!(
            core.status().initialized,
            "the live core stays usable after a rejected open"
        );

        // In-memory cores have their own databases and never contend.
        let first = EnboxCore::open_in_memory_with_work_factor(1).expect("first in-memory core");
        let second = EnboxCore::open_in_memory_with_work_factor(1).expect("second in-memory core");
        assert!(first.status().initialized && second.status().initialized);

        drop(core);
        let reopened = EnboxCore::open_with_work_factor(path_string, 1).expect("reopen after drop");

        let other_path = temp.path().join("other.sqlite");
        assert_eq!(
            agent_error_code(open_error(EnboxCore::open_with_work_factor(
                other_path.to_string_lossy().into_owned(),
                0
            ))),
            "AgentVaultError"
        );
        EnboxCore::open_with_work_factor(other_path.to_string_lossy().into_owned(), 1)
            .expect("a failed open leaves no path reservation");
        drop(reopened);
    }

    // Covers: ENBOX-AGENT-012
    #[test]
    fn relative_database_paths_share_one_reservation() {
        let canonical_cwd = std::env::current_dir()
            .expect("current dir")
            .canonicalize()
            .expect("canonical current dir");
        for spelling in [
            "enbox-relative-missing.sqlite",
            "./enbox-relative-missing.sqlite",
        ] {
            assert_eq!(
                normalize_database_path(spelling),
                canonical_cwd.join("enbox-relative-missing.sqlite")
            );
        }

        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let file_name = format!(
            ".enbox-relative-{}-{}.sqlite",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );

        struct RemoveDatabase(PathBuf);
        impl Drop for RemoveDatabase {
            fn drop(&mut self) {
                for suffix in ["", "-wal", "-shm", "-journal"] {
                    let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
                }
            }
        }
        let _cleanup = RemoveDatabase(PathBuf::from(&file_name));

        let core =
            EnboxCore::open_with_work_factor(file_name.clone(), 1).expect("open relative database");
        assert!(
            std::path::Path::new(&file_name).exists(),
            "open_at creates the relative file"
        );
        for spelling in [file_name.clone(), format!("./{file_name}")] {
            assert_eq!(
                agent_error_code(open_error(EnboxCore::open_with_work_factor(spelling, 1))),
                "AgentVaultError"
            );
        }

        drop(core);
        let reopened = EnboxCore::open_with_work_factor(file_name, 1).expect("reopen after drop");
        drop(reopened);
    }

    // Covers: ENBOX-AGENT-011
    #[test]
    fn vault_failures_never_expose_secrets() {
        let core = open_unlocked_test_core();
        let wrong_password = "definitely-not-the-password";
        let errors = vec![
            core.unlock(wrong_password.to_string()).unwrap_err(),
            core.change_password(wrong_password.to_string(), "brand-new".to_string())
                .unwrap_err(),
            core.restore_vault("{}".to_string(), wrong_password.to_string())
                .unwrap_err(),
            core.reset_password_with_recovery_phrase(
                serde_json::json!({
                    "recoveryPhrase": TEST_RECOVERY_PHRASE,
                    "password": "  ",
                })
                .to_string(),
            )
            .unwrap_err(),
        ];
        let fresh = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        let mut errors = errors;
        errors.push(
            fresh
                .initialize_vault(serde_json::json!({ "password": " " }).to_string())
                .unwrap_err(),
        );

        let secrets = [
            TEST_PASSWORD,
            TEST_RECOVERY_PHRASE,
            wrong_password,
            "brand-new",
        ];
        for error in errors {
            let debug = format!("{error:?}");
            let display = error.to_string();
            for secret in secrets {
                assert!(!debug.contains(secret), "debug leaked a secret: {debug}");
                assert!(
                    !display.contains(secret),
                    "display leaked a secret: {display}"
                );
            }
        }
    }

    fn plain_module_definition() -> serde_json::Value {
        serde_json::json!({
            "module": "https://module.example/notes",
            "published": true,
            "types": {
                "note": {
                    "schema": "https://schema.example/note",
                    "dataFormats": ["text/plain"]
                }
            },
            "structure": {
                "note": {
                    "$actions": [{ "who": "anyone", "can": ["create", "read"] }]
                }
            }
        })
    }

    fn encrypted_module_definition() -> serde_json::Value {
        serde_json::json!({
            "module": "https://module.example/private-notes",
            "published": true,
            "types": {
                "note": {
                    "schema": "https://schema.example/note",
                    "dataFormats": ["text/plain"],
                    "encryptionRequired": true
                }
            },
            "structure": {
                "note": {
                    "$actions": [{ "who": "anyone", "can": ["create"] }]
                }
            }
        })
    }

    #[test]
    fn install_module_persists_and_is_idempotent() {
        let (core, portable_did) = initialized_core_with_did();
        let tenant = portable_did.to_string();
        let definition = plain_module_definition().to_string();

        let first_raw = core
            .install_module(tenant.clone(), definition.clone())
            .expect("install first time");
        let first: serde_json::Value =
            serde_json::from_str(&first_raw).expect("install result json");
        assert_eq!(first["installed"], true);
        assert_eq!(first["encryptionActive"], false);
        assert_eq!(first["module"], "https://module.example/notes");

        let second_raw = core
            .install_module(tenant, definition)
            .expect("install second time is no-op");
        let second: serde_json::Value =
            serde_json::from_str(&second_raw).expect("install result json");
        assert_eq!(second["installed"], false);
    }

    #[test]
    fn install_encrypted_module_injects_key_agreement() {
        let (core, portable_did) = initialized_core_with_did();
        let tenant_did_json = portable_did.to_string();
        let definition_json = encrypted_module_definition().to_string();

        let augmented_raw = core
            .inject_module_encryption(tenant_did_json.clone(), definition_json.clone())
            .expect("inject encryption");
        let augmented: serde_json::Value =
            serde_json::from_str(&augmented_raw).expect("definition json");
        assert!(
            augmented["structure"]["note"]["$keyAgreement"].is_object(),
            "key agreement block missing: {augmented:?}"
        );

        let install_raw = core
            .install_module(tenant_did_json, definition_json)
            .expect("install encrypted module");
        let install: serde_json::Value =
            serde_json::from_str(&install_raw).expect("install result");
        assert_eq!(install["installed"], true);
        assert_eq!(install["encryptionActive"], true);
    }

    #[test]
    fn install_module_rejects_locked_core() {
        let (core, portable_did) = initialized_core_with_did();
        core.lock().expect("lock");
        let err = core
            .install_module(
                portable_did.to_string(),
                plain_module_definition().to_string(),
            )
            .expect_err("install must fail while locked");
        assert!(matches!(err, EnboxError::Locked));
    }

    #[test]
    fn install_module_rejects_invalid_did() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let err = core
            .install_module(
                "not-json".to_string(),
                plain_module_definition().to_string(),
            )
            .expect_err("invalid did must fail");
        assert!(matches!(err, EnboxError::Json { .. }));
    }

    fn sample_permission_scope() -> serde_json::Value {
        serde_json::json!({
            "interface": "Records",
            "method": "Read",
            "module": "https://module.example/notes",
            "modulePath": "note"
        })
    }

    #[test]
    fn create_permission_request_returns_record_with_id() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let request = serde_json::json!({
            "requester": "did:example:requester",
            "scope": sample_permission_scope(),
            "delegated": true,
            "description": "demo"
        });
        let raw = core
            .create_permission_request(request.to_string())
            .expect("create permission request");
        let record: serde_json::Value = serde_json::from_str(&raw).expect("record json");
        assert!(record["id"].as_str().is_some_and(|id| !id.is_empty()));
        assert_eq!(record["requester"], "did:example:requester");
        assert_eq!(record["delegated"], true);
        assert_eq!(record["description"], "demo");
        assert_eq!(record["scope"]["interface"], "Records");
    }

    #[test]
    fn create_delegate_grant_emits_delegated_grant_with_dates() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let request = serde_json::json!({
            "grantor": "did:example:owner",
            "grantee": "did:example:delegate",
            "scope": sample_permission_scope(),
            "dateExpires": "2030-01-01T00:00:00Z"
        });
        let raw = core
            .create_delegate_grant(request.to_string())
            .expect("create delegate grant");
        let grant: serde_json::Value = serde_json::from_str(&raw).expect("grant json");
        assert!(grant["id"].as_str().is_some_and(|id| !id.is_empty()));
        assert_eq!(grant["grantor"], "did:example:owner");
        assert_eq!(grant["grantee"], "did:example:delegate");
        assert_eq!(grant["delegated"], true);
        assert_eq!(grant["dateExpires"], "2030-01-01T00:00:00Z");
        assert!(grant["dateGranted"].as_str().is_some());
    }

    #[test]
    fn create_grant_revocation_carries_grant_and_revocation_ids() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let grant_raw = core
            .create_delegate_grant(
                serde_json::json!({
                    "grantor": "did:example:owner",
                    "grantee": "did:example:delegate",
                    "scope": sample_permission_scope(),
                    "dateExpires": "2030-01-01T00:00:00Z"
                })
                .to_string(),
            )
            .expect("create grant");
        let grant: serde_json::Value = serde_json::from_str(&grant_raw).expect("grant json");
        let grant_id = grant["id"].as_str().expect("grant id").to_string();

        let revocation_raw = core
            .create_grant_revocation(
                serde_json::json!({
                    "grant": grant,
                    "revocationGrantId": "revocation-1"
                })
                .to_string(),
            )
            .expect("create revocation");
        let revocation: serde_json::Value =
            serde_json::from_str(&revocation_raw).expect("revocation json");
        assert_eq!(revocation["grantId"], grant_id);
        assert_eq!(revocation["revocationGrantId"], "revocation-1");
        assert_eq!(revocation["grantor"], "did:example:owner");
        assert_eq!(revocation["grantee"], "did:example:delegate");
        assert!(revocation["dateRevoked"].as_str().is_some());
    }

    fn encrypted_connect_module_definition() -> serde_json::Value {
        serde_json::json!({
            "module": "https://module.example/private-notes",
            "published": true,
            "types": {
                "note": {
                    "dataFormats": ["text/plain"],
                    "encryptionRequired": true
                }
            },
            "structure": {
                "note": {
                    "$actions": [{ "who": "anyone", "can": ["create"] }]
                }
            }
        })
    }

    #[test]
    fn derive_delegate_keys_returns_decryption_key_for_read_scope() {
        let (core, portable_did) = initialized_core_with_did();
        let request = serde_json::json!({
            "ownerDid": portable_did,
            "requests": [{
                "moduleDefinition": encrypted_connect_module_definition(),
                "permissionScopes": [{
                    "interface": "Records",
                    "method": "Read",
                    "module": "https://module.example/private-notes",
                    "modulePath": "note"
                }]
            }]
        });
        let raw = core
            .derive_delegate_keys(request.to_string())
            .expect("derive delegate keys");
        let result: serde_json::Value = serde_json::from_str(&raw).expect("derivation json");
        let keys = result["decryptionKeys"]
            .as_array()
            .expect("decryption keys array");
        assert_eq!(keys.len(), 1, "expected one decryption key: {result:?}");
        assert_eq!(keys[0]["module"], "https://module.example/private-notes");
        assert_eq!(
            keys[0]["derivedPrivateKey"]["derivedPrivateKey"]["crv"],
            "X25519"
        );
        assert!(result["multiPartyModules"]
            .as_array()
            .is_some_and(Vec::is_empty));
    }

    #[test]
    fn derive_delegate_keys_skips_modules_that_do_not_require_encryption() {
        let (core, portable_did) = initialized_core_with_did();
        let request = serde_json::json!({
            "ownerDid": portable_did,
            "requests": [{
                "moduleDefinition": plain_module_definition(),
                "permissionScopes": [{
                    "interface": "Records",
                    "method": "Read",
                    "module": "https://module.example/notes",
                    "modulePath": "note"
                }]
            }]
        });
        let raw = core
            .derive_delegate_keys(request.to_string())
            .expect("derive delegate keys");
        let result: serde_json::Value = serde_json::from_str(&raw).expect("derivation json");
        assert!(result["decryptionKeys"]
            .as_array()
            .is_some_and(Vec::is_empty));
    }

    #[test]
    fn derive_context_key_returns_context_scoped_x25519_key() {
        let (core, portable_did) = initialized_core_with_did();
        let request = serde_json::json!({
            "ownerDid": portable_did,
            "module": "https://module.example/notes",
            "contextId": "context-abc"
        });
        let raw = core
            .derive_context_key(request.to_string())
            .expect("derive context key");
        let key: serde_json::Value = serde_json::from_str(&raw).expect("context key json");
        assert_eq!(key["module"], "https://module.example/notes");
        assert_eq!(key["contextId"], "context-abc");
        assert_eq!(
            key["derivedPrivateKey"]["derivedPrivateKey"]["crv"],
            "X25519"
        );
    }

    #[test]
    fn delegate_decryption_keys_roundtrip_through_secret_store() {
        let (core, portable_did) = initialized_core_with_did();
        initialize_test_credential_vault(&core);
        let derived_raw = core
            .derive_delegate_keys(
                serde_json::json!({
                    "ownerDid": portable_did,
                    "requests": [{
                        "moduleDefinition": encrypted_connect_module_definition(),
                        "permissionScopes": [{
                            "interface": "Records",
                            "method": "Read",
                            "module": "https://module.example/private-notes",
                            "modulePath": "note"
                        }]
                    }]
                })
                .to_string(),
            )
            .expect("derive delegate keys");
        let derived: serde_json::Value =
            serde_json::from_str(&derived_raw).expect("derivation json");
        let keys = derived["decryptionKeys"].clone();

        core.save_delegate_decryption_keys(keys.to_string())
            .expect("save decryption keys");
        let loaded_raw = core
            .load_delegate_decryption_keys()
            .expect("load decryption keys");
        let loaded: serde_json::Value = serde_json::from_str(&loaded_raw).expect("loaded json");
        assert_eq!(loaded, keys);
    }

    #[test]
    fn delegate_context_keys_roundtrip_through_secret_store() {
        let (core, portable_did) = initialized_core_with_did();
        initialize_test_credential_vault(&core);
        let derived_raw = core
            .derive_context_key(
                serde_json::json!({
                    "ownerDid": portable_did,
                    "module": "https://module.example/notes",
                    "contextId": "context-1"
                })
                .to_string(),
            )
            .expect("derive context key");
        let key: serde_json::Value = serde_json::from_str(&derived_raw).expect("key json");

        let payload = serde_json::Value::Array(vec![key.clone()]);
        core.save_delegate_context_keys(payload.to_string())
            .expect("save context keys");
        let loaded_raw = core
            .load_delegate_context_keys()
            .expect("load context keys");
        let loaded: serde_json::Value = serde_json::from_str(&loaded_raw).expect("loaded json");
        assert_eq!(loaded, payload);
    }

    #[test]
    fn load_delegate_decryption_keys_returns_empty_array_when_unset() {
        let (core, _) = initialized_core_with_did();
        initialize_test_credential_vault(&core);
        let raw = core
            .load_delegate_decryption_keys()
            .expect("load when unset");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("load json");
        assert!(parsed.as_array().is_some_and(Vec::is_empty));
    }

    #[test]
    fn load_delegate_context_keys_returns_empty_array_when_unset() {
        let (core, _) = initialized_core_with_did();
        initialize_test_credential_vault(&core);
        let raw = core.load_delegate_context_keys().expect("load when unset");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("load json");
        assert!(parsed.as_array().is_some_and(Vec::is_empty));
    }

    #[test]
    fn connect_state_touching_methods_reject_locked_core() {
        let (core, portable_did) = initialized_core_with_did();
        core.lock().expect("lock");

        let err = core
            .derive_delegate_keys(
                serde_json::json!({ "ownerDid": portable_did, "requests": [] }).to_string(),
            )
            .expect_err("derive must fail while locked");
        assert!(matches!(err, EnboxError::Locked));

        let err = core
            .derive_context_key(
                serde_json::json!({
                    "ownerDid": portable_did,
                    "module": "p",
                    "contextId": "c"
                })
                .to_string(),
            )
            .expect_err("context key must fail while locked");
        assert!(matches!(err, EnboxError::Locked));

        let err = core
            .save_delegate_decryption_keys("[]".to_string())
            .expect_err("save must fail while locked");
        assert!(matches!(err, EnboxError::Locked));

        let err = core
            .load_delegate_context_keys()
            .expect_err("load must fail while locked");
        assert!(matches!(err, EnboxError::Locked));
    }

    #[test]
    fn pure_connect_constructors_work_while_locked() {
        let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
        assert!(core.status().locked);
        let raw = core
            .create_permission_request(
                serde_json::json!({
                    "requester": "did:example:requester",
                    "scope": sample_permission_scope(),
                    "delegated": false
                })
                .to_string(),
            )
            .expect("create runs while locked - no vault access");
        let record: serde_json::Value = serde_json::from_str(&raw).expect("record json");
        assert_eq!(record["delegated"], false);
    }

    #[test]
    fn agent_error_mapping_preserves_code_and_detail() {
        for code in [
            "AgentIdentityInvalidMnemonic",
            "AgentVaultError",
            "CustomHostCode",
        ] {
            let mapped = EnboxError::from(dwn_rs_agent::agent::AgentIdentityError::new(
                code,
                "host detail",
            ));
            assert!(
                matches!(mapped, EnboxError::Agent { code: ref c, detail: ref d } if c == code && d == "host detail")
            );
        }
    }

    #[test]
    fn connect_methods_surface_json_errors() {
        let core = EnboxCore::open_in_memory().expect("core opens");
        let err = core
            .create_permission_request("not-json".to_string())
            .expect_err("invalid json must fail");
        assert!(matches!(err, EnboxError::Json { .. }));
        let err = core
            .save_delegate_decryption_keys("not-json".to_string())
            .expect_err("invalid json must fail");
        assert!(matches!(err, EnboxError::Json { .. }));
    }

    mod http_setup_tests {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::thread::JoinHandle as ThreadJoinHandle;

        use axum::body::Bytes;
        use axum::extract::State;
        use axum::http::{header, HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::{get, post};
        use axum::{Json, Router};
        use serde_json::Value as JsonValue;
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        use super::{
            initialize_request, initialized_core_with_did, plain_module_definition, EnboxCore,
            EnboxError, TEST_PASSWORD, TEST_RECOVERY_PHRASE,
        };

        #[derive(Debug, Clone)]
        pub(super) struct RegistrationCall {
            pub did: String,
            pub registration_token: Option<String>,
        }

        #[derive(Default)]
        pub(super) struct MockState {
            pub info_response: JsonValue,
            pub registration_calls: Vec<RegistrationCall>,
            pub refresh_calls: Vec<String>,
            pub refresh_response: Option<JsonValue>,
            pub dwn_replies: Vec<JsonValue>,
            pub dwn_calls: Vec<JsonValue>,
        }

        /// Mock `@enbox/dwn-server`-style HTTP server that runs on a
        /// dedicated multi-threaded tokio runtime hosted on its own OS
        /// thread, so the FFI's blocking `block_on` calls can drive
        /// requests against it without the runtime being dropped between
        /// calls.
        pub(super) struct MockServer {
            pub url: String,
            pub state: Arc<Mutex<MockState>>,
            shutdown: Option<oneshot::Sender<()>>,
            thread: Option<ThreadJoinHandle<()>>,
        }

        impl MockServer {
            pub fn snapshot(&self) -> MockSnapshot {
                let guard = self.state.lock().unwrap();
                MockSnapshot {
                    registration_calls: guard.registration_calls.clone(),
                    refresh_calls: guard.refresh_calls.clone(),
                    dwn_calls: guard.dwn_calls.clone(),
                }
            }
        }

        impl Drop for MockServer {
            fn drop(&mut self) {
                if let Some(shutdown) = self.shutdown.take() {
                    let _ = shutdown.send(());
                }
                if let Some(thread) = self.thread.take() {
                    let _ = thread.join();
                }
            }
        }

        #[derive(Debug, Clone)]
        pub(super) struct MockSnapshot {
            pub registration_calls: Vec<RegistrationCall>,
            pub refresh_calls: Vec<String>,
            pub dwn_calls: Vec<JsonValue>,
        }

        async fn info_handler(State(state): State<Arc<Mutex<MockState>>>) -> impl IntoResponse {
            let body = state.lock().unwrap().info_response.clone();
            Json(body)
        }

        async fn registration_handler(
            State(state): State<Arc<Mutex<MockState>>>,
            Json(body): Json<JsonValue>,
        ) -> impl IntoResponse {
            let did = body
                .get("did")
                .and_then(|did| did.as_str())
                .unwrap_or_default()
                .to_string();
            let registration_token = body
                .get("registrationToken")
                .and_then(|token| token.as_str())
                .map(str::to_string);
            state
                .lock()
                .unwrap()
                .registration_calls
                .push(RegistrationCall {
                    did,
                    registration_token,
                });
            StatusCode::OK
        }

        async fn refresh_handler(
            State(state): State<Arc<Mutex<MockState>>>,
            Json(body): Json<JsonValue>,
        ) -> impl IntoResponse {
            let token = body
                .get("refreshToken")
                .and_then(|token| token.as_str())
                .unwrap_or_default()
                .to_string();
            let mut guard = state.lock().unwrap();
            guard.refresh_calls.push(token);
            let response = guard.refresh_response.clone().unwrap_or_else(|| {
                serde_json::json!({
                    "registrationToken": "fresh-token",
                    "tokenUrl": "https://example.invalid/token"
                })
            });
            (StatusCode::OK, Json(response))
        }

        async fn dwn_handler(
            State(state): State<Arc<Mutex<MockState>>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> impl IntoResponse {
            if !headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(dwn_rs_core::utils::http_rpc_framing::is_http_dwn_rpc_content_type)
            {
                return (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported content type",
                )
                    .into_response();
            }
            let envelope: JsonValue =
                match dwn_rs_core::utils::http_rpc_framing::parse_request_body(&body) {
                    Ok(parsed) => parsed.envelope,
                    Err(err) => {
                        return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
                    }
                };
            let id = envelope.get("id").cloned().unwrap_or(JsonValue::Null);

            let mut guard = state.lock().unwrap();
            guard.dwn_calls.push(envelope.clone());
            let reply = if guard.dwn_replies.is_empty() {
                serde_json::json!({ "status": { "code": 202, "detail": "Accepted" } })
            } else {
                guard.dwn_replies.remove(0)
            };
            drop(guard);

            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "reply": reply }
            });
            (StatusCode::OK, Json(body)).into_response()
        }

        pub(super) fn start_mock_server() -> MockServer {
            let state = Arc::new(Mutex::new(MockState::default()));
            let state_clone = state.clone();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<String>();

            let thread = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .expect("mock server runtime");
                runtime.block_on(async move {
                    let app = Router::new()
                        .route("/info", get(info_handler))
                        .route("/registration", post(registration_handler))
                        .route("/refresh", post(refresh_handler))
                        .route("/", post(dwn_handler))
                        .with_state(state_clone);
                    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                        .await
                        .expect("listener");
                    let addr = listener.local_addr().expect("local addr");
                    ready_tx
                        .send(format!("http://{addr}"))
                        .expect("ready signal");
                    let _ = axum::serve(listener, app)
                        .with_graceful_shutdown(async {
                            let _ = shutdown_rx.await;
                        })
                        .await;
                });
            });

            let url = ready_rx.recv().expect("mock server start");
            MockServer {
                url,
                state,
                shutdown: Some(shutdown_tx),
                thread: Some(thread),
            }
        }

        fn portable_did_uri(portable_did: &JsonValue) -> String {
            portable_did["uri"].as_str().expect("did uri").to_string()
        }

        #[test]
        fn register_tenant_handles_anonymous_endpoint() {
            let server = start_mock_server();
            {
                let mut guard = server.state.lock().unwrap();
                guard.info_response = serde_json::json!({
                    "registrationRequirements": [],
                });
            }
            let (core, portable_did) = initialized_core_with_did();
            let agent_did = portable_did_uri(&portable_did);

            let raw = core
                .register_tenant(
                    serde_json::json!({
                        "dwnEndpoints": [server.url.clone()],
                        "agentDid": agent_did,
                        "connectedDid": agent_did,
                    })
                    .to_string(),
                )
                .expect("register tenant");
            let result: JsonValue = serde_json::from_str(&raw).expect("registration json");
            let records = result["records"].as_array().expect("records array");
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["endpoint"], server.url);
            assert_eq!(records[0]["did"], agent_did);
            assert_eq!(records[0]["method"], "not_required");

            let snapshot = server.snapshot();
            assert_eq!(
                snapshot.registration_calls.len(),
                0,
                "anonymous endpoints with no requirements should skip /registration"
            );
        }

        #[test]
        fn register_tenant_handles_provider_auth_endpoint() {
            let server = start_mock_server();
            {
                let mut guard = server.state.lock().unwrap();
                guard.info_response = serde_json::json!({
                    "registrationRequirements": ["provider-auth-v0"],
                    "providerAuth": {
                        "authorizeUrl": "https://example.invalid/authorize",
                        "tokenUrl": "https://example.invalid/token"
                    }
                });
            }
            let (core, portable_did) = initialized_core_with_did();
            let agent_did = portable_did_uri(&portable_did);

            let raw = core
                .register_tenant(
                    serde_json::json!({
                        "dwnEndpoints": [server.url.clone()],
                        "agentDid": agent_did,
                        "connectedDid": agent_did,
                        "registrationTokens": {
                            server.url.clone(): {
                                "registrationToken": "preset-token",
                                "tokenUrl": "https://example.invalid/token"
                            }
                        }
                    })
                    .to_string(),
                )
                .expect("register tenant with token");
            let result: JsonValue = serde_json::from_str(&raw).expect("registration json");
            let records = result["records"].as_array().expect("records array");
            assert_eq!(records[0]["method"], "provider_auth_token");

            let snapshot = server.snapshot();
            assert_eq!(snapshot.registration_calls.len(), 1);
            assert_eq!(snapshot.registration_calls[0].did, agent_did);
            assert_eq!(
                snapshot.registration_calls[0].registration_token.as_deref(),
                Some("preset-token")
            );
        }

        #[test]
        fn register_tenant_refreshes_expired_token() {
            let server = start_mock_server();
            let refresh_url = format!("{}/refresh", server.url);
            {
                let mut guard = server.state.lock().unwrap();
                guard.info_response = serde_json::json!({
                    "registrationRequirements": ["provider-auth-v0"],
                    "providerAuth": {
                        "authorizeUrl": "https://example.invalid/authorize",
                        "tokenUrl": "https://example.invalid/token",
                        "refreshUrl": refresh_url
                    }
                });
                guard.refresh_response = Some(serde_json::json!({
                    "registrationToken": "fresh-token",
                    "tokenUrl": "https://example.invalid/token"
                }));
            }
            let (core, portable_did) = initialized_core_with_did();
            let agent_did = portable_did_uri(&portable_did);

            let raw = core
                .register_tenant(
                    serde_json::json!({
                        "dwnEndpoints": [server.url.clone()],
                        "agentDid": agent_did,
                        "connectedDid": agent_did,
                        "registrationTokens": {
                            server.url.clone(): {
                                "registrationToken": "stale-token",
                                "tokenUrl": "https://example.invalid/token",
                                "refreshUrl": refresh_url,
                                "refreshToken": "stale-refresh",
                                "expiresAt": 1
                            }
                        }
                    })
                    .to_string(),
                )
                .expect("register tenant with refresh");
            let result: JsonValue = serde_json::from_str(&raw).expect("registration json");
            let tokens = result["registrationTokens"]
                .as_object()
                .expect("tokens map");
            let updated = tokens
                .get(&server.url)
                .and_then(JsonValue::as_object)
                .expect("updated entry");
            assert_eq!(
                updated.get("registrationToken").and_then(JsonValue::as_str),
                Some("fresh-token")
            );

            let snapshot = server.snapshot();
            assert_eq!(snapshot.refresh_calls, vec!["stale-refresh".to_string()]);
            assert_eq!(snapshot.registration_calls.len(), 1);
            assert_eq!(
                snapshot.registration_calls[0].registration_token.as_deref(),
                Some("fresh-token")
            );
        }

        #[test]
        fn push_module_returns_installed_true_when_remote_is_empty() {
            let server = start_mock_server();
            {
                let mut guard = server.state.lock().unwrap();
                guard.dwn_replies.push(serde_json::json!({
                    "status": { "code": 200, "detail": "OK" },
                    "entries": []
                }));
                guard.dwn_replies.push(serde_json::json!({
                    "status": { "code": 202, "detail": "Accepted" }
                }));
            }
            let (core, portable_did) = initialized_core_with_did();
            let raw = core
                .push_module(
                    serde_json::json!({
                        "tenantDid": portable_did,
                        "remoteUrl": server.url,
                        "definition": plain_module_definition()
                    })
                    .to_string(),
                )
                .expect("push module");
            let result: JsonValue = serde_json::from_str(&raw).expect("push result");
            assert_eq!(result["installed"], true);
            assert_eq!(result["encryptionActive"], false);
            assert_eq!(result["module"], "https://module.example/notes");
            let snapshot = server.snapshot();
            assert_eq!(
                snapshot.dwn_calls.len(),
                2,
                "expected query then configure roundtrips"
            );
        }

        #[test]
        fn push_module_is_idempotent_when_remote_already_has_definition() {
            let server = start_mock_server();
            {
                let mut guard = server.state.lock().unwrap();
                guard.dwn_replies.push(serde_json::json!({
                    "status": { "code": 200, "detail": "OK" },
                    "entries": [{
                        "descriptor": {
                            "interface": "Modules",
                            "method": "Configure",
                            "definition": plain_module_definition()
                        }
                    }]
                }));
            }
            let (core, portable_did) = initialized_core_with_did();
            let raw = core
                .push_module(
                    serde_json::json!({
                        "tenantDid": portable_did,
                        "remoteUrl": server.url,
                        "definition": plain_module_definition()
                    })
                    .to_string(),
                )
                .expect("push module idempotent");
            let result: JsonValue = serde_json::from_str(&raw).expect("push result");
            assert_eq!(result["installed"], false);
            let snapshot = server.snapshot();
            assert_eq!(
                snapshot.dwn_calls.len(),
                1,
                "idempotent path should skip the configure roundtrip"
            );
        }

        #[test]
        fn run_restore_flow_installs_locally_and_pushes_remotely() {
            let server = start_mock_server();
            {
                let mut guard = server.state.lock().unwrap();
                guard.dwn_replies.push(serde_json::json!({
                    "status": { "code": 200, "detail": "OK" },
                    "entries": []
                }));
                guard.dwn_replies.push(serde_json::json!({
                    "status": { "code": 202, "detail": "Accepted" }
                }));
            }
            let (core, portable_did) = initialized_core_with_did();
            let raw = core
                .run_restore_flow(
                    serde_json::json!({
                        "agentDid": portable_did,
                        "remoteUrl": server.url,
                        "modules": [plain_module_definition()]
                    })
                    .to_string(),
                )
                .expect("run restore flow");
            let result: JsonValue = serde_json::from_str(&raw).expect("restore json");
            let steps = result["steps"].as_array().expect("steps");
            assert_eq!(steps.len(), 3);
            assert_eq!(steps[0], "agent_did_sync");
            assert_eq!(steps[1], "module_install");
            assert_eq!(steps[2], "module_push");
            let local = result["localInstalls"].as_array().expect("local installs");
            let remote = result["remotePushes"].as_array().expect("remote pushes");
            assert_eq!(local.len(), 1);
            assert_eq!(remote.len(), 1);
            assert_eq!(local[0]["installed"], true);
            assert_eq!(remote[0]["installed"], true);
        }

        #[test]
        fn http_setup_methods_reject_locked_core() {
            let server = start_mock_server();
            let (core, portable_did) = initialized_core_with_did();
            core.lock().expect("lock");
            let agent_did = portable_did_uri(&portable_did);
            let err = core
                .register_tenant(
                    serde_json::json!({
                        "dwnEndpoints": [server.url.clone()],
                        "agentDid": agent_did,
                        "connectedDid": agent_did
                    })
                    .to_string(),
                )
                .expect_err("register must fail while locked");
            assert!(matches!(err, EnboxError::Locked));
            let err = core
                .push_module(
                    serde_json::json!({
                        "tenantDid": portable_did,
                        "remoteUrl": server.url,
                        "definition": plain_module_definition()
                    })
                    .to_string(),
                )
                .expect_err("push must fail while locked");
            assert!(matches!(err, EnboxError::Locked));
            let err = core
                .run_restore_flow(
                    serde_json::json!({
                        "agentDid": portable_did,
                        "remoteUrl": server.url,
                        "modules": [plain_module_definition()]
                    })
                    .to_string(),
                )
                .expect_err("restore must fail while locked");
            assert!(matches!(err, EnboxError::Locked));
        }

        #[test]
        fn http_setup_methods_surface_json_errors() {
            let core = EnboxCore::open_in_memory_with_work_factor(1).expect("core opens");
            core.initialize_vault(initialize_request(
                TEST_PASSWORD,
                Some(TEST_RECOVERY_PHRASE),
            ))
            .expect("init vault");
            let err = core
                .register_tenant("not-json".to_string())
                .expect_err("invalid json must fail");
            assert!(matches!(err, EnboxError::Json { .. }));
            let err = core
                .push_module("not-json".to_string())
                .expect_err("invalid json must fail");
            assert!(matches!(err, EnboxError::Json { .. }));
            let err = core
                .run_restore_flow("not-json".to_string())
                .expect_err("invalid json must fail");
            assert!(matches!(err, EnboxError::Json { .. }));
        }
    }
}

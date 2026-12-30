//! Generic agent sessions and their lifecycle.
//!
//! A session is a capability scoped to one connected identity (and optional
//! delegate) for one lifetime. The lifecycle owner ends a lifetime
//! irreversibly; every handle sharing it observes cancellation, and guarded
//! entry points reject work before credential access, signing, or dispatch.
//!
//! Lock truth stays with [`IdentityVault`]. A guarded operation checks the
//! shared vault instead of trusting a separate session flag, so a lock that
//! leaves the vault locked cannot leave a usable session capability.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::agent::{AgentIdentityError, CredentialStore, IdentityVault};
use crate::dwn::ModuleDefinitionCache;
use crate::permissions::{PermissionsApi, PermissionsError};
use crate::stores::StoreDwnProcessor;

mod sync;

const SYNC_STOP_TIMEOUT: Duration = Duration::from_secs(2);

pub use self::sync::{
    MemorySessionSyncControl, MemorySessionSyncState, SessionSyncBinding, SessionSyncControl,
};

/// Stable session failure with a machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    #[error("AgentSessionEnded: {detail}")]
    Ended { detail: String },
    #[error("AgentSessionVaultLocked: {detail}")]
    VaultLocked { detail: String },
    #[error("AgentSessionVaultError: {detail}")]
    Vault { detail: String },
    #[error("AgentSessionUnavailable: {capability} is not bound to this session")]
    Unavailable { capability: &'static str },
    #[error("AgentSessionCleanupFailed: {operation} for '{target}': {detail}")]
    Cleanup {
        operation: &'static str,
        target: String,
        detail: String,
    },
    #[error("AgentSessionSyncFailed: {operation}: {detail}")]
    Sync {
        operation: &'static str,
        detail: String,
    },
    #[error("AgentSessionStaleBinding: {detail}")]
    StaleBinding { detail: String },
    #[error("AgentSessionCredentialOutOfScope: credential '{key}' is not owned by this session")]
    CredentialOutOfScope { key: String },
    #[error("AgentSessionDwnFailed: {detail}")]
    Dwn { detail: String },
    #[error(transparent)]
    Permissions(#[from] PermissionsError),
    #[error("AgentSessionLockPoisoned: {detail}")]
    LockPoisoned { detail: String },
}

impl SessionError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Ended { .. } => "AgentSessionEnded",
            Self::VaultLocked { .. } => "AgentSessionVaultLocked",
            Self::Vault { .. } => "AgentSessionVaultError",
            Self::Unavailable { .. } => "AgentSessionUnavailable",
            Self::Cleanup { .. } => "AgentSessionCleanupFailed",
            Self::Sync { .. } => "AgentSessionSyncFailed",
            Self::StaleBinding { .. } => "AgentSessionStaleBinding",
            Self::CredentialOutOfScope { .. } => "AgentSessionCredentialOutOfScope",
            Self::Dwn { .. } => "AgentSessionDwnFailed",
            Self::Permissions(error) => error.code(),
            Self::LockPoisoned { .. } => "AgentSessionLockPoisoned",
        }
    }

    pub fn ended() -> Self {
        Self::Ended {
            detail: "session lifetime has ended".to_string(),
        }
    }
}

impl From<AgentIdentityError> for SessionError {
    fn from(error: AgentIdentityError) -> Self {
        match error {
            AgentIdentityError::AgentVaultLocked { detail } => Self::VaultLocked { detail },
            other => Self::Vault {
                detail: other.to_string(),
            },
        }
    }
}

/// Identity metadata bound to a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSessionIdentity {
    pub did_uri: String,
    pub name: String,
    pub connected_did: Option<String>,
}

/// Why a session lifetime ended. Only explicit removal reasons delete the
/// session's scoped credentials; a vault lock keeps them for authenticated
/// restoration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEndReason {
    Lock,
    Disconnect,
    Replacement,
    Shutdown,
    Failure,
}

impl SessionEndReason {
    fn removes_credentials(self) -> bool {
        matches!(self, Self::Disconnect | Self::Replacement | Self::Shutdown)
    }
}

/// One lifetime token. Clones share the same lifetime.
#[derive(Clone)]
pub struct SessionLifecycle {
    token: CancellationToken,
}

impl Default for SessionLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionLifecycle {
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
        }
    }

    /// The cancellation token every work item for this lifetime observes.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    pub fn is_ended(&self) -> bool {
        self.token.is_cancelled()
    }

    /// End the lifetime. Idempotent and irreversible.
    pub fn end(&self) {
        self.token.cancel();
    }
}

impl fmt::Debug for SessionLifecycle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionLifecycle")
            .field("ended", &self.is_ended())
            .finish()
    }
}

/// Runtime capabilities bound to a session.
///
/// The owner injects its shared [`IdentityVault`] so lock truth is the vault's
/// in-memory state rather than a second session boolean.
#[derive(Clone, Default)]
pub struct SessionRuntime {
    pub vault: Option<Arc<IdentityVault>>,
    pub credentials: Option<Arc<dyn CredentialStore>>,
    pub permissions: Option<Arc<PermissionsApi>>,
    pub sync: Option<Arc<dyn SessionSyncControl>>,
    pub module_cache: Option<Arc<ModuleDefinitionCache>>,
    pub dwn: Option<Arc<dyn StoreDwnProcessor>>,
}

impl fmt::Debug for SessionRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionRuntime")
            .field("vault", &self.vault.is_some())
            .field("credentials", &self.credentials.is_some())
            .field("permissions", &self.permissions.is_some())
            .field("sync", &self.sync.is_some())
            .field("module_cache", &self.module_cache.is_some())
            .field("dwn", &self.dwn.is_some())
            .finish()
    }
}

/// Construction parameters for a session.
#[derive(Clone)]
pub struct AgentSessionParams {
    /// The connected identity's DID.
    pub did: String,
    /// Present when the session acts through a delegated identity.
    pub delegate_did: Option<String>,
    pub identity: AgentSessionIdentity,
    /// Present only for the first local-connect result that created it.
    pub recovery_phrase: Option<String>,
    /// Credentials this lifetime created and may remove on explicit teardown.
    pub credential_keys: Vec<String>,
    /// Credentials another owner retains and this lifetime must never remove.
    pub retained_credential_keys: Vec<String>,
    pub runtime: SessionRuntime,
}

impl fmt::Debug for AgentSessionParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentSessionParams")
            .field("did", &self.did)
            .field("delegate_did", &self.delegate_did)
            .field("identity", &self.identity)
            .field("has_recovery_phrase", &self.recovery_phrase.is_some())
            .field("credential_keys", &self.credential_keys)
            .field("retained_credential_keys", &self.retained_credential_keys)
            .field("runtime", &self.runtime)
            .finish()
    }
}

/// One active lifetime for a connected identity.
#[derive(Clone)]
pub struct AgentSession {
    did: String,
    delegate_did: Option<String>,
    identity: AgentSessionIdentity,
    recovery_phrase: Option<String>,
    credential_keys: Vec<String>,
    retained_credential_keys: BTreeSet<String>,
    runtime: SessionRuntime,
    lifecycle: SessionLifecycle,
    generation: u64,
    /// Serializes credential mutation with teardown's scoped removal. Clones
    /// share it, so a write cannot land after teardown has passed its key.
    credential_operations: Arc<Mutex<()>>,
}

impl AgentSession {
    pub fn new(params: AgentSessionParams) -> Self {
        Self::with_lifecycle(params, SessionLifecycle::new(), 0)
    }

    pub fn with_lifecycle(
        params: AgentSessionParams,
        lifecycle: SessionLifecycle,
        generation: u64,
    ) -> Self {
        Self {
            did: params.did,
            delegate_did: params.delegate_did,
            identity: params.identity,
            recovery_phrase: params.recovery_phrase,
            retained_credential_keys: params.retained_credential_keys.into_iter().collect(),
            credential_keys: params.credential_keys,
            runtime: params.runtime,
            lifecycle,
            generation,
            credential_operations: Arc::new(Mutex::new(())),
        }
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn delegate_did(&self) -> Option<&str> {
        self.delegate_did.as_deref()
    }

    pub fn identity(&self) -> &AgentSessionIdentity {
        &self.identity
    }

    /// Recovery material, present only on the first local-connect result.
    pub fn recovery_phrase(&self) -> Option<&str> {
        self.recovery_phrase.as_deref()
    }

    pub fn lifecycle(&self) -> &SessionLifecycle {
        &self.lifecycle
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn sync_binding(&self) -> SessionSyncBinding {
        SessionSyncBinding {
            connected_did: self.did.clone(),
            delegate_did: self.delegate_did.clone(),
            generation: self.generation,
        }
    }

    fn owns_credential_key(&self, key: &str) -> bool {
        self.credential_keys.iter().any(|owned| owned == key)
            && !self.retained_credential_keys.contains(key)
    }

    fn ensure_owned_credential(&self, key: &str) -> Result<(), SessionError> {
        if self.owns_credential_key(key) {
            Ok(())
        } else {
            Err(SessionError::CredentialOutOfScope {
                key: key.to_string(),
            })
        }
    }

    /// Reject an ended lifetime and a locked shared vault before privileged work.
    pub async fn ensure_active(&self) -> Result<(), SessionError> {
        if self.lifecycle.is_ended() {
            return Err(SessionError::ended());
        }
        if let Some(vault) = &self.runtime.vault {
            if vault.is_locked().await {
                return Err(SessionError::VaultLocked {
                    detail: "shared vault is locked".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Run work gated by this lifetime. The result is discarded if the
    /// lifetime ends while the work is in flight.
    pub(crate) async fn run_cancellable<T, E, F>(&self, future: F) -> Result<T, SessionError>
    where
        F: Future<Output = Result<T, E>>,
        E: Into<SessionError>,
    {
        self.ensure_active().await?;
        match self.lifecycle.token().run_until_cancelled(future).await {
            Some(result) => {
                self.ensure_active().await?;
                result.map_err(Into::into)
            }
            None => Err(SessionError::ended()),
        }
    }

    pub fn permissions(&self) -> Result<SessionPermissions<'_>, SessionError> {
        let api = self
            .runtime
            .permissions
            .as_ref()
            .ok_or(SessionError::Unavailable {
                capability: "permissions",
            })?;
        Ok(SessionPermissions { session: self, api })
    }

    pub fn credentials(&self) -> Result<SessionCredentials<'_>, SessionError> {
        let store = self
            .runtime
            .credentials
            .as_ref()
            .ok_or(SessionError::Unavailable {
                capability: "credentials",
            })?;
        Ok(SessionCredentials {
            session: self,
            store,
        })
    }

    pub fn sync(&self) -> Result<SessionSync<'_>, SessionError> {
        let control = self
            .runtime
            .sync
            .as_ref()
            .ok_or(SessionError::Unavailable { capability: "sync" })?;
        Ok(SessionSync {
            session: self,
            control,
        })
    }

    pub fn dwn(&self) -> Result<SessionDwn<'_>, SessionError> {
        let processor = self
            .runtime
            .dwn
            .as_ref()
            .ok_or(SessionError::Unavailable { capability: "dwn" })?;
        Ok(SessionDwn {
            session: self,
            processor,
        })
    }

    /// End and retire this lifetime for `reason`. The token is canceled before
    /// any fallible cleanup is awaited.
    pub async fn retire(
        &self,
        reason: SessionEndReason,
        protected_credentials: &BTreeSet<String>,
    ) -> Result<(), SessionError> {
        self.lifecycle.end();
        let mut first_error = None;

        if let Some(cache) = &self.runtime.module_cache {
            match reason {
                SessionEndReason::Lock => {
                    cache.on_vault_lock();
                }
                SessionEndReason::Replacement => {
                    cache.on_identity_replacement();
                }
                SessionEndReason::Disconnect
                | SessionEndReason::Shutdown
                | SessionEndReason::Failure => {
                    cache.on_disconnect();
                }
            }
        }

        if let Some(api) = &self.runtime.permissions {
            api.clear();
        }

        if let Some(control) = &self.runtime.sync {
            match tokio::time::timeout(SYNC_STOP_TIMEOUT, control.stop(self.sync_binding())).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first_error.get_or_insert(error);
                }
                Err(_) => {
                    first_error.get_or_insert(SessionError::Sync {
                        operation: "stop sync",
                        detail: "timed out after 2s".to_string(),
                    });
                }
            }
        }

        if reason.removes_credentials() {
            if let Some(store) = &self.runtime.credentials {
                // A guarded write that started before retirement may still be
                // settling. Hold the same lock the facade uses so removal runs
                // after it, and the replacement never inherits its write.
                let _credentials = self.credential_operations.lock().await;
                for key in &self.credential_keys {
                    if self.retained_credential_keys.contains(key)
                        || protected_credentials.contains(key)
                    {
                        continue;
                    }
                    if let Err(error) = store.delete(key).await {
                        first_error.get_or_insert(SessionError::Cleanup {
                            operation: "delete credential",
                            target: key.clone(),
                            detail: error.to_string(),
                        });
                    }
                }
            }
        }

        first_error.map_or(Ok(()), Err)
    }
}

impl fmt::Debug for AgentSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentSession")
            .field("did", &self.did)
            .field("delegate_did", &self.delegate_did)
            .field("identity", &self.identity)
            .field("has_recovery_phrase", &self.recovery_phrase.is_some())
            .field("generation", &self.generation)
            .field("ended", &self.lifecycle.is_ended())
            .field("runtime", &self.runtime)
            .finish()
    }
}

/// A session replacement, with any cleanup failure from the previous lifetime.
#[derive(Clone, Debug)]
pub struct SessionStart {
    pub session: AgentSession,
    pub cleanup_error: Option<SessionError>,
}

/// Lifecycle owner for one connected identity.
///
/// The owner supplies its shared vault to every session it starts, so retained
/// session handles cannot establish an independent lock truth.
pub struct AgentSessionOwner {
    vault: Arc<IdentityVault>,
    state: Mutex<Option<AgentSession>>,
    /// Serializes whole lifetime transitions, including their cleanup, so a
    /// stale cleaner cannot race a later replacement.
    operations: Mutex<()>,
    next_generation: AtomicU64,
}

impl AgentSessionOwner {
    pub fn new(vault: Arc<IdentityVault>) -> Self {
        Self {
            vault,
            state: Mutex::new(None),
            operations: Mutex::new(()),
            next_generation: AtomicU64::new(1),
        }
    }

    pub fn vault(&self) -> &Arc<IdentityVault> {
        &self.vault
    }

    pub async fn current(&self) -> Option<AgentSession> {
        self.state.lock().await.clone()
    }

    /// Replace the current lifetime. The old lifetime is fenced first; its
    /// cleanup never targets the replacement's credentials, and the replacement
    /// is published only after that cleanup settles.
    pub async fn start(&self, mut params: AgentSessionParams) -> SessionStart {
        let _operation = self.operations.lock().await;
        params.runtime.vault = Some(self.vault.clone());
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let session = AgentSession::with_lifecycle(params, SessionLifecycle::new(), generation);

        let previous = {
            let mut state = self.state.lock().await;
            let previous = state.take();
            if let Some(previous) = &previous {
                previous.lifecycle.end();
            }
            previous
        };

        let protected: BTreeSet<String> = session.credential_keys.iter().cloned().collect();
        let cleanup_error = match previous {
            Some(previous) => previous
                .retire(SessionEndReason::Replacement, &protected)
                .await
                .err(),
            None => None,
        };

        *self.state.lock().await = Some(session.clone());

        SessionStart {
            session,
            cleanup_error,
        }
    }

    /// End the current lifetime without changing the vault.
    pub async fn end(&self, reason: SessionEndReason) -> Result<(), SessionError> {
        let _operation = self.operations.lock().await;
        self.end_locked(reason).await
    }

    async fn end_locked(&self, reason: SessionEndReason) -> Result<(), SessionError> {
        let session = self.take_and_fence().await;
        match session {
            Some(session) => session.retire(reason, &BTreeSet::new()).await,
            None => Ok(()),
        }
    }

    /// Lock the shared vault. The session is fenced before the vault call, so
    /// a failed lock that leaves the vault locked cannot leave it usable.
    pub async fn lock(&self) -> Result<(), SessionError> {
        let _operation = self.operations.lock().await;
        let session = self.take_and_fence().await;
        let vault_result = self.vault.lock().await.map_err(SessionError::from);
        let cleanup_result = match session {
            Some(session) => {
                session
                    .retire(SessionEndReason::Lock, &BTreeSet::new())
                    .await
            }
            None => Ok(()),
        };
        vault_result.and(cleanup_result)
    }

    /// Unlock the shared vault. Any existing lifetime is ended either way, so
    /// unlocking never reactivates an old handle; the host must start a new
    /// session after authenticating.
    pub async fn unlock(&self, password: &str) -> Result<(), SessionError> {
        let _operation = self.operations.lock().await;
        let unlock_result = self.vault.unlock(password).await;
        let end_result = self.end_locked(SessionEndReason::Failure).await;
        match unlock_result {
            Ok(()) => end_result,
            Err(error) => {
                let _ = end_result;
                Err(SessionError::from(error))
            }
        }
    }

    /// End the session and remove its scoped credentials.
    pub async fn disconnect(&self) -> Result<(), SessionError> {
        self.end(SessionEndReason::Disconnect).await
    }

    /// End the session and remove its scoped credentials.
    pub async fn shutdown(&self) -> Result<(), SessionError> {
        self.end(SessionEndReason::Shutdown).await
    }

    async fn take_and_fence(&self) -> Option<AgentSession> {
        let mut state = self.state.lock().await;
        let session = state.take();
        if let Some(session) = &session {
            session.lifecycle.end();
        }
        session
    }
}

impl fmt::Debug for AgentSessionOwner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentSessionOwner")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// Session-guarded permissions operations.
pub struct SessionPermissions<'a> {
    session: &'a AgentSession,
    api: &'a Arc<PermissionsApi>,
}

impl SessionPermissions<'_> {
    pub async fn create_request(
        &self,
        params: crate::permissions::CreateRequestParams,
    ) -> Result<crate::permissions::PermissionRequestEntry, SessionError> {
        self.session
            .run_cancellable(self.api.create_request(params))
            .await
    }

    pub async fn create_grant(
        &self,
        params: crate::permissions::CreateGrantParams,
    ) -> Result<crate::permissions::PermissionGrantEntry, SessionError> {
        self.session
            .run_cancellable(self.api.create_grant(params))
            .await
    }

    pub async fn create_revocation(
        &self,
        params: crate::permissions::CreateRevocationParams,
    ) -> Result<crate::permissions::PermissionRevocationEntry, SessionError> {
        self.session
            .run_cancellable(self.api.create_revocation(params))
            .await
    }

    pub async fn fetch_requests(
        &self,
        params: crate::permissions::FetchRequestsParams,
    ) -> Result<Vec<crate::permissions::PermissionRequestEntry>, SessionError> {
        self.session
            .run_cancellable(self.api.fetch_requests(params))
            .await
    }

    pub async fn fetch_grants(
        &self,
        params: crate::permissions::FetchGrantsParams,
    ) -> Result<Vec<crate::permissions::PermissionGrantEntry>, SessionError> {
        self.session
            .run_cancellable(self.api.fetch_grants(params))
            .await
    }

    pub async fn is_grant_revoked(
        &self,
        params: crate::permissions::IsGrantRevokedParams,
    ) -> Result<bool, SessionError> {
        self.session
            .run_cancellable(self.api.is_grant_revoked(params))
            .await
    }

    pub async fn get_permission_for_request(
        &self,
        params: crate::permissions::GetPermissionParams,
    ) -> Result<crate::permissions::PermissionGrantEntry, SessionError> {
        self.session
            .run_cancellable(self.api.get_permission_for_request(params))
            .await
    }

    pub async fn clear(&self) -> Result<(), SessionError> {
        self.session
            .run_cancellable(async {
                self.api.clear();
                Ok::<_, PermissionsError>(())
            })
            .await
    }
}

/// Session-guarded credential access.
pub struct SessionCredentials<'a> {
    session: &'a AgentSession,
    store: &'a Arc<dyn CredentialStore>,
}

impl SessionCredentials<'_> {
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, SessionError> {
        self.session.ensure_owned_credential(key)?;
        let _operation = self.session.credential_operations.lock().await;
        self.session.run_cancellable(self.store.get(key)).await
    }

    pub async fn put(
        &self,
        key: &str,
        value: Vec<u8>,
        expires_at: Option<String>,
    ) -> Result<(), SessionError> {
        self.session.ensure_owned_credential(key)?;
        // Hold the teardown lock across the write so scoped removal always runs
        // after an in-flight write, never before it.
        let _operation = self.session.credential_operations.lock().await;
        self.session
            .run_cancellable(self.store.put(key, value, expires_at))
            .await
    }

    pub async fn delete(&self, key: &str) -> Result<bool, SessionError> {
        self.session.ensure_owned_credential(key)?;
        let _operation = self.session.credential_operations.lock().await;
        self.session.run_cancellable(self.store.delete(key)).await
    }
}

/// Session-guarded sync control.
pub struct SessionSync<'a> {
    session: &'a AgentSession,
    control: &'a Arc<dyn SessionSyncControl>,
}

impl SessionSync<'_> {
    pub async fn stop(&self) -> Result<(), SessionError> {
        let binding = self.session.sync_binding();
        self.session
            .run_cancellable(self.control.stop(binding))
            .await
    }

    pub async fn park(&self) -> Result<(), SessionError> {
        let binding = self.session.sync_binding();
        self.session
            .run_cancellable(self.control.park(binding))
            .await
    }

    pub async fn resume(&self) -> Result<(), SessionError> {
        let binding = self.session.sync_binding();
        self.session
            .run_cancellable(self.control.resume(binding))
            .await
    }

    pub async fn refresh_registration(&self) -> Result<(), SessionError> {
        let binding = self.session.sync_binding();
        self.session
            .run_cancellable(self.control.refresh_registration(binding))
            .await
    }
}

/// Session-guarded DWN message processing.
pub struct SessionDwn<'a> {
    session: &'a AgentSession,
    processor: &'a Arc<dyn StoreDwnProcessor>,
}

impl SessionDwn<'_> {
    pub async fn process(
        &self,
        tenant: &str,
        message: serde_json::Value,
        data: Option<Vec<u8>>,
    ) -> Result<dwn_rs_core::Response<dwn_rs_core::Reply>, SessionError> {
        self.session
            .run_cancellable(async {
                self.processor
                    .process(tenant, message, data)
                    .await
                    .map_err(|error| SessionError::Dwn {
                        detail: error.to_string(),
                    })
            })
            .await
    }
}

#[cfg(test)]
mod tests;

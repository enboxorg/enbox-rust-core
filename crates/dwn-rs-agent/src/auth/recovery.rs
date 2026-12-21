//! Session restore and recovery pull seams.

use std::fmt;
use std::sync::Arc;

use crate::agent::AgentIdentityFuture;
use crate::session::AgentSession;

use super::session_state::PendingSyncAction;

/// Sync-dependent auth work deferred until the sync engine exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthSyncStatus {
    NotRequired,
    SkippedNoSyncEngine,
    PendingNoSyncEngine,
}

/// Request passed to a host-supplied remote identity pull.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPullRequest {
    pub agent_did: String,
}

/// Host seam for pulling identity metadata and keys from remote DWNs.
pub type RemoteIdentityPullFuture<'a, T> = AgentIdentityFuture<'a, T>;

pub trait RemoteIdentityPull: Send + Sync + 'static {
    fn pull_identities<'a>(
        &'a self,
        request: RecoveryPullRequest,
    ) -> RemoteIdentityPullFuture<'a, ()>;
}

impl<T: RemoteIdentityPull + ?Sized> RemoteIdentityPull for Arc<T> {
    fn pull_identities<'a>(
        &'a self,
        request: RecoveryPullRequest,
    ) -> RemoteIdentityPullFuture<'a, ()> {
        (**self).pull_identities(request)
    }
}

/// Whether remote identity recovery ran or was reported pending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryPullStatus {
    Completed,
    PendingNoSyncEngine,
}

pub type VaultPasswordCommittedCallback = Arc<dyn Fn() + Send + Sync + 'static>;

/// Options for [`crate::auth::AuthManager::restore_from_phrase`].
#[derive(Clone)]
pub struct RestoreFromPhraseOptions {
    pub recovery_phrase: String,
    pub password: String,
    pub dwn_endpoints: Option<Vec<String>>,
    pub on_vault_password_committed: Option<VaultPasswordCommittedCallback>,
}

impl RestoreFromPhraseOptions {
    pub fn new(recovery_phrase: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            recovery_phrase: recovery_phrase.into(),
            password: password.into(),
            dwn_endpoints: None,
            on_vault_password_committed: None,
        }
    }

    pub fn with_dwn_endpoints(mut self, dwn_endpoints: Vec<String>) -> Self {
        self.dwn_endpoints = Some(dwn_endpoints);
        self
    }

    pub fn with_on_vault_password_committed(
        mut self,
        callback: VaultPasswordCommittedCallback,
    ) -> Self {
        self.on_vault_password_committed = Some(callback);
        self
    }
}

impl fmt::Debug for RestoreFromPhraseOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RestoreFromPhraseOptions")
            .field("has_recovery_phrase", &!self.recovery_phrase.is_empty())
            .field("has_password", &!self.password.is_empty())
            .field("dwn_endpoints", &self.dwn_endpoints)
            .field(
                "has_on_vault_password_committed",
                &self.on_vault_password_committed.is_some(),
            )
            .finish()
    }
}

/// Result of a local vault recovery or phrase restore.
#[derive(Clone, Debug)]
pub struct RestoreFromPhraseOutcome {
    pub session: AgentSession,
    pub recovery_pull: RecoveryPullStatus,
    pub sync_registration: AuthSyncStatus,
    pub pending_sync_actions: Vec<PendingSyncAction>,
}

/// Options for [`crate::auth::AuthManager::restore_session`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RestoreSessionOptions {
    pub password: Option<String>,
}

impl RestoreSessionOptions {
    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            password: Some(password.into()),
        }
    }
}

impl fmt::Debug for RestoreSessionOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RestoreSessionOptions")
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

/// Outcome classification for [`crate::auth::AuthManager::restore_session`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreStatus {
    Restored,
    NoPersistedSession,
    StaleSessionCleared,
    InterruptedDisconnect,
    SnapshotChanged,
}

/// Result of a restore attempt.
#[derive(Clone, Debug)]
pub struct RestoreSessionOutcome {
    pub session: Option<AgentSession>,
    pub status: RestoreStatus,
    pub sync_repair: AuthSyncStatus,
    pub revocation_retry_pending: bool,
    pub pending_sync_actions: Vec<PendingSyncAction>,
}

impl RestoreSessionOutcome {
    pub(crate) fn without_session(status: RestoreStatus, revocation_retry_pending: bool) -> Self {
        Self {
            session: None,
            status,
            sync_repair: AuthSyncStatus::NotRequired,
            revocation_retry_pending,
            pending_sync_actions: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn restore_options_debug_hides_phrase_and_password() {
        let options = RestoreFromPhraseOptions::new("secret phrase words", "secret password");
        let rendered = format!("{options:?}");
        assert!(!rendered.contains("secret phrase words"));
        assert!(!rendered.contains("secret password"));
        assert!(rendered.contains("has_recovery_phrase: true"));
        assert!(rendered.contains("has_password: true"));
    }

    #[test]
    fn restore_options_invoke_commit_callback_and_normalize_settings() {
        let committed = Arc::new(AtomicUsize::new(0));
        let counter = committed.clone();
        let options = RestoreFromPhraseOptions::new("phrase", "password")
            .with_dwn_endpoints(vec!["https://dwn.example".to_string()])
            .with_on_vault_password_committed(Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }));
        assert_eq!(
            options.dwn_endpoints,
            Some(vec!["https://dwn.example".to_string()])
        );
        (options.on_vault_password_committed.as_ref().unwrap())();
        assert_eq!(committed.load(Ordering::SeqCst), 1);
    }
}

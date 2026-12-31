//! Persisted auth session binding and the durable revocation retry journal.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::storage::{
    StorageAdapter, StorageError, STORAGE_KEY_REVOCATION_RETRY_CONTEXT, STORAGE_KEY_SESSION,
};

const MAX_REVOCATION_RETRY_ENTRIES: usize = 4_096;
const MAX_DID_LENGTH: usize = 2_048;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionStateError {
    #[error("AuthManager: Persisted session is invalid: {detail}")]
    InvalidPersistedSession { detail: String },
    #[error("AuthManager: Revocation retry context is invalid: {detail}")]
    InvalidRetryContext { detail: String },
    #[error("AuthManager: Session revocation binding is invalid: {detail}")]
    InvalidRevocationBinding { detail: String },
    #[error("AuthManager: Revocation retry binding is inconsistent: {detail}")]
    InconsistentRevocationBinding { detail: String },
    #[error("AuthManager: Revocation retry mapping is inconsistent: {detail}")]
    InconsistentRevocationMapping { detail: String },
    #[error("AuthManager: Revocation retry context is too large: {detail}")]
    TooLarge { detail: String },
    #[error(transparent)]
    Storage(#[from] StorageError),
}

impl SessionStateError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPersistedSession { .. } => "AuthSessionInvalid",
            Self::InvalidRetryContext { .. } => "AuthRevocationRetryInvalid",
            Self::InvalidRevocationBinding { .. } => "AuthRevocationBindingInvalid",
            Self::InconsistentRevocationBinding { .. } => "AuthRevocationBindingInconsistent",
            Self::InconsistentRevocationMapping { .. } => "AuthRevocationMappingInconsistent",
            Self::TooLarge { .. } => "AuthRevocationRetryTooLarge",
            Self::Storage(error) => error.code(),
        }
    }
}

/// One grant revocation mapping tracked by a delegated session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationEntry {
    pub grant_id: String,
    pub revocation_grant_id: String,
}

/// Complete persisted session binding; presence enables restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedSession {
    pub connected_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegate_did: Option<String>,
    pub revocations: Vec<RevocationEntry>,
}

/// Revocation work retained for a delegate after its owning session was replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetryEntry {
    pub delegate_did: String,
    pub connected_did: String,
    pub revocations: Vec<RevocationEntry>,
}

/// Sync action deferred until the sync engine exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingSyncAction {
    /// Removes a delegated session identity from sync options.
    RemoveIdentity {
        connected_did: String,
        delegate_did: String,
    },
    /// Removes an owner (local) identity from sync options.
    RemoveOwnerIdentity { connected_did: String },
}

/// Outcome of replacing the persisted session binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistSessionBindingOutcome {
    pub staged_revocation_retry: bool,
    pub pending_sync_actions: Vec<PendingSyncAction>,
}

fn is_non_empty_did(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_DID_LENGTH
}

fn is_valid_revocation_entry(entry: &RevocationEntry) -> bool {
    is_non_empty_did(&entry.grant_id) && is_non_empty_did(&entry.revocation_grant_id)
}

fn has_unique_revocations(revocations: &[RevocationEntry]) -> bool {
    let mut grant_ids = BTreeSet::new();
    let mut revocation_grant_ids = BTreeSet::new();
    revocations.iter().all(|entry| {
        grant_ids.insert(entry.grant_id.as_str())
            && revocation_grant_ids.insert(entry.revocation_grant_id.as_str())
    })
}

fn validate_revocation_list(revocations: &[RevocationEntry]) -> Result<(), String> {
    if revocations.len() > MAX_REVOCATION_RETRY_ENTRIES {
        return Err("too many revocation entries".to_string());
    }
    if !revocations.iter().all(is_valid_revocation_entry) {
        return Err("revocation entry must contain non-empty grant identifiers".to_string());
    }
    if !has_unique_revocations(revocations) {
        return Err(
            "revocation entries must be unique by grant and revocation grant id".to_string(),
        );
    }
    Ok(())
}

fn validate_persisted_session(session: &PersistedSession) -> Result<(), SessionStateError> {
    let invalid = |detail: &str| SessionStateError::InvalidPersistedSession {
        detail: detail.to_string(),
    };
    if !is_non_empty_did(&session.connected_did) {
        return Err(invalid("connectedDid must be a non-empty DID"));
    }
    if let Some(delegate_did) = &session.delegate_did {
        if !is_non_empty_did(delegate_did) {
            return Err(invalid("delegateDid must be a non-empty DID"));
        }
    }
    validate_revocation_list(&session.revocations).map_err(|detail| invalid(&detail))?;
    if session.delegate_did.is_none() && !session.revocations.is_empty() {
        return Err(invalid("revocations require a delegated session binding"));
    }
    Ok(())
}

fn is_retry_entry(entry: &RetryEntry) -> bool {
    is_non_empty_did(&entry.delegate_did)
        && is_non_empty_did(&entry.connected_did)
        && !entry.revocations.is_empty()
        && validate_revocation_list(&entry.revocations).is_ok()
}

fn validate_revocation_retry_entries(entries: &[RetryEntry]) -> Result<(), SessionStateError> {
    let invalid = |detail: &str| SessionStateError::InvalidRetryContext {
        detail: detail.to_string(),
    };
    if entries.len() > MAX_REVOCATION_RETRY_ENTRIES {
        return Err(invalid("too many retry entries"));
    }
    let mut delegate_dids = BTreeSet::new();
    let mut revocation_count = 0usize;
    for entry in entries {
        if !is_retry_entry(entry) {
            return Err(invalid("retry entry is malformed"));
        }
        revocation_count += entry.revocations.len();
        if !delegate_dids.insert(entry.delegate_did.as_str()) {
            return Err(invalid("duplicate delegate retry entry"));
        }
        if revocation_count > MAX_REVOCATION_RETRY_ENTRIES {
            return Err(SessionStateError::TooLarge {
                detail: "revocation retry context contains too many revocations".to_string(),
            });
        }
    }
    Ok(())
}

/// Reads the persisted session, rejecting malformed state.
pub async fn read_persisted_session<S>(
    storage: &S,
) -> Result<Option<PersistedSession>, SessionStateError>
where
    S: StorageAdapter + ?Sized,
{
    let Some(json) = storage.get(STORAGE_KEY_SESSION).await? else {
        return Ok(None);
    };
    let session: PersistedSession = serde_json::from_str(&json).map_err(|error| {
        SessionStateError::InvalidPersistedSession {
            detail: error.to_string(),
        }
    })?;
    validate_persisted_session(&session)?;
    Ok(Some(session))
}

/// Whether the persisted session belongs to the given identity binding.
pub fn has_session_binding(
    session: Option<&PersistedSession>,
    connected_did: Option<&str>,
    delegate_did: Option<&str>,
) -> bool {
    session.is_some_and(|session| {
        connected_did == Some(session.connected_did.as_str())
            && session.delegate_did.as_deref() == delegate_did
    })
}

/// Commits a complete session binding.
///
/// Replacing a delegated binding stages its revocations into the retry journal
/// before the new binding is written. Sync removal of a replaced delegate is
/// reported as pending because the sync engine is not present.
pub async fn persist_session_binding<S>(
    storage: &S,
    connected_did: &str,
    delegate_did: Option<&str>,
    session_revocations: Option<Vec<RevocationEntry>>,
) -> Result<PersistSessionBindingOutcome, SessionStateError>
where
    S: StorageAdapter + ?Sized,
{
    let previous = read_persisted_session(storage).await?;
    let same_binding = has_session_binding(previous.as_ref(), Some(connected_did), delegate_did);
    let revocations = match session_revocations {
        Some(revocations) => revocations,
        None => {
            if same_binding {
                previous
                    .as_ref()
                    .map(|session| session.revocations.clone())
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
    };
    let session = PersistedSession {
        connected_did: connected_did.to_string(),
        delegate_did: delegate_did.map(str::to_string),
        revocations,
    };
    validate_persisted_session(&session)?;

    let retry_context_before = storage.get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT).await?;
    let mut staged_revocation_retry = false;
    let mut pending_sync_actions = Vec::new();
    if let Some(previous) = &previous {
        if let Some(previous_delegate) = &previous.delegate_did {
            if !same_binding {
                if !previous.revocations.is_empty() {
                    let entries = read_revocation_retry_entries(storage).await?;
                    let entry = RetryEntry {
                        delegate_did: previous_delegate.clone(),
                        connected_did: previous.connected_did.clone(),
                        revocations: previous.revocations.clone(),
                    };
                    stage_revocation_retry_entry(storage, entries, entry).await?;
                    staged_revocation_retry = true;
                }
                pending_sync_actions.push(PendingSyncAction::RemoveIdentity {
                    connected_did: previous.connected_did.clone(),
                    delegate_did: previous_delegate.clone(),
                });
            }
        }
    }

    let json = serde_json::to_string(&session).map_err(|error| {
        SessionStateError::Storage(StorageError::failed(format!(
            "could not serialize persisted session: {error}"
        )))
    })?;
    if let Err(error) = storage.set(STORAGE_KEY_SESSION, &json).await {
        if staged_revocation_retry {
            match retry_context_before {
                Some(value) => {
                    let _ = storage
                        .set(STORAGE_KEY_REVOCATION_RETRY_CONTEXT, &value)
                        .await;
                }
                None => {
                    let _ = storage.remove(STORAGE_KEY_REVOCATION_RETRY_CONTEXT).await;
                }
            }
        }
        return Err(error.into());
    }
    Ok(PersistSessionBindingOutcome {
        staged_revocation_retry,
        pending_sync_actions,
    })
}

/// Merges fresh revocation mappings into a matching persisted delegated session.
///
/// Returns the number of mappings added. Duplicate or conflicting mappings for
/// an already-tracked grant are ignored so remote data cannot overwrite them.
pub async fn merge_persisted_session_revocations<S>(
    storage: &S,
    connected_did: &str,
    delegate_did: &str,
    revocations: &[RevocationEntry],
) -> Result<usize, SessionStateError>
where
    S: StorageAdapter + ?Sized,
{
    if revocations.is_empty() {
        return Ok(0);
    }
    let Some(current) = read_persisted_session(storage).await? else {
        return Ok(0);
    };
    if !has_session_binding(Some(&current), Some(connected_did), Some(delegate_did)) {
        return Ok(0);
    }

    let mut seen_grant_ids: BTreeSet<String> = current
        .revocations
        .iter()
        .map(|entry| entry.grant_id.clone())
        .collect();
    let mut seen_revocation_grant_ids: BTreeSet<String> = current
        .revocations
        .iter()
        .map(|entry| entry.revocation_grant_id.clone())
        .collect();
    let mut fresh = Vec::new();
    for entry in revocations {
        if !is_valid_revocation_entry(entry) {
            continue;
        }
        if seen_grant_ids.contains(&entry.grant_id)
            || seen_revocation_grant_ids.contains(&entry.revocation_grant_id)
        {
            continue;
        }
        seen_grant_ids.insert(entry.grant_id.clone());
        seen_revocation_grant_ids.insert(entry.revocation_grant_id.clone());
        fresh.push(entry.clone());
    }
    if fresh.is_empty() {
        return Ok(0);
    }

    let merged = merge_revocations(&current.revocations, &fresh)?;
    let added = merged.len().saturating_sub(current.revocations.len());
    let next = PersistedSession {
        revocations: merged,
        ..current
    };
    validate_persisted_session(&next)?;
    let json = serde_json::to_string(&next).map_err(|error| {
        SessionStateError::Storage(StorageError::failed(format!(
            "could not serialize persisted session: {error}"
        )))
    })?;
    storage.set(STORAGE_KEY_SESSION, &json).await?;
    Ok(added)
}

fn merge_revocations(
    left: &[RevocationEntry],
    right: &[RevocationEntry],
) -> Result<Vec<RevocationEntry>, SessionStateError> {
    let mut merged = left.to_vec();
    for revocation in right {
        let same_grant = merged
            .iter()
            .find(|entry| entry.grant_id == revocation.grant_id);
        let same_revocation_grant = merged
            .iter()
            .find(|entry| entry.revocation_grant_id == revocation.revocation_grant_id);
        if same_grant
            .is_some_and(|entry| entry.revocation_grant_id != revocation.revocation_grant_id)
            || same_revocation_grant.is_some_and(|entry| entry.grant_id != revocation.grant_id)
        {
            return Err(SessionStateError::InconsistentRevocationMapping {
                detail: "revocation retry mapping is inconsistent".to_string(),
            });
        }
        if same_grant.is_none() {
            merged.push(revocation.clone());
        }
    }
    if merged.len() > MAX_REVOCATION_RETRY_ENTRIES {
        return Err(SessionStateError::TooLarge {
            detail: "revocation retry context contains too many revocations".to_string(),
        });
    }
    Ok(merged)
}

/// Loads and validates every durable retry entry.
///
/// Malformed state is retained and rejected so callers never mistake an
/// unreadable journal for completed work.
pub async fn read_revocation_retry_entries<S>(
    storage: &S,
) -> Result<Vec<RetryEntry>, SessionStateError>
where
    S: StorageAdapter + ?Sized,
{
    let Some(json) = storage.get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT).await? else {
        return Ok(Vec::new());
    };
    parse_revocation_retry_entries(&json)
}

pub fn parse_revocation_retry_entries(json: &str) -> Result<Vec<RetryEntry>, SessionStateError> {
    let entries: Vec<RetryEntry> =
        serde_json::from_str(json).map_err(|error| SessionStateError::InvalidRetryContext {
            detail: error.to_string(),
        })?;
    validate_revocation_retry_entries(&entries)?;
    Ok(entries)
}

/// Replaces the durable retry journal, removing the key when empty.
pub async fn write_revocation_retry_entries<S>(
    storage: &S,
    entries: &[RetryEntry],
) -> Result<(), SessionStateError>
where
    S: StorageAdapter + ?Sized,
{
    if entries.is_empty() {
        storage.remove(STORAGE_KEY_REVOCATION_RETRY_CONTEXT).await?;
        return Ok(());
    }
    validate_revocation_retry_entries(entries)?;
    let json = serde_json::to_string(entries).map_err(|error| {
        SessionStateError::Storage(StorageError::failed(format!(
            "could not serialize revocation retry context: {error}"
        )))
    })?;
    storage
        .set(STORAGE_KEY_REVOCATION_RETRY_CONTEXT, &json)
        .await?;
    Ok(())
}

/// Durably merges a delegated session's complete revocation set before an attempt.
pub async fn stage_revocation_retry_entry<S>(
    storage: &S,
    entries: Vec<RetryEntry>,
    entry: RetryEntry,
) -> Result<Vec<RetryEntry>, SessionStateError>
where
    S: StorageAdapter + ?Sized,
{
    if !is_retry_entry(&entry) {
        return Err(SessionStateError::InvalidRevocationBinding {
            detail: "retry entry is malformed".to_string(),
        });
    }
    let existing = entries
        .iter()
        .find(|candidate| candidate.delegate_did == entry.delegate_did);
    if let Some(existing) = existing {
        if existing.connected_did != entry.connected_did {
            return Err(SessionStateError::InconsistentRevocationBinding {
                detail: "connected DID does not match the existing retry entry".to_string(),
            });
        }
    }
    let existing_revocations: &[RevocationEntry] = existing
        .map(|candidate| candidate.revocations.as_slice())
        .unwrap_or(&[]);
    let revocations = merge_revocations(existing_revocations, &entry.revocations)?;
    if existing.is_some_and(|candidate| candidate.revocations.len() == revocations.len()) {
        return Ok(entries);
    }

    let mut staged: Vec<RetryEntry> = entries
        .into_iter()
        .filter(|candidate| candidate.delegate_did != entry.delegate_did)
        .collect();
    staged.push(RetryEntry {
        delegate_did: entry.delegate_did,
        connected_did: entry.connected_did,
        revocations,
    });
    validate_revocation_retry_entries(&staged)?;
    let json = serde_json::to_string(&staged).map_err(|error| {
        SessionStateError::Storage(StorageError::failed(format!(
            "could not serialize revocation retry context: {error}"
        )))
    })?;
    storage
        .set(STORAGE_KEY_REVOCATION_RETRY_CONTEXT, &json)
        .await?;
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::storage::MemoryStorage;

    fn revocation(grant_id: &str, revocation_grant_id: &str) -> RevocationEntry {
        RevocationEntry {
            grant_id: grant_id.to_string(),
            revocation_grant_id: revocation_grant_id.to_string(),
        }
    }

    #[tokio::test]
    async fn reads_absent_session_as_none_and_rejects_malformed() {
        let storage = MemoryStorage::new();
        assert_eq!(read_persisted_session(&storage).await.unwrap(), None);

        storage.set(STORAGE_KEY_SESSION, "{").await.unwrap();
        assert_eq!(
            read_persisted_session(&storage).await.unwrap_err().code(),
            "AuthSessionInvalid"
        );

        storage
            .set(
                STORAGE_KEY_SESSION,
                r#"{"connectedDid":"did:example:owner","revocations":[{"grantId":"g","revocationGrantId":"r"}]}"#,
            )
            .await
            .unwrap();
        assert_eq!(
            read_persisted_session(&storage).await.unwrap_err().code(),
            "AuthSessionInvalid"
        );
    }

    #[tokio::test]
    async fn binding_preserves_matching_revocations_and_stages_on_delegate_change() {
        let storage = MemoryStorage::new();
        let first = revocation("g1", "r1");
        let outcome = persist_session_binding(
            &storage,
            "did:example:owner",
            Some("did:example:delegate-a"),
            Some(vec![first.clone()]),
        )
        .await
        .unwrap();
        assert!(!outcome.staged_revocation_retry);
        assert!(outcome.pending_sync_actions.is_empty());

        let outcome = persist_session_binding(
            &storage,
            "did:example:owner",
            Some("did:example:delegate-a"),
            None,
        )
        .await
        .unwrap();
        assert!(!outcome.staged_revocation_retry);
        assert_eq!(
            read_persisted_session(&storage)
                .await
                .unwrap()
                .unwrap()
                .revocations,
            vec![first.clone()]
        );

        let outcome = persist_session_binding(
            &storage,
            "did:example:owner",
            Some("did:example:delegate-b"),
            None,
        )
        .await
        .unwrap();
        assert!(outcome.staged_revocation_retry);
        assert_eq!(
            outcome.pending_sync_actions,
            vec![PendingSyncAction::RemoveIdentity {
                connected_did: "did:example:owner".to_string(),
                delegate_did: "did:example:delegate-a".to_string(),
            }]
        );
        let session = read_persisted_session(&storage).await.unwrap().unwrap();
        assert_eq!(
            session.delegate_did.as_deref(),
            Some("did:example:delegate-b")
        );
        assert!(session.revocations.is_empty());
        let entries = read_revocation_retry_entries(&storage).await.unwrap();
        assert_eq!(
            entries,
            vec![RetryEntry {
                delegate_did: "did:example:delegate-a".to_string(),
                connected_did: "did:example:owner".to_string(),
                revocations: vec![first],
            }]
        );
    }

    #[tokio::test]
    async fn merge_skips_tracked_and_conflicting_revocations() {
        let storage = MemoryStorage::new();
        persist_session_binding(
            &storage,
            "did:example:owner",
            Some("did:example:delegate"),
            Some(vec![revocation("g1", "r1")]),
        )
        .await
        .unwrap();

        let added = merge_persisted_session_revocations(
            &storage,
            "did:example:owner",
            "did:example:delegate",
            &[
                revocation("g1", "r1"),
                revocation("g2", "r2"),
                revocation("g2", "r2"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(added, 1);
        assert_eq!(
            read_persisted_session(&storage)
                .await
                .unwrap()
                .unwrap()
                .revocations
                .len(),
            2
        );

        let added = merge_persisted_session_revocations(
            &storage,
            "did:example:owner",
            "did:example:delegate",
            &[revocation("g1", "other-revocation")],
        )
        .await
        .unwrap();
        assert_eq!(added, 0);
        assert_eq!(
            read_persisted_session(&storage)
                .await
                .unwrap()
                .unwrap()
                .revocations,
            vec![revocation("g1", "r1"), revocation("g2", "r2")]
        );

        let added = merge_persisted_session_revocations(
            &storage,
            "did:example:other-owner",
            "did:example:delegate",
            &[revocation("g3", "r3")],
        )
        .await
        .unwrap();
        assert_eq!(added, 0);
    }

    #[tokio::test]
    async fn write_replaces_journal_and_removes_it_when_empty() {
        let storage = MemoryStorage::new();
        let entry = RetryEntry {
            delegate_did: "did:example:delegate".to_string(),
            connected_did: "did:example:owner".to_string(),
            revocations: vec![revocation("g1", "r1")],
        };
        write_revocation_retry_entries(&storage, std::slice::from_ref(&entry))
            .await
            .unwrap();
        assert_eq!(
            read_revocation_retry_entries(&storage).await.unwrap(),
            vec![entry]
        );
        write_revocation_retry_entries(&storage, &[]).await.unwrap();
        assert_eq!(
            storage
                .get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn retry_journal_is_bounded_and_fails_closed() {
        let storage = MemoryStorage::new();
        storage
            .set(STORAGE_KEY_REVOCATION_RETRY_CONTEXT, "[]")
            .await
            .unwrap();
        assert!(read_revocation_retry_entries(&storage)
            .await
            .unwrap()
            .is_empty());

        let entry = RetryEntry {
            delegate_did: "did:example:delegate".to_string(),
            connected_did: "did:example:owner".to_string(),
            revocations: vec![revocation("g1", "r1")],
        };
        let staged = stage_revocation_retry_entry(&storage, Vec::new(), entry.clone())
            .await
            .unwrap();
        assert_eq!(staged, vec![entry.clone()]);

        let merged = stage_revocation_retry_entry(
            &storage,
            staged,
            RetryEntry {
                revocations: vec![revocation("g2", "r2")],
                ..entry.clone()
            },
        )
        .await
        .unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].revocations.len(), 2);

        let inconsistent = stage_revocation_retry_entry(
            &storage,
            merged.clone(),
            RetryEntry {
                connected_did: "did:example:other-owner".to_string(),
                ..entry.clone()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(inconsistent.code(), "AuthRevocationBindingInconsistent");

        let conflicting = stage_revocation_retry_entry(
            &storage,
            merged.clone(),
            RetryEntry {
                revocations: vec![revocation("g1", "other-revocation")],
                ..entry.clone()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(conflicting.code(), "AuthRevocationMappingInconsistent");

        storage
            .set(STORAGE_KEY_REVOCATION_RETRY_CONTEXT, "not-json")
            .await
            .unwrap();
        assert_eq!(
            read_revocation_retry_entries(&storage)
                .await
                .unwrap_err()
                .code(),
            "AuthRevocationRetryInvalid"
        );
        assert_eq!(
            storage
                .get(STORAGE_KEY_REVOCATION_RETRY_CONTEXT)
                .await
                .unwrap()
                .as_deref(),
            Some("not-json")
        );

        let duplicate_delegate = serde_json::to_string(&vec![entry.clone(), entry]).unwrap();
        assert_eq!(
            parse_revocation_retry_entries(&duplicate_delegate)
                .unwrap_err()
                .code(),
            "AuthRevocationRetryInvalid"
        );

        let revocations: Vec<RevocationEntry> = (0..=MAX_REVOCATION_RETRY_ENTRIES)
            .map(|index| revocation(&format!("g{index}"), &format!("r{index}")))
            .collect();
        let oversized = RetryEntry {
            delegate_did: "did:example:delegate".to_string(),
            connected_did: "did:example:owner".to_string(),
            revocations: revocations.clone(),
        };
        assert_eq!(
            stage_revocation_retry_entry(&storage, Vec::new(), oversized)
                .await
                .unwrap_err()
                .code(),
            "AuthRevocationBindingInvalid"
        );
    }

    struct FailingSessionStorage {
        inner: MemoryStorage,
    }

    impl StorageAdapter for FailingSessionStorage {
        fn get<'a>(
            &'a self,
            key: &'a str,
        ) -> crate::auth::storage::StorageFuture<'a, Option<String>> {
            self.inner.get(key)
        }

        fn set<'a>(
            &'a self,
            key: &'a str,
            value: &'a str,
        ) -> crate::auth::storage::StorageFuture<'a, ()> {
            if key == STORAGE_KEY_SESSION {
                return Box::pin(async { Err(StorageError::failed("injected session failure")) });
            }
            self.inner.set(key, value)
        }

        fn remove<'a>(&'a self, key: &'a str) -> crate::auth::storage::StorageFuture<'a, ()> {
            self.inner.remove(key)
        }

        fn clear(&self) -> crate::auth::storage::StorageFuture<'_, ()> {
            self.inner.clear()
        }
    }

    #[tokio::test]
    async fn failed_binding_write_restores_staged_revocation_journal() {
        let storage = FailingSessionStorage {
            inner: MemoryStorage::new(),
        };
        let previous = PersistedSession {
            connected_did: "did:example:owner".to_string(),
            delegate_did: Some("did:example:old-delegate".to_string()),
            revocations: vec![revocation("g1", "r1")],
        };
        storage
            .inner
            .set(
                STORAGE_KEY_SESSION,
                &serde_json::to_string(&previous).unwrap(),
            )
            .await
            .unwrap();

        let error = persist_session_binding(
            &storage,
            "did:example:owner",
            Some("did:example:new-delegate"),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "AuthStorageFailed");
        assert!(read_revocation_retry_entries(&storage)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            read_persisted_session(&storage).await.unwrap(),
            Some(previous)
        );
    }
}

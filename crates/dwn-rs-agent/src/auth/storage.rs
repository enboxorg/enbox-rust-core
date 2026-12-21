//! Platform-agnostic key-value storage for auth session state.
//!
//! Registration tokens stay in the credential store owned by `auth::setup`.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::Mutex;

pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StorageError>> + Send + 'a>>;

pub const STORAGE_KEY_SESSION: &str = "enbox:auth:session";
pub const STORAGE_KEY_REVOCATION_RETRY_CONTEXT: &str = "enbox:auth:revocationRetryContext";
pub const STORAGE_KEY_LOCAL_DWN_ENDPOINT: &str = "enbox:auth:localDwnEndpoint";
pub const STORAGE_KEY_LOCAL_DWN_EJECTION: &str = "enbox:auth:localDwnEjection";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    #[error("AuthStorageClosed: {detail}")]
    Closed { detail: String },
    #[error("AuthStorageFailed: {detail}")]
    Failed { detail: String },
}

impl StorageError {
    pub fn failed(detail: impl Into<String>) -> Self {
        Self::Failed {
            detail: detail.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Closed { .. } => "AuthStorageClosed",
            Self::Failed { .. } => "AuthStorageFailed",
        }
    }
}

/// Key-value adapter for persisted auth state.
///
/// The store holds plaintext session metadata; the host chooses where it lives.
pub trait StorageAdapter: Send + Sync + 'static {
    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>>;
    fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()>;
    fn remove<'a>(&'a self, key: &'a str) -> StorageFuture<'a, ()>;
    fn clear(&self) -> StorageFuture<'_, ()>;

    fn close(&self) -> StorageFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

impl<T: StorageAdapter + ?Sized> StorageAdapter for Arc<T> {
    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
        (**self).get(key)
    }

    fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
        (**self).set(key, value)
    }

    fn remove<'a>(&'a self, key: &'a str) -> StorageFuture<'a, ()> {
        (**self).remove(key)
    }

    fn clear(&self) -> StorageFuture<'_, ()> {
        (**self).clear()
    }

    fn close(&self) -> StorageFuture<'_, ()> {
        (**self).close()
    }
}

#[derive(Default)]
struct MemoryStorageState {
    values: BTreeMap<String, String>,
    closed: bool,
}

/// In-memory storage adapter for tests and environments without persistence.
#[derive(Clone, Default)]
pub struct MemoryStorage {
    state: Arc<Mutex<MemoryStorageState>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    fn ensure_open(state: &MemoryStorageState) -> Result<(), StorageError> {
        if state.closed {
            return Err(StorageError::Closed {
                detail: "storage is closed".to_string(),
            });
        }
        Ok(())
    }
}

impl StorageAdapter for MemoryStorage {
    fn get<'a>(&'a self, key: &'a str) -> StorageFuture<'a, Option<String>> {
        Box::pin(async move {
            let state = self.state.lock().await;
            Self::ensure_open(&state)?;
            Ok(state.values.get(key).cloned())
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().await;
            Self::ensure_open(&state)?;
            state.values.insert(key.to_string(), value.to_string());
            Ok(())
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().await;
            Self::ensure_open(&state)?;
            state.values.remove(key);
            Ok(())
        })
    }

    fn clear(&self) -> StorageFuture<'_, ()> {
        Box::pin(async move {
            let mut state = self.state.lock().await;
            Self::ensure_open(&state)?;
            state.values.clear();
            Ok(())
        })
    }

    fn close(&self) -> StorageFuture<'_, ()> {
        Box::pin(async move {
            self.state.lock().await.closed = true;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_storage_roundtrip_and_absence() {
        let storage = MemoryStorage::new();
        assert_eq!(storage.get("missing").await.unwrap(), None);
        storage.set("k", "v").await.unwrap();
        assert_eq!(storage.get("k").await.unwrap(), Some("v".to_string()));
        storage.set("k", "v2").await.unwrap();
        assert_eq!(storage.get("k").await.unwrap(), Some("v2".to_string()));
        storage.remove("k").await.unwrap();
        assert_eq!(storage.get("k").await.unwrap(), None);
        storage.remove("k").await.unwrap();
    }

    #[tokio::test]
    async fn memory_storage_clear_and_close() {
        let storage = MemoryStorage::new();
        storage.set("a", "1").await.unwrap();
        storage.set("b", "2").await.unwrap();
        storage.clear().await.unwrap();
        assert_eq!(storage.get("a").await.unwrap(), None);
        assert_eq!(storage.get("b").await.unwrap(), None);

        storage.close().await.unwrap();
        for error in [
            storage.get("a").await.unwrap_err(),
            storage.set("a", "1").await.unwrap_err(),
            storage.remove("a").await.unwrap_err(),
            storage.clear().await.unwrap_err(),
        ] {
            assert_eq!(error.code(), "AuthStorageClosed");
        }
    }

    #[tokio::test]
    async fn arc_storage_delegates() {
        let storage: Arc<dyn StorageAdapter> = Arc::new(MemoryStorage::new());
        storage.set("k", "v").await.unwrap();
        assert_eq!(storage.get("k").await.unwrap(), Some("v".to_string()));
    }
}

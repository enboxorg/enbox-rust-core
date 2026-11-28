//! DWN-backed agent stores.
//!
//! Identities, portable DIDs, private keys, and generic agent data live as
//! ordinary DWN records governed by the built-in store modules. Every write,
//! update, delete, and module install passes through normal DWN admission; the
//! in-memory caches here accelerate reads and never carry authority.

mod data;
mod did;
mod identity;
mod key;
mod modules;

pub use self::data::{
    DwnDataStore, NativeDwnStoreClient, StoreDwnProcessor, StoreDwnSigner, StoreSigningPayload,
    StoreTenantDids,
};
pub use self::did::{DwnDidStore, InMemoryDidStore};
pub use self::identity::{DwnIdentityStore, InMemoryIdentityStore};
pub use self::key::{DwnKeyStore, InMemoryKeyStore, KEY_URI_PREFIX_JWK};
pub use self::modules::{
    identity_module_definition, jwk_module_definition, IDENTITY_METADATA_SCHEMA,
    IDENTITY_STORE_MODULE_URI, JWK_STORE_MODULE_URI, PORTABLE_DID_SCHEMA, PRIVATE_JWK_SCHEMA,
};

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Utc};
use dwn_rs_core::encryption::EncryptionEnvelope;
use dwn_rs_core::filters::Records as RecordsFilter;
use dwn_rs_core::modules::Definition;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Separator joining a tenant DID and a store identifier in cache keys and
/// tenant-partitioned in-memory maps.
pub const TENANT_SEPARATOR: char = '^';

/// Future returned by store operations; dyn-compatible so stores stay object
/// safe behind `Arc<dyn AgentDataStore<T>>`.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Compatibility check for a serialized `PortableDid` payload: it must carry a
/// non-empty URI, a DID document, and DID metadata, and no key manager.
pub fn is_portable_did(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object
        .get("uri")
        .and_then(Value::as_str)
        .is_some_and(|uri| !uri.is_empty())
        && object
            .get("document")
            .is_some_and(|document| !document.is_null())
        && object
            .get("metadata")
            .is_some_and(|metadata| !metadata.is_null())
        && object.get("keyManager").is_none_or(Value::is_null)
}

/// Compatibility check for a serialized `IdentityMetadata` payload.
pub fn is_identity_metadata(value: &Value) -> bool {
    value
        .as_object()
        .and_then(|object| object.get("name"))
        .and_then(Value::as_str)
        .is_some()
}

/// Compatibility check for a serialized private JWK payload.
pub fn is_private_jwk(value: &Value) -> bool {
    value.get("d").and_then(Value::as_str).is_some()
}

/// A store object's DWN record shape and validation rules.
pub trait StoredObject: Clone + Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Name used in error messages.
    const STORE_NAME: &'static str;
    /// Whether the governed module path requires owner-only encryption.
    const ENCRYPTED: bool = false;

    /// Module definition the store installs and queries under.
    fn module_definition() -> Definition;
    /// Module path the store writes and queries under.
    fn module_path() -> &'static str;
    /// Schema URI of the stored payload.
    fn schema() -> &'static str;
    /// Data format of the stored payload.
    fn data_format() -> &'static str {
        "application/json"
    }
    /// Rejects payloads that must never reach the store.
    fn validate_for_write(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// Store identifier derived from the payload.
    fn stored_object_id(&self) -> Result<String, StoreError>;
    /// Whether a serialized payload is a valid store object.
    fn is_stored_object(value: &Value) -> bool;
}

/// Options for [`AgentDataStore::set`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetOptions {
    /// Reject a write when the identifier already exists.
    pub prevent_duplicates: bool,
    /// Replace an existing record, preserving its immutable identity.
    pub update_existing: bool,
    /// Cache the written object in memory.
    pub use_cache: bool,
}

impl Default for SetOptions {
    fn default() -> Self {
        Self {
            prevent_duplicates: true,
            update_existing: false,
            use_cache: false,
        }
    }
}

/// Tenant-scoped CRUD over store objects.
pub trait AgentDataStore<T>: Send + Sync
where
    T: Clone + Send + Sync + 'static,
{
    /// Writes `data` under `id` for the resolved tenant.
    fn set<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
        data: T,
        options: SetOptions,
    ) -> StoreFuture<'a, Result<(), StoreError>>;

    /// Reads the object stored under `id` for the resolved tenant.
    fn get<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
        use_cache: bool,
    ) -> StoreFuture<'a, Result<Option<T>, StoreError>>;

    /// Lists every stored object for the resolved tenant.
    fn list<'a>(&'a self, tenant: Option<&'a str>) -> StoreFuture<'a, Result<Vec<T>, StoreError>>;

    /// Deletes the object stored under `id`, returning whether it existed.
    fn delete<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
    ) -> StoreFuture<'a, Result<bool, StoreError>>;

    /// Evicts cached plaintext objects so decrypted key material does not
    /// outlive a locked vault.
    fn clear_caches(&self);
}

/// A DWN-backed store read that completed with a non-success status.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{store}: Failed to read data from DWN for: {target} ({code}): {detail}")]
pub struct DwnDataStoreReadError {
    /// Store name.
    pub store: &'static str,
    /// Record ID or module the read targeted.
    pub target: String,
    /// DWN status code.
    pub code: i32,
    /// DWN status detail.
    pub detail: String,
}

/// Failure modes shared by the agent stores.
#[derive(Debug, Error)]
pub enum StoreError {
    /// No tenant, agent DID, or identifier was available to scope the op.
    #[error("Failed to determine tenant DID: 'agent_did', 'tenant', and 'id' are all absent")]
    TenantUnresolved,
    /// `update_existing` was requested for an absent entry.
    #[error("{store}: Update failed due to missing entry for: {id}")]
    MissingEntry {
        /// Store name.
        store: &'static str,
        /// Requested identifier.
        id: String,
    },
    /// A duplicate write was rejected.
    #[error("{store}: Import failed due to duplicate entry for: {id}")]
    DuplicateEntry {
        /// Store name.
        store: &'static str,
        /// Requested identifier.
        id: String,
    },
    /// A DWN write did not return 202.
    #[error("{store}: Failed to write data to store for {id}: ({code}) {detail}")]
    WriteFailed {
        /// Store name.
        store: &'static str,
        /// Requested identifier.
        id: String,
        /// DWN status code.
        code: i32,
        /// DWN status detail.
        detail: String,
    },
    /// A DWN delete did not return 202.
    #[error("{store}: Failed to delete '{id}' from store: ({code}) {detail}")]
    DeleteFailed {
        /// Store name.
        store: &'static str,
        /// Requested identifier.
        id: String,
        /// DWN status code.
        code: i32,
        /// DWN status detail.
        detail: String,
    },
    /// A `ModulesQuery` did not return 200.
    #[error("{store}: Failed to query for modules: ({code}) {detail}")]
    ModulesQueryFailed {
        /// Store name.
        store: &'static str,
        /// DWN status code.
        code: i32,
        /// DWN status detail.
        detail: String,
    },
    /// A `ModulesConfigure` did not return 202.
    #[error("{store}: Failed to install module: ({code}) {detail}")]
    ModulesConfigureFailed {
        /// Store name.
        store: &'static str,
        /// DWN status code.
        code: i32,
        /// DWN status detail.
        detail: String,
    },
    /// A stored payload failed validation or integrity checks.
    #[error("{store}: {detail}")]
    InvalidData {
        /// Store name.
        store: &'static str,
        /// Failure detail.
        detail: String,
    },
    /// A failed read, preserving the DWN status.
    #[error(transparent)]
    Read(#[from] DwnDataStoreReadError),
    /// The DWN client or key manager failed.
    #[error("{0}")]
    Client(String),
}

/// DWN status pair carried by store replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwnStatus {
    /// Status code.
    pub code: i32,
    /// Status detail.
    pub detail: String,
}

impl DwnStatus {
    /// Whether the status is a success.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.code)
    }
}

/// One record as the stores observe it: the record envelope plus raw stored
/// bytes (ciphertext when the record is encrypted).
#[derive(Clone)]
pub struct StoreRecord {
    /// DWN record ID.
    pub record_id: String,
    /// CID of the stored bytes.
    pub data_cid: String,
    /// Immutable record creation time.
    pub date_created: DateTime<Utc>,
    /// Encryption envelope when the record carries one.
    pub encryption: Option<EncryptionEnvelope>,
    /// Raw stored bytes when the reply inlined them.
    pub data: Option<Vec<u8>>,
}

impl fmt::Debug for StoreRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoreRecord")
            .field("record_id", &self.record_id)
            .field("data_cid", &self.data_cid)
            .field("date_created", &self.date_created)
            .field("encryption", &self.encryption)
            .field("data_len", &self.data.as_ref().map(Vec::len))
            .finish()
    }
}

/// `ModulesQuery` result.
#[derive(Debug, Clone)]
pub struct ModulesQueryReply {
    /// Status.
    pub status: DwnStatus,
    /// Installed definitions matching the queried module.
    pub entries: Vec<Definition>,
}

/// `RecordsWrite` result.
#[derive(Debug, Clone)]
pub struct RecordsWriteReply {
    /// Status.
    pub status: DwnStatus,
    /// Record ID of the accepted write.
    pub record_id: Option<String>,
}

/// `RecordsQuery` result.
#[derive(Debug, Clone)]
pub struct RecordsQueryReply {
    /// Status.
    pub status: DwnStatus,
    /// Matching record envelopes.
    pub entries: Vec<StoreRecord>,
}

/// `RecordsRead` result.
#[derive(Debug, Clone)]
pub struct RecordsReadReply {
    /// Status.
    pub status: DwnStatus,
    /// The read record envelope and bytes.
    pub record: Option<StoreRecord>,
}

/// A `RecordsWrite` the stores ask the client to submit.
#[derive(Debug, Clone)]
pub struct RecordsWriteRequest {
    /// Tenant the record belongs to (also the author).
    pub tenant: String,
    /// Existing record ID when replacing a record.
    pub record_id: Option<String>,
    /// Immutable creation time when replacing a record.
    pub date_created: Option<DateTime<Utc>>,
    /// Module URI.
    pub module: String,
    /// Module path.
    pub module_path: String,
    /// Payload schema URI.
    pub schema: String,
    /// Payload data format.
    pub data_format: String,
    /// Bytes to store (already encrypted when `encryption` is set).
    pub data: Vec<u8>,
    /// Encryption envelope describing `data`.
    pub encryption: Option<EncryptionEnvelope>,
}

/// Ciphertext plus the envelope that describes it.
#[derive(Clone)]
pub struct EncryptedPayload {
    /// Ciphertext bytes.
    pub data: Vec<u8>,
    /// Encryption envelope.
    pub encryption: EncryptionEnvelope,
}

impl fmt::Debug for EncryptedPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedPayload")
            .field("ciphertext_len", &self.data.len())
            .field("encryption", &self.encryption)
            .finish()
    }
}

/// Narrow host seam for the DWN operations the stores need.
///
/// Implementations route every operation through normal DWN admission and own
/// the `modulePath` key agreement; the stores never touch store tables.
pub trait AgentDwnClient: Send + Sync {
    /// The agent's own DID, used as a tenant fallback.
    fn agent_did(&self) -> Option<&str>;

    /// Queries installed modules by module URI.
    fn modules_query<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
    ) -> StoreFuture<'a, Result<ModulesQueryReply, StoreError>>;

    /// Installs a module definition, injecting key agreement when required.
    fn modules_configure<'a>(
        &'a self,
        tenant: &'a str,
        definition: Definition,
    ) -> StoreFuture<'a, Result<DwnStatus, StoreError>>;

    /// Submits a signed `RecordsWrite`.
    fn records_write<'a>(
        &'a self,
        request: RecordsWriteRequest,
    ) -> StoreFuture<'a, Result<RecordsWriteReply, StoreError>>;

    /// Submits a `RecordsRead` by record ID.
    ///
    /// Implementations must return only admission-verified records whose
    /// author matches `tenant`; a read of another tenant's record must not
    /// be surfaced.
    fn records_read<'a>(
        &'a self,
        tenant: &'a str,
        record_id: &'a str,
    ) -> StoreFuture<'a, Result<RecordsReadReply, StoreError>>;

    /// Submits a `RecordsQuery`.
    ///
    /// Implementations must return only admission-verified records whose
    /// author matches `tenant`; entries authored by another tenant must not
    /// be surfaced.
    fn records_query<'a>(
        &'a self,
        tenant: &'a str,
        filter: RecordsFilter,
    ) -> StoreFuture<'a, Result<RecordsQueryReply, StoreError>>;

    /// Submits a signed `RecordsDelete`.
    fn records_delete<'a>(
        &'a self,
        tenant: &'a str,
        record_id: &'a str,
    ) -> StoreFuture<'a, Result<DwnStatus, StoreError>>;

    /// Encrypts payload bytes for one owner `modulePath`.
    fn encrypt_module_path<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
        module_path: &'a str,
        plaintext: Vec<u8>,
    ) -> StoreFuture<'a, Result<EncryptedPayload, StoreError>>;

    /// Decrypts payload bytes for one owner `modulePath`.
    fn decrypt_module_path<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
        module_path: &'a str,
        encryption: &'a EncryptionEnvelope,
        ciphertext: &'a [u8],
    ) -> StoreFuture<'a, Result<Vec<u8>, StoreError>>;
}

/// Resolves the store tenant: explicit tenant, then agent DID, then the
/// caller-supplied identifier.
pub fn resolve_tenant(
    tenant: Option<&str>,
    agent_did: Option<&str>,
    id: Option<&str>,
) -> Result<String, StoreError> {
    tenant
        .filter(|tenant| !tenant.is_empty())
        .or_else(|| agent_did.filter(|did| !did.is_empty()))
        .or_else(|| id.filter(|id| !id.is_empty()))
        .map(ToString::to_string)
        .ok_or(StoreError::TenantUnresolved)
}

fn partition_key(tenant: &str, id: &str) -> String {
    format!("{tenant}{TENANT_SEPARATOR}{id}")
}

/// In-memory `AgentDataStore` for ephemeral agents and tests.
#[derive(Clone)]
pub struct InMemoryDataStore<T> {
    entries: Arc<Mutex<BTreeMap<String, T>>>,
}

impl<T> Default for InMemoryDataStore<T> {
    fn default() -> Self {
        Self {
            entries: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

impl<T> InMemoryDataStore<T>
where
    T: StoredObject,
{
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, T>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T> AgentDataStore<T> for InMemoryDataStore<T>
where
    T: StoredObject,
{
    fn set<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
        data: T,
        options: SetOptions,
    ) -> StoreFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            data.validate_for_write()?;
            let tenant = resolve_tenant(tenant, None, Some(id))?;
            let key = partition_key(&tenant, id);
            let mut entries = self.lock();
            if options.update_existing {
                if !entries.contains_key(&key) {
                    return Err(StoreError::MissingEntry {
                        store: T::STORE_NAME,
                        id: id.to_string(),
                    });
                }
            } else if options.prevent_duplicates && entries.contains_key(&key) {
                return Err(StoreError::DuplicateEntry {
                    store: T::STORE_NAME,
                    id: id.to_string(),
                });
            }
            entries.insert(key, data);
            Ok(())
        })
    }

    fn get<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
        _use_cache: bool,
    ) -> StoreFuture<'a, Result<Option<T>, StoreError>> {
        Box::pin(async move {
            let tenant = resolve_tenant(tenant, None, Some(id))?;
            Ok(self.lock().get(&partition_key(&tenant, id)).cloned())
        })
    }

    fn list<'a>(&'a self, tenant: Option<&'a str>) -> StoreFuture<'a, Result<Vec<T>, StoreError>> {
        Box::pin(async move {
            let tenant = resolve_tenant(tenant, None, None)?;
            let prefix = format!("{tenant}{TENANT_SEPARATOR}");
            Ok(self
                .lock()
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
                .map(|(_, value)| value.clone())
                .collect())
        })
    }

    fn delete<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
    ) -> StoreFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let tenant = resolve_tenant(tenant, None, Some(id))?;
            Ok(self.lock().remove(&partition_key(&tenant, id)).is_some())
        })
    }

    fn clear_caches(&self) {
        // The entries are primary data, not a cache; there is nothing to evict.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_tenant_in_priority_order() {
        assert_eq!(
            resolve_tenant(
                Some("did:example:a"),
                Some("did:example:b"),
                Some("did:example:c")
            )
            .unwrap(),
            "did:example:a"
        );
        assert_eq!(
            resolve_tenant(None, Some("did:example:b"), Some("did:example:c")).unwrap(),
            "did:example:b"
        );
        assert_eq!(
            resolve_tenant(None, None, Some("did:example:c")).unwrap(),
            "did:example:c"
        );
        assert!(matches!(
            resolve_tenant(None, None, None),
            Err(StoreError::TenantUnresolved)
        ));
    }

    #[test]
    fn validates_serialized_store_objects() {
        assert!(is_portable_did(&serde_json::json!({
            "uri": "did:example:alice",
            "document": {"id": "did:example:alice"},
            "metadata": {}
        })));
        assert!(!is_portable_did(&serde_json::json!({
            "uri": "",
            "document": {"id": "did:example:alice"},
            "metadata": {}
        })));
        assert!(is_identity_metadata(&serde_json::json!({"name": "Alice"})));
        assert!(!is_identity_metadata(
            &serde_json::json!({"uri": "did:example:a"})
        ));
        assert!(is_private_jwk(
            &serde_json::json!({"kty": "OKP", "d": "secret"})
        ));
        assert!(!is_private_jwk(&serde_json::json!({"kty": "OKP"})));
    }

    #[test]
    fn encrypted_payload_debug_redacts_ciphertext() {
        let payload = EncryptedPayload {
            data: vec![0xde, 0xad, 0xbe, 0xef],
            encryption: serde_json::from_value(serde_json::json!({
                "algorithm": "A256CTR",
                "initializationVector": "initialization",
                "keyEncryption": []
            }))
            .unwrap(),
        };

        let debug = format!("{payload:?}");
        assert!(debug.contains("ciphertext_len: 4"), "{debug}");
        assert!(!debug.contains("222"), "{debug}");
        assert!(!debug.contains("data:"), "{debug}");
    }
}

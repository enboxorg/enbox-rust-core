//! Generic DWN-backed store plus the native DWN adapter.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::Utc;
use dwn_rs_core::auth::Jws;
use dwn_rs_core::descriptors::records::Records;
use dwn_rs_core::descriptors::{
    DeleteDescriptor, Descriptor, MessageDescriptor, ModulesConfigureDescriptor,
    ModulesQueryDescriptor, ReadDescriptor, RecordsQueryDescriptor as QueryDescriptor,
    RecordsWriteDescriptor as WriteDescriptor,
};
use dwn_rs_core::fields::WriteFields;
use dwn_rs_core::filters::Records as RecordsFilter;
use dwn_rs_core::modules::Definition;
use dwn_rs_core::Fields;
use serde_json::{json, Value};

use crate::agent::{key_agreement_root_key_id, AgentIdentityError, AgentKeyManager, PortableDid};
use crate::auth::setup::inject_module_encryption;

use super::{
    partition_key, AgentDataStore, AgentDwnClient, DwnStatus, EncryptedPayload, ModulesQueryReply,
    RecordsQueryReply, RecordsReadReply, RecordsWriteReply, RecordsWriteRequest, SetOptions,
    StoreError, StoreFuture, StoreRecord, StoredObject, TENANT_SEPARATOR,
};

/// Object cache TTL: long enough to spare repeated reads, short enough that
/// plaintext key material does not linger.
const OBJECT_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const OBJECT_CACHE_MAX: usize = 100;
/// Record-ID index TTL. Identifiers are immutable, so this is deliberately long.
const INDEX_CACHE_TTL: Duration = Duration::from_secs(21 * 24 * 60 * 60);
const INDEX_CACHE_MAX: usize = 1_000;
/// Module-initialization TTL, so reinstalls and tenant clears are re-detected.
const MODULE_CACHE_TTL: Duration = Duration::from_secs(60 * 60);
const MODULE_CACHE_MAX: usize = 1_000;

/// Non-authoritative bounded TTL cache.
struct TtlCache<V> {
    ttl: Duration,
    max: usize,
    entries: Mutex<BTreeMap<String, (Instant, V)>>,
}

impl<V: Clone> TtlCache<V> {
    fn new(ttl: Duration, max: usize) -> Self {
        Self {
            ttl,
            max,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, (Instant, V)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, key: &str) -> Option<V> {
        let mut entries = self.lock();
        match entries.get(key) {
            Some((expires_at, value)) if *expires_at > Instant::now() => Some(value.clone()),
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    fn insert(&self, key: String, value: V) {
        let now = Instant::now();
        let mut entries = self.lock();
        entries.retain(|_, (expires_at, _)| *expires_at > now);
        if entries.len() >= self.max {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, (expires_at, _))| *expires_at)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(key, (now + self.ttl, value));
    }

    fn remove(&self, key: &str) {
        self.lock().remove(key);
    }

    fn clear_prefix(&self, prefix: &str) {
        self.lock().retain(|key, _| !key.starts_with(prefix));
    }

    fn clear(&self) {
        self.lock().clear();
    }
}

/// Generic DWN-backed store.
///
/// The in-memory index and object cache are accelerators only; every read that
/// misses falls back to a DWN query and every mutation goes through DWN
/// admission.
pub struct DwnDataStore<T: StoredObject> {
    client: Arc<dyn AgentDwnClient>,
    objects: TtlCache<T>,
    index: TtlCache<String>,
    modules: TtlCache<()>,
}

impl<T: StoredObject> DwnDataStore<T> {
    /// Creates a store over `client`.
    pub fn new(client: Arc<dyn AgentDwnClient>) -> Self {
        Self {
            client,
            objects: TtlCache::new(OBJECT_CACHE_TTL, OBJECT_CACHE_MAX),
            index: TtlCache::new(INDEX_CACHE_TTL, INDEX_CACHE_MAX),
            modules: TtlCache::new(MODULE_CACHE_TTL, MODULE_CACHE_MAX),
        }
    }

    /// The client this store submits messages through.
    pub fn client(&self) -> &Arc<dyn AgentDwnClient> {
        &self.client
    }

    async fn resolve_tenant(
        &self,
        tenant: Option<&str>,
        id: Option<&str>,
    ) -> Result<String, StoreError> {
        super::resolve_tenant(tenant, self.client.agent_did(), id)
    }

    async fn lookup_record_id(&self, tenant: &str, id: &str) -> Result<Option<String>, StoreError> {
        let key = partition_key(tenant, id);
        if let Some(record_id) = self.index.get(&key) {
            return Ok(Some(record_id));
        }
        self.query_all(tenant).await?;
        Ok(self.index.get(&key))
    }

    async fn existing_record(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<StoreRecord>, StoreError> {
        let Some(record_id) = self.lookup_record_id(tenant, id).await? else {
            return Ok(None);
        };
        let reply = self.client.records_read(tenant, &record_id).await?;
        if !reply.status.is_success() {
            return Err(StoreError::Read(super::DwnDataStoreReadError {
                store: T::STORE_NAME,
                target: record_id,
                code: reply.status.code,
                detail: reply.status.detail,
            }));
        }
        Ok(reply.record)
    }

    /// Rebuilds the tenant's index and object cache from DWN state.
    // Covers: DWN-REC-001
    async fn query_all(&self, tenant: &str) -> Result<Vec<T>, StoreError> {
        let filter = RecordsFilter {
            module: Some(T::module_definition().module),
            module_path: Some(T::module_path().to_string()),
            schema: Some(T::schema().to_string()),
            data_format: Some(T::data_format().to_string()),
            ..Default::default()
        };
        let reply = self.client.records_query(tenant, filter).await?;
        if reply.status.code != 200 {
            // A failed query must not erase the last successfully built index.
            return Err(StoreError::Read(super::DwnDataStoreReadError {
                store: T::STORE_NAME,
                target: T::module_definition().module,
                code: reply.status.code,
                detail: reply.status.detail,
            }));
        }

        let prefix = format!("{tenant}{TENANT_SEPARATOR}");
        self.index.clear_prefix(&prefix);

        let mut stored = Vec::with_capacity(reply.entries.len());
        for record in reply.entries {
            let record_id = record.record_id.clone();
            let Some(object) = self.read_stored_object(tenant, record).await? else {
                continue;
            };
            let id = object.stored_object_id()?;
            self.index.insert(partition_key(tenant, &id), record_id);
            stored.push(object);
        }
        Ok(stored)
    }

    /// Reads and validates one record into its store object.
    ///
    /// The stored bytes are verified against the descriptor `dataCid` before
    /// any decryption, and a `RecordsRead` fallback must agree on both record
    /// ID and `dataCid`.
    async fn read_stored_object(
        &self,
        tenant: &str,
        mut record: StoreRecord,
    ) -> Result<Option<T>, StoreError> {
        if record.data.is_none() {
            let reply = self.client.records_read(tenant, &record.record_id).await?;
            if !reply.status.is_success() {
                return Err(StoreError::Read(super::DwnDataStoreReadError {
                    store: T::STORE_NAME,
                    target: record.record_id,
                    code: reply.status.code,
                    detail: reply.status.detail,
                }));
            }
            let Some(read) = reply.record else {
                return Err(StoreError::InvalidData {
                    store: T::STORE_NAME,
                    detail: format!("DWN read succeeded without data for: {}", record.record_id),
                });
            };
            if read.record_id != record.record_id || read.data_cid != record.data_cid {
                return Err(StoreError::InvalidData {
                    store: T::STORE_NAME,
                    detail: format!(
                        "Stored data changed while reading record: {}",
                        record.record_id
                    ),
                });
            }
            record.data = read.data;
            record.encryption = read.encryption;
        }

        let Some(bytes) = record.data else {
            return Ok(None);
        };
        let actual_cid = dwn_rs_core::cid::generate_dag_pb_cid_from_bytes(&bytes).to_string();
        if actual_cid != record.data_cid {
            return Err(StoreError::InvalidData {
                store: T::STORE_NAME,
                detail: format!("Stored data CID mismatch for record: {}", record.record_id),
            });
        }

        let plaintext = if T::ENCRYPTED {
            let Some(encryption) = record.encryption.as_ref() else {
                return Err(StoreError::InvalidData {
                    store: T::STORE_NAME,
                    detail: format!(
                        "Encrypted store record has no encryption envelope: {}",
                        record.record_id
                    ),
                });
            };
            self.client
                .decrypt_module_path(
                    tenant,
                    &T::module_definition().module,
                    T::module_path(),
                    encryption,
                    &bytes,
                )
                .await?
        } else {
            bytes
        };

        let Ok(value) = serde_json::from_slice::<Value>(&plaintext) else {
            return Ok(None);
        };
        if !T::is_stored_object(&value) {
            return Ok(None);
        }
        Ok(serde_json::from_value(value).ok())
    }

    async fn get_record(
        &self,
        tenant: &str,
        record_id: &str,
        use_cache: bool,
    ) -> Result<Option<T>, StoreError> {
        if use_cache {
            if let Some(object) = self.objects.get(&partition_key(tenant, record_id)) {
                return Ok(Some(object));
            }
        }

        let reply = self.client.records_read(tenant, record_id).await?;
        if reply.status.code != 200 {
            return Err(StoreError::Read(super::DwnDataStoreReadError {
                store: T::STORE_NAME,
                target: record_id.to_string(),
                code: reply.status.code,
                detail: reply.status.detail,
            }));
        }
        let Some(record) = reply.record else {
            return Err(StoreError::InvalidData {
                store: T::STORE_NAME,
                detail: format!("DWN read succeeded without data for: {record_id}"),
            });
        };

        let Some(object) = self.read_stored_object(tenant, record).await? else {
            return Ok(None);
        };
        if use_cache {
            self.objects
                .insert(partition_key(tenant, record_id), object.clone());
        }
        Ok(Some(object))
    }

    /// Initializes the store module for the tenant, installing it when absent.
    pub async fn initialize(&self, tenant: Option<&str>) -> Result<(), StoreError> {
        let tenant = self.resolve_tenant(tenant, None).await?;
        if self.modules.get(&tenant).is_some() {
            return Ok(());
        }

        let definition = T::module_definition();
        let reply = self
            .client
            .modules_query(&tenant, &definition.module)
            .await?;
        if reply.status.code != 200 {
            return Err(StoreError::ModulesQueryFailed {
                store: T::STORE_NAME,
                code: reply.status.code,
                detail: reply.status.detail,
            });
        }

        if reply.entries.is_empty() {
            let status = self.client.modules_configure(&tenant, definition).await?;
            if status.code != 202 {
                return Err(StoreError::ModulesConfigureFailed {
                    store: T::STORE_NAME,
                    code: status.code,
                    detail: status.detail,
                });
            }
        }

        self.modules.insert(tenant, ());
        Ok(())
    }
}

impl<T: StoredObject> AgentDataStore<T> for DwnDataStore<T> {
    fn set<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
        data: T,
        options: SetOptions,
    ) -> StoreFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            data.validate_for_write()?;
            let tenant = self.resolve_tenant(tenant, Some(id)).await?;
            self.initialize(Some(&tenant)).await?;

            let mut record_id = None;
            let mut date_created = None;
            if options.update_existing {
                let Some(existing) = self.existing_record(&tenant, id).await? else {
                    return Err(StoreError::MissingEntry {
                        store: T::STORE_NAME,
                        id: id.to_string(),
                    });
                };
                // Covers: DWN-REC-002
                record_id = Some(existing.record_id);
                date_created = Some(existing.date_created);
            } else if options.prevent_duplicates
                && self.lookup_record_id(&tenant, id).await?.is_some()
            {
                return Err(StoreError::DuplicateEntry {
                    store: T::STORE_NAME,
                    id: id.to_string(),
                });
            }

            let plaintext = serde_json::to_vec(&data).map_err(|error| StoreError::InvalidData {
                store: T::STORE_NAME,
                detail: error.to_string(),
            })?;
            let (payload, encryption) = if T::ENCRYPTED {
                let encrypted = self
                    .client
                    .encrypt_module_path(
                        &tenant,
                        &T::module_definition().module,
                        T::module_path(),
                        plaintext,
                    )
                    .await?;
                (encrypted.data, Some(encrypted.encryption))
            } else {
                (plaintext, None)
            };

            // Covers: DWN-AUTH-006
            let reply = self
                .client
                .records_write(RecordsWriteRequest {
                    tenant: tenant.clone(),
                    record_id,
                    date_created,
                    module: T::module_definition().module,
                    module_path: T::module_path().to_string(),
                    schema: T::schema().to_string(),
                    data_format: T::data_format().to_string(),
                    data: payload,
                    encryption,
                })
                .await?;
            if reply.status.code != 202 {
                return Err(StoreError::WriteFailed {
                    store: T::STORE_NAME,
                    id: id.to_string(),
                    code: reply.status.code,
                    detail: reply.status.detail,
                });
            }
            let Some(record_id) = reply.record_id else {
                return Err(StoreError::InvalidData {
                    store: T::STORE_NAME,
                    detail: format!("DWN write succeeded without a record ID for: {id}"),
                });
            };

            self.index
                .insert(partition_key(&tenant, id), record_id.clone());
            if options.use_cache {
                self.objects
                    .insert(partition_key(&tenant, &record_id), data);
            }
            Ok(())
        })
    }

    fn get<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
        use_cache: bool,
    ) -> StoreFuture<'a, Result<Option<T>, StoreError>> {
        Box::pin(async move {
            let tenant = self.resolve_tenant(tenant, Some(id)).await?;
            let Some(record_id) = self.lookup_record_id(&tenant, id).await? else {
                return Ok(None);
            };
            self.get_record(&tenant, &record_id, use_cache).await
        })
    }

    fn list<'a>(&'a self, tenant: Option<&'a str>) -> StoreFuture<'a, Result<Vec<T>, StoreError>> {
        Box::pin(async move {
            let tenant = self.resolve_tenant(tenant, None).await?;
            self.query_all(&tenant).await
        })
    }

    fn delete<'a>(
        &'a self,
        tenant: Option<&'a str>,
        id: &'a str,
    ) -> StoreFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let tenant = self.resolve_tenant(tenant, Some(id)).await?;
            let Some(record_id) = self.lookup_record_id(&tenant, id).await? else {
                return Ok(false);
            };
            // Covers: DWN-AUTH-006
            let status = self.client.records_delete(&tenant, &record_id).await?;
            if status.code != 202 {
                return Err(StoreError::DeleteFailed {
                    store: T::STORE_NAME,
                    id: id.to_string(),
                    code: status.code,
                    detail: status.detail,
                });
            }
            self.index.remove(&partition_key(&tenant, id));
            self.objects.remove(&partition_key(&tenant, &record_id));
            Ok(true)
        })
    }

    // Covers: DWN-PROTO-006
    fn clear_caches(&self) {
        self.objects.clear();
        self.index.clear();
        self.modules.clear();
    }
}

/// Consent-free DWN message submission seam. Implemented for native `Dwn`.
pub trait StoreDwnProcessor: Send + Sync {
    /// Submits one message to the DWN, with optional record data.
    fn process<'a>(
        &'a self,
        tenant: &'a str,
        message: Value,
        data: Option<Vec<u8>>,
    ) -> StoreFuture<'a, Result<dwn_rs_core::Response<dwn_rs_core::Reply>, StoreError>>;
}

impl<MS, DS, SI, EL, RTS, RFR, G> StoreDwnProcessor
    for dwn_rs_core::Dwn<MS, DS, SI, EL, RTS, RFR, (), G>
where
    G: dwn_rs_core::TenantGate + 'static,
    Self: Send + Sync,
{
    fn process<'a>(
        &'a self,
        tenant: &'a str,
        message: Value,
        data: Option<Vec<u8>>,
    ) -> StoreFuture<'a, Result<dwn_rs_core::Response<dwn_rs_core::Reply>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .process_message_with_data(tenant, message, data.map(bytes::Bytes::from))
                .await)
        })
    }
}

/// Pre-serialized DWN authorization payload handed to a [`StoreDwnSigner`].
///
/// The payload carries record IDs and CIDs as strings, matching the wire
/// shape the DWN verifier parses.
#[derive(Clone)]
pub struct StoreSigningPayload {
    bytes: Vec<u8>,
}

impl StoreSigningPayload {
    /// Builds the generic payload carrying only the descriptor CID.
    pub fn generic(descriptor_cid: impl Into<String>) -> Self {
        Self::from_value(json!({ "descriptorCid": descriptor_cid.into() }))
    }

    /// Builds a `RecordsWrite` payload bound to the record, context, and
    /// optional encryption envelope.
    pub fn records_write(
        descriptor_cid: impl Into<String>,
        record_id: impl Into<String>,
        context_id: impl Into<String>,
        encryption_cid: Option<String>,
    ) -> Self {
        let mut value = json!({
            "descriptorCid": descriptor_cid.into(),
            "recordId": record_id.into(),
            "contextId": context_id.into(),
        });
        if let Some(encryption_cid) = encryption_cid {
            value["encryptionCid"] = Value::String(encryption_cid);
        }
        Self::from_value(value)
    }

    fn from_value(value: Value) -> Self {
        Self {
            bytes: serde_json::to_vec(&value).expect("signing payload must serialize"),
        }
    }
}

impl ssi_jws::JwsPayload for StoreSigningPayload {
    fn payload_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.bytes)
    }
}

/// Signs one DWN authorization payload for `tenant`.
pub trait StoreDwnSigner: Send + Sync {
    /// Signs a payload built by the client.
    fn sign<'a>(
        &'a self,
        tenant: &'a str,
        payload: StoreSigningPayload,
    ) -> StoreFuture<'a, Result<Jws, StoreError>>;
}

/// Resolves the portable DID whose key agreement owns tenant-module encryption.
pub trait StoreTenantDids: Send + Sync {
    /// Returns the tenant's portable DID when known.
    fn portable_did(&self, tenant: &str) -> Option<PortableDid>;
}

impl StoreTenantDids for BTreeMap<String, PortableDid> {
    fn portable_did(&self, tenant: &str) -> Option<PortableDid> {
        self.get(tenant).cloned()
    }
}

/// Concrete store client over a native DWN plus the agent key manager.
pub struct NativeDwnStoreClient {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<dyn StoreDwnSigner>,
    key_manager: Arc<dyn AgentKeyManager>,
    tenant_dids: Arc<dyn StoreTenantDids>,
    agent_did: Option<String>,
}

impl NativeDwnStoreClient {
    /// Wires the processor, signer, key manager, and tenant DID source.
    pub fn new(
        processor: Arc<dyn StoreDwnProcessor>,
        signer: Arc<dyn StoreDwnSigner>,
        key_manager: Arc<dyn AgentKeyManager>,
        tenant_dids: Arc<dyn StoreTenantDids>,
    ) -> Self {
        Self {
            processor,
            signer,
            key_manager,
            tenant_dids,
            agent_did: None,
        }
    }

    /// Sets the agent's own DID, used as a tenant fallback.
    pub fn with_agent_did(mut self, agent_did: impl Into<String>) -> Self {
        self.agent_did = Some(agent_did.into());
        self
    }

    fn client_error(error: impl std::fmt::Display) -> StoreError {
        StoreError::Client(error.to_string())
    }

    fn tenant_did(&self, tenant: &str) -> Result<PortableDid, StoreError> {
        self.tenant_dids
            .portable_did(tenant)
            .ok_or_else(|| StoreError::Client(format!("tenant DID document not found: {tenant}")))
    }

    fn derivation_path(module: &str, module_path: &str) -> Vec<String> {
        let mut path = vec!["modulePath".to_string(), module.to_string()];
        path.extend(
            module_path
                .split('/')
                .filter(|segment| !segment.is_empty())
                .map(ToString::to_string),
        );
        path
    }

    async fn root_key_id(&self, tenant: &str) -> Result<String, StoreError> {
        let did = self.tenant_did(tenant)?;
        key_agreement_root_key_id(
            &did,
            AgentIdentityError::module_agreement,
            AgentIdentityError::module_x25519,
        )
        .map_err(Self::client_error)
    }

    async fn submit(&self, tenant: &str, message: Value) -> Result<DwnStatus, StoreError> {
        let response = self.processor.process(tenant, message, None).await?;
        Ok(DwnStatus {
            code: response.status.code,
            detail: response.status.detail,
        })
    }

    async fn submit_with_data(
        &self,
        tenant: &str,
        message: Value,
        data: Vec<u8>,
    ) -> Result<DwnStatus, StoreError> {
        let response = self.processor.process(tenant, message, Some(data)).await?;
        Ok(DwnStatus {
            code: response.status.code,
            detail: response.status.detail,
        })
    }

    async fn submit_for_reply(
        &self,
        tenant: &str,
        message: Value,
    ) -> Result<dwn_rs_core::Response<dwn_rs_core::Reply>, StoreError> {
        self.processor.process(tenant, message, None).await
    }

    async fn submit_signed<D: MessageDescriptor>(
        &self,
        tenant: &str,
        descriptor: &D,
    ) -> Result<dwn_rs_core::Response<dwn_rs_core::Reply>, StoreError> {
        let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
        let signature = self.signer.sign(tenant, payload).await?;
        self.submit_for_reply(tenant, signed_message(descriptor, signature)?)
            .await
    }
}

fn entry_id(author: &str, descriptor: &WriteDescriptor) -> Result<String, StoreError> {
    let mut value = serde_json::to_value(descriptor).map_err(NativeDwnStoreClient::client_error)?;
    value
        .as_object_mut()
        .ok_or_else(|| StoreError::Client("descriptor must serialize to an object".to_string()))?
        .insert("author".to_string(), Value::String(author.to_string()));
    dwn_rs_core::cid::generate_cid_from_json(&value)
        .map(|cid| cid.to_string())
        .map_err(NativeDwnStoreClient::client_error)
}

fn signed_message<D: MessageDescriptor>(
    descriptor: &D,
    signature: Jws,
) -> Result<Value, StoreError> {
    let descriptor =
        serde_json::to_value(descriptor).map_err(NativeDwnStoreClient::client_error)?;
    Ok(json!({
        "descriptor": descriptor,
        "authorization": { "signature": signature },
    }))
}

fn write_parts(
    message: &dwn_rs_core::Message<Descriptor>,
) -> Option<(&WriteDescriptor, &WriteFields)> {
    let Descriptor::Records(records) = &message.descriptor else {
        return None;
    };
    let Records::Write(descriptor) = records.as_ref() else {
        return None;
    };
    let Fields::Write(fields) = &message.fields else {
        return None;
    };
    Some((descriptor, fields))
}

fn decode_data(encoded: Option<&str>) -> Option<Vec<u8>> {
    encoded.and_then(|encoded| base64url.decode(encoded).ok())
}

fn record_from_write(
    message: &dwn_rs_core::Message<Descriptor>,
    encoded_data: Option<&str>,
) -> Option<StoreRecord> {
    let (descriptor, fields) = write_parts(message)?;
    Some(StoreRecord {
        record_id: fields.record_id.clone()?,
        data_cid: descriptor.data_cid.clone(),
        date_created: descriptor.date_created,
        encryption: fields.encryption.clone(),
        data: decode_data(encoded_data),
    })
}

impl AgentDwnClient for NativeDwnStoreClient {
    fn agent_did(&self) -> Option<&str> {
        self.agent_did.as_deref()
    }

    fn modules_query<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
    ) -> StoreFuture<'a, Result<ModulesQueryReply, StoreError>> {
        Box::pin(async move {
            let descriptor = ModulesQueryDescriptor {
                message_timestamp: Utc::now(),
                filter: Some(dwn_rs_core::descriptors::modules::QueryFilter {
                    module: Some(module.to_string()),
                    recipient: None,
                }),
                permission_grant_id: None,
            };
            let response = self.submit_signed(tenant, &descriptor).await?;
            let entries = match response.reply {
                dwn_rs_core::Reply::ModulesQuery(query) => query
                    .entries
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|message| match &message.descriptor {
                        Descriptor::Modules(modules) => match modules.as_ref() {
                            dwn_rs_core::descriptors::modules::Modules::Configure(configure) => {
                                Some(configure.definition.clone())
                            }
                            _ => None,
                        },
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            Ok(ModulesQueryReply {
                status: DwnStatus {
                    code: response.status.code,
                    detail: response.status.detail,
                },
                entries,
            })
        })
    }

    fn modules_configure<'a>(
        &'a self,
        tenant: &'a str,
        definition: Definition,
    ) -> StoreFuture<'a, Result<DwnStatus, StoreError>> {
        Box::pin(async move {
            let definition = if definition.requires_encryption() {
                let did = self.tenant_did(tenant)?;
                inject_module_encryption(&definition, &self.key_manager, &did)
                    .await
                    .map_err(Self::client_error)?
            } else {
                definition
            };
            let descriptor = ModulesConfigureDescriptor {
                message_timestamp: Utc::now(),
                definition,
                permission_grant_id: None,
            };
            let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
            let signature = self.signer.sign(tenant, payload).await?;
            let message = json!({
                "descriptor": serde_json::to_value(&descriptor)
                    .map_err(Self::client_error)?,
                "authorization": { "signature": signature },
            });
            self.submit(tenant, message).await
        })
    }

    fn records_write<'a>(
        &'a self,
        request: RecordsWriteRequest,
    ) -> StoreFuture<'a, Result<RecordsWriteReply, StoreError>> {
        Box::pin(async move {
            let now = Utc::now();
            let descriptor = WriteDescriptor {
                module: request.module.clone(),
                module_path: request.module_path.clone(),
                recipient: None,
                schema: Some(request.schema),
                tags: None,
                parent_id: None,
                data_cid: dwn_rs_core::cid::generate_dag_pb_cid_from_bytes(&request.data)
                    .to_string(),
                data_size: request.data.len() as u64,
                date_created: request.date_created.unwrap_or(now),
                message_timestamp: now,
                published: None,
                date_published: None,
                data_format: request.data_format,
                permission_grant_id: None,
                squash: None,
            };
            let record_id = match request.record_id {
                Some(record_id) => record_id,
                None => entry_id(&request.tenant, &descriptor)?,
            };
            let encryption_cid = request.encryption.as_ref().map(|encryption| {
                dwn_rs_core::cid::generate_cid_from_serialized(encryption)
                    .map(|cid| cid.to_string())
            });
            let encryption_cid = encryption_cid.transpose().map_err(Self::client_error)?;
            let payload = StoreSigningPayload::records_write(
                descriptor.cid().to_string(),
                record_id.clone(),
                record_id.clone(),
                encryption_cid,
            );
            let signature = self.signer.sign(&request.tenant, payload).await?;

            let fields = WriteFields {
                authorization: dwn_rs_core::auth::Authorization {
                    signature,
                    ..Default::default()
                },
                record_id: Some(record_id.clone()),
                context_id: Some(record_id.clone()),
                encryption: request.encryption,
                attestation: None,
                encoded_data: None,
            };
            let message = dwn_rs_core::Message::new(
                Descriptor::Records(Box::new(Records::Write(Box::new(descriptor)))),
                Fields::Write(fields),
            )
            .map_err(Self::client_error)?;
            let message = serde_json::to_value(&message).map_err(Self::client_error)?;

            let status = self
                .submit_with_data(&request.tenant, message, request.data)
                .await?;
            Ok(RecordsWriteReply {
                record_id: (status.code == 202).then_some(record_id),
                status,
            })
        })
    }

    fn records_read<'a>(
        &'a self,
        tenant: &'a str,
        record_id: &'a str,
    ) -> StoreFuture<'a, Result<RecordsReadReply, StoreError>> {
        Box::pin(async move {
            let descriptor = ReadDescriptor {
                message_timestamp: Utc::now(),
                filter: dwn_rs_core::filters::Records {
                    record_id: Some(record_id.to_string()),
                    ..Default::default()
                },
                permission_grant_id: None,
                date_sort: None,
                include_replication_support: None,
            };
            let response = self.submit_signed(tenant, &descriptor).await?;
            let record = match &response.reply {
                dwn_rs_core::Reply::RecordsRead(read) => read.entry.as_ref().and_then(|entry| {
                    entry.records_write.as_ref().and_then(|message| {
                        record_from_write(message, entry.encoded_data.as_deref())
                    })
                }),
                _ => None,
            };
            Ok(RecordsReadReply {
                status: DwnStatus {
                    code: response.status.code,
                    detail: response.status.detail,
                },
                record,
            })
        })
    }

    fn records_query<'a>(
        &'a self,
        tenant: &'a str,
        filter: RecordsFilter,
    ) -> StoreFuture<'a, Result<RecordsQueryReply, StoreError>> {
        Box::pin(async move {
            let descriptor = QueryDescriptor {
                message_timestamp: Utc::now(),
                filter,
                pagination: None,
                permission_grant_id: None,
                date_sort: None,
            };
            let response = self.submit_signed(tenant, &descriptor).await?;
            let entries = match &response.reply {
                dwn_rs_core::Reply::RecordsQuery(query) => query
                    .entries
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|entry| {
                        record_from_write(&entry.message, entry.encoded_data.as_deref())
                    })
                    .collect(),
                _ => Vec::new(),
            };
            Ok(RecordsQueryReply {
                status: DwnStatus {
                    code: response.status.code,
                    detail: response.status.detail,
                },
                entries,
            })
        })
    }

    fn records_delete<'a>(
        &'a self,
        tenant: &'a str,
        record_id: &'a str,
    ) -> StoreFuture<'a, Result<DwnStatus, StoreError>> {
        Box::pin(async move {
            let descriptor = DeleteDescriptor {
                message_timestamp: Utc::now(),
                permission_grant_id: None,
                record_id: record_id.to_string(),
                prune: false,
            };
            let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
            let signature = self.signer.sign(tenant, payload).await?;
            let message = json!({
                "descriptor": serde_json::to_value(&descriptor)
                    .map_err(Self::client_error)?,
                "authorization": { "signature": signature },
            });
            self.submit(tenant, message).await
        })
    }

    fn encrypt_module_path<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
        module_path: &'a str,
        plaintext: Vec<u8>,
    ) -> StoreFuture<'a, Result<EncryptedPayload, StoreError>> {
        Box::pin(async move {
            let root_key_id = self.root_key_id(tenant).await?;
            let path = Self::derivation_path(module, module_path);
            let public_key = self
                .key_manager
                .derive_public_jwk(&root_key_id, path)
                .await
                .map_err(Self::client_error)?;
            let key_id = public_key.thumbprint().map_err(Self::client_error)?;
            let mut key = vec![0_u8; 32];
            let mut iv = vec![0_u8; 16];
            getrandom::fill(&mut key).map_err(Self::client_error)?;
            getrandom::fill(&mut iv).map_err(Self::client_error)?;

            let encryption = dwn_rs_core::encryption::EncryptionEnvelope::build_encryption(
                &dwn_rs_core::encryption::EncryptionInput {
                    algorithm: None,
                    key: key.clone(),
                    initialization_vector: iv.clone(),
                    key_encryption_inputs: vec![
                        dwn_rs_core::encryption::KeyEncryptionInput::ModulePath {
                            algorithm:
                                dwn_rs_core::encryption::KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                            key_id,
                            public_key,
                        },
                    ],
                },
            )
            .map_err(Self::client_error)?;
            let data =
                dwn_rs_core::encryption::EncryptionEnvelope::ctr_encrypt(&key, &iv, &plaintext)
                    .map_err(Self::client_error)?;
            Ok(EncryptedPayload { data, encryption })
        })
    }

    fn decrypt_module_path<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
        module_path: &'a str,
        encryption: &'a dwn_rs_core::encryption::EncryptionEnvelope,
        ciphertext: &'a [u8],
    ) -> StoreFuture<'a, Result<Vec<u8>, StoreError>> {
        Box::pin(async move {
            let root_key_id = self.root_key_id(tenant).await?;
            let path = Self::derivation_path(module, module_path);
            let private_key = self
                .key_manager
                .derive_private_jwk(&root_key_id, path)
                .await
                .map_err(Self::client_error)?;
            encryption
                .decrypt(&private_key, ciphertext)
                .map_err(Self::client_error)
        })
    }
}

/// Ensures the concrete store client compiles against the crates it wires.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_path_includes_module_and_path() {
        assert_eq!(
            NativeDwnStoreClient::derivation_path("https://example.com/module", "privateJwk"),
            vec![
                "modulePath".to_string(),
                "https://example.com/module".to_string(),
                "privateJwk".to_string()
            ]
        );
    }

    #[test]
    fn write_parts_reject_non_write_messages() {
        let message = dwn_rs_core::Message::new(
            Descriptor::Records(Box::new(Records::Delete(Box::new(DeleteDescriptor {
                message_timestamp: Utc::now(),
                permission_grant_id: None,
                record_id: "record".to_string(),
                prune: false,
            })))),
            Fields::Authorization(Default::default()),
        )
        .unwrap();
        assert!(write_parts(&message).is_none());
    }

    #[test]
    fn deserializes_records_write_parts() {
        let timestamp: chrono::DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        let descriptor = WriteDescriptor {
            module: "https://identity.foundation/modules/web5/jwk-store".to_string(),
            module_path: "privateJwk".to_string(),
            recipient: None,
            schema: Some(super::super::PRIVATE_JWK_SCHEMA.to_string()),
            tags: None,
            parent_id: None,
            data_cid: dwn_rs_core::cid::generate_dag_pb_cid_from_bytes([]).to_string(),
            data_size: 0,
            date_created: timestamp,
            message_timestamp: timestamp,
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let message = dwn_rs_core::Message::new(
            Descriptor::Records(Box::new(Records::Write(Box::new(descriptor)))),
            Fields::Write(WriteFields {
                record_id: Some("record".to_string()),
                ..Default::default()
            }),
        )
        .unwrap();
        let record = record_from_write(&message, Some("aGVsbG8")).unwrap();
        assert_eq!(record.record_id, "record");
        assert_eq!(record.data.as_deref(), Some(b"hello".as_slice()));
    }
}

//! Generic Permissions API over signed DWN Records.
//!
//! Requests, grants, and revocations are ordinary signed Records in the
//! built-in Permissions module. This module constructs them, discovers them
//! through normal read admission, selects active grants for a requested
//! operation, and caches catalogs per connected/delegate DID pair.
//!
//! Selection is a candidate capability for the caller to invoke; it never
//! bypasses DWN admission or grants decryption capability.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dwn_rs_core::filters::{Filter, Records as RecordsFilter};
use dwn_rs_core::permissions::{
    message_signer, parse_permission_grant_record, parse_permission_request_record,
    PermissionGrant, PermissionGrantData, PermissionRequest, PermissionRequestData,
    PermissionRevocationData, PermissionScope, PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI,
    PERMISSIONS_REQUEST_PATH, PERMISSIONS_REVOCATION_PATH,
};
use dwn_rs_core::{Descriptor, Message, MessageKind};
use serde_json::Value;
use tokio::sync::watch;

use crate::agent::AgentClock;
use crate::stores::DwnStatus;

mod backend;

pub use self::backend::{NativePermissionBackend, PermissionRecordSigner};

/// Catalog lifetime. Current Enbox parity.
pub const PERMISSION_CATALOG_TTL: Duration = Duration::from_secs(60);
/// Maximum cached catalogs per service instance.
pub const PERMISSION_CATALOG_MAX: usize = 100;

/// Stable Permissions failure with a machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PermissionsError {
    #[error("PermissionGrantNotFound: {detail}")]
    GrantNotFound { detail: String },
    #[error("PermissionsReadFailed: {operation}: ({code}) {detail}")]
    ReadFailed {
        operation: &'static str,
        code: i32,
        detail: String,
    },
    #[error("PermissionsWriteFailed: {operation}: ({code}) {detail}")]
    WriteFailed {
        operation: &'static str,
        code: i32,
        detail: String,
    },
    #[error("PermissionsInvalidRecord: {operation}: {detail}")]
    InvalidRecord {
        operation: &'static str,
        detail: String,
    },
    #[error("PermissionsBackend: {operation}: {detail}")]
    Backend {
        operation: &'static str,
        detail: String,
    },
    #[error("PermissionsLockPoisoned: {detail}")]
    LockPoisoned { detail: String },
}

impl PermissionsError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::GrantNotFound { .. } => "PermissionGrantNotFound",
            Self::ReadFailed { .. } => "PermissionsReadFailed",
            Self::WriteFailed { .. } => "PermissionsWriteFailed",
            Self::InvalidRecord { .. } => "PermissionsInvalidRecord",
            Self::Backend { .. } => "PermissionsBackend",
            Self::LockPoisoned { .. } => "PermissionsLockPoisoned",
        }
    }
}

/// One signed, data-encoded RecordsWrite message.
#[derive(Clone, PartialEq)]
pub struct DataEncodedRecord {
    pub record_id: String,
    pub message: Value,
}

impl DataEncodedRecord {
    pub fn encoded_data(&self) -> Option<&str> {
        self.message.get("encodedData").and_then(Value::as_str)
    }

    pub fn to_message(&self) -> Result<Message<Descriptor>, PermissionsError> {
        serde_json::from_value(self.message.clone()).map_err(|error| {
            PermissionsError::InvalidRecord {
                operation: "decode record",
                detail: error.to_string(),
            }
        })
    }
}

impl fmt::Debug for DataEncodedRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataEncodedRecord")
            .field("record_id", &self.record_id)
            .field("message", &self.message)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PermissionRequestEntry {
    pub request: PermissionRequest,
    pub message: DataEncodedRecord,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PermissionGrantEntry {
    pub grant: PermissionGrant,
    pub message: DataEncodedRecord,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PermissionRevocationEntry {
    pub message: DataEncodedRecord,
}

/// A local or verified-remote permission-record query.
#[derive(Clone, Debug)]
pub struct PermissionQuery {
    pub author: String,
    pub target: String,
    pub filter: RecordsFilter,
    pub remote: bool,
}

/// A local or verified-remote permission-record read.
#[derive(Clone, Debug)]
pub struct PermissionRecordRead {
    pub author: String,
    pub target: String,
    pub filter: RecordsFilter,
    pub remote: bool,
}

/// A permission-record write.
#[derive(Clone, Debug)]
pub struct PermissionWrite {
    pub author: String,
    pub target: String,
    pub store: bool,
    pub recipient: Option<String>,
    pub module_path: String,
    pub tags: Option<dwn_rs_core::MapValue>,
    pub parent_context_id: Option<String>,
    pub data: Vec<u8>,
    pub permission_grant_id: Option<String>,
    /// Signer override for a delegated revocation.
    pub signer_did: Option<String>,
    pub date_created: DateTime<Utc>,
    pub message_timestamp: DateTime<Utc>,
}

/// A signed write artifact and the status of its submission.
#[derive(Clone, Debug)]
pub struct PermissionWriteOutcome {
    pub record: DataEncodedRecord,
    pub status: DwnStatus,
}

pub type PermissionFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, PermissionsError>> + Send + 'a>>;

/// The permission-record transport and admission boundary.
///
/// Implementations route writes through normal DWN processing, return only
/// admission-visible reads, and verify remote replies before returning them.
pub trait PermissionRecordBackend: Send + Sync {
    fn query<'a>(
        &'a self,
        request: PermissionQuery,
    ) -> PermissionFuture<'a, Vec<DataEncodedRecord>>;

    fn read<'a>(
        &'a self,
        request: PermissionRecordRead,
    ) -> PermissionFuture<'a, Option<DataEncodedRecord>>;

    fn write<'a>(
        &'a self,
        request: PermissionWrite,
    ) -> PermissionFuture<'a, PermissionWriteOutcome>;
}

#[derive(Debug, Clone, Default)]
pub struct CreateRequestParams {
    pub store: bool,
    pub author: String,
    pub description: Option<String>,
    pub scope: Option<PermissionScope>,
    pub delegated: bool,
}

#[derive(Clone, Debug)]
pub struct CreateGrantParams {
    pub store: bool,
    pub request_id: Option<String>,
    pub author: String,
    pub description: Option<String>,
    pub date_expires: DateTime<Utc>,
    pub granted_to: String,
    pub scope: PermissionScope,
    pub delegated: bool,
    pub connect_session: Option<dwn_rs_core::permissions::ConnectSessionMetadata>,
}

#[derive(Clone, Debug)]
pub struct CreateRevocationParams {
    pub store: bool,
    pub author: String,
    pub grant: PermissionGrant,
    pub description: Option<String>,
    pub grantee_did: Option<String>,
    pub permission_grant_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct FetchGrantsParams {
    pub author: String,
    pub target: String,
    pub grantee: Option<String>,
    pub grantor: Option<String>,
    pub module: Option<String>,
    pub remote: bool,
    pub check_revoked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct FetchRequestsParams {
    pub author: String,
    pub target: String,
    pub module: Option<String>,
    pub remote: bool,
}

#[derive(Clone, Debug, Default)]
pub struct IsGrantRevokedParams {
    pub author: String,
    pub target: String,
    pub grant_record_id: String,
    pub remote: bool,
}

#[derive(Clone, Debug)]
pub struct GetPermissionParams {
    pub connected_did: String,
    pub delegate_did: String,
    pub message_type: MessageKind,
    pub module: Option<String>,
    pub module_path: Option<String>,
    pub context_id: Option<String>,
    pub force_refresh: bool,
    pub delegate: bool,
}

type CatalogKey = (String, String);

struct CachedCatalog {
    fetched_at: DateTime<Utc>,
    grants: Vec<PermissionGrantEntry>,
}

#[derive(Default)]
struct CacheState {
    generation: u64,
    catalogs: BTreeMap<CatalogKey, CachedCatalog>,
    revoked_grant_ids: BTreeSet<String>,
}

struct SharedCatalogFetch {
    outcome: watch::Sender<Option<Result<Vec<PermissionGrantEntry>, PermissionsError>>>,
}

impl SharedCatalogFetch {
    fn new() -> Self {
        let (outcome, _receiver) = watch::channel(None);
        Self { outcome }
    }

    fn publish(&self, result: Result<Vec<PermissionGrantEntry>, PermissionsError>) {
        let _ = self.outcome.send(Some(result));
    }

    async fn wait(&self) -> Result<Vec<PermissionGrantEntry>, PermissionsError> {
        let mut receiver = self.outcome.subscribe();
        loop {
            if let Some(result) = receiver.borrow().clone() {
                return result;
            }
            if receiver.changed().await.is_err() {
                return Err(PermissionsError::Backend {
                    operation: "catalog refresh",
                    detail: "catalog refresh ended without a result".to_string(),
                });
            }
        }
    }
}

struct CatalogFetchGuard {
    key: CatalogKey,
    shared: Arc<SharedCatalogFetch>,
    fetches: Arc<Mutex<BTreeMap<CatalogKey, Arc<SharedCatalogFetch>>>>,
    result: Option<Result<Vec<PermissionGrantEntry>, PermissionsError>>,
}

impl Drop for CatalogFetchGuard {
    fn drop(&mut self) {
        if let Ok(mut fetches) = self.fetches.lock() {
            if fetches
                .get(&self.key)
                .is_some_and(|current| Arc::ptr_eq(current, &self.shared))
            {
                fetches.remove(&self.key);
            }
        }
        let result = self.result.take().unwrap_or_else(|| {
            Err(PermissionsError::Backend {
                operation: "catalog refresh",
                detail: "catalog refresh was canceled".to_string(),
            })
        });
        self.shared.publish(result);
    }
}

/// Permission record construction, discovery, selection, and catalog caching.
pub struct PermissionsApi {
    backend: Arc<dyn PermissionRecordBackend>,
    clock: AgentClock,
    cache: Mutex<CacheState>,
    fetches: Arc<Mutex<BTreeMap<CatalogKey, Arc<SharedCatalogFetch>>>>,
}

impl PermissionsApi {
    pub fn new(backend: Arc<dyn PermissionRecordBackend>) -> Self {
        Self::with_clock(backend, Arc::new(Utc::now))
    }

    pub fn with_clock(backend: Arc<dyn PermissionRecordBackend>, clock: AgentClock) -> Self {
        Self {
            backend,
            clock,
            cache: Mutex::new(CacheState::default()),
            fetches: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    fn cache(&self) -> Result<MutexGuard<'_, CacheState>, PermissionsError> {
        self.cache
            .lock()
            .map_err(|_| PermissionsError::LockPoisoned {
                detail: "permission cache lock poisoned".to_string(),
            })
    }

    fn fetches(
        &self,
    ) -> Result<MutexGuard<'_, BTreeMap<CatalogKey, Arc<SharedCatalogFetch>>>, PermissionsError>
    {
        self.fetches
            .lock()
            .map_err(|_| PermissionsError::LockPoisoned {
                detail: "permission fetch lock poisoned".to_string(),
            })
    }

    fn generation(&self) -> Result<u64, PermissionsError> {
        Ok(self.cache()?.generation)
    }

    fn existing_fetch(
        &self,
        key: &CatalogKey,
    ) -> Result<Option<Arc<SharedCatalogFetch>>, PermissionsError> {
        Ok(self.fetches()?.get(key).cloned())
    }

    /// Remove catalogs and known revocations. Old in-flight reads can no
    /// longer write the new generation.
    pub fn clear(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.generation = cache.generation.wrapping_add(1);
            cache.catalogs.clear();
            cache.revoked_grant_ids.clear();
        }
        if let Ok(mut fetches) = self.fetches.lock() {
            fetches.clear();
        }
    }

    /// Invalidate grant catalogs after a stored mutation, preserving known
    /// revocations.
    fn invalidate_catalogs(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.generation = cache.generation.wrapping_add(1);
            cache.catalogs.clear();
        }
        if let Ok(mut fetches) = self.fetches.lock() {
            fetches.clear();
        }
    }

    fn mark_grant_revoked(&self, grant_id: &str) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.revoked_grant_ids.insert(grant_id.to_string());
        }
    }

    pub async fn create_request(
        &self,
        params: CreateRequestParams,
    ) -> Result<PermissionRequestEntry, PermissionsError> {
        let scope = params.scope.ok_or(PermissionsError::InvalidRecord {
            operation: "create request",
            detail: "permission scope is required".to_string(),
        })?;
        let data = PermissionRequestData {
            delegated: params.delegated,
            scope: scope.clone(),
            description: params.description,
            conditions: None,
        };
        let bytes = serde_json::to_vec(&data).map_err(|error| PermissionsError::InvalidRecord {
            operation: "create request",
            detail: error.to_string(),
        })?;
        let outcome = self
            .backend
            .write(self.write(
                params.store,
                &params.author,
                PERMISSIONS_REQUEST_PATH,
                None,
                None,
                scope_tags(&scope),
                bytes,
                None,
                None,
            ))
            .await?;
        require_created("create request", &outcome)?;
        let request = self.parse_request(&outcome.record)?;
        Ok(PermissionRequestEntry {
            request,
            message: outcome.record,
        })
    }

    pub async fn create_grant(
        &self,
        params: CreateGrantParams,
    ) -> Result<PermissionGrantEntry, PermissionsError> {
        let data = PermissionGrantData {
            date_expires: params.date_expires,
            scope: params.scope.clone(),
            description: params.description,
            request_id: params.request_id,
            delegated: Some(params.delegated),
            conditions: None,
            connect_session: params.connect_session,
        };
        let bytes = serde_json::to_vec(&data).map_err(|error| PermissionsError::InvalidRecord {
            operation: "create grant",
            detail: error.to_string(),
        })?;
        let outcome = self
            .backend
            .write(self.write(
                params.store,
                &params.author,
                PERMISSIONS_GRANT_PATH,
                Some(params.granted_to),
                None,
                scope_tags(&params.scope),
                bytes,
                None,
                None,
            ))
            .await?;
        require_created("create grant", &outcome)?;
        let grant = self.parse_grant(&outcome.record)?;
        if params.store {
            self.invalidate_catalogs();
        }
        Ok(PermissionGrantEntry {
            grant,
            message: outcome.record,
        })
    }

    pub async fn create_revocation(
        &self,
        params: CreateRevocationParams,
    ) -> Result<PermissionRevocationEntry, PermissionsError> {
        let data = PermissionRevocationData {
            description: params.description,
        };
        let bytes = serde_json::to_vec(&data).map_err(|error| PermissionsError::InvalidRecord {
            operation: "create revocation",
            detail: error.to_string(),
        })?;
        let grant_id = params.grant.id.clone();
        let outcome = self
            .backend
            .write(self.write(
                params.store,
                &params.author,
                PERMISSIONS_REVOCATION_PATH,
                None,
                Some(grant_id.clone()),
                scope_tags(&params.grant.scope),
                bytes,
                params.permission_grant_id,
                params.grantee_did,
            ))
            .await?;
        require_created("create revocation", &outcome)?;
        if params.store {
            self.invalidate_catalogs();
            self.mark_grant_revoked(&grant_id);
        }
        Ok(PermissionRevocationEntry {
            message: outcome.record,
        })
    }

    pub async fn fetch_requests(
        &self,
        params: FetchRequestsParams,
    ) -> Result<Vec<PermissionRequestEntry>, PermissionsError> {
        let filter = RecordsFilter {
            module: Some(PERMISSIONS_MODULE_URI.to_string()),
            module_path: Some(PERMISSIONS_REQUEST_PATH.to_string()),
            tags: params.module.as_deref().map(module_tag),
            ..Default::default()
        };
        let records = self
            .backend
            .query(PermissionQuery {
                author: params.author,
                target: params.target,
                filter,
                remote: params.remote,
            })
            .await?;

        let mut requests = Vec::with_capacity(records.len());
        for record in records {
            requests.push(PermissionRequestEntry {
                request: self.parse_request(&record)?,
                message: record,
            });
        }
        Ok(requests)
    }

    pub async fn fetch_grants(
        &self,
        params: FetchGrantsParams,
    ) -> Result<Vec<PermissionGrantEntry>, PermissionsError> {
        let generation = self.generation()?;
        self.fetch_grants_at(params, generation).await
    }

    async fn fetch_grants_at(
        &self,
        params: FetchGrantsParams,
        generation: u64,
    ) -> Result<Vec<PermissionGrantEntry>, PermissionsError> {
        let filter = RecordsFilter {
            author: params.grantor.clone().map(|grantor| vec![grantor]),
            recipient: params.grantee.clone().map(|grantee| vec![grantee]),
            module: Some(PERMISSIONS_MODULE_URI.to_string()),
            module_path: Some(PERMISSIONS_GRANT_PATH.to_string()),
            tags: params.module.as_deref().map(module_tag),
            ..Default::default()
        };
        let records = self
            .backend
            .query(PermissionQuery {
                author: params.author.clone(),
                target: params.target.clone(),
                filter,
                remote: params.remote,
            })
            .await?;

        let mut grants = Vec::with_capacity(records.len());
        for record in records {
            let grant = self.parse_grant(&record)?;
            if params.check_revoked
                && self
                    .read_grant_revocation(
                        &params.author,
                        &params.target,
                        &grant.id,
                        params.remote,
                        generation,
                    )
                    .await?
            {
                continue;
            }
            grants.push(PermissionGrantEntry {
                grant,
                message: record,
            });
        }
        Ok(grants)
    }

    pub async fn is_grant_revoked(
        &self,
        params: IsGrantRevokedParams,
    ) -> Result<bool, PermissionsError> {
        let generation = self.generation()?;
        self.read_grant_revocation(
            &params.author,
            &params.target,
            &params.grant_record_id,
            params.remote,
            generation,
        )
        .await
    }

    async fn read_grant_revocation(
        &self,
        author: &str,
        target: &str,
        grant_record_id: &str,
        remote: bool,
        generation: u64,
    ) -> Result<bool, PermissionsError> {
        if self.cache()?.revoked_grant_ids.contains(grant_record_id) {
            return Ok(true);
        }
        let record = self
            .backend
            .read(PermissionRecordRead {
                author: author.to_string(),
                target: target.to_string(),
                filter: RecordsFilter {
                    parent_id: Some(grant_record_id.to_string()),
                    module: Some(PERMISSIONS_MODULE_URI.to_string()),
                    module_path: Some(PERMISSIONS_REVOCATION_PATH.to_string()),
                    ..Default::default()
                },
                remote,
            })
            .await?;
        if record.is_some() {
            if let Ok(mut cache) = self.cache.lock() {
                if cache.generation == generation {
                    cache.revoked_grant_ids.insert(grant_record_id.to_string());
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn get_permission_for_request(
        &self,
        params: GetPermissionParams,
    ) -> Result<PermissionGrantEntry, PermissionsError> {
        let key: CatalogKey = (params.connected_did.clone(), params.delegate_did.clone());

        if !params.force_refresh {
            if let Some(grants) = self.cached_catalog(&key)? {
                if let Some(grant) = self.match_grant(&params, &grants)? {
                    return Ok(grant);
                }
            }
        }

        let grants = self
            .fetch_catalog(
                key,
                &params.connected_did,
                &params.delegate_did,
                params.force_refresh,
            )
            .await?;
        match self.match_grant(&params, &grants)? {
            Some(grant) => Ok(grant),
            None => Err(PermissionsError::GrantNotFound {
                detail: format!(
                    "no matching permission grant for {}: {}",
                    params.message_type.as_str(),
                    scope_label(&params)
                ),
            }),
        }
    }

    fn cached_catalog(
        &self,
        key: &CatalogKey,
    ) -> Result<Option<Vec<PermissionGrantEntry>>, PermissionsError> {
        let now = self.now();
        let mut cache = self.cache()?;
        let Some(catalog) = cache.catalogs.get(key) else {
            return Ok(None);
        };
        let age = now.signed_duration_since(catalog.fetched_at);
        if age >= chrono::Duration::from_std(PERMISSION_CATALOG_TTL).unwrap() {
            cache.catalogs.remove(key);
            return Ok(None);
        }
        Ok(Some(catalog.grants.clone()))
    }

    async fn fetch_catalog(
        &self,
        key: CatalogKey,
        connected_did: &str,
        delegate_did: &str,
        force_refresh: bool,
    ) -> Result<Vec<PermissionGrantEntry>, PermissionsError> {
        if force_refresh {
            // A forced refresh waits out every preexisting snapshot and then
            // performs its own later read.
            while let Some(existing) = self.existing_fetch(&key)? {
                let _ = existing.wait().await;
            }
        } else if let Some(existing) = self.existing_fetch(&key)? {
            return existing.wait().await;
        }

        let (shared, is_leader) = {
            let mut fetches = self.fetches()?;
            match fetches.get(&key).cloned() {
                Some(existing) => (existing, false),
                None => {
                    let shared = Arc::new(SharedCatalogFetch::new());
                    fetches.insert(key.clone(), shared.clone());
                    (shared, true)
                }
            }
        };

        if !is_leader {
            return shared.wait().await;
        }

        let generation = self.generation()?;
        let mut guard = CatalogFetchGuard {
            key: key.clone(),
            shared: shared.clone(),
            fetches: self.fetches.clone(),
            result: None,
        };

        let result = self
            .fetch_grants_at(
                FetchGrantsParams {
                    author: delegate_did.to_string(),
                    target: delegate_did.to_string(),
                    grantor: Some(connected_did.to_string()),
                    grantee: Some(delegate_did.to_string()),
                    module: None,
                    remote: false,
                    check_revoked: true,
                },
                generation,
            )
            .await;

        if let Ok(grants) = &result {
            if let Ok(mut cache) = self.cache.lock() {
                if cache.generation == generation {
                    let now = self.now();
                    cache.catalogs.insert(
                        key.clone(),
                        CachedCatalog {
                            fetched_at: now,
                            grants: grants.clone(),
                        },
                    );
                    while cache.catalogs.len() > PERMISSION_CATALOG_MAX {
                        let Some(oldest) = cache
                            .catalogs
                            .iter()
                            .min_by_key(|(_, catalog)| catalog.fetched_at)
                            .map(|(key, _)| key.clone())
                        else {
                            break;
                        };
                        cache.catalogs.remove(&oldest);
                    }
                }
            }
        }

        guard.result = Some(result.clone());
        result
    }

    fn match_grant(
        &self,
        params: &GetPermissionParams,
        grants: &[PermissionGrantEntry],
    ) -> Result<Option<PermissionGrantEntry>, PermissionsError> {
        let revoked = self.cache()?.revoked_grant_ids.clone();
        let now = self.now();
        let target = dwn_rs_core::permissions::scopes::ModuleScopeTarget {
            module: params.module.as_deref(),
            context_id: params.context_id.as_deref(),
            module_path: params.module_path.as_deref(),
        };
        Ok(match_grant_from_array(
            &params.connected_did,
            &params.delegate_did,
            params.message_type.clone(),
            target,
            grants,
            params.delegate,
            now,
            &revoked,
        ))
    }

    fn parse_grant(&self, record: &DataEncodedRecord) -> Result<PermissionGrant, PermissionsError> {
        let message = record.to_message()?;
        let grantor = message_signer(&message).ok_or_else(|| PermissionsError::InvalidRecord {
            operation: "parse grant",
            detail: "grant message has no signer".to_string(),
        })?;
        parse_permission_grant_record(&message, &grantor).map_err(|error| {
            PermissionsError::InvalidRecord {
                operation: "parse grant",
                detail: error.to_string(),
            }
        })
    }

    fn parse_request(
        &self,
        record: &DataEncodedRecord,
    ) -> Result<PermissionRequest, PermissionsError> {
        let message = record.to_message()?;
        parse_permission_request_record(&message).map_err(|error| PermissionsError::InvalidRecord {
            operation: "parse request",
            detail: error.to_string(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &self,
        store: bool,
        author: &str,
        module_path: &str,
        recipient: Option<String>,
        parent_context_id: Option<String>,
        tags: Option<dwn_rs_core::MapValue>,
        data: Vec<u8>,
        permission_grant_id: Option<String>,
        signer_did: Option<String>,
    ) -> PermissionWrite {
        let now = self.now();
        PermissionWrite {
            author: author.to_string(),
            target: author.to_string(),
            store,
            recipient,
            module_path: module_path.to_string(),
            tags,
            parent_context_id,
            data,
            permission_grant_id,
            signer_did,
            date_created: now,
            message_timestamp: now,
        }
    }
}

impl fmt::Debug for PermissionsApi {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PermissionsApi")
            .finish_non_exhaustive()
    }
}

fn module_tag(module: &str) -> BTreeMap<String, Filter<dwn_rs_core::Value>> {
    BTreeMap::from([(
        "module".to_string(),
        Filter::Equal(dwn_rs_core::Value::String(module.to_string())),
    )])
}

fn scope_tags(scope: &PermissionScope) -> Option<dwn_rs_core::MapValue> {
    scope.module().map(|module| {
        dwn_rs_core::MapValue::from([(
            "module".to_string(),
            dwn_rs_core::Value::String(module.to_string()),
        )])
    })
}

fn require_created(
    operation: &'static str,
    outcome: &PermissionWriteOutcome,
) -> Result<(), PermissionsError> {
    if outcome.status.code != 202 {
        return Err(PermissionsError::WriteFailed {
            operation,
            code: outcome.status.code,
            detail: outcome.status.detail.clone(),
        });
    }
    Ok(())
}

fn scope_label(params: &GetPermissionParams) -> String {
    [
        params.module.as_deref(),
        params.module_path.as_deref(),
        params.context_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("/")
}

/// Selects one active grant. A complete tie preserves the first supplied entry.
#[allow(clippy::too_many_arguments)]
pub fn match_grant_from_array(
    grantor: &str,
    grantee: &str,
    message_type: MessageKind,
    target: dwn_rs_core::permissions::scopes::ModuleScopeTarget<'_>,
    grants: &[PermissionGrantEntry],
    delegated: bool,
    now: DateTime<Utc>,
    revoked: &BTreeSet<String>,
) -> Option<PermissionGrantEntry> {
    let requested = message_type.as_str();
    let mut best: Option<(PermissionGrantEntry, GrantMatchRank)> = None;

    for entry in grants {
        let grant = &entry.grant;
        if revoked.contains(&grant.id) {
            continue;
        }
        if !(grant.date_granted <= now && now < grant.date_expires) {
            continue;
        }
        if delegated && grant.delegated != Some(true) {
            continue;
        }
        if grant.grantor != grantor || grant.grantee != grantee {
            continue;
        }
        if grant.scope.validate().is_err()
            || !grant.scope.covers(&message_type)
            || !grant.scope.matches_module_target(&target)
        {
            continue;
        }

        let rank = grant_match_rank(requested, grant);
        let better = best
            .as_ref()
            .is_none_or(|(_, current)| rank.is_better_than(current));
        if better {
            best = Some((entry.clone(), rank));
        }
    }

    best.map(|(entry, _)| entry)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrantMatchRank {
    exact_message_type: bool,
    specificity: i64,
    date_expires: DateTime<Utc>,
    date_granted: DateTime<Utc>,
}

impl GrantMatchRank {
    fn is_better_than(&self, current: &Self) -> bool {
        if self.exact_message_type != current.exact_message_type {
            return self.exact_message_type;
        }
        if self.specificity != current.specificity {
            return self.specificity > current.specificity;
        }
        if self.date_expires != current.date_expires {
            return self.date_expires > current.date_expires;
        }
        self.date_granted > current.date_granted
    }
}

fn grant_match_rank(requested: &str, grant: &PermissionGrant) -> GrantMatchRank {
    let scope_message_type = format!(
        "{}{}",
        grant.scope.interface().as_str(),
        grant.scope.method()
    );
    GrantMatchRank {
        exact_message_type: scope_message_type == requested,
        specificity: scope_specificity(&grant.scope),
        date_expires: grant.date_expires,
        date_granted: grant.date_granted,
    }
}

fn scope_specificity(scope: &PermissionScope) -> i64 {
    if let Some(module_path) = scope.module_path() {
        return 2_000 + module_path.split('/').count() as i64;
    }
    if let Some(context_id) = scope.context_id() {
        return 1_000 + context_id.split('/').count() as i64;
    }
    if scope.module().is_some() {
        return 1;
    }
    0
}

#[cfg(test)]
mod tests;

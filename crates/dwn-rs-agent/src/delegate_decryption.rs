//! Delegate grant-key resolution and session cache.
//!
//! A delegate resolves grantee-readable `grantKey`/`wrappedGrantKey` delivery
//! records through local-first read-through, verifies each candidate against
//! current authority, and caches only verified keys. Cached keys are rechecked
//! against current authority before every use.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::{DateTime, Utc};
use dwn_rs_core::cid::generate_dag_pb_cid_from_bytes;
use dwn_rs_core::descriptors::modules::QueryFilter;
use dwn_rs_core::descriptors::records::{DateSort, QueryDescriptor, ReadDescriptor};
use dwn_rs_core::descriptors::{Descriptor, MessageDescriptor, ModulesQueryDescriptor, Records};
use dwn_rs_core::encryption::resolution::{
    parse_grant_key_payload, verify_grant_key_resolution, DeliveryTags, GrantKeyPayload,
    ResolutionError, ResolutionInput, ResolutionTarget,
};
use dwn_rs_core::encryption::{
    derive_private_key_bytes, ContentEncryptionAlgorithm, DerivationScheme, EncryptionEnvelope,
    KeyAgreementAlgorithm, KeyEncryption, ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI,
    ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH, KEY_AGREEMENT_ALGORITHM,
};
use dwn_rs_core::filters::{Filter, Records as RecordsFilter};
use dwn_rs_core::modules::Definition;
use dwn_rs_core::permissions::scopes::ModuleScopeTarget;
use dwn_rs_core::permissions::{
    message_signer, parse_permission_grant_record, PermissionGrant, PermissionScope, RecordsMethod,
    PERMISSIONS_MODULE_URI, PERMISSIONS_REVOCATION_PATH,
};
use dwn_rs_core::replies::{modules as module_replies, records as record_replies};
use dwn_rs_core::{Fields, MapValue, Message, Value};
use serde::Serialize;
use serde_json::{json, Value as JsonValue};
use ssi_jwk::{Base64urlUInt, OctetParams, Params, JWK};
use thiserror::Error;

use crate::record_encryption::{
    decrypt_record, RecordDecryptionKey, RecordEncryptionError, RecordEncryptionKey,
    RecordKeyFuture, RecordKeySource,
};

use crate::agent::{key_agreement_root_key_id, AgentClock, AgentIdentityError, AgentKeyManager};
use crate::dwn::{
    DwnData, DwnReadThrough, DwnRequest, DwnResponse, RemoteFailureKind, RemoteReadOutcome,
};
use crate::stores::{StoreDwnSigner, StoreSigningPayload, StoreTenantDids};

/// Lifetime of a delegate's verified key entries in memory. Current Enbox
/// parity; expired entries are evicted lazily.
pub const DELEGATE_DECRYPTION_KEY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

const WRAPPED_GRANT_KEY_FORMAT: &str = "enbox/wrapped-grant-key@1";
const CONTENT_ENCRYPTION_ALGORITHM: &str = "A256CTR";

/// Delegate key resolution/decryption failure with a stable code.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DelegateDecryptError {
    #[error("DelegateKeyLookupFailed: {operation}: {detail}")]
    Lookup {
        operation: &'static str,
        detail: String,
    },
    #[error("DelegateKeyVerificationFailed: {detail}")]
    Verification { detail: String },
    #[error("DelegateKeyDeliveryInvalid: {detail}")]
    InvalidDelivery { detail: String },
    #[error("DelegateKeyNotFound: {detail}")]
    NoCoveringKey { detail: String },
    #[error("DelegateKeyRoleAudienceUnsupported: {detail}")]
    RoleAudienceUnsupported { detail: String },
    #[error("DelegateKeyMaterialUnavailable: {detail}")]
    KeyMaterial { detail: String },
    #[error("DelegateDecryptFailed: {detail}")]
    Decrypt { detail: String },
}

impl DelegateDecryptError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Lookup { .. } => "DelegateKeyLookupFailed",
            Self::Verification { .. } => "DelegateKeyVerificationFailed",
            Self::InvalidDelivery { .. } => "DelegateKeyDeliveryInvalid",
            Self::NoCoveringKey { .. } => "DelegateKeyNotFound",
            Self::RoleAudienceUnsupported { .. } => "DelegateKeyRoleAudienceUnsupported",
            Self::KeyMaterial { .. } => "DelegateKeyMaterialUnavailable",
            Self::Decrypt { .. } => "DelegateDecryptFailed",
        }
    }
}

/// Scope of a delivered module-path key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DelegateKeyScope {
    Module,
    ModulePath(String),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DelegateKeyIdentity {
    grantor_did: String,
    module: String,
    scope: DelegateKeyScope,
}

#[derive(Clone)]
struct CachedDelegateKey {
    identity: DelegateKeyIdentity,
    payload: GrantKeyPayload,
    tags: DeliveryTags,
    delivery_path: String,
    has_envelope: bool,
    grant_id: String,
}

impl fmt::Debug for CachedDelegateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CachedDelegateKey")
            .field("identity", &self.identity)
            .field("grant_id", &self.grant_id)
            .field("delivery_path", &self.delivery_path)
            .field("has_envelope", &self.has_envelope)
            .finish_non_exhaustive()
    }
}

struct DelegateCacheSlot {
    expires_at: DateTime<Utc>,
    entries: BTreeMap<DelegateKeyIdentity, CachedDelegateKey>,
}

/// Session-scoped in-memory cache of verified delegate grant keys.
pub struct DelegateDecryptionKeyCache {
    clock: AgentClock,
    ttl: chrono::Duration,
    slots: Mutex<BTreeMap<String, DelegateCacheSlot>>,
}

impl fmt::Debug for DelegateDecryptionKeyCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DelegateDecryptionKeyCache")
            .field("ttl", &self.ttl)
            .field(
                "delegates",
                &self
                    .slots
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}

impl DelegateDecryptionKeyCache {
    /// Creates a cache with the 24-hour default TTL.
    pub fn new(clock: AgentClock) -> Self {
        Self::with_ttl(
            clock,
            chrono::Duration::from_std(DELEGATE_DECRYPTION_KEY_TTL)
                .expect("default delegate key TTL fits chrono duration"),
        )
    }

    /// Creates a cache with an explicit TTL.
    pub fn with_ttl(clock: AgentClock, ttl: chrono::Duration) -> Self {
        Self {
            clock,
            ttl,
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    /// Clears keys for one delegate DID, or all delegates when omitted.
    pub fn clear_delegate_decryption_keys(&self, delegate_did: Option<&str>) -> usize {
        let mut slots = self.slots();
        match delegate_did {
            Some(delegate_did) => slots
                .remove(delegate_did)
                .map(|slot| slot.entries.len())
                .unwrap_or(0),
            None => {
                let count = slots.values().map(|slot| slot.entries.len()).sum();
                slots.clear();
                count
            }
        }
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    fn slots(&self) -> MutexGuard<'_, BTreeMap<String, DelegateCacheSlot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn select_cached(
        &self,
        delegate_did: &str,
        grantor_did: &str,
        module: &str,
        module_path: Option<&str>,
    ) -> Option<CachedDelegateKey> {
        let now = self.now();
        let mut slots = self.slots();
        let expired = slots
            .get(delegate_did)
            .is_some_and(|slot| slot.expires_at <= now);
        if expired {
            slots.remove(delegate_did);
            return None;
        }
        let slot = slots.get(delegate_did)?;
        select_covering_entry(&slot.entries, grantor_did, module, module_path)
    }

    fn merge_verified(&self, delegate_did: &str, entries: Vec<CachedDelegateKey>) {
        if entries.is_empty() {
            return;
        }
        let now = self.now();
        let mut slots = self.slots();
        let slot = slots
            .entry(delegate_did.to_string())
            .or_insert_with(|| DelegateCacheSlot {
                expires_at: now + self.ttl,
                entries: BTreeMap::new(),
            });
        if slot.expires_at <= now {
            slot.entries.clear();
        }
        slot.expires_at = now + self.ttl;
        for entry in entries {
            slot.entries.insert(entry.identity.clone(), entry);
        }
    }

    fn evict(&self, delegate_did: &str, identity: &DelegateKeyIdentity) {
        let mut slots = self.slots();
        let Some(slot) = slots.get_mut(delegate_did) else {
            return;
        };
        slot.entries.remove(identity);
        if slot.entries.is_empty() {
            slots.remove(delegate_did);
        }
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        self.slots().values().map(|slot| slot.entries.len()).sum()
    }

    #[cfg(test)]
    pub(crate) fn seed_entry_for_test(&self, delegate_did: &str) {
        let secret = x25519_dalek::StaticSecret::from([7u8; 32]);
        let public = x25519_dalek::PublicKey::from(&secret);
        let private_key_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "X25519".to_string(),
            public_key: Base64urlUInt(public.as_bytes().to_vec()),
            private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
        }));
        let public_key_jwk = private_key_jwk.to_public();
        let key_id = public_key_jwk.thumbprint().expect("thumbprint");
        let module = "https://example.com/notes".to_string();
        let payload = GrantKeyPayload {
            grant_id: "grant-test".to_string(),
            scope: dwn_rs_core::encryption::resolution::PayloadScope {
                scheme: "modulePath".to_string(),
                module: module.clone(),
                module_path: None,
            },
            key_material: dwn_rs_core::encryption::resolution::KeyMaterial {
                algorithm: KEY_AGREEMENT_ALGORITHM.to_string(),
                derivation_scheme: "modulePath".to_string(),
                key_id: key_id.clone(),
                derivation_path: vec!["modulePath".to_string(), module.clone()],
                public_key_jwk,
                private_key_jwk,
            },
        };
        let entry = CachedDelegateKey {
            identity: DelegateKeyIdentity {
                grantor_did: "did:example:owner".to_string(),
                module: module.clone(),
                scope: DelegateKeyScope::Module,
            },
            tags: DeliveryTags {
                grant_id: payload.grant_id.clone(),
                module,
                module_path: None,
                key_id,
            },
            payload,
            delivery_path: ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
            has_envelope: true,
            grant_id: "grant-test".to_string(),
        };
        self.merge_verified(delegate_did, vec![entry]);
    }
}

/// A derived delegate private key for one target record path.
#[derive(Clone)]
pub struct DelegateDecryptionKey {
    key_id: String,
    private_key_jwk: JWK,
}

impl fmt::Debug for DelegateDecryptionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DelegateDecryptionKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl DelegateDecryptionKey {
    /// Thumbprint key id matching a record envelope entry.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Derived X25519 private JWK for the target record path.
    pub(crate) fn private_key_jwk(&self) -> &JWK {
        &self.private_key_jwk
    }
}

/// Resolves and revalidates delegate decryption keys over verified read-through.
pub struct DelegateDecryption {
    read_through: Arc<DwnReadThrough>,
    signer: Arc<dyn StoreDwnSigner>,
    key_manager: Arc<dyn AgentKeyManager>,
    dids: Arc<dyn StoreTenantDids>,
    cache: Arc<DelegateDecryptionKeyCache>,
}

impl fmt::Debug for DelegateDecryption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DelegateDecryption")
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

impl crate::auth::DelegateKeyCleaner for DelegateDecryptionKeyCache {
    fn clear_delegate_decryption_keys(&self, delegate_did: &str) {
        let _ =
            DelegateDecryptionKeyCache::clear_delegate_decryption_keys(self, Some(delegate_did));
    }

    fn clear_all_delegate_decryption_keys(&self) {
        let _ = DelegateDecryptionKeyCache::clear_delegate_decryption_keys(self, None);
    }
}

impl DelegateDecryption {
    /// Creates a service with a fresh in-memory delegate key cache.
    pub fn new(
        read_through: Arc<DwnReadThrough>,
        signer: Arc<dyn StoreDwnSigner>,
        key_manager: Arc<dyn AgentKeyManager>,
        dids: Arc<dyn StoreTenantDids>,
    ) -> Self {
        let clock: AgentClock = Arc::new(Utc::now);
        Self {
            read_through,
            signer,
            key_manager,
            dids,
            cache: Arc::new(DelegateDecryptionKeyCache::new(clock)),
        }
    }

    /// Replaces the cache (and its clock) for fixed-time tests or shared sessions.
    pub fn with_cache(mut self, cache: Arc<DelegateDecryptionKeyCache>) -> Self {
        self.cache = cache;
        self
    }

    /// Creates a service with a cache using `clock`.
    pub fn with_clock(self, clock: AgentClock) -> Self {
        let cache = Arc::new(DelegateDecryptionKeyCache::new(clock));
        self.with_cache(cache)
    }

    /// The in-memory cache used by this service.
    pub fn cache(&self) -> &Arc<DelegateDecryptionKeyCache> {
        &self.cache
    }

    /// Resolves a verified key for the target module path, revalidating a
    /// cached covering entry against current authority before use.
    pub async fn resolve_key(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        module: &str,
        module_path: Option<&str>,
    ) -> Result<DelegateDecryptionKey, DelegateDecryptError> {
        let now = self.cache.now();
        let target = resolution_target(module, module_path);

        if let Some(entry) = self
            .cache
            .select_cached(grantee_did, grantor_did, module, module_path)
        {
            if let Err(error) = self
                .verify_entry(grantee_did, grantor_did, &entry, &target, now)
                .await
            {
                self.cache.evict(grantee_did, &entry.identity);
                return Err(error);
            }
            return derive_key_for_target(&entry.payload, module, module_path);
        }

        let verified = self
            .hydrate_deliveries(grantee_did, grantor_did, module, module_path, now)
            .await?;
        if !verified.is_empty() {
            self.cache.merge_verified(grantee_did, verified);
        }

        let Some(entry) = self
            .cache
            .select_cached(grantee_did, grantor_did, module, module_path)
        else {
            return Err(DelegateDecryptError::NoCoveringKey {
                detail: format!(
                    "no verified delegate grant key covers '{module}'{}",
                    module_path
                        .map(|path| format!(" path '{path}'"))
                        .unwrap_or_default()
                ),
            });
        };
        derive_key_for_target(&entry.payload, module, module_path)
    }

    /// Decrypts one record payload with a verified delegate key.
    ///
    /// A record with no matching module-path key-encryption entry whose
    /// envelope carries any role-audience entry yields the typed
    /// [`DelegateDecryptError::RoleAudienceUnsupported`] result.
    pub async fn decrypt_record_data(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        module: &str,
        module_path: &str,
        encryption: &EncryptionEnvelope,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, DelegateDecryptError> {
        let has_role_audience = encryption
            .key_encryption
            .iter()
            .any(|entry| entry.derivation_scheme() == DerivationScheme::RoleAudience);
        let has_module_path = encryption
            .key_encryption
            .iter()
            .any(|entry| entry.derivation_scheme() == DerivationScheme::ModulePath);
        if has_role_audience && !has_module_path {
            return Err(role_audience_unsupported(module, module_path));
        }

        let resolved = match self
            .resolve_key(grantee_did, grantor_did, module, Some(module_path))
            .await
        {
            Ok(key) => key,
            Err(DelegateDecryptError::NoCoveringKey { .. }) if has_role_audience => {
                return Err(role_audience_unsupported(module, module_path));
            }
            Err(error) => return Err(error),
        };

        let matching_entry = encryption.key_encryption.iter().any(|entry| {
            entry.derivation_scheme() == DerivationScheme::ModulePath
                && entry.key_id() == resolved.key_id
        });
        if !matching_entry {
            if has_role_audience {
                return Err(role_audience_unsupported(module, module_path));
            }
            return Err(DelegateDecryptError::NoCoveringKey {
                detail: format!(
                    "no modulePath key-encryption entry matches derived delegate key '{}'",
                    resolved.key_id
                ),
            });
        }

        let source = ResolvedRecordKeySource { key: &resolved };
        match decrypt_record(&source, module, module_path, encryption, ciphertext).await {
            Ok(plaintext) => Ok(plaintext),
            Err(RecordEncryptionError::NoMatchingKey) if has_role_audience => {
                Err(role_audience_unsupported(module, module_path))
            }
            Err(RecordEncryptionError::NoMatchingKey) => {
                Err(DelegateDecryptError::NoCoveringKey {
                    detail: format!(
                        "no verified delegate key matches an encryption entry for '{module}' path '{module_path}'"
                    ),
                })
            }
            Err(RecordEncryptionError::KeySource(error)) => {
                Err(DelegateDecryptError::KeyMaterial {
                    detail: error.to_string(),
                })
            }
            Err(error @ RecordEncryptionError::Decrypt(_))
            | Err(error @ RecordEncryptionError::Random(_)) => {
                Err(DelegateDecryptError::Decrypt {
                    detail: error.to_string(),
                })
            }
        }
    }

    async fn verify_entry(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        entry: &CachedDelegateKey,
        target: &ResolutionTarget,
        now: DateTime<Utc>,
    ) -> Result<(), DelegateDecryptError> {
        let delivery_path = entry.delivery_path.as_str();
        self.verify_payload(
            grantee_did,
            grantor_did,
            delivery_path,
            entry.has_envelope,
            &entry.payload,
            &entry.tags,
            target,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_payload(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        delivery_path: &str,
        has_envelope: bool,
        payload: &GrantKeyPayload,
        tags: &DeliveryTags,
        target: &ResolutionTarget,
        now: DateTime<Utc>,
    ) -> Result<(), DelegateDecryptError> {
        let grant_id = payload.grant_id.as_str();
        let Some(grant) = self.read_grant(grantee_did, grantor_did, grant_id).await? else {
            return Err(DelegateDecryptError::NoCoveringKey {
                detail: format!("referenced permission grant '{grant_id}' is unavailable"),
            });
        };
        let revoked = self
            .grant_revoked(grantee_did, grantor_did, grant_id, now)
            .await?;

        let verify_with = |definition: Option<&Definition>| {
            verify_grant_key_resolution(ResolutionInput {
                grant: &grant,
                grantor: grantor_did,
                grantee: grantee_did,
                delivery_path,
                has_envelope,
                tags: tags.clone(),
                payload,
                target: target.clone(),
                definition,
                revoked,
                now,
            })
        };

        match verify_with(None) {
            Ok(_) => Ok(()),
            Err(ResolutionError::DefinitionMissing) => {
                let definition = self
                    .module_definition(
                        grantee_did,
                        grantor_did,
                        &payload.scope.module,
                        grant_id,
                        now,
                    )
                    .await?;
                let Some(definition) = definition else {
                    return Err(map_resolution_error(ResolutionError::DefinitionMissing));
                };
                verify_with(Some(&definition))
                    .map(|_| ())
                    .map_err(map_resolution_error)
            }
            Err(error) => Err(map_resolution_error(error)),
        }
    }

    async fn hydrate_deliveries(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        module: &str,
        module_path: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<CachedDelegateKey>, DelegateDecryptError> {
        let entries = self
            .query_deliveries(grantee_did, grantor_did, module, now)
            .await?;
        let target = resolution_target(module, module_path);
        let mut verified = Vec::new();
        let mut invalid: Option<DelegateDecryptError> = None;
        let mut rejected: Option<DelegateDecryptError> = None;

        for entry in entries {
            match self
                .resolve_delivery(grantee_did, grantor_did, module, &entry, &target, now)
                .await
            {
                Ok(key) => verified.push(key),
                Err(
                    error @ (DelegateDecryptError::Lookup { .. }
                    | DelegateDecryptError::Verification { .. }
                    | DelegateDecryptError::KeyMaterial { .. }),
                ) => return Err(error),
                Err(error @ DelegateDecryptError::InvalidDelivery { .. }) => {
                    if invalid.is_none() {
                        invalid = Some(error);
                    }
                }
                Err(error @ DelegateDecryptError::NoCoveringKey { .. }) => {
                    if rejected.is_none() {
                        rejected = Some(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }

        if verified.is_empty() {
            if let Some(error) = rejected {
                return Err(error);
            }
            if let Some(error) = invalid {
                return Err(error);
            }
        }
        Ok(verified)
    }

    async fn resolve_delivery(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        module: &str,
        entry: &record_replies::QueryEntry,
        target: &ResolutionTarget,
        now: DateTime<Utc>,
    ) -> Result<CachedDelegateKey, DelegateDecryptError> {
        let record = DeliveryRecord::from_query_entry(entry)?;
        if record.module != ENCRYPTION_MODULE_URI {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: format!(
                    "grant-key delivery is not in the encryption module: '{}'",
                    record.module
                ),
            });
        }
        if record.recipient.as_deref() != Some(grantee_did) {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "grant-key delivery is not addressed to the grantee".to_string(),
            });
        }
        self.verify_delivery_author(grantee_did, grantor_did, &record, now)
            .await?;
        let delivery_path = match record.module_path.as_str() {
            ENCRYPTION_MODULE_GRANT_KEY_PATH => ENCRYPTION_MODULE_GRANT_KEY_PATH,
            ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH => ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
            other => {
                return Err(DelegateDecryptError::InvalidDelivery {
                    detail: format!("unexpected encryption module path '{other}'"),
                })
            }
        };
        let tags = delivery_tags(record.tags.as_ref())?;
        let payload = self
            .recover_payload(grantee_did, grantor_did, &record)
            .await?;
        if payload.scope.module != module {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: format!(
                    "grant-key payload module '{}' does not match requested module '{module}'",
                    payload.scope.module
                ),
            });
        }
        self.verify_payload(
            grantee_did,
            grantor_did,
            delivery_path,
            record.encryption.is_some(),
            &payload,
            &tags,
            target,
            now,
        )
        .await?;

        let scope = match payload.scope.module_path.clone() {
            Some(path) => DelegateKeyScope::ModulePath(path),
            None => DelegateKeyScope::Module,
        };
        Ok(CachedDelegateKey {
            identity: DelegateKeyIdentity {
                grantor_did: grantor_did.to_string(),
                module: payload.scope.module.clone(),
                scope,
            },
            grant_id: payload.grant_id.clone(),
            payload,
            tags,
            delivery_path: delivery_path.to_string(),
            has_envelope: record.encryption.is_some(),
        })
    }

    async fn verify_delivery_author(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        record: &DeliveryRecord,
        now: DateTime<Utc>,
    ) -> Result<(), DelegateDecryptError> {
        let Some(delegated_grant_message) = &record.author_delegated_grant else {
            return if record.signer.as_deref() == Some(grantor_did) {
                Ok(())
            } else {
                Err(DelegateDecryptError::InvalidDelivery {
                    detail: "grant-key delivery is not authored by the grantor".to_string(),
                })
            };
        };
        let Some(delegated_signer) = record.signer.as_deref() else {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "delegated grant-key delivery has no signer".to_string(),
            });
        };
        if message_signer(delegated_grant_message).as_deref() != Some(grantor_did) {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "delegated grant for grant-key delivery is not signed by the grantor"
                    .to_string(),
            });
        }
        let grant =
            parse_permission_grant_record(delegated_grant_message, grantor_did).map_err(|_| {
                DelegateDecryptError::InvalidDelivery {
                    detail: "delegated grant for grant-key delivery is invalid".to_string(),
                }
            })?;
        if grant.delegated != Some(true) || grant.grantee != delegated_signer {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "delegated grant does not authorize the delivery signer".to_string(),
            });
        }
        let delivery_timestamp = record.message_timestamp;
        if delivery_timestamp < grant.date_granted {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "delegated grant for grant-key delivery is not active at delivery time"
                    .to_string(),
            });
        }
        if delivery_timestamp >= grant.date_expires {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "delegated grant for grant-key delivery is expired at delivery time"
                    .to_string(),
            });
        }
        let scope_matches = matches!(
            &grant.scope,
            PermissionScope::Records(scope) if scope.method == RecordsMethod::Write
        ) && grant.scope.matches_module_target(&ModuleScopeTarget {
            module: Some(ENCRYPTION_MODULE_URI),
            module_path: Some(record.module_path.as_str()),
            context_id: record.context_id.as_deref(),
        });
        if !scope_matches {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "delegated grant does not cover the grant-key delivery".to_string(),
            });
        }
        if let Some(revoked_at) = self
            .oldest_grant_revocation(grantee_did, grantor_did, &grant.id, now)
            .await?
        {
            if revoked_at <= delivery_timestamp {
                return Err(DelegateDecryptError::InvalidDelivery {
                    detail: "delegated grant for grant-key delivery is revoked at delivery time"
                        .to_string(),
                });
            }
        }
        Ok(())
    }

    async fn recover_payload(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        record: &DeliveryRecord,
    ) -> Result<GrantKeyPayload, DelegateDecryptError> {
        let bytes = match &record.encoded_data {
            Some(encoded) => base64url.decode(encoded).map_err(|error| {
                DelegateDecryptError::InvalidDelivery {
                    detail: format!("invalid encoded grant-key delivery data: {error}"),
                }
            })?,
            None => {
                let Some((_, bytes)) = self
                    .read_record(
                        grantee_did,
                        grantor_did,
                        &record.record_id,
                        "read grant-key delivery data",
                    )
                    .await?
                else {
                    return Err(DelegateDecryptError::InvalidDelivery {
                        detail: format!(
                            "grant-key delivery '{}' has no readable data",
                            record.record_id
                        ),
                    });
                };
                bytes
            }
        };
        if bytes.len() as u64 != record.data_size
            || generate_dag_pb_cid_from_bytes(&bytes).to_string() != record.data_cid
        {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: format!(
                    "grant-key delivery '{}' data does not match its descriptor",
                    record.record_id
                ),
            });
        }

        let grantee = self.dids.portable_did(grantee_did).ok_or_else(|| {
            DelegateDecryptError::KeyMaterial {
                detail: format!("grantee DID document not found: {grantee_did}"),
            }
        })?;
        let root_key_id = key_agreement_root_key_id(
            &grantee,
            AgentIdentityError::module_agreement,
            AgentIdentityError::module_x25519,
        )
        .map_err(key_material)?;

        let plaintext = match record.module_path.as_str() {
            ENCRYPTION_MODULE_GRANT_KEY_PATH => {
                let encryption = record.encryption.as_ref().ok_or_else(|| {
                    DelegateDecryptError::InvalidDelivery {
                        detail: "grantKey delivery is missing its encryption envelope".to_string(),
                    }
                })?;
                let derivation_path = vec![
                    DerivationScheme::ModulePath.as_str().to_string(),
                    ENCRYPTION_MODULE_URI.to_string(),
                    ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
                ];
                let private_jwk = self
                    .key_manager
                    .derive_private_jwk(&root_key_id, derivation_path)
                    .await
                    .map_err(key_material)?;
                let derived_key_id = public_thumbprint(&private_jwk)?;
                encryption.validate().map_err(invalid_encryption)?;
                let index = encryption
                    .key_encryption
                    .iter()
                    .position(|entry| {
                        entry.derivation_scheme() == DerivationScheme::ModulePath
                            && entry.key_id() == derived_key_id
                    })
                    .ok_or_else(|| DelegateDecryptError::InvalidDelivery {
                        detail: "grantKey envelope does not target the grantee grantKey key"
                            .to_string(),
                    })?;
                encryption
                    .decrypt_with_key_encryption(index, &private_jwk, &bytes)
                    .map_err(invalid_encryption)?
            }
            ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH => {
                if record.encryption.is_some() {
                    return Err(DelegateDecryptError::InvalidDelivery {
                        detail: "wrappedGrantKey delivery has unexpected encryption metadata"
                            .to_string(),
                    });
                }
                let root_private = self
                    .key_manager
                    .derive_private_jwk(&root_key_id, Vec::new())
                    .await
                    .map_err(key_material)?;
                unwrap_wrapped_grant_key(&bytes, &root_private)?
            }
            other => {
                return Err(DelegateDecryptError::InvalidDelivery {
                    detail: format!("unexpected encryption module path '{other}'"),
                })
            }
        };

        parse_grant_key_payload(&plaintext).map_err(|_| DelegateDecryptError::InvalidDelivery {
            detail: "invalid grant-key payload".to_string(),
        })
    }

    async fn query_deliveries(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        module: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<record_replies::QueryEntry>, DelegateDecryptError> {
        let descriptor = QueryDescriptor {
            message_timestamp: now,
            filter: RecordsFilter {
                recipient: Some(vec![grantee_did.to_string()]),
                module: Some(ENCRYPTION_MODULE_URI.to_string()),
                tags: Some(BTreeMap::from([(
                    "module".to_string(),
                    Filter::Equal(Value::String(module.to_string())),
                )])),
                ..Default::default()
            },
            pagination: None,
            permission_grant_id: None,
            date_sort: None,
        };
        let entries = self
            .query_records(
                grantee_did,
                grantor_did,
                &descriptor,
                "query grant-key deliveries",
            )
            .await?;
        Ok(entries)
    }

    async fn grant_revoked(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DelegateDecryptError> {
        Ok(self
            .oldest_grant_revocation(grantee_did, grantor_did, grant_id, now)
            .await?
            .is_some())
    }

    async fn oldest_grant_revocation(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        grant_id: &str,
        request_timestamp: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, DelegateDecryptError> {
        let descriptor = ReadDescriptor {
            message_timestamp: request_timestamp,
            filter: RecordsFilter {
                parent_id: Some(grant_id.to_string()),
                module: Some(PERMISSIONS_MODULE_URI.to_string()),
                module_path: Some(PERMISSIONS_REVOCATION_PATH.to_string()),
                ..Default::default()
            },
            permission_grant_id: None,
            date_sort: Some(DateSort::UpdatedAscending),
            include_replication_support: None,
        };
        let operation = "query permission grant revocations";
        let message = self
            .signed_request(grantee_did, &descriptor, operation)
            .await?;
        let response = self
            .read_through_request(grantor_did, message, &revocation_usable, operation)
            .await?;
        if response.status.code == 404 {
            return Ok(None);
        }
        if response.status.code != 200 {
            return Err(DelegateDecryptError::Lookup {
                operation,
                detail: format!("({}) {}", response.status.code, response.status.detail),
            });
        }
        let reply: record_replies::Read =
            serde_json::from_value(response.body).map_err(|error| {
                DelegateDecryptError::Lookup {
                    operation,
                    detail: format!("invalid read reply body: {error}"),
                }
            })?;
        let Some(message) = reply.entry.and_then(|entry| entry.records_write) else {
            return Ok(None);
        };
        let Descriptor::Records(records) = &message.descriptor else {
            return Err(DelegateDecryptError::Lookup {
                operation,
                detail: "permission revocation is not a Records message".to_string(),
            });
        };
        let Records::Write(descriptor) = records.as_ref() else {
            return Err(DelegateDecryptError::Lookup {
                operation,
                detail: "permission revocation is not a RecordsWrite".to_string(),
            });
        };
        Ok(Some(descriptor.message_timestamp))
    }

    async fn query_records(
        &self,
        signer_did: &str,
        target_did: &str,
        descriptor: &QueryDescriptor,
        operation: &'static str,
    ) -> Result<Vec<record_replies::QueryEntry>, DelegateDecryptError> {
        let message = self
            .signed_request(signer_did, descriptor, operation)
            .await?;
        let response = self
            .read_through_request(target_did, message, &query_usable, operation)
            .await?;
        if response.status.code != 200 {
            return Err(DelegateDecryptError::Lookup {
                operation,
                detail: format!("({}) {}", response.status.code, response.status.detail),
            });
        }
        let reply: record_replies::Query =
            serde_json::from_value(response.body).map_err(|error| {
                DelegateDecryptError::Lookup {
                    operation,
                    detail: format!("invalid query reply body: {error}"),
                }
            })?;
        Ok(reply.entries.unwrap_or_default())
    }

    async fn read_grant(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        grant_id: &str,
    ) -> Result<Option<PermissionGrant>, DelegateDecryptError> {
        let Some((mut message, data)) = self
            .read_record(grantee_did, grantor_did, grant_id, "read permission grant")
            .await?
        else {
            return Ok(None);
        };
        let Fields::Write(fields) = &mut message.fields else {
            return Ok(None);
        };
        fields.encoded_data = Some(base64url.encode(&data));
        if message
            .fields
            .authorization()
            .author_delegated_grant
            .is_some()
            || message_signer(&message).as_deref() != Some(grantor_did)
        {
            return Ok(None);
        }
        match parse_permission_grant_record(&message, grantor_did) {
            Ok(grant) => Ok(Some(grant)),
            Err(_) => Ok(None),
        }
    }

    async fn module_definition(
        &self,
        grantee_did: &str,
        grantor_did: &str,
        module: &str,
        permission_grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Definition>, DelegateDecryptError> {
        let descriptor = ModulesQueryDescriptor {
            message_timestamp: now,
            filter: Some(QueryFilter {
                module: Some(module.to_string()),
                recipient: None,
            }),
            permission_grant_id: Some(permission_grant_id.to_string()),
        };
        let operation = "query current module definition";
        let message = self
            .signed_request(grantee_did, &descriptor, operation)
            .await?;
        let response = self
            .read_through_request(grantor_did, message, &modules_usable, operation)
            .await?;
        if response.status.code != 200 {
            return Err(DelegateDecryptError::Lookup {
                operation,
                detail: format!("({}) {}", response.status.code, response.status.detail),
            });
        }
        let reply: module_replies::Query =
            serde_json::from_value(response.body).map_err(|error| {
                DelegateDecryptError::Lookup {
                    operation,
                    detail: format!("invalid query reply body: {error}"),
                }
            })?;
        let Some(message) = reply.entries.unwrap_or_default().into_iter().next() else {
            return Ok(None);
        };
        let Descriptor::Modules(modules) = &message.descriptor else {
            return Err(DelegateDecryptError::Verification {
                detail: "module query entry is not a Modules message".to_string(),
            });
        };
        let dwn_rs_core::descriptors::Modules::Configure(configure) = modules.as_ref() else {
            return Err(DelegateDecryptError::Verification {
                detail: "module query entry is not a ModulesConfigure message".to_string(),
            });
        };
        if message_signer(&message).as_deref() != Some(grantor_did) {
            return Err(DelegateDecryptError::Verification {
                detail: "module definition is not signed by the grantor".to_string(),
            });
        }
        if configure.definition.module != module {
            return Err(DelegateDecryptError::Verification {
                detail: format!(
                    "module definition '{}' does not match requested module '{module}'",
                    configure.definition.module
                ),
            });
        }
        Ok(Some(configure.definition.clone()))
    }

    async fn read_record(
        &self,
        signer_did: &str,
        target_did: &str,
        record_id: &str,
        operation: &'static str,
    ) -> Result<Option<(Message<Descriptor>, Vec<u8>)>, DelegateDecryptError> {
        let descriptor = ReadDescriptor {
            message_timestamp: self.cache.now(),
            filter: RecordsFilter {
                record_id: Some(record_id.to_string()),
                ..Default::default()
            },
            permission_grant_id: None,
            date_sort: None,
            include_replication_support: None,
        };
        let message = self
            .signed_request(signer_did, &descriptor, operation)
            .await?;
        let mut response = self
            .read_through_request(target_did, message, &read_usable, operation)
            .await?;
        if response.status.code == 404 {
            return Ok(None);
        }
        if response.status.code != 200 {
            return Err(DelegateDecryptError::Lookup {
                operation,
                detail: format!("({}) {}", response.status.code, response.status.detail),
            });
        }
        let reply: record_replies::Read =
            serde_json::from_value(response.body).map_err(|error| {
                DelegateDecryptError::Lookup {
                    operation,
                    detail: format!("invalid read reply body: {error}"),
                }
            })?;
        let Some(entry) = reply.entry else {
            return Ok(None);
        };
        let Some(message) = entry.records_write else {
            return Ok(None);
        };
        let data = match response.data.take() {
            Some(data) => read_dwn_data(data, operation).await?,
            None => match entry.encoded_data.as_deref() {
                Some(encoded) => {
                    base64url
                        .decode(encoded)
                        .map_err(|error| DelegateDecryptError::Lookup {
                            operation,
                            detail: format!("invalid read encodedData: {error}"),
                        })?
                }
                None => return Ok(None),
            },
        };
        Ok(Some((message, data)))
    }

    async fn signed_request<D>(
        &self,
        signer_did: &str,
        descriptor: &D,
        operation: &'static str,
    ) -> Result<JsonValue, DelegateDecryptError>
    where
        D: MessageDescriptor + Serialize,
    {
        let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
        let signature = self
            .signer
            .sign(signer_did, payload)
            .await
            .map_err(|error| DelegateDecryptError::KeyMaterial {
                detail: format!("sign {operation} request: {error}"),
            })?;
        let descriptor =
            serde_json::to_value(descriptor).map_err(|error| DelegateDecryptError::Lookup {
                operation,
                detail: format!("serialize request descriptor: {error}"),
            })?;
        Ok(json!({
            "descriptor": descriptor,
            "authorization": { "signature": signature },
        }))
    }

    async fn read_through_request(
        &self,
        target_did: &str,
        message: JsonValue,
        usable: &(dyn Fn(&DwnResponse) -> bool + Send + Sync),
        operation: &'static str,
    ) -> Result<DwnResponse, DelegateDecryptError> {
        let request = DwnRequest::new(target_did, message);
        let result = self
            .read_through
            .process(target_did, &request, usable)
            .await
            .map_err(|error| DelegateDecryptError::Lookup {
                operation,
                detail: error.to_string(),
            })?;
        if result.remote == RemoteReadOutcome::Failed && !result.failures.is_empty() {
            if let Some(failure) = result
                .failures
                .iter()
                .find(|failure| failure.kind == RemoteFailureKind::Verification)
            {
                return Err(DelegateDecryptError::Verification {
                    detail: failure.detail.clone(),
                });
            }
            let detail = result
                .failures
                .iter()
                .map(|failure| format!("{}: {}", failure.endpoint, failure.detail))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(DelegateDecryptError::Lookup { operation, detail });
        }
        Ok(result.response)
    }
}

fn resolution_target(module: &str, module_path: Option<&str>) -> ResolutionTarget {
    ResolutionTarget {
        module: module.to_string(),
        module_path: module_path.map(str::to_string),
    }
}

fn role_audience_unsupported(module: &str, module_path: &str) -> DelegateDecryptError {
    DelegateDecryptError::RoleAudienceUnsupported {
        detail: format!(
            "record '{module}' path '{module_path}' has no usable modulePath key entry and role-audience decryption is unsupported"
        ),
    }
}

struct ResolvedRecordKeySource<'a> {
    key: &'a DelegateDecryptionKey,
}

impl RecordKeySource for ResolvedRecordKeySource<'_> {
    fn encryption_key<'a>(
        &'a self,
        _module: &'a str,
        _module_path: &'a str,
    ) -> RecordKeyFuture<'a, RecordEncryptionKey> {
        Box::pin(async move {
            Err(AgentIdentityError::key_manager(
                "resolved delegate source does not encrypt",
            ))
        })
    }

    fn decryption_keys<'a>(
        &'a self,
        _module: &'a str,
        _module_path: &'a str,
    ) -> RecordKeyFuture<'a, Vec<RecordDecryptionKey>> {
        let key_id = self.key.key_id.clone();
        let private_key = self.key.private_key_jwk().clone();
        Box::pin(async move {
            Ok(vec![RecordDecryptionKey {
                key_id,
                private_key,
            }])
        })
    }
}

fn select_covering_entry(
    entries: &BTreeMap<DelegateKeyIdentity, CachedDelegateKey>,
    grantor_did: &str,
    module: &str,
    module_path: Option<&str>,
) -> Option<CachedDelegateKey> {
    let matching = || {
        entries.iter().filter(|(identity, _)| {
            identity.grantor_did == grantor_did && identity.module == module
        })
    };
    if let Some(path) = module_path {
        if let Some((_, entry)) = matching().find(|(identity, _)| {
            matches!(&identity.scope, DelegateKeyScope::ModulePath(scope) if scope == path)
        }) {
            return Some(entry.clone());
        }
        if let Some((_, entry)) = matching()
            .filter_map(|(identity, entry)| match &identity.scope {
                DelegateKeyScope::ModulePath(scope) => {
                    ancestor_scope_len(scope, path).map(|length| (length, entry))
                }
                DelegateKeyScope::Module => None,
            })
            .max_by_key(|(length, _)| *length)
        {
            return Some(entry.clone());
        }
    }
    matching()
        .find(|(identity, _)| matches!(identity.scope, DelegateKeyScope::Module))
        .map(|(_, entry)| entry.clone())
}

fn ancestor_scope_len(scope: &str, target: &str) -> Option<usize> {
    (target.len() > scope.len()
        && target.starts_with(scope)
        && target.as_bytes().get(scope.len()) == Some(&b'/'))
    .then_some(scope.len())
}

fn derive_key_for_target(
    payload: &GrantKeyPayload,
    module: &str,
    module_path: Option<&str>,
) -> Result<DelegateDecryptionKey, DelegateDecryptError> {
    let full_path = full_derivation_path(module, module_path);
    let scope_path = &payload.key_material.derivation_path;
    if !full_path.starts_with(scope_path) {
        return Err(DelegateDecryptError::InvalidDelivery {
            detail: "grant-key scope does not cover the derivation path".to_string(),
        });
    }
    let relative: Vec<&str> = full_path[scope_path.len()..]
        .iter()
        .map(String::as_str)
        .collect();
    let private_bytes = x25519_private_bytes(&payload.key_material.private_key_jwk)?;
    let derived = derive_private_key_bytes(&private_bytes, &relative).map_err(|error| {
        DelegateDecryptError::InvalidDelivery {
            detail: format!("failed to derive delegate key: {error}"),
        }
    })?;
    let derived: [u8; 32] =
        derived
            .try_into()
            .map_err(|_| DelegateDecryptError::InvalidDelivery {
                detail: "derived delegate key has invalid length".to_string(),
            })?;
    let private_key_jwk = x25519_private_jwk(&derived);
    let key_id = public_thumbprint(&private_key_jwk)?;
    Ok(DelegateDecryptionKey {
        key_id,
        private_key_jwk,
    })
}

fn full_derivation_path(module: &str, module_path: Option<&str>) -> Vec<String> {
    let mut path = vec![
        DerivationScheme::ModulePath.as_str().to_string(),
        module.to_string(),
    ];
    if let Some(module_path) = module_path {
        path.extend(module_path.split('/').map(str::to_string));
    }
    path
}

fn x25519_private_bytes(jwk: &JWK) -> Result<[u8; 32], DelegateDecryptError> {
    match &jwk.params {
        Params::OKP(params) if params.curve == "X25519" => params
            .private_key
            .as_ref()
            .and_then(|private| private.0.clone().try_into().ok())
            .ok_or_else(|| DelegateDecryptError::InvalidDelivery {
                detail: "delegate key material is not an X25519 private key".to_string(),
            }),
        _ => Err(DelegateDecryptError::InvalidDelivery {
            detail: "delegate key material is not an X25519 private key".to_string(),
        }),
    }
}

fn x25519_private_jwk(bytes: &[u8; 32]) -> JWK {
    let secret = x25519_dalek::StaticSecret::from(*bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    JWK::from(Params::OKP(OctetParams {
        curve: "X25519".to_string(),
        public_key: Base64urlUInt(public.as_bytes().to_vec()),
        private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
    }))
}

fn public_thumbprint(jwk: &JWK) -> Result<String, DelegateDecryptError> {
    jwk.to_public()
        .thumbprint()
        .map_err(|error| DelegateDecryptError::KeyMaterial {
            detail: format!("cannot thumbprint X25519 key: {error}"),
        })
}

fn key_material(error: impl fmt::Display) -> DelegateDecryptError {
    DelegateDecryptError::KeyMaterial {
        detail: error.to_string(),
    }
}

fn invalid_encryption(error: impl fmt::Display) -> DelegateDecryptError {
    DelegateDecryptError::InvalidDelivery {
        detail: format!("grant-key delivery decryption failed: {error}"),
    }
}

fn map_resolution_error(error: ResolutionError) -> DelegateDecryptError {
    match error {
        ResolutionError::Inactive
        | ResolutionError::Expired
        | ResolutionError::Revoked
        | ResolutionError::ScopeMismatch
        | ResolutionError::TargetNotCovered
        | ResolutionError::DefinitionMissing => DelegateDecryptError::NoCoveringKey {
            detail: error.to_string(),
        },
        other => DelegateDecryptError::InvalidDelivery {
            detail: other.to_string(),
        },
    }
}

struct DeliveryRecord {
    record_id: String,
    signer: Option<String>,
    context_id: Option<String>,
    message_timestamp: DateTime<Utc>,
    author_delegated_grant: Option<Message<Descriptor>>,
    module: String,
    module_path: String,
    recipient: Option<String>,
    data_cid: String,
    data_size: u64,
    encryption: Option<EncryptionEnvelope>,
    tags: Option<MapValue>,
    encoded_data: Option<String>,
}

impl DeliveryRecord {
    fn from_query_entry(entry: &record_replies::QueryEntry) -> Result<Self, DelegateDecryptError> {
        let Descriptor::Records(records) = &entry.message.descriptor else {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "grant-key record is not a Records message".to_string(),
            });
        };
        let Records::Write(descriptor) = records.as_ref() else {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "grant-key record is not a RecordsWrite".to_string(),
            });
        };
        let Fields::Write(fields) = &entry.message.fields else {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "grant-key record has no write fields".to_string(),
            });
        };
        let record_id =
            fields
                .record_id
                .clone()
                .ok_or_else(|| DelegateDecryptError::InvalidDelivery {
                    detail: "grant-key record has no recordId".to_string(),
                })?;
        let author_delegated_grant = fields
            .authorization
            .author_delegated_grant
            .as_deref()
            .cloned()
            .map(Message::from);
        Ok(Self {
            record_id,
            signer: message_signer(&entry.message),
            context_id: fields.context_id.clone(),
            message_timestamp: descriptor.message_timestamp,
            author_delegated_grant,
            module: descriptor.module.clone(),
            module_path: descriptor.module_path.clone(),
            recipient: descriptor.recipient.clone(),
            data_cid: descriptor.data_cid.clone(),
            data_size: descriptor.data_size,
            encryption: fields.encryption.clone(),
            tags: descriptor.tags.clone(),
            encoded_data: entry.encoded_data.clone(),
        })
    }
}

fn delivery_tags(tags: Option<&MapValue>) -> Result<DeliveryTags, DelegateDecryptError> {
    let required = |name: &str| -> Result<String, DelegateDecryptError> {
        match tags.and_then(|tags| tags.get(name)) {
            Some(Value::String(value)) => Ok(value.clone()),
            Some(Value::Cid(cid)) => Ok(cid.to_string()),
            _ => Err(DelegateDecryptError::InvalidDelivery {
                detail: format!("grant-key record is missing string tag '{name}'"),
            }),
        }
    };
    let module_path = match tags.and_then(|tags| tags.get("modulePath")) {
        None => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(Value::Cid(cid)) => Some(cid.to_string()),
        Some(_) => {
            return Err(DelegateDecryptError::InvalidDelivery {
                detail: "grant-key record tag 'modulePath' is not a string".to_string(),
            })
        }
    };
    Ok(DeliveryTags {
        grant_id: required("grantId")?,
        module: required("module")?,
        module_path,
        key_id: required("keyId")?,
    })
}

fn unwrap_wrapped_grant_key(
    bytes: &[u8],
    root_private: &JWK,
) -> Result<Vec<u8>, DelegateDecryptError> {
    let envelope: WrappedGrantKeyEnvelope =
        serde_json::from_slice(bytes).map_err(|error| DelegateDecryptError::InvalidDelivery {
            detail: format!("invalid wrapped grant-key envelope: {error}"),
        })?;
    if envelope.format != WRAPPED_GRANT_KEY_FORMAT
        || envelope.key_encryption.algorithm != KEY_AGREEMENT_ALGORITHM
        || envelope.content_encryption.algorithm != CONTENT_ENCRYPTION_ALGORITHM
    {
        return Err(DelegateDecryptError::InvalidDelivery {
            detail: "wrapped grant-key envelope has unexpected algorithm or format".to_string(),
        });
    }
    let root_public = public_thumbprint(root_private)?;
    if envelope.key_encryption.key_id != root_public {
        return Err(DelegateDecryptError::InvalidDelivery {
            detail: "wrapped grant-key envelope does not target the grantee root key".to_string(),
        });
    }
    if !is_public_x25519_jwk(&envelope.key_encryption.ephemeral_public_key) {
        return Err(DelegateDecryptError::InvalidDelivery {
            detail: "wrapped grant-key envelope has an invalid ephemeral public key".to_string(),
        });
    }
    let ciphertext = base64url.decode(&envelope.ciphertext).map_err(|error| {
        DelegateDecryptError::InvalidDelivery {
            detail: format!("invalid wrapped grant-key ciphertext: {error}"),
        }
    })?;
    let encryption = EncryptionEnvelope {
        algorithm: ContentEncryptionAlgorithm::A256Ctr,
        initialization_vector: envelope.content_encryption.initialization_vector,
        key_encryption: vec![KeyEncryption::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: envelope.key_encryption.key_id,
            ephemeral_public_key: envelope.key_encryption.ephemeral_public_key,
            encrypted_key: envelope.key_encryption.encrypted_key,
        }],
    };
    encryption
        .decrypt(root_private, &ciphertext)
        .map_err(invalid_encryption)
}

fn is_public_x25519_jwk(jwk: &JWK) -> bool {
    match &jwk.params {
        Params::OKP(params) => {
            params.curve == "X25519"
                && params.private_key.is_none()
                && params.public_key.0.len() == 32
        }
        _ => false,
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedGrantKeyEnvelope {
    format: String,
    #[serde(rename = "keyEncryption")]
    key_encryption: WrappedKeyEncryption,
    #[serde(rename = "contentEncryption")]
    content_encryption: WrappedContentEncryption,
    ciphertext: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedKeyEncryption {
    algorithm: String,
    #[serde(rename = "keyId")]
    key_id: String,
    #[serde(rename = "ephemeralPublicKey")]
    ephemeral_public_key: JWK,
    #[serde(rename = "encryptedKey")]
    encrypted_key: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedContentEncryption {
    algorithm: String,
    #[serde(rename = "initializationVector")]
    initialization_vector: String,
}

fn query_usable(response: &DwnResponse) -> bool {
    response.status.code == 200
        && response
            .body
            .get("entries")
            .and_then(JsonValue::as_array)
            .is_some_and(|entries| !entries.is_empty())
}

fn modules_usable(response: &DwnResponse) -> bool {
    query_usable(response)
}

fn read_usable(response: &DwnResponse) -> bool {
    if response.status.code != 200 {
        return false;
    }
    let has_entry = response
        .body
        .get("entry")
        .and_then(|entry| entry.get("recordsWrite"))
        .is_some();
    let has_data = response.data.is_some()
        || response
            .body
            .get("entry")
            .and_then(|entry| entry.get("encodedData"))
            .and_then(JsonValue::as_str)
            .is_some();
    has_entry && has_data
}

fn revocation_usable(response: &DwnResponse) -> bool {
    response.status.code == 200
        && response
            .body
            .get("entry")
            .and_then(|entry| entry.get("recordsWrite"))
            .is_some()
}

async fn read_dwn_data(
    data: DwnData,
    operation: &'static str,
) -> Result<Vec<u8>, DelegateDecryptError> {
    match data {
        DwnData::Buffered(bytes) => Ok(bytes.to_vec()),
        DwnData::Stream(mut stream) => {
            let mut bytes = Vec::new();
            loop {
                match stream.next_chunk().await {
                    Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
                    Ok(None) => return Ok(bytes),
                    Err(error) => {
                        return Err(DelegateDecryptError::Lookup {
                            operation,
                            detail: error.to_string(),
                        })
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use dwn_rs_core::auth::{Jws, PrivateJwkSigner};
    use dwn_rs_core::cid::{generate_cid_from_json, generate_cid_from_serialized};
    use dwn_rs_core::descriptors::records::{entry_id, WriteDescriptor};
    use dwn_rs_core::encryption::resolution::{KeyMaterial, PayloadScope};
    use dwn_rs_core::encryption::{EncryptionInput, KeyAgreementAlgorithm, KeyEncryptionInput};
    use dwn_rs_core::permissions::{
        ModulePath, PermissionGrantData, PermissionScope, RecordsMethod, RecordsScope,
        RecordsSelector, PERMISSIONS_GRANT_PATH,
    };
    use serde_json::Value as JsonValue;

    use crate::agent::{DidMetadata, MemoryKeyManager, PortableDid};
    use crate::dwn::test_support::{
        modules_body, native_definition, query_body, resolver_for, response,
        signed_modules_configure, signer_for,
    };
    use crate::dwn::{
        DwnEndpointError, DwnFuture, DwnReadThroughExecutor, DwnTransportError, RemoteDwnTransport,
        RemoteResponseVerifier,
    };
    use crate::stores::{StoreError, StoreFuture};
    use ssi_jwk::JWK;

    const OWNER: &str = "did:example:owner";
    const GRANTEE: &str = "did:example:grantee";
    const DELEGATE: &str = "did:example:delegate";
    const MODULE: &str = "https://example.com/notes";
    const GRANT_PATH: &str = "team";

    fn fixed_clock(start: DateTime<Utc>) -> (AgentClock, Arc<Mutex<DateTime<Utc>>>) {
        let now = Arc::new(Mutex::new(start));
        let handle = now.clone();
        let clock: AgentClock = Arc::new(move || *handle.lock().unwrap());
        (clock, now)
    }

    fn x25519_keypair(seed: u8, key_id: Option<&str>) -> (JWK, JWK) {
        let secret = x25519_dalek::StaticSecret::from([seed; 32]);
        let public = x25519_dalek::PublicKey::from(&secret);
        let mut private = json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": base64url.encode(public.as_bytes()),
            "d": base64url.encode(secret.to_bytes()),
        });
        let mut public_jwk = json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": base64url.encode(public.as_bytes()),
        });
        if let Some(key_id) = key_id {
            private["kid"] = json!(key_id);
            public_jwk["kid"] = json!(key_id);
        }
        (
            serde_json::from_value(private).unwrap(),
            serde_json::from_value(public_jwk).unwrap(),
        )
    }

    fn portable_did(did: &str, public_jwk: &JWK) -> PortableDid {
        let document = json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#enc"),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": serde_json::to_value(public_jwk).unwrap(),
            }],
            "keyAgreement": [format!("{did}#enc")],
        });
        PortableDid {
            uri: did.to_string(),
            document: serde_json::from_value(document).unwrap(),
            metadata: DidMetadata {
                published: Some(false),
                extra: Default::default(),
            },
            private_keys: None,
        }
    }

    struct TestSigner {
        signers: BTreeMap<String, PrivateJwkSigner>,
    }

    impl StoreDwnSigner for TestSigner {
        fn sign<'a>(
            &'a self,
            tenant: &'a str,
            payload: StoreSigningPayload,
        ) -> StoreFuture<'a, Result<Jws, StoreError>> {
            Box::pin(async move {
                let signer = self
                    .signers
                    .get(tenant)
                    .ok_or_else(|| StoreError::Client(format!("no signer for {tenant}")))?;
                Jws::create(&payload, std::slice::from_ref(signer))
                    .await
                    .map_err(|error| StoreError::Client(error.to_string()))
            })
        }
    }

    #[derive(Default)]
    struct FakeState {
        delivery_entries: Vec<JsonValue>,
        modules: Vec<JsonValue>,
        grant_message: Option<JsonValue>,
        grant_encoded: Option<String>,
        revoked: bool,
        revoked_ids: BTreeMap<String, DateTime<Utc>>,
        fail_revocation: bool,
        local_delivery_empty: bool,
        delivery_queries: Arc<AtomicUsize>,
        grant_reads: Arc<AtomicUsize>,
        revocation_queries: Arc<AtomicUsize>,
        module_queries: Arc<AtomicUsize>,
        delivery_reads: Arc<AtomicUsize>,
    }

    struct FakeExecutor {
        state: Arc<Mutex<FakeState>>,
    }

    impl DwnReadThroughExecutor for FakeExecutor {
        fn process<'a>(
            &'a self,
            request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            let state = self.state.clone();
            let message = request.message.clone();
            Box::pin(async move {
                let descriptor = &message["descriptor"];
                let interface = descriptor["interface"].as_str().unwrap_or_default();
                let method = descriptor["method"].as_str().unwrap_or_default();
                let state = state.lock().unwrap();
                match (interface, method) {
                    ("Records", "Query") => {
                        if descriptor["filter"]["module"].as_str() == Some(ENCRYPTION_MODULE_URI) {
                            state.delivery_queries.fetch_add(1, Ordering::SeqCst);
                            let entries = if state.local_delivery_empty {
                                Vec::new()
                            } else {
                                state.delivery_entries.clone()
                            };
                            return Ok(response(200, query_body(entries)));
                        }
                        if descriptor["filter"]["parentId"].is_string() {
                            return Ok(response(200, query_body(Vec::new())));
                        }
                        Ok(response(200, query_body(Vec::new())))
                    }
                    ("Records", "Read") => {
                        if descriptor["filter"]["parentId"].is_string() {
                            state.revocation_queries.fetch_add(1, Ordering::SeqCst);
                            if state.fail_revocation {
                                return Ok(response(500, json!({})));
                            }
                            let parent_id = descriptor["filter"]["parentId"]
                                .as_str()
                                .unwrap_or_default();
                            let revoked_at =
                                state.revoked_ids.get(parent_id).copied().or_else(|| {
                                    state.revoked.then(|| {
                                        "2000-01-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap()
                                    })
                                });
                            if let Some(revoked_at) = revoked_at {
                                let mut revocation = state.grant_message.clone().unwrap();
                                revocation["descriptor"]["messageTimestamp"] =
                                    serde_json::to_value(revoked_at).unwrap();
                                let body = json!({
                                    "entry": {
                                        "recordsWrite": revocation,
                                    }
                                });
                                return Ok(response(200, body));
                            }
                            return Ok(response(404, json!({})));
                        }
                        let record_id = descriptor["filter"]["recordId"]
                            .as_str()
                            .unwrap_or_default();
                        if state.delivery_reads.load(Ordering::SeqCst) == 0
                            && record_id.starts_with("grantKey")
                        {
                            state.delivery_reads.fetch_add(1, Ordering::SeqCst);
                        }
                        if let Some(grant_message) = &state.grant_message {
                            if descriptor["filter"]["recordId"] == grant_message["recordId"] {
                                state.grant_reads.fetch_add(1, Ordering::SeqCst);
                                let body = json!({
                                    "entry": {
                                        "recordsWrite": grant_message,
                                        "encodedData": state.grant_encoded.clone().unwrap_or_default(),
                                    }
                                });
                                return Ok(response(200, body));
                            }
                        }
                        Ok(response(404, json!({})))
                    }
                    ("Modules", "Query") => {
                        state.module_queries.fetch_add(1, Ordering::SeqCst);
                        let entries = state.modules.clone();
                        Ok(response(200, modules_body(entries)))
                    }
                    _ => Ok(response(400, json!({}))),
                }
            })
        }
    }

    struct FakeRemote {
        state: Arc<Mutex<FakeState>>,
    }

    impl RemoteDwnTransport for FakeRemote {
        fn resolve_endpoints<'a>(
            &'a self,
            _target_did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            Box::pin(async { Ok(vec!["https://remote.example".to_string()]) })
        }

        fn send<'a>(
            &'a self,
            _endpoint: &'a str,
            request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            let state = self.state.clone();
            let message = request.message.clone();
            Box::pin(async move {
                let descriptor = &message["descriptor"];
                if descriptor["interface"].as_str() == Some("Records")
                    && descriptor["method"].as_str() == Some("Read")
                    && descriptor["filter"]["parentId"].is_string()
                {
                    return Ok(response(404, json!({})));
                }
                let entries = if descriptor["interface"].as_str() == Some("Records")
                    && descriptor["method"].as_str() == Some("Query")
                    && descriptor["filter"]["module"].as_str() == Some(ENCRYPTION_MODULE_URI)
                {
                    state.lock().unwrap().delivery_entries.clone()
                } else {
                    Vec::new()
                };
                Ok(response(200, query_body(entries)))
            })
        }
    }

    struct TestEnv {
        clock: AgentClock,
        now: Arc<Mutex<DateTime<Utc>>>,
        signer: Arc<TestSigner>,
        key_manager: Arc<MemoryKeyManager>,
        root_key_id: String,
        root_public: JWK,
        dids: Arc<dyn StoreTenantDids>,
        state: Arc<Mutex<FakeState>>,
    }

    impl TestEnv {
        async fn new(
            start: DateTime<Utc>,
            grant_expires: DateTime<Utc>,
            grant_scope_path: Option<&str>,
        ) -> Self {
            let (clock, now) = fixed_clock(start);
            let (root_private, root_public) = x25519_keypair(7, Some(&format!("{GRANTEE}#enc")));
            let root_key_id = format!("{GRANTEE}#enc");
            let key_manager = Arc::new(MemoryKeyManager::default());
            key_manager.import_private_jwk(root_private).await.unwrap();
            let mut did_map = BTreeMap::new();
            did_map.insert(GRANTEE.to_string(), portable_did(GRANTEE, &root_public));
            let dids: Arc<dyn StoreTenantDids> = Arc::new(did_map);
            let signer = Arc::new(TestSigner {
                signers: BTreeMap::from([
                    (OWNER.to_string(), signer_for(OWNER)),
                    (GRANTEE.to_string(), signer_for(GRANTEE)),
                ]),
            });

            let scope = PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Read,
                module: MODULE.to_string(),
                selector: grant_scope_path
                    .map(|path| RecordsSelector::ModulePath(ModulePath(path.to_string()))),
            });
            let grant_data = PermissionGrantData {
                date_expires: grant_expires,
                scope,
                description: None,
                request_id: None,
                delegated: Some(true),
                conditions: None,
                connect_session: None,
            };
            let grant_bytes = serde_json::to_vec(&grant_data).unwrap();
            let grant_data_cid = generate_dag_pb_cid_from_bytes(&grant_bytes).to_string();
            let grant_descriptor = WriteDescriptor {
                module: PERMISSIONS_MODULE_URI.to_string(),
                module_path: PERMISSIONS_GRANT_PATH.to_string(),
                recipient: Some(GRANTEE.to_string()),
                schema: None,
                tags: None,
                parent_id: None,
                data_cid: grant_data_cid,
                data_size: grant_bytes.len() as u64,
                date_created: start,
                message_timestamp: start,
                published: None,
                date_published: None,
                data_format: "application/json".to_string(),
                permission_grant_id: None,
                squash: None,
            };
            let (grant_message, _) = write_message(OWNER, grant_descriptor, None).await;
            let grant_encoded = base64url.encode(&grant_bytes);
            let state = Arc::new(Mutex::new(FakeState {
                grant_message: Some(grant_message),
                grant_encoded: Some(grant_encoded),
                ..Default::default()
            }));
            Self {
                clock,
                now,
                signer,
                key_manager,
                root_key_id,
                root_public,
                dids,
                state,
            }
        }

        fn grant_id(&self) -> String {
            let state = self.state.lock().unwrap();
            state.grant_message.as_ref().unwrap()["recordId"]
                .as_str()
                .unwrap()
                .to_string()
        }

        fn now(&self) -> DateTime<Utc> {
            *self.now.lock().unwrap()
        }

        fn service(&self) -> DelegateDecryption {
            self.service_with_remote(None)
        }

        fn service_with_remote(
            &self,
            remote: Option<Arc<dyn RemoteDwnTransport>>,
        ) -> DelegateDecryption {
            let read_through = Arc::new(DwnReadThrough::new(
                Arc::new(FakeExecutor {
                    state: self.state.clone(),
                }),
                remote,
                RemoteResponseVerifier::new(resolver_for(&[OWNER, GRANTEE])),
            ));
            DelegateDecryption::new(
                read_through,
                self.signer.clone(),
                self.key_manager.clone(),
                self.dids.clone(),
            )
            .with_cache(Arc::new(DelegateDecryptionKeyCache::new(
                self.clock.clone(),
            )))
        }

        async fn payload(&self, module_path: Option<&str>, seed: u8) -> GrantKeyPayload {
            let (private_key_jwk, public_key_jwk) = x25519_keypair(seed, None);
            let key_id = public_key_jwk.thumbprint().unwrap();
            let mut derivation_path = vec!["modulePath".to_string(), MODULE.to_string()];
            if let Some(path) = module_path {
                derivation_path.extend(path.split('/').map(str::to_string));
            }
            GrantKeyPayload {
                grant_id: self.grant_id(),
                scope: dwn_rs_core::encryption::resolution::PayloadScope {
                    scheme: "modulePath".to_string(),
                    module: MODULE.to_string(),
                    module_path: module_path.map(str::to_string),
                },
                key_material: dwn_rs_core::encryption::resolution::KeyMaterial {
                    algorithm: KEY_AGREEMENT_ALGORITHM.to_string(),
                    derivation_scheme: "modulePath".to_string(),
                    key_id,
                    derivation_path,
                    public_key_jwk,
                    private_key_jwk,
                },
            }
        }

        async fn delivery_entry(&self, payload: &GrantKeyPayload, kind: DeliveryKind) -> JsonValue {
            self.delivery_entry_with_author(payload, kind, OWNER, None)
                .await
        }

        async fn delivery_entry_authored_by(
            &self,
            payload: &GrantKeyPayload,
            kind: DeliveryKind,
            author: &str,
        ) -> JsonValue {
            self.delivery_entry_with_author(payload, kind, author, None)
                .await
        }

        async fn delivery_entry_delegated(
            &self,
            payload: &GrantKeyPayload,
            kind: DeliveryKind,
            signer: &str,
            delegated_grant: &JsonValue,
        ) -> JsonValue {
            self.delivery_entry_with_author(payload, kind, OWNER, Some((signer, delegated_grant)))
                .await
        }

        async fn delivery_entry_with_author(
            &self,
            payload: &GrantKeyPayload,
            kind: DeliveryKind,
            author: &str,
            delegation: Option<(&str, &JsonValue)>,
        ) -> JsonValue {
            self.delivery_entry_with_author_and_bytes(payload, kind, author, delegation, None)
                .await
        }

        async fn delivery_entry_with_payload_bytes(
            &self,
            payload: &GrantKeyPayload,
            payload_bytes: Vec<u8>,
            kind: DeliveryKind,
        ) -> JsonValue {
            self.delivery_entry_with_author_and_bytes(
                payload,
                kind,
                OWNER,
                None,
                Some(payload_bytes),
            )
            .await
        }

        async fn delivery_entry_with_author_and_bytes(
            &self,
            payload: &GrantKeyPayload,
            kind: DeliveryKind,
            author: &str,
            delegation: Option<(&str, &JsonValue)>,
            payload_bytes: Option<Vec<u8>>,
        ) -> JsonValue {
            let payload_bytes = payload_bytes.unwrap_or_else(|| payload_to_json(payload));
            let (data_bytes, encryption) = match kind {
                DeliveryKind::Encrypted => {
                    let path = vec![
                        DerivationScheme::ModulePath.as_str().to_string(),
                        ENCRYPTION_MODULE_URI.to_string(),
                        ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
                    ];
                    let public_key = self
                        .key_manager
                        .derive_public_jwk(&self.root_key_id, path)
                        .await
                        .unwrap();
                    let key_id = public_key.thumbprint().unwrap();
                    let cek = [7u8; 32];
                    let iv = [9u8; 16];
                    let encryption = EncryptionEnvelope::build_encryption(&EncryptionInput {
                        algorithm: None,
                        key: cek.to_vec(),
                        initialization_vector: iv.to_vec(),
                        key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                            key_id,
                            public_key,
                        }],
                    })
                    .unwrap();
                    let ciphertext =
                        EncryptionEnvelope::ctr_encrypt(&cek, &iv, &payload_bytes).unwrap();
                    (ciphertext, Some(encryption))
                }
                DeliveryKind::Wrapped => {
                    let root_public = self.root_public.clone();
                    let key_id = root_public.thumbprint().unwrap();
                    let cek = [8u8; 32];
                    let iv = [10u8; 16];
                    let encryption = EncryptionEnvelope::build_encryption(&EncryptionInput {
                        algorithm: None,
                        key: cek.to_vec(),
                        initialization_vector: iv.to_vec(),
                        key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                            key_id,
                            public_key: root_public,
                        }],
                    })
                    .unwrap();
                    let (key_id, ephemeral_public_key, encrypted_key) =
                        match &encryption.key_encryption[0] {
                            KeyEncryption::ModulePath {
                                key_id,
                                ephemeral_public_key,
                                encrypted_key,
                                ..
                            } => (
                                key_id.clone(),
                                ephemeral_public_key.clone(),
                                encrypted_key.clone(),
                            ),
                            _ => unreachable!(),
                        };
                    let ciphertext =
                        EncryptionEnvelope::ctr_encrypt(&cek, &iv, &payload_bytes).unwrap();
                    let envelope = json!({
                        "format": WRAPPED_GRANT_KEY_FORMAT,
                        "keyEncryption": {
                            "algorithm": KEY_AGREEMENT_ALGORITHM,
                            "keyId": key_id,
                            "ephemeralPublicKey": serde_json::to_value(ephemeral_public_key).unwrap(),
                            "encryptedKey": encrypted_key,
                        },
                        "contentEncryption": {
                            "algorithm": CONTENT_ENCRYPTION_ALGORITHM,
                            "initializationVector": base64url.encode(iv),
                        },
                        "ciphertext": base64url.encode(&ciphertext),
                    });
                    (serde_json::to_vec(&envelope).unwrap(), None)
                }
            };
            let mut tags = MapValue::from([
                (
                    "grantId".to_string(),
                    Value::String(payload.grant_id.clone()),
                ),
                (
                    "module".to_string(),
                    Value::String(payload.scope.module.clone()),
                ),
                (
                    "keyId".to_string(),
                    Value::String(payload.key_material.key_id.clone()),
                ),
            ]);
            if let Some(module_path) = &payload.scope.module_path {
                tags.insert("modulePath".to_string(), Value::String(module_path.clone()));
            }
            let module_path = match kind {
                DeliveryKind::Encrypted => ENCRYPTION_MODULE_GRANT_KEY_PATH,
                DeliveryKind::Wrapped => ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
            };
            let descriptor = WriteDescriptor {
                module: ENCRYPTION_MODULE_URI.to_string(),
                module_path: module_path.to_string(),
                recipient: Some(GRANTEE.to_string()),
                schema: None,
                tags: Some(tags),
                parent_id: None,
                data_cid: generate_dag_pb_cid_from_bytes(&data_bytes).to_string(),
                data_size: data_bytes.len() as u64,
                date_created: self.now(),
                message_timestamp: self.now(),
                published: None,
                date_published: None,
                data_format: "application/json".to_string(),
                permission_grant_id: None,
                squash: None,
            };
            let (mut message, _) = write_message(author, descriptor, encryption.as_ref()).await;
            if let Some((signer, delegated_grant)) = delegation {
                message = attach_author_delegated_grant(message, delegated_grant, signer).await;
            }
            message["encodedData"] = json!(base64url.encode(&data_bytes));
            message
        }
    }

    fn payload_to_json(payload: &GrantKeyPayload) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "grantId": payload.grant_id,
            "scope": {
                "scheme": payload.scope.scheme,
                "module": payload.scope.module,
                "modulePath": payload.scope.module_path,
            },
            "keyMaterial": {
                "algorithm": payload.key_material.algorithm,
                "derivationScheme": payload.key_material.derivation_scheme,
                "keyId": payload.key_material.key_id,
                "derivationPath": payload.key_material.derivation_path,
                "publicKeyJwk": payload.key_material.public_key_jwk,
                "privateKeyJwk": payload.key_material.private_key_jwk,
            },
        }))
        .unwrap()
    }

    #[derive(Clone, Copy)]
    enum DeliveryKind {
        Encrypted,
        Wrapped,
    }

    async fn write_message(
        author: &str,
        descriptor: WriteDescriptor,
        encryption: Option<&EncryptionEnvelope>,
    ) -> (JsonValue, String) {
        let record_id = entry_id(author, &descriptor).unwrap();
        let context_id = record_id.clone();
        let descriptor_json = serde_json::to_value(&descriptor).unwrap();
        let mut payload = json!({
            "descriptorCid": generate_cid_from_json(&descriptor_json).unwrap().to_string(),
            "recordId": record_id,
            "contextId": context_id,
        });
        if let Some(encryption) = encryption {
            payload["encryptionCid"] = json!(generate_cid_from_serialized(encryption)
                .unwrap()
                .to_string());
        }
        let signature = Jws::create(
            serde_json::to_vec(&payload).unwrap().as_slice(),
            &[signer_for(author)],
        )
        .await
        .unwrap();
        let mut message = json!({
            "descriptor": descriptor_json,
            "recordId": record_id,
            "contextId": context_id,
            "authorization": { "signature": signature },
        });
        if let Some(encryption) = encryption {
            message["encryption"] = serde_json::to_value(encryption).unwrap();
        }
        (message, record_id)
    }

    async fn build_grant_message(
        grantor: &str,
        grantee: &str,
        scope: PermissionScope,
        date_created: DateTime<Utc>,
        date_expires: DateTime<Utc>,
        include_encoded_data: bool,
    ) -> (JsonValue, String, String) {
        let grant_data = PermissionGrantData {
            date_expires,
            scope,
            description: None,
            request_id: None,
            delegated: Some(true),
            conditions: None,
            connect_session: None,
        };
        let grant_bytes = serde_json::to_vec(&grant_data).unwrap();
        let encoded = base64url.encode(&grant_bytes);
        let descriptor = WriteDescriptor {
            module: PERMISSIONS_MODULE_URI.to_string(),
            module_path: PERMISSIONS_GRANT_PATH.to_string(),
            recipient: Some(grantee.to_string()),
            schema: None,
            tags: None,
            parent_id: None,
            data_cid: generate_dag_pb_cid_from_bytes(&grant_bytes).to_string(),
            data_size: grant_bytes.len() as u64,
            date_created,
            message_timestamp: date_created,
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let (mut message, record_id) = write_message(grantor, descriptor, None).await;
        if include_encoded_data {
            message["encodedData"] = json!(encoded);
        }
        (message, record_id, encoded)
    }

    async fn attach_author_delegated_grant(
        mut message: JsonValue,
        grant: &JsonValue,
        signer: &str,
    ) -> JsonValue {
        let grant_message: Message<Descriptor> = serde_json::from_value(grant.clone()).unwrap();
        let grant_cid = grant_message.cid().unwrap().to_string();
        let descriptor_json = message["descriptor"].clone();
        let mut payload = json!({
            "descriptorCid": generate_cid_from_json(&descriptor_json).unwrap().to_string(),
            "recordId": message["recordId"].as_str().unwrap(),
            "contextId": message["contextId"].as_str().unwrap(),
            "delegatedGrantId": grant_cid,
        });
        if let Some(encryption) = message.get("encryption") {
            payload["encryptionCid"] = json!(generate_cid_from_serialized(encryption)
                .unwrap()
                .to_string());
        }
        let signature = Jws::create(
            serde_json::to_vec(&payload).unwrap().as_slice(),
            &[signer_for(signer)],
        )
        .await
        .unwrap();
        message["authorization"] = json!({
            "signature": signature,
            "authorDelegatedGrant": grant,
        });
        message
    }

    fn synthetic_entry(grantor: &str, module_path: Option<&str>, seed: u8) -> CachedDelegateKey {
        let (private_key_jwk, public_key_jwk) = x25519_keypair(seed, None);
        let key_id = public_key_jwk.thumbprint().unwrap();
        let mut derivation_path = vec![
            DerivationScheme::ModulePath.as_str().to_string(),
            MODULE.to_string(),
        ];
        if let Some(path) = module_path {
            derivation_path.extend(path.split('/').map(str::to_string));
        }
        let payload = GrantKeyPayload {
            grant_id: "grant-1".to_string(),
            scope: dwn_rs_core::encryption::resolution::PayloadScope {
                scheme: "modulePath".to_string(),
                module: MODULE.to_string(),
                module_path: module_path.map(str::to_string),
            },
            key_material: dwn_rs_core::encryption::resolution::KeyMaterial {
                algorithm: KEY_AGREEMENT_ALGORITHM.to_string(),
                derivation_scheme: "modulePath".to_string(),
                key_id,
                derivation_path,
                public_key_jwk,
                private_key_jwk,
            },
        };
        let scope = match module_path {
            Some(path) => DelegateKeyScope::ModulePath(path.to_string()),
            None => DelegateKeyScope::Module,
        };
        CachedDelegateKey {
            identity: DelegateKeyIdentity {
                grantor_did: grantor.to_string(),
                module: MODULE.to_string(),
                scope,
            },
            tags: DeliveryTags {
                grant_id: payload.grant_id.clone(),
                module: MODULE.to_string(),
                module_path: module_path.map(str::to_string),
                key_id: payload.key_material.key_id.clone(),
            },
            payload,
            delivery_path: ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
            has_envelope: true,
            grant_id: "grant-1".to_string(),
        }
    }

    fn entry_map(
        entries: Vec<CachedDelegateKey>,
    ) -> BTreeMap<DelegateKeyIdentity, CachedDelegateKey> {
        entries
            .into_iter()
            .map(|entry| (entry.identity.clone(), entry))
            .collect()
    }

    // Covers: ENBOX-ENC-002, ENBOX-ENC-003
    #[test]
    fn covering_selection_prefers_exact_then_longest_ancestor_then_module() {
        let module = synthetic_entry(OWNER, None, 1);
        let team = synthetic_entry(OWNER, Some("team"), 2);
        let team_sub = synthetic_entry(OWNER, Some("team/sub"), 3);
        let exact = synthetic_entry(OWNER, Some("team/sub/doc"), 4);

        let entries = entry_map(vec![
            module.clone(),
            team.clone(),
            team_sub.clone(),
            exact.clone(),
        ]);
        assert_eq!(
            select_covering_entry(&entries, OWNER, MODULE, Some("team/sub/doc"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            exact.payload.key_material.key_id
        );
        assert_eq!(
            select_covering_entry(&entries, OWNER, MODULE, Some("team/sub/other"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            team_sub.payload.key_material.key_id
        );
        assert_eq!(
            select_covering_entry(&entries, OWNER, MODULE, Some("team/other"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            team.payload.key_material.key_id
        );
        // Prefix collision is not an ancestor.
        assert_eq!(
            select_covering_entry(&entries, OWNER, MODULE, Some("teamwork/doc"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            module.payload.key_material.key_id
        );
        // Path-less target only matches a module scope.
        assert_eq!(
            select_covering_entry(&entries, OWNER, MODULE, None)
                .unwrap()
                .payload
                .key_material
                .key_id,
            module.payload.key_material.key_id
        );
        let path_only = entry_map(vec![team.clone(), team_sub.clone()]);
        assert!(select_covering_entry(&path_only, OWNER, MODULE, None).is_none());
        assert!(select_covering_entry(&path_only, OWNER, MODULE, Some("other/doc")).is_none());
    }

    #[test]
    fn cache_ttl_clear_and_eviction() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let (clock, now) = fixed_clock(start);
        let cache = DelegateDecryptionKeyCache::new(clock);
        let entry = synthetic_entry(OWNER, Some("team"), 1);
        cache.merge_verified(GRANTEE, vec![entry.clone()]);
        assert_eq!(cache.entry_count(), 1);
        assert!(cache
            .select_cached(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .is_some());

        // Still live just before the 24h boundary.
        *now.lock().unwrap() = start + chrono::Duration::minutes(24 * 60 - 1);
        assert!(cache
            .select_cached(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .is_some());
        // Expiry at exactly 24h evicts the delegate slot.
        *now.lock().unwrap() = start + chrono::Duration::hours(24);
        assert!(cache
            .select_cached(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .is_none());
        assert_eq!(cache.entry_count(), 0);

        // A successful merge refreshes the delegate array TTL for existing entries.
        let start = *now.lock().unwrap();
        cache.merge_verified(GRANTEE, vec![entry.clone()]);
        *now.lock().unwrap() = start + chrono::Duration::hours(12);
        cache.merge_verified(GRANTEE, vec![synthetic_entry(OWNER, Some("team/sub"), 2)]);
        let first_deadline = *now.lock().unwrap() + chrono::Duration::hours(12);
        *now.lock().unwrap() = first_deadline;
        assert!(cache
            .select_cached(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .is_some());
        *now.lock().unwrap() = start + chrono::Duration::hours(12) + chrono::Duration::hours(24);
        assert!(cache
            .select_cached(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .is_none());

        // Named clear is isolated; None clears all.
        *now.lock().unwrap() = start;
        cache.merge_verified(GRANTEE, vec![entry.clone()]);
        cache.merge_verified("did:example:other", vec![entry.clone()]);
        assert_eq!(cache.clear_delegate_decryption_keys(Some(GRANTEE)), 1);
        assert_eq!(cache.entry_count(), 1);
        assert_eq!(cache.clear_delegate_decryption_keys(None), 1);
        assert_eq!(cache.entry_count(), 0);

        cache.merge_verified(GRANTEE, vec![entry.clone()]);
        let identity = entry.identity.clone();
        cache.evict(GRANTEE, &identity);
        assert_eq!(cache.entry_count(), 0);
    }

    // Covers: ENBOX-ENC-003
    #[test]
    fn derivation_uses_scope_and_target_path() {
        let exact = synthetic_entry(OWNER, Some("team"), 1);
        let derived_exact = derive_key_for_target(&exact.payload, MODULE, Some("team")).unwrap();
        assert_eq!(derived_exact.key_id, exact.payload.key_material.key_id);
        assert_eq!(
            x25519_private_bytes(derived_exact.private_key_jwk()).unwrap(),
            x25519_private_bytes(&exact.payload.key_material.private_key_jwk).unwrap()
        );

        let ancestor = synthetic_entry(OWNER, Some("team"), 2);
        let derived = derive_key_for_target(&ancestor.payload, MODULE, Some("team/doc")).unwrap();
        let expected_private = x25519_private_jwk(
            &derive_private_key_bytes(
                &x25519_private_bytes(&ancestor.payload.key_material.private_key_jwk).unwrap(),
                &["doc"],
            )
            .unwrap()
            .try_into()
            .unwrap(),
        );
        assert_eq!(
            x25519_private_bytes(derived.private_key_jwk()).unwrap(),
            x25519_private_bytes(&expected_private).unwrap()
        );
        assert_ne!(derived.key_id, ancestor.payload.key_material.key_id);

        let module = synthetic_entry(OWNER, None, 3);
        let derived = derive_key_for_target(&module.payload, MODULE, Some("note")).unwrap();
        assert_ne!(derived.key_id, module.payload.key_material.key_id);
    }

    // Covers: DWN-AUTH-005, ENBOX-ENC-002, ENBOX-ENC-003
    #[tokio::test]
    async fn resolves_encrypted_grant_key_and_revalidates_on_every_use() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 11).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();

        let first = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        {
            let state = env.state.lock().unwrap();
            assert_eq!(state.delivery_queries.load(Ordering::SeqCst), 1);
            assert_eq!(state.grant_reads.load(Ordering::SeqCst), 1);
            assert_eq!(state.revocation_queries.load(Ordering::SeqCst), 1);
            assert_eq!(state.module_queries.load(Ordering::SeqCst), 0);
        }

        // Cached use re-reads grant and revocation but not the grantKey record.
        let second = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        assert_eq!(first.key_id, second.key_id);
        {
            let state = env.state.lock().unwrap();
            assert_eq!(state.delivery_queries.load(Ordering::SeqCst), 1);
            assert_eq!(state.grant_reads.load(Ordering::SeqCst), 2);
            assert_eq!(state.revocation_queries.load(Ordering::SeqCst), 2);
        }
    }

    // Covers: ENBOX-ENC-002
    #[tokio::test]
    async fn resolves_wrapped_grant_key() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 12).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Wrapped).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        let resolved = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        assert!(!resolved.key_id.is_empty());
    }

    // Covers: DWN-AUTH-004, DWN-AUTH-005, DWN-ENC-003, ENBOX-ENC-002
    #[tokio::test]
    async fn revoked_after_caching_fails_evicts_and_matches_fresh_failure() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 13).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        assert_eq!(service.cache().entry_count(), 1);

        env.state.lock().unwrap().revoked = true;
        let cached_error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(cached_error.code(), "DelegateKeyNotFound");
        assert_eq!(service.cache().entry_count(), 0);

        let fresh = env.service();
        let fresh_error = fresh
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(cached_error.code(), fresh_error.code());
        assert_eq!(fresh.cache().entry_count(), 0);
    }

    // Covers: DWN-AUTH-005, ENBOX-ENC-002
    #[tokio::test]
    async fn expired_after_caching_fails_and_evicts() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 14).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        assert_eq!(service.cache().entry_count(), 1);

        *env.now.lock().unwrap() = start + chrono::Duration::hours(2);
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyNotFound");
        assert_eq!(service.cache().entry_count(), 0);
    }

    // Covers: DWN-AUTH-005, DWN-ENC-003
    #[tokio::test]
    async fn revalidation_lookup_failure_is_an_error_not_a_cache_hit() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 15).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();

        env.state.lock().unwrap().fail_revocation = true;
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyLookupFailed");
        assert_eq!(service.cache().entry_count(), 0);
    }

    // Covers: DWN-AUTH-006, ENBOX-ENC-002
    #[tokio::test]
    async fn remote_delivery_is_verified_before_cache_and_unverified_is_rejected() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 18).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        {
            let mut state = env.state.lock().unwrap();
            state.local_delivery_empty = true;
            state.delivery_entries = vec![entry.clone()];
        }
        let remote: Arc<dyn RemoteDwnTransport> = Arc::new(FakeRemote {
            state: env.state.clone(),
        });
        let service = env.service_with_remote(Some(remote.clone()));
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        assert_eq!(service.cache().entry_count(), 1);
        assert_eq!(
            env.state
                .lock()
                .unwrap()
                .delivery_queries
                .load(Ordering::SeqCst),
            1
        );

        // Tamper with the remote artifact; verification must reject it and cache nothing.
        let mut tampered = entry;
        tampered["encodedData"] = json!(base64url.encode(b"tampered"));
        {
            let mut state = env.state.lock().unwrap();
            state.delivery_entries = vec![tampered];
        }
        let fresh = env.service_with_remote(Some(remote));
        let error = fresh
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyVerificationFailed");
        assert_eq!(fresh.cache().entry_count(), 0);
    }

    // Covers: DWN-AUTH-005, ENBOX-ENC-003
    #[tokio::test]
    async fn current_definition_is_fetched_only_when_role_coverage_needs_it() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        // "member" is outside the grant path "team"; deciding coverage needs the definition.
        let payload = env.payload(Some("member"), 19).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("member/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyNotFound");
        assert_eq!(
            env.state
                .lock()
                .unwrap()
                .module_queries
                .load(Ordering::SeqCst),
            1
        );
        assert_eq!(service.cache().entry_count(), 0);
    }

    // Covers: ENBOX-ENC-002
    #[tokio::test]
    async fn invalid_sibling_does_not_prevent_a_valid_delivery() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let invalid_payload = env.payload(Some(GRANT_PATH), 20).await;
        let mut invalid = env
            .delivery_entry(&invalid_payload, DeliveryKind::Encrypted)
            .await;
        invalid["encodedData"] = json!(base64url.encode(b"not-ciphertext"));
        let valid_payload = env.payload(Some(GRANT_PATH), 21).await;
        let valid = env
            .delivery_entry(&valid_payload, DeliveryKind::Encrypted)
            .await;
        env.state.lock().unwrap().delivery_entries = vec![invalid, valid];
        let service = env.service();
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        assert_eq!(service.cache().entry_count(), 1);
    }

    // Covers: ENBOX-ENC-002, ENBOX-ENC-003
    #[tokio::test]
    async fn out_of_scope_and_invalid_deliveries_do_not_cache() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        // Delivered scope outside the grant's path.
        let payload = env.payload(Some("outside"), 16).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyNotFound");
        assert_eq!(service.cache().entry_count(), 0);

        // Malformed delivery data is a distinct invalid-delivery failure.
        let payload = env.payload(Some(GRANT_PATH), 17).await;
        let mut entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        entry["encodedData"] = json!(base64url.encode(b"not-ciphertext"));
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        assert_eq!(service.cache().entry_count(), 0);
    }

    fn encrypt_for_key(
        key_id: &str,
        public_key: JWK,
        plaintext: &[u8],
    ) -> (EncryptionEnvelope, Vec<u8>) {
        let cek = [31_u8; 32];
        let iv = [37_u8; 16];
        let encryption = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id: key_id.to_string(),
                public_key,
            }],
        })
        .unwrap();
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, plaintext).unwrap();
        (encryption, ciphertext)
    }

    // Covers: DWN-ENC-001, ENBOX-ENC-002, ENBOX-ENC-003
    #[tokio::test]
    async fn decrypts_records_for_both_delivery_forms_and_re_resolves_after_restart() {
        for (seed, kind) in [
            (23_u8, DeliveryKind::Encrypted),
            (24_u8, DeliveryKind::Wrapped),
        ] {
            let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
            let env =
                TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
            let payload = env.payload(Some(GRANT_PATH), seed).await;
            let entry = env.delivery_entry(&payload, kind).await;
            env.state.lock().unwrap().delivery_entries = vec![entry];

            let service = env.service();
            let resolved = service
                .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
                .await
                .unwrap();
            let plaintext = b"delegate readable record";
            let (encryption, ciphertext) = encrypt_for_key(
                &resolved.key_id,
                resolved.private_key_jwk().to_public(),
                plaintext,
            );
            assert_eq!(
                service
                    .decrypt_record_data(
                        GRANTEE,
                        OWNER,
                        MODULE,
                        "team/doc",
                        &encryption,
                        &ciphertext,
                    )
                    .await
                    .unwrap(),
                plaintext
            );
            assert_eq!(
                env.state
                    .lock()
                    .unwrap()
                    .delivery_queries
                    .load(Ordering::SeqCst),
                1
            );

            // A fresh service has an empty cache and re-resolves the retained delivery.
            let restarted = env.service();
            assert_eq!(
                restarted
                    .decrypt_record_data(
                        GRANTEE,
                        OWNER,
                        MODULE,
                        "team/doc",
                        &encryption,
                        &ciphertext,
                    )
                    .await
                    .unwrap(),
                plaintext
            );
            assert_eq!(
                env.state
                    .lock()
                    .unwrap()
                    .delivery_queries
                    .load(Ordering::SeqCst),
                2
            );
        }
    }

    // Covers: DWN-ENC-001
    #[tokio::test]
    async fn role_audience_only_returns_typed_unsupported_and_mixed_envelopes_decrypt() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 25).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();

        let (_, role_public) = x25519_keypair(26, None);
        let role_input = KeyEncryptionInput::RoleAudience {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: "role-audience-key-id".to_string(),
            public_key: role_public.clone(),
            module: MODULE.to_string(),
            role_path: "member".to_string(),
        };
        let cek = [41_u8; 32];
        let iv = [43_u8; 16];
        let role_only = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![role_input.clone()],
        })
        .unwrap();
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, b"role secret").unwrap();
        let error = service
            .decrypt_record_data(GRANTEE, OWNER, MODULE, "team/doc", &role_only, &ciphertext)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyRoleAudienceUnsupported");
        assert_eq!(
            env.state
                .lock()
                .unwrap()
                .delivery_queries
                .load(Ordering::SeqCst),
            0
        );

        let resolved = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap();
        let module_input = KeyEncryptionInput::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: resolved.key_id.clone(),
            public_key: resolved.private_key_jwk().to_public(),
        };
        let mixed = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![role_input.clone(), module_input.clone()],
        })
        .unwrap();
        assert_eq!(
            service
                .decrypt_record_data(GRANTEE, OWNER, MODULE, "team/doc", &mixed, &ciphertext,)
                .await
                .unwrap(),
            b"role secret"
        );

        // A non-matching modulePath entry alongside roleAudience is unsupported,
        // while without roleAudience it is a distinct no-covering-key failure.
        let (_, other_public) = x25519_keypair(27, Some("other-key"));
        let other_id = other_public.thumbprint().unwrap();
        let non_matching_input = KeyEncryptionInput::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: other_id.clone(),
            public_key: other_public.clone(),
        };
        let with_role = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![role_input, non_matching_input.clone()],
        })
        .unwrap();
        let error = service
            .decrypt_record_data(GRANTEE, OWNER, MODULE, "team/doc", &with_role, &ciphertext)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyRoleAudienceUnsupported");

        let without_role = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![non_matching_input],
        })
        .unwrap();
        let error = service
            .decrypt_record_data(
                GRANTEE,
                OWNER,
                MODULE,
                "team/doc",
                &without_role,
                &ciphertext,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyNotFound");

        // A matching modulePath entry with wrong wrapped key material is a decrypt failure.
        let (mut bad_envelope, bad_ciphertext) = encrypt_for_key(
            &resolved.key_id,
            resolved.private_key_jwk().to_public(),
            b"tampered",
        );
        if let KeyEncryption::ModulePath { encrypted_key, .. } = &mut bad_envelope.key_encryption[0]
        {
            *encrypted_key = base64url.encode([0_u8; 24]);
        }
        let error = service
            .decrypt_record_data(
                GRANTEE,
                OWNER,
                MODULE,
                "team/doc",
                &bad_envelope,
                &bad_ciphertext,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateDecryptFailed");
    }

    // Covers: ENBOX-ENC-002
    #[tokio::test]
    async fn non_grantor_authored_grant_keys_are_rejected_and_not_cached() {
        for (seed, kind) in [
            (28_u8, DeliveryKind::Encrypted),
            (29_u8, DeliveryKind::Wrapped),
        ] {
            let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
            let env =
                TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
            let payload = env.payload(Some(GRANT_PATH), seed).await;
            let entry = env
                .delivery_entry_authored_by(&payload, kind, "did:example:impostor")
                .await;
            env.state.lock().unwrap().delivery_entries = vec![entry];
            let service = env.service();
            let error = service
                .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
                .await
                .unwrap_err();
            assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
            assert!(error.to_string().contains("not authored by the grantor"));
            assert_eq!(service.cache().entry_count(), 0);
            let state = env.state.lock().unwrap();
            assert_eq!(state.delivery_queries.load(Ordering::SeqCst), 1);
            assert_eq!(state.grant_reads.load(Ordering::SeqCst), 0);
        }
    }

    // Covers: DWN-AUTH-001, DWN-AUTH-002, ENBOX-ENC-002
    #[tokio::test]
    async fn valid_author_delegated_grant_key_deliveries_resolve() {
        for (seed, kind) in [
            (30_u8, DeliveryKind::Encrypted),
            (31_u8, DeliveryKind::Wrapped),
        ] {
            let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
            let env =
                TestEnv::new(start, start + chrono::Duration::hours(5), Some(GRANT_PATH)).await;
            let delegated_scope = PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: ENCRYPTION_MODULE_URI.to_string(),
                selector: None,
            });
            let (delegation, _, _) = build_grant_message(
                OWNER,
                DELEGATE,
                delegated_scope,
                start,
                start + chrono::Duration::hours(1),
                true,
            )
            .await;
            let payload = env.payload(Some(GRANT_PATH), seed).await;
            let entry = env
                .delivery_entry_delegated(&payload, kind, DELEGATE, &delegation)
                .await;
            env.state.lock().unwrap().delivery_entries = vec![entry];
            let service = env.service();
            service
                .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
                .await
                .unwrap();
            assert_eq!(service.cache().entry_count(), 1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn delegated_delivery_case(
        start: DateTime<Utc>,
        delegation_scope: PermissionScope,
        delegation_created: DateTime<Utc>,
        delegation_expires: DateTime<Utc>,
        delivery_time: DateTime<Utc>,
        revocation_at: Option<DateTime<Utc>>,
        service_now: DateTime<Utc>,
        seed: u8,
    ) -> (DelegateDecryption, TestEnv) {
        let env = TestEnv::new(start, start + chrono::Duration::hours(5), Some(GRANT_PATH)).await;
        let (delegation, delegation_id, _) = build_grant_message(
            OWNER,
            DELEGATE,
            delegation_scope,
            delegation_created,
            delegation_expires,
            true,
        )
        .await;
        *env.now.lock().unwrap() = delivery_time;
        let payload = env.payload(Some(GRANT_PATH), seed).await;
        let entry = env
            .delivery_entry_delegated(&payload, DeliveryKind::Encrypted, DELEGATE, &delegation)
            .await;
        {
            let mut state = env.state.lock().unwrap();
            state.delivery_entries = vec![entry];
            if let Some(revocation_at) = revocation_at {
                state.revoked_ids.insert(delegation_id, revocation_at);
            }
        }
        *env.now.lock().unwrap() = service_now;
        (env.service(), env)
    }

    // Covers: DWN-AUTH-002, DWN-AUTH-004, DWN-AUTH-005, ENBOX-ENC-002
    #[tokio::test]
    async fn author_delegated_deliveries_judge_delegated_grant_at_delivery_time() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let write_scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: ENCRYPTION_MODULE_URI.to_string(),
            selector: None,
        });

        // Expired after the delivery: still resolves.
        let (service, _env) = delegated_delivery_case(
            start,
            write_scope.clone(),
            start,
            start + chrono::Duration::hours(1),
            start,
            None,
            start + chrono::Duration::hours(2),
            32,
        )
        .await;
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .expect("delegation expired after delivery still authorizes the delivery");
        assert_eq!(service.cache().entry_count(), 1);

        // Revoked after the delivery: still resolves.
        let (service, _env) = delegated_delivery_case(
            start,
            write_scope.clone(),
            start,
            start + chrono::Duration::hours(1),
            start,
            Some(start + chrono::Duration::hours(1)),
            start + chrono::Duration::minutes(30),
            33,
        )
        .await;
        service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .expect("delegation revoked after delivery still authorizes the delivery");
        assert_eq!(service.cache().entry_count(), 1);

        // Not yet active at delivery time: rejected.
        let (service, _env) = delegated_delivery_case(
            start,
            write_scope.clone(),
            start + chrono::Duration::hours(1),
            start + chrono::Duration::hours(2),
            start,
            None,
            start + chrono::Duration::minutes(30),
            34,
        )
        .await;
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        assert!(error.to_string().contains("not active at delivery time"));
        assert_eq!(service.cache().entry_count(), 0);

        // Already expired at delivery time: rejected.
        let (service, _env) = delegated_delivery_case(
            start,
            write_scope.clone(),
            start,
            start + chrono::Duration::minutes(30),
            start + chrono::Duration::hours(1),
            None,
            start + chrono::Duration::hours(1),
            35,
        )
        .await;
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        assert!(error.to_string().contains("expired at delivery time"));
        assert_eq!(service.cache().entry_count(), 0);

        // Already revoked at delivery time: rejected.
        let (service, _env) = delegated_delivery_case(
            start,
            write_scope.clone(),
            start,
            start + chrono::Duration::hours(1),
            start,
            Some(start),
            start + chrono::Duration::minutes(30),
            36,
        )
        .await;
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        assert!(error.to_string().contains("revoked at delivery time"));
        assert_eq!(service.cache().entry_count(), 0);

        // Out-of-scope delegated grant: rejected.
        let (service, _env) = delegated_delivery_case(
            start,
            PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: ENCRYPTION_MODULE_URI.to_string(),
                selector: Some(RecordsSelector::ModulePath(ModulePath("other".to_string()))),
            }),
            start,
            start + chrono::Duration::hours(1),
            start,
            None,
            start + chrono::Duration::minutes(30),
            37,
        )
        .await;
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        assert!(error.to_string().contains("does not cover"));
        assert_eq!(service.cache().entry_count(), 0);
    }

    // Covers: DWN-AUTH-005, ENBOX-ENC-003
    #[tokio::test]
    async fn local_module_definition_must_match_requested_module_and_grantor() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        for (seed, signer, definition_module) in [
            (36_u8, "did:example:impostor", MODULE),
            (37_u8, OWNER, "https://example.com/other"),
        ] {
            let env =
                TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
            let payload = env.payload(Some("member"), seed).await;
            let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
            let module_message =
                signed_modules_configure(signer, native_definition(definition_module, true)).await;
            {
                let mut state = env.state.lock().unwrap();
                state.delivery_entries = vec![entry];
                state.modules = vec![module_message];
            }
            let service = env.service();
            let error = service
                .resolve_key(GRANTEE, OWNER, MODULE, Some("member/doc"))
                .await
                .unwrap_err();
            assert_eq!(error.code(), "DelegateKeyVerificationFailed");
            assert_eq!(service.cache().entry_count(), 0);
            assert_eq!(
                env.state
                    .lock()
                    .unwrap()
                    .module_queries
                    .load(Ordering::SeqCst),
                1
            );
        }
    }

    // Covers: ENBOX-ENC-002
    #[tokio::test]
    async fn malformed_grant_key_payload_error_does_not_echo_private_material() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(5), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 38).await;
        let mut payload_json = serde_json::from_slice::<JsonValue>(&payload_to_json(&payload))
            .expect("valid payload json");
        payload_json["keyMaterial"]["privateKeyJwk"] =
            json!("SECRET_D_SENTINEL_PRIVATE_KEY_MATERIAL");
        let malformed_bytes = serde_json::to_vec(&payload_json).unwrap();
        let entry = env
            .delivery_entry_with_payload_bytes(&payload, malformed_bytes, DeliveryKind::Encrypted)
            .await;
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        let rendered = error.to_string();
        assert!(!rendered.contains("SECRET_D_SENTINEL_PRIVATE_KEY_MATERIAL"));
        assert!(!rendered.contains("privateKeyJwk"));
        assert_eq!(service.cache().entry_count(), 0);
    }

    // Covers: ENBOX-ENC-002
    #[tokio::test]
    async fn delivery_record_must_match_grantee_and_encryption_module() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        for (seed, field, value, expected_detail) in [
            (
                39_u8,
                "recipient",
                json!("did:example:impostor"),
                "addressed to the grantee",
            ),
            (
                40_u8,
                "module",
                json!("https://example.com/other"),
                "encryption module",
            ),
        ] {
            let env =
                TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
            let payload = env.payload(Some(GRANT_PATH), seed).await;
            let mut entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
            entry["descriptor"][field] = value;
            env.state.lock().unwrap().delivery_entries = vec![entry];
            let service = env.service();
            let error = service
                .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
                .await
                .unwrap_err();
            assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
            assert!(error.to_string().contains(expected_detail));
            assert_eq!(service.cache().entry_count(), 0);
        }
    }

    // Covers: DWN-ENC-001
    #[tokio::test]
    async fn wrapped_grant_key_rejects_private_ephemeral_key_member() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(1), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 41).await;
        let mut entry = env.delivery_entry(&payload, DeliveryKind::Wrapped).await;
        let encoded = entry["encodedData"].as_str().unwrap();
        let mut envelope: JsonValue =
            serde_json::from_slice(&base64url.decode(encoded).unwrap()).unwrap();
        envelope["keyEncryption"]["ephemeralPublicKey"]["d"] = json!(base64url.encode([5_u8; 32]));
        let bytes = serde_json::to_vec(&envelope).unwrap();
        entry["encodedData"] = json!(base64url.encode(&bytes));
        entry["descriptor"]["dataCid"] = json!(generate_dag_pb_cid_from_bytes(&bytes).to_string());
        entry["descriptor"]["dataSize"] = json!(bytes.len() as u64);
        env.state.lock().unwrap().delivery_entries = vec![entry];
        let service = env.service();
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyDeliveryInvalid");
        assert!(error.to_string().contains("ephemeral public key"));
        assert_eq!(service.cache().entry_count(), 0);
    }

    // Covers: DWN-AUTH-001, DWN-AUTH-002
    #[tokio::test]
    async fn delegated_signed_permission_grant_is_rejected() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let env = TestEnv::new(start, start + chrono::Duration::hours(5), Some(GRANT_PATH)).await;
        let payload = env.payload(Some(GRANT_PATH), 35).await;
        let entry = env.delivery_entry(&payload, DeliveryKind::Encrypted).await;
        let delegation_scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: ENCRYPTION_MODULE_URI.to_string(),
            selector: None,
        });
        let (delegation, _, _) = build_grant_message(
            OWNER,
            "did:example:impostor",
            delegation_scope,
            start,
            start + chrono::Duration::hours(1),
            true,
        )
        .await;
        let grant_message = env.state.lock().unwrap().grant_message.clone().unwrap();
        let delegated_grant =
            attach_author_delegated_grant(grant_message, &delegation, "did:example:impostor").await;
        {
            let mut state = env.state.lock().unwrap();
            state.delivery_entries = vec![entry];
            state.grant_message = Some(delegated_grant);
        }
        let service = env.service();
        let error = service
            .resolve_key(GRANTEE, OWNER, MODULE, Some("team/doc"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "DelegateKeyNotFound");
        assert_eq!(service.cache().entry_count(), 0);
    }
}

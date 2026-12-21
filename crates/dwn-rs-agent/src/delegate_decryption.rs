//! Session-scoped delegate decryption key cache.
//!
//! Verified delegate grant keys live in memory per delegate DID with a 24-hour
//! TTL and scope-aware covering selection.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dwn_rs_core::encryption::resolution::{DeliveryTags, GrantKeyPayload};

use crate::agent::AgentClock;

/// Lifetime of a delegate's verified key entries in memory. Current Enbox
/// parity; expired entries are evicted lazily.
pub const DELEGATE_DECRYPTION_KEY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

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
            .field("tags", &self.tags)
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

#[allow(dead_code)]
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
    fn entry_count(&self) -> usize {
        self.slots().values().map(|slot| slot.entries.len()).sum()
    }
}

#[allow(dead_code)]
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

#[allow(dead_code)]
fn ancestor_scope_len(scope: &str, target: &str) -> Option<usize> {
    (target.len() > scope.len()
        && target.starts_with(scope)
        && target.as_bytes().get(scope.len()) == Some(&b'/'))
    .then_some(scope.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use chrono::Duration as ChronoDuration;
    use dwn_rs_core::encryption::resolution::{KeyMaterial, PayloadScope};
    use serde_json::json;
    use ssi_jwk::JWK;

    const GRANTOR: &str = "did:example:owner";
    const MODULE: &str = "https://example.com/notes";

    fn fixed_clock(start: DateTime<Utc>) -> (AgentClock, Arc<Mutex<DateTime<Utc>>>) {
        let now = Arc::new(Mutex::new(start));
        let handle = now.clone();
        let clock: AgentClock = Arc::new(move || *handle.lock().unwrap());
        (clock, now)
    }

    fn dummy_jwk() -> JWK {
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "d": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        }))
        .unwrap()
    }

    fn synthetic_entry(module_path: Option<&str>, seed: u8) -> CachedDelegateKey {
        let key_id = format!("key-{seed}");
        let mut derivation_path = vec!["modulePath".to_string(), MODULE.to_string()];
        if let Some(path) = module_path {
            derivation_path.extend(path.split('/').map(str::to_string));
        }
        let payload = GrantKeyPayload {
            grant_id: "grant-1".to_string(),
            scope: PayloadScope {
                scheme: "modulePath".to_string(),
                module: MODULE.to_string(),
                module_path: module_path.map(str::to_string),
            },
            key_material: KeyMaterial {
                algorithm: "X25519-HKDF-SHA256+A256KW".to_string(),
                derivation_scheme: "modulePath".to_string(),
                key_id: key_id.clone(),
                derivation_path,
                public_key_jwk: dummy_jwk(),
                private_key_jwk: dummy_jwk(),
            },
        };
        let scope = match module_path {
            Some(path) => DelegateKeyScope::ModulePath(path.to_string()),
            None => DelegateKeyScope::Module,
        };
        CachedDelegateKey {
            identity: DelegateKeyIdentity {
                grantor_did: GRANTOR.to_string(),
                module: MODULE.to_string(),
                scope,
            },
            tags: DeliveryTags {
                grant_id: payload.grant_id.clone(),
                module: MODULE.to_string(),
                module_path: module_path.map(str::to_string),
                key_id,
            },
            payload,
            delivery_path: "grantKey".to_string(),
            has_envelope: true,
            grant_id: "grant-1".to_string(),
        }
    }

    fn entry_map(
        entries: Vec<CachedDelegateKey>,
    ) -> BTreeMap<DelegateKeyIdentity, CachedDelegateKey> {
        entries
            .into_iter()
            .map(|e| (e.identity.clone(), e))
            .collect()
    }

    #[test]
    fn covering_selection_prefers_exact_then_longest_ancestor_then_module() {
        let module = synthetic_entry(None, 1);
        let team = synthetic_entry(Some("team"), 2);
        let team_sub = synthetic_entry(Some("team/sub"), 3);
        let exact = synthetic_entry(Some("team/sub/doc"), 4);
        let entries = entry_map(vec![
            module.clone(),
            team.clone(),
            team_sub.clone(),
            exact.clone(),
        ]);
        assert_eq!(
            select_covering_entry(&entries, GRANTOR, MODULE, Some("team/sub/doc"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            exact.payload.key_material.key_id
        );
        assert_eq!(
            select_covering_entry(&entries, GRANTOR, MODULE, Some("team/sub/other"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            team_sub.payload.key_material.key_id
        );
        assert_eq!(
            select_covering_entry(&entries, GRANTOR, MODULE, Some("team/other"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            team.payload.key_material.key_id
        );
        assert_eq!(
            select_covering_entry(&entries, GRANTOR, MODULE, Some("teamwork/doc"))
                .unwrap()
                .payload
                .key_material
                .key_id,
            module.payload.key_material.key_id
        );
        assert_eq!(
            select_covering_entry(&entries, GRANTOR, MODULE, None)
                .unwrap()
                .payload
                .key_material
                .key_id,
            module.payload.key_material.key_id
        );
        let path_only = entry_map(vec![team.clone(), team_sub.clone()]);
        assert!(select_covering_entry(&path_only, GRANTOR, MODULE, None).is_none());
        assert!(select_covering_entry(&path_only, GRANTOR, MODULE, Some("other/doc")).is_none());
    }

    #[test]
    fn cache_ttl_clear_and_eviction() {
        let start: DateTime<Utc> = "2025-01-01T00:00:00Z".parse().unwrap();
        let (clock, now) = fixed_clock(start);
        let cache = DelegateDecryptionKeyCache::new(clock);
        let entry = synthetic_entry(Some("team"), 1);
        cache.merge_verified("did:example:grantee", vec![entry.clone()]);
        assert_eq!(cache.entry_count(), 1);
        assert!(cache
            .select_cached("did:example:grantee", GRANTOR, MODULE, Some("team/doc"))
            .is_some());

        *now.lock().unwrap() = start + ChronoDuration::minutes(24 * 60 - 1);
        assert!(cache
            .select_cached("did:example:grantee", GRANTOR, MODULE, Some("team/doc"))
            .is_some());
        *now.lock().unwrap() = start + ChronoDuration::hours(24);
        assert!(cache
            .select_cached("did:example:grantee", GRANTOR, MODULE, Some("team/doc"))
            .is_none());
        assert_eq!(cache.entry_count(), 0);

        let start = *now.lock().unwrap();
        cache.merge_verified("did:example:grantee", vec![entry.clone()]);
        *now.lock().unwrap() = start + ChronoDuration::hours(12);
        cache.merge_verified(
            "did:example:grantee",
            vec![synthetic_entry(Some("team/sub"), 2)],
        );
        *now.lock().unwrap() = start + ChronoDuration::hours(24);
        assert!(cache
            .select_cached("did:example:grantee", GRANTOR, MODULE, Some("team/doc"))
            .is_some());
        *now.lock().unwrap() = start + ChronoDuration::hours(36);
        assert!(cache
            .select_cached("did:example:grantee", GRANTOR, MODULE, Some("team/doc"))
            .is_none());

        *now.lock().unwrap() = start;
        cache.merge_verified("did:example:grantee", vec![entry.clone()]);
        cache.merge_verified("did:example:other", vec![entry.clone()]);
        assert_eq!(
            cache.clear_delegate_decryption_keys(Some("did:example:grantee")),
            1
        );
        assert_eq!(cache.entry_count(), 1);
        assert_eq!(cache.clear_delegate_decryption_keys(None), 1);
        assert_eq!(cache.entry_count(), 0);

        cache.merge_verified("did:example:grantee", vec![entry.clone()]);
        cache.evict("did:example:grantee", &entry.identity);
        assert_eq!(cache.entry_count(), 0);
    }
}

//! Storage primitives for complete DID-document resolution results.
//!
//! This is deliberately distinct from the agent-owned portable identity store
//! in `dwn-rs-agent`, which stores agent-owned portable identities and may
//! contain private key material. Resolution results are
//! externally obtained documents whose freshness and version metadata must be retained.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};

use super::{Resolution, ResolverFuture};

/// Default freshness window for a written resolution.
pub const DEFAULT_TTL: Duration = Duration::minutes(15);
/// Default unused-retention window for unpinned entries.
pub const DEFAULT_MAX_IDLE: Duration = Duration::days(90);
/// Default byte budget for unpinned entries.
pub const DEFAULT_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Default minimum interval between persisted last-used updates.
pub const DEFAULT_TOUCH_INTERVAL: Duration = Duration::hours(1);

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ResolutionCacheError {
    #[error("resolution cache backend failure: {0}")]
    Backend(String),
    #[error("invalid resolution cache configuration: {0}")]
    InvalidConfig(String),
}

/// Retention policy shared by every `DidResolutionCache` implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidResolutionCacheConfig {
    /// How long a written resolution stays fresh.
    pub ttl: Duration,
    /// How long an unpinned entry may go unused before it is evicted.
    pub max_idle: Duration,
    /// Byte budget for unpinned entries; `None` is unbounded.
    pub max_bytes: Option<usize>,
    /// Minimum interval between persisted last-used updates.
    pub touch_interval: Duration,
}

impl Default for DidResolutionCacheConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_TTL,
            max_idle: DEFAULT_MAX_IDLE,
            max_bytes: Some(DEFAULT_MAX_BYTES),
            touch_interval: DEFAULT_TOUCH_INTERVAL,
        }
    }
}

impl DidResolutionCacheConfig {
    /// Reject policies that would make every entry stale or immediately evicted.
    pub fn validate(&self) -> Result<(), ResolutionCacheError> {
        let positive = [
            ("ttl", self.ttl),
            ("maxIdle", self.max_idle),
            ("touchInterval", self.touch_interval),
        ];
        for (name, value) in positive {
            if value <= Duration::zero() {
                return Err(ResolutionCacheError::InvalidConfig(format!(
                    "{name} must be positive"
                )));
            }
        }
        if self.max_bytes == Some(0) {
            return Err(ResolutionCacheError::InvalidConfig(
                "maxBytes must be positive".to_string(),
            ));
        }
        Ok(())
    }

    /// Touch interval clamped so an actively used entry is renewed before `max_idle`.
    pub fn effective_touch_interval(&self) -> Duration {
        self.touch_interval.min(self.max_idle / 2)
    }
}

/// Source of the current time for cache expiry and touch throttling.
pub trait ResolutionClock: Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Debug, Clone, Copy, Default)]
/// Wall-clock time source.
pub struct SystemClock;

impl ResolutionClock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug)]
/// Controllable time source for deterministic expiry and eviction tests.
pub struct ManualClock {
    now: std::sync::Mutex<DateTime<Utc>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl ManualClock {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
        }
    }

    pub fn set(&self, now: DateTime<Utc>) {
        *self.now.lock().unwrap_or_else(|e| e.into_inner()) = now;
    }

    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        *now += by;
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ResolutionClock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
/// A complete resolved DID document together with its cache retention bounds.
pub struct CachedResolution {
    pub resolution: Resolution,
    pub cached_at: DateTime<Utc>,
    pub fresh_until: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_used_at: DateTime<Utc>,
    #[serde(default)]
    pub pinned: bool,
}

impl CachedResolution {
    pub fn is_fresh_at(&self, now: DateTime<Utc>) -> bool {
        now < self.fresh_until
    }

    pub fn is_usable_stale_at(&self, now: DateTime<Utc>) -> bool {
        !self.is_fresh_at(now) && (self.pinned || self.stale_until.is_some_and(|until| now < until))
    }
}

/// Number of UTF-8 bytes an entry contributes to the unpinned byte budget.
pub fn cached_resolution_size(
    did: &str,
    resolution: &Resolution,
) -> Result<usize, ResolutionCacheError> {
    let payload = serde_json::to_vec(resolution)
        .map_err(|error| ResolutionCacheError::Backend(error.to_string()))?;
    Ok(did.len() + payload.len())
}

/// Persists complete externally resolved DID documents.
///
/// The resolver owns single-flight coordination and stale-fallback policy.
/// Implementations retain entries under the shared retention policy and expose
/// explicit mutation, so a durable backend can be substituted for the
/// in-memory one.
pub trait DidResolutionCache: Send + Sync {
    fn config(&self) -> &DidResolutionCacheConfig;

    /// Read `did`, renewing `last_used_at` only while the entry is fresh.
    fn get<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Option<CachedResolution>, ResolutionCacheError>>;

    /// Read `did` for serving a retained entry, renewing `last_used_at` when due.
    fn get_retained<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Option<CachedResolution>, ResolutionCacheError>>;

    fn put<'a>(
        &'a self,
        did: String,
        entry: CachedResolution,
    ) -> ResolverFuture<'a, Result<(), ResolutionCacheError>>;

    /// Mark `did` immune to idle and byte-cap eviction, keeping any retained entry.
    fn pin<'a>(
        &'a self,
        did: String,
        fallback: CachedResolution,
    ) -> ResolverFuture<'a, Result<(), ResolutionCacheError>>;

    /// Clear the pin flag, returning whether an entry was pinned.
    fn unpin<'a>(&'a self, did: &'a str) -> ResolverFuture<'a, Result<bool, ResolutionCacheError>>;

    fn invalidate<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<bool, ResolutionCacheError>>;

    fn clear<'a>(&'a self) -> ResolverFuture<'a, Result<(), ResolutionCacheError>>;
}

#[derive(Clone)]
/// Process-local storage for resolution-cache entries.
///
/// Retention, touch throttling, and pinning follow the shared policy so a
/// durable backend only has to differ in where entries live.
pub struct MemoryDidResolutionCache {
    entries: Arc<RwLock<BTreeMap<String, MemoryEntry>>>,
    config: DidResolutionCacheConfig,
    clock: Arc<dyn ResolutionClock>,
}

struct MemoryEntry {
    entry: CachedResolution,
    bytes: usize,
}

impl Default for MemoryDidResolutionCache {
    fn default() -> Self {
        Self {
            entries: Arc::default(),
            config: DidResolutionCacheConfig::default(),
            clock: Arc::new(SystemClock),
        }
    }
}

impl MemoryDidResolutionCache {
    pub fn new(
        config: DidResolutionCacheConfig,
        clock: Arc<dyn ResolutionClock>,
    ) -> Result<Self, ResolutionCacheError> {
        config.validate()?;
        Ok(Self {
            entries: Arc::default(),
            config,
            clock,
        })
    }

    fn with_entries<T>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, MemoryEntry>) -> T,
    ) -> Result<T, ResolutionCacheError> {
        self.entries
            .write()
            .map_err(|error| ResolutionCacheError::Backend(error.to_string()))
            .map(|mut entries| f(&mut entries))
    }

    /// Read an entry, taking the write lock only for an eviction or a due touch.
    fn read(
        &self,
        did: &str,
        renew_stale: bool,
    ) -> Result<Option<CachedResolution>, ResolutionCacheError> {
        let now = self.clock.now();
        let entries = self
            .entries
            .read()
            .map_err(|error| ResolutionCacheError::Backend(error.to_string()))?;
        let Some(existing) = entries.get(did) else {
            return Ok(None);
        };

        let idle_expired = is_idle_expired(&existing.entry, now, self.max_idle());
        let renew = (renew_stale || existing.entry.is_fresh_at(now))
            && is_touch_due(&existing.entry, now, &self.config);
        if !idle_expired && !renew {
            return Ok(Some(existing.entry.clone()));
        }
        drop(entries);

        self.with_entries(|entries| {
            if entries
                .get(did)
                .is_none_or(|entry| is_idle_expired(&entry.entry, now, self.max_idle()))
            {
                entries.remove(did);
                return None;
            }
            let entry = entries.get_mut(did).expect("checked above");
            touch(&mut entry.entry, now, &self.config);
            Some(entry.entry.clone())
        })
    }
}

impl DidResolutionCache for MemoryDidResolutionCache {
    fn config(&self) -> &DidResolutionCacheConfig {
        &self.config
    }

    fn get<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Option<CachedResolution>, ResolutionCacheError>> {
        Box::pin(async move { self.read(did, false) })
    }

    fn get_retained<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Option<CachedResolution>, ResolutionCacheError>> {
        Box::pin(async move { self.read(did, true) })
    }

    fn put<'a>(
        &'a self,
        did: String,
        mut entry: CachedResolution,
    ) -> ResolverFuture<'a, Result<(), ResolutionCacheError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let bytes = cached_resolution_size(&did, &entry.resolution)?;
            self.with_entries(|entries| {
                entry.pinned = entries.get(&did).map_or(entry.pinned, |e| e.entry.pinned);
                write_entry(entries, did, entry, bytes, now, &self.config);
                prune(entries, now, &self.config);
            })
        })
    }

    fn pin<'a>(
        &'a self,
        did: String,
        fallback: CachedResolution,
    ) -> ResolverFuture<'a, Result<(), ResolutionCacheError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let bytes = cached_resolution_size(&did, &fallback.resolution)?;
            self.with_entries(|entries| match entries.get_mut(&did) {
                Some(existing) if !is_idle_expired(&existing.entry, now, self.max_idle()) => {
                    existing.entry.pinned = true;
                    existing.entry.stale_until = None;
                    existing.entry.last_used_at = now;
                }
                _ => {
                    let mut entry = fallback;
                    entry.pinned = true;
                    write_entry(entries, did, entry, bytes, now, &self.config);
                }
            })
        })
    }

    fn unpin<'a>(&'a self, did: &'a str) -> ResolverFuture<'a, Result<bool, ResolutionCacheError>> {
        Box::pin(async move {
            let now = self.clock.now();
            self.with_entries(|entries| {
                let Some(existing) = entries.get_mut(did) else {
                    return false;
                };
                if !existing.entry.pinned {
                    return false;
                }
                existing.entry.pinned = false;
                existing.entry.stale_until = Some(existing.entry.last_used_at + self.max_idle());
                prune(entries, now, &self.config);
                true
            })
        })
    }

    fn invalidate<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<bool, ResolutionCacheError>> {
        Box::pin(async move { self.with_entries(|entries| entries.remove(did).is_some()) })
    }

    fn clear<'a>(&'a self) -> ResolverFuture<'a, Result<(), ResolutionCacheError>> {
        Box::pin(async move { self.with_entries(|entries| entries.clear()) })
    }
}

impl MemoryDidResolutionCache {
    fn max_idle(&self) -> Duration {
        self.config.max_idle
    }
}

fn write_entry(
    entries: &mut BTreeMap<String, MemoryEntry>,
    did: String,
    mut entry: CachedResolution,
    bytes: usize,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
) {
    entry.last_used_at = now;
    entry.stale_until = (!entry.pinned).then(|| now + config.max_idle);
    entries.insert(did, MemoryEntry { entry, bytes });
}

fn is_idle_expired(entry: &CachedResolution, now: DateTime<Utc>, max_idle: Duration) -> bool {
    !entry.pinned && now >= entry.last_used_at + max_idle
}

fn touch(entry: &mut CachedResolution, now: DateTime<Utc>, config: &DidResolutionCacheConfig) {
    if is_touch_due(entry, now, config) {
        entry.last_used_at = now;
        entry.stale_until = (!entry.pinned).then(|| now + config.max_idle);
    }
}

fn is_touch_due(
    entry: &CachedResolution,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
) -> bool {
    now.signed_duration_since(entry.last_used_at) >= config.effective_touch_interval()
}

fn prune(
    entries: &mut BTreeMap<String, MemoryEntry>,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
) {
    entries.retain(|_, entry| !is_idle_expired(&entry.entry, now, config.max_idle));

    let Some(max_bytes) = config.max_bytes else {
        return;
    };
    let mut total = entries
        .values()
        .filter(|entry| !entry.entry.pinned)
        .map(|entry| entry.bytes)
        .sum::<usize>();
    if total <= max_bytes {
        return;
    }

    let mut candidates = entries
        .iter()
        .filter(|(_, entry)| !entry.entry.pinned)
        .map(|(did, entry)| (entry.entry.last_used_at, did.clone(), entry.bytes))
        .collect::<Vec<_>>();
    candidates.sort();
    for (_, did, bytes) in candidates {
        if total <= max_bytes {
            break;
        }
        entries.remove(&did);
        total = total.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use ssi_dids_core::Document;

    use super::*;

    fn start() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 8, 7, 12, 0, 0).unwrap()
    }

    fn resolution(did: &str) -> Resolution {
        Resolution::new(Document::new(did.parse().unwrap()))
    }

    fn entry_at(did: &str, now: DateTime<Utc>) -> CachedResolution {
        resolution(did).cached(now, now + DEFAULT_TTL)
    }

    fn cache(
        config: DidResolutionCacheConfig,
        clock: &Arc<ManualClock>,
    ) -> MemoryDidResolutionCache {
        MemoryDidResolutionCache::new(config, clock.clone()).unwrap()
    }

    fn clock_at(now: DateTime<Utc>) -> Arc<ManualClock> {
        Arc::new(ManualClock::new(now))
    }

    #[test]
    fn rejects_non_positive_retention_bounds() {
        for config in [
            DidResolutionCacheConfig {
                ttl: Duration::zero(),
                ..Default::default()
            },
            DidResolutionCacheConfig {
                max_idle: Duration::seconds(-1),
                ..Default::default()
            },
            DidResolutionCacheConfig {
                touch_interval: Duration::zero(),
                ..Default::default()
            },
            DidResolutionCacheConfig {
                max_bytes: Some(0),
                ..Default::default()
            },
        ] {
            assert!(matches!(
                MemoryDidResolutionCache::new(config, Arc::new(SystemClock)),
                Err(ResolutionCacheError::InvalidConfig(_))
            ));
        }

        assert!(MemoryDidResolutionCache::new(
            DidResolutionCacheConfig {
                max_bytes: None,
                ..Default::default()
            },
            Arc::new(SystemClock)
        )
        .is_ok());
    }

    #[test]
    fn clamps_the_effective_touch_interval_to_half_the_idle_window() {
        let config = DidResolutionCacheConfig {
            max_idle: Duration::minutes(10),
            touch_interval: Duration::hours(1),
            ..Default::default()
        };
        assert_eq!(config.effective_touch_interval(), Duration::minutes(5));
    }

    #[tokio::test]
    async fn stores_and_invalidates_complete_resolution_entries() {
        let did = "did:example:alice";
        let class = cache(DidResolutionCacheConfig::default(), &clock_at(start()));

        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();
        let stored = class.get(did).await.unwrap().unwrap();
        assert_eq!(stored.resolution, resolution(did));
        assert_eq!(stored.fresh_until, start() + DEFAULT_TTL);
        assert_eq!(stored.last_used_at, start());
        assert_eq!(stored.stale_until, Some(start() + DEFAULT_MAX_IDLE));
        assert!(!stored.pinned);

        assert!(class.invalidate(did).await.unwrap());
        assert_eq!(class.get(did).await.unwrap(), None);
        assert!(!class.invalidate(did).await.unwrap());
    }

    #[tokio::test]
    async fn keeps_entries_for_different_dids_separate() {
        let class = cache(DidResolutionCacheConfig::default(), &clock_at(start()));

        for did in ["did:example:alice", "did:example:bob"] {
            class
                .put(did.to_string(), entry_at(did, start()))
                .await
                .unwrap();
        }
        assert_eq!(
            class
                .get("did:example:alice")
                .await
                .unwrap()
                .unwrap()
                .resolution,
            resolution("did:example:alice")
        );
        assert!(class.get("did:example:carol").await.unwrap().is_none());
    }

    #[test]
    fn distinguishes_fresh_and_stale_eligibility() {
        let now = start();
        let mut entry = entry_at("did:example:alice", now);
        entry.stale_until = Some(entry.fresh_until + Duration::minutes(5));

        assert!(entry.is_fresh_at(now + Duration::minutes(14)));
        assert!(!entry.is_usable_stale_at(now + Duration::minutes(14)));
        assert!(!entry.is_fresh_at(now + Duration::minutes(16)));
        assert!(entry.is_usable_stale_at(now + Duration::minutes(16)));
        assert!(!entry.is_usable_stale_at(now + Duration::minutes(21)));

        entry.pinned = true;
        entry.stale_until = None;
        assert!(entry.is_usable_stale_at(now + Duration::days(400)));
    }

    #[tokio::test]
    async fn reads_retain_stale_entries_until_the_idle_window_ends() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(DidResolutionCacheConfig::default(), &clock);
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        clock.set(start() + DEFAULT_TTL);
        let retained = class.get(did).await.unwrap().unwrap();
        assert!(!retained.is_fresh_at(clock.now()));
        assert!(retained.is_usable_stale_at(clock.now()));

        clock.set(start() + DEFAULT_MAX_IDLE);
        assert_eq!(class.get(did).await.unwrap(), None);
        assert_eq!(class.get(did).await.unwrap(), None);
    }

    #[tokio::test]
    async fn touch_throttles_last_used_updates() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(DidResolutionCacheConfig::default(), &clock);
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        clock.set(start() + Duration::minutes(10));
        assert_eq!(class.get(did).await.unwrap().unwrap().last_used_at, start());

        clock.set(start() + DEFAULT_TOUCH_INTERVAL);
        assert_eq!(class.get(did).await.unwrap().unwrap().last_used_at, start());

        let touched = class.get_retained(did).await.unwrap().unwrap();
        assert_eq!(touched.last_used_at, start() + DEFAULT_TOUCH_INTERVAL);
        assert_eq!(
            touched.stale_until,
            Some(start() + DEFAULT_TOUCH_INTERVAL + DEFAULT_MAX_IDLE)
        );
    }

    #[tokio::test]
    async fn freshness_checks_do_not_renew_a_stale_entry() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(DidResolutionCacheConfig::default(), &clock);
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        clock.set(start() + Duration::minutes(16));
        let read = class.get(did).await.unwrap().unwrap();
        assert_eq!(read.last_used_at, start());
        assert_eq!(read.stale_until, Some(start() + DEFAULT_MAX_IDLE));

        clock.set(start() + DEFAULT_MAX_IDLE);
        assert!(class.get(did).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn touch_uses_the_clamped_interval() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(
            DidResolutionCacheConfig {
                max_idle: Duration::minutes(10),
                touch_interval: Duration::hours(1),
                ..Default::default()
            },
            &clock,
        );
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        clock.set(start() + Duration::minutes(5));
        assert_eq!(
            class.get(did).await.unwrap().unwrap().last_used_at,
            start() + Duration::minutes(5)
        );
    }

    #[tokio::test]
    async fn evicts_the_least_recently_used_unpinned_entries() {
        let clock = clock_at(start());
        let (a, b, c) = ("did:example:aa", "did:example:bb", "did:example:cc");
        let entry = cached_resolution_size(a, &resolution(a)).unwrap();
        let class = cache(
            DidResolutionCacheConfig {
                max_bytes: Some(entry * 2),
                touch_interval: Duration::seconds(1),
                ..Default::default()
            },
            &clock,
        );

        clock.set(start() + Duration::seconds(1));
        class
            .put(a.to_string(), entry_at(a, clock.now()))
            .await
            .unwrap();
        clock.set(start() + Duration::seconds(2));
        class
            .put(b.to_string(), entry_at(b, clock.now()))
            .await
            .unwrap();
        clock.set(start() + Duration::seconds(3));
        assert!(class.get(a).await.unwrap().is_some());
        clock.set(start() + Duration::seconds(4));
        class
            .put(c.to_string(), entry_at(c, clock.now()))
            .await
            .unwrap();

        assert!(class.get(a).await.unwrap().is_some());
        assert!(class.get(b).await.unwrap().is_none());
        assert!(class.get(c).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn breaks_eviction_ties_by_canonical_did() {
        let now = start();
        let clock = clock_at(now);
        let (a, b) = ("did:example:aa", "did:example:bb");
        let class = cache(
            DidResolutionCacheConfig {
                max_bytes: Some(cached_resolution_size(a, &resolution(a)).unwrap()),
                ..Default::default()
            },
            &clock,
        );

        class.put(b.to_string(), entry_at(b, now)).await.unwrap();
        class.put(a.to_string(), entry_at(a, now)).await.unwrap();

        assert!(class.get(a).await.unwrap().is_none());
        assert!(class.get(b).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn evicts_a_single_entry_larger_than_the_byte_budget() {
        let did = "did:example:alice";
        let class = cache(
            DidResolutionCacheConfig {
                max_bytes: Some(cached_resolution_size(did, &resolution(did)).unwrap() - 1),
                ..Default::default()
            },
            &clock_at(start()),
        );

        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();
        assert!(class.get(did).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pin_preserves_an_existing_entry_and_its_freshness() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(DidResolutionCacheConfig::default(), &clock);
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        let mut fallback = entry_at(did, start());
        fallback.resolution.document.property_set.insert(
            "resolvedBy".to_string(),
            serde_json::Value::String("fallback".to_string()),
        );
        class.pin(did.to_string(), fallback).await.unwrap();

        let pinned = class.get(did).await.unwrap().unwrap();
        assert!(pinned.pinned);
        assert_eq!(pinned.resolution, resolution(did));
        assert_eq!(pinned.fresh_until, start() + DEFAULT_TTL);
        assert_eq!(pinned.stale_until, None);
    }

    #[tokio::test]
    async fn pinning_an_existing_entry_renews_last_used_at() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(
            DidResolutionCacheConfig {
                max_idle: Duration::minutes(10),
                ..Default::default()
            },
            &clock,
        );
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        clock.set(start() + Duration::minutes(9));
        class
            .pin(did.to_string(), entry_at(did, clock.now()))
            .await
            .unwrap();
        assert_eq!(
            class.get(did).await.unwrap().unwrap().last_used_at,
            start() + Duration::minutes(9)
        );

        assert!(class.unpin(did).await.unwrap());
        clock.set(start() + Duration::minutes(15));
        assert!(class.get(did).await.unwrap().is_some());
        clock.set(start() + Duration::minutes(19));
        assert!(class.get(did).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pinned_entries_survive_idle_and_byte_cap_eviction() {
        let pinned_did = "did:example:pinned";
        let unpinned_did = "did:example:other";
        let clock = clock_at(start());
        let class = cache(
            DidResolutionCacheConfig {
                max_idle: Duration::minutes(1),
                max_bytes: Some(1),
                ..Default::default()
            },
            &clock,
        );

        class
            .pin(pinned_did.to_string(), entry_at(pinned_did, start()))
            .await
            .unwrap();
        class
            .put(unpinned_did.to_string(), entry_at(unpinned_did, start()))
            .await
            .unwrap();
        assert!(class.get(unpinned_did).await.unwrap().is_none());

        clock.set(start() + Duration::days(1));
        let retained = class.get(pinned_did).await.unwrap().unwrap();
        assert!(retained.pinned);
        assert!(retained.is_usable_stale_at(clock.now()));
    }

    #[tokio::test]
    async fn put_preserves_pinned_status_and_updates_the_document() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(DidResolutionCacheConfig::default(), &clock);
        class
            .pin(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        let mut updated = entry_at(did, start());
        updated.resolution.document.property_set.insert(
            "version".to_string(),
            serde_json::Value::String("2".to_string()),
        );
        class.put(did.to_string(), updated).await.unwrap();

        let stored = class.get(did).await.unwrap().unwrap();
        assert!(stored.pinned);
        assert_eq!(stored.stale_until, None);
        assert_eq!(stored.resolution.document.property_set["version"], "2");
    }

    #[tokio::test]
    async fn unpin_reenables_idle_and_byte_cap_eviction() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(
            DidResolutionCacheConfig {
                max_idle: Duration::minutes(1),
                ..Default::default()
            },
            &clock,
        );
        class
            .pin(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        assert!(class.unpin(did).await.unwrap());
        assert!(!class.unpin(did).await.unwrap());
        assert_eq!(
            class.get(did).await.unwrap().unwrap().stale_until,
            Some(start() + Duration::minutes(1))
        );

        clock.set(start() + Duration::minutes(1));
        assert!(class.get(did).await.unwrap().is_none());

        let capped = cache(
            DidResolutionCacheConfig {
                max_bytes: Some(1),
                ..Default::default()
            },
            &clock_at(start()),
        );
        capped
            .pin(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();
        capped.unpin(did).await.unwrap();
        assert!(capped.get(did).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn backwards_clock_jump_neither_evicts_nor_rewinds_the_entry() {
        let did = "did:example:alice";
        let clock = clock_at(start());
        let class = cache(DidResolutionCacheConfig::default(), &clock);
        class
            .put(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();

        clock.set(start() - Duration::days(1));
        let read = class.get(did).await.unwrap().unwrap();
        assert_eq!(read.last_used_at, start());
        assert_eq!(read.stale_until, Some(start() + DEFAULT_MAX_IDLE));

        class
            .put(did.to_string(), entry_at(did, clock.now()))
            .await
            .unwrap();
        let rewritten = class.get(did).await.unwrap().unwrap();
        assert_eq!(rewritten.last_used_at, clock.now());
        assert_eq!(rewritten.stale_until, Some(clock.now() + DEFAULT_MAX_IDLE));
    }

    #[tokio::test]
    async fn explicit_invalidation_overrides_pinning() {
        let did = "did:example:alice";
        let class = cache(DidResolutionCacheConfig::default(), &clock_at(start()));
        class
            .pin(did.to_string(), entry_at(did, start()))
            .await
            .unwrap();
        class
            .pin(
                "did:example:bob".to_string(),
                entry_at("did:example:bob", start()),
            )
            .await
            .unwrap();

        assert!(class.invalidate(did).await.unwrap());
        assert!(class.get(did).await.unwrap().is_none());

        class.clear().await.unwrap();
        assert!(class.get("did:example:bob").await.unwrap().is_none());
    }
}

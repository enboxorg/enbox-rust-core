//! SQLite-backed durable DID resolution cache.
//!
//! Shares [`SqliteStore`] and its migration runner with the other native store
//! backends. Entry metadata lives in indexed columns while the resolved
//! document payload is stored once, so a touch updates the access column
//! without rewriting the document.

use std::fmt::Display;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dwn_rs_core::auth::resolver::{
    CachedResolution, DidResolutionCache, DidResolutionCacheConfig, Resolution,
    ResolutionCacheError, ResolutionClock, ResolverFuture, SystemClock,
};
use dwn_rs_core::errors::StoreError;
use rusqlite::{params, Connection, OptionalExtension, Transaction};

use crate::sqlite::{sqlite_store_error, SqliteStore};

/// Durable [`DidResolutionCache`] persisted alongside the native DWN database.
#[derive(Clone)]
pub struct SqliteDidResolutionCache {
    store: SqliteStore,
    config: DidResolutionCacheConfig,
    clock: Arc<dyn ResolutionClock>,
}

impl SqliteDidResolutionCache {
    pub fn new(
        store: &SqliteStore,
        config: DidResolutionCacheConfig,
        clock: Arc<dyn ResolutionClock>,
    ) -> Result<Self, ResolutionCacheError> {
        config.validate()?;
        Ok(Self {
            store: store.clone(),
            config,
            clock,
        })
    }

    /// Create a cache against a store, then enforce retention on its persisted rows.
    pub async fn open(
        store: &SqliteStore,
        config: DidResolutionCacheConfig,
        clock: Arc<dyn ResolutionClock>,
    ) -> Result<Self, ResolutionCacheError> {
        let cache = Self::new(store, config, clock)?;
        cache.prune().await?;
        Ok(cache)
    }

    /// Create a cache with the default retention policy and the system clock.
    pub async fn open_default(store: &SqliteStore) -> Result<Self, ResolutionCacheError> {
        Self::open(
            store,
            DidResolutionCacheConfig::default(),
            Arc::new(SystemClock),
        )
        .await
    }

    /// Enforce idle expiry, corrupt-row cleanup, and the unpinned byte budget.
    pub async fn prune(&self) -> Result<(), ResolutionCacheError> {
        let now = self.clock.now();
        let config = self.config.clone();
        self.mutate(move |tx| prune_rows(tx, now, &config)).await
    }

    async fn mutate<T, F>(&self, f: F) -> Result<T, ResolutionCacheError>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T, StoreError> + Send + 'static,
    {
        let connection = self.store.connection().await.map_err(cache_backend_error)?;
        connection
            .with_writer(move |connection| {
                let tx = connection.transaction().map_err(sqlite_store_error)?;
                let result = f(&tx)?;
                tx.commit().map_err(sqlite_store_error)?;
                Ok(result)
            })
            .await
            .map_err(cache_backend_error)
    }

    /// Read a row, starting a write transaction only for an eviction or a due touch.
    async fn read(
        &self,
        did: &str,
        renew_stale: bool,
    ) -> Result<Option<CachedResolution>, ResolutionCacheError> {
        let now = self.clock.now();
        let config = self.config.clone();
        let connection = self.store.connection().await.map_err(cache_backend_error)?;
        let outcome = connection
            .with_reader({
                let did = did.to_string();
                let config = config.clone();
                move |connection| inspect_row(connection, &did, now, &config, renew_stale)
            })
            .await
            .map_err(cache_backend_error)?;

        match outcome {
            ReadOutcome::Absent => Ok(None),
            ReadOutcome::Keep(entry) => Ok(Some(*entry)),
            ReadOutcome::Write => {
                let did = did.to_string();
                self.mutate(move |tx| get_row(tx, &did, now, &config, renew_stale))
                    .await
            }
        }
    }
}

impl DidResolutionCache for SqliteDidResolutionCache {
    fn config(&self) -> &DidResolutionCacheConfig {
        &self.config
    }

    fn get<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Option<CachedResolution>, ResolutionCacheError>> {
        Box::pin(async move { self.read(did, false).await })
    }

    fn get_retained<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Option<CachedResolution>, ResolutionCacheError>> {
        Box::pin(async move { self.read(did, true).await })
    }

    fn put<'a>(
        &'a self,
        did: String,
        entry: CachedResolution,
    ) -> ResolverFuture<'a, Result<(), ResolutionCacheError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let config = self.config.clone();
            self.mutate(move |tx| {
                let pinned = match load_row(tx, &did)? {
                    LoadedRow::Present(row) => row.pinned,
                    _ => entry.pinned,
                };
                write_row(
                    tx,
                    &did,
                    &entry.resolution,
                    entry.cached_at,
                    entry.fresh_until,
                    now,
                    pinned,
                )?;
                prune_rows(tx, now, &config)
            })
            .await
        })
    }

    fn pin<'a>(
        &'a self,
        did: String,
        fallback: CachedResolution,
    ) -> ResolverFuture<'a, Result<(), ResolutionCacheError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let config = self.config.clone();
            self.mutate(move |tx| {
                match load_row(tx, &did)? {
                    LoadedRow::Present(row) if !row.idle_expired(now, &config) => {
                        tx.execute(
                            "UPDATE did_resolution_cache SET pinned = 1, last_used_at = ?1 \
                             WHERE did = ?2",
                            params![millis(now), &did],
                        )
                        .map_err(sqlite_store_error)?;
                    }
                    _ => {
                        write_row(
                            tx,
                            &did,
                            &fallback.resolution,
                            fallback.cached_at,
                            fallback.fresh_until,
                            now,
                            true,
                        )?;
                    }
                }
                Ok(())
            })
            .await
        })
    }

    fn unpin<'a>(&'a self, did: &'a str) -> ResolverFuture<'a, Result<bool, ResolutionCacheError>> {
        Box::pin(async move {
            let did = did.to_string();
            let now = self.clock.now();
            let config = self.config.clone();
            self.mutate(move |tx| match load_row(tx, &did)? {
                LoadedRow::Present(row) if row.pinned => {
                    tx.execute(
                        "UPDATE did_resolution_cache SET pinned = 0 WHERE did = ?1",
                        [&did],
                    )
                    .map_err(sqlite_store_error)?;
                    prune_rows(tx, now, &config)?;
                    Ok(true)
                }
                LoadedRow::Present(_) => Ok(false),
                LoadedRow::Corrupt => {
                    delete_row(tx, &did)?;
                    Ok(false)
                }
                LoadedRow::Absent => Ok(false),
            })
            .await
        })
    }

    fn invalidate<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<bool, ResolutionCacheError>> {
        Box::pin(async move {
            let did = did.to_string();
            self.mutate(move |tx| {
                tx.execute("DELETE FROM did_resolution_cache WHERE did = ?1", [&did])
                    .map_err(sqlite_store_error)
                    .map(|deleted| deleted > 0)
            })
            .await
        })
    }

    fn clear<'a>(&'a self) -> ResolverFuture<'a, Result<(), ResolutionCacheError>> {
        Box::pin(async move {
            self.mutate(|tx| {
                tx.execute("DELETE FROM did_resolution_cache", [])
                    .map_err(sqlite_store_error)
                    .map(|_| ())
            })
            .await
        })
    }
}

fn cache_backend_error(error: impl Display) -> ResolutionCacheError {
    ResolutionCacheError::Backend(error.to_string())
}

struct StoredRow {
    resolution: Resolution,
    cached_at: DateTime<Utc>,
    fresh_until: DateTime<Utc>,
    last_used_at: DateTime<Utc>,
    pinned: bool,
}

impl StoredRow {
    fn idle_expired(&self, now: DateTime<Utc>, config: &DidResolutionCacheConfig) -> bool {
        !self.pinned && now >= self.last_used_at + config.max_idle
    }

    fn into_entry(self, config: &DidResolutionCacheConfig) -> CachedResolution {
        CachedResolution {
            resolution: self.resolution,
            cached_at: self.cached_at,
            fresh_until: self.fresh_until,
            stale_until: (!self.pinned).then(|| self.last_used_at + config.max_idle),
            last_used_at: self.last_used_at,
            pinned: self.pinned,
        }
    }
}

enum LoadedRow {
    Absent,
    Corrupt,
    Present(Box<StoredRow>),
}

enum ReadOutcome {
    Absent,
    Keep(Box<CachedResolution>),
    /// The row needs a delete or a touch, so the caller runs a write transaction.
    Write,
}

fn load_row(connection: &Connection, did: &str) -> Result<LoadedRow, StoreError> {
    let row = connection
        .query_row(
            "SELECT payload_json, cached_at, fresh_until, last_used_at, pinned \
             FROM did_resolution_cache WHERE did = ?1",
            [did],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, bool>(4)?,
                ))
            },
        )
        .optional()
        .map_err(sqlite_store_error)?;

    let Some((payload, cached_at, fresh_until, last_used_at, pinned)) = row else {
        return Ok(LoadedRow::Absent);
    };
    match serde_json::from_str::<Resolution>(&payload) {
        Ok(resolution) => Ok(LoadedRow::Present(Box::new(StoredRow {
            resolution,
            cached_at: from_millis(cached_at),
            fresh_until: from_millis(fresh_until),
            last_used_at: from_millis(last_used_at),
            pinned,
        }))),
        Err(_) => Ok(LoadedRow::Corrupt),
    }
}

fn inspect_row(
    connection: &Connection,
    did: &str,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
    renew_stale: bool,
) -> Result<ReadOutcome, StoreError> {
    let row = match load_row(connection, did)? {
        LoadedRow::Absent => return Ok(ReadOutcome::Absent),
        LoadedRow::Corrupt => return Ok(ReadOutcome::Write),
        LoadedRow::Present(row) => *row,
    };
    if row.idle_expired(now, config) {
        return Ok(ReadOutcome::Write);
    }

    let entry = row.into_entry(config);
    let renew = (renew_stale || entry.is_fresh_at(now)) && touched(entry.last_used_at, now, config);
    Ok(if renew {
        ReadOutcome::Write
    } else {
        ReadOutcome::Keep(Box::new(entry))
    })
}

fn get_row(
    tx: &Transaction<'_>,
    did: &str,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
    renew_stale: bool,
) -> Result<Option<CachedResolution>, StoreError> {
    let row = match load_row(tx, did)? {
        LoadedRow::Absent => return Ok(None),
        LoadedRow::Corrupt => {
            delete_row(tx, did)?;
            return Ok(None);
        }
        LoadedRow::Present(row) => *row,
    };
    if row.idle_expired(now, config) {
        delete_row(tx, did)?;
        return Ok(None);
    }

    let mut entry = row.into_entry(config);
    if (renew_stale || entry.is_fresh_at(now)) && touched(entry.last_used_at, now, config) {
        entry.last_used_at = now;
        entry.stale_until = (!entry.pinned).then(|| now + config.max_idle);
        tx.execute(
            "UPDATE did_resolution_cache SET last_used_at = ?1 WHERE did = ?2",
            params![millis(now), did],
        )
        .map_err(sqlite_store_error)?;
    }
    Ok(Some(entry))
}

fn write_row(
    tx: &Transaction<'_>,
    did: &str,
    resolution: &Resolution,
    cached_at: DateTime<Utc>,
    fresh_until: DateTime<Utc>,
    now: DateTime<Utc>,
    pinned: bool,
) -> Result<(), StoreError> {
    let payload = serde_json::to_string(resolution).map_err(|error| {
        StoreError::InternalException(format!("did resolution cache payload: {error}"))
    })?;
    let byte_size = did.len() + payload.len();
    tx.execute(
        "INSERT INTO did_resolution_cache \
         (did, payload_json, cached_at, fresh_until, last_used_at, pinned, byte_size) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(did) DO UPDATE SET \
         payload_json = excluded.payload_json, cached_at = excluded.cached_at, \
         fresh_until = excluded.fresh_until, last_used_at = excluded.last_used_at, \
         pinned = excluded.pinned, byte_size = excluded.byte_size",
        params![
            did,
            payload,
            millis(cached_at),
            millis(fresh_until),
            millis(now),
            pinned,
            byte_size as i64
        ],
    )
    .map_err(sqlite_store_error)?;
    Ok(())
}

fn delete_row(tx: &Transaction<'_>, did: &str) -> Result<(), StoreError> {
    tx.execute("DELETE FROM did_resolution_cache WHERE did = ?1", [did])
        .map_err(sqlite_store_error)?;
    Ok(())
}

fn prune_rows(
    tx: &Transaction<'_>,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
) -> Result<(), StoreError> {
    let rows = {
        let mut statement = tx
            .prepare(
                "SELECT did, payload_json, last_used_at, pinned, byte_size \
                 FROM did_resolution_cache",
            )
            .map_err(sqlite_store_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(sqlite_store_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_store_error)?;
        rows
    };

    let mut unpinned = Vec::new();
    for (did, payload, last_used_at, pinned, byte_size) in rows {
        if serde_json::from_str::<Resolution>(&payload).is_err()
            || (!pinned && now >= from_millis(last_used_at) + config.max_idle)
        {
            delete_row(tx, &did)?;
            continue;
        }
        if !pinned {
            unpinned.push((last_used_at, did, byte_size));
        }
    }

    let Some(max_bytes) = config.max_bytes else {
        return Ok(());
    };
    let mut total = unpinned.iter().map(|(_, _, bytes)| *bytes).sum::<i64>();
    if total <= max_bytes as i64 {
        return Ok(());
    }

    unpinned.sort();
    for (_, did, bytes) in unpinned {
        if total <= max_bytes as i64 {
            break;
        }
        delete_row(tx, &did)?;
        total -= bytes;
    }
    Ok(())
}

fn touched(
    last_used_at: DateTime<Utc>,
    now: DateTime<Utc>,
    config: &DidResolutionCacheConfig,
) -> bool {
    now.signed_duration_since(last_used_at) >= config.effective_touch_interval()
}

fn millis(time: DateTime<Utc>) -> i64 {
    time.timestamp_millis()
}

fn from_millis(millis: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(millis).unwrap_or(DateTime::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone};
    use dwn_rs_core::auth::resolver::{
        cached_resolution_size, ManualClock, DEFAULT_MAX_IDLE, DEFAULT_TTL,
    };
    use dwn_rs_core::stores::wake::WakePublishHandler;
    use dwn_rs_core::stores::MessageStore;

    use super::*;

    fn start() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 8, 7, 12, 0, 0).unwrap()
    }

    fn resolution(did: &str, marker: &str) -> Resolution {
        serde_json::from_value(serde_json::json!({
            "document": {"id": did, "resolvedBy": marker},
            "documentMetadata": {},
            "resolutionMetadata": {}
        }))
        .unwrap()
    }

    fn entry(did: &str, marker: &str, now: DateTime<Utc>) -> CachedResolution {
        resolution(did, marker).cached(now, now + DEFAULT_TTL)
    }

    fn marker(entry: &CachedResolution) -> String {
        entry.resolution.document.property_set["resolvedBy"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn open_store(path: &std::path::Path) -> SqliteStore {
        SqliteStore::new(path, WakePublishHandler::default())
    }

    async fn open(
        store: &SqliteStore,
        clock: &Arc<ManualClock>,
        config: DidResolutionCacheConfig,
    ) -> SqliteDidResolutionCache {
        SqliteDidResolutionCache::open(store, config, clock.clone())
            .await
            .unwrap()
    }

    async fn raw_row(store: &SqliteStore, did: &str) -> Option<(String, i64)> {
        store
            .connection()
            .await
            .unwrap()
            .with_reader({
                let did = did.to_string();
                move |connection| {
                    connection
                        .query_row(
                            "SELECT payload_json, last_used_at FROM did_resolution_cache \
                             WHERE did = ?1",
                            [did],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()
                        .map_err(sqlite_store_error)
                }
            })
            .await
            .unwrap()
    }

    async fn insert_raw(
        store: &SqliteStore,
        did: &str,
        resolution: &Resolution,
        last_used_at: DateTime<Utc>,
        pinned: bool,
    ) {
        let did = did.to_string();
        let payload = serde_json::to_string(resolution).unwrap();
        let byte_size = did.len() + payload.len();
        store
            .connection()
            .await
            .unwrap()
            .with_writer(move |connection| {
                connection
                    .execute(
                        "INSERT INTO did_resolution_cache \
                         (did, payload_json, cached_at, fresh_until, last_used_at, pinned, byte_size) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![
                            did,
                            payload,
                            millis(last_used_at),
                            millis(last_used_at + DEFAULT_TTL),
                            millis(last_used_at),
                            pinned,
                            byte_size as i64
                        ],
                    )
                    .map_err(sqlite_store_error)?;
                Ok(())
            })
            .await
            .unwrap();
    }

    async fn close(mut store: SqliteStore) {
        MessageStore::close(&mut store).await;
    }

    #[tokio::test]
    async fn restart_preserves_fresh_and_pinned_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let pinned_did = "did:example:pinned";
        let unpinned_did = "did:example:unpinned";

        {
            let store = open_store(&path);
            let cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
            cache
                .put(unpinned_did.to_string(), entry(unpinned_did, "v1", start()))
                .await
                .unwrap();
            cache
                .pin(pinned_did.to_string(), entry(pinned_did, "v1", start()))
                .await
                .unwrap();
            close(store).await;
        }

        let store = open_store(&path);
        let cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
        let unpinned = cache.get(unpinned_did).await.unwrap().unwrap();
        assert_eq!(marker(&unpinned), "v1");
        assert_eq!(unpinned.fresh_until, start() + DEFAULT_TTL);
        assert_eq!(unpinned.last_used_at, start());
        assert_eq!(unpinned.stale_until, Some(start() + DEFAULT_MAX_IDLE));
        assert!(!unpinned.pinned);

        let pinned = cache.get(pinned_did).await.unwrap().unwrap();
        assert!(pinned.pinned);
        assert_eq!(pinned.fresh_until, start() + DEFAULT_TTL);
        assert_eq!(pinned.stale_until, None);
        close(store).await;
    }

    #[tokio::test]
    async fn idle_entries_expire_lazily_and_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let config = DidResolutionCacheConfig {
            max_idle: Duration::minutes(1),
            ..Default::default()
        };
        let did = "did:example:alice";

        {
            let store = open_store(&path);
            let cache = open(&store, &clock, config.clone()).await;
            cache
                .put(did.to_string(), entry(did, "v1", start()))
                .await
                .unwrap();
            clock.set(start() + Duration::minutes(1));
            assert!(cache.get(did).await.unwrap().is_none());
            cache
                .put(did.to_string(), entry(did, "v1", clock.now()))
                .await
                .unwrap();
            close(store).await;
        }

        clock.set(start() + Duration::minutes(2));
        let store = open_store(&path);
        let cache = open(&store, &clock, config).await;
        assert!(cache.get(did).await.unwrap().is_none());
        assert!(raw_row(&store, did).await.is_none());
        close(store).await;
    }

    #[tokio::test]
    async fn touch_renewal_survives_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let config = DidResolutionCacheConfig {
            max_idle: Duration::minutes(1),
            touch_interval: Duration::seconds(10),
            ..Default::default()
        };
        let did = "did:example:alice";

        {
            let store = open_store(&path);
            let cache = open(&store, &clock, config.clone()).await;
            cache
                .put(did.to_string(), entry(did, "v1", start()))
                .await
                .unwrap();
            clock.set(start() + Duration::seconds(30));
            assert!(cache.get(did).await.unwrap().is_some());
            close(store).await;
        }

        let store = open_store(&path);
        let cache = open(&store, &clock, config).await;
        clock.set(start() + Duration::seconds(80));
        assert!(cache.get(did).await.unwrap().is_some());
        let (_, last_used_at) = raw_row(&store, did).await.unwrap();
        assert_eq!(last_used_at, millis(start() + Duration::seconds(80)));
        close(store).await;
    }

    #[tokio::test]
    async fn touch_updates_access_without_rewriting_the_payload() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let did = "did:example:alice";

        let store = open_store(&path);
        let cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
        cache
            .put(did.to_string(), entry(did, "v1", start()))
            .await
            .unwrap();
        let (payload, last_used_at) = raw_row(&store, did).await.unwrap();
        assert_eq!(last_used_at, millis(start()));

        clock.set(start() + Duration::minutes(10));
        assert!(cache.get(did).await.unwrap().is_some());
        assert_eq!(
            raw_row(&store, did).await.unwrap(),
            (payload.clone(), millis(start()))
        );

        clock.set(start() + Duration::minutes(61));
        assert!(cache.get(did).await.unwrap().is_some());
        assert_eq!(
            raw_row(&store, did).await.unwrap(),
            (payload.clone(), millis(start()))
        );

        assert!(cache.get_retained(did).await.unwrap().is_some());
        assert_eq!(
            raw_row(&store, did).await.unwrap(),
            (payload, millis(start() + Duration::minutes(61)))
        );
        close(store).await;
    }

    #[tokio::test]
    async fn corrupt_rows_are_removed_on_open_and_read() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));

        let store = open_store(&path);
        let cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
        store
            .connection()
            .await
            .unwrap()
            .with_writer(|connection| {
                connection
                    .execute(
                        "INSERT INTO did_resolution_cache \
                         (did, payload_json, cached_at, fresh_until, last_used_at, pinned, byte_size) \
                         VALUES ('did:example:bad', 'not json', 0, 0, 0, 0, 12)",
                        [],
                    )
                    .map_err(sqlite_store_error)?;
                Ok(())
            })
            .await
            .unwrap();

        assert!(cache.get("did:example:bad").await.unwrap().is_none());
        assert!(raw_row(&store, "did:example:bad").await.is_none());

        store
            .connection()
            .await
            .unwrap()
            .with_writer(|connection| {
                connection
                    .execute(
                        "INSERT INTO did_resolution_cache \
                         (did, payload_json, cached_at, fresh_until, last_used_at, pinned, byte_size) \
                         VALUES ('did:example:bad2', 'not json', 0, 0, 0, 0, 12)",
                        [],
                    )
                    .map_err(sqlite_store_error)?;
                Ok(())
            })
            .await
            .unwrap();
        cache.prune().await.unwrap();
        assert!(raw_row(&store, "did:example:bad2").await.is_none());
        close(store).await;
    }

    #[tokio::test]
    async fn pin_unpin_and_explicit_invalidation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let config = DidResolutionCacheConfig {
            max_idle: Duration::minutes(1),
            ..Default::default()
        };
        let did = "did:example:alice";

        let store = open_store(&path);
        let cache = open(&store, &clock, config).await;
        cache
            .pin(did.to_string(), entry(did, "v1", start()))
            .await
            .unwrap();
        assert!(cache.get(did).await.unwrap().unwrap().pinned);

        cache
            .put(did.to_string(), entry(did, "v2", start()))
            .await
            .unwrap();
        let updated = cache.get(did).await.unwrap().unwrap();
        assert!(updated.pinned);
        assert_eq!(marker(&updated), "v2");

        assert!(cache.unpin(did).await.unwrap());
        assert!(!cache.unpin(did).await.unwrap());
        let unpinned = cache.get(did).await.unwrap().unwrap();
        assert!(!unpinned.pinned);
        assert_eq!(unpinned.stale_until, Some(start() + Duration::minutes(1)));

        assert!(cache.invalidate(did).await.unwrap());
        assert!(cache.get(did).await.unwrap().is_none());

        cache
            .pin(did.to_string(), entry(did, "v3", start()))
            .await
            .unwrap();
        cache.clear().await.unwrap();
        assert!(cache.get(did).await.unwrap().is_none());
        close(store).await;
    }

    #[tokio::test]
    async fn pinning_an_existing_entry_renews_last_used_at() {
        let directory = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(start()));
        let did = "did:example:alice";
        let config = DidResolutionCacheConfig {
            max_idle: Duration::minutes(10),
            ..Default::default()
        };

        let store = open_store(&directory.path().join("cache.sqlite3"));
        let cache = open(&store, &clock, config).await;
        cache
            .put(did.to_string(), entry(did, "v1", start()))
            .await
            .unwrap();

        clock.set(start() + Duration::minutes(9));
        cache
            .pin(did.to_string(), entry(did, "v2", clock.now()))
            .await
            .unwrap();
        assert_eq!(
            raw_row(&store, did).await.unwrap().1,
            millis(start() + Duration::minutes(9))
        );
        assert_eq!(marker(&cache.get(did).await.unwrap().unwrap()), "v1");

        assert!(cache.unpin(did).await.unwrap());
        clock.set(start() + Duration::minutes(15));
        assert!(cache.get(did).await.unwrap().is_some());
        clock.set(start() + Duration::minutes(19));
        assert!(cache.get(did).await.unwrap().is_none());
        close(store).await;
    }

    #[tokio::test]
    async fn backwards_clock_jump_neither_evicts_nor_rewinds_the_entry() {
        let directory = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(start()));
        let did = "did:example:alice";

        let store = open_store(&directory.path().join("cache.sqlite3"));
        let cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
        cache
            .put(did.to_string(), entry(did, "v1", start()))
            .await
            .unwrap();

        clock.set(start() - Duration::days(1));
        let read = cache.get(did).await.unwrap().unwrap();
        assert_eq!(marker(&read), "v1");
        assert_eq!(read.last_used_at, start());
        assert_eq!(read.stale_until, Some(start() + DEFAULT_MAX_IDLE));

        cache.prune().await.unwrap();
        assert_eq!(raw_row(&store, did).await.unwrap().1, millis(start()));
        close(store).await;
    }

    #[tokio::test]
    async fn byte_cap_evicts_least_recently_used_with_tie_break() {
        let directory = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(start()));
        let (a, b, c) = ("did:example:aa", "did:example:bb", "did:example:cc");
        let size = cached_resolution_size(a, &resolution(a, "v1")).unwrap();
        let config = DidResolutionCacheConfig {
            max_bytes: Some(size * 2),
            touch_interval: Duration::seconds(1),
            ..Default::default()
        };

        let store = open_store(&directory.path().join("lru.sqlite3"));
        let cache = open(&store, &clock, config.clone()).await;
        clock.set(start() + Duration::seconds(1));
        cache
            .put(a.to_string(), entry(a, "v1", clock.now()))
            .await
            .unwrap();
        clock.set(start() + Duration::seconds(2));
        cache
            .put(b.to_string(), entry(b, "v1", clock.now()))
            .await
            .unwrap();
        clock.set(start() + Duration::seconds(3));
        assert!(cache.get(a).await.unwrap().is_some());
        clock.set(start() + Duration::seconds(4));
        cache
            .put(c.to_string(), entry(c, "v1", clock.now()))
            .await
            .unwrap();

        assert!(cache.get(a).await.unwrap().is_some());
        assert!(cache.get(b).await.unwrap().is_none());
        assert!(cache.get(c).await.unwrap().is_some());
        close(store).await;

        let store = open_store(&directory.path().join("tie.sqlite3"));
        let cache = open(
            &store,
            &clock,
            DidResolutionCacheConfig {
                max_bytes: Some(size),
                ..Default::default()
            },
        )
        .await;
        cache
            .put(b.to_string(), entry(b, "v1", clock.now()))
            .await
            .unwrap();
        cache
            .put(a.to_string(), entry(a, "v1", clock.now()))
            .await
            .unwrap();
        assert!(cache.get(a).await.unwrap().is_none());
        assert!(cache.get(b).await.unwrap().is_some());
        close(store).await;
    }

    #[tokio::test]
    async fn open_enforces_the_byte_budget_on_persisted_rows() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let (a, b, c) = ("did:example:aa", "did:example:bb", "did:example:cc");
        let size = cached_resolution_size(a, &resolution(a, "v1")).unwrap();

        let store = open_store(&path);
        let _cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
        for (index, did) in [a, b, c].into_iter().enumerate() {
            insert_raw(
                &store,
                did,
                &resolution(did, "v1"),
                start() + Duration::seconds(index as i64),
                false,
            )
            .await;
        }
        close(store).await;

        let store = open_store(&path);
        let cache = open(
            &store,
            &clock,
            DidResolutionCacheConfig {
                max_bytes: Some(size * 2),
                ..Default::default()
            },
        )
        .await;
        assert!(cache.get(a).await.unwrap().is_none());
        assert!(cache.get(b).await.unwrap().is_some());
        assert!(cache.get(c).await.unwrap().is_some());
        close(store).await;
    }

    #[tokio::test]
    async fn closed_store_reports_backend_errors_and_reopen_revives() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.sqlite3");
        let clock = Arc::new(ManualClock::new(start()));
        let did = "did:example:alice";

        let mut store = open_store(&path);
        let cache = open(&store, &clock, DidResolutionCacheConfig::default()).await;
        cache
            .put(did.to_string(), entry(did, "v1", start()))
            .await
            .unwrap();

        MessageStore::close(&mut store).await;
        assert!(matches!(
            cache.get(did).await,
            Err(ResolutionCacheError::Backend(_))
        ));

        MessageStore::open(&mut store).await.unwrap();
        assert_eq!(marker(&cache.get(did).await.unwrap().unwrap()), "v1");
        close(store).await;
    }
}

CREATE TABLE IF NOT EXISTS did_resolution_cache (
    did TEXT PRIMARY KEY NOT NULL,
    payload_json TEXT NOT NULL,
    cached_at INTEGER NOT NULL,
    fresh_until INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    pinned INTEGER NOT NULL,
    byte_size INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS did_resolution_cache_eviction_order
    ON did_resolution_cache (pinned, last_used_at, did);

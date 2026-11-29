use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use dwn_rs_core::modules::Definition;

use crate::agent::AgentClock;
use crate::dwn::module_cache::{
    CachedModule, ModuleAuthorizationScope, ModuleCacheKey, ModuleDefinitionCache,
    ModuleLookupError, ModuleLookupSource,
};
use crate::dwn::test_support::{native_definition, ALICE, BOB, MODULE};

const OTHER: &str = "https://modules.example/other";

fn clock() -> (AgentClock, Arc<Mutex<DateTime<Utc>>>) {
    let now = Arc::new(Mutex::new(Utc::now()));
    let current = now.clone();
    let clock: AgentClock = Arc::new(move || *current.lock().unwrap());
    (clock, now)
}

fn advance(now: &Arc<Mutex<DateTime<Utc>>>, duration: Duration) {
    *now.lock().unwrap() += duration;
}

fn key(scope: ModuleAuthorizationScope, target: &str, module: &str) -> ModuleCacheKey {
    ModuleCacheKey::new(ModuleLookupSource::Local, scope, target, module)
}

fn owner(tenant: &str) -> ModuleAuthorizationScope {
    ModuleAuthorizationScope::Owner {
        tenant_did: tenant.to_string(),
    }
}

fn delegate(signer: &str, grant: &str) -> ModuleAuthorizationScope {
    ModuleAuthorizationScope::Delegate {
        signer_did: signer.to_string(),
        permission_grant_id: Some(grant.to_string()),
    }
}

type Load = Result<Option<Definition>, ModuleLookupError>;

// Covers: DWN-PROTO-001
// Covers: DWN-AUTH-001
#[test]
fn entries_expire_and_never_bleed_across_scopes() {
    let (clock, now) = clock();
    let cache =
        ModuleDefinitionCache::with_ttls(clock, Duration::minutes(30), Duration::seconds(30));
    let definition = native_definition(MODULE, false);
    let owner_key = key(owner(ALICE), ALICE, MODULE);
    let delegate_key = key(delegate(BOB, "grant-1"), ALICE, MODULE);
    let anonymous_key = key(ModuleAuthorizationScope::Anonymous, ALICE, MODULE);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        cache
            .get_or_load(owner_key.clone(), || async { Ok(Some(definition.clone())) })
            .await
            .unwrap();
        cache
            .get_or_load(delegate_key.clone(), || async {
                Ok(Some(definition.clone()))
            })
            .await
            .unwrap();

        assert!(cache.get(&owner_key).is_some());
        assert!(cache.get(&delegate_key).is_some());
        assert!(cache.get(&anonymous_key).is_none());

        advance(&now, Duration::minutes(29));
        assert!(cache.get(&owner_key).is_some());
        advance(&now, Duration::minutes(2));
        assert!(cache.get(&owner_key).is_none());
        assert!(cache
            .get(&key(delegate(BOB, "grant-2"), ALICE, MODULE))
            .is_none());
    });
}

// Covers: DWN-PROTO-001
#[test]
fn only_authoritative_absence_is_negative_cached() {
    let (clock, now) = clock();
    let cache =
        ModuleDefinitionCache::with_ttls(clock, Duration::minutes(30), Duration::seconds(30));
    let entry = key(owner(ALICE), ALICE, MODULE);
    let loads = Arc::new(AtomicUsize::new(0));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let counter = loads.clone();
        let result = cache
            .get_or_load(entry.clone(), || async {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
            .await;
        assert_eq!(result, Ok(None));
        assert_eq!(cache.len(), 1);

        let counter = loads.clone();
        cache
            .get_or_load(entry.clone(), || async {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
            .await
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        advance(&now, Duration::seconds(31));
        let counter = loads.clone();
        cache
            .get_or_load(entry, || async {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
            .await
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 2);
    });
}

// Covers: DWN-SYNC-003
#[test]
fn transient_failures_are_not_cached() {
    let (clock, _) = clock();
    let cache = ModuleDefinitionCache::new(clock);
    let entry = key(owner(ALICE), ALICE, MODULE);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let error = ModuleLookupError::Transport("timeout".to_string());
        assert_eq!(
            cache
                .get_or_load(entry.clone(), || async { Err(error.clone()) })
                .await,
            Err(error)
        );
        assert_eq!(cache.len(), 0);

        cache
            .get_or_load(entry, || async {
                Ok(Some(native_definition(MODULE, true)))
            })
            .await
            .unwrap();
        assert_eq!(cache.len(), 1);
    });
}

// Covers: DWN-PROTO-001
#[test]
fn concurrent_misses_coalesce_on_one_load() {
    let (clock, _) = clock();
    let cache = Arc::new(ModuleDefinitionCache::new(clock));
    let entry = key(owner(ALICE), ALICE, MODULE);
    let loads = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cache = cache.clone();
            let entry = entry.clone();
            let loads = loads.clone();
            let started = started.clone();
            let release = release.clone();
            let released = released.clone();
            tasks.push(tokio::spawn(async move {
                cache
                    .get_or_load(entry, || async {
                        loads.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        while !released.load(Ordering::SeqCst) {
                            release.notified().await;
                        }
                        Ok(Some(native_definition(MODULE, true)))
                    })
                    .await
            }));
        }

        started.notified().await;
        tokio::task::yield_now().await;
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        released.store(true, Ordering::SeqCst);
        release.notify_waiters();

        for task in tasks {
            assert!(task.await.unwrap().unwrap().is_some());
        }
        assert_eq!(loads.load(Ordering::SeqCst), 1);
    });
}

// Covers: DWN-PROTO-001
#[test]
fn a_cancelled_leader_does_not_strand_followers() {
    let (clock, _) = clock();
    let cache = Arc::new(ModuleDefinitionCache::new(clock));
    let entry = key(owner(ALICE), ALICE, MODULE);
    let started = Arc::new(tokio::sync::Notify::new());

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let leader_cache = cache.clone();
        let leader_entry = entry.clone();
        let leader_started = started.clone();
        let leader = tokio::spawn(async move {
            leader_cache
                .get_or_load(leader_entry, || async {
                    leader_started.notify_one();
                    std::future::pending::<Load>().await
                })
                .await
        });
        started.notified().await;

        let follower_cache = cache.clone();
        let follower = tokio::spawn(async move {
            follower_cache
                .get_or_load(entry, || async {
                    Ok(Some(native_definition(MODULE, true)))
                })
                .await
        });
        tokio::task::yield_now().await;
        leader.abort();
        let _ = leader.await;

        let result = tokio::time::timeout(std::time::Duration::from_secs(2), follower)
            .await
            .unwrap()
            .unwrap();
        assert!(result.unwrap().is_some());
    });
}

// Covers: DWN-PROTO-004
#[test]
fn configure_invalidation_evicts_every_scope_for_the_module() {
    let (clock, _) = clock();
    let cache = ModuleDefinitionCache::new(clock);
    let definition = native_definition(MODULE, true);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for entry in [
            key(owner(ALICE), ALICE, MODULE),
            key(delegate(BOB, "grant-1"), ALICE, MODULE),
            key(ModuleAuthorizationScope::Anonymous, ALICE, MODULE),
            key(owner(ALICE), ALICE, OTHER),
            key(owner(BOB), BOB, MODULE),
        ] {
            cache
                .get_or_load(entry, || async { Ok(Some(definition.clone())) })
                .await
                .unwrap();
        }
        assert_eq!(cache.len(), 5);

        assert_eq!(cache.invalidate(ALICE, MODULE), 3);
        assert_eq!(cache.len(), 2);
        assert!(cache
            .get(&key(ModuleAuthorizationScope::Anonymous, ALICE, MODULE))
            .is_none());
        assert!(cache.get(&key(owner(ALICE), ALICE, OTHER)).is_some());
        assert!(cache.get(&key(owner(BOB), BOB, MODULE)).is_some());
    });
}

// Covers: DWN-PROTO-004
#[test]
fn configure_invalidation_evicts_negative_entries_for_an_immediate_reload() {
    let (clock, now) = clock();
    let cache =
        ModuleDefinitionCache::with_ttls(clock, Duration::minutes(30), Duration::seconds(30));
    let entry = key(owner(ALICE), ALICE, MODULE);
    let definition = native_definition(MODULE, true);
    let loads = Arc::new(AtomicUsize::new(0));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let counter = loads.clone();
        assert_eq!(
            cache
                .get_or_load(entry.clone(), || async {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok(None)
                })
                .await,
            Ok(None)
        );
        assert_eq!(cache.get(&entry), Some(CachedModule::Absent));

        // Inside the negative TTL, only configure invalidation exposes a
        // module installed after the absence was observed.
        advance(&now, Duration::seconds(1));
        assert_eq!(cache.invalidate(ALICE, MODULE), 1);
        assert_eq!(
            cache
                .get_or_load(entry.clone(), || async { Ok(Some(definition.clone())) })
                .await,
            Ok(Some(definition))
        );
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        assert_eq!(cache.len(), 1);
    });
}

// Covers: ENBOX-AGENT-011
#[test]
fn lifecycle_clears_evict_negative_entries() {
    let (clock, _) = clock();
    let cache = ModuleDefinitionCache::new(clock);
    let entry = key(owner(ALICE), ALICE, MODULE);

    async fn negative(cache: &ModuleDefinitionCache, entry: ModuleCacheKey) {
        assert_eq!(
            cache.get_or_load(entry, || async { Ok(None) }).await,
            Ok(None)
        );
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        negative(&cache, entry.clone()).await;
        assert_eq!(cache.on_vault_lock(), 1);

        negative(&cache, entry.clone()).await;
        assert_eq!(cache.on_disconnect(), 1);

        negative(&cache, entry.clone()).await;
        assert_eq!(cache.on_identity_replacement(), 1);
        assert_eq!(cache.len(), 0);
    });
}

// Covers: ENBOX-AGENT-011
#[test]
fn lifecycle_clears_leave_no_session_state() {
    let (clock, _) = clock();
    let cache = ModuleDefinitionCache::new(clock);
    let definition = native_definition(MODULE, false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for entry in [
            key(owner(ALICE), ALICE, MODULE),
            key(delegate(BOB, "grant-1"), ALICE, MODULE),
            key(delegate(BOB, "grant-2"), ALICE, MODULE),
        ] {
            cache
                .get_or_load(entry, || async { Ok(Some(definition.clone())) })
                .await
                .unwrap();
        }

        assert_eq!(cache.on_delegate_disconnect(BOB, Some("grant-1")), 1);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.on_vault_lock(), 2);
        assert_eq!(cache.len(), 0);
    });

    runtime.block_on(async {
        let entry = key(owner(ALICE), ALICE, MODULE);
        cache
            .get_or_load(entry, || async { Ok(Some(definition.clone())) })
            .await
            .unwrap();
        assert_eq!(cache.on_identity_replacement(), 1);
        assert_eq!(cache.len(), 0);
    });
}

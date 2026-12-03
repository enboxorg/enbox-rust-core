//! Tenant admission on the live `RecordsSubscribe` path.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dwn_rs_core::cid::generate_dag_pb_cid_from_bytes;
use dwn_rs_core::filters::Records as RecordsFilter;
use dwn_rs_core::testing::{
    put_notes_module_without_actions, signed_records_subscribe_message, signed_write_message,
    test_resolver, WriteSpec,
};
use dwn_rs_core::{ProgressToken, TenantGate, TenantGateResult};
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::json;

const TENANT: &str = "did:example:alice";
const TIMESTAMP: &str = "2025-01-01T00:10:00.000000Z";

struct StaticGate(TenantGateResult);

impl TenantGate for StaticGate {
    fn is_active_tenant<'a>(
        &'a self,
        _tenant: &'a str,
    ) -> Pin<Box<dyn Future<Output = TenantGateResult> + Send + 'a>> {
        Box::pin(async move { self.0.clone() })
    }
}

fn inactive(detail: Option<&str>) -> Arc<dyn TenantGate> {
    Arc::new(StaticGate(TenantGateResult {
        is_active_tenant: false,
        detail: detail.map(str::to_string),
    }))
}

fn note_filter() -> RecordsFilter {
    RecordsFilter {
        module: Some("http://example.com/notes".to_string()),
        ..Default::default()
    }
}

/// Returns the number of live deliveries a listener observed.
fn counting_listener() -> (Arc<AtomicUsize>, dwn_rs_core::stores::SubscriptionListener) {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_listener = Arc::clone(&calls);
    let listener: dwn_rs_core::stores::SubscriptionListener = Box::new(move |_| {
        calls_for_listener.fetch_add(1, Ordering::SeqCst);
    });
    (calls, listener)
}

// Covers: DWN-AUTH-006, ENBOX-ERR-001
#[tokio::test]
async fn live_subscribe_rejects_inactive_tenant_with_default_detail() {
    let node = SqliteNativeDwn::open_in_memory_with_gate(test_resolver(), inactive(None))
        .await
        .expect("open native node");
    let request = signed_records_subscribe_message(note_filter(), None, TIMESTAMP).await;
    let (deliveries, listener) = counting_listener();

    let result = node.subscribe_records(TENANT, request, listener).await;

    assert_eq!(result.reply.status.code, 401, "{:?}", result.reply.status);
    assert_eq!(
        result.reply.status.detail,
        format!("DID {TENANT} is not an active tenant.")
    );
    assert!(result.subscription.is_none());
    assert!(result.reply.reply.subscription_id.is_none());
    assert_eq!(deliveries.load(Ordering::SeqCst), 0);
}

// Covers: ENBOX-ERR-001
#[tokio::test]
async fn live_subscribe_passes_through_custom_gate_detail() {
    let node = SqliteNativeDwn::open_in_memory_with_gate(
        test_resolver(),
        inactive(Some("tenant disabled")),
    )
    .await
    .expect("open native node");
    let request = signed_records_subscribe_message(note_filter(), None, TIMESTAMP).await;
    let (_, listener) = counting_listener();

    let result = node.subscribe_records(TENANT, request, listener).await;

    assert_eq!(result.reply.status.code, 401, "{:?}", result.reply.status);
    assert_eq!(result.reply.status.detail, "tenant disabled");
    assert!(result.subscription.is_none());
}

// Covers: ENBOX-ERR-001
#[tokio::test]
async fn live_subscribe_gate_precedes_ingress_rejection() {
    let malformed = json!({
        "descriptor": { "interface": "Records", "method": "Subscribe" }
    });

    let gated = SqliteNativeDwn::open_in_memory_with_gate(test_resolver(), inactive(None))
        .await
        .expect("open native node");
    let (_, listener) = counting_listener();
    let result = gated
        .subscribe_records(TENANT, malformed.clone(), listener)
        .await;
    assert_eq!(result.reply.status.code, 401, "{:?}", result.reply.status);
    assert!(result.subscription.is_none());

    let open = SqliteNativeDwn::open_in_memory(test_resolver())
        .await
        .expect("open native node");
    let (_, listener) = counting_listener();
    let result = open.subscribe_records(TENANT, malformed, listener).await;
    assert_eq!(
        result.reply.status.code, 400,
        "the gate, not the malformed body, must decide the status"
    );
}

// Covers: DWN-AUTH-006
#[tokio::test]
async fn cursor_mode_live_subscribe_rejects_inactive_tenant() {
    let node = SqliteNativeDwn::open_in_memory_with_gate(test_resolver(), inactive(None))
        .await
        .expect("open native node");
    let cursor = ProgressToken {
        stream_id: "stream".to_string(),
        epoch: "epoch".to_string(),
        position: "1".to_string(),
        message_cid: None,
    };
    let request = signed_records_subscribe_message(note_filter(), Some(cursor), TIMESTAMP).await;
    let (_, listener) = counting_listener();

    let result = node.subscribe_records(TENANT, request, listener).await;

    assert_eq!(result.reply.status.code, 401, "{:?}", result.reply.status);
    assert!(result.subscription.is_none());
}

#[tokio::test]
async fn live_subscribe_for_active_tenant_is_unchanged() {
    let node = SqliteNativeDwn::open_in_memory(test_resolver())
        .await
        .expect("open native node");
    put_notes_module_without_actions(TENANT, node.store()).await;
    let request = signed_records_subscribe_message(note_filter(), None, TIMESTAMP).await;
    let (deliveries, listener) = counting_listener();

    let result = node.subscribe_records(TENANT, request, listener).await;

    assert_eq!(
        result.reply.status.code, 200,
        "{}",
        result.reply.status.detail
    );
    assert!(result.reply.reply.entries.is_some());
    assert!(result.subscription.is_some());

    let payload = bytes::Bytes::from_static(b"live delivery");
    let write = signed_write_message(WriteSpec {
        data_cid: generate_dag_pb_cid_from_bytes(&payload).to_string(),
        data_size: payload.len() as u64,
        ..WriteSpec::new("2025-01-01T00:11:00.000000Z")
    })
    .await;
    let reply = node
        .process_message_with_data(TENANT, write, Some(payload))
        .await;
    assert_eq!(reply.status.code, 202, "{reply:?}");
    for _ in 0..50 {
        if deliveries.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(deliveries.load(Ordering::SeqCst) >= 1);
}

// Covers: DWN-AUTH-006, ENBOX-ERR-001
#[tokio::test]
async fn custom_gate_applies_to_every_message_path() {
    let node = SqliteNativeDwn::open_in_memory_with_gate(
        test_resolver(),
        inactive(Some("tenant disabled")),
    )
    .await
    .expect("open native node");

    let dispatched = node
        .process_message_with_data(
            TENANT,
            json!({
                "descriptor": {
                    "interface": "Messages",
                    "method": "Subscribe",
                    "messageTimestamp": TIMESTAMP,
                }
            }),
            None,
        )
        .await;
    let request = signed_records_subscribe_message(note_filter(), None, TIMESTAMP).await;
    let (_, listener) = counting_listener();
    let subscribed = node.subscribe_records(TENANT, request, listener).await;

    assert_eq!(dispatched.status.code, 401, "{:?}", dispatched.status);
    assert_eq!(
        subscribed.reply.status.code, 401,
        "{:?}",
        subscribed.reply.status
    );
    assert_eq!(dispatched.status.detail, subscribed.reply.status.detail);
    assert!(subscribed.subscription.is_none());
}

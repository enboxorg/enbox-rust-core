use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use dwn_rs_core::descriptors::records::DateSort;
use dwn_rs_core::filters::Records as RecordsFilter;
use serde_json::{json, Value};

use crate::dwn::read_through::{
    DwnData, DwnDataStream, DwnFuture, DwnRequest, DwnSubscription, DwnTransportError,
};
use crate::dwn::test_support::*;
use crate::dwn::RemoteResponseVerifier;

fn verifier() -> RemoteResponseVerifier {
    RemoteResponseVerifier::new(resolver_for(&[ALICE, BOB, MALLORY]))
}

fn request(message: Value) -> DwnRequest {
    DwnRequest::new(ALICE, message)
}

fn with_encoded_data(mut entry: Value, data: &[u8]) -> Value {
    entry["encodedData"] = json!(URL_SAFE_NO_PAD.encode(data));
    entry
}

#[tokio::test]
async fn modules_query_accepts_target_signed_published_definition() {
    let definition = native_definition(MODULE, true);
    let entry = signed_modules_configure(ALICE, definition).await;
    let response = response(200, modules_body(vec![entry]));

    verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn modules_query_rejects_a_definition_signed_by_another_did() {
    let entry = signed_modules_configure(MALLORY, native_definition(MODULE, true)).await;
    let response = response(200, modules_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn modules_query_rejects_a_mismatched_module_uri() {
    let entry =
        signed_modules_configure(ALICE, native_definition("https://other.example/x", true)).await;
    let response = response(200, modules_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn modules_query_rejects_multiple_entries_for_an_exact_query() {
    let entry = signed_modules_configure(ALICE, native_definition(MODULE, true)).await;
    let response = response(200, modules_body(vec![entry.clone(), entry]));

    assert!(verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn modules_query_rejects_non_200_with_entries() {
    let entry = signed_modules_configure(ALICE, native_definition(MODULE, true)).await;
    let response = response(500, modules_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn anonymous_modules_query_rejects_an_unpublished_definition() {
    let entry = signed_modules_configure(ALICE, native_definition(MODULE, false)).await;
    let response = response(200, modules_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn modules_query_rejects_a_tampered_definition() {
    let entry = signed_modules_configure(ALICE, native_definition(MODULE, true)).await;
    let mut tampered = entry.clone();
    tampered["descriptor"]["definition"]["types"]["note"]["schema"] =
        json!("https://evil.example/schema");
    let response = response(200, modules_body(vec![tampered]));

    assert!(verifier()
        .verify(
            &request(modules_query_request(ALICE, MODULE, None).await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn records_query_accepts_a_valid_write_with_inline_data() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let entry = with_encoded_data(write.json, &write.data);
    let response = response(200, query_body(vec![entry]));

    verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn records_query_rejects_inline_data_that_does_not_match_the_signed_cid() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let mut entry = with_encoded_data(write.json, b"tampered");
    entry["encodedData"] = json!(URL_SAFE_NO_PAD.encode(b"tampered"));
    let response = response(200, query_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn records_query_rejects_an_out_of_filter_entry() {
    let write = signed_write(
        ALICE,
        b"hello",
        "https://other.example/x",
        "note",
        true,
        None,
        None,
    )
    .await;
    let response = response(200, query_body(vec![write.json]));

    assert!(verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn anonymous_records_query_rejects_an_unpublished_write() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", false, None, None).await;
    let response = response(200, query_body(vec![write.json]));

    assert!(verifier()
        .verify(
            &request(
                signed_records_query_with(
                    None,
                    RecordsFilter {
                        module: Some(MODULE.to_string()),
                        ..Default::default()
                    },
                    None
                )
                .await
            ),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn records_query_accepts_an_update_with_its_initial_write() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let update = signed_write(
        ALICE,
        b"two",
        MODULE,
        "note",
        true,
        Some(&initial.record_id),
        Some(initial.date_created),
    )
    .await;
    let entry = with_encoded_data(update.json, &update.data);
    let mut entry_with_initial = entry;
    entry_with_initial["initialWrite"] = initial.json.clone();
    let response = response(200, query_body(vec![entry_with_initial]));

    verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn records_query_rejects_an_update_without_its_initial_write() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let update = signed_write(
        ALICE,
        b"two",
        MODULE,
        "note",
        true,
        Some(&initial.record_id),
        Some(initial.date_created),
    )
    .await;
    let response = response(200, query_body(vec![update.json]));

    assert!(verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn records_query_rejects_an_update_that_changes_an_immutable_property() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let update = signed_write(
        ALICE,
        b"two",
        MODULE,
        "other",
        true,
        Some(&initial.record_id),
        Some(initial.date_created),
    )
    .await;
    let mut entry = update.json;
    entry["initialWrite"] = initial.json.clone();
    let response = response(200, query_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(
                signed_records_query_with(
                    Some(ALICE),
                    RecordsFilter {
                        module: Some(MODULE.to_string()),
                        ..Default::default()
                    },
                    None,
                )
                .await
            ),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn records_query_rejects_a_redundant_initial_write() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let mut entry = initial.json.clone();
    entry["initialWrite"] = initial.json.clone();
    let response = response(200, query_body(vec![entry]));

    assert!(verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

#[tokio::test]
async fn records_query_rejects_non_200_with_entries() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let response = response(500, query_body(vec![write.json]));

    assert!(verifier()
        .verify(
            &request(signed_records_query(ALICE, MODULE, "note").await),
            ALICE,
            response,
        )
        .await
        .is_err());
}

struct Chunks(VecDeque<Bytes>);

impl DwnDataStream for Chunks {
    fn next_chunk<'a>(&'a mut self) -> DwnFuture<'a, Result<Option<Bytes>, DwnTransportError>> {
        let next = self.0.pop_front();
        Box::pin(async move { Ok(next) })
    }
}

struct HostStream {
    dropped: Arc<AtomicBool>,
}

impl Drop for HostStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl DwnDataStream for HostStream {
    fn next_chunk<'a>(&'a mut self) -> DwnFuture<'a, Result<Option<Bytes>, DwnTransportError>> {
        Box::pin(async { Ok(Some(Bytes::from_static(b"hel"))) })
    }
}

async fn drain(data: &mut DwnData) -> Result<Vec<u8>, DwnTransportError> {
    match data {
        DwnData::Buffered(bytes) => Ok(bytes.to_vec()),
        DwnData::Stream(stream) => {
            let mut out = Vec::new();
            while let Some(chunk) = stream.next_chunk().await? {
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        }
    }
}

#[tokio::test]
async fn records_read_verifies_buffered_and_streamed_data() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let read_request = request(signed_records_read(ALICE, &write.record_id).await);
    let mut buffered = response(200, read_body(&write.json, None))
        .with_data(DwnData::Buffered(Bytes::from(write.data.clone())));
    let mut verified = verifier()
        .verify(&read_request, ALICE, buffered)
        .await
        .unwrap();
    assert_eq!(
        drain(verified.data.as_mut().unwrap()).await.unwrap(),
        b"hello"
    );

    buffered =
        response(200, read_body(&write.json, None)).with_data(DwnData::Stream(Box::new(Chunks(
            VecDeque::from([Bytes::from_static(b"hel"), Bytes::from_static(b"lo")]),
        ))));
    let mut verified = verifier()
        .verify(&read_request, ALICE, buffered)
        .await
        .unwrap();
    assert_eq!(
        drain(verified.data.as_mut().unwrap()).await.unwrap(),
        b"hello"
    );
}

#[tokio::test]
async fn records_read_fails_streamed_data_on_tamper_and_oversize() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let read_request = request(signed_records_read(ALICE, &write.record_id).await);

    let tampered = response(200, read_body(&write.json, None)).with_data(DwnData::Stream(
        Box::new(Chunks(VecDeque::from([Bytes::from_static(b"hallo")]))),
    ));
    let mut verified = verifier()
        .verify(&read_request, ALICE, tampered)
        .await
        .unwrap();
    assert!(drain(verified.data.as_mut().unwrap()).await.is_err());

    let oversize = response(200, read_body(&write.json, None)).with_data(DwnData::Stream(
        Box::new(Chunks(VecDeque::from([Bytes::from_static(b"hello world")]))),
    ));
    let mut verified = verifier()
        .verify(&read_request, ALICE, oversize)
        .await
        .unwrap();
    assert!(drain(verified.data.as_mut().unwrap()).await.is_err());
}

#[tokio::test]
async fn dropping_a_verified_stream_before_eof_drops_the_host_stream() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let read_request = request(signed_records_read(ALICE, &write.record_id).await);
    let dropped = Arc::new(AtomicBool::new(false));
    let mut verified = verifier()
        .verify(
            &read_request,
            ALICE,
            response(200, read_body(&write.json, None)).with_data(DwnData::Stream(Box::new(
                HostStream {
                    dropped: dropped.clone(),
                },
            ))),
        )
        .await
        .unwrap();

    let Some(DwnData::Stream(mut stream)) = verified.data.take() else {
        panic!("expected a streamed payload");
    };
    assert_eq!(
        stream.next_chunk().await.unwrap(),
        Some(Bytes::from_static(b"hel"))
    );
    assert!(!dropped.load(Ordering::SeqCst));

    drop(stream);
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn records_read_410_allows_missing_initial_write_but_forbids_data() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let update = signed_write(
        ALICE,
        b"two",
        MODULE,
        "note",
        true,
        Some(&initial.record_id),
        Some(initial.date_created),
    )
    .await;
    let read_request = request(signed_records_read(ALICE, &initial.record_id).await);

    let gone = response(410, read_body(&update.json, None));
    verifier().verify(&read_request, ALICE, gone).await.unwrap();

    let with_data = response(410, read_body(&update.json, None))
        .with_data(DwnData::Buffered(Bytes::from_static(b"two")));
    assert!(verifier()
        .verify(&read_request, ALICE, with_data)
        .await
        .is_err());
}

#[tokio::test]
async fn records_read_rejects_empty_success_and_ambiguous_entries() {
    let read_request = request(signed_records_read(ALICE, "missing").await);
    assert!(verifier()
        .verify(&read_request, ALICE, response(200, json!({})),)
        .await
        .is_err());

    let write = signed_write(ALICE, b"x", MODULE, "note", true, None, None).await;
    let delete = signed_delete(ALICE, &write.record_id).await;
    let body = json!({ "entry": { "recordsWrite": write.json, "recordsDelete": delete } });
    assert!(verifier()
        .verify(&read_request, ALICE, response(200, body))
        .await
        .is_err());
}

#[tokio::test]
async fn records_read_accepts_a_verifiable_tombstone() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let delete = signed_delete(ALICE, &initial.record_id).await;
    let body = json!({
        "entry": {
            "recordsDelete": delete,
            "initialWrite": initial.json,
        }
    });
    let read_request = request(signed_records_read(ALICE, &initial.record_id).await);

    verifier()
        .verify(&read_request, ALICE, response(404, body))
        .await
        .unwrap();
}

#[tokio::test]
async fn records_read_rejects_unverifiable_tombstones() {
    let initial = signed_write(ALICE, b"one", MODULE, "note", true, None, None).await;
    let delete = signed_delete(ALICE, &initial.record_id).await;

    let wrong_pair = json!({
        "entry": {
            "recordsDelete": signed_delete(ALICE, "another-record").await,
            "initialWrite": initial.json,
        }
    });
    let read_request = request(signed_records_read(ALICE, &initial.record_id).await);
    assert!(verifier()
        .verify(&read_request, ALICE, response(404, wrong_pair))
        .await
        .is_err());

    let tombstone = || {
        json!({
            "entry": {
                "recordsDelete": delete.clone(),
                "initialWrite": initial.json.clone(),
            }
        })
    };
    let published_sort_request = request(
        signed_records_read_with(
            ALICE,
            RecordsFilter {
                record_id: Some(initial.record_id.clone()),
                ..Default::default()
            },
            Some(DateSort::PublishedAscending),
        )
        .await,
    );
    assert!(verifier()
        .verify(&published_sort_request, ALICE, response(404, tombstone()),)
        .await
        .is_err());

    let last_write_filter_request = request(
        signed_records_read_with(
            ALICE,
            RecordsFilter {
                data_format: Some("application/octet-stream".to_string()),
                ..Default::default()
            },
            None,
        )
        .await,
    );
    assert!(verifier()
        .verify(
            &last_write_filter_request,
            ALICE,
            response(404, tombstone()),
        )
        .await
        .is_err());
}

struct FakeSubscription {
    closed: Arc<AtomicBool>,
}

impl DwnSubscription for FakeSubscription {
    fn close(self: Box<Self>) -> DwnFuture<'static, ()> {
        self.closed.store(true, Ordering::SeqCst);
        Box::pin(async {})
    }
}

#[tokio::test]
async fn subscribe_snapshot_failure_closes_the_subscription() {
    let write = signed_write(ALICE, b"hello", MODULE, "note", true, None, None).await;
    let mut tampered = write.json.clone();
    tampered["descriptor"]["modulePath"] = json!("other");
    let mut response = response(200, query_body(vec![tampered]));
    let closed = Arc::new(AtomicBool::new(false));
    response.subscription = Some(Box::new(FakeSubscription {
        closed: closed.clone(),
    }));

    let subscribe_request = request(
        signed_records_subscribe(
            ALICE,
            RecordsFilter {
                module: Some(MODULE.to_string()),
                ..Default::default()
            },
        )
        .await,
    );
    assert!(verifier()
        .verify(&subscribe_request, ALICE, response)
        .await
        .is_err());
    assert!(closed.load(Ordering::SeqCst));
}

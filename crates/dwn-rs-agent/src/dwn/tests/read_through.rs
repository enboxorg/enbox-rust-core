use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use dwn_rs_core::auth::resolver::ResolverError;
use dwn_rs_core::replies::Status;

use crate::dwn::read_through::{
    DwnEndpointError, DwnFuture, DwnReadThrough, DwnReadThroughExecutor, DwnRequest, DwnResponse,
    DwnTransportError, RemoteDwnTransport, RemoteReadOutcome,
};
use crate::dwn::test_support::*;
use crate::dwn::RemoteResponseVerifier;

struct StaticLocal {
    code: i32,
    body: serde_json::Value,
    calls: Arc<AtomicUsize>,
}

impl StaticLocal {
    fn new(code: i32, body: serde_json::Value) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                code,
                body,
                calls: calls.clone(),
            },
            calls,
        )
    }
}

impl DwnReadThroughExecutor for StaticLocal {
    fn process<'a>(
        &'a self,
        _request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let code = self.code;
        let body = self.body.clone();
        Box::pin(async move { Ok(DwnResponse::new(Status::new(code, "local"), body)) })
    }
}

struct FakeRemote {
    endpoints: Result<Vec<String>, DwnEndpointError>,
    responses: Mutex<VecDeque<Result<DwnResponse, DwnTransportError>>>,
    calls: AtomicUsize,
}

impl FakeRemote {
    fn new(
        endpoints: Result<Vec<String>, DwnEndpointError>,
        responses: Vec<Result<DwnResponse, DwnTransportError>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            endpoints,
            responses: Mutex::new(responses.into()),
            calls: AtomicUsize::new(0),
        })
    }
}

impl RemoteDwnTransport for FakeRemote {
    fn resolve_endpoints<'a>(
        &'a self,
        _target_did: &'a str,
    ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
        let endpoints = self.endpoints.clone();
        Box::pin(async move { endpoints })
    }

    fn send<'a>(
        &'a self,
        _endpoint: &'a str,
        _request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let response = self.responses.lock().unwrap().pop_front();
        Box::pin(async move {
            response.unwrap_or_else(|| Err(DwnTransportError::Transport("no response".into())))
        })
    }
}

fn usable(response: &DwnResponse) -> bool {
    response.status.code == 200
        && response
            .body
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|entries| !entries.is_empty())
}

async fn empty_request() -> DwnRequest {
    DwnRequest::new(
        ALICE,
        modules_query_request(ALICE, MODULE, Some(ALICE)).await,
    )
}

#[tokio::test]
async fn local_usable_reply_skips_the_remote() {
    let (local, local_calls) = StaticLocal::new(200, modules_body(vec![]));
    let remote = FakeRemote::new(Ok(vec!["https://dwn.example".to_string()]), vec![]);
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote.clone()),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &|_| true)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Skipped);
    assert_eq!(local_calls.load(Ordering::SeqCst), 1);
    assert_eq!(remote.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        result.skipped_because,
        Some(crate::dwn::RemoteSkipReason::LocalReplyUsable)
    );
}

#[tokio::test]
async fn verified_remote_entry_is_returned() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let config = signed_modules_configure(ALICE, native_definition(MODULE, true)).await;
    let remote = FakeRemote::new(
        Ok(vec!["https://dwn.example".to_string()]),
        vec![Ok(response(200, modules_body(vec![config])))],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Ok);
    assert_eq!(result.failures, vec![]);
    assert!(result
        .response
        .body
        .get("entries")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|entries| entries.len() == 1));
}

#[tokio::test]
async fn authoritative_empty_remote_reply_is_ok() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let remote = FakeRemote::new(
        Ok(vec!["https://dwn.example".to_string()]),
        vec![Ok(response(200, modules_body(vec![])))],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Ok);
}

#[tokio::test]
async fn non_200_remote_reply_is_returned_as_failed() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let remote = FakeRemote::new(
        Ok(vec!["https://dwn.example".to_string()]),
        vec![Ok(response(503, modules_body(vec![])))],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Failed);
    assert_eq!(result.response.status.code, 503);
}

#[tokio::test]
async fn remote_transport_failure_returns_the_local_reply() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let remote = FakeRemote::new(
        Ok(vec!["https://dwn.example".to_string()]),
        vec![Err(DwnTransportError::Transport("timeout".to_string()))],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Failed);
    assert_eq!(result.response.status.detail, "local");
    assert_eq!(result.failures.len(), 1);
}

#[tokio::test]
async fn missing_dwn_service_skips_the_remote() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let remote = FakeRemote::new(
        Err(DwnEndpointError::ServiceMissing {
            did: ALICE.to_string(),
        }),
        vec![],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Skipped);
    assert_eq!(
        result.skipped_because,
        Some(crate::dwn::RemoteSkipReason::NoEndpoint)
    );
}

#[tokio::test]
async fn did_outage_is_failed_and_not_skipped() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let remote = FakeRemote::new(
        Err(DwnEndpointError::Resolution(
            ResolverError::NetworkUnavailable("gateway timeout".to_string()),
        )),
        vec![],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Failed);
    assert_eq!(result.response.status.detail, "local");
}

#[tokio::test]
async fn failover_skips_a_forged_endpoint_and_returns_the_authentic_one() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let forged = signed_modules_configure(MALLORY, native_definition(MODULE, true)).await;
    let authentic = signed_modules_configure(ALICE, native_definition(MODULE, true)).await;
    let remote = FakeRemote::new(
        Ok(vec![
            "https://evil.example".to_string(),
            "https://good.example".to_string(),
        ]),
        vec![
            Ok(response(200, modules_body(vec![forged]))),
            Ok(response(200, modules_body(vec![authentic]))),
        ],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote.clone()),
        RemoteResponseVerifier::new(resolver_for(&[ALICE, MALLORY])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Ok);
    assert_eq!(remote.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn all_endpoints_failing_surfaces_aggregated_errors() {
    let (local, _) = StaticLocal::new(200, modules_body(vec![]));
    let forged = signed_modules_configure(MALLORY, native_definition(MODULE, true)).await;
    let remote = FakeRemote::new(
        Ok(vec![
            "https://evil-one.example".to_string(),
            "https://evil-two.example".to_string(),
        ]),
        vec![
            Ok(response(200, modules_body(vec![forged.clone()]))),
            Ok(response(200, modules_body(vec![forged]))),
        ],
    );
    let read_through = DwnReadThrough::new(
        Arc::new(local),
        Some(remote),
        RemoteResponseVerifier::new(resolver_for(&[ALICE, MALLORY])),
    );

    let result = read_through
        .process(ALICE, &empty_request().await, &usable)
        .await
        .unwrap();
    assert_eq!(result.remote, RemoteReadOutcome::Failed);
    assert_eq!(result.failures.len(), 2);
    assert_eq!(result.response.status.detail, "local");
}

#[test]
fn request_carries_optional_record_data_without_changing_new() {
    let request = DwnRequest::new(ALICE, serde_json::json!({}));
    assert_eq!(request.data, None);
    let request = request.with_data(bytes::Bytes::from_static(b"payload"));
    assert_eq!(request.data, Some(bytes::Bytes::from_static(b"payload")));
}

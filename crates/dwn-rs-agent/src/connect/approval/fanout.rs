//! Bounded record fan-out across owner DWN endpoints.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use bytes::Bytes;
use futures_util::future::join_all;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::dwn::{DwnRequest, RemoteDwnTransport};
use crate::permissions::DataEncodedRecord;

use super::{
    ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult,
};

/// Per-request budget for required grant and grant-key delivery.
pub(crate) const CONNECT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Whole-batch budget for required grant and grant-key delivery.
pub(crate) const CONNECT_GRANT_BATCH_TIMEOUT: Duration = Duration::from_secs(20);

/// Grace period for remaining sends once every item landed at least once.
pub(crate) const CONNECT_QUORUM_TAIL_GRACE: Duration = Duration::from_millis(1_500);

/// Whole-batch budget for best-effort revocation delivery.
pub(crate) const CONNECT_REVOCATION_FANOUT_TIMEOUT: Duration = Duration::from_secs(5);

/// One record ready for transport: the message without inline `encodedData`
/// and its decoded payload bytes.
#[derive(Clone, Debug)]
pub(crate) struct PreparedRecord {
    pub message: Value,
    pub data: Bytes,
}

/// One endpoint send attempt.
#[derive(Clone, Debug)]
pub(crate) struct RecordSendOutcome {
    pub accepted: bool,
    pub detail: String,
    pub endpoint: String,
    pub item_index: usize,
    pub quorum_skipped: bool,
}

/// Fan-out outcome: every attempt plus per-item acceptance.
#[derive(Debug)]
pub(crate) struct FanOutResult {
    pub outcomes: Vec<RecordSendOutcome>,
    pub accepted_per_item: Vec<bool>,
}

/// Strips inline `encodedData` from each message and carries the decoded bytes
/// out of band as request data.
pub(crate) fn prepare_records(
    records: &[DataEncodedRecord],
) -> ConnectApprovalResult<Vec<PreparedRecord>> {
    records
        .iter()
        .map(|record| {
            let encoded = record.encoded_data().ok_or_else(|| {
                ConnectApprovalError::new(
                    ConnectApprovalPhase::PermissionGrants,
                    ConnectApprovalErrorKind::InvalidRecord {
                        detail: format!("record '{}' has no encodedData", record.record_id),
                    },
                )
            })?;
            let data = base64url.decode(encoded).map_err(|error| {
                ConnectApprovalError::new(
                    ConnectApprovalPhase::PermissionGrants,
                    ConnectApprovalErrorKind::InvalidRecord {
                        detail: format!(
                            "record '{}' encodedData is not base64url: {error}",
                            record.record_id
                        ),
                    },
                )
            })?;
            let mut message = record.message.clone();
            if let Some(object) = message.as_object_mut() {
                object.remove("encodedData");
            }
            Ok(PreparedRecord {
                message,
                data: Bytes::from(data),
            })
        })
        .collect()
}

struct QuorumState {
    accepted: Vec<bool>,
    accepted_count: usize,
    endpoint_count: usize,
    tail_token: CancellationToken,
    tail_timer: Option<tokio::task::JoinHandle<()>>,
}

impl QuorumState {
    fn new(item_count: usize, endpoint_count: usize) -> Self {
        Self {
            accepted: vec![false; item_count],
            accepted_count: 0,
            endpoint_count,
            tail_token: CancellationToken::new(),
            tail_timer: None,
        }
    }

    fn mark_accepted(&mut self, item_index: usize, item_count: usize) {
        if self.endpoint_count <= 1 || self.accepted[item_index] {
            return;
        }
        self.accepted[item_index] = true;
        self.accepted_count += 1;
        if self.accepted_count == item_count && self.tail_timer.is_none() {
            let token = self.tail_token.clone();
            self.tail_timer = Some(tokio::spawn(async move {
                tokio::time::sleep(CONNECT_QUORUM_TAIL_GRACE).await;
                token.cancel();
            }));
        }
    }

    fn dispose(&mut self) {
        if let Some(handle) = self.tail_timer.take() {
            handle.abort();
        }
    }
}

type SharedQuorum = Arc<Mutex<QuorumState>>;

#[allow(clippy::too_many_arguments)]
async fn send_one_record(
    transport: &dyn RemoteDwnTransport,
    target_did: &str,
    endpoint: &str,
    record: &PreparedRecord,
    item_index: usize,
    batch_deadline: tokio::time::Instant,
    batch_timeout: Duration,
    request_timeout: Option<Duration>,
    quorum: &SharedQuorum,
    item_label: &'static str,
) -> RecordSendOutcome {
    let request =
        DwnRequest::new(target_did, record.message.clone()).with_data(record.data.clone());
    let send = transport.send(endpoint, &request);
    tokio::pin!(send);
    let batch_sleep = tokio::time::sleep_until(batch_deadline);
    tokio::pin!(batch_sleep);
    let tail_token = quorum.lock().expect("quorum lock").tail_token.clone();
    let tail_cancelled = tail_token.cancelled();
    tokio::pin!(tail_cancelled);
    let request_deadline = request_timeout.map(|timeout| tokio::time::Instant::now() + timeout);
    let request_sleep = async move {
        match request_deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(request_sleep);

    let result = tokio::select! {
        result = &mut send => Some(result),
        _ = &mut batch_sleep => None,
        _ = &mut tail_cancelled => None,
        _ = &mut request_sleep => None,
    };

    match result {
        Some(Ok(response)) => {
            let accepted = matches!(response.status.code, 202 | 409);
            if accepted {
                let mut state = quorum.lock().expect("quorum lock");
                let item_count = state.accepted.len();
                state.mark_accepted(item_index, item_count);
            }
            RecordSendOutcome {
                accepted,
                detail: format!(
                    "returned {}: {}",
                    response.status.code, response.status.detail
                ),
                endpoint: endpoint.to_string(),
                item_index,
                quorum_skipped: false,
            }
        }
        Some(Err(error)) => RecordSendOutcome {
            accepted: false,
            detail: format!("failed: {error}"),
            endpoint: endpoint.to_string(),
            item_index,
            quorum_skipped: false,
        },
        None => {
            let now = tokio::time::Instant::now();
            let batch_timed_out = now >= batch_deadline;
            let tail_aborted = quorum
                .lock()
                .expect("quorum lock")
                .tail_token
                .is_cancelled();
            let (detail, quorum_skipped) = if batch_timed_out {
                (
                    format!(
                        "{} batch timed out after {}ms",
                        item_label,
                        batch_timeout.as_millis()
                    ),
                    false,
                )
            } else if tail_aborted {
                (
                    format!(
                        "secondary endpoint skipped after {}ms quorum tail grace",
                        CONNECT_QUORUM_TAIL_GRACE.as_millis()
                    ),
                    true,
                )
            } else {
                (
                    format!(
                        "{} request timed out after {}ms",
                        item_label,
                        request_timeout
                            .unwrap_or(CONNECT_REQUEST_TIMEOUT)
                            .as_millis()
                    ),
                    false,
                )
            };
            RecordSendOutcome {
                accepted: false,
                detail,
                endpoint: endpoint.to_string(),
                item_index,
                quorum_skipped,
            }
        }
    }
}

fn append_skipped(
    outcomes: &mut Vec<RecordSendOutcome>,
    start_index: usize,
    item_count: usize,
    endpoint: &str,
    item_label: &'static str,
    batch_timed_out: bool,
    quorum_skipped: bool,
) {
    let reason = if quorum_skipped {
        format!(
            "was not attempted because quorum was reached and the {}ms secondary tail grace elapsed",
            CONNECT_QUORUM_TAIL_GRACE.as_millis()
        )
    } else {
        format!("was not attempted because the {item_label} batch timed out")
    };
    for item_index in start_index..item_count {
        outcomes.push(RecordSendOutcome {
            accepted: false,
            detail: reason.clone(),
            endpoint: endpoint.to_string(),
            item_index,
            quorum_skipped: quorum_skipped && !batch_timed_out,
        });
    }
}

/// Fans out prepared records across `endpoints`, sequentially per endpoint and
/// concurrently across endpoints, with a batch deadline and a quorum tail grace.
pub(crate) async fn fan_out_records(
    transport: &dyn RemoteDwnTransport,
    target_did: &str,
    endpoints: &[String],
    records: &[PreparedRecord],
    batch_timeout: Duration,
    request_timeout: Option<Duration>,
    item_label: &'static str,
) -> FanOutResult {
    let item_count = records.len();
    if item_count == 0 || endpoints.is_empty() {
        return FanOutResult {
            outcomes: Vec::new(),
            accepted_per_item: vec![false; item_count],
        };
    }
    let batch_deadline = tokio::time::Instant::now() + batch_timeout;
    let quorum: SharedQuorum = Arc::new(Mutex::new(QuorumState::new(item_count, endpoints.len())));

    let workers = endpoints.iter().map(|endpoint| {
        let quorum = quorum.clone();
        async move {
            let mut outcomes = Vec::new();
            for (item_index, record) in records.iter().enumerate() {
                let now = tokio::time::Instant::now();
                let batch_timed_out = now >= batch_deadline;
                let tail_aborted = quorum
                    .lock()
                    .expect("quorum lock")
                    .tail_token
                    .is_cancelled();
                if batch_timed_out || tail_aborted {
                    append_skipped(
                        &mut outcomes,
                        item_index,
                        item_count,
                        endpoint,
                        item_label,
                        batch_timed_out,
                        tail_aborted,
                    );
                    break;
                }
                outcomes.push(
                    send_one_record(
                        transport,
                        target_did,
                        endpoint,
                        record,
                        item_index,
                        batch_deadline,
                        batch_timeout,
                        request_timeout,
                        &quorum,
                        item_label,
                    )
                    .await,
                );
            }
            outcomes
        }
    });
    let outcomes_by_endpoint = join_all(workers).await;
    quorum.lock().expect("quorum lock").dispose();

    let outcomes: Vec<RecordSendOutcome> = outcomes_by_endpoint.into_iter().flatten().collect();
    let mut accepted_per_item = vec![false; item_count];
    for outcome in &outcomes {
        if outcome.accepted {
            accepted_per_item[outcome.item_index] = true;
        }
    }
    FanOutResult {
        outcomes,
        accepted_per_item,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dwn::{DwnEndpointError, DwnFuture, DwnResponse, DwnTransportError};
    use dwn_rs_core::replies::Status;
    use serde_json::json;

    #[derive(Clone, Copy)]
    enum Action {
        Accept,
        Conflict,
        Reject(i32),
        Fail,
        Hang,
    }

    type Script = Arc<dyn Fn(&str, usize) -> Action + Send + Sync>;

    struct FakeTransport {
        script: Script,
        calls: Arc<Mutex<Vec<(String, usize)>>>,
    }

    impl FakeTransport {
        fn new(script: impl Fn(&str, usize) -> Action + Send + Sync + 'static) -> Self {
            Self {
                script: Arc::new(script),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl RemoteDwnTransport for FakeTransport {
        fn resolve_endpoints<'a>(
            &'a self,
            _target_did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn send<'a>(
            &'a self,
            endpoint: &'a str,
            request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            let item = request.message["item"].as_u64().unwrap_or(0) as usize;
            let action = (self.script)(endpoint, item);
            self.calls
                .lock()
                .unwrap()
                .push((endpoint.to_string(), item));
            Box::pin(async move {
                match action {
                    Action::Accept => Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({}))),
                    Action::Conflict => {
                        Ok(DwnResponse::new(Status::new(409, "Conflict"), json!({})))
                    }
                    Action::Reject(code) => {
                        Ok(DwnResponse::new(Status::new(code, "rejected"), json!({})))
                    }
                    Action::Fail => Err(DwnTransportError::Transport("refused".to_string())),
                    Action::Hang => {
                        std::future::pending::<Result<DwnResponse, DwnTransportError>>().await
                    }
                }
            })
        }
    }

    fn records(count: usize) -> Vec<PreparedRecord> {
        (0..count)
            .map(|item| PreparedRecord {
                message: json!({"item": item}),
                data: Bytes::from_static(b"data"),
            })
            .collect()
    }

    fn endpoints(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn tail_grace_bounds_hung_second_endpoint_after_quorum() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|endpoint, _item| {
            if endpoint == "https://a.example" {
                Action::Accept
            } else {
                Action::Hang
            }
        });
        let start = tokio::time::Instant::now();
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example", "https://b.example"]),
            &records(1),
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        assert_eq!(start.elapsed(), CONNECT_QUORUM_TAIL_GRACE);
        assert_eq!(result.accepted_per_item, vec![true]);
        let skipped = result
            .outcomes
            .iter()
            .find(|outcome| outcome.endpoint == "https://b.example")
            .expect("b outcome");
        assert!(!skipped.accepted);
        assert!(skipped.quorum_skipped);
        assert!(
            skipped.detail.contains("quorum tail grace"),
            "{}",
            skipped.detail
        );
    }

    #[tokio::test(start_paused = true)]
    async fn request_timeout_bounds_hung_single_endpoint() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|_, _| Action::Hang);
        let start = tokio::time::Instant::now();
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example"]),
            &records(1),
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        assert_eq!(start.elapsed(), CONNECT_REQUEST_TIMEOUT);
        assert_eq!(result.accepted_per_item, vec![false]);
        assert_eq!(result.outcomes.len(), 1);
        assert!(!result.outcomes[0].accepted);
        assert!(!result.outcomes[0].quorum_skipped);
        assert!(
            result.outcomes[0].detail.contains("request timed out"),
            "{}",
            result.outcomes[0].detail
        );
    }

    #[tokio::test(start_paused = true)]
    async fn batch_timeout_caps_many_hung_items() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|_, _| Action::Hang);
        let start = tokio::time::Instant::now();
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example"]),
            &records(3),
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        assert_eq!(start.elapsed(), CONNECT_GRANT_BATCH_TIMEOUT);
        assert_eq!(result.accepted_per_item, vec![false, false, false]);
        assert_eq!(result.outcomes.len(), 3);
        assert!(result.outcomes[1].detail.contains("batch timed out"));
        assert!(result.outcomes[2].detail.contains("not attempted"));
        assert!(!result.outcomes[2].quorum_skipped);
    }

    #[tokio::test]
    async fn complementary_failures_deliver_every_item() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|endpoint, item| match (endpoint, item) {
            ("https://a.example", 0) => Action::Fail,
            ("https://a.example", 1) => Action::Accept,
            ("https://b.example", 0) => Action::Conflict,
            ("https://b.example", 1) => Action::Fail,
            _ => unreachable!(),
        });
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example", "https://b.example"]),
            &records(2),
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        assert_eq!(result.accepted_per_item, vec![true, true]);
        assert_eq!(result.outcomes.len(), 4);
    }

    #[tokio::test]
    async fn one_item_nowhere_fails() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|_, _| Action::Reject(500));
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example", "https://b.example"]),
            &records(1),
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        assert_eq!(result.accepted_per_item, vec![false]);
        assert!(result.outcomes.iter().all(|outcome| !outcome.accepted));
    }

    #[tokio::test]
    async fn single_endpoint_sends_items_one_at_a_time_in_order() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|_, _| Action::Accept);
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example"]),
            &records(2),
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        assert_eq!(result.accepted_per_item, vec![true, true]);
        assert_eq!(
            *transport.calls.lock().unwrap(),
            vec![
                ("https://a.example".to_string(), 0),
                ("https://a.example".to_string(), 1)
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn revocation_style_batch_without_request_timeout_uses_batch_deadline() {
        // Covers: ENBOX-CONNECT-006
        let transport = FakeTransport::new(|_, _| Action::Hang);
        let start = tokio::time::Instant::now();
        let result = fan_out_records(
            &transport,
            "did:example:owner",
            &endpoints(&["https://a.example"]),
            &records(1),
            CONNECT_REVOCATION_FANOUT_TIMEOUT,
            None,
            "revocation grant",
        )
        .await;
        assert_eq!(start.elapsed(), CONNECT_REVOCATION_FANOUT_TIMEOUT);
        assert_eq!(result.accepted_per_item, vec![false]);
        assert!(result.outcomes[0].detail.contains("5000ms"));
    }

    #[test]
    fn prepare_records_strips_encoded_data_and_decodes_payload() {
        // Covers: ENBOX-CONNECT-004
        let encoded = base64url.encode(b"hello");
        let record = DataEncodedRecord {
            record_id: "r1".to_string(),
            message: json!({"descriptor": {"x": 1}, "encodedData": encoded}),
        };
        let prepared = prepare_records(&[record]).unwrap();
        assert_eq!(prepared.len(), 1);
        assert_eq!(prepared[0].data.as_ref(), b"hello");
        assert_eq!(prepared[0].message, json!({"descriptor": {"x": 1}}));

        let missing = DataEncodedRecord {
            record_id: "r2".to_string(),
            message: json!({"descriptor": {}}),
        };
        assert_eq!(
            prepare_records(&[missing]).unwrap_err().code(),
            "invalid_record"
        );
        let invalid = DataEncodedRecord {
            record_id: "r3".to_string(),
            message: json!({"descriptor": {}, "encodedData": "!!!"}),
        };
        assert_eq!(
            prepare_records(&[invalid]).unwrap_err().code(),
            "invalid_record"
        );
    }
}

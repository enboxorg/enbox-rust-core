//! Revocation delivery to owner DWN endpoints and retry journal settlement.

use std::time::Duration;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as base64url};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use serde_json::Value;

use crate::dwn::{DwnRequest, RemoteDwnTransport};
use crate::permissions::{
    CreateRevocationParams, DataEncodedRecord, FetchGrantsParams, PermissionGrantEntry,
    PermissionsApi, PermissionsError,
};

use super::session_state::{
    read_revocation_retry_entries, write_revocation_retry_entries, RetryEntry, RevocationEntry,
    SessionStateError,
};
use super::storage::StorageAdapter;

/// Per-request budget for one revocation or revocation-grant delivery.
pub(crate) const REVOCATION_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Whole-pass budget for one revocation retry pass.
pub(crate) const REVOCATION_TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Result of one pass over the durable revocation journal.
#[derive(Debug, Default)]
pub(crate) struct RevocationPassOutcome {
    /// Delegates whose journal entries left no remaining mappings.
    pub settled_delegates: Vec<String>,
}

/// Attempts every journal mapping once and keeps unconfirmed mappings durable.
///
/// Mappings whose grant or revocation grant is already expired settle without
/// sending. Only confirmed or expired mappings leave the journal.
pub(crate) async fn retry_pending_revocations(
    storage: &dyn StorageAdapter,
    permissions: Option<&PermissionsApi>,
    transport: Option<&dyn RemoteDwnTransport>,
    now: DateTime<Utc>,
) -> Result<RevocationPassOutcome, SessionStateError> {
    let entries = read_revocation_retry_entries(storage).await?;
    if entries.is_empty() {
        return Ok(RevocationPassOutcome::default());
    }

    let deadline = tokio::time::Instant::now() + REVOCATION_TOTAL_TIMEOUT;
    let mut remaining_entries = Vec::new();
    let mut settled_delegates = Vec::new();
    for entry in entries {
        let grants = match permissions {
            Some(permissions) => fetch_local_grants(
                permissions,
                &entry.connected_did,
                &entry.delegate_did,
            )
            .await,
            None => None,
        };
        let mut unresolved = Vec::new();
        for mapping in &entry.revocations {
            let confirmed = retry_mapping(
                permissions,
                transport,
                &entry.connected_did,
                &entry.delegate_did,
                mapping,
                grants.as_deref(),
                now,
                deadline,
            )
            .await;
            if !confirmed {
                unresolved.push(mapping.clone());
            }
        }
        if unresolved.is_empty() {
            settled_delegates.push(entry.delegate_did);
        } else {
            remaining_entries.push(RetryEntry {
                delegate_did: entry.delegate_did,
                connected_did: entry.connected_did,
                revocations: unresolved,
            });
        }
    }

    write_revocation_retry_entries(storage, &remaining_entries).await?;
    Ok(RevocationPassOutcome { settled_delegates })
}

async fn fetch_local_grants(
    permissions: &PermissionsApi,
    connected_did: &str,
    delegate_did: &str,
) -> Option<Vec<PermissionGrantEntry>> {
    permissions
        .fetch_grants(FetchGrantsParams {
            author: delegate_did.to_string(),
            target: connected_did.to_string(),
            grantor: Some(connected_did.to_string()),
            grantee: Some(delegate_did.to_string()),
            module: None,
            remote: false,
            check_revoked: false,
        })
        .await
        .ok()
}

#[allow(clippy::too_many_arguments)]
async fn retry_mapping(
    permissions: Option<&PermissionsApi>,
    transport: Option<&dyn RemoteDwnTransport>,
    connected_did: &str,
    delegate_did: &str,
    mapping: &RevocationEntry,
    grants: Option<&[PermissionGrantEntry]>,
    now: DateTime<Utc>,
    deadline: tokio::time::Instant,
) -> bool {
    let original = grants.and_then(|grants| {
        grants
            .iter()
            .find(|entry| entry.grant.id == mapping.grant_id)
    });
    let revocation_grant = grants.and_then(|grants| {
        grants
            .iter()
            .find(|entry| entry.grant.id == mapping.revocation_grant_id)
    });
    if original.is_some_and(|entry| entry.grant.date_expires <= now)
        || revocation_grant.is_some_and(|entry| entry.grant.date_expires <= now)
    {
        return true;
    }

    let (Some(permissions), Some(transport), Some(original)) = (permissions, transport, original)
    else {
        return false;
    };
    let Ok(endpoints) = transport.resolve_endpoints(connected_did).await else {
        return false;
    };
    if endpoints.is_empty() {
        return false;
    }

    if let Some(revocation_grant) = revocation_grant {
        if let Some((message, data)) = prepare_record(&revocation_grant.message) {
            let _ = deliver_to_endpoints(
                transport,
                connected_did,
                &endpoints,
                message,
                data,
                REVOCATION_REQUEST_TIMEOUT,
                deadline,
            )
            .await;
        }
    }

    let revocation = create_revocation(
        permissions,
        connected_did,
        delegate_did,
        original,
        mapping.revocation_grant_id.as_str(),
    )
    .await;
    let Some(revocation) = revocation else {
        return false;
    };
    let Some((message, data)) = prepare_record(&revocation.message) else {
        return false;
    };
    deliver_to_endpoints(
        transport,
        connected_did,
        &endpoints,
        message,
        data,
        REVOCATION_REQUEST_TIMEOUT,
        deadline,
    )
    .await
}

async fn create_revocation(
    permissions: &PermissionsApi,
    connected_did: &str,
    delegate_did: &str,
    original: &PermissionGrantEntry,
    revocation_grant_id: &str,
) -> Option<crate::permissions::PermissionRevocationEntry> {
    let params = |store| CreateRevocationParams {
        store,
        author: connected_did.to_string(),
        grant: original.grant.clone(),
        description: None,
        grantee_did: Some(delegate_did.to_string()),
        permission_grant_id: Some(revocation_grant_id.to_string()),
    };
    match permissions.create_revocation(params(true)).await {
        Ok(entry) => Some(entry),
        // A retry with the same clock already stored the local revocation; the
        // artifact still needs to reach the remote endpoints.
        Err(PermissionsError::WriteFailed { code: 409, .. }) => {
            permissions.create_revocation(params(false)).await.ok()
        }
        Err(_) => None,
    }
}

fn prepare_record(record: &DataEncodedRecord) -> Option<(Value, Option<Bytes>)> {
    let data = match record.encoded_data() {
        Some(encoded) => Some(Bytes::from(base64url.decode(encoded).ok()?)),
        None => None,
    };
    let mut message = record.message.clone();
    if let Some(object) = message.as_object_mut() {
        object.remove("encodedData");
    }
    Some((message, data))
}

/// Sends one message to every endpoint concurrently; any 202/409 accepts it.
async fn deliver_to_endpoints(
    transport: &dyn RemoteDwnTransport,
    target_did: &str,
    endpoints: &[String],
    message: Value,
    data: Option<Bytes>,
    request_timeout: Duration,
    deadline: tokio::time::Instant,
) -> bool {
    let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
        return false;
    };
    if remaining.is_zero() || endpoints.is_empty() {
        return false;
    }
    let timeout = request_timeout.min(remaining);
    let sends = endpoints.iter().map(|endpoint| {
        let mut request = DwnRequest::new(target_did, message.clone());
        if let Some(data) = &data {
            request = request.with_data(data.clone());
        }
        async move {
            match tokio::time::timeout(timeout, transport.send(endpoint, &request)).await {
                Ok(Ok(response)) => matches!(response.status.code, 202 | 409),
                _ => false,
            }
        }
    });
    join_all(sends).await.into_iter().any(|accepted| accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::storage::MemoryStorage;
    use std::collections::BTreeSet;
    use crate::dwn::{DwnEndpointError, DwnFuture, DwnResponse, DwnTransportError};
    use crate::permissions::{
        PermissionFuture, PermissionQuery, PermissionRecordBackend, PermissionRecordRead,
        PermissionWrite, PermissionWriteOutcome,
    };
    use crate::stores::DwnStatus;
    use dwn_rs_core::replies::Status;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const OWNER: &str = "did:example:owner";
    const DELEGATE: &str = "did:example:delegate";
    const ENDPOINT_A: &str = "https://a.example";
    const ENDPOINT_B: &str = "https://b.example";

    fn at(value: &str) -> DateTime<Utc> {
        value.parse().unwrap()
    }

    fn grant_record(
        id: &str,
        expires: DateTime<Utc>,
        scope: dwn_rs_core::permissions::PermissionScope,
    ) -> DataEncodedRecord {
        use dwn_rs_core::descriptors::records::WriteDescriptor;
        use dwn_rs_core::permissions::{
            PermissionGrantData, PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI,
        };
        let data = PermissionGrantData {
            date_expires: expires,
            scope,
            description: None,
            request_id: None,
            delegated: Some(true),
            conditions: None,
            connect_session: None,
        };
        let bytes = serde_json::to_vec(&data).unwrap();
        let descriptor = WriteDescriptor {
            module: PERMISSIONS_MODULE_URI.to_string(),
            module_path: PERMISSIONS_GRANT_PATH.to_string(),
            recipient: Some(DELEGATE.to_string()),
            schema: None,
            tags: None,
            parent_id: None,
            data_cid: dwn_rs_core::cid::generate_dag_pb_cid_from_bytes(&bytes).to_string(),
            data_size: bytes.len() as u64,
            date_created: at("2025-01-01T00:00:00Z"),
            message_timestamp: at("2025-01-01T00:00:00Z"),
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let protected =
            base64url.encode(json!({ "kid": format!("{OWNER}#key1"), "alg": "EdDSA" }).to_string());
        DataEncodedRecord {
            record_id: id.to_string(),
            message: json!({
                "recordId": id,
                "contextId": id,
                "descriptor": serde_json::to_value(&descriptor).unwrap(),
                "authorization": {
                    "signature": {
                        "payload": base64url.encode("{}"),
                        "signatures": [{ "protected": protected, "signature": "AA" }]
                    }
                },
                "encodedData": base64url.encode(&bytes),
            }),
        }
    }

    fn notes_scope() -> dwn_rs_core::permissions::PermissionScope {
        use dwn_rs_core::permissions::{PermissionScope, RecordsMethod, RecordsScope};
        PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Read,
            module: "https://example.com/notes".to_string(),
            selector: None,
        })
    }

    fn revocation_scope(grant_id: &str) -> dwn_rs_core::permissions::PermissionScope {
        use dwn_rs_core::permissions::{
            ContextId, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
            PERMISSIONS_MODULE_URI,
        };
        PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: PERMISSIONS_MODULE_URI.to_string(),
            selector: Some(RecordsSelector::ContextId(ContextId(grant_id.to_string()))),
        })
    }

    fn grants(expires: DateTime<Utc>) -> Vec<DataEncodedRecord> {
        vec![
            grant_record("grant-1", expires, notes_scope()),
            grant_record("revocation-1", expires, revocation_scope("grant-1")),
        ]
    }

    #[derive(Default)]
    struct GrantBackend {
        records: Mutex<Vec<DataEncodedRecord>>,
        write_status: Mutex<i32>,
    }

    impl GrantBackend {
        fn with_records(records: Vec<DataEncodedRecord>) -> Arc<Self> {
            Arc::new(Self {
                records: Mutex::new(records),
                write_status: Mutex::new(202),
            })
        }
    }

    impl PermissionRecordBackend for GrantBackend {
        fn query<'a>(
            &'a self,
            _request: PermissionQuery,
        ) -> PermissionFuture<'a, Vec<DataEncodedRecord>> {
            let records = self.records.lock().unwrap().clone();
            Box::pin(async move { Ok(records) })
        }

        fn read<'a>(
            &'a self,
            _request: PermissionRecordRead,
        ) -> PermissionFuture<'a, Option<DataEncodedRecord>> {
            Box::pin(async { Ok(None) })
        }

        fn write<'a>(
            &'a self,
            request: PermissionWrite,
        ) -> PermissionFuture<'a, PermissionWriteOutcome> {
            let status = if request.store {
                *self.write_status.lock().unwrap()
            } else {
                202
            };
            Box::pin(async move {
                Ok(PermissionWriteOutcome {
                    record: DataEncodedRecord {
                        record_id: "revocation-record".to_string(),
                        message: json!({
                            "recordId": "revocation-record",
                            "encodedData": base64url.encode(&request.data),
                        }),
                    },
                    status: DwnStatus {
                        code: status,
                        detail: "test".to_string(),
                    },
                })
            })
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Action {
        Accept,
        Conflict,
        Reject(i32),
        Fail,
        Hang,
    }

    struct FakeTransport {
        endpoints: Vec<String>,
        action: Box<dyn Fn(&str) -> Action + Send + Sync>,
        calls: Mutex<Vec<(String, String, bool)>>,
    }

    impl FakeTransport {
        fn new(action: impl Fn(&str) -> Action + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Self {
                endpoints: vec![ENDPOINT_A.to_string(), ENDPOINT_B.to_string()],
                action: Box::new(action),
                calls: Mutex::new(Vec::new()),
            })
        }

        fn calls(&self) -> Vec<(String, String, bool)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl RemoteDwnTransport for FakeTransport {
        fn resolve_endpoints<'a>(
            &'a self,
            _target_did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            let endpoints = self.endpoints.clone();
            Box::pin(async move { Ok(endpoints) })
        }

        fn send<'a>(
            &'a self,
            endpoint: &'a str,
            request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            let action = (self.action)(endpoint);
            let item = request.message["recordId"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            let has_data = request.data.is_some();
            self.calls
                .lock()
                .unwrap()
                .push((endpoint.to_string(), item, has_data));
            Box::pin(async move {
                match action {
                    Action::Accept => Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({}))),
                    Action::Conflict => {
                        Ok(DwnResponse::new(Status::new(409, "Conflict"), json!({})))
                    }
                    Action::Reject(code) => {
                        Ok(DwnResponse::new(Status::new(code, "Rejected"), json!({})))
                    }
                    Action::Fail => Err(DwnTransportError::Transport("refused".to_string())),
                    Action::Hang => {
                        std::future::pending::<Result<DwnResponse, DwnTransportError>>().await
                    }
                }
            })
        }
    }

    fn entry() -> RetryEntry {
        RetryEntry {
            delegate_did: DELEGATE.to_string(),
            connected_did: OWNER.to_string(),
            revocations: vec![RevocationEntry {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "revocation-1".to_string(),
            }],
        }
    }

    async fn seeded_storage() -> MemoryStorage {
        let storage = MemoryStorage::new();
        write_revocation_retry_entries(&storage, &[entry()])
            .await
            .unwrap();
        storage
    }

    #[tokio::test]
    async fn delivers_revocation_grant_then_revocation_to_every_endpoint() {
        let now = at("2025-01-01T00:30:00Z");
        let storage = seeded_storage().await;
        let permissions = PermissionsApi::new(GrantBackend::with_records(grants(
            at("2025-01-01T01:00:00Z"),
        )));
        let transport = FakeTransport::new(|_| Action::Accept);

        let outcome = retry_pending_revocations(
            &storage,
            Some(&permissions),
            Some(transport.as_ref()),
            now,
        )
        .await
        .unwrap();

        assert_eq!(outcome.settled_delegates, vec![DELEGATE.to_string()]);
        assert!(read_revocation_retry_entries(&storage)
            .await
            .unwrap()
            .is_empty());
        let calls = transport.calls();
        assert_eq!(calls.len(), 4);
        assert!(calls.iter().all(|(_, _, has_data)| *has_data));
        assert_eq!(calls[0].1, "revocation-1");
        assert_eq!(calls[1].1, "revocation-1");
        assert_eq!(calls[2].1, "revocation-record");
        assert_eq!(calls[3].1, "revocation-record");
        let endpoints: BTreeSet<&str> = calls.iter().map(|(e, _, _)| e.as_str()).collect();
        assert_eq!(endpoints, BTreeSet::from([ENDPOINT_A, ENDPOINT_B]));
    }

    #[tokio::test]
    async fn one_accepted_endpoint_confirms_and_rejections_keep_the_journal() {
        let now = at("2025-01-01T00:30:00Z");
        let permissions = PermissionsApi::new(GrantBackend::with_records(grants(
            at("2025-01-01T01:00:00Z"),
        )));

        let conflict = FakeTransport::new(|endpoint| {
            if endpoint == ENDPOINT_B {
                Action::Conflict
            } else {
                Action::Accept
            }
        });
        let storage = seeded_storage().await;
        assert!(
            retry_pending_revocations(&storage, Some(&permissions), Some(conflict.as_ref()), now)
                .await
                .unwrap()
                .settled_delegates
                .contains(&DELEGATE.to_string())
        );

        let rejecting = FakeTransport::new(|endpoint| {
            if endpoint == ENDPOINT_A {
                Action::Reject(500)
            } else {
                Action::Fail
            }
        });
        let storage = seeded_storage().await;
        let outcome = retry_pending_revocations(
            &storage,
            Some(&permissions),
            Some(rejecting.as_ref()),
            now,
        )
        .await
        .unwrap();
        assert!(outcome.settled_delegates.is_empty());
        assert_eq!(
            read_revocation_retry_entries(&storage)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn duplicate_local_revocation_settles_on_retry() {
        let now = at("2025-01-01T00:30:00Z");
        let storage = seeded_storage().await;
        let backend = GrantBackend::with_records(grants(at("2025-01-01T01:00:00Z")));
        *backend.write_status.lock().unwrap() = 409;
        let permissions = PermissionsApi::new(backend);
        let transport = FakeTransport::new(|_| Action::Conflict);

        let outcome = retry_pending_revocations(
            &storage,
            Some(&permissions),
            Some(transport.as_ref()),
            now,
        )
        .await
        .unwrap();

        assert_eq!(outcome.settled_delegates, vec![DELEGATE.to_string()]);
        assert!(read_revocation_retry_entries(&storage)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(transport.calls().len(), 4);
    }

    #[tokio::test]
    async fn expired_mapping_settles_without_sending() {
        let now = at("2025-01-01T02:00:00Z");
        let storage = seeded_storage().await;
        let permissions = PermissionsApi::new(GrantBackend::with_records(grants(
            at("2025-01-01T01:00:00Z"),
        )));
        let transport = FakeTransport::new(|_| Action::Accept);

        let outcome = retry_pending_revocations(
            &storage,
            Some(&permissions),
            Some(transport.as_ref()),
            now,
        )
        .await
        .unwrap();

        assert_eq!(outcome.settled_delegates, vec![DELEGATE.to_string()]);
        assert!(transport.calls().is_empty());
        assert!(read_revocation_retry_entries(&storage)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn expired_revocation_grant_settles_without_sending() {
        let now = at("2025-01-01T01:30:00Z");
        let storage = seeded_storage().await;
        let permissions = PermissionsApi::new(GrantBackend::with_records(vec![
            grant_record("grant-1", at("2025-01-01T02:00:00Z"), notes_scope()),
            grant_record(
                "revocation-1",
                at("2025-01-01T01:00:00Z"),
                revocation_scope("grant-1"),
            ),
        ]));
        let transport = FakeTransport::new(|_| Action::Accept);

        let outcome = retry_pending_revocations(
            &storage,
            Some(&permissions),
            Some(transport.as_ref()),
            now,
        )
        .await
        .unwrap();

        assert_eq!(outcome.settled_delegates, vec![DELEGATE.to_string()]);
        assert!(transport.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn request_and_total_timeouts_bound_hung_endpoints() {
        let now = at("2025-01-01T00:30:00Z");
        let permissions = Arc::new(PermissionsApi::new(GrantBackend::with_records(grants(
            at("2025-01-01T01:00:00Z"),
        ))));
        let transport = FakeTransport::new(|_| Action::Hang);
        let storage = seeded_storage().await;

        let started = tokio::time::Instant::now();
        let outcome = tokio::spawn({
            let storage = storage.clone();
            let permissions = permissions.clone();
            let transport = transport.clone();
            async move {
                retry_pending_revocations(&storage, Some(&permissions), Some(&*transport), now)
                    .await
            }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(REVOCATION_REQUEST_TIMEOUT).await;
        tokio::task::yield_now().await;
        // The revocation grant request timed out after 10s; the revocation
        // request gets the remaining 10s of the total budget.
        assert!(transport.calls().len() >= 2);
        tokio::time::advance(REVOCATION_REQUEST_TIMEOUT).await;
        let outcome = outcome.await.unwrap().unwrap();
        assert!(outcome.settled_delegates.is_empty());
        assert_eq!(
            read_revocation_retry_entries(&storage)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(transport.calls().len(), 4);
        assert_eq!(
            tokio::time::Instant::now().duration_since(started),
            REVOCATION_TOTAL_TIMEOUT
        );
    }
}

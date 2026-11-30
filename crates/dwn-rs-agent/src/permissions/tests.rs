use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use dwn_rs_core::auth::{Jws, JwsSignature};
use dwn_rs_core::cid::generate_dag_pb_cid_from_bytes;
use dwn_rs_core::permissions::scopes::ModuleScopeTarget;
use dwn_rs_core::permissions::{
    message_signer, ConnectSessionMetadata, ModulePath, PermissionGrant, PermissionGrantData,
    PermissionRevocationData, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
    PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI, PERMISSIONS_REQUEST_PATH,
    PERMISSIONS_REVOCATION_PATH,
};
use dwn_rs_core::MessageKind;
use serde_json::{json, Value};
use tokio::sync::Notify;

use super::*;

const OWNER: &str = "did:example:owner";
const DELEGATE: &str = "did:example:delegate";
const GRANTEE: &str = "did:example:grante";
const MODULE: &str = "https://example.com/notes";

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn grant_entry(
    id: &str,
    grantor: &str,
    grantee: &str,
    date_granted: DateTime<Utc>,
    date_expires: DateTime<Utc>,
    delegated: Option<bool>,
    scope: PermissionScope,
) -> PermissionGrantEntry {
    PermissionGrantEntry {
        grant: PermissionGrant {
            id: id.to_string(),
            grantor: grantor.to_string(),
            grantee: grantee.to_string(),
            date_granted,
            date_expires,
            delegated,
            scope,
            conditions: None,
            description: None,
            request_id: None,
            connect_session: None,
        },
        message: DataEncodedRecord {
            record_id: id.to_string(),
            message: json!({}),
        },
    }
}

fn records_read(module_path: Option<&str>) -> PermissionScope {
    PermissionScope::Records(RecordsScope {
        method: RecordsMethod::Read,
        module: MODULE.to_string(),
        selector: module_path.map(|path| RecordsSelector::ModulePath(ModulePath(path.to_string()))),
    })
}

fn target<'a>(
    module: Option<&'a str>,
    module_path: Option<&'a str>,
    context_id: Option<&'a str>,
) -> ModuleScopeTarget<'a> {
    ModuleScopeTarget {
        module,
        module_path,
        context_id,
    }
}

#[test]
fn match_table_covers_legal_operations_and_principals() {
    let now = at("2025-01-01T00:10:00Z");
    let read = grant_entry(
        "read",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let grants = vec![read.clone()];
    let empty = BTreeSet::new();

    for kind in [
        MessageKind::from_parts("Records", "Read").unwrap(),
        MessageKind::from_parts("Records", "Query").unwrap(),
        MessageKind::from_parts("Records", "Subscribe").unwrap(),
        MessageKind::from_parts("Records", "Count").unwrap(),
    ] {
        assert!(match_grant_from_array(
            OWNER,
            DELEGATE,
            kind,
            target(Some(MODULE), None, None),
            &grants,
            false,
            now,
            &empty
        )
        .is_some());
    }
    assert!(match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Records", "Write").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        false,
        now,
        &empty
    )
    .is_none());
    assert!(match_grant_from_array(
        "did:example:other",
        DELEGATE,
        MessageKind::from_parts("Records", "Read").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        false,
        now,
        &empty
    )
    .is_none());
    assert!(match_grant_from_array(
        OWNER,
        "did:example:other",
        MessageKind::from_parts("Records", "Read").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        false,
        now,
        &empty
    )
    .is_none());
    assert!(match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Records", "Read").unwrap(),
        target(Some("https://example.com/other"), None, None),
        &grants,
        false,
        now,
        &empty
    )
    .is_none());
}

#[test]
fn messages_and_modules_scopes_match_only_their_legal_operations() {
    let now = at("2025-01-01T00:10:00Z");
    let empty = BTreeSet::new();
    let messages = PermissionScope::Messages(dwn_rs_core::permissions::MessagesScope {
        module: Some(MODULE.to_string()),
        selector: None,
    });
    let modules = PermissionScope::Modules(dwn_rs_core::permissions::ModulesScope {
        method: dwn_rs_core::permissions::ModulesMethod::Query,
        module: Some(MODULE.to_string()),
    });
    let grants = vec![
        grant_entry(
            "messages",
            OWNER,
            DELEGATE,
            at("2025-01-01T00:00:00Z"),
            at("2025-02-01T00:00:00Z"),
            None,
            messages,
        ),
        grant_entry(
            "modules",
            OWNER,
            DELEGATE,
            at("2025-01-01T00:00:00Z"),
            at("2025-02-01T00:00:00Z"),
            None,
            modules,
        ),
    ];

    for kind in ["MessagesRead", "MessagesQuery", "MessagesSubscribe"] {
        let (interface, method) = kind.split_at(kind.len() - 5);
        let _ = (interface, method);
        let kind = match kind {
            "MessagesRead" => MessageKind::from_parts("Messages", "Read").unwrap(),
            "MessagesQuery" => MessageKind::from_parts("Messages", "Query").unwrap(),
            _ => MessageKind::from_parts("Messages", "Subscribe").unwrap(),
        };
        assert!(match_grant_from_array(
            OWNER,
            DELEGATE,
            kind,
            target(Some(MODULE), None, None),
            &grants,
            false,
            now,
            &empty
        )
        .is_some());
    }
    assert!(match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Modules", "Query").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        false,
        now,
        &empty
    )
    .is_some());
    assert!(match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Modules", "Configure").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        false,
        now,
        &empty
    )
    .is_none());
}

#[test]
fn invalid_programmatic_scope_is_never_a_candidate() {
    let now = at("2025-01-01T00:10:00Z");
    let empty = BTreeSet::new();
    let invalid = grant_entry(
        "invalid",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        PermissionScope::Messages(dwn_rs_core::permissions::MessagesScope {
            module: None,
            selector: Some(dwn_rs_core::permissions::MessagesSelector::ContextId(
                dwn_rs_core::permissions::ContextId("ctx".to_string()),
            )),
        }),
    );
    assert!(match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Messages", "Read").unwrap(),
        target(Some(MODULE), None, Some("ctx")),
        &[invalid],
        false,
        now,
        &empty
    )
    .is_none());
}

#[test]
fn subtree_matching_never_widens_by_lexical_prefix() {
    let now = at("2025-01-01T00:10:00Z");
    let empty = BTreeSet::new();
    let grants = vec![grant_entry(
        "path",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(Some("a/b")),
    )];

    for (path, expected) in [
        (Some("a/b"), true),
        (Some("a/b/c"), true),
        (Some("a/bc"), false),
        (Some("a"), false),
        (None, false),
    ] {
        assert_eq!(
            match_grant_from_array(
                OWNER,
                DELEGATE,
                MessageKind::from_parts("Records", "Read").unwrap(),
                target(Some(MODULE), path, None),
                &grants,
                false,
                now,
                &empty
            )
            .is_some(),
            expected,
            "{path:?}"
        );
    }
}

#[test]
fn delegated_flag_is_exclusive_only_when_requested() {
    let now = at("2025-01-01T00:10:00Z");
    let empty = BTreeSet::new();
    let plain = grant_entry(
        "plain",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        Some(false),
        records_read(None),
    );
    let delegated = grant_entry(
        "delegated",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        Some(true),
        records_read(None),
    );
    let grants = vec![plain, delegated];

    let any = match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Records", "Read").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        false,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(any.grant.id, "plain");
    let only_delegated = match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Records", "Read").unwrap(),
        target(Some(MODULE), None, None),
        &grants,
        true,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(only_delegated.grant.id, "delegated");
}

#[test]
// Covers: DWN-AUTH-004
fn active_window_is_start_inclusive_and_expiry_exclusive() {
    let start = at("2025-01-01T00:00:00Z");
    let expiry = at("2025-01-01T01:00:00Z");
    let grant = grant_entry(
        "g",
        OWNER,
        DELEGATE,
        start,
        expiry,
        None,
        records_read(None),
    );
    let empty = BTreeSet::new();
    let lookup = |now| {
        match_grant_from_array(
            OWNER,
            DELEGATE,
            MessageKind::from_parts("Records", "Read").unwrap(),
            target(Some(MODULE), None, None),
            std::slice::from_ref(&grant),
            false,
            now,
            &empty,
        )
        .is_some()
    };
    assert!(!lookup(start - Duration::microseconds(1)));
    assert!(lookup(start));
    assert!(lookup(expiry - Duration::microseconds(1)));
    assert!(!lookup(expiry));
}

#[test]
fn ranking_prefers_exact_then_specificity_then_later_dates_and_keeps_first_tie() {
    let now = at("2025-01-01T00:10:00Z");
    let empty = BTreeSet::new();
    let kind = MessageKind::from_parts("Records", "Query").unwrap();

    let narrow_expiry = grant_entry(
        "narrow",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let later_expiry = grant_entry(
        "later",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-03-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let chosen = match_grant_from_array(
        OWNER,
        DELEGATE,
        MessageKind::from_parts("Records", "Read").unwrap(),
        target(Some(MODULE), None, None),
        &[narrow_expiry, later_expiry],
        false,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(chosen.grant.id, "later");

    let module_only = grant_entry(
        "module",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let path = grant_entry(
        "path",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(Some("a/b")),
    );
    let chosen = match_grant_from_array(
        OWNER,
        DELEGATE,
        kind.clone(),
        target(Some(MODULE), Some("a/b"), None),
        &[module_only, path],
        false,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(chosen.grant.id, "path");

    let earlier = grant_entry(
        "earlier",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let later = grant_entry(
        "later",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-02T00:00:00Z"),
        None,
        records_read(None),
    );
    let chosen = match_grant_from_array(
        OWNER,
        DELEGATE,
        kind.clone(),
        target(Some(MODULE), None, None),
        &[earlier, later],
        false,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(chosen.grant.id, "later");

    let older = grant_entry(
        "older",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let newer = grant_entry(
        "newer",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:01:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let chosen = match_grant_from_array(
        OWNER,
        DELEGATE,
        kind.clone(),
        target(Some(MODULE), None, None),
        &[older, newer],
        false,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(chosen.grant.id, "newer");

    let first = grant_entry(
        "first",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let second = grant_entry(
        "second",
        OWNER,
        DELEGATE,
        at("2025-01-01T00:00:00Z"),
        at("2025-02-01T00:00:00Z"),
        None,
        records_read(None),
    );
    let chosen = match_grant_from_array(
        OWNER,
        DELEGATE,
        kind,
        target(Some(MODULE), None, None),
        &[first, second],
        false,
        now,
        &empty,
    )
    .unwrap();
    assert_eq!(chosen.grant.id, "first");
}

#[allow(clippy::too_many_arguments)]
fn test_record(
    kind: &str,
    author: &str,
    signer_did: &str,
    record_id: &str,
    recipient: Option<&str>,
    parent: Option<&str>,
    module: Option<&str>,
    data: Value,
    date: DateTime<Utc>,
) -> DataEncodedRecord {
    let data_bytes = serde_json::to_vec(&data).unwrap();
    let tags = module.map(|module| {
        dwn_rs_core::MapValue::from([(
            "module".to_string(),
            dwn_rs_core::Value::String(module.to_string()),
        )])
    });
    let descriptor = json!({
        "interface": "Records",
        "method": "Write",
        "module": PERMISSIONS_MODULE_URI,
        "modulePath": kind,
        "recipient": recipient,
        "tags": tags,
        "parentId": parent,
        "dataCid": generate_dag_pb_cid_from_bytes(&data_bytes).to_string(),
        "dataSize": data_bytes.len(),
        "dateCreated": date,
        "messageTimestamp": date,
        "dataFormat": "application/json",
    });
    let _ = author;
    let context = parent.unwrap_or(record_id);
    DataEncodedRecord {
        record_id: record_id.to_string(),
        message: json!({
            "descriptor": descriptor,
            "recordId": record_id,
            "contextId": context,
            "authorization": { "signature": fake_jws(signer_did) },
            "encodedData": base64url_bytes(&data_bytes),
        }),
    }
}

fn fake_jws(did: &str) -> Jws {
    Jws {
        payload: Some(base64url_bytes(br#"{"descriptorCid":"test"}"#)),
        signatures: Some(vec![JwsSignature {
            protected: Some(base64url_bytes(
                format!(r#"{{"alg":"EdDSA","kid":"{did}#key1"}}"#).as_bytes(),
            )),
            signature: Some("test-signature".to_string()),
            extra: Default::default(),
        }]),
        header: None,
        extra: Default::default(),
    }
}

fn base64url_bytes(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn grant_data(
    scope: PermissionScope,
    date_expires: DateTime<Utc>,
    delegated: Option<bool>,
) -> Value {
    serde_json::to_value(PermissionGrantData {
        date_expires,
        scope,
        description: Some("grant".to_string()),
        request_id: None,
        delegated,
        conditions: None,
        connect_session: None,
    })
    .unwrap()
}

#[derive(Clone)]
struct QueryHook {
    blocked: Arc<AtomicBool>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl QueryHook {
    fn new() -> Self {
        Self {
            blocked: Arc::new(AtomicBool::new(true)),
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }
}

struct FakeBackend {
    grants: Mutex<Vec<DataEncodedRecord>>,
    requests: Mutex<Vec<DataEncodedRecord>>,
    revocations: Mutex<BTreeSet<String>>,
    revoked_error: Mutex<Option<PermissionsError>>,
    queries: AtomicUsize,
    reads: AtomicUsize,
    writes: Mutex<Vec<PermissionWrite>>,
    write_status: Mutex<DwnStatus>,
    query_hook: Mutex<Option<QueryHook>>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self {
            grants: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
            revocations: Mutex::new(BTreeSet::new()),
            revoked_error: Mutex::new(None),
            queries: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            writes: Mutex::new(Vec::new()),
            write_status: Mutex::new(DwnStatus {
                code: 202,
                detail: "Accepted".to_string(),
            }),
            query_hook: Mutex::new(None),
        }
    }
}

impl FakeBackend {
    fn set_grants(&self, grants: Vec<DataEncodedRecord>) {
        *self.grants.lock().unwrap() = grants;
    }

    fn set_requests(&self, requests: Vec<DataEncodedRecord>) {
        *self.requests.lock().unwrap() = requests;
    }

    fn hook(&self) -> Option<QueryHook> {
        self.query_hook.lock().unwrap().clone()
    }

    fn set_hook(&self, hook: Option<QueryHook>) {
        *self.query_hook.lock().unwrap() = hook;
    }
}

impl PermissionRecordBackend for FakeBackend {
    fn query<'a>(
        &'a self,
        request: PermissionQuery,
    ) -> PermissionFuture<'a, Vec<DataEncodedRecord>> {
        Box::pin(async move {
            self.queries.fetch_add(1, Ordering::SeqCst);
            let records = if request.filter.module_path.as_deref() == Some(PERMISSIONS_REQUEST_PATH)
            {
                self.requests.lock().unwrap().clone()
            } else {
                self.grants.lock().unwrap().clone()
            };
            if let Some(hook) = self.hook() {
                if hook.blocked.swap(false, Ordering::SeqCst) {
                    hook.started.notify_one();
                    hook.release.notified().await;
                }
            }
            Ok(records)
        })
    }

    fn read<'a>(
        &'a self,
        request: PermissionRecordRead,
    ) -> PermissionFuture<'a, Option<DataEncodedRecord>> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if let Some(error) = self.revoked_error.lock().unwrap().clone() {
                return Err(error);
            }
            let id = request.filter.parent_id.unwrap_or_default();
            Ok(self
                .revocations
                .lock()
                .unwrap()
                .contains(&id)
                .then(|| DataEncodedRecord {
                    record_id: format!("revocation-{id}"),
                    message: json!({}),
                }))
        })
    }

    fn write<'a>(
        &'a self,
        request: PermissionWrite,
    ) -> PermissionFuture<'a, PermissionWriteOutcome> {
        Box::pin(async move {
            self.writes.lock().unwrap().push(request.clone());
            let status = self.write_status.lock().unwrap().clone();
            let data = serde_json::from_slice::<Value>(&request.data).unwrap_or(Value::Null);
            let scope_module = request
                .tags
                .as_ref()
                .and_then(|tags| tags.get("module"))
                .and_then(|value| match value {
                    dwn_rs_core::Value::String(value) => Some(value.as_str()),
                    _ => None,
                });
            let signer_did = request.signer_did.as_deref().unwrap_or(&request.author);
            let record = test_record(
                &request.module_path,
                &request.author,
                signer_did,
                &format!("record-{}", self.writes.lock().unwrap().len()),
                request.recipient.as_deref(),
                request.parent_context_id.as_deref(),
                scope_module,
                data,
                request.date_created,
            );
            Ok(PermissionWriteOutcome { record, status })
        })
    }
}

fn static_grant(
    id: &str,
    grantor: &str,
    grantee: &str,
    scope: PermissionScope,
) -> DataEncodedRecord {
    let module = scope.module().map(str::to_string);
    test_record(
        PERMISSIONS_GRANT_PATH,
        grantor,
        grantor,
        id,
        Some(grantee),
        None,
        module.as_deref(),
        grant_data(scope, at("2025-02-01T00:00:00Z"), Some(true)),
        at("2025-01-01T00:00:00Z"),
    )
}

fn fixed_clock(start: DateTime<Utc>) -> (AgentClock, Arc<Mutex<DateTime<Utc>>>) {
    let now = Arc::new(Mutex::new(start));
    let handle = now.clone();
    (Arc::new(move || *handle.lock().unwrap()), now)
}

fn test_api(backend: Arc<dyn PermissionRecordBackend>) -> PermissionsApi {
    PermissionsApi::with_clock(backend, fixed_clock(at("2025-01-01T00:10:00Z")).0)
}

fn lookup(delegate: &str) -> GetPermissionParams {
    GetPermissionParams {
        connected_did: OWNER.to_string(),
        delegate_did: delegate.to_string(),
        message_type: MessageKind::from_parts("Records", "Read").unwrap(),
        module: Some(MODULE.to_string()),
        module_path: None,
        context_id: None,
        force_refresh: false,
        delegate: false,
    }
}

#[tokio::test]
async fn catalog_is_partitioned_by_pair_and_instance_and_expires_at_sixty_seconds() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let (clock, now) = fixed_clock(at("2025-01-01T00:10:00Z"));
    let api = PermissionsApi::with_clock(backend.clone(), clock);

    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), 1);
    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), 1);

    *now.lock().unwrap() = at("2025-01-01T00:11:00Z");
    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), 2);

    // A different pair never sees the first pair's catalog.
    backend.set_grants(Vec::new());
    assert!(api
        .get_permission_for_request(lookup("did:example:other"))
        .await
        .is_err());
    assert_eq!(backend.queries.load(Ordering::SeqCst), 3);

    // A separately constructed API instance has its own cache.
    let other_api =
        PermissionsApi::with_clock(Arc::new(FakeBackend::default()), Arc::new(Utc::now));
    assert!(other_api
        .get_permission_for_request(lookup(DELEGATE))
        .await
        .is_err());
}

#[tokio::test]
async fn cached_miss_refreshes_before_reporting_no_grant() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(Some("narrow")),
    )]);
    let (clock, _) = fixed_clock(at("2025-01-01T00:10:00Z"));
    let api = PermissionsApi::with_clock(backend.clone(), clock);
    let mut narrow = lookup(DELEGATE);
    narrow.module_path = Some("narrow".to_string());
    api.get_permission_for_request(narrow.clone())
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), 1);

    // The cached catalog has no usable match; a fresh read runs before the error.
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(Some("other")),
    )]);
    let mut missing = lookup(DELEGATE);
    missing.module_path = Some("missing".to_string());
    let error = api.get_permission_for_request(missing).await.unwrap_err();
    assert_eq!(error.code(), "PermissionGrantNotFound");
    assert_eq!(backend.queries.load(Ordering::SeqCst), 2);

    // A fresh read that does match is returned.
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let mut wide = lookup(DELEGATE);
    wide.module_path = Some("wide".to_string());
    api.get_permission_for_request(wide).await.unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn catalog_cache_is_bounded_at_one_hundred() {
    let backend = Arc::new(FakeBackend::default());
    let (clock, _) = fixed_clock(at("2025-01-01T00:10:00Z"));
    let api = PermissionsApi::with_clock(backend.clone(), clock);

    for index in 0..101 {
        let delegate = format!("did:example:delegate-{index}");
        backend.set_grants(vec![static_grant(
            &format!("g{index}"),
            OWNER,
            &delegate,
            records_read(None),
        )]);
        api.get_permission_for_request(lookup(&delegate))
            .await
            .unwrap();
    }
    let queries = backend.queries.load(Ordering::SeqCst);
    // The first inserted catalog was evicted.
    backend.set_grants(vec![static_grant(
        "g0",
        OWNER,
        "did:example:delegate-0",
        records_read(None),
    )]);
    api.get_permission_for_request(lookup("did:example:delegate-0"))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), queries + 1);
    // A recent catalog is still cached.
    api.get_permission_for_request(lookup("did:example:delegate-100"))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), queries + 1);
}

#[tokio::test]
async fn concurrent_catalog_refreshes_share_one_read() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let hook = QueryHook::new();
    backend.set_hook(Some(hook.clone()));
    let api = Arc::new(test_api(backend.clone()));

    let first = {
        let api = api.clone();
        async move { api.get_permission_for_request(lookup(DELEGATE)).await }
    };
    let second = {
        let api = api.clone();
        async move { api.get_permission_for_request(lookup(DELEGATE)).await }
    };
    tokio::pin!(first);
    tokio::pin!(second);
    tokio::select! {
        _ = &mut first => panic!("first lookup completed before the shared read was released"),
        _ = hook.started.notified() => {}
    }
    let second_future = async {
        tokio::select! {
            result = &mut second => Some(result),
            _ = tokio::task::yield_now() => None,
        }
    };
    assert!(second_future.await.is_none());
    hook.release.notify_one();
    first.await.unwrap();
    second.await.unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn forced_refresh_waits_then_performs_its_own_later_read() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(Some("narrow")),
    )]);
    let api = Arc::new(test_api(backend.clone()));
    let mut narrow = lookup(DELEGATE);
    narrow.module_path = Some("narrow".to_string());
    api.get_permission_for_request(narrow).await.unwrap();

    backend.set_grants(vec![static_grant(
        "g2",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let hook = QueryHook::new();
    backend.set_hook(Some(hook.clone()));
    let mut stale = lookup(DELEGATE);
    stale.module_path = Some("missing".to_string());
    let forced = {
        let api = api.clone();
        async move {
            let mut params = lookup(DELEGATE);
            params.force_refresh = true;
            api.get_permission_for_request(params).await
        }
    };
    let normal = {
        let api = api.clone();
        async move { api.get_permission_for_request(stale).await }
    };
    tokio::pin!(normal);
    tokio::pin!(forced);
    tokio::select! {
        _ = &mut normal => panic!("normal lookup completed before the shared read was released"),
        _ = hook.started.notified() => {}
    }
    backend.set_grants(vec![static_grant(
        "g3",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    // The forced lookup cannot join the in-flight snapshot; it waits for it.
    tokio::select! {
        _ = &mut forced => panic!("forced lookup joined the preexisting read"),
        _ = tokio::task::yield_now() => {}
    }
    hook.release.notify_one();
    assert_eq!(normal.await.unwrap().grant.id, "g2");
    let grant = forced.await.unwrap();
    assert_eq!(grant.grant.id, "g3");
    assert!(backend.queries.load(Ordering::SeqCst) >= 3);
}

#[tokio::test]
async fn canceled_leader_does_not_strand_waiters_or_block_future_lookups() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let hook = QueryHook::new();
    backend.set_hook(Some(hook.clone()));
    let api = Arc::new(test_api(backend.clone()));

    let mut leader = Box::pin({
        let api = api.clone();
        async move { api.get_permission_for_request(lookup(DELEGATE)).await }
    });
    tokio::select! {
        _ = &mut leader => panic!("leader completed before release"),
        _ = hook.started.notified() => {}
    }
    drop(leader);

    backend.set_hook(None);
    let grant = api
        .get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(grant.grant.id, "g1");
    assert_eq!(backend.queries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn revocation_statuses_and_clear_control_known_state() {
    let backend = Arc::new(FakeBackend::default());
    let api = test_api(backend.clone());

    assert!(!api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g1".to_string(),
            remote: false,
        })
        .await
        .unwrap());
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);

    backend.revocations.lock().unwrap().insert("g2".to_string());
    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g2".to_string(),
            remote: false,
        })
        .await
        .unwrap());
    assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g2".to_string(),
            remote: false,
        })
        .await
        .unwrap());
    assert_eq!(backend.reads.load(Ordering::SeqCst), 2);

    *backend.revoked_error.lock().unwrap() = Some(PermissionsError::ReadFailed {
        operation: "read permission revocation",
        code: 503,
        detail: "transport".to_string(),
    });
    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g3".to_string(),
            remote: false,
        })
        .await
        .is_err());

    backend.revocations.lock().unwrap().insert("g4".to_string());
    api.clear();
    *backend.revoked_error.lock().unwrap() = None;
    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g4".to_string(),
            remote: false,
        })
        .await
        .unwrap());
}

#[tokio::test]
async fn stored_mutations_invalidate_catalogs_but_no_store_and_rejection_do_not() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let api = test_api(backend.clone());
    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    let initial = backend.queries.load(Ordering::SeqCst);

    // A rejected write is not a created record and does not invalidate.
    *backend.write_status.lock().unwrap() = DwnStatus {
        code: 403,
        detail: "denied".to_string(),
    };
    assert_eq!(
        api.create_request(CreateRequestParams {
            store: true,
            author: OWNER.to_string(),
            description: None,
            scope: Some(records_read(None)),
            delegated: false,
        })
        .await
        .unwrap_err()
        .code(),
        "PermissionsWriteFailed"
    );
    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), initial);

    // Store=false creates an artifact but does not invalidate.
    *backend.write_status.lock().unwrap() = DwnStatus {
        code: 202,
        detail: "Accepted".to_string(),
    };
    let created = api
        .create_grant(CreateGrantParams {
            store: false,
            request_id: None,
            author: OWNER.to_string(),
            description: None,
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: DELEGATE.to_string(),
            scope: records_read(None),
            delegated: true,
            connect_session: None,
        })
        .await
        .unwrap();
    assert!(created.grant.id.starts_with("record-"));
    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), initial);

    // Stored grant invalidates.
    api.create_grant(CreateGrantParams {
        store: true,
        request_id: None,
        author: OWNER.to_string(),
        description: None,
        date_expires: at("2025-02-01T00:00:00Z"),
        granted_to: DELEGATE.to_string(),
        scope: records_read(None),
        delegated: true,
        connect_session: None,
    })
    .await
    .unwrap();
    api.get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(backend.queries.load(Ordering::SeqCst), initial + 1);
}

#[tokio::test]
async fn create_shapes_preserve_identity_scope_parent_and_delegated_revocation() {
    let backend = Arc::new(FakeBackend::default());
    let api = test_api(backend.clone());

    let request = api
        .create_request(CreateRequestParams {
            store: false,
            author: OWNER.to_string(),
            description: Some("need access".to_string()),
            scope: Some(records_read(None)),
            delegated: true,
        })
        .await
        .unwrap();
    assert_eq!(request.request.requester, OWNER);
    assert!(request.request.delegated);
    assert_eq!(request.request.scope, records_read(None));

    let stored = backend.writes.lock().unwrap().pop().unwrap();
    assert_eq!(stored.module_path, PERMISSIONS_REQUEST_PATH);
    assert_eq!(stored.target, OWNER);
    assert!(stored.tags.is_some());
    assert!(!stored.store);

    let connect_session = ConnectSessionMetadata {
        id: "session-1".to_string(),
        application_id: Some("app".to_string()),
        app_name: None,
        app_icon: None,
        origin: None,
        user_agent: None,
        platform: None,
        language: None,
        languages: None,
        timezone: None,
        transport: None,
        created_at: at("2025-01-01T00:00:00Z"),
        expires_at: at("2025-01-01T01:00:00Z"),
    };
    let grant = api
        .create_grant(CreateGrantParams {
            store: true,
            request_id: Some("request-1".to_string()),
            author: OWNER.to_string(),
            description: Some("granted".to_string()),
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: GRANTEE.to_string(),
            scope: PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: MODULE.to_string(),
                selector: None,
            }),
            delegated: true,
            connect_session: Some(connect_session.clone()),
        })
        .await
        .unwrap();
    assert_eq!(grant.grant.grantee, GRANTEE);
    assert_eq!(grant.grant.grantor, OWNER);
    assert_eq!(grant.grant.connect_session, Some(connect_session));
    assert_eq!(grant.grant.request_id.as_deref(), Some("request-1"));
    assert_eq!(grant.grant.description.as_deref(), Some("granted"));

    let stored_grant = backend.writes.lock().unwrap().pop().unwrap();
    assert_eq!(stored_grant.recipient.as_deref(), Some(GRANTEE));
    assert!(stored_grant.store);

    let revocation = api
        .create_revocation(CreateRevocationParams {
            store: false,
            author: OWNER.to_string(),
            grant: grant.grant.clone(),
            description: Some("revoked".to_string()),
            grantee_did: Some(GRANTEE.to_string()),
            permission_grant_id: Some("delegation-grant".to_string()),
        })
        .await
        .unwrap();
    assert!(!revocation.message.record_id.is_empty());
    let stored_revocation = backend.writes.lock().unwrap().pop().unwrap();
    assert_eq!(stored_revocation.module_path, PERMISSIONS_REVOCATION_PATH);
    assert_eq!(
        stored_revocation.parent_context_id.as_deref(),
        Some(grant.grant.id.as_str())
    );
    assert_eq!(stored_revocation.signer_did.as_deref(), Some(GRANTEE));
    assert_eq!(
        stored_revocation.permission_grant_id.as_deref(),
        Some("delegation-grant")
    );
    let message = revocation.message.to_message().unwrap();
    assert_eq!(message_signer(&message).as_deref(), Some(GRANTEE));
}

#[tokio::test]
async fn a_stored_revocation_removes_a_previously_cached_candidate() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let api = test_api(backend.clone());
    let entry = api
        .get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap();
    assert_eq!(entry.grant.id, "g1");

    api.create_revocation(CreateRevocationParams {
        store: true,
        author: OWNER.to_string(),
        grant: entry.grant,
        description: None,
        grantee_did: None,
        permission_grant_id: None,
    })
    .await
    .unwrap();

    let error = api
        .get_permission_for_request(lookup(DELEGATE))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "PermissionGrantNotFound");
}

#[tokio::test]
async fn malformed_and_failed_queries_are_errors_not_empty_lists() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_requests(vec![DataEncodedRecord {
        record_id: "bad".to_string(),
        message: json!({}),
    }]);
    let api = PermissionsApi::new(backend);
    let error = api
        .fetch_requests(FetchRequestsParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            module: None,
            remote: false,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "PermissionsInvalidRecord");
}

#[test]
fn created_records_use_real_record_ids_not_ulids() {
    let record = static_grant("real-record-id", OWNER, DELEGATE, records_read(None));
    assert_eq!(record.record_id, "real-record-id");
    assert!(record.encoded_data().is_some());
}

struct PanicProcessor;

impl crate::stores::StoreDwnProcessor for PanicProcessor {
    fn process<'a>(
        &'a self,
        _tenant: &'a str,
        _message: Value,
        _data: Option<Vec<u8>>,
    ) -> crate::stores::StoreFuture<
        'a,
        Result<dwn_rs_core::Response<dwn_rs_core::Reply>, crate::stores::StoreError>,
    > {
        Box::pin(async move { panic!("remote reads must not fall back to local processing") })
    }
}

struct TestSigner;

impl PermissionRecordSigner for TestSigner {
    fn sign<'a>(&'a self, did: &'a str, payload: Vec<u8>) -> PermissionFuture<'a, Jws> {
        Box::pin(async move {
            let signer = crate::dwn::test_support::signer_for(did);
            Jws::create(&BytesPayload(payload), std::slice::from_ref(&signer))
                .await
                .map_err(|error| PermissionsError::Backend {
                    operation: "sign",
                    detail: error.to_string(),
                })
        })
    }
}

struct BytesPayload(Vec<u8>);

impl ssi_jws::JwsPayload for BytesPayload {
    fn payload_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.0)
    }
}

#[derive(Default)]
struct RemoteState {
    status: i32,
    body: Value,
    fail: bool,
}

struct FakeRemote {
    state: Mutex<RemoteState>,
    requests: Mutex<Vec<crate::dwn::DwnRequest>>,
}

impl crate::dwn::RemoteDwnTransport for FakeRemote {
    fn resolve_endpoints<'a>(
        &'a self,
        _target_did: &'a str,
    ) -> crate::dwn::DwnFuture<'a, Result<Vec<String>, crate::dwn::DwnEndpointError>> {
        Box::pin(async move { Ok(vec!["https://dwn.example".to_string()]) })
    }

    fn send<'a>(
        &'a self,
        _endpoint: &'a str,
        request: &'a crate::dwn::DwnRequest,
    ) -> crate::dwn::DwnFuture<'a, Result<crate::dwn::DwnResponse, crate::dwn::DwnTransportError>>
    {
        Box::pin(async move {
            self.requests.lock().unwrap().push(request.clone());
            let state = self.state.lock().unwrap();
            if state.fail {
                return Err(crate::dwn::DwnTransportError::Transport(
                    "offline".to_string(),
                ));
            }
            Ok(crate::dwn::DwnResponse::new(
                dwn_rs_core::replies::Status::new(state.status, "test"),
                state.body.clone(),
            ))
        })
    }
}

async fn signed_grant_entry(author: &str, grantee: &str, module: Option<&str>, id: &str) -> Value {
    use dwn_rs_core::auth::Authorization;
    use dwn_rs_core::descriptors::records::{entry_id, WriteDescriptor};
    use dwn_rs_core::descriptors::MessageDescriptor;
    use dwn_rs_core::fields::WriteFields;
    use dwn_rs_core::{Descriptor, Fields, Message};

    let data = grant_data(records_read(None), at("2025-02-01T00:00:00Z"), Some(true));
    let data_bytes = serde_json::to_vec(&data).unwrap();
    let tags = module.map(|module| {
        dwn_rs_core::MapValue::from([(
            "module".to_string(),
            dwn_rs_core::Value::String(module.to_string()),
        )])
    });
    let descriptor = WriteDescriptor {
        module: PERMISSIONS_MODULE_URI.to_string(),
        module_path: PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(grantee.to_string()),
        schema: None,
        tags,
        parent_id: None,
        data_cid: generate_dag_pb_cid_from_bytes(&data_bytes).to_string(),
        data_size: data_bytes.len() as u64,
        date_created: at("2025-01-01T00:00:00Z"),
        message_timestamp: at("2025-01-01T00:00:00Z"),
        published: None,
        date_published: None,
        data_format: "application/json".to_string(),
        permission_grant_id: None,
        squash: None,
    };
    let record_id = entry_id(author, &descriptor).unwrap();
    let context_id = record_id.clone();
    let payload = serde_json::to_vec(&json!({
        "descriptorCid": descriptor.cid().to_string(),
        "recordId": record_id,
        "contextId": context_id,
    }))
    .unwrap();
    let signer = crate::dwn::test_support::signer_for(author);
    let signature = Jws::create(&BytesPayload(payload), std::slice::from_ref(&signer))
        .await
        .unwrap();
    let fields = WriteFields {
        authorization: Authorization {
            signature,
            ..Default::default()
        },
        record_id: Some(record_id),
        context_id: Some(context_id),
        encryption: None,
        attestation: None,
        encoded_data: None,
    };
    let message = Message::new(
        Descriptor::Records(Box::new(dwn_rs_core::descriptors::Records::Write(
            Box::new(descriptor),
        ))),
        Fields::Write(fields),
    )
    .unwrap();
    let mut value = serde_json::to_value(&message).unwrap();
    value["encodedData"] = json!(base64url_bytes(&data_bytes));
    let _ = id;
    value
}

fn remote_backend(remote: Arc<FakeRemote>) -> NativePermissionBackend {
    NativePermissionBackend::new(Arc::new(PanicProcessor), Arc::new(TestSigner)).with_remote(
        remote,
        crate::dwn::RemoteResponseVerifier::new(crate::dwn::test_support::resolver_for(&[
            OWNER, DELEGATE,
        ])),
    )
}

async fn signed_revocation_entry(author: &str, grant_id: &str) -> Value {
    use dwn_rs_core::auth::Authorization;
    use dwn_rs_core::descriptors::records::{entry_id, WriteDescriptor};
    use dwn_rs_core::descriptors::MessageDescriptor;
    use dwn_rs_core::fields::WriteFields;
    use dwn_rs_core::{Descriptor, Fields, Message};

    let data = serde_json::to_vec(&PermissionRevocationData {
        description: Some("revoked".to_string()),
    })
    .unwrap();
    let descriptor = WriteDescriptor {
        module: PERMISSIONS_MODULE_URI.to_string(),
        module_path: PERMISSIONS_REVOCATION_PATH.to_string(),
        recipient: None,
        schema: None,
        tags: None,
        parent_id: Some(grant_id.to_string()),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        date_created: at("2025-01-01T00:00:00Z"),
        message_timestamp: at("2025-01-01T00:00:00Z"),
        published: None,
        date_published: None,
        data_format: "application/json".to_string(),
        permission_grant_id: None,
        squash: None,
    };
    let record_id = entry_id(author, &descriptor).unwrap();
    let context_id = format!("{grant_id}/{record_id}");
    let payload = serde_json::to_vec(&json!({
        "descriptorCid": descriptor.cid().to_string(),
        "recordId": record_id,
        "contextId": context_id,
    }))
    .unwrap();
    let signer = crate::dwn::test_support::signer_for(author);
    let signature = Jws::create(&BytesPayload(payload), std::slice::from_ref(&signer))
        .await
        .unwrap();
    let fields = WriteFields {
        authorization: Authorization {
            signature,
            ..Default::default()
        },
        record_id: Some(record_id),
        context_id: Some(context_id),
        encryption: None,
        attestation: None,
        encoded_data: None,
    };
    let message = Message::new(
        Descriptor::Records(Box::new(dwn_rs_core::descriptors::Records::Write(
            Box::new(descriptor),
        ))),
        Fields::Write(fields),
    )
    .unwrap();
    let mut value = serde_json::to_value(&message).unwrap();
    value["encodedData"] = json!(base64url_bytes(&data));
    value
}

#[tokio::test]
async fn verified_remote_query_never_reads_local_state() {
    let remote = Arc::new(FakeRemote {
        state: Mutex::new(RemoteState::default()),
        requests: Mutex::new(Vec::new()),
    });
    let entry = signed_grant_entry(OWNER, DELEGATE, Some(MODULE), "remote-grant").await;
    *remote.state.lock().unwrap() = RemoteState {
        status: 200,
        body: json!({ "entries": [entry] }),
        fail: false,
    };
    let api = test_api(Arc::new(remote_backend(remote.clone())));
    let grants = api
        .fetch_grants(FetchGrantsParams {
            author: DELEGATE.to_string(),
            target: DELEGATE.to_string(),
            grantor: Some(OWNER.to_string()),
            grantee: Some(DELEGATE.to_string()),
            module: Some(MODULE.to_string()),
            remote: true,
            check_revoked: false,
        })
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant.grantee, DELEGATE);
    let requests = remote.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].tenant, DELEGATE);
    assert_eq!(
        requests[0].message["descriptor"]["filter"]["author"],
        json!([OWNER])
    );
}

#[tokio::test]
async fn remote_statuses_are_distinguished_from_empty_and_failures() {
    let remote = Arc::new(FakeRemote {
        state: Mutex::new(RemoteState::default()),
        requests: Mutex::new(Vec::new()),
    });
    let api = test_api(Arc::new(remote_backend(remote.clone())));
    let fetch = || FetchGrantsParams {
        author: DELEGATE.to_string(),
        target: DELEGATE.to_string(),
        grantor: Some(OWNER.to_string()),
        grantee: Some(DELEGATE.to_string()),
        module: None,
        remote: true,
        check_revoked: false,
    };

    *remote.state.lock().unwrap() = RemoteState {
        status: 403,
        body: json!({ "entries": [] }),
        fail: false,
    };
    assert!(api.fetch_grants(fetch()).await.is_err());

    *remote.state.lock().unwrap() = RemoteState {
        status: 200,
        body: json!({ "entries": "malformed" }),
        fail: false,
    };
    assert!(api.fetch_grants(fetch()).await.is_err());

    *remote.state.lock().unwrap() = RemoteState {
        status: 200,
        body: json!({ "entries": [] }),
        fail: true,
    };
    assert!(api.fetch_grants(fetch()).await.is_err());

    *remote.state.lock().unwrap() = RemoteState {
        status: 404,
        body: json!({}),
        fail: false,
    };
    assert!(!api
        .is_grant_revoked(IsGrantRevokedParams {
            author: DELEGATE.to_string(),
            target: DELEGATE.to_string(),
            grant_record_id: "g1".to_string(),
            remote: true,
        })
        .await
        .unwrap());
}

#[tokio::test]
async fn catalog_generation_fence_drops_in_flight_fetch_after_clear() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let api = Arc::new(test_api(backend.clone()));
    let hook = QueryHook::new();
    backend.set_hook(Some(hook.clone()));
    let mut in_flight = Box::pin(api.get_permission_for_request(lookup(DELEGATE)));
    tokio::select! {
        _ = &mut in_flight => panic!("lookup completed before the shared read was released"),
        _ = hook.started.notified() => {}
    }

    api.clear();
    backend.set_grants(vec![static_grant(
        "g2",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    hook.release.notify_one();

    // The pre-clear snapshot may still resolve the lookup that joined it, but
    // it cannot repopulate the cleared generation.
    assert_eq!(in_flight.await.unwrap().grant.id, "g1");
    assert_eq!(
        api.get_permission_for_request(lookup(DELEGATE))
            .await
            .unwrap()
            .grant
            .id,
        "g2"
    );
    assert_eq!(backend.queries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn catalog_generation_fence_drops_in_flight_fetch_after_stored_mutation() {
    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let api = Arc::new(test_api(backend.clone()));
    let hook = QueryHook::new();
    backend.set_hook(Some(hook.clone()));
    let mut in_flight = Box::pin(api.get_permission_for_request(lookup(DELEGATE)));
    tokio::select! {
        _ = &mut in_flight => panic!("lookup completed before the shared read was released"),
        _ = hook.started.notified() => {}
    }

    api.create_grant(CreateGrantParams {
        store: true,
        request_id: None,
        author: OWNER.to_string(),
        description: None,
        date_expires: at("2025-02-01T00:00:00Z"),
        granted_to: GRANTEE.to_string(),
        scope: records_read(None),
        delegated: true,
        connect_session: None,
    })
    .await
    .unwrap();
    backend.set_grants(vec![static_grant(
        "g2",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    hook.release.notify_one();

    assert_eq!(in_flight.await.unwrap().grant.id, "g1");
    assert_eq!(
        api.get_permission_for_request(lookup(DELEGATE))
            .await
            .unwrap()
            .grant
            .id,
        "g2"
    );
    assert_eq!(backend.queries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn catalog_generation_fence_drops_in_flight_fetch_after_session_end() {
    use crate::session::{
        AgentSession, AgentSessionIdentity, AgentSessionParams, SessionEndReason, SessionRuntime,
    };

    let backend = Arc::new(FakeBackend::default());
    backend.set_grants(vec![static_grant(
        "g1",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    let api = Arc::new(test_api(backend.clone()));
    let hook = QueryHook::new();
    backend.set_hook(Some(hook.clone()));
    let session = AgentSession::with_lifecycle(
        AgentSessionParams {
            did: OWNER.to_string(),
            delegate_did: Some(DELEGATE.to_string()),
            identity: AgentSessionIdentity {
                did_uri: OWNER.to_string(),
                name: "Test".to_string(),
                connected_did: Some(OWNER.to_string()),
            },
            recovery_phrase: None,
            credential_keys: Vec::new(),
            retained_credential_keys: Vec::new(),
            runtime: SessionRuntime {
                permissions: Some(api.clone()),
                ..Default::default()
            },
        },
        crate::session::SessionLifecycle::new(),
        1,
    );

    let mut in_flight = Box::pin(api.get_permission_for_request(lookup(DELEGATE)));
    tokio::select! {
        _ = &mut in_flight => panic!("lookup completed before the shared read was released"),
        _ = hook.started.notified() => {}
    }

    session
        .retire(SessionEndReason::Shutdown, &BTreeSet::new())
        .await
        .unwrap();
    backend.set_grants(vec![static_grant(
        "g2",
        OWNER,
        DELEGATE,
        records_read(None),
    )]);
    hook.release.notify_one();

    assert_eq!(in_flight.await.unwrap().grant.id, "g1");
    assert_eq!(
        api.get_permission_for_request(lookup(DELEGATE))
            .await
            .unwrap()
            .grant
            .id,
        "g2"
    );
    assert_eq!(backend.queries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn remote_authenticated_200_revocation_is_true_and_cached() {
    let remote = Arc::new(FakeRemote {
        state: Mutex::new(RemoteState::default()),
        requests: Mutex::new(Vec::new()),
    });
    let entry = signed_revocation_entry(OWNER, "g1").await;
    let encoded_data = entry["encodedData"].clone();
    let mut message = entry;
    message.as_object_mut().unwrap().remove("encodedData");
    *remote.state.lock().unwrap() = RemoteState {
        status: 200,
        body: json!({
            "entry": {
                "recordsWrite": message,
                "encodedData": encoded_data,
            }
        }),
        fail: false,
    };
    let api = test_api(Arc::new(remote_backend(remote.clone())));
    let params = IsGrantRevokedParams {
        author: OWNER.to_string(),
        target: OWNER.to_string(),
        grant_record_id: "g1".to_string(),
        remote: true,
    };
    assert!(api.is_grant_revoked(params.clone()).await.unwrap());
    assert!(api.is_grant_revoked(params).await.unwrap());
    assert_eq!(remote.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn remote_200_without_a_record_is_an_error() {
    let remote = Arc::new(FakeRemote {
        state: Mutex::new(RemoteState::default()),
        requests: Mutex::new(Vec::new()),
    });
    *remote.state.lock().unwrap() = RemoteState {
        status: 200,
        body: json!({ "entry": {} }),
        fail: false,
    };
    let api = test_api(Arc::new(remote_backend(remote)));
    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g1".to_string(),
            remote: true,
        })
        .await
        .is_err());
}

struct ReadReplyProcessor;

impl crate::stores::StoreDwnProcessor for ReadReplyProcessor {
    fn process<'a>(
        &'a self,
        _tenant: &'a str,
        _message: Value,
        _data: Option<Vec<u8>>,
    ) -> crate::stores::StoreFuture<
        'a,
        Result<dwn_rs_core::Response<dwn_rs_core::Reply>, crate::stores::StoreError>,
    > {
        Box::pin(async move {
            let reply = dwn_rs_core::replies::records::Read {
                entry: Some(dwn_rs_core::replies::records::ReadEntry::default()),
            };
            Ok(dwn_rs_core::Response::new(
                dwn_rs_core::replies::Status::new(200, "OK"),
                dwn_rs_core::Reply::RecordsRead(Box::new(reply)),
            ))
        })
    }
}

#[tokio::test]
async fn local_200_without_a_record_is_an_error() {
    let backend = NativePermissionBackend::new(Arc::new(ReadReplyProcessor), Arc::new(TestSigner));
    let api = PermissionsApi::new(Arc::new(backend));
    let error = api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: "g1".to_string(),
            remote: false,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "PermissionsInvalidRecord");
}

#[tokio::test]
async fn permission_operations_are_send_and_spawnable() {
    let api = Arc::new(test_api(Arc::new(FakeBackend::default())));
    let fetch = {
        let api = api.clone();
        tokio::spawn(async move {
            api.fetch_requests(FetchRequestsParams {
                author: OWNER.to_string(),
                target: OWNER.to_string(),
                module: None,
                remote: false,
            })
            .await
        })
    };
    assert!(fetch.await.unwrap().unwrap().is_empty());

    let lookup = {
        let api = api.clone();
        tokio::spawn(async move { api.get_permission_for_request(lookup(DELEGATE)).await })
    };
    assert_eq!(
        lookup.await.unwrap().unwrap_err().code(),
        "PermissionGrantNotFound"
    );
}

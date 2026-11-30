//! Signed permission Records over a native DWN, including foreign-authored
//! grant discovery and pinned TypeScript fixture parsing.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::{DateTime, Utc};
use dwn_rs_agent::permissions::{
    CreateGrantParams, CreateRequestParams, CreateRevocationParams, FetchGrantsParams,
    FetchRequestsParams, IsGrantRevokedParams, NativePermissionBackend, PermissionRecordBackend,
    PermissionRecordSigner, PermissionWrite, PermissionsApi,
};
use dwn_rs_agent::stores::{StoreDwnProcessor, StoreError, StoreFuture};
use dwn_rs_core::auth::jws::Algorithm;
use dwn_rs_core::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::permissions::{
    parse_permission_grant_record, parse_permission_request_record,
    parse_permission_revocation_record, validate_permissions_record_schema, PermissionScope,
    RecordsMethod, RecordsScope, PERMISSIONS_MODULE_URI,
};
use dwn_rs_core::{Descriptor, Message, Reply};
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_jws::JwsPayload;

const OWNER: &str = "did:example:owner";
const DELEGATE: &str = "did:example:delegate";
const MODULE: &str = "https://example.com/notes";

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn ed25519_key(seed: u8, key_id: &str) -> (ssi_jwk::JWK, ssi_jwk::JWK) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = base64url.encode(signing.verifying_key().as_bytes());
    let private = base64url.encode(signing.as_bytes());
    (
        ed25519_jwk(&public, Some(&private), Some(key_id)).unwrap(),
        ed25519_jwk(&public, None, Some(key_id)).unwrap(),
    )
}

struct BytesPayload(Vec<u8>);

impl JwsPayload for BytesPayload {
    fn payload_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.0)
    }
}

struct MapSigner {
    signers: BTreeMap<String, PrivateJwkSigner>,
}

impl PermissionRecordSigner for MapSigner {
    fn sign<'a>(
        &'a self,
        did: &'a str,
        payload: Vec<u8>,
    ) -> dwn_rs_agent::permissions::PermissionFuture<'a, Jws> {
        Box::pin(async move {
            let signer = self.signers.get(did).ok_or(
                dwn_rs_agent::permissions::PermissionsError::Backend {
                    operation: "sign",
                    detail: format!("no signer for {did}"),
                },
            )?;
            Jws::create(&BytesPayload(payload), std::slice::from_ref(signer))
                .await
                .map_err(
                    |error| dwn_rs_agent::permissions::PermissionsError::Backend {
                        operation: "sign",
                        detail: error.to_string(),
                    },
                )
        })
    }
}

struct NodeProcessor(Arc<SqliteNativeDwn>);

impl StoreDwnProcessor for NodeProcessor {
    fn process<'a>(
        &'a self,
        tenant: &'a str,
        message: Value,
        data: Option<Vec<u8>>,
    ) -> StoreFuture<'a, Result<dwn_rs_core::Response<Reply>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .0
                .dwn()
                .process_message_with_data(tenant, message, data.map(bytes::Bytes::from))
                .await)
        })
    }
}

fn scope() -> PermissionScope {
    PermissionScope::Records(RecordsScope {
        method: RecordsMethod::Read,
        module: MODULE.to_string(),
        selector: None,
    })
}

async fn setup() -> (PermissionsApi, Arc<dyn StoreDwnProcessor>, Arc<MapSigner>) {
    let mut public = BTreeMap::new();
    let mut signers = BTreeMap::new();
    for (seed, did) in [(1_u8, OWNER), (2, DELEGATE)] {
        let key_id = format!("{did}#key1");
        let (private, verification) = ed25519_key(seed, &key_id);
        public.insert(key_id.clone(), verification);
        signers.insert(
            did.to_string(),
            PrivateJwkSigner::new(key_id, Algorithm::EdDSA, private),
        );
    }
    let node = Arc::new(
        SqliteNativeDwn::open_in_memory(StaticPublicKeyResolver::new(public))
            .await
            .expect("DWN opens"),
    );
    let processor: Arc<dyn StoreDwnProcessor> = Arc::new(NodeProcessor(node));
    let signer = Arc::new(MapSigner { signers });
    for tenant in [OWNER, DELEGATE] {
        install_permissions_module(processor.clone(), signer.clone(), tenant).await;
    }
    let backend = Arc::new(NativePermissionBackend::new(
        processor.clone(),
        signer.clone(),
    ));
    let api = PermissionsApi::with_clock(backend, Arc::new(|| at("2025-01-01T00:10:00Z")));
    (api, processor, signer)
}

async fn install_permissions_module(
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<MapSigner>,
    tenant: &str,
) {
    use dwn_rs_core::descriptors::{MessageDescriptor, ModulesConfigureDescriptor};

    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: at("2025-01-01T00:00:00Z"),
        definition: dwn_rs_core::permissions::permissions_module_definition(),
        permission_grant_id: None,
    };
    let payload = serde_json::to_vec(&serde_json::json!({
        "descriptorCid": descriptor.cid().to_string(),
    }))
    .unwrap();
    let signature = signer.sign(tenant, payload).await.unwrap();
    let message = serde_json::json!({
        "descriptor": serde_json::to_value(&descriptor).unwrap(),
        "authorization": { "signature": signature },
    });
    let response = processor.process(tenant, message, None).await.unwrap();
    assert_eq!(response.status.code, 202, "{}", response.status.detail);
}

#[tokio::test]
// Covers: DWN-AUTH-002, DWN-AUTH-006, ENBOX-REC-002
async fn signed_permission_crud_is_admitted_and_discoverable() {
    let (api, _, _) = setup().await;

    let request = api
        .create_request(CreateRequestParams {
            store: true,
            author: OWNER.to_string(),
            description: Some("read notes".to_string()),
            scope: Some(scope()),
            delegated: false,
        })
        .await
        .expect("request admitted");
    let request_id = request.request.id.clone();
    assert_eq!(request.message.record_id, request_id);
    assert_eq!(request.request.requester, OWNER);

    let grant = api
        .create_grant(CreateGrantParams {
            store: true,
            request_id: Some(request_id.clone()),
            author: OWNER.to_string(),
            description: Some("granted".to_string()),
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: DELEGATE.to_string(),
            scope: scope(),
            delegated: true,
            connect_session: None,
        })
        .await
        .expect("grant admitted");
    assert_eq!(grant.grant.grantor, OWNER);
    assert_eq!(grant.grant.grantee, DELEGATE);
    assert_eq!(grant.grant.request_id.as_deref(), Some(request_id.as_str()));

    let requests = api
        .fetch_requests(FetchRequestsParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            module: Some(MODULE.to_string()),
            remote: false,
        })
        .await
        .unwrap();
    assert!(requests.iter().any(|entry| entry.request.id == request_id));

    let grants = api
        .fetch_grants(FetchGrantsParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grantor: Some(OWNER.to_string()),
            grantee: Some(DELEGATE.to_string()),
            module: Some(MODULE.to_string()),
            remote: false,
            check_revoked: false,
        })
        .await
        .unwrap();
    assert!(grants.iter().any(|entry| entry.grant.id == grant.grant.id));

    assert!(!api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: grant.grant.id.clone(),
            remote: false,
        })
        .await
        .unwrap());

    let revocation = api
        .create_revocation(CreateRevocationParams {
            store: true,
            author: OWNER.to_string(),
            grant: grant.grant.clone(),
            description: Some("revoked".to_string()),
            grantee_did: None,
            permission_grant_id: None,
        })
        .await
        .expect("revocation admitted");
    assert_eq!(
        revocation.message.message["descriptor"]["parentId"],
        grant.grant.id
    );

    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: grant.grant.id.clone(),
            remote: false,
        })
        .await
        .unwrap());

    let filtered = api
        .fetch_grants(FetchGrantsParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grantor: Some(OWNER.to_string()),
            grantee: Some(DELEGATE.to_string()),
            module: None,
            remote: false,
            check_revoked: true,
        })
        .await
        .unwrap();
    assert!(filtered
        .iter()
        .all(|entry| entry.grant.id != grant.grant.id));
}

#[tokio::test]
// Covers: DWN-AUTH-001, DWN-AUTH-006
async fn foreign_authored_grant_is_discoverable_in_the_delegate_tenant() {
    let (api, processor, signer) = setup().await;
    let backend = NativePermissionBackend::new(processor, signer);

    // The delegate tenant issues the owner a write grant in its own tenant.
    let delegation_data = serde_json::to_vec(&dwn_rs_core::permissions::PermissionGrantData {
        date_expires: at("2025-02-01T00:00:00Z"),
        scope: PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: PERMISSIONS_MODULE_URI.to_string(),
            selector: None,
        }),
        description: None,
        request_id: None,
        delegated: Some(true),
        conditions: None,
        connect_session: None,
    })
    .unwrap();
    let delegation = backend
        .write(PermissionWrite {
            author: DELEGATE.to_string(),
            target: DELEGATE.to_string(),
            store: true,
            recipient: Some(OWNER.to_string()),
            module_path: dwn_rs_core::permissions::PERMISSIONS_GRANT_PATH.to_string(),
            tags: Some(dwn_rs_core::MapValue::from([(
                "module".to_string(),
                dwn_rs_core::Value::String(PERMISSIONS_MODULE_URI.to_string()),
            )])),
            parent_context_id: None,
            data: delegation_data,
            permission_grant_id: None,
            signer_did: None,
            date_created: at("2025-01-01T00:00:00Z"),
            message_timestamp: at("2025-01-01T00:00:00Z"),
        })
        .await
        .expect("delegation grant stored");
    assert_eq!(delegation.status.code, 202);

    let data = serde_json::to_vec(&dwn_rs_core::permissions::PermissionGrantData {
        date_expires: at("2025-02-01T00:00:00Z"),
        scope: scope(),
        description: None,
        request_id: None,
        delegated: Some(true),
        conditions: None,
        connect_session: None,
    })
    .unwrap();
    let outcome = backend
        .write(PermissionWrite {
            author: OWNER.to_string(),
            target: DELEGATE.to_string(),
            store: true,
            recipient: Some(DELEGATE.to_string()),
            module_path: dwn_rs_core::permissions::PERMISSIONS_GRANT_PATH.to_string(),
            tags: Some(dwn_rs_core::MapValue::from([(
                "module".to_string(),
                dwn_rs_core::Value::String(MODULE.to_string()),
            )])),
            parent_context_id: None,
            data,
            permission_grant_id: Some(delegation.record.record_id),
            signer_did: None,
            date_created: at("2025-01-01T00:00:00Z"),
            message_timestamp: at("2025-01-01T00:00:00Z"),
        })
        .await
        .expect("grant stored in delegate tenant");
    assert_eq!(outcome.status.code, 202);

    let grants = api
        .fetch_grants(FetchGrantsParams {
            author: DELEGATE.to_string(),
            target: DELEGATE.to_string(),
            grantor: Some(OWNER.to_string()),
            grantee: Some(DELEGATE.to_string()),
            module: Some(MODULE.to_string()),
            remote: false,
            check_revoked: false,
        })
        .await
        .expect("delegate discovers foreign-authored grant");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant.grantor, OWNER);
    assert_eq!(grants[0].grant.grantee, DELEGATE);
}

#[tokio::test]
async fn pinned_typescript_permission_records_parse_in_rust() {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string("../../fixtures/dwn/protocols/permissions-protocol-records.json")
            .expect("permission fixture present"),
    )
    .unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(!cases.is_empty());

    for case in cases {
        let mut message: Value = case["message"].clone();
        let data = case["data"]["value"].as_str().unwrap().as_bytes();
        message["encodedData"] = Value::String(base64url.encode(data));
        let parsed: Message<Descriptor> = serde_json::from_value(message).unwrap();
        validate_permissions_record_schema(&parsed).expect("fixture schema valid");
        assert_eq!(
            parsed.cid().unwrap().to_string(),
            case["messageCid"].as_str().unwrap()
        );
        assert_eq!(
            dwn_rs_core::descriptors::MessageDescriptor::cid(&parsed.descriptor).to_string(),
            case["descriptorCid"].as_str().unwrap()
        );

        match case["permissionKind"].as_str().unwrap() {
            "request" => {
                let request = parse_permission_request_record(&parsed).unwrap();
                assert_eq!(request.id, case["message"]["recordId"].as_str().unwrap());
                assert_eq!(
                    request.description.as_deref(),
                    case["permissionData"]["description"].as_str()
                );
            }
            "grant" => {
                let grant =
                    parse_permission_grant_record(&parsed, &message_signer(&parsed)).unwrap();
                assert_eq!(grant.id, case["message"]["recordId"].as_str().unwrap());
                assert_eq!(
                    grant.grantee,
                    case["message"]["descriptor"]["recipient"].as_str().unwrap()
                );
                assert_eq!(
                    grant.request_id.as_deref(),
                    case["permissionData"]["requestId"].as_str()
                );
            }
            "revocation" => {
                let revocation = parse_permission_revocation_record(&parsed).unwrap();
                assert_eq!(revocation.id, case["message"]["recordId"].as_str().unwrap());
                assert_eq!(
                    revocation.grant_id,
                    case["message"]["descriptor"]["parentId"].as_str().unwrap()
                );
            }
            other => panic!("unexpected permission kind {other}"),
        }
    }
}

fn message_signer(message: &Message<Descriptor>) -> String {
    dwn_rs_core::permissions::message_signer(message).expect("fixture record is signed")
}

#[allow(dead_code)]
fn module_uri() -> &'static str {
    PERMISSIONS_MODULE_URI
}

struct NoProcessor;

impl StoreDwnProcessor for NoProcessor {
    fn process<'a>(
        &'a self,
        _tenant: &'a str,
        _message: Value,
        _data: Option<Vec<u8>>,
    ) -> StoreFuture<'a, Result<dwn_rs_core::Response<Reply>, StoreError>> {
        Box::pin(async move { panic!("no-store artifacts must not be dispatched") })
    }
}

#[tokio::test]
async fn rust_permission_records_match_the_typescript_fixture() {
    use dwn_rs_core::descriptors::MessageDescriptor;

    let mut public = BTreeMap::new();
    let key_id = format!("{OWNER}#key1");
    let (private, verification) = ed25519_key(1, &key_id);
    public.insert(key_id.clone(), verification);
    let signer = Arc::new(MapSigner {
        signers: BTreeMap::from([(
            OWNER.to_string(),
            PrivateJwkSigner::new(key_id, Algorithm::EdDSA, private),
        )]),
    });
    let backend = Arc::new(NativePermissionBackend::new(Arc::new(NoProcessor), signer));
    let api = PermissionsApi::with_clock(backend, Arc::new(|| at("2025-01-01T00:10:00Z")));

    let request = api
        .create_request(CreateRequestParams {
            store: false,
            author: OWNER.to_string(),
            description: Some("read notes".to_string()),
            scope: Some(scope()),
            delegated: false,
        })
        .await
        .unwrap();
    let grant = api
        .create_grant(CreateGrantParams {
            store: false,
            request_id: Some(request.request.id.clone()),
            author: OWNER.to_string(),
            description: Some("read notes".to_string()),
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: DELEGATE.to_string(),
            scope: scope(),
            delegated: true,
            connect_session: None,
        })
        .await
        .unwrap();
    let revocation = api
        .create_revocation(CreateRevocationParams {
            store: false,
            author: OWNER.to_string(),
            grant: grant.grant.clone(),
            description: Some("revoked".to_string()),
            grantee_did: None,
            permission_grant_id: None,
        })
        .await
        .unwrap();

    let cases = [
        ("rust-request", "request", &request.message),
        ("rust-grant", "grant", &grant.message),
        ("rust-revocation", "revocation", &revocation.message),
    ];
    let cases: Vec<Value> = cases
        .into_iter()
        .map(|(id, kind, record)| {
            let message = record.to_message().unwrap();
            json!({
                "id": id,
                "permissionKind": kind,
                "recordId": record.record_id,
                "descriptorCid": message.descriptor.cid().to_string(),
                "messageCid": message.cid().unwrap().to_string(),
                "message": record.message,
            })
        })
        .collect();
    let fixture = json!({
        "schemaVersion": 1,
        "oracle": "rust",
        "source": {
            "repository": "enboxorg/enbox-rust-core",
            "tool": "crates/dwn-rs-agent/tests/permissions_dwn.rs",
            "generator": "BLESS_PERMISSIONS_FIXTURES=1",
        },
        "cases": cases,
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/permissions-records-rust-to-ts.json"
    );
    if std::env::var("BLESS_PERMISSIONS_FIXTURES").as_deref() == Ok("1") {
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap()),
        )
        .unwrap();
        return;
    }
    let checked_in: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(fixture, checked_in);
}

#[tokio::test]
// Covers: DWN-AUTH-003, DWN-AUTH-007
async fn delegated_revocation_preserves_the_signing_grantee_and_invocation() {
    let (api, _, _) = setup().await;
    let original = api
        .create_grant(CreateGrantParams {
            store: true,
            request_id: None,
            author: OWNER.to_string(),
            description: None,
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: DELEGATE.to_string(),
            scope: scope(),
            delegated: true,
            connect_session: None,
        })
        .await
        .unwrap();

    let delegation = api
        .create_grant(CreateGrantParams {
            store: true,
            request_id: None,
            author: OWNER.to_string(),
            description: None,
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: DELEGATE.to_string(),
            scope: PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: PERMISSIONS_MODULE_URI.to_string(),
                selector: None,
            }),
            delegated: true,
            connect_session: None,
        })
        .await
        .unwrap();

    let revocation = api
        .create_revocation(CreateRevocationParams {
            store: true,
            author: OWNER.to_string(),
            grant: original.grant.clone(),
            description: Some("delegate revokes".to_string()),
            grantee_did: Some(DELEGATE.to_string()),
            permission_grant_id: Some(delegation.grant.id.clone()),
        })
        .await
        .expect("delegated revocation admitted");
    use dwn_rs_core::descriptors::HasPermissionGrantInvocation;

    let message = revocation.message.to_message().unwrap();
    assert_eq!(message_signer(&message), DELEGATE);
    assert_eq!(
        message.descriptor.permission_grant_invocation(),
        dwn_rs_core::auth::jws::PermissionGrantInvocation::Single(delegation.grant.id.clone())
    );

    assert!(api
        .is_grant_revoked(IsGrantRevokedParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grant_record_id: original.grant.id,
            remote: false,
        })
        .await
        .unwrap());
}

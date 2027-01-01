//! Connect session lifecycle against a real local DWN.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::{DateTime, Utc};
use dwn_rs_agent::agent::{
    AgentDidNetwork, AgentDidSigner, AgentIdentityFuture, DeterministicDidJwkProvider,
    DidResolution, IdentityVault, MemorySecretStore, PortableDid, ResolvedAgentDid,
};
use dwn_rs_agent::auth::native_remote_grants::NativeRemoteGrantSource;
use dwn_rs_agent::auth::{
    read_persisted_session, read_revocation_retry_entries, AuthManager, AuthManagerOptions,
    AuthState, CompleteConnectOptions, DisconnectOptions, IdentityDiscovery, MemoryStorage,
    RemoteGrantFetchRequest, RemoteGrantImportRequest, RemoteGrantSource,
};
use dwn_rs_agent::connect::status::{ConnectionCheckOptions, ConnectionState};
use dwn_rs_agent::connect::types::{ConnectRequest, ConnectResponse};
use dwn_rs_agent::delegate_decryption::DelegateDecryptionKeyCache;
use dwn_rs_agent::dwn::{
    DwnEndpointError, DwnFuture, DwnRequest, DwnResponse, DwnTransportError, RemoteDwnTransport,
};
use dwn_rs_agent::permissions::{
    DataEncodedRecord, FetchGrantsParams, NativePermissionBackend, PermissionFuture,
    PermissionGrantEntry, PermissionRecordSigner, PermissionsApi, PermissionsError,
};
use dwn_rs_agent::stores::{
    AgentDataStore, InMemoryDidStore, InMemoryIdentityStore, InMemoryKeyStore,
};
use dwn_rs_agent::stores::{StoreDwnProcessor, StoreError, StoreFuture};
use dwn_rs_core::auth::jws::Algorithm;
use dwn_rs_core::auth::{ed25519_jwk, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::auth::{Authorization, Jws};
use dwn_rs_core::descriptors::records::{entry_id, WriteDescriptor};
use dwn_rs_core::descriptors::MessageDescriptor;
use dwn_rs_core::fields::WriteFields;
use dwn_rs_core::interfaces::messages::modules::Definition;
use dwn_rs_core::permissions::{
    parse_permission_grant_record, ConnectSessionMetadata, ConnectSessionTransport,
    PermissionGrantData, PermissionScope, RecordsMethod, RecordsScope, PERMISSIONS_GRANT_PATH,
    PERMISSIONS_MODULE_URI, PERMISSIONS_REVOCATION_PATH,
};
use dwn_rs_core::replies::Status;
use dwn_rs_core::{Descriptor, Fields, Message, Reply};
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_jws::JwsPayload;

const OWNER: &str = "did:example:owner";
const DELEGATE: &str = "did:example:delegate";
const MODULE: &str = "https://example.com/notes";

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn ed25519_pair(seed: u8, key_id: &str) -> (ssi_jwk::JWK, ssi_jwk::JWK) {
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

impl MapSigner {
    async fn sign_did(&self, did: &str, payload: Vec<u8>) -> Result<Jws, String> {
        let signer = self
            .signers
            .get(did)
            .ok_or_else(|| format!("no signer for {did}"))?;
        Jws::create(&BytesPayload(payload), std::slice::from_ref(signer))
            .await
            .map_err(|error| error.to_string())
    }
}

impl PermissionRecordSigner for MapSigner {
    fn sign<'a>(&'a self, did: &'a str, payload: Vec<u8>) -> PermissionFuture<'a, Jws> {
        Box::pin(async move {
            self.sign_did(did, payload)
                .await
                .map_err(|detail| PermissionsError::Backend {
                    operation: "sign",
                    detail,
                })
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

async fn install_module(
    processor: &Arc<dyn StoreDwnProcessor>,
    signer: &Arc<MapSigner>,
    tenant: &str,
    definition: Definition,
) {
    use dwn_rs_core::descriptors::ModulesConfigureDescriptor;

    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: at("2025-01-01T00:00:00Z"),
        definition,
        permission_grant_id: None,
    };
    let payload = serde_json::to_vec(&json!({
        "descriptorCid": descriptor.cid().to_string(),
    }))
    .unwrap();
    let signature = signer.sign_did(tenant, payload).await.unwrap();
    let message = json!({
        "descriptor": serde_json::to_value(&descriptor).unwrap(),
        "authorization": { "signature": signature },
    });
    let response = processor.process(tenant, message, None).await.unwrap();
    assert_eq!(response.status.code, 202, "{}", response.status.detail);
}

struct Fixture {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<MapSigner>,
}

async fn fixture() -> Fixture {
    let mut public = BTreeMap::new();
    let mut signers = BTreeMap::new();
    for (seed, did) in [(1_u8, OWNER), (2, DELEGATE)] {
        let key_id = format!("{did}#key1");
        let (private, verification) = ed25519_pair(seed, &key_id);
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
        install_module(
            &processor,
            &signer,
            tenant,
            dwn_rs_core::permissions::permissions_module_definition(),
        )
        .await;
    }
    Fixture { processor, signer }
}

fn session_metadata() -> ConnectSessionMetadata {
    ConnectSessionMetadata {
        id: "session-1".to_string(),
        application_id: None,
        app_name: Some("Test App".to_string()),
        app_icon: None,
        origin: None,
        user_agent: None,
        platform: None,
        language: None,
        languages: None,
        timezone: None,
        transport: Some(ConnectSessionTransport::PostMessage),
        created_at: at("2025-01-01T00:00:00Z"),
        expires_at: at("2025-01-01T01:00:00Z"),
    }
}

async fn owner_signed_grant(signer: &MapSigner) -> (Value, Vec<u8>) {
    let data = serde_json::to_vec(&PermissionGrantData {
        date_expires: at("2025-01-01T01:00:00Z"),
        scope: PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Read,
            module: MODULE.to_string(),
            selector: None,
        }),
        description: None,
        request_id: None,
        delegated: Some(true),
        conditions: None,
        connect_session: Some(session_metadata()),
    })
    .unwrap();
    let descriptor = WriteDescriptor {
        module: PERMISSIONS_MODULE_URI.to_string(),
        module_path: PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(DELEGATE.to_string()),
        schema: None,
        tags: Some(dwn_rs_core::MapValue::from([(
            "module".to_string(),
            dwn_rs_core::Value::String(MODULE.to_string()),
        )])),
        parent_id: None,
        data_cid: dwn_rs_core::cid::generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        date_created: at("2025-01-01T00:00:00Z"),
        message_timestamp: at("2025-01-01T00:00:00Z"),
        published: None,
        date_published: None,
        data_format: "application/json".to_string(),
        permission_grant_id: None,
        squash: None,
    };
    let record_id = entry_id(OWNER, &descriptor).unwrap();
    let context_id = record_id.clone();
    let descriptor_cid = descriptor.cid().to_string();
    let payload = serde_json::to_vec(&json!({
        "descriptorCid": descriptor_cid,
        "recordId": record_id,
        "contextId": context_id,
    }))
    .unwrap();
    let signature = signer.sign_did(OWNER, payload).await.unwrap();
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
    (serde_json::to_value(&message).unwrap(), data)
}

#[tokio::test]
// Covers: DWN-AUTH-006
async fn countersigned_foreign_grant_is_admitted_in_delegate_partition() {
    let fixture = fixture().await;
    let (mut message, data) = owner_signed_grant(&fixture.signer).await;

    // Counter-sign as the delegate tenant owner over the descriptor CID.
    let descriptor_cid: String = {
        let parsed: Message<Descriptor> = serde_json::from_value(message.clone()).unwrap();
        parsed.descriptor.cid().to_string()
    };
    let countersignature = fixture
        .signer
        .sign_did(
            DELEGATE,
            serde_json::to_vec(&json!({ "descriptorCid": descriptor_cid })).unwrap(),
        )
        .await
        .unwrap();
    message["authorization"]["ownerSignature"] = serde_json::to_value(countersignature).unwrap();

    let response = fixture
        .processor
        .process(DELEGATE, message.clone(), Some(data.clone()))
        .await
        .unwrap();
    assert_eq!(
        response.status.code, 202,
        "delegate admission: {} {}",
        response.status.code, response.status.detail
    );

    // The delegate countersignature names a different owner than the tenant.
    let owner_response = fixture
        .processor
        .process(OWNER, message, Some(data))
        .await
        .unwrap();
    assert_eq!(
        owner_response.status.code, 401,
        "owner admission: {} {}",
        owner_response.status.code, owner_response.status.detail
    );
    assert!(
        owner_response
            .status
            .detail
            .contains("RecordsWriteOwnerAndTenantMismatch"),
        "owner admission detail: {}",
        owner_response.status.detail
    );
}

async fn descriptor_cid(message: &Value) -> String {
    let parsed: Message<Descriptor> = serde_json::from_value(message.clone()).unwrap();
    parsed.descriptor.cid().to_string()
}

async fn countersign_as(
    signer: &MapSigner,
    message: &mut Value,
    did: &str,
    descriptor_cid: String,
) {
    let countersignature = signer
        .sign_did(
            did,
            serde_json::to_vec(&json!({ "descriptorCid": descriptor_cid })).unwrap(),
        )
        .await
        .unwrap();
    message["authorization"]["ownerSignature"] = serde_json::to_value(countersignature).unwrap();
}

#[tokio::test]
// Covers: DWN-AUTH-006
async fn owner_countersignature_bypass_requires_verified_tenant_countersignature() {
    let fixture = fixture().await;

    // Countersigned by a non-tenant DID is refused in the delegate partition.
    let (mut non_tenant, data) = owner_signed_grant(&fixture.signer).await;
    let cid = descriptor_cid(&non_tenant).await;
    countersign_as(&fixture.signer, &mut non_tenant, OWNER, cid).await;
    let response = fixture
        .processor
        .process(DELEGATE, non_tenant, Some(data))
        .await
        .unwrap();
    assert!(
        response.status.code >= 400,
        "owner countersignature by non-tenant must be refused, got {} {}",
        response.status.code,
        response.status.detail
    );

    // Tenant countersignature over another descriptor CID is refused.
    let (mut wrong_cid, data) = owner_signed_grant(&fixture.signer).await;
    let other_cid = "bafyreidescriptorcidfromanothermessage".to_string();
    assert_ne!(other_cid, descriptor_cid(&wrong_cid).await);
    countersign_as(&fixture.signer, &mut wrong_cid, DELEGATE, other_cid).await;
    let response = fixture
        .processor
        .process(DELEGATE, wrong_cid, Some(data))
        .await
        .unwrap();
    assert!(
        response.status.code >= 400,
        "owner countersignature over another descriptor must be refused, got {} {}",
        response.status.code,
        response.status.detail
    );

    // Invalid tenant countersignature bytes are refused.
    let (mut invalid_signature, data) = owner_signed_grant(&fixture.signer).await;
    let cid = descriptor_cid(&invalid_signature).await;
    countersign_as(&fixture.signer, &mut invalid_signature, DELEGATE, cid).await;
    invalid_signature["authorization"]["ownerSignature"]["signatures"][0]["signature"] =
        json!(base64url.encode([0u8; 64]));
    let response = fixture
        .processor
        .process(DELEGATE, invalid_signature, Some(data))
        .await
        .unwrap();
    assert!(
        response.status.code >= 400,
        "invalid owner countersignature must be refused, got {} {}",
        response.status.code,
        response.status.detail
    );

    // An owner-authored write without any countersignature is unchanged:
    // accepted in the owner tenant and refused in the delegate tenant.
    let (plain, plain_data) = owner_signed_grant(&fixture.signer).await;
    let owner_response = fixture
        .processor
        .process(OWNER, plain.clone(), Some(plain_data.clone()))
        .await
        .unwrap();
    assert_eq!(
        owner_response.status.code, 202,
        "owner-authored write in owner tenant: {} {}",
        owner_response.status.code, owner_response.status.detail
    );
    let delegate_response = fixture
        .processor
        .process(DELEGATE, plain, Some(plain_data))
        .await
        .unwrap();
    assert!(
        delegate_response.status.code >= 400,
        "owner-authored write in delegate tenant must stay refused, got {} {}",
        delegate_response.status.code,
        delegate_response.status.detail
    );
}

struct SourceFixture {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<MapSigner>,
    permissions: Arc<PermissionsApi>,
    source: Arc<NativeRemoteGrantSource>,
}

async fn source_fixture() -> SourceFixture {
    let processor_node = Arc::new(
        SqliteNativeDwn::open_in_memory(StaticPublicKeyResolver::new({
            let mut public = BTreeMap::new();
            for (seed, did) in [(1_u8, OWNER), (2, DELEGATE)] {
                let key_id = format!("{did}#key1");
                let (_, verification) = ed25519_pair(seed, &key_id);
                public.insert(key_id, verification);
            }
            public
        }))
        .await
        .expect("DWN opens"),
    );
    let mut signers = BTreeMap::new();
    for (seed, did) in [(1_u8, OWNER), (2, DELEGATE)] {
        let key_id = format!("{did}#key1");
        let (private, _) = ed25519_pair(seed, &key_id);
        signers.insert(
            did.to_string(),
            PrivateJwkSigner::new(key_id, Algorithm::EdDSA, private),
        );
    }
    let signer = Arc::new(MapSigner { signers });
    let processor: Arc<dyn StoreDwnProcessor> = Arc::new(NodeProcessor(processor_node));
    for tenant in [OWNER, DELEGATE] {
        install_module(
            &processor,
            &signer,
            tenant,
            dwn_rs_core::permissions::permissions_module_definition(),
        )
        .await;
    }
    build_source(processor, signer)
}

fn build_source(processor: Arc<dyn StoreDwnProcessor>, signer: Arc<MapSigner>) -> SourceFixture {
    let backend = Arc::new(NativePermissionBackend::new(
        processor.clone(),
        signer.clone(),
    ));
    let permissions = Arc::new(PermissionsApi::with_clock(
        backend,
        Arc::new(|| at("2025-01-01T00:10:00Z")),
    ));
    let source = Arc::new(NativeRemoteGrantSource::new(
        permissions.clone(),
        processor.clone(),
        signer.clone(),
    ));
    SourceFixture {
        processor,
        signer,
        permissions,
        source,
    }
}

async fn grant_entry(signer: &MapSigner) -> PermissionGrantEntry {
    let (mut message, data) = owner_signed_grant(signer).await;
    message["encodedData"] = json!(base64url.encode(&data));
    let parsed: Message<Descriptor> = serde_json::from_value(message.clone()).unwrap();
    let grant = parse_permission_grant_record(&parsed, OWNER).unwrap();
    let record_id = message["recordId"].as_str().unwrap().to_string();
    PermissionGrantEntry {
        grant,
        message: DataEncodedRecord { record_id, message },
    }
}

#[tokio::test]
// Covers: DWN-AUTH-006, ENBOX-CONNECT-008
async fn native_remote_grant_source_imports_into_delegate_then_owner_partitions() {
    let fixture = source_fixture().await;
    let entry = grant_entry(&fixture.signer).await;
    let request = RemoteGrantImportRequest {
        connected_did: OWNER.to_string(),
        delegate_did: DELEGATE.to_string(),
        grants: vec![entry.clone()],
    };
    let imported = fixture.source.import_grants(request.clone()).await.unwrap();
    assert_eq!(imported.len(), 1);

    let local = fixture
        .source
        .fetch_local_grants(RemoteGrantFetchRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            check_revoked: true,
        })
        .await
        .unwrap();
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].grant.id, entry.grant.id);

    let owner_grants = fixture
        .permissions
        .fetch_grants(FetchGrantsParams {
            author: OWNER.to_string(),
            target: OWNER.to_string(),
            grantor: Some(OWNER.to_string()),
            grantee: Some(DELEGATE.to_string()),
            module: None,
            remote: false,
            check_revoked: false,
        })
        .await
        .unwrap();
    assert_eq!(owner_grants.len(), 1);
    assert_eq!(owner_grants[0].grant.id, entry.grant.id);

    // Re-import is idempotent: both 409s count as success.
    let reimported = fixture.source.import_grants(request).await.unwrap();
    assert_eq!(reimported.len(), 1);
}

struct FailingOwnerProcessor {
    inner: Arc<dyn StoreDwnProcessor>,
}

impl StoreDwnProcessor for FailingOwnerProcessor {
    fn process<'a>(
        &'a self,
        tenant: &'a str,
        message: Value,
        data: Option<Vec<u8>>,
    ) -> StoreFuture<'a, Result<dwn_rs_core::Response<Reply>, StoreError>> {
        if tenant == OWNER {
            return Box::pin(async {
                Err(StoreError::Client("injected owner failure".to_string()))
            });
        }
        self.inner.process(tenant, message, data)
    }
}

#[tokio::test]
// Covers: DWN-AUTH-006
async fn native_remote_grant_source_leaves_admitted_grants_when_owner_partition_fails() {
    let base = source_fixture().await;
    let failing: Arc<dyn StoreDwnProcessor> = Arc::new(FailingOwnerProcessor {
        inner: base.processor.clone(),
    });
    let fixture = build_source(failing, base.signer.clone());
    let entry = grant_entry(&base.signer).await;
    let error = fixture
        .source
        .import_grants(RemoteGrantImportRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            grants: vec![entry],
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "ConnectGrantImportFailed");
    assert!(error
        .to_string()
        .contains("owner partition admission failed"));

    // The delegate-partition grant was admitted and is left in place.
    let local = base
        .source
        .fetch_local_grants(RemoteGrantFetchRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            check_revoked: true,
        })
        .await
        .unwrap();
    assert_eq!(local.len(), 1);
}

struct RevokedGrantBackend {
    grants: Vec<dwn_rs_agent::permissions::DataEncodedRecord>,
    revoked: Vec<String>,
}

impl dwn_rs_agent::permissions::PermissionRecordBackend for RevokedGrantBackend {
    fn query<'a>(
        &'a self,
        _request: dwn_rs_agent::permissions::PermissionQuery,
    ) -> PermissionFuture<'a, Vec<dwn_rs_agent::permissions::DataEncodedRecord>> {
        Box::pin(async move { Ok(self.grants.clone()) })
    }

    fn read<'a>(
        &'a self,
        request: dwn_rs_agent::permissions::PermissionRecordRead,
    ) -> PermissionFuture<'a, Option<dwn_rs_agent::permissions::DataEncodedRecord>> {
        let revoked = request
            .filter
            .parent_id
            .is_some_and(|id| self.revoked.iter().any(|entry| entry == &id));
        Box::pin(async move {
            Ok(revoked.then(|| DataEncodedRecord {
                record_id: "revocation".to_string(),
                message: json!({}),
            }))
        })
    }

    fn write<'a>(
        &'a self,
        _request: dwn_rs_agent::permissions::PermissionWrite,
    ) -> PermissionFuture<'a, dwn_rs_agent::permissions::PermissionWriteOutcome> {
        Box::pin(async {
            Err(PermissionsError::Backend {
                operation: "write",
                detail: "read-only test backend".to_string(),
            })
        })
    }
}

#[tokio::test]
// Covers: ENBOX-CONNECT-008
async fn native_remote_grant_source_local_grants_exclude_revoked() {
    let base = source_fixture().await;
    let entry = grant_entry(&base.signer).await;
    let backend = Arc::new(RevokedGrantBackend {
        grants: vec![entry.message.clone()],
        revoked: vec![entry.grant.id.clone()],
    });
    let permissions = Arc::new(PermissionsApi::new(backend));
    let source = NativeRemoteGrantSource::new(
        permissions.clone(),
        base.processor.clone(),
        base.signer.clone(),
    );
    let local = source
        .fetch_local_grants(RemoteGrantFetchRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            check_revoked: true,
        })
        .await
        .unwrap();
    assert!(local.is_empty());

    let unfiltered = source
        .fetch_local_grants(RemoteGrantFetchRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            check_revoked: false,
        })
        .await
        .unwrap();
    assert_eq!(unfiltered.len(), 1);
    assert_eq!(unfiltered[0].grant.id, entry.grant.id);
}

#[tokio::test]
// Covers: DWN-AUTH-006
async fn native_remote_grant_source_refuses_forged_grant_without_admission() {
    let fixture = source_fixture().await;
    let entry = grant_entry(&fixture.signer).await;
    let mut forged = entry.message.message.clone();
    forged["authorization"]["signature"]["signatures"][0]["signature"] =
        json!(base64url.encode([9u8; 64]));
    let parsed: Message<Descriptor> = serde_json::from_value(forged.clone()).unwrap();
    let grant = parse_permission_grant_record(&parsed, OWNER).unwrap();
    let forged_entry = PermissionGrantEntry {
        grant,
        message: DataEncodedRecord {
            record_id: entry.message.record_id.clone(),
            message: forged,
        },
    };
    let error = fixture
        .source
        .import_grants(RemoteGrantImportRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            grants: vec![forged_entry],
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "ConnectGrantImportFailed");
    let local = fixture
        .source
        .fetch_local_grants(RemoteGrantFetchRequest {
            connected_did: OWNER.to_string(),
            delegate_did: DELEGATE.to_string(),
            check_revoked: true,
        })
        .await
        .unwrap();
    assert!(local.is_empty());
}

struct ReadyNetwork;

impl AgentDidNetwork for ReadyNetwork {
    fn resolve<'a>(&'a self, did_uri: &'a str) -> AgentIdentityFuture<'a, DidResolution> {
        Box::pin(async move {
            Ok(DidResolution::Found(Box::new(ResolvedAgentDid {
                document: serde_json::from_value(json!({
                    "id": did_uri,
                    "service": [{
                        "id": format!("{did_uri}#dwn"),
                        "type": "DecentralizedWebNode",
                        "serviceEndpoint": ["https://dwn.example"],
                    }],
                }))
                .unwrap(),
                sequence: 1,
                types: None,
            })))
        })
    }

    fn publish<'a>(
        &'a self,
        _document: &'a ssi_dids_core::Document,
        _types: &'a [u64],
        _sequence: u64,
        _signer: &'a dyn AgentDidSigner,
    ) -> AgentIdentityFuture<'a, u64> {
        Box::pin(async move { Ok(1) })
    }
}

fn decode_did_jwk(did: &str) -> ssi_jwk::JWK {
    let encoded = did.strip_prefix("did:jwk:").expect("did:jwk");
    let bytes = base64url.decode(encoded).expect("did:jwk payload");
    serde_json::from_slice(&bytes).expect("did:jwk JWK")
}

fn protected_kid(message: &Value) -> String {
    let protected = message["authorization"]["signature"]["signatures"][0]["protected"]
        .as_str()
        .expect("protected header");
    let header: Value = serde_json::from_slice(&base64url.decode(protected).unwrap()).unwrap();
    header["kid"].as_str().unwrap().to_string()
}

#[derive(Clone, Debug)]
struct RecordedOwnerRequest {
    endpoint: String,
    tenant: String,
    message: Value,
    has_data: bool,
}

struct RecordingOwnerTransport {
    endpoints: Vec<String>,
    requests: Mutex<Vec<RecordedOwnerRequest>>,
}

impl RecordingOwnerTransport {
    fn new() -> Self {
        Self {
            endpoints: vec![
                "https://owner-a.example".to_string(),
                "https://owner-b.example".to_string(),
            ],
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<RecordedOwnerRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl RemoteDwnTransport for RecordingOwnerTransport {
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
        self.requests.lock().unwrap().push(RecordedOwnerRequest {
            endpoint: endpoint.to_string(),
            tenant: request.tenant.clone(),
            message: request.message.clone(),
            has_data: request.data.is_some(),
        });
        Box::pin(async { Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({}))) })
    }
}

#[tokio::test]
// Covers: ENBOX-CONNECT-008, ENBOX-CONNECT-009, ENBOX-CONNECT-011, DWN-AUTH-006
async fn completes_a_typescript_connect_response_in_rust() {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/interop/connect-session.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let request: ConnectRequest = serde_json::from_value(fixture["request"].clone()).unwrap();
    let response: ConnectResponse = serde_json::from_value(fixture["response"].clone()).unwrap();
    let provider_did = response.provider_did.clone();
    let delegate_did = response.delegate_did.clone();
    let grant_id = response.session_revocations[0].grant_id.clone();
    let revocation_grant_id = response.session_revocations[0].revocation_grant_id.clone();
    let provider_kid = protected_kid(&response.delegate_grants[0]);
    let provider_public = decode_did_jwk(&provider_did);

    let portable_value = fixture["response"]["delegatePortableDid"].clone();
    let portable: PortableDid = serde_json::from_value(portable_value.clone()).unwrap();
    let delegate_kid = portable_value["document"]["verificationMethod"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let delegate_ed = portable_value["privateKeys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["crv"] == "Ed25519")
        .unwrap()
        .clone();
    let _ = portable;
    let (delegate_public_jwk, delegate_private_jwk) = {
        let x = delegate_ed["x"].as_str().unwrap();
        let d = delegate_ed["d"].as_str().unwrap();
        (
            ed25519_jwk(x, None, Some(&delegate_kid)).unwrap(),
            ed25519_jwk(x, Some(d), Some(&delegate_kid)).unwrap(),
        )
    };

    let mut public = BTreeMap::new();
    public.insert(provider_kid.clone(), provider_public);
    public.insert(delegate_kid.clone(), delegate_public_jwk);
    let node = Arc::new(
        SqliteNativeDwn::open_in_memory(StaticPublicKeyResolver::new(public))
            .await
            .expect("DWN opens"),
    );
    let processor: Arc<dyn StoreDwnProcessor> = Arc::new(NodeProcessor(node));
    let mut signers = BTreeMap::new();
    signers.insert(
        delegate_did.clone(),
        PrivateJwkSigner::new(delegate_kid.clone(), Algorithm::EdDSA, delegate_private_jwk),
    );
    let signer = Arc::new(MapSigner { signers });
    let backend = Arc::new(NativePermissionBackend::new(
        processor.clone(),
        signer.clone(),
    ));
    let permissions = Arc::new(PermissionsApi::with_clock(
        backend,
        Arc::new(|| at("2025-01-01T00:30:00Z")),
    ));
    let source = Arc::new(NativeRemoteGrantSource::new(
        permissions.clone(),
        processor.clone(),
        signer.clone(),
    ));

    let vault = IdentityVault::with_did_network(
        Arc::new(MemorySecretStore::default()),
        Arc::new(DeterministicDidJwkProvider::default()),
        1,
        Arc::new(ReadyNetwork),
    );
    let initialization = vault
        .initialize("password", None, Vec::new())
        .await
        .unwrap();
    let tenant = initialization.portable_did.uri;
    let vault = Arc::new(vault);
    let storage = Arc::new(MemoryStorage::new());
    let identities = Arc::new(InMemoryIdentityStore::default());
    let dids = Arc::new(InMemoryDidStore::default());
    let keys = Arc::new(InMemoryKeyStore::default());
    let transport = Arc::new(RecordingOwnerTransport::new());
    let mut options = AuthManagerOptions::new(
        vault,
        storage.clone(),
        IdentityDiscovery::new(identities.clone(), dids.clone(), keys.clone()),
    );
    options.remote_grant_source = Some(source);
    options.remote_dwn_transport = Some(transport.clone());
    options.delegate_key_cleaner =
        Some(Arc::new(DelegateDecryptionKeyCache::new(Arc::new(|| {
            at("2025-01-01T00:30:00Z")
        }))));
    options.clock = Some(Arc::new(|| at("2025-01-01T00:30:00Z")));
    options.session_runtime.permissions = Some(permissions.clone());
    let manager = AuthManager::create(options).await.unwrap();

    let pending = manager.begin_connect().unwrap();
    let session = manager
        .complete_connect(
            pending,
            &request,
            response,
            None,
            CompleteConnectOptions::with_password("password"),
        )
        .await
        .unwrap();
    assert_eq!(session.did(), provider_did);
    assert_eq!(session.delegate_did(), Some(delegate_did.as_str()));

    let owner_grants = permissions
        .fetch_grants(FetchGrantsParams {
            author: delegate_did.clone(),
            target: provider_did.clone(),
            grantor: Some(provider_did.clone()),
            grantee: Some(delegate_did.clone()),
            module: None,
            remote: false,
            check_revoked: false,
        })
        .await
        .unwrap();
    assert_eq!(owner_grants.len(), 2);
    let delegate_grants = permissions
        .fetch_grants(FetchGrantsParams {
            author: delegate_did.clone(),
            target: delegate_did.clone(),
            grantor: Some(provider_did.clone()),
            grantee: Some(delegate_did.clone()),
            module: None,
            remote: false,
            check_revoked: false,
        })
        .await
        .unwrap();
    assert_eq!(delegate_grants.len(), 2);

    let check = manager
        .check_connection(ConnectionCheckOptions::default())
        .await
        .unwrap();
    assert_eq!(check.status.state, ConnectionState::Active);

    let key_curves = |jwks: Vec<ssi_jwk::JWK>| -> BTreeSet<String> {
        jwks.iter()
            .map(|jwk| {
                serde_json::to_value(jwk).unwrap()["crv"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    };
    assert_eq!(
        key_curves(keys.list(Some(&tenant)).await.unwrap()),
        BTreeSet::from(["Ed25519".to_string(), "X25519".to_string()])
    );

    manager
        .disconnect(DisconnectOptions::default())
        .await
        .unwrap();

    assert_eq!(manager.state(), AuthState::Unlocked);
    assert!(manager.session().is_none());
    assert!(read_persisted_session(storage.as_ref())
        .await
        .unwrap()
        .is_none());
    assert!(read_revocation_retry_entries(storage.as_ref())
        .await
        .unwrap()
        .is_empty());
    assert!(keys.list(Some(&tenant)).await.unwrap().is_empty());
    assert!(identities
        .get(Some(&tenant), &delegate_did, false)
        .await
        .unwrap()
        .is_none());
    assert!(manager.pending_sync_actions().iter().any(|action| matches!(
        action,
        dwn_rs_agent::auth::PendingSyncAction::RemoveIdentity {
            connected_did,
            delegate_did: removed,
        } if connected_did == &provider_did && removed == &delegate_did
    )));

    let requests = transport.requests();
    assert_eq!(requests.len(), 4);
    assert!(requests.iter().all(|request| {
        request.tenant == provider_did
            && request.has_data
            && request.endpoint.starts_with("https://owner-")
    }));
    assert_eq!(
        requests
            .iter()
            .map(|request| request.endpoint.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["https://owner-a.example", "https://owner-b.example"])
    );
    let first_revocation = requests
        .iter()
        .position(|request| {
            request.message["descriptor"]["modulePath"] == json!(PERMISSIONS_REVOCATION_PATH)
        })
        .unwrap();
    assert_eq!(first_revocation, 2);
    assert!(requests[..first_revocation].iter().all(|request| {
        request.message["recordId"] == json!(revocation_grant_id)
            && request.message["descriptor"]["modulePath"] == json!(PERMISSIONS_GRANT_PATH)
    }));
    assert!(requests[first_revocation..].iter().all(|request| {
        request.message["descriptor"]["modulePath"] == json!(PERMISSIONS_REVOCATION_PATH)
            && request.message["descriptor"]["parentId"] == json!(grant_id)
    }));
}

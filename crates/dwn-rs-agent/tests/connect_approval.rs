//! Connect approval ceremony against real DWN admission.

#[path = "common/connect_relay.rs"]
mod connect_relay_support;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use connect_relay_support::{
    FakeRelay, FAKE_CONNECT_SERVER_URL, FAST_POLL_INTERVAL, GENEROUS_TIMEOUT,
};
use dwn_rs_agent::agent::{
    AgentClock, AgentKeyManager, DidMetadata, MemoryKeyManager, PortableDid,
};
use dwn_rs_agent::auth::setup::inject_module_encryption;
use dwn_rs_agent::connect::approval::{
    ConnectApprovalApi, ExecuteConnectApprovalParams, MintedConnectDelegate,
};
use dwn_rs_agent::connect::client::{
    ConnectClient, ConnectClientError, ConnectClientParams, ConnectResult,
};
use dwn_rs_agent::connect::envelope::{
    now_unix_seconds, open_request, open_response, ConnectRequestDecryption, ExpectedResponse,
};
use dwn_rs_agent::connect::jwt::JwtSigner;
use dwn_rs_agent::connect::provider::ConnectProvider;
use dwn_rs_agent::connect::sas::{create_verification_handshake, VerificationSymbol};
use dwn_rs_agent::connect::transport::relay::{
    fetch_relay_request, poll_relay_complete, post_relay_handshake, post_relay_response,
    RelayClientTransport,
};
use dwn_rs_agent::connect::transport::WalletUriHandoff;
use dwn_rs_agent::connect::types::{
    ConnectClientMetadata, ConnectPermissionRequest, ConnectRequest, ConnectRequestType,
    ConnectResponse, ReplyDescriptor, X25519PrivateJwk, X25519PublicJwk,
};
use dwn_rs_agent::connect::uri::parse_wallet_connect_uri;
use dwn_rs_agent::permissions::{
    NativePermissionBackend, PermissionFuture, PermissionRecordSigner,
};
use dwn_rs_agent::stores::{
    StoreDwnProcessor, StoreDwnSigner, StoreError, StoreFuture, StoreSigningPayload,
};
use dwn_rs_core::auth::jws::Algorithm;
use dwn_rs_core::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::descriptors::modules::ModulesConfigureDescriptor;
use dwn_rs_core::descriptors::MessageDescriptor;
use dwn_rs_core::encryption::resolution::{parse_grant_key_payload, GrantKeyPayload};
use dwn_rs_core::encryption::{
    derive_private_key_bytes, x25519_hkdf_a256kw_unwrap, DerivationScheme, EncryptionEnvelope,
    WrappedGrantKeyEnvelope, ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI,
    ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
};
use dwn_rs_core::interfaces::messages::modules::{Definition, RuleSet, Type};
use dwn_rs_core::permissions::{
    ModulePath, PermissionGrantData, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
    PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI,
};
use dwn_rs_core::replies::Status;
use dwn_rs_core::Reply;
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;
use ssi_jws::JwsPayload;
use tokio::sync::Notify;

const OWNER: &str = "did:example:owner";
const OWNER_KEY: &str = "did:example:owner#key1";
const OWNER_ENC: &str = "did:example:owner#enc";
const MODULE: &str = "https://example.com/modules/notes";
const MODULE_B: &str = "https://example.com/modules/board";
const MODULE_A: &str = "https://example.com/modules/base";
const ENDPOINT_1: &str = "https://a.example";
const ENDPOINT_2: &str = "https://b.example";

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn ed25519_pair(seed: u8, key_id: &str) -> (JWK, JWK) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = base64url.encode(signing.verifying_key().as_bytes());
    let private = base64url.encode(signing.as_bytes());
    (
        ed25519_jwk(&public, Some(&private), Some(key_id)).unwrap(),
        ed25519_jwk(&public, None, Some(key_id)).unwrap(),
    )
}

fn owner_document() -> Document {
    let owner_enc = x25519_jwk_private(11, Some(OWNER_ENC));
    let public_jwk = owner_enc.to_public();
    let mut document = json!({ "id": OWNER });
    document["verificationMethod"] = json!([{
        "id": OWNER_ENC,
        "type": "JsonWebKey2020",
        "controller": OWNER,
        "publicKeyJwk": serde_json::to_value(&public_jwk).unwrap(),
    }]);
    document["keyAgreement"] = json!([OWNER_ENC]);
    serde_json::from_value(document).unwrap()
}

fn x25519_jwk_private(seed: u8, kid: Option<&str>) -> JWK {
    let secret = x25519_dalek::StaticSecret::from([seed; 32]);
    let public = x25519_dalek::PublicKey::from(&secret);
    let mut value = json!({
        "kty": "OKP",
        "crv": "X25519",
        "x": base64url.encode(public.as_bytes()),
        "d": base64url.encode(secret.to_bytes()),
    });
    if let Some(kid) = kid {
        value["kid"] = json!(kid);
    }
    serde_json::from_value(value).unwrap()
}

fn owner_portable_did() -> PortableDid {
    PortableDid {
        uri: OWNER.to_string(),
        document: owner_document(),
        metadata: DidMetadata {
            published: Some(false),
            extra: BTreeMap::new(),
        },
        private_keys: Some(vec![x25519_jwk_private(11, Some(OWNER_ENC))]),
    }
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
    async fn sign_did(&self, did: &str, payload: impl JwsPayload) -> Result<Jws, String> {
        let signer = self
            .signers
            .get(did)
            .ok_or_else(|| format!("no signer for {did}"))?;
        Jws::create(&payload, std::slice::from_ref(signer))
            .await
            .map_err(|error| error.to_string())
    }
}

impl StoreDwnSigner for MapSigner {
    fn sign<'a>(
        &'a self,
        tenant: &'a str,
        payload: StoreSigningPayload,
    ) -> StoreFuture<'a, Result<Jws, StoreError>> {
        Box::pin(async move {
            self.sign_did(tenant, payload)
                .await
                .map_err(StoreError::Client)
        })
    }
}

impl PermissionRecordSigner for MapSigner {
    fn sign<'a>(&'a self, did: &'a str, payload: Vec<u8>) -> PermissionFuture<'a, Jws> {
        Box::pin(async move {
            self.sign_did(did, BytesPayload(payload))
                .await
                .map_err(
                    |detail| dwn_rs_agent::permissions::PermissionsError::Backend {
                        operation: "sign",
                        detail,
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
                .process_message_with_data(tenant, message, data.map(Bytes::from))
                .await)
        })
    }
}

#[derive(Clone, Debug)]
struct LocalEvent {
    interface: String,
    method: String,
    module: String,
}

struct CountingProcessor {
    inner: Arc<dyn StoreDwnProcessor>,
    events: Arc<Mutex<Vec<LocalEvent>>>,
}

impl StoreDwnProcessor for CountingProcessor {
    fn process<'a>(
        &'a self,
        tenant: &'a str,
        message: Value,
        data: Option<Vec<u8>>,
    ) -> StoreFuture<'a, Result<dwn_rs_core::Response<Reply>, StoreError>> {
        let event = LocalEvent {
            interface: message["descriptor"]["interface"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            method: message["descriptor"]["method"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            module: message["descriptor"]["module"]
                .as_str()
                .or_else(|| message["descriptor"]["definition"]["module"].as_str())
                .unwrap_or_default()
                .to_string(),
        };
        let inner = self.inner.clone();
        let events = self.events.clone();
        Box::pin(async move {
            events.lock().unwrap().push(event);
            inner.process(tenant, message, data).await
        })
    }
}

async fn install_module(
    processor: &Arc<dyn StoreDwnProcessor>,
    signer: &Arc<MapSigner>,
    definition: Definition,
) {
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: at("2025-01-01T00:00:00Z"),
        definition,
        permission_grant_id: None,
    };
    let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
    let signature = signer.sign_did(OWNER, payload).await.unwrap();
    let message = json!({
        "descriptor": serde_json::to_value(&descriptor).unwrap(),
        "authorization": { "signature": signature },
    });
    let response = processor.process(OWNER, message, None).await.unwrap();
    assert_eq!(response.status.code, 202, "{}", response.status.detail);
}

fn advancing_clock() -> AgentClock {
    let counter = Arc::new(AtomicI64::new(0));
    let base: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
    Arc::new(move || {
        base + chrono::Duration::milliseconds(counter.fetch_add(1, Ordering::SeqCst) + 10)
    })
}

struct Fixture {
    owner: PortableDid,
    key_manager: Arc<MemoryKeyManager>,
    processor: Arc<CountingProcessor>,
    events: Arc<Mutex<Vec<LocalEvent>>>,
    signer: Arc<MapSigner>,
}

impl Fixture {
    fn api(&self, transport: Arc<dyn dwn_rs_agent::dwn::RemoteDwnTransport>) -> ConnectApprovalApi {
        let backend = Arc::new(NativePermissionBackend::new(
            self.processor.clone(),
            self.signer.clone(),
        ));
        ConnectApprovalApi::new(
            self.processor.clone(),
            self.signer.clone(),
            self.key_manager.clone(),
            backend,
        )
        .with_transport(transport)
        .with_clock(advancing_clock())
    }

    fn local_events(&self) -> Vec<LocalEvent> {
        self.events.lock().unwrap().clone()
    }
}

async fn fixture() -> Fixture {
    let (owner_private, owner_public) = ed25519_pair(1, OWNER_KEY);
    let mut public_keys = BTreeMap::new();
    public_keys.insert(OWNER_KEY.to_string(), owner_public);
    let mut signers = BTreeMap::new();
    signers.insert(
        OWNER.to_string(),
        PrivateJwkSigner::new(OWNER_KEY, Algorithm::EdDSA, owner_private),
    );
    let node = Arc::new(
        SqliteNativeDwn::open_in_memory(StaticPublicKeyResolver::new(public_keys))
            .await
            .expect("DWN opens"),
    );
    let raw_processor: Arc<dyn StoreDwnProcessor> = Arc::new(NodeProcessor(node));
    let signer = Arc::new(MapSigner { signers });
    install_module(
        &raw_processor,
        &signer,
        dwn_rs_core::permissions::permissions_module_definition(),
    )
    .await;
    let events = Arc::new(Mutex::new(Vec::new()));
    let processor = Arc::new(CountingProcessor {
        inner: raw_processor,
        events: events.clone(),
    });
    let key_manager = Arc::new(MemoryKeyManager::default());
    key_manager
        .import_private_jwk(x25519_jwk_private(11, Some(OWNER_ENC)))
        .await
        .unwrap();
    Fixture {
        owner: owner_portable_did(),
        key_manager,
        processor,
        events,
        signer,
    }
}

fn notes_definition(module: &str, encrypted: bool) -> Definition {
    Definition {
        module: module.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([(
            "note".to_string(),
            Type {
                schema: None,
                data_formats: Some(vec!["application/json".to_string()]),
                encryption_required: encrypted.then_some(true),
            },
        )]),
        structure: BTreeMap::from([("note".to_string(), RuleSet::default())]),
    }
}

fn read_scope(module: &str) -> PermissionScope {
    PermissionScope::Records(RecordsScope {
        module: module.to_string(),
        method: RecordsMethod::Read,
        selector: Some(RecordsSelector::ModulePath(ModulePath("note".to_string()))),
    })
}

fn connect_request(
    module: Definition,
    scopes: Vec<PermissionScope>,
    reply: ReplyDescriptor,
    delegate_did: Option<String>,
    request_type: Option<ConnectRequestType>,
) -> ConnectRequest {
    ConnectRequest {
        client_did: JwtSigner::from_seed([5u8; 32]).did().to_string(),
        app_name: "Test App".to_string(),
        app_icon: Some("https://app.example/icon.png".to_string()),
        application_id: Some("app-1".to_string()),
        client_metadata: Some(ConnectClientMetadata {
            origin: Some("https://self-reported.example".to_string()),
            user_agent: Some("TestAgent/1.0".to_string()),
            platform: Some("macOS".to_string()),
            language: Some("en".to_string()),
            languages: Some(vec!["en".to_string()]),
            timezone: Some("UTC".to_string()),
            extra: Default::default(),
        }),
        authentication: None,
        permission_requests: vec![ConnectPermissionRequest {
            module_definition: module,
            permission_scopes: scopes,
        }],
        requested_session_ttl_seconds: None,
        delegate_did,
        request_type,
        expected_provider_did: None,
        supported_did_methods: vec!["did:jwk".to_string()],
        nonce: "nonce-1".to_string(),
        state: "state_1".to_string(),
        response_key: app_private_key().to_public(),
        reply,
    }
}

fn app_private_key() -> X25519PrivateJwk {
    X25519PrivateJwk::from_bytes([0x22u8; 32])
}

#[derive(Clone, PartialEq, Eq)]
enum EndpointMode {
    Normal,
    RejectWrites(i32),
    RejectRevocationWrites(i32),
    IgnoreConfigureFor(String),
}

struct EndpointState {
    mode: EndpointMode,
    definitions: BTreeMap<String, Definition>,
}

#[derive(Clone, Debug)]
struct SentRequest {
    endpoint: String,
    interface: String,
    method: String,
    module: String,
    module_path: Option<String>,
    message: Value,
    data: Option<Bytes>,
}

struct FakeTransport {
    order: Vec<String>,
    states: Mutex<BTreeMap<String, EndpointState>>,
    sent: Mutex<Vec<SentRequest>>,
    rejected_revocations: AtomicUsize,
}

impl FakeTransport {
    fn new(order: &[&str], modes: &[(&str, EndpointMode)]) -> Self {
        let states = order
            .iter()
            .map(|endpoint| {
                let mode = modes
                    .iter()
                    .find(|(name, _)| name == endpoint)
                    .map(|(_, mode)| mode.clone())
                    .unwrap_or(EndpointMode::Normal);
                (
                    endpoint.to_string(),
                    EndpointState {
                        mode,
                        definitions: BTreeMap::new(),
                    },
                )
            })
            .collect();
        Self {
            order: order.iter().map(|endpoint| endpoint.to_string()).collect(),
            states: Mutex::new(states),
            sent: Mutex::new(Vec::new()),
            rejected_revocations: AtomicUsize::new(0),
        }
    }

    fn sent(&self) -> Vec<SentRequest> {
        self.sent.lock().unwrap().clone()
    }
}

fn configure_entry_value(definition: &Definition) -> Value {
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: at("2026-01-01T00:00:00Z"),
        definition: definition.clone(),
        permission_grant_id: None,
    };
    json!({
        "descriptor": serde_json::to_value(&descriptor).unwrap(),
        "authorization": {"signature": {}},
    })
}

fn scope_has_context_id(data: &Option<Bytes>) -> bool {
    data.as_ref()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
        .and_then(|value| value.get("scope").cloned())
        .and_then(|scope| scope.get("contextId").cloned())
        .is_some()
}

impl dwn_rs_agent::dwn::RemoteDwnTransport for FakeTransport {
    fn resolve_endpoints<'a>(
        &'a self,
        _target_did: &'a str,
    ) -> dwn_rs_agent::dwn::DwnFuture<'a, Result<Vec<String>, dwn_rs_agent::dwn::DwnEndpointError>>
    {
        Box::pin(async move { Ok(self.order.clone()) })
    }

    fn send<'a>(
        &'a self,
        endpoint: &'a str,
        request: &'a dwn_rs_agent::dwn::DwnRequest,
    ) -> dwn_rs_agent::dwn::DwnFuture<
        'a,
        Result<dwn_rs_agent::dwn::DwnResponse, dwn_rs_agent::dwn::DwnTransportError>,
    > {
        let message = request.message.clone();
        let data = request.data.clone();
        let interface = message["descriptor"]["interface"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let method = message["descriptor"]["method"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let module = message["descriptor"]["module"]
            .as_str()
            .or_else(|| message["descriptor"]["definition"]["module"].as_str())
            .unwrap_or_default()
            .to_string();
        let module_path = message["descriptor"]["modulePath"]
            .as_str()
            .map(str::to_string);
        self.sent.lock().unwrap().push(SentRequest {
            endpoint: endpoint.to_string(),
            interface: interface.clone(),
            method: method.clone(),
            module: module.clone(),
            module_path: module_path.clone(),
            message: message.clone(),
            data: data.clone(),
        });
        let mode = self
            .states
            .lock()
            .unwrap()
            .get(endpoint)
            .map(|state| state.mode.clone())
            .unwrap_or(EndpointMode::Normal);
        let response = match (interface.as_str(), method.as_str()) {
            ("Modules", "Query") => {
                let filter = message["descriptor"]["filter"]["module"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let definitions = self
                    .states
                    .lock()
                    .unwrap()
                    .get(endpoint)
                    .and_then(|state| state.definitions.get(&filter).cloned());
                let entries: Vec<Value> = definitions
                    .map(|definition| vec![configure_entry_value(&definition)])
                    .unwrap_or_default();
                Ok((Status::new(200, "OK"), json!({ "entries": entries })))
            }
            ("Modules", "Configure") => {
                if let EndpointMode::IgnoreConfigureFor(target) = &mode {
                    if target == &module {
                        return Box::pin(async move {
                            Ok(dwn_rs_agent::dwn::DwnResponse::new(
                                Status::new(202, "Accepted"),
                                json!({}),
                            ))
                        });
                    }
                }
                if let Ok(definition) = serde_json::from_value::<Definition>(
                    message["descriptor"]["definition"].clone(),
                ) {
                    if let Some(state) = self.states.lock().unwrap().get_mut(endpoint) {
                        state
                            .definitions
                            .insert(definition.module.clone(), definition);
                    }
                }
                Ok((Status::new(202, "Accepted"), json!({})))
            }
            ("Records", "Write") => match mode {
                EndpointMode::RejectWrites(code) => {
                    Ok((Status::new(code, "writes rejected"), json!({})))
                }
                EndpointMode::RejectRevocationWrites(code) if scope_has_context_id(&data) => {
                    self.rejected_revocations.fetch_add(1, Ordering::SeqCst);
                    Ok((Status::new(code, "revocation writes rejected"), json!({})))
                }
                _ => Ok((Status::new(202, "Accepted"), json!({}))),
            },
            _ => Ok((Status::new(400, "unexpected method"), json!({}))),
        };
        let outcome =
            response.map(|(status, body)| dwn_rs_agent::dwn::DwnResponse::new(status, body));
        Box::pin(async move { outcome })
    }
}

fn decode_grant_data(message: &Value) -> PermissionGrantData {
    let encoded = message["encodedData"]
        .as_str()
        .expect("encodedData present");
    let bytes = base64url.decode(encoded).expect("base64url");
    serde_json::from_slice(&bytes).expect("grant data parses")
}

fn private_bytes(jwk: &JWK) -> [u8; 32] {
    let value = serde_json::to_value(jwk).unwrap();
    let decoded = base64url
        .decode(value["d"].as_str().expect("private d"))
        .expect("private bytes");
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    bytes
}

fn x25519_from_private_bytes(bytes: &[u8]) -> JWK {
    let mut array = [0u8; 32];
    array.copy_from_slice(bytes);
    x25519_jwk_private_bytes(array)
}

fn x25519_jwk_private_bytes(bytes: [u8; 32]) -> JWK {
    let secret = x25519_dalek::StaticSecret::from(bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    serde_json::from_value(json!({
        "kty": "OKP",
        "crv": "X25519",
        "x": base64url.encode(public.as_bytes()),
        "d": base64url.encode(secret.to_bytes()),
    }))
    .unwrap()
}

#[tokio::test]
// Covers: ENBOX-CONNECT-003, ENBOX-CONNECT-004, ENBOX-CONNECT-005, ENBOX-CONNECT-006,
// ENBOX-CONNECT-007, ENBOX-ENC-002
async fn approve_minted_delegate_with_real_dwn_and_two_endpoints() {
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(&[ENDPOINT_1, ENDPOINT_2], &[]));
    let request = connect_request(
        notes_definition(MODULE, true),
        vec![read_scope(MODULE)],
        ReplyDescriptor::DirectPost {
            callback_url: "https://relay.example/callback".to_string(),
        },
        None,
        None,
    );
    let mut handshake = create_verification_handshake(&request, "header..body.tag").unwrap();
    let symbols = *handshake.symbols();
    let ids: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
    let evidence = handshake.verify_selection(&ids).unwrap();
    let handshake_key = evidence.wallet_epk().clone();

    let api = fixture.api(transport.clone());
    let output = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request: request.clone(),
            verified_requester_origin: Some("https://verified.example".to_string()),
            approved_session_ttl_seconds: Some(120.0),
            approved_module_overrides: Vec::new(),
            sas_evidence: Some(evidence),
        })
        .await
        .expect("approval succeeds");

    let delegate_did = output.approval.delegate_did.clone();
    assert!(delegate_did.starts_with("did:jwk:"));
    let portable = output
        .approval
        .delegate_portable_did
        .as_ref()
        .expect("minted delegate returns key material");
    assert_eq!(portable.uri(), delegate_did);
    let private_keys = portable.private_keys();
    assert_eq!(private_keys.len(), 2);
    assert_eq!(private_keys[0]["crv"], "Ed25519");
    assert_eq!(private_keys[1]["crv"], "X25519");
    assert_eq!(output.response_signer.did(), delegate_did);

    // Permission grant, then revocation grant.
    assert_eq!(output.approval.delegate_grants.len(), 2);
    let grant_message = &output.approval.delegate_grants[0];
    let grant_descriptor = &grant_message["descriptor"];
    assert_eq!(grant_descriptor["module"], PERMISSIONS_MODULE_URI);
    assert_eq!(grant_descriptor["modulePath"], PERMISSIONS_GRANT_PATH);
    assert_eq!(grant_descriptor["recipient"], delegate_did.as_str());
    let grant_data = decode_grant_data(grant_message);
    assert_eq!(grant_data.scope, read_scope(MODULE));
    assert_eq!(grant_data.delegated, Some(true));
    let session = grant_data
        .connect_session
        .as_ref()
        .expect("session metadata stamped");
    assert_eq!(session.origin.as_deref(), Some("https://verified.example"));
    assert_eq!(session.app_name.as_deref(), Some("Test App"));
    assert_eq!(session.application_id.as_deref(), Some("app-1"));
    assert_eq!(
        session.transport,
        Some(dwn_rs_core::permissions::ConnectSessionTransport::Relay)
    );
    let created_at = session.created_at;
    let expires_at = session.expires_at;
    assert_eq!((expires_at - created_at).num_seconds(), 120);
    assert_eq!(grant_data.date_expires, expires_at);
    let grant_record_id = grant_message["recordId"].as_str().unwrap().to_string();

    let revocation_message = &output.approval.delegate_grants[1];
    let revocation_descriptor = &revocation_message["descriptor"];
    assert_eq!(revocation_descriptor["module"], PERMISSIONS_MODULE_URI);
    assert_eq!(revocation_descriptor["modulePath"], PERMISSIONS_GRANT_PATH);
    assert_eq!(revocation_descriptor["recipient"], delegate_did.as_str());
    let revocation_data = decode_grant_data(revocation_message);
    assert_eq!(revocation_data.delegated, Some(true));
    assert_eq!(revocation_data.date_expires, expires_at);
    assert!(
        revocation_data.connect_session.is_none(),
        "revocations carry no session"
    );
    match &revocation_data.scope {
        PermissionScope::Records(records) => {
            assert_eq!(records.method, RecordsMethod::Write);
            assert_eq!(records.module, PERMISSIONS_MODULE_URI);
            assert_eq!(
                records.selector,
                Some(RecordsSelector::ContextId(
                    dwn_rs_core::permissions::ContextId(grant_record_id.clone())
                ))
            );
        }
        other => panic!("unexpected revocation scope: {other:?}"),
    }
    let revocation_record_id = revocation_message["recordId"].as_str().unwrap().to_string();
    assert_eq!(output.approval.session_revocations.len(), 1);
    assert_eq!(
        output.approval.session_revocations[0].grant_id,
        grant_record_id
    );
    assert_eq!(
        output.approval.session_revocations[0].revocation_grant_id,
        revocation_record_id
    );

    // Grant key delivered to both endpoints, encrypted to the minted delegate.
    let sent = transport.sent();
    let grant_key_writes: Vec<&SentRequest> = sent
        .iter()
        .filter(|sent| {
            sent.interface == "Records"
                && sent.method == "Write"
                && sent.module == ENCRYPTION_MODULE_URI
                && sent.module_path.as_deref() == Some(ENCRYPTION_MODULE_GRANT_KEY_PATH)
        })
        .collect();
    assert_eq!(
        grant_key_writes
            .iter()
            .map(|write| write.endpoint.as_str())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([ENDPOINT_1, ENDPOINT_2])
    );
    let grant_key_write = grant_key_writes[0];
    let envelope: EncryptionEnvelope =
        serde_json::from_value(grant_key_write.message["encryption"].clone())
            .expect("grantKey encryption envelope");
    let ciphertext = grant_key_write.data.clone().expect("ciphertext data");
    let x_jwk: JWK = serde_json::from_value(private_keys[1].clone()).unwrap();
    let x25519_private = x25519_from_private_bytes(
        &derive_private_key_bytes(
            &private_bytes(&x_jwk),
            &[
                "modulePath",
                ENCRYPTION_MODULE_URI,
                ENCRYPTION_MODULE_GRANT_KEY_PATH,
            ],
        )
        .expect("grantee grantKey derivation"),
    );
    let plaintext = envelope
        .decrypt(&x25519_private, &ciphertext)
        .expect("decrypt grant key payload");
    let payload = parse_grant_key_payload(&plaintext).expect("grant key payload");
    assert_eq!(payload.grant_id, grant_record_id);
    assert_eq!(payload.scope.module, MODULE);
    assert_eq!(payload.scope.module_path.as_deref(), Some("note"));

    // Module configured locally and remotely with owner keys.
    let expected_definition = inject_module_encryption(
        &notes_definition(MODULE, true),
        fixture.key_manager.as_ref(),
        &fixture.owner,
    )
    .await
    .unwrap();
    let configure_writes: Vec<&SentRequest> = sent
        .iter()
        .filter(|sent| sent.interface == "Modules" && sent.method == "Configure")
        .collect();
    assert_eq!(
        configure_writes
            .iter()
            .map(|write| write.endpoint.as_str())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([ENDPOINT_1, ENDPOINT_2])
    );
    for configure in configure_writes {
        let definition: Definition =
            serde_json::from_value(configure.message["descriptor"]["definition"].clone()).unwrap();
        assert_eq!(definition, expected_definition);
    }

    // The approval seals unchanged and opens for the app.
    let now_seconds = 1_800_000_000i64;
    let jwe = ConnectProvider::seal_approved_response(
        &request,
        OWNER,
        output.approval,
        &output.response_signer,
        Some(&handshake_key),
        None,
        now_seconds,
    )
    .expect("approval seals");
    let opened = open_response(
        &jwe,
        &app_private_key(),
        &ExpectedResponse {
            client_did: &request.client_did,
            nonce: &request.nonce,
            state: &request.state,
            provider_did: Some(OWNER),
            handshake_key: Some(&handshake_key),
        },
        None,
        now_seconds,
    )
    .expect("sealed approval opens");
    assert_eq!(opened.provider_did, OWNER);
    assert_eq!(opened.delegate_did, delegate_did);
    assert!(opened.delegate_portable_did.is_some());
    assert_eq!(opened.delegate_grants.len(), 2);
    assert_eq!(opened.session_revocations.len(), 1);
}

#[tokio::test]
// Covers: ENBOX-CONNECT-004, ENBOX-CONNECT-007, ENBOX-ENC-002
async fn approve_supplied_delegate_wraps_grant_keys_and_returns_no_key_material() {
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(&[ENDPOINT_1, ENDPOINT_2], &[]));
    let minted = MintedConnectDelegate::mint().expect("mint a delegate");
    let supplied_did = minted.delegate_did().to_string();
    let supplied_portable = minted.portable_did().clone();
    let request = connect_request(
        notes_definition(MODULE, true),
        vec![read_scope(MODULE)],
        ReplyDescriptor::PostMessage,
        Some(supplied_did.clone()),
        Some(ConnectRequestType::Refresh),
    );

    let api = fixture.api(transport.clone());
    let output = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
        })
        .await
        .expect("supplied-delegate approval succeeds");

    assert_eq!(output.approval.delegate_did, supplied_did);
    assert!(output.approval.delegate_portable_did.is_none());
    assert_ne!(
        output.response_signer.did(),
        supplied_did,
        "a supplied delegate is signed for by a fresh unrelated did:jwk"
    );
    assert_eq!(output.approval.delegate_grants.len(), 2);
    let grant_message = &output.approval.delegate_grants[0];
    let grant_data = decode_grant_data(grant_message);
    let grant_record_id = grant_message["recordId"].as_str().unwrap().to_string();
    assert_eq!(grant_data.scope, read_scope(MODULE));
    assert_eq!(grant_data.delegated, Some(true));
    assert!(grant_data.connect_session.is_some());

    let sent = transport.sent();
    let wrapped_writes: Vec<&SentRequest> = sent
        .iter()
        .filter(|sent| {
            sent.interface == "Records"
                && sent.method == "Write"
                && sent.module == ENCRYPTION_MODULE_URI
                && sent.module_path.as_deref() == Some(ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH)
        })
        .collect();
    assert!(!wrapped_writes.is_empty(), "wrapped grant key delivered");
    let wrapped_write = wrapped_writes[0];
    assert!(
        wrapped_write.message.get("encryption").is_none(),
        "wrapped grant keys are plaintext envelopes"
    );
    let data = wrapped_write.data.clone().expect("wrapped envelope bytes");
    let envelope: WrappedGrantKeyEnvelope =
        serde_json::from_slice(&data).expect("wrapped envelope");
    let private_keys = supplied_portable.private_keys();
    let x_jwk: JWK = serde_json::from_value(private_keys[1].clone()).unwrap();
    let d = private_bytes(&x_jwk);
    let ephemeral_value =
        serde_json::to_value(&envelope.key_encryption.ephemeral_public_key).unwrap();
    let ephemeral_bytes: [u8; 32] = base64url
        .decode(ephemeral_value["x"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let wrapped_key = base64url
        .decode(&envelope.key_encryption.encrypted_key)
        .unwrap();
    let cek = x25519_hkdf_a256kw_unwrap(
        &d,
        &ephemeral_bytes,
        &envelope.key_encryption.key_id,
        DerivationScheme::ModulePath,
        None,
        None,
        &wrapped_key,
    )
    .expect("unwrap wrapped grant key");
    let plaintext = EncryptionEnvelope::ctr_decrypt(
        &cek,
        &base64url
            .decode(&envelope.content_encryption.initialization_vector)
            .unwrap(),
        &base64url.decode(&envelope.ciphertext).unwrap(),
    )
    .expect("decrypt wrapped payload");
    let payload: GrantKeyPayload = parse_grant_key_payload(&plaintext).expect("payload");
    assert_eq!(payload.grant_id, grant_record_id);
    assert_eq!(payload.scope.module, MODULE);
}

#[tokio::test]
// Covers: ENBOX-CONNECT-004
async fn illegal_scope_fails_before_any_module_install_or_send() {
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(&[ENDPOINT_1, ENDPOINT_2], &[]));
    let mut request = connect_request(
        notes_definition(MODULE, false),
        vec![PermissionScope::Modules(
            dwn_rs_core::permissions::ModulesScope {
                method: dwn_rs_core::permissions::ModulesMethod::Configure,
                module: Some(MODULE.to_string()),
            },
        )],
        ReplyDescriptor::PostMessage,
        None,
        None,
    );
    request.permission_requests[0].module_definition = notes_definition(MODULE, false);
    fixture.events.lock().unwrap().clear();

    let api = fixture.api(transport.clone());
    let error = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "modules_configure_scope");
    assert_eq!(
        error.phase(),
        dwn_rs_agent::connect::approval::ConnectApprovalPhase::Checks
    );
    assert!(fixture.local_events().is_empty(), "no local DWN access");
    assert!(transport.sent().is_empty(), "no network access");
}

#[tokio::test]
// Covers: ENBOX-CONNECT-004, ENBOX-CONNECT-006
async fn dependency_failure_stops_before_dependent_and_before_grants() {
    let fixture = fixture().await;
    // A is requested with B; B uses A. A never converges, so B must never be
    // sent and no grant may be created.
    let definition_a = notes_definition(MODULE_A, false);
    let mut definition_b = notes_definition(MODULE_B, false);
    definition_b.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
    let request = ConnectRequest {
        client_did: JwtSigner::from_seed([5u8; 32]).did().to_string(),
        app_name: "Test App".to_string(),
        app_icon: None,
        application_id: None,
        client_metadata: None,
        authentication: None,
        permission_requests: vec![
            ConnectPermissionRequest {
                module_definition: definition_b.clone(),
                permission_scopes: vec![read_scope(MODULE_B)],
            },
            ConnectPermissionRequest {
                module_definition: definition_a.clone(),
                permission_scopes: vec![read_scope(MODULE_A)],
            },
        ],
        requested_session_ttl_seconds: None,
        delegate_did: None,
        request_type: None,
        expected_provider_did: None,
        supported_did_methods: vec!["did:jwk".to_string()],
        nonce: "nonce-1".to_string(),
        state: "state_1".to_string(),
        response_key: app_private_key().to_public(),
        reply: ReplyDescriptor::PostMessage,
    };
    let transport = Arc::new(FakeTransport::new(
        &[ENDPOINT_1],
        &[(
            ENDPOINT_1,
            EndpointMode::IgnoreConfigureFor(MODULE_A.to_string()),
        )],
    ));
    fixture.events.lock().unwrap().clear();

    let api = fixture.api(transport.clone());
    let error = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
        })
        .await
        .unwrap_err();
    assert_eq!(
        error.phase(),
        dwn_rs_agent::connect::approval::ConnectApprovalPhase::Modules
    );
    assert_eq!(error.code(), "module_not_converged");

    let sent = transport.sent();
    assert!(
        sent.iter().all(|request| request.module != MODULE_B),
        "dependent module must never be sent: {sent:?}",
    );
    let local_events = fixture.local_events();
    assert!(
        local_events.iter().all(|event| {
            !(event.interface == "Records"
                && event.method == "Write"
                && event.module == PERMISSIONS_MODULE_URI)
        }),
        "no grants may be created after a module failure: {local_events:?}"
    );
}

#[tokio::test]
// Covers: ENBOX-CONNECT-006
async fn grant_delivery_failure_reports_typed_error() {
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(
        &[ENDPOINT_1, ENDPOINT_2],
        &[
            (ENDPOINT_1, EndpointMode::RejectWrites(500)),
            (ENDPOINT_2, EndpointMode::RejectWrites(500)),
        ],
    ));
    let request = connect_request(
        notes_definition(MODULE, false),
        vec![read_scope(MODULE)],
        ReplyDescriptor::PostMessage,
        None,
        None,
    );
    let api = fixture.api(transport);
    let error = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
        })
        .await
        .unwrap_err();
    assert_eq!(
        error.phase(),
        dwn_rs_agent::connect::approval::ConnectApprovalPhase::PermissionGrants
    );
    assert_eq!(error.code(), "grant_delivery_failed");
}

#[tokio::test]
// Covers: ENBOX-CONNECT-006
async fn revocation_delivery_failure_does_not_fail_the_approval() {
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(
        &[ENDPOINT_1, ENDPOINT_2],
        &[
            (ENDPOINT_1, EndpointMode::RejectRevocationWrites(500)),
            (ENDPOINT_2, EndpointMode::RejectRevocationWrites(500)),
        ],
    ));
    let request = connect_request(
        notes_definition(MODULE, false),
        vec![read_scope(MODULE)],
        ReplyDescriptor::PostMessage,
        None,
        None,
    );
    let api = fixture.api(transport.clone());
    let output = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
        })
        .await
        .expect("revocation delivery is best effort");
    assert_eq!(output.approval.session_revocations.len(), 1);
    assert!(
        transport.rejected_revocations.load(Ordering::SeqCst) > 0,
        "revocation grant writes were attempted and rejected"
    );
}

const APPROVAL_BLOB_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/connect-approval-rust-to-ts.json"
);
const TS_KERNEL_FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/interop/connect-kernel.json"
);
const INTEROP_NOW: i64 = 1_800_000_000;

#[tokio::test]
// Covers: ENBOX-CONNECT-004, ENBOX-CONNECT-006, ENBOX-CONNECT-007
async fn rust_connect_approval_for_ts_consumer() {
    let ts_fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(TS_KERNEL_FIXTURE_PATH).unwrap())
            .expect("TS connect kernel fixture parses");
    let request_value = ts_fixture["vectors"]["dirRequest"]["request"].clone();
    let request_jwe = ts_fixture["vectors"]["dirRequest"]["jwe"]
        .as_str()
        .unwrap()
        .to_string();
    let request: ConnectRequest =
        serde_json::from_value(request_value).expect("TS-sealed request parses");
    let app_private_jwk = ts_fixture["inputs"]["appResponsePrivateKey"].clone();

    let mut handshake = create_verification_handshake(&request, &request_jwe)
        .expect("verification handshake for the TS-sealed request");
    let symbols = *handshake.symbols();
    let selection: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
    let evidence = handshake
        .verify_selection(&selection)
        .expect("matching SAS selection");
    let handshake_key = evidence.wallet_epk().clone();

    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(&[ENDPOINT_1, ENDPOINT_2], &[]));
    let api = fixture.api(transport);
    let output = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: fixture.owner.clone(),
            request: request.clone(),
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: Some(evidence),
        })
        .await
        .expect("approval of the TS-sealed request succeeds");
    let delegate_did = output.approval.delegate_did.clone();
    let portable = output
        .approval
        .delegate_portable_did
        .clone()
        .expect("minted delegate portable DID");
    let expected_response = serde_json::to_value(ConnectResponse {
        provider_did: OWNER.to_string(),
        delegate_did: delegate_did.clone(),
        aud: request.client_did.clone(),
        iat: INTEROP_NOW,
        exp: INTEROP_NOW + 600,
        nonce: request.nonce.clone(),
        state: request.state.clone(),
        delegate_grants: output.approval.delegate_grants.clone(),
        delegate_portable_did: Some(portable),
        session_revocations: output.approval.session_revocations.clone(),
        authentication_proof: None,
        response_type: None,
    })
    .expect("expected response serializes");
    let jwe = ConnectProvider::seal_approved_response(
        &request,
        OWNER,
        output.approval,
        &output.response_signer,
        Some(&handshake_key),
        None,
        INTEROP_NOW,
    )
    .expect("approved response seals");

    let generated = json!({
        "schemaVersion": 1,
        "oracle": "rust",
        "source": {
            "repository": "enboxorg/enbox-rust-core",
            "tool": "crates/dwn-rs-agent/tests/connect_approval.rs",
            "generator": "BLESS_CONNECT_FIXTURES=1",
            "requestFixture": "fixtures/interop/connect-kernel.json#/vectors/dirRequest"
        },
        "inputs": {
            "now": INTEROP_NOW,
            "handshakeKey": handshake_key.to_value(),
            "appResponsePrivateKey": app_private_jwk,
        },
        "approval": {
            "jwe": jwe,
            "response": expected_response,
        }
    });

    if std::env::var("BLESS_CONNECT_FIXTURES").is_ok() {
        std::fs::write(
            APPROVAL_BLOB_PATH,
            serde_json::to_string_pretty(&generated).unwrap() + "\n",
        )
        .unwrap();
    }
    let checked_in: Value = serde_json::from_str(
        &std::fs::read_to_string(APPROVAL_BLOB_PATH)
            .expect("run with BLESS_CONNECT_FIXTURES=1 to create the approval blob"),
    )
    .expect("checked-in approval blob parses");
    let inputs = &checked_in["inputs"];
    let checked_app_private: X25519PrivateJwk =
        serde_json::from_value(inputs["appResponsePrivateKey"].clone()).unwrap();
    let checked_handshake: X25519PublicJwk =
        serde_json::from_value(inputs["handshakeKey"].clone()).unwrap();
    let opened = open_response(
        checked_in["approval"]["jwe"].as_str().unwrap(),
        &checked_app_private,
        &ExpectedResponse {
            client_did: request.client_did.as_str(),
            nonce: request.nonce.as_str(),
            state: request.state.as_str(),
            provider_did: Some(OWNER),
            handshake_key: Some(&checked_handshake),
        },
        None,
        inputs["now"].as_i64().unwrap(),
    )
    .expect("checked-in approval opens in Rust");
    assert_eq!(
        serde_json::to_value(&opened).unwrap(),
        checked_in["approval"]["response"]
    );
}

const RELAY_WALLET_URI: &str = "https://wallet.example/connect/app";

struct RelayApprovalOutcome {
    delegate_did: String,
    delegate_grant_count: usize,
    delegate_portable_returned: bool,
    symbols: [VerificationSymbol; 3],
    completed: bool,
}

async fn answer_relay_connect(
    relay: Arc<FakeRelay>,
    handoff: Arc<Mutex<Option<WalletUriHandoff>>>,
    handoff_ready: Arc<Notify>,
    verification_ready: Arc<Notify>,
    owner: PortableDid,
    api: ConnectApprovalApi,
) -> RelayApprovalOutcome {
    handoff_ready.notified().await;
    let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
    let params = parse_wallet_connect_uri(&handoff.wallet_uri).expect("wallet URI");
    let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
        .await
        .expect("request fetched");
    let request = open_request(
        &request_jwe,
        &ConnectRequestDecryption::Dir {
            request_key: &params.encryption_key,
        },
    )
    .expect("request opens");
    let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
        panic!("relay requests reply by direct_post");
    };
    let callback_url = callback_url.clone();
    let mut handshake = create_verification_handshake(&request, &request_jwe).expect("handshake");
    let symbols = *handshake.symbols();
    post_relay_handshake(
        relay.as_ref(),
        &callback_url,
        &request.state,
        handshake.wallet_epk(),
    )
    .await
    .expect("handshake posted");
    verification_ready.notified().await;
    let targets: Vec<u8> = handshake.symbols().iter().map(|symbol| symbol.id).collect();
    let evidence = handshake
        .verify_selection(&targets)
        .expect("selection matches");
    let wallet_epk = evidence.wallet_epk().clone();

    // Approval is gated on SAS verification for the relay's direct_post reply.
    let refused = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner: owner.clone(),
            request: request.clone(),
            verified_requester_origin: Some("https://verified.example".to_string()),
            approved_session_ttl_seconds: Some(120.0),
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
        })
        .await
        .expect_err("direct_post approval requires SAS evidence");
    assert_eq!(refused.code(), "sas_evidence_required");

    let output = api
        .execute_connect_approval(ExecuteConnectApprovalParams {
            owner,
            request: request.clone(),
            verified_requester_origin: Some("https://verified.example".to_string()),
            approved_session_ttl_seconds: Some(120.0),
            approved_module_overrides: Vec::new(),
            sas_evidence: Some(evidence),
        })
        .await
        .expect("approval succeeds");
    let delegate_did = output.approval.delegate_did.clone();
    let delegate_grant_count = output.approval.delegate_grants.len();
    let delegate_portable_returned = output.approval.delegate_portable_did.is_some();
    let response_jwe = ConnectProvider::seal_approved_response(
        &request,
        OWNER,
        output.approval,
        &output.response_signer,
        Some(&wallet_epk),
        None,
        now_unix_seconds(),
    )
    .expect("approval seals");
    post_relay_response(relay.as_ref(), &callback_url, &request.state, &response_jwe)
        .await
        .expect("response posted");
    let completed = poll_relay_complete(
        relay.as_ref(),
        &callback_url,
        &request.state,
        GENEROUS_TIMEOUT,
        FAST_POLL_INTERVAL,
    )
    .await;
    RelayApprovalOutcome {
        delegate_did,
        delegate_grant_count,
        delegate_portable_returned,
        symbols,
        completed,
    }
}

async fn run_relay_app(
    relay: Arc<FakeRelay>,
    params: ConnectClientParams,
    handoff: Arc<Mutex<Option<WalletUriHandoff>>>,
    handoff_ready: Arc<Notify>,
    verification_ready: Arc<Notify>,
    app_symbols: Arc<Mutex<Option<[VerificationSymbol; 3]>>>,
) -> Result<Option<ConnectResult>, ConnectClientError> {
    let transport = RelayClientTransport::new(FAKE_CONNECT_SERVER_URL, RELAY_WALLET_URI, relay)
        .with_poll_interval(FAST_POLL_INTERVAL)
        .with_timeout(GENEROUS_TIMEOUT);
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_ready = handoff_ready.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_ready.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready({
            let app_symbols = app_symbols.clone();
            let verification_ready = verification_ready.clone();
            move |symbols| {
                *app_symbols.lock().unwrap() = Some(*symbols);
                verification_ready.notify_one();
                Ok(())
            }
        });
    client.connect(params).await
}

#[tokio::test]
// Covers: ENBOX-CONNECT-003, ENBOX-CONNECT-004, ENBOX-CONNECT-007
async fn relay_approval_ceremony_establishes_a_delegate_session() {
    let relay = FakeRelay::new();
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(&[ENDPOINT_1], &[]));
    let api = fixture.api(transport);
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_ready = Arc::new(Notify::new());
    let verification_ready = Arc::new(Notify::new());
    let app_symbols = Arc::new(Mutex::new(None::<[VerificationSymbol; 3]>));

    let wallet_task = tokio::spawn(answer_relay_connect(
        relay.clone(),
        handoff.clone(),
        handoff_ready.clone(),
        verification_ready.clone(),
        fixture.owner.clone(),
        api,
    ));

    let result = run_relay_app(
        relay.clone(),
        ConnectClientParams {
            app_name: "Relay Approval App".to_string(),
            application_id: Some("app-1".to_string()),
            permission_requests: vec![ConnectPermissionRequest {
                module_definition: notes_definition(MODULE, true),
                permission_scopes: vec![read_scope(MODULE)],
            }],
            ..Default::default()
        },
        handoff,
        handoff_ready,
        verification_ready,
        app_symbols.clone(),
    )
    .await
    .expect("connect completes")
    .expect("wallet approved");
    let outcome = wallet_task.await.expect("wallet task");

    let app = app_symbols.lock().unwrap().expect("app symbols");
    assert_eq!(app, outcome.symbols);
    assert!(outcome.completed, "app signalled the completion marker");
    assert_eq!(relay.complete_posts(), 1);
    assert_eq!(relay.par_count(), 1);
    assert_eq!(
        relay.handshake_count(),
        0,
        "completion clears the handshake key"
    );
    assert_eq!(outcome.delegate_grant_count, 2);
    assert!(outcome.delegate_portable_returned);
    assert_eq!(result.connected_did, OWNER);
    assert_eq!(result.delegate_portable_did.uri(), outcome.delegate_did);
    assert!(result.delegate_portable_did.has_private_keys());
    assert_eq!(result.delegate_grants.len(), 2);
    assert_eq!(result.session_revocations.len(), 1);
}

#[tokio::test]
// Covers: ENBOX-CONNECT-003, ENBOX-CONNECT-004, ENBOX-CONNECT-007
async fn relay_refresh_approval_grants_the_supplied_delegate() {
    let relay = FakeRelay::new();
    let fixture = fixture().await;
    let transport = Arc::new(FakeTransport::new(&[ENDPOINT_1], &[]));
    let api = fixture.api(transport);
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_ready = Arc::new(Notify::new());
    let verification_ready = Arc::new(Notify::new());
    let app_symbols = Arc::new(Mutex::new(None::<[VerificationSymbol; 3]>));

    let minted = MintedConnectDelegate::mint().expect("mint a delegate");
    let supplied_uri = minted.delegate_did().to_string();
    let supplied_portable = minted.portable_did().clone();
    let supplied_private_keys = supplied_portable
        .private_keys()
        .into_iter()
        .map(|key| serde_json::from_value::<JWK>(key).expect("delegate private key"))
        .collect();
    let app_delegate = PortableDid {
        uri: supplied_uri.clone(),
        document: serde_json::from_value(supplied_portable.document().clone())
            .expect("delegate document"),
        metadata: DidMetadata {
            published: Some(false),
            extra: BTreeMap::new(),
        },
        private_keys: Some(supplied_private_keys),
    };

    let wallet_task = tokio::spawn(answer_relay_connect(
        relay.clone(),
        handoff.clone(),
        handoff_ready.clone(),
        verification_ready.clone(),
        fixture.owner.clone(),
        api,
    ));

    let result = run_relay_app(
        relay.clone(),
        ConnectClientParams {
            app_name: "Relay Refresh App".to_string(),
            application_id: Some("app-1".to_string()),
            permission_requests: vec![ConnectPermissionRequest {
                module_definition: notes_definition(MODULE, true),
                permission_scopes: vec![read_scope(MODULE)],
            }],
            request_type: Some(ConnectRequestType::Refresh),
            delegate_portable_did: Some(app_delegate),
            expected_provider_did: Some(OWNER.to_string()),
            ..Default::default()
        },
        handoff,
        handoff_ready,
        verification_ready,
        app_symbols.clone(),
    )
    .await
    .expect("refresh completes")
    .expect("wallet approved");
    let outcome = wallet_task.await.expect("wallet task");

    let app = app_symbols.lock().unwrap().expect("app symbols");
    assert_eq!(app, outcome.symbols);
    assert!(outcome.completed);
    assert_eq!(outcome.delegate_did, supplied_uri);
    assert!(
        !outcome.delegate_portable_returned,
        "a refresh returns no new delegate key material"
    );
    assert_eq!(outcome.delegate_grant_count, 2);
    assert_eq!(result.connected_did, OWNER);
    assert_eq!(result.delegate_portable_did.uri(), supplied_uri);
    assert_eq!(
        *result.delegate_portable_did.document(),
        *supplied_portable.document()
    );
    assert_eq!(relay.complete_posts(), 1);
    assert_eq!(relay.par_count(), 1);
}

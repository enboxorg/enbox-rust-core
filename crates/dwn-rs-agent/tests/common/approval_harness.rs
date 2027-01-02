//! Shared wallet-approval harness: owner identity, in-memory DWN admission,
//! signing map and module installer used by the approval and relay tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use dwn_rs_agent::agent::{
    AgentClock, AgentKeyManager, DidMetadata, MemoryKeyManager, PortableDid,
};
use dwn_rs_agent::connect::approval::ConnectApprovalApi;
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
use dwn_rs_core::interfaces::messages::modules::Definition;
use dwn_rs_core::Reply;
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;
use ssi_jws::JwsPayload;

pub const OWNER: &str = "did:example:owner";
pub const OWNER_KEY: &str = "did:example:owner#key1";
pub const OWNER_ENC: &str = "did:example:owner#enc";

pub fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

pub fn ed25519_pair(seed: u8, key_id: &str) -> (JWK, JWK) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = base64url.encode(signing.verifying_key().as_bytes());
    let private = base64url.encode(signing.as_bytes());
    (
        ed25519_jwk(&public, Some(&private), Some(key_id)).unwrap(),
        ed25519_jwk(&public, None, Some(key_id)).unwrap(),
    )
}

fn public_jwk_value(jwk: &JWK) -> Value {
    let mut value = serde_json::to_value(jwk.to_public()).unwrap();
    if let Some(object) = value.as_object_mut() {
        object.remove("kid");
    }
    value
}

pub fn x25519_jwk_private(seed: u8, kid: Option<&str>) -> JWK {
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

pub fn owner_document(signing_public: &JWK) -> Document {
    let owner_enc = x25519_jwk_private(11, Some(OWNER_ENC));
    let key_agreement = public_jwk_value(&owner_enc);
    let signing = public_jwk_value(signing_public);
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": OWNER,
        "verificationMethod": [
            {
                "id": OWNER_KEY,
                "type": "JsonWebKey2020",
                "controller": OWNER,
                "publicKeyJwk": signing,
            },
            {
                "id": OWNER_ENC,
                "type": "JsonWebKey2020",
                "controller": OWNER,
                "publicKeyJwk": key_agreement,
            },
        ],
        "authentication": [OWNER_KEY],
        "assertionMethod": [OWNER_KEY],
        "capabilityInvocation": [OWNER_KEY],
        "capabilityDelegation": [OWNER_KEY],
        "keyAgreement": [OWNER_ENC],
    });
    serde_json::from_value(document).unwrap()
}

pub fn owner_portable_did(signing_public: &JWK) -> PortableDid {
    PortableDid {
        uri: OWNER.to_string(),
        document: owner_document(signing_public),
        metadata: DidMetadata {
            published: Some(false),
            extra: BTreeMap::new(),
        },
        private_keys: Some(vec![x25519_jwk_private(11, Some(OWNER_ENC))]),
    }
}

pub struct BytesPayload(Vec<u8>);

impl JwsPayload for BytesPayload {
    fn payload_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.0)
    }
}

pub struct MapSigner {
    signers: BTreeMap<String, PrivateJwkSigner>,
}

impl MapSigner {
    pub async fn sign_did(&self, did: &str, payload: impl JwsPayload) -> Result<Jws, String> {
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

pub struct NodeProcessor(pub Arc<SqliteNativeDwn>);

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
pub struct LocalEvent {
    pub interface: String,
    pub method: String,
    pub module: String,
}

pub struct CountingProcessor {
    pub inner: Arc<dyn StoreDwnProcessor>,
    pub events: Arc<Mutex<Vec<LocalEvent>>>,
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

pub async fn install_module(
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

pub fn advancing_clock() -> AgentClock {
    let counter = Arc::new(AtomicI64::new(0));
    let base: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
    Arc::new(move || {
        base + chrono::Duration::milliseconds(counter.fetch_add(1, Ordering::SeqCst) + 10)
    })
}

pub struct Fixture {
    pub owner: PortableDid,
    pub key_manager: Arc<MemoryKeyManager>,
    pub processor: Arc<CountingProcessor>,
    pub events: Arc<Mutex<Vec<LocalEvent>>>,
    pub signer: Arc<MapSigner>,
}

impl Fixture {
    pub fn api(
        &self,
        transport: Arc<dyn dwn_rs_agent::dwn::RemoteDwnTransport>,
    ) -> ConnectApprovalApi {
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

    pub fn local_events(&self) -> Vec<LocalEvent> {
        self.events.lock().unwrap().clone()
    }
}

pub async fn fixture() -> Fixture {
    let (owner_private, owner_public) = ed25519_pair(1, OWNER_KEY);
    let mut public_keys = BTreeMap::new();
    public_keys.insert(OWNER_KEY.to_string(), owner_public.clone());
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
        owner: owner_portable_did(&owner_public),
        key_manager,
        processor,
        events,
        signer,
    }
}

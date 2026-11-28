//! DWN-backed agent store integration coverage.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use dwn_rs_agent::agent::{
    AgentKeyManager, DidMetadata, IdentityMetadata, MemoryKeyManager, PortableDid,
};
use dwn_rs_agent::*;
use dwn_rs_core::auth::jws::Algorithm;
use dwn_rs_core::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::encryption::EncryptionEnvelope;
use dwn_rs_core::filters::Records as RecordsFilter;
use dwn_rs_core::modules::Definition;
use dwn_rs_core::Reply;
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;

const TENANT_A: &str = "did:example:tenant-a";
const TENANT_B: &str = "did:example:tenant-b";
const TENANT_WITHOUT_KEY_AGREEMENT: &str = "did:example:tenant-no-x25519";

fn encode(bytes: impl AsRef<[u8]>) -> String {
    base64url.encode(bytes)
}

fn ed25519_pair(seed: u8, key_id: &str) -> (JWK, JWK) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = encode(signing.verifying_key().as_bytes());
    let private = encode(signing.as_bytes());
    (
        ed25519_jwk(&public, Some(&private), Some(key_id)).unwrap(),
        ed25519_jwk(&public, None, Some(key_id)).unwrap(),
    )
}

fn x25519_jwk(seed: u8, key_id: &str, private: bool) -> JWK {
    let secret = x25519_dalek::StaticSecret::from([seed; 32]);
    let public = x25519_dalek::PublicKey::from(&secret);
    let mut value = json!({
        "kty": "OKP",
        "crv": "X25519",
        "x": encode(public.as_bytes()),
        "kid": key_id,
    });
    if private {
        value["d"] = json!(encode(secret.to_bytes()));
    }
    serde_json::from_value(value).unwrap()
}

fn portable_did(tenant: &str, encryption_public: Option<&JWK>) -> PortableDid {
    let mut document = json!({ "id": tenant });
    if let Some(public) = encryption_public {
        document["verificationMethod"] = json!([{
            "id": format!("{tenant}#enc"),
            "type": "JsonWebKey2020",
            "controller": tenant,
            "publicKeyJwk": serde_json::to_value(public).unwrap(),
        }]);
        document["keyAgreement"] = json!([format!("{tenant}#enc")]);
    }
    PortableDid {
        uri: tenant.to_string(),
        document: serde_json::from_value::<Document>(document).unwrap(),
        metadata: DidMetadata {
            published: Some(false),
            extra: BTreeMap::new(),
        },
        private_keys: None,
    }
}

struct MapSigner {
    signers: BTreeMap<String, PrivateJwkSigner>,
}

impl StoreDwnSigner for MapSigner {
    fn sign<'a>(
        &'a self,
        tenant: &'a str,
        payload: StoreSigningPayload,
    ) -> StoreFuture<'a, Result<Jws, StoreError>> {
        Box::pin(async move {
            let signer = self
                .signers
                .get(tenant)
                .ok_or_else(|| StoreError::Client(format!("no signer for {tenant}")))?;
            Jws::create(&payload, std::slice::from_ref(signer))
                .await
                .map_err(|error| StoreError::Client(error.to_string()))
        })
    }
}

struct TestKeys {
    resolver: StaticPublicKeyResolver,
    signer: Arc<MapSigner>,
    key_manager: Arc<MemoryKeyManager>,
    dids: BTreeMap<String, PortableDid>,
}

impl TestKeys {
    async fn new() -> Self {
        let mut public_keys = BTreeMap::new();
        let mut signers = BTreeMap::new();
        let mut dids = BTreeMap::new();
        let key_manager = MemoryKeyManager::default();

        let tenants = [
            (TENANT_A, 1_u8, 11_u8, true),
            (TENANT_B, 2, 22, true),
            (TENANT_WITHOUT_KEY_AGREEMENT, 3, 33, false),
        ];
        for (tenant, seed, x_seed, has_encryption) in tenants {
            let key_id = format!("{tenant}#key1");
            let (signing_private, signing_public) = ed25519_pair(seed, &key_id);
            public_keys.insert(key_id.clone(), signing_public);
            signers.insert(
                tenant.to_string(),
                PrivateJwkSigner::new(key_id, Algorithm::EdDSA, signing_private),
            );

            if has_encryption {
                let encryption_private = x25519_jwk(x_seed, &format!("{tenant}#enc"), true);
                let encryption_public = encryption_private.to_public();
                key_manager
                    .import_private_jwk(encryption_private)
                    .await
                    .unwrap();
                dids.insert(
                    tenant.to_string(),
                    portable_did(tenant, Some(&encryption_public)),
                );
            } else {
                dids.insert(tenant.to_string(), portable_did(tenant, None));
            }
        }

        Self {
            resolver: StaticPublicKeyResolver::new(public_keys),
            signer: Arc::new(MapSigner { signers }),
            key_manager: Arc::new(key_manager),
            dids,
        }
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

struct Context {
    keys: TestKeys,
    client: Arc<NativeDwnStoreClient>,
}

async fn open_context(path: Option<&Path>) -> Context {
    let keys = TestKeys::new().await;
    let node = match path {
        Some(path) => SqliteNativeDwn::open_at(path, keys.resolver.clone()).await,
        None => SqliteNativeDwn::open_in_memory(keys.resolver.clone()).await,
    }
    .expect("DWN opens");
    let node = Arc::new(node);
    let client = Arc::new(NativeDwnStoreClient::new(
        Arc::new(NodeProcessor(node.clone())),
        keys.signer.clone(),
        keys.key_manager.clone(),
        Arc::new(keys.dids.clone()),
    ));
    Context { keys, client }
}

fn identity(tenant: &str, name: &str) -> IdentityMetadata {
    IdentityMetadata {
        name: name.to_string(),
        tenant: tenant.to_string(),
        uri: tenant.to_string(),
        connected_did: None,
    }
}

fn private_key(seed: u8, key_id: &str) -> JWK {
    let (private, _) = ed25519_pair(seed, key_id);
    private
}

async fn raw_records(
    client: &dyn AgentDwnClient,
    tenant: &str,
    module: &str,
    module_path: &str,
) -> Vec<StoreRecord> {
    let reply = client
        .records_query(
            tenant,
            RecordsFilter {
                module: Some(module.to_string()),
                module_path: Some(module_path.to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(reply.status.code, 200, "{:?}", reply.status);
    reply.entries
}

/// Reads one record's raw stored bytes through the client.
async fn raw_record(client: &dyn AgentDwnClient, tenant: &str, record_id: &str) -> StoreRecord {
    let reply = client.records_read(tenant, record_id).await.unwrap();
    assert_eq!(reply.status.code, 200, "{:?}", reply.status);
    reply.record.expect("stored record")
}

fn set_options(use_cache: bool) -> SetOptions {
    SetOptions {
        use_cache,
        ..Default::default()
    }
}

#[tokio::test]
async fn identity_store_crud_preserves_record_identity() {
    // Covers: DWN-REC-001, DWN-REC-002, DWN-AUTH-006
    let context = open_context(None).await;
    let store = DwnIdentityStore::new(context.client.clone());
    let tenant = Some(TENANT_A);

    let initial = identity(TENANT_A, "Alice");
    store
        .set(tenant, &initial.uri, initial.clone(), SetOptions::default())
        .await
        .unwrap();
    assert_eq!(
        store.get(tenant, &initial.uri, false).await.unwrap(),
        Some(initial.clone())
    );
    assert_eq!(store.list(tenant).await.unwrap(), vec![initial.clone()]);

    let before = raw_records(
        context.client.as_ref(),
        TENANT_A,
        IDENTITY_STORE_MODULE_URI,
        "identityMetadata",
    )
    .await;
    assert_eq!(before.len(), 1);

    let updated = identity(TENANT_A, "Alice Updated");
    store
        .set(
            tenant,
            &updated.uri,
            updated.clone(),
            SetOptions {
                update_existing: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.get(tenant, &updated.uri, false).await.unwrap(),
        Some(updated)
    );

    let after = raw_records(
        context.client.as_ref(),
        TENANT_A,
        IDENTITY_STORE_MODULE_URI,
        "identityMetadata",
    )
    .await;
    assert_eq!(after.len(), 1);
    assert_eq!(before[0].record_id, after[0].record_id);
    assert_eq!(before[0].date_created, after[0].date_created);

    assert!(store.delete(tenant, &initial.uri).await.unwrap());
    assert!(!store.delete(tenant, &initial.uri).await.unwrap());
    assert_eq!(store.get(tenant, &initial.uri, false).await.unwrap(), None);
    assert!(store.list(tenant).await.unwrap().is_empty());
}

#[tokio::test]
async fn identity_store_rejects_duplicates_and_missing_updates() {
    // Covers: DWN-REC-001
    let context = open_context(None).await;
    let store = DwnIdentityStore::new(context.client.clone());
    let tenant = Some(TENANT_A);
    let value = identity(TENANT_A, "Alice");

    store
        .set(tenant, &value.uri, value.clone(), SetOptions::default())
        .await
        .unwrap();
    let duplicate = store
        .set(tenant, &value.uri, value.clone(), SetOptions::default())
        .await;
    assert!(matches!(duplicate, Err(StoreError::DuplicateEntry { .. })));

    let missing = identity("did:example:missing", "Bob");
    let missing_id = missing.uri.clone();
    let update = store
        .set(
            tenant,
            &missing_id,
            missing,
            SetOptions {
                update_existing: true,
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(update, Err(StoreError::MissingEntry { .. })));

    assert_eq!(store.list(tenant).await.unwrap(), vec![value]);
}

#[tokio::test]
async fn did_store_rejects_private_keys_before_dwn_write() {
    // Covers: ENBOX-AGENT-001
    let context = open_context(None).await;
    let store = DwnDidStore::new(context.client.clone());
    let tenant = Some(TENANT_A);
    let mut did = portable_did(TENANT_A, None);

    did.private_keys = Some(Vec::new());
    let empty = store
        .set(tenant, &did.uri, did.clone(), SetOptions::default())
        .await;
    assert!(matches!(empty, Err(StoreError::InvalidData { .. })));

    did.private_keys = Some(vec![private_key(1, &format!("{TENANT_A}#key1"))]);
    let populated = store
        .set(tenant, &did.uri, did.clone(), SetOptions::default())
        .await;
    assert!(matches!(populated, Err(StoreError::InvalidData { .. })));

    let records = raw_records(
        context.client.as_ref(),
        TENANT_A,
        IDENTITY_STORE_MODULE_URI,
        "portableDid",
    )
    .await;
    assert!(records.is_empty());

    did.private_keys = None;
    store
        .set(tenant, &did.uri, did.clone(), SetOptions::default())
        .await
        .unwrap();
    let stored = store.get(tenant, &did.uri, false).await.unwrap().unwrap();
    assert_eq!(stored.uri, did.uri);
    assert_eq!(stored.document.id, did.document.id);
    assert!(stored.private_keys.is_none());
}

#[tokio::test]
async fn portable_did_private_keys_wire_format() {
    // Covers: ENBOX-AGENT-001
    let context = open_context(None).await;
    let recording = Arc::new(RecordingClient::new(context.client.clone()));
    let store = DwnDidStore::new(recording.clone());

    let value = serde_json::to_value(portable_did(TENANT_A, None)).unwrap();
    assert!(value.get("privateKeys").is_none());
    let accepted: PortableDid = serde_json::from_value(value).unwrap();
    assert!(accepted.private_keys.is_none());
    assert!(serde_json::to_value(&accepted)
        .unwrap()
        .get("privateKeys")
        .is_none());
    let uri = accepted.uri.clone();
    store
        .set(Some(TENANT_A), &uri, accepted, SetOptions::default())
        .await
        .unwrap();

    let (private_key, _) = ed25519_pair(14, &format!("{TENANT_A}#key1"));
    for private_keys in [Vec::<JWK>::new(), vec![private_key]] {
        let mut value = serde_json::to_value(portable_did(TENANT_B, None)).unwrap();
        value["privateKeys"] = serde_json::to_value(&private_keys).unwrap();
        let did: PortableDid = serde_json::from_value(value).unwrap();
        assert_eq!(did.private_keys, Some(private_keys));

        let uri = did.uri.clone();
        let calls = recording.calls();
        let rejected = store
            .set(Some(TENANT_B), &uri, did, SetOptions::default())
            .await;
        assert!(
            matches!(&rejected, Err(StoreError::InvalidData { .. })),
            "{rejected:?}"
        );
        assert_eq!(
            recording.calls(),
            calls,
            "rejection must precede any DWN call"
        );
    }
}

#[tokio::test]
async fn key_store_encrypts_and_reads_back() {
    // Covers: DWN-PROTO-006, DWN-REC-001
    let context = open_context(None).await;
    let store = DwnKeyStore::new(context.client.clone());
    let tenant = Some(TENANT_A);
    let key = private_key(7, &format!("{TENANT_A}#key1"));
    let key_id = format!("urn:jwk:{}", key.thumbprint().unwrap());

    store
        .set(tenant, &key_id, key.clone(), set_options(true))
        .await
        .unwrap();
    assert_eq!(
        store.get(tenant, &key_id, true).await.unwrap(),
        Some(key.clone())
    );
    assert_eq!(store.list(tenant).await.unwrap(), vec![key.clone()]);

    let records = raw_records(
        context.client.as_ref(),
        TENANT_A,
        JWK_STORE_MODULE_URI,
        "privateJwk",
    )
    .await;
    assert_eq!(records.len(), 1);
    let record = raw_record(context.client.as_ref(), TENANT_A, &records[0].record_id).await;
    let envelope = record.encryption.as_ref().expect("encrypted record");
    assert!(envelope
        .key_encryption
        .iter()
        .all(|entry| entry.derivation_scheme()
            == dwn_rs_core::encryption::DerivationScheme::ModulePath));

    let ciphertext = record.data.as_ref().expect("stored ciphertext");
    let secret = serde_json::to_value(&key).unwrap()["d"]
        .as_str()
        .expect("private scalar")
        .to_string();
    let secret_bytes = base64url.decode(secret).unwrap();
    assert!(
        !ciphertext
            .windows(secret_bytes.len())
            .any(|window| window == secret_bytes),
        "stored bytes must not contain plaintext key material"
    );
    assert!(serde_json::from_slice::<JWK>(ciphertext).is_err());
}

#[tokio::test]
async fn key_store_fails_closed_without_x25519_key_agreement() {
    // Covers: DWN-PROTO-006
    let context = open_context(None).await;
    let store = DwnKeyStore::new(context.client.clone());
    let key = private_key(8, &format!("{TENANT_WITHOUT_KEY_AGREEMENT}#key1"));
    let key_id = format!("urn:jwk:{}", key.thumbprint().unwrap());

    let result = store
        .set(
            Some(TENANT_WITHOUT_KEY_AGREEMENT),
            &key_id,
            key,
            SetOptions::default(),
        )
        .await;
    assert!(result.is_err(), "plaintext fallback must not happen");

    let records = raw_records(
        context.client.as_ref(),
        TENANT_WITHOUT_KEY_AGREEMENT,
        JWK_STORE_MODULE_URI,
        "privateJwk",
    )
    .await;
    assert!(records.is_empty());
}

struct RecordingClient {
    inner: Arc<dyn AgentDwnClient>,
    calls: AtomicUsize,
    reads: AtomicUsize,
    strip_query_data: AtomicBool,
    tamper_query_data_cid: AtomicBool,
    tamper_read_data_cid: AtomicBool,
}

impl RecordingClient {
    fn new(inner: Arc<dyn AgentDwnClient>) -> Self {
        Self {
            inner,
            calls: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            strip_query_data: AtomicBool::new(false),
            tamper_query_data_cid: AtomicBool::new(false),
            tamper_read_data_cid: AtomicBool::new(false),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl AgentDwnClient for RecordingClient {
    fn agent_did(&self) -> Option<&str> {
        self.inner.agent_did()
    }

    fn modules_query<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
    ) -> StoreFuture<'a, Result<ModulesQueryReply, StoreError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.modules_query(tenant, module)
    }

    fn modules_configure<'a>(
        &'a self,
        tenant: &'a str,
        definition: Definition,
    ) -> StoreFuture<'a, Result<DwnStatus, StoreError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.modules_configure(tenant, definition)
    }

    fn records_write<'a>(
        &'a self,
        request: RecordsWriteRequest,
    ) -> StoreFuture<'a, Result<RecordsWriteReply, StoreError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.records_write(request)
    }

    fn records_read<'a>(
        &'a self,
        tenant: &'a str,
        record_id: &'a str,
    ) -> StoreFuture<'a, Result<RecordsReadReply, StoreError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.reads.fetch_add(1, Ordering::SeqCst);
            let mut reply = self.inner.records_read(tenant, record_id).await?;
            if self.tamper_read_data_cid.load(Ordering::SeqCst) {
                if let Some(record) = reply.record.as_mut() {
                    record.data_cid = "bafy-tampered".to_string();
                }
            }
            Ok(reply)
        })
    }

    fn records_query<'a>(
        &'a self,
        tenant: &'a str,
        filter: RecordsFilter,
    ) -> StoreFuture<'a, Result<RecordsQueryReply, StoreError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut reply = self.inner.records_query(tenant, filter).await?;
            for entry in &mut reply.entries {
                if self.strip_query_data.load(Ordering::SeqCst) {
                    entry.data = None;
                }
                if self.tamper_query_data_cid.load(Ordering::SeqCst) {
                    entry.data_cid = "bafy-tampered".to_string();
                }
            }
            Ok(reply)
        })
    }

    fn records_delete<'a>(
        &'a self,
        tenant: &'a str,
        record_id: &'a str,
    ) -> StoreFuture<'a, Result<DwnStatus, StoreError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.records_delete(tenant, record_id)
    }

    fn encrypt_module_path<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
        module_path: &'a str,
        plaintext: Vec<u8>,
    ) -> StoreFuture<'a, Result<EncryptedPayload, StoreError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .encrypt_module_path(tenant, module, module_path, plaintext)
    }

    fn decrypt_module_path<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
        module_path: &'a str,
        encryption: &'a EncryptionEnvelope,
        ciphertext: &'a [u8],
    ) -> StoreFuture<'a, Result<Vec<u8>, StoreError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .decrypt_module_path(tenant, module, module_path, encryption, ciphertext)
    }
}

#[tokio::test]
async fn key_store_read_fallback_and_integrity_checks() {
    // Covers: DWN-REC-001, DWN-PROTO-006
    let context = open_context(None).await;
    let recording = Arc::new(RecordingClient::new(context.client.clone()));
    let store = DwnKeyStore::new(recording.clone());
    let tenant = Some(TENANT_A);
    let key = private_key(9, &format!("{TENANT_A}#key1"));
    let key_id = format!("urn:jwk:{}", key.thumbprint().unwrap());

    store
        .set(tenant, &key_id, key.clone(), SetOptions::default())
        .await
        .unwrap();

    recording.strip_query_data.store(true, Ordering::SeqCst);
    assert_eq!(store.list(tenant).await.unwrap(), vec![key.clone()]);
    assert!(recording.reads() >= 1);

    recording.strip_query_data.store(false, Ordering::SeqCst);
    recording
        .tamper_query_data_cid
        .store(true, Ordering::SeqCst);
    recording.tamper_read_data_cid.store(true, Ordering::SeqCst);
    let mismatch = store.list(tenant).await;
    assert!(
        matches!(&mismatch, Err(StoreError::InvalidData { detail, .. }) if detail.contains("CID mismatch")),
        "{mismatch:?}"
    );

    recording
        .tamper_query_data_cid
        .store(false, Ordering::SeqCst);
    recording.strip_query_data.store(true, Ordering::SeqCst);
    let changed = store.list(tenant).await;
    assert!(
        matches!(&changed, Err(StoreError::InvalidData { detail, .. }) if detail.contains("changed while reading")),
        "{changed:?}"
    );
}

#[tokio::test]
async fn key_store_clear_caches_evicts_plaintext() {
    // Covers: DWN-PROTO-006
    let context = open_context(None).await;
    let recording = Arc::new(RecordingClient::new(context.client.clone()));
    let store = DwnKeyStore::new(recording.clone());
    let tenant = Some(TENANT_A);
    let key = private_key(10, &format!("{TENANT_A}#key1"));
    let key_id = format!("urn:jwk:{}", key.thumbprint().unwrap());

    store
        .set(tenant, &key_id, key.clone(), set_options(true))
        .await
        .unwrap();
    store.get(tenant, &key_id, true).await.unwrap();
    store.get(tenant, &key_id, true).await.unwrap();
    assert_eq!(recording.reads(), 0, "cached reads must not hit the DWN");

    store.clear_caches();
    assert_eq!(store.get(tenant, &key_id, true).await.unwrap(), Some(key));
    assert!(
        recording.reads() >= 1,
        "cleared cache must read from the DWN"
    );
}

#[tokio::test]
async fn clear_caches_preserves_in_memory_entries_and_evicts_only_dwn_caches() {
    // Covers: DWN-PROTO-006
    let did = portable_did(TENANT_A, None);

    let memory = InMemoryDidStore::default();
    memory
        .set(Some(TENANT_A), &did.uri, did.clone(), SetOptions::default())
        .await
        .unwrap();
    memory.clear_caches();
    assert_eq!(
        memory.get(Some(TENANT_A), &did.uri, false).await.unwrap(),
        Some(did.clone()),
        "an in-memory store has no separate cache to evict"
    );

    let context = open_context(None).await;
    let recording = Arc::new(RecordingClient::new(context.client.clone()));
    let store = DwnDidStore::new(recording.clone());
    store
        .set(Some(TENANT_A), &did.uri, did.clone(), set_options(true))
        .await
        .unwrap();
    store.get(Some(TENANT_A), &did.uri, true).await.unwrap();
    assert_eq!(recording.reads(), 0, "cached reads must not hit the DWN");

    store.clear_caches();
    assert_eq!(
        store.get(Some(TENANT_A), &did.uri, true).await.unwrap(),
        Some(did),
        "primary data must survive cache eviction"
    );
    assert!(
        recording.reads() >= 1,
        "evicted cache must read from the DWN"
    );
}

#[tokio::test]
async fn stores_isolate_tenants() {
    // Covers: DWN-AUTH-006
    let context = open_context(None).await;
    let store = DwnIdentityStore::new(context.client.clone());

    store
        .set(
            Some(TENANT_A),
            TENANT_A,
            identity(TENANT_A, "Alice"),
            SetOptions::default(),
        )
        .await
        .unwrap();
    store
        .set(
            Some(TENANT_B),
            TENANT_B,
            identity(TENANT_B, "Bob"),
            SetOptions::default(),
        )
        .await
        .unwrap();

    assert_eq!(
        store.get(Some(TENANT_A), TENANT_A, false).await.unwrap(),
        Some(identity(TENANT_A, "Alice"))
    );
    assert_eq!(
        store.get(Some(TENANT_B), TENANT_B, false).await.unwrap(),
        Some(identity(TENANT_B, "Bob"))
    );
    assert_eq!(store.list(Some(TENANT_A)).await.unwrap().len(), 1);
    assert_eq!(store.list(Some(TENANT_B)).await.unwrap().len(), 1);

    assert!(store.delete(Some(TENANT_A), TENANT_A).await.unwrap());
    assert_eq!(
        store.get(Some(TENANT_A), TENANT_A, false).await.unwrap(),
        None
    );
    assert_eq!(
        store.get(Some(TENANT_B), TENANT_B, false).await.unwrap(),
        Some(identity(TENANT_B, "Bob"))
    );
}

#[tokio::test]
async fn stores_reload_from_sqlite_after_reopen() {
    // Covers: DWN-REC-001, DWN-REC-002
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("agent-stores.sqlite");

    let identity_value = identity(TENANT_A, "Alice");
    let did_value = portable_did(TENANT_A, None);
    let key = private_key(12, &format!("{TENANT_A}#key1"));
    let key_id = format!("urn:jwk:{}", key.thumbprint().unwrap());

    let record_id_before = {
        let context = open_context(Some(&path)).await;
        let identities = DwnIdentityStore::new(context.client.clone());
        let dids = DwnDidStore::new(context.client.clone());
        let keys = DwnKeyStore::new(context.client.clone());
        let tenant = Some(TENANT_A);

        identities
            .set(
                tenant,
                &identity_value.uri,
                identity_value.clone(),
                SetOptions::default(),
            )
            .await
            .unwrap();
        dids.set(
            tenant,
            &did_value.uri,
            did_value.clone(),
            SetOptions::default(),
        )
        .await
        .unwrap();
        keys.set(tenant, &key_id, key.clone(), SetOptions::default())
            .await
            .unwrap();

        raw_records(
            context.client.as_ref(),
            TENANT_A,
            IDENTITY_STORE_MODULE_URI,
            "identityMetadata",
        )
        .await[0]
            .record_id
            .clone()
    };

    let context = open_context(Some(&path)).await;
    let identities = DwnIdentityStore::new(context.client.clone());
    let dids = DwnDidStore::new(context.client.clone());
    let keys = DwnKeyStore::new(context.client.clone());
    let tenant = Some(TENANT_A);

    assert_eq!(
        identities
            .get(tenant, &identity_value.uri, false)
            .await
            .unwrap(),
        Some(identity_value.clone())
    );
    assert_eq!(identities.list(tenant).await.unwrap().len(), 1);
    assert_eq!(
        dids.get(tenant, &did_value.uri, false)
            .await
            .unwrap()
            .map(|did| did.uri),
        Some(did_value.uri.clone())
    );
    assert_eq!(
        keys.get(tenant, &key_id, false).await.unwrap(),
        Some(key.clone())
    );

    let reopened = raw_records(
        context.client.as_ref(),
        TENANT_A,
        IDENTITY_STORE_MODULE_URI,
        "identityMetadata",
    )
    .await;
    assert_eq!(reopened[0].record_id, record_id_before);

    let updated = identity(TENANT_A, "Alice Reopened");
    identities
        .set(
            tenant,
            &updated.uri,
            updated.clone(),
            SetOptions {
                update_existing: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        identities.get(tenant, &updated.uri, false).await.unwrap(),
        Some(updated)
    );
    let after_update = raw_records(
        context.client.as_ref(),
        TENANT_A,
        IDENTITY_STORE_MODULE_URI,
        "identityMetadata",
    )
    .await;
    assert_eq!(after_update[0].record_id, record_id_before);

    assert!(keys.delete(tenant, &key_id).await.unwrap());
    assert!(dids.delete(tenant, &did_value.uri).await.unwrap());
    assert_eq!(keys.get(tenant, &key_id, false).await.unwrap(), None);
    assert_eq!(dids.list(tenant).await.unwrap(), Vec::<PortableDid>::new());
}

#[tokio::test]
async fn store_wire_format_matches_typescript() {
    // Covers: DWN-PROTO-001, DWN-PROTO-006
    let context = open_context(None).await;
    let identities = DwnIdentityStore::new(context.client.clone());
    let keys = DwnKeyStore::new(context.client.clone());
    let tenant = Some(TENANT_A);
    let identity_value = identity(TENANT_A, "Alice");
    let identity_id = identity_value.uri.clone();
    let key = private_key(13, &format!("{TENANT_A}#key1"));
    let key_id = format!("urn:jwk:{}", key.thumbprint().unwrap());

    identities
        .set(tenant, &identity_id, identity_value, SetOptions::default())
        .await
        .unwrap();
    keys.set(tenant, &key_id, key, SetOptions::default())
        .await
        .unwrap();

    assert_eq!(
        serde_json::to_value(identity_module_definition()).unwrap(),
        json!({
            "module": IDENTITY_STORE_MODULE_URI,
            "published": false,
            "types": {
                "portableDid": {
                    "schema": PORTABLE_DID_SCHEMA,
                    "dataFormats": ["application/json"]
                },
                "identityMetadata": {
                    "schema": IDENTITY_METADATA_SCHEMA,
                    "dataFormats": ["application/json"]
                }
            },
            "structure": {
                "portableDid": {},
                "identityMetadata": {}
            }
        })
    );
    assert_eq!(
        serde_json::to_value(jwk_module_definition()).unwrap(),
        json!({
            "module": JWK_STORE_MODULE_URI,
            "published": false,
            "types": {
                "privateJwk": {
                    "schema": PRIVATE_JWK_SCHEMA,
                    "dataFormats": ["application/json"],
                    "encryptionRequired": true
                }
            },
            "structure": {
                "privateJwk": {}
            }
        })
    );

    let installed = context
        .client
        .modules_query(TENANT_A, JWK_STORE_MODULE_URI)
        .await
        .unwrap()
        .entries
        .swap_remove(0);
    assert_eq!(installed.module, JWK_STORE_MODULE_URI);
    assert!(!installed.published);
    assert_eq!(
        installed.types["privateJwk"].schema.as_deref(),
        Some(PRIVATE_JWK_SCHEMA)
    );
    assert_eq!(
        installed.types["privateJwk"].data_formats.as_deref(),
        Some(["application/json".to_string()].as_slice())
    );
    assert_eq!(
        installed.types["privateJwk"].encryption_required,
        Some(true)
    );
    assert!(installed.key_agreement.is_some());
    assert!(installed.structure["privateJwk"].key_agreement.is_some());

    let records = raw_records(
        context.client.as_ref(),
        TENANT_A,
        JWK_STORE_MODULE_URI,
        "privateJwk",
    )
    .await;
    let envelope = records[0].encryption.as_ref().expect("encrypted record");
    let envelope_json = serde_json::to_value(envelope).unwrap();
    assert_eq!(envelope_json["algorithm"], "A256CTR");
    assert_eq!(
        base64url
            .decode(envelope_json["initializationVector"].as_str().unwrap())
            .unwrap()
            .len(),
        16
    );
    let key_encryption = &envelope_json["keyEncryption"][0];
    assert_eq!(key_encryption["derivationScheme"], "modulePath");
    assert_eq!(key_encryption["algorithm"], "X25519-HKDF-SHA256+A256KW");
    assert_eq!(key_encryption["ephemeralPublicKey"]["kty"], "OKP");
    assert_eq!(key_encryption["ephemeralPublicKey"]["crv"], "X25519");

    let root_key_id = format!("{TENANT_A}#enc");
    let derived = context
        .keys
        .key_manager
        .derive_public_jwk(
            &root_key_id,
            vec![
                "modulePath".to_string(),
                JWK_STORE_MODULE_URI.to_string(),
                "privateJwk".to_string(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        key_encryption["keyId"].as_str().unwrap(),
        derived.thumbprint().unwrap()
    );
}

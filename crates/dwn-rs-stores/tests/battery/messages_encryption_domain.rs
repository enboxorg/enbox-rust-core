//! Encryption-domain (`enc:`) membership and module-scoped message feeds.
//!
//! Proves the write-side attribution, the canonical query scope set, the
//! authorized Permissions/Encryption shadow inventory, and the module-root vs
//! subtree grant classification across `MessagesQuery`, `MessagesSubscribe`,
//! and `MessagesRead` against real signed admission.
//!
//! Covers: DWN-SYNC-001, ENBOX-SYNC-001, DWN-REC-004, DWN-REC-005,
//! DWN-REC-007, DWN-ENC-001, DWN-AUTH-005, ENBOX-ENC-002.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use dwn_rs_core::auth::PrivateJwkSigner;
use dwn_rs_core::cid::generate_dag_pb_cid_from_bytes;
use dwn_rs_core::dwn::builder::{build_native_dwn_with_resolver, NativeDwnConfig, NativeDwnStores};
use dwn_rs_core::dwn::Dwn;
use dwn_rs_core::encryption::module::{
    GRANT_KEY_PAYLOAD_SCHEMA_URI, WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI,
};
use dwn_rs_core::encryption::{
    ContentEncryptionAlgorithm, EncryptionEnvelope, KeyAgreementAlgorithm, KeyEncryption,
    ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI,
    ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
};
use dwn_rs_core::errors::DataStoreError;
use dwn_rs_core::interfaces::messages::modules::{
    Action, ActionWho, Can, Definition, RuleSet, Type, Who,
};
use dwn_rs_core::interfaces::replies::Response;
use dwn_rs_core::permissions::{PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI};
use dwn_rs_core::stores::durable_event_log::DurableEventLog;
use dwn_rs_core::stores::memory::{MemoryMessageStore, MemoryResumableTaskStore};
use dwn_rs_core::stores::replication_feed_reader::Fingerprint;
use dwn_rs_core::stores::state_index::MemoryStateIndex;
use dwn_rs_core::stores::wake::InProcessWakeBus;
use dwn_rs_core::stores::write_resolver::MessageStoreInitialWriteResolver;
use dwn_rs_core::stores::{
    DataStore, DataStoreGetResult, DataStorePutResult, EventLog, MessageStore,
    ReplicationFeedReader, ResumableTaskStore, StateIndex,
};
use dwn_rs_core::testing::{
    bob_signer, signature_for_descriptor, signed_write_message, signer_for, test_resolver,
    WriteSpec,
};
use dwn_rs_core::{Descriptor, MapValue, Message, Reply, Value};
use serde_json::{json, Value as JsonValue};

use crate::common::TempDb;
use dwn_rs_stores::{SqliteNativeDwn, SqliteResumableTaskStore, SqliteStateIndex, SqliteStore};

const TENANT: &str = "did:example:alice";
const DELEGATE: &str = "did:example:bob";
const APP: &str = "http://example.com/app";
const OTHER: &str = "http://example.com/other";
/// 43 base64url characters, the delivery key identifier shape.
const KEY_ID: &str = "Xf7dO2vUf2-ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI";

const CONFIGURE_TIME: &str = "2025-01-01T00:00:00.000000Z";
const NOTE_TIME: &str = "2025-01-01T00:00:01.000000Z";
const GRANT_TIME: &str = "2025-01-01T00:00:02.000000Z";
const GRANT_KEY_TIME: &str = "2025-01-01T00:00:03.000000Z";
const WRAPPED_TIME: &str = "2025-01-01T00:00:04.000000Z";
const OTHER_GRANT_TIME: &str = "2025-01-01T00:00:05.000000Z";
const UNRELATED_TIME: &str = "2025-01-01T00:00:06.000000Z";
const QUERY_TIME: &str = "2025-01-02T00:00:00.000000Z";
const FAR_FUTURE: &str = "2099-01-01T00:00:00.000000Z";

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Backend-neutral node surface
// ---------------------------------------------------------------------------

/// The slice of a DWN node the encryption-domain matrix needs.
trait Node: Send + Sync {
    fn process(&self, message: JsonValue, data: Option<Bytes>) -> BoxFuture<'_, Response<Reply>>;
    fn fingerprint(&self, scopes: &[String]) -> BoxFuture<'_, Fingerprint>;
    fn stored_message(&self, cid: &str) -> BoxFuture<'_, Option<Message<Descriptor>>>;
}

fn reply_query(reply: Response<Reply>) -> dwn_rs_core::interfaces::replies::messages::Query {
    assert_eq!(
        reply.status.code, 200,
        "MessagesQuery failed: {}",
        reply.status.detail
    );
    let Reply::MessageQuery(query) = reply.reply else {
        panic!("expected MessagesQuery reply, got {:?}", reply.status);
    };
    *query
}

fn entry_cids(query: &dwn_rs_core::interfaces::replies::messages::Query) -> BTreeSet<String> {
    query
        .entries
        .as_ref()
        .expect("entries")
        .iter()
        .map(|entry| entry.cid.to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// Message fixtures
// ---------------------------------------------------------------------------

fn app_definition() -> Definition {
    Definition {
        module: APP.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([(
            "note".to_string(),
            Type {
                schema: None,
                data_formats: Some(vec!["text/plain".to_string()]),
                encryption_required: None,
            },
        )]),
        structure: BTreeMap::from([(
            "note".to_string(),
            RuleSet {
                actions: vec![Action::Who(ActionWho {
                    who: Who::Anyone,
                    of: None,
                    can: vec![Can::Create, Can::Read],
                })],
                ..Default::default()
            },
        )]),
    }
}

async fn signed_configure(module: &str, timestamp: &str) -> JsonValue {
    let descriptor = json!({
        "interface": "Modules",
        "method": "Configure",
        "messageTimestamp": timestamp,
        "definition": app_definition_for(module),
    });
    let signature = signature_for_descriptor(&descriptor, json!({}), signer_for(TENANT)).await;
    json!({
        "descriptor": descriptor,
        "authorization": { "signature": signature },
    })
}

fn app_definition_for(module: &str) -> JsonValue {
    let mut definition = app_definition();
    definition.module = module.to_string();
    serde_json::to_value(definition).expect("definition json")
}

async fn signed_note(module: &str, timestamp: &str) -> (JsonValue, Bytes) {
    let data = Bytes::from_static(b"hello");
    let message = signed_write_message(WriteSpec {
        module: module.to_string(),
        module_path: "note".to_string(),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        published: Some(true),
        ..WriteSpec::new(timestamp)
    })
    .await;
    (message, data)
}

/// A permission grant record whose `module` tag names the granted module.
async fn signed_grant(
    scope: JsonValue,
    grantee: &str,
    tagged_module: &str,
    timestamp: &str,
) -> (JsonValue, Bytes, String) {
    signed_grant_with_expiry(scope, grantee, tagged_module, timestamp, FAR_FUTURE).await
}

async fn signed_grant_with_expiry(
    scope: JsonValue,
    grantee: &str,
    tagged_module: &str,
    timestamp: &str,
    expires: &str,
) -> (JsonValue, Bytes, String) {
    let data = Bytes::from(
        serde_json::to_vec(&json!({
            "dateExpires": expires,
            "scope": scope,
            "delegated": true,
        }))
        .expect("grant data"),
    );
    let message = signed_write_message(WriteSpec {
        module: PERMISSIONS_MODULE_URI.to_string(),
        module_path: PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(grantee.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(tagged_module.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let record_id = message["recordId"]
        .as_str()
        .expect("grant record id")
        .to_string();
    (message, data, record_id)
}

fn messages_scope(
    module: Option<&str>,
    module_path: Option<&str>,
    context: Option<&str>,
) -> JsonValue {
    let mut scope = json!({"interface": "Messages", "method": "Read"});
    if let Some(module) = module {
        scope["module"] = json!(module);
    }
    if let Some(path) = module_path {
        scope["modulePath"] = json!(path);
    }
    if let Some(context) = context {
        scope["contextId"] = json!(context);
    }
    scope
}

fn records_scope(module: &str) -> JsonValue {
    json!({"interface": "Records", "method": "Read", "module": module})
}

fn delivery_tags(grant_id: &str, module: &str) -> MapValue {
    MapValue::from([
        ("grantId".to_string(), Value::String(grant_id.to_string())),
        ("module".to_string(), Value::String(module.to_string())),
        ("keyId".to_string(), Value::String(KEY_ID.to_string())),
    ])
}

fn grant_key_envelope() -> EncryptionEnvelope {
    EncryptionEnvelope {
        algorithm: ContentEncryptionAlgorithm::A256Ctr,
        initialization_vector: "oKGio6SlpqeoqaqrrK2urw".to_string(),
        key_encryption: vec![KeyEncryption::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: KEY_ID.to_string(),
            ephemeral_public_key: serde_json::from_value(json!({
                "kty": "OKP",
                "crv": "X25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            }))
            .expect("ephemeral key"),
            encrypted_key: "a2V5".to_string(),
        }],
    }
}

async fn signed_grant_key(
    grant_id: &str,
    tagged_module: &str,
    timestamp: &str,
) -> (JsonValue, Bytes) {
    let data = Bytes::from_static(b"grant-key-blob");
    let message = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
        recipient: Some(DELEGATE.to_string()),
        tags: Some(delivery_tags(grant_id, tagged_module)),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: Some(GRANT_KEY_PAYLOAD_SCHEMA_URI.to_string()),
        encryption: Some(grant_key_envelope()),
        ..WriteSpec::new(timestamp)
    })
    .await;
    (message, data)
}

async fn signed_wrapped_grant_key(
    grant_id: &str,
    tagged_module: &str,
    timestamp: &str,
) -> (JsonValue, Bytes) {
    let data = Bytes::from(
        serde_json::to_vec(&json!({
            "format": "enbox/wrapped-grant-key@1",
            "keyEncryption": {
                "algorithm": "X25519-HKDF-SHA256+A256KW",
                "keyId": KEY_ID,
                "ephemeralPublicKey": {"kty": "OKP", "crv": "X25519", "x": KEY_ID},
                "encryptedKey": "a2V5",
            },
            "contentEncryption": {"algorithm": "A256CTR", "initializationVector": "aXY"},
            "ciphertext": "Y2lwaGVy",
        }))
        .expect("wrapped envelope"),
    );
    let message = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH.to_string(),
        recipient: Some(DELEGATE.to_string()),
        tags: Some(delivery_tags(grant_id, tagged_module)),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: Some(WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI.to_string()),
        ..WriteSpec::new(timestamp)
    })
    .await;
    (message, data)
}

async fn signed_messages_query(
    filters: JsonValue,
    signer: PrivateJwkSigner,
    grants: &[String],
    cids_only: bool,
) -> JsonValue {
    let mut descriptor = json!({
        "interface": "Messages",
        "method": "Query",
        "messageTimestamp": QUERY_TIME,
        "filters": filters,
    });
    if cids_only {
        descriptor["cidsOnly"] = json!(true);
    }
    if !grants.is_empty() {
        descriptor["permissionGrantIds"] = json!(grants);
    }
    sign_messages_descriptor(descriptor, signer, grants).await
}

async fn signed_messages_read(
    message_cid: &str,
    signer: PrivateJwkSigner,
    grants: &[String],
) -> JsonValue {
    let mut descriptor = json!({
        "interface": "Messages",
        "method": "Read",
        "messageCid": message_cid,
        "messageTimestamp": QUERY_TIME,
    });
    if !grants.is_empty() {
        descriptor["permissionGrantIds"] = json!(grants);
    }
    sign_messages_descriptor(descriptor, signer, grants).await
}

async fn sign_messages_descriptor(
    descriptor: JsonValue,
    signer: PrivateJwkSigner,
    grants: &[String],
) -> JsonValue {
    // Sign the parsed descriptor's canonical form: the handler recomputes the
    // descriptor CID from the typed descriptor, not from the raw request JSON.
    let parsed: Descriptor = serde_json::from_value(descriptor.clone())
        .unwrap_or_else(|error| panic!("messages descriptor {descriptor:?}: {error}"));
    let descriptor = serde_json::to_value(&parsed).expect("canonical descriptor");
    let mut payload = json!({
        "descriptorCid": dwn_rs_core::cid::generate_cid_from_serialized(&parsed)
            .expect("descriptor cid")
            .to_string(),
    });
    if !grants.is_empty() {
        payload["permissionGrantIds"] = json!(grants);
    }
    let signature = dwn_rs_core::auth::Jws::create(
        serde_json::to_vec(&payload).expect("payload").as_slice(),
        &[signer],
    )
    .await
    .expect("signature");
    json!({
        "descriptor": descriptor,
        "authorization": { "signature": signature },
    })
}

fn module_filter(module: &str) -> JsonValue {
    json!({ "module": module })
}

fn message_cid(message: &JsonValue) -> String {
    let parsed: Message<Descriptor> =
        serde_json::from_value(message.clone()).expect("message parses");
    parsed.cid().expect("message cid").to_string()
}

// ---------------------------------------------------------------------------
// Primary fixture
// ---------------------------------------------------------------------------

struct Fixture {
    configure: String,
    note: String,
    grant: String,
    grant_key: String,
    wrapped: String,
    other_grant: String,
    unrelated: String,
    unscoped_grant: String,
    unscoped_grant_id: String,
    extra_app_entries: Vec<String>,
}

impl Fixture {
    /// Every record the module filter and its shadow branches enumerate.
    fn app_entries(&self) -> BTreeSet<String> {
        let mut entries = BTreeSet::from([
            self.configure.clone(),
            self.note.clone(),
            self.grant.clone(),
            self.grant_key.clone(),
            self.wrapped.clone(),
        ]);
        entries.extend(self.extra_app_entries.iter().cloned());
        entries
    }

    fn add_app_entry(&mut self, cid: String) {
        self.extra_app_entries.push(cid);
    }

    fn global_entries(&self) -> BTreeSet<String> {
        let mut entries = self.app_entries();
        entries.insert(self.other_grant.clone());
        entries.insert(self.unrelated.clone());
        entries.insert(self.unscoped_grant.clone());
        entries
    }
}

async fn admit(node: &impl Node, message: JsonValue, data: Option<Bytes>) {
    let reply = node.process(message, data).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

async fn seed_primary(node: &impl Node) -> Fixture {
    let configure = signed_configure(APP, CONFIGURE_TIME).await;
    admit(node, configure.clone(), None).await;

    let (note, note_data) = signed_note(APP, NOTE_TIME).await;
    admit(node, note.clone(), Some(note_data)).await;

    // Records grant that authorizes the standalone key deliveries.
    let (grant, grant_data, grant_id) =
        signed_grant(records_scope(APP), DELEGATE, APP, GRANT_TIME).await;
    admit(node, grant.clone(), Some(grant_data)).await;

    let (grant_key, grant_key_data) = signed_grant_key(&grant_id, APP, GRANT_KEY_TIME).await;
    admit(node, grant_key.clone(), Some(grant_key_data)).await;

    let (wrapped, wrapped_data) = signed_wrapped_grant_key(&grant_id, APP, WRAPPED_TIME).await;
    admit(node, wrapped.clone(), Some(wrapped_data)).await;

    // An unrelated module's delivery must stay out of the app feed.
    let (other_grant, other_data, other_grant_id) =
        signed_grant(records_scope(OTHER), DELEGATE, OTHER, OTHER_GRANT_TIME).await;
    admit(node, other_grant.clone(), Some(other_data)).await;
    let (unrelated, unrelated_data) =
        signed_grant_key(&other_grant_id, OTHER, UNRELATED_TIME).await;
    admit(node, unrelated.clone(), Some(unrelated_data)).await;

    // An unscoped `Messages` grant carries no module tag, so it stays out of
    // the app-scoped node inventory while still authorizing the whole tenant.
    let (unscoped_grant, unscoped_data, unscoped_grant_id) = signed_grant(
        json!({"interface": "Messages", "method": "Read"}),
        DELEGATE,
        OTHER,
        "2025-01-01T00:01:00.000000Z",
    )
    .await;
    admit(node, unscoped_grant.clone(), Some(unscoped_data)).await;

    Fixture {
        configure: message_cid(&configure),
        note: message_cid(&note),
        grant: message_cid(&grant),
        grant_key: message_cid(&grant_key),
        wrapped: message_cid(&wrapped),
        other_grant: message_cid(&other_grant),
        unrelated: message_cid(&unrelated),
        unscoped_grant: message_cid(&unscoped_grant),
        unscoped_grant_id,
        extra_app_entries: Vec::new(),
    }
}

/// The module-root, subtree, and context-subtree `Messages` grants. Each is a
/// Permissions record tagged for the app module, so each also joins the app
/// node inventory exactly as the authorized shadow rule requires.
struct Delegates {
    module_root: String,
    module_root_id: String,
    subtree: String,
    subtree_id: String,
    subtree_context: String,
    subtree_context_id: String,
}

async fn seed_delegates(node: &impl Node, fixture: &mut Fixture) -> Delegates {
    let (module_root, module_root_data, module_root_record_id) = signed_grant(
        messages_scope(Some(APP), None, None),
        DELEGATE,
        APP,
        "2025-01-01T00:01:01.000000Z",
    )
    .await;
    admit(node, module_root.clone(), Some(module_root_data)).await;

    let (subtree, subtree_data, subtree_id) = signed_grant(
        messages_scope(Some(APP), Some("note"), None),
        DELEGATE,
        APP,
        "2025-01-01T00:01:02.000000Z",
    )
    .await;
    admit(node, subtree.clone(), Some(subtree_data)).await;

    let (subtree_context, subtree_context_data, subtree_context_id) = signed_grant(
        messages_scope(Some(APP), None, Some("ctx-1")),
        DELEGATE,
        APP,
        "2025-01-01T00:01:03.000000Z",
    )
    .await;
    admit(node, subtree_context.clone(), Some(subtree_context_data)).await;

    let delegates = Delegates {
        module_root: message_cid(&module_root),
        module_root_id: module_root_record_id,
        subtree: message_cid(&subtree),
        subtree_id,
        subtree_context: message_cid(&subtree_context),
        subtree_context_id,
    };
    fixture.add_app_entry(delegates.module_root.clone());
    fixture.add_app_entry(delegates.subtree.clone());
    fixture.add_app_entry(delegates.subtree_context.clone());
    delegates
}

fn xor_cids(cids: impl IntoIterator<Item = String>) -> Fingerprint {
    let mut fingerprint = Fingerprint::default();
    for cid in cids {
        dwn_rs_core::stores::replication_feed_reader::xor_in_place(
            &mut fingerprint,
            &dwn_rs_core::stores::replication_feed_reader::cid_contribution(&cid),
        );
    }
    fingerprint
}

async fn app_scope_identity(node: &impl Node) -> Fingerprint {
    node.fingerprint(&[
        format!("module:{APP}"),
        format!("perm:{APP}"),
        format!("enc:{APP}"),
    ])
    .await
}

/// Owner and unscoped-delegate feeds: full inventory, exact fingerprint identity.
async fn assert_full_app_feed(node: &impl Node, fixture: &Fixture) {
    let expected_fingerprint = xor_cids(fixture.app_entries());
    assert_eq!(app_scope_identity(node).await, expected_fingerprint);

    // Owner: no grant invocation.
    let reply = reply_query(
        node.process(
            signed_messages_query(json!([module_filter(APP)]), signer_for(TENANT), &[], false)
                .await,
            None,
        )
        .await,
    );
    assert_eq!(entry_cids(&reply), fixture.app_entries());
    assert_eq!(
        reply.fingerprint.as_deref(),
        Some(expected_fingerprint.hex().as_str())
    );

    // Unscoped delegate: module filters are requested explicitly.
    let reply = reply_query(
        node.process(
            signed_messages_query(
                json!([module_filter(APP)]),
                bob_signer(),
                std::slice::from_ref(&fixture.unscoped_grant_id),
                false,
            )
            .await,
            None,
        )
        .await,
    );
    assert_eq!(entry_cids(&reply), fixture.app_entries());
    assert_eq!(
        reply.fingerprint.as_deref(),
        Some(expected_fingerprint.hex().as_str())
    );
}

// ---------------------------------------------------------------------------
// Node implementations
// ---------------------------------------------------------------------------

type MemoryDwn = Dwn<
    MemoryMessageStore,
    TestMemoryDataStore,
    MemoryStateIndex,
    DurableEventLog<MemoryMessageStore, InProcessWakeBus>,
    MemoryResumableTaskStore,
    MemoryMessageStore,
    (),
    dwn_rs_core::AllowAllTenantGate,
>;

struct MemoryNode {
    dwn: MemoryDwn,
    store: MemoryMessageStore,
}

impl Node for MemoryNode {
    fn process(&self, message: JsonValue, data: Option<Bytes>) -> BoxFuture<'_, Response<Reply>> {
        Box::pin(self.dwn.process_message_with_data(TENANT, message, data))
    }

    fn fingerprint(&self, scopes: &[String]) -> BoxFuture<'_, Fingerprint> {
        let store = self.store.clone();
        let scopes = scopes.to_vec();
        Box::pin(async move {
            store
                .fingerprint(TENANT, &scopes)
                .await
                .expect("fingerprint")
        })
    }

    fn stored_message(&self, cid: &str) -> BoxFuture<'_, Option<Message<Descriptor>>> {
        let store = self.store.clone();
        let cid = cid.to_string();
        Box::pin(async move {
            MessageStore::get(&store, TENANT, &cid)
                .await
                .expect("stored message")
        })
    }
}

type SqliteDwn = Dwn<
    SqliteStore,
    SqliteStore,
    SqliteStateIndex,
    DurableEventLog<SqliteStore, InProcessWakeBus>,
    SqliteResumableTaskStore,
    SqliteStore,
    (),
    dwn_rs_core::AllowAllTenantGate,
>;

struct SqliteNode {
    dwn: Arc<SqliteDwn>,
    store: SqliteStore,
}

impl Node for SqliteNode {
    fn process(&self, message: JsonValue, data: Option<Bytes>) -> BoxFuture<'_, Response<Reply>> {
        Box::pin(self.dwn.process_message_with_data(TENANT, message, data))
    }

    fn fingerprint(&self, scopes: &[String]) -> BoxFuture<'_, Fingerprint> {
        let store = self.store.clone();
        let scopes = scopes.to_vec();
        Box::pin(async move {
            store
                .fingerprint(TENANT, &scopes)
                .await
                .expect("fingerprint")
        })
    }

    fn stored_message(&self, cid: &str) -> BoxFuture<'_, Option<Message<Descriptor>>> {
        let store = self.store.clone();
        let cid = cid.to_string();
        Box::pin(async move {
            MessageStore::get(&store, TENANT, &cid)
                .await
                .expect("stored message")
        })
    }
}

/// Minimal in-memory `DataStore` so the memory node can run the same signed
/// admission path as SQLite.
type DataRows = BTreeMap<(String, String, String), Vec<u8>>;

#[derive(Clone, Default)]
struct TestMemoryDataStore {
    rows: Arc<Mutex<DataRows>>,
}

impl DataStore for TestMemoryDataStore {
    async fn open(&mut self) -> Result<(), DataStoreError> {
        Ok(())
    }

    async fn close(&mut self) {}

    async fn put<T: futures_util::Stream<Item = Bytes> + Send + Unpin>(
        &self,
        tenant: &str,
        record_id: &str,
        data_cid: &str,
        mut data_stream: T,
    ) -> Result<DataStorePutResult, DataStoreError> {
        use futures_util::StreamExt;

        let mut bytes = Vec::new();
        while let Some(chunk) = data_stream.next().await {
            bytes.extend_from_slice(&chunk);
        }
        self.rows.lock().expect("data rows").insert(
            (
                tenant.to_string(),
                record_id.to_string(),
                data_cid.to_string(),
            ),
            bytes.clone(),
        );
        Ok(DataStorePutResult {
            data_size: bytes.len(),
        })
    }

    async fn get(
        &self,
        tenant: &str,
        record_id: &str,
        data_cid: &str,
    ) -> Result<Option<DataStoreGetResult>, DataStoreError> {
        let bytes = self
            .rows
            .lock()
            .expect("data rows")
            .get(&(
                tenant.to_string(),
                record_id.to_string(),
                data_cid.to_string(),
            ))
            .cloned();
        Ok(bytes.map(|bytes| {
            let data_size = bytes.len();
            DataStoreGetResult {
                data_size,
                data_stream: Box::pin(futures_util::stream::once(
                    async move { Ok(Bytes::from(bytes)) },
                )),
            }
        }))
    }

    async fn delete(
        &self,
        tenant: &str,
        record_id: &str,
        data_cid: &str,
    ) -> Result<(), DataStoreError> {
        self.rows.lock().expect("data rows").remove(&(
            tenant.to_string(),
            record_id.to_string(),
            data_cid.to_string(),
        ));
        Ok(())
    }

    async fn clear(&self) -> Result<(), DataStoreError> {
        self.rows.lock().expect("data rows").clear();
        Ok(())
    }
}

async fn memory_node() -> MemoryNode {
    let bus = InProcessWakeBus::new();
    let store = MemoryMessageStore::default().with_waker_publisher(bus.clone());
    let resolver = Arc::new(MessageStoreInitialWriteResolver::new(Arc::new(
        store.clone(),
    )));
    let mut event_log = DurableEventLog::new(store.clone(), bus, Some(resolver), None);
    let public_keys = test_resolver();

    let mut data_store = TestMemoryDataStore::default();
    let mut state_index = MemoryStateIndex::default();
    let mut resumable = MemoryResumableTaskStore::default();
    MessageStore::open(&mut store.clone())
        .await
        .expect("memory store");
    data_store.open().await.expect("data store");
    state_index.open().await.expect("state index");
    event_log.open().await.expect("event log");
    resumable.open().await.expect("resumable store");

    let dwn = build_native_dwn_with_resolver(
        NativeDwnConfig {
            stores: NativeDwnStores {
                message_store: store.clone(),
                data_store,
                state_index,
                event_log: event_log.clone(),
                resumable_task_store: resumable,
                replication_feed_reader: store.clone(),
            },
            tenant_gate: dwn_rs_core::AllowAllTenantGate,
        },
        public_keys.clone(),
    );

    MemoryNode { dwn, store }
}

async fn sqlite_node_in_memory() -> SqliteNode {
    let (event_log, store) = DurableEventLog::paired_message_store(
        |publisher| Ok::<_, std::convert::Infallible>(SqliteStore::in_memory(Some(publisher))),
        None,
    )
    .expect("paired stores");
    finish_sqlite_node(store, event_log).await
}

async fn sqlite_node_at(path: &std::path::Path) -> SqliteNode {
    let (event_log, store) = DurableEventLog::paired_message_store(
        |publisher| Ok::<_, std::convert::Infallible>(SqliteStore::new(path, publisher)),
        None,
    )
    .expect("paired stores");
    finish_sqlite_node(store, event_log).await
}

async fn finish_sqlite_node(
    store: SqliteStore,
    event_log: DurableEventLog<SqliteStore, InProcessWakeBus>,
) -> SqliteNode {
    use dwn_rs_core::dwn::builder::open_native_stores;

    let resolver = test_resolver();
    let state_index = SqliteStateIndex::new(&store);
    let stores = open_native_stores(NativeDwnStores {
        message_store: store.clone(),
        data_store: store.clone(),
        state_index: state_index.clone(),
        event_log: event_log.clone(),
        resumable_task_store: SqliteResumableTaskStore::new(&store),
        replication_feed_reader: store.clone(),
    })
    .await
    .expect("open stores");
    let dwn = Arc::new(build_native_dwn_with_resolver(
        NativeDwnConfig {
            stores,
            tenant_gate: dwn_rs_core::AllowAllTenantGate,
        },
        resolver.clone(),
    ));
    SqliteNode { dwn, store }
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

async fn scenario_primary_vector(node: &impl Node) {
    let fixture = seed_primary(node).await;
    assert_full_app_feed(node, &fixture).await;

    // `enc:APP` must be non-zero and cover exactly the two tagged deliveries.
    let expected_enc = xor_cids([fixture.grant_key.clone(), fixture.wrapped.clone()]);
    assert_eq!(
        node.fingerprint(&[format!("enc:{APP}")]).await,
        expected_enc,
        "enc:APP must fold both standalone deliveries"
    );
    assert_eq!(
        node.fingerprint(&[format!("perm:{APP}")]).await,
        xor_cids([fixture.grant.clone()]),
        "perm:APP must fold every permission record tagged for the module"
    );
}

async fn scenario_filter_eligibility(node: &impl Node) {
    let fixture = seed_primary(node).await;
    let expected_app = xor_cids(fixture.app_entries());

    // Empty filters: global domain, every retained entry.
    let reply = reply_query(
        node.process(
            signed_messages_query(json!([]), signer_for(TENANT), &[], false).await,
            None,
        )
        .await,
    );
    assert_eq!(entry_cids(&reply), fixture.global_entries());
    let global = node.fingerprint(&["".to_string()]).await;
    assert_eq!(reply.fingerprint.as_deref(), Some(global.hex().as_str()));
    assert_eq!(global, xor_cids(fixture.global_entries()));

    // Duplicate module filters fold each domain once.
    let reply = reply_query(
        node.process(
            signed_messages_query(
                json!([module_filter(APP), module_filter(APP)]),
                signer_for(TENANT),
                &[],
                false,
            )
            .await,
            None,
        )
        .await,
    );
    assert_eq!(
        reply.fingerprint.as_deref(),
        Some(expected_app.hex().as_str())
    );

    // Explicit core modules fail closed but still serve entries.
    for core in [PERMISSIONS_MODULE_URI, ENCRYPTION_MODULE_URI] {
        let response = node
            .process(
                signed_messages_query(json!([module_filter(core)]), signer_for(TENANT), &[], false)
                    .await,
                None,
            )
            .await;
        assert_eq!(response.status.code, 200, "{}", response.status.detail);
        let reply = reply_query(response);
        assert!(
            reply.fingerprint.is_none(),
            "explicit {core} must omit fingerprint"
        );
        assert!(!entry_cids(&reply).is_empty(), "entries are still served");
    }

    // Mixed core + app modules also fail closed.
    for mixed in [
        json!([module_filter(APP), module_filter(PERMISSIONS_MODULE_URI)]),
        json!([module_filter(APP), module_filter(ENCRYPTION_MODULE_URI)]),
        json!([
            module_filter(APP),
            module_filter(PERMISSIONS_MODULE_URI),
            module_filter(ENCRYPTION_MODULE_URI)
        ]),
    ] {
        let reply = reply_query(
            node.process(
                signed_messages_query(mixed, signer_for(TENANT), &[], false).await,
                None,
            )
            .await,
        );
        assert!(reply.fingerprint.is_none());
        assert!(!entry_cids(&reply).is_empty());
    }

    // Empty module filter: Rust divergence, fingerprint omitted.
    let reply = reply_query(
        node.process(
            signed_messages_query(json!([module_filter("")]), signer_for(TENANT), &[], false).await,
            None,
        )
        .await,
    );
    assert!(reply.fingerprint.is_none());

    // Narrowed filters omit the fingerprint but keep serving entries.
    for narrowed in [
        json!([{"module": APP, "modulePath": "note"}]),
        json!([{"module": APP, "method": "Configure"}]),
    ] {
        let reply = reply_query(
            node.process(
                signed_messages_query(narrowed, signer_for(TENANT), &[], false).await,
                None,
            )
            .await,
        );
        assert!(reply.fingerprint.is_none());
    }

    // cidsOnly keeps the same inventory and fingerprint.
    let reply = reply_query(
        node.process(
            signed_messages_query(json!([module_filter(APP)]), signer_for(TENANT), &[], true).await,
            None,
        )
        .await,
    );
    assert_eq!(entry_cids(&reply), fixture.app_entries());
    assert_eq!(
        reply.fingerprint.as_deref(),
        Some(expected_app.hex().as_str())
    );
    for entry in reply.entries.as_ref().expect("entries") {
        assert!(entry.message.is_none(), "cidsOnly omits message");
        assert!(entry.encoded_data.is_none(), "cidsOnly omits data");
        assert!(entry.initial_write.is_none(), "cidsOnly omits initialWrite");
    }
}

async fn scenario_grant_matrix(node: &impl Node) {
    let mut fixture = seed_primary(node).await;
    let delegates = seed_delegates(node, &mut fixture).await;

    // Module-root delegate sees the same full inventory and fingerprint.
    let reply = reply_query(
        node.process(
            signed_messages_query(
                json!([module_filter(APP)]),
                bob_signer(),
                std::slice::from_ref(&delegates.module_root_id),
                false,
            )
            .await,
            None,
        )
        .await,
    );
    assert_eq!(entry_cids(&reply), fixture.app_entries());
    let expected_app = xor_cids(fixture.app_entries());
    assert_eq!(
        reply.fingerprint.as_deref(),
        Some(expected_app.hex().as_str())
    );
    assert_eq!(app_scope_identity(node).await, expected_app);

    // Module-root delegate gets inline data, not just metadata.
    let reply = reply_query(
        node.process(
            signed_messages_query(
                json!([module_filter(APP)]),
                bob_signer(),
                std::slice::from_ref(&delegates.module_root_id),
                false,
            )
            .await,
            None,
        )
        .await,
    );
    let note_entry = reply
        .entries
        .as_ref()
        .expect("entries")
        .iter()
        .find(|entry| entry.cid.to_string() == fixture.note)
        .expect("note in feed");
    assert!(note_entry.message.is_some());
    assert!(
        note_entry.encoded_data.is_some(),
        "module-root grants get data"
    );

    // Subtree-only delegate is metadata-only and cannot widen to core modules.
    let subtree_reply = node
        .process(
            signed_messages_query(
                json!([{"module": APP, "modulePath": "note"}]),
                bob_signer(),
                std::slice::from_ref(&delegates.subtree_id),
                false,
            )
            .await,
            None,
        )
        .await;
    assert_eq!(subtree_reply.status.code, 200);
    let subtree_reply = reply_query(subtree_reply);
    assert!(subtree_reply.fingerprint.is_none());
    assert_eq!(
        entry_cids(&subtree_reply),
        BTreeSet::from([fixture.note.clone()]),
        "subtree feeds carry no shadow support records"
    );
    for entry in subtree_reply.entries.as_ref().expect("entries") {
        assert!(
            entry.encoded_data.is_none(),
            "subtree grants get metadata only"
        );
    }

    for core in [PERMISSIONS_MODULE_URI, ENCRYPTION_MODULE_URI] {
        let reply = node
            .process(
                signed_messages_query(
                    json!([module_filter(core)]),
                    bob_signer(),
                    std::slice::from_ref(&delegates.subtree_id),
                    false,
                )
                .await,
                None,
            )
            .await;
        assert_eq!(
            reply.status.code, 401,
            "subtree grant cannot read {core} support records"
        );
    }

    // A module-only filter is not authorized by a subtree grant.
    let reply = node
        .process(
            signed_messages_query(
                json!([module_filter(APP)]),
                bob_signer(),
                std::slice::from_ref(&delegates.subtree_id),
                false,
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 401);

    // Mixed grants: one subtree-only filter makes the whole request metadata-only.
    let mixed_filters = json!([
        {"module": APP},
        {"module": OTHER, "modulePath": "note"},
    ]);
    let mut mixed_grants = vec![delegates.module_root_id.clone()];
    let (other_subtree, other_subtree_data, other_subtree_id) = signed_grant(
        messages_scope(Some(OTHER), Some("note"), None),
        DELEGATE,
        OTHER,
        "2025-01-01T00:02:00.000000Z",
    )
    .await;
    admit(node, other_subtree.clone(), Some(other_subtree_data)).await;
    mixed_grants.push(other_subtree_id);

    let reply = node
        .process(
            signed_messages_query(mixed_filters, bob_signer(), &mixed_grants, false).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    let reply = reply_query(reply);
    assert!(
        reply.fingerprint.is_none(),
        "a mixed request has no canonical scope"
    );
    for entry in reply.entries.as_ref().expect("entries") {
        assert!(
            entry.encoded_data.is_none(),
            "mixed requests suppress inline data"
        );
    }

    // Wrong-module grant does not cover the app feed.
    let wrong_module = node
        .process(
            signed_messages_query(
                json!([module_filter(OTHER)]),
                bob_signer(),
                std::slice::from_ref(&delegates.module_root_id),
                false,
            )
            .await,
            None,
        )
        .await;
    assert_eq!(wrong_module.status.code, 401);

    // Expired grants stop authorizing.
    let (expired, expired_data, _) = signed_grant_with_expiry(
        json!({"interface": "Messages", "method": "Read", "module": OTHER}),
        DELEGATE,
        OTHER,
        "2025-01-01T00:03:00.000000Z",
        "2025-01-01T00:03:30.000000Z",
    )
    .await;
    admit(node, expired.clone(), Some(expired_data)).await;
    let reply = node
        .process(
            signed_messages_query(
                json!([module_filter(OTHER)]),
                bob_signer(),
                std::slice::from_ref(&message_cid(&expired)),
                false,
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 401, "expired grants must not authorize");

    // Revoked grants stop authorizing.
    let (revoked_grant, revoked_data, revoked_id) = signed_grant(
        json!({"interface": "Messages", "method": "Read", "module": APP}),
        DELEGATE,
        APP,
        "2025-01-01T00:03:00.000000Z",
    )
    .await;
    admit(node, revoked_grant.clone(), Some(revoked_data)).await;
    let revoke_time = "2025-01-01T00:04:00.000000Z";
    let revocation = signed_write_message(WriteSpec {
        module: PERMISSIONS_MODULE_URI.to_string(),
        module_path: "grant/revocation".to_string(),
        parent_id: Some(revoked_id.clone()),
        parent_context_id: Some(revoked_id.clone()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(APP.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(br#"{"description":"revoke"}"#).to_string(),
        data_size: br#"{"description":"revoke"}"#.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(revoke_time)
    })
    .await;
    admit(
        node,
        revocation,
        Some(Bytes::from_static(br#"{"description":"revoke"}"#)),
    )
    .await;

    let revoked = node
        .process(
            signed_messages_query(
                json!([module_filter(APP)]),
                bob_signer(),
                std::slice::from_ref(&message_cid(&revoked_grant)),
                false,
            )
            .await,
            None,
        )
        .await;
    assert_eq!(
        revoked.status.code, 401,
        "revoked grants must not authorize"
    );

    // MessagesRead: module-root grants exact-read every app-scoped record.
    for cid in [
        &fixture.configure,
        &fixture.grant,
        &fixture.grant_key,
        &fixture.wrapped,
    ] {
        let reply = node
            .process(
                signed_messages_read(
                    cid,
                    bob_signer(),
                    std::slice::from_ref(&delegates.module_root_id),
                )
                .await,
                None,
            )
            .await;
        assert_eq!(
            reply.status.code, 200,
            "module-root read of {cid}: {}",
            reply.status.detail
        );
        let Reply::MessageRead(read) = reply.reply else {
            panic!("expected MessagesRead reply");
        };
        assert!(read.entry.expect("entry").message.is_some());
    }

    // Wrong-module delivery is outside a module-root grant's scope.
    let wrong = node
        .process(
            signed_messages_read(
                &fixture.unrelated,
                bob_signer(),
                std::slice::from_ref(&delegates.module_root_id),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(wrong.status.code, 401);

    // Subtree grants cannot exact-read core-module support records.
    for cid in [
        &fixture.configure,
        &fixture.grant,
        &fixture.grant_key,
        &fixture.wrapped,
    ] {
        let reply = node
            .process(
                signed_messages_read(
                    cid,
                    bob_signer(),
                    std::slice::from_ref(&delegates.subtree_id),
                )
                .await,
                None,
            )
            .await;
        assert_eq!(reply.status.code, 401, "subtree grant must not read {cid}");
    }

    // A subtree grant reads its own subtree as metadata only.
    let note_reply = node
        .process(
            signed_messages_read(
                &fixture.note,
                bob_signer(),
                std::slice::from_ref(&delegates.subtree_id),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(note_reply.status.code, 200);
    let Reply::MessageRead(read) = note_reply.reply else {
        panic!("expected MessagesRead reply");
    };
    assert!(
        read.entry.expect("entry").encoded_data.is_none(),
        "subtree reads stay metadata-only"
    );

    // Any non-subtree covering grant restores full read access.
    let mut both = vec![delegates.subtree_id.clone()];
    both.push(delegates.module_root_id.clone());
    let reply = node
        .process(
            signed_messages_read(&fixture.note, bob_signer(), &both).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200);
    let Reply::MessageRead(read) = reply.reply else {
        panic!("expected MessagesRead reply");
    };
    assert!(
        read.entry.expect("entry").encoded_data.is_some(),
        "a module-root grant among the covering grants yields data"
    );

    // Context subtree grants match by `tags.contextId`, not the record context.
    let context_reply = node
        .process(
            signed_messages_read(
                &fixture.grant_key,
                bob_signer(),
                std::slice::from_ref(&delegates.subtree_context_id),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(
        context_reply.status.code, 401,
        "deliveries without a matching contextId tag stay outside the subtree"
    );
}

/// Each assertion below witnesses one production requirement: reverting that
/// requirement alone makes the assertion fail.
async fn scenario_negative_controls(node: &impl Node) {
    let fixture = seed_primary(node).await;
    let expected = xor_cids(fixture.app_entries());

    // Write-side attribution: without the `enc:` fold this aggregate is zero.
    let enc = node.fingerprint(&[format!("enc:{APP}")]).await;
    assert_ne!(enc, Fingerprint::default());
    assert_eq!(
        enc,
        xor_cids([fixture.grant_key.clone(), fixture.wrapped.clone()])
    );

    // Query-side composition: a scope set without `enc:` no longer matches.
    let without_encryption = node
        .fingerprint(&[format!("module:{APP}"), format!("perm:{APP}")])
        .await;
    assert_ne!(
        without_encryption, expected,
        "omitting enc: from the canonical scope set would change the reply"
    );

    // Authorized shadow inventory: both core modules must contribute rows.
    let reply = reply_query(
        node.process(
            signed_messages_query(json!([module_filter(APP)]), signer_for(TENANT), &[], false)
                .await,
            None,
        )
        .await,
    );
    let entries = entry_cids(&reply);
    assert!(entries.contains(&fixture.grant), "permission shadow row");
    assert!(
        entries.contains(&fixture.grant_key),
        "encryption shadow row"
    );
    assert!(entries.contains(&fixture.wrapped), "encryption shadow row");
    assert_eq!(entries, fixture.app_entries());

    // Fail-closed omission: naming the encryption module explicitly drops the
    // fingerprint even though entries are still served.
    let explicit = reply_query(
        node.process(
            signed_messages_query(
                json!([module_filter(ENCRYPTION_MODULE_URI)]),
                signer_for(TENANT),
                &[],
                false,
            )
            .await,
            None,
        )
        .await,
    );
    assert!(explicit.fingerprint.is_none());
    assert!(!entry_cids(&explicit).is_empty());
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn memory_primary_vector_inventory_and_full_access_identity() {
    scenario_primary_vector(&memory_node().await).await;
}

#[tokio::test]
async fn sqlite_mem_primary_vector_inventory_and_full_access_identity() {
    scenario_primary_vector(&sqlite_node_in_memory().await).await;
}

#[tokio::test]
async fn sqlite_disk_primary_vector_inventory_and_full_access_identity() {
    let db = TempDb::new("enc-domain-primary");
    scenario_primary_vector(&sqlite_node_at(db.path()).await).await;
}

#[tokio::test]
async fn sqlite_mem_negative_controls_are_independently_witnessed() {
    scenario_negative_controls(&sqlite_node_in_memory().await).await;
}

#[tokio::test]
async fn memory_negative_controls_are_independently_witnessed() {
    scenario_negative_controls(&memory_node().await).await;
}

#[tokio::test]
async fn sqlite_mem_exact_replay_is_rejected_and_adds_no_contribution() {
    let node = sqlite_node_in_memory().await;
    admit(&node, signed_configure(APP, CONFIGURE_TIME).await, None).await;
    let (grant, grant_data, grant_id) =
        signed_grant(records_scope(APP), DELEGATE, APP, GRANT_TIME).await;
    admit(&node, grant, Some(grant_data)).await;

    let (grant_key, grant_key_data) = signed_grant_key(&grant_id, APP, GRANT_KEY_TIME).await;
    admit(&node, grant_key.clone(), Some(grant_key_data.clone())).await;
    let after_first = node.fingerprint(&[format!("enc:{APP}")]).await;
    assert_ne!(after_first, Fingerprint::default());

    let reply = node.process(grant_key, Some(grant_key_data)).await;
    assert_eq!(reply.status.code, 409, "{}", reply.status.detail);
    assert_eq!(
        node.fingerprint(&[format!("enc:{APP}")]).await,
        after_first,
        "an exact replay adds no second contribution"
    );
}

#[tokio::test]
async fn memory_filter_eligibility_and_wire_shapes() {
    scenario_filter_eligibility(&memory_node().await).await;
}

#[tokio::test]
async fn sqlite_mem_filter_eligibility_and_wire_shapes() {
    scenario_filter_eligibility(&sqlite_node_in_memory().await).await;
}

#[tokio::test]
async fn memory_grant_matrix_query_subscribe_read() {
    scenario_grant_matrix(&memory_node().await).await;
}

#[tokio::test]
async fn sqlite_mem_grant_matrix_query_subscribe_read() {
    scenario_grant_matrix(&sqlite_node_in_memory().await).await;
}

#[tokio::test]
async fn sqlite_disk_reopen_preserves_the_encryption_domain() {
    let db = TempDb::new("enc-domain-reopen");
    let expected = {
        let node = sqlite_node_at(db.path()).await;
        let fixture = seed_primary(&node).await;
        let expected = node.fingerprint(&[format!("enc:{APP}")]).await;
        assert_eq!(
            expected,
            xor_cids([fixture.grant_key.clone(), fixture.wrapped.clone()])
        );
        expected
    };
    assert_ne!(expected, Fingerprint::default());

    let node = sqlite_node_at(db.path()).await;
    assert_eq!(
        node.fingerprint(&[format!("enc:{APP}")]).await,
        expected,
        "reopen must preserve the non-zero enc: aggregate"
    );
}

#[tokio::test]
async fn sqlite_update_indexes_accepts_a_demotion_dropping_the_module_tag() {
    let node = sqlite_node_in_memory().await;
    let fixture = seed_primary(&node).await;

    // `update_indexes` replaces the index document wholesale. Dropping the
    // `tag.module` index must still verify against the stored descriptor's tag.
    let message = node
        .stored_message(&fixture.grant_key)
        .await
        .expect("stored delivery");
    let indexes = BTreeMap::from([
        (
            "module".to_string(),
            Value::String(ENCRYPTION_MODULE_URI.to_string()),
        ),
        ("isLatestBaseState".to_string(), Value::Bool(false)),
    ]);
    node.store
        .update_indexes(TENANT, &fixture.grant_key, indexes.clone())
        .await
        .expect("descriptor tag fallback keeps the scope set stable");

    node.store
        .update_message_and_indexes(TENANT, &fixture.grant_key, message, indexes)
        .await
        .expect("message-and-indexes replacement also accepts the demotion");

    assert_eq!(
        node.fingerprint(&[format!("enc:{APP}")]).await,
        xor_cids([fixture.grant_key.clone(), fixture.wrapped.clone()])
    );
}

#[tokio::test]
async fn sqlite_update_indexes_rejects_a_scope_mutating_demotion() {
    let node = sqlite_node_in_memory().await;
    let fixture = seed_primary(&node).await;

    // Without a `module` index the descriptor fallback cannot reconstruct the
    // module domain, so the replacement would drop `module:enc` and `enc:app`.
    let indexes = BTreeMap::from([("isLatestBaseState".to_string(), Value::Bool(false))]);
    let error = node
        .store
        .update_indexes(TENANT, &fixture.grant_key, indexes)
        .await
        .expect_err("dropping the module domain must fail scope verification");
    let detail = error.to_string();
    assert!(
        detail.contains("FingerprintScopeMutation"),
        "unexpected error: {detail}"
    );
}

#[tokio::test]
async fn sqlite_native_node_registers_the_same_handlers_after_this_change() {
    // Sanity: the battery node still uses the production native wiring.
    let node = SqliteNativeDwn::open_in_memory(test_resolver())
        .await
        .expect("open native node");
    let registered: BTreeSet<_> = node.dwn().registered_kinds().into_iter().collect();
    let expected: BTreeSet<_> = dwn_rs_core::dwn::current_handler_kinds()
        .into_iter()
        .collect();
    assert_eq!(registered, expected);
}

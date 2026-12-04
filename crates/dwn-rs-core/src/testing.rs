//! Signed-message fixtures for tests (behind `test-utils`).
//!
//! Builders for signed RecordsWrite/Delete, module installs, and unsigned
//! RecordsQuery/Count/Read envelopes at the pinned Enbox baseline. These are
//! fixture helpers, not normative vectors: they exist so handler,
//! conformance, and store-battery tests across crates sign identical inputs.
//!
//! Moved here from `handlers::records::tests`; behavior is unchanged.

use std::collections::BTreeMap;

use serde_json::json;
use ssi_jwk::Algorithm;

use crate::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver, JWK};
use crate::cid::{
    generate_cid_from_json, generate_cid_from_serialized, generate_dag_pb_cid_from_bytes,
};
use crate::descriptors::{
    records::entry_id, DeleteDescriptor, Modules as ModulesDescriptor, ModulesConfigureDescriptor,
    RecordsWriteDescriptor, SubscribeDescriptor,
};
use crate::dwn::{Dwn, Handler, MessageKind, MethodHandler, MethodHandlerRequest, TenantGate};
use crate::encryption::EncryptionEnvelope;
use crate::fields::WriteFields;
use crate::filters::Records as RecordsFilter;
use crate::handlers::messages::query::MessagesQueryHandler;
use crate::handlers::records::common::message_cid;
use crate::interfaces::messages::modules::{ActionWho, RecordLimit, Type};
use crate::modules::{Action, Can, Definition, RuleSet, Who};
use crate::stores::replication_feed_reader::{Fingerprint, ReplicationBounds};
use crate::stores::{EventLogReadOptions, EventLogReadResult, MessageStore, ReplicationFeedReader};
use crate::{Descriptor, Fields, MapValue, Message, Pagination, ProgressToken, Value};
use crate::{Reply, Response};

#[derive(Clone)]
pub struct WriteSpec {
    pub author: String,
    pub signer: PrivateJwkSigner,
    pub timestamp: String,
    pub date_created: String,
    pub record_id: Option<String>,
    pub context_id: Option<String>,
    pub parent_id: Option<String>,
    pub parent_context_id: Option<String>,
    pub module: String,
    pub module_path: String,
    pub recipient: Option<String>,
    pub tags: Option<MapValue>,
    pub data_cid: String,
    pub data_size: u64,
    pub data_format: String,
    pub schema: Option<String>,
    pub published: Option<bool>,
    pub permission_grant_id: Option<String>,
    pub module_role: Option<String>,
    pub squash: Option<bool>,
    pub encryption: Option<EncryptionEnvelope>,
}

impl WriteSpec {
    pub fn new(timestamp: &str) -> Self {
        Self {
            author: "did:example:alice".to_string(),
            signer: test_signer(),
            timestamp: timestamp.to_string(),
            date_created: timestamp.to_string(),
            record_id: None,
            context_id: None,
            parent_id: None,
            parent_context_id: None,
            module: "http://example.com/notes".to_string(),
            module_path: "note".to_string(),
            recipient: None,
            tags: None,
            data_cid: generate_dag_pb_cid_from_bytes([]).to_string(),
            data_size: 0,
            data_format: "text/plain".to_string(),
            schema: None,
            published: None,
            permission_grant_id: None,
            module_role: None,
            squash: None,
            encryption: None,
        }
    }
}

pub async fn signed_write_message(spec: WriteSpec) -> serde_json::Value {
    let descriptor = RecordsWriteDescriptor {
        module: spec.module,
        module_path: spec.module_path,
        recipient: spec.recipient,
        schema: spec.schema,
        tags: spec.tags,
        parent_id: spec.parent_id.clone(),
        data_cid: spec.data_cid,
        data_size: spec.data_size,
        date_created: parse_time(&spec.date_created),
        message_timestamp: parse_time(&spec.timestamp),
        published: spec.published,
        date_published: spec.published.map(|_| parse_time(&spec.timestamp)),
        data_format: spec.data_format,
        permission_grant_id: spec.permission_grant_id.clone(),
        squash: spec.squash,
    };
    let record_id = spec
        .record_id
        .clone()
        .unwrap_or_else(|| entry_id(&spec.author, &descriptor).unwrap());
    let context_id = spec.context_id.unwrap_or_else(|| {
        spec.parent_context_id
            .filter(|context| !context.is_empty())
            .map(|parent| format!("{parent}/{record_id}"))
            .unwrap_or_else(|| record_id.clone())
    });
    let descriptor_json = serde_json::to_value(&descriptor).unwrap();
    let mut signature_payload = payload_with_permission_grant(
        &record_id,
        &context_id,
        spec.permission_grant_id.as_deref(),
        spec.module_role.as_deref(),
    );
    if let Some(envelope) = &spec.encryption {
        let encryption_cid = generate_cid_from_serialized(envelope.clone()).unwrap();
        signature_payload
            .as_object_mut()
            .expect("signature payload must be an object")
            .insert(
                "encryptionCid".to_string(),
                serde_json::Value::String(encryption_cid.to_string()),
            );
    }
    let signature =
        signature_for_descriptor(&descriptor_json, signature_payload, spec.signer).await;
    let mut message = json!({
        "descriptor": descriptor_json,
        "recordId": record_id,
        "contextId": context_id,
        "authorization": { "signature": signature }
    });
    if let Some(envelope) = &spec.encryption {
        message["encryption"] = serde_json::to_value(envelope).unwrap();
    }
    message
}

pub async fn with_author_delegated_grant(
    mut message: serde_json::Value,
    grant: &serde_json::Value,
    signer: PrivateJwkSigner,
) -> serde_json::Value {
    let grant_message: Message<Descriptor> = serde_json::from_value(grant.clone()).unwrap();
    let grant_cid = message_cid(&grant_message).unwrap();
    let descriptor_json = message["descriptor"].clone();
    // The signature commits to the encryption object exactly like a direct
    // signature does; a delegated encrypted write without the binding fails
    // verification the same way a direct one would.
    let mut payload = json!({
        "recordId": message["recordId"].as_str().unwrap(),
        "contextId": message["contextId"].as_str().unwrap(),
        "delegatedGrantId": grant_cid,
    });
    if let Some(envelope) = message.get("encryption") {
        let encryption_cid = generate_cid_from_serialized(envelope.clone()).unwrap();
        payload["encryptionCid"] = serde_json::Value::String(encryption_cid.to_string());
    }
    let signature = signature_for_descriptor(&descriptor_json, payload, signer).await;
    message["authorization"] = json!({
        "signature": signature,
        "authorDelegatedGrant": grant,
    });
    message
}

pub async fn signed_delete_message(
    record_id: &str,
    prune: bool,
    timestamp: &str,
) -> serde_json::Value {
    let descriptor = DeleteDescriptor {
        message_timestamp: parse_time(timestamp),
        permission_grant_id: None,
        record_id: record_id.to_string(),
        prune,
    };
    let descriptor_json = serde_json::to_value(&descriptor).unwrap();
    let signature = signature_for_descriptor(&descriptor_json, json!({}), test_signer()).await;
    json!({
        "descriptor": descriptor_json,
        "authorization": { "signature": signature }
    })
}

pub async fn stored_note_message(timestamp: &str) -> Message<Descriptor> {
    serde_json::from_value(
        signed_write_message(WriteSpec {
            module: "http://example.com/notes".to_string(),
            module_path: "note".to_string(),
            ..WriteSpec::new(timestamp)
        })
        .await,
    )
    .unwrap()
}

pub async fn signed_records_subscribe_message(
    filter: RecordsFilter,
    cursor: Option<ProgressToken>,
    timestamp: &str,
) -> serde_json::Value {
    signed_records_subscribe_with_pagination(filter, cursor, None, timestamp).await
}

/// Owner-signed subscribe with an explicit pagination envelope, for bounded
/// initial-page scenarios.
pub async fn signed_records_subscribe_with_pagination(
    filter: RecordsFilter,
    cursor: Option<ProgressToken>,
    pagination: Option<Pagination>,
    timestamp: &str,
) -> serde_json::Value {
    let descriptor = SubscribeDescriptor {
        message_timestamp: parse_time(timestamp),
        filter,
        permission_grant_id: None,
        date_sort: None,
        pagination,
        cursor,
    };
    let descriptor_json = serde_json::to_value(&descriptor).unwrap();
    let signature = signature_for_descriptor(&descriptor_json, json!({}), test_signer()).await;
    json!({
        "descriptor": descriptor_json,
        "authorization": { "signature": signature }
    })
}

pub fn unsigned_query_message(filter: serde_json::Value) -> serde_json::Value {
    json!({
        "descriptor": {
            "interface": "Records",
            "method": "Query",
            "messageTimestamp": "2025-01-01T00:10:00.000000Z",
            "filter": filter
        }
    })
}

pub fn unsigned_count_message(filter: serde_json::Value) -> serde_json::Value {
    json!({
        "descriptor": {
            "interface": "Records",
            "method": "Count",
            "messageTimestamp": "2025-01-01T00:10:00.000000Z",
            "filter": filter
        }
    })
}

pub fn unsigned_read_message(filter: serde_json::Value) -> serde_json::Value {
    json!({
        "descriptor": {
            "interface": "Records",
            "method": "Read",
            "messageTimestamp": "2025-01-01T00:10:00.000000Z",
            "filter": filter
        }
    })
}

pub async fn put_squash_module<M>(tenant: &str, message_store: &M)
where
    M: MessageStore,
{
    let definition = Definition {
        module: "http://example.com/notes".to_string(),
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
                squash: Some(true),
                actions: vec![Action::Who(ActionWho {
                    who: Who::Anyone,
                    of: None,
                    can: vec![Can::Create, Can::Read, Can::Squash],
                })],
                ..Default::default()
            },
        )]),
    };
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: parse_time("2024-12-31T00:00:00.000000Z"),
        definition,
        permission_grant_id: None,
    };
    let message = Message {
        descriptor: Descriptor::Modules(Box::new(ModulesDescriptor::Configure(descriptor))),
        fields: Fields::Write(WriteFields::default()),
    };
    let indexes = BTreeMap::from([
        (
            "interface".to_string(),
            Value::String("Modules".to_string()),
        ),
        ("method".to_string(), Value::String("Configure".to_string())),
        (
            "module".to_string(),
            Value::String("http://example.com/notes".to_string()),
        ),
        ("published".to_string(), Value::Bool(true)),
        ("isLatestBaseState".to_string(), Value::Bool(true)),
        (
            "messageTimestamp".to_string(),
            Value::String("2024-12-31T00:00:00.000000Z".to_string()),
        ),
    ]);
    message_store.put(tenant, message, indexes).await.unwrap();
}

pub async fn put_notes_module_without_actions<M>(tenant: &str, message_store: &M)
where
    M: MessageStore,
{
    let definition = Definition {
        module: "http://example.com/notes".to_string(),
        published: false,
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
        structure: BTreeMap::from([("note".to_string(), RuleSet::default())]),
    };
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: parse_time("2024-12-31T00:00:00.000000Z"),
        definition,
        permission_grant_id: None,
    };
    let message = Message {
        descriptor: Descriptor::Modules(Box::new(ModulesDescriptor::Configure(descriptor))),
        fields: Fields::Write(WriteFields::default()),
    };
    let indexes = BTreeMap::from([
        (
            "interface".to_string(),
            Value::String("Modules".to_string()),
        ),
        ("method".to_string(), Value::String("Configure".to_string())),
        (
            "module".to_string(),
            Value::String("http://example.com/notes".to_string()),
        ),
        ("published".to_string(), Value::Bool(false)),
        ("isLatestBaseState".to_string(), Value::Bool(true)),
        (
            "messageTimestamp".to_string(),
            Value::String("2024-12-31T00:00:00.000000Z".to_string()),
        ),
    ]);
    message_store.put(tenant, message, indexes).await.unwrap();
}

/// Stores an arbitrary module definition as a configure message at the
/// given timestamp, for tests that need keyed, composed, or historical
/// module versions the fixed module helpers do not cover.
pub async fn put_module_definition<M>(
    tenant: &str,
    message_store: &M,
    definition: Definition,
    timestamp: &str,
) where
    M: MessageStore,
{
    let module = definition.module.clone();
    let message = Message {
        descriptor: Descriptor::Modules(Box::new(ModulesDescriptor::Configure(
            ModulesConfigureDescriptor {
                message_timestamp: parse_time(timestamp),
                definition,
                permission_grant_id: None,
            },
        ))),
        fields: Fields::Write(WriteFields::default()),
    };
    let indexes = BTreeMap::from([
        (
            "interface".to_string(),
            Value::String("Modules".to_string()),
        ),
        ("method".to_string(), Value::String("Configure".to_string())),
        ("module".to_string(), Value::String(module)),
        ("published".to_string(), Value::Bool(true)),
        ("isLatestBaseState".to_string(), Value::Bool(true)),
        (
            "messageTimestamp".to_string(),
            Value::String(timestamp.to_string()),
        ),
    ]);
    message_store.put(tenant, message, indexes).await.unwrap();
}

/// Installs a module with `$recordLimit` rules for record-limit parity
/// scenarios: at most 2 records at the root `post` path and at most 1 record
/// per direct parent at the nested `thread/message` path. Actions are empty
/// exactly like the notes module, so owner writes and published reads
/// behave identically; only occupancy differs. The root path additionally
/// allows squash writes so squash/occupancy interaction stays testable.
pub async fn put_limited_threads_module<M>(tenant: &str, message_store: &M)
where
    M: MessageStore,
{
    const MODULE: &str = "http://example.com/limited";
    let limited = |max: u64| RuleSet {
        record_limit: Some(RecordLimit { max }),
        ..Default::default()
    };
    let text_type = || Type {
        schema: None,
        data_formats: Some(vec!["text/plain".to_string()]),
        encryption_required: None,
    };
    let definition = Definition {
        module: MODULE.to_string(),
        published: false,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([
            ("post".to_string(), text_type()),
            ("thread".to_string(), text_type()),
            ("message".to_string(), text_type()),
        ]),
        structure: BTreeMap::from([
            (
                "post".to_string(),
                RuleSet {
                    squash: Some(true),
                    ..limited(2)
                },
            ),
            (
                "thread".to_string(),
                RuleSet {
                    rules: BTreeMap::from([("message".to_string(), limited(1))]),
                    ..Default::default()
                },
            ),
        ]),
    };
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: parse_time("2024-12-31T00:00:00.000000Z"),
        definition,
        permission_grant_id: None,
    };
    let message = Message {
        descriptor: Descriptor::Modules(Box::new(ModulesDescriptor::Configure(descriptor))),
        fields: Fields::Write(WriteFields::default()),
    };
    let indexes = BTreeMap::from([
        (
            "interface".to_string(),
            Value::String("Modules".to_string()),
        ),
        ("method".to_string(), Value::String("Configure".to_string())),
        ("module".to_string(), Value::String(MODULE.to_string())),
        ("published".to_string(), Value::Bool(false)),
        ("isLatestBaseState".to_string(), Value::Bool(true)),
        (
            "messageTimestamp".to_string(),
            Value::String("2024-12-31T00:00:00.000000Z".to_string()),
        ),
    ]);
    message_store.put(tenant, message, indexes).await.unwrap();
}

pub async fn signature_for_descriptor(
    descriptor: &serde_json::Value,
    extra_payload: serde_json::Value,
    signer: PrivateJwkSigner,
) -> Jws {
    let mut payload = extra_payload.as_object().cloned().unwrap_or_default();
    payload.insert(
        "descriptorCid".to_string(),
        serde_json::Value::String(generate_cid_from_json(descriptor).unwrap().to_string()),
    );
    Jws::create(
        serde_json::to_vec(&serde_json::Value::Object(payload))
            .unwrap()
            .as_slice(),
        &[signer],
    )
    .await
    .unwrap()
}

pub fn payload_with_permission_grant(
    record_id: &str,
    context_id: &str,
    permission_grant_id: Option<&str>,
    module_role: Option<&str>,
) -> serde_json::Value {
    let mut payload = serde_json::Map::from_iter([
        (
            "recordId".to_string(),
            serde_json::Value::String(record_id.to_string()),
        ),
        (
            "contextId".to_string(),
            serde_json::Value::String(context_id.to_string()),
        ),
    ]);
    if let Some(permission_grant_id) = permission_grant_id {
        payload.insert(
            "permissionGrantId".to_string(),
            serde_json::Value::String(permission_grant_id.to_string()),
        );
    }
    if let Some(module_role) = module_role {
        payload.insert(
            "moduleRole".to_string(),
            serde_json::Value::String(module_role.to_string()),
        );
    }
    serde_json::Value::Object(payload)
}

pub fn parse_time(value: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(value)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

pub fn test_signer() -> PrivateJwkSigner {
    signer_for("did:example:alice")
}

pub fn bob_signer() -> PrivateJwkSigner {
    signer_for("did:example:bob")
}

pub fn signer_for(did: &str) -> PrivateJwkSigner {
    let key_id = format!("{did}#key1");
    PrivateJwkSigner::new(
        &key_id,
        Algorithm::EdDSA,
        ed25519_jwk(
            "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
            Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
            Some(&key_id),
        )
        .unwrap(),
    )
}

pub fn test_resolver() -> StaticPublicKeyResolver {
    StaticPublicKeyResolver::new(BTreeMap::from([
        (
            "did:example:alice#key1".to_string(),
            test_public_jwk("did:example:alice#key1"),
        ),
        (
            "did:example:bob#key1".to_string(),
            test_public_jwk("did:example:bob#key1"),
        ),
    ]))
}

pub fn test_public_jwk(key_id: &str) -> JWK {
    ed25519_jwk(
        "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
        None,
        Some(key_id),
    )
    .unwrap()
}

/// Register a fixed reply for `kind`. Test-only: production methods implement `Handler`.
pub fn register_reply_stub<
    MessageStore,
    DataStore,
    StateIndex,
    EventLog,
    ResumableTaskStore,
    ReplicationFeedReader,
    DidResolver,
    Gate,
>(
    dwn: &mut Dwn<
        MessageStore,
        DataStore,
        StateIndex,
        EventLog,
        ResumableTaskStore,
        ReplicationFeedReader,
        DidResolver,
        Gate,
    >,
    kind: MessageKind,
    reply: Response<Reply>,
) where
    Gate: TenantGate,
{
    dwn.register_handler(kind, ReplyStub { reply });
}

#[derive(Clone)]
struct ReplyStub {
    reply: Response<Reply>,
}

impl MethodHandler for ReplyStub {
    fn handle<'a>(
        &'a self,
        _request: MethodHandlerRequest<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Reply>> + Send + 'a>> {
        let reply = self.reply.clone();
        Box::pin(async move { reply })
    }
}

/// Fail-closed guard for narrow test doubles that resolve entries by key
/// without indexes and therefore cannot project occupancy.
pub fn reject_record_limit(
    record_limit: Option<&crate::stores::RecordLimitOccupancy>,
) -> Result<(), crate::errors::MessageStoreError> {
    if record_limit.is_some() {
        return Err(crate::errors::MessageStoreError::StoreError(
            crate::errors::StoreError::InternalException(
                "test store does not support record-limit policies".to_string(),
            ),
        ));
    }
    Ok(())
}

/// Feed reader used to construct a `MessagesQuery` handler without a durable
/// feed. The handler selects its unavailable-feed branch before reading, so no
/// operation reaches this type.
#[derive(Clone, Default)]
pub struct NoReplicationFeed;

impl ReplicationFeedReader for NoReplicationFeed {
    async fn log_read(
        &self,
        _tenant: &str,
        _options: EventLogReadOptions,
    ) -> Result<EventLogReadResult, crate::errors::EventLogError> {
        unreachable!("reader-less MessagesQuery handler never reads the feed")
    }

    async fn log_bounds(
        &self,
        _tenant: &str,
    ) -> Result<Option<ReplicationBounds>, crate::errors::EventLogError> {
        unreachable!("reader-less MessagesQuery handler never reads bounds")
    }

    async fn fingerprint(
        &self,
        _tenant: &str,
        _scopes: &[String],
    ) -> Result<Fingerprint, crate::errors::EventLogError> {
        unreachable!("reader-less MessagesQuery handler never reads fingerprints")
    }

    async fn epoch(&self) -> Result<String, crate::errors::EventLogError> {
        unreachable!("reader-less MessagesQuery handler never reads the epoch")
    }
}

/// Run a `MessagesQuery` request through the production handler with no
/// replication feed reader wired.
pub async fn messages_query_without_reader<MS>(
    tenant: &str,
    message: &serde_json::Value,
    message_store: MS,
    resolver: Option<std::sync::Arc<dyn crate::auth::resolver::DidResolver>>,
) -> Response<crate::replies::messages::Query>
where
    MS: MessageStore + Clone + Send + Sync + 'static,
{
    let handler = MessagesQueryHandler::new(message_store, None::<NoReplicationFeed>, resolver);
    handler.run(tenant, message, None).await
}

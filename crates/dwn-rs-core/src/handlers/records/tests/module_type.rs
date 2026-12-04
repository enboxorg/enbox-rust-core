//! Module type admission: a write must match the `schema` and `dataFormats`
//! declared by the type governing its resolved module path.

use super::*;
use crate::modules::{Action, ActionWho, Can, Definition, RuleSet, Type, Who};

const MODULE: &str = "http://example.com/typed";
const INSTALL: &str = "2024-12-31T00:00:00.000000Z";
const TS: &str = "2025-01-01T00:00:00.000000Z";
const SCHEMA: &str = "https://schema.example/note";

fn note_type(schema: Option<&str>, data_formats: Option<&[&str]>) -> Type {
    Type {
        schema: schema.map(str::to_string),
        data_formats: data_formats
            .map(|formats| formats.iter().map(|format| format.to_string()).collect()),
        encryption_required: None,
    }
}

fn anyone_rules(can: Vec<Can>) -> RuleSet {
    RuleSet {
        actions: vec![Action::Who(ActionWho {
            who: Who::Anyone,
            of: None,
            can,
        })],
        ..Default::default()
    }
}

fn definition(module: &str, module_type: Type) -> Definition {
    Definition {
        module: module.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([("note".to_string(), module_type)]),
        structure: BTreeMap::from([(
            "note".to_string(),
            anyone_rules(vec![Can::Create, Can::Read, Can::Update]),
        )]),
    }
}

async fn install(
    module_type: Type,
) -> (
    TestMessageStore,
    RecordsWriteHandler<TestMessageStore, TestDataStore>,
) {
    let (message_store, data_store) = open_stores().await;
    put_module_definition(
        TENANT,
        &message_store,
        definition(MODULE, module_type),
        INSTALL,
    )
    .await;
    let handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store,
        Some(Arc::new(test_resolver())),
    );
    (message_store, handler)
}

fn note_spec(timestamp: &str, schema: Option<&str>, data_format: &str) -> WriteSpec {
    WriteSpec {
        module: MODULE.to_string(),
        module_path: "note".to_string(),
        schema: schema.map(str::to_string),
        data_format: data_format.to_string(),
        ..WriteSpec::new(timestamp)
    }
}

async fn run(
    handler: &RecordsWriteHandler<TestMessageStore, TestDataStore>,
    spec: WriteSpec,
) -> Response<crate::replies::records::Write> {
    let data = Bytes::from_static(b"typed note");
    let mut spec = spec;
    spec.data_cid = generate_dag_pb_cid_from_bytes(&data).to_string();
    spec.data_size = data.len() as u64;
    let message = signed_write_message(spec).await;
    handler.run(TENANT, &message, Some(data)).await
}

async fn seed_note(
    handler: &RecordsWriteHandler<TestMessageStore, TestDataStore>,
    schema: Option<&str>,
    data_format: &str,
) -> serde_json::Value {
    let data = Bytes::from_static(b"typed note");
    let message = signed_write_message(WriteSpec {
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        ..note_spec(TS, schema, data_format)
    })
    .await;
    let reply = handler.run(TENANT, &message, Some(data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
    message
}

fn note_update(
    initial: &serde_json::Value,
    timestamp: &str,
    schema: Option<&str>,
    data_format: &str,
) -> (WriteSpec, Bytes) {
    let data = Bytes::from_static(b"updated note");
    let spec = WriteSpec {
        record_id: Some(initial["recordId"].as_str().unwrap().to_string()),
        context_id: Some(initial["contextId"].as_str().unwrap().to_string()),
        date_created: initial["descriptor"]["dateCreated"]
            .as_str()
            .unwrap()
            .to_string(),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        ..note_spec(timestamp, schema, data_format)
    };
    (spec, data)
}

fn assert_rejected(reply: &Response<crate::replies::records::Write>, code: &str) {
    assert_eq!(reply.status.code, 400, "{}", reply.status.detail);
    assert_eq!(reply.status.error_code.as_deref(), Some(code));
}

// Covers: DWN-PROTO-001, ENBOX-ERR-001
#[tokio::test]
async fn schema_mismatch_and_missing_schema_are_rejected() {
    let (_store, handler) = install(note_type(Some(SCHEMA), None)).await;

    let mismatch = run(
        &handler,
        note_spec(TS, Some("https://schema.example/other"), "text/plain"),
    )
    .await;
    assert_rejected(&mismatch, "ModuleAuthorizationInvalidSchema");

    let missing = run(
        &handler,
        note_spec("2025-01-01T00:01:00.000000Z", None, "text/plain"),
    )
    .await;
    assert_rejected(&missing, "ModuleAuthorizationInvalidSchema");
}

// Covers: DWN-PROTO-001
#[tokio::test]
async fn matching_schema_is_admitted() {
    let (_store, handler) = install(note_type(Some(SCHEMA), None)).await;

    let reply = run(&handler, note_spec(TS, Some(SCHEMA), "text/plain")).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-PROTO-001
#[tokio::test]
async fn type_without_schema_accepts_present_and_absent_schema() {
    let (_store, handler) = install(note_type(None, None)).await;

    let absent = run(&handler, note_spec(TS, None, "text/plain")).await;
    assert_eq!(absent.status.code, 202, "{}", absent.status.detail);

    let present = run(
        &handler,
        note_spec(
            "2025-01-01T00:01:00.000000Z",
            Some("https://schema.example/whatever"),
            "text/plain",
        ),
    )
    .await;
    assert_eq!(present.status.code, 202, "{}", present.status.detail);
}

// Covers: DWN-PROTO-001, ENBOX-ERR-001
#[tokio::test]
async fn data_format_outside_the_allowed_set_is_rejected() {
    let (_store, handler) = install(note_type(None, Some(&["text/plain"]))).await;

    let reply = run(&handler, note_spec(TS, None, "application/json")).await;
    assert_rejected(&reply, "ModuleAuthorizationIncorrectDataFormat");
}

// Covers: DWN-PROTO-001
#[tokio::test]
async fn allowed_data_format_is_admitted() {
    let (_store, handler) = install(note_type(None, Some(&["text/plain"]))).await;

    let reply = run(&handler, note_spec(TS, None, "text/plain")).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-PROTO-001
#[tokio::test]
async fn type_without_data_formats_accepts_any_data_format() {
    let (_store, handler) = install(note_type(None, None)).await;

    let reply = run(&handler, note_spec(TS, None, "application/octet-stream")).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-PROTO-001, ENBOX-ERR-001
#[tokio::test]
async fn non_tenant_writes_are_checked_before_authorization() {
    let (_store, handler) = install(note_type(Some(SCHEMA), Some(&["text/plain"]))).await;

    let mismatch = run(
        &handler,
        WriteSpec {
            author: "did:example:bob".to_string(),
            signer: bob_signer(),
            schema: Some(SCHEMA.to_string()),
            data_format: "application/json".to_string(),
            ..note_spec(TS, None, "text/plain")
        },
    )
    .await;
    assert_rejected(&mismatch, "ModuleAuthorizationIncorrectDataFormat");

    let admitted = run(
        &handler,
        WriteSpec {
            author: "did:example:bob".to_string(),
            signer: bob_signer(),
            ..note_spec(TS, Some(SCHEMA), "text/plain")
        },
    )
    .await;
    assert_eq!(admitted.status.code, 202, "{}", admitted.status.detail);
}

// Covers: DWN-PROTO-001, ENBOX-ERR-001
#[tokio::test]
async fn updates_are_checked_against_the_governing_type() {
    let (_store, handler) = install(note_type(Some(SCHEMA), None)).await;

    let initial = seed_note(&handler, Some(SCHEMA), "text/plain").await;
    let (spec, data) = note_update(
        &initial,
        "2025-01-01T00:01:00.000000Z",
        Some("https://schema.example/other"),
        "text/plain",
    );
    let reply = handler
        .run(TENANT, &signed_write_message(spec).await, Some(data))
        .await;
    assert_rejected(&reply, "ModuleAuthorizationInvalidSchema");
}

// Covers: DWN-PROTO-001, ENBOX-ERR-001
#[tokio::test]
async fn update_with_disallowed_data_format_is_rejected() {
    let (_store, handler) = install(note_type(Some(SCHEMA), Some(&["text/plain"]))).await;

    let initial = seed_note(&handler, Some(SCHEMA), "text/plain").await;
    let (spec, data) = note_update(
        &initial,
        "2025-01-01T00:01:00.000000Z",
        Some(SCHEMA),
        "application/json",
    );
    let reply = handler
        .run(TENANT, &signed_write_message(spec).await, Some(data))
        .await;
    assert_rejected(&reply, "ModuleAuthorizationIncorrectDataFormat");
}

// Covers: DWN-PROTO-001, ENBOX-ERR-001
#[tokio::test]
async fn schema_mismatch_takes_precedence_over_data_format_mismatch() {
    let (_store, handler) = install(note_type(Some(SCHEMA), Some(&["text/plain"]))).await;

    let reply = run(
        &handler,
        note_spec(TS, Some("https://schema.example/other"), "application/json"),
    )
    .await;
    assert_rejected(&reply, "ModuleAuthorizationInvalidSchema");
}

const PROVIDER: &str = "https://provider.example/blog";
const COMPOSER: &str = "https://composer.example/comments";

fn provider_definition() -> Definition {
    Definition {
        module: PROVIDER.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([("post".to_string(), note_type(None, None))]),
        structure: BTreeMap::from([(
            "post".to_string(),
            anyone_rules(vec![Can::Create, Can::Read]),
        )]),
    }
}

fn composer_definition(schema: Option<&str>) -> Definition {
    Definition {
        module: COMPOSER.to_string(),
        published: true,
        uses: Some(BTreeMap::from([("blog".to_string(), PROVIDER.to_string())])),
        key_agreement: None,
        types: BTreeMap::from([("comment".to_string(), note_type(schema, None))]),
        structure: BTreeMap::from([(
            "post".to_string(),
            RuleSet {
                reference: Some("blog:post".to_string()),
                rules: BTreeMap::from([(
                    "comment".to_string(),
                    anyone_rules(vec![Can::Create, Can::Read]),
                )]),
                ..Default::default()
            },
        )]),
    }
}

async fn composed_handler(
    schema: Option<&str>,
) -> (
    TestMessageStore,
    RecordsWriteHandler<TestMessageStore, TestDataStore>,
) {
    let (message_store, data_store) = open_stores().await;
    put_module_definition(TENANT, &message_store, provider_definition(), INSTALL).await;
    put_module_definition(TENANT, &message_store, composer_definition(schema), INSTALL).await;
    let handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store,
        Some(Arc::new(test_resolver())),
    );
    (message_store, handler)
}

async fn seed_post(
    handler: &RecordsWriteHandler<TestMessageStore, TestDataStore>,
) -> (String, String) {
    let data = Bytes::from_static(b"post");
    let message = signed_write_message(WriteSpec {
        module: PROVIDER.to_string(),
        module_path: "post".to_string(),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        ..WriteSpec::new(TS)
    })
    .await;
    let reply = handler.run(TENANT, &message, Some(data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
    (
        message["recordId"].as_str().unwrap().to_string(),
        message["contextId"].as_str().unwrap().to_string(),
    )
}

async fn write_comment(
    handler: &RecordsWriteHandler<TestMessageStore, TestDataStore>,
    schema: Option<&str>,
    timestamp: &str,
) -> Response<crate::replies::records::Write> {
    let (post_id, post_context) = seed_post(handler).await;
    let data = Bytes::from_static(b"comment");
    let message = signed_write_message(WriteSpec {
        module: COMPOSER.to_string(),
        module_path: "post/comment".to_string(),
        schema: schema.map(str::to_string),
        parent_id: Some(post_id),
        parent_context_id: Some(post_context),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        ..WriteSpec::new(timestamp)
    })
    .await;
    handler.run(TENANT, &message, Some(data)).await
}

// Covers: DWN-PROTO-001, DWN-PROTO-005, ENBOX-ERR-001
#[tokio::test]
async fn composed_path_checks_the_composing_module_type() {
    let (_store, rejecting) = composed_handler(Some(SCHEMA)).await;
    let reply = write_comment(
        &rejecting,
        Some("https://schema.example/other"),
        "2025-01-01T00:01:00.000000Z",
    )
    .await;
    assert_rejected(&reply, "ModuleAuthorizationInvalidSchema");

    let (_store, accepting) = composed_handler(Some(SCHEMA)).await;
    let reply = write_comment(&accepting, Some(SCHEMA), "2025-01-01T00:01:00.000000Z").await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

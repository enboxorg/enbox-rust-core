//! Typed RecordsWrite construction through the public factory: derived
//! identity, both supported data branches, updates, delegation and the
//! supported input domain, each proved through normal admission.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use serde_json::json;

use crate::auth::jws::NoSigner;
use crate::cid::{generate_cid_from_serialized, generate_dag_pb_cid_from_bytes};
use crate::descriptors::records::{entry_id, WriteDescriptor, WriteParameters};
use crate::descriptors::RecordsWriteDescriptor;
use crate::dwn::Handler;
use crate::encryption::{
    ContentEncryptionAlgorithm, EncryptionInput, KeyAgreementAlgorithm, KeyEncryptionInput,
};
use crate::permissions::{PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI};
use crate::stores::{DataStore, MessageStore};
use crate::testing::{
    bob_signer, put_limited_threads_module, put_notes_module_without_actions, signed_write_message,
    test_resolver, test_signer, WriteSpec,
};
use crate::validation::admit_message;
use crate::{MapValue, Message, Value};

use super::{RecordsWriteHandler, TestDataStore, TestMessageStore};

const TENANT: &str = "did:example:alice";
const NOTES: &str = "http://example.com/notes";
const THREADS: &str = "http://example.com/limited";
const T0: &str = "2025-01-01T00:00:00.000000Z";
const T1: &str = "2025-01-01T00:01:00.000000Z";

type WriteHandler = RecordsWriteHandler<TestMessageStore, TestDataStore>;

async fn fixture() -> (WriteHandler, TestMessageStore, TestDataStore) {
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    put_notes_module_without_actions(TENANT, &message_store).await;
    let handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    (handler, message_store, data_store)
}

fn parameters(module: &str, module_path: &str, timestamp: &str) -> WriteParameters {
    WriteParameters {
        module: Some(module.to_string()),
        module_path: Some(module_path.to_string()),
        data_format: "text/plain".to_string(),
        date_created: Some(crate::testing::parse_time(timestamp)),
        message_timestamp: Some(crate::testing::parse_time(timestamp)),
        ..Default::default()
    }
}

fn with_cid_data(mut parameters: WriteParameters, data: &[u8]) -> WriteParameters {
    parameters.data_cid = Some(generate_dag_pb_cid_from_bytes(data).to_string());
    parameters.data_size = Some(data.len() as u64);
    parameters
}

async fn create(
    parameters: WriteParameters,
) -> Result<Message<RecordsWriteDescriptor>, crate::descriptors::ValidationError> {
    Message::<RecordsWriteDescriptor>::create(parameters, Some(test_signer())).await
}

fn signed_payload(message: &Message<RecordsWriteDescriptor>) -> serde_json::Value {
    let encoded = message
        .fields
        .authorization
        .signature
        .payload
        .as_deref()
        .expect("signed message must carry a payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap()
}

fn author_from_payload(message: &Message<RecordsWriteDescriptor>) -> String {
    let protected = message
        .fields
        .authorization
        .signature
        .signatures
        .as_ref()
        .unwrap()[0]
        .protected
        .as_deref()
        .unwrap();
    let protected: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected).unwrap()).unwrap();
    protected["kid"]
        .as_str()
        .unwrap()
        .split('#')
        .next()
        .unwrap()
        .to_string()
}

// Covers: DWN-REC-002
#[tokio::test]
async fn root_initial_with_data_cid_derives_identity_and_admits() {
    let (handler, _, _) = fixture().await;
    let data = Bytes::from_static(b"typed cid write");

    let message = create(with_cid_data(parameters(NOTES, "note", T0), &data))
        .await
        .unwrap();

    let record_id = entry_id(TENANT, &message.descriptor).unwrap();
    assert_eq!(
        message.fields.record_id.as_deref(),
        Some(record_id.as_str())
    );
    assert_eq!(
        message.fields.context_id.as_deref(),
        Some(record_id.as_str())
    );
    assert_eq!(message.descriptor.parent_id, None);

    let payload = signed_payload(&message);
    assert_eq!(payload["recordId"], json!(record_id));
    assert_eq!(payload["contextId"], json!(record_id));

    let raw = serde_json::to_value(&message).unwrap();
    admit_message(&raw).expect("typed write must clear normal ingress");
    let reply = handler.run(TENANT, &raw, Some(data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-REC-002
#[tokio::test]
async fn root_initial_with_raw_data_commits_unixfs_cid_for_every_size() {
    let (handler, _, _) = fixture().await;

    // Empty, single-block and multiblock raw data. Small content may keep a
    // raw-codec root, so compare against the protocol UnixFS helper rather
    // than assuming one codec.
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"small".to_vec(),
        (0..300_000).map(|index| (index % 251) as u8).collect(),
    ];

    for (index, bytes) in cases.into_iter().enumerate() {
        let data = Bytes::from(bytes);
        let message = create(WriteParameters {
            data: Some(data.to_vec()),
            ..parameters(NOTES, "note", &format!("2025-01-01T00:0{index}:00.000000Z"))
        })
        .await
        .unwrap();

        assert_eq!(
            message.descriptor.data_cid,
            generate_dag_pb_cid_from_bytes(&data).to_string()
        );
        assert_eq!(message.descriptor.data_size, data.len() as u64);
        assert_eq!(
            message.fields.record_id.as_deref(),
            Some(entry_id(TENANT, &message.descriptor).unwrap().as_str())
        );

        let raw = serde_json::to_value(&message).unwrap();
        admit_message(&raw).expect("raw-data write must clear normal ingress");
        let reply = handler.run(TENANT, &raw, Some(data)).await;
        assert_eq!(
            reply.status.code, 202,
            "case {index}: {}",
            reply.status.detail
        );
    }
}

// Covers: DWN-REC-002
#[tokio::test]
async fn explicit_record_id_is_preserved_and_only_the_computed_one_is_initial() {
    let (handler, _, _) = fixture().await;
    let data = Bytes::from_static(b"explicit id");

    let derived = create(with_cid_data(parameters(NOTES, "note", T0), &data))
        .await
        .unwrap();
    let computed = entry_id(TENANT, &derived.descriptor).unwrap();

    let explicit = create(WriteParameters {
        record_id: Some(computed.clone()),
        ..with_cid_data(parameters(NOTES, "note", T0), &data)
    })
    .await
    .unwrap();
    assert_eq!(
        explicit.fields.record_id.as_deref(),
        Some(computed.as_str())
    );

    let raw = serde_json::to_value(&explicit).unwrap();
    admit_message(&raw).expect("explicit computed id must clear normal ingress");
    let reply = handler.run(TENANT, &raw, Some(data.clone())).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    // An arbitrary id constructs, but ordinary admission treats it as an
    // update of a record that has no initial write.
    let arbitrary = create(WriteParameters {
        record_id: Some("arbitrary-record-id".to_string()),
        ..with_cid_data(parameters(NOTES, "note", T1), &data)
    })
    .await
    .unwrap();
    assert_eq!(
        arbitrary.fields.record_id.as_deref(),
        Some("arbitrary-record-id")
    );
    let raw = serde_json::to_value(&arbitrary).unwrap();
    let reply = handler.run(TENANT, &raw, Some(data)).await;
    assert_eq!(reply.status.code, 400, "{}", reply.status.detail);
    assert!(
        reply
            .status
            .detail
            .to_ascii_lowercase()
            .contains("initial write"),
        "arbitrary absent id must fail on the missing initial write, got {}",
        reply.status.detail
    );
}

// Covers: DWN-REC-002
#[tokio::test]
async fn child_initial_uses_parent_context_and_admits() {
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    put_limited_threads_module(TENANT, &message_store).await;
    let handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store,
        Some(Arc::new(test_resolver())),
    );

    let parent_data = Bytes::from_static(b"parent");
    let parent = signed_write_message(WriteSpec {
        module: THREADS.to_string(),
        module_path: "thread".to_string(),
        data_cid: generate_dag_pb_cid_from_bytes(&parent_data).to_string(),
        data_size: parent_data.len() as u64,
        ..WriteSpec::new(T0)
    })
    .await;
    let parent_id = parent["recordId"].as_str().unwrap().to_string();
    let parent_context = parent["contextId"].as_str().unwrap().to_string();
    assert_eq!(
        handler
            .run(TENANT, &parent, Some(parent_data))
            .await
            .status
            .code,
        202
    );

    let child_data = Bytes::from_static(b"child");
    let child = create(WriteParameters {
        parent_context_id: Some(parent_context.clone()),
        ..with_cid_data(parameters(THREADS, "thread/message", T1), &child_data)
    })
    .await
    .unwrap();

    let child_id = entry_id(TENANT, &child.descriptor).unwrap();
    assert_eq!(
        child.descriptor.parent_id.as_deref(),
        Some(parent_id.as_str())
    );
    assert_eq!(
        child.fields.context_id.as_deref(),
        Some(format!("{parent_context}/{child_id}").as_str())
    );
    assert_eq!(
        signed_payload(&child)["contextId"],
        json!(child.fields.context_id)
    );

    let raw = serde_json::to_value(&child).unwrap();
    admit_message(&raw).expect("child write must clear normal ingress");
    let reply = handler.run(TENANT, &raw, Some(child_data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-REC-002
#[tokio::test]
async fn root_and_child_updates_keep_identity_and_context() {
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    put_limited_threads_module(TENANT, &message_store).await;
    let handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store,
        Some(Arc::new(test_resolver())),
    );

    let threads = || parameters(THREADS, "thread", T0);
    let root_data = Bytes::from_static(b"root");
    let root = create(with_cid_data(threads(), &root_data)).await.unwrap();
    let root_id = root.fields.record_id.clone().unwrap();
    let root_context = root.fields.context_id.clone().unwrap();
    assert_eq!(
        handler
            .run(
                TENANT,
                &serde_json::to_value(&root).unwrap(),
                Some(root_data.clone())
            )
            .await
            .status
            .code,
        202
    );

    let root_update = create(WriteParameters {
        record_id: Some(root_id.clone()),
        date_created: Some(crate::testing::parse_time(T0)),
        ..with_cid_data(parameters(THREADS, "thread", T1), &root_data)
    })
    .await
    .unwrap();
    assert_eq!(
        root_update.fields.record_id.as_deref(),
        Some(root_id.as_str())
    );
    assert_eq!(
        root_update.fields.context_id.as_deref(),
        Some(root_context.as_str())
    );
    let reply = handler
        .run(
            TENANT,
            &serde_json::to_value(&root_update).unwrap(),
            Some(root_data),
        )
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    let child_data = Bytes::from_static(b"child");
    let child = create(WriteParameters {
        parent_context_id: Some(root_context.clone()),
        ..with_cid_data(parameters(THREADS, "thread/message", T1), &child_data)
    })
    .await
    .unwrap();
    let child_id = child.fields.record_id.clone().unwrap();
    let child_context = child.fields.context_id.clone().unwrap();
    let reply = handler
        .run(
            TENANT,
            &serde_json::to_value(&child).unwrap(),
            Some(child_data.clone()),
        )
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    let child_update = create(WriteParameters {
        record_id: Some(child_id.clone()),
        parent_context_id: Some(root_context),
        date_created: Some(crate::testing::parse_time(T1)),
        ..with_cid_data(
            parameters(THREADS, "thread/message", "2025-01-01T00:02:00.000000Z"),
            &child_data,
        )
    })
    .await
    .unwrap();
    assert_eq!(
        child_update.fields.record_id.as_deref(),
        Some(child_id.as_str())
    );
    assert_eq!(
        child_update.fields.context_id.as_deref(),
        Some(child_context.as_str())
    );
    let reply = handler
        .run(
            TENANT,
            &serde_json::to_value(&child_update).unwrap(),
            Some(child_data),
        )
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

async fn admit_grant(
    handler: &WriteHandler,
    data: &'static [u8],
    recipient: &str,
    timestamp: &str,
) -> (String, serde_json::Value) {
    let data = Bytes::from_static(data);
    let grant = signed_write_message(WriteSpec {
        module: PERMISSIONS_MODULE_URI.to_string(),
        module_path: PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(recipient.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(NOTES.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let grant_id = grant["recordId"].as_str().unwrap().to_string();
    assert_eq!(
        handler
            .run(TENANT, &grant, Some(data.clone()))
            .await
            .status
            .code,
        202
    );
    let mut embedded = grant;
    embedded["encodedData"] = json!(URL_SAFE_NO_PAD.encode(&data));
    (grant_id, embedded)
}

// Covers: DWN-AUTH-001, DWN-AUTH-002, DWN-AUTH-007
#[tokio::test]
async fn delegated_initial_derives_identity_from_the_grantor() {
    let (handler, _, _) = fixture().await;
    let grant_data = br#"{"dateExpires":"2025-02-01T00:00:00.000000Z","scope":{"interface":"Records","method":"Write","module":"http://example.com/notes","modulePath":"note"},"delegated":true}"#;
    let (_, embedded) = admit_grant(&handler, grant_data, "did:example:bob", T0).await;

    let data = Bytes::from_static(b"delegated write");
    let grant = Message::<WriteDescriptor>::from_value(embedded).unwrap();
    let message = Message::<RecordsWriteDescriptor>::create(
        WriteParameters {
            delegated_grant: Some(grant),
            ..with_cid_data(parameters(NOTES, "note", T1), &data)
        },
        Some(bob_signer()),
    )
    .await
    .unwrap();

    let grantor_id = entry_id(TENANT, &message.descriptor).unwrap();
    assert_eq!(
        message.fields.record_id.as_deref(),
        Some(grantor_id.as_str()),
        "identity must use the grantor, not the delegate"
    );
    assert_ne!(
        grantor_id,
        entry_id("did:example:bob", &message.descriptor).unwrap()
    );
    assert_eq!(author_from_payload(&message), "did:example:bob");
    assert!(message
        .fields
        .authorization
        .author_delegated_grant
        .is_some());

    let raw = serde_json::to_value(&message).unwrap();
    admit_message(&raw).expect("delegated write must clear normal ingress");
    let reply = handler.run(TENANT, &raw, Some(data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-AUTH-001, DWN-AUTH-007
#[tokio::test]
async fn direct_grant_invocation_keeps_the_direct_author() {
    let (handler, _, _) = fixture().await;
    // A grant from the tenant to the tenant: the invocation changes nothing
    // about who authored the write.
    let grant_data = br#"{"dateExpires":"2099-01-01T00:00:00.000000Z","scope":{"interface":"Records","method":"Write","module":"http://example.com/notes","modulePath":"note"}}"#;
    let (grant_id, _) = admit_grant(&handler, grant_data, TENANT, T0).await;
    let data = Bytes::from_static(b"grant invoked");
    let message = create(WriteParameters {
        permission_grant_id: Some(grant_id.clone()),
        ..with_cid_data(parameters(NOTES, "note", T1), &data)
    })
    .await
    .unwrap();

    assert_eq!(
        message.fields.record_id.as_deref(),
        Some(entry_id(TENANT, &message.descriptor).unwrap().as_str())
    );
    let payload = signed_payload(&message);
    assert_eq!(payload["permissionGrantId"], json!(grant_id));

    let raw = serde_json::to_value(&message).unwrap();
    let reply = handler.run(TENANT, &raw, Some(data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-REC-002
#[tokio::test]
async fn multi_level_parent_context_appends_to_the_full_ancestor_chain() {
    let data = Bytes::from_static(b"grandchild");
    let parent_context = "did:example:alice/ancestor/child";
    let message = create(WriteParameters {
        parent_context_id: Some(parent_context.to_string()),
        ..with_cid_data(parameters(THREADS, "thread/message", T0), &data)
    })
    .await
    .unwrap();

    let record_id = entry_id(TENANT, &message.descriptor).unwrap();
    assert_eq!(
        message.fields.context_id.as_deref(),
        Some(format!("{parent_context}/{record_id}").as_str())
    );
    assert_eq!(message.descriptor.parent_id.as_deref(), Some("child"));
    assert_eq!(
        signed_payload(&message)["contextId"],
        json!(message.fields.context_id)
    );
}

// Covers: DWN-REC-002
#[test]
fn entry_identity_matches_a_typescript_signed_record() {
    let fixture: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/dwn/records/tag-query-filters.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let seed = &fixture["seedSets"]["tagged-published-records"][0];
    let record_id = seed["message"]["recordId"].as_str().unwrap();
    let descriptor: WriteDescriptor =
        serde_json::from_value(seed["message"]["descriptor"].clone()).unwrap();

    // A TypeScript-signed record anchors the identity derivation to an
    // external vector instead of only to the helper being exercised.
    assert_eq!(entry_id(TENANT, &descriptor).unwrap(), record_id);
    assert_eq!(seed["indexes"]["contextId"].as_str().unwrap(), record_id);
}

// Covers: DWN-AUTH-007
#[tokio::test]
async fn encryption_and_module_role_commitments_survive_construction() {
    let (handler, _, _) = fixture().await;
    let data = Bytes::from_static(&[7u8; 32]);
    let public_key = serde_json::from_value(json!({
        "kty": "OKP",
        "crv": "X25519",
        "x": "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ",
        "kid": "5_RYhfysTyU1BDBnv9LSpAGNHJ_A1_UesBCKoRG370E"
    }))
    .unwrap();

    let message = Message::<RecordsWriteDescriptor>::create(
        WriteParameters {
            module_role: Some("author".to_string()),
            encryption_input: Some(EncryptionInput {
                algorithm: Some(ContentEncryptionAlgorithm::A256Ctr),
                key: (0u8..32).collect(),
                initialization_vector: (0xa0u8..0xb0).collect(),
                key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                    algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                    key_id: "5_RYhfysTyU1BDBnv9LSpAGNHJ_A1_UesBCKoRG370E".to_string(),
                    public_key,
                }],
            }),
            ..with_cid_data(parameters(NOTES, "note", T0), &data)
        },
        Some(test_signer()),
    )
    .await
    .unwrap();

    let encryption = message.fields.encryption.as_ref().unwrap();
    let payload = signed_payload(&message);
    assert_eq!(payload["moduleRole"], json!("author"));
    assert_eq!(
        payload["encryptionCid"],
        json!(generate_cid_from_serialized(encryption.clone())
            .unwrap()
            .to_string())
    );

    // Changing a committed identifier after signing breaks the signature
    // payload agreement at ordinary admission.
    let mut mutated = message;
    mutated.fields.record_id = Some("mutated-record-id".to_string());
    let reply = handler
        .run(TENANT, &serde_json::to_value(&mutated).unwrap(), None)
        .await;
    assert_eq!(reply.status.code, 400, "{}", reply.status.detail);
    assert!(
        reply
            .status
            .detail
            .to_ascii_lowercase()
            .contains("signature"),
        "post-signing identity mutation must fail signature verification, got {}",
        reply.status.detail
    );
}

// Covers: DWN-REC-002
#[tokio::test]
async fn missing_dependencies_construct_but_fail_ordinary_admission() {
    // A module whose structure declares a nested path, so both failures reach
    // the dependency checks rather than module lookup.
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    put_limited_threads_module(TENANT, &message_store).await;
    let handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store,
        Some(Arc::new(test_resolver())),
    );

    let data = Bytes::from_static(b"dependency");

    let update = create(WriteParameters {
        record_id: Some("no-such-initial-write".to_string()),
        ..with_cid_data(parameters(THREADS, "thread", T0), &data)
    })
    .await
    .unwrap();
    let reply = handler
        .run(
            TENANT,
            &serde_json::to_value(&update).unwrap(),
            Some(data.clone()),
        )
        .await;
    assert_eq!(reply.status.code, 400, "{}", reply.status.detail);
    assert!(
        reply
            .status
            .detail
            .to_ascii_lowercase()
            .contains("initial write"),
        "missing initial write must fail on that dependency, got {}",
        reply.status.detail
    );

    let parentless = create(with_cid_data(
        parameters(THREADS, "thread/message", T0),
        &data,
    ))
    .await
    .unwrap();
    assert_eq!(parentless.descriptor.parent_id, None);
    assert_eq!(
        parentless.fields.context_id.as_deref(),
        parentless.fields.record_id.as_deref()
    );
    let reply = handler
        .run(
            TENANT,
            &serde_json::to_value(&parentless).unwrap(),
            Some(data),
        )
        .await;
    assert_eq!(reply.status.code, 400, "{}", reply.status.detail);
    assert!(
        reply
            .status
            .detail
            .to_ascii_lowercase()
            .contains("physical parent"),
        "parentless nested path must fail on the missing physical parent, got {}",
        reply.status.detail
    );
}

// Covers: DWN-REC-002
#[tokio::test]
async fn absent_and_empty_parent_context_produce_the_same_root_form() {
    let data = Bytes::from_static(b"root form");

    let absent = create(with_cid_data(parameters(NOTES, "note", T0), &data))
        .await
        .unwrap();
    let empty = create(WriteParameters {
        parent_context_id: Some(String::new()),
        ..with_cid_data(parameters(NOTES, "note", T0), &data)
    })
    .await
    .unwrap();

    assert_eq!(absent.descriptor, empty.descriptor);
    assert_eq!(absent.descriptor.parent_id, None);
    assert_eq!(absent.fields.record_id, empty.fields.record_id);
    assert_eq!(absent.fields.context_id, empty.fields.context_id);
    assert_eq!(absent.fields.context_id, absent.fields.record_id);

    // The same finalized descriptor and Author derive the same identity.
    let repeated = create(with_cid_data(parameters(NOTES, "note", T0), &data))
        .await
        .unwrap();
    assert_eq!(absent.fields.record_id, repeated.fields.record_id);
}

#[tokio::test]
async fn unsupported_input_combinations_fail_before_signing() {
    let data = vec![1u8, 2, 3];
    let cid = generate_dag_pb_cid_from_bytes(&data).to_string();

    let cases: Vec<(&str, WriteParameters)> = vec![
        (
            "both data and dataCid",
            WriteParameters {
                data: Some(data.clone()),
                data_cid: Some(cid.clone()),
                data_size: Some(data.len() as u64),
                ..parameters(NOTES, "note", T0)
            },
        ),
        ("neither data nor dataCid", parameters(NOTES, "note", T0)),
        (
            "dataSize with raw data",
            WriteParameters {
                data: Some(data.clone()),
                data_size: Some(data.len() as u64),
                ..parameters(NOTES, "note", T0)
            },
        ),
        (
            "dataCid without dataSize",
            WriteParameters {
                data_cid: Some(cid.clone()),
                ..parameters(NOTES, "note", T0)
            },
        ),
        (
            "dataSize alone",
            WriteParameters {
                data_size: Some(3),
                ..parameters(NOTES, "note", T0)
            },
        ),
        (
            "missing module",
            WriteParameters {
                module: None,
                ..with_cid_data(parameters(NOTES, "note", T0), &data)
            },
        ),
        (
            "missing modulePath",
            WriteParameters {
                module_path: None,
                ..with_cid_data(parameters(NOTES, "note", T0), &data)
            },
        ),
        (
            "invalid module URL",
            with_cid_data(parameters("not a url", "note", T0), &data),
        ),
    ];

    for (label, parameters) in cases {
        let error = create(parameters)
            .await
            .expect_err(&format!("{label} must be rejected"));
        assert!(
            !error.message.is_empty(),
            "{label} must explain the rejection"
        );
    }

    // Presence checks follow module/modulePath, then the data choice, then
    // the dataCid/dataSize pairing.
    let missing_module = create(WriteParameters {
        module: None,
        ..parameters(NOTES, "note", T0)
    })
    .await
    .expect_err("a missing module must be rejected first");
    assert!(missing_module.message.contains("module"));

    let unpaired_size = create(WriteParameters {
        data_cid: Some(cid),
        ..parameters(NOTES, "note", T0)
    })
    .await
    .expect_err("dataSize must be required with dataCid");
    assert!(unpaired_size.message.contains("dataSize"));
}

#[tokio::test]
async fn unsigned_construction_invents_no_identity_or_authorization() {
    let data = Bytes::from_static(b"unsigned");

    let unsigned = Message::<RecordsWriteDescriptor>::create(
        with_cid_data(parameters(NOTES, "note", T0), &data),
        None::<crate::auth::PrivateJwkSigner>,
    )
    .await
    .unwrap();
    assert!(unsigned.fields.record_id.is_none());
    assert!(unsigned.fields.context_id.is_none());
    assert!(unsigned.fields.authorization.is_empty());

    let explicit = Message::<RecordsWriteDescriptor>::create(
        WriteParameters {
            record_id: Some("caller-supplied".to_string()),
            ..with_cid_data(parameters(NOTES, "note", T0), &data)
        },
        None::<crate::auth::PrivateJwkSigner>,
    )
    .await
    .unwrap();
    assert_eq!(
        explicit.fields.record_id.as_deref(),
        Some("caller-supplied")
    );
    assert!(explicit.fields.context_id.is_none());
    assert!(explicit.fields.authorization.is_empty());
}

#[tokio::test]
async fn signer_without_a_key_identifier_cannot_derive_identity() {
    let data = Bytes::from_static(b"anonymous");
    let error = Message::<RecordsWriteDescriptor>::create(
        with_cid_data(parameters(NOTES, "note", T0), &data),
        Some(NoSigner {}),
    )
    .await
    .expect_err("identity cannot be derived without a key identifier");
    assert!(error.message.contains("key ID"));
}

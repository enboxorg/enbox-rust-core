use std::collections::BTreeMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use serde_json::json;

use crate::auth::StaticPublicKeyResolver;
use crate::cid::generate_dag_pb_cid_from_bytes;
use crate::descriptors::{
    ReadDescriptor, RecordsCountDescriptor, RecordsQueryDescriptor, SubscribeDescriptor,
};
use crate::dwn::Handler;
use crate::filters::Records as CollectionFilter;
use crate::handlers::records::common::message_cid;
use crate::handlers::records::subscribe::DeliveryAuthorization;
use crate::permissions;
use crate::stores::{DataStore, MessageStore};
use crate::testing::{
    bob_signer, put_module_definition, put_notes_module_without_actions, signature_for_descriptor,
    signed_write_message, signer_for, test_public_jwk, test_resolver, with_author_delegated_grant,
    WriteSpec,
};
use crate::{Descriptor, MapValue, Message, Value};

use super::grant_invocation::{note_filter, revoke_grant_on};
use super::{
    DidResolver, RecordsCountHandler, RecordsQueryHandler, RecordsReadHandler, TestDataStore,
};
use super::{RecordsSubscribeHandler, RecordsWriteHandler, TestMessageStore};

const TENANT: &str = "did:example:alice";
const BOB: &str = "did:example:bob";
const CAROL: &str = "did:example:carol";
const MODULE: &str = "http://example.com/notes";
const NOTE_PATH: &str = "note";

const TS_GRANT: &str = "2025-01-01T00:00:00.000000Z";
const TS_NOTE: &str = "2025-01-01T00:01:00.000000Z";
const TS_REQUEST: &str = "2025-01-01T00:10:00.000000Z";
const TS_REVOKE: &str = "2025-01-01T00:05:00.000000Z";

fn carol_signer() -> crate::auth::PrivateJwkSigner {
    signer_for(CAROL)
}

fn delegated_resolver() -> Arc<dyn DidResolver> {
    Arc::new(StaticPublicKeyResolver::new(BTreeMap::from([
        (
            "did:example:alice#key1".to_string(),
            test_public_jwk("did:example:alice#key1"),
        ),
        (
            "did:example:bob#key1".to_string(),
            test_public_jwk("did:example:bob#key1"),
        ),
        (
            "did:example:carol#key1".to_string(),
            test_public_jwk("did:example:carol#key1"),
        ),
    ])))
}

struct Fixture {
    message_store: TestMessageStore,
    data_store: TestDataStore,
    private_record_id: String,
}

async fn fixture_with_private_note() -> Fixture {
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
    let data = Bytes::from_static(b"private note");
    let note = signed_write_message(WriteSpec {
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        ..WriteSpec::new(TS_NOTE)
    })
    .await;
    let private_record_id = note["recordId"].as_str().unwrap().to_string();
    assert_eq!(
        handler.run(TENANT, &note, Some(data)).await.status.code,
        202,
        "private note must admit"
    );
    Fixture {
        message_store,
        data_store,
        private_record_id,
    }
}

async fn admit_extra_note(
    fixture: &Fixture,
    published: Option<bool>,
    recipient: Option<&str>,
) -> String {
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    let data = Bytes::from_static(b"extra note");
    let note = signed_write_message(WriteSpec {
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        published,
        recipient: recipient.map(str::to_string),
        ..WriteSpec::new(TS_NOTE)
    })
    .await;
    let record_id = note["recordId"].as_str().unwrap().to_string();
    assert_eq!(
        handler.run(TENANT, &note, Some(data)).await.status.code,
        202,
        "extra note must admit"
    );
    record_id
}

fn grant_data(
    method: &str,
    module: &str,
    module_path: &str,
    expires: &str,
    delegated: bool,
) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&json!({
            "dateExpires": expires,
            "scope": {
                "interface": "Records",
                "method": method,
                "module": module,
                "modulePath": module_path,
            },
            "delegated": delegated,
        }))
        .unwrap(),
    )
}

/// Builds an embedded (never stored, unless the caller stores it) delegated
/// grant record signed by `grantor`, usable as `authorDelegatedGrant`.
#[allow(clippy::too_many_arguments)]
async fn embedded_grant(
    grantor: &str,
    grantor_signer: crate::auth::PrivateJwkSigner,
    grantee: &str,
    method: &str,
    module: &str,
    module_path: &str,
    expires: &str,
    delegated: bool,
    timestamp: &str,
) -> (String, serde_json::Value) {
    let data = grant_data(method, module, module_path, expires, delegated);
    let grant = signed_write_message(WriteSpec {
        author: grantor.to_string(),
        signer: grantor_signer,
        module: permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: permissions::PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(grantee.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(module.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let grant_id = grant["recordId"].as_str().unwrap().to_string();
    let mut embedded = grant;
    embedded["encodedData"] = json!(URL_SAFE_NO_PAD.encode(&data));
    (grant_id, embedded)
}

/// Admits a tenant-issued delegated grant so revocation and expiry behave like
/// production, returning the embedded form for request signing.
async fn admit_tenant_delegated_grant(
    fixture: &Fixture,
    grantee: &str,
    method: &str,
    module: &str,
    module_path: &str,
    expires: &str,
) -> (String, serde_json::Value) {
    let (grant_id, embedded) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        grantee,
        method,
        module,
        module_path,
        expires,
        true,
        TS_GRANT,
    )
    .await;
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    let mut stored = embedded.clone();
    stored.as_object_mut().unwrap().remove("encodedData");
    let data = grant_data(method, module, module_path, expires, true);
    assert_eq!(
        handler.run(TENANT, &stored, Some(data)).await.status.code,
        202,
        "delegated grant must store"
    );
    (grant_id, embedded)
}

async fn admit_target_grant(fixture: &Fixture, grantee: &str, expires: &str) -> String {
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    super::grant_invocation::issue_collection_grant_on(&handler, "Read", grantee, expires).await
}

fn grant_cid(embedded: &serde_json::Value) -> String {
    let message: Message<Descriptor> = serde_json::from_value(embedded.clone()).unwrap();
    message_cid(&message).unwrap()
}

/// Stores a revocation write directly under `tenant_ns`, bypassing admission.
/// Needed to revoke a non-tenant-issued delegated grant: revocation lookup
/// is scoped to the grantor namespace, and the DWN write path would reject
/// the revocation (its pre-process cannot fetch the unstored embedded grant).
async fn put_revocation_directly(
    fixture: &Fixture,
    tenant_ns: &str,
    grant_id: &str,
    timestamp: &str,
    author: &str,
) {
    let revoke_data = Bytes::from_static(br#"{"description":"revoke"}"#);
    let revocation = signed_write_message(WriteSpec {
        author: author.to_string(),
        module: permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: permissions::PERMISSIONS_REVOCATION_PATH.to_string(),
        parent_id: Some(grant_id.to_string()),
        parent_context_id: Some(grant_id.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(MODULE.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&revoke_data).to_string(),
        data_size: revoke_data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let message: Message<Descriptor> = serde_json::from_value(revocation).unwrap();
    let indexes =
        crate::handlers::records::common::records_write_indexes(&message, author, true).unwrap();
    fixture
        .message_store
        .put(tenant_ns, message, indexes)
        .await
        .unwrap();
}

/// Stores a grant write directly, bypassing admission. Needed for grants
/// minted by a non-tenant author (e.g. Bob delegating to Carol): the DWN
/// write path would reject them under the permissions-module rules, but
/// revocation lookup (`fetch_grant`) still requires the grant record present.
async fn put_grant_directly(fixture: &Fixture, embedded: &serde_json::Value, author: &str) {
    let message: Message<Descriptor> = serde_json::from_value(embedded.clone()).unwrap();
    let indexes =
        crate::handlers::records::common::records_write_indexes(&message, author, true).unwrap();
    fixture
        .message_store
        .put(TENANT, message, indexes)
        .await
        .unwrap();
}

async fn sign_request(
    descriptor: serde_json::Value,
    embedded: Option<&serde_json::Value>,
    delegated_cid: Option<&str>,
    target_grant_id: Option<&str>,
    signer: crate::auth::PrivateJwkSigner,
) -> serde_json::Value {
    let mut descriptor = descriptor;
    if let Some(id) = target_grant_id {
        descriptor["permissionGrantId"] = json!(id);
    }
    let mut extra = json!({});
    if let Some(cid) = delegated_cid {
        extra["delegatedGrantId"] = json!(cid);
    }
    if let Some(id) = target_grant_id {
        extra["permissionGrantId"] = json!(id);
    }
    let signature = signature_for_descriptor(&descriptor, extra, signer).await;
    let mut authorization = json!({ "signature": signature });
    if let Some(grant) = embedded {
        authorization["authorDelegatedGrant"] = grant.clone();
    }
    json!({
        "descriptor": descriptor,
        "authorization": authorization,
    })
}

fn read_descriptor(record_id: &str, target: Option<&str>) -> serde_json::Value {
    let mut descriptor = serde_json::to_value(&ReadDescriptor {
        message_timestamp: crate::testing::parse_time(TS_REQUEST),
        filter: crate::filters::Records {
            record_id: Some(record_id.to_string()),
            ..Default::default()
        },
        permission_grant_id: target.map(str::to_string),
        date_sort: None,
        include_replication_support: None,
    })
    .unwrap();
    if target.is_none() {
        descriptor
            .as_object_mut()
            .unwrap()
            .remove("permissionGrantId");
    }
    descriptor
}

async fn delegated_read(
    record_id: &str,
    embedded: Option<&serde_json::Value>,
    delegated_cid: Option<&str>,
    target: Option<&str>,
    signer: crate::auth::PrivateJwkSigner,
) -> serde_json::Value {
    sign_request(
        read_descriptor(record_id, target),
        embedded,
        delegated_cid,
        target,
        signer,
    )
    .await
}

async fn delegated_query(
    embedded: Option<&serde_json::Value>,
    delegated_cid: Option<&str>,
    target: Option<&str>,
    signer: crate::auth::PrivateJwkSigner,
) -> serde_json::Value {
    let mut descriptor = serde_json::to_value(&RecordsQueryDescriptor {
        message_timestamp: crate::testing::parse_time(TS_REQUEST),
        filter: note_filter(),
        permission_grant_id: target.map(str::to_string),
        pagination: None,
        date_sort: None,
    })
    .unwrap();
    if target.is_none() {
        descriptor
            .as_object_mut()
            .unwrap()
            .remove("permissionGrantId");
    }
    sign_request(descriptor, embedded, delegated_cid, target, signer).await
}

async fn delegated_count(
    embedded: Option<&serde_json::Value>,
    delegated_cid: Option<&str>,
    target: Option<&str>,
    signer: crate::auth::PrivateJwkSigner,
) -> serde_json::Value {
    let mut descriptor = serde_json::to_value(&RecordsCountDescriptor {
        message_timestamp: crate::testing::parse_time(TS_REQUEST),
        filter: note_filter(),
        permission_grant_id: target.map(str::to_string),
    })
    .unwrap();
    if target.is_none() {
        descriptor
            .as_object_mut()
            .unwrap()
            .remove("permissionGrantId");
    }
    sign_request(descriptor, embedded, delegated_cid, target, signer).await
}

async fn delegated_subscribe(
    embedded: Option<&serde_json::Value>,
    delegated_cid: Option<&str>,
    target: Option<&str>,
    signer: crate::auth::PrivateJwkSigner,
) -> serde_json::Value {
    let mut descriptor = serde_json::to_value(&SubscribeDescriptor {
        message_timestamp: crate::testing::parse_time(TS_REQUEST),
        filter: note_filter(),
        permission_grant_id: target.map(str::to_string),
        date_sort: None,
        pagination: None,
        cursor: None,
    })
    .unwrap();
    if target.is_none() {
        descriptor
            .as_object_mut()
            .unwrap()
            .remove("permissionGrantId");
    }
    sign_request(descriptor, embedded, delegated_cid, target, signer).await
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn tenant_delegate_covers_read_query_count_subscribe() {
    let fixture = fixture_with_private_note().await;
    let published_id = admit_extra_note(&fixture, Some(true), None).await;
    let recipient_id = admit_extra_note(&fixture, None, Some(BOB)).await;
    let (_, embedded) = admit_tenant_delegated_grant(
        &fixture,
        BOB,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
    )
    .await;
    let cid = grant_cid(&embedded);

    let read_handler = RecordsReadHandler::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(delegated_resolver()),
    );
    for record_id in [&fixture.private_record_id, &published_id, &recipient_id] {
        let reply = read_handler
            .run(
                TENANT,
                &delegated_read(record_id, Some(&embedded), Some(&cid), None, bob_signer()).await,
                None,
            )
            .await;
        assert_eq!(
            reply.status.code, 200,
            "read {record_id}: {}",
            reply.status.detail
        );
    }

    let query_handler =
        RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = query_handler
        .run(
            TENANT,
            &delegated_query(Some(&embedded), Some(&cid), None, bob_signer()).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.entries.as_ref().unwrap().len(), 3);

    let count_handler =
        RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = count_handler
        .run(
            TENANT,
            &delegated_count(Some(&embedded), Some(&cid), None, bob_signer()).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.count, Some(3));

    let subscribe_handler =
        RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = subscribe_handler
        .run(
            TENANT,
            &delegated_subscribe(Some(&embedded), Some(&cid), None, bob_signer()).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.entries.as_ref().unwrap().len(), 3);
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn non_covering_tenant_delegate_rejected_with_401() {
    let fixture = fixture_with_private_note().await;
    let published_id = admit_extra_note(&fixture, Some(true), None).await;
    let recipient_id = admit_extra_note(&fixture, None, Some(BOB)).await;

    async fn rejected_case(
        fixture: &Fixture,
        label: &str,
        embedded: &serde_json::Value,
        cid: &str,
        record_ids: &[String],
    ) {
        let read_handler = RecordsReadHandler::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(delegated_resolver()),
        );
        for record_id in record_ids {
            let reply = read_handler
                .run(
                    TENANT,
                    &delegated_read(record_id, Some(embedded), Some(cid), None, bob_signer()).await,
                    None,
                )
                .await;
            assert_eq!(
                reply.status.code, 401,
                "{label} read {record_id}: {}",
                reply.status.detail
            );
        }
        let query_handler =
            RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
        let reply = query_handler
            .run(
                TENANT,
                &delegated_query(Some(embedded), Some(cid), None, bob_signer()).await,
                None,
            )
            .await;
        assert_eq!(
            reply.status.code, 401,
            "{label} query: {}",
            reply.status.detail
        );
        let count_handler =
            RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
        let reply = count_handler
            .run(
                TENANT,
                &delegated_count(Some(embedded), Some(cid), None, bob_signer()).await,
                None,
            )
            .await;
        assert_eq!(
            reply.status.code, 401,
            "{label} count: {}",
            reply.status.detail
        );
        let subscribe_handler =
            RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
        let reply = subscribe_handler
            .run(
                TENANT,
                &delegated_subscribe(Some(embedded), Some(cid), None, bob_signer()).await,
                None,
            )
            .await;
        assert_eq!(
            reply.status.code, 401,
            "{label} subscribe: {}",
            reply.status.detail
        );
    }

    let record_ids = vec![
        fixture.private_record_id.clone(),
        published_id.clone(),
        recipient_id.clone(),
    ];

    // Wrong method.
    let (_, embedded) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Write",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    rejected_case(
        &fixture,
        "wrong-method",
        &embedded,
        &grant_cid(&embedded),
        &record_ids,
    )
    .await;
    // Wrong module.
    let (_, embedded) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Read",
        "http://example.com/other",
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    rejected_case(
        &fixture,
        "wrong-module",
        &embedded,
        &grant_cid(&embedded),
        &record_ids,
    )
    .await;
    // Wrong modulePath.
    let (_, embedded) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Read",
        MODULE,
        "other",
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    rejected_case(
        &fixture,
        "wrong-modulePath",
        &embedded,
        &grant_cid(&embedded),
        &record_ids,
    )
    .await;
    // Expired.
    let (_, embedded) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Read",
        MODULE,
        NOTE_PATH,
        "2024-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    rejected_case(
        &fixture,
        "expired",
        &embedded,
        &grant_cid(&embedded),
        &record_ids,
    )
    .await;
    // Revoked.
    let (grant_id, embedded) = admit_tenant_delegated_grant(
        &fixture,
        BOB,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
    )
    .await;
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    revoke_grant_on(&handler, &grant_id, TS_REVOKE).await;
    rejected_case(
        &fixture,
        "revoked",
        &embedded,
        &grant_cid(&embedded),
        &record_ids,
    )
    .await;
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn non_tenant_self_delegated_grant_grants_nothing() {
    let fixture = fixture_with_private_note().await;
    // Bob delegates to Carol with no tenant grant or role anywhere.
    let (_, embedded) = embedded_grant(
        BOB,
        bob_signer(),
        CAROL,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let cid = grant_cid(&embedded);

    let read_handler = RecordsReadHandler::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(delegated_resolver()),
    );
    let reply = read_handler
        .run(
            TENANT,
            &delegated_read(
                &fixture.private_record_id,
                Some(&embedded),
                Some(&cid),
                None,
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let query_handler =
        RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = query_handler
        .run(
            TENANT,
            &delegated_query(Some(&embedded), Some(&cid), None, carol_signer()).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert!(reply.reply.entries.as_ref().unwrap().is_empty());

    let count_handler =
        RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = count_handler
        .run(
            TENANT,
            &delegated_count(Some(&embedded), Some(&cid), None, carol_signer()).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.count, Some(0));

    let subscribe_handler =
        RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = subscribe_handler
        .run(
            TENANT,
            &delegated_subscribe(Some(&embedded), Some(&cid), None, carol_signer()).await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert!(reply.reply.entries.as_ref().unwrap().is_empty());
}

async fn combined_fixture() -> (Fixture, String, String, serde_json::Value, String) {
    let fixture = fixture_with_private_note().await;
    let target_id = admit_target_grant(&fixture, BOB, "2030-01-01T00:00:00.000000Z").await;
    let (delegated_id, embedded) = embedded_grant(
        BOB,
        bob_signer(),
        CAROL,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let delegated_cid = grant_cid(&embedded);
    (fixture, target_id, delegated_id, embedded, delegated_cid)
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn combined_delegated_and_target_grant_succeeds() {
    let (fixture, target_id, _delegated_id, embedded, delegated_cid) = combined_fixture().await;

    let read_handler = RecordsReadHandler::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(delegated_resolver()),
    );
    let reply = read_handler
        .run(
            TENANT,
            &delegated_read(
                &fixture.private_record_id,
                Some(&embedded),
                Some(&delegated_cid),
                Some(&target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);

    let query_handler =
        RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = query_handler
        .run(
            TENANT,
            &delegated_query(
                Some(&embedded),
                Some(&delegated_cid),
                Some(&target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.entries.as_ref().unwrap().len(), 1);

    let count_handler =
        RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = count_handler
        .run(
            TENANT,
            &delegated_count(
                Some(&embedded),
                Some(&delegated_cid),
                Some(&target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.count, Some(1));

    let subscribe_handler =
        RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = subscribe_handler
        .run(
            TENANT,
            &delegated_subscribe(
                Some(&embedded),
                Some(&delegated_cid),
                Some(&target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(reply.status.code, 200, "{}", reply.status.detail);
    assert_eq!(reply.reply.entries.as_ref().unwrap().len(), 1);
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn combined_rejected_when_target_grant_fails() {
    // Revoked target.
    {
        let (fixture, target_id, _delegated_id, embedded, delegated_cid) = combined_fixture().await;
        let handler = RecordsWriteHandler::<_, _>::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(Arc::new(test_resolver())),
        );
        revoke_grant_on(&handler, &target_id, TS_REVOKE).await;
        assert_combined_rejected(
            &fixture,
            &embedded,
            &delegated_cid,
            &target_id,
            "revoked-target",
        )
        .await;
    }
    // Expired target.
    {
        let fixture = fixture_with_private_note().await;
        let target_id = admit_target_grant(&fixture, BOB, "2024-01-01T00:00:00.000000Z").await;
        let (_, embedded) = embedded_grant(
            BOB,
            bob_signer(),
            CAROL,
            "Read",
            MODULE,
            NOTE_PATH,
            "2030-01-01T00:00:00.000000Z",
            true,
            TS_GRANT,
        )
        .await;
        let delegated_cid = grant_cid(&embedded);
        assert_combined_rejected(
            &fixture,
            &embedded,
            &delegated_cid,
            &target_id,
            "expired-target",
        )
        .await;
    }
    // Out-of-scope target (wrong modulePath).
    {
        let fixture = fixture_with_private_note().await;
        let handler = RecordsWriteHandler::<_, _>::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(Arc::new(test_resolver())),
        );
        let data = Bytes::from(
            serde_json::to_vec(&json!({
                "dateExpires": "2030-01-01T00:00:00.000000Z",
                "scope": {
                    "interface": "Records",
                    "method": "Read",
                    "module": MODULE,
                    "modulePath": "other",
                },
            }))
            .unwrap(),
        );
        let grant = signed_write_message(WriteSpec {
            module: permissions::PERMISSIONS_MODULE_URI.to_string(),
            module_path: permissions::PERMISSIONS_GRANT_PATH.to_string(),
            recipient: Some(BOB.to_string()),
            tags: Some(MapValue::from([(
                "module".to_string(),
                Value::String(MODULE.to_string()),
            )])),
            data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
            data_size: data.len() as u64,
            data_format: "application/json".to_string(),
            ..WriteSpec::new(TS_GRANT)
        })
        .await;
        let target_id = grant["recordId"].as_str().unwrap().to_string();
        assert_eq!(
            handler.run(TENANT, &grant, Some(data)).await.status.code,
            202
        );
        let (_, embedded) = embedded_grant(
            BOB,
            bob_signer(),
            CAROL,
            "Read",
            MODULE,
            NOTE_PATH,
            "2030-01-01T00:00:00.000000Z",
            true,
            TS_GRANT,
        )
        .await;
        let delegated_cid = grant_cid(&embedded);
        assert_combined_rejected(
            &fixture,
            &embedded,
            &delegated_cid,
            &target_id,
            "out-of-scope-target",
        )
        .await;
    }
}

async fn assert_combined_rejected(
    fixture: &Fixture,
    embedded: &serde_json::Value,
    delegated_cid: &str,
    target_id: &str,
    label: &str,
) {
    let read_handler = RecordsReadHandler::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(delegated_resolver()),
    );
    let reply = read_handler
        .run(
            TENANT,
            &delegated_read(
                &fixture.private_record_id,
                Some(embedded),
                Some(delegated_cid),
                Some(target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(
        reply.status.code, 401,
        "{label} read: {}",
        reply.status.detail
    );
    let query_handler =
        RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = query_handler
        .run(
            TENANT,
            &delegated_query(
                Some(embedded),
                Some(delegated_cid),
                Some(target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(
        reply.status.code, 401,
        "{label} query: {}",
        reply.status.detail
    );
    let count_handler =
        RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = count_handler
        .run(
            TENANT,
            &delegated_count(
                Some(embedded),
                Some(delegated_cid),
                Some(target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(
        reply.status.code, 401,
        "{label} count: {}",
        reply.status.detail
    );
    let subscribe_handler =
        RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
    let reply = subscribe_handler
        .run(
            TENANT,
            &delegated_subscribe(
                Some(embedded),
                Some(delegated_cid),
                Some(target_id),
                carol_signer(),
            )
            .await,
            None,
        )
        .await;
    assert_eq!(
        reply.status.code, 401,
        "{label} subscribe: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn combined_rejected_when_delegated_grant_fails() {
    // Revoked delegated grant (stored directly first so the revocation
    // admits; a Bob-minted grant cannot arrive via the DWN write path).
    // Revocation lookup is scoped to the grantor namespace, so the
    // revocation is stored under Bob.
    {
        let fixture = fixture_with_private_note().await;
        let target_id = admit_target_grant(&fixture, BOB, "2030-01-01T00:00:00.000000Z").await;
        let (delegated_id, embedded) = embedded_grant(
            BOB,
            bob_signer(),
            CAROL,
            "Read",
            MODULE,
            NOTE_PATH,
            "2030-01-01T00:00:00.000000Z",
            true,
            TS_GRANT,
        )
        .await;
        put_grant_directly(&fixture, &embedded, BOB).await;
        put_revocation_directly(&fixture, BOB, &delegated_id, TS_REVOKE, BOB).await;
        assert_combined_rejected(
            &fixture,
            &embedded,
            &grant_cid(&embedded),
            &target_id,
            "revoked-delegated",
        )
        .await;
    }
    // Expired delegated grant.
    {
        let fixture = fixture_with_private_note().await;
        let target_id = admit_target_grant(&fixture, BOB, "2030-01-01T00:00:00.000000Z").await;
        let (_, embedded) = embedded_grant(
            BOB,
            bob_signer(),
            CAROL,
            "Read",
            MODULE,
            NOTE_PATH,
            "2024-01-01T00:00:00.000000Z",
            true,
            TS_GRANT,
        )
        .await;
        assert_combined_rejected(
            &fixture,
            &embedded,
            &grant_cid(&embedded),
            &target_id,
            "expired-delegated",
        )
        .await;
    }
    // Out-of-scope delegated grant.
    {
        let fixture = fixture_with_private_note().await;
        let target_id = admit_target_grant(&fixture, BOB, "2030-01-01T00:00:00.000000Z").await;
        let (_, embedded) = embedded_grant(
            BOB,
            bob_signer(),
            CAROL,
            "Read",
            MODULE,
            "other",
            "2030-01-01T00:00:00.000000Z",
            true,
            TS_GRANT,
        )
        .await;
        assert_combined_rejected(
            &fixture,
            &embedded,
            &grant_cid(&embedded),
            &target_id,
            "out-of-scope-delegated",
        )
        .await;
    }
}

// Covers: DWN-AUTH-005
#[tokio::test]
async fn subscribe_delivery_terminated_when_either_grant_revoked() {
    for revoked_side in ["target", "delegated"] {
        let (fixture, target_id, delegated_id, embedded, delegated_cid) = combined_fixture().await;
        let request = delegated_subscribe(
            Some(&embedded),
            Some(&delegated_cid),
            Some(&target_id),
            carol_signer(),
        )
        .await;
        let message: Message<Descriptor> = serde_json::from_value(request).unwrap();
        let resolver = delegated_resolver();
        let auth_ctx =
            permissions::validate_authorization_signature(&message, Some(resolver.as_ref()), true)
                .await
                .expect("combined wire context must validate")
                .expect("subscribe requires authorization");
        let auth = DeliveryAuthorization {
            message,
            filter: CollectionFilter {
                module: Some(MODULE.to_string()),
                module_path: Some(NOTE_PATH.to_string()),
                ..Default::default()
            },
            auth_ctx,
            grant_valid_at_open: true,
            role_invoked: false,
            request_timestamp: TS_REQUEST.to_string(),
            control_only: false,
        };
        super::subscribe::authorize_records_delivery(TENANT, &auth, &fixture.message_store)
            .await
            .expect("live combined grants must authorize delivery");

        let handler = RecordsWriteHandler::<_, _>::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(Arc::new(test_resolver())),
        );
        if revoked_side == "target" {
            revoke_grant_on(&handler, &target_id, "2025-01-01T00:15:00.000000Z").await;
        } else {
            put_grant_directly(&fixture, &embedded, BOB).await;
            put_revocation_directly(
                &fixture,
                BOB,
                &delegated_id,
                "2025-01-01T00:15:00.000000Z",
                BOB,
            )
            .await;
        }
        let error = match super::subscribe::authorize_records_delivery(
            TENANT,
            &auth,
            &fixture.message_store,
        )
        .await
        {
            Ok(_) => panic!("revoked {revoked_side} must terminate delivery"),
            Err(error) => error,
        };
        assert_eq!(
            error.code,
            crate::stores::SubscriptionErrorCode::RecordsDeliveryAuthorizationFailed,
            "revoked {revoked_side}"
        );
    }
}

// Covers: DWN-AUTH-002
#[tokio::test]
async fn delegated_grant_referential_integrity_is_bad_request() {
    let fixture = fixture_with_private_note().await;
    let (_, good) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let good_cid = grant_cid(&good);
    let (_, other) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Read",
        MODULE,
        NOTE_PATH,
        "2031-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let other_cid = grant_cid(&other);
    assert_ne!(good_cid, other_cid);
    let (_, not_delegated) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        BOB,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        false,
        TS_GRANT,
    )
    .await;
    let not_delegated_cid = grant_cid(&not_delegated);
    let (_, wrong_grantee) = embedded_grant(
        TENANT,
        crate::testing::test_signer(),
        CAROL,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let wrong_grantee_cid = grant_cid(&wrong_grantee);
    let mut forged_sig = good.clone();
    forged_sig["authorization"]["signature"]["signatures"][0]["signature"] =
        json!(URL_SAFE_NO_PAD.encode([0u8; 64]));
    let forged_sig_cid = grant_cid(&forged_sig);

    // (label, embedded grant, signed delegatedGrantId)
    let cases: Vec<(&str, Option<serde_json::Value>, Option<String>)> = vec![
        ("id-without-grant", None, Some(good_cid.clone())),
        ("grant-without-id", Some(good.clone()), None),
        ("cid-mismatch", Some(good.clone()), Some(other_cid.clone())),
        (
            "not-delegated",
            Some(not_delegated.clone()),
            Some(not_delegated_cid),
        ),
        (
            "grantee-mismatch",
            Some(wrong_grantee.clone()),
            Some(wrong_grantee_cid),
        ),
        (
            "forged-embedded-signature",
            Some(forged_sig.clone()),
            Some(forged_sig_cid),
        ),
    ];

    for (label, embedded, cid_override) in &cases {
        let embedded_ref = embedded.as_ref();
        let requests = [
            delegated_read(
                &fixture.private_record_id,
                embedded_ref,
                cid_override.as_deref(),
                None,
                bob_signer(),
            )
            .await,
            delegated_query(embedded_ref, cid_override.as_deref(), None, bob_signer()).await,
            delegated_count(embedded_ref, cid_override.as_deref(), None, bob_signer()).await,
            delegated_subscribe(embedded_ref, cid_override.as_deref(), None, bob_signer()).await,
        ];
        let read_handler = RecordsReadHandler::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(delegated_resolver()),
        );
        let reply = read_handler.run(TENANT, &requests[0], None).await;
        assert_eq!(
            reply.status.code, 400,
            "{label} read: {}",
            reply.status.detail
        );
        let query_handler =
            RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
        let reply = query_handler.run(TENANT, &requests[1], None).await;
        assert_eq!(
            reply.status.code, 400,
            "{label} query: {}",
            reply.status.detail
        );
        let count_handler =
            RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
        let reply = count_handler.run(TENANT, &requests[2], None).await;
        assert_eq!(
            reply.status.code, 400,
            "{label} count: {}",
            reply.status.detail
        );
        let subscribe_handler =
            RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()));
        let reply = subscribe_handler.run(TENANT, &requests[3], None).await;
        assert_eq!(
            reply.status.code, 400,
            "{label} subscribe: {}",
            reply.status.detail
        );
    }
}

async fn sign_role_request(
    descriptor: serde_json::Value,
    embedded: &serde_json::Value,
    delegated_cid: &str,
    role: &str,
    signer: crate::auth::PrivateJwkSigner,
) -> serde_json::Value {
    let extra = json!({
        "delegatedGrantId": delegated_cid,
        "moduleRole": role,
    });
    let signature = signature_for_descriptor(&descriptor, extra, signer).await;
    json!({
        "descriptor": descriptor,
        "authorization": {
            "signature": signature,
            "authorDelegatedGrant": embedded.clone(),
        },
    })
}

async fn role_fixture(role_holder: &str) -> Fixture {
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    let definition = serde_json::from_value(json!({
        "module": MODULE,
        "published": true,
        "types": {
            "reader": { "dataFormats": ["text/plain"] },
            "note": { "dataFormats": ["text/plain"] }
        },
        "structure": {
            "reader": { "$role": true },
            "note": {
                "$actions": [
                    { "role": "reader", "can": ["read", "query", "subscribe"] }
                ]
            }
        }
    }))
    .unwrap();
    put_module_definition(
        TENANT,
        &message_store,
        definition,
        "2024-12-31T00:00:00.000000Z",
    )
    .await;

    let write_handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store.clone(),
        Some(delegated_resolver()),
    );
    let role_data = Bytes::from_static(b"reader");
    let role_write = signed_write_message(WriteSpec {
        module: MODULE.to_string(),
        module_path: "reader".to_string(),
        recipient: Some(role_holder.to_string()),
        data_cid: generate_dag_pb_cid_from_bytes(&role_data).to_string(),
        data_size: role_data.len() as u64,
        ..WriteSpec::new("2025-01-01T00:00:30.000000Z")
    })
    .await;
    assert_eq!(
        write_handler
            .run(TENANT, &role_write, Some(role_data))
            .await
            .status
            .code,
        202,
        "role record must admit"
    );

    let note_data = Bytes::from_static(b"role-gated private note");
    let note_write = signed_write_message(WriteSpec {
        data_cid: generate_dag_pb_cid_from_bytes(&note_data).to_string(),
        data_size: note_data.len() as u64,
        ..WriteSpec::new(TS_NOTE)
    })
    .await;
    let private_record_id = note_write["recordId"].as_str().unwrap().to_string();
    assert_eq!(
        write_handler
            .run(TENANT, &note_write, Some(note_data))
            .await
            .status
            .code,
        202,
        "note must admit"
    );
    Fixture {
        message_store,
        data_store,
        private_record_id,
    }
}

// Module role authorization evaluates the semantic Author (grantor), not the
// cryptographic Signer (delegate): Carol acting as Bob's delegate succeeds
// when Bob holds the invoked role, and is rejected when only Carol holds it.
// Covers: DWN-AUTH-002, DWN-PROTO-003
#[tokio::test]
async fn module_role_evaluates_semantic_author_over_delegate_signer() {
    let (_, bob_to_carol) = embedded_grant(
        BOB,
        bob_signer(),
        CAROL,
        "Read",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let delegated_cid = grant_cid(&bob_to_carol);

    let build_requests = |record_id: &str| {
        let record_id = record_id.to_string();
        let bob_to_carol = bob_to_carol.clone();
        let delegated_cid = delegated_cid.clone();
        async move {
            let query_desc = serde_json::to_value(&RecordsQueryDescriptor {
                message_timestamp: crate::testing::parse_time(TS_REQUEST),
                filter: note_filter(),
                date_sort: None,
                pagination: None,
                permission_grant_id: None,
            })
            .unwrap();
            let count_desc = serde_json::to_value(&RecordsCountDescriptor {
                message_timestamp: crate::testing::parse_time(TS_REQUEST),
                filter: note_filter(),
                permission_grant_id: None,
            })
            .unwrap();
            let sub_desc = serde_json::to_value(&SubscribeDescriptor {
                message_timestamp: crate::testing::parse_time(TS_REQUEST),
                filter: note_filter(),
                date_sort: None,
                pagination: None,
                cursor: None,
                permission_grant_id: None,
            })
            .unwrap();
            (
                sign_role_request(
                    read_descriptor(&record_id, None),
                    &bob_to_carol,
                    &delegated_cid,
                    "reader",
                    carol_signer(),
                )
                .await,
                sign_role_request(
                    query_desc,
                    &bob_to_carol,
                    &delegated_cid,
                    "reader",
                    carol_signer(),
                )
                .await,
                sign_role_request(
                    count_desc,
                    &bob_to_carol,
                    &delegated_cid,
                    "reader",
                    carol_signer(),
                )
                .await,
                sign_role_request(
                    sub_desc,
                    &bob_to_carol,
                    &delegated_cid,
                    "reader",
                    carol_signer(),
                )
                .await,
            )
        }
    };

    // Bob holds the role: Carol acting as Bob's delegate is authorized on all four surfaces.
    {
        let fixture = role_fixture(BOB).await;
        let (read_req, query_req, count_req, sub_req) =
            build_requests(&fixture.private_record_id).await;
        let read_reply = RecordsReadHandler::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(delegated_resolver()),
        )
        .run(TENANT, &read_req, None)
        .await;
        assert_eq!(
            read_reply.status.code, 200,
            "role read: {}",
            read_reply.status.detail
        );

        let query_reply =
            RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()))
                .run(TENANT, &query_req, None)
                .await;
        assert_eq!(
            query_reply.status.code, 200,
            "role query: {}",
            query_reply.status.detail
        );
        assert_eq!(query_reply.reply.entries.as_ref().unwrap().len(), 1);

        let count_reply =
            RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()))
                .run(TENANT, &count_req, None)
                .await;
        assert_eq!(
            count_reply.status.code, 200,
            "role count: {}",
            count_reply.status.detail
        );
        assert_eq!(count_reply.reply.count, Some(1));

        let sub_reply =
            RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()))
                .run(TENANT, &sub_req, None)
                .await;
        assert_eq!(
            sub_reply.status.code, 200,
            "role subscribe: {}",
            sub_reply.status.detail
        );
        assert_eq!(sub_reply.reply.entries.as_ref().unwrap().len(), 1);
    }

    // Only Carol holds the role: Carol acting as Bob's delegate is evaluated as Bob and denied.
    {
        let fixture = role_fixture(CAROL).await;
        let (read_req, query_req, count_req, sub_req) =
            build_requests(&fixture.private_record_id).await;
        let read_reply = RecordsReadHandler::new(
            fixture.message_store.clone(),
            fixture.data_store.clone(),
            Some(delegated_resolver()),
        )
        .run(TENANT, &read_req, None)
        .await;
        assert_eq!(
            read_reply.status.code, 401,
            "role read must deny: {}",
            read_reply.status.detail
        );

        let query_reply =
            RecordsQueryHandler::new(fixture.message_store.clone(), Some(delegated_resolver()))
                .run(TENANT, &query_req, None)
                .await;
        assert_eq!(
            query_reply.status.code, 401,
            "role query must deny: {}",
            query_reply.status.detail
        );

        let count_reply =
            RecordsCountHandler::new(fixture.message_store.clone(), Some(delegated_resolver()))
                .run(TENANT, &count_req, None)
                .await;
        assert_eq!(
            count_reply.status.code, 401,
            "role count must deny: {}",
            count_reply.status.detail
        );

        let sub_reply =
            RecordsSubscribeHandler::new(fixture.message_store.clone(), Some(delegated_resolver()))
                .run(TENANT, &sub_req, None)
                .await;
        assert_eq!(
            sub_reply.status.code, 401,
            "role subscribe must deny: {}",
            sub_reply.status.detail
        );
    }
}

#[tokio::test]
// Covers: DWN-AUTH-006
async fn self_delegated_author_cannot_write_into_another_tenant_without_allowance() {
    let fixture = fixture_with_private_note().await;
    let (_, embedded) = embedded_grant(
        BOB,
        bob_signer(),
        CAROL,
        "Write",
        MODULE,
        NOTE_PATH,
        "2030-01-01T00:00:00.000000Z",
        true,
        TS_GRANT,
    )
    .await;
    let data = Bytes::from_static(b"delegated foreign write");
    let write = signed_write_message(WriteSpec {
        author: BOB.to_string(),
        signer: carol_signer(),
        module: MODULE.to_string(),
        module_path: NOTE_PATH.to_string(),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        ..WriteSpec::new(TS_NOTE)
    })
    .await;
    let write = with_author_delegated_grant(write, &embedded, carol_signer()).await;
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(delegated_resolver()),
    );

    let foreign = handler.run(TENANT, &write, Some(data.clone())).await;
    assert_eq!(
        foreign.status.code, 401,
        "a self-delegated author needs a tenant allowance: {}",
        foreign.status.detail
    );

    put_notes_module_without_actions(BOB, &fixture.message_store).await;
    let own = handler.run(BOB, &write, Some(data)).await;
    assert_eq!(
        own.status.code, 202,
        "a delegate writing into the author's own tenant is admitted: {}",
        own.status.detail
    );
}

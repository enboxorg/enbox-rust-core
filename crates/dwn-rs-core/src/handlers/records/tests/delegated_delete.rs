//! Author-delegated grant authorization on RecordsDelete.
//!
//! A delegated grant only proves the delegation chain: the delegate still
//! clears the tenant, target-grant, and module ladder like any other author.
//! Tenant delegates succeed on that basis, non-tenant delegates with no grant
//! from the tenant stay denied, and a delegate combining a delegation with a
//! target grant needs both to hold.

use super::grant_invocation::{
    collection_fixture, issue_collection_grant, revoke_grant, CollectionFixture, MODULE, NOTE_PATH,
    TENANT, TS_GRANT, TS_REQUEST,
};
use super::*;
use crate::auth::StaticPublicKeyResolver;
use crate::descriptors::records::{DeleteParameters, WriteDescriptor};
use crate::descriptors::DeleteDescriptor as RecordsDeleteDescriptor;
use crate::testing::signer_for;

const BOB: &str = "did:example:bob";
const CAROL: &str = "did:example:carol";
const OTHER_MODULE: &str = "http://example.com/other";
const TS_REVOKE: &str = "2025-01-01T00:04:00.000000Z";
const TS_EXPIRED: &str = "2025-01-01T00:05:00.000000Z";
const FAR_FUTURE: &str = "2030-01-01T00:00:00.000000Z";

/// Mints a grant record signed by `grantor` for `grantee`, stores it under
/// `tenant`, and returns it with its data attached so it can be embedded as
/// a delegated grant.
#[allow(clippy::too_many_arguments)]
async fn mint_grant(
    fixture: &CollectionFixture,
    tenant: &str,
    grantor: &str,
    grantee: &str,
    method: &str,
    module: &str,
    module_path: &str,
    expires: &str,
    delegated: bool,
) -> serde_json::Value {
    let data = Bytes::from(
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
    );
    let write = signed_write_message(WriteSpec {
        author: grantor.to_string(),
        signer: signer_for(grantor),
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
        ..WriteSpec::new(TS_GRANT)
    })
    .await;
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    assert_eq!(
        handler
            .run(tenant, &write, Some(data.clone()))
            .await
            .status
            .code,
        202,
        "grant fixture must store"
    );
    let mut embedded = write;
    embedded["encodedData"] = json!(URL_SAFE_NO_PAD.encode(&data));
    embedded
}

async fn revoke_grant_as(fixture: &CollectionFixture, tenant: &str, signer: &str, grant_id: &str) {
    let handler = RecordsWriteHandler::<_, _>::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(Arc::new(test_resolver())),
    );
    let revoke_data = Bytes::from_static(br#"{"description":"revoke"}"#);
    let revocation = signed_write_message(WriteSpec {
        author: signer.to_string(),
        signer: signer_for(signer),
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
        ..WriteSpec::new(TS_REVOKE)
    })
    .await;
    assert_eq!(
        handler
            .run(tenant, &revocation, Some(revoke_data))
            .await
            .status
            .code,
        202,
        "revocation fixture must store"
    );
}

/// Builds a RecordsDelete signed by `delegate`, embedding `grant` as the
/// author delegation and optionally invoking `target_grant_id`.
async fn delegated_delete(
    record_id: &str,
    grant: serde_json::Value,
    delegate: &str,
    target_grant_id: Option<&str>,
) -> serde_json::Value {
    let grant = Message::<WriteDescriptor>::from_value(grant).unwrap();
    let built: Message<RecordsDeleteDescriptor> = Message::create(
        DeleteParameters {
            record_id: record_id.to_string(),
            message_timestamp: Some(parse_time(TS_REQUEST)),
            delegated_grant: Some(grant),
            permission_grant_id: target_grant_id.map(str::to_string),
            ..Default::default()
        },
        Some(signer_for(delegate)),
    )
    .await
    .expect("delegated delete must build");
    wire_envelope(&built)
}

fn wire_envelope<D>(built: &Message<D>) -> serde_json::Value
where
    D: MessageDescriptor + serde::Serialize,
{
    let built = serde_json::to_value(built).unwrap();
    let mut authorization = serde_json::Map::new();
    for (key, value) in built.as_object().unwrap() {
        if key != "descriptor" {
            authorization.insert(key.clone(), value.clone());
        }
    }
    json!({
        "descriptor": built["descriptor"],
        "authorization": authorization,
    })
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

async fn run_delete(fixture: &CollectionFixture, request: &serde_json::Value) -> Response<()> {
    RecordsDeleteHandler::new(
        fixture.message_store.clone(),
        fixture.data_store.clone(),
        Some(delegated_resolver()),
    )
    .run(TENANT, request, None)
    .await
}

// A delegation that does not cover the delete denies even when the chain
// itself is well formed: the wrong method, module, or path, an expiry, and
// a revocation each fail the delegated check.
// Covers: DWN-AUTH-002
#[tokio::test]
async fn non_covering_tenant_delegates_are_rejected() {
    let cases = [
        (
            "wrong method",
            "Read",
            MODULE,
            NOTE_PATH,
            FAR_FUTURE,
            "outside the scope of the grant ID",
        ),
        (
            "wrong module",
            "Delete",
            OTHER_MODULE,
            NOTE_PATH,
            FAR_FUTURE,
            "invalid scope for target",
        ),
        (
            "wrong modulePath",
            "Delete",
            MODULE,
            "other",
            FAR_FUTURE,
            "invalid scope for target",
        ),
        (
            "expired",
            "Delete",
            MODULE,
            NOTE_PATH,
            TS_EXPIRED,
            "grant is expired",
        ),
    ];
    for (label, method, module, module_path, expires, detail) in cases {
        let fixture = collection_fixture().await;
        let grant = mint_grant(
            &fixture,
            TENANT,
            TENANT,
            BOB,
            method,
            module,
            module_path,
            expires,
            true,
        )
        .await;
        let reply = run_delete(
            &fixture,
            &delegated_delete(&fixture.note_record_id, grant, BOB, None).await,
        )
        .await;
        assert_eq!(
            reply.status.code, 401,
            "{label} must reject: {}",
            reply.status.detail
        );
        assert!(
            reply.status.detail.contains(detail),
            "{label} must name the cause, got: {}",
            reply.status.detail
        );
    }

    let fixture = collection_fixture().await;
    let grant = mint_grant(
        &fixture, TENANT, TENANT, BOB, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
    )
    .await;
    let grant_id = grant["recordId"].as_str().unwrap().to_string();
    revoke_grant(&fixture, &grant_id, TS_REVOKE).await;
    let reply = run_delete(
        &fixture,
        &delegated_delete(&fixture.note_record_id, grant, BOB, None).await,
    )
    .await;
    assert_eq!(
        reply.status.code, 401,
        "revoked delegate must reject: {}",
        reply.status.detail
    );
    assert!(
        reply.status.detail.contains("grant is revoked"),
        "revocation must name the cause, got: {}",
        reply.status.detail
    );
}

// A covering tenant delegation authorizes the delete through the tenant
// short-circuit once the chain validates.
// Covers: DWN-AUTH-002
#[tokio::test]
async fn covering_tenant_delegate_succeeds() {
    let fixture = collection_fixture().await;
    let grant = mint_grant(
        &fixture, TENANT, TENANT, BOB, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
    )
    .await;
    let reply = run_delete(
        &fixture,
        &delegated_delete(&fixture.note_record_id, grant, BOB, None).await,
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// A delegation minted by someone other than the tenant authorizes nothing on
// its own: without a grant from the tenant the delete stays denied. This is
// the privilege-escalation shape the target-grant split closes.
// Covers: DWN-AUTH-002
#[tokio::test]
async fn non_tenant_self_delegated_grant_is_denied() {
    let fixture = collection_fixture().await;
    let grant = mint_grant(
        &fixture, BOB, BOB, CAROL, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
    )
    .await;
    let reply = run_delete(
        &fixture,
        &delegated_delete(&fixture.note_record_id, grant, CAROL, None).await,
    )
    .await;
    assert_eq!(
        reply.status.code, 401,
        "non-tenant delegation must not authorize: {}",
        reply.status.detail
    );
}

// A delegate combining a delegation with a target grant needs both to hold:
// the delegation proves who speaks for the author, the target grant proves
// the tenant lets that author delete.
// Covers: DWN-AUTH-002
#[tokio::test]
async fn combined_delegation_and_target_grant() {
    // Both valid: the delete lands.
    {
        let fixture = collection_fixture().await;
        let target = issue_collection_grant(&fixture, "Delete", BOB, FAR_FUTURE).await;
        let delegated = mint_grant(
            &fixture, BOB, BOB, CAROL, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
        )
        .await;
        let reply = run_delete(
            &fixture,
            &delegated_delete(&fixture.note_record_id, delegated, CAROL, Some(&target)).await,
        )
        .await;
        assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
    }

    // Revoked, expired, or out-of-scope target grant: denied.
    for (label, method, expires, revoke, detail) in [
        (
            "revoked target",
            "Delete",
            FAR_FUTURE,
            true,
            "grant is revoked",
        ),
        (
            "expired target",
            "Delete",
            TS_EXPIRED,
            false,
            "grant is expired",
        ),
        (
            "out-of-scope target",
            "Read",
            FAR_FUTURE,
            false,
            "outside the scope of the grant ID",
        ),
    ] {
        let fixture = collection_fixture().await;
        let target = issue_collection_grant(&fixture, method, BOB, expires).await;
        if revoke {
            revoke_grant(&fixture, &target, TS_REVOKE).await;
        }
        let delegated = mint_grant(
            &fixture, BOB, BOB, CAROL, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
        )
        .await;
        let reply = run_delete(
            &fixture,
            &delegated_delete(&fixture.note_record_id, delegated, CAROL, Some(&target)).await,
        )
        .await;
        assert_eq!(
            reply.status.code, 401,
            "{label} must reject: {}",
            reply.status.detail
        );
        assert!(
            reply.status.detail.contains(detail),
            "{label} must name the cause, got: {}",
            reply.status.detail
        );
    }

    // Revoked, expired, or out-of-scope delegation: denied even with a live
    // target grant behind it.
    for (label, method, expires, revoke, detail) in [
        (
            "revoked delegation",
            "Delete",
            FAR_FUTURE,
            true,
            "grant is revoked",
        ),
        (
            "expired delegation",
            "Delete",
            TS_EXPIRED,
            false,
            "grant is expired",
        ),
        (
            "out-of-scope delegation",
            "Read",
            FAR_FUTURE,
            false,
            "outside the scope of the grant ID",
        ),
    ] {
        let fixture = collection_fixture().await;
        let target = issue_collection_grant(&fixture, "Delete", BOB, FAR_FUTURE).await;
        let delegated = mint_grant(
            &fixture, BOB, BOB, CAROL, method, MODULE, NOTE_PATH, expires, true,
        )
        .await;
        if revoke {
            let grant_id = delegated["recordId"].as_str().unwrap().to_string();
            revoke_grant_as(&fixture, BOB, BOB, &grant_id).await;
        }
        let reply = run_delete(
            &fixture,
            &delegated_delete(&fixture.note_record_id, delegated, CAROL, Some(&target)).await,
        )
        .await;
        assert_eq!(
            reply.status.code, 401,
            "{label} must reject: {}",
            reply.status.detail
        );
        assert!(
            reply.status.detail.contains(detail),
            "{label} must name the cause, got: {}",
            reply.status.detail
        );
    }
}

// A delegation whose embedded grant is not the signed one, or is not marked
// as delegable, is malformed authorization rather than a denial.
// Covers: DWN-AUTH-002
#[tokio::test]
async fn delegated_grant_referential_integrity_is_bad_request() {
    // The embedded grant no longer matches the signed delegatedGrantId.
    {
        let fixture = collection_fixture().await;
        let grant = mint_grant(
            &fixture, TENANT, TENANT, BOB, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
        )
        .await;
        let mut request = delegated_delete(&fixture.note_record_id, grant, BOB, None).await;
        request["authorization"]["authorDelegatedGrant"]["descriptor"]["messageTimestamp"] =
            json!("2025-01-01T00:00:01.000000Z");
        let reply = run_delete(&fixture, &request).await;
        assert_eq!(
            reply.status.code, 400,
            "tampered delegation must not admit: {}",
            reply.status.detail
        );
        assert!(
            reply.status.detail.contains("does not match"),
            "mismatch must name the cause, got: {}",
            reply.status.detail
        );
    }

    // The embedded grant is not marked as delegated.
    {
        let fixture = collection_fixture().await;
        let grant = mint_grant(
            &fixture, TENANT, TENANT, BOB, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, false,
        )
        .await;
        let reply = run_delete(
            &fixture,
            &delegated_delete(&fixture.note_record_id, grant, BOB, None).await,
        )
        .await;
        assert_eq!(
            reply.status.code, 400,
            "non-delegated grant must not delegate: {}",
            reply.status.detail
        );
        assert!(
            reply.status.detail.contains("is not marked as delegated"),
            "cause must name the delegation flag, got: {}",
            reply.status.detail
        );
    }
}

// Module authorization evaluates the effective semantic Author (grantor),
// not the cryptographic Signer (delegate): Carol acting as Bob's delegate
// can delete Bob's note under an author-delete rule, and cannot delete
// Carol's own note while acting as Bob's delegate.
// Covers: DWN-AUTH-002
// Covers: DWN-PROTO-003
#[tokio::test]
async fn module_delete_evaluates_semantic_author_over_delegate_signer() {
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    let definition = serde_json::from_value(json!({
        "module": MODULE,
        "published": true,
        "types": {
            "note": {
                "dataFormats": ["text/plain"]
            }
        },
        "structure": {
            "note": {
                "$actions": [
                    { "who": "anyone", "can": ["create"] },
                    { "who": "author", "of": "note", "can": ["delete"] }
                ]
            }
        }
    }))
    .unwrap();
    put_module_definition(
        TENANT,
        &message_store,
        definition,
        "2025-01-01T00:00:00.000000Z",
    )
    .await;

    let write_handler = RecordsWriteHandler::<_, _>::new(
        message_store.clone(),
        data_store.clone(),
        Some(delegated_resolver()),
    );
    let write_note = |author: &str, ts: &str, body: &'static [u8]| {
        let write_handler = write_handler.clone();
        let author = author.to_string();
        let ts = ts.to_string();
        async move {
            let data = Bytes::from_static(body);
            let msg = signed_write_message(WriteSpec {
                author: author.clone(),
                signer: signer_for(&author),
                module: MODULE.to_string(),
                module_path: NOTE_PATH.to_string(),
                data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
                data_size: data.len() as u64,
                data_format: "text/plain".to_string(),
                ..WriteSpec::new(&ts)
            })
            .await;
            let reply = write_handler.run(TENANT, &msg, Some(data)).await;
            assert_eq!(
                reply.status.code, 202,
                "note write must succeed: {}",
                reply.status.detail
            );
            msg["recordId"].as_str().unwrap().to_string()
        }
    };

    let bobs_note = write_note(BOB, "2025-01-01T00:01:00.000000Z", b"from bob").await;
    let carols_note = write_note(CAROL, "2025-01-01T00:02:00.000000Z", b"from carol").await;

    let fixture = CollectionFixture {
        message_store,
        data_store,
        note_record_id: bobs_note.clone(),
    };
    let bob_to_carol = mint_grant(
        &fixture, BOB, BOB, CAROL, "Delete", MODULE, NOTE_PATH, FAR_FUTURE, true,
    )
    .await;

    // Carol acting as Bob's delegate satisfies `who: author of note` for Bob's note.
    let ok_reply = run_delete(
        &fixture,
        &delegated_delete(&bobs_note, bob_to_carol.clone(), CAROL, None).await,
    )
    .await;
    assert_eq!(
        ok_reply.status.code, 202,
        "delegate of note author must satisfy module author-delete rule: {}",
        ok_reply.status.detail
    );

    // Carol acting as Bob's delegate is evaluated as semantic Author Bob, so
    // Carol's own note is rejected even though Carol is the cryptographic Signer.
    let denied_reply = run_delete(
        &fixture,
        &delegated_delete(&carols_note, bob_to_carol, CAROL, None).await,
    )
    .await;
    assert_eq!(
        denied_reply.status.code, 401,
        "delegate acting as Bob must not delete Carol's note: {}",
        denied_reply.status.detail
    );
}

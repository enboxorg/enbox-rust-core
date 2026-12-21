//! Who may write a control record, and how a role that cannot be resolved is
//! classified.

use crate::errors::DwnErrorCode;
use crate::modules::{Action, ActionRole, Can};

use super::*;

// Covers: DWN-AUTH-001, ENBOX-ENC-001
// Minting a role's key material requires authority to create that role. The
// tenant has it inherently; anyone else needs a grant that actually covers the
// role path, and a grant over a neighbouring path is not a way in. Scope
// comparison is by path boundary, so `member` is not reachable from `plain`.
#[tokio::test]
async fn minting_an_audience_requires_authority_over_that_role() {
    let fixture = control_fixture().await;
    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);

    let bob_writes = |grant_id: Option<String>, timestamp: &'static str| {
        let key_id = key_id.clone();
        let data = data.clone();
        async move {
            control_write(
                AUDIENCE_PATH,
                audience_tags("member", "", &key_id),
                &data,
                timestamp,
                |spec| {
                    spec.author = "did:example:bob".to_string();
                    spec.signer = bob_signer();
                    spec.permission_grant_id = grant_id;
                },
            )
            .await
        }
    };

    // No authority at all.
    let reply = fixture
        .handler
        .run(
            CONTROL_TENANT,
            &bob_writes(None, "2025-01-01T00:01:00.000000Z").await,
            Some(data.clone()),
        )
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    // A grant over a different path in the same module does not reach the
    // role, and having *a* valid grant is not itself authority.
    let wrong_path = issue_write_grant(&fixture, "plain", "2025-01-01T00:00:30.000000Z").await;
    let reply = fixture
        .handler
        .run(
            CONTROL_TENANT,
            &bob_writes(Some(wrong_path), "2025-01-01T00:02:00.000000Z").await,
            Some(data.clone()),
        )
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a grant over 'plain' must not mint 'member' keys: {}",
        reply.status.detail
    );

    // A grant that does cover the role path.
    let right_path = issue_write_grant(&fixture, "member", "2025-01-01T00:00:45.000000Z").await;
    let reply = fixture
        .handler
        .run(
            CONTROL_TENANT,
            &bob_writes(Some(right_path), "2025-01-01T00:03:00.000000Z").await,
            Some(data),
        )
        .await;
    assert_eq!(
        reply.status.code, 202,
        "a grant covering 'member' must mint its keys: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002, DWN-AUTH-003, DWN-AUTH-006, ENBOX-ENC-001
// A self-issued delegated grant only proves that its grantee signed for its
// grantor. Because the grantor lacks role-create authority, neither an audience
// nor a delivery control write on another tenant may succeed.
#[tokio::test]
async fn delegated_control_write_requires_grantor_role_authority() {
    const GRANTOR: &str = "did:example:bob";
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    let key_id = fixture.audience_key_id.clone();
    admit_audience(&fixture, &key_id, "2025-01-01T00:00:30.000000Z").await;
    grant_member_role(
        &fixture.message_store,
        DELEGATE,
        "2025-01-01T00:00:40.000000Z",
    )
    .await;
    let (_, embedded_grant) = embedded_control_grant(
        GRANTOR,
        bob_signer(),
        DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;

    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
    let audience = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = GRANTOR.to_string();
            spec.signer = signer_for(DELEGATE);
        },
    )
    .await;
    let audience =
        attach_author_delegated_grant(audience, &embedded_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &audience, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a self-issued delegated grant must not write an audience: {}",
        reply.status.detail
    );
    assert!(
        reply
            .status
            .detail
            .contains("EncryptionControlValidateAudienceWriterUnauthorized"),
        "{}",
        reply.status.detail
    );

    let ciphertext = Bytes::from_static(b"sealed key material");
    let delivery = control_write(
        DELIVERY_PATH,
        delivery_tags("member", "", &key_id, "roleHolder"),
        &ciphertext,
        "2025-01-01T00:02:00.000000Z",
        |spec| {
            spec.author = GRANTOR.to_string();
            spec.signer = signer_for(DELEGATE);
            spec.recipient = Some(DELEGATE.to_string());
            spec.encryption = Some(delivery_envelope());
        },
    )
    .await;
    let delivery =
        attach_author_delegated_grant(delivery, &embedded_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &delivery, Some(ciphertext))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a self-issued delegated grant must not write a delivery: {}",
        reply.status.detail
    );
    assert!(
        reply
            .status
            .detail
            .contains("EncryptionControlValidateAudienceWriterUnauthorized"),
        "{}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002, ENBOX-ENC-001
// A delegate of a role creator invoking the role it holds is evaluated as the
// grantor, whose role rule set allows creation.
#[tokio::test]
async fn role_creator_delegate_writes_control_record_when_invoking_its_role() {
    const AUTHOR: &str = "did:example:bob";
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    let mut definition = control_definition();
    definition.types.insert(
        "admin".to_string(),
        Type {
            schema: None,
            data_formats: None,
            encryption_required: None,
        },
    );
    definition.structure.insert(
        "admin".to_string(),
        RuleSet {
            role: Some(true),
            ..Default::default()
        },
    );
    definition.structure.get_mut("member").unwrap().actions = vec![Action::Role(ActionRole {
        role: "admin".to_string(),
        can: vec![Can::Create],
    })];
    reconfigure(&fixture, definition, "2025-01-01T00:00:10.000000Z").await;
    grant_role(
        &fixture.message_store,
        AUTHOR,
        "admin",
        "2025-01-01T00:00:20.000000Z",
    )
    .await;
    let (_, embedded_grant) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:30.000000Z",
    )
    .await;

    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = AUTHOR.to_string();
            spec.signer = signer_for(DELEGATE);
            spec.module_role = Some("admin".to_string());
        },
    )
    .await;
    let write = attach_author_delegated_grant(write, &embedded_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 202,
        "the role creator's delegate invoking its role must write: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002
// The tenant needs no grant of its own, so a tenant delegate's covering
// delegated grant resolves to the tenant even when the request also names the
// same grant by permissionGrantId.
#[tokio::test]
async fn tenant_delegate_control_write_resolves_to_tenant_with_covering_grant() {
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    let (grant_id, embedded_grant) = embedded_control_grant(
        CONTROL_TENANT,
        test_signer(),
        DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = CONTROL_TENANT.to_string();
            spec.signer = signer_for(DELEGATE);
            spec.permission_grant_id = Some(grant_id);
        },
    )
    .await;
    let write = attach_author_delegated_grant(write, &embedded_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 202,
        "a tenant delegate with a covering grant must write as the tenant: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-003, DWN-AUTH-004, ENBOX-ENC-002
// A collaborator's delegate may write only when both its delegated grant and
// the tenant write grant cover the role; wrong method and revoked tenant
// grants fail the write.
#[tokio::test]
async fn collaborator_delegate_write_requires_both_grants_to_cover_role() {
    const AUTHOR: &str = "did:example:bob";
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    let covering_tenant_grant = issue_grant(
        &fixture,
        "Write",
        AUTHOR,
        "member",
        "2025-01-01T00:00:20.000000Z",
    )
    .await;
    let narrow_tenant_grant = issue_grant(
        &fixture,
        "Write",
        AUTHOR,
        "plain",
        "2025-01-01T00:00:25.000000Z",
    )
    .await;
    let (_, covering_delegated) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let (_, narrow_delegated) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        DELEGATE,
        "Write",
        "plain",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let (_, read_delegated) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        DELEGATE,
        "Read",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);

    let write_with =
        |delegated_grant: serde_json::Value, tenant_grant: String, timestamp: &'static str| {
            let data = data.clone();
            let key_id = key_id.clone();
            async move {
                let write = control_write(
                    AUDIENCE_PATH,
                    audience_tags("member", "", &key_id),
                    &data,
                    timestamp,
                    |spec| {
                        spec.author = AUTHOR.to_string();
                        spec.signer = signer_for(DELEGATE);
                        spec.permission_grant_id = Some(tenant_grant);
                    },
                )
                .await;
                attach_author_delegated_grant(write, &delegated_grant, signer_for(DELEGATE)).await
            }
        };

    let accepted = write_with(
        covering_delegated.clone(),
        covering_tenant_grant.clone(),
        "2025-01-01T00:01:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &accepted, Some(data.clone()))
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    let narrow_delegate = write_with(
        narrow_delegated,
        covering_tenant_grant.clone(),
        "2025-01-01T00:02:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &narrow_delegate, Some(data.clone()))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let narrow_tenant = write_with(
        covering_delegated.clone(),
        narrow_tenant_grant,
        "2025-01-01T00:03:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &narrow_tenant, Some(data.clone()))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let wrong_method = write_with(
        read_delegated,
        covering_tenant_grant.clone(),
        "2025-01-01T00:04:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &wrong_method, Some(data.clone()))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let revoke_data = Bytes::from_static(br#"{"description":"revoke"}"#);
    let revocation = signed_write_message(WriteSpec {
        module: permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: permissions::PERMISSIONS_REVOCATION_PATH.to_string(),
        parent_id: Some(covering_tenant_grant.clone()),
        parent_context_id: Some(covering_tenant_grant.clone()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(CONTROL_MODULE.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&revoke_data).to_string(),
        data_size: revoke_data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new("2025-01-01T00:05:00.000000Z")
    })
    .await;
    assert_eq!(
        fixture
            .handler
            .run(CONTROL_TENANT, &revocation, Some(revoke_data))
            .await
            .status
            .code,
        202,
        "revocation must store"
    );
    let revoked = write_with(
        covering_delegated,
        covering_tenant_grant,
        "2025-01-01T00:10:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &revoked, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a revoked tenant grant must reject the delegate: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002, ENBOX-ENC-002
// Owner-delegated control writes require the owner grant to cover the role
// path; when an author-delegated grant is also present, both must cover it.
#[tokio::test]
async fn owner_delegated_control_writes_require_role_scope_coverage() {
    const AUTHOR: &str = "did:example:bob";
    const AUTHOR_DELEGATE: &str = "did:example:carol";
    const OWNER_DELEGATE: &str = "did:example:dave";
    let fixture = control_fixture().await;
    let key_id = fixture.audience_key_id.clone();
    admit_audience(&fixture, &key_id, "2025-01-01T00:00:20.000000Z").await;
    grant_member_role(
        &fixture.message_store,
        AUTHOR_DELEGATE,
        "2025-01-01T00:00:25.000000Z",
    )
    .await;

    let (_, unrelated_owner) = embedded_control_grant(
        CONTROL_TENANT,
        test_signer(),
        OWNER_DELEGATE,
        "Write",
        "plain",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let (_, covering_owner) = embedded_control_grant(
        CONTROL_TENANT,
        test_signer(),
        OWNER_DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let (_, unrelated_author) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        AUTHOR_DELEGATE,
        "Write",
        "plain",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let (_, covering_author) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        AUTHOR_DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;

    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
    let direct_audience = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = AUTHOR.to_string();
            spec.signer = bob_signer();
        },
    )
    .await;

    let rejected_audience = attach_owner_delegated_grant(
        direct_audience.clone(),
        &unrelated_owner,
        signer_for(OWNER_DELEGATE),
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &rejected_audience, Some(data.clone()))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let accepted_audience =
        attach_owner_delegated_grant(direct_audience, &covering_owner, signer_for(OWNER_DELEGATE))
            .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &accepted_audience, Some(data))
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    let ciphertext = Bytes::from_static(b"sealed key material");
    let direct_delivery = control_write(
        DELIVERY_PATH,
        delivery_tags("member", "", &key_id, "roleHolder"),
        &ciphertext,
        "2025-01-01T00:02:00.000000Z",
        |spec| {
            spec.author = AUTHOR.to_string();
            spec.signer = bob_signer();
            spec.recipient = Some(AUTHOR_DELEGATE.to_string());
            spec.encryption = Some(delivery_envelope());
        },
    )
    .await;
    let rejected_delivery = attach_owner_delegated_grant(
        direct_delivery.clone(),
        &unrelated_owner,
        signer_for(OWNER_DELEGATE),
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &rejected_delivery, Some(ciphertext.clone()))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let accepted_delivery =
        attach_owner_delegated_grant(direct_delivery, &covering_owner, signer_for(OWNER_DELEGATE))
            .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &accepted_delivery, Some(ciphertext))
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    let delegated_audience = |author_grant: serde_json::Value,
                              owner_grant: serde_json::Value,
                              timestamp: &'static str| {
        let fixture = &fixture;
        let key_id = key_id.clone();
        async move {
            let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
            let write = control_write(
                AUDIENCE_PATH,
                audience_tags("member", "", &key_id),
                &data,
                timestamp,
                |spec| {
                    spec.author = AUTHOR.to_string();
                    spec.signer = signer_for(AUTHOR_DELEGATE);
                },
            )
            .await;
            let write =
                attach_author_delegated_grant(write, &author_grant, signer_for(AUTHOR_DELEGATE))
                    .await;
            let write =
                attach_owner_delegated_grant(write, &owner_grant, signer_for(OWNER_DELEGATE)).await;
            (write, data)
        }
    };

    let (narrow_author, data) = delegated_audience(
        unrelated_author.clone(),
        covering_owner.clone(),
        "2025-01-01T00:03:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &narrow_author, Some(data))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let (narrow_owner, data) = delegated_audience(
        covering_author.clone(),
        unrelated_owner,
        "2025-01-01T00:04:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &narrow_owner, Some(data))
        .await;
    assert_eq!(reply.status.code, 401, "{}", reply.status.detail);

    let (both_covering, data) = delegated_audience(
        covering_author,
        covering_owner,
        "2025-01-01T00:05:00.000000Z",
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &both_covering, Some(data))
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: ENBOX-ENC-001
// A control record's data is its content, so a dataless one must be refused
// outright rather than retained as an empty shell. Retaining it would also be
// unrepairable: resubmitting the same message with its data is an exact replay
// and answers 409, leaving the record permanently describing nothing.
//
// Each case is otherwise fully admissible, so the missing data is the only
// thing that can be rejecting it.
#[tokio::test]
async fn a_dataless_control_record_is_refused_and_not_retained() {
    const RECIPIENT: &str = "did:example:bob";
    let fixture = control_fixture().await;
    let key_id = fixture.audience_key_id.clone();
    let payload = audience_payload("member", "", &key_id, &fixture.seal_key_id);

    // Everything a delivery depends on, so only its data is missing.
    admit_audience(&fixture, &key_id, "2025-01-01T00:00:30.000000Z").await;
    grant_member_role(
        &fixture.message_store,
        RECIPIENT,
        "2025-01-01T00:00:40.000000Z",
    )
    .await;

    let cases = [
        (
            "audience",
            AUDIENCE_PATH,
            audience_tags("member", "", &key_id),
            payload,
            "2025-01-01T00:01:00.000000Z",
        ),
        (
            "delivery",
            DELIVERY_PATH,
            delivery_tags("member", "", &key_id, "roleHolder"),
            Bytes::from_static(b"sealed key material"),
            "2025-01-01T00:02:00.000000Z",
        ),
    ];

    for (label, path, tags, data, timestamp) in cases {
        let is_delivery = path == DELIVERY_PATH;
        let write = control_write(path, tags, &data, timestamp, |spec| {
            if is_delivery {
                spec.recipient = Some(RECIPIENT.to_string());
                spec.encryption = Some(delivery_envelope());
            }
        })
        .await;

        // Submitted with no data stream and no inline data.
        let reply = fixture.handler.run(CONTROL_TENANT, &write, None).await;
        assert_eq!(reply.status.code, 400, "{label}: {}", reply.status.detail);
        assert_eq!(
            reply.status.error_code.as_deref(),
            Some("EncryptionControlValidateUnexpectedRecord"),
            "{label} must be refused for its missing data, not something else: {}",
            reply.status.detail
        );

        // Nothing may have been retained, or resubmitting with data would
        // collide with a record that never carried any.
        let record_id = write["recordId"].as_str().unwrap();
        let retained = fixture
            .message_store
            .query(
                CONTROL_TENANT,
                Filters::from(filter_map([("recordId", string_filter(record_id))])),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(
            retained.messages.is_empty(),
            "{label}: a refused control record must leave nothing behind"
        );

        // The same message admits once its data is supplied, proving the
        // refusal did not poison the record id.
        let reply = fixture
            .handler
            .run(CONTROL_TENANT, &write, Some(data))
            .await;
        assert_eq!(
            reply.status.code, 202,
            "{label}: the same message with its data must admit: {}",
            reply.status.detail
        );
    }
}

// Covers: DWN-PROTO-002
// A nested role is addressed by the ancestor context at its parent's depth. A
// shallower context names a wider region, so truncating to whatever segments
// exist would match role holders in unrelated sibling contexts. Such a role is
// unaddressable, which is a negative answer and not a broader search.
#[tokio::test]
async fn a_context_shallower_than_the_role_matches_nothing() {
    const HOLDER: &str = "did:example:bob";
    let mut message_store = TestMessageStore::default();
    message_store.open().await.unwrap();

    // A role holder genuinely under `x/y`.
    let role = signed_write_message(WriteSpec {
        module: CONTROL_MODULE.to_string(),
        module_path: "a/b/member".to_string(),
        recipient: Some(HOLDER.to_string()),
        ..WriteSpec::new("2025-01-01T00:00:00.000000Z")
    })
    .await;
    let message: Message<Descriptor> = serde_json::from_value(role).unwrap();
    let indexes = KeyValues::from([
        (
            "interface".to_string(),
            Value::String("Records".to_string()),
        ),
        ("method".to_string(), Value::String("Write".to_string())),
        (
            "module".to_string(),
            Value::String(CONTROL_MODULE.to_string()),
        ),
        (
            "modulePath".to_string(),
            Value::String("a/b/member".to_string()),
        ),
        ("recipient".to_string(), Value::String(HOLDER.to_string())),
        ("contextId".to_string(), Value::String("x/y".to_string())),
        ("isLatestBaseState".to_string(), Value::Bool(true)),
        (
            "messageTimestamp".to_string(),
            Value::String("2025-01-01T00:00:00.000000Z".to_string()),
        ),
    ]);
    message_store
        .put(CONTROL_TENANT, message, indexes)
        .await
        .unwrap();

    // Callers resolve the role's physical parent depth first, so only the
    // context at that depth reaches the holder.
    assert_eq!(
        crate::interfaces::messages::modules::graph::role_audience_context_id(
            2,
            Some("x/y/branch")
        )
        .as_deref(),
        Some("x/y")
    );
    assert!(
        role_record_exists(
            CONTROL_TENANT,
            HOLDER,
            CONTROL_MODULE,
            "a/b/member",
            "x/y",
            &message_store
        )
        .await
        .unwrap(),
        "the context at the role's parent depth must find the holder"
    );
    assert!(
        !role_record_exists(
            CONTROL_TENANT,
            HOLDER,
            CONTROL_MODULE,
            "a/b/member",
            "x/z",
            &message_store
        )
        .await
        .unwrap(),
        "a sibling context must not widen into the role's context"
    );
}

// Covers: DWN-PROTO-004
// `AudienceRolePathInvalid` licenses destroying a record during config repair,
// so it must mean "the configuration resolved and contradicts this record" —
// never "the configuration was missing". A missing module keeps its own
// repairable-dependency classification instead.
#[tokio::test]
async fn a_missing_module_is_not_reported_as_an_invalid_role() {
    let mut message_store = TestMessageStore::default();
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    // Deliberately no module installed.
    let handler =
        RecordsWriteHandler::new(message_store, data_store, Some(Arc::new(test_resolver())));

    let key_id = audience_key_jwk().thumbprint().unwrap();
    let seal = role_key_jwk().thumbprint().unwrap();
    let data = audience_payload("member", "", &key_id, &seal);
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |_| {},
    )
    .await;

    let reply = handler.run(CONTROL_TENANT, &write, Some(data)).await;
    assert_eq!(
        reply.status.error_code.as_deref(),
        Some("ModuleAuthorizationModuleNotFound"),
        "a missing module must stay a missing dependency: {}",
        reply.status.detail
    );
    assert!(
        !DwnErrorCode::try_from(reply.status.error_code.as_deref().unwrap())
            .unwrap()
            .is_control_invalidity(),
        "a missing module must never license destroying the record"
    );
}

// Covers: DWN-AUTH-004, DWN-AUTH-002, ENBOX-ENC-001
// A delegated grant whose window has expired, or which was revoked before the
// message timestamp, cannot authorize a control write even when its grantor is
// the tenant.
#[tokio::test]
async fn revoked_and_expired_delegated_grants_cannot_write_control_records() {
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);

    let (revoked_grant_id, revoked_grant) = embedded_control_grant(
        CONTROL_TENANT,
        test_signer(),
        DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    revoke_embedded_grant_directly(&fixture, &revoked_grant_id, "2025-01-01T00:00:30.000000Z")
        .await;
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = CONTROL_TENANT.to_string();
            spec.signer = signer_for(DELEGATE);
        },
    )
    .await;
    let write = attach_author_delegated_grant(write, &revoked_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data.clone()))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a revoked delegated grant must not write: {}",
        reply.status.detail
    );
    assert!(
        reply.status.detail.contains("revoked"),
        "rejection must name revocation: {}",
        reply.status.detail
    );

    let (_, expired_grant) = embedded_control_grant_with(
        CONTROL_TENANT,
        test_signer(),
        DELEGATE,
        "Write",
        CONTROL_MODULE,
        "member",
        "2025-01-01T00:00:30.000000Z",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:02:00.000000Z",
        |spec| {
            spec.author = CONTROL_TENANT.to_string();
            spec.signer = signer_for(DELEGATE);
        },
    )
    .await;
    let write = attach_author_delegated_grant(write, &expired_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "an expired delegated grant must not write: {}",
        reply.status.detail
    );
    assert!(
        reply.status.detail.contains("expired"),
        "rejection must name expiry: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002, ENBOX-ENC-001, ENBOX-ENC-005
// A delegated grant scoped to another module URI must not cover the role even
// when its modulePath matches the role path exactly.
#[tokio::test]
async fn delegated_grant_for_another_module_cannot_write_control_records() {
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
    let (_, wrong_module_grant) = embedded_control_grant_with(
        CONTROL_TENANT,
        test_signer(),
        DELEGATE,
        "Write",
        "http://example.com/other-module",
        "member",
        "2099-01-01T00:00:00.000000Z",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = CONTROL_TENANT.to_string();
            spec.signer = signer_for(DELEGATE);
        },
    )
    .await;
    let write =
        attach_author_delegated_grant(write, &wrong_module_grant, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a delegated grant for another module must not write: {}",
        reply.status.detail
    );
    assert!(
        reply
            .status
            .detail
            .contains("a delegated grant for a control record must cover"),
        "{}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-002, ENBOX-ENC-005
// Holding the target role does not make its grantor a role creator: the role's
// rule set must actually allow that grantor to create the role.
#[tokio::test]
async fn role_holder_without_create_action_cannot_write_through_delegated_grant() {
    const AUTHOR: &str = "did:example:bob";
    const DELEGATE: &str = "did:example:carol";
    let fixture = control_fixture().await;
    grant_member_role(
        &fixture.message_store,
        AUTHOR,
        "2025-01-01T00:00:20.000000Z",
    )
    .await;
    let key_id = fixture.audience_key_id.clone();
    let data = audience_payload("member", "", &key_id, &fixture.seal_key_id);
    let (_, delegated) = embedded_control_grant(
        AUTHOR,
        bob_signer(),
        DELEGATE,
        "Write",
        "member",
        "2025-01-01T00:00:10.000000Z",
    )
    .await;
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:01:00.000000Z",
        |spec| {
            spec.author = AUTHOR.to_string();
            spec.signer = signer_for(DELEGATE);
        },
    )
    .await;
    let write = attach_author_delegated_grant(write, &delegated, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data.clone()))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "holding the role must not imply role-create authority: {}",
        reply.status.detail
    );

    let mut definition = control_definition();
    definition.types.insert(
        "creator".to_string(),
        Type {
            schema: None,
            data_formats: None,
            encryption_required: None,
        },
    );
    definition.structure.insert(
        "creator".to_string(),
        RuleSet {
            role: Some(true),
            ..Default::default()
        },
    );
    definition.structure.get_mut("member").unwrap().actions = vec![Action::Role(ActionRole {
        role: "creator".to_string(),
        can: vec![Can::Create],
    })];
    reconfigure(&fixture, definition, "2025-01-01T00:00:40.000000Z").await;
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        "2025-01-01T00:02:00.000000Z",
        |spec| {
            spec.author = AUTHOR.to_string();
            spec.signer = signer_for(DELEGATE);
        },
    )
    .await;
    let write = attach_author_delegated_grant(write, &delegated, signer_for(DELEGATE)).await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 401,
        "a non-creator role must not write through a delegated grant: {}",
        reply.status.detail
    );
}

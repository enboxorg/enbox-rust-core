//! Grant-key delivery admission: representation, tags, grant, activity,
//! Author, recipient, and scope. Mirrors the control-plane test layout; each
//! case names the invariant it proves.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use serde_json::json;

use crate::cid::generate_dag_pb_cid_from_bytes;
use crate::dwn::Handler;
use crate::encryption::module::{
    GRANT_KEY_PAYLOAD_SCHEMA_URI, WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI,
};
use crate::encryption::{
    EncryptionEnvelope, ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI,
    ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
};
use crate::interfaces::messages::modules::{
    Action, ActionRole, Can, Definition, ModuleKeyAgreement, RuleSet, Type,
};
use crate::interfaces::replies::records::Write;
use crate::interfaces::replies::Response;
use crate::testing::{
    bob_signer, put_module_definition, signed_write_message, test_signer, WriteSpec,
};
use crate::{MapValue, Value};

use super::{enc_test_handler, open_stores, RecordsWriteHandler, TestDataStore, TestMessageStore};

const TENANT: &str = "did:example:alice";
const GRANTEE: &str = "did:example:bob";
const APP_MODULE: &str = "http://example.com/threads";
const GRANT_TIME: &str = "2024-12-01T00:00:00.000000Z";
const DELIVERY_TIME: &str = "2025-01-03T00:00:00.000000Z";
const FAR_FUTURE: &str = "2099-01-01T00:00:00.000000Z";
/// 43 base64url chars, the delivery key identifier shape.
const KEY_ID: &str = "Xf7dO2vUf2-ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI";

struct DeliveryFixture {
    handler: RecordsWriteHandler<TestMessageStore, TestDataStore>,
    message_store: TestMessageStore,
}

async fn fixture() -> DeliveryFixture {
    let (message_store, data_store) = open_stores().await;
    let handler = enc_test_handler(message_store.clone(), data_store).await;
    DeliveryFixture {
        handler,
        message_store,
    }
}

/// Application module under test: `team` reads through the keyed `member`
/// role and nests the keyed `team/lead` role beside the plain `team/doc`.
fn app_definition() -> Definition {
    let keyed = || ModuleKeyAgreement {
        public_key_jwk: super::path_key_jwk(),
    };
    Definition {
        module: APP_MODULE.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([
            (
                "doc".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            ),
            (
                "member".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            ),
        ]),
        structure: BTreeMap::from([
            (
                "member".to_string(),
                RuleSet {
                    role: Some(true),
                    key_agreement: Some(keyed()),
                    ..Default::default()
                },
            ),
            (
                "team".to_string(),
                RuleSet {
                    actions: vec![Action::Role(ActionRole {
                        role: "member".to_string(),
                        can: vec![Can::Read],
                    })],
                    rules: BTreeMap::from([
                        ("doc".to_string(), RuleSet::default()),
                        (
                            "lead".to_string(),
                            RuleSet {
                                role: Some(true),
                                key_agreement: Some(keyed()),
                                ..Default::default()
                            },
                        ),
                    ]),
                    ..Default::default()
                },
            ),
        ]),
    }
}

async fn install_app(fixture: &DeliveryFixture) {
    put_module_definition(TENANT, &fixture.message_store, app_definition(), GRANT_TIME).await;
}

/// Issues a tenant grant to `GRANTEE`; `scope` is the grant scope JSON.
async fn issue_grant(
    fixture: &DeliveryFixture,
    grantee: &str,
    scope: serde_json::Value,
    granted: &str,
    expires: &str,
) -> String {
    let data = Bytes::from(
        serde_json::to_vec(&json!({
            "dateExpires": expires,
            "scope": scope,
            "delegated": true,
        }))
        .unwrap(),
    );
    let grant = signed_write_message(WriteSpec {
        module: crate::permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: crate::permissions::PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(grantee.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(APP_MODULE.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(granted)
    })
    .await;
    let grant_id = grant["recordId"].as_str().unwrap().to_string();
    let reply = fixture.handler.run(TENANT, &grant, Some(data)).await;
    assert_eq!(
        reply.status.code, 202,
        "grant must admit: {}",
        reply.status.detail
    );
    grant_id
}

async fn revoke_grant(fixture: &DeliveryFixture, grant_id: &str, timestamp: &str) {
    let data = Bytes::from_static(br#"{"description":"revoke"}"#);
    let revocation = signed_write_message(WriteSpec {
        module: crate::permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: crate::permissions::PERMISSIONS_REVOCATION_PATH.to_string(),
        parent_id: Some(grant_id.to_string()),
        parent_context_id: Some(grant_id.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(APP_MODULE.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let reply = fixture.handler.run(TENANT, &revocation, Some(data)).await;
    assert_eq!(
        reply.status.code, 202,
        "revocation must admit: {}",
        reply.status.detail
    );
}

fn scope_json(method: &str, path: Option<&str>, context: Option<&str>) -> serde_json::Value {
    let mut scope = json!({
        "interface": "Records",
        "method": method,
        "module": APP_MODULE,
    });
    if let Some(path) = path {
        scope["modulePath"] = json!(path);
    }
    if let Some(context) = context {
        scope["contextId"] = json!(context);
    }
    scope
}

fn delivery_tags(grant_id: &str, module_path: Option<&str>) -> MapValue {
    let mut tags = MapValue::from([
        ("grantId".to_string(), Value::String(grant_id.to_string())),
        ("module".to_string(), Value::String(APP_MODULE.to_string())),
        ("keyId".to_string(), Value::String(KEY_ID.to_string())),
    ]);
    if let Some(path) = module_path {
        tags.insert("modulePath".to_string(), Value::String(path.to_string()));
    }
    tags
}

#[allow(clippy::too_many_arguments)]
async fn deliver(
    fixture: &DeliveryFixture,
    path: &str,
    tags: MapValue,
    author_bob: bool,
    recipient: Option<&str>,
    data: Option<Bytes>,
    timestamp: &str,
    envelope: Option<EncryptionEnvelope>,
) -> Response<Write> {
    let data = data.unwrap_or_else(|| Bytes::from_static(b"{\"wrapped\":true}"));
    let (author, signer) = if author_bob {
        ("did:example:bob".to_string(), bob_signer())
    } else {
        (TENANT.to_string(), test_signer())
    };
    let write = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: path.to_string(),
        recipient: recipient.map(str::to_string),
        tags: Some(tags),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: delivery_schema(path),
        author,
        signer,
        encryption: envelope,
        ..WriteSpec::new(timestamp)
    })
    .await;
    fixture.handler.run(TENANT, &write, Some(data)).await
}

fn grant_key_envelope() -> EncryptionEnvelope {
    super::envelope_with_entries(vec![super::module_path_entry("recipient-kid")])
}

/// The core encryption module declares one schema URI per delivery path; a
/// write must declare the same one to pass type admission.
fn delivery_schema(path: &str) -> Option<String> {
    match path {
        ENCRYPTION_MODULE_GRANT_KEY_PATH => Some(GRANT_KEY_PAYLOAD_SCHEMA_URI.to_string()),
        ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH => {
            Some(WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI.to_string())
        }
        _ => None,
    }
}

/// Asserts rejection identity through the typed error code.
fn assert_code(reply: &Response<Write>, code: i32, error: &str) {
    assert_eq!(reply.status.code, code, "{}", reply.status.detail);
    assert_eq!(reply.status.error_code.as_deref(), Some(error));
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn accepts_valid_read_delivery() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_plaintext_grant_key() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        None,
    )
    .await;
    // The generic encryption-required gate fires before the grant-key hook;
    // that earlier precedence is upstream behaviour, not a missed check.
    assert_code(&reply, 400, "ModuleAuthorizationEncryptionRequired");
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_encrypted_wrapped_delivery() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "ModuleAuthorizationEncryptionNotAllowed");
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_oversized_wrapped_delivery() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let big = Bytes::from(vec![0u8; 30_001]);
    let write = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(delivery_tags(&grant_id, None)),
        data_cid: generate_dag_pb_cid_from_bytes(&big).to_string(),
        data_size: big.len() as u64,
        data_format: "application/json".to_string(),
        schema: delivery_schema(ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH),
        ..WriteSpec::new(DELIVERY_TIME)
    })
    .await;
    let reply = fixture.handler.run(TENANT, &write, Some(big)).await;
    assert_code(
        &reply,
        400,
        "EncryptionModuleValidateEncryptedDeliveryMissingEncryption",
    );
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_malformed_tags() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;

    let mut no_grant_id = delivery_tags(&grant_id, None);
    no_grant_id.remove("grantId");
    let mut numeric_module = delivery_tags(&grant_id, None);
    numeric_module.insert("module".to_string(), Value::Number(7.into()));
    let mut short_key = delivery_tags(&grant_id, None);
    short_key.insert("keyId".to_string(), Value::String("x".repeat(42)));
    let mut symbols_key = delivery_tags(&grant_id, None);
    symbols_key.insert("keyId".to_string(), Value::String("!".repeat(43)));

    for (why, tags) in [
        ("missing grantId", no_grant_id),
        ("non-string module", numeric_module),
        ("42-char keyId", short_key),
        ("non-base64url keyId", symbols_key),
    ] {
        let reply = deliver(
            &fixture,
            ENCRYPTION_MODULE_GRANT_KEY_PATH,
            tags,
            false,
            Some(GRANTEE),
            None,
            DELIVERY_TIME,
            Some(grant_key_envelope()),
        )
        .await;
        assert_eq!(reply.status.code, 400, "{why}: {}", reply.status.detail);
        assert_eq!(
            reply.status.error_code.as_deref(),
            Some("ModuleAuthorizationTagsInvalidSchema"),
            "{why}"
        );
    }
}

// Covers: ENBOX-ENC-002, DWN-AUTH-006
#[tokio::test]
async fn missing_grant_is_not_a_scope_denial() {
    let fixture = fixture().await;
    // A delivery naming an unknown grant fails closed, and stays
    // distinguishable from an established scope denial so dependency repair
    // can retry once the grant arrives.
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(
            "bafyreibsau7v7ewevad2flcgvuxet2fvpidnt5kabzb2urerpg2oa2qlmu",
            None,
        ),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "GrantAuthorizationGrantMissing");
}

// Covers: DWN-AUTH-004, ENBOX-ENC-002
#[tokio::test]
async fn rejects_inactive_grant() {
    let fixture = fixture().await;
    install_app(&fixture).await;

    // Not yet active: delivery predates the grant.
    let future_grant = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        "2025-02-01T00:00:00.000000Z",
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&future_grant, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "GrantAuthorizationGrantNotYetActive");

    // Expired: delivery at or past expiry.
    let short_grant = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        "2024-12-15T00:00:00.000000Z",
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&short_grant, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "GrantAuthorizationGrantExpired");
}

// Covers: DWN-AUTH-004, ENBOX-ENC-002
#[tokio::test]
async fn revocation_is_not_retroactive() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;

    // Revocation after the delivery timestamp does not invalidate it.
    revoke_grant(&fixture, &grant_id, "2025-02-01T00:00:00.000000Z").await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    // Revocation at or before the delivery timestamp rejects.
    revoke_grant(&fixture, &grant_id, DELIVERY_TIME).await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        "2025-03-01T00:00:00.000000Z",
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "GrantAuthorizationGrantRevoked");
}

// Covers: DWN-AUTH-001, DWN-AUTH-002, DWN-AUTH-003
#[tokio::test]
async fn rejects_wrong_author_and_recipient() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;

    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        true,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    // Writer-authorization failure: the signer is not the grantor.
    assert_code(
        &reply,
        401,
        "EncryptionModuleValidateGrantKeyAuthorMismatch",
    );

    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some("did:example:carol"),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    // Referential failure: re-authenticating cannot fix a mis-addressed
    // recipient, so this is 400 where the author check above is 401.
    assert_code(
        &reply,
        400,
        "EncryptionModuleValidateGrantKeyRecipientMismatch",
    );
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_ineligible_grants() {
    let fixture = fixture().await;
    install_app(&fixture).await;

    // Records/Query grants cannot exist: the scope parser rejects the pair
    // at issuance, so the ineligible cases below use issuable scopes.
    for (_why, scope) in [
        ("delete method", scope_json("Delete", None, None)),
        ("context scope", scope_json("Read", None, Some("thread-1"))),
        (
            "messages interface",
            json!({
                "interface": "Messages",
                "method": "Read",
                "module": APP_MODULE,
            }),
        ),
    ] {
        let grant_id = issue_grant(&fixture, GRANTEE, scope, GRANT_TIME, FAR_FUTURE).await;
        let reply = deliver(
            &fixture,
            ENCRYPTION_MODULE_GRANT_KEY_PATH,
            delivery_tags(&grant_id, None),
            false,
            Some(GRANTEE),
            None,
            DELIVERY_TIME,
            Some(grant_key_envelope()),
        )
        .await;
        assert_code(
            &reply,
            400,
            "EncryptionModuleValidateGrantKeyGrantScopeMismatch",
        );
    }

    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let mut foreign = delivery_tags(&grant_id, None);
    foreign.insert(
        "module".to_string(),
        Value::String("http://example.com/other".to_string()),
    );
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        foreign,
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(
        &reply,
        400,
        "EncryptionModuleValidateGrantKeyGrantScopeMismatch",
    );
}

// Covers: ENBOX-ENC-003
#[tokio::test]
async fn read_coverage_follows_the_directional_table() {
    let fixture = fixture().await;
    install_app(&fixture).await;

    // Path grant covers its subtree without definition evidence.
    let team_grant = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", Some("team"), None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    for path in ["team", "team/doc", "team/lead"] {
        let reply = deliver(
            &fixture,
            ENCRYPTION_MODULE_GRANT_KEY_PATH,
            delivery_tags(&team_grant, Some(path)),
            false,
            Some(GRANTEE),
            None,
            DELIVERY_TIME,
            Some(grant_key_envelope()),
        )
        .await;
        assert_eq!(reply.status.code, 202, "{path}: {}", reply.status.detail);
    }

    // ... but not siblings, ancestors, the module key, or prefix collisions.
    for path in [None, Some("teaming"), Some("other")] {
        let reply = deliver(
            &fixture,
            ENCRYPTION_MODULE_GRANT_KEY_PATH,
            delivery_tags(&team_grant, path),
            false,
            Some(GRANTEE),
            None,
            DELIVERY_TIME,
            Some(grant_key_envelope()),
        )
        .await;
        assert_code(
            &reply,
            400,
            "EncryptionModuleValidateGrantKeyGrantScopeMismatch",
        );
    }

    // The keyed-role exception reaches roles the subtree reads through.
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&team_grant, Some("member")),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: ENBOX-ENC-003
#[tokio::test]
async fn write_coverage_reaches_keyed_roles_only() {
    let fixture = fixture().await;
    install_app(&fixture).await;

    let write_grant = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Write", Some("team"), None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&write_grant, Some("team/lead")),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    for path in [None, Some("team/doc"), Some("member")] {
        let reply = deliver(
            &fixture,
            ENCRYPTION_MODULE_GRANT_KEY_PATH,
            delivery_tags(&write_grant, path),
            false,
            Some(GRANTEE),
            None,
            DELIVERY_TIME,
            Some(grant_key_envelope()),
        )
        .await;
        assert_code(
            &reply,
            400,
            "EncryptionModuleValidateGrantKeyGrantScopeMismatch",
        );
    }

    // A module-wide Write grant reaches any keyed role.
    let wide_grant = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Write", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&wide_grant, Some("member")),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn missing_history_stays_distinguishable_from_scope_denial() {
    let fixture = fixture().await;
    // No application definition installed: the role exception is undecidable,
    // which must read as missing history rather than scope denial so repair
    // can retry once the configuration arrives.
    let team_grant = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", Some("team"), None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&team_grant, Some("member")),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "ModuleAuthorizationModuleNotFound");
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn representation_precedes_grant_lookup() {
    let fixture = fixture().await;
    let mut tags = delivery_tags("does-not-exist", None);
    tags.remove("grantId");
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        tags,
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "ModuleAuthorizationTagsInvalidSchema");
}

// Covers: DWN-REC-003
#[tokio::test]
async fn exact_replay_of_an_accepted_delivery_is_duplicate() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let data = Bytes::from_static(b"{\"wrapped\":true}");
    let write = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(delivery_tags(&grant_id, None)),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: delivery_schema(ENCRYPTION_MODULE_GRANT_KEY_PATH),
        encryption: Some(grant_key_envelope()),
        ..WriteSpec::new(DELIVERY_TIME)
    })
    .await;
    let reply = fixture
        .handler
        .run(TENANT, &write, Some(data.clone()))
        .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
    let replay = fixture.handler.run(TENANT, &write, Some(data)).await;
    assert_eq!(replay.status.code, 409, "{}", replay.status.detail);
}

fn wrapped_envelope() -> serde_json::Value {
    json!({
        "format": "enbox/wrapped-grant-key@1",
        "keyEncryption": {
            "algorithm": "X25519-HKDF-SHA256+A256KW",
            "keyId": KEY_ID,
            "ephemeralPublicKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": KEY_ID,
            },
            "encryptedKey": "a2V5",
        },
        "contentEncryption": {
            "algorithm": "A256CTR",
            "initializationVector": "aXY",
        },
        "ciphertext": "Y2lwaGVy",
    })
}

async fn deliver_wrapped(
    fixture: &DeliveryFixture,
    grant_id: &str,
    data: Bytes,
) -> Response<Write> {
    let write = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(delivery_tags(grant_id, None)),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: delivery_schema(ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH),
        ..WriteSpec::new(DELIVERY_TIME)
    })
    .await;
    fixture.handler.run(TENANT, &write, Some(data)).await
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn accepts_valid_wrapped_delivery() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let data = Bytes::from(serde_json::to_vec(&wrapped_envelope()).unwrap());
    let reply = deliver_wrapped(&fixture, &grant_id, data).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_schema_invalid_wrapped_delivery() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let mut envelope = wrapped_envelope();
    envelope["keyEncryption"]["algorithm"] = json!("ECDH-ES");
    let data = Bytes::from(serde_json::to_vec(&envelope).unwrap());
    let reply = deliver_wrapped(&fixture, &grant_id, data).await;
    assert_code(
        &reply,
        400,
        "EncryptionModuleValidateGrantKeyWrappedDeliveryInvalid",
    );
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_unparseable_wrapped_delivery() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    // Malformed JSON shares the missing-encryption identity upstream; the
    // packet reproduces that misnomer rather than inventing a code.
    let data = Bytes::from_static(b"not json{{{");
    let reply = deliver_wrapped(&fixture, &grant_id, data).await;
    assert_code(
        &reply,
        400,
        "EncryptionModuleValidateEncryptedDeliveryMissingEncryption",
    );
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn accepts_wrapped_delivery_without_a_data_stream() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    // No data stream at all: the envelope is never schema-checked, yet the
    // message is retained. Upstream parity, asserted deliberately so a later
    // change to require data is visible.
    let empty = Bytes::from_static(b"");
    let write = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(delivery_tags(&grant_id, None)),
        data_cid: generate_dag_pb_cid_from_bytes(&empty).to_string(),
        data_size: 0,
        data_format: "application/json".to_string(),
        schema: delivery_schema(ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH),
        ..WriteSpec::new(DELIVERY_TIME)
    })
    .await;
    let record_id = write["recordId"].as_str().unwrap().to_string();
    let reply = fixture.handler.run(TENANT, &write, None).await;
    // 204, like upstream: accepted without data, retained but not latest.
    assert_eq!(reply.status.code, 204, "{}", reply.status.detail);
    let stored =
        super::super::common::fetch_record_messages(TENANT, &record_id, &fixture.message_store)
            .await
            .expect("store query must succeed");
    assert_eq!(stored.len(), 1, "delivery retained as a message");
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn rejects_undefined_tags() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let mut tags = delivery_tags(&grant_id, None);
    tags.insert(
        "format".to_string(),
        Value::String("enbox/wrapped-grant-key@1".to_string()),
    );
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        tags,
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_code(&reply, 400, "ModuleAuthorizationTagsInvalidSchema");
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn metadata_precedes_payload_validation() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    // Garbage bytes with broken metadata: the tag failure must win, proving
    // metadata validation runs before payload validation.
    let mut tags = delivery_tags(&grant_id, None);
    tags.remove("grantId");
    let data = Bytes::from_static(b"not json{{{");
    let write = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(tags),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: delivery_schema(ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH),
        ..WriteSpec::new(DELIVERY_TIME)
    })
    .await;
    let reply = fixture.handler.run(TENANT, &write, Some(data)).await;
    assert_code(&reply, 400, "ModuleAuthorizationTagsInvalidSchema");
}

// Covers: ENBOX-ENC-002
#[tokio::test]
async fn unexpected_path_falls_to_the_generic_gate() {
    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    // No rule set declares a third path, so generic referential integrity
    // rejects before the module hook ever runs. The hook-level identity
    // stays pinned by unit test; this pins the observable precedence.
    let reply = deliver(
        &fixture,
        "epochKey",
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 400, "{}", reply.status.detail);
    assert!(
        reply
            .status
            .detail
            .starts_with("ModuleAuthorizationInvalidModulePath:"),
        "generic gate preempts, got: {}",
        reply.status.detail
    );
}

// Covers: DWN-AUTH-001, DWN-AUTH-002
#[tokio::test]
async fn accepts_delegated_author() {
    let fixture = fixture().await;
    install_app(&fixture).await;

    // The key grant itself: tenant alice to bob.
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;

    // A delegation grant letting bob write grantKey deliveries.
    let delegation_data = Bytes::from(
        serde_json::to_vec(&json!({
            "dateExpires": FAR_FUTURE,
            "scope": {
                "interface": "Records",
                "method": "Write",
                "module": ENCRYPTION_MODULE_URI,
                "modulePath": ENCRYPTION_MODULE_GRANT_KEY_PATH,
            },
            "delegated": true,
        }))
        .unwrap(),
    );
    let delegation = signed_write_message(WriteSpec {
        module: crate::permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: crate::permissions::PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(ENCRYPTION_MODULE_URI.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&delegation_data).to_string(),
        data_size: delegation_data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(GRANT_TIME)
    })
    .await;
    let reply = fixture
        .handler
        .run(TENANT, &delegation, Some(delegation_data.clone()))
        .await;
    assert_eq!(
        reply.status.code, 202,
        "delegation grant must admit: {}",
        reply.status.detail
    );
    let mut delegation = delegation;
    delegation["encodedData"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode(&delegation_data));

    // Bob signs the delivery; authorship resolves through the delegation to
    // alice, the key grant's grantor. The record id derives from alice like
    // every directly-authored write.
    let data = Bytes::from_static(b"{\"wrapped\":true}");
    let delivery = signed_write_message(WriteSpec {
        module: ENCRYPTION_MODULE_URI.to_string(),
        module_path: ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
        recipient: Some(GRANTEE.to_string()),
        tags: Some(delivery_tags(&grant_id, None)),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        schema: delivery_schema(ENCRYPTION_MODULE_GRANT_KEY_PATH),
        author: TENANT.to_string(),
        signer: bob_signer(),
        encryption: Some(grant_key_envelope()),
        ..WriteSpec::new(DELIVERY_TIME)
    })
    .await;
    let delivery =
        crate::testing::with_author_delegated_grant(delivery, &delegation, bob_signer()).await;
    let reply = fixture.handler.run(TENANT, &delivery, Some(data)).await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-AUTH-001, DWN-AUTH-003
#[tokio::test]
async fn accepts_self_grant_direct_delivery() {
    let fixture = fixture().await;
    // Grantor, grantee, author, and recipient coincide: no delegation, no
    // confusion between the independently checked identities.
    let grant_id = issue_grant(
        &fixture,
        TENANT,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(TENANT),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);
}

// Covers: DWN-AUTH-004, DWN-AUTH-005, ENBOX-ENC-002
#[tokio::test]
async fn resolution_rechecks_what_admission_accepted() {
    use crate::encryption::resolution::{
        verify_grant_key_resolution, DeliveryTags, GrantKeyPayload, KeyMaterial, PayloadScope,
        ResolutionError, ResolutionInput, ResolutionTarget,
    };
    use crate::encryption::x25519::public_jwk;
    use crate::permissions::fetch_grant;
    use ssi_jwk::{Base64urlUInt, OctetParams, Params, JWK};

    let fixture = fixture().await;
    let grant_id = issue_grant(
        &fixture,
        GRANTEE,
        scope_json("Read", None, None),
        GRANT_TIME,
        FAR_FUTURE,
    )
    .await;
    let reply = deliver(
        &fixture,
        ENCRYPTION_MODULE_GRANT_KEY_PATH,
        delivery_tags(&grant_id, None),
        false,
        Some(GRANTEE),
        None,
        DELIVERY_TIME,
        Some(grant_key_envelope()),
    )
    .await;
    assert_eq!(reply.status.code, 202, "{}", reply.status.detail);

    // Same scenario, resolved after a later revocation: admission used the
    // revocation-at-or-before-timestamp rule, resolution rejects on any.
    revoke_grant(&fixture, &grant_id, "2025-03-01T00:00:00.000000Z").await;
    let grant = fetch_grant(TENANT, &fixture.message_store, &grant_id)
        .await
        .expect("grant stored");

    let secret = x25519_dalek::StaticSecret::random();
    let public = x25519_dalek::PublicKey::from(&secret);
    let private_jwk = JWK::from(Params::OKP(OctetParams {
        curve: "X25519".to_string(),
        public_key: Base64urlUInt(public.as_bytes().to_vec()),
        private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
    }));
    let public_jwk = public_jwk(public.as_bytes());
    let key_id = public_jwk.thumbprint().expect("thumbprint");
    let payload = GrantKeyPayload {
        grant_id: grant_id.clone(),
        scope: PayloadScope {
            scheme: "modulePath".to_string(),
            module: APP_MODULE.to_string(),
            module_path: None,
        },
        key_material: KeyMaterial {
            algorithm: crate::encryption::KEY_AGREEMENT_ALGORITHM.to_string(),
            derivation_scheme: "modulePath".to_string(),
            key_id: key_id.clone(),
            derivation_path: vec!["modulePath".to_string(), APP_MODULE.to_string()],
            public_key_jwk: public_jwk,
            private_key_jwk: private_jwk,
        },
    };
    let tags = DeliveryTags {
        grant_id: grant_id.clone(),
        module: APP_MODULE.to_string(),
        module_path: None,
        key_id: key_id.clone(),
    };
    let target = ResolutionTarget {
        module: APP_MODULE.to_string(),
        module_path: Some("team/doc".to_string()),
    };

    let base = ResolutionInput {
        grant: &grant,
        grantor: TENANT,
        grantee: GRANTEE,
        delivery_path: ENCRYPTION_MODULE_GRANT_KEY_PATH,
        has_envelope: true,
        tags: tags.clone(),
        payload: &payload,
        target: target.clone(),
        definition: None,
        revoked: false,
        now: crate::testing::parse_time("2025-04-01T00:00:00.000000Z"),
    };
    verify_grant_key_resolution(base.clone()).expect("unrevoked resolves");

    // Revoked after the delivery timestamp: still resolvable by admission
    // rules, refused at resolution.
    let revoked = ResolutionInput {
        revoked: true,
        ..base.clone()
    };
    assert_eq!(
        verify_grant_key_resolution(revoked),
        Err(ResolutionError::Revoked)
    );
}

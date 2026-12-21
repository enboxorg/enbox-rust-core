//! Shared fixtures for the encryption control-plane tests.
//!
//! The control plane is admitted, authorized, read, projected and repaired by
//! `records::control`; the tests are split the same way, and everything they
//! all need to build a tenant, a module and a control record lives here.

use crate::auth::{Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use crate::cid::generate_cid_from_json;
use crate::handlers::records::common::message_cid;

use super::*;

mod admission;
mod authorization;
mod projection;
mod repair;
mod visibility;

const CONTROL_MODULE: &str = "http://example.com/control-threads";

const CONTROL_TENANT: &str = "did:example:alice";

const AUDIENCE_PATH: &str = "$encryption/audience";

const DELIVERY_PATH: &str = "$encryption/delivery";

/// X25519 key the `member` role is keyed with; its thumbprint is the seal key id.
fn role_key_jwk() -> JWK {
    serde_json::from_value(json!({
        "kty": "OKP", "crv": "X25519",
        "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
    }))
    .unwrap()
}

/// A second publishable key, so a role can hold more than one valid audience.
fn other_audience_key_jwk() -> JWK {
    serde_json::from_value(json!({
        "kty": "OKP", "crv": "X25519",
        "x": "B6r_Pp_BZydVRPTDpqF82Dfy7G54zYpXsePfs8wDWnY"
    }))
    .unwrap()
}

/// A distinct key, the one an audience record publishes.
fn audience_key_jwk() -> JWK {
    serde_json::from_value(json!({
        "kty": "OKP", "crv": "X25519",
        "x": "Xf7dO2vUf2-ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI"
    }))
    .unwrap()
}

/// `member` is a root role carrying `$keyAgreement`; `thread/participant` is a
/// nested one, so the two context depths are both reachable.
fn control_definition() -> Definition {
    let keyed_role = || RuleSet {
        role: Some(true),
        key_agreement: Some(ModuleKeyAgreement {
            public_key_jwk: role_key_jwk(),
        }),
        ..Default::default()
    };
    Definition {
        module: CONTROL_MODULE.to_string(),
        published: true,
        uses: None,
        key_agreement: Some(ModuleKeyAgreement {
            public_key_jwk: role_key_jwk(),
        }),
        types: BTreeMap::from([
            (
                "member".to_string(),
                Type {
                    schema: None,
                    data_formats: None,
                    encryption_required: None,
                },
            ),
            (
                "thread".to_string(),
                Type {
                    schema: None,
                    data_formats: None,
                    encryption_required: None,
                },
            ),
            (
                "plain".to_string(),
                Type {
                    schema: None,
                    data_formats: None,
                    encryption_required: None,
                },
            ),
            // Declared because `thread/participant` exists in the structure:
            // the real configure handler rejects a rule set whose record type
            // the definition never declares.
            (
                "participant".to_string(),
                Type {
                    schema: None,
                    data_formats: None,
                    encryption_required: None,
                },
            ),
        ]),
        structure: BTreeMap::from([
            ("member".to_string(), keyed_role()),
            ("plain".to_string(), RuleSet::default()),
            (
                "thread".to_string(),
                RuleSet {
                    rules: BTreeMap::from([("participant".to_string(), keyed_role())]),
                    ..Default::default()
                },
            ),
        ]),
    }
}

fn audience_tags(role_path: &str, context_id: &str, key_id: &str) -> MapValue {
    MapValue::from([
        (
            "module".to_string(),
            Value::String(CONTROL_MODULE.to_string()),
        ),
        ("rolePath".to_string(), Value::String(role_path.to_string())),
        (
            "contextId".to_string(),
            Value::String(context_id.to_string()),
        ),
        ("keyId".to_string(), Value::String(key_id.to_string())),
    ])
}

fn audience_payload(role_path: &str, context_id: &str, key_id: &str, seal_key_id: &str) -> Bytes {
    audience_payload_for(
        &audience_key_jwk(),
        role_path,
        context_id,
        key_id,
        seal_key_id,
    )
}

/// Builds an audience payload publishing `public_key`. `key_id` is separate so
/// a test can deliberately name a key the payload does not carry.
fn audience_payload_for(
    public_key: &JWK,
    role_path: &str,
    context_id: &str,
    key_id: &str,
    seal_key_id: &str,
) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&json!({
            "module": CONTROL_MODULE,
            "rolePath": role_path,
            "contextId": context_id,
            "keyId": key_id,
            "publicKeyJwk": serde_json::to_value(public_key).unwrap(),
            "sealedPrivateKey": {
                "algorithm": "X25519-HKDF-SHA256+A256KW",
                "derivationScheme": "seal",
                "keyId": seal_key_id,
                "ephemeralPublicKey": serde_json::to_value(role_key_jwk()).unwrap(),
                "encryptedKey": "T42gGabDj__6KG89Wz97VBmlDEmkJj3HjLh-dPX-KzEbTi6z6DMLoA"
            }
        }))
        .unwrap(),
    )
}

struct ControlFixture {
    // `MemoryMessageStore` rather than `TestMessageStore`: the test double
    // truncates to a pagination limit without ever returning a cursor, so any
    // page-refill behaviour tested against it would be silently untested.
    handler: RecordsWriteHandler<MemoryMessageStore, TestDataStore>,
    message_store: MemoryMessageStore,
    audience_key_id: String,
    seal_key_id: String,
}

async fn control_fixture() -> ControlFixture {
    control_fixture_on(MemoryMessageStore::default()).await
}

/// The same fixture over a caller-supplied store, for the live tests that need
/// one wired to a wake bus.
async fn control_fixture_on(mut message_store: MemoryMessageStore) -> ControlFixture {
    let mut data_store = TestDataStore::default();
    message_store.open().await.unwrap();
    data_store.open().await.unwrap();
    put_module_definition(
        CONTROL_TENANT,
        &message_store,
        control_definition(),
        "2025-01-01T00:00:00.000000Z",
    )
    .await;
    ControlFixture {
        handler: RecordsWriteHandler::new(
            message_store.clone(),
            data_store,
            Some(Arc::new(control_resolver(&[
                "did:example:alice",
                "did:example:bob",
                "did:example:carol",
                "did:example:dave",
                "did:example:erin",
                "did:example:frank",
                "did:example:grace",
                "did:example:mallory",
                "did:example:eve",
            ]))),
        ),
        message_store,
        audience_key_id: audience_key_jwk().thumbprint().unwrap(),
        seal_key_id: role_key_jwk().thumbprint().unwrap(),
    }
}

fn control_resolver(dids: &[&str]) -> StaticPublicKeyResolver {
    StaticPublicKeyResolver::new(BTreeMap::from_iter(dids.iter().map(|did| {
        let key_id = format!("{did}#key1");
        let jwk = test_public_jwk(&key_id);
        (key_id, jwk)
    })))
}

/// Builds a control write, letting each test perturb exactly one thing.
async fn control_write(
    module_path: &str,
    tags: MapValue,
    data: &Bytes,
    timestamp: &str,
    mutate: impl FnOnce(&mut WriteSpec),
) -> serde_json::Value {
    let mut spec = WriteSpec {
        module: CONTROL_MODULE.to_string(),
        module_path: module_path.to_string(),
        tags: Some(tags),
        data_cid: generate_dag_pb_cid_from_bytes(data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    };
    mutate(&mut spec);
    signed_write_message(spec).await
}

/// A delivery's envelope. Its contents are never inspected by admission, which
/// is the point: the node has no private key and must not need one.
fn delivery_envelope() -> EncryptionEnvelope {
    envelope_with_entries(vec![KeyEncryption::ModulePath {
        algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
        key_id: "delivery-key".to_string(),
        ephemeral_public_key: role_key_jwk(),
        encrypted_key: "T42gGabDj__6KG89Wz97VBmlDEmkJj3HjLh-dPX-KzEbTi6z6DMLoA".to_string(),
    }])
}

fn delivery_tags(role_path: &str, context_id: &str, key_id: &str, authority: &str) -> MapValue {
    let mut tags = audience_tags(role_path, context_id, key_id);
    tags.insert(
        "recipientAuthority".to_string(),
        Value::String(authority.to_string()),
    );
    tags
}

/// Grants `recipient` the `member` role by storing a role record directly:
/// role membership is the module's business, not the control plane's.
async fn grant_member_role(message_store: &MemoryMessageStore, recipient: &str, timestamp: &str) {
    grant_role(message_store, recipient, "member", timestamp).await;
}

async fn grant_role(
    message_store: &MemoryMessageStore,
    recipient: &str,
    module_path: &str,
    timestamp: &str,
) {
    let role = signed_write_message(WriteSpec {
        module: CONTROL_MODULE.to_string(),
        module_path: module_path.to_string(),
        recipient: Some(recipient.to_string()),
        ..WriteSpec::new(timestamp)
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
            Value::String(module_path.to_string()),
        ),
        (
            "recipient".to_string(),
            Value::String(recipient.to_string()),
        ),
        ("isLatestBaseState".to_string(), Value::Bool(true)),
        (
            "messageTimestamp".to_string(),
            Value::String(timestamp.to_string()),
        ),
        // Sort properties are load-bearing: a store drops rows missing the one
        // a query sorts by, so an index-light fixture would be invisible to
        // Query while still being counted.
        (
            "dateCreated".to_string(),
            Value::String(timestamp.to_string()),
        ),
    ]);
    message_store
        .put(CONTROL_TENANT, message, indexes)
        .await
        .unwrap();
}

async fn admit_audience(fixture: &ControlFixture, key_id: &str, timestamp: &str) {
    let data = audience_payload("member", "", key_id, &fixture.seal_key_id);
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", key_id),
        &data,
        timestamp,
        |_| {},
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 202,
        "audience must admit: {}",
        reply.status.detail
    );
}

/// Issues a tenant-to-Bob Records Write grant scoped to `module_path`.
async fn issue_write_grant(fixture: &ControlFixture, module_path: &str, timestamp: &str) -> String {
    issue_grant(fixture, "Write", "did:example:bob", module_path, timestamp).await
}

/// Issues a tenant-issued Records grant to `grantee`, scoped to `module_path`.
async fn issue_grant(
    fixture: &ControlFixture,
    method: &str,
    grantee: &str,
    module_path: &str,
    timestamp: &str,
) -> String {
    let data = Bytes::from(
        serde_json::to_vec(&json!({
            // Far future rather than merely "after the fixture timestamps":
            // checks that run at *now* — delivery reauthorization does — would
            // otherwise start failing once the wall clock passed the expiry.
            "dateExpires": "2099-01-01T00:00:00.000000Z",
            "scope": {
                "interface": "Records",
                "method": method,
                "module": CONTROL_MODULE,
                "modulePath": module_path
            },
            "delegated": true
        }))
        .unwrap(),
    );
    let grant = signed_write_message(WriteSpec {
        module: permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: permissions::PERMISSIONS_GRANT_PATH.to_string(),
        recipient: Some(grantee.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(CONTROL_MODULE.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
        data_size: data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let grant_id = grant["recordId"].as_str().unwrap().to_string();
    assert_eq!(
        fixture
            .handler
            .run(CONTROL_TENANT, &grant, Some(data))
            .await
            .status
            .code,
        202,
        "grant fixture must store"
    );
    grant_id
}

/// Signs a Read/Query request as `signer`, so the requester is someone other
/// than the tenant.
async fn signed_request(
    mut request: serde_json::Value,
    signer: PrivateJwkSigner,
    grant_id: Option<&str>,
) -> serde_json::Value {
    if let Some(grant_id) = grant_id {
        request["descriptor"]["permissionGrantId"] = json!(grant_id);
    }
    let descriptor = request["descriptor"].clone();
    let extra = match grant_id {
        Some(grant_id) => json!({ "permissionGrantId": grant_id }),
        None => json!({}),
    };
    let signature = signature_for_descriptor(&descriptor, extra, signer).await;
    request["authorization"] = json!({ "signature": signature });
    request
}

/// Builds an embedded (not necessarily stored) delegated grant signed by
/// `grantor`, with inline data so `authorDelegatedGrant` validation can parse
/// its scope.
async fn embedded_control_grant(
    grantor: &str,
    grantor_signer: PrivateJwkSigner,
    grantee: &str,
    method: &str,
    module_path: &str,
    timestamp: &str,
) -> (String, serde_json::Value) {
    embedded_control_grant_with(
        grantor,
        grantor_signer,
        grantee,
        method,
        CONTROL_MODULE,
        module_path,
        "2099-01-01T00:00:00.000000Z",
        timestamp,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn embedded_control_grant_with(
    grantor: &str,
    grantor_signer: PrivateJwkSigner,
    grantee: &str,
    method: &str,
    module: &str,
    module_path: &str,
    expires: &str,
    timestamp: &str,
) -> (String, serde_json::Value) {
    let data = Bytes::from(
        serde_json::to_vec(&json!({
            "dateExpires": expires,
            "scope": {
                "interface": "Records",
                "method": method,
                "module": module,
                "modulePath": module_path
            },
            "delegated": true
        }))
        .unwrap(),
    );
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

/// Stores a revocation of an embedded delegated grant directly, since the
/// embedded grant is not itself retained as a stored record.
async fn revoke_embedded_grant_directly(fixture: &ControlFixture, grant_id: &str, timestamp: &str) {
    let revoke_data = Bytes::from_static(br#"{"description":"revoke"}"#);
    let revocation = signed_write_message(WriteSpec {
        author: CONTROL_TENANT.to_string(),
        module: permissions::PERMISSIONS_MODULE_URI.to_string(),
        module_path: permissions::PERMISSIONS_REVOCATION_PATH.to_string(),
        parent_id: Some(grant_id.to_string()),
        parent_context_id: Some(grant_id.to_string()),
        tags: Some(MapValue::from([(
            "module".to_string(),
            Value::String(CONTROL_MODULE.to_string()),
        )])),
        data_cid: generate_dag_pb_cid_from_bytes(&revoke_data).to_string(),
        data_size: revoke_data.len() as u64,
        data_format: "application/json".to_string(),
        ..WriteSpec::new(timestamp)
    })
    .await;
    let message: Message<Descriptor> = serde_json::from_value(revocation).unwrap();
    let indexes =
        crate::handlers::records::common::records_write_indexes(&message, CONTROL_TENANT, true)
            .unwrap();
    fixture
        .message_store
        .put(CONTROL_TENANT, message, indexes)
        .await
        .unwrap();
}

/// Attaches an embedded author-delegated grant, re-signing with the existing
/// signature payload preserved (moduleRole, permissionGrantId, encryptionCid).
async fn attach_author_delegated_grant(
    mut message: serde_json::Value,
    grant: &serde_json::Value,
    signer: PrivateJwkSigner,
) -> serde_json::Value {
    let grant_message: Message<Descriptor> = serde_json::from_value(grant.clone()).unwrap();
    let grant_cid = message_cid(&grant_message).unwrap();
    let descriptor = message["descriptor"].clone();
    let payload = message["authorization"]["signature"]["payload"]
        .as_str()
        .expect("signed control write must carry a payload");
    let mut payload: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    payload.insert("delegatedGrantId".to_string(), json!(grant_cid));
    let signature =
        signature_for_descriptor(&descriptor, serde_json::Value::Object(payload), signer).await;
    message["authorization"] = json!({
        "signature": signature,
        "authorDelegatedGrant": grant.clone(),
    });
    message
}

/// Countersigns `message` with an owner-delegated grant.
async fn attach_owner_delegated_grant(
    mut message: serde_json::Value,
    grant: &serde_json::Value,
    owner_signer: PrivateJwkSigner,
) -> serde_json::Value {
    let grant_message: Message<Descriptor> = serde_json::from_value(grant.clone()).unwrap();
    let grant_cid = message_cid(&grant_message).unwrap();
    let descriptor = message["descriptor"].clone();
    let descriptor_cid = generate_cid_from_json(&descriptor).unwrap().to_string();
    let payload = serde_json::to_vec(&json!({
        "descriptorCid": descriptor_cid,
        "delegatedGrantId": grant_cid,
    }))
    .unwrap();
    let signature = Jws::create(payload.as_slice(), &[owner_signer])
        .await
        .unwrap();
    let authorization = message["authorization"]
        .as_object_mut()
        .expect("authorization object");
    authorization.insert(
        "ownerSignature".to_string(),
        serde_json::to_value(signature).unwrap(),
    );
    authorization.insert("ownerDelegatedGrant".to_string(), grant.clone());
    message
}

/// Signs a Read/Query/Count/Subscribe request, optionally attaching an
/// author-delegated grant, a tenant grant id, and an invoked module role.
async fn signed_control_read_request(
    mut request: serde_json::Value,
    signer: PrivateJwkSigner,
    delegated_grant: Option<&serde_json::Value>,
    permission_grant_id: Option<&str>,
    module_role: Option<&str>,
) -> serde_json::Value {
    if let Some(grant_id) = permission_grant_id {
        request["descriptor"]["permissionGrantId"] = json!(grant_id);
    }
    let descriptor = request["descriptor"].clone();
    let mut payload = serde_json::Map::new();
    if let Some(grant_id) = permission_grant_id {
        payload.insert("permissionGrantId".to_string(), json!(grant_id));
    }
    if let Some(role) = module_role {
        payload.insert("moduleRole".to_string(), json!(role));
    }
    if let Some(grant) = delegated_grant {
        let grant_message: Message<Descriptor> = serde_json::from_value(grant.clone()).unwrap();
        let grant_cid = message_cid(&grant_message).unwrap();
        payload.insert("delegatedGrantId".to_string(), json!(grant_cid));
    }
    let signature =
        signature_for_descriptor(&descriptor, serde_json::Value::Object(payload), signer).await;
    let mut authorization = json!({ "signature": signature });
    if let Some(grant) = delegated_grant {
        authorization["authorDelegatedGrant"] = grant.clone();
    }
    request["authorization"] = authorization;
    request
}

fn exact_tuple_filter(key_id: Option<&str>) -> serde_json::Value {
    let mut tags = json!({
        "module": CONTROL_MODULE,
        "rolePath": "member",
        "contextId": "",
    });
    if let Some(key_id) = key_id {
        tags["keyId"] = json!(key_id);
    }
    json!({
        "module": CONTROL_MODULE,
        "modulePath": AUDIENCE_PATH,
        "tags": tags,
    })
}

/// Admits an audience publishing `public_key`, signed by `signer`.
async fn admit_audience_signed(
    fixture: &ControlFixture,
    public_key: &JWK,
    author: &str,
    signer: PrivateJwkSigner,
    timestamp: &str,
    grant_id: Option<&str>,
) -> String {
    let key_id = public_key.thumbprint().unwrap();
    let data = audience_payload_for(public_key, "member", "", &key_id, &fixture.seal_key_id);
    let write = control_write(
        AUDIENCE_PATH,
        audience_tags("member", "", &key_id),
        &data,
        timestamp,
        |spec| {
            spec.author = author.to_string();
            spec.signer = signer;
            spec.permission_grant_id = grant_id.map(str::to_string);
        },
    )
    .await;
    let reply = fixture
        .handler
        .run(CONTROL_TENANT, &write, Some(data))
        .await;
    assert_eq!(
        reply.status.code, 202,
        "audience must admit: {}",
        reply.status.detail
    );
    key_id
}

/// Installs `definition` at `timestamp`, so a later configuration can change
/// what an already-stored record means.
async fn reconfigure(fixture: &ControlFixture, definition: Definition, timestamp: &str) {
    put_module_definition(
        CONTROL_TENANT,
        &fixture.message_store,
        definition,
        timestamp,
    )
    .await;
}

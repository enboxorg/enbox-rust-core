//! Grant-key delivery creation against real DWN admission.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::{DateTime, Utc};
use dwn_rs_agent::agent::{AgentKeyManager, DidMetadata, MemoryKeyManager, PortableDid};
use dwn_rs_agent::auth::setup::inject_module_encryption;
use dwn_rs_agent::grant_keys::{
    CreateGrantKeyRecordsParams, GrantKeyApi, GrantKeyCreationError, GranteeRootKey,
};
use dwn_rs_agent::permissions::{
    CreateGrantParams, NativePermissionBackend, PermissionFuture, PermissionRecordSigner,
    PermissionsApi,
};
use dwn_rs_agent::stores::{
    StoreDwnProcessor, StoreDwnSigner, StoreError, StoreFuture, StoreSigningPayload,
};
use dwn_rs_core::auth::jws::Algorithm;
use dwn_rs_core::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::descriptors::{MessageDescriptor, ModulesConfigureDescriptor};
use dwn_rs_core::encryption::module::{
    GRANT_KEY_PAYLOAD_SCHEMA_URI, WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI,
};
use dwn_rs_core::encryption::resolution::{
    parse_grant_key_payload, verify_grant_key_resolution, DeliveryTags, ResolutionInput,
    ResolutionTarget,
};
use dwn_rs_core::encryption::{
    derive_private_key_bytes, x25519_hkdf_a256kw_unwrap, DerivationScheme, EncryptionEnvelope,
    WrappedGrantKeyEnvelope, ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI,
    ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
};
use dwn_rs_core::interfaces::messages::modules::{
    Action, ActionRole, Can, Definition, ModuleKeyAgreement, RuleSet, Type,
};
use dwn_rs_core::permissions::{
    ContextId, PermissionGrant, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
};
use dwn_rs_core::Reply;
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;
use ssi_jws::JwsPayload;

const OWNER: &str = "did:example:owner";
const GRANTEE: &str = "did:example:grantee";
const APP_MODULE: &str = "http://example.com/threads";
const MISSING_MODULE: &str = "http://example.com/missing";

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn now() -> DateTime<Utc> {
    at("2025-01-01T00:11:00Z")
}

fn ed25519_pair(seed: u8, key_id: &str) -> (JWK, JWK) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = base64url.encode(signing.verifying_key().as_bytes());
    let private = base64url.encode(signing.as_bytes());
    (
        ed25519_jwk(&public, Some(&private), Some(key_id)).unwrap(),
        ed25519_jwk(&public, None, Some(key_id)).unwrap(),
    )
}

fn x25519_jwk(seed: u8, kid: Option<&str>, private: bool) -> JWK {
    let secret = x25519_dalek::StaticSecret::from([seed; 32]);
    let public = x25519_dalek::PublicKey::from(&secret);
    let mut value = json!({
        "kty": "OKP",
        "crv": "X25519",
        "x": base64url.encode(public.as_bytes()),
    });
    if let Some(kid) = kid {
        value["kid"] = json!(kid);
    }
    if private {
        value["d"] = json!(base64url.encode(secret.to_bytes()));
    }
    serde_json::from_value(value).unwrap()
}

fn x25519_from_private_bytes(bytes: &[u8]) -> JWK {
    let mut array = [0_u8; 32];
    array.copy_from_slice(bytes);
    let secret = x25519_dalek::StaticSecret::from(array);
    let public = x25519_dalek::PublicKey::from(&secret);
    serde_json::from_value(json!({
        "kty": "OKP",
        "crv": "X25519",
        "x": base64url.encode(public.as_bytes()),
        "d": base64url.encode(secret.to_bytes()),
    }))
    .unwrap()
}

fn private_bytes(jwk: &JWK) -> [u8; 32] {
    let value = serde_json::to_value(jwk).unwrap();
    let decoded = base64url
        .decode(value["d"].as_str().expect("private d"))
        .expect("private bytes");
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&decoded);
    bytes
}

fn owner_document() -> Document {
    let owner_enc = x25519_jwk(11, Some(&format!("{OWNER}#enc")), true);
    let public_jwk = owner_enc.to_public();
    let mut document = json!({ "id": OWNER });
    document["verificationMethod"] = json!([{
        "id": format!("{OWNER}#enc"),
        "type": "JsonWebKey2020",
        "controller": OWNER,
        "publicKeyJwk": serde_json::to_value(&public_jwk).unwrap(),
    }]);
    document["keyAgreement"] = json!([format!("{OWNER}#enc")]);
    serde_json::from_value(document).unwrap()
}

fn owner_portable_did() -> PortableDid {
    let owner_enc = x25519_jwk(11, Some(&format!("{OWNER}#enc")), true);
    PortableDid {
        uri: OWNER.to_string(),
        document: owner_document(),
        metadata: DidMetadata {
            published: Some(false),
            extra: BTreeMap::new(),
        },
        private_keys: Some(vec![owner_enc]),
    }
}

fn app_definition() -> Definition {
    let keyed = || ModuleKeyAgreement {
        public_key_jwk: x25519_jwk(33, None, false),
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
            (
                "thread".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            ),
            (
                "lead".to_string(),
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
                "thread".to_string(),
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

struct BytesPayload(Vec<u8>);

impl JwsPayload for BytesPayload {
    fn payload_bytes(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Borrowed(&self.0)
    }
}

struct MapSigner {
    signers: BTreeMap<String, PrivateJwkSigner>,
}

impl MapSigner {
    async fn sign_did(&self, did: &str, payload: impl JwsPayload) -> Result<Jws, String> {
        let signer = self
            .signers
            .get(did)
            .ok_or_else(|| format!("no signer for {did}"))?;
        Jws::create(&payload, std::slice::from_ref(signer))
            .await
            .map_err(|error| error.to_string())
    }
}

impl StoreDwnSigner for MapSigner {
    fn sign<'a>(
        &'a self,
        tenant: &'a str,
        payload: StoreSigningPayload,
    ) -> StoreFuture<'a, Result<Jws, StoreError>> {
        Box::pin(async move {
            self.sign_did(tenant, payload)
                .await
                .map_err(StoreError::Client)
        })
    }
}

impl PermissionRecordSigner for MapSigner {
    fn sign<'a>(&'a self, did: &'a str, payload: Vec<u8>) -> PermissionFuture<'a, Jws> {
        Box::pin(async move {
            self.sign_did(did, BytesPayload(payload))
                .await
                .map_err(
                    |detail| dwn_rs_agent::permissions::PermissionsError::Backend {
                        operation: "sign",
                        detail,
                    },
                )
        })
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

struct Fixture {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<MapSigner>,
    key_manager: Arc<MemoryKeyManager>,
    permissions: PermissionsApi,
}

async fn install_permissions_module(
    processor: &Arc<dyn StoreDwnProcessor>,
    signer: &Arc<MapSigner>,
) {
    install_module(
        processor,
        signer,
        dwn_rs_core::permissions::permissions_module_definition(),
    )
    .await;
}

async fn install_module(
    processor: &Arc<dyn StoreDwnProcessor>,
    signer: &Arc<MapSigner>,
    definition: Definition,
) {
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: at("2025-01-01T00:00:00Z"),
        definition,
        permission_grant_id: None,
    };
    let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
    let signature = signer.sign_did(OWNER, payload).await.unwrap();
    let message = json!({
        "descriptor": serde_json::to_value(&descriptor).unwrap(),
        "authorization": { "signature": signature },
    });
    let response = processor.process(OWNER, message, None).await.unwrap();
    assert_eq!(response.status.code, 202, "{}", response.status.detail);
}

async fn fixture(app_installed: bool) -> Fixture {
    let owner_key_id = format!("{OWNER}#key1");
    let (owner_private, owner_public) = ed25519_pair(1, &owner_key_id);
    let mut public_keys = BTreeMap::new();
    public_keys.insert(owner_key_id.clone(), owner_public);
    let mut signers = BTreeMap::new();
    signers.insert(
        OWNER.to_string(),
        PrivateJwkSigner::new(owner_key_id, Algorithm::EdDSA, owner_private),
    );
    let node = Arc::new(
        SqliteNativeDwn::open_in_memory(StaticPublicKeyResolver::new(public_keys))
            .await
            .expect("DWN opens"),
    );
    let processor: Arc<dyn StoreDwnProcessor> = Arc::new(NodeProcessor(node));
    let signer = Arc::new(MapSigner { signers });
    let key_manager = Arc::new(MemoryKeyManager::default());
    key_manager
        .import_private_jwk(x25519_jwk(11, Some(&format!("{OWNER}#enc")), true))
        .await
        .unwrap();
    if app_installed {
        let definition =
            inject_module_encryption(&app_definition(), &key_manager, &owner_portable_did())
                .await
                .expect("inject module encryption");
        install_module(&processor, &signer, definition).await;
    }
    install_permissions_module(&processor, &signer).await;
    let backend = Arc::new(NativePermissionBackend::new(
        processor.clone(),
        signer.clone(),
    ));
    let permissions = PermissionsApi::with_clock(backend, Arc::new(|| at("2025-01-01T00:10:00Z")));
    Fixture {
        processor,
        signer,
        key_manager,
        permissions,
    }
}

impl Fixture {
    fn grant_key_api(&self) -> GrantKeyApi {
        GrantKeyApi::new(
            self.processor.clone(),
            self.signer.clone(),
            self.key_manager.clone(),
        )
        .with_clock(Arc::new(now))
    }

    async fn create_grant(&self, scope: PermissionScope) -> PermissionGrant {
        self.permissions
            .create_grant(CreateGrantParams {
                store: true,
                request_id: None,
                author: OWNER.to_string(),
                description: None,
                date_expires: at("2025-02-01T00:00:00Z"),
                granted_to: GRANTEE.to_string(),
                scope,
                delegated: true,
                connect_session: None,
            })
            .await
            .expect("grant admitted")
            .grant
    }

    async fn create_for(
        &self,
        grants: Vec<PermissionGrant>,
        grantee_root_key: GranteeRootKey,
        module_definitions: Vec<Definition>,
    ) -> Result<Vec<dwn_rs_agent::permissions::DataEncodedRecord>, GrantKeyCreationError> {
        self.grant_key_api()
            .create_grant_key_records_for_grants(CreateGrantKeyRecordsParams {
                owner_did: OWNER.to_string(),
                owner_document: owner_document(),
                grantee_did: GRANTEE.to_string(),
                grantee_root_key,
                grants,
                module_definitions,
            })
            .await
    }
}

fn read_scope(module: &str, module_path: Option<&str>) -> PermissionScope {
    PermissionScope::Records(RecordsScope {
        module: module.to_string(),
        method: RecordsMethod::Read,
        selector: module_path.map(|path| {
            RecordsSelector::ModulePath(dwn_rs_core::permissions::ModulePath(path.to_string()))
        }),
    })
}

fn write_scope(module: &str, module_path: Option<&str>) -> PermissionScope {
    PermissionScope::Records(RecordsScope {
        module: module.to_string(),
        method: RecordsMethod::Write,
        selector: module_path.map(|path| {
            RecordsSelector::ModulePath(dwn_rs_core::permissions::ModulePath(path.to_string()))
        }),
    })
}

fn tags_from_message(message: &Value) -> DeliveryTags {
    let tags = &message["descriptor"]["tags"];
    DeliveryTags {
        grant_id: tags["grantId"].as_str().expect("grantId tag").to_string(),
        module: tags["module"].as_str().expect("module tag").to_string(),
        module_path: tags
            .get("modulePath")
            .and_then(Value::as_str)
            .map(str::to_string),
        key_id: tags["keyId"].as_str().expect("keyId tag").to_string(),
    }
}

fn stored_bytes(record: &dwn_rs_agent::permissions::DataEncodedRecord) -> Vec<u8> {
    base64url
        .decode(record.encoded_data().expect("encodedData"))
        .expect("stored bytes")
}

#[tokio::test]
// Covers: ENBOX-ENC-002, DWN-ENC-002
async fn encrypted_grant_key_record_for_wallet_minted_delegate() {
    let fixture = fixture(true).await;
    let grant = fixture.create_grant(read_scope(APP_MODULE, None)).await;
    let grantee_root_private = x25519_jwk(22, Some(&format!("{GRANTEE}#enc")), true);

    let records = fixture
        .create_for(
            vec![grant.clone()],
            GranteeRootKey::PrivateKey(grantee_root_private.clone()),
            vec![],
        )
        .await
        .expect("grant key record admitted");
    assert_eq!(records.len(), 1);
    let record = &records[0];
    let descriptor = &record.message["descriptor"];
    assert_eq!(descriptor["module"], ENCRYPTION_MODULE_URI);
    assert_eq!(descriptor["modulePath"], ENCRYPTION_MODULE_GRANT_KEY_PATH);
    assert_eq!(descriptor["schema"], GRANT_KEY_PAYLOAD_SCHEMA_URI);
    assert_eq!(descriptor["recipient"], GRANTEE);
    assert!(descriptor.get("published").is_none());
    assert!(record.message.get("encryption").is_some());

    let envelope: EncryptionEnvelope =
        serde_json::from_value(record.message["encryption"].clone()).expect("envelope");
    let ciphertext = stored_bytes(record);
    let grantee_grant_key_private = x25519_from_private_bytes(
        &derive_private_key_bytes(
            &private_bytes(&grantee_root_private),
            &[
                "modulePath",
                ENCRYPTION_MODULE_URI,
                ENCRYPTION_MODULE_GRANT_KEY_PATH,
            ],
        )
        .expect("grantee grantKey derivation"),
    );
    let plaintext = envelope
        .decrypt(&grantee_grant_key_private, &ciphertext)
        .expect("decrypt grant key payload");
    let payload = parse_grant_key_payload(&plaintext).expect("grant-key payload");
    assert_eq!(payload.grant_id, grant.id);
    assert_eq!(payload.scope.module, APP_MODULE);
    assert_eq!(payload.scope.module_path, None);
    assert_eq!(
        payload.key_material.derivation_path,
        vec!["modulePath".to_string(), APP_MODULE.to_string()]
    );

    let derived_private = fixture
        .key_manager
        .derive_private_jwk(
            &format!("{OWNER}#enc"),
            vec!["modulePath".to_string(), APP_MODULE.to_string()],
        )
        .await
        .unwrap();
    let derived_public = derived_private.to_public();
    assert_eq!(
        payload.key_material.key_id,
        derived_public.thumbprint().unwrap()
    );
    assert_eq!(payload.key_material.public_key_jwk, derived_public);

    let tags = tags_from_message(&record.message);
    assert_eq!(tags.grant_id, grant.id);
    assert_eq!(tags.module, APP_MODULE);
    assert_eq!(tags.module_path, None);
    assert_eq!(tags.key_id, payload.key_material.key_id);
    assert!(tags.key_id.len() == 43);
    assert_eq!(
        envelope.key_encryption[0].key_id(),
        grantee_grant_key_private.to_public().thumbprint().unwrap()
    );

    verify_grant_key_resolution(ResolutionInput {
        grant: &grant,
        grantor: OWNER,
        grantee: GRANTEE,
        delivery_path: ENCRYPTION_MODULE_GRANT_KEY_PATH,
        has_envelope: true,
        tags,
        payload: &payload,
        target: ResolutionTarget {
            module: APP_MODULE.to_string(),
            module_path: None,
        },
        definition: None,
        revoked: false,
        now: now(),
    })
    .expect("payload resolves against its grant");
}

#[tokio::test]
// Covers: ENBOX-ENC-002, DWN-ENC-002
async fn wrapped_grant_key_record_for_pre_supplied_delegate() {
    let fixture = fixture(true).await;
    let grant = fixture.create_grant(read_scope(APP_MODULE, None)).await;
    let grantee_root_private = x25519_jwk(24, Some(&format!("{GRANTEE}#enc")), true);
    let grantee_root_public = grantee_root_private.to_public();

    let records = fixture
        .create_for(
            vec![grant.clone()],
            GranteeRootKey::PublicKey(grantee_root_public.clone()),
            vec![],
        )
        .await
        .expect("wrapped grant key admitted");
    assert_eq!(records.len(), 1);
    let record = &records[0];
    let descriptor = &record.message["descriptor"];
    assert_eq!(descriptor["module"], ENCRYPTION_MODULE_URI);
    assert_eq!(
        descriptor["modulePath"],
        ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH
    );
    assert_eq!(descriptor["schema"], WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI);
    assert_eq!(descriptor["recipient"], GRANTEE);
    assert!(record.message.get("encryption").is_none());

    let envelope: WrappedGrantKeyEnvelope =
        serde_json::from_slice(&stored_bytes(record)).expect("wrapped envelope");
    assert_eq!(envelope.format, "enbox/wrapped-grant-key@1");
    let raw_envelope: Value = serde_json::from_slice(&stored_bytes(record)).unwrap();
    assert!(
        raw_envelope["keyEncryption"]
            .get("derivationScheme")
            .is_none(),
        "wrapped inner keyEncryption omits derivationScheme"
    );
    assert_eq!(
        envelope.key_encryption.key_id,
        grantee_root_public.thumbprint().unwrap()
    );

    let ephemeral_value =
        serde_json::to_value(&envelope.key_encryption.ephemeral_public_key).unwrap();
    let ephemeral_bytes: [u8; 32] = base64url
        .decode(ephemeral_value["x"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let wrapped_key = base64url
        .decode(&envelope.key_encryption.encrypted_key)
        .unwrap();
    let cek = x25519_hkdf_a256kw_unwrap(
        &private_bytes(&grantee_root_private),
        &ephemeral_bytes,
        &envelope.key_encryption.key_id,
        DerivationScheme::ModulePath,
        None,
        None,
        &wrapped_key,
    )
    .expect("unwrap wrapped grant key");
    let plaintext = EncryptionEnvelope::ctr_decrypt(
        &cek,
        &base64url
            .decode(&envelope.content_encryption.initialization_vector)
            .unwrap(),
        &base64url.decode(&envelope.ciphertext).unwrap(),
    )
    .expect("decrypt wrapped payload");
    let payload = parse_grant_key_payload(&plaintext).expect("wrapped grant-key payload");
    assert_eq!(payload.grant_id, grant.id);
    assert_eq!(payload.scope.module, APP_MODULE);

    let tags = tags_from_message(&record.message);
    assert_eq!(tags.key_id, payload.key_material.key_id);
    verify_grant_key_resolution(ResolutionInput {
        grant: &grant,
        grantor: OWNER,
        grantee: GRANTEE,
        delivery_path: ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
        has_envelope: false,
        tags,
        payload: &payload,
        target: ResolutionTarget {
            module: APP_MODULE.to_string(),
            module_path: None,
        },
        definition: None,
        revoked: false,
        now: now(),
    })
    .expect("wrapped payload resolves against its grant");
}

#[tokio::test]
// Covers: ENBOX-ENC-003
async fn grant_key_scopes_follow_grant_coverage_rules() {
    let fixture = fixture(true).await;
    let definition = inject_module_encryption(
        &app_definition(),
        &fixture.key_manager,
        &owner_portable_did(),
    )
    .await
    .unwrap();
    let grantee_root_key = GranteeRootKey::PublicKey(x25519_jwk(26, None, false));

    let read_path = fixture
        .create_grant(read_scope(APP_MODULE, Some("thread")))
        .await;
    let records = fixture
        .create_for(
            vec![read_path.clone()],
            grantee_root_key.clone(),
            vec![definition.clone()],
        )
        .await
        .expect("read path grant records");
    let mut paths: Vec<_> = records
        .iter()
        .map(|record| tags_from_message(&record.message).module_path)
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec![Some("member".to_string()), Some("thread".to_string())],
        "read path covers its subtree and keyed roles read through it"
    );

    let write_path = fixture
        .create_grant(write_scope(APP_MODULE, Some("thread")))
        .await;
    let records = fixture
        .create_for(
            vec![write_path.clone()],
            grantee_root_key.clone(),
            vec![definition.clone()],
        )
        .await
        .expect("write path grant records");
    let paths: Vec<_> = records
        .iter()
        .map(|record| tags_from_message(&record.message).module_path)
        .collect();
    assert_eq!(
        paths,
        vec![Some("thread/lead".to_string())],
        "write path covers only keyed roles in its subtree"
    );

    let write_all = fixture.create_grant(write_scope(APP_MODULE, None)).await;
    let records = fixture
        .create_for(
            vec![write_all.clone()],
            grantee_root_key.clone(),
            vec![definition],
        )
        .await
        .expect("write module grant records");
    let mut paths: Vec<_> = records
        .iter()
        .map(|record| tags_from_message(&record.message).module_path)
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec![Some("member".to_string()), Some("thread/lead".to_string())],
        "module-wide write covers every keyed role"
    );

    let ineligible = vec![
        fixture
            .create_grant(PermissionScope::Records(RecordsScope {
                module: APP_MODULE.to_string(),
                method: RecordsMethod::Delete,
                selector: None,
            }))
            .await,
        fixture
            .create_grant(PermissionScope::Records(RecordsScope {
                module: APP_MODULE.to_string(),
                method: RecordsMethod::Read,
                selector: Some(RecordsSelector::ContextId(ContextId("ctx-1".to_string()))),
            }))
            .await,
    ];
    let records = fixture
        .create_for(ineligible, grantee_root_key, vec![])
        .await
        .expect("ineligible grants skipped");
    assert!(records.is_empty());
}

#[tokio::test]
// Covers: ENBOX-ENC-003
async fn missing_definition_falls_back_to_local_modules_query() {
    let fixture = fixture(true).await;
    let grant = fixture
        .create_grant(read_scope(APP_MODULE, Some("thread")))
        .await;
    let records = fixture
        .create_for(
            vec![grant],
            GranteeRootKey::PublicKey(x25519_jwk(28, None, false)),
            vec![],
        )
        .await
        .expect("local ModulesQuery supplies definition");
    let mut paths: Vec<_> = records
        .iter()
        .map(|record| tags_from_message(&record.message).module_path)
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec![Some("member".to_string()), Some("thread".to_string())]
    );
}

#[tokio::test]
// Covers: ENBOX-ENC-002
async fn missing_definition_returns_typed_error() {
    let fixture = fixture(true).await;
    let grant = fixture
        .create_grant(read_scope(MISSING_MODULE, Some("thread")))
        .await;
    let error = fixture
        .create_for(
            vec![grant],
            GranteeRootKey::PublicKey(x25519_jwk(30, None, false)),
            vec![],
        )
        .await
        .expect_err("missing module definition");
    assert_eq!(error.code(), "GrantKeyDefinitionMissing");
    assert!(matches!(
        error,
        GrantKeyCreationError::DefinitionMissing { module } if module == MISSING_MODULE
    ));
}

#[tokio::test]
// Covers: ENBOX-ENC-003
async fn duplicate_module_definitions_are_last_wins() {
    let fixture = fixture(true).await;
    let mut no_roles = app_definition();
    for rule_set in no_roles.structure.values_mut() {
        rule_set.role = None;
        rule_set.key_agreement = None;
        rule_set.actions.clear();
        for child in rule_set.rules.values_mut() {
            child.role = None;
            child.key_agreement = None;
        }
    }

    let grant = fixture
        .create_grant(read_scope(APP_MODULE, Some("thread")))
        .await;
    let records = fixture
        .create_for(
            vec![grant],
            GranteeRootKey::PublicKey(x25519_jwk(36, None, false)),
            vec![app_definition(), no_roles.clone()],
        )
        .await
        .expect("last module definition wins");
    let paths: Vec<_> = records
        .iter()
        .map(|record| tags_from_message(&record.message).module_path)
        .collect();
    assert_eq!(
        paths,
        vec![Some("thread".to_string())],
        "later definition without keyed roles must replace the earlier one"
    );

    let grant = fixture
        .permissions
        .create_grant(CreateGrantParams {
            store: true,
            request_id: None,
            author: OWNER.to_string(),
            description: Some("second grant".to_string()),
            date_expires: at("2025-02-01T00:00:00Z"),
            granted_to: GRANTEE.to_string(),
            scope: read_scope(APP_MODULE, Some("thread")),
            delegated: true,
            connect_session: None,
        })
        .await
        .expect("second grant admitted")
        .grant;
    let records = fixture
        .create_for(
            vec![grant],
            GranteeRootKey::PublicKey(x25519_jwk(37, None, false)),
            vec![no_roles, app_definition()],
        )
        .await
        .expect("last module definition wins");
    let mut paths: Vec<_> = records
        .iter()
        .map(|record| tags_from_message(&record.message).module_path)
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec![Some("member".to_string()), Some("thread".to_string())],
        "later definition with keyed roles must replace the earlier one"
    );
}

#[tokio::test]
// Covers: ENBOX-ENC-002
async fn owner_root_key_is_resolved_only_for_an_eligible_scope() {
    let fixture = fixture(true).await;
    let ineligible = fixture
        .create_grant(PermissionScope::Records(RecordsScope {
            module: APP_MODULE.to_string(),
            method: RecordsMethod::Delete,
            selector: None,
        }))
        .await;
    let mut value = serde_json::to_value(owner_document()).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("keyAgreement");
    object.remove("verificationMethod");
    let owner_document: Document = serde_json::from_value(value).unwrap();

    let records = fixture
        .grant_key_api()
        .create_grant_key_records_for_grants(CreateGrantKeyRecordsParams {
            owner_did: OWNER.to_string(),
            owner_document,
            grantee_did: GRANTEE.to_string(),
            grantee_root_key: GranteeRootKey::PublicKey(x25519_jwk(38, None, false)),
            grants: vec![ineligible],
            module_definitions: vec![],
        })
        .await
        .expect("no eligible scope means the owner root key is not resolved");
    assert!(records.is_empty());
}

#[tokio::test]
// Covers: ENBOX-ENC-002
async fn rejected_admission_is_a_typed_error() {
    let fixture = fixture(true).await;
    let grant = fixture.create_grant(read_scope(APP_MODULE, None)).await;
    let error = fixture
        .grant_key_api()
        .create_grant_key_records_for_grants(CreateGrantKeyRecordsParams {
            owner_did: OWNER.to_string(),
            owner_document: owner_document(),
            grantee_did: "did:example:someone-else".to_string(),
            grantee_root_key: GranteeRootKey::PublicKey(x25519_jwk(32, None, false)),
            grants: vec![grant],
            module_definitions: vec![],
        })
        .await
        .expect_err("admission rejects mismatched grantee");
    assert_eq!(error.code(), "GrantKeyWriteRejected");
    assert!(matches!(
        error,
        GrantKeyCreationError::WriteRejected { code: 400, .. }
    ));
}

//! Delegate grant-key decryption against real DWN admission and grant-key
//! creation through `GrantKeyApi`.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::{DateTime, Utc};
use dwn_rs_agent::agent::{
    AgentClock, AgentKeyManager, DidMetadata, MemoryKeyManager, PortableDid,
};
use dwn_rs_agent::delegate_decryption::{DelegateDecryption, DelegateDecryptionKeyCache};
use dwn_rs_agent::dwn::{
    DwnFuture, DwnReadThrough, DwnReadThroughExecutor, DwnRequest, DwnResponse, DwnTransportError,
    RemoteResponseVerifier,
};
use dwn_rs_agent::grant_keys::{CreateGrantKeyRecordsParams, GrantKeyApi, GranteeRootKey};
use dwn_rs_agent::permissions::{
    CreateGrantParams, CreateRevocationParams, NativePermissionBackend, PermissionFuture,
    PermissionGrantEntry, PermissionRecordSigner, PermissionsApi,
};
use dwn_rs_agent::stores::{
    StoreDwnProcessor, StoreDwnSigner, StoreError, StoreFuture, StoreSigningPayload,
    StoreTenantDids,
};
use dwn_rs_core::auth::jws::Algorithm;
use dwn_rs_core::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::cid::{
    generate_cid_from_json, generate_cid_from_serialized, generate_dag_pb_cid_from_bytes,
};
use dwn_rs_core::descriptors::records::{entry_id, WriteDescriptor};
use dwn_rs_core::descriptors::{MessageDescriptor, ModulesConfigureDescriptor};
use dwn_rs_core::encryption::module::GRANT_KEY_PAYLOAD_SCHEMA_URI;
use dwn_rs_core::encryption::resolution::{GrantKeyPayload, KeyMaterial, PayloadScope};
use dwn_rs_core::encryption::{
    EncryptionEnvelope, EncryptionInput, KeyAgreementAlgorithm, KeyEncryptionInput,
    ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI, KEY_AGREEMENT_ALGORITHM,
};
use dwn_rs_core::interfaces::messages::modules::Definition;
use dwn_rs_core::permissions::{
    ModulePath, PermissionGrant, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
};
use dwn_rs_core::Reply;
use dwn_rs_core::{MapValue, Value as DwnValue};
use dwn_rs_stores::SqliteNativeDwn;
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;
use ssi_jws::JwsPayload;

const OWNER: &str = "did:example:owner";
const GRANTEE: &str = "did:example:grantee";
const DELEGATE: &str = "did:example:delegate";
const APP_MODULE: &str = "http://example.com/threads";

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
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

fn x25519_document(did: &str, public_jwk: &JWK) -> Document {
    let document = json!({
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#enc"),
            "type": "JsonWebKey2020",
            "controller": did,
            "publicKeyJwk": serde_json::to_value(public_jwk).unwrap(),
        }],
        "keyAgreement": [format!("{did}#enc")],
    });
    serde_json::from_value(document).unwrap()
}

fn grantee_portable_did(public_jwk: &JWK) -> PortableDid {
    PortableDid {
        uri: GRANTEE.to_string(),
        document: x25519_document(GRANTEE, public_jwk),
        metadata: DidMetadata {
            published: Some(false),
            extra: BTreeMap::new(),
        },
        private_keys: None,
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

struct LocalExecutor(Arc<dyn StoreDwnProcessor>);

impl DwnReadThroughExecutor for LocalExecutor {
    fn process<'a>(
        &'a self,
        request: &'a DwnRequest,
    ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
        let processor = self.0.clone();
        let tenant = request.tenant.clone();
        let message = request.message.clone();
        Box::pin(async move {
            let response = processor
                .process(&tenant, message, None)
                .await
                .map_err(|error| DwnTransportError::Rpc(error.to_string()))?;
            let body = serde_json::to_value(&response.reply)
                .map_err(|error| DwnTransportError::Transport(error.to_string()))?;
            Ok(DwnResponse::new(response.status, body))
        })
    }
}

struct Fixture {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<MapSigner>,
    resolver: Arc<StaticPublicKeyResolver>,
    owner_key_manager: Arc<MemoryKeyManager>,
    delegate_key_manager: Arc<MemoryKeyManager>,
    permissions: PermissionsApi,
    dids: Arc<dyn StoreTenantDids>,
    owner_document: Document,
    grantee_root_private: JWK,
    grantee_root_public: JWK,
}

impl Fixture {
    async fn new() -> Self {
        let owner_key_id = format!("{OWNER}#key1");
        let grantee_key_id = format!("{GRANTEE}#key1");
        let delegate_key_id = format!("{DELEGATE}#key1");
        let (owner_private, owner_public) = ed25519_pair(1, &owner_key_id);
        let (grantee_private, grantee_public) = ed25519_pair(2, &grantee_key_id);
        let (delegate_private, delegate_public) = ed25519_pair(3, &delegate_key_id);
        let public_keys = BTreeMap::from([
            (owner_key_id.clone(), owner_public),
            (grantee_key_id.clone(), grantee_public),
            (delegate_key_id.clone(), delegate_public),
        ]);
        let resolver = StaticPublicKeyResolver::new(public_keys);
        let node = Arc::new(
            SqliteNativeDwn::open_in_memory(resolver.clone())
                .await
                .expect("DWN opens"),
        );
        let processor: Arc<dyn StoreDwnProcessor> = Arc::new(NodeProcessor(node));
        let signer = Arc::new(MapSigner {
            signers: BTreeMap::from([
                (
                    OWNER.to_string(),
                    PrivateJwkSigner::new(owner_key_id, Algorithm::EdDSA, owner_private),
                ),
                (
                    GRANTEE.to_string(),
                    PrivateJwkSigner::new(grantee_key_id, Algorithm::EdDSA, grantee_private),
                ),
                (
                    DELEGATE.to_string(),
                    PrivateJwkSigner::new(delegate_key_id, Algorithm::EdDSA, delegate_private),
                ),
            ]),
        });

        let descriptor = ModulesConfigureDescriptor {
            message_timestamp: at("2025-01-01T00:00:00Z"),
            definition: dwn_rs_core::permissions::permissions_module_definition(),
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

        let owner_key_manager = Arc::new(MemoryKeyManager::default());
        owner_key_manager
            .import_private_jwk(x25519_jwk(11, Some(&format!("{OWNER}#enc")), true))
            .await
            .unwrap();
        let delegate_key_manager = Arc::new(MemoryKeyManager::default());
        delegate_key_manager
            .import_private_jwk(x25519_jwk(22, Some(&format!("{GRANTEE}#enc")), true))
            .await
            .unwrap();

        let grantee_root_private = x25519_jwk(22, Some(&format!("{GRANTEE}#enc")), true);
        let grantee_root_public = grantee_root_private.to_public();
        let owner_document = x25519_document(OWNER, &x25519_jwk(11, None, false).to_public());
        let dids: Arc<dyn StoreTenantDids> = Arc::new(BTreeMap::from([(
            GRANTEE.to_string(),
            grantee_portable_did(&grantee_root_public),
        )]));
        let backend = Arc::new(NativePermissionBackend::new(
            processor.clone(),
            signer.clone(),
        ));
        let permissions =
            PermissionsApi::with_clock(backend, Arc::new(|| at("2025-01-01T00:05:00Z")));
        Self {
            processor,
            signer,
            resolver: Arc::new(resolver),
            owner_key_manager,
            delegate_key_manager,
            permissions,
            dids,
            owner_document,
            grantee_root_private,
            grantee_root_public,
        }
    }

    async fn create_grant_entry(
        &self,
        granted_to: &str,
        scope: PermissionScope,
        expires: DateTime<Utc>,
    ) -> PermissionGrantEntry {
        self.permissions
            .create_grant(CreateGrantParams {
                store: true,
                request_id: None,
                author: OWNER.to_string(),
                description: None,
                date_expires: expires,
                granted_to: granted_to.to_string(),
                scope,
                delegated: true,
                connect_session: None,
            })
            .await
            .expect("grant admitted")
    }

    async fn create_grant(
        &self,
        scope: PermissionScope,
        expires: DateTime<Utc>,
    ) -> PermissionGrant {
        self.create_grant_entry(GRANTEE, scope, expires).await.grant
    }

    async fn admit_delegated_grant_key_delivery(
        &self,
        grant: &PermissionGrant,
        delegation: &PermissionGrantEntry,
    ) {
        let now = at("2025-01-01T00:10:00Z");
        let module_path = match &grant.scope {
            PermissionScope::Records(RecordsScope {
                selector: Some(RecordsSelector::ModulePath(ModulePath(path))),
                ..
            }) => Some(path.as_str()),
            _ => None,
        };
        let mut derivation_path = vec!["modulePath".to_string(), APP_MODULE.to_string()];
        if let Some(module_path) = module_path {
            derivation_path.extend(module_path.split('/').map(str::to_string));
        }
        let owner_private = self
            .owner_key_manager
            .derive_private_jwk(&format!("{OWNER}#enc"), derivation_path.clone())
            .await
            .unwrap();
        let owner_public = owner_private.to_public();
        let key_id = owner_public.thumbprint().unwrap();
        let payload = GrantKeyPayload {
            grant_id: grant.id.clone(),
            scope: PayloadScope {
                scheme: "modulePath".to_string(),
                module: APP_MODULE.to_string(),
                module_path: module_path.map(str::to_string),
            },
            key_material: KeyMaterial {
                algorithm: KEY_AGREEMENT_ALGORITHM.to_string(),
                derivation_scheme: "modulePath".to_string(),
                key_id: key_id.clone(),
                derivation_path,
                public_key_jwk: owner_public,
                private_key_jwk: owner_private,
            },
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let grantee_private = self
            .delegate_key_manager
            .derive_private_jwk(
                &format!("{GRANTEE}#enc"),
                vec![
                    "modulePath".to_string(),
                    ENCRYPTION_MODULE_URI.to_string(),
                    ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
                ],
            )
            .await
            .unwrap();
        let recipient_public = grantee_private.to_public();
        let recipient_key_id = recipient_public.thumbprint().unwrap();
        let cek = [13_u8; 32];
        let iv = [17_u8; 16];
        let envelope = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id: recipient_key_id,
                public_key: recipient_public,
            }],
        })
        .unwrap();
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, &payload_bytes).unwrap();
        let tags = MapValue::from([
            ("grantId".to_string(), DwnValue::String(grant.id.clone())),
            (
                "module".to_string(),
                DwnValue::String(APP_MODULE.to_string()),
            ),
            ("keyId".to_string(), DwnValue::String(key_id)),
        ]);
        let descriptor = WriteDescriptor {
            module: ENCRYPTION_MODULE_URI.to_string(),
            module_path: ENCRYPTION_MODULE_GRANT_KEY_PATH.to_string(),
            recipient: Some(GRANTEE.to_string()),
            schema: Some(GRANT_KEY_PAYLOAD_SCHEMA_URI.to_string()),
            tags: Some(tags),
            parent_id: None,
            data_cid: generate_dag_pb_cid_from_bytes(&ciphertext).to_string(),
            data_size: ciphertext.len() as u64,
            date_created: now,
            message_timestamp: now,
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let record_id = entry_id(OWNER, &descriptor).unwrap();
        let context_id = record_id.clone();
        let descriptor_json = serde_json::to_value(&descriptor).unwrap();
        let grant_message = delegation.message.to_message().unwrap();
        let grant_cid = grant_message.cid().unwrap().to_string();
        let signature_payload = json!({
            "descriptorCid": generate_cid_from_json(&descriptor_json).unwrap().to_string(),
            "recordId": record_id,
            "contextId": context_id,
            "delegatedGrantId": grant_cid,
            "encryptionCid": generate_cid_from_serialized(&envelope).unwrap().to_string(),
        });
        let signature = self
            .signer
            .sign_did(
                DELEGATE,
                BytesPayload(serde_json::to_vec(&signature_payload).unwrap()),
            )
            .await
            .unwrap();
        let message = json!({
            "descriptor": descriptor_json,
            "recordId": record_id,
            "contextId": context_id,
            "authorization": {
                "signature": signature,
                "authorDelegatedGrant": delegation.message.message,
            },
            "encryption": serde_json::to_value(&envelope).unwrap(),
        });
        let response = self
            .processor
            .process(OWNER, message, Some(ciphertext))
            .await
            .unwrap();
        assert_eq!(response.status.code, 202, "{}", response.status.detail);
    }

    async fn create_grant_key_records(
        &self,
        grant: PermissionGrant,
        root_key: GranteeRootKey,
        module_definitions: Vec<Definition>,
    ) -> Vec<dwn_rs_agent::permissions::DataEncodedRecord> {
        GrantKeyApi::new(
            self.processor.clone(),
            self.signer.clone(),
            self.owner_key_manager.clone(),
        )
        .with_clock(Arc::new(|| at("2025-01-01T00:10:00Z")))
        .create_grant_key_records_for_grants(CreateGrantKeyRecordsParams {
            owner_did: OWNER.to_string(),
            owner_document: self.owner_document.clone(),
            grantee_did: GRANTEE.to_string(),
            grantee_root_key: root_key,
            grants: vec![grant],
            module_definitions,
        })
        .await
        .expect("grant-key records admitted")
    }

    async fn revoke(&self, grant: PermissionGrant) {
        self.permissions
            .create_revocation(CreateRevocationParams {
                store: true,
                author: OWNER.to_string(),
                grant,
                description: Some("revoked".to_string()),
                grantee_did: None,
                permission_grant_id: None,
            })
            .await
            .expect("revocation admitted");
    }

    async fn encrypt_record(
        &self,
        module_path: &str,
        plaintext: &[u8],
    ) -> (EncryptionEnvelope, Vec<u8>) {
        let mut derivation_path = vec!["modulePath".to_string(), APP_MODULE.to_string()];
        derivation_path.extend(module_path.split('/').map(str::to_string));
        let owner_private = self
            .owner_key_manager
            .derive_private_jwk(&format!("{OWNER}#enc"), derivation_path)
            .await
            .unwrap();
        let public_key = owner_private.to_public();
        let key_id = public_key.thumbprint().unwrap();
        let cek = [7_u8; 32];
        let iv = [9_u8; 16];
        let encryption = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id,
                public_key,
            }],
        })
        .unwrap();
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, plaintext).unwrap();
        (encryption, ciphertext)
    }

    fn service(&self, now: DateTime<Utc>) -> DelegateDecryption {
        let clock: AgentClock = Arc::new(move || now);
        let local: Arc<dyn DwnReadThroughExecutor> =
            Arc::new(LocalExecutor(self.processor.clone()));
        let read_through = Arc::new(DwnReadThrough::new(
            local,
            None,
            RemoteResponseVerifier::new(self.resolver.clone()),
        ));
        DelegateDecryption::new(
            read_through,
            self.signer.clone(),
            self.delegate_key_manager.clone(),
            self.dids.clone(),
        )
        .with_cache(Arc::new(DelegateDecryptionKeyCache::new(clock)))
    }
}

fn read_scope(module_path: Option<&str>) -> PermissionScope {
    PermissionScope::Records(RecordsScope {
        module: APP_MODULE.to_string(),
        method: RecordsMethod::Read,
        selector: module_path.map(|path| RecordsSelector::ModulePath(ModulePath(path.to_string()))),
    })
}

#[tokio::test]
// Covers: ENBOX-ENC-002, ENBOX-ENC-003, DWN-ENC-001, DWN-AUTH-006
async fn grant_key_api_admits_both_delivery_forms_and_delegate_decrypts() {
    for use_private_key in [true, false] {
        let fixture = Fixture::new().await;
        let root_key = if use_private_key {
            GranteeRootKey::PrivateKey(fixture.grantee_root_private.clone())
        } else {
            GranteeRootKey::PublicKey(fixture.grantee_root_public.clone())
        };
        let grant = fixture
            .create_grant(read_scope(None), at("2025-01-01T01:00:00Z"))
            .await;
        let records = fixture
            .create_grant_key_records(grant, root_key, Vec::new())
            .await;
        assert_eq!(records.len(), 1);

        let plaintext = b"delegate can read encrypted records";
        let (encryption, ciphertext) = fixture.encrypt_record("thread/doc", plaintext).await;
        let service = fixture.service(at("2025-01-01T00:15:00Z"));
        let decrypted = service
            .decrypt_record_data(
                GRANTEE,
                OWNER,
                APP_MODULE,
                "thread/doc",
                &encryption,
                &ciphertext,
            )
            .await
            .expect("delegate decrypts with admitted grant key");
        assert_eq!(decrypted, plaintext);
        assert_eq!(
            service
                .cache()
                .clear_delegate_decryption_keys(Some(GRANTEE)),
            1
        );

        // A new session re-resolves the retained delivery records and decrypts again.
        let restarted = fixture.service(at("2025-01-01T00:15:00Z"));
        let decrypted = restarted
            .decrypt_record_data(
                GRANTEE,
                OWNER,
                APP_MODULE,
                "thread/doc",
                &encryption,
                &ciphertext,
            )
            .await
            .expect("delegate re-resolves after restart");
        assert_eq!(decrypted, plaintext);
    }
}

#[tokio::test]
// Covers: DWN-AUTH-004, DWN-AUTH-005, DWN-ENC-003, ENBOX-ENC-002
async fn revoked_expired_and_out_of_scope_grants_fail() {
    // Revoked grant: cached decrypt revalidates and fails, evicting the entry.
    let fixture = Fixture::new().await;
    let root_private = fixture.grantee_root_private.clone();
    let grant = fixture
        .create_grant(read_scope(None), at("2025-01-01T01:00:00Z"))
        .await;
    fixture
        .create_grant_key_records(
            grant.clone(),
            GranteeRootKey::PrivateKey(root_private.clone()),
            Vec::new(),
        )
        .await;
    let (encryption, ciphertext) = fixture.encrypt_record("thread/doc", b"secret").await;
    let service = fixture.service(at("2025-01-01T00:15:00Z"));
    service
        .decrypt_record_data(
            GRANTEE,
            OWNER,
            APP_MODULE,
            "thread/doc",
            &encryption,
            &ciphertext,
        )
        .await
        .expect("decrypt before revocation");
    fixture.revoke(grant).await;
    let error = service
        .decrypt_record_data(
            GRANTEE,
            OWNER,
            APP_MODULE,
            "thread/doc",
            &encryption,
            &ciphertext,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), "DelegateKeyNotFound");
    assert!(error.to_string().contains("revoked permission grant"));
    assert_eq!(service.cache().clear_delegate_decryption_keys(None), 0);

    // Expired grant: fresh resolution at a wall clock past expiry fails.
    let fixture = Fixture::new().await;
    let grant = fixture
        .create_grant(read_scope(None), at("2025-01-01T00:20:00Z"))
        .await;
    fixture
        .create_grant_key_records(
            grant,
            GranteeRootKey::PrivateKey(root_private.clone()),
            Vec::new(),
        )
        .await;
    let (encryption, ciphertext) = fixture.encrypt_record("thread/doc", b"secret").await;
    let service = fixture.service(at("2025-01-01T00:25:00Z"));
    let error = service
        .decrypt_record_data(
            GRANTEE,
            OWNER,
            APP_MODULE,
            "thread/doc",
            &encryption,
            &ciphertext,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), "DelegateKeyNotFound");
    assert!(error.to_string().contains("expired permission grant"));
    assert_eq!(service.cache().clear_delegate_decryption_keys(None), 0);

    // Out-of-scope grant: delivered key covers another path, not the target.
    let fixture = Fixture::new().await;
    let grant = fixture
        .create_grant(read_scope(Some("other")), at("2025-01-01T01:00:00Z"))
        .await;
    let definition = Definition {
        module: APP_MODULE.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::new(),
        structure: BTreeMap::new(),
    };
    fixture
        .create_grant_key_records(
            grant,
            GranteeRootKey::PrivateKey(root_private.clone()),
            vec![definition],
        )
        .await;
    let (encryption, ciphertext) = fixture.encrypt_record("thread/doc", b"secret").await;
    let service = fixture.service(at("2025-01-01T00:15:00Z"));
    let error = service
        .decrypt_record_data(
            GRANTEE,
            OWNER,
            APP_MODULE,
            "thread/doc",
            &encryption,
            &ciphertext,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), "DelegateKeyNotFound");
    assert!(error
        .to_string()
        .contains("does not cover the target record"));
    assert_eq!(service.cache().clear_delegate_decryption_keys(None), 0);
}

#[tokio::test]
// Covers: DWN-AUTH-001, DWN-AUTH-002, ENBOX-ENC-002
async fn delegated_grant_key_delivery_admitted_and_decrypted() {
    let fixture = Fixture::new().await;
    let grant = fixture
        .create_grant(read_scope(None), at("2025-01-01T01:00:00Z"))
        .await;
    let delegation_scope = PermissionScope::Records(RecordsScope {
        module: ENCRYPTION_MODULE_URI.to_string(),
        method: RecordsMethod::Write,
        selector: None,
    });
    let delegation = fixture
        .create_grant_entry(DELEGATE, delegation_scope, at("2025-01-01T01:00:00Z"))
        .await;
    assert_eq!(delegation.grant.delegated, Some(true));
    fixture
        .admit_delegated_grant_key_delivery(&grant, &delegation)
        .await;

    let plaintext = b"delegated delivery decrypts";
    let (encryption, ciphertext) = fixture.encrypt_record("thread/doc", plaintext).await;
    let service = fixture.service(at("2025-01-01T00:15:00Z"));
    let decrypted = service
        .decrypt_record_data(
            GRANTEE,
            OWNER,
            APP_MODULE,
            "thread/doc",
            &encryption,
            &ciphertext,
        )
        .await
        .expect("delegate decrypts with delegated delivery");
    assert_eq!(decrypted, plaintext);
    assert_eq!(
        service
            .cache()
            .clear_delegate_decryption_keys(Some(GRANTEE)),
        1
    );
}

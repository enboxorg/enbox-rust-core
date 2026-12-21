//! Owner-side grant-key delivery record creation.
//!
//! Derives module keys for eligible Read/Write grants and writes immutable
//! `grantKey` (encrypted) or `wrappedGrantKey` (plaintext wrapped envelope)
//! delivery records through normal DWN admission.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use chrono::{DateTime, Utc};
use dwn_rs_core::auth::Authorization;
use dwn_rs_core::cid::{generate_cid_from_serialized, generate_dag_pb_cid_from_bytes};
use dwn_rs_core::descriptors::modules::{ModulesQueryDescriptor, QueryFilter};
use dwn_rs_core::descriptors::records::{entry_id, WriteDescriptor};
use dwn_rs_core::descriptors::MessageDescriptor;
use dwn_rs_core::encryption::module::{
    GRANT_KEY_PAYLOAD_SCHEMA_URI, WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI,
};
use dwn_rs_core::encryption::resolution::{GrantKeyPayload, KeyMaterial, PayloadScope};
use dwn_rs_core::encryption::{
    derive_private_key_bytes, WrappedGrantKeyContentEncryption, WrappedGrantKeyEnvelope,
    WrappedGrantKeyKeyEncryption, ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI,
    ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH, KEY_AGREEMENT_ALGORITHM, WRAPPED_GRANT_KEY_FORMAT,
};
use dwn_rs_core::fields::WriteFields;
use dwn_rs_core::permissions::grant_key_coverage::{
    eligible_grant_scope, grant_key_delivery_scopes,
};
use dwn_rs_core::permissions::{PermissionGrant, RecordsMethod};
use dwn_rs_core::{Descriptor, Fields, MapValue, Message, Reply, Value as DwnValue};
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;

use crate::agent::{
    fixed_32, key_agreement_root_key_id_for_document, now_utc, okp_params, x25519_private_jwk,
    x25519_public_bytes, AgentClock, AgentIdentityError, AgentKeyManager,
};
use crate::permissions::DataEncodedRecord;
use crate::record_encryption::{
    encrypt_record, RecordDecryptionKey, RecordEncryptionError, RecordEncryptionKey,
    RecordKeyFuture, RecordKeySource,
};
use crate::stores::{StoreDwnProcessor, StoreDwnSigner, StoreError, StoreSigningPayload};

/// Grantee root key material that decides the delivery representation.
#[derive(Clone)]
pub enum GranteeRootKey {
    /// Wallet-minted delegate: root X25519 private key; writes an encrypted
    /// `grantKey` record to the grantee's derived grantKey key.
    PrivateKey(JWK),
    /// Pre-supplied delegate: root X25519 public key; writes a plaintext
    /// `wrappedGrantKey` envelope wrapped to the grantee root key.
    PublicKey(JWK),
}

impl fmt::Debug for GranteeRootKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivateKey(_) => formatter.write_str("GranteeRootKey::PrivateKey(<redacted>)"),
            Self::PublicKey(key) => formatter
                .debug_tuple("GranteeRootKey::PublicKey")
                .field(&key.to_public())
                .finish(),
        }
    }
}

/// Inputs to [`GrantKeyApi::create_grant_key_records_for_grants`].
pub struct CreateGrantKeyRecordsParams {
    /// Owner DID URI; record author and tenant.
    pub owner_did: String,
    /// Public owner DID document carrying the X25519 keyAgreement method.
    pub owner_document: Document,
    /// Recipient DID of every delivery record.
    pub grantee_did: String,
    /// Grantee root key that selects `grantKey` vs `wrappedGrantKey`.
    pub grantee_root_key: GranteeRootKey,
    /// Grants to consider; ineligible grants are skipped.
    pub grants: Vec<PermissionGrant>,
    /// Module definitions to use before querying the local DWN.
    pub module_definitions: Vec<dwn_rs_core::modules::Definition>,
}

/// Stable grant-key creation failure with a machine-readable code.
#[derive(Debug, thiserror::Error)]
pub enum GrantKeyCreationError {
    #[error("GrantKeyKeyManager: {0}")]
    KeyManager(#[from] AgentIdentityError),
    #[error("GrantKeyEncryption: {0}")]
    Encryption(String),
    #[error("GrantKeyDefinitionMissing: unable to resolve module definition for {module}")]
    DefinitionMissing { module: String },
    #[error("GrantKeySignFailed: {0}")]
    Sign(StoreError),
    #[error("GrantKeyBackendFailed: {0}")]
    Backend(StoreError),
    #[error("GrantKeyWriteRejected: ({code}) {detail}")]
    WriteRejected { code: i32, detail: String },
    #[error("GrantKeyInvalidRecord: {0}")]
    InvalidRecord(String),
}

impl GrantKeyCreationError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &str {
        match self {
            Self::KeyManager(error) => error.code(),
            Self::Encryption(_) => "GrantKeyEncryption",
            Self::DefinitionMissing { .. } => "GrantKeyDefinitionMissing",
            Self::Sign(_) => "GrantKeySignFailed",
            Self::Backend(_) => "GrantKeyBackendFailed",
            Self::WriteRejected { .. } => "GrantKeyWriteRejected",
            Self::InvalidRecord(_) => "GrantKeyInvalidRecord",
        }
    }
}

impl From<RecordEncryptionError> for GrantKeyCreationError {
    fn from(error: RecordEncryptionError) -> Self {
        match error {
            RecordEncryptionError::KeySource(error) => Self::KeyManager(error),
            RecordEncryptionError::NoMatchingKey => {
                Self::InvalidRecord("grant-key encryption produced no key".to_string())
            }
            RecordEncryptionError::Decrypt(error) => Self::Encryption(error.to_string()),
            RecordEncryptionError::Random(error) => Self::Encryption(error.to_string()),
        }
    }
}

/// Creates grant-key delivery records for an owner over a DWN processing seam.
pub struct GrantKeyApi {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<dyn StoreDwnSigner>,
    key_manager: Arc<dyn AgentKeyManager>,
    clock: AgentClock,
}

impl GrantKeyApi {
    /// Wires the DWN processor, owner signer, and key manager.
    pub fn new(
        processor: Arc<dyn StoreDwnProcessor>,
        signer: Arc<dyn StoreDwnSigner>,
        key_manager: Arc<dyn AgentKeyManager>,
    ) -> Self {
        Self {
            processor,
            signer,
            key_manager,
            clock: Arc::new(now_utc),
        }
    }

    /// Replaces the clock used for record and query timestamps.
    pub fn with_clock(mut self, clock: AgentClock) -> Self {
        self.clock = clock;
        self
    }

    /// Builds and submits grant-key delivery records for `params.grants`.
    ///
    /// Ineligible grants are skipped. Each resulting record is submitted
    /// through normal DWN admission; 202 and 409 replies are accepted.
    pub async fn create_grant_key_records_for_grants(
        &self,
        params: CreateGrantKeyRecordsParams,
    ) -> Result<Vec<DataEncodedRecord>, GrantKeyCreationError> {
        let target = resolve_delivery_target(&params.grantee_root_key)?;
        let now = (self.clock)();
        let mut definitions: BTreeMap<String, dwn_rs_core::modules::Definition> = BTreeMap::new();
        for definition in params.module_definitions {
            definitions.insert(definition.module.clone(), definition);
        }

        let mut records = Vec::new();
        let mut root_key_id: Option<String> = None;
        for grant in &params.grants {
            let Some(eligible) = eligible_grant_scope(&grant.scope) else {
                continue;
            };
            let needs_definition = match &eligible.method {
                RecordsMethod::Read => eligible.module_path.is_some(),
                RecordsMethod::Write => true,
                _ => false,
            };
            let definition = if needs_definition {
                if !definitions.contains_key(eligible.module) {
                    let definition = self
                        .local_module_definition(&params.owner_did, eligible.module, now)
                        .await?;
                    definitions.insert(eligible.module.to_string(), definition);
                }
                definitions.get(eligible.module).cloned()
            } else {
                None
            };
            let scopes =
                grant_key_delivery_scopes(&eligible, definition.as_ref()).map_err(|_| {
                    GrantKeyCreationError::DefinitionMissing {
                        module: eligible.module.to_string(),
                    }
                })?;

            for scope in scopes {
                if root_key_id.is_none() {
                    root_key_id = Some(
                        key_agreement_root_key_id_for_document(
                            &params.owner_did,
                            &params.owner_document,
                            AgentIdentityError::module_agreement,
                            AgentIdentityError::module_x25519,
                        )
                        .map_err(GrantKeyCreationError::KeyManager)?,
                    );
                }
                let root_key_id = root_key_id
                    .as_deref()
                    .expect("root key is resolved for an eligible scope");
                let payload = self.build_payload(root_key_id, &grant.id, &scope).await?;
                records.push(
                    self.create_record(
                        &params.owner_did,
                        &params.grantee_did,
                        grant,
                        &target,
                        &payload,
                        now,
                    )
                    .await?,
                );
            }
        }
        Ok(records)
    }

    async fn build_payload(
        &self,
        root_key_id: &str,
        grant_id: &str,
        scope: &dwn_rs_core::permissions::grant_key_coverage::GrantedScope,
    ) -> Result<GrantKeyPayload, GrantKeyCreationError> {
        let module_path = scope
            .module_path
            .as_deref()
            .filter(|module_path| !module_path.is_empty());
        let mut derivation_path = vec!["modulePath".to_string(), scope.module.clone()];
        if let Some(module_path) = module_path {
            derivation_path.extend(module_path.split('/').map(ToString::to_string));
        }
        let private_key_jwk = self
            .key_manager
            .derive_private_jwk(root_key_id, derivation_path.clone())
            .await
            .map_err(GrantKeyCreationError::KeyManager)?;
        let public_key_jwk = private_key_jwk.to_public();
        let key_id = public_key_jwk.thumbprint().map_err(|error| {
            GrantKeyCreationError::KeyManager(AgentIdentityError::key_manager(error.to_string()))
        })?;
        Ok(GrantKeyPayload {
            grant_id: grant_id.to_string(),
            scope: PayloadScope {
                scheme: "modulePath".to_string(),
                module: scope.module.clone(),
                module_path: module_path.map(str::to_string),
            },
            key_material: KeyMaterial {
                algorithm: KEY_AGREEMENT_ALGORITHM.to_string(),
                derivation_scheme: "modulePath".to_string(),
                key_id,
                derivation_path,
                public_key_jwk,
                private_key_jwk,
            },
        })
    }

    async fn local_module_definition(
        &self,
        owner_did: &str,
        module: &str,
        now: DateTime<Utc>,
    ) -> Result<dwn_rs_core::modules::Definition, GrantKeyCreationError> {
        let descriptor = ModulesQueryDescriptor {
            message_timestamp: now,
            filter: Some(QueryFilter {
                module: Some(module.to_string()),
                recipient: None,
            }),
            permission_grant_id: None,
        };
        let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
        let signature = self
            .signer
            .sign(owner_did, payload)
            .await
            .map_err(GrantKeyCreationError::Sign)?;
        let descriptor_value = serde_json::to_value(&descriptor)
            .map_err(|error| GrantKeyCreationError::InvalidRecord(error.to_string()))?;
        let message = json!({
            "descriptor": descriptor_value,
            "authorization": { "signature": signature },
        });
        let response = self
            .processor
            .process(owner_did, message, None)
            .await
            .map_err(GrantKeyCreationError::Backend)?;
        if response.status.code != 200 {
            return Err(GrantKeyCreationError::DefinitionMissing {
                module: module.to_string(),
            });
        }
        let definition =
            match response.reply {
                Reply::ModulesQuery(query) => query
                    .entries
                    .unwrap_or_default()
                    .into_iter()
                    .find_map(|message| match &message.descriptor {
                        Descriptor::Modules(modules) => match modules.as_ref() {
                            dwn_rs_core::descriptors::modules::Modules::Configure(configure) => {
                                (configure.definition.module == module)
                                    .then(|| configure.definition.clone())
                            }
                            _ => None,
                        },
                        _ => None,
                    }),
                _ => None,
            };
        definition.ok_or_else(|| GrantKeyCreationError::DefinitionMissing {
            module: module.to_string(),
        })
    }

    async fn create_record(
        &self,
        owner_did: &str,
        grantee_did: &str,
        grant: &PermissionGrant,
        target: &DeliveryTarget,
        payload: &GrantKeyPayload,
        now: DateTime<Utc>,
    ) -> Result<DataEncodedRecord, GrantKeyCreationError> {
        let payload_bytes = serde_json::to_vec(payload)
            .map_err(|error| GrantKeyCreationError::InvalidRecord(error.to_string()))?;
        let (module_path, schema, recipient) = target.delivery();
        let source = RecipientKeySource {
            key: RecordEncryptionKey {
                key_id: recipient.key_id.clone(),
                public_key: recipient.public_key.clone(),
            },
        };
        let encrypted = encrypt_record(&source, ENCRYPTION_MODULE_URI, module_path, &payload_bytes)
            .await
            .map_err(GrantKeyCreationError::from)?;
        let (data, encryption) = match target {
            DeliveryTarget::Encrypted { .. } => (encrypted.data, Some(encrypted.encryption)),
            DeliveryTarget::Wrapped { .. } => {
                let entry = encrypted
                    .encryption
                    .key_encryption
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        GrantKeyCreationError::InvalidRecord(
                            "wrapped grant-key envelope has no key encryption entry".to_string(),
                        )
                    })?;
                let (algorithm, key_id, ephemeral_public_key, encrypted_key) = match entry {
                    dwn_rs_core::encryption::KeyEncryption::ModulePath {
                        algorithm,
                        key_id,
                        ephemeral_public_key,
                        encrypted_key,
                    } => (algorithm, key_id, ephemeral_public_key, encrypted_key),
                    _ => {
                        return Err(GrantKeyCreationError::InvalidRecord(
                            "wrapped grant-key envelope must use modulePath key encryption"
                                .to_string(),
                        ))
                    }
                };
                let envelope = WrappedGrantKeyEnvelope {
                    format: WRAPPED_GRANT_KEY_FORMAT.to_string(),
                    key_encryption: WrappedGrantKeyKeyEncryption {
                        algorithm,
                        key_id,
                        ephemeral_public_key,
                        encrypted_key,
                    },
                    content_encryption: WrappedGrantKeyContentEncryption {
                        algorithm: encrypted.encryption.algorithm,
                        initialization_vector: encrypted.encryption.initialization_vector,
                    },
                    ciphertext: base64url.encode(&encrypted.data),
                };
                let bytes = serde_json::to_vec(&envelope)
                    .map_err(|error| GrantKeyCreationError::InvalidRecord(error.to_string()))?;
                (bytes, None)
            }
        };

        let descriptor = WriteDescriptor {
            module: ENCRYPTION_MODULE_URI.to_string(),
            module_path: module_path.to_string(),
            recipient: Some(grantee_did.to_string()),
            schema: Some(schema.to_string()),
            tags: Some(grant_key_record_tags(grant, payload)),
            parent_id: None,
            data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
            data_size: data.len() as u64,
            date_created: now,
            message_timestamp: now,
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let record_id =
            entry_id(owner_did, &descriptor).map_err(GrantKeyCreationError::InvalidRecord)?;
        let context_id = record_id.clone();
        let encryption_cid = encryption
            .as_ref()
            .map(generate_cid_from_serialized)
            .transpose()
            .map_err(|error| GrantKeyCreationError::InvalidRecord(error.to_string()))?
            .map(|cid| cid.to_string());
        let signing_payload = StoreSigningPayload::records_write(
            descriptor.cid().to_string(),
            record_id.clone(),
            context_id.clone(),
            encryption_cid,
        );
        let signature = self
            .signer
            .sign(owner_did, signing_payload)
            .await
            .map_err(GrantKeyCreationError::Sign)?;
        let fields = WriteFields {
            authorization: Authorization {
                signature,
                ..Default::default()
            },
            record_id: Some(record_id.clone()),
            context_id: Some(context_id),
            encryption,
            attestation: None,
            encoded_data: None,
        };
        let message = Message::new(
            Descriptor::Records(Box::new(dwn_rs_core::descriptors::Records::Write(
                Box::new(descriptor),
            ))),
            Fields::Write(fields),
        )
        .map_err(|error| GrantKeyCreationError::InvalidRecord(error.to_string()))?;
        let mut message_value = serde_json::to_value(&message)
            .map_err(|error| GrantKeyCreationError::InvalidRecord(error.to_string()))?;
        let encoded_data = base64url.encode(&data);
        let response = self
            .processor
            .process(owner_did, message_value.clone(), Some(data))
            .await
            .map_err(GrantKeyCreationError::Backend)?;
        if response.status.code != 202 && response.status.code != 409 {
            return Err(GrantKeyCreationError::WriteRejected {
                code: response.status.code,
                detail: response.status.detail,
            });
        }
        message_value["encodedData"] = Value::String(encoded_data);
        Ok(DataEncodedRecord {
            record_id,
            message: message_value,
        })
    }
}

#[derive(Clone)]
struct RecipientPublic {
    key_id: String,
    public_key: JWK,
}

enum DeliveryTarget {
    Encrypted(RecipientPublic),
    Wrapped(RecipientPublic),
}

impl DeliveryTarget {
    fn delivery(&self) -> (&'static str, &'static str, &RecipientPublic) {
        match self {
            Self::Encrypted(key) => (
                ENCRYPTION_MODULE_GRANT_KEY_PATH,
                GRANT_KEY_PAYLOAD_SCHEMA_URI,
                key,
            ),
            Self::Wrapped(key) => (
                ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
                WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI,
                key,
            ),
        }
    }
}

struct RecipientKeySource {
    key: RecordEncryptionKey,
}

impl RecordKeySource for RecipientKeySource {
    fn encryption_key<'a>(
        &'a self,
        _module: &'a str,
        _module_path: &'a str,
    ) -> RecordKeyFuture<'a, RecordEncryptionKey> {
        let key = self.key.clone();
        Box::pin(async move { Ok(key) })
    }

    fn decryption_keys<'a>(
        &'a self,
        _module: &'a str,
        _module_path: &'a str,
    ) -> RecordKeyFuture<'a, Vec<RecordDecryptionKey>> {
        Box::pin(async move {
            Err(AgentIdentityError::key_manager(
                "grant-key creation does not decrypt",
            ))
        })
    }
}

fn resolve_delivery_target(
    grantee_root_key: &GranteeRootKey,
) -> Result<DeliveryTarget, GrantKeyCreationError> {
    match grantee_root_key {
        GranteeRootKey::PrivateKey(root_private) => {
            let params = okp_params(root_private).map_err(GrantKeyCreationError::KeyManager)?;
            if params.curve != "X25519" {
                return Err(GrantKeyCreationError::KeyManager(
                    AgentIdentityError::invalid_key_material(
                        "grantee root private key must be X25519",
                    ),
                ));
            }
            let private_key = params.private_key.as_ref().ok_or_else(|| {
                GrantKeyCreationError::KeyManager(AgentIdentityError::invalid_key_material(
                    "grantee root private JWK is missing private key material",
                ))
            })?;
            let root_bytes = fixed_32(&private_key.0).map_err(GrantKeyCreationError::KeyManager)?;
            let derived_bytes = derive_private_key_bytes(
                &root_bytes,
                &[
                    "modulePath",
                    ENCRYPTION_MODULE_URI,
                    ENCRYPTION_MODULE_GRANT_KEY_PATH,
                ],
            )
            .map_err(|error| GrantKeyCreationError::Encryption(error.to_string()))?;
            let derived_private = x25519_private_jwk(
                fixed_32(&derived_bytes).map_err(GrantKeyCreationError::KeyManager)?,
            );
            let public_key = derived_private.to_public();
            let key_id = public_key.thumbprint().map_err(|error| {
                GrantKeyCreationError::KeyManager(AgentIdentityError::key_manager(
                    error.to_string(),
                ))
            })?;
            Ok(DeliveryTarget::Encrypted(RecipientPublic {
                key_id,
                public_key,
            }))
        }
        GranteeRootKey::PublicKey(root_public) => {
            if !root_public.is_public() {
                return Err(GrantKeyCreationError::KeyManager(
                    AgentIdentityError::invalid_key_material(
                        "grantee root public key must not contain private key material",
                    ),
                ));
            }
            x25519_public_bytes(root_public).map_err(GrantKeyCreationError::KeyManager)?;
            let public_key = root_public.to_public();
            let key_id = public_key.thumbprint().map_err(|error| {
                GrantKeyCreationError::KeyManager(AgentIdentityError::key_manager(
                    error.to_string(),
                ))
            })?;
            Ok(DeliveryTarget::Wrapped(RecipientPublic {
                key_id,
                public_key,
            }))
        }
    }
}

fn grant_key_record_tags(grant: &PermissionGrant, payload: &GrantKeyPayload) -> MapValue {
    let mut tags = MapValue::new();
    tags.insert("grantId".to_string(), DwnValue::String(grant.id.clone()));
    tags.insert(
        "module".to_string(),
        DwnValue::String(payload.scope.module.clone()),
    );
    if let Some(module_path) = &payload.scope.module_path {
        tags.insert(
            "modulePath".to_string(),
            DwnValue::String(module_path.clone()),
        );
    }
    tags.insert(
        "keyId".to_string(),
        DwnValue::String(payload.key_material.key_id.clone()),
    );
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::MemoryKeyManager;
    use dwn_rs_core::auth::Jws;
    use dwn_rs_core::permissions::grant_key_coverage::GrantedScope;
    use dwn_rs_core::permissions::{PermissionScope, RecordsMethod, RecordsScope};
    use dwn_rs_core::Response;

    struct NoopBackend;

    impl StoreDwnProcessor for NoopBackend {
        fn process<'a>(
            &'a self,
            _tenant: &'a str,
            _message: Value,
            _data: Option<Vec<u8>>,
        ) -> crate::stores::StoreFuture<'a, Result<Response<Reply>, StoreError>> {
            Box::pin(async move { unreachable!("not called in payload unit test") })
        }
    }

    impl StoreDwnSigner for NoopBackend {
        fn sign<'a>(
            &'a self,
            _tenant: &'a str,
            _payload: StoreSigningPayload,
        ) -> crate::stores::StoreFuture<'a, Result<Jws, StoreError>> {
            Box::pin(async move { unreachable!("not called in payload unit test") })
        }
    }

    #[test]
    fn public_grantee_root_key_with_private_members_is_rejected() {
        let private_key = crate::agent::x25519_private_jwk([7; 32]);
        let error = resolve_delivery_target(&GranteeRootKey::PublicKey(private_key))
            .err()
            .expect("private JWK must not be accepted as a public root key");
        assert_eq!(error.code(), "AgentIdentityInvalidKeyMaterial");
        assert!(matches!(
            error,
            GrantKeyCreationError::KeyManager(AgentIdentityError::InvalidKeyMaterial { .. })
        ));
    }

    #[tokio::test]
    async fn empty_module_path_is_omitted_from_payload_and_tags() {
        let root_key_id = "did:example:owner#enc".to_string();
        let key_manager = Arc::new(MemoryKeyManager::default());
        let mut owner_key = crate::agent::x25519_private_jwk([11; 32]);
        owner_key.key_id = Some(root_key_id.clone());
        key_manager
            .import_private_jwk(owner_key)
            .await
            .expect("import owner key");
        let api = GrantKeyApi::new(
            Arc::new(NoopBackend) as Arc<dyn StoreDwnProcessor>,
            Arc::new(NoopBackend) as Arc<dyn StoreDwnSigner>,
            key_manager,
        );
        let payload = api
            .build_payload(
                &root_key_id,
                "grant-1",
                &GrantedScope {
                    module: "http://example.com/threads".to_string(),
                    module_path: Some(String::new()),
                },
            )
            .await
            .expect("payload");
        assert_eq!(payload.scope.module_path, None);
        assert_eq!(
            payload.key_material.derivation_path,
            vec![
                "modulePath".to_string(),
                "http://example.com/threads".to_string()
            ]
        );
        let serialized = serde_json::to_value(&payload).expect("payload json");
        assert!(serialized["scope"].get("modulePath").is_none());

        let grant = PermissionGrant {
            id: "grant-1".to_string(),
            grantor: "did:example:owner".to_string(),
            grantee: "did:example:grantee".to_string(),
            date_granted: Utc::now(),
            date_expires: Utc::now(),
            delegated: None,
            scope: PermissionScope::Records(RecordsScope {
                module: "http://example.com/threads".to_string(),
                method: RecordsMethod::Read,
                selector: None,
            }),
            conditions: None,
            description: None,
            request_id: None,
            connect_session: None,
        };
        let tags = grant_key_record_tags(&grant, &payload);
        assert!(!tags.contains_key("modulePath"), "{tags:?}");
    }
}

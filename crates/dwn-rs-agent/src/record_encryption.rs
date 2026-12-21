//! Shared record payload encryption with a pluggable key source.
//!
//! `encrypt_record` and `decrypt_record` own the content-encryption and
//! key-agreement mechanics; a [`RecordKeySource`] supplies the recipient
//! public key for encryption and candidate private keys for decryption.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dwn_rs_core::encryption::{
    DerivationScheme, EncryptionEnvelope, EncryptionError, EncryptionInput, KeyAgreementAlgorithm,
    KeyEncryptionInput,
};
use ssi_jwk::JWK;

use crate::agent::{AgentIdentityError, AgentKeyManager};

/// A public key and its key id that a record payload is encrypted to.
#[derive(Clone)]
pub struct RecordEncryptionKey {
    /// Key id placed on the envelope's `keyEncryption` entry.
    pub key_id: String,
    /// Recipient public key the content encryption key is wrapped to.
    pub public_key: JWK,
}

impl fmt::Debug for RecordEncryptionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordEncryptionKey")
            .field("key_id", &self.key_id)
            .field("public_key", &self.public_key.to_public())
            .finish()
    }
}

/// A private key candidate for decrypting a record payload.
#[derive(Clone)]
pub struct RecordDecryptionKey {
    /// Key id the envelope's `keyEncryption` entry must carry.
    pub key_id: String,
    /// Recipient private key the content encryption key is unwrapped with.
    pub private_key: JWK,
}

impl fmt::Debug for RecordDecryptionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordDecryptionKey")
            .field("key_id", &self.key_id)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Ciphertext plus the envelope that describes it.
#[derive(Clone)]
pub struct EncryptedPayload {
    /// Ciphertext bytes.
    pub data: Vec<u8>,
    /// Encryption envelope.
    pub encryption: EncryptionEnvelope,
}

impl fmt::Debug for EncryptedPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedPayload")
            .field("ciphertext_len", &self.data.len())
            .field("encryption", &self.encryption)
            .finish()
    }
}

/// Future returned by a [`RecordKeySource`] lookup.
pub type RecordKeyFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, AgentIdentityError>> + Send + 'a>>;

/// Future returned by [`encrypt_record`] and [`decrypt_record`].
pub type RecordEncryptionFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, RecordEncryptionError>> + Send + 'a>>;

/// Supplies the key(s) for one module/modulePath record payload.
pub trait RecordKeySource: Send + Sync {
    /// Public key and its key id the payload is encrypted to for this scope.
    fn encryption_key<'a>(
        &'a self,
        module: &'a str,
        module_path: &'a str,
    ) -> RecordKeyFuture<'a, RecordEncryptionKey>;

    /// Private JWK candidates to decrypt with for `module`/`module_path`.
    ///
    /// `key_id` is the RFC 8037 thumbprint of the public half of the key
    /// derived to the *target record's* full module path — the id the
    /// envelope's `keyEncryption` entry carries. A source covering the scope
    /// with a key derived at a different path (a delegate's delivered grant
    /// key) derives down the remaining path before returning the candidate;
    /// it does not return the delivered payload's own key id.
    fn decryption_keys<'a>(
        &'a self,
        module: &'a str,
        module_path: &'a str,
    ) -> RecordKeyFuture<'a, Vec<RecordDecryptionKey>>;
}

/// Failure modes shared by record encryption and decryption.
#[derive(Debug, thiserror::Error)]
pub enum RecordEncryptionError {
    /// The key source failed to resolve key material.
    #[error(transparent)]
    KeySource(#[from] AgentIdentityError),
    /// No candidate key matched an envelope `keyEncryption` entry.
    #[error("record encryption envelope has no entry for a known key")]
    NoMatchingKey,
    /// The envelope or ciphertext failed encryption processing.
    #[error(transparent)]
    Decrypt(#[from] EncryptionError),
    /// Random material for the content encryption key or IV failed.
    #[error("random source failed: {0}")]
    Random(#[from] getrandom::Error),
}

/// Encrypts `plaintext` for the scope's recipient key from `source`.
pub fn encrypt_record<'a>(
    source: &'a dyn RecordKeySource,
    module: &'a str,
    module_path: &'a str,
    plaintext: &'a [u8],
) -> RecordEncryptionFuture<'a, EncryptedPayload> {
    Box::pin(async move {
        let recipient = source
            .encryption_key(module, module_path)
            .await
            .map_err(RecordEncryptionError::KeySource)?;
        let mut key = vec![0_u8; 32];
        let mut iv = vec![0_u8; 16];
        getrandom::fill(&mut key)?;
        getrandom::fill(&mut iv)?;

        let encryption = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: key.clone(),
            initialization_vector: iv.clone(),
            key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id: recipient.key_id,
                public_key: recipient.public_key,
            }],
        })?;
        let data = EncryptionEnvelope::ctr_encrypt(&key, &iv, plaintext)?;
        Ok(EncryptedPayload { data, encryption })
    })
}

/// Decrypts `ciphertext` with the first matching key from `source`.
///
/// Each candidate is matched to envelope `keyEncryption` entries by its
/// `keyId` and `modulePath` derivation scheme; entries not named by a
/// candidate, or carrying another derivation scheme, are never tried. Every
/// matching entry is tried in order until one decrypts.
pub fn decrypt_record<'a>(
    source: &'a dyn RecordKeySource,
    module: &'a str,
    module_path: &'a str,
    encryption: &'a EncryptionEnvelope,
    ciphertext: &'a [u8],
) -> RecordEncryptionFuture<'a, Vec<u8>> {
    Box::pin(async move {
        let candidates = source
            .decryption_keys(module, module_path)
            .await
            .map_err(RecordEncryptionError::KeySource)?;
        let mut matched = false;
        let mut last_error = None;
        for candidate in &candidates {
            for (index, entry) in encryption.key_encryption.iter().enumerate() {
                if entry.key_id() != candidate.key_id
                    || entry.derivation_scheme() != DerivationScheme::ModulePath
                {
                    continue;
                }
                matched = true;
                match encryption.decrypt_with_key_encryption(
                    index,
                    &candidate.private_key,
                    ciphertext,
                ) {
                    Ok(plaintext) => return Ok(plaintext),
                    Err(error) => last_error = Some(error),
                }
            }
        }
        if !matched {
            return Err(RecordEncryptionError::NoMatchingKey);
        }
        Err(RecordEncryptionError::Decrypt(last_error.unwrap_or(
            EncryptionError::MissingKeyEncryptionEntry { index: 0 },
        )))
    })
}

/// Owner key source backed by the tenant key-agreement root key.
#[derive(Clone)]
pub struct OwnerModuleKeySource {
    key_manager: Arc<dyn AgentKeyManager>,
    root_key_id: String,
}

impl OwnerModuleKeySource {
    /// Creates an owner source deriving module keys from `root_key_id`.
    pub fn new(key_manager: Arc<dyn AgentKeyManager>, root_key_id: String) -> Self {
        Self {
            key_manager,
            root_key_id,
        }
    }

    /// Owner derivation path for `module` at `module_path`.
    ///
    /// An empty `module_path` contributes no segments; otherwise the path is
    /// split as written, keeping empty segments.
    pub fn derivation_path(module: &str, module_path: &str) -> Vec<String> {
        let mut path = vec!["modulePath".to_string(), module.to_string()];
        if !module_path.is_empty() {
            path.extend(module_path.split('/').map(ToString::to_string));
        }
        path
    }
}

impl RecordKeySource for OwnerModuleKeySource {
    fn encryption_key<'a>(
        &'a self,
        module: &'a str,
        module_path: &'a str,
    ) -> RecordKeyFuture<'a, RecordEncryptionKey> {
        Box::pin(async move {
            let public_key = self
                .key_manager
                .derive_public_jwk(
                    &self.root_key_id,
                    Self::derivation_path(module, module_path),
                )
                .await?;
            let key_id =
                public_key
                    .thumbprint()
                    .map_err(|error| AgentIdentityError::KeyManager {
                        detail: error.to_string(),
                    })?;
            Ok(RecordEncryptionKey { key_id, public_key })
        })
    }

    fn decryption_keys<'a>(
        &'a self,
        module: &'a str,
        module_path: &'a str,
    ) -> RecordKeyFuture<'a, Vec<RecordDecryptionKey>> {
        Box::pin(async move {
            let private_key = self
                .key_manager
                .derive_private_jwk(
                    &self.root_key_id,
                    Self::derivation_path(module, module_path),
                )
                .await?;
            let key_id = private_key.to_public().thumbprint().map_err(|error| {
                AgentIdentityError::KeyManager {
                    detail: error.to_string(),
                }
            })?;
            Ok(vec![RecordDecryptionKey {
                key_id,
                private_key,
            }])
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssi_jwk::JWK;

    const MODULE: &str = "http://example.com/threads";
    const MODULE_PATH: &str = "thread/doc";

    #[derive(Clone, Default)]
    struct RecordingKeyManager {
        paths: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
    }

    impl RecordingKeyManager {
        fn take_path(&self) -> Vec<String> {
            self.paths
                .lock()
                .expect("paths lock")
                .pop()
                .expect("derivation path recorded")
        }
    }

    impl AgentKeyManager for RecordingKeyManager {
        fn import_private_jwk<'a>(
            &'a self,
            _jwk: JWK,
        ) -> crate::agent::AgentIdentityFuture<'a, String> {
            Box::pin(async { Ok("did:example:owner#enc".to_string()) })
        }

        fn export_private_jwk<'a>(
            &'a self,
            _key_uri: &'a str,
        ) -> crate::agent::AgentIdentityFuture<'a, Option<JWK>> {
            Box::pin(async { Ok(None) })
        }

        fn public_jwk<'a>(
            &'a self,
            _key_uri: &'a str,
        ) -> crate::agent::AgentIdentityFuture<'a, Option<JWK>> {
            Box::pin(async { Ok(None) })
        }

        fn derive_private_jwk<'a>(
            &'a self,
            _key_uri: &'a str,
            derivation_path: Vec<String>,
        ) -> crate::agent::AgentIdentityFuture<'a, JWK> {
            self.paths.lock().expect("paths lock").push(derivation_path);
            Box::pin(async { Ok(crate::agent::x25519_private_jwk([5; 32])) })
        }

        fn delete_key<'a>(
            &'a self,
            _key_uri: &'a str,
        ) -> crate::agent::AgentIdentityFuture<'a, bool> {
            Box::pin(async { Ok(false) })
        }
    }

    #[tokio::test]
    async fn owner_source_path_matches_grant_key_payload_path() {
        use dwn_rs_core::encryption::resolution::{GrantKeyPayload, KeyMaterial, PayloadScope};

        let module_path = "thread//doc/";
        let expected = vec![
            "modulePath".to_string(),
            MODULE.to_string(),
            "thread".to_string(),
            String::new(),
            "doc".to_string(),
            String::new(),
        ];
        assert_eq!(
            OwnerModuleKeySource::derivation_path(MODULE, module_path),
            expected
        );
        assert_eq!(
            OwnerModuleKeySource::derivation_path(MODULE, ""),
            vec!["modulePath".to_string(), MODULE.to_string()]
        );

        let manager = RecordingKeyManager::default();
        let source = OwnerModuleKeySource::new(
            Arc::new(manager.clone()),
            "did:example:owner#enc".to_string(),
        );
        let key = source
            .encryption_key(MODULE, module_path)
            .await
            .expect("owner derived key");
        let owner_path = manager.take_path();

        let mut payload_path = vec!["modulePath".to_string(), MODULE.to_string()];
        payload_path.extend(module_path.split('/').map(ToString::to_string));
        let payload = GrantKeyPayload {
            grant_id: "grant-1".to_string(),
            scope: PayloadScope {
                scheme: "modulePath".to_string(),
                module: MODULE.to_string(),
                module_path: Some(module_path.to_string()),
            },
            key_material: KeyMaterial {
                algorithm: "X25519-HKDF-SHA256+A256KW".to_string(),
                derivation_scheme: "modulePath".to_string(),
                key_id: key.key_id.clone(),
                derivation_path: payload_path,
                public_key_jwk: key.public_key.clone(),
                private_key_jwk: crate::agent::x25519_private_jwk([5; 32]),
            },
        };
        assert_eq!(
            owner_path, payload.key_material.derivation_path,
            "owner-derived key and grant-key payload must agree on the derivation path"
        );
    }

    fn keypair(seed: u8) -> (JWK, JWK, String) {
        let private = crate::agent::x25519_private_jwk([seed; 32]);
        let public = private.to_public();
        let key_id = public.thumbprint().expect("thumbprint");
        (private, public, key_id)
    }

    fn envelope(cek: &[u8], iv: &[u8], entries: Vec<(String, JWK)>) -> EncryptionEnvelope {
        let key_encryption_inputs = entries
            .into_iter()
            .map(|(key_id, public_key)| KeyEncryptionInput::ModulePath {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id,
                public_key,
            })
            .collect();
        EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs,
        })
        .expect("envelope")
    }

    struct StaticSource {
        candidates: Vec<RecordDecryptionKey>,
    }

    impl RecordKeySource for StaticSource {
        fn encryption_key<'a>(
            &'a self,
            _module: &'a str,
            _module_path: &'a str,
        ) -> RecordKeyFuture<'a, RecordEncryptionKey> {
            Box::pin(async move {
                Err(AgentIdentityError::KeyManager {
                    detail: "encryption unused in decryption tests".to_string(),
                })
            })
        }

        fn decryption_keys<'a>(
            &'a self,
            _module: &'a str,
            _module_path: &'a str,
        ) -> RecordKeyFuture<'a, Vec<RecordDecryptionKey>> {
            Box::pin(async move { Ok(self.candidates.clone()) })
        }
    }

    #[test]
    fn record_encryption_key_debug_prints_only_public_key() {
        use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};

        let (private, public, key_id) = keypair(3);
        let debug = format!(
            "{:?}",
            RecordEncryptionKey {
                key_id: key_id.clone(),
                public_key: private.clone(),
            }
        );
        assert_eq!(
            debug,
            format!("RecordEncryptionKey {{ key_id: {key_id:?}, public_key: {public:?} }}")
        );
        let value = serde_json::to_value(&private).expect("private JWK json");
        let d = value["d"].as_str().expect("private d");
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(d).expect("decoded d");
        assert!(!debug.contains(d), "base64url private key leaked: {debug}");
        assert!(
            !debug.contains(&format!("{bytes:?}")),
            "raw private key bytes leaked: {debug}"
        );
        assert!(
            !debug.contains(&BASE64_STANDARD.encode(&bytes)),
            "base64 private key leaked: {debug}"
        );
    }

    #[test]
    fn record_decryption_key_debug_redacts_private_key() {
        use base64::prelude::{Engine as _, BASE64_STANDARD};

        let (private, _public, key_id) = keypair(7);
        let debug = format!(
            "{:?}",
            RecordDecryptionKey {
                key_id: key_id.clone(),
                private_key: private.clone(),
            }
        );
        assert!(debug.contains(&key_id), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");

        let value = serde_json::to_value(&private).expect("private JWK json");
        let d = value["d"].as_str().expect("private d");
        let bytes = base64::prelude::BASE64_URL_SAFE_NO_PAD
            .decode(d)
            .expect("decoded d");
        assert!(!debug.contains(d), "base64url private key leaked: {debug}");
        assert!(
            !debug.contains(&format!("{bytes:?}")),
            "raw private key bytes leaked: {debug}"
        );
        assert!(
            !debug.contains(&BASE64_STANDARD.encode(&bytes)),
            "base64 private key leaked: {debug}"
        );
    }

    #[tokio::test]
    async fn decrypt_record_tries_later_matching_entry_after_corrupt_one() {
        let (target_private, target_public, target_id) = keypair(1);
        let (_, other_public, _) = keypair(2);
        let cek = [7_u8; 32];
        let iv = [9_u8; 16];
        let plaintext = b"valid module path entry".to_vec();
        let mut encryption = envelope(&cek, &iv, vec![(target_id.clone(), target_public)]);
        let corrupt_envelope = envelope(&[8_u8; 32], &iv, vec![(target_id.clone(), other_public)]);
        let valid_entry = encryption.key_encryption.remove(0);
        encryption
            .key_encryption
            .push(corrupt_envelope.key_encryption[0].clone());
        encryption.key_encryption.push(valid_entry);
        assert_eq!(encryption.key_encryption[0].key_id(), target_id);
        assert_eq!(encryption.key_encryption[1].key_id(), target_id);

        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, &plaintext).expect("encrypt");
        let source = StaticSource {
            candidates: vec![RecordDecryptionKey {
                key_id: target_id,
                private_key: target_private,
            }],
        };
        let decrypted = decrypt_record(&source, MODULE, MODULE_PATH, &encryption, &ciphertext)
            .await
            .expect("later matching modulePath entry must decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[tokio::test]
    async fn decrypt_record_skips_role_audience_entry_with_same_key_id() {
        let (target_private, target_public, target_id) = keypair(1);
        let cek = [7_u8; 32];
        let iv = [9_u8; 16];
        let plaintext = b"module path payload".to_vec();
        let mut encryption = envelope(&cek, &iv, vec![(target_id.clone(), target_public.clone())]);
        let wrong_cek = [8_u8; 32];
        let role_envelope = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: wrong_cek.to_vec(),
            initialization_vector: iv.to_vec(),
            key_encryption_inputs: vec![KeyEncryptionInput::RoleAudience {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id: target_id.clone(),
                public_key: target_public,
                module: MODULE.to_string(),
                role_path: "member".to_string(),
            }],
        })
        .expect("role audience envelope");
        encryption
            .key_encryption
            .insert(0, role_envelope.key_encryption[0].clone());
        assert_eq!(
            encryption.key_encryption[0].derivation_scheme(),
            DerivationScheme::RoleAudience
        );
        assert_eq!(encryption.key_encryption[0].key_id(), target_id);
        assert_eq!(
            encryption.key_encryption[1].derivation_scheme(),
            DerivationScheme::ModulePath
        );

        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, &plaintext).expect("encrypt");
        let source = StaticSource {
            candidates: vec![RecordDecryptionKey {
                key_id: target_id,
                private_key: target_private,
            }],
        };
        let decrypted = decrypt_record(&source, MODULE, MODULE_PATH, &encryption, &ciphertext)
            .await
            .expect("modulePath entry must not be shadowed by a roleAudience entry");
        assert_eq!(decrypted, plaintext);
    }

    #[tokio::test]
    async fn decrypt_record_selects_matching_entry_by_key_id() {
        let (target_private, target_public, target_id) = keypair(1);
        let (_, other_public, other_id) = keypair(2);
        let cek = [7_u8; 32];
        let iv = [9_u8; 16];
        let plaintext = b"owner payload".to_vec();
        let encryption = envelope(
            &cek,
            &iv,
            vec![(other_id, other_public), (target_id.clone(), target_public)],
        );
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, &plaintext).expect("encrypt");
        let source = StaticSource {
            candidates: vec![RecordDecryptionKey {
                key_id: target_id,
                private_key: target_private,
            }],
        };

        let decrypted = decrypt_record(&source, MODULE, MODULE_PATH, &encryption, &ciphertext)
            .await
            .expect("matching entry at index 1 must decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[tokio::test]
    async fn decrypt_record_returns_no_matching_key_when_envelope_has_no_entry_for_key() {
        let (target_private, _, target_id) = keypair(1);
        let (_, other_public, other_id) = keypair(2);
        let cek = [3_u8; 32];
        let iv = [5_u8; 16];
        let encryption = envelope(&cek, &iv, vec![(other_id, other_public)]);
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, b"payload").expect("encrypt");
        let source = StaticSource {
            candidates: vec![RecordDecryptionKey {
                key_id: target_id,
                private_key: target_private,
            }],
        };

        let error = decrypt_record(&source, MODULE, MODULE_PATH, &encryption, &ciphertext)
            .await
            .expect_err("no envelope entry carries the candidate key id");
        assert!(
            matches!(error, RecordEncryptionError::NoMatchingKey),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn decrypt_record_returns_decrypt_error_when_matching_entry_uses_wrong_key() {
        let (target_private, target_public, target_id) = keypair(1);
        let (_, other_public, other_id) = keypair(2);
        let cek = [11_u8; 32];
        let iv = [13_u8; 16];
        let encryption = envelope(
            &cek,
            &iv,
            vec![(other_id, target_public), (target_id.clone(), other_public)],
        );
        let ciphertext = EncryptionEnvelope::ctr_encrypt(&cek, &iv, b"payload").expect("encrypt");
        let source = StaticSource {
            candidates: vec![RecordDecryptionKey {
                key_id: target_id,
                private_key: target_private,
            }],
        };

        let error = decrypt_record(&source, MODULE, MODULE_PATH, &encryption, &ciphertext)
            .await
            .expect_err("matching entry is wrapped to another key");
        assert!(
            matches!(error, RecordEncryptionError::Decrypt(_)),
            "{error:?}"
        );
    }
}

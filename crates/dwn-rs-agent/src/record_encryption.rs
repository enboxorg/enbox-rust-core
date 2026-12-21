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
    EncryptionEnvelope, EncryptionError, EncryptionInput, KeyAgreementAlgorithm, KeyEncryptionInput,
};
use ssi_jwk::JWK;

use crate::agent::{AgentIdentityError, AgentKeyManager};

/// A public key and its key id that a record payload is encrypted to.
#[derive(Debug, Clone)]
pub struct RecordEncryptionKey {
    /// Key id placed on the envelope's `keyEncryption` entry.
    pub key_id: String,
    /// Recipient public key the content encryption key is wrapped to.
    pub public_key: JWK,
}

/// A private key candidate for decrypting a record payload.
#[derive(Debug, Clone)]
pub struct RecordDecryptionKey {
    /// Key id the envelope's `keyEncryption` entry must carry.
    #[allow(dead_code)]
    pub key_id: String,
    /// Recipient private key the content encryption key is unwrapped with.
    pub private_key: JWK,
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
    /// `key_id` is reserved for selection by envelope `keyId`; owner sources
    /// return the single key derived to the target scope.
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

/// Decrypts `ciphertext` with the first key from `source`.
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
        let candidate = candidates
            .into_iter()
            .next()
            .ok_or(RecordEncryptionError::NoMatchingKey)?;
        encryption
            .decrypt(&candidate.private_key, ciphertext)
            .map_err(RecordEncryptionError::Decrypt)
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
    pub fn derivation_path(module: &str, module_path: &str) -> Vec<String> {
        let mut path = vec!["modulePath".to_string(), module.to_string()];
        path.extend(
            module_path
                .split('/')
                .filter(|segment| !segment.is_empty())
                .map(ToString::to_string),
        );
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

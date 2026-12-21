//! DWN record encryption.
//!
//! Models the current `@enbox/dwn-sdk-js` encryption envelope used by
//! RecordsWrite: A256CTR content encryption (AES-256 in counter mode, 16-byte
//! counter, no AEAD tag) with X25519-HKDF-SHA256+A256KW key agreement. This
//! replaces the legacy JWE General serialization (`protected/iv/tag/recipients`)
//! removed upstream.
//!
//! Primitive implementations live in [`ctr`], [`aes_kw`], [`kdf`], and
//! [`x25519`]; this module owns the wire types and the `EncryptionEnvelope`.
//! The agent encryption-control seal key wrap is modeled separately ([`SealKeyWrap`])
//! because upstream keeps it distinct from `DwnEncryption.keyEncryption`.

pub mod aes_kw;
pub mod control;
pub mod ctr;
pub mod error;
pub mod kdf;
pub mod module;
pub mod resolution;
pub mod x25519;

use std::collections::BTreeMap;

pub use control::{
    is_encryption_control_path, is_reserved_control_namespace, AudienceId, AudiencePayload,
    AudienceScope, ControlKind, ENCRYPTION_AUDIENCE_SCHEMA,
};
pub use error::EncryptionError;
pub use kdf::derive_private_key_bytes;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use serde::{Deserialize, Serialize};
use ssi_jwk::JWK;

use crate::auth::resolver::recipient::RecipientKey;

pub const KEY_AGREEMENT_ALGORITHM: &str = "X25519-HKDF-SHA256+A256KW";
pub const ROLE_AUDIENCE_DERIVATION_SCHEME: &str = "roleAudience";
pub const SEAL_DERIVATION_SCHEME: &str = "seal";
pub const ENCRYPTION_MODULE_URI: &str = "https://identity.foundation/dwn/modules/encryption";
pub const ENCRYPTION_MODULE_GRANT_KEY_PATH: &str = "grantKey";
pub const ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH: &str = "wrappedGrantKey";
/// Format identifier of the plaintext `wrappedGrantKey` envelope.
pub const WRAPPED_GRANT_KEY_FORMAT: &str = "enbox/wrapped-grant-key@1";
/// Reserved virtual module-path root owning the control record paths
/// below. A module definition may never declare it; enforcement lives with
/// the rest of module-definition validation in
/// [`crate::modules::validate_reserved_control_namespace`].
pub const ENCRYPTION_CONTROL_ROOT_PATH: &str = "$encryption";
pub const ENCRYPTION_CONTROL_AUDIENCE_PATH: &str = "$encryption/audience";
pub const ENCRYPTION_CONTROL_DELIVERY_PATH: &str = "$encryption/delivery";

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
pub enum DerivationScheme {
    #[serde(rename = "modulePath")]
    ModulePath,
    #[serde(rename = "roleAudience")]
    RoleAudience,
}

impl DerivationScheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            DerivationScheme::ModulePath => "modulePath",
            DerivationScheme::RoleAudience => "roleAudience",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
pub enum ContentEncryptionAlgorithm {
    #[serde(rename = "A256CTR")]
    A256Ctr,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
pub enum KeyAgreementAlgorithm {
    #[serde(rename = "X25519-HKDF-SHA256+A256KW")]
    X25519HkdfSha256A256Kw,
}

impl KeyAgreementAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyAgreementAlgorithm::X25519HkdfSha256A256Kw => "X25519-HKDF-SHA256+A256KW",
        }
    }
}

/// A single `DwnEncryption.keyEncryption` entry, discriminated by
/// `derivationScheme`. `modulePath` carries no extra fields; `roleAudience`
/// requires both `module` and `rolePath` (enforced structurally).
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(tag = "derivationScheme")]
pub enum KeyEncryption {
    #[serde(rename = "modulePath")]
    ModulePath {
        algorithm: KeyAgreementAlgorithm,
        #[serde(rename = "keyId")]
        key_id: String,
        #[serde(rename = "ephemeralPublicKey")]
        ephemeral_public_key: JWK,
        #[serde(rename = "encryptedKey")]
        encrypted_key: String,
    },
    #[serde(rename = "roleAudience")]
    RoleAudience {
        algorithm: KeyAgreementAlgorithm,
        #[serde(rename = "keyId")]
        key_id: String,
        #[serde(rename = "ephemeralPublicKey")]
        ephemeral_public_key: JWK,
        #[serde(rename = "encryptedKey")]
        encrypted_key: String,
        module: String,
        #[serde(rename = "rolePath")]
        role_path: String,
    },
}

impl KeyEncryption {
    pub fn key_id(&self) -> &str {
        match self {
            KeyEncryption::ModulePath { key_id, .. } => key_id,
            KeyEncryption::RoleAudience { key_id, .. } => key_id,
        }
    }

    pub fn ephemeral_public_key(&self) -> &JWK {
        match self {
            KeyEncryption::ModulePath {
                ephemeral_public_key,
                ..
            } => ephemeral_public_key,
            KeyEncryption::RoleAudience {
                ephemeral_public_key,
                ..
            } => ephemeral_public_key,
        }
    }

    pub fn encrypted_key(&self) -> &str {
        match self {
            KeyEncryption::ModulePath { encrypted_key, .. } => encrypted_key,
            KeyEncryption::RoleAudience { encrypted_key, .. } => encrypted_key,
        }
    }

    pub fn derivation_scheme(&self) -> DerivationScheme {
        match self {
            KeyEncryption::ModulePath { .. } => DerivationScheme::ModulePath,
            KeyEncryption::RoleAudience { .. } => DerivationScheme::RoleAudience,
        }
    }

    pub fn module(&self) -> Option<&str> {
        match self {
            KeyEncryption::ModulePath { .. } => None,
            KeyEncryption::RoleAudience { module, .. } => Some(module),
        }
    }

    pub fn role_path(&self) -> Option<&str> {
        match self {
            KeyEncryption::ModulePath { .. } => None,
            KeyEncryption::RoleAudience { role_path, .. } => Some(role_path),
        }
    }

    pub fn algorithm(&self) -> KeyAgreementAlgorithm {
        match self {
            KeyEncryption::ModulePath { algorithm, .. } => *algorithm,
            KeyEncryption::RoleAudience { algorithm, .. } => *algorithm,
        }
    }
}

/// Encryption envelope for a RecordsWrite, including the CEK, IV, and
/// `keyEncryption` entries.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct EncryptionEnvelope {
    pub algorithm: ContentEncryptionAlgorithm,
    #[serde(rename = "initializationVector")]
    pub initialization_vector: String,
    #[serde(rename = "keyEncryption")]
    pub key_encryption: Vec<KeyEncryption>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct EncryptionInput {
    pub algorithm: Option<ContentEncryptionAlgorithm>,
    pub key: Vec<u8>,
    #[serde(rename = "initializationVector")]
    pub initialization_vector: Vec<u8>,
    #[serde(rename = "keyEncryptionInputs")]
    pub key_encryption_inputs: Vec<KeyEncryptionInput>,
}

pub fn recipient_key_encryption_inputs(
    recipients: &[RecipientKey],
) -> Result<Vec<KeyEncryptionInput>, EncryptionError> {
    Ok(recipients
        .iter()
        .map(|recipient| -> Result<_, EncryptionError> {
            let key_id = recipient.public_key.thumbprint()?;
            Ok((key_id, recipient.public_key.clone()))
        })
        .collect::<Result<BTreeMap<_, _>, EncryptionError>>()?
        .into_iter()
        .map(|(key_id, public_key)| KeyEncryptionInput::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id,
            public_key,
        })
        .collect())
}

/// Builder input for a single `keyEncryption` entry, discriminated by
/// `derivationScheme`. `roleAudience` requires `module`/`rolePath`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(tag = "derivationScheme")]
pub enum KeyEncryptionInput {
    #[serde(rename = "modulePath")]
    ModulePath {
        algorithm: KeyAgreementAlgorithm,
        #[serde(rename = "keyId")]
        key_id: String,
        #[serde(rename = "publicKey")]
        public_key: JWK,
    },
    #[serde(rename = "roleAudience")]
    RoleAudience {
        algorithm: KeyAgreementAlgorithm,
        #[serde(rename = "keyId")]
        key_id: String,
        #[serde(rename = "publicKey")]
        public_key: JWK,
        module: String,
        #[serde(rename = "rolePath")]
        role_path: String,
    },
}

impl KeyEncryptionInput {
    pub fn key_id(&self) -> &str {
        match self {
            KeyEncryptionInput::ModulePath { key_id, .. } => key_id,
            KeyEncryptionInput::RoleAudience { key_id, .. } => key_id,
        }
    }

    pub fn public_key(&self) -> &JWK {
        match self {
            KeyEncryptionInput::ModulePath { public_key, .. } => public_key,
            KeyEncryptionInput::RoleAudience { public_key, .. } => public_key,
        }
    }

    pub fn derivation_scheme(&self) -> DerivationScheme {
        match self {
            KeyEncryptionInput::ModulePath { .. } => DerivationScheme::ModulePath,
            KeyEncryptionInput::RoleAudience { .. } => DerivationScheme::RoleAudience,
        }
    }

    pub fn module(&self) -> Option<&str> {
        match self {
            KeyEncryptionInput::ModulePath { .. } => None,
            KeyEncryptionInput::RoleAudience { module, .. } => Some(module),
        }
    }

    pub fn role_path(&self) -> Option<&str> {
        match self {
            KeyEncryptionInput::ModulePath { .. } => None,
            KeyEncryptionInput::RoleAudience { role_path, .. } => Some(role_path),
        }
    }

    pub fn algorithm(&self) -> KeyAgreementAlgorithm {
        match self {
            KeyEncryptionInput::ModulePath { algorithm, .. } => *algorithm,
            KeyEncryptionInput::RoleAudience { algorithm, .. } => *algorithm,
        }
    }
}

/// Plaintext envelope stored as the data of a `wrappedGrantKey` delivery.
///
/// The inner `keyEncryption` entry omits `derivationScheme`; unwrapping uses
/// the modulePath derivation info bound to the grantee root key's thumbprint.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct WrappedGrantKeyEnvelope {
    pub format: String,
    #[serde(rename = "keyEncryption")]
    pub key_encryption: WrappedGrantKeyKeyEncryption,
    #[serde(rename = "contentEncryption")]
    pub content_encryption: WrappedGrantKeyContentEncryption,
    pub ciphertext: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct WrappedGrantKeyKeyEncryption {
    pub algorithm: KeyAgreementAlgorithm,
    #[serde(rename = "keyId")]
    pub key_id: String,
    #[serde(rename = "ephemeralPublicKey")]
    pub ephemeral_public_key: JWK,
    #[serde(rename = "encryptedKey")]
    pub encrypted_key: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct WrappedGrantKeyContentEncryption {
    pub algorithm: ContentEncryptionAlgorithm,
    #[serde(rename = "initializationVector")]
    pub initialization_vector: String,
}

/// Agent encryption-control seal key wrap. This is a separate type from
/// `DwnEncryption.keyEncryption`; its KEK derivation binds module,
/// rolePath, contextId, and audienceKeyId, not a `keyId`.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(tag = "derivationScheme")]
pub enum SealKeyWrap {
    #[serde(rename = "seal")]
    Seal {
        algorithm: KeyAgreementAlgorithm,
        #[serde(rename = "keyId")]
        key_id: String,
        #[serde(rename = "ephemeralPublicKey")]
        ephemeral_public_key: JWK,
        #[serde(rename = "encryptedKey")]
        encrypted_key: String,
    },
}

impl SealKeyWrap {
    pub fn algorithm(&self) -> KeyAgreementAlgorithm {
        match self {
            SealKeyWrap::Seal { algorithm, .. } => *algorithm,
        }
    }

    pub fn key_id(&self) -> &str {
        match self {
            SealKeyWrap::Seal { key_id, .. } => key_id,
        }
    }

    pub fn ephemeral_public_key(&self) -> &JWK {
        match self {
            SealKeyWrap::Seal {
                ephemeral_public_key,
                ..
            } => ephemeral_public_key,
        }
    }

    pub fn encrypted_key(&self) -> &str {
        match self {
            SealKeyWrap::Seal { encrypted_key, .. } => encrypted_key,
        }
    }
}

/// Inputs required to build a seal wrap (`SealKeyWrapInput` upstream).
pub struct SealKeyWrapInput<'a> {
    pub algorithm: KeyAgreementAlgorithm,
    pub key_id: String,
    pub public_key: JWK,
    pub module: &'a str,
    pub role_path: &'a str,
    pub context_id: &'a str,
    pub audience_key_id: &'a str,
}

impl EncryptionEnvelope {
    /// Builds an encryption envelope, mirroring
    /// `Encryption.buildEncryptionProperty` including its parameter
    /// validation (CEK length, IV length, non-empty key-encryption inputs).
    pub fn build_encryption(input: &EncryptionInput) -> Result<Self, EncryptionError> {
        let algorithm = input
            .algorithm
            .unwrap_or(ContentEncryptionAlgorithm::A256Ctr);
        validate_content_encryption_algorithm(algorithm)?;
        if input.key.len() != 32 {
            return Err(EncryptionError::InvalidContentEncryptionKeyLength {
                found: input.key.len(),
            });
        }
        if input.initialization_vector.len() != 16 {
            return Err(EncryptionError::InvalidInitializationVectorLength {
                found: input.initialization_vector.len(),
            });
        }
        if input.key_encryption_inputs.is_empty() {
            return Err(EncryptionError::EmptyKeyEncryptionInputs);
        }

        let mut key_encryption = Vec::with_capacity(input.key_encryption_inputs.len());
        for key_input in &input.key_encryption_inputs {
            let algorithm = key_input.algorithm();
            validate_key_agreement_algorithm(algorithm)?;

            let ephemeral_secret = x25519_dalek::StaticSecret::random();
            let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_secret);
            let wrapped_key = x25519_hkdf_a256kw_wrap(
                &ephemeral_secret.to_bytes(),
                &x25519::public_key_bytes(key_input.public_key())?,
                key_input.key_id(),
                key_input.derivation_scheme(),
                key_input.module(),
                key_input.role_path(),
                &input.key,
            )?;

            key_encryption.push(match key_input {
                KeyEncryptionInput::ModulePath { .. } => KeyEncryption::ModulePath {
                    algorithm,
                    key_id: key_input.key_id().to_string(),
                    ephemeral_public_key: x25519::public_jwk(ephemeral_public.as_bytes()),
                    encrypted_key: base64url.encode(wrapped_key),
                },
                KeyEncryptionInput::RoleAudience {
                    module, role_path, ..
                } => KeyEncryption::RoleAudience {
                    algorithm,
                    key_id: key_input.key_id().to_string(),
                    ephemeral_public_key: x25519::public_jwk(ephemeral_public.as_bytes()),
                    encrypted_key: base64url.encode(wrapped_key),
                    module: module.clone(),
                    role_path: role_path.clone(),
                },
            });
        }

        Ok(Self {
            algorithm,
            initialization_vector: base64url.encode(&input.initialization_vector),
            key_encryption,
        })
    }

    /// Validates the decrypted semantics of an inbound encryption envelope.
    ///
    /// JSON Schema only constrains `initializationVector` to be base64url; this
    /// check decodes it and requires exactly 16 bytes (A256CTR counter block),
    /// then validates every `keyEncryption` entry's key-agreement algorithm and
    /// ephemeral public key.
    pub fn validate(&self) -> Result<(), EncryptionError> {
        let initialization_vector =
            decode_base64url(&self.initialization_vector, "initializationVector")?;
        if initialization_vector.len() != 16 {
            return Err(EncryptionError::InvalidInitializationVectorLength {
                found: initialization_vector.len(),
            });
        }

        for entry in &self.key_encryption {
            validate_key_agreement_algorithm(entry.algorithm())?;
            x25519::validate_public_key(entry.ephemeral_public_key())?;
        }
        Ok(())
    }

    pub fn decrypt(
        &self,
        recipient_private_jwk: &JWK,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        self.decrypt_with_key_encryption(0, recipient_private_jwk, ciphertext)
    }

    pub fn decrypt_with_key_encryption(
        &self,
        key_encryption_index: usize,
        recipient_private_jwk: &JWK,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        let cek =
            self.unwrap_cek_with_key_encryption(key_encryption_index, recipient_private_jwk)?;
        ctr::decrypt(
            &cek,
            &decode_base64url(&self.initialization_vector, "initializationVector")?,
            ciphertext,
        )
    }

    /// Unwraps the content encryption key using whichever `keyEncryption`
    /// entry belongs to `recipient_private_jwk`.
    ///
    /// Entries are addressed by the RFC 8037 thumbprint of the recipient's
    /// public key, matching how upstream locates a reader's entry. An envelope
    /// wrapped for several recipients is therefore readable by each of them.
    /// When no entry carries a matching `keyId` — an envelope whose entries are
    /// keyed by something other than a recipient thumbprint — every entry is
    /// tried in turn; AES-KW's integrity check gates acceptance, so a
    /// non-matching entry fails rather than yielding a wrong key.
    pub fn unwrap_cek(&self, recipient_private_jwk: &JWK) -> Result<Vec<u8>, EncryptionError> {
        if let Some(index) = self.key_encryption_index_for(recipient_private_jwk) {
            return self.unwrap_cek_with_key_encryption(index, recipient_private_jwk);
        }

        let mut last_error = None;
        for index in 0..self.key_encryption.len() {
            match self.unwrap_cek_with_key_encryption(index, recipient_private_jwk) {
                Ok(cek) => return Ok(cek),
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or(EncryptionError::MissingKeyEncryptionEntry { index: 0 }))
    }

    /// Index of the entry whose `keyId` is the thumbprint of this key's public
    /// half, if any.
    fn key_encryption_index_for(&self, recipient_private_jwk: &JWK) -> Option<usize> {
        let thumbprint = recipient_private_jwk.to_public().thumbprint().ok()?;
        self.key_encryption
            .iter()
            .position(|entry| entry.key_id() == thumbprint)
    }

    pub fn unwrap_cek_with_key_encryption(
        &self,
        key_encryption_index: usize,
        recipient_private_jwk: &JWK,
    ) -> Result<Vec<u8>, EncryptionError> {
        let key_encryption = self.key_encryption.get(key_encryption_index).ok_or(
            EncryptionError::MissingKeyEncryptionEntry {
                index: key_encryption_index,
            },
        )?;
        let encrypted_key = decode_base64url(key_encryption.encrypted_key(), "encryptedKey")?;
        x25519_hkdf_a256kw_unwrap(
            &x25519::private_key_bytes(recipient_private_jwk)?,
            &x25519::public_key_bytes(key_encryption.ephemeral_public_key())?,
            key_encryption.key_id(),
            key_encryption.derivation_scheme(),
            key_encryption.module(),
            key_encryption.role_path(),
            &encrypted_key,
        )
    }

    pub fn ctr_encrypt(
        key: &[u8],
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        ctr::encrypt(key, iv, plaintext)
    }

    pub fn ctr_decrypt(
        key: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        ctr::decrypt(key, iv, ciphertext)
    }
}

/// Wraps a CEK for a RecordsWrite `keyEncryption` entry using the
/// X25519-HKDF-SHA256+A256KW key agreement.
pub fn x25519_hkdf_a256kw_wrap(
    ephemeral_private_key: &[u8; 32],
    recipient_public_key: &[u8; 32],
    key_id: &str,
    derivation_scheme: DerivationScheme,
    module: Option<&str>,
    role_path: Option<&str>,
    cek: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    if cek.len() != 32 {
        return Err(EncryptionError::InvalidContentEncryptionKeyLength { found: cek.len() });
    }
    let shared_secret = x25519::shared_secret(ephemeral_private_key, recipient_public_key)?;
    let kek = kdf::a256kw_kek(&shared_secret, key_id, derivation_scheme, module, role_path)?;
    aes_kw::wrap(&kek, cek)
}

/// Unwraps a CEK from a RecordsWrite `keyEncryption` entry.
pub fn x25519_hkdf_a256kw_unwrap(
    recipient_private_key: &[u8; 32],
    ephemeral_public_key: &[u8; 32],
    key_id: &str,
    derivation_scheme: DerivationScheme,
    module: Option<&str>,
    role_path: Option<&str>,
    wrapped_key: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    let shared_secret = x25519::shared_secret(recipient_private_key, ephemeral_public_key)?;
    let kek = kdf::a256kw_kek(&shared_secret, key_id, derivation_scheme, module, role_path)?;
    aes_kw::unwrap(&kek, wrapped_key)
}

/// Seals a private key (seal key wrap). The KEK derivation binds module,
/// rolePath, contextId, and audienceKeyId.
pub fn seal_wrap(
    input: &SealKeyWrapInput<'_>,
    private_key_bytes: &[u8],
) -> Result<SealKeyWrap, EncryptionError> {
    let ephemeral_secret = x25519_dalek::StaticSecret::random();
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_secret);
    let shared_secret = x25519::shared_secret(
        &ephemeral_secret.to_bytes(),
        &x25519::public_key_bytes(&input.public_key)?,
    )?;
    let kek = kdf::seal_kek(
        &shared_secret,
        input.module,
        input.role_path,
        input.context_id,
        input.audience_key_id,
    )?;
    let wrapped = aes_kw::wrap(&kek, private_key_bytes)?;

    Ok(SealKeyWrap::Seal {
        algorithm: input.algorithm,
        key_id: input.key_id.clone(),
        ephemeral_public_key: x25519::public_jwk(ephemeral_public.as_bytes()),
        encrypted_key: base64url.encode(wrapped),
    })
}

/// Opens a seal key wrap given the audience private key and the seal context.
pub fn seal_unwrap(
    recipient_private_key: &[u8; 32],
    seal: &SealKeyWrap,
    module: &str,
    role_path: &str,
    context_id: &str,
    audience_key_id: &str,
) -> Result<Vec<u8>, EncryptionError> {
    let shared_secret = x25519::shared_secret(
        recipient_private_key,
        &x25519::public_key_bytes(seal.ephemeral_public_key())?,
    )?;
    let kek = kdf::seal_kek(
        &shared_secret,
        module,
        role_path,
        context_id,
        audience_key_id,
    )?;
    let encrypted_key = decode_base64url(seal.encrypted_key(), "encryptedKey")?;
    aes_kw::unwrap(&kek, &encrypted_key)
}

fn decode_base64url(value: &str, label: &str) -> Result<Vec<u8>, EncryptionError> {
    base64url
        .decode(value)
        .map_err(|err| EncryptionError::InvalidBase64Url {
            label: label.to_string(),
            error: err.to_string(),
        })
}

fn validate_content_encryption_algorithm(
    algorithm: ContentEncryptionAlgorithm,
) -> Result<(), EncryptionError> {
    match algorithm {
        ContentEncryptionAlgorithm::A256Ctr => Ok(()),
    }
}

fn validate_key_agreement_algorithm(
    algorithm: KeyAgreementAlgorithm,
) -> Result<(), EncryptionError> {
    match algorithm {
        KeyAgreementAlgorithm::X25519HkdfSha256A256Kw => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_grant_key_envelope_round_trips_against_schema() {
        let envelope = WrappedGrantKeyEnvelope {
            format: WRAPPED_GRANT_KEY_FORMAT.to_string(),
            key_encryption: WrappedGrantKeyKeyEncryption {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id: "Xf7dO2vUf2-ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI".to_string(),
                ephemeral_public_key: x25519::public_jwk(&[9; 32]),
                encrypted_key: base64url.encode([1; 24]),
            },
            content_encryption: WrappedGrantKeyContentEncryption {
                algorithm: ContentEncryptionAlgorithm::A256Ctr,
                initialization_vector: base64url.encode([2; 16]),
            },
            ciphertext: base64url.encode(b"ciphertext"),
        };
        let value = serde_json::to_value(&envelope).expect("serialize envelope");
        assert!(
            value["keyEncryption"].get("derivationScheme").is_none(),
            "wrapped keyEncryption must omit derivationScheme"
        );
        crate::validation::validate_against_schema(
            crate::encryption::module::WRAPPED_GRANT_KEY_ENVELOPE_SCHEMA_URI,
            &value,
        )
        .expect("wrapped envelope schema");
        let back: WrappedGrantKeyEnvelope =
            serde_json::from_value(value).expect("deserialize envelope");
        assert_eq!(back, envelope);
    }

    #[test]
    fn derive_private_key_bytes_matches_upstream_hd_key_contract() {
        // Deterministic 32-byte X25519 private key.
        let key = (0u8..32).collect::<Vec<_>>();

        // Empty path returns the input unchanged.
        assert_eq!(
            derive_private_key_bytes(&key, &[]).unwrap(),
            key,
            "empty path must be identity"
        );

        // Each segment folds as HKDF-SHA256(empty salt, segment-as-info).
        let one = derive_private_key_bytes(&key, &["a"]).unwrap();
        let chained = derive_private_key_bytes(&key, &["a", "b"]).unwrap();
        let from_a = derive_private_key_bytes(&one, &["b"]).unwrap();
        assert_eq!(chained, from_a, "segments must fold left-to-right");

        // Empty segments are rejected (upstream HdKey rejects empty path segments).
        assert!(derive_private_key_bytes(&key, &[""]).is_err());
        assert!(derive_private_key_bytes(&key, &["a", ""]).is_err());

        // Output is always 32 bytes (X25519 private-key length).
        for path in [vec!["a"], vec!["a", "b", "c"]] {
            assert_eq!(derive_private_key_bytes(&key, &path).unwrap().len(), 32);
        }
    }

    #[test]
    fn key_encryption_tagged_serialization() {
        let module_path = serde_json::json!({
            "derivationScheme": "modulePath",
            "algorithm": "X25519-HKDF-SHA256+A256KW",
            "keyId": "kid",
            "ephemeralPublicKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            },
            "encryptedKey": "a2V5"
        });
        let parsed: KeyEncryption = serde_json::from_value(module_path.clone()).unwrap();
        assert_eq!(parsed.derivation_scheme(), DerivationScheme::ModulePath);
        assert_eq!(parsed.module(), None);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), module_path);

        let role_audience = serde_json::json!({
            "derivationScheme": "roleAudience",
            "algorithm": "X25519-HKDF-SHA256+A256KW",
            "keyId": "kid",
            "ephemeralPublicKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            },
            "encryptedKey": "a2V5",
            "module": "https://example.com/module",
            "rolePath": "member"
        });
        let parsed: KeyEncryption = serde_json::from_value(role_audience.clone()).unwrap();
        assert_eq!(parsed.derivation_scheme(), DerivationScheme::RoleAudience);
        assert_eq!(parsed.module(), Some("https://example.com/module"));
        assert_eq!(parsed.role_path(), Some("member"));
        assert_eq!(serde_json::to_value(&parsed).unwrap(), role_audience);

        // `roleAudience` entries require module/rolePath.
        assert!(serde_json::from_value::<KeyEncryption>(serde_json::json!({
            "derivationScheme": "roleAudience",
            "algorithm": "X25519-HKDF-SHA256+A256KW",
            "keyId": "kid",
            "ephemeralPublicKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            },
            "encryptedKey": "a2V5"
        }))
        .is_err());

        // A `roleAudience` entry missing only `rolePath` is invalid.
        assert!(serde_json::from_value::<KeyEncryption>(serde_json::json!({
            "derivationScheme": "roleAudience",
            "algorithm": "X25519-HKDF-SHA256+A256KW",
            "keyId": "kid",
            "ephemeralPublicKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            },
            "encryptedKey": "a2V5",
            "module": "https://example.com/module"
        }))
        .is_err());
    }

    fn x25519_keypair() -> (JWK, JWK) {
        use ssi_jwk::{Base64urlUInt, OctetParams, Params};

        let secret = x25519_dalek::StaticSecret::random();
        let public = x25519_dalek::PublicKey::from(&secret);
        let private_jwk = JWK::from(Params::OKP(OctetParams {
            curve: "X25519".to_string(),
            public_key: Base64urlUInt(public.as_bytes().to_vec()),
            private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
        }));

        (x25519::public_jwk(public.as_bytes()), private_jwk)
    }

    /// Envelope entries are addressed by RFC 8037 thumbprint, not by the
    /// verification-method id the recipient key carries for audit.
    ///
    /// Covers: DWN-ENC-002
    #[test]
    fn recipient_inputs_are_keyed_by_thumbprint_and_deduplicated() {
        let (public_key, _) = x25519_keypair();
        let (other_public_key, _) = x25519_keypair();

        // The same key material declared under two verification-method ids.
        let recipients = vec![
            RecipientKey {
                key_id: "did:example:alice#phone".to_string(),
                public_key: public_key.clone(),
            },
            RecipientKey {
                key_id: "did:example:alice#laptop".to_string(),
                public_key: public_key.clone(),
            },
            RecipientKey {
                key_id: "did:example:alice#tablet".to_string(),
                public_key: other_public_key.clone(),
            },
        ];

        let inputs = recipient_key_encryption_inputs(&recipients).unwrap();

        assert_eq!(
            inputs.len(),
            2,
            "duplicate key material collapses to one entry"
        );
        let key_ids = inputs
            .iter()
            .map(|input| input.key_id().to_string())
            .collect::<Vec<_>>();
        assert!(key_ids.contains(&public_key.thumbprint().unwrap()));
        assert!(key_ids.contains(&other_public_key.thumbprint().unwrap()));
        for input in &inputs {
            assert!(
                !input.key_id().starts_with("did:"),
                "entry keyId must be a thumbprint, not a verification-method id"
            );
            assert_eq!(input.derivation_scheme(), DerivationScheme::ModulePath);
        }
    }

    /// A multi-key recipient must stay readable from every declared key: each
    /// entry unwraps to the same CEK using only its own private key.
    ///
    /// Covers: DWN-ENC-001, DWN-ENC-002
    #[test]
    fn multi_key_recipient_envelope_unwraps_from_each_declared_key() {
        let (phone_public, phone_private) = x25519_keypair();
        let (laptop_public, laptop_private) = x25519_keypair();

        let recipients = vec![
            RecipientKey {
                key_id: "did:example:alice#phone".to_string(),
                public_key: phone_public,
            },
            RecipientKey {
                key_id: "did:example:alice#laptop".to_string(),
                public_key: laptop_public,
            },
        ];

        let cek = (0u8..32).collect::<Vec<_>>();
        let envelope = EncryptionEnvelope::build_encryption(&EncryptionInput {
            algorithm: None,
            key: cek.clone(),
            initialization_vector: (0xa0u8..0xb0).collect(),
            key_encryption_inputs: recipient_key_encryption_inputs(&recipients).unwrap(),
        })
        .unwrap();

        assert_eq!(envelope.key_encryption.len(), 2);
        envelope.validate().unwrap();

        for private_key in [&phone_private, &laptop_private] {
            assert_eq!(
                envelope.unwrap_cek(private_key).unwrap(),
                cek,
                "each declared key must recover the same content encryption key"
            );
        }

        // A key that was never an audience recovers nothing.
        let (_, stranger_private) = x25519_keypair();
        assert!(envelope.unwrap_cek(&stranger_private).is_err());
    }

    #[test]
    fn builder_validates_encryption_input() {
        let valid_input = EncryptionInput {
            algorithm: None,
            key: (0u8..32).collect(),
            initialization_vector: (0xa0u8..0xb0).collect(),
            key_encryption_inputs: vec![KeyEncryptionInput::ModulePath {
                algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
                key_id: "kid".to_string(),
                public_key: serde_json::from_value(serde_json::json!({
                    "kty": "OKP",
                    "crv": "X25519",
                    "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
                }))
                .unwrap(),
            }],
        };
        assert!(EncryptionEnvelope::build_encryption(&valid_input).is_ok());

        // Short CEK must fail.
        let short_key = EncryptionInput {
            key: (0u8..31).collect(),
            ..valid_input.clone()
        };
        assert!(EncryptionEnvelope::build_encryption(&short_key).is_err());

        // Short IV must fail.
        let short_iv = EncryptionInput {
            initialization_vector: (0xa0u8..0xaf).collect(),
            ..valid_input.clone()
        };
        assert!(EncryptionEnvelope::build_encryption(&short_iv).is_err());

        // Empty keyEncryptionInputs must fail.
        let empty_inputs = EncryptionInput {
            key_encryption_inputs: vec![],
            ..valid_input.clone()
        };
        assert!(EncryptionEnvelope::build_encryption(&empty_inputs).is_err());
    }

    #[test]
    fn validate_accepts_16_byte_iv_and_rejects_other_lengths() {
        let key_encryption = KeyEncryption::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: "kid".to_string(),
            ephemeral_public_key: serde_json::from_value(serde_json::json!({
                "kty": "OKP",
                "crv": "X25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            }))
            .unwrap(),
            encrypted_key: "a2V5".to_string(),
        };

        // A 16-byte IV decodes to the required A256CTR counter block length.
        let valid = EncryptionEnvelope {
            algorithm: ContentEncryptionAlgorithm::A256Ctr,
            initialization_vector: "oKGio6SlpqeoqaqrrK2urw".to_string(),
            key_encryption: vec![key_encryption.clone()],
        };
        valid.validate().expect("16-byte IV must validate");

        // A 15-byte IV must be rejected.
        let short_iv = EncryptionEnvelope {
            initialization_vector: "AAECAwQFBgcICQoLDA0O".to_string(),
            ..valid.clone()
        };
        let error = short_iv.validate().unwrap_err();
        assert_eq!(
            error.to_string(),
            "initialization vector must be 16 bytes, got 15"
        );

        // A 17-byte IV must be rejected.
        let long_iv = EncryptionEnvelope {
            initialization_vector: format!("{}{}", valid.initialization_vector, "AA"),
            ..valid.clone()
        };
        assert!(long_iv.validate().is_err());

        // An invalid-base64url IV must be rejected.
        let bad_b64 = EncryptionEnvelope {
            initialization_vector: "!!not-base64!!".to_string(),
            ..valid.clone()
        };
        assert!(matches!(
            bad_b64.validate(),
            Err(EncryptionError::InvalidBase64Url { .. })
        ));
    }

    #[test]
    fn validate_rejects_non_okp_ephemeral_key() {
        let key_encryption = KeyEncryption::ModulePath {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: "kid".to_string(),
            ephemeral_public_key: serde_json::from_value(serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
            }))
            .unwrap(),
            encrypted_key: "a2V5".to_string(),
        };
        let encryption = EncryptionEnvelope {
            algorithm: ContentEncryptionAlgorithm::A256Ctr,
            initialization_vector: "oKGio6SlpqeoqaqrrK2urw".to_string(),
            key_encryption: vec![key_encryption],
        };
        assert!(matches!(
            encryption.validate(),
            Err(EncryptionError::UnsupportedCurve { .. })
        ));
    }

    #[test]
    fn x25519_helpers_reject_non_okp_and_non_x25519_jwks() {
        let x25519_public = serde_json::json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
        });
        let x25519_private = serde_json::json!({
            "kty": "OKP",
            "crv": "X25519",
            "d": "ZDpyZWNpcGllbnQtcHJvdG9jb2wtcGF0aFhYWFhYWFg",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
        });

        // Valid X25519 keys pass.
        let public: JWK = serde_json::from_value(x25519_public.clone()).unwrap();
        let private: JWK = serde_json::from_value(x25519_private.clone()).unwrap();
        assert!(x25519::public_key_bytes(&public).is_ok());
        assert!(x25519::private_key_bytes(&private).is_ok());

        // Ed25519 OKP key with a 32-byte x must NOT be accepted as X25519.
        let ed25519_public = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
        });
        let ed25519_private = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "d": "ZDpyZWNpcGllbnQtcHJvdG9jb2wtcGF0aFhYWFhYWFg",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
        });
        let ed_public: JWK = serde_json::from_value(ed25519_public).unwrap();
        let ed_private: JWK = serde_json::from_value(ed25519_private).unwrap();
        assert!(x25519::public_key_bytes(&ed_public).is_err());
        assert!(x25519::private_key_bytes(&ed_private).is_err());

        // EC (secp256k1) JWK must be rejected.
        let ec = serde_json::json!({
            "kty": "EC",
            "crv": "secp256k1",
            "x": "hL91YiYrvWlACFdI875q-lKuMXFVGB7OMbZjUcz_pLA",
            "y": "jMQ9Y7KFnUaf7hXzHJ7bUyQmbm_QQH6HOC1g_EURrNg"
        });
        let ec: JWK = serde_json::from_value(ec).unwrap();
        assert!(x25519::public_key_bytes(&ec).is_err());

        // Symmetric (oct) JWK must be rejected.
        let oct = serde_json::json!({
            "kty": "oct",
            "k": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
        });
        let oct: JWK = serde_json::from_value(oct).unwrap();
        assert!(x25519::public_key_bytes(&oct).is_err());

        // X25519 private JWK missing `d` must be rejected.
        let missing_d = serde_json::json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvGBEc"
        });
        let missing_d: JWK = serde_json::from_value(missing_d).unwrap();
        assert!(x25519::private_key_bytes(&missing_d).is_err());

        // Wrong-length X25519 public key must be rejected.
        let short_x = serde_json::json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvG"
        });
        let short_x: JWK = serde_json::from_value(short_x).unwrap();
        assert!(x25519::public_key_bytes(&short_x).is_err());

        // Wrong-length X25519 private key must be rejected.
        let short_d = serde_json::json!({
            "kty": "OKP",
            "crv": "X25519",
            "d": "ZDpyZWNpcGllbnQtcHJvdG9jb2wtcGF0aFhYWFhYWFg",
            "x": "C4ZHfPBV5nB76CSpZyGYMNa-xl0iQD5lEunvuXvG"
        });
        let short_d: JWK = serde_json::from_value(short_d).unwrap();
        assert!(x25519::private_key_bytes(&short_d).is_err());
    }

    #[test]
    fn rejects_low_order_x25519_keys_for_record_and_seal_key_wraps() {
        let private_key = [7; 32];
        let low_order_public_key = [0; 32];
        let cek = [9; 32];

        // A low-order recipient key produces an all-zero secret, so it must
        // not produce a wrapped record CEK.
        assert!(matches!(
            x25519_hkdf_a256kw_wrap(
                &private_key,
                &low_order_public_key,
                "kid",
                DerivationScheme::ModulePath,
                None,
                None,
                &cek,
            ),
            Err(EncryptionError::WeakSecret)
        ));

        // Likewise, an attacker-provided low-order ephemeral key must not be
        // usable to unwrap any record CEK.
        assert!(matches!(
            x25519_hkdf_a256kw_unwrap(
                &private_key,
                &low_order_public_key,
                "kid",
                DerivationScheme::ModulePath,
                None,
                None,
                &[0; 24],
            ),
            Err(EncryptionError::WeakSecret)
        ));

        let seal_input = SealKeyWrapInput {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: "seal-kid".to_string(),
            public_key: x25519::public_jwk(&low_order_public_key),
            module: "https://example.com/module",
            role_path: "member",
            context_id: "context",
            audience_key_id: "audience-kid",
        };
        assert!(matches!(
            seal_wrap(&seal_input, &cek),
            Err(EncryptionError::WeakSecret)
        ));

        let low_order_seal = SealKeyWrap::Seal {
            algorithm: KeyAgreementAlgorithm::X25519HkdfSha256A256Kw,
            key_id: "seal-kid".to_string(),
            ephemeral_public_key: x25519::public_jwk(&low_order_public_key),
            encrypted_key: base64url.encode([0; 24]),
        };
        assert!(matches!(
            seal_unwrap(
                &private_key,
                &low_order_seal,
                "https://example.com/module",
                "member",
                "context",
                "audience-kid",
            ),
            Err(EncryptionError::WeakSecret)
        ));
    }
}

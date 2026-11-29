use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;

pub type AgentIdentityResult<T> = Result<T, AgentIdentityError>;
pub type AgentIdentityFuture<'a, T> =
    Pin<Box<dyn Future<Output = AgentIdentityResult<T>> + Send + 'a>>;

/// Agent error with a stable machine-readable code and human detail.
///
/// Each variant preserves the code string previously carried in the
/// `code` field, exposed through [`AgentIdentityError::code`]. Codes pass
/// through the FFI surface verbatim. Backend implementors outside this
/// crate report their own failures through [`AgentIdentityError::new`],
/// which carries any code and detail unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AgentIdentityError {
    #[error("AgentSecretInvalidEnvelope: {detail}")]
    AgentSecretInvalidEnvelope { detail: String },
    #[error("AgentIdentityInvalidMnemonic: {detail}")]
    InvalidMnemonic { detail: String },
    #[error("AgentIdentityInvalidKeyMaterial: {detail}")]
    InvalidKeyMaterial { detail: String },
    #[error("AgentIdentityDidError: {detail}")]
    Did { detail: String },
    #[error("AgentIdentityDidResolutionUnavailable: {detail}")]
    NetworkUnavailable { detail: String },
    #[error("AgentIdentityKeyManagerError: {detail}")]
    KeyManager { detail: String },
    #[error("AgentIdentityVaultError: {detail}")]
    Vault { detail: String },
    #[error("AgentIdentityLockPoisoned: {detail}")]
    LockPoisoned { detail: String },
    #[error("AgentVaultError: {detail}")]
    AgentVault { detail: String },
    #[error("AgentVaultUninitialized: {detail}")]
    AgentVaultUninitialized { detail: String },
    #[error("AgentVaultAlreadyInitialized: {detail}")]
    AgentVaultAlreadyInitialized { detail: String },
    #[error("AgentVaultLocked: {detail}")]
    AgentVaultLocked { detail: String },
    #[error("AgentVaultInvalidPassword: {detail}")]
    AgentVaultInvalidPassword { detail: String },
    #[error("AgentVaultBlankPassword: {detail}")]
    AgentVaultBlankPassword { detail: String },
    #[error("AgentVaultInvalidBackup: {detail}")]
    AgentVaultInvalidBackup { detail: String },
    #[error("AgentVaultCorrupt: {detail}")]
    AgentVaultCorrupt { detail: String },
    #[error("HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH: {detail}")]
    HdIdentityVaultRecoveryPhraseMismatch { detail: String },
    #[error("RegistrationTokenStoreInvalid: {detail}")]
    RegistrationTokenStore { detail: String },
    #[error("DelegateSecretInvalid: {detail}")]
    DelegateSecret { detail: String },
    #[error("DelegateKeyMissingKeyAgreement: {detail}")]
    DelegateKeyAgreement { detail: String },
    #[error("DelegateKeyMissingX25519: {detail}")]
    DelegateKeyX25519 { detail: String },
    #[error("ModuleInstallInvalidPath: {detail}")]
    ModulePath { detail: String },
    #[error("ModuleInstallMissingKeyAgreement: {detail}")]
    ModuleAgreement { detail: String },
    #[error("ModuleInstallMissingX25519: {detail}")]
    ModuleX25519 { detail: String },
    #[error("{code}: {detail}")]
    Backend { code: String, detail: String },
}

impl AgentIdentityError {
    /// Build a failure for the given code and detail.
    ///
    /// Codes the crate defines map to their typed variant, so a failure
    /// built here compares equal to one raised internally with the same
    /// code and detail. Anything else becomes an implementor-defined
    /// [`AgentIdentityError::Backend`] failure, which reaches the caller
    /// and the FFI mapping unchanged.
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        let code = code.into();
        let detail: String = detail.into();
        match code.as_str() {
            "AgentSecretInvalidEnvelope" => Self::AgentSecretInvalidEnvelope { detail },
            "AgentIdentityInvalidMnemonic" => Self::InvalidMnemonic { detail },
            "AgentIdentityInvalidKeyMaterial" => Self::InvalidKeyMaterial { detail },
            "AgentIdentityDidError" => Self::Did { detail },
            "AgentIdentityDidResolutionUnavailable" => Self::NetworkUnavailable { detail },
            "AgentIdentityKeyManagerError" => Self::KeyManager { detail },
            "AgentIdentityVaultError" => Self::Vault { detail },
            "AgentIdentityLockPoisoned" => Self::LockPoisoned { detail },
            "AgentVaultError" => Self::AgentVault { detail },
            "AgentVaultUninitialized" => Self::AgentVaultUninitialized { detail },
            "AgentVaultAlreadyInitialized" => Self::AgentVaultAlreadyInitialized { detail },
            "AgentVaultLocked" => Self::AgentVaultLocked { detail },
            "AgentVaultInvalidPassword" => Self::AgentVaultInvalidPassword { detail },
            "AgentVaultBlankPassword" => Self::AgentVaultBlankPassword { detail },
            "AgentVaultInvalidBackup" => Self::AgentVaultInvalidBackup { detail },
            "AgentVaultCorrupt" => Self::AgentVaultCorrupt { detail },
            "HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH" => {
                Self::HdIdentityVaultRecoveryPhraseMismatch { detail }
            }
            "RegistrationTokenStoreInvalid" => Self::RegistrationTokenStore { detail },
            "DelegateSecretInvalid" => Self::DelegateSecret { detail },
            "DelegateKeyMissingKeyAgreement" => Self::DelegateKeyAgreement { detail },
            "DelegateKeyMissingX25519" => Self::DelegateKeyX25519 { detail },
            "ModuleInstallInvalidPath" => Self::ModulePath { detail },
            "ModuleInstallMissingKeyAgreement" => Self::ModuleAgreement { detail },
            "ModuleInstallMissingX25519" => Self::ModuleX25519 { detail },
            _ => Self::Backend { code, detail },
        }
    }

    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &str {
        match self {
            Self::AgentSecretInvalidEnvelope { .. } => "AgentSecretInvalidEnvelope",
            Self::InvalidMnemonic { .. } => "AgentIdentityInvalidMnemonic",
            Self::InvalidKeyMaterial { .. } => "AgentIdentityInvalidKeyMaterial",
            Self::Did { .. } => "AgentIdentityDidError",
            Self::NetworkUnavailable { .. } => "AgentIdentityDidResolutionUnavailable",
            Self::KeyManager { .. } => "AgentIdentityKeyManagerError",
            Self::Vault { .. } => "AgentIdentityVaultError",
            Self::LockPoisoned { .. } => "AgentIdentityLockPoisoned",
            Self::AgentVault { .. } => "AgentVaultError",
            Self::AgentVaultUninitialized { .. } => "AgentVaultUninitialized",
            Self::AgentVaultAlreadyInitialized { .. } => "AgentVaultAlreadyInitialized",
            Self::AgentVaultLocked { .. } => "AgentVaultLocked",
            Self::AgentVaultInvalidPassword { .. } => "AgentVaultInvalidPassword",
            Self::AgentVaultBlankPassword { .. } => "AgentVaultBlankPassword",
            Self::AgentVaultInvalidBackup { .. } => "AgentVaultInvalidBackup",
            Self::AgentVaultCorrupt { .. } => "AgentVaultCorrupt",
            Self::HdIdentityVaultRecoveryPhraseMismatch { .. } => {
                "HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH"
            }
            Self::RegistrationTokenStore { .. } => "RegistrationTokenStoreInvalid",
            Self::DelegateSecret { .. } => "DelegateSecretInvalid",
            Self::DelegateKeyAgreement { .. } => "DelegateKeyMissingKeyAgreement",
            Self::DelegateKeyX25519 { .. } => "DelegateKeyMissingX25519",
            Self::ModulePath { .. } => "ModuleInstallInvalidPath",
            Self::ModuleAgreement { .. } => "ModuleInstallMissingKeyAgreement",
            Self::ModuleX25519 { .. } => "ModuleInstallMissingX25519",
            Self::Backend { code, .. } => code,
        }
    }

    /// Human-readable detail. Never contains key material, salts, or tokens.
    pub fn detail(&self) -> &str {
        match self {
            Self::AgentSecretInvalidEnvelope { detail }
            | Self::InvalidMnemonic { detail }
            | Self::InvalidKeyMaterial { detail }
            | Self::Did { detail }
            | Self::NetworkUnavailable { detail }
            | Self::KeyManager { detail }
            | Self::Vault { detail }
            | Self::LockPoisoned { detail }
            | Self::AgentVault { detail }
            | Self::AgentVaultUninitialized { detail }
            | Self::AgentVaultAlreadyInitialized { detail }
            | Self::AgentVaultLocked { detail }
            | Self::AgentVaultInvalidPassword { detail }
            | Self::AgentVaultBlankPassword { detail }
            | Self::AgentVaultInvalidBackup { detail }
            | Self::AgentVaultCorrupt { detail }
            | Self::HdIdentityVaultRecoveryPhraseMismatch { detail }
            | Self::RegistrationTokenStore { detail }
            | Self::DelegateSecret { detail }
            | Self::DelegateKeyAgreement { detail }
            | Self::DelegateKeyX25519 { detail }
            | Self::ModulePath { detail }
            | Self::ModuleAgreement { detail }
            | Self::ModuleX25519 { detail }
            | Self::Backend { detail, .. } => detail,
        }
    }

    pub(crate) fn invalid_mnemonic(detail: impl Into<String>) -> Self {
        Self::InvalidMnemonic {
            detail: detail.into(),
        }
    }

    pub(crate) fn invalid_key_material(detail: impl Into<String>) -> Self {
        Self::InvalidKeyMaterial {
            detail: detail.into(),
        }
    }

    pub(crate) fn did(detail: impl Into<String>) -> Self {
        Self::Did {
            detail: detail.into(),
        }
    }

    pub(crate) fn did_resolution_unavailable(detail: impl Into<String>) -> Self {
        Self::NetworkUnavailable {
            detail: detail.into(),
        }
    }

    pub(crate) fn key_manager(detail: impl Into<String>) -> Self {
        Self::KeyManager {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault(detail: impl Into<String>) -> Self {
        Self::Vault {
            detail: detail.into(),
        }
    }

    pub(crate) fn lock_poisoned<E: Display>(err: E) -> Self {
        Self::LockPoisoned {
            detail: format!("agent identity store lock poisoned: {err}"),
        }
    }

    pub(crate) fn agent_vault(detail: impl Into<String>) -> Self {
        Self::AgentVault {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_uninitialized(detail: impl Into<String>) -> Self {
        Self::AgentVaultUninitialized {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_already_initialized(detail: impl Into<String>) -> Self {
        Self::AgentVaultAlreadyInitialized {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_locked(detail: impl Into<String>) -> Self {
        Self::AgentVaultLocked {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_invalid_password(detail: impl Into<String>) -> Self {
        Self::AgentVaultInvalidPassword {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_blank_password(detail: impl Into<String>) -> Self {
        Self::AgentVaultBlankPassword {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_invalid_backup(detail: impl Into<String>) -> Self {
        Self::AgentVaultInvalidBackup {
            detail: detail.into(),
        }
    }

    pub(crate) fn vault_corrupt(detail: impl Into<String>) -> Self {
        Self::AgentVaultCorrupt {
            detail: detail.into(),
        }
    }

    pub(crate) fn recovery_phrase_mismatch(detail: impl Into<String>) -> Self {
        Self::HdIdentityVaultRecoveryPhraseMismatch {
            detail: detail.into(),
        }
    }

    pub(crate) fn registration_token_store(detail: impl Into<String>) -> Self {
        Self::RegistrationTokenStore {
            detail: detail.into(),
        }
    }

    pub(crate) fn delegate_secret(detail: impl Into<String>) -> Self {
        Self::DelegateSecret {
            detail: detail.into(),
        }
    }

    pub(crate) fn delegate_key_agreement(detail: impl Into<String>) -> Self {
        Self::DelegateKeyAgreement {
            detail: detail.into(),
        }
    }

    pub(crate) fn delegate_key_x25519(detail: impl Into<String>) -> Self {
        Self::DelegateKeyX25519 {
            detail: detail.into(),
        }
    }

    pub(crate) fn module_path(detail: impl Into<String>) -> Self {
        Self::ModulePath {
            detail: detail.into(),
        }
    }

    pub(crate) fn module_agreement(detail: impl Into<String>) -> Self {
        Self::ModuleAgreement {
            detail: detail.into(),
        }
    }

    pub(crate) fn module_x25519(detail: impl Into<String>) -> Self {
        Self::ModuleX25519 {
            detail: detail.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn error_codes_are_stable() {
        type ErrorCase = (fn(String) -> AgentIdentityError, &'static str);
        let cases: [ErrorCase; 23] = [
            (
                AgentIdentityError::invalid_mnemonic,
                "AgentIdentityInvalidMnemonic",
            ),
            (
                AgentIdentityError::invalid_key_material,
                "AgentIdentityInvalidKeyMaterial",
            ),
            (AgentIdentityError::did, "AgentIdentityDidError"),
            (
                AgentIdentityError::did_resolution_unavailable,
                "AgentIdentityDidResolutionUnavailable",
            ),
            (
                AgentIdentityError::key_manager,
                "AgentIdentityKeyManagerError",
            ),
            (AgentIdentityError::vault, "AgentIdentityVaultError"),
            (
                AgentIdentityError::lock_poisoned,
                "AgentIdentityLockPoisoned",
            ),
            (AgentIdentityError::agent_vault, "AgentVaultError"),
            (
                AgentIdentityError::vault_uninitialized,
                "AgentVaultUninitialized",
            ),
            (
                AgentIdentityError::vault_already_initialized,
                "AgentVaultAlreadyInitialized",
            ),
            (AgentIdentityError::vault_locked, "AgentVaultLocked"),
            (
                AgentIdentityError::vault_invalid_password,
                "AgentVaultInvalidPassword",
            ),
            (
                AgentIdentityError::vault_blank_password,
                "AgentVaultBlankPassword",
            ),
            (
                AgentIdentityError::vault_invalid_backup,
                "AgentVaultInvalidBackup",
            ),
            (AgentIdentityError::vault_corrupt, "AgentVaultCorrupt"),
            (
                AgentIdentityError::recovery_phrase_mismatch,
                "HD_IDENTITY_VAULT_RECOVERY_PHRASE_MISMATCH",
            ),
            (
                AgentIdentityError::registration_token_store,
                "RegistrationTokenStoreInvalid",
            ),
            (AgentIdentityError::delegate_secret, "DelegateSecretInvalid"),
            (
                AgentIdentityError::delegate_key_agreement,
                "DelegateKeyMissingKeyAgreement",
            ),
            (
                AgentIdentityError::delegate_key_x25519,
                "DelegateKeyMissingX25519",
            ),
            (AgentIdentityError::module_path, "ModuleInstallInvalidPath"),
            (
                AgentIdentityError::module_agreement,
                "ModuleInstallMissingKeyAgreement",
            ),
            (
                AgentIdentityError::module_x25519,
                "ModuleInstallMissingX25519",
            ),
        ];
        for (build, code) in cases {
            let error = build("detail".to_string());
            assert_eq!(error.code(), code);
            assert_eq!(error.to_string(), format!("{code}: {}", error.detail()));
            assert!(!error.detail().is_empty());
            if code == "AgentIdentityLockPoisoned" {
                // lock_poisoned prefixes its detail, so it cannot round-trip
                // through new(); the code mapping still holds.
                assert!(error.detail().contains("lock poisoned"));
            } else {
                assert_eq!(AgentIdentityError::new(code, "detail"), error);
            }
        }
        for code in ["HttpRegistrationTransportFailed", "CustomHostCode"] {
            let error = AgentIdentityError::new(code, "host detail");
            assert_eq!(error.code(), code);
            assert_eq!(error.detail(), "host detail");
            assert_eq!(error.to_string(), format!("{code}: host detail"));
        }
    }
}

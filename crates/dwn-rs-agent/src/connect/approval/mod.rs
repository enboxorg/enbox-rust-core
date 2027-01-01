//! Connect approval ceremony: pure request checks, session metadata, delegate
//! minting, module preparation, grant fan-out, and the approval operation.

mod authentication;
mod checks;
mod delegate;
mod fanout;
mod modules;
mod operation;
mod plan;
mod prepare;

pub use self::authentication::{
    create_connect_authentication_proof, execute_connect_authentication,
    prepare_connect_approval_authentication, prepare_connect_authentication_proof,
    ConnectAuthenticationApprovalResult, ConnectWalletAuthenticationError,
    ExecuteConnectAuthenticationParams, OwnerAuthenticationApprovalParams,
    PrepareConnectAuthenticationProofParams,
};
pub use self::checks::{
    create_connect_session_metadata, is_canonical_http_origin, resolve_session_ttl_seconds,
    validate_approval_request, CheckedApproval, CONNECT_SESSION_DEFAULT_TTL_SECONDS,
    CONNECT_SESSION_MAX_TTL_SECONDS,
};
pub use self::delegate::MintedConnectDelegate;
pub use self::operation::{
    ConnectApprovalApi, ConnectApprovalOutput, ExecuteConnectApprovalParams,
};

use crate::connect::error::ConnectError;

/// Stable result alias for approval failures.
pub type ConnectApprovalResult<T> = Result<T, ConnectApprovalError>;

/// The ceremony phase in which an approval failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectApprovalPhase {
    Checks,
    Planning,
    Delegate,
    Endpoints,
    Modules,
    PermissionGrants,
    GrantKeys,
    Revocations,
}

impl ConnectApprovalPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Checks => "checks",
            Self::Planning => "planning",
            Self::Delegate => "delegate",
            Self::Endpoints => "endpoints",
            Self::Modules => "modules",
            Self::PermissionGrants => "permission-grants",
            Self::GrantKeys => "grant-keys",
            Self::Revocations => "revocations",
        }
    }
}

impl std::fmt::Display for ConnectApprovalPhase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Every approval failure, with a stable machine-readable code.
#[derive(Debug, thiserror::Error)]
pub enum ConnectApprovalErrorKind {
    #[error("invalid connect request: {0}")]
    InvalidRequest(ConnectError),
    #[error("authentication-only requests use execute_connect_authentication")]
    AuthenticationOnlyRequest,
    #[error("owner authentication failed: {0}")]
    OwnerAuthentication(ConnectWalletAuthenticationError),
    #[error("provider DID does not match expectedProviderDid")]
    ProviderMismatch,
    #[error("owner document id '{actual}' does not match provider DID '{expected}'")]
    OwnerDocumentMismatch { expected: String, actual: String },
    #[error("verified requester origin must be a canonical http(s) origin")]
    InvalidVerifiedOrigin,
    #[error("direct_post approval requires SAS evidence for this request")]
    SasEvidenceRequired,
    #[error("SAS evidence is not allowed for this reply mode")]
    SasEvidenceNotAllowed,
    #[error("SAS evidence does not match this request")]
    SasEvidenceMismatch,
    #[error("permission scope has no module")]
    ScopeMissingModule,
    #[error(
        "permission scope module '{module}' does not match definition module '{definition_module}'"
    )]
    ScopeModuleMismatch {
        module: String,
        definition_module: String,
    },
    #[error("Modules.Configure cannot be delegated through connect")]
    ModulesConfigureScope,
    #[error("Connect {ttl_source} session TTL seconds must resolve to at least one whole second")]
    InvalidSessionTtl { ttl_source: &'static str },
    #[error("connect delegateDid must be a valid DID URI")]
    InvalidDelegateDid,
    #[error("duplicate module URI '{0}'")]
    DuplicateModuleUri(String),
    #[error("module '{0}' must not carry requester-supplied $keyAgreement")]
    RequesterKeyAgreement(String),
    #[error("delegate minting failed: {detail}")]
    DelegateMintFailed { detail: String },
    #[error("invalid record data: {detail}")]
    InvalidRecord { detail: String },
    #[error("module '{module_uri}' lookup failed ({code}): {detail}")]
    ModuleLookupFailed {
        module_uri: String,
        code: i32,
        detail: String,
    },
    #[error("could not sign module message: {detail}")]
    ModuleSigningFailed { detail: String },
    #[error("module graph for '{module_uri}' is invalid: {detail}")]
    ModuleGraph { module_uri: String, detail: String },
    #[error("module '{module_uri}' conflicts: {detail}")]
    ModuleConflict { module_uri: String, detail: String },
    #[error("module '{module_uri}' has foreign encryption keys: {detail}")]
    InstalledKeyConflict { module_uri: String, detail: String },
    #[error("imported module contracts for '{module_uri}' do not match: {detail}")]
    ImportedContractMismatch { module_uri: String, detail: String },
    #[error("installed dependency '{module_uri}' is invalid: {detail}")]
    InstalledDependencyInvalid { module_uri: String, detail: String },
    #[error("module '{module_uri}' path '{module_path}' encrypts to a role audience")]
    RoleAudienceEncryption {
        module_uri: String,
        module_path: String,
    },
    #[error("key derivation failed: {detail}")]
    KeyDerivationFailed { detail: String },
    #[error("could not verify module '{module_uri}' on {endpoint}: {detail}")]
    ModuleVerificationFailed {
        module_uri: String,
        endpoint: String,
        detail: String,
    },
    #[error("module '{module_uri}' conflicts on {endpoint}: {detail}")]
    ModuleEndpointConflict {
        module_uri: String,
        endpoint: String,
        detail: String,
    },
    #[error("could not configure module '{module_uri}' locally ({code}): {detail}")]
    LocalModuleConfigureFailed {
        module_uri: String,
        code: i32,
        detail: String,
    },
    #[error("module '{module_uri}' did not converge: {detail}")]
    ModuleNotConverged { module_uri: String, detail: String },
    #[error("DID endpoint resolution for '{did}' timed out")]
    EndpointResolutionTimeout { did: String },
    #[error("DID endpoint resolution for '{did}' failed: {detail}")]
    EndpointResolutionFailed { did: String, detail: String },
    #[error("delegate key resolution for '{did}' timed out")]
    DelegateKeyResolutionTimeout { did: String },
    #[error("delegate key resolution for '{did}' failed: {detail}")]
    DelegateKeyResolutionFailed { did: String, detail: String },
    #[error("could not create permission grant: {detail}")]
    GrantCreationFailed { detail: String },
    #[error("{detail}")]
    GrantDeliveryFailed {
        grant_index: usize,
        scope: String,
        detail: String,
    },
    #[error("could not create grant-key records: {detail}")]
    GrantKeyCreationFailed { detail: String },
    #[error("{detail}")]
    GrantKeyDeliveryFailed { detail: String },
    #[error("could not create revocation grant: {detail}")]
    RevocationCreationFailed { detail: String },
    #[error("grant '{grant_id}' binding mismatch: {detail}")]
    GrantBindingMismatch { grant_id: String, detail: String },
}

impl ConnectApprovalErrorKind {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "invalid_request",
            Self::AuthenticationOnlyRequest => "authentication_only_request",
            Self::OwnerAuthentication(error) => error.code(),
            Self::ProviderMismatch => "provider_mismatch",
            Self::OwnerDocumentMismatch { .. } => "owner_document_mismatch",
            Self::InvalidVerifiedOrigin => "invalid_verified_origin",
            Self::SasEvidenceRequired => "sas_evidence_required",
            Self::SasEvidenceNotAllowed => "sas_evidence_not_allowed",
            Self::SasEvidenceMismatch => "sas_evidence_mismatch",
            Self::ScopeMissingModule => "scope_missing_module",
            Self::ScopeModuleMismatch { .. } => "scope_module_mismatch",
            Self::ModulesConfigureScope => "modules_configure_scope",
            Self::InvalidSessionTtl { .. } => "invalid_session_ttl",
            Self::InvalidDelegateDid => "invalid_delegate_did",
            Self::DuplicateModuleUri(_) => "duplicate_module_uri",
            Self::RequesterKeyAgreement(_) => "requester_key_agreement",
            Self::DelegateMintFailed { .. } => "delegate_mint_failed",
            Self::InvalidRecord { .. } => "invalid_record",
            Self::ModuleLookupFailed { .. } => "module_lookup_failed",
            Self::ModuleSigningFailed { .. } => "module_signing_failed",
            Self::ModuleGraph { .. } => "module_graph_failed",
            Self::ModuleConflict { .. } => "module_conflict",
            Self::InstalledKeyConflict { .. } => "installed_key_conflict",
            Self::ImportedContractMismatch { .. } => "imported_contract_mismatch",
            Self::InstalledDependencyInvalid { .. } => "installed_dependency_invalid",
            Self::RoleAudienceEncryption { .. } => "role_audience_encryption_unsupported",
            Self::KeyDerivationFailed { .. } => "key_derivation_failed",
            Self::ModuleVerificationFailed { .. } => "module_verification_failed",
            Self::ModuleEndpointConflict { .. } => "module_endpoint_conflict",
            Self::LocalModuleConfigureFailed { .. } => "local_module_configure_failed",
            Self::ModuleNotConverged { .. } => "module_not_converged",
            Self::EndpointResolutionTimeout { .. } => "endpoint_resolution_timeout",
            Self::EndpointResolutionFailed { .. } => "endpoint_resolution_failed",
            Self::DelegateKeyResolutionTimeout { .. } => "delegate_key_resolution_timeout",
            Self::DelegateKeyResolutionFailed { .. } => "delegate_key_resolution_failed",
            Self::GrantCreationFailed { .. } => "grant_creation_failed",
            Self::GrantDeliveryFailed { .. } => "grant_delivery_failed",
            Self::GrantKeyCreationFailed { .. } => "grant_key_creation_failed",
            Self::GrantKeyDeliveryFailed { .. } => "grant_key_delivery_failed",
            Self::RevocationCreationFailed { .. } => "revocation_creation_failed",
            Self::GrantBindingMismatch { .. } => "grant_binding_mismatch",
        }
    }
}

/// Approval failure carrying the phase that failed.
#[derive(Debug, thiserror::Error)]
#[error("connect approval failed during {phase}: {kind}")]
pub struct ConnectApprovalError {
    pub phase: ConnectApprovalPhase,
    pub kind: ConnectApprovalErrorKind,
}

impl ConnectApprovalError {
    pub(crate) fn new(phase: ConnectApprovalPhase, kind: ConnectApprovalErrorKind) -> Self {
        Self { phase, kind }
    }

    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// The phase that failed.
    pub fn phase(&self) -> ConnectApprovalPhase {
        self.phase
    }
}

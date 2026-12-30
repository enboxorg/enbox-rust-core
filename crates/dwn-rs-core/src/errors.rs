use std::{collections::BTreeMap, collections::TryReserveError, convert::Infallible};

use thiserror::Error;

use crate::{stores::ProgressGapInfo, FilterError, QueryError};

pub type DwnErrorInfo = BTreeMap<String, serde_json::Value>;

/// Stable DWN error identifiers carried across handler and replication boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DwnErrorCode {
    GeneralJwsVerifierGetPublicKeyNotFound,
    ModuleAuthorizationModuleNotFound,
    ModulesConfigureComposedModuleNotInstalled,
    ModulesConfigureReservedEncryptionControlPath,
    ModulesConfigureDuplicateRefTarget,
    ModulesConfigureDuplicateUsesModule,
    ModulesConfigureIncompatibleContractUpdate,
    ModulesConfigureInvalidRefWithoutChildren,
    ModulesConfigureInvalidRefTypeCollision,
    ModulesConfigureInvalidRefTargetSquash,
    ModulesConfigureInvalidRoleAncestor,
    ModulesConfigureInvalidUsesUpdate,
    ModulesConfigureMaxDepthExceeded,
    ModulesConfigureRecordNestingDepthExceeded,
    ModuleAuthorizationParentRecordNotFound,
    ModuleAuthorizationRefNodeWriteNotAllowed,
    ModuleAuthorizationMissingRuleSet,
    ModuleAuthorizationParentlessIncorrectModulePath,
    ModuleAuthorizationIncorrectModulePath,
    ModuleAuthorizationIncorrectContextId,
    ModuleAuthorizationParentNotFoundConstructingRecordChain,
    RecordsWriteGetInitialWriteNotFound,
    GrantAuthorizationGrantMissing,
    GrantAuthorizationGrantNotYetActive,
    GrantAuthorizationGrantExpired,
    GrantAuthorizationGrantRevoked,
    ModuleAuthorizationMatchingRoleRecordNotFound,
    ModuleAuthorizationNotARole,
    ModuleAuthorizationMissingContextId,
    ModuleAuthorizationInvalidType,
    ModuleAuthorizationInvalidSchema,
    ModuleAuthorizationIncorrectDataFormat,
    ModuleAuthorizationEncryptionRequired,
    ModuleAuthorizationTagsInvalidSchema,
    ModuleAuthorizationEncryptionNotAllowed,
    ModuleAuthorizationEncryptionKeyAgreementMissing,
    ModuleAuthorizationEncryptionModulePathEntryMissing,
    ModuleAuthorizationEncryptionRoleAudienceEntryMissing,
    ModuleAuthorizationEncryptionRoleAudienceMissing,
    EncryptionControlValidateDeliveryAudienceMissing,
    EncryptionControlReadUnauthorized,
    EncryptionControlValidateAudienceContextIdInvalid,
    EncryptionControlValidateAudienceKeyIdMismatch,
    EncryptionControlValidateAudienceMissingRequiredTag,
    EncryptionControlValidateAudienceRolePathInvalid,
    EncryptionControlValidateAudienceSealKeyIdMismatch,
    EncryptionControlValidateAudienceTagsMismatch,
    EncryptionControlValidateAudienceWriterUnauthorized,
    EncryptionControlValidateDeliveryMissingRequiredTag,
    EncryptionControlValidateDeliveryRecipientAuthorityInvalid,
    EncryptionControlValidateDeliveryRecipientMissing,
    EncryptionControlValidateDeliveryTagsMismatch,
    EncryptionControlValidateUnexpectedRecord,
    EncryptionControlValidateDeliveryRecipientRoleRecordMissing,
    EncryptionModuleValidateEncryptedDeliveryMissingEncryption,
    EncryptionModuleValidateGrantKeyAuthorMismatch,
    EncryptionModuleValidateGrantKeyRecipientMismatch,
    EncryptionModuleValidateGrantKeyGrantScopeMismatch,
    EncryptionModuleValidateGrantKeyWrappedDeliveryInvalid,
    EncryptionModuleValidateSchemaUnexpectedRecord,
    RecordsWriteMissingDataInPrevious,
    RecordsWriteMissingEncodedDataInPrevious,
    RecordsWriteNotAllowedAfterDelete,
    RecordsWriteOwnerAndTenantMismatch,
    RecordsWriteDataCidMismatch,
    RecordsWriteDataSizeMismatch,
    RecordsWriteImmutablePropertyChanged,
    ModuleAuthorizationImmutableRecord,
    ModuleAuthorizationSquashBackstop,
    ModuleAuthorizationActionRulesNotFound,
    ModuleAuthorizationActionNotAllowed,
    ModuleAuthorizationStoredInitialWriteActionRulesNotFound,
    ModuleAuthorizationStoredInitialWriteActionNotAllowed,
    // Message ingress (admission) stage; see `dwn::validation::ingest_message`.
    MessageInterfaceOrMethodUndefined,
    MessageUnknownInterfaceOrMethod,
    SchemaValidatorFailure,
    SchemaValidatorSchemaNotFound,
    MessageParseFailed,
}

impl DwnErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeneralJwsVerifierGetPublicKeyNotFound => {
                "GeneralJwsVerifierGetPublicKeyNotFound"
            }
            Self::ModuleAuthorizationModuleNotFound => "ModuleAuthorizationModuleNotFound",
            Self::ModulesConfigureComposedModuleNotInstalled => {
                "ModulesConfigureComposedModuleNotInstalled"
            }
            Self::ModulesConfigureReservedEncryptionControlPath => {
                "ModulesConfigureReservedEncryptionControlPath"
            }
            Self::ModulesConfigureDuplicateRefTarget => "ModulesConfigureDuplicateRefTarget",
            Self::ModulesConfigureDuplicateUsesModule => "ModulesConfigureDuplicateUsesModule",
            Self::ModulesConfigureIncompatibleContractUpdate => {
                "ModulesConfigureIncompatibleContractUpdate"
            }
            Self::ModulesConfigureInvalidRefWithoutChildren => {
                "ModulesConfigureInvalidRefWithoutChildren"
            }
            Self::ModulesConfigureInvalidRefTypeCollision => {
                "ModulesConfigureInvalidRefTypeCollision"
            }
            Self::ModulesConfigureInvalidRefTargetSquash => {
                "ModulesConfigureInvalidRefTargetSquash"
            }
            Self::ModulesConfigureInvalidRoleAncestor => "ModulesConfigureInvalidRoleAncestor",
            Self::ModulesConfigureInvalidUsesUpdate => "ModulesConfigureInvalidUsesUpdate",
            Self::ModulesConfigureMaxDepthExceeded => "ModulesConfigureMaxDepthExceeded",
            Self::ModulesConfigureRecordNestingDepthExceeded => {
                "ModulesConfigureRecordNestingDepthExceeded"
            }
            Self::ModuleAuthorizationParentRecordNotFound => {
                "ModuleAuthorizationParentRecordNotFound"
            }
            Self::ModuleAuthorizationRefNodeWriteNotAllowed => {
                "ModuleAuthorizationRefNodeWriteNotAllowed"
            }
            Self::ModuleAuthorizationMissingRuleSet => "ModuleAuthorizationMissingRuleSet",
            Self::ModuleAuthorizationParentlessIncorrectModulePath => {
                "ModuleAuthorizationParentlessIncorrectModulePath"
            }
            Self::ModuleAuthorizationIncorrectModulePath => {
                "ModuleAuthorizationIncorrectModulePath"
            }
            Self::ModuleAuthorizationIncorrectContextId => "ModuleAuthorizationIncorrectContextId",
            Self::ModuleAuthorizationParentNotFoundConstructingRecordChain => {
                "ModuleAuthorizationParentNotFoundConstructingRecordChain"
            }
            Self::RecordsWriteGetInitialWriteNotFound => "RecordsWriteGetInitialWriteNotFound",
            Self::GrantAuthorizationGrantMissing => "GrantAuthorizationGrantMissing",
            Self::GrantAuthorizationGrantNotYetActive => "GrantAuthorizationGrantNotYetActive",
            Self::GrantAuthorizationGrantExpired => "GrantAuthorizationGrantExpired",
            Self::GrantAuthorizationGrantRevoked => "GrantAuthorizationGrantRevoked",
            Self::ModuleAuthorizationMatchingRoleRecordNotFound => {
                "ModuleAuthorizationMatchingRoleRecordNotFound"
            }
            Self::ModuleAuthorizationNotARole => "ModuleAuthorizationNotARole",
            Self::ModuleAuthorizationMissingContextId => "ModuleAuthorizationMissingContextId",
            Self::ModuleAuthorizationInvalidType => "ModuleAuthorizationInvalidType",
            Self::ModuleAuthorizationInvalidSchema => "ModuleAuthorizationInvalidSchema",
            Self::ModuleAuthorizationIncorrectDataFormat => {
                "ModuleAuthorizationIncorrectDataFormat"
            }
            Self::ModuleAuthorizationEncryptionRequired => "ModuleAuthorizationEncryptionRequired",
            Self::ModuleAuthorizationTagsInvalidSchema => "ModuleAuthorizationTagsInvalidSchema",
            Self::ModuleAuthorizationEncryptionNotAllowed => {
                "ModuleAuthorizationEncryptionNotAllowed"
            }
            Self::ModuleAuthorizationEncryptionKeyAgreementMissing => {
                "ModuleAuthorizationEncryptionKeyAgreementMissing"
            }
            Self::ModuleAuthorizationEncryptionModulePathEntryMissing => {
                "ModuleAuthorizationEncryptionModulePathEntryMissing"
            }
            Self::ModuleAuthorizationEncryptionRoleAudienceEntryMissing => {
                "ModuleAuthorizationEncryptionRoleAudienceEntryMissing"
            }
            Self::ModuleAuthorizationEncryptionRoleAudienceMissing => {
                "ModuleAuthorizationEncryptionRoleAudienceMissing"
            }
            Self::EncryptionControlValidateDeliveryAudienceMissing => {
                "EncryptionControlValidateDeliveryAudienceMissing"
            }
            Self::EncryptionControlReadUnauthorized => "EncryptionControlReadUnauthorized",
            Self::EncryptionControlValidateAudienceContextIdInvalid => {
                "EncryptionControlValidateAudienceContextIdInvalid"
            }
            Self::EncryptionControlValidateAudienceKeyIdMismatch => {
                "EncryptionControlValidateAudienceKeyIdMismatch"
            }
            Self::EncryptionControlValidateAudienceMissingRequiredTag => {
                "EncryptionControlValidateAudienceMissingRequiredTag"
            }
            Self::EncryptionControlValidateAudienceRolePathInvalid => {
                "EncryptionControlValidateAudienceRolePathInvalid"
            }
            Self::EncryptionControlValidateAudienceSealKeyIdMismatch => {
                "EncryptionControlValidateAudienceSealKeyIdMismatch"
            }
            Self::EncryptionControlValidateAudienceTagsMismatch => {
                "EncryptionControlValidateAudienceTagsMismatch"
            }
            Self::EncryptionControlValidateAudienceWriterUnauthorized => {
                "EncryptionControlValidateAudienceWriterUnauthorized"
            }
            Self::EncryptionControlValidateDeliveryMissingRequiredTag => {
                "EncryptionControlValidateDeliveryMissingRequiredTag"
            }
            Self::EncryptionControlValidateDeliveryRecipientAuthorityInvalid => {
                "EncryptionControlValidateDeliveryRecipientAuthorityInvalid"
            }
            Self::EncryptionControlValidateDeliveryRecipientMissing => {
                "EncryptionControlValidateDeliveryRecipientMissing"
            }
            Self::EncryptionControlValidateDeliveryTagsMismatch => {
                "EncryptionControlValidateDeliveryTagsMismatch"
            }
            Self::EncryptionControlValidateUnexpectedRecord => {
                "EncryptionControlValidateUnexpectedRecord"
            }
            Self::EncryptionControlValidateDeliveryRecipientRoleRecordMissing => {
                "EncryptionControlValidateDeliveryRecipientRoleRecordMissing"
            }
            Self::EncryptionModuleValidateEncryptedDeliveryMissingEncryption => {
                "EncryptionModuleValidateEncryptedDeliveryMissingEncryption"
            }
            Self::EncryptionModuleValidateGrantKeyAuthorMismatch => {
                "EncryptionModuleValidateGrantKeyAuthorMismatch"
            }
            Self::EncryptionModuleValidateGrantKeyRecipientMismatch => {
                "EncryptionModuleValidateGrantKeyRecipientMismatch"
            }
            Self::EncryptionModuleValidateGrantKeyGrantScopeMismatch => {
                "EncryptionModuleValidateGrantKeyGrantScopeMismatch"
            }
            Self::EncryptionModuleValidateGrantKeyWrappedDeliveryInvalid => {
                "EncryptionModuleValidateGrantKeyWrappedDeliveryInvalid"
            }
            Self::EncryptionModuleValidateSchemaUnexpectedRecord => {
                "EncryptionModuleValidateSchemaUnexpectedRecord"
            }
            Self::RecordsWriteMissingDataInPrevious => "RecordsWriteMissingDataInPrevious",
            Self::RecordsWriteMissingEncodedDataInPrevious => {
                "RecordsWriteMissingEncodedDataInPrevious"
            }
            Self::RecordsWriteNotAllowedAfterDelete => "RecordsWriteNotAllowedAfterDelete",
            Self::RecordsWriteOwnerAndTenantMismatch => "RecordsWriteOwnerAndTenantMismatch",
            Self::RecordsWriteDataCidMismatch => "RecordsWriteDataCidMismatch",
            Self::RecordsWriteDataSizeMismatch => "RecordsWriteDataSizeMismatch",
            Self::RecordsWriteImmutablePropertyChanged => "RecordsWriteImmutablePropertyChanged",
            Self::ModuleAuthorizationImmutableRecord => "ModuleAuthorizationImmutableRecord",
            Self::ModuleAuthorizationSquashBackstop => "ModuleAuthorizationSquashBackstop",
            Self::ModuleAuthorizationActionRulesNotFound => {
                "ModuleAuthorizationActionRulesNotFound"
            }
            Self::ModuleAuthorizationActionNotAllowed => "ModuleAuthorizationActionNotAllowed",
            Self::ModuleAuthorizationStoredInitialWriteActionRulesNotFound => {
                "ModuleAuthorizationStoredInitialWriteActionRulesNotFound"
            }
            Self::ModuleAuthorizationStoredInitialWriteActionNotAllowed => {
                "ModuleAuthorizationStoredInitialWriteActionNotAllowed"
            }
            Self::MessageInterfaceOrMethodUndefined => "MessageInterfaceOrMethodUndefined",
            Self::MessageUnknownInterfaceOrMethod => "MessageUnknownInterfaceOrMethod",
            Self::SchemaValidatorFailure => "SchemaValidatorFailure",
            Self::SchemaValidatorSchemaNotFound => "SchemaValidatorSchemaNotFound",
            Self::MessageParseFailed => "MessageParseFailed",
        }
    }

    /// Whether this code proves a *stored* control record invalid under a newly
    /// accepted module configuration, and so may be purged.
    ///
    /// Deliberately an allowlist, not a catch-all: parse, lookup and I/O
    /// failures mean "unknown", and destroying custody material on an unknown
    /// failure is unrecoverable. A code earns a place here only when it can
    /// only arise from the configuration itself contradicting the record.
    ///
    /// Scoped to the five classes a configuration can own. The wider
    /// alternative — also purging on encryption-policy and type/schema
    /// failures — must be reconciled deliberately rather than by quietly
    /// widening this list. Erring narrow retains a record that a broader rule
    /// would destroy, which is the recoverable direction.
    #[allow(dead_code)] // Caller lands with config repair.
    pub const fn is_control_invalidity(self) -> bool {
        matches!(
            self,
            // Exactly five classes: an invalid role, a governing seal-key
            // mismatch, a write at a `$ref` attachment node, missing action
            // rules, and a disallowed static action.
            Self::EncryptionControlValidateAudienceRolePathInvalid
                | Self::EncryptionControlValidateAudienceSealKeyIdMismatch
                | Self::ModuleAuthorizationRefNodeWriteNotAllowed
                | Self::ModuleAuthorizationStoredInitialWriteActionRulesNotFound
                | Self::ModuleAuthorizationStoredInitialWriteActionNotAllowed
        )
    }

    pub const fn is_missing_dependency(self) -> bool {
        matches!(
            self,
            Self::ModuleAuthorizationModuleNotFound
                | Self::ModulesConfigureComposedModuleNotInstalled
                | Self::ModuleAuthorizationParentRecordNotFound
                | Self::ModuleAuthorizationParentNotFoundConstructingRecordChain
                | Self::RecordsWriteGetInitialWriteNotFound
                | Self::GrantAuthorizationGrantMissing
                | Self::ModuleAuthorizationMatchingRoleRecordNotFound
                | Self::ModuleAuthorizationEncryptionRoleAudienceMissing
                | Self::EncryptionControlValidateDeliveryAudienceMissing
                | Self::EncryptionControlValidateDeliveryRecipientRoleRecordMissing
                | Self::RecordsWriteMissingDataInPrevious
                | Self::RecordsWriteMissingEncodedDataInPrevious
        )
    }
}

impl std::fmt::Display for DwnErrorCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<&str> for DwnErrorCode {
    type Error = ();

    fn try_from(code: &str) -> Result<Self, Self::Error> {
        match code {
            "GeneralJwsVerifierGetPublicKeyNotFound" => {
                Ok(Self::GeneralJwsVerifierGetPublicKeyNotFound)
            }
            "ModuleAuthorizationModuleNotFound" => Ok(Self::ModuleAuthorizationModuleNotFound),
            "ModulesConfigureComposedModuleNotInstalled" => {
                Ok(Self::ModulesConfigureComposedModuleNotInstalled)
            }
            "ModulesConfigureReservedEncryptionControlPath" => {
                Ok(Self::ModulesConfigureReservedEncryptionControlPath)
            }
            "ModulesConfigureDuplicateRefTarget" => Ok(Self::ModulesConfigureDuplicateRefTarget),
            "ModulesConfigureDuplicateUsesModule" => Ok(Self::ModulesConfigureDuplicateUsesModule),
            "ModulesConfigureIncompatibleContractUpdate" => {
                Ok(Self::ModulesConfigureIncompatibleContractUpdate)
            }
            "ModulesConfigureInvalidRefWithoutChildren" => {
                Ok(Self::ModulesConfigureInvalidRefWithoutChildren)
            }
            "ModulesConfigureInvalidRefTypeCollision" => {
                Ok(Self::ModulesConfigureInvalidRefTypeCollision)
            }
            "ModulesConfigureInvalidRefTargetSquash" => {
                Ok(Self::ModulesConfigureInvalidRefTargetSquash)
            }
            "ModulesConfigureInvalidRoleAncestor" => Ok(Self::ModulesConfigureInvalidRoleAncestor),
            "ModulesConfigureInvalidUsesUpdate" => Ok(Self::ModulesConfigureInvalidUsesUpdate),
            "ModulesConfigureMaxDepthExceeded" => Ok(Self::ModulesConfigureMaxDepthExceeded),
            "ModulesConfigureRecordNestingDepthExceeded" => {
                Ok(Self::ModulesConfigureRecordNestingDepthExceeded)
            }
            "ModuleAuthorizationParentRecordNotFound" => {
                Ok(Self::ModuleAuthorizationParentRecordNotFound)
            }
            "ModuleAuthorizationRefNodeWriteNotAllowed" => {
                Ok(Self::ModuleAuthorizationRefNodeWriteNotAllowed)
            }
            "ModuleAuthorizationMissingRuleSet" => Ok(Self::ModuleAuthorizationMissingRuleSet),
            "ModuleAuthorizationParentlessIncorrectModulePath" => {
                Ok(Self::ModuleAuthorizationParentlessIncorrectModulePath)
            }
            "ModuleAuthorizationIncorrectModulePath" => {
                Ok(Self::ModuleAuthorizationIncorrectModulePath)
            }
            "ModuleAuthorizationIncorrectContextId" => {
                Ok(Self::ModuleAuthorizationIncorrectContextId)
            }
            "ModuleAuthorizationParentNotFoundConstructingRecordChain" => {
                Ok(Self::ModuleAuthorizationParentNotFoundConstructingRecordChain)
            }
            "RecordsWriteGetInitialWriteNotFound" => Ok(Self::RecordsWriteGetInitialWriteNotFound),
            "GrantAuthorizationGrantMissing" => Ok(Self::GrantAuthorizationGrantMissing),
            "GrantAuthorizationGrantNotYetActive" => Ok(Self::GrantAuthorizationGrantNotYetActive),
            "GrantAuthorizationGrantExpired" => Ok(Self::GrantAuthorizationGrantExpired),
            "GrantAuthorizationGrantRevoked" => Ok(Self::GrantAuthorizationGrantRevoked),
            "ModuleAuthorizationMatchingRoleRecordNotFound" => {
                Ok(Self::ModuleAuthorizationMatchingRoleRecordNotFound)
            }
            "ModuleAuthorizationNotARole" => Ok(Self::ModuleAuthorizationNotARole),
            "ModuleAuthorizationMissingContextId" => Ok(Self::ModuleAuthorizationMissingContextId),
            "ModuleAuthorizationInvalidType" => Ok(Self::ModuleAuthorizationInvalidType),
            "ModuleAuthorizationInvalidSchema" => Ok(Self::ModuleAuthorizationInvalidSchema),
            "ModuleAuthorizationIncorrectDataFormat" => {
                Ok(Self::ModuleAuthorizationIncorrectDataFormat)
            }
            "ModuleAuthorizationEncryptionRequired" => {
                Ok(Self::ModuleAuthorizationEncryptionRequired)
            }
            "ModuleAuthorizationTagsInvalidSchema" => {
                Ok(Self::ModuleAuthorizationTagsInvalidSchema)
            }
            "ModuleAuthorizationEncryptionNotAllowed" => {
                Ok(Self::ModuleAuthorizationEncryptionNotAllowed)
            }
            "ModuleAuthorizationEncryptionKeyAgreementMissing" => {
                Ok(Self::ModuleAuthorizationEncryptionKeyAgreementMissing)
            }
            "ModuleAuthorizationEncryptionModulePathEntryMissing" => {
                Ok(Self::ModuleAuthorizationEncryptionModulePathEntryMissing)
            }
            "ModuleAuthorizationEncryptionRoleAudienceEntryMissing" => {
                Ok(Self::ModuleAuthorizationEncryptionRoleAudienceEntryMissing)
            }
            "ModuleAuthorizationEncryptionRoleAudienceMissing" => {
                Ok(Self::ModuleAuthorizationEncryptionRoleAudienceMissing)
            }
            "EncryptionControlValidateDeliveryAudienceMissing" => {
                Ok(Self::EncryptionControlValidateDeliveryAudienceMissing)
            }
            "EncryptionControlReadUnauthorized" => Ok(Self::EncryptionControlReadUnauthorized),
            "EncryptionControlValidateAudienceContextIdInvalid" => {
                Ok(Self::EncryptionControlValidateAudienceContextIdInvalid)
            }
            "EncryptionControlValidateAudienceKeyIdMismatch" => {
                Ok(Self::EncryptionControlValidateAudienceKeyIdMismatch)
            }
            "EncryptionControlValidateAudienceMissingRequiredTag" => {
                Ok(Self::EncryptionControlValidateAudienceMissingRequiredTag)
            }
            "EncryptionControlValidateAudienceRolePathInvalid" => {
                Ok(Self::EncryptionControlValidateAudienceRolePathInvalid)
            }
            "EncryptionControlValidateAudienceSealKeyIdMismatch" => {
                Ok(Self::EncryptionControlValidateAudienceSealKeyIdMismatch)
            }
            "EncryptionControlValidateAudienceTagsMismatch" => {
                Ok(Self::EncryptionControlValidateAudienceTagsMismatch)
            }
            "EncryptionControlValidateAudienceWriterUnauthorized" => {
                Ok(Self::EncryptionControlValidateAudienceWriterUnauthorized)
            }
            "EncryptionControlValidateDeliveryMissingRequiredTag" => {
                Ok(Self::EncryptionControlValidateDeliveryMissingRequiredTag)
            }
            "EncryptionControlValidateDeliveryRecipientAuthorityInvalid" => {
                Ok(Self::EncryptionControlValidateDeliveryRecipientAuthorityInvalid)
            }
            "EncryptionControlValidateDeliveryRecipientMissing" => {
                Ok(Self::EncryptionControlValidateDeliveryRecipientMissing)
            }
            "EncryptionControlValidateDeliveryTagsMismatch" => {
                Ok(Self::EncryptionControlValidateDeliveryTagsMismatch)
            }
            "EncryptionControlValidateUnexpectedRecord" => {
                Ok(Self::EncryptionControlValidateUnexpectedRecord)
            }
            "EncryptionControlValidateDeliveryRecipientRoleRecordMissing" => {
                Ok(Self::EncryptionControlValidateDeliveryRecipientRoleRecordMissing)
            }
            "EncryptionModuleValidateEncryptedDeliveryMissingEncryption" => {
                Ok(Self::EncryptionModuleValidateEncryptedDeliveryMissingEncryption)
            }
            "EncryptionModuleValidateGrantKeyAuthorMismatch" => {
                Ok(Self::EncryptionModuleValidateGrantKeyAuthorMismatch)
            }
            "EncryptionModuleValidateGrantKeyRecipientMismatch" => {
                Ok(Self::EncryptionModuleValidateGrantKeyRecipientMismatch)
            }
            "EncryptionModuleValidateGrantKeyGrantScopeMismatch" => {
                Ok(Self::EncryptionModuleValidateGrantKeyGrantScopeMismatch)
            }
            "EncryptionModuleValidateGrantKeyWrappedDeliveryInvalid" => {
                Ok(Self::EncryptionModuleValidateGrantKeyWrappedDeliveryInvalid)
            }
            "EncryptionModuleValidateSchemaUnexpectedRecord" => {
                Ok(Self::EncryptionModuleValidateSchemaUnexpectedRecord)
            }
            "RecordsWriteMissingDataInPrevious" => Ok(Self::RecordsWriteMissingDataInPrevious),
            "RecordsWriteMissingEncodedDataInPrevious" => {
                Ok(Self::RecordsWriteMissingEncodedDataInPrevious)
            }
            "RecordsWriteNotAllowedAfterDelete" => Ok(Self::RecordsWriteNotAllowedAfterDelete),
            "RecordsWriteOwnerAndTenantMismatch" => Ok(Self::RecordsWriteOwnerAndTenantMismatch),
            "RecordsWriteDataCidMismatch" => Ok(Self::RecordsWriteDataCidMismatch),
            "RecordsWriteDataSizeMismatch" => Ok(Self::RecordsWriteDataSizeMismatch),
            "RecordsWriteImmutablePropertyChanged" => {
                Ok(Self::RecordsWriteImmutablePropertyChanged)
            }
            "ModuleAuthorizationImmutableRecord" => Ok(Self::ModuleAuthorizationImmutableRecord),
            "ModuleAuthorizationSquashBackstop" => Ok(Self::ModuleAuthorizationSquashBackstop),
            "ModuleAuthorizationActionRulesNotFound" => {
                Ok(Self::ModuleAuthorizationActionRulesNotFound)
            }
            "ModuleAuthorizationActionNotAllowed" => Ok(Self::ModuleAuthorizationActionNotAllowed),
            "ModuleAuthorizationStoredInitialWriteActionRulesNotFound" => {
                Ok(Self::ModuleAuthorizationStoredInitialWriteActionRulesNotFound)
            }
            "ModuleAuthorizationStoredInitialWriteActionNotAllowed" => {
                Ok(Self::ModuleAuthorizationStoredInitialWriteActionNotAllowed)
            }
            "MessageInterfaceOrMethodUndefined" => Ok(Self::MessageInterfaceOrMethodUndefined),
            "MessageUnknownInterfaceOrMethod" => Ok(Self::MessageUnknownInterfaceOrMethod),
            "SchemaValidatorFailure" => Ok(Self::SchemaValidatorFailure),
            "SchemaValidatorSchemaNotFound" => Ok(Self::SchemaValidatorSchemaNotFound),
            "MessageParseFailed" => Ok(Self::MessageParseFailed),
            _ => Err(()),
        }
    }
}

/// A DWN failure with a stable machine-readable code and optional structured data.
#[derive(Error, Debug, Clone, PartialEq)]
#[error("{code}: {detail}")]
pub struct DwnError {
    pub code: DwnErrorCode,
    pub detail: String,
    pub info: Option<DwnErrorInfo>,
}

impl DwnError {
    pub fn new(code: DwnErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            info: None,
        }
    }

    pub fn with_info(mut self, info: DwnErrorInfo) -> Self {
        self.info = Some(info);
        self
    }
}

/// Convert a `PoisonError` (or any `RwLock`/`Mutex` lock failure) into a
/// [`StoreError::InternalException`].
///
/// Usage:
///
/// ```ignore
/// let guard = state.read().map_err(crate::lock_error)?;
/// ```
///
/// `RwLock`/`Mutex` poisoning is a programmer-visible signal that an
/// earlier critical section panicked. Inside the in-memory store
/// scaffolds that live alongside the trait definitions, the only safe
/// recovery is to bail out of the operation rather than `unwrap()` and
/// re-panic into the runtime.
pub fn lock_error<T>(err: T) -> StoreError
where
    T: std::fmt::Display,
{
    StoreError::InternalException(format!("lock poisoned: {err}"))
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("error operating store: {0}")]
    StoreError(#[from] StoreError),

    #[error("error processing message: {0}")]
    MessageError(#[from] MessageStoreError),

    #[error("error processing data: {0}")]
    DataError(#[from] DataStoreError),

    #[error("error processing event log: {0}")]
    EventLogError(#[from] EventLogError),

    #[error("error processing resumable task: {0}")]
    ResumableTaskError(#[from] ResumableTaskStoreError),

    #[error("error processing event stream: {0}")]
    EventStreamError(#[from] EventStreamError),
}

#[derive(Error, Debug)]
pub enum StoreError {
    #[error("error opening database: {0}")]
    OpenError(String),

    #[error("no database initialized")]
    NoInitError,

    #[error("internal store error: {0}")]
    InternalException(String),

    #[error("incompatible database: {reason}; {action}")]
    IncompatibleDatabase { reason: String, action: String },

    #[error("unable to find record")]
    NotFound,

    #[error("unable to perform duable message replication: {0}")]
    ReplicationError(#[from] MessageReplicationError),
}

#[derive(Error, Debug)]
pub enum MessageStoreError {
    #[error("error operating the store: {0}")]
    StoreError(#[from] StoreError),

    #[error("failed to encode message: {0}")]
    MessageEncodeError(#[from] serde_json::Error),

    #[error("failed to decode message: {0}")]
    MessageDecodeError(#[source] serde_json::Error),

    #[error("failed to serde encode message: {0}")]
    SerdeEncodeError(#[from] serde_ipld_dagcbor::error::EncodeError<TryReserveError>),

    #[error("failed to serde decode message: {0}")]
    SerdeDecodeError(#[from] serde_ipld_dagcbor::error::DecodeError<Infallible>),

    #[error("failed to encode cid")]
    CidEncodeError(#[from] ipld_core::cid::Error),

    #[error("failed to decode cid")]
    CidDecodeError(#[source] ipld_core::cid::Error),

    #[error("unable to perform query: {0}")]
    QueryError(#[from] QueryError),

    #[error("unable to create filters: {0}")]
    FilterError(#[from] FilterError),
}

#[derive(Error, Debug)]
pub enum MessageReplicationError {
    #[error("fingerprint scopes mismatch for existing feed entry")]
    FingerprintScopesMismatch,

    #[error("feed position overflow")]
    FeedPositionOverflow,

    #[error("encodedData must be a string or null")]
    InvalidEncodedData,

    #[error("failed to compute message cid: {0}")]
    MissingMessageCid(#[from] ipld_core::cid::Error),

    #[error("cids mismatch for existing feed entry: expected {expected}, actual {actual}")]
    CidsMismatch { expected: String, actual: String },

    #[error("feed entry exists without corresponding message: {message_cid}")]
    MissingMessage { message_cid: String },
}

#[derive(Error, Debug)]
pub enum DataStoreError {
    #[error("error opening database: {0}")]
    OpenError(String),

    #[error("no database initialized")]
    NoInitError,

    #[error("error operating the store: {0}")]
    StoreError(#[from] StoreError),

    #[error("unable to read data from buffer")]
    ReadError(#[from] std::io::Error),
}

#[derive(Error, Debug)]
pub enum EventLogError {
    #[error("progress token gap: {0:?}")]
    ProgressGap(Box<ProgressGapInfo>),

    #[error("invalid progress token position: {0}")]
    InvalidProgressToken(String),

    #[error("error operating the store: {0}")]
    StoreError(#[from] StoreError),

    #[error("unable to create filters: {0}")]
    FilterError(#[from] FilterError),

    #[error("unable to perform query: {0}")]
    QueryError(#[from] QueryError),

    #[error("unsupported event log read option: {0}")]
    UnsupportedReadOption(String),

    #[error("event log is closed")]
    Closed,
}

#[derive(Error, Debug)]
pub enum ResumableTaskStoreError {
    #[error("error operating the store: {0}")]
    StoreError(#[from] StoreError),

    #[error("unable to perform query: {0}")]
    QueryError(#[from] QueryError),

    #[error("unable to create filters: {0}")]
    FilterError(#[from] FilterError),

    #[error("unable to decode task id: {0}")]
    TaskIdDecodeError(#[from] ulid::DecodeError),
}

#[derive(Error, Debug)]
pub enum EventStreamError {
    #[error("error operating the store: {0}")]
    StoreError(#[from] StoreError),

    #[error("actor error: {0}")]
    ActorError(#[from] xtra::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    // Covers: ENBOX-ERR-001
    #[test]
    fn module_type_error_codes_round_trip() {
        for code in [
            DwnErrorCode::ModuleAuthorizationInvalidType,
            DwnErrorCode::ModuleAuthorizationInvalidSchema,
            DwnErrorCode::ModuleAuthorizationIncorrectDataFormat,
        ] {
            let text = code.as_str();
            assert_eq!(
                DwnErrorCode::try_from(text),
                Ok(code),
                "{text} must parse back to its variant"
            );
        }
    }
}

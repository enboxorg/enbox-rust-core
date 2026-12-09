pub mod control;
pub mod errors;
pub mod grant_key_coverage;
pub mod scopes;

use crate::auth::jws::{
    permission_grant_invocation, AuthorizationPayloadData, PermissionGrantInvocation,
    RecordsWriteAuthorizationPayloadData,
};
use crate::descriptors::RECORDS;
use crate::encryption::ENCRYPTION_MODULE_URI;
pub use crate::permissions::errors::AuthorizationValidationError;
pub use crate::permissions::errors::DelegationSide;
use crate::permissions::errors::{
    AuthorizationRequestError, GrantError, GrantMessageTypeError, ModuleValidationError,
    PermissionError,
};
pub use crate::permissions::scopes::{
    ContextId, MessagesScope, MessagesSelector, ModulePath, ModulesMethod, ModulesScope,
    PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
};
use crate::permissions::scopes::{ModuleScopeTarget, OwnedModuleScopeTarget};
use crate::stores::MessageStore;
use crate::MessageKind;

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::auth::resolver::DidResolver;
use crate::auth::{Authorization, Jws, JwsError};
use crate::cid::generate_cid_from_serialized;
use crate::descriptors::{
    messages::record_id,
    records::{records_write_descriptor, write_fields},
    Descriptor, MessageDescriptor, Modules, ModulesConfigureDescriptor, ModulesQueryDescriptor,
    Records, RecordsWriteDescriptor,
};
use crate::filters::{
    message_filters::Messages as MessagesFilter, message_filters::Records as RecordsFilter,
};
use crate::filters::{Filter, FilterKey, Filters};
use crate::interfaces::messages::modules::{
    Action, ActionWho, Can, Definition, RuleSet, Size, Type, Who,
};
use crate::ser::serialize_datetime;
use crate::{Message, MessageSort, Pagination, SortDirection, Value};

pub const PERMISSIONS_MODULE_URI: &str = "https://identity.foundation/dwn/permissions";
pub const PERMISSIONS_REQUEST_PATH: &str = "request";
pub const PERMISSIONS_GRANT_PATH: &str = "grant";
pub const PERMISSIONS_REVOCATION_PATH: &str = "grant/revocation";

pub(crate) const MAX_ENCODED_DATA_SIZE: u64 = 30_000;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum VerifiedAuthorizationPayload {
    Generic(AuthorizationPayloadData),
    RecordsWrite(RecordsWriteAuthorizationPayloadData),
}

impl VerifiedAuthorizationPayload {
    pub(crate) fn descriptor_cid(&self) -> &str {
        match self {
            VerifiedAuthorizationPayload::Generic(payload) => payload.descriptor_cid.as_str(),
            VerifiedAuthorizationPayload::RecordsWrite(payload) => payload.descriptor_cid.as_str(),
        }
    }

    pub(crate) fn delegated_grant_id(&self) -> Option<&str> {
        match self {
            VerifiedAuthorizationPayload::Generic(payload) => payload.delegated_grant_id.as_deref(),
            VerifiedAuthorizationPayload::RecordsWrite(payload) => {
                payload.delegated_grant_id.as_deref()
            }
        }
    }

    pub(crate) fn permission_grant_invocation(
        &self,
    ) -> Result<PermissionGrantInvocation, GrantError> {
        match self {
            VerifiedAuthorizationPayload::Generic(payload) => permission_grant_invocation(
                payload.permission_grant_id.as_deref(),
                payload.permission_grant_ids.as_deref(),
            )
            .map_err(GrantError::InvalidGrant),
            VerifiedAuthorizationPayload::RecordsWrite(payload) => {
                permission_grant_invocation(payload.permission_grant_id.as_deref(), None)
                    .map_err(GrantError::InvalidGrant)
            }
        }
    }

    pub(crate) fn module_role(&self) -> Option<&str> {
        match self {
            VerifiedAuthorizationPayload::Generic(payload) => payload.module_role.as_deref(),
            VerifiedAuthorizationPayload::RecordsWrite(payload) => payload.module_role.as_deref(),
        }
    }

    pub(crate) fn as_records_write(&self) -> Option<&RecordsWriteAuthorizationPayloadData> {
        match self {
            VerifiedAuthorizationPayload::RecordsWrite(payload) => Some(payload),
            _ => None,
        }
    }
}

/// A verified owner countersignature.
///
/// Mirrors the author/`authorDelegatedGrant` pair: the DWN owner may sign a
/// message directly, or delegate that to a grantee. Present only once the
/// countersignature has actually been verified — the wire fields alone say
/// nothing, and treating their presence as proof would let any writer claim to
/// be countersigned by the tenant.
#[derive(Debug, Clone, PartialEq)]
pub struct OwnerAuthorization {
    /// The owner the countersignature speaks for: the grantor under
    /// delegation, otherwise the signer itself.
    pub owner: String,
    /// Who actually signed; differs from `owner` only under delegation.
    pub signer: String,
    pub delegated_grant: Option<PermissionGrant>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizationContext {
    pub signer: String,
    pub author: String,
    pub(crate) payload: VerifiedAuthorizationPayload,
    pub permission_grant_invocation: PermissionGrantInvocation,
    pub author_delegated_grant: Option<PermissionGrant>,
    /// Verified owner countersignature, when the message carries one.
    pub owner: Option<OwnerAuthorization>,
}

impl AuthorizationContext {
    pub fn permission_grant_id(&self) -> Option<&str> {
        match &self.permission_grant_invocation {
            PermissionGrantInvocation::Single(id) => Some(id.as_str()),
            _ => None,
        }
    }

    pub fn permission_grant_ids(&self) -> Option<&[String]> {
        match &self.permission_grant_invocation {
            PermissionGrantInvocation::Multi(ids) => Some(ids),
            _ => None,
        }
    }

    pub fn module_role(&self) -> Option<&str> {
        self.payload.module_role()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PermissionGrant {
    pub id: String,
    pub grantor: String,
    pub grantee: String,
    pub date_granted: chrono::DateTime<chrono::Utc>,
    pub date_expires: chrono::DateTime<chrono::Utc>,
    pub delegated: Option<bool>,
    pub scope: PermissionScope,
    pub conditions: Option<PermissionConditions>,
    pub description: Option<String>,
    pub request_id: Option<String>,
    pub connect_session: Option<ConnectSessionMetadata>,
}

/// Parsed permission request Record data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRequest {
    pub id: String,
    pub requester: String,
    pub delegated: bool,
    pub scope: PermissionScope,
    pub description: Option<String>,
    pub conditions: Option<PermissionConditions>,
}

/// Parsed permission revocation Record data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRevocation {
    pub id: String,
    pub grant_id: String,
    pub description: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PermissionConditions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<PermissionConditionPublication>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum PermissionConditionPublication {
    Required,
    Prohibited,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PermissionRequestData {
    pub delegated: bool,
    pub scope: PermissionScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditions: Option<PermissionConditions>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ConnectSessionTransport {
    Relay,
    PostMessage,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectSessionMetadata {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub languages: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<ConnectSessionTransport>,
    #[serde(serialize_with = "serialize_datetime")]
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(serialize_with = "serialize_datetime")]
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct PermissionGrantData {
    #[serde(
        rename = "dateExpires",
        serialize_with = "crate::ser::serialize_datetime"
    )]
    pub date_expires: chrono::DateTime<chrono::Utc>,
    pub scope: PermissionScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "requestId", skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditions: Option<PermissionConditions>,
    #[serde(rename = "connectSession", skip_serializing_if = "Option::is_none")]
    pub connect_session: Option<ConnectSessionMetadata>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessagesGrantAccess {
    pub metadata_only: bool,
}

pub struct ValidatedMessagesGrantSet {
    grants: Vec<PermissionGrant>,
}

impl ValidatedMessagesGrantSet {
    fn has_unscoped_grants(&self) -> bool {
        self.grants.iter().any(|grant| grant.scope.is_unscoped())
    }

    /// Whether a filter is only matched by subtree grants.
    ///
    /// Returns `None` when no grant matches the filter at all. Any matching
    /// unscoped or module-root grant makes the filter a full-access target.
    fn filter_metadata_only(&self, filter: &MessagesFilter) -> Option<bool> {
        let target: ModuleScopeTarget<'_> = filter.into();
        let mut matched = false;
        let mut metadata_only = true;

        for grant in &self.grants {
            if grant.scope.matches_module_target(&target) {
                matched = true;
                metadata_only &= grant.scope.is_subtree_scope();
            }
        }

        matched.then_some(metadata_only)
    }

    /// Resolves whether any grant covers `message`, and whether every covering
    /// grant is subtree-scoped.
    async fn covering_access<MS: MessageStore + Sync>(
        &self,
        tenant: &str,
        message: &Message<Descriptor>,
        message_store: &MS,
    ) -> Result<Option<MessagesReadGrantAccess>, PermissionError> {
        // An unscoped grant covers the full feed, including records in a core
        // module whose own tags leave them without a resolvable scope target.
        if self.has_unscoped_grants() {
            return Ok(Some(MessagesReadGrantAccess::Full));
        }

        let ResolvedMessagesScopeTarget::Match {
            target,
            core_module,
        } = resolve_messages_scope_target(tenant, message, message_store).await?
        else {
            return Ok(None);
        };

        let mut covered = false;
        let mut metadata_only = true;

        for grant in &self.grants {
            // Subtree grants cannot reach core-module support records.
            if core_module && grant.scope.is_subtree_scope() {
                continue;
            }
            if grant.scope.matches_module_target(&target.as_ref()) {
                covered = true;
                metadata_only &= grant.scope.is_subtree_scope();
            }
        }

        Ok(covered.then_some(if metadata_only {
            MessagesReadGrantAccess::MetadataOnly
        } else {
            MessagesReadGrantAccess::Full
        }))
    }
}

/// Resolves the scope target a message represents for grant matching.
///
/// Permission-module records map to their embedded scope; encryption-module
/// records map to their `module` tag and optional `modulePath` and `contextId`
/// tags. Records belonging to a core module are flagged so subtree grants can
/// be excluded before target matching.
async fn resolve_messages_scope_target<MS: MessageStore + Sync>(
    tenant: &str,
    message: &Message<Descriptor>,
    message_store: &MS,
) -> Result<ResolvedMessagesScopeTarget, PermissionError> {
    match &message.descriptor {
        Descriptor::Records(records) => match records.as_ref() {
            Records::Write(write) => {
                let context_id = context_id(message);

                if write.module == PERMISSIONS_MODULE_URI {
                    let embedded_scope =
                        get_scope_from_permission_record(tenant, message_store, message).await?;
                    let Some(module) = embedded_scope.module() else {
                        return Ok(ResolvedMessagesScopeTarget::Unmatchable);
                    };
                    return Ok(ResolvedMessagesScopeTarget::Match {
                        target: OwnedModuleScopeTarget {
                            module: Some(module.to_string()),
                            module_path: embedded_scope.module_path().map(str::to_owned),
                            context_id,
                        },
                        core_module: true,
                    });
                }

                if write.module == ENCRYPTION_MODULE_URI {
                    let tags = write.tags.as_ref();
                    let Some(module) = tags.and_then(|tags| string_tag(tags, "module")) else {
                        return Ok(ResolvedMessagesScopeTarget::Unmatchable);
                    };
                    return Ok(ResolvedMessagesScopeTarget::Match {
                        target: OwnedModuleScopeTarget {
                            module: Some(module.to_string()),
                            module_path: tags
                                .and_then(|tags| string_tag(tags, "modulePath"))
                                .map(str::to_owned),
                            context_id: tags
                                .and_then(|tags| string_tag(tags, "contextId"))
                                .map(str::to_owned),
                        },
                        core_module: true,
                    });
                }

                Ok(ResolvedMessagesScopeTarget::Match {
                    target: OwnedModuleScopeTarget {
                        module: Some(write.module.clone()),
                        module_path: Some(write.module_path.clone()),
                        context_id,
                    },
                    core_module: false,
                })
            }
            Records::Delete(delete) => {
                let newest_write =
                    fetch_newest_write(tenant, &delete.record_id, message_store).await?;
                Box::pin(resolve_messages_scope_target(
                    tenant,
                    &newest_write,
                    message_store,
                ))
                .await
            }
            _ => Err(GrantError::InvalidRecordsDescriptorType.into()),
        },
        Descriptor::Modules(modules) => match modules.as_ref() {
            Modules::Configure(configure) => Ok(ResolvedMessagesScopeTarget::Match {
                target: OwnedModuleScopeTarget {
                    module: Some(configure.definition.module.clone()),
                    module_path: None,
                    context_id: None,
                },
                core_module: false,
            }),
            _ => Err(GrantError::InvalidModuleDescriptorType.into()),
        },
        _ => Err(GrantError::InvalidDescriptorType.into()),
    }
}

/// The outcome of mapping a message onto a grant scope target.
enum ResolvedMessagesScopeTarget {
    /// The message has no scope target any grant can match.
    Unmatchable,
    /// The message is described by this target.
    Match {
        target: OwnedModuleScopeTarget,
        core_module: bool,
    },
}

fn string_tag<'a>(tags: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a str> {
    match tags.get(key) {
        Some(Value::String(value)) => Some(value.as_str()),
        _ => None,
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PermissionRevocationData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordsGrantAuthorizationKind {
    Write,
    Read,
    Query,
    Count,
    Delete,
    Subscribe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessagesReadGrantAccess {
    Full,
    MetadataOnly,
}

pub fn permissions_module_definition() -> Definition {
    Definition {
        module: PERMISSIONS_MODULE_URI.to_string(),
        published: true,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([
            (
                "request".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            ),
            (
                "grant".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            ),
            (
                "revocation".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            ),
        ]),
        structure: BTreeMap::from([
            (
                "request".to_string(),
                RuleSet {
                    immutable: Some(true),
                    size: Some(Size {
                        min: None,
                        max: Some(10_000),
                    }),
                    actions: vec![Action::Who(ActionWho {
                        who: Who::Anyone,
                        of: None,
                        can: vec![Can::Create],
                    })],
                    ..Default::default()
                },
            ),
            (
                "grant".to_string(),
                RuleSet {
                    immutable: Some(true),
                    size: Some(Size {
                        min: None,
                        max: Some(10_000),
                    }),
                    actions: vec![Action::Who(ActionWho {
                        who: Who::Recipient,
                        of: Some("grant".to_string()),
                        can: vec![Can::Read],
                    })],
                    rules: BTreeMap::from([(
                        "revocation".to_string(),
                        RuleSet {
                            immutable: Some(true),
                            size: Some(Size {
                                min: None,
                                max: Some(10_000),
                            }),
                            actions: vec![Action::Who(ActionWho {
                                who: Who::Anyone,
                                of: None,
                                can: vec![Can::Read],
                            })],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
        ]),
    }
}

pub enum AuthorizationPayloadKind {
    RecordsWrite,
    Direct,
    MessageGrantSet,
    NoGrant,
}

fn authorization_payload_kind(message: &Message<Descriptor>) -> AuthorizationPayloadKind {
    match &message.descriptor {
        Descriptor::Records(records) => match records.as_ref() {
            Records::Write(_) => AuthorizationPayloadKind::RecordsWrite,
            _ => AuthorizationPayloadKind::Direct,
        },
        Descriptor::Modules(modules) => match modules.as_ref() {
            Modules::Configure(_) | Modules::Query(_) => AuthorizationPayloadKind::Direct,
        },
        Descriptor::Messages(messages) => match messages.as_ref() {
            crate::descriptors::Messages::Read(_)
            | crate::descriptors::Messages::Query(_)
            | crate::descriptors::Messages::Subscribe(_) => {
                AuthorizationPayloadKind::MessageGrantSet
            }
            crate::descriptors::Messages::Sync(_) => AuthorizationPayloadKind::NoGrant,
        },
    }
}

fn validate_invocation_and_kind(
    message: &Message<Descriptor>,
    payload: &VerifiedAuthorizationPayload,
) -> Result<PermissionGrantInvocation, GrantError> {
    let descriptor_invocation = message.permission_grant_invocation();
    let payload_invocation = payload.permission_grant_invocation()?;

    if descriptor_invocation != payload_invocation {
        return Err(GrantError::InvalidGrant(
            AuthorizationRequestError::SignatureMismatch.into(),
        ));
    }

    match (authorization_payload_kind(message), &payload_invocation) {
        (
            AuthorizationPayloadKind::RecordsWrite,
            PermissionGrantInvocation::None | PermissionGrantInvocation::Single(_),
        )
        | (
            AuthorizationPayloadKind::Direct,
            PermissionGrantInvocation::None | PermissionGrantInvocation::Single(_),
        )
        | (
            AuthorizationPayloadKind::MessageGrantSet,
            PermissionGrantInvocation::None | PermissionGrantInvocation::Multi(_),
        )
        | (AuthorizationPayloadKind::NoGrant, PermissionGrantInvocation::None) => {
            Ok(payload_invocation)
        }
        _ => Err(GrantError::InvalidDescriptorType),
    }
}

pub async fn validate_authorization_signature(
    message: &Message<Descriptor>,
    did_resolver: Option<&dyn DidResolver>,
    required: bool,
) -> Result<Option<AuthorizationContext>, AuthorizationValidationError> {
    validate_authorization_signature_inner(message, did_resolver, required, true)
        .await
        .map_err(|error| match error {
            // Authorization parsing/validation errors remain distinguishable to
            // request handlers, preserving their 400 response behavior.
            GrantError::InvalidGrant(error) => error,
            // Grant parsing failures encountered while validating an embedded
            // delegated grant are malformed authorization requests as well.
            error => AuthorizationValidationError::BadRequest(
                AuthorizationRequestError::ValidationError(error.to_string()),
            ),
        })
}

fn validate_records_write_payload(
    message: &Message<Descriptor>,
    payload: &VerifiedAuthorizationPayload,
) -> Result<(), GrantError> {
    let payload = payload.as_records_write().ok_or(GrantError::InvalidGrant(
        AuthorizationRequestError::ValidationError("RecordsWrite payload expected".to_string())
            .into(),
    ))?;

    let context_id = context_id(message).ok_or(GrantError::InvalidGrant(
        AuthorizationRequestError::SignatureMismatch.into(),
    ))?;
    let record_id = record_id(message).ok_or(GrantError::InvalidGrant(
        AuthorizationRequestError::SignatureMismatch.into(),
    ))?;

    if payload.context_id != context_id {
        return Err(GrantError::InvalidGrant(
            AuthorizationRequestError::SignatureMismatch.into(),
        ));
    }

    if payload.record_id != record_id {
        return Err(GrantError::InvalidGrant(
            AuthorizationRequestError::SignatureMismatch.into(),
        ));
    }

    let attestation_cid = write_fields(message)
        .map_err(ModuleValidationError::from)?
        .attestation
        .as_ref()
        .map(|attestation| {
            generate_cid_from_serialized(attestation).map_err(|err| {
                GrantError::InvalidGrant(
                    AuthorizationRequestError::ValidationError(err.to_string()).into(),
                )
            })
        })
        .transpose()?;

    let encryption_cid = write_fields(message)
        .map_err(ModuleValidationError::from)?
        .encryption
        .as_ref()
        .map(|encryption| {
            generate_cid_from_serialized(encryption).map_err(|err| {
                GrantError::InvalidGrant(
                    AuthorizationRequestError::ValidationError(err.to_string()).into(),
                )
            })
        })
        .transpose()?;

    payload
        .attestation_cid
        .as_ref()
        .map(|payload_attestation_cid| {
            attestation_cid
                .ok_or(GrantError::InvalidGrant(
                    AuthorizationRequestError::SignatureMismatch.into(),
                ))
                .and_then(|attestation| {
                    if attestation.to_string() != *payload_attestation_cid {
                        return Err(GrantError::InvalidGrant(
                            AuthorizationRequestError::SignatureMismatch.into(),
                        ));
                    }
                    Ok(())
                })
        })
        .transpose()?;

    match payload.encryption_cid.as_ref() {
        Some(payload_encryption_cid) => {
            let encryption_cid = encryption_cid.ok_or(GrantError::InvalidGrant(
                AuthorizationRequestError::SignatureMismatch.into(),
            ))?;
            if encryption_cid.to_string() != *payload_encryption_cid {
                return Err(GrantError::InvalidGrant(
                    AuthorizationRequestError::SignatureMismatch.into(),
                ));
            }
        }
        None => {
            if encryption_cid.is_some() {
                return Err(GrantError::InvalidGrant(
                    AuthorizationRequestError::SignatureMismatch.into(),
                ));
            }
        }
    }

    // compute delegated grant Cid
    let delegated_grant_cid = write_fields(message)
        .map_err(ModuleValidationError::from)?
        .authorization
        .author_delegated_grant
        .as_ref()
        .map(|grant| {
            grant.cid().map_err(|err| {
                GrantError::InvalidGrant(
                    AuthorizationRequestError::ValidationError(err.to_string()).into(),
                )
            })
        })
        .map(|c| c.map(|cid| cid.to_string()))
        .transpose()?;

    if payload.delegated_grant_id != delegated_grant_cid {
        return Err(GrantError::InvalidGrant(
            AuthorizationRequestError::SignatureMismatch.into(),
        ));
    }

    Ok(())
}

async fn validate_authorization_signature_inner(
    message: &Message<Descriptor>,
    did_resolver: Option<&dyn DidResolver>,
    required: bool,
    validate_delegated_grant: bool,
) -> Result<Option<AuthorizationContext>, GrantError> {
    let authorization = message.fields.authorization();

    if authorization.is_empty() && required {
        return Err(AuthorizationValidationError::BadRequest(
            AuthorizationRequestError::SignatureRequired,
        )
        .into());
    } else if authorization.is_empty() {
        return Ok(None);
    }

    let jws = &authorization.signature;
    let signature_count = jws.signatures.as_ref().map(Vec::len).unwrap_or(0);
    if signature_count != 1 {
        return Err(AuthorizationValidationError::BadRequest(
            AuthorizationRequestError::ExpectedOneSignature,
        )
        .into());
    }

    let payload = match authorization_payload_kind(message) {
        AuthorizationPayloadKind::RecordsWrite => {
            let payload = VerifiedAuthorizationPayload::RecordsWrite(decode_jws_payload(jws)?);
            validate_descriptor_cid(message, payload.descriptor_cid().to_string())?;
            validate_invocation_and_kind(message, &payload)?;
            validate_records_write_payload(message, &payload)?;
            payload
        }
        _ => {
            let payload = VerifiedAuthorizationPayload::Generic(decode_jws_payload(jws)?);
            validate_descriptor_cid(message, payload.descriptor_cid().to_string())?;
            validate_invocation_and_kind(message, &payload)?;
            payload
        }
    };

    validate_descriptor_cid(message, payload.descriptor_cid().to_string())?;

    let permission_grants = validate_permission_grant(message, &payload)?;
    let unverified_signer =
        signer_did_from_jws(jws).map_err(AuthorizationValidationError::BadRequest)?;
    let signer = match did_resolver {
        Some(resolver) => jws
            .verify_signatures(resolver)
            .await
            .map_err(|err| AuthorizationValidationError::BadRequest(err.into()))?
            .into_iter()
            .next()
            .ok_or(AuthorizationValidationError::BadRequest(
                AuthorizationRequestError::NoSignerFound,
            ))?,
        None => unverified_signer,
    };

    let mut author = signer.clone();
    let mut author_delegated_grant = None;
    if validate_delegated_grant {
        author_delegated_grant = validate_embedded_delegated_grant(
            DelegationSide::Author,
            authorization.author_delegated_grant.as_deref(),
            payload.delegated_grant_id(),
            &signer,
            did_resolver,
        )
        .await?;
        if let Some(grant) = &author_delegated_grant {
            author = grant.grantor.clone();
        }
    }

    let owner = validate_owner_signature(message, authorization, did_resolver).await?;

    Ok(Some(AuthorizationContext {
        signer,
        author,
        payload,
        permission_grant_invocation: permission_grants,
        author_delegated_grant,
        owner,
    }))
}

/// Verifies an owner countersignature, if present.
///
/// Until now these fields were parsed and never checked, so a forged
/// `ownerSignature` was carried along unexamined. Verifying here — beside the
/// author signature, in the one function every handler's authorization flows
/// through — means no caller can forget to. Nothing in this repository
/// produces owner signatures yet, so this only starts rejecting messages that
/// were always invalid.
async fn validate_owner_signature(
    message: &Message<Descriptor>,
    authorization: &Authorization,
    did_resolver: Option<&dyn DidResolver>,
) -> Result<Option<OwnerAuthorization>, GrantError> {
    let Some(owner_signature) = &authorization.owner_signature else {
        // A delegated grant with nothing countersigning it authorizes nobody.
        if authorization.owner_delegated_grant.is_some() {
            return Err(AuthorizationValidationError::BadRequest(
                AuthorizationRequestError::DelegatedGrantIdExistenceMismatch(DelegationSide::Owner),
            )
            .into());
        }
        return Ok(None);
    };

    let unverified_signer =
        signer_did_from_jws(owner_signature).map_err(AuthorizationValidationError::BadRequest)?;
    let signer = match did_resolver {
        Some(resolver) => owner_signature
            .verify_signatures(resolver)
            .await
            .map_err(|err| AuthorizationValidationError::BadRequest(err.into()))?
            .into_iter()
            .next()
            .ok_or(AuthorizationValidationError::BadRequest(
                AuthorizationRequestError::NoSignerFound,
            ))?,
        None => unverified_signer,
    };

    // The countersignature must commit to this descriptor, not another.
    let payload: AuthorizationPayloadData = decode_jws_payload(owner_signature)?;
    validate_descriptor_cid(message, payload.descriptor_cid.clone())?;

    let delegated_grant = validate_embedded_delegated_grant(
        DelegationSide::Owner,
        authorization.owner_delegated_grant.as_deref(),
        payload.delegated_grant_id.as_deref(),
        &signer,
        did_resolver,
    )
    .await?;

    let owner = delegated_grant
        .as_ref()
        .map(|grant| grant.grantor.clone())
        .unwrap_or_else(|| signer.clone());

    Ok(Some(OwnerAuthorization {
        owner,
        signer,
        delegated_grant,
    }))
}

/// Binds an embedded delegated grant to the signature that invoked it.
///
/// Four commitments, none of which the later lifetime, scope or grantee checks
/// can establish after the fact:
///
/// - the signed `delegatedGrantId` and the embedded grant both exist, or
///   neither does;
/// - the embedded grant is the one whose CID was actually signed;
/// - the grant is delegable at all;
/// - it was issued to whoever signed.
///
/// Without them a perfectly valid signature can be paired with an unsigned
/// choice of grant: the signature proves the signer approved *some* delegation,
/// never that they approved this one. Author and owner delegation are the same
/// mechanism hung off different signatures, so they share this validator rather
/// than each growing their own partial version of it.
async fn validate_embedded_delegated_grant(
    side: DelegationSide,
    grant_message: Option<&Message<RecordsWriteDescriptor>>,
    signed_grant_id: Option<&str>,
    signer: &str,
    did_resolver: Option<&dyn DidResolver>,
) -> Result<Option<PermissionGrant>, GrantError> {
    let bad_request = |error: AuthorizationRequestError| -> GrantError {
        AuthorizationValidationError::BadRequest(error).into()
    };

    let (grant_message, signed_grant_id) = match (grant_message, signed_grant_id) {
        (Some(grant_message), Some(signed_grant_id)) => (grant_message, signed_grant_id),
        (None, None) => return Ok(None),
        _ => {
            return Err(bad_request(
                AuthorizationRequestError::DelegatedGrantIdExistenceMismatch(side),
            ))
        }
    };

    let grant_cid = grant_message.cid().map_err(|err| {
        GrantError::InvalidGrant(AuthorizationRequestError::ValidationError(err.to_string()).into())
    })?;
    if signed_grant_id != grant_cid.to_string() {
        return Err(bad_request(
            AuthorizationRequestError::DelegatedGrantCidMismatch(side),
        ));
    }

    let grant_message: Message<Descriptor> = grant_message.clone().into();
    let grant_authorization = Box::pin(validate_authorization_signature_inner(
        &grant_message,
        did_resolver,
        true,
        false,
    ))
    .await?
    .ok_or(AuthorizationValidationError::BadRequest(
        AuthorizationRequestError::SignatureRequired,
    ))?;
    let grant = parse_permission_grant(&grant_message, &grant_authorization.author)?;

    if grant.delegated != Some(true) {
        return Err(bad_request(AuthorizationRequestError::NotADelegatedGrant(
            side,
        )));
    }
    if grant.grantee != signer {
        return Err(bad_request(
            AuthorizationRequestError::DelegatedGrantGranteeMismatch(side),
        ));
    }

    Ok(Some(grant))
}

fn decode_jws_payload<T: DeserializeOwned>(jws: &Jws) -> Result<T, AuthorizationValidationError> {
    let payload = jws
        .payload
        .as_deref()
        .ok_or_else(|| AuthorizationValidationError::BadRequest(JwsError::MissingPayload.into()))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|err| AuthorizationValidationError::BadRequest(err.into()))?;
    serde_json::from_slice(&payload)
        .map_err(|err| AuthorizationValidationError::BadRequest(err.into()))
}

fn validate_permission_grant(
    message: &Message<Descriptor>,
    payload: &VerifiedAuthorizationPayload,
) -> Result<PermissionGrantInvocation, AuthorizationValidationError> {
    let payload_invocation = payload.permission_grant_invocation().map_err(|err| {
        AuthorizationValidationError::BadRequest(AuthorizationRequestError::ValidationError(
            err.to_string(),
        ))
    })?;

    let descriptor_invocation = message.permission_grant_invocation();

    if payload_invocation != descriptor_invocation {
        return Err(AuthorizationValidationError::BadRequest(
            AuthorizationRequestError::SignatureMismatch,
        ));
    }

    Ok(payload_invocation)
}

fn validate_descriptor_cid(
    message: &Message<Descriptor>,
    payload_descriptor_cid: String,
) -> Result<(), AuthorizationValidationError> {
    if payload_descriptor_cid != message.descriptor.cid().to_string() {
        return Err(AuthorizationValidationError::BadRequest(
            AuthorizationRequestError::CidMismatch,
        ));
    }

    Ok(())
}

pub(crate) fn signer_did_from_jws(jws: &Jws) -> Result<String, AuthorizationRequestError> {
    let signatures = jws
        .signatures
        .as_deref()
        .ok_or(AuthorizationRequestError::SignatureRequired)?;
    let protected = signatures
        .first()
        .and_then(|sig| sig.protected.as_deref())
        .ok_or(AuthorizationRequestError::SignatureRequired)?;
    let protected = URL_SAFE_NO_PAD.decode(protected)?;
    let protected: JsonValue = serde_json::from_slice(&protected)?;
    let kid = protected
        .get("kid")
        .and_then(JsonValue::as_str)
        .ok_or(AuthorizationRequestError::KidRequired)?;
    kid.split('#')
        .next()
        .filter(|did| !did.is_empty())
        .map(str::to_string)
        .ok_or(AuthorizationRequestError::KidRequired)
}

/// The signature payload a stored message was written with, decoded but not
/// verified.
///
/// Config repair replays what a record was admitted under without
/// re-authenticating it: the signature was checked when the record was
/// accepted, and whether the signer's DID still resolves today says nothing
/// about whether the write was authorized then.
pub(crate) fn stored_signature_payload(
    message: &Message<Descriptor>,
) -> Option<AuthorizationPayloadData> {
    let authorization = authorization_from_message(message)?;
    let jws: Jws = serde_json::from_value(authorization.get("signature")?.clone()).ok()?;
    decode_jws_payload(&jws).ok()
}

pub fn message_author(message: &Message<Descriptor>) -> Option<String> {
    authorization_from_message(message)
        .and_then(|authorization| authorization.get("authorDelegatedGrant").cloned())
        .and_then(|grant_value| serde_json::from_value::<Message<Descriptor>>(grant_value).ok())
        .and_then(|grant| message_signer(&grant))
        .or_else(|| message_signer(message))
}

pub fn message_signer(message: &Message<Descriptor>) -> Option<String> {
    let authorization = authorization_from_message(message)?;
    let signature = authorization.get("signature")?;
    let jws: Jws = serde_json::from_value(signature.clone()).ok()?;
    signer_did_from_jws(&jws).ok()
}

fn authorization_from_message(message: &Message<Descriptor>) -> Option<JsonValue> {
    serde_json::to_value(message)
        .ok()?
        .get("authorization")
        .cloned()
}

pub fn validate_permissions_record_schema(message: &Message<Descriptor>) -> Result<(), GrantError> {
    let descriptor = records_write_descriptor(message)?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI {
        return Ok(());
    }
    let data = permission_record_data_bytes(message)?;
    match descriptor.module_path.as_str() {
        PERMISSIONS_REQUEST_PATH => {
            let data: PermissionRequestData = serde_json::from_slice(&data)
                .map_err(|err| GrantError::InvalidGrant(err.into()))?;

            Ok(validate_scope_and_tags(&data.scope, descriptor)?)
        }
        PERMISSIONS_GRANT_PATH => {
            let data: PermissionGrantData = serde_json::from_slice(&data)
                .map_err(|err| GrantError::InvalidGrant(err.into()))?;
            Ok(validate_scope_and_tags(&data.scope, descriptor)?)
        }
        PERMISSIONS_REVOCATION_PATH => {
            let _: PermissionRevocationData = serde_json::from_slice(&data)
                .map_err(|err| GrantError::InvalidGrant(err.into()))?;
            Ok(())
        }
        module_path => Err(AuthorizationValidationError::UnexpectedPermissionRecord(
            module_path.to_string(),
        )
        .into()),
    }
}

pub async fn pre_process_permissions_write<MessageStore>(
    tenant: &str,
    message: &Message<Descriptor>,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let descriptor =
        records_write_descriptor(message).map_err(|e| PermissionError::InvalidGrant(e.into()))?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI
        || descriptor.module_path != PERMISSIONS_REVOCATION_PATH
    {
        return Ok(());
    }
    let parent_id = descriptor
        .parent_id
        .as_deref()
        .ok_or(GrantError::ModuleValidationError(
            ModuleValidationError::MissingRevocationParentId,
        ))?;
    let grant = fetch_grant(tenant, message_store, parent_id).await?;
    let revocation_module_tag = descriptor
        .tags
        .as_ref()
        .and_then(|tags| tags.get("module"))
        .and_then(index_value_as_str);
    if grant.scope.module() != revocation_module_tag {
        return Err(GrantError::ModuleValidationError(
            ModuleValidationError::MissingRevocationParentId,
        )
        .into());
    }
    Ok(())
}

pub async fn post_process_permissions_write<MessageStore, DataStore>(
    tenant: &str,
    message: &Message<Descriptor>,
    message_store: &MessageStore,
    data_store: &DataStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
    DataStore: crate::stores::DataStore + Sync,
{
    let descriptor =
        records_write_descriptor(message).map_err(|e| PermissionError::InvalidGrant(e.into()))?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI
        || descriptor.module_path != PERMISSIONS_REVOCATION_PATH
    {
        return Ok(());
    }
    let Some(permission_grant_id) = descriptor.parent_id.as_deref() else {
        return Ok(());
    };
    let revoke_timestamp = descriptor.message_timestamp;
    let result = message_store
        .query(
            tenant,
            Filters::from(filter_map([(
                "permissionGrantId",
                string_filter(permission_grant_id),
            )])),
            None,
            None,
            None,
        )
        .await?;
    for authorized_message in result.messages {
        if authorized_message.message_timestamp() < revoke_timestamp {
            continue;
        }

        if let Ok(write) = records_write_descriptor(&authorized_message) {
            if write.data_size > MAX_ENCODED_DATA_SIZE {
                if let Some(record_id) = record_id(&authorized_message) {
                    data_store
                        .delete(tenant, &record_id, &write.data_cid)
                        .await?;
                }
            }
        }
        let cid = message_cid(&authorized_message)?;
        message_store.delete(tenant, &cid).await?;
    }
    Ok(())
}

pub async fn fetch_grant<MessageStore>(
    tenant: &str,
    message_store: &MessageStore,
    permission_grant_id: &str,
) -> Result<PermissionGrant, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let result = message_store
        .query(
            tenant,
            Filters::from(filter_map([
                ("recordId", string_filter(permission_grant_id)),
                ("isLatestBaseState", bool_filter(true)),
            ])),
            None,
            Some(Pagination::with_limit(1)),
            None,
        )
        .await?;
    let Some(message) = result.messages.first() else {
        return Err(GrantError::NotFound(permission_grant_id.to_string()).into());
    };
    let grantor = message_author(message).ok_or(GrantError::UnableToExtractGrantor)?;
    Ok(parse_permission_grant(message, &grantor)?)
}

pub async fn authorize_delegated_records_write<MessageStore>(
    records_write_message: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<bool, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant) = auth.author_delegated_grant.as_ref() else {
        return Ok(false);
    };
    authorize_records_write_with_grant(
        records_write_message,
        &auth.author,
        &auth.signer,
        permission_grant,
        message_store,
    )
    .await?;
    Ok(true)
}

pub async fn authorize_records_write_with_grant_id<MessageStore>(
    tenant: &str,
    records_write_message: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<bool, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant_id) = auth.permission_grant_id() else {
        return Ok(false);
    };
    let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
    authorize_records_write_with_grant(
        records_write_message,
        tenant,
        &auth.author,
        &permission_grant,
        message_store,
    )
    .await?;
    Ok(true)
}

pub async fn authorize_delegated_records_read<MessageStore>(
    records_read_message: &Message<Descriptor>,
    records_write_message_to_read: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant) = auth.author_delegated_grant.as_ref() else {
        return Ok(());
    };
    perform_base_validation(
        records_read_message,
        &auth.author,
        &auth.signer,
        permission_grant,
        message_store,
    )
    .await?;
    verify_records_scope(records_write_message_to_read, &permission_grant.scope)?;
    Ok(())
}

pub async fn authorize_delegated_records_query_or_subscribe<MessageStore>(
    incoming_message: &Message<Descriptor>,
    filter: &RecordsFilter,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant) = auth.author_delegated_grant.as_ref() else {
        return Ok(());
    };
    perform_base_validation(
        incoming_message,
        &auth.author,
        &auth.signer,
        permission_grant,
        message_store,
    )
    .await?;
    let target = ModuleScopeTarget {
        module: filter.module.as_deref(),
        module_path: filter.module_path.as_deref(),
        context_id: filter.context_id.as_deref(),
    };
    if !permission_grant.scope.matches_module_target(&target) {
        return Err(GrantError::OutsideScope.into());
    }
    Ok(())
}

pub async fn authorize_records_read_with_grant<MessageStore>(
    tenant: &str,
    records_read_message: &Message<Descriptor>,
    records_write_message_to_read: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<bool, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant_id) = auth.permission_grant_id() else {
        return Ok(false);
    };
    let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
    perform_base_validation(
        records_read_message,
        tenant,
        auth.author.as_str(),
        &permission_grant,
        message_store,
    )
    .await?;
    verify_records_scope(records_write_message_to_read, &permission_grant.scope)?;
    Ok(true)
}

pub async fn authorize_records_query_or_subscribe_with_grant<MessageStore>(
    tenant: &str,
    incoming_message: &Message<Descriptor>,
    filter: &RecordsFilter,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<bool, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant_id) = auth.permission_grant_id() else {
        return Ok(false);
    };
    let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
    perform_base_validation(
        incoming_message,
        tenant,
        auth.author.as_str(),
        &permission_grant,
        message_store,
    )
    .await?;

    let target = ModuleScopeTarget {
        module: filter.module.as_deref(),
        module_path: filter.module_path.as_deref(),
        context_id: filter.context_id.as_deref(),
    };

    if !permission_grant.scope.matches_module_target(&target) {
        return Err(GrantError::OutsideScope.into());
    }

    Ok(true)
}

pub async fn authorize_delegated_records_delete<MessageStore>(
    records_delete_message: &Message<Descriptor>,
    records_write_to_delete: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant) = auth.author_delegated_grant.as_ref() else {
        return Ok(());
    };
    perform_base_validation(
        records_delete_message,
        &auth.author,
        &auth.signer,
        permission_grant,
        message_store,
    )
    .await?;
    verify_records_scope(records_write_to_delete, &permission_grant.scope)?;
    Ok(())
}

pub async fn authorize_records_delete_with_grant<MessageStore>(
    tenant: &str,
    records_delete_message: &Message<Descriptor>,
    records_write_to_delete: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<bool, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant_id) = auth.permission_grant_id() else {
        return Ok(false);
    };
    let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
    perform_base_validation(
        records_delete_message,
        tenant,
        auth.author.as_str(),
        &permission_grant,
        message_store,
    )
    .await?;

    verify_records_scope(records_write_to_delete, &permission_grant.scope)?;

    Ok(true)
}

pub async fn authorize_modules_configure<MessageStore>(
    tenant: &str,
    modules_configure_message: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    if let Some(permission_grant) = auth.author_delegated_grant.as_ref() {
        authorize_modules_configure_with_grant(
            modules_configure_message,
            &auth.author,
            &auth.signer,
            permission_grant,
            message_store,
        )
        .await?;
        return Ok(());
    }
    if auth.author == tenant {
        return Ok(());
    }
    if let Some(permission_grant_id) = auth.permission_grant_id() {
        let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
        authorize_modules_configure_with_grant(
            modules_configure_message,
            tenant,
            &auth.author,
            &permission_grant,
            message_store,
        )
        .await?;
        return Ok(());
    }

    Err(GrantError::Unauthorized.into())
}

pub async fn authorize_modules_query<MessageStore>(
    tenant: &str,
    modules_query_message: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<bool, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    if auth.author == tenant {
        return Ok(true);
    }
    let Some(permission_grant_id) = auth.permission_grant_id() else {
        return Ok(false);
    };
    let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
    perform_base_validation(
        modules_query_message,
        tenant,
        &auth.author,
        &permission_grant,
        message_store,
    )
    .await?;
    let module_in_grant = permission_grant.scope.module();
    let module_in_message = modules_query_descriptor(modules_query_message)
        .map_err(GrantError::InvalidMessageType)?
        .filter
        .as_ref()
        .and_then(|filter| filter.module.as_deref());
    // A grant scoped to another module cannot widen visibility of the queried
    // module, so the query degrades to published-only instead of failing.
    if module_in_grant.is_some() && module_in_message != module_in_grant {
        return Ok(false);
    }
    Ok(true)
}

pub async fn authorize_messages_read<MessageStore>(
    tenant: &str,
    messages_read_message: &Message<Descriptor>,
    message_to_read: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<MessagesReadGrantAccess, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let permission_grants =
        fetch_and_validate_messages_grants(tenant, messages_read_message, auth, message_store)
            .await?;

    let Some(access) = permission_grants
        .covering_access(tenant, message_to_read, message_store)
        .await?
    else {
        return Err(GrantError::OutsideScope.into());
    };

    Ok(access)
}

pub async fn authorize_messages_subscribe_and_query<MessageStore>(
    tenant: &str,
    incoming_message: &Message<Descriptor>,
    filters: &[MessagesFilter],
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<MessagesGrantAccess, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let grants =
        fetch_and_validate_messages_grants(tenant, incoming_message, auth, message_store).await?;

    authorize_messages_filter_scope(&grants, filters).await
}

pub(crate) async fn authorize_messages_filter_scope(
    permission_grants: &ValidatedMessagesGrantSet,
    filters: &[MessagesFilter],
) -> Result<MessagesGrantAccess, PermissionError> {
    if filters.is_empty() {
        if !permission_grants.has_unscoped_grants() {
            return Err(GrantError::OutsideScope.into());
        }

        return Ok(MessagesGrantAccess {
            metadata_only: false,
        });
    }

    let mut metadata_only = false;
    for filter in filters {
        let Some(filter_metadata_only) = permission_grants.filter_metadata_only(filter) else {
            return Err(GrantError::OutsideScope.into());
        };

        // Subtree grants cannot reach a core module's support records.
        if filter_metadata_only && filter.module.as_deref().is_some_and(is_core_module_uri) {
            return Err(GrantError::OutsideScope.into());
        }

        metadata_only |= filter_metadata_only;
    }

    Ok(MessagesGrantAccess { metadata_only })
}

fn is_core_module_uri(module: &str) -> bool {
    module == PERMISSIONS_MODULE_URI || module == ENCRYPTION_MODULE_URI
}

/// Authorizes an embedded author-delegated grant for a MessagesQuery or
/// MessagesSubscribe invocation.
///
/// Unlike [`authorize_messages_subscribe_and_query`], this validates the grant
/// carried by the authorization itself. Its grantor is the logical author and
/// its grantee is the signer acting on that author's behalf.
pub(crate) async fn authorize_delegated_messages_subscribe_and_query<MessageStore>(
    incoming_message: &Message<Descriptor>,
    filters: &[MessagesFilter],
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<Option<MessagesGrantAccess>, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant) = auth.author_delegated_grant.as_ref() else {
        return Ok(None);
    };

    perform_base_validation(
        incoming_message,
        &auth.author,
        &auth.signer,
        permission_grant,
        message_store,
    )
    .await?;

    let permission_grants = ValidatedMessagesGrantSet {
        grants: vec![permission_grant.clone()],
    };

    authorize_messages_filter_scope(&permission_grants, filters)
        .await
        .map(Some)
}

async fn fetch_and_validate_messages_grants<MessageStore>(
    tenant: &str,
    incoming_message: &Message<Descriptor>,
    auth: &AuthorizationContext,
    message_store: &MessageStore,
) -> Result<ValidatedMessagesGrantSet, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(permission_grant_ids) = auth.permission_grant_ids() else {
        return Err(AuthorizationValidationError::BadRequest(
            AuthorizationRequestError::PermissionGrantIDsRequired,
        )
        .into());
    };

    let mut grants = Vec::with_capacity(permission_grant_ids.len());
    for permission_grant_id in permission_grant_ids {
        let permission_grant = fetch_grant(tenant, message_store, permission_grant_id).await?;
        perform_base_validation(
            incoming_message,
            tenant,
            &auth.author,
            &permission_grant,
            message_store,
        )
        .await?;
        grants.push(permission_grant);
    }

    Ok(ValidatedMessagesGrantSet { grants })
}

async fn authorize_records_write_with_grant<MessageStore>(
    records_write_message: &Message<Descriptor>,
    expected_grantor: &str,
    expected_grantee: &str,
    permission_grant: &PermissionGrant,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    perform_base_validation(
        records_write_message,
        expected_grantor,
        expected_grantee,
        permission_grant,
        message_store,
    )
    .await?;
    verify_records_scope(records_write_message, &permission_grant.scope)?;
    Ok(verify_records_write_conditions(
        records_write_message,
        permission_grant.conditions.as_ref(),
    )?)
}

async fn authorize_modules_configure_with_grant<MessageStore>(
    modules_configure_message: &Message<Descriptor>,
    expected_grantor: &str,
    expected_grantee: &str,
    permission_grant: &PermissionGrant,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    perform_base_validation(
        modules_configure_message,
        expected_grantor,
        expected_grantee,
        permission_grant,
        message_store,
    )
    .await?;
    let grant_module = permission_grant.scope.module();
    if let Some(grant_module) = grant_module {
        let configured_module = modules_configure_descriptor(modules_configure_message)
            .map_err(GrantError::InvalidMessageType)?
            .definition
            .module
            .as_str();
        if configured_module != grant_module {
            return Err(GrantError::OutsideScope.into());
        }
    }
    Ok(())
}

pub(crate) async fn perform_base_validation<MessageStore>(
    incoming_message: &Message<Descriptor>,
    expected_grantor: &str,
    expected_grantee: &str,
    permission_grant: &PermissionGrant,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    if expected_grantee != permission_grant.grantee {
        return Err(AuthorizationValidationError::UnexpectedGrantee(
            expected_grantee.to_string(),
            permission_grant.grantee.clone(),
        )
        .into());
    }
    if expected_grantor != permission_grant.grantor {
        return Err(AuthorizationValidationError::UnexpectedGrantor(
            expected_grantor.to_string(),
            permission_grant.grantor.clone(),
        )
        .into());
    }
    let incoming_timestamp = incoming_message.message_timestamp();
    if incoming_timestamp < permission_grant.date_granted {
        return Err(GrantError::NotActive.into());
    }
    if incoming_timestamp >= permission_grant.date_expires {
        return Err(GrantError::Expired.into());
    }
    verify_grant_not_revoked(
        expected_grantor,
        incoming_timestamp,
        permission_grant,
        message_store,
    )
    .await?;

    let message_kind: MessageKind = (&incoming_message.descriptor).into();
    if message_kind.interface() != permission_grant.scope.interface() {
        return Err(GrantError::OutsideScope.into());
    }

    if !permission_grant.scope.covers(&message_kind) {
        return Err(AuthorizationValidationError::BadRequest(
            AuthorizationRequestError::GrantScopeMismatch(
                message_kind.method().to_string(),
                permission_grant.id.clone(),
            ),
        )
        .into());
    }

    Ok(())
}

pub(crate) async fn verify_grant_not_revoked<MessageStore>(
    tenant: &str,
    incoming_timestamp: chrono::DateTime<chrono::Utc>,
    permission_grant: &PermissionGrant,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let result = message_store
        .query(
            tenant,
            Filters::from(filter_map([
                ("parentId", string_filter(&permission_grant.id)),
                ("modulePath", string_filter(PERMISSIONS_REVOCATION_PATH)),
                ("isLatestBaseState", bool_filter(true)),
            ])),
            Some(MessageSort::Timestamp(SortDirection::Ascending)),
            None,
            None,
        )
        .await?;
    if result
        .messages
        .iter()
        .any(|message| message.message_timestamp() <= incoming_timestamp)
    {
        return Err(GrantError::Revoked.into());
    }
    Ok(())
}

fn verify_records_scope(
    records_write_message: &Message<Descriptor>,
    grant_scope: &PermissionScope,
) -> Result<(), GrantError> {
    let descriptor = records_write_descriptor(records_write_message)?;
    let context_id = context_id(records_write_message);
    let target = ModuleScopeTarget {
        module: Some(descriptor.module.as_str()),
        module_path: Some(descriptor.module_path.as_str()),
        context_id: context_id.as_deref(),
    };

    if !grant_scope.matches_module_target(&target) {
        return Err(GrantError::InvalidScopeForTarget(
            format!("{:?}", grant_scope),
            format!("{:?}", target),
        ));
    }

    Ok(())
}

pub(crate) fn verify_records_write_conditions(
    records_write_message: &Message<Descriptor>,
    conditions: Option<&PermissionConditions>,
) -> Result<(), GrantError> {
    let descriptor = records_write_descriptor(records_write_message)?;
    match conditions.and_then(|conditions| conditions.publication.as_ref()) {
        Some(PermissionConditionPublication::Required) if descriptor.published != Some(true) => {
            Err(GrantError::UnpublishedGrant)
        }
        Some(PermissionConditionPublication::Prohibited) if descriptor.published == Some(true) => {
            Err(GrantError::PublishProhibited)
        }
        _ => Ok(()),
    }
}

async fn get_scope_from_permission_record<MessageStore>(
    tenant: &str,
    message_store: &MessageStore,
    incoming_message: &Message<Descriptor>,
) -> Result<PermissionScope, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let descriptor = records_write_descriptor(incoming_message)
        .map_err(|e| PermissionError::InvalidGrant(e.into()))?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI {
        return Err(GrantError::UnexpectedModule(descriptor.module.clone()).into());
    }
    match descriptor.module_path.as_str() {
        PERMISSIONS_REVOCATION_PATH => {
            let parent_id = descriptor
                .parent_id
                .as_deref()
                .ok_or(GrantError::RevocationParentIdRequired)?;

            Ok(fetch_grant(tenant, message_store, parent_id)
                .await
                .map(|grant| grant.scope)?)
        }
        PERMISSIONS_GRANT_PATH => {
            let grantor =
                message_author(incoming_message).ok_or(GrantError::UnableToExtractGrantor)?;
            Ok(parse_permission_grant(incoming_message, &grantor).map(|grant| grant.scope)?)
        }
        _ => {
            let data: PermissionRequestData = serde_json::from_slice(
                &permission_record_data_bytes(incoming_message)
                    .map_err(GrantError::ModuleValidationError)?,
            )
            .map_err(AuthorizationValidationError::ParseFailed)?;
            Ok(data.scope)
        }
    }
}

fn validate_scope_and_tags(
    scope: &PermissionScope,
    descriptor: &RecordsWriteDescriptor,
) -> Result<(), AuthorizationValidationError> {
    if let Some(module) = scope.module() {
        validate_permission_module_tag(descriptor, module)?;
    }
    Ok(())
}

fn validate_permission_module_tag(
    descriptor: &RecordsWriteDescriptor,
    scoped_module: &str,
) -> Result<(), AuthorizationValidationError> {
    let tagged_module = descriptor
        .tags
        .as_ref()
        .and_then(|tags| tags.get("module"))
        .and_then(index_value_as_str)
        .ok_or(AuthorizationValidationError::ModuleInvalidTags)?;
    if tagged_module != scoped_module {
        return Err(AuthorizationValidationError::ModuleInvalidTags);
    }
    Ok(())
}

fn parse_permission_grant(
    message: &Message<Descriptor>,
    grantor: &str,
) -> Result<PermissionGrant, GrantError> {
    let descriptor = records_write_descriptor(message)?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI
        || descriptor.module_path != PERMISSIONS_GRANT_PATH
    {
        return Err(GrantMessageTypeError::InvalidMessageType.into());
    }
    let data: PermissionGrantData = serde_json::from_slice(&permission_record_data_bytes(message)?)
        .map_err(AuthorizationValidationError::ParseFailed)?;
    let id = record_id(message).ok_or(GrantError::RecordIdRequired)?;
    let grantee = descriptor
        .recipient
        .clone()
        .ok_or(GrantError::UnableToExtractGrantor)?;

    Ok(PermissionGrant {
        id,
        grantor: grantor.to_string(),
        grantee,
        date_granted: descriptor.date_created,
        date_expires: data.date_expires,
        delegated: data.delegated,
        scope: data.scope,
        conditions: data.conditions,
        description: data.description,
        request_id: data.request_id,
        connect_session: data.connect_session,
    })
}

/// Parses a signed permission grant Record, using `grantor` as its author.
pub fn parse_permission_grant_record(
    message: &Message<Descriptor>,
    grantor: &str,
) -> Result<PermissionGrant, GrantError> {
    parse_permission_grant(message, grantor)
}

/// Parses a signed permission request Record.
pub fn parse_permission_request_record(
    message: &Message<Descriptor>,
) -> Result<PermissionRequest, GrantError> {
    let descriptor = records_write_descriptor(message)?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI
        || descriptor.module_path != PERMISSIONS_REQUEST_PATH
    {
        return Err(GrantMessageTypeError::InvalidMessageType.into());
    }
    let data: PermissionRequestData =
        serde_json::from_slice(&permission_record_data_bytes(message)?)
            .map_err(AuthorizationValidationError::ParseFailed)?;
    let id = record_id(message).ok_or(GrantError::RecordIdRequired)?;
    let requester = message_signer(message).ok_or(GrantError::UnableToExtractGrantor)?;

    Ok(PermissionRequest {
        id,
        requester,
        delegated: data.delegated,
        scope: data.scope,
        description: data.description,
        conditions: data.conditions,
    })
}

/// Parses a signed permission revocation Record.
pub fn parse_permission_revocation_record(
    message: &Message<Descriptor>,
) -> Result<PermissionRevocation, GrantError> {
    let descriptor = records_write_descriptor(message)?;
    if descriptor.module.as_str() != PERMISSIONS_MODULE_URI
        || descriptor.module_path != PERMISSIONS_REVOCATION_PATH
    {
        return Err(GrantMessageTypeError::InvalidMessageType.into());
    }
    let data: PermissionRevocationData =
        serde_json::from_slice(&permission_record_data_bytes(message)?)
            .map_err(AuthorizationValidationError::ParseFailed)?;
    let id = record_id(message).ok_or(GrantError::RecordIdRequired)?;
    let grant_id = descriptor
        .parent_id
        .clone()
        .ok_or(GrantError::RevocationParentIdRequired)?;

    Ok(PermissionRevocation {
        id,
        grant_id,
        description: data.description,
    })
}

fn permission_record_data_bytes(
    message: &Message<Descriptor>,
) -> Result<Vec<u8>, ModuleValidationError> {
    let fields = write_fields(message)?;
    let encoded_data = fields
        .encoded_data
        .as_deref()
        .ok_or(ModuleValidationError::MissingEncodedData)?;
    Ok(URL_SAFE_NO_PAD.decode(encoded_data)?)
}

fn modules_configure_descriptor(
    message: &Message<Descriptor>,
) -> Result<&ModulesConfigureDescriptor, GrantMessageTypeError> {
    match &message.descriptor {
        Descriptor::Modules(modules) => match modules.as_ref() {
            crate::descriptors::Modules::Configure(descriptor) => Ok(descriptor),
            _ => Err(GrantMessageTypeError::InvalidModulesConfigureMessageType),
        },
        _ => Err(GrantMessageTypeError::InvalidModulesConfigureMessageType),
    }
}

fn modules_query_descriptor(
    message: &Message<Descriptor>,
) -> Result<&ModulesQueryDescriptor, GrantMessageTypeError> {
    match &message.descriptor {
        Descriptor::Modules(modules) => match modules.as_ref() {
            crate::descriptors::Modules::Query(descriptor) => Ok(descriptor),
            _ => Err(GrantMessageTypeError::InvalidModulesQueryMessageType),
        },
        _ => Err(GrantMessageTypeError::InvalidModulesQueryMessageType),
    }
}

fn context_id(message: &Message<Descriptor>) -> Option<String> {
    write_fields(message).ok()?.context_id.clone()
}

async fn fetch_newest_write<MessageStore>(
    tenant: &str,
    record_id: &str,
    message_store: &MessageStore,
) -> Result<Message<Descriptor>, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let result = message_store
        .query(
            tenant,
            Filters::from(filter_map([
                ("interface", string_filter(RECORDS)),
                ("method", string_filter("Write")),
                ("recordId", string_filter(record_id)),
            ])),
            Some(MessageSort::Timestamp(SortDirection::Descending)),
            Some(Pagination::with_limit(1)),
            None,
        )
        .await?;

    result
        .messages
        .into_iter()
        .next()
        .ok_or_else(|| GrantError::NotFound(record_id.to_string()).into())
}

fn message_cid(message: &Message<Descriptor>) -> Result<String, AuthorizationValidationError> {
    message
        .cid()
        .map_err(AuthorizationValidationError::CidParseFailed)
        .map(|cid| cid.to_string())
}

pub(crate) fn index_value_as_str(value: &Value) -> Option<&str> {
    match value {
        Value::String(value) => Some(value.as_str()),
        _ => None,
    }
}

fn string_filter(value: &str) -> Filter<Value> {
    Filter::Equal(Value::String(value.to_string()))
}

fn bool_filter(value: bool) -> Filter<Value> {
    Filter::Equal(Value::Bool(value))
}

fn filter_map<const N: usize>(
    items: [(&str, Filter<Value>); N],
) -> BTreeMap<FilterKey, Filter<Value>> {
    items
        .into_iter()
        .map(|(key, value)| (FilterKey::Index(key.to_string()), value))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Authorization;
    use crate::descriptors::{Messages, MessagesSubscribeDescriptor};
    use crate::errors::MessageStoreError;
    use crate::fields::Fields;
    use crate::filters::message_filters::Messages as MessagesFilter;
    use crate::stores::{MessageQueryResult, MessageStore};

    #[test]
    fn permissions_records_are_immutable() {
        let definition = permissions_module_definition();

        assert_eq!(
            definition.structure[PERMISSIONS_REQUEST_PATH].immutable,
            Some(true)
        );
        assert_eq!(
            definition.structure[PERMISSIONS_GRANT_PATH].immutable,
            Some(true)
        );
        assert_eq!(
            definition.structure[PERMISSIONS_GRANT_PATH].rules["revocation"].immutable,
            Some(true)
        );
    }

    #[test]
    fn permission_grant_invocation_requires_canonical_matching_plural_fields() {
        let message: Message<Descriptor> = serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Messages",
                "method": "Subscribe",
                "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                "filters": [],
                "permissionGrantIds": ["grant-a", "grant-b"],
            },
            "signature": {},
        }))
        .unwrap();
        let valid_payload = VerifiedAuthorizationPayload::Generic(AuthorizationPayloadData {
            descriptor_cid: String::new(),
            delegated_grant_id: None,
            permission_grant_id: None,
            permission_grant_ids: Some(vec!["grant-a".to_string(), "grant-b".to_string()]),
            module_role: None,
        });
        assert_eq!(
            validate_permission_grant(&message, &valid_payload).unwrap(),
            PermissionGrantInvocation::Multi(vec!["grant-a".to_string(), "grant-b".to_string()]),
        );

        for permission_grant_ids in [
            Some(vec![]),
            Some(vec!["grant-b".to_string(), "grant-a".to_string()]),
            Some(vec!["grant-a".to_string(), "grant-a".to_string()]),
            Some(vec!["grant-a".to_string(), "grant-c".to_string()]),
        ] {
            let payload = VerifiedAuthorizationPayload::Generic(AuthorizationPayloadData {
                descriptor_cid: String::new(),
                delegated_grant_id: None,
                permission_grant_id: None,
                permission_grant_ids,
                module_role: None,
            });
            assert!(validate_permission_grant(&message, &payload).is_err());
        }

        let conflicting_payload = VerifiedAuthorizationPayload::Generic(AuthorizationPayloadData {
            descriptor_cid: String::new(),
            delegated_grant_id: None,
            permission_grant_id: Some("grant-a".to_string()),
            permission_grant_ids: Some(vec!["grant-a".to_string(), "grant-b".to_string()]),
            module_role: None,
        });
        assert!(validate_permission_grant(&message, &conflicting_payload).is_err());
    }

    #[tokio::test]
    async fn messages_read_grant_authorizes_messages_subscribe() {
        let grant = PermissionGrant {
            id: "grant-1".to_string(),
            grantor: "did:example:alice".to_string(),
            grantee: "did:example:bob".to_string(),
            date_granted: parse_time("2025-01-01T00:00:00.000000Z"),
            date_expires: parse_time("2025-02-01T00:00:00.000000Z"),
            delegated: None,
            scope: PermissionScope::Messages(MessagesScope {
                module: Some("http://example.com/notes".to_string()),
                selector: None,
            }),
            conditions: None,
            description: None,
            request_id: None,
            connect_session: None,
        };
        let message = Message {
            descriptor: Descriptor::Messages(Box::new(Messages::Subscribe(
                MessagesSubscribeDescriptor {
                    message_timestamp: parse_time("2025-01-01T00:10:00.000000Z"),
                    filters: vec![MessagesFilter {
                        module: Some("http://example.com/notes".to_string()),
                        ..Default::default()
                    }],
                    permission_grant_ids: Some(vec!["grant-1".to_string()]),
                    cursor: None,
                },
            ))),
            fields: Fields::Authorization(Authorization::default()),
        };

        perform_base_validation(
            &message,
            "did:example:alice",
            "did:example:bob",
            &grant,
            &NoopMessageStore,
        )
        .await
        .unwrap();
    }

    fn messages_grant(
        id: &str,
        module: Option<&str>,
        selector: Option<MessagesSelector>,
    ) -> PermissionGrant {
        PermissionGrant {
            id: id.to_string(),
            grantor: "did:example:alice".to_string(),
            grantee: "did:example:bob".to_string(),
            date_granted: parse_time("2025-01-01T00:00:00.000000Z"),
            date_expires: parse_time("2025-02-01T00:00:00.000000Z"),
            delegated: None,
            scope: PermissionScope::Messages(MessagesScope {
                module: module.map(str::to_string),
                selector,
            }),
            conditions: None,
            description: None,
            request_id: None,
            connect_session: None,
        }
    }

    #[test]
    fn connect_session_accepts_an_application_id() {
        let metadata: ConnectSessionMetadata = serde_json::from_value(serde_json::json!({
            "id": "session-1",
            "applicationId": "app-1",
            "createdAt": "2025-01-01T00:00:00.000000Z",
            "expiresAt": "2025-01-01T01:00:00.000000Z"
        }))
        .expect("connectSession with applicationId must parse");
        assert_eq!(metadata.application_id.as_deref(), Some("app-1"));
        assert_eq!(
            serde_json::to_value(&metadata).unwrap()["applicationId"],
            "app-1"
        );
    }

    fn messages_filter(module: &str) -> MessagesFilter {
        MessagesFilter {
            module: Some(module.to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn messages_filter_scope_enforces_coverage_and_metadata_policy() {
        let unscoped = ValidatedMessagesGrantSet {
            grants: vec![messages_grant("unscoped", None, None)],
        };
        assert_eq!(
            authorize_messages_filter_scope(&unscoped, &[])
                .await
                .unwrap(),
            MessagesGrantAccess {
                metadata_only: false
            }
        );
        assert_eq!(
            authorize_messages_filter_scope(
                &unscoped,
                &[messages_filter("https://example.com/a")],
            )
            .await
            .unwrap(),
            MessagesGrantAccess {
                metadata_only: false
            }
        );

        // A module-root grant covers the whole module and keeps full access.
        let module_root = ValidatedMessagesGrantSet {
            grants: vec![messages_grant(
                "module-root-a",
                Some("https://example.com/a"),
                None,
            )],
        };
        assert!(authorize_messages_filter_scope(&module_root, &[])
            .await
            .is_err());
        assert_eq!(
            authorize_messages_filter_scope(
                &module_root,
                &[messages_filter("https://example.com/a")],
            )
            .await
            .unwrap(),
            MessagesGrantAccess {
                metadata_only: false
            }
        );
        assert!(authorize_messages_filter_scope(
            &module_root,
            &[messages_filter("https://example.com/b")],
        )
        .await
        .is_err());

        // A subtree grant reaches only its own subtree and stays metadata-only.
        let subtree = ValidatedMessagesGrantSet {
            grants: vec![messages_grant(
                "subtree-a",
                Some("https://example.com/a"),
                Some(MessagesSelector::ModulePath(ModulePath(
                    "thread/message".to_string(),
                ))),
            )],
        };
        let subtree_filter = MessagesFilter {
            module: Some("https://example.com/a".to_string()),
            module_path: Some("thread/message/1".to_string()),
            ..Default::default()
        };
        assert_eq!(
            authorize_messages_filter_scope(&subtree, &[subtree_filter])
                .await
                .unwrap(),
            MessagesGrantAccess {
                metadata_only: true
            }
        );

        let separately_covered = ValidatedMessagesGrantSet {
            grants: vec![
                messages_grant("module-root-a", Some("https://example.com/a"), None),
                messages_grant("module-root-b", Some("https://example.com/b"), None),
            ],
        };
        assert_eq!(
            authorize_messages_filter_scope(
                &separately_covered,
                &[
                    messages_filter("https://example.com/a"),
                    messages_filter("https://example.com/b"),
                ],
            )
            .await
            .unwrap(),
            MessagesGrantAccess {
                metadata_only: false
            }
        );
        assert!(authorize_messages_filter_scope(
            &separately_covered,
            &[
                messages_filter("https://example.com/a"),
                messages_filter("https://example.com/c"),
            ],
        )
        .await
        .is_err());

        // One subtree-only filter makes the whole request metadata-only.
        let mixed = ValidatedMessagesGrantSet {
            grants: vec![
                messages_grant("module-root-a", Some("https://example.com/a"), None),
                messages_grant(
                    "subtree-b",
                    Some("https://example.com/b"),
                    Some(MessagesSelector::ModulePath(ModulePath(
                        "thread".to_string(),
                    ))),
                ),
            ],
        };
        assert_eq!(
            authorize_messages_filter_scope(
                &mixed,
                &[
                    messages_filter("https://example.com/a"),
                    MessagesFilter {
                        module: Some("https://example.com/b".to_string()),
                        module_path: Some("thread".to_string()),
                        ..Default::default()
                    },
                ],
            )
            .await
            .unwrap(),
            MessagesGrantAccess {
                metadata_only: true
            }
        );

        // A non-subtree grant matching the same filter restores full access.
        let mixed_same_module = ValidatedMessagesGrantSet {
            grants: vec![
                messages_grant("module-root-a", Some("https://example.com/a"), None),
                messages_grant(
                    "subtree-a",
                    Some("https://example.com/a"),
                    Some(MessagesSelector::ModulePath(ModulePath(
                        "thread".to_string(),
                    ))),
                ),
            ],
        };
        assert_eq!(
            authorize_messages_filter_scope(
                &mixed_same_module,
                &[MessagesFilter {
                    module: Some("https://example.com/a".to_string()),
                    module_path: Some("thread".to_string()),
                    ..Default::default()
                }],
            )
            .await
            .unwrap(),
            MessagesGrantAccess {
                metadata_only: false
            }
        );

        // Subtree grants cannot authorize core-module support records.
        for core_module in [PERMISSIONS_MODULE_URI, ENCRYPTION_MODULE_URI] {
            assert!(
                authorize_messages_filter_scope(&subtree, &[messages_filter(core_module)])
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn messages_filter_scope_honors_exact_module_path() {
        let grants = ValidatedMessagesGrantSet {
            grants: vec![messages_grant(
                "path-grant",
                Some("https://example.com/a"),
                Some(MessagesSelector::ModulePath(ModulePath(
                    "thread/message".to_string(),
                ))),
            )],
        };
        let covered = MessagesFilter {
            module: Some("https://example.com/a".to_string()),
            module_path: Some("thread/message".to_string()),
            ..Default::default()
        };
        let uncovered = MessagesFilter {
            module: Some("https://example.com/a".to_string()),
            module_path: Some("thread/image".to_string()),
            ..Default::default()
        };

        assert!(authorize_messages_filter_scope(&grants, &[covered])
            .await
            .is_ok());
        assert!(authorize_messages_filter_scope(&grants, &[uncovered])
            .await
            .is_err());
    }

    // Covers: DWN-AUTH-005
    #[tokio::test]
    async fn subtree_grants_inside_a_core_module_cannot_authorize_matching_filters() {
        let selectors = [
            (
                MessagesSelector::ContextId(ContextId("ctx-1".to_string())),
                MessagesFilter {
                    context_id_prefix: Some("ctx-1".to_string()),
                    ..Default::default()
                },
            ),
            (
                MessagesSelector::ModulePath(ModulePath("grantKey".to_string())),
                MessagesFilter {
                    module_path: Some("grantKey".to_string()),
                    ..Default::default()
                },
            ),
        ];

        for core_module in [PERMISSIONS_MODULE_URI, ENCRYPTION_MODULE_URI] {
            for (selector, narrowed) in selectors.clone() {
                let grants = grant_set(vec![messages_grant(
                    "core-subtree",
                    Some(core_module),
                    Some(selector),
                )]);
                let filter = MessagesFilter {
                    module: Some(core_module.to_string()),
                    ..narrowed
                };

                // The filter matches the grant's own subtree; only the
                // core-module guard rejects it.
                assert!(matches!(
                    authorize_messages_filter_scope(&grants, &[filter]).await,
                    Err(PermissionError::InvalidGrant(GrantError::OutsideScope))
                ));
            }
        }
    }

    fn grant_set(grants: Vec<PermissionGrant>) -> ValidatedMessagesGrantSet {
        ValidatedMessagesGrantSet { grants }
    }

    fn encryption_delivery(tags: serde_json::Value) -> Message<Descriptor> {
        serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Records",
                "method": "Write",
                "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                "dateCreated": "2025-01-01T00:00:00.000000Z",
                "dataCid": "bafkreighhqlnlu3xumutodqyjeg6dkd6bhuhqydnemkjgoyn7eveukkfai",
                "dataSize": 0,
                "dataFormat": "application/json",
                "module": ENCRYPTION_MODULE_URI,
                "modulePath": "grantKey",
                "tags": tags,
                "recipient": "did:example:bob"
            },
            "recordId": "delivery-1",
            "contextId": "delivery-1"
        }))
        .expect("encryption delivery fixture")
    }

    fn permission_request(scope: serde_json::Value) -> Message<Descriptor> {
        let data = serde_json::to_vec(&serde_json::json!({
            "delegated": false,
            "scope": scope,
        }))
        .expect("request data");
        serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Records",
                "method": "Write",
                "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                "dateCreated": "2025-01-01T00:00:00.000000Z",
                "dataCid": "bafkreighhqlnlu3xumutodqyjeg6dkd6bhuhqydnemkjgoyn7eveukkfai",
                "dataSize": data.len(),
                "dataFormat": "application/json",
                "module": PERMISSIONS_MODULE_URI,
                "modulePath": PERMISSIONS_REQUEST_PATH
            },
            "recordId": "request-1",
            "contextId": "request-1",
            "encodedData": URL_SAFE_NO_PAD.encode(&data)
        }))
        .expect("permission request fixture")
    }

    fn modules_configure(module: &str) -> Message<Descriptor> {
        serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Modules",
                "method": "Configure",
                "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                "definition": {
                    "module": module,
                    "published": true,
                    "types": { "note": {} },
                    "structure": { "note": {} }
                }
            }
        }))
        .expect("modules configure fixture")
    }

    // Covers: DWN-AUTH-005, DWN-ENC-001
    #[tokio::test]
    async fn messages_read_maps_encryption_records_to_their_module_tag() {
        let module_root = grant_set(vec![messages_grant(
            "module-root",
            Some("https://example.com/app"),
            None,
        )]);
        let tagged = || {
            serde_json::json!({
                "module": "https://example.com/app",
                "modulePath": "grantKey",
                "contextId": "ctx-1"
            })
        };

        assert_eq!(
            module_root
                .covering_access(
                    "did:example:alice",
                    &encryption_delivery(tagged()),
                    &NoopMessageStore,
                )
                .await
                .unwrap(),
            Some(MessagesReadGrantAccess::Full)
        );

        for tags in [
            serde_json::json!({"module": "https://example.com/other"}),
            serde_json::json!({"modulePath": "grantKey"}),
            serde_json::json!({"module": true}),
            serde_json::json!({"module": 7}),
        ] {
            assert_eq!(
                module_root
                    .covering_access(
                        "did:example:alice",
                        &encryption_delivery(tags),
                        &NoopMessageStore,
                    )
                    .await
                    .unwrap(),
                None,
                "only a string module tag inside the grant's module covers a delivery"
            );
        }

        // A subtree grant never reaches core-module support records, even when
        // every tag would otherwise match.
        let subtree = grant_set(vec![messages_grant(
            "subtree",
            Some("https://example.com/app"),
            Some(MessagesSelector::ModulePath(ModulePath(
                "grantKey".to_string(),
            ))),
        )]);
        assert_eq!(
            subtree
                .covering_access(
                    "did:example:alice",
                    &encryption_delivery(tagged()),
                    &NoopMessageStore,
                )
                .await
                .unwrap(),
            None
        );
    }

    // Covers: DWN-AUTH-005, ENBOX-SYNC-001
    #[tokio::test]
    async fn unscoped_messages_grants_cover_core_records_without_a_scope_target() {
        let unscoped = grant_set(vec![messages_grant("unscoped", None, None)]);
        let module_root = grant_set(vec![messages_grant(
            "module-root",
            Some("https://example.com/app"),
            None,
        )]);

        // An Encryption-module record with no `module` tag and a Permissions
        // record whose embedded scope has no module are both unresolvable.
        let untagged_delivery = encryption_delivery(serde_json::json!({
            "modulePath": "grantKey",
            "contextId": "ctx-1"
        }));
        let unscoped_request = permission_request(serde_json::json!({
            "interface": "Messages",
            "method": "Read"
        }));

        for message in [&untagged_delivery, &unscoped_request] {
            assert_eq!(
                unscoped
                    .covering_access("did:example:alice", message, &NoopMessageStore)
                    .await
                    .unwrap(),
                Some(MessagesReadGrantAccess::Full),
                "an unscoped grant covers the full feed"
            );
            assert_eq!(
                module_root
                    .covering_access("did:example:alice", message, &NoopMessageStore)
                    .await
                    .unwrap(),
                None,
                "a module-scoped grant cannot cover an unresolvable target"
            );
        }
    }

    // Covers: DWN-AUTH-005
    #[tokio::test]
    async fn messages_read_scopes_modules_configure_to_module_root_grants() {
        let message = modules_configure("https://example.com/app");

        for (scope, expected) in [
            (None, Some(MessagesReadGrantAccess::Full)),
            (
                Some(MessagesSelector::ModulePath(ModulePath("note".to_string()))),
                None,
            ),
            (
                Some(MessagesSelector::ContextId(crate::permissions::ContextId(
                    "ctx-1".to_string(),
                ))),
                None,
            ),
        ] {
            let grants = grant_set(vec![messages_grant(
                "grant",
                Some("https://example.com/app"),
                scope,
            )]);
            assert_eq!(
                grants
                    .covering_access("did:example:alice", &message, &NoopMessageStore)
                    .await
                    .unwrap(),
                expected
            );
        }

        let unscoped = grant_set(vec![messages_grant("unscoped", None, None)]);
        assert_eq!(
            unscoped
                .covering_access("did:example:alice", &message, &NoopMessageStore)
                .await
                .unwrap(),
            Some(MessagesReadGrantAccess::Full)
        );

        let other_module = grant_set(vec![messages_grant(
            "other",
            Some("https://example.com/other"),
            None,
        )]);
        assert_eq!(
            other_module
                .covering_access("did:example:alice", &message, &NoopMessageStore)
                .await
                .unwrap(),
            None
        );
    }

    fn delegated_subscribe_message(filters: Vec<MessagesFilter>) -> Message<Descriptor> {
        Message {
            descriptor: Descriptor::Messages(Box::new(Messages::Subscribe(
                MessagesSubscribeDescriptor {
                    message_timestamp: parse_time("2025-01-01T00:10:00.000000Z"),
                    filters,
                    permission_grant_ids: None,
                    cursor: None,
                },
            ))),
            fields: Fields::Authorization(Authorization::default()),
        }
    }

    fn delegated_auth(grant: Option<PermissionGrant>) -> AuthorizationContext {
        AuthorizationContext {
            signer: "did:example:bob".to_string(),
            author: "did:example:alice".to_string(),
            payload: VerifiedAuthorizationPayload::Generic(AuthorizationPayloadData {
                descriptor_cid: String::new(),
                delegated_grant_id: grant.as_ref().map(|grant| grant.id.clone()),
                permission_grant_id: None,
                permission_grant_ids: None,
                module_role: Some("thread/participant".to_string()),
            }),
            permission_grant_invocation: PermissionGrantInvocation::None,
            author_delegated_grant: grant,
            owner: None,
        }
    }

    #[tokio::test]
    async fn delegated_messages_grant_returns_none_full_or_metadata_only() {
        let filter = messages_filter("https://example.com/a");
        let message = delegated_subscribe_message(vec![filter.clone()]);

        assert_eq!(
            authorize_delegated_messages_subscribe_and_query(
                &message,
                std::slice::from_ref(&filter),
                &delegated_auth(None),
                &NoopMessageStore,
            )
            .await
            .unwrap(),
            None
        );

        let full = authorize_delegated_messages_subscribe_and_query(
            &message,
            std::slice::from_ref(&filter),
            &delegated_auth(Some(messages_grant("full", None, None))),
            &NoopMessageStore,
        )
        .await
        .unwrap();
        assert_eq!(
            full,
            Some(MessagesGrantAccess {
                metadata_only: false
            })
        );

        let scoped_grant = messages_grant(
            "subtree",
            Some("https://example.com/a"),
            Some(MessagesSelector::ModulePath(ModulePath(
                "thread/message".to_string(),
            ))),
        );
        let subtree_filter = MessagesFilter {
            module: Some("https://example.com/a".to_string()),
            module_path: Some("thread/message".to_string()),
            ..Default::default()
        };
        let metadata = authorize_delegated_messages_subscribe_and_query(
            &delegated_subscribe_message(vec![subtree_filter.clone()]),
            &[subtree_filter],
            &delegated_auth(Some(scoped_grant.clone())),
            &NoopMessageStore,
        )
        .await
        .unwrap();
        assert_eq!(
            metadata,
            Some(MessagesGrantAccess {
                metadata_only: true
            })
        );

        let module_root_grant = messages_grant("module-root", Some("https://example.com/a"), None);
        assert_eq!(
            authorize_delegated_messages_subscribe_and_query(
                &message,
                &[filter],
                &delegated_auth(Some(module_root_grant)),
                &NoopMessageStore,
            )
            .await
            .unwrap(),
            Some(MessagesGrantAccess {
                metadata_only: false
            })
        );

        let empty_message = delegated_subscribe_message(Vec::new());
        assert!(authorize_delegated_messages_subscribe_and_query(
            &empty_message,
            &[],
            &delegated_auth(Some(scoped_grant)),
            &NoopMessageStore,
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn delegated_messages_grant_rejects_wrong_parties_and_expiry() {
        let filter = messages_filter("https://example.com/a");
        let message = delegated_subscribe_message(vec![filter.clone()]);

        let mut wrong_grantee = messages_grant("wrong-grantee", None, None);
        wrong_grantee.grantee = "did:example:carol".to_string();
        assert!(authorize_delegated_messages_subscribe_and_query(
            &message,
            std::slice::from_ref(&filter),
            &delegated_auth(Some(wrong_grantee)),
            &NoopMessageStore,
        )
        .await
        .is_err());

        let mut wrong_grantor = messages_grant("wrong-grantor", None, None);
        wrong_grantor.grantor = "did:example:carol".to_string();
        assert!(authorize_delegated_messages_subscribe_and_query(
            &message,
            std::slice::from_ref(&filter),
            &delegated_auth(Some(wrong_grantor)),
            &NoopMessageStore,
        )
        .await
        .is_err());

        let mut expired = messages_grant("expired", None, None);
        expired.date_expires = parse_time("2025-01-01T00:05:00.000000Z");
        assert!(authorize_delegated_messages_subscribe_and_query(
            &message,
            &[filter],
            &delegated_auth(Some(expired)),
            &NoopMessageStore,
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn delegated_messages_grant_rejects_revocation() {
        let filter = messages_filter("https://example.com/a");
        let message = delegated_subscribe_message(vec![filter.clone()]);

        let result = authorize_delegated_messages_subscribe_and_query(
            &message,
            &[filter],
            &delegated_auth(Some(messages_grant("revoked", None, None))),
            &RevokedMessageStore,
        )
        .await;

        assert!(matches!(
            result,
            Err(PermissionError::InvalidGrant(GrantError::Revoked))
        ));
    }

    fn parse_time(value: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(value)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[derive(Clone, Default)]
    struct NoopMessageStore;

    impl MessageStore for NoopMessageStore {
        async fn open(&mut self) -> Result<(), MessageStoreError> {
            Ok(())
        }

        async fn close(&mut self) {}

        async fn put<D: crate::descriptors::MessageDescriptor + Send>(
            &self,
            _tenant: &str,
            _message: Message<D>,
            _indexes: BTreeMap<String, Value>,
        ) -> Result<(), MessageStoreError> {
            Ok(())
        }

        async fn get(
            &self,
            _tenant: &str,
            _cid: &str,
        ) -> Result<Option<Message<Descriptor>>, MessageStoreError> {
            Ok(None)
        }

        async fn query(
            &self,
            _tenant: &str,
            _filters: Filters,
            _sort: Option<MessageSort>,
            _pagination: Option<Pagination>,
            _record_limit: Option<crate::stores::RecordLimitOccupancy>,
        ) -> Result<MessageQueryResult, MessageStoreError> {
            // This double holds no rows, so the occupant population is
            // vacuously empty under any policy.
            Ok(MessageQueryResult {
                messages: Vec::new(),
                cursor: None,
            })
        }

        async fn count(
            &self,
            _tenant: &str,
            _filters: Filters,
            _sort: Option<MessageSort>,
            _record_limit: Option<crate::stores::RecordLimitOccupancy>,
        ) -> Result<u64, MessageStoreError> {
            Ok(0)
        }

        async fn delete(&self, _tenant: &str, _cid: &str) -> Result<(), MessageStoreError> {
            Ok(())
        }

        async fn clear(&self) -> Result<(), MessageStoreError> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct RevokedMessageStore;

    impl MessageStore for RevokedMessageStore {
        async fn open(&mut self) -> Result<(), MessageStoreError> {
            Ok(())
        }

        async fn close(&mut self) {}

        async fn put<D: crate::descriptors::MessageDescriptor + Send>(
            &self,
            _tenant: &str,
            _message: Message<D>,
            _indexes: BTreeMap<String, Value>,
        ) -> Result<(), MessageStoreError> {
            Ok(())
        }

        async fn get(
            &self,
            _tenant: &str,
            _cid: &str,
        ) -> Result<Option<Message<Descriptor>>, MessageStoreError> {
            Ok(None)
        }

        async fn query(
            &self,
            _tenant: &str,
            _filters: Filters,
            _sort: Option<MessageSort>,
            _pagination: Option<Pagination>,
            record_limit: Option<crate::stores::RecordLimitOccupancy>,
        ) -> Result<MessageQueryResult, MessageStoreError> {
            // This double serves canned rows it cannot project. Fail closed
            // rather than return unprojected rows.
            if record_limit.is_some() {
                return Err(MessageStoreError::StoreError(
                    crate::errors::StoreError::InternalException(
                        "RevokedMessageStore does not support record-limit policies".to_string(),
                    ),
                ));
            }
            Ok(MessageQueryResult {
                messages: vec![delegated_subscribe_message(Vec::new())],
                cursor: None,
            })
        }

        async fn count(
            &self,
            _tenant: &str,
            _filters: Filters,
            _sort: Option<MessageSort>,
            _record_limit: Option<crate::stores::RecordLimitOccupancy>,
        ) -> Result<u64, MessageStoreError> {
            Ok(0)
        }

        async fn delete(&self, _tenant: &str, _cid: &str) -> Result<(), MessageStoreError> {
            Ok(())
        }

        async fn clear(&self) -> Result<(), MessageStoreError> {
            Ok(())
        }
    }
}

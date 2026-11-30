use crate::auth::jws::{
    PermissionGrantInvocation, RecordsWriteAuthorizationPayload, SigningPayload,
};
use crate::auth::{Authorization, JwsSigner};
use crate::cid::{generate_cid_from_serialized, generate_dag_pb_cid_from_bytes};
use crate::descriptors::{MessageParameters, MessageValidator, ValidationError};
use crate::encryption::{DerivationScheme, EncryptionEnvelope, EncryptionInput};
use crate::fields::WriteFields;
use crate::filters::message_filters::Records as RecordsFilter;
use crate::{normalize_url, MapValue, Message, Pagination, ProgressToken};

use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;

use super::{
    entry_id, CountDescriptor, DeleteDescriptor, QueryDescriptor, ReadDescriptor,
    SubscribeDescriptor, WriteDescriptor,
};

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct ReadParameters {
    pub filters: RecordsFilter,
    #[serde(rename = "messageTimestamp")]
    pub message_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(rename = "permissionGrantId")]
    pub permission_grant_id: Option<String>,
    #[serde(rename = "dateSort", skip_serializing_if = "Option::is_none")]
    pub date_sort: Option<DateSort>,
    #[serde(
        rename = "includeReplicationSupport",
        skip_serializing_if = "Option::is_none"
    )]
    pub include_replication_support: Option<bool>,
    #[serde(rename = "moduleRole")]
    pub module_role: Option<String>,
    #[serde(rename = "delegatedGrant")]
    pub delegated_grant: Option<Message<WriteDescriptor>>,
}

impl MessageValidator for ReadParameters {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

impl MessageParameters for ReadParameters {
    type Descriptor = ReadDescriptor;
    type Fields = crate::auth::Authorization;

    async fn build(&self) -> Result<(Self::Descriptor, Option<Self::Fields>), ValidationError> {
        let descriptor = ReadDescriptor {
            message_timestamp: self.message_timestamp.unwrap_or_else(chrono::Utc::now),
            filter: self.filters.clone(),
            permission_grant_id: self.permission_grant_id.clone(),
            date_sort: self.date_sort.clone(),
            include_replication_support: self.include_replication_support,
        };

        Ok((descriptor, None))
    }

    fn delegated_grant(&self) -> Option<Message<WriteDescriptor>> {
        self.delegated_grant.clone()
    }

    fn permission_grant_id(&self) -> Option<String> {
        self.permission_grant_id.clone()
    }

    fn module_rule(&self) -> Option<String> {
        self.module_role.clone()
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct CountParameters {
    #[serde(rename = "messageTimestamp")]
    pub message_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    pub filter: RecordsFilter,
    #[serde(rename = "moduleRole")]
    pub module_role: Option<String>,
    #[serde(rename = "delegatedGrant")]
    pub delegated_grant: Option<Message<WriteDescriptor>>,
    #[serde(rename = "permissionGrantId")]
    pub permission_grant_id: Option<String>,
}

impl MessageValidator for CountParameters {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

impl MessageParameters for CountParameters {
    type Descriptor = CountDescriptor;
    type Fields = Authorization;

    async fn build(&self) -> Result<(Self::Descriptor, Option<Self::Fields>), ValidationError> {
        let descriptor = CountDescriptor {
            message_timestamp: self.message_timestamp.unwrap_or_else(chrono::Utc::now),
            filter: self.filter.clone(),
            permission_grant_id: self.permission_grant_id.clone(),
        };

        Ok((descriptor, None))
    }

    fn delegated_grant(&self) -> Option<Message<WriteDescriptor>> {
        self.delegated_grant.clone()
    }

    fn module_rule(&self) -> Option<String> {
        self.module_role.clone()
    }

    fn permission_grant_id(&self) -> Option<String> {
        self.permission_grant_id.clone()
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct QueryParameters {
    #[serde(rename = "messageTimestamp")]
    pub message_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    pub filter: Option<RecordsFilter>,
    #[serde(rename = "dateSort")]
    pub date_sort: Option<DateSort>,
    pub pagination: Option<Pagination>,
    #[serde(rename = "moduleRole")]
    pub module_role: Option<String>,
    #[serde(rename = "delegatedGrant")]
    pub delegated_grant: Option<Message<WriteDescriptor>>,
    #[serde(rename = "permissionGrantId")]
    pub permission_grant_id: Option<String>,
}

impl MessageValidator for QueryParameters {
    fn validate(&self) -> Result<(), ValidationError> {
        if let Some(ref filter) = self.filter {
            if let Some(published) = filter.published {
                if let Some(date_sort) = &self.date_sort {
                    if (*date_sort == DateSort::PublishedAscending
                        || *date_sort == DateSort::PublishedDescending)
                        && !published
                    {
                        return Err(ValidationError {
                            message: "Cannot sort by publish date when published is false"
                                .to_string(),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

impl MessageParameters for QueryParameters {
    type Descriptor = QueryDescriptor;
    type Fields = Authorization;

    async fn build(&self) -> Result<(Self::Descriptor, Option<Self::Fields>), ValidationError> {
        let descriptor = QueryDescriptor {
            message_timestamp: self.message_timestamp.unwrap_or_else(chrono::Utc::now),
            filter: self.filter.clone().unwrap_or_default(),
            date_sort: self.date_sort.clone(),
            pagination: self.pagination.clone(),
            permission_grant_id: self.permission_grant_id.clone(),
        };

        Ok((descriptor, None))
    }

    fn delegated_grant(&self) -> Option<Message<WriteDescriptor>> {
        self.delegated_grant.clone()
    }

    fn module_rule(&self) -> Option<String> {
        self.module_role.clone()
    }

    fn permission_grant_id(&self) -> Option<String> {
        self.permission_grant_id.clone()
    }
}

/// DataSort represents Records ordering for queries.
#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub enum DateSort {
    #[serde(rename = "createdAscending")]
    CreatedAscending,
    #[serde(rename = "createdDescending")]
    CreatedDescending,
    #[serde(rename = "publishedAscending")]
    PublishedAscending,
    #[serde(rename = "publishedDescending")]
    PublishedDescending,
    #[serde(rename = "updatedAscending")]
    UpdatedAscending,
    #[serde(rename = "updatedDescending")]
    UpdatedDescending,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct WriteParameters {
    pub recipient: Option<String>,
    pub module: Option<String>,
    #[serde(rename = "modulePath")]
    pub module_path: Option<String>,
    #[serde(rename = "moduleRole")]
    pub module_role: Option<String>,
    pub schema: Option<String>,
    pub tags: Option<MapValue>,
    #[serde(rename = "recordId")]
    pub record_id: Option<String>,
    #[serde(rename = "parentContextId")]
    pub parent_context_id: Option<String>,
    pub data: Option<Vec<u8>>,
    #[serde(rename = "dataCid")]
    pub data_cid: Option<String>,
    #[serde(rename = "dataSize")]
    pub data_size: Option<u64>,
    #[serde(rename = "dateCreated")]
    pub date_created: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(rename = "messageTimestamp")]
    pub message_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    pub published: Option<bool>,
    #[serde(rename = "datePublished")]
    pub date_published: Option<chrono::DateTime<chrono::Utc>>,
    pub data_format: String,
    #[serde(rename = "delegatedGrant")]
    pub delegated_grant: Option<Message<WriteDescriptor>>,
    #[serde(rename = "encryptionInput")]
    pub encryption_input: Option<EncryptionInput>,
    #[serde(rename = "permissionGrantId")]
    pub permission_grant_id: Option<String>,
    pub squash: Option<bool>,
}

impl MessageValidator for WriteParameters {
    fn validate(&self) -> Result<(), ValidationError> {
        let Some(module) = self.module.clone() else {
            return Err(ValidationError {
                message: "module is required".to_string(),
            });
        };

        if self.module_path.is_none() {
            return Err(ValidationError {
                message: "modulePath is required".to_string(),
            });
        }

        if self.data.is_none() == self.data_cid.is_none() {
            return Err(ValidationError {
                message: "exactly one of data or dataCid is required".to_string(),
            });
        }

        if self.data.is_some() == self.data_size.is_some() {
            return Err(ValidationError {
                message: "dataSize is required with dataCid and prohibited with data".to_string(),
            });
        }

        if let Some(encryption_input) = &self.encryption_input {
            encryption_input
                .key_encryption_inputs
                .iter()
                .try_for_each(|input| {
                    if input.derivation_scheme() == DerivationScheme::ModulePath
                        && module.is_empty()
                    {
                        return Err(ValidationError {
                            message: "'modules' encryption requires a module".to_string(),
                        });
                    }
                    Ok(())
                })?;
        }

        Ok(())
    }
}

impl MessageParameters for WriteParameters {
    type Descriptor = WriteDescriptor;
    type Fields = WriteFields;

    fn authorization_payload(
        &self,
        descriptor_cid: cid::Cid,
        fields: &Self::Fields,
        delegated_grant_id: Option<cid::Cid>,
        permission_grant: PermissionGrantInvocation,
        module_role: Option<String>,
    ) -> Result<SigningPayload, ValidationError> {
        let grant = match permission_grant {
            PermissionGrantInvocation::Multi(_) => {
                return Err(ValidationError {
                    message:
                        "Multi permission grant invocation is not supported for WriteParameters"
                            .to_string(),
                })
            }
            PermissionGrantInvocation::Single(single) => Some(single),
            PermissionGrantInvocation::None => None,
        };

        let record_id = fields.record_id.clone().ok_or_else(|| ValidationError {
            message: "recordId is required for authorization payload".to_string(),
        })?;
        let context_id = fields.context_id.clone().ok_or_else(|| ValidationError {
            message: "contextId is required for authorization payload".to_string(),
        })?;

        let attestation_cid = fields
            .attestation
            .as_ref()
            .map(generate_cid_from_serialized)
            .transpose()
            .map_err(|e| ValidationError {
                message: format!("Failed to generate attestation CID: {e}"),
            })?;

        let encryption_cid = fields
            .encryption
            .as_ref()
            .map(generate_cid_from_serialized)
            .transpose()
            .map_err(|e| ValidationError {
                message: format!("Failed to generate encryption CID: {e}"),
            })?;

        RecordsWriteAuthorizationPayload::new(
            descriptor_cid,
            record_id,
            context_id,
            attestation_cid,
            encryption_cid,
            grant,
            delegated_grant_id,
            module_role,
        )
        .map(SigningPayload::RecordsWrite)
        .map_err(|e| ValidationError {
            message: format!("Failed to create RecordsWrite authorization payload: {e}"),
        })
    }

    async fn prepare<S: JwsSigner>(
        &self,
        descriptor: &WriteDescriptor,
        fields: &mut WriteFields,
        signer: &S,
    ) -> Result<(), ValidationError> {
        let author = match &self.delegated_grant {
            Some(grant) => {
                crate::permissions::signer_did_from_jws(&grant.fields.authorization.signature)
                    .map_err(|error| ValidationError {
                        message: format!("Unable to resolve the delegated author: {error}"),
                    })?
            }
            None => signer_did(signer).await?,
        };

        let record_id = match &fields.record_id {
            Some(record_id) => record_id.clone(),
            None => entry_id(&author, descriptor).map_err(|message| ValidationError { message })?,
        };
        fields.context_id = Some(
            match self
                .parent_context_id
                .as_deref()
                .filter(|id| !id.is_empty())
            {
                Some(parent_context_id) => format!("{parent_context_id}/{record_id}"),
                None => record_id.clone(),
            },
        );
        fields.record_id = Some(record_id);

        Ok(())
    }

    async fn build(&self) -> Result<(Self::Descriptor, Option<Self::Fields>), ValidationError> {
        self.validate()?;

        let (data_cid, data_size) = match (&self.data, &self.data_cid) {
            (Some(data), None) => (
                generate_dag_pb_cid_from_bytes(data).to_string(),
                data.len() as u64,
            ),
            (None, Some(data_cid)) => (data_cid.clone(), self.data_size.unwrap_or_default()),
            _ => {
                return Err(ValidationError {
                    message: "exactly one of data or dataCid is required".to_string(),
                })
            }
        };

        let now = chrono::Utc::now();

        let Some(module) = &self.module else {
            return Err(ValidationError {
                message: "module is required".to_string(),
            });
        };

        let Some(module_path) = self.module_path.clone() else {
            return Err(ValidationError {
                message: "modulePath is required".to_string(),
            });
        };

        let mut descriptor = WriteDescriptor {
            module: normalize_url(module.as_str()).map_err(|e| ValidationError {
                message: e.to_string(),
            })?,
            module_path,
            recipient: self.recipient.clone(),
            schema: self.schema.as_ref().and_then(|url| normalize_url(url).ok()),
            tags: self.tags.clone(),
            parent_id: self.parent_context_id.as_ref().and_then(|context_id| {
                context_id
                    .split("/")
                    .filter(|segment| !segment.is_empty())
                    .last()
                    .map(|s| s.to_string())
            }),
            data_cid,
            data_size,
            date_created: self.date_created.unwrap_or(now),
            message_timestamp: self.message_timestamp.unwrap_or(now),
            published: self.published,
            date_published: self.date_published,
            data_format: self.data_format.clone(),
            permission_grant_id: self.permission_grant_id.clone(),
            squash: self.squash,
        };

        if let (Some(published), None) = (self.published, self.date_published) {
            if published {
                descriptor.date_published = Some(now);
            }
        }

        let mut fields = WriteFields {
            ..Default::default()
        };

        if let Some(encryption_input) = &self.encryption_input {
            fields.encryption = Some(
                EncryptionEnvelope::build_encryption(encryption_input).map_err(|e| {
                    ValidationError {
                        message: e.to_string(),
                    }
                })?,
            );
        }
        fields.record_id = self.record_id.clone();

        Ok((descriptor, Some(fields)))
    }

    fn delegated_grant(&self) -> Option<Message<WriteDescriptor>> {
        self.delegated_grant.clone()
    }

    fn permission_grant_id(&self) -> Option<String> {
        self.permission_grant_id.clone()
    }

    fn module_rule(&self) -> Option<String> {
        self.module_role.clone()
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct SubscribeParameters {
    pub filters: RecordsFilter,
    #[serde(rename = "messageTimestamp")]
    pub message_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(rename = "moduleRole")]
    pub module_role: Option<String>,
    #[serde(rename = "dateSort", skip_serializing_if = "Option::is_none")]
    pub date_sort: Option<DateSort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pagination: Option<Pagination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<ProgressToken>,
    #[serde(rename = "delegatedGrant")]
    pub delegated_grant: Option<Message<WriteDescriptor>>,
    #[serde(rename = "permissionGrantId")]
    pub permission_grant_id: Option<String>,
}

impl MessageValidator for SubscribeParameters {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

impl MessageParameters for SubscribeParameters {
    type Descriptor = SubscribeDescriptor;
    type Fields = Authorization;

    async fn build(&self) -> Result<(Self::Descriptor, Option<Self::Fields>), ValidationError> {
        let descriptor = SubscribeDescriptor {
            message_timestamp: self.message_timestamp.unwrap_or_else(chrono::Utc::now),
            filter: self.filters.clone(),
            date_sort: self.date_sort.clone(),
            pagination: self.pagination.clone(),
            cursor: self.cursor.clone(),
            permission_grant_id: self.permission_grant_id.clone(),
        };

        Ok((descriptor, None))
    }

    fn delegated_grant(&self) -> Option<Message<WriteDescriptor>> {
        self.delegated_grant.clone()
    }

    fn module_rule(&self) -> Option<String> {
        self.module_role.clone()
    }

    fn permission_grant_id(&self) -> Option<String> {
        self.permission_grant_id.clone()
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
pub struct DeleteParameters {
    #[serde(rename = "recordId")]
    pub record_id: String,
    #[serde(rename = "messageTimestamp")]
    pub message_timestamp: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(rename = "moduleRole")]
    pub module_role: Option<String>,
    #[serde(rename = "prune")]
    pub prune: Option<bool>,
    #[serde(rename = "delegatedGrant")]
    pub delegated_grant: Option<Message<WriteDescriptor>>,
    #[serde(rename = "permissionGrantId")]
    pub permission_grant_id: Option<String>,
}

impl MessageValidator for DeleteParameters {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.record_id.is_empty() {
            return Err(ValidationError {
                message: "recordId is required".to_string(),
            });
        }

        Ok(())
    }
}

impl MessageParameters for DeleteParameters {
    type Descriptor = DeleteDescriptor;
    type Fields = Authorization;

    async fn build(&self) -> Result<(Self::Descriptor, Option<Self::Fields>), ValidationError> {
        let descriptor = DeleteDescriptor {
            message_timestamp: self.message_timestamp.unwrap_or_else(chrono::Utc::now),
            record_id: self.record_id.clone(),
            prune: self.prune.unwrap_or(false),
            permission_grant_id: self.permission_grant_id.clone(),
        };

        Ok((descriptor, None))
    }

    fn delegated_grant(&self) -> Option<Message<WriteDescriptor>> {
        self.delegated_grant.clone()
    }

    fn permission_grant_id(&self) -> Option<String> {
        self.permission_grant_id.clone()
    }

    fn module_rule(&self) -> Option<String> {
        self.module_role.clone()
    }
}

/// The DID a signer signs as, from its key identifier.
async fn signer_did<S: JwsSigner>(signer: &S) -> Result<String, ValidationError> {
    let key_id = signer
        .fetch_info()
        .await
        .map_err(|error| ValidationError {
            message: error.to_string(),
        })?
        .kid;
    key_id
        .as_deref()
        .and_then(|key_id| key_id.split('#').next())
        .filter(|did| !did.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ValidationError {
            message: "the signer key ID is required to derive the record identity".to_string(),
        })
}

//! Native remote grant source over local DWN admission and PermissionsApi.

use std::sync::Arc;

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as base64url};
use dwn_rs_core::descriptors::MessageDescriptor;
use dwn_rs_core::{Descriptor, Message};
use serde_json::{json, Value};

use crate::agent::{AgentIdentityError, AgentIdentityResult};
use crate::permissions::{
    FetchGrantsParams, PermissionGrantEntry, PermissionRecordSigner, PermissionsApi,
    PermissionsError,
};
use crate::stores::StoreDwnProcessor;

use super::remote_grants::{
    RemoteGrantFetchRequest, RemoteGrantImportRequest, RemoteGrantSource, RemoteGrantsFuture,
};

/// `RemoteGrantSource` backed by a local DWN processor and `PermissionsApi`.
///
/// Import admits each grant into the delegate partition countersigned by the
/// delegate, then into the owner partition unmodified. 202 and 409 are success.
pub struct NativeRemoteGrantSource {
    permissions: Arc<PermissionsApi>,
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<dyn PermissionRecordSigner>,
}

impl NativeRemoteGrantSource {
    pub fn new(
        permissions: Arc<PermissionsApi>,
        processor: Arc<dyn StoreDwnProcessor>,
        signer: Arc<dyn PermissionRecordSigner>,
    ) -> Self {
        Self {
            permissions,
            processor,
            signer,
        }
    }

    async fn import_one(
        &self,
        connected_did: &str,
        delegate_did: &str,
        entry: &PermissionGrantEntry,
    ) -> AgentIdentityResult<()> {
        let encoded_data = entry
            .message
            .encoded_data()
            .ok_or_else(|| {
                AgentIdentityError::new(
                    "ConnectGrantImportFailed",
                    format!("grant '{}' has no encoded data", entry.grant.id),
                )
            })?
            .to_string();
        let data = base64url.decode(encoded_data.as_bytes()).map_err(|error| {
            AgentIdentityError::new(
                "ConnectGrantImportFailed",
                format!("grant '{}' data is invalid: {error}", entry.grant.id),
            )
        })?;
        let mut raw_message = entry.message.message.clone();
        if let Some(object) = raw_message.as_object_mut() {
            object.remove("encodedData");
        }
        let parsed: Message<Descriptor> =
            serde_json::from_value(raw_message.clone()).map_err(|error| {
                AgentIdentityError::new(
                    "ConnectGrantImportFailed",
                    format!("grant '{}' message is invalid: {error}", entry.grant.id),
                )
            })?;
        let descriptor_cid = parsed.descriptor.cid().to_string();

        let countersignature = self
            .signer
            .sign(
                delegate_did,
                serde_json::to_vec(&json!({ "descriptorCid": descriptor_cid })).map_err(
                    |error| {
                        AgentIdentityError::new(
                            "ConnectGrantImportFailed",
                            format!("countersignature payload failed: {error}"),
                        )
                    },
                )?,
            )
            .await
            .map_err(identity_error)?;
        let mut countersigned = raw_message.clone();
        let authorization = countersigned
            .get_mut("authorization")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                AgentIdentityError::new(
                    "ConnectGrantImportFailed",
                    format!("grant '{}' has no authorization", entry.grant.id),
                )
            })?;
        authorization.insert(
            "ownerSignature".to_string(),
            serde_json::to_value(countersignature).map_err(|error| {
                AgentIdentityError::new(
                    "ConnectGrantImportFailed",
                    format!("countersignature failed: {error}"),
                )
            })?,
        );

        let delegate_response = self
            .processor
            .process(delegate_did, countersigned, Some(data.clone()))
            .await
            .map_err(|error| {
                AgentIdentityError::new(
                    "ConnectGrantImportFailed",
                    format!("delegate partition admission failed: {error}"),
                )
            })?;
        if !matches!(delegate_response.status.code, 202 | 409) {
            return Err(AgentIdentityError::new(
                "ConnectGrantImportFailed",
                format!(
                    "delegate partition admission failed: {} {}",
                    delegate_response.status.code, delegate_response.status.detail
                ),
            ));
        }

        let owner_response = self
            .processor
            .process(connected_did, raw_message, Some(data))
            .await
            .map_err(|error| {
                AgentIdentityError::new(
                    "ConnectGrantImportFailed",
                    format!("owner partition admission failed: {error}"),
                )
            })?;
        if !matches!(owner_response.status.code, 202 | 409) {
            return Err(AgentIdentityError::new(
                "ConnectGrantImportFailed",
                format!(
                    "owner partition admission failed: {} {}",
                    owner_response.status.code, owner_response.status.detail
                ),
            ));
        }
        Ok(())
    }
}

impl RemoteGrantSource for NativeRemoteGrantSource {
    fn fetch_remote_grants<'a>(
        &'a self,
        request: RemoteGrantFetchRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
        Box::pin(async move {
            self.permissions
                .fetch_grants(FetchGrantsParams {
                    author: request.delegate_did.clone(),
                    target: request.connected_did.clone(),
                    grantor: Some(request.connected_did),
                    grantee: Some(request.delegate_did),
                    module: None,
                    remote: true,
                    check_revoked: true,
                })
                .await
                .map_err(identity_error)
        })
    }

    fn fetch_local_grants<'a>(
        &'a self,
        request: RemoteGrantFetchRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
        Box::pin(async move {
            self.permissions
                .fetch_grants(FetchGrantsParams {
                    author: request.delegate_did.clone(),
                    target: request.delegate_did.clone(),
                    grantor: Some(request.connected_did),
                    grantee: Some(request.delegate_did),
                    module: None,
                    remote: false,
                    check_revoked: request.check_revoked,
                })
                .await
                .map_err(identity_error)
        })
    }

    fn import_grants<'a>(
        &'a self,
        request: RemoteGrantImportRequest,
    ) -> RemoteGrantsFuture<'a, Vec<PermissionGrantEntry>> {
        Box::pin(async move {
            for entry in &request.grants {
                self.import_one(&request.connected_did, &request.delegate_did, entry)
                    .await?;
            }
            Ok(request.grants)
        })
    }
}

impl std::fmt::Debug for NativeRemoteGrantSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeRemoteGrantSource")
            .finish_non_exhaustive()
    }
}

fn identity_error(error: PermissionsError) -> AgentIdentityError {
    AgentIdentityError::new(error.code(), error.to_string())
}

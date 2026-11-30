//! Signed permission-record transport over local DWN processing and the
//! verified remote boundary.

use std::fmt;
use std::sync::Arc;

use chrono::Utc;
use dwn_rs_core::auth::{Authorization, Jws};
use dwn_rs_core::cid::generate_dag_pb_cid_from_bytes;
use dwn_rs_core::descriptors::records::{
    entry_id, QueryDescriptor, ReadDescriptor, WriteDescriptor,
};
use dwn_rs_core::descriptors::MessageDescriptor;
use dwn_rs_core::fields::WriteFields;
use dwn_rs_core::permissions::PERMISSIONS_MODULE_URI;
use dwn_rs_core::replies::records as record_replies;
use dwn_rs_core::{Descriptor, Fields, Message, Reply};
use serde_json::{json, Value};

use crate::dwn::{DwnRequest, RemoteDwnTransport, RemoteResponseVerifier};
use crate::stores::{DwnStatus, StoreDwnProcessor};

use super::{
    DataEncodedRecord, PermissionFuture, PermissionQuery, PermissionRecordBackend,
    PermissionRecordRead, PermissionWrite, PermissionWriteOutcome, PermissionsError,
};

/// Signs one permissions message payload for a DID.
///
/// The signer may differ from the tenant for a delegated revocation.
pub trait PermissionRecordSigner: Send + Sync {
    fn sign<'a>(&'a self, did: &'a str, payload: Vec<u8>) -> PermissionFuture<'a, Jws>;
}

/// Backend over a native DWN processor plus the verified remote seam.
pub struct NativePermissionBackend {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<dyn PermissionRecordSigner>,
    remote: Option<Arc<dyn RemoteDwnTransport>>,
    verifier: Option<RemoteResponseVerifier>,
}

impl NativePermissionBackend {
    pub fn new(
        processor: Arc<dyn StoreDwnProcessor>,
        signer: Arc<dyn PermissionRecordSigner>,
    ) -> Self {
        Self {
            processor,
            signer,
            remote: None,
            verifier: None,
        }
    }

    /// Attach the verified remote read boundary. Remote reads fail with a
    /// typed error when this is absent rather than silently reading locally.
    pub fn with_remote(
        mut self,
        remote: Arc<dyn RemoteDwnTransport>,
        verifier: RemoteResponseVerifier,
    ) -> Self {
        self.remote = Some(remote);
        self.verifier = Some(verifier);
        self
    }

    async fn sign(&self, did: &str, payload: Vec<u8>) -> Result<Jws, PermissionsError> {
        self.signer.sign(did, payload).await
    }

    async fn signed_request(
        &self,
        author: &str,
        descriptor: Value,
        descriptor_cid: &str,
    ) -> Result<Value, PermissionsError> {
        let payload =
            serde_json::to_vec(&json!({ "descriptorCid": descriptor_cid })).map_err(|error| {
                PermissionsError::InvalidRecord {
                    operation: "sign request",
                    detail: error.to_string(),
                }
            })?;
        let signature = self.sign(author, payload).await?;
        Ok(json!({
            "descriptor": descriptor,
            "authorization": { "signature": signature },
        }))
    }

    async fn remote_query(
        &self,
        target: &str,
        message: Value,
    ) -> Result<Vec<DataEncodedRecord>, PermissionsError> {
        let (status, body) = self.remote_request(target, message).await?;
        if status != 200 {
            return Err(PermissionsError::ReadFailed {
                operation: "fetch permission records",
                code: status,
                detail: body.to_string(),
            });
        }
        let reply: record_replies::Query =
            serde_json::from_value(body).map_err(|error| PermissionsError::InvalidRecord {
                operation: "fetch permission records",
                detail: error.to_string(),
            })?;
        reply
            .entries
            .unwrap_or_default()
            .iter()
            .map(|entry| query_entry(&entry.message, entry.encoded_data.as_deref()))
            .collect()
    }

    async fn remote_read(
        &self,
        target: &str,
        message: Value,
    ) -> Result<Option<DataEncodedRecord>, PermissionsError> {
        let (status, body) = self.remote_request(target, message).await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(PermissionsError::ReadFailed {
                operation: "read permission revocation",
                code: status,
                detail: body.to_string(),
            });
        }
        let reply: record_replies::Read =
            serde_json::from_value(body).map_err(|error| PermissionsError::InvalidRecord {
                operation: "read permission revocation",
                detail: error.to_string(),
            })?;
        let Some(entry) = reply.entry else {
            return Err(PermissionsError::InvalidRecord {
                operation: "read permission revocation",
                detail: "successful read contained no entry".to_string(),
            });
        };
        let Some(message) = entry.records_write else {
            return Err(PermissionsError::InvalidRecord {
                operation: "read permission revocation",
                detail: "successful read contained no record".to_string(),
            });
        };
        query_entry(&message, entry.encoded_data.as_deref()).map(Some)
    }

    async fn remote_request(
        &self,
        target: &str,
        message: Value,
    ) -> Result<(i32, Value), PermissionsError> {
        let remote = self.remote.as_ref().ok_or(PermissionsError::Backend {
            operation: "remote permission read",
            detail: "no remote DWN transport is configured".to_string(),
        })?;
        let verifier = self.verifier.as_ref().ok_or(PermissionsError::Backend {
            operation: "remote permission read",
            detail: "no remote response verifier is configured".to_string(),
        })?;
        let request = DwnRequest::new(target, message);
        let endpoints =
            remote
                .resolve_endpoints(target)
                .await
                .map_err(|error| PermissionsError::Backend {
                    operation: "resolve remote DWN",
                    detail: error.to_string(),
                })?;
        if endpoints.is_empty() {
            return Err(PermissionsError::Backend {
                operation: "resolve remote DWN",
                detail: format!("DID '{target}' advertises no DWN endpoint"),
            });
        }

        let mut failures = Vec::new();
        for endpoint in endpoints {
            let response = match remote.send(&endpoint, &request).await {
                Ok(response) => response,
                Err(error) => {
                    failures.push(format!("{endpoint}: {error}"));
                    continue;
                }
            };
            match verifier.verify(&request, target, response).await {
                Ok(response) => return Ok((response.status.code, response.body)),
                Err(error) => failures.push(format!("{endpoint}: {error}")),
            }
        }
        Err(PermissionsError::Backend {
            operation: "remote permission read",
            detail: failures.join("; "),
        })
    }
}

impl PermissionRecordBackend for NativePermissionBackend {
    fn query<'a>(
        &'a self,
        request: PermissionQuery,
    ) -> PermissionFuture<'a, Vec<DataEncodedRecord>> {
        Box::pin(async move {
            let descriptor = QueryDescriptor {
                message_timestamp: Utc::now(),
                filter: request.filter,
                date_sort: None,
                pagination: None,
                permission_grant_id: None,
            };
            let descriptor_value = serde_json::to_value(&descriptor)
                .map_err(|error| permissions_backend(error, "query"))?;
            let message = self
                .signed_request(
                    &request.author,
                    descriptor_value,
                    &descriptor.cid().to_string(),
                )
                .await?;
            if request.remote {
                return self.remote_query(&request.target, message).await;
            }

            let response = self
                .processor
                .process(&request.target, message, None)
                .await
                .map_err(|error| permissions_backend(error, "query"))?;
            if response.status.code != 200 {
                return Err(PermissionsError::ReadFailed {
                    operation: "fetch permission records",
                    code: response.status.code,
                    detail: response.status.detail,
                });
            }
            let Reply::RecordsQuery(reply) = response.reply else {
                return Err(PermissionsError::InvalidRecord {
                    operation: "fetch permission records",
                    detail: "local DWN returned a non-query reply".to_string(),
                });
            };
            reply
                .entries
                .unwrap_or_default()
                .iter()
                .map(|entry| query_entry(&entry.message, entry.encoded_data.as_deref()))
                .collect()
        })
    }

    fn read<'a>(
        &'a self,
        request: PermissionRecordRead,
    ) -> PermissionFuture<'a, Option<DataEncodedRecord>> {
        Box::pin(async move {
            let descriptor = ReadDescriptor {
                message_timestamp: Utc::now(),
                filter: request.filter,
                permission_grant_id: None,
                date_sort: None,
                include_replication_support: None,
            };
            let descriptor_value = serde_json::to_value(&descriptor)
                .map_err(|error| permissions_backend(error, "read"))?;
            let message = self
                .signed_request(
                    &request.author,
                    descriptor_value,
                    &descriptor.cid().to_string(),
                )
                .await?;
            if request.remote {
                return self.remote_read(&request.target, message).await;
            }

            let response = self
                .processor
                .process(&request.target, message, None)
                .await
                .map_err(|error| permissions_backend(error, "read"))?;
            match response.status.code {
                404 => Ok(None),
                200 => {
                    let Reply::RecordsRead(reply) = response.reply else {
                        return Err(PermissionsError::InvalidRecord {
                            operation: "read permission revocation",
                            detail: "local DWN returned a non-read reply".to_string(),
                        });
                    };
                    let Some(entry) = reply.entry else {
                        return Err(PermissionsError::InvalidRecord {
                            operation: "read permission revocation",
                            detail: "successful read contained no entry".to_string(),
                        });
                    };
                    let Some(message) = entry.records_write else {
                        return Err(PermissionsError::InvalidRecord {
                            operation: "read permission revocation",
                            detail: "successful read contained no record".to_string(),
                        });
                    };
                    query_entry(&message, entry.encoded_data.as_deref()).map(Some)
                }
                code => Err(PermissionsError::ReadFailed {
                    operation: "read permission revocation",
                    code,
                    detail: response.status.detail,
                }),
            }
        })
    }

    fn write<'a>(
        &'a self,
        request: PermissionWrite,
    ) -> PermissionFuture<'a, PermissionWriteOutcome> {
        Box::pin(async move {
            let data_cid = generate_dag_pb_cid_from_bytes(&request.data).to_string();
            let parent_id = request.parent_context_id.as_deref().and_then(|context_id| {
                context_id
                    .split('/')
                    .rfind(|segment| !segment.is_empty())
                    .map(str::to_string)
            });
            let descriptor = WriteDescriptor {
                module: PERMISSIONS_MODULE_URI.to_string(),
                module_path: request.module_path,
                recipient: request.recipient,
                schema: None,
                tags: request.tags,
                parent_id,
                data_cid,
                data_size: request.data.len() as u64,
                date_created: request.date_created,
                message_timestamp: request.message_timestamp,
                published: None,
                date_published: None,
                data_format: "application/json".to_string(),
                permission_grant_id: request.permission_grant_id.clone(),
                squash: None,
            };
            let signer_did = request.signer_did.as_deref().unwrap_or(&request.author);
            let record_id = entry_id(signer_did, &descriptor).map_err(|detail| {
                PermissionsError::InvalidRecord {
                    operation: "create permission record",
                    detail,
                }
            })?;
            let context_id = match request.parent_context_id.as_deref() {
                Some(parent) => {
                    format!("{parent}/{record_id}")
                }
                None => record_id.clone(),
            };
            let mut payload = json!({
                "descriptorCid": descriptor.cid().to_string(),
                "recordId": record_id.clone(),
                "contextId": context_id.clone(),
            });
            if let Some(grant_id) = &request.permission_grant_id {
                payload["permissionGrantId"] = json!(grant_id);
            }
            let payload =
                serde_json::to_vec(&payload).map_err(|error| PermissionsError::InvalidRecord {
                    operation: "create permission record",
                    detail: error.to_string(),
                })?;
            let signature = self.sign(signer_did, payload).await?;
            let fields = WriteFields {
                authorization: Authorization {
                    signature,
                    ..Default::default()
                },
                record_id: Some(record_id.clone()),
                context_id: Some(context_id),
                encryption: None,
                attestation: None,
                encoded_data: None,
            };
            let message = Message::new(
                Descriptor::Records(Box::new(dwn_rs_core::descriptors::Records::Write(
                    Box::new(descriptor),
                ))),
                Fields::Write(fields),
            )
            .map_err(|error| PermissionsError::InvalidRecord {
                operation: "create permission record",
                detail: error.to_string(),
            })?;
            let message_value = serde_json::to_value(&message).map_err(|error| {
                PermissionsError::InvalidRecord {
                    operation: "create permission record",
                    detail: error.to_string(),
                }
            })?;

            let status = if request.store {
                let response = self
                    .processor
                    .process(
                        &request.target,
                        message_value.clone(),
                        Some(request.data.clone()),
                    )
                    .await
                    .map_err(|error| permissions_backend(error, "write"))?;
                DwnStatus {
                    code: response.status.code,
                    detail: response.status.detail,
                }
            } else {
                DwnStatus {
                    code: 202,
                    detail: "Accepted".to_string(),
                }
            };

            let mut artifact = message_value;
            artifact["encodedData"] = json!(base64url(&request.data));
            Ok(PermissionWriteOutcome {
                record: DataEncodedRecord {
                    record_id,
                    message: artifact,
                },
                status,
            })
        })
    }
}

impl fmt::Debug for NativePermissionBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativePermissionBackend")
            .field("remote", &self.remote.is_some())
            .finish_non_exhaustive()
    }
}

fn query_entry(
    message: &Message<Descriptor>,
    encoded_data: Option<&str>,
) -> Result<DataEncodedRecord, PermissionsError> {
    let record_id = match &message.fields {
        Fields::Write(fields) => fields.record_id.clone(),
        _ => None,
    }
    .ok_or(PermissionsError::InvalidRecord {
        operation: "decode record",
        detail: "record has no recordId".to_string(),
    })?;
    let mut message =
        serde_json::to_value(message).map_err(|error| PermissionsError::InvalidRecord {
            operation: "decode record",
            detail: error.to_string(),
        })?;
    if let Some(encoded_data) = encoded_data {
        message["encodedData"] = json!(encoded_data);
    }
    Ok(DataEncodedRecord { record_id, message })
}

fn base64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn permissions_backend(error: impl fmt::Display, operation: &'static str) -> PermissionsError {
    PermissionsError::Backend {
        operation,
        detail: error.to_string(),
    }
}

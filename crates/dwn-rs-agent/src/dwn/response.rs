//! Client-side authentication of untrusted remote DWN replies.
//!
//! Verification proves artifact authorship, signed-field integrity, request
//! filter membership, and record-data integrity. It cannot prove remote
//! retention completeness or tenant admission of a participant-authored
//! record.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use dwn_rs_core::auth::resolver::{DidResolver, ResolverError};
use dwn_rs_core::cid::generate_dag_pb_cid_from_bytes;
use dwn_rs_core::descriptors::modules::ModulesMethod;
use dwn_rs_core::descriptors::records::RecordsMethod;
use dwn_rs_core::descriptors::{Modules, Records};
use dwn_rs_core::dwn::validation::ingest_message;
use dwn_rs_core::filters::{matches_filters, Filters, Records as RecordsFilter};
use dwn_rs_core::permissions::{self, AuthorizationValidationError};
use dwn_rs_core::replies::{modules, records};
use dwn_rs_core::verification::{
    is_initial_write, records_delete_indexes, records_filter_to_filter_map, records_write_indexes,
    verify_immutable_properties,
};
use dwn_rs_core::{Descriptor, Fields, Message, MessageKind};
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::read_through::{
    DwnData, DwnDataStream, DwnFuture, DwnRequest, DwnResponse, DwnTransportError,
};

/// Why a remote reply was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoteResponseError {
    #[error("remote DWN response verification failed: {0}")]
    Verification(String),
    #[error("remote DWN response could not resolve DID: {detail}")]
    ResolutionUnavailable { detail: String },
}

impl RemoteResponseError {
    fn reject(detail: impl Into<String>) -> Self {
        Self::Verification(detail.into())
    }

    pub fn is_network_unavailable(&self) -> bool {
        matches!(self, Self::ResolutionUnavailable { .. })
    }
}

/// Verifies the remote reply for a request before it reaches a caller or cache.
pub struct RemoteResponseVerifier {
    resolver: Arc<dyn DidResolver>,
}

impl RemoteResponseVerifier {
    pub fn new(resolver: Arc<dyn DidResolver>) -> Self {
        Self { resolver }
    }

    pub async fn verify(
        &self,
        request: &DwnRequest,
        target_did: &str,
        mut response: DwnResponse,
    ) -> Result<DwnResponse, RemoteResponseError> {
        let (kind, message) = ingest_message(&request.message)
            .map_err(|error| RemoteResponseError::reject(error.to_string()))?;
        match kind {
            MessageKind::Modules(ModulesMethod::Query) => {
                self.verify_modules_query(&message, target_did, &response)
                    .await?
            }
            MessageKind::Records(RecordsMethod::Query) => {
                let reply: records::Query = parse_body(&response.body, "RecordsQuery")?;
                self.verify_collection_entries(
                    &message,
                    response.status.code,
                    &reply.entries.unwrap_or_default(),
                )
                .await?
            }
            MessageKind::Records(RecordsMethod::Subscribe) => {
                let result = async {
                    let reply: records::Subscribe = parse_body(&response.body, "RecordsSubscribe")?;
                    self.verify_collection_entries(
                        &message,
                        response.status.code,
                        &reply.entries.unwrap_or_default(),
                    )
                    .await
                }
                .await;
                if let Err(error) = result {
                    if let Some(subscription) = response.subscription.take() {
                        subscription.close().await;
                    }
                    return Err(error);
                }
            }
            MessageKind::Records(RecordsMethod::Read) => {
                return self.verify_records_read(&message, response).await;
            }
            _ => {}
        }
        Ok(response)
    }

    // Covers: DWN-AUTH-001
    // Covers: DWN-PROTO-001
    async fn verify_modules_query(
        &self,
        request: &Message<Descriptor>,
        target_did: &str,
        response: &DwnResponse,
    ) -> Result<(), RemoteResponseError> {
        let reply: modules::Query = parse_body(&response.body, "ModulesQuery")?;
        let entries = reply.entries.unwrap_or_default();
        if response.status.code != 200 && !entries.is_empty() {
            return Err(RemoteResponseError::reject(format!(
                "ModulesQuery response used status {} with entries",
                response.status.code
            )));
        }

        let requested_module = modules_query_filter(request);
        if requested_module.is_some() && entries.len() > 1 {
            return Err(RemoteResponseError::reject(format!(
                "remote returned multiple configurations for module '{}'",
                requested_module.unwrap_or_default()
            )));
        }

        let anonymous = request.fields.authorization().is_empty();
        for entry in &entries {
            let authorization = self.authenticate(entry).await?;
            if authorization.signer != target_did {
                return Err(RemoteResponseError::reject(format!(
                    "module was signed by '{}' instead of '{target_did}'",
                    authorization.signer
                )));
            }
            let definition = modules_configure_definition(entry)?;
            if let Some(requested) = requested_module {
                if definition.module != requested {
                    return Err(RemoteResponseError::reject(format!(
                        "remote returned module '{}' while '{requested}' was requested",
                        definition.module
                    )));
                }
            }
            if anonymous && !definition.published {
                return Err(RemoteResponseError::reject(format!(
                    "anonymous query returned unpublished module '{}'",
                    definition.module
                )));
            }
        }
        Ok(())
    }

    // Covers: DWN-REC-001
    // Covers: DWN-REC-002
    async fn verify_collection_entries(
        &self,
        request: &Message<Descriptor>,
        status_code: i32,
        entries: &[records::QueryEntry],
    ) -> Result<(), RemoteResponseError> {
        if status_code != 200 && !entries.is_empty() {
            return Err(RemoteResponseError::reject(format!(
                "Records response used status {status_code} with entries"
            )));
        }
        let (filter, date_sort, published_only) = records_request(request)?;
        for entry in entries {
            self.verify_write_entry(
                &entry.message,
                entry.initial_write.as_ref(),
                entry.encoded_data.as_deref(),
                filter,
                date_sort,
                published_only,
                false,
            )
            .await?;
        }
        Ok(())
    }

    // Covers: DWN-REC-001
    // Covers: DWN-REC-002
    async fn verify_records_read(
        &self,
        request: &Message<Descriptor>,
        mut response: DwnResponse,
    ) -> Result<DwnResponse, RemoteResponseError> {
        let reply: records::Read = parse_body(&response.body, "RecordsRead")?;
        let Some(entry) = reply.entry else {
            if response.status.code == 200 {
                return Err(RemoteResponseError::reject(
                    "successful RecordsRead response did not contain an entry",
                ));
            }
            return Ok(response);
        };

        match (&entry.records_write, &entry.records_delete) {
            (Some(write), None) => {
                self.verify_read_write(request, &mut response, &entry, write)
                    .await?
            }
            (None, Some(delete)) => {
                self.verify_read_delete(request, &response, &entry, delete)
                    .await?
            }
            _ => {
                return Err(RemoteResponseError::reject(
                    "RecordsRead entry must contain exactly one RecordsWrite or RecordsDelete",
                ))
            }
        }
        Ok(response)
    }

    // Covers: DWN-REC-002
    async fn verify_read_write(
        &self,
        request: &Message<Descriptor>,
        response: &mut DwnResponse,
        entry: &records::ReadEntry,
        write: &Message<Descriptor>,
    ) -> Result<(), RemoteResponseError> {
        let (filter, date_sort, _) = records_request(request)?;
        let is_gone = response.status.code == 410;
        self.verify_write_entry(
            write,
            entry.initial_write.as_ref(),
            entry.encoded_data.as_deref(),
            filter,
            date_sort,
            false,
            is_gone,
        )
        .await?;

        if is_gone {
            if entry.encoded_data.is_some() || response.data.is_some() {
                return Err(RemoteResponseError::reject(
                    "unavailable RecordsRead response contained record data",
                ));
            }
            return Ok(());
        }
        if response.status.code != 200 {
            return Err(RemoteResponseError::reject(format!(
                "RecordsRead response used status {} with a RecordsWrite entry",
                response.status.code
            )));
        }

        let descriptor = write_descriptor(write)?;
        let data_cid = descriptor.data_cid.clone();
        let data_size = descriptor.data_size;
        match response.data.take() {
            Some(DwnData::Buffered(bytes)) => {
                verify_data_bytes(&data_cid, data_size, &bytes)?;
                response.data = Some(DwnData::Buffered(bytes));
            }
            Some(DwnData::Stream(stream)) => {
                response.data = Some(DwnData::Stream(Box::new(VerifiedDataStream {
                    inner: stream,
                    expected_cid: data_cid,
                    expected_size: data_size,
                    bytes: Vec::new(),
                    done: false,
                })));
            }
            None => {
                if entry.encoded_data.is_none() {
                    return Err(RemoteResponseError::reject(
                        "RecordsRead response did not contain record data",
                    ));
                }
            }
        }
        Ok(())
    }

    // Covers: DWN-REC-001
    // Covers: DWN-REC-002
    async fn verify_read_delete(
        &self,
        request: &Message<Descriptor>,
        response: &DwnResponse,
        entry: &records::ReadEntry,
        delete: &Message<Descriptor>,
    ) -> Result<(), RemoteResponseError> {
        if response.status.code != 404 {
            return Err(RemoteResponseError::reject(format!(
                "RecordsRead response used status {} with a RecordsDelete entry",
                response.status.code
            )));
        }
        if entry.encoded_data.is_some() || response.data.is_some() {
            return Err(RemoteResponseError::reject(
                "RecordsRead response containing a RecordsDelete also contained record data",
            ));
        }
        let Some(initial_write) = &entry.initial_write else {
            return Err(RemoteResponseError::reject(
                "RecordsRead response containing a RecordsDelete did not include its initial RecordsWrite",
            ));
        };
        let (filter, date_sort, _) = records_request(request)?;
        assert_delete_filter_verifiable(filter, date_sort)?;

        let authorization = self.authenticate(delete).await?;
        let initial_authorization = self.authenticate(initial_write).await?;
        if !is_initial_write(initial_write, &initial_authorization.author)
            .map_err(RemoteResponseError::reject)?
        {
            return Err(RemoteResponseError::reject(
                "attached initial write is not an initial RecordsWrite",
            ));
        }
        let delete_record_id = records_delete_record_id(delete)?;
        let initial_record_id = records_write_record_id(initial_write)?;
        if delete_record_id != initial_record_id {
            return Err(RemoteResponseError::reject(format!(
                "RecordsDelete for '{delete_record_id}' was paired with initial write '{initial_record_id}'"
            )));
        }

        let indexes = records_delete_indexes(delete, initial_write, &authorization.author)
            .map_err(RemoteResponseError::reject)?;
        let filters = Filters::from(records_filter_to_filter_map(filter, date_sort));
        if !matches_filters(&indexes, Some(&filters)) {
            return Err(RemoteResponseError::reject(
                "RecordsDelete does not match the RecordsRead filter",
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_write_entry(
        &self,
        write: &Message<Descriptor>,
        initial_write: Option<&Message<Descriptor>>,
        encoded_data: Option<&str>,
        filter: &RecordsFilter,
        date_sort: Option<&DateSort>,
        published_only: bool,
        allow_missing_initial_write: bool,
    ) -> Result<(), RemoteResponseError> {
        let authorization = self.authenticate(write).await?;
        let author = &authorization.author;
        let is_initial = is_initial_write(write, author).map_err(RemoteResponseError::reject)?;

        if is_initial {
            if initial_write.is_some() {
                return Err(RemoteResponseError::reject(
                    "initial RecordsWrite contained a redundant initialWrite attachment",
                ));
            }
        } else {
            match initial_write {
                Some(initial_write) => {
                    let initial_authorization = self.authenticate(initial_write).await?;
                    if !is_initial_write(initial_write, &initial_authorization.author)
                        .map_err(RemoteResponseError::reject)?
                    {
                        return Err(RemoteResponseError::reject(
                            "attached initial write is not an initial RecordsWrite",
                        ));
                    }
                    if records_write_record_id(initial_write)? != records_write_record_id(write)?
                        || write_context_id(initial_write) != write_context_id(write)
                    {
                        return Err(RemoteResponseError::reject(
                            "updated RecordsWrite does not match its attached initial write",
                        ));
                    }
                    verify_immutable_properties(initial_write, write)
                        .map_err(|error| RemoteResponseError::reject(error.to_string()))?;
                }
                None if allow_missing_initial_write => {}
                None => {
                    return Err(RemoteResponseError::reject(
                        "updated RecordsWrite did not include its initial write",
                    ))
                }
            }
        }

        let indexes =
            records_write_indexes(write, author, true).map_err(RemoteResponseError::reject)?;
        let filters = Filters::from(records_filter_to_filter_map(filter, date_sort));
        if !matches_filters(&indexes, Some(&filters)) {
            return Err(RemoteResponseError::reject(
                "RecordsWrite does not match the request filter",
            ));
        }

        let descriptor = write_descriptor(write)?;
        if published_only && descriptor.published != Some(true) {
            return Err(RemoteResponseError::reject(
                "anonymous query returned an unpublished RecordsWrite",
            ));
        }
        if let Some(encoded_data) = encoded_data {
            let bytes = decode_base64(encoded_data)?;
            verify_data_bytes(&descriptor.data_cid, descriptor.data_size, &bytes)?;
        }
        Ok(())
    }

    async fn authenticate(
        &self,
        message: &Message<Descriptor>,
    ) -> Result<permissions::AuthorizationContext, RemoteResponseError> {
        validate_entry(message)?;
        permissions::validate_authorization_signature(message, Some(self.resolver.as_ref()), true)
            .await
            .map_err(map_authorization_error)?
            .ok_or_else(|| RemoteResponseError::reject("message is not signed"))
    }
}

/// Schema-validate one reply entry. Inline `encodedData` is transport-only and
/// is not part of the metadata message schema.
fn validate_entry(message: &Message<Descriptor>) -> Result<(), RemoteResponseError> {
    let mut value = serde_json::to_value(message)
        .map_err(|error| RemoteResponseError::reject(error.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        object.remove("encodedData");
    }
    dwn_rs_core::dwn::validation::validate_message(&value)
        .map_err(|error| RemoteResponseError::reject(error.to_string()))
}

/// Streams payload bytes, rejecting surprise length and verifying the DAG-PB
/// CID at end of stream.
///
/// shortcut: verified bytes are buffered up to the signed `dataSize` instead
/// of hashed incrementally; upgrade to a streaming DAG-PB hasher when reads
/// routinely exceed memory.
struct VerifiedDataStream {
    inner: Box<dyn DwnDataStream>,
    expected_cid: String,
    expected_size: u64,
    bytes: Vec<u8>,
    done: bool,
}

impl DwnDataStream for VerifiedDataStream {
    fn next_chunk<'a>(&'a mut self) -> DwnFuture<'a, Result<Option<Bytes>, DwnTransportError>> {
        Box::pin(async move {
            if self.done {
                return Ok(None);
            }
            match self.inner.next_chunk().await? {
                Some(chunk) => {
                    let seen = self.bytes.len() as u64 + chunk.len() as u64;
                    if seen > self.expected_size {
                        return Err(DwnTransportError::Transport(format!(
                            "remote payload exceeded signed dataSize {}",
                            self.expected_size
                        )));
                    }
                    self.bytes.extend_from_slice(&chunk);
                    Ok(Some(chunk))
                }
                None => {
                    verify_data_bytes(&self.expected_cid, self.expected_size, &self.bytes)
                        .map_err(|error| DwnTransportError::Transport(error.to_string()))?;
                    self.done = true;
                    Ok(None)
                }
            }
        })
    }
}

fn parse_body<T: DeserializeOwned>(body: &Value, method: &str) -> Result<T, RemoteResponseError> {
    serde_json::from_value(body.clone()).map_err(|error| {
        RemoteResponseError::reject(format!("invalid {method} reply body: {error}"))
    })
}

fn modules_query_filter(request: &Message<Descriptor>) -> Option<&str> {
    match &request.descriptor {
        Descriptor::Modules(modules) => match modules.as_ref() {
            Modules::Query(descriptor) => descriptor
                .filter
                .as_ref()
                .and_then(|filter| filter.module.as_deref()),
            _ => None,
        },
        _ => None,
    }
}

fn modules_configure_definition(
    entry: &Message<Descriptor>,
) -> Result<&dwn_rs_core::modules::Definition, RemoteResponseError> {
    match &entry.descriptor {
        Descriptor::Modules(modules) => match modules.as_ref() {
            Modules::Configure(descriptor) => Ok(&descriptor.definition),
            _ => Err(RemoteResponseError::reject(
                "ModulesQuery entry is not a ModulesConfigure message",
            )),
        },
        _ => Err(RemoteResponseError::reject(
            "ModulesQuery entry is not a Modules message",
        )),
    }
}

type DateSort = dwn_rs_core::descriptors::records::DateSort;

fn records_request(
    request: &Message<Descriptor>,
) -> Result<(&RecordsFilter, Option<&DateSort>, bool), RemoteResponseError> {
    let published_only = request.fields.authorization().is_empty();
    match &request.descriptor {
        Descriptor::Records(records) => match records.as_ref() {
            Records::Query(descriptor) => Ok((
                &descriptor.filter,
                descriptor.date_sort.as_ref(),
                published_only,
            )),
            Records::Subscribe(descriptor) => Ok((
                &descriptor.filter,
                descriptor.date_sort.as_ref(),
                published_only,
            )),
            Records::Read(descriptor) => Ok((
                &descriptor.filter,
                descriptor.date_sort.as_ref(),
                published_only,
            )),
            _ => Err(RemoteResponseError::reject(
                "request is not a Records read-side message",
            )),
        },
        _ => Err(RemoteResponseError::reject(
            "request is not a Records message",
        )),
    }
}

fn write_descriptor(
    message: &Message<Descriptor>,
) -> Result<&dwn_rs_core::descriptors::records::WriteDescriptor, RemoteResponseError> {
    match &message.descriptor {
        Descriptor::Records(records) => match records.as_ref() {
            Records::Write(descriptor) => Ok(descriptor),
            _ => Err(RemoteResponseError::reject(
                "entry is not a RecordsWrite message",
            )),
        },
        _ => Err(RemoteResponseError::reject(
            "entry is not a Records message",
        )),
    }
}

fn records_write_record_id(message: &Message<Descriptor>) -> Result<&str, RemoteResponseError> {
    write_fields_record_id(message)
        .ok_or_else(|| RemoteResponseError::reject("RecordsWrite message is missing recordId"))
}

fn write_fields_record_id(message: &Message<Descriptor>) -> Option<&str> {
    match &message.fields {
        Fields::Write(fields) => fields.record_id.as_deref(),
        Fields::InitialWriteField(fields) => fields.write_fields.record_id.as_deref(),
        _ => None,
    }
}

fn write_context_id(message: &Message<Descriptor>) -> Option<&str> {
    match &message.fields {
        Fields::Write(fields) => fields.context_id.as_deref(),
        Fields::InitialWriteField(fields) => fields.write_fields.context_id.as_deref(),
        _ => None,
    }
}

fn records_delete_record_id(message: &Message<Descriptor>) -> Result<&str, RemoteResponseError> {
    match &message.descriptor {
        Descriptor::Records(records) => match records.as_ref() {
            Records::Delete(descriptor) => Ok(&descriptor.record_id),
            _ => Err(RemoteResponseError::reject(
                "entry is not a RecordsDelete message",
            )),
        },
        _ => Err(RemoteResponseError::reject(
            "entry is not a Records message",
        )),
    }
}

fn assert_delete_filter_verifiable(
    filter: &RecordsFilter,
    date_sort: Option<&DateSort>,
) -> Result<(), RemoteResponseError> {
    if matches!(
        date_sort,
        Some(DateSort::PublishedAscending) | Some(DateSort::PublishedDescending)
    ) {
        return Err(RemoteResponseError::reject(
            "RecordsDelete cannot be authenticated against a published date sort",
        ));
    }
    if filter.attester.is_some()
        || filter.data_cid.is_some()
        || filter.data_format.is_some()
        || filter.data_size.is_some()
        || filter.date_published.is_some()
        || filter.published.is_some()
        || filter.tags.is_some()
    {
        return Err(RemoteResponseError::reject(
            "RecordsDelete cannot be authenticated against a filter that depends on its last RecordsWrite",
        ));
    }
    Ok(())
}

fn decode_base64(encoded: &str) -> Result<Bytes, RemoteResponseError> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map(Bytes::from)
        .map_err(|error| RemoteResponseError::reject(format!("invalid encodedData: {error}")))
}

fn verify_data_bytes(
    expected_cid: &str,
    expected_size: u64,
    bytes: &[u8],
) -> Result<(), RemoteResponseError> {
    if bytes.len() as u64 != expected_size {
        return Err(RemoteResponseError::reject(format!(
            "record data size {} does not match signed dataSize {expected_size}",
            bytes.len()
        )));
    }
    let actual_cid = generate_dag_pb_cid_from_bytes(bytes).to_string();
    if actual_cid != expected_cid {
        return Err(RemoteResponseError::reject(format!(
            "record data CID {actual_cid} does not match signed dataCid {expected_cid}"
        )));
    }
    Ok(())
}

fn map_authorization_error(error: AuthorizationValidationError) -> RemoteResponseError {
    if let Some(ResolverError::NetworkUnavailable(detail)) = authorization_resolution_error(&error)
    {
        return RemoteResponseError::ResolutionUnavailable {
            detail: detail.clone(),
        };
    }
    RemoteResponseError::reject(error.to_string())
}

fn authorization_resolution_error(error: &AuthorizationValidationError) -> Option<&ResolverError> {
    let AuthorizationValidationError::BadRequest(
        dwn_rs_core::permissions::errors::AuthorizationRequestError::InvalidSignature(
            dwn_rs_core::auth::JwsError::ResolutionFailed { source, .. },
        ),
    ) = error
    else {
        return None;
    };
    Some(source)
}

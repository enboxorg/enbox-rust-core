//! The Connect approval operation: fail-closed checks, delegate minting,
//! module preparation, grant and grant-key delivery, and revocations.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use dwn_rs_core::auth::resolver::recipient::resolve_key_agreement_key;
use dwn_rs_core::auth::resolver::{
    DidMethodResolver, DidResolver, JwkResolver, Resolution, ResolverError, ResolverFuture,
};
use dwn_rs_core::permissions::{
    ContextId, PermissionGrant, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
    PERMISSIONS_MODULE_URI,
};
use ssi_dids_core::DIDBuf;

use crate::agent::{AgentClock, AgentKeyManager, PortableDid};
use crate::connect::jwt::JwtSigner;
use crate::connect::provider::{ConnectApproval, ConnectProvider};
use crate::connect::sas::VerifiedHandshake;
use crate::connect::types::{ConnectRequest, SessionRevocation};
use crate::dwn::RemoteDwnTransport;
use crate::grant_keys::{CreateGrantKeyRecordsParams, GrantKeyApi, GranteeRootKey};
use crate::permissions::{
    CreateGrantParams, PermissionGrantEntry, PermissionRecordBackend, PermissionsApi,
};
use crate::stores::{StoreDwnProcessor, StoreDwnSigner};

use super::authentication::{
    prepare_connect_approval_authentication, OwnerAuthenticationApprovalParams,
};
use super::checks::{
    create_connect_session_metadata, module_request_requires_grant_keys, validate_approval_request,
};
use super::delegate::{fresh_response_signer, MintedConnectDelegate};
use super::fanout::{
    fan_out_records, prepare_records, CONNECT_GRANT_BATCH_TIMEOUT, CONNECT_REQUEST_TIMEOUT,
    CONNECT_REVOCATION_FANOUT_TIMEOUT,
};
use super::plan::resolve_connect_module_preparation_plan;
use super::prepare::{prepare_connect_modules, PrepareModulesParams};
use super::{
    ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult,
};

/// Maximum time an interactive approval waits for DID-backed resolution.
pub const CONNECT_DID_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(10);

fn phase_error(
    phase: ConnectApprovalPhase,
    kind: ConnectApprovalErrorKind,
) -> ConnectApprovalError {
    ConnectApprovalError::new(phase, kind)
}

/// Parameters for one Connect approval.
pub struct ExecuteConnectApprovalParams {
    /// The owner (provider) identity granting access.
    pub owner: PortableDid,
    /// The approved connect request, filtered only by the caller.
    pub request: ConnectRequest,
    /// Origin verified by the transport; replaces the self-reported origin in
    /// stored session metadata.
    pub verified_requester_origin: Option<String>,
    /// Owner-selected session lifetime in seconds; wins over the request.
    pub approved_session_ttl_seconds: Option<f64>,
    /// Requested module URIs whose authored definitions the owner approved
    /// replacing.
    pub approved_module_overrides: Vec<String>,
    /// SAS evidence required for `direct_post` and refused otherwise.
    pub sas_evidence: Option<VerifiedHandshake>,
    /// Owner authentication proof inputs when the request asked for one.
    pub owner_authentication: Option<OwnerAuthenticationApprovalParams>,
}

/// The approval result: the kernel [`ConnectApproval`] plus the response
/// signing DID. The approval can be passed unchanged to
/// [`ConnectProvider::seal_approved_response`].
pub struct ConnectApprovalOutput {
    pub approval: ConnectApproval,
    pub response_signer: JwtSigner,
}

impl std::fmt::Debug for ConnectApprovalOutput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ConnectApprovalOutput")
            .field("delegate_did", &self.approval.delegate_did)
            .field("response_signer", &self.response_signer)
            .finish_non_exhaustive()
    }
}

impl ConnectApprovalOutput {
    pub fn into_parts(self) -> (ConnectApproval, JwtSigner) {
        (self.approval, self.response_signer)
    }
}

/// The transport-agnostic wallet-side Connect approval operation.
pub struct ConnectApprovalApi {
    processor: Arc<dyn StoreDwnProcessor>,
    signer: Arc<dyn StoreDwnSigner>,
    key_manager: Arc<dyn AgentKeyManager>,
    permission_backend: Arc<dyn PermissionRecordBackend>,
    transport: Option<Arc<dyn RemoteDwnTransport>>,
    delegate_resolver: Option<Arc<dyn DidResolver>>,
    clock: AgentClock,
}

impl ConnectApprovalApi {
    pub fn new(
        processor: Arc<dyn StoreDwnProcessor>,
        signer: Arc<dyn StoreDwnSigner>,
        key_manager: Arc<dyn AgentKeyManager>,
        permission_backend: Arc<dyn PermissionRecordBackend>,
    ) -> Self {
        Self {
            processor,
            signer,
            key_manager,
            permission_backend,
            transport: None,
            delegate_resolver: None,
            clock: Arc::new(crate::agent::now_utc),
        }
    }

    /// Supplies the owner's remote DWN transport (endpoint resolution and one
    /// endpoint send). Required whenever modules, grants or grant keys must be
    /// delivered.
    pub fn with_transport(mut self, transport: Arc<dyn RemoteDwnTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Overrides the resolver used for a supplied delegate's key-agreement key.
    /// Defaults to a local `did:jwk` resolver.
    pub fn with_delegate_resolver(mut self, resolver: Arc<dyn DidResolver>) -> Self {
        self.delegate_resolver = Some(resolver);
        self
    }

    /// Replaces the clock used for session metadata and record timestamps.
    pub fn with_clock(mut self, clock: AgentClock) -> Self {
        self.clock = clock;
        self
    }

    /// The opaque deny token. Denial has no side effects.
    pub fn deny(&self) -> &'static str {
        ConnectProvider::deny_token()
    }

    /// Runs the full approval ceremony. Fails closed before any side effect
    /// when checks or planning refuse; later failures leave earlier writes in
    /// place and name the failing phase.
    pub async fn execute_connect_approval(
        &self,
        params: ExecuteConnectApprovalParams,
    ) -> ConnectApprovalResult<ConnectApprovalOutput> {
        let ExecuteConnectApprovalParams {
            owner,
            request,
            verified_requester_origin,
            approved_session_ttl_seconds,
            approved_module_overrides,
            sas_evidence,
            owner_authentication,
        } = params;
        let now = (self.clock)();
        let overrides: BTreeSet<String> = approved_module_overrides.into_iter().collect();

        // Phase 1: pure checks. No key generated, message signed, DWN written,
        // or network used.
        let checked = validate_approval_request(
            &request,
            &owner,
            verified_requester_origin.as_deref(),
            sas_evidence.as_ref(),
            approved_session_ttl_seconds,
        )?;
        // Validate and snapshot owner authentication before any delegate or
        // DWN side effect; the proof lifetime starts when it is signed below.
        let prepared_authentication = prepare_connect_approval_authentication(
            &owner,
            &request,
            verified_requester_origin.as_deref(),
            owner_authentication,
        )
        .map_err(|error| {
            phase_error(
                ConnectApprovalPhase::Checks,
                ConnectApprovalErrorKind::OwnerAuthentication(error),
            )
        })?;

        // Phase 2: read-only planning against the owner's local modules.
        let plan = resolve_connect_module_preparation_plan(
            self.processor.as_ref(),
            self.signer.as_ref(),
            self.key_manager.as_ref(),
            &owner,
            &request.permission_requests,
            &overrides,
            now,
        )
        .await?;

        let root_key_id = if plan.permission_requests.is_empty() {
            String::new()
        } else {
            crate::agent::key_agreement_root_key_id_for_document(
                &owner.uri,
                &owner.document,
                crate::agent::AgentIdentityError::module_agreement,
                crate::agent::AgentIdentityError::module_x25519,
            )
            .map_err(|error| {
                phase_error(
                    ConnectApprovalPhase::Modules,
                    ConnectApprovalErrorKind::KeyDerivationFailed {
                        detail: error.to_string(),
                    },
                )
            })?
        };

        let session = create_connect_session_metadata(
            &request,
            verified_requester_origin.as_deref(),
            checked.session_ttl_seconds,
            now,
        );

        // Delegate: mint one or use the supplied DID with a fresh response
        // signer.
        let (delegate_did, response_signer, delegate_portable_did, delegate_grantee_root_key) =
            if let Some(supplied_delegate_did) = request.delegate_did.clone() {
                let grantee_root_key = if request
                    .permission_requests
                    .iter()
                    .any(module_request_requires_grant_keys)
                {
                    let resolver: Arc<dyn DidResolver> = self
                        .delegate_resolver
                        .clone()
                        .unwrap_or_else(|| Arc::new(JwkOnlyResolver));
                    let keys = match tokio::time::timeout(
                        CONNECT_DID_RESOLUTION_TIMEOUT,
                        resolve_key_agreement_key(&supplied_delegate_did, resolver.as_ref()),
                    )
                    .await
                    {
                        Err(_) => {
                            return Err(phase_error(
                                ConnectApprovalPhase::Delegate,
                                ConnectApprovalErrorKind::DelegateKeyResolutionTimeout {
                                    did: supplied_delegate_did,
                                },
                            ))
                        }
                        Ok(Err(error)) => {
                            return Err(phase_error(
                                ConnectApprovalPhase::Delegate,
                                ConnectApprovalErrorKind::DelegateKeyResolutionFailed {
                                    did: supplied_delegate_did,
                                    detail: error.to_string(),
                                },
                            ))
                        }
                        Ok(Ok(keys)) => keys,
                    };
                    if keys.len() != 1 {
                        return Err(phase_error(
                            ConnectApprovalPhase::Delegate,
                            ConnectApprovalErrorKind::DelegateKeyResolutionFailed {
                                did: supplied_delegate_did.clone(),
                                detail: format!(
                                    "delegate resolved {} key-agreement keys; exactly one is required",
                                    keys.len()
                                ),
                            },
                        ));
                    }
                    let key = keys.into_iter().next().expect("length checked above");
                    Some(GranteeRootKey::PublicKey(key.public_key))
                } else {
                    None
                };
                (
                    supplied_delegate_did,
                    fresh_response_signer(),
                    None,
                    grantee_root_key,
                )
            } else {
                let minted = MintedConnectDelegate::mint()?;
                let delegate_did = minted.delegate_did().to_string();
                let (portable_did, signer, grantee_root_key) = minted.into_parts();
                (
                    delegate_did,
                    signer,
                    Some(portable_did),
                    Some(grantee_root_key),
                )
            };

        // Owner endpoints: resolved once and reused, bounded at 10 s.
        let transport = self.transport.as_ref().ok_or_else(|| {
            phase_error(
                ConnectApprovalPhase::Endpoints,
                ConnectApprovalErrorKind::EndpointResolutionFailed {
                    did: owner.uri.clone(),
                    detail: "no remote DWN transport is configured".to_string(),
                },
            )
        })?;
        let endpoints = match tokio::time::timeout(
            CONNECT_DID_RESOLUTION_TIMEOUT,
            transport.resolve_endpoints(&owner.uri),
        )
        .await
        {
            Err(_) => {
                return Err(phase_error(
                    ConnectApprovalPhase::Endpoints,
                    ConnectApprovalErrorKind::EndpointResolutionTimeout {
                        did: owner.uri.clone(),
                    },
                ))
            }
            Ok(Err(error)) => {
                return Err(phase_error(
                    ConnectApprovalPhase::Endpoints,
                    ConnectApprovalErrorKind::EndpointResolutionFailed {
                        did: owner.uri.clone(),
                        detail: error.to_string(),
                    },
                ))
            }
            Ok(Ok(endpoints)) => endpoints,
        };

        // Modules: prepare in `uses` order, dependencies converged first.
        prepare_connect_modules(PrepareModulesParams {
            processor: self.processor.as_ref(),
            signer: self.signer.as_ref(),
            key_manager: self.key_manager.as_ref(),
            owner: &owner,
            root_key_id: &root_key_id,
            transport: transport.as_ref(),
            endpoints: &endpoints,
            plan: &plan,
            approved_module_overrides: &overrides,
            now,
        })
        .await?;

        let permissions =
            PermissionsApi::with_clock(self.permission_backend.clone(), self.clock.clone());

        // Permission grants: one per requested scope, in request order.
        let permission_scopes: Vec<PermissionScope> = request
            .permission_requests
            .iter()
            .flat_map(|permission_request| permission_request.permission_scopes.iter().cloned())
            .collect();
        let mut grant_entries: Vec<PermissionGrantEntry> =
            Vec::with_capacity(permission_scopes.len());
        for scope in &permission_scopes {
            let delegated = matches!(
                scope,
                PermissionScope::Records(_) | PermissionScope::Messages(_)
            );
            let entry = permissions
                .create_grant(CreateGrantParams {
                    store: true,
                    request_id: None,
                    author: owner.uri.clone(),
                    description: None,
                    date_expires: session.expires_at,
                    granted_to: delegate_did.clone(),
                    scope: scope.clone(),
                    delegated,
                    connect_session: Some(session.clone()),
                })
                .await
                .map_err(|error| {
                    phase_error(
                        ConnectApprovalPhase::PermissionGrants,
                        ConnectApprovalErrorKind::GrantCreationFailed {
                            detail: error.to_string(),
                        },
                    )
                })?;
            check_grant_binding(
                &entry.grant,
                &owner.uri,
                &delegate_did,
                ConnectApprovalPhase::PermissionGrants,
            )?;
            grant_entries.push(entry);
        }
        let grant_messages: Vec<crate::permissions::DataEncodedRecord> = grant_entries
            .iter()
            .map(|entry| entry.message.clone())
            .collect();
        let prepared_grants =
            prepare_records(&grant_messages, ConnectApprovalPhase::PermissionGrants)?;
        let grant_fan_out = fan_out_records(
            transport.as_ref(),
            &owner.uri,
            &endpoints,
            &prepared_grants,
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "permission grant",
        )
        .await;
        for (index, accepted) in grant_fan_out.accepted_per_item.iter().enumerate() {
            if *accepted {
                continue;
            }
            let failures: Vec<String> = grant_fan_out
                .outcomes
                .iter()
                .filter(|outcome| outcome.item_index == index && !outcome.accepted)
                .map(|outcome| format!("{} {}", outcome.endpoint, outcome.detail))
                .collect();
            let scope = describe_permission_scope(&permission_scopes[index]);
            return Err(phase_error(
                ConnectApprovalPhase::PermissionGrants,
                ConnectApprovalErrorKind::GrantDeliveryFailed {
                    grant_index: index + 1,
                    scope: scope.clone(),
                    detail: format!(
                        "Could not send permission grant to any DWN endpoint: grant {} ({}); {}",
                        index + 1,
                        scope,
                        failures.join("; ")
                    ),
                },
            ));
        }

        // Grant keys: only for modules requiring key agreement with a read
        // scope, using the delegate's key material.
        let grant_key_api = GrantKeyApi::new(
            self.processor.clone(),
            self.signer.clone(),
            self.key_manager.clone(),
        )
        .with_clock(self.clock.clone());
        let mut grant_key_records = Vec::new();
        let mut grant_offset = 0usize;
        for permission_request in &request.permission_requests {
            let count = permission_request.permission_scopes.len();
            let grants: Vec<PermissionGrant> = grant_entries[grant_offset..grant_offset + count]
                .iter()
                .map(|entry| entry.grant.clone())
                .collect();
            grant_offset += count;
            if !module_request_requires_grant_keys(permission_request) {
                continue;
            }
            let Some(grantee_root_key) = delegate_grantee_root_key.clone() else {
                return Err(phase_error(
                    ConnectApprovalPhase::GrantKeys,
                    ConnectApprovalErrorKind::GrantKeyCreationFailed {
                        detail: format!(
                            "grantee root key for delegate '{delegate_did}' is unavailable"
                        ),
                    },
                ));
            };
            let records = grant_key_api
                .create_grant_key_records_for_grants(CreateGrantKeyRecordsParams {
                    owner_did: owner.uri.clone(),
                    owner_document: owner.document.clone(),
                    grantee_did: delegate_did.clone(),
                    grantee_root_key,
                    grants,
                    module_definitions: vec![permission_request.module_definition.clone()],
                })
                .await
                .map_err(|error| {
                    phase_error(
                        ConnectApprovalPhase::GrantKeys,
                        ConnectApprovalErrorKind::GrantKeyCreationFailed {
                            detail: error.to_string(),
                        },
                    )
                })?;
            grant_key_records.extend(records);
        }
        let prepared_grant_keys =
            prepare_records(&grant_key_records, ConnectApprovalPhase::GrantKeys)?;
        let grant_key_fan_out = fan_out_records(
            transport.as_ref(),
            &owner.uri,
            &endpoints,
            &prepared_grant_keys,
            CONNECT_GRANT_BATCH_TIMEOUT,
            Some(CONNECT_REQUEST_TIMEOUT),
            "grantKey record",
        )
        .await;
        if grant_key_fan_out
            .accepted_per_item
            .iter()
            .any(|accepted| !accepted)
        {
            let failures: Vec<String> = grant_key_fan_out
                .outcomes
                .iter()
                .filter(|outcome| !outcome.accepted)
                .map(|outcome| format!("{} {}", outcome.endpoint, outcome.detail))
                .collect();
            return Err(phase_error(
                ConnectApprovalPhase::GrantKeys,
                ConnectApprovalErrorKind::GrantKeyDeliveryFailed {
                    detail: format!(
                        "Could not send grantKey record to any DWN endpoint. {}",
                        failures.join("; ")
                    ),
                },
            ));
        }

        // Revocations: one delegated revocation grant per permission grant,
        // delivered best effort within the revocation budget.
        let mut session_revocations = Vec::with_capacity(grant_entries.len());
        let mut revocation_messages = Vec::with_capacity(grant_entries.len());
        for grant_entry in &grant_entries {
            let revocation_scope = PermissionScope::Records(RecordsScope {
                method: RecordsMethod::Write,
                module: PERMISSIONS_MODULE_URI.to_string(),
                selector: Some(RecordsSelector::ContextId(ContextId(
                    grant_entry.message.record_id.clone(),
                ))),
            });
            let revocation = permissions
                .create_grant(CreateGrantParams {
                    store: true,
                    request_id: None,
                    author: owner.uri.clone(),
                    description: None,
                    date_expires: session.expires_at,
                    granted_to: delegate_did.clone(),
                    scope: revocation_scope,
                    delegated: true,
                    connect_session: None,
                })
                .await
                .map_err(|error| {
                    phase_error(
                        ConnectApprovalPhase::Revocations,
                        ConnectApprovalErrorKind::RevocationCreationFailed {
                            detail: error.to_string(),
                        },
                    )
                })?;
            check_grant_binding(
                &revocation.grant,
                &owner.uri,
                &delegate_did,
                ConnectApprovalPhase::Revocations,
            )?;
            session_revocations.push(SessionRevocation {
                grant_id: grant_entry.message.record_id.clone(),
                revocation_grant_id: revocation.message.record_id.clone(),
            });
            revocation_messages.push(revocation.message.clone());
        }
        if !revocation_messages.is_empty() && !endpoints.is_empty() {
            let prepared_revocations =
                prepare_records(&revocation_messages, ConnectApprovalPhase::Revocations)?;
            let _ = fan_out_records(
                transport.as_ref(),
                &owner.uri,
                &endpoints,
                &prepared_revocations,
                CONNECT_REVOCATION_FANOUT_TIMEOUT,
                None,
                "revocation grant",
            )
            .await;
        }

        let mut delegate_grants: Vec<serde_json::Value> = grant_messages
            .into_iter()
            .map(|record| record.message)
            .collect();
        delegate_grants.extend(revocation_messages.into_iter().map(|record| record.message));
        let authentication_proof = match prepared_authentication {
            Some(prepared) => Some(prepared.sign((self.clock)().timestamp()).await.map_err(
                |error| {
                    phase_error(
                        ConnectApprovalPhase::Checks,
                        ConnectApprovalErrorKind::OwnerAuthentication(error.into()),
                    )
                },
            )?),
            None => None,
        };
        Ok(ConnectApprovalOutput {
            approval: ConnectApproval {
                delegate_did,
                delegate_portable_did,
                delegate_grants,
                session_revocations,
                authentication_proof,
            },
            response_signer,
        })
    }
}

fn check_grant_binding(
    grant: &PermissionGrant,
    owner_did: &str,
    delegate_did: &str,
    phase: ConnectApprovalPhase,
) -> ConnectApprovalResult<()> {
    if grant.grantor != owner_did || grant.grantee != delegate_did {
        return Err(phase_error(
            phase,
            ConnectApprovalErrorKind::GrantBindingMismatch {
                grant_id: grant.id.clone(),
                detail: format!(
                    "expected grantor '{}' and grantee '{}', found grantor '{}' and grantee '{}'",
                    owner_did, delegate_did, grant.grantor, grant.grantee
                ),
            },
        ));
    }
    Ok(())
}

fn describe_permission_scope(scope: &PermissionScope) -> String {
    let mut parts = vec![format!("{}.{}", scope.interface().as_str(), scope.method())];
    if let Some(module) = scope.module() {
        parts.push(format!("module {module}"));
    }
    if let Some(module_path) = scope.module_path() {
        parts.push(format!("path {module_path}"));
    }
    parts.join(", ")
}

/// Local `did:jwk` resolution for a supplied delegate when no resolver is
/// configured.
struct JwkOnlyResolver;

impl DidResolver for JwkOnlyResolver {
    fn resolve<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
        Box::pin(async move {
            let parsed: DIDBuf = did.parse().map_err(|_| ResolverError::InvalidDid)?;
            JwkResolver.resolve(&parsed).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::types::{ConnectRequestType, ReplyDescriptor, X25519PrivateJwk};
    use dwn_rs_core::interfaces::messages::modules::{Definition, RuleSet, Type};
    use dwn_rs_core::permissions::MessagesScope;
    use serde_json::json;
    use ssi_dids_core::Document;

    const OWNER_DID: &str = "did:example:owner";
    const MODULE: &str = "https://example.com/modules/notes";

    fn owner() -> PortableDid {
        let document: Document =
            serde_json::from_value(json!({"id": OWNER_DID})).expect("owner document");
        PortableDid {
            uri: OWNER_DID.to_string(),
            document,
            metadata: Default::default(),
            private_keys: None,
        }
    }

    fn definition() -> Definition {
        Definition {
            module: MODULE.to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: [(
                "note".to_string(),
                Type {
                    schema: None,
                    data_formats: None,
                    encryption_required: None,
                },
            )]
            .into_iter()
            .collect(),
            structure: [("note".to_string(), RuleSet::default())]
                .into_iter()
                .collect(),
        }
    }

    fn request() -> ConnectRequest {
        let response_key = X25519PrivateJwk::from_bytes([0x22u8; 32]).to_public();
        serde_json::from_value(json!({
            "clientDid": "did:jwk:client",
            "appName": "Test App",
            "permissionRequests": [{
                "moduleDefinition": definition(),
                "permissionScopes": [{
                    "interface": "Records",
                    "method": "Read",
                    "module": MODULE,
                    "modulePath": "note"
                }]
            }],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1",
            "state": "state_1",
            "responseKey": response_key.to_value(),
            "reply": {"mode": "post_message"}
        }))
        .expect("fixture request parses")
    }

    fn params(request: ConnectRequest) -> ExecuteConnectApprovalParams {
        ExecuteConnectApprovalParams {
            owner: owner(),
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
            owner_authentication: None,
        }
    }

    struct RecordingSigner {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl StoreDwnSigner for RecordingSigner {
        fn sign<'a>(
            &'a self,
            _tenant: &'a str,
            _payload: crate::stores::StoreSigningPayload,
        ) -> crate::stores::StoreFuture<'a, Result<dwn_rs_core::auth::Jws, crate::stores::StoreError>>
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Ok(dwn_rs_core::auth::Jws::default()) })
        }
    }

    struct RecordingProcessor {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl StoreDwnProcessor for RecordingProcessor {
        fn process<'a>(
            &'a self,
            _tenant: &'a str,
            _message: serde_json::Value,
            _data: Option<Vec<u8>>,
        ) -> crate::stores::StoreFuture<
            'a,
            Result<dwn_rs_core::Response<dwn_rs_core::Reply>, crate::stores::StoreError>,
        > {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Err(crate::stores::StoreError::Client("not called".to_string())) })
        }
    }

    fn unused_api(
        signer: Arc<RecordingSigner>,
        processor: Arc<RecordingProcessor>,
    ) -> ConnectApprovalApi {
        struct UnusedBackend;
        impl PermissionRecordBackend for UnusedBackend {
            fn query<'a>(
                &'a self,
                _request: crate::permissions::PermissionQuery,
            ) -> crate::permissions::PermissionFuture<'a, Vec<crate::permissions::DataEncodedRecord>>
            {
                Box::pin(async {
                    Err(crate::permissions::PermissionsError::Backend {
                        operation: "query",
                        detail: "not called".to_string(),
                    })
                })
            }
            fn read<'a>(
                &'a self,
                _request: crate::permissions::PermissionRecordRead,
            ) -> crate::permissions::PermissionFuture<
                'a,
                Option<crate::permissions::DataEncodedRecord>,
            > {
                Box::pin(async {
                    Err(crate::permissions::PermissionsError::Backend {
                        operation: "read",
                        detail: "not called".to_string(),
                    })
                })
            }
            fn write<'a>(
                &'a self,
                _request: crate::permissions::PermissionWrite,
            ) -> crate::permissions::PermissionFuture<'a, crate::permissions::PermissionWriteOutcome>
            {
                Box::pin(async {
                    Err(crate::permissions::PermissionsError::Backend {
                        operation: "write",
                        detail: "not called".to_string(),
                    })
                })
            }
        }
        ConnectApprovalApi::new(
            processor,
            signer,
            Arc::new(crate::agent::MemoryKeyManager::default()),
            Arc::new(UnusedBackend),
        )
    }

    #[tokio::test]
    async fn deny_returns_the_existing_token_with_no_side_effects() {
        // Covers: ENBOX-CONNECT-004
        let signer = Arc::new(RecordingSigner {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let processor = Arc::new(RecordingProcessor {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let api = unused_api(signer.clone(), processor.clone());
        assert_eq!(api.deny(), "DENIED");
        assert_eq!(signer.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(processor.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn b1_failures_have_zero_side_effects() {
        // Covers: ENBOX-CONNECT-001, ENBOX-CONNECT-004, ENBOX-CONNECT-013
        let signer = Arc::new(RecordingSigner {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let processor = Arc::new(RecordingProcessor {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let api = unused_api(signer.clone(), processor.clone());

        // Authenticate request.
        let mut authenticate = request();
        authenticate.request_type = Some(ConnectRequestType::Authenticate);
        let error = api
            .execute_connect_approval(params(authenticate))
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ConnectApprovalPhase::Checks);
        assert_eq!(error.code(), "invalid_request");

        // Modules.Configure scope.
        let mut configure = request();
        configure.permission_requests[0].permission_scopes = vec![PermissionScope::Modules(
            dwn_rs_core::permissions::ModulesScope {
                method: dwn_rs_core::permissions::ModulesMethod::Configure,
                module: Some(MODULE.to_string()),
            },
        )];
        let error = api
            .execute_connect_approval(params(configure))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "modules_configure_scope");

        // Missing module on a scope.
        let mut missing_module = request();
        missing_module.permission_requests[0].permission_scopes =
            vec![PermissionScope::Messages(MessagesScope {
                module: None,
                selector: None,
            })];
        let error = api
            .execute_connect_approval(params(missing_module))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "scope_missing_module");

        // direct_post without SAS evidence.
        let mut direct_post = request();
        direct_post.reply = ReplyDescriptor::DirectPost {
            callback_url: "https://relay.example/callback".to_string(),
        };
        let error = api
            .execute_connect_approval(params(direct_post))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "sas_evidence_required");

        let signer_calls = signer.calls.load(std::sync::atomic::Ordering::SeqCst);
        let processor_calls = processor.calls.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(signer_calls, 0, "B1 failures sign nothing");
        assert_eq!(processor_calls, 0, "B1 failures touch no DWN");
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use crate::connect::sas::{create_verification_handshake, VerifiedHandshake};
    use crate::connect::types::ConnectAuthenticationParams;
    use crate::dwn::{
        DwnEndpointError, DwnFuture, DwnRequest, DwnResponse, DwnTransportError, RemoteDwnTransport,
    };
    use crate::permissions::{
        PermissionFuture, PermissionQuery, PermissionRecordRead, PermissionWrite,
        PermissionWriteOutcome, PermissionsError,
    };
    use crate::stores::{StoreDwnProcessor, StoreDwnSigner, StoreError, StoreFuture};
    use dwn_rs_core::auth::resolver::{DidResolver, Resolution, ResolverError, ResolverFuture};
    use dwn_rs_core::replies::{modules as module_replies, Status};
    use dwn_rs_core::{Reply, Response};
    use std::time::Duration;

    fn owner_with_key_agreement() -> PortableDid {
        let public = crate::agent::x25519_private_jwk([11u8; 32]).to_public();
        let method_id = format!("{OWNER_DID}#enc");
        let document: Document = serde_json::from_value(json!({
            "id": OWNER_DID,
            "verificationMethod": [{
                "id": method_id,
                "type": "JsonWebKey2020",
                "controller": OWNER_DID,
                "publicKeyJwk": serde_json::to_value(&public).unwrap(),
            }],
            "keyAgreement": [method_id],
        }))
        .expect("owner document");
        PortableDid {
            uri: OWNER_DID.to_string(),
            document,
            metadata: Default::default(),
            private_keys: None,
        }
    }

    fn params_with(owner: PortableDid, request: ConnectRequest) -> ExecuteConnectApprovalParams {
        ExecuteConnectApprovalParams {
            owner,
            request,
            verified_requester_origin: None,
            approved_session_ttl_seconds: None,
            approved_module_overrides: Vec::new(),
            sas_evidence: None,
            owner_authentication: None,
        }
    }

    fn evidence_for(request: &ConnectRequest) -> VerifiedHandshake {
        let mut handshake =
            create_verification_handshake(request, "header..body.tag").expect("handshake");
        let symbols = *handshake.symbols();
        let ids: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
        handshake
            .verify_selection(&ids)
            .expect("matching selection")
    }

    struct RecordingBackend {
        calls: AtomicUsize,
    }

    impl PermissionRecordBackend for RecordingBackend {
        fn query<'a>(
            &'a self,
            _request: PermissionQuery,
        ) -> PermissionFuture<'a, Vec<crate::permissions::DataEncodedRecord>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(PermissionsError::Backend {
                    operation: "query",
                    detail: "not called".to_string(),
                })
            })
        }

        fn read<'a>(
            &'a self,
            _request: PermissionRecordRead,
        ) -> PermissionFuture<'a, Option<crate::permissions::DataEncodedRecord>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(PermissionsError::Backend {
                    operation: "read",
                    detail: "not called".to_string(),
                })
            })
        }

        fn write<'a>(
            &'a self,
            _request: PermissionWrite,
        ) -> PermissionFuture<'a, PermissionWriteOutcome> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(PermissionsError::Backend {
                    operation: "write",
                    detail: "not called".to_string(),
                })
            })
        }
    }

    struct RecordingResolver {
        calls: AtomicUsize,
    }

    impl DidResolver for RecordingResolver {
        fn resolve<'a>(
            &'a self,
            _did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(ResolverError::InvalidDid) })
        }
    }

    struct HangingResolver;

    impl DidResolver for HangingResolver {
        fn resolve<'a>(
            &'a self,
            _did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            Box::pin(std::future::pending())
        }
    }

    struct FailingResolver;

    impl DidResolver for FailingResolver {
        fn resolve<'a>(
            &'a self,
            _did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            Box::pin(async { Err(ResolverError::InvalidDid) })
        }
    }

    struct MultiKeyResolver;

    impl DidResolver for MultiKeyResolver {
        fn resolve<'a>(
            &'a self,
            did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            let did = did.to_string();
            Box::pin(async move {
                let first = crate::agent::x25519_private_jwk([12u8; 32]).to_public();
                let second = crate::agent::x25519_private_jwk([13u8; 32]).to_public();
                let first_id = format!("{did}#enc1");
                let second_id = format!("{did}#enc2");
                let document: Document = serde_json::from_value(json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": first_id,
                        "type": "JsonWebKey2020",
                        "controller": did,
                        "publicKeyJwk": serde_json::to_value(&first).unwrap(),
                    }, {
                        "id": second_id,
                        "type": "JsonWebKey2020",
                        "controller": did,
                        "publicKeyJwk": serde_json::to_value(&second).unwrap(),
                    }],
                    "keyAgreement": [first_id, second_id],
                }))
                .map_err(|_| ResolverError::InvalidDocument("bad document".to_string()))?;
                Ok(Resolution::new(document))
            })
        }
    }

    #[derive(Clone)]
    enum ResolveBehavior {
        Endpoints(Vec<String>),
        Fail,
        Hang,
    }

    struct RecordingTransport {
        resolve_behavior: ResolveBehavior,
        resolve_calls: AtomicUsize,
        send_calls: AtomicUsize,
    }

    impl RecordingTransport {
        fn new(resolve_behavior: ResolveBehavior) -> Self {
            Self {
                resolve_behavior,
                resolve_calls: AtomicUsize::new(0),
                send_calls: AtomicUsize::new(0),
            }
        }
    }

    impl RemoteDwnTransport for RecordingTransport {
        fn resolve_endpoints<'a>(
            &'a self,
            target_did: &'a str,
        ) -> DwnFuture<'a, Result<Vec<String>, DwnEndpointError>> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            match &self.resolve_behavior {
                ResolveBehavior::Endpoints(endpoints) => {
                    let endpoints = endpoints.clone();
                    Box::pin(async move { Ok(endpoints) })
                }
                ResolveBehavior::Fail => {
                    let did = target_did.to_string();
                    Box::pin(async move { Err(DwnEndpointError::ServiceMissing { did }) })
                }
                ResolveBehavior::Hang => {
                    Box::pin(std::future::pending::<Result<Vec<String>, DwnEndpointError>>())
                }
            }
        }

        fn send<'a>(
            &'a self,
            _endpoint: &'a str,
            _request: &'a DwnRequest,
        ) -> DwnFuture<'a, Result<DwnResponse, DwnTransportError>> {
            self.send_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({}))) })
        }
    }

    struct EmptyModuleProcessor {
        events: Mutex<Vec<(String, String)>>,
    }

    impl EmptyModuleProcessor {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }

        fn events(&self) -> Vec<(String, String)> {
            self.events.lock().unwrap().clone()
        }
    }

    impl StoreDwnProcessor for EmptyModuleProcessor {
        fn process<'a>(
            &'a self,
            _tenant: &'a str,
            message: serde_json::Value,
            _data: Option<Vec<u8>>,
        ) -> StoreFuture<'a, Result<Response<Reply>, StoreError>> {
            let interface = message["descriptor"]["interface"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let method = message["descriptor"]["method"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            self.events
                .lock()
                .unwrap()
                .push((interface.clone(), method.clone()));
            let response = if interface == "Modules" && method == "Query" {
                Ok(Response::new(
                    Status::new(200, "OK"),
                    Reply::ModulesQuery(Box::new(module_replies::Query {
                        entries: Some(Vec::new()),
                    })),
                ))
            } else {
                Ok(Response::new(Status::new(500, "unexpected"), Reply::Empty))
            };
            Box::pin(async move { response })
        }
    }

    #[tokio::test]
    async fn b1_every_item_has_zero_side_effects() {
        // Covers: ENBOX-CONNECT-001, ENBOX-CONNECT-003, ENBOX-CONNECT-004,
        // ENBOX-CONNECT-005, ENBOX-CONNECT-013
        let signer = Arc::new(RecordingSigner {
            calls: AtomicUsize::new(0),
        });
        let processor = Arc::new(RecordingProcessor {
            calls: AtomicUsize::new(0),
        });
        let backend = Arc::new(RecordingBackend {
            calls: AtomicUsize::new(0),
        });
        let resolver = Arc::new(RecordingResolver {
            calls: AtomicUsize::new(0),
        });
        let transport = Arc::new(RecordingTransport::new(ResolveBehavior::Endpoints(vec![
            "https://dwn.example".to_string(),
        ])));
        let api = ConnectApprovalApi::new(
            processor.clone(),
            signer.clone(),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            backend.clone(),
        )
        .with_transport(transport.clone())
        .with_delegate_resolver(resolver.clone());

        let direct_post = || {
            let mut request = request();
            request.reply = ReplyDescriptor::DirectPost {
                callback_url: "https://relay.example/callback".to_string(),
            };
            request
        };
        let base = request();

        let mut cases: Vec<(&str, ExecuteConnectApprovalParams)> = Vec::new();

        // 1. Invalid request, authenticate, and malformed authentication params.
        let mut invalid = request();
        invalid.nonce = String::new();
        cases.push(("invalid_request", params(invalid)));
        let mut authenticate = request();
        authenticate.request_type = Some(ConnectRequestType::Authenticate);
        cases.push(("invalid_request", params(authenticate)));
        let valid_authenticate: ConnectRequest = serde_json::from_value(json!({
            "clientDid": "did:jwk:eyJr",
            "appName": "Test App",
            "permissionRequests": [],
            "requestType": "authenticate",
            "authentication": {
                "version": 1,
                "audience": "https://identity.example",
                "challenge": "ABCDEFGHIJKLMNOPQRSTUV"
            },
            "nonce": "abcdefghijklmnopqrstuv",
            "state": "zyxwvutsrqponmlkjihgfea",
            "supportedDidMethods": ["did:jwk"],
            "responseKey": X25519PrivateJwk::from_bytes([0x22u8; 32]).to_public().to_value(),
            "reply": {"mode": "post_message"}
        }))
        .unwrap();
        cases.push(("authentication_only_request", params(valid_authenticate)));
        let mut hybrid = request();
        hybrid.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "challenge".to_string(),
        });
        cases.push(("invalid_request", params(hybrid)));

        // 2. Provider mismatch and owner document mismatch.
        let mut expected = request();
        expected.expected_provider_did = Some("did:example:other".to_string());
        cases.push(("provider_mismatch", params(expected)));
        let other_document: Document =
            serde_json::from_value(json!({"id": "did:example:other"})).unwrap();
        let mismatched_owner = PortableDid {
            uri: OWNER_DID.to_string(),
            document: other_document,
            metadata: Default::default(),
            private_keys: None,
        };
        cases.push((
            "owner_document_mismatch",
            params_with(mismatched_owner, request()),
        ));

        // 3. Verified origin must be canonical http(s) origin.
        let mut bad_origin = params(request());
        bad_origin.verified_requester_origin = Some("https://app.example/".to_string());
        cases.push(("invalid_verified_origin", bad_origin));

        // 4. SAS evidence rules.
        cases.push(("sas_evidence_required", params(direct_post())));
        let other_direct = {
            let mut request = direct_post();
            request.nonce = "nonce-2".to_string();
            request
        };
        let mismatched_evidence = evidence_for(&other_direct);
        let mut wrong_evidence = params(direct_post());
        wrong_evidence.sas_evidence = Some(mismatched_evidence);
        cases.push(("sas_evidence_mismatch", wrong_evidence));
        let post_evidence = evidence_for(&base);
        let mut stray_evidence = params(request());
        stray_evidence.sas_evidence = Some(post_evidence);
        cases.push(("sas_evidence_not_allowed", stray_evidence));

        // 5-6. Scope without module, mismatched module, Modules.Configure.
        let mut missing_module = request();
        missing_module.permission_requests[0].permission_scopes =
            vec![PermissionScope::Messages(MessagesScope {
                module: None,
                selector: None,
            })];
        cases.push(("scope_missing_module", params(missing_module)));
        let mut wrong_module = request();
        wrong_module.permission_requests[0].permission_scopes =
            vec![PermissionScope::Records(RecordsScope {
                module: "https://example.com/modules/other".to_string(),
                method: RecordsMethod::Read,
                selector: None,
            })];
        cases.push(("scope_module_mismatch", params(wrong_module)));
        let mut configure = request();
        configure.permission_requests[0].permission_scopes = vec![PermissionScope::Modules(
            dwn_rs_core::permissions::ModulesScope {
                method: dwn_rs_core::permissions::ModulesMethod::Configure,
                module: Some(MODULE.to_string()),
            },
        )];
        cases.push(("modules_configure_scope", params(configure)));

        // 7. Invalid TTL (approved never falls back to requested).
        let mut invalid_ttl = request();
        invalid_ttl.requested_session_ttl_seconds = Some(serde_json::Number::from(3600));
        let mut invalid_ttl_params = params(invalid_ttl);
        invalid_ttl_params.approved_session_ttl_seconds = Some(0.5);
        cases.push(("invalid_session_ttl", invalid_ttl_params));

        // 8. Non-exact delegateDid.
        let mut bad_delegate = request();
        bad_delegate.delegate_did = Some("did:example:delegate/path".to_string());
        cases.push(("invalid_delegate_did", params(bad_delegate)));

        // 9. Duplicate module URIs and requester-supplied $keyAgreement.
        let mut duplicate = request();
        let second = duplicate.permission_requests[0].clone();
        duplicate.permission_requests.push(second);
        cases.push(("duplicate_module_uri", params(duplicate)));
        let mut keyed = request();
        keyed.permission_requests[0].module_definition.key_agreement = Some(
            serde_json::from_value(json!({
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "X25519",
                    "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            }))
            .unwrap(),
        );
        cases.push(("requester_key_agreement", params(keyed)));

        for (expected_code, case_params) in cases {
            let error = api
                .execute_connect_approval(case_params)
                .await
                .err()
                .unwrap_or_else(|| panic!("{expected_code} must be rejected"));
            assert_eq!(
                error.phase(),
                ConnectApprovalPhase::Checks,
                "{expected_code}"
            );
            assert_eq!(error.code(), expected_code);
        }

        assert_eq!(signer.calls.load(Ordering::SeqCst), 0, "B1 signs nothing");
        assert_eq!(
            processor.calls.load(Ordering::SeqCst),
            0,
            "B1 writes nothing"
        );
        assert_eq!(
            backend.calls.load(Ordering::SeqCst),
            0,
            "B1 creates no permission records"
        );
        assert_eq!(
            transport.resolve_calls.load(Ordering::SeqCst),
            0,
            "B1 resolves no endpoints"
        );
        assert_eq!(
            transport.send_calls.load(Ordering::SeqCst),
            0,
            "B1 sends nothing"
        );
        assert_eq!(
            resolver.calls.load(Ordering::SeqCst),
            0,
            "B1 resolves no DIDs"
        );
    }

    #[tokio::test]
    async fn empty_permission_requests_succeed_with_no_grants() {
        // Covers: ENBOX-CONNECT-004
        let signer = Arc::new(RecordingSigner {
            calls: AtomicUsize::new(0),
        });
        let processor = Arc::new(EmptyModuleProcessor::new());
        let backend = Arc::new(RecordingBackend {
            calls: AtomicUsize::new(0),
        });
        let transport = Arc::new(RecordingTransport::new(ResolveBehavior::Endpoints(vec![])));
        let api = ConnectApprovalApi::new(
            processor.clone(),
            signer.clone(),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            backend.clone(),
        )
        .with_transport(transport.clone());
        let mut request = request();
        request.permission_requests.clear();
        let output = api
            .execute_connect_approval(params_with(owner_with_key_agreement(), request))
            .await
            .expect("empty permission requests are accepted");
        assert!(output.approval.delegate_grants.is_empty());
        assert!(output.approval.session_revocations.is_empty());
        assert!(output.approval.delegate_portable_did.is_some());
        assert!(output.approval.authentication_proof.is_none());
        assert_eq!(output.response_signer.did(), output.approval.delegate_did);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        assert!(processor.events().is_empty());
        assert_eq!(transport.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(transport.send_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn owner_endpoint_resolution_timeout_is_typed_at_10s() {
        // Covers: ENBOX-CONNECT-004
        let signer = Arc::new(RecordingSigner {
            calls: AtomicUsize::new(0),
        });
        let processor = Arc::new(EmptyModuleProcessor::new());
        let backend = Arc::new(RecordingBackend {
            calls: AtomicUsize::new(0),
        });
        let transport = Arc::new(RecordingTransport::new(ResolveBehavior::Hang));
        let api = ConnectApprovalApi::new(
            processor.clone(),
            signer.clone(),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            backend.clone(),
        )
        .with_transport(transport.clone());
        let mut request = request();
        request.permission_requests.clear();
        let start = tokio::time::Instant::now();
        let error = api
            .execute_connect_approval(params_with(owner_with_key_agreement(), request))
            .await
            .unwrap_err();
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(error.phase(), ConnectApprovalPhase::Endpoints);
        assert_eq!(error.code(), "endpoint_resolution_timeout");
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(processor.events().len(), 0);
        assert_eq!(transport.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(transport.send_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn owner_endpoint_resolution_failure_is_typed_distinct_from_timeout() {
        // Covers: ENBOX-CONNECT-004
        let api = ConnectApprovalApi::new(
            Arc::new(EmptyModuleProcessor::new()),
            Arc::new(RecordingSigner {
                calls: AtomicUsize::new(0),
            }),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            Arc::new(RecordingBackend {
                calls: AtomicUsize::new(0),
            }),
        )
        .with_transport(Arc::new(RecordingTransport::new(ResolveBehavior::Fail)));
        let mut request = request();
        request.permission_requests.clear();
        let error = api
            .execute_connect_approval(params_with(owner_with_key_agreement(), request))
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ConnectApprovalPhase::Endpoints);
        assert_eq!(error.code(), "endpoint_resolution_failed");
    }

    fn request_with_grant_keys_needed() -> ConnectRequest {
        let mut request = request();
        request.permission_requests[0]
            .module_definition
            .types
            .get_mut("note")
            .unwrap()
            .encryption_required = Some(true);
        let minted = crate::connect::approval::MintedConnectDelegate::mint().unwrap();
        request.delegate_did = Some(minted.delegate_did().to_string());
        request
    }

    #[tokio::test(start_paused = true)]
    async fn delegate_key_resolution_timeout_is_typed_at_10s() {
        // Covers: ENBOX-CONNECT-004
        let signer = Arc::new(RecordingSigner {
            calls: AtomicUsize::new(0),
        });
        let processor = Arc::new(EmptyModuleProcessor::new());
        let backend = Arc::new(RecordingBackend {
            calls: AtomicUsize::new(0),
        });
        let transport = Arc::new(RecordingTransport::new(ResolveBehavior::Endpoints(vec![])));
        let api = ConnectApprovalApi::new(
            processor.clone(),
            signer.clone(),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            backend.clone(),
        )
        .with_transport(transport.clone())
        .with_delegate_resolver(Arc::new(HangingResolver));
        let start = tokio::time::Instant::now();
        let error = api
            .execute_connect_approval(params_with(
                owner_with_key_agreement(),
                request_with_grant_keys_needed(),
            ))
            .await
            .unwrap_err();
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(error.phase(), ConnectApprovalPhase::Delegate);
        assert_eq!(error.code(), "delegate_key_resolution_timeout");
        assert!(
            processor
                .events()
                .iter()
                .all(|(interface, method)| interface == "Modules" && method == "Query"),
            "only read-only local queries happen: {:?}",
            processor.events()
        );
        assert_eq!(transport.resolve_calls.load(Ordering::SeqCst), 0);
        assert_eq!(transport.send_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn delegate_key_resolution_failure_is_typed_distinct_from_timeout() {
        // Covers: ENBOX-CONNECT-004
        let api = ConnectApprovalApi::new(
            Arc::new(EmptyModuleProcessor::new()),
            Arc::new(RecordingSigner {
                calls: AtomicUsize::new(0),
            }),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            Arc::new(RecordingBackend {
                calls: AtomicUsize::new(0),
            }),
        )
        .with_transport(Arc::new(RecordingTransport::new(
            ResolveBehavior::Endpoints(vec![]),
        )))
        .with_delegate_resolver(Arc::new(FailingResolver));
        let error = api
            .execute_connect_approval(params_with(
                owner_with_key_agreement(),
                request_with_grant_keys_needed(),
            ))
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ConnectApprovalPhase::Delegate);
        assert_eq!(error.code(), "delegate_key_resolution_failed");
    }

    #[tokio::test]
    async fn ambiguous_delegate_key_agreement_keys_are_refused_before_modules_and_grants() {
        // Covers: ENBOX-CONNECT-004
        let processor = Arc::new(EmptyModuleProcessor::new());
        let backend = Arc::new(RecordingBackend {
            calls: AtomicUsize::new(0),
        });
        let transport = Arc::new(RecordingTransport::new(ResolveBehavior::Endpoints(vec![])));
        let api = ConnectApprovalApi::new(
            processor.clone(),
            Arc::new(RecordingSigner {
                calls: AtomicUsize::new(0),
            }),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            backend.clone(),
        )
        .with_transport(transport.clone())
        .with_delegate_resolver(Arc::new(MultiKeyResolver));
        let mut request = request_with_grant_keys_needed();
        request.delegate_did = Some("did:example:delegate".to_string());
        let error = api
            .execute_connect_approval(params_with(owner_with_key_agreement(), request))
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ConnectApprovalPhase::Delegate);
        assert_eq!(error.code(), "delegate_key_resolution_failed");
        assert!(
            error.to_string().contains("2 key-agreement keys"),
            "error names the ambiguity: {error}"
        );
        assert!(
            processor
                .events()
                .iter()
                .all(|(interface, method)| interface == "Modules" && method == "Query"),
            "only read-only local queries happen before refusal: {:?}",
            processor.events()
        );
        assert_eq!(transport.resolve_calls.load(Ordering::SeqCst), 0);
        assert_eq!(transport.send_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    }

    struct TestOwnerSigner {
        key_id: String,
        jwk: ssi_jwk::JWK,
    }

    impl crate::connect::owner_authentication::OwnerAuthenticationSigner for TestOwnerSigner {
        fn algorithm(&self) -> crate::connect::owner_authentication::SigningAlgorithm {
            crate::connect::owner_authentication::SigningAlgorithm::EdDsa
        }

        fn key_id(&self) -> &str {
            &self.key_id
        }

        fn sign<'a>(
            &'a self,
            signing_input: &'a [u8],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            Vec<u8>,
                            crate::connect::owner_authentication::ConnectAuthenticationError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                ssi_jws::sign_bytes(ssi_jwk::Algorithm::EdDSA, signing_input, &self.jwk).map_err(
                    |_| {
                        crate::connect::owner_authentication::ConnectAuthenticationFailure::InvalidSignature
                            .into()
                    },
                )
            })
        }
    }

    struct SingleDocumentResolver(Document);

    impl DidResolver for SingleDocumentResolver {
        fn resolve<'a>(
            &'a self,
            _did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            let document = self.0.clone();
            Box::pin(async move { Ok(Resolution::new(document)) })
        }
    }

    struct AcceptAllReplay;

    impl crate::connect::owner_authentication::ConnectAuthenticationReplayStore for AcceptAllReplay {
        fn consume<'a>(
            &'a self,
            _binding: crate::connect::owner_authentication::ConnectAuthenticationReplayBinding,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
            Box::pin(async { true })
        }
    }

    fn owner_with_authentication() -> (
        PortableDid,
        Arc<TestOwnerSigner>,
        crate::agent::IdentityMetadata,
    ) {
        let jwk = ssi_jwk::JWK::generate_ed25519().unwrap();
        let method_id = format!("{OWNER_DID}#login");
        let document: Document = serde_json::from_value(json!({
            "id": OWNER_DID,
            "verificationMethod": [{
                "id": method_id,
                "type": "JsonWebKey2020",
                "controller": OWNER_DID,
                "publicKeyJwk": serde_json::to_value(jwk.to_public()).unwrap(),
            }],
            "authentication": [method_id]
        }))
        .unwrap();
        let signer = Arc::new(TestOwnerSigner {
            key_id: method_id,
            jwk,
        });
        let metadata = crate::agent::IdentityMetadata {
            name: "Owner".to_string(),
            tenant: "tenant".to_string(),
            uri: OWNER_DID.to_string(),
            connected_did: None,
        };
        let owner = PortableDid {
            uri: OWNER_DID.to_string(),
            document,
            metadata: Default::default(),
            private_keys: None,
        };
        (owner, signer, metadata)
    }

    fn hybrid_request() -> ConnectRequest {
        serde_json::from_value(json!({
            "clientDid": "did:jwk:eyJr",
            "appName": "Test App",
            "permissionRequests": [],
            "requestType": "connect",
            "authentication": {
                "version": 1,
                "audience": "https://identity.example",
                "challenge": "ABCDEFGHIJKLMNOPQRSTUV"
            },
            "nonce": "abcdefghijklmnopqrstuv",
            "state": "zyxwvutsrqponmlkjihgfea",
            "supportedDidMethods": ["did:example"],
            "responseKey": X25519PrivateJwk::from_bytes([0x22u8; 32]).to_public().to_value(),
            "reply": {"mode": "post_message"}
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn hybrid_approval_signs_proof_and_no_other_request_does() {
        // Covers: ENBOX-CONNECT-013
        let (owner, auth_signer, identity_metadata) = owner_with_authentication();
        let request = hybrid_request();
        let payload = serde_json::to_value(&request).unwrap();
        let transport = Arc::new(RecordingTransport::new(ResolveBehavior::Endpoints(vec![])));
        let api = ConnectApprovalApi::new(
            Arc::new(EmptyModuleProcessor::new()),
            Arc::new(RecordingSigner {
                calls: AtomicUsize::new(0),
            }),
            Arc::new(crate::agent::MemoryKeyManager::default()),
            Arc::new(RecordingBackend {
                calls: AtomicUsize::new(0),
            }),
        )
        .with_transport(transport.clone())
        .with_clock(Arc::new(|| {
            chrono::DateTime::from_timestamp(1_800_000_000, 0).expect("valid timestamp")
        }));
        let output = api
            .execute_connect_approval(ExecuteConnectApprovalParams {
                owner: owner.clone(),
                request: request.clone(),
                verified_requester_origin: Some("https://identity.example".to_string()),
                approved_session_ttl_seconds: None,
                approved_module_overrides: Vec::new(),
                sas_evidence: None,
                owner_authentication: Some(
                    crate::connect::approval::OwnerAuthenticationApprovalParams {
                        request_payload: payload.clone(),
                        identity_metadata: identity_metadata.clone(),
                        signer: auth_signer,
                        method_id: None,
                    },
                ),
            })
            .await
            .expect("hybrid approval succeeds");
        let proof = output
            .approval
            .authentication_proof
            .clone()
            .expect("hybrid approval attaches the proof");
        let clock = || 1_800_000_000i64;
        let verified = crate::connect::owner_authentication::verify_owner_authentication_proof(
            &proof,
            &payload,
            crate::connect::owner_authentication::ExpectedAuthentication {
                audience: "https://identity.example",
                challenge: "ABCDEFGHIJKLMNOPQRSTUV",
            },
            OWNER_DID,
            &SingleDocumentResolver(owner.document.clone()),
            &clock,
            &AcceptAllReplay,
        )
        .await
        .expect("hybrid proof verifies");
        assert_eq!(verified.subject, OWNER_DID);
        assert_eq!(verified.issued_at, 1_800_000_000);

        // Without owner authentication inputs the hybrid request fails closed
        // before any side effect.
        let error = api
            .execute_connect_approval(ExecuteConnectApprovalParams {
                owner: owner.clone(),
                request,
                verified_requester_origin: Some("https://identity.example".to_string()),
                approved_session_ttl_seconds: None,
                approved_module_overrides: Vec::new(),
                sas_evidence: None,
                owner_authentication: None,
            })
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ConnectApprovalPhase::Checks);
        assert_eq!(error.code(), "owner-authentication-required");
    }
}

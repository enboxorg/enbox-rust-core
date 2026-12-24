//! Per-module preparation on the owner's local and remote DWN endpoints.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dwn_rs_core::descriptors::modules::{Modules, ModulesConfigureDescriptor};
use dwn_rs_core::descriptors::Descriptor;
use dwn_rs_core::interfaces::messages::modules::Definition;
use dwn_rs_core::replies::modules as module_replies;
use futures_util::future::join_all;
use serde_json::Value;

use crate::agent::{AgentKeyManager, PortableDid};
use crate::auth::setup::inject_module_encryption;
use crate::dwn::{DwnRequest, DwnResponse, RemoteDwnTransport};
use crate::stores::{StoreDwnProcessor, StoreDwnSigner};

use super::modules::{module_error, query_local_module, sign_generic_descriptor, LocalModuleEntry};
use super::plan::{
    copy_authored_definition, get_verified_module_setup_status,
    is_replaceable_authored_definition_conflict, module_conflict_error,
    order_permission_requests_by_uses_dependencies, ConnectModulePreparationPlan,
    ModuleSetupStatus,
};
use super::{
    ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult,
};

const MODULE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

fn modules_error(kind: ConnectApprovalErrorKind) -> ConnectApprovalError {
    module_error(ConnectApprovalPhase::Modules, kind)
}

async fn send_remote_message(
    transport: &dyn RemoteDwnTransport,
    endpoint: &str,
    owner_did: &str,
    message: &Value,
) -> Result<DwnResponse, String> {
    let request = DwnRequest::new(owner_did, message.clone());
    match tokio::time::timeout(MODULE_REQUEST_TIMEOUT, transport.send(endpoint, &request)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(format!(
            "request timed out after {}ms",
            MODULE_REQUEST_TIMEOUT.as_millis()
        )),
    }
}

fn parse_module_entries(body: &Value) -> Vec<dwn_rs_core::Message<Descriptor>> {
    serde_json::from_value::<module_replies::Query>(body.clone())
        .ok()
        .and_then(|reply| reply.entries)
        .unwrap_or_default()
}

fn first_definition(body: &Value) -> Option<Definition> {
    parse_module_entries(body)
        .into_iter()
        .next()
        .and_then(|message| match &message.descriptor {
            Descriptor::Modules(modules) => match modules.as_ref() {
                Modules::Configure(configure) => Some(configure.definition.clone()),
                _ => None,
            },
            _ => None,
        })
}

struct RemoteState {
    endpoint: String,
    status: ModuleSetupStatus,
    installed_definition: Option<Definition>,
}

fn select_configure_definition(
    setup_status: ModuleSetupStatus,
    installed_definition: Option<&Definition>,
    remote_states: &[RemoteState],
    requested_definition: &Definition,
) -> Definition {
    if setup_status == ModuleSetupStatus::Upgrade {
        if let Some(installed) = installed_definition {
            return copy_authored_definition(installed);
        }
    }
    if setup_status == ModuleSetupStatus::Install {
        if let Some(existing_remote) = remote_states
            .iter()
            .find(|state| {
                matches!(
                    state.status,
                    ModuleSetupStatus::Configured | ModuleSetupStatus::Upgrade
                )
            })
            .and_then(|state| state.installed_definition.as_ref())
        {
            return copy_authored_definition(existing_remote);
        }
    }
    requested_definition.clone()
}

async fn configure_module_locally(
    params: &PrepareModuleParams<'_>,
    definition: &Definition,
) -> ConnectApprovalResult<Value> {
    let definition = if definition.requires_key_agreement() {
        inject_module_encryption(definition, params.key_manager, params.owner)
            .await
            .map_err(|error| {
                modules_error(ConnectApprovalErrorKind::KeyDerivationFailed {
                    detail: error.to_string(),
                })
            })?
    } else {
        definition.clone()
    };
    let descriptor = ModulesConfigureDescriptor {
        message_timestamp: params.now,
        definition,
        permission_grant_id: None,
    };
    let message = sign_generic_descriptor(
        params.signer,
        &params.owner.uri,
        &descriptor,
        ConnectApprovalPhase::Modules,
    )
    .await?;
    let module_uri = params.module_definition.module.clone();
    let response = params
        .processor
        .process(&params.owner.uri, message.clone(), None)
        .await
        .map_err(|error| {
            modules_error(ConnectApprovalErrorKind::LocalModuleConfigureFailed {
                module_uri: module_uri.clone(),
                code: 500,
                detail: error.to_string(),
            })
        })?;
    if !matches!(response.status.code, 202 | 409) {
        return Err(modules_error(
            ConnectApprovalErrorKind::LocalModuleConfigureFailed {
                module_uri,
                code: response.status.code,
                detail: response.status.detail,
            },
        ));
    }
    Ok(message)
}

async fn send_configure_to_endpoints(
    owner_did: &str,
    transport: &dyn RemoteDwnTransport,
    message: &Value,
    urls: &[String],
    context: &str,
    failures: &mut BTreeMap<String, String>,
) {
    let results = join_all(urls.iter().map(|endpoint| async move {
        let result = send_remote_message(transport, endpoint, owner_did, message).await;
        (endpoint.clone(), result)
    }))
    .await;
    for (endpoint, result) in results {
        match result {
            Err(reason) => {
                record_failure(
                    failures,
                    &endpoint,
                    format!("{context} send failed: {reason}"),
                );
            }
            Ok(response) => {
                if !matches!(response.status.code, 202 | 409) {
                    record_failure(
                        failures,
                        &endpoint,
                        format!(
                            "{context} rejected ({}): {}",
                            response.status.code, response.status.detail
                        ),
                    );
                }
            }
        }
    }
}

fn record_failure(failures: &mut BTreeMap<String, String>, endpoint: &str, reason: String) {
    failures.entry(endpoint.to_string()).or_insert(reason);
}

struct DependencyPreparation<'a> {
    processor: &'a dyn StoreDwnProcessor,
    signer: &'a dyn StoreDwnSigner,
    owner: &'a PortableDid,
    transport: &'a dyn RemoteDwnTransport,
    now: DateTime<Utc>,
    endpoint_urls: Vec<String>,
    visited: BTreeSet<String>,
    failures: BTreeMap<String, String>,
}

impl DependencyPreparation<'_> {
    fn record_failure_for_all(&mut self, reason: String) {
        for endpoint in &self.endpoint_urls {
            record_failure(&mut self.failures, endpoint, reason.clone());
        }
    }

    fn ensure_remote_uses_dependencies<'a>(
        &'a mut self,
        module_definition: &'a Definition,
    ) -> Pin<Box<dyn Future<Output = ConnectApprovalResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut targets: Vec<String> = Vec::new();
            for uri in module_definition.uses.iter().flat_map(|uses| uses.values()) {
                if !self.visited.contains(uri) && !targets.contains(uri) {
                    targets.push(uri.clone());
                }
            }
            for dependency_uri in targets {
                if !self.visited.insert(dependency_uri.clone()) {
                    continue;
                }
                self.propagate_remote_dependency(dependency_uri).await?;
            }
            Ok(())
        })
    }

    fn propagate_remote_dependency<'a>(
        &'a mut self,
        dependency_uri: String,
    ) -> Pin<Box<dyn Future<Output = ConnectApprovalResult<()>> + Send + 'a>> {
        Box::pin(async move {
            let local = query_local_module(
                self.processor,
                self.signer,
                &self.owner.uri,
                &dependency_uri,
                self.now,
                ConnectApprovalPhase::Modules,
            )
            .await;
            let query = match local {
                Ok(query) => query,
                Err(error) => {
                    self.record_failure_for_all(format!(
                        "could not read local uses dependency '{dependency_uri}': {error}"
                    ));
                    return Ok(());
                }
            };
            let Some(LocalModuleEntry {
                definition,
                message: configure_message,
            }) = query.entry
            else {
                self.record_failure_for_all(format!(
                    "uses dependency '{dependency_uri}' is not installed locally"
                ));
                return Ok(());
            };
            self.ensure_remote_uses_dependencies(&definition).await?;

            let endpoints = self.endpoint_urls.clone();
            let transport = self.transport;
            let owner_uri = self.owner.uri.clone();
            let query_message = query.message.clone();
            let results = join_all(endpoints.iter().map(|endpoint| {
                let endpoint = endpoint.clone();
                let query_message = query_message.clone();
                let owner_uri = owner_uri.clone();
                async move {
                    let result =
                        send_remote_message(transport, &endpoint, &owner_uri, &query_message).await;
                    (endpoint, result)
                }
            }))
            .await;
            let mut missing = Vec::new();
            for (endpoint, result) in results {
                match result {
                    Err(reason) => {
                        record_failure(
                            &mut self.failures,
                            &endpoint,
                            format!(
                                "could not verify uses dependency '{dependency_uri}': {reason}"
                            ),
                        );
                    }
                    Ok(response) if response.status.code != 200 => {
                        record_failure(
                            &mut self.failures,
                            &endpoint,
                            format!(
                                "uses dependency '{dependency_uri}' query rejected ({}): {}",
                                response.status.code, response.status.detail
                            ),
                        );
                    }
                    Ok(response) => {
                        if parse_module_entries(&response.body).is_empty() {
                            missing.push(endpoint);
                        }
                    }
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            let context = format!("uses dependency '{dependency_uri}' configure");
            send_configure_to_endpoints(
                &self.owner.uri,
                self.transport,
                &configure_message,
                &missing,
                &context,
                &mut self.failures,
            )
            .await;
            Ok(())
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn verify_endpoints_converged(
    key_manager: &dyn AgentKeyManager,
    root_key_id: &str,
    module_definition: &Definition,
    endpoints: &[String],
    query_message: &Value,
    owner_did: &str,
    transport: &dyn RemoteDwnTransport,
    failures: &BTreeMap<String, String>,
) -> ConnectApprovalResult<()> {
    let results = join_all(endpoints.iter().map(|endpoint| {
        let query_message = query_message.clone();
        async move {
            let result = send_remote_message(transport, endpoint, owner_did, &query_message).await;
            (endpoint.clone(), result)
        }
    }))
    .await;
    let mut failed_endpoints = Vec::new();
    for (endpoint, result) in results {
        let (converged, observed) = match result {
            Err(reason) => (false, format!("unreachable at verification: {reason}")),
            Ok(response) if response.status.code != 200 => (
                false,
                format!(
                    "verification re-query rejected ({}): {}",
                    response.status.code, response.status.detail
                ),
            ),
            Ok(response) => {
                let installed = first_definition(&response.body);
                match get_verified_module_setup_status(
                    key_manager,
                    root_key_id,
                    installed.as_ref(),
                    module_definition,
                )
                .await
                {
                    Ok(status) => (
                        status == ModuleSetupStatus::Configured,
                        format!(
                            "endpoint still reports '{}' after configure",
                            status.as_str()
                        ),
                    ),
                    Err(error) => (false, error.kind.to_string()),
                }
            }
        };
        if converged {
            continue;
        }
        let detail = failures.get(&endpoint).cloned().unwrap_or(observed);
        failed_endpoints.push(format!("{endpoint}: {detail}"));
    }
    if failed_endpoints.is_empty() {
        return Ok(());
    }
    Err(modules_error(ConnectApprovalErrorKind::ModuleNotConverged {
        module_uri: module_definition.module.clone(),
        detail: format!(
            "Could not verify the latest module definition on every reachable DWN endpoint for '{}'. {}",
            module_definition.module,
            failed_endpoints.join("; ")
        ),
    }))
}

/// Parameters for preparing one module on the owner's endpoints.
pub(crate) struct PrepareModuleParams<'a> {
    pub processor: &'a dyn StoreDwnProcessor,
    pub signer: &'a dyn StoreDwnSigner,
    pub key_manager: &'a dyn AgentKeyManager,
    pub owner: &'a PortableDid,
    pub root_key_id: &'a str,
    pub module_definition: &'a Definition,
    pub allow_definition_override: bool,
    pub endpoints: &'a [String],
    pub transport: &'a dyn RemoteDwnTransport,
    pub now: DateTime<Utc>,
}

/// Prepares one selected module definition on the owner's local and remote DWN
/// endpoints, failing closed on conflicts and non-convergence.
pub(crate) async fn prepare_module(params: PrepareModuleParams<'_>) -> ConnectApprovalResult<()> {
    let module_uri = params.module_definition.module.clone();
    let local = query_local_module(
        params.processor,
        params.signer,
        &params.owner.uri,
        &module_uri,
        params.now,
        ConnectApprovalPhase::Modules,
    )
    .await?;
    let query_message = local.message.clone();
    let installed_definition = local.entry.as_ref().map(|entry| entry.definition.clone());
    let setup_status = get_verified_module_setup_status(
        params.key_manager,
        params.root_key_id,
        installed_definition.as_ref(),
        params.module_definition,
    )
    .await?;
    let overrides_local_definition = setup_status == ModuleSetupStatus::Conflict
        && params.allow_definition_override
        && is_replaceable_authored_definition_conflict(
            params.key_manager,
            params.root_key_id,
            installed_definition.as_ref(),
            params.module_definition,
        )
        .await?;
    if setup_status == ModuleSetupStatus::Conflict && !overrides_local_definition {
        return Err(module_conflict_error(
            installed_definition.as_ref(),
            params.module_definition,
            ConnectApprovalPhase::Modules,
        ));
    }

    // Inspect every reachable endpoint before configuring anything.
    let remote_results = join_all(params.endpoints.iter().map(|endpoint| {
        let query_message = query_message.clone();
        async move {
            let result = send_remote_message(
                params.transport,
                endpoint,
                &params.owner.uri,
                &query_message,
            )
            .await;
            (endpoint.clone(), result)
        }
    }))
    .await;
    let mut reachable = Vec::new();
    for (endpoint, result) in remote_results {
        match result {
            Ok(response) if response.status.code != 200 => {
                return Err(modules_error(
                    ConnectApprovalErrorKind::ModuleVerificationFailed {
                        module_uri,
                        endpoint: endpoint.clone(),
                        detail: format!(
                            "Could not verify module on {endpoint}: {}",
                            response.status.detail
                        ),
                    },
                ));
            }
            Ok(response) => reachable.push((endpoint, response.body)),
            Err(_unreachable) => {}
        }
    }
    if reachable.is_empty() {
        return Err(modules_error(
            ConnectApprovalErrorKind::ModuleVerificationFailed {
                module_uri: module_uri.clone(),
                endpoint: String::new(),
                detail: format!(
                    "Could not verify the module definition for '{module_uri}' on any DWN endpoint."
                ),
            },
        ));
    }

    let mut remote_states = Vec::with_capacity(reachable.len());
    for (endpoint, body) in reachable {
        let remote_installed = first_definition(&body);
        let status = get_verified_module_setup_status(
            params.key_manager,
            params.root_key_id,
            remote_installed.as_ref(),
            params.module_definition,
        )
        .await?;
        if status == ModuleSetupStatus::Conflict {
            let overridable = params.allow_definition_override
                && is_replaceable_authored_definition_conflict(
                    params.key_manager,
                    params.root_key_id,
                    remote_installed.as_ref(),
                    params.module_definition,
                )
                .await?;
            if !overridable {
                return Err(modules_error(
                    ConnectApprovalErrorKind::ModuleEndpointConflict {
                        module_uri: module_uri.clone(),
                        endpoint: endpoint.clone(),
                        detail: format!(
                            "Module '{module_uri}' conflicts with the latest definition or encryption keys on {endpoint}."
                        ),
                    },
                ));
            }
        }
        remote_states.push(RemoteState {
            endpoint,
            status,
            installed_definition: remote_installed,
        });
    }

    let configure_definition = select_configure_definition(
        setup_status,
        installed_definition.as_ref(),
        &remote_states,
        params.module_definition,
    );
    let needs_local_configure = matches!(
        setup_status,
        ModuleSetupStatus::Install | ModuleSetupStatus::Upgrade
    ) || overrides_local_definition;
    let configure_message = if needs_local_configure {
        configure_module_locally(&params, &configure_definition).await?
    } else {
        local
            .entry
            .as_ref()
            .map(|entry| entry.message.clone())
            .ok_or_else(|| {
                modules_error(ConnectApprovalErrorKind::ModuleVerificationFailed {
                    module_uri: module_uri.clone(),
                    endpoint: String::new(),
                    detail: "Could not query module: no signed configure message was returned."
                        .to_string(),
                })
            })?
    };

    let endpoints_needing_configure: Vec<String> = remote_states
        .iter()
        .filter(|state| state.status != ModuleSetupStatus::Configured)
        .map(|state| state.endpoint.clone())
        .collect();
    if endpoints_needing_configure.is_empty() {
        return Ok(());
    }

    let mut preparation = DependencyPreparation {
        processor: params.processor,
        signer: params.signer,
        owner: params.owner,
        transport: params.transport,
        now: params.now,
        endpoint_urls: endpoints_needing_configure.clone(),
        visited: BTreeSet::from([module_uri.clone()]),
        failures: BTreeMap::new(),
    };
    preparation
        .ensure_remote_uses_dependencies(params.module_definition)
        .await?;

    send_configure_to_endpoints(
        &params.owner.uri,
        params.transport,
        &configure_message,
        &endpoints_needing_configure,
        "configure",
        &mut preparation.failures,
    )
    .await;

    verify_endpoints_converged(
        params.key_manager,
        params.root_key_id,
        params.module_definition,
        &endpoints_needing_configure,
        &query_message,
        &params.owner.uri,
        params.transport,
        &preparation.failures,
    )
    .await
}

/// Parameters for preparing every selected module of a plan.
pub(crate) struct PrepareModulesParams<'a> {
    pub processor: &'a dyn StoreDwnProcessor,
    pub signer: &'a dyn StoreDwnSigner,
    pub key_manager: &'a dyn AgentKeyManager,
    pub owner: &'a PortableDid,
    pub root_key_id: &'a str,
    pub transport: &'a dyn RemoteDwnTransport,
    pub endpoints: &'a [String],
    pub plan: &'a ConnectModulePreparationPlan,
    pub approved_module_overrides: &'a BTreeSet<String>,
    pub now: DateTime<Utc>,
}

/// Prepares every module in `uses` dependency order: a level fully converges
/// across endpoints before the next level starts.
pub(crate) async fn prepare_connect_modules(
    params: PrepareModulesParams<'_>,
) -> ConnectApprovalResult<()> {
    for level in order_permission_requests_by_uses_dependencies(&params.plan.permission_requests) {
        let results = join_all(level.iter().map(|request| {
            let allow_definition_override = !params
                .plan
                .inferred_provider_uris
                .contains(&request.module_definition.module)
                && params
                    .approved_module_overrides
                    .contains(&request.module_definition.module);
            async move {
                prepare_module(PrepareModuleParams {
                    processor: params.processor,
                    signer: params.signer,
                    key_manager: params.key_manager,
                    owner: params.owner,
                    root_key_id: params.root_key_id,
                    module_definition: &request.module_definition,
                    allow_definition_override,
                    endpoints: params.endpoints,
                    transport: params.transport,
                    now: params.now,
                })
                .await
            }
        }))
        .await;
        for result in results {
            result?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use crate::agent::{
        key_agreement_root_key_id_for_document, x25519_private_jwk, AgentIdentityError,
        AgentIdentityFuture, AgentKeyManager, MemoryKeyManager,
    };
    use crate::connect::types::ConnectPermissionRequest;
    use crate::stores::{StoreError, StoreFuture, StoreSigningPayload};
    use dwn_rs_core::auth::Jws;
    use dwn_rs_core::interfaces::messages::modules::{ModuleKeyAgreement, RuleSet, Type};
    use dwn_rs_core::replies::Status;
    use dwn_rs_core::{Message, Reply, Response};
    use serde_json::json;
    use ssi_dids_core::Document;
    use ssi_jwk::JWK;

    const OWNER: &str = "did:example:owner";
    const OWNER_ENC: &str = "did:example:owner#enc";
    const MODULE_A: &str = "https://example.com/modules/a";
    const MODULE_B: &str = "https://example.com/modules/b";
    const ENDPOINT_1: &str = "https://e1.example";
    const ENDPOINT_2: &str = "https://e2.example";

    fn at() -> DateTime<Utc> {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    fn note_type(encrypted: bool) -> Type {
        Type {
            schema: None,
            data_formats: Some(vec!["application/json".to_string()]),
            encryption_required: encrypted.then_some(true),
        }
    }

    fn plain_definition(module: &str) -> Definition {
        Definition {
            module: module.to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: [("note".to_string(), note_type(false))]
                .into_iter()
                .collect(),
            structure: [("note".to_string(), RuleSet::default())]
                .into_iter()
                .collect(),
        }
    }

    fn encrypted_definition(module: &str) -> Definition {
        let mut definition = plain_definition(module);
        definition.types.insert("note".to_string(), note_type(true));
        definition
    }

    fn owner_document() -> Document {
        let public = x25519_private_jwk([11; 32]).to_public();
        serde_json::from_value(json!({
            "id": OWNER,
            "verificationMethod": [{
                "id": OWNER_ENC,
                "type": "JsonWebKey2020",
                "controller": OWNER,
                "publicKeyJwk": serde_json::to_value(&public).unwrap(),
            }],
            "keyAgreement": [OWNER_ENC],
        }))
        .unwrap()
    }

    fn owner() -> PortableDid {
        PortableDid {
            uri: OWNER.to_string(),
            document: owner_document(),
            metadata: Default::default(),
            private_keys: None,
        }
    }

    async fn key_manager() -> MemoryKeyManager {
        let key_manager = MemoryKeyManager::default();
        let mut key = x25519_private_jwk([11; 32]);
        key.key_id = Some(OWNER_ENC.to_string());
        key_manager.import_private_jwk(key).await.unwrap();
        key_manager
    }

    fn root_key_id() -> String {
        key_agreement_root_key_id_for_document(
            OWNER,
            &owner_document(),
            AgentIdentityError::module_agreement,
            AgentIdentityError::module_x25519,
        )
        .unwrap()
    }

    async fn injected(definition: &Definition, key_manager: &MemoryKeyManager) -> Definition {
        inject_module_encryption(definition, key_manager, &owner())
            .await
            .unwrap()
    }

    fn foreign_keyed(definition: &Definition) -> Definition {
        let mut clone = definition.clone();
        clone.key_agreement = Some(ModuleKeyAgreement {
            public_key_jwk: x25519_private_jwk([99; 32]).to_public(),
        });
        for rule_set in clone.structure.values_mut() {
            rule_set.key_agreement = Some(ModuleKeyAgreement {
                public_key_jwk: x25519_private_jwk([98; 32]).to_public(),
            });
        }
        clone
    }

    fn configure_entry_value(definition: &Definition) -> Value {
        let descriptor = ModulesConfigureDescriptor {
            message_timestamp: at(),
            definition: definition.clone(),
            permission_grant_id: None,
        };
        json!({
            "descriptor": serde_json::to_value(&descriptor).unwrap(),
            "authorization": {"signature": {}},
        })
    }

    fn configure_entry_message(definition: &Definition) -> Message<Descriptor> {
        serde_json::from_value(configure_entry_value(definition)).unwrap()
    }

    struct TestLocalDwn {
        definitions: Mutex<BTreeMap<String, Definition>>,
        configure_calls: Mutex<Vec<Definition>>,
    }

    impl TestLocalDwn {
        fn new(definitions: Vec<Definition>) -> Self {
            Self {
                definitions: Mutex::new(
                    definitions
                        .into_iter()
                        .map(|definition| (definition.module.clone(), definition))
                        .collect(),
                ),
                configure_calls: Mutex::new(Vec::new()),
            }
        }

        fn definition(&self, module: &str) -> Option<Definition> {
            self.definitions.lock().unwrap().get(module).cloned()
        }

        fn configure_count(&self) -> usize {
            self.configure_calls.lock().unwrap().len()
        }
    }

    impl StoreDwnProcessor for TestLocalDwn {
        fn process<'a>(
            &'a self,
            _tenant: &'a str,
            message: Value,
            _data: Option<Vec<u8>>,
        ) -> StoreFuture<'a, Result<Response<Reply>, StoreError>> {
            let method = message["descriptor"]["method"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let response = match method.as_str() {
                "Query" => {
                    let module = message["descriptor"]["filter"]["module"]
                        .as_str()
                        .unwrap_or_default();
                    let entries: Vec<Message<Descriptor>> = self
                        .definition(module)
                        .into_iter()
                        .map(|definition| configure_entry_message(&definition))
                        .collect();
                    Ok(Response::new(
                        Status::new(200, "OK"),
                        Reply::ModulesQuery(Box::new(module_replies::Query {
                            entries: Some(entries),
                        })),
                    ))
                }
                "Configure" => {
                    let definition: Definition =
                        serde_json::from_value(message["descriptor"]["definition"].clone())
                            .unwrap();
                    self.definitions
                        .lock()
                        .unwrap()
                        .insert(definition.module.clone(), definition.clone());
                    self.configure_calls.lock().unwrap().push(definition);
                    Ok(Response::new(Status::new(202, "Accepted"), Reply::Empty))
                }
                _ => Ok(Response::new(Status::new(400, "unexpected"), Reply::Empty)),
            };
            Box::pin(async move { response })
        }
    }

    struct FakeSigner;

    impl StoreDwnSigner for FakeSigner {
        fn sign<'a>(
            &'a self,
            _tenant: &'a str,
            _payload: StoreSigningPayload,
        ) -> StoreFuture<'a, Result<Jws, StoreError>> {
            Box::pin(async move { Ok(Jws::default()) })
        }
    }

    struct FailAfterKeyManager {
        inner: MemoryKeyManager,
        derive_calls: AtomicUsize,
        allow_derives: usize,
    }

    impl AgentKeyManager for FailAfterKeyManager {
        fn import_private_jwk<'a>(&'a self, jwk: JWK) -> AgentIdentityFuture<'a, String> {
            self.inner.import_private_jwk(jwk)
        }

        fn export_private_jwk<'a>(
            &'a self,
            key_uri: &'a str,
        ) -> AgentIdentityFuture<'a, Option<JWK>> {
            self.inner.export_private_jwk(key_uri)
        }

        fn public_jwk<'a>(&'a self, key_uri: &'a str) -> AgentIdentityFuture<'a, Option<JWK>> {
            self.inner.public_jwk(key_uri)
        }

        fn derive_public_jwk<'a>(
            &'a self,
            key_uri: &'a str,
            derivation_path: Vec<String>,
        ) -> AgentIdentityFuture<'a, JWK> {
            Box::pin(async move {
                let call = self.derive_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if call > self.allow_derives {
                    return Err(AgentIdentityError::key_manager(
                        "scripted key derivation failure",
                    ));
                }
                self.inner.derive_public_jwk(key_uri, derivation_path).await
            })
        }

        fn derive_private_jwk<'a>(
            &'a self,
            key_uri: &'a str,
            derivation_path: Vec<String>,
        ) -> AgentIdentityFuture<'a, JWK> {
            self.inner.derive_private_jwk(key_uri, derivation_path)
        }

        fn delete_key<'a>(&'a self, key_uri: &'a str) -> AgentIdentityFuture<'a, bool> {
            self.inner.delete_key(key_uri)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RemoteBehavior {
        Normal,
        Unreachable,
        RejectQuery(i32),
        AcceptIgnoreConfigure,
        RejectConfigure(i32),
    }

    #[derive(Clone)]
    struct EndpointScript {
        behavior: RemoteBehavior,
        definitions: BTreeMap<String, Definition>,
    }

    impl EndpointScript {
        fn normal(definitions: Vec<Definition>) -> Self {
            Self {
                behavior: RemoteBehavior::Normal,
                definitions: definitions
                    .into_iter()
                    .map(|definition| (definition.module.clone(), definition))
                    .collect(),
            }
        }

        fn behavior(behavior: RemoteBehavior) -> Self {
            Self {
                behavior,
                definitions: BTreeMap::new(),
            }
        }
    }

    struct FakeRemote {
        endpoints: Mutex<BTreeMap<String, EndpointScript>>,
        events: Mutex<Vec<(String, String, String)>>,
    }

    impl FakeRemote {
        fn new(scripts: Vec<(&str, EndpointScript)>) -> Self {
            Self {
                endpoints: Mutex::new(
                    scripts
                        .into_iter()
                        .map(|(endpoint, script)| (endpoint.to_string(), script))
                        .collect(),
                ),
                events: Mutex::new(Vec::new()),
            }
        }

        fn definition(&self, endpoint: &str, module: &str) -> Option<Definition> {
            self.endpoints
                .lock()
                .unwrap()
                .get(endpoint)
                .and_then(|script| script.definitions.get(module).cloned())
        }

        fn events(&self) -> Vec<(String, String, String)> {
            self.events.lock().unwrap().clone()
        }

        fn handle(
            &self,
            endpoint: &str,
            message: &Value,
        ) -> Result<DwnResponse, crate::dwn::DwnTransportError> {
            let script = self
                .endpoints
                .lock()
                .unwrap()
                .get(endpoint)
                .cloned()
                .unwrap_or_else(|| EndpointScript::normal(vec![]));
            let method = message["descriptor"]["method"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let module = match method.as_str() {
                "Query" => message["descriptor"]["filter"]["module"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                "Configure" => message["descriptor"]["definition"]["module"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                _ => String::new(),
            };
            self.events.lock().unwrap().push((
                endpoint.to_string(),
                method.clone(),
                module.clone(),
            ));
            if script.behavior == RemoteBehavior::Unreachable {
                return Err(crate::dwn::DwnTransportError::Transport(
                    "unreachable".to_string(),
                ));
            }
            match method.as_str() {
                "Query" => {
                    if let RemoteBehavior::RejectQuery(code) = script.behavior {
                        return Ok(DwnResponse::new(
                            Status::new(code, "query rejected"),
                            json!({}),
                        ));
                    }
                    let entries: Vec<Value> = script
                        .definitions
                        .get(&module)
                        .map(|definition| vec![configure_entry_value(definition)])
                        .unwrap_or_default();
                    Ok(DwnResponse::new(
                        Status::new(200, "OK"),
                        json!({"entries": entries}),
                    ))
                }
                "Configure" => match script.behavior {
                    RemoteBehavior::RejectConfigure(code) => Ok(DwnResponse::new(
                        Status::new(code, "configure rejected"),
                        json!({}),
                    )),
                    RemoteBehavior::AcceptIgnoreConfigure => {
                        Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({})))
                    }
                    _ => {
                        if let Ok(definition) = serde_json::from_value::<Definition>(
                            message["descriptor"]["definition"].clone(),
                        ) {
                            let mut endpoints = self.endpoints.lock().unwrap();
                            if let Some(entry) = endpoints.get_mut(endpoint) {
                                entry
                                    .definitions
                                    .insert(definition.module.clone(), definition);
                            }
                        }
                        Ok(DwnResponse::new(Status::new(202, "Accepted"), json!({})))
                    }
                },
                _ => Ok(DwnResponse::new(Status::new(400, "unexpected"), json!({}))),
            }
        }
    }

    impl RemoteDwnTransport for FakeRemote {
        fn resolve_endpoints<'a>(
            &'a self,
            _target_did: &'a str,
        ) -> crate::dwn::DwnFuture<'a, Result<Vec<String>, crate::dwn::DwnEndpointError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn send<'a>(
            &'a self,
            endpoint: &'a str,
            request: &'a DwnRequest,
        ) -> crate::dwn::DwnFuture<'a, Result<DwnResponse, crate::dwn::DwnTransportError>> {
            let result = self.handle(endpoint, &request.message);
            Box::pin(async move { result })
        }
    }

    async fn prepare(
        local: &TestLocalDwn,
        key_manager: &MemoryKeyManager,
        remote: &FakeRemote,
        definition: &Definition,
        endpoints: &[String],
        allow_override: bool,
    ) -> ConnectApprovalResult<()> {
        let owner = owner();
        let root_key_id = root_key_id();
        prepare_module(PrepareModuleParams {
            processor: local,
            signer: &FakeSigner,
            key_manager,
            owner: &owner,
            root_key_id: &root_key_id,
            module_definition: definition,
            allow_definition_override: allow_override,
            endpoints,
            transport: remote,
            now: at(),
        })
        .await
    }

    #[tokio::test]
    async fn prepare_installs_missing_module_with_owner_keys_locally_and_remotely() {
        // Covers: ENBOX-CONNECT-004, DWN-AUTH-006
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let local = TestLocalDwn::new(vec![]);
        let remote = FakeRemote::new(vec![(ENDPOINT_1, EndpointScript::normal(vec![]))]);
        prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string()],
            false,
        )
        .await
        .expect("module installs and converges");

        let local_installed = local.definition(MODULE_A).expect("local install");
        let status = get_verified_module_setup_status(
            &key_manager,
            &root_key_id(),
            Some(&local_installed),
            &definition,
        )
        .await
        .unwrap();
        assert_eq!(status, ModuleSetupStatus::Configured);
        assert!(local_installed.key_agreement.is_some());
        assert!(local_installed
            .structure
            .get("note")
            .unwrap()
            .key_agreement
            .is_some());

        let remote_installed = remote
            .definition(ENDPOINT_1, MODULE_A)
            .expect("remote configure stored");
        let status = get_verified_module_setup_status(
            &key_manager,
            &root_key_id(),
            Some(&remote_installed),
            &definition,
        )
        .await
        .unwrap();
        assert_eq!(status, ModuleSetupStatus::Configured);
        let methods: Vec<String> = remote
            .events()
            .into_iter()
            .map(|(_, method, _)| method)
            .collect();
        assert_eq!(
            methods,
            vec!["Query", "Configure", "Query"],
            "inspect, configure, then verify"
        );
    }

    #[tokio::test]
    async fn prepare_upgrades_keyless_local_and_remote_modules() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let local = TestLocalDwn::new(vec![definition.clone()]);
        let remote = FakeRemote::new(vec![(
            ENDPOINT_1,
            EndpointScript::normal(vec![definition.clone()]),
        )]);
        prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string()],
            false,
        )
        .await
        .expect("keyless modules upgrade");

        assert_eq!(local.configure_count(), 1);
        let local_installed = local.definition(MODULE_A).unwrap();
        assert!(local_installed.key_agreement.is_some());
        let remote_installed = remote.definition(ENDPOINT_1, MODULE_A).unwrap();
        assert!(remote_installed.key_agreement.is_some());
        for installed in [&local_installed, &remote_installed] {
            assert_eq!(
                get_verified_module_setup_status(
                    &key_manager,
                    &root_key_id(),
                    Some(installed),
                    &definition,
                )
                .await
                .unwrap(),
                ModuleSetupStatus::Configured
            );
        }
    }

    #[tokio::test]
    async fn prepare_sends_stored_configure_to_behind_endpoints_without_local_write() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let installed = injected(&definition, &key_manager).await;
        let local = TestLocalDwn::new(vec![installed.clone()]);
        let remote = FakeRemote::new(vec![
            (ENDPOINT_1, EndpointScript::normal(vec![])),
            (ENDPOINT_2, EndpointScript::normal(vec![definition.clone()])),
        ]);
        prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string(), ENDPOINT_2.to_string()],
            false,
        )
        .await
        .expect("behind endpoints converge");
        assert_eq!(local.configure_count(), 0, "local is already current");
        for endpoint in [ENDPOINT_1, ENDPOINT_2] {
            let installed = remote.definition(endpoint, MODULE_A).expect("received");
            assert_eq!(
                get_verified_module_setup_status(
                    &key_manager,
                    &root_key_id(),
                    Some(&installed),
                    &definition,
                )
                .await
                .unwrap(),
                ModuleSetupStatus::Configured
            );
            assert!(remote.events().iter().any(|(event_endpoint, method, _)| {
                event_endpoint == endpoint && method == "Configure"
            }));
        }
    }

    #[tokio::test]
    async fn prepare_refuses_remote_conflict_before_any_configure() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let installed = injected(&definition, &key_manager).await;
        let local = TestLocalDwn::new(vec![installed]);
        let foreign = foreign_keyed(&definition);
        let remote = FakeRemote::new(vec![(ENDPOINT_1, EndpointScript::normal(vec![foreign]))]);
        let error = prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string()],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "module_endpoint_conflict");
        assert_eq!(error.phase(), ConnectApprovalPhase::Modules);
        assert_eq!(local.configure_count(), 0);
        assert!(remote
            .events()
            .iter()
            .all(|(_, method, _)| method == "Query"));
    }

    #[tokio::test]
    async fn prepare_refuses_non_200_remote_query_before_any_configure() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let local = TestLocalDwn::new(vec![]);
        let remote = FakeRemote::new(vec![
            (ENDPOINT_1, EndpointScript::normal(vec![])),
            (
                ENDPOINT_2,
                EndpointScript::behavior(RemoteBehavior::RejectQuery(400)),
            ),
        ]);
        let error = prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string(), ENDPOINT_2.to_string()],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "module_verification_failed");
        assert_eq!(local.configure_count(), 0);
        assert!(remote
            .events()
            .iter()
            .all(|(_, method, _)| method == "Query"));
    }

    #[tokio::test]
    async fn prepare_refuses_when_no_endpoint_is_reachable() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let local = TestLocalDwn::new(vec![]);
        let remote = FakeRemote::new(vec![
            (
                ENDPOINT_1,
                EndpointScript::behavior(RemoteBehavior::Unreachable),
            ),
            (
                ENDPOINT_2,
                EndpointScript::behavior(RemoteBehavior::Unreachable),
            ),
        ]);
        let error = prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string(), ENDPOINT_2.to_string()],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "module_verification_failed");
        assert_eq!(local.configure_count(), 0);
        assert!(remote.events().is_empty() || remote.events().iter().all(|(_, m, _)| m == "Query"));
    }

    #[tokio::test]
    async fn prepare_refuses_non_converging_endpoint_naming_endpoint_and_first_cause() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let definition = encrypted_definition(MODULE_A);
        let local = TestLocalDwn::new(vec![]);
        let remote = FakeRemote::new(vec![
            (
                ENDPOINT_1,
                EndpointScript::behavior(RemoteBehavior::AcceptIgnoreConfigure),
            ),
            (
                ENDPOINT_2,
                EndpointScript::behavior(RemoteBehavior::RejectConfigure(400)),
            ),
        ]);
        let error = prepare(
            &local,
            &key_manager,
            &remote,
            &definition,
            &[ENDPOINT_1.to_string(), ENDPOINT_2.to_string()],
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "module_not_converged");
        let message = error.to_string();
        assert!(message.contains(ENDPOINT_1), "{message}");
        assert!(
            message.contains("still reports 'install' after configure"),
            "{message}"
        );
        assert!(message.contains(ENDPOINT_2), "{message}");
        assert!(message.contains("configure rejected (400)"), "{message}");
    }

    #[tokio::test]
    async fn prepare_propagates_out_of_batch_uses_dependency_before_dependent() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let dependency = plain_definition(MODULE_A);
        let mut dependent = plain_definition(MODULE_B);
        dependent.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
        let local = TestLocalDwn::new(vec![dependency.clone(), dependent.clone()]);
        let remote = FakeRemote::new(vec![(ENDPOINT_1, EndpointScript::normal(vec![]))]);
        prepare(
            &local,
            &key_manager,
            &remote,
            &dependent,
            &[ENDPOINT_1.to_string()],
            false,
        )
        .await
        .expect("out-of-batch dependency propagates");

        let events = remote.events();
        let dependency_configure = events
            .iter()
            .position(|(_, method, module)| method == "Configure" && module == MODULE_A)
            .expect("dependency configure sent");
        let dependent_configure = events
            .iter()
            .position(|(_, method, module)| method == "Configure" && module == MODULE_B)
            .expect("dependent configure sent");
        assert!(dependency_configure < dependent_configure, "{events:?}");
        assert!(remote.definition(ENDPOINT_1, MODULE_A).is_some());
        assert!(remote.definition(ENDPOINT_1, MODULE_B).is_some());
    }

    #[tokio::test]
    async fn prepare_connect_modules_converges_dependencies_before_dependents() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let dependency = plain_definition(MODULE_A);
        let mut dependent = plain_definition(MODULE_B);
        dependent.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
        let local = TestLocalDwn::new(vec![]);
        let remote = FakeRemote::new(vec![(ENDPOINT_1, EndpointScript::normal(vec![]))]);
        let plan = ConnectModulePreparationPlan {
            permission_requests: vec![
                ConnectPermissionRequest {
                    module_definition: dependent.clone(),
                    permission_scopes: vec![],
                },
                ConnectPermissionRequest {
                    module_definition: dependency.clone(),
                    permission_scopes: vec![],
                },
            ],
            inferred_provider_uris: BTreeSet::new(),
        };
        let owner = owner();
        let root_key_id = root_key_id();
        let overrides = BTreeSet::new();
        prepare_connect_modules(PrepareModulesParams {
            processor: &local,
            signer: &FakeSigner,
            key_manager: &key_manager,
            owner: &owner,
            root_key_id: &root_key_id,
            transport: &remote,
            endpoints: &[ENDPOINT_1.to_string()],
            plan: &plan,
            approved_module_overrides: &overrides,
            now: at(),
        })
        .await
        .expect("dependencies prepare before dependents");

        let events = remote.events();
        let first_dependent_event = events
            .iter()
            .position(|(_, _, module)| module == MODULE_B)
            .expect("dependent events");
        let dependency_events: Vec<(String, String)> = events[..first_dependent_event]
            .iter()
            .filter(|(_, _, module)| module == MODULE_A)
            .map(|(_, method, _)| method.clone())
            .zip(std::iter::repeat(MODULE_A.to_string()))
            .collect();
        assert_eq!(
            dependency_events,
            vec![
                ("Query".to_string(), MODULE_A.to_string()),
                ("Configure".to_string(), MODULE_A.to_string()),
                ("Query".to_string(), MODULE_A.to_string()),
            ],
            "dependency must be queried, configured, and verified before the dependent starts: {events:?}"
        );
        let _ = first_dependent_event;
    }

    #[tokio::test]
    async fn convergence_key_derivation_failure_names_endpoint_and_cause() {
        // Covers: ENBOX-CONNECT-004
        let base_manager = key_manager().await;
        let root_key_id = root_key_id();
        let definition = encrypted_definition(MODULE_A);
        let local = TestLocalDwn::new(vec![]);
        let remote = FakeRemote::new(vec![(ENDPOINT_1, EndpointScript::normal(vec![]))]);
        // Two derivations inject keys for local configure; the convergence
        // verification re-derives the owner keys and fails.
        let failing_manager = FailAfterKeyManager {
            inner: base_manager,
            derive_calls: AtomicUsize::new(0),
            allow_derives: 2,
        };
        let owner = owner();
        let error = prepare_module(PrepareModuleParams {
            processor: &local,
            signer: &FakeSigner,
            key_manager: &failing_manager,
            owner: &owner,
            root_key_id: &root_key_id,
            module_definition: &definition,
            allow_definition_override: false,
            endpoints: &[ENDPOINT_1.to_string()],
            transport: &remote,
            now: at(),
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), "module_not_converged");
        let message = error.to_string();
        assert!(message.contains(ENDPOINT_1), "{message}");
        assert!(message.contains("key derivation failed"), "{message}");
        // Configure succeeded locally and remotely before verification failed.
        assert!(local.definition(MODULE_A).is_some());
        assert!(remote.definition(ENDPOINT_1, MODULE_A).is_some());
    }
}

//! Read-only Connect module preparation planning.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use dwn_rs_core::handlers::modules::validate_imported_module_contracts;
use dwn_rs_core::interfaces::messages::modules::graph::{
    resolve_module_graph, ResolvedModuleGraph,
};
use dwn_rs_core::interfaces::messages::modules::{
    authored_definitions_equal, Can, Definition, RuleSet,
};
use ssi_jwk::JWK;

use crate::agent::{
    key_agreement_root_key_id_for_document, AgentIdentityError, AgentKeyManager, PortableDid,
};
use crate::connect::types::ConnectPermissionRequest;
use crate::stores::{StoreDwnProcessor, StoreDwnSigner};

use super::checks::definition_has_key_agreement;
use super::modules::{module_error, query_local_module};
use super::{ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult};

/// Resolved preparation state of one module against one DWN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModuleSetupStatus {
    Configured,
    Conflict,
    Install,
    Upgrade,
}

impl ModuleSetupStatus {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Conflict => "conflict",
            Self::Install => "install",
            Self::Upgrade => "upgrade",
        }
    }
}

/// Resolved state of installed encryption keys against owner-derived keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EncryptionKeyState {
    Configured,
    Conflict,
    Missing,
}

/// The plan for module preparation: selected permission requests plus the
/// modules inferred as installation providers.
#[derive(Clone, Debug)]
pub(crate) struct ConnectModulePreparationPlan {
    pub permission_requests: Vec<ConnectPermissionRequest>,
    pub inferred_provider_uris: BTreeSet<String>,
}

fn planning_error(kind: ConnectApprovalErrorKind) -> super::ConnectApprovalError {
    module_error(ConnectApprovalPhase::Planning, kind)
}

pub(crate) fn module_conflict_error(
    installed: Option<&Definition>,
    requested: &Definition,
    phase: ConnectApprovalPhase,
) -> super::ConnectApprovalError {
    let message = get_module_setup_conflict_message(installed, requested);
    let kind = match installed {
        Some(installed) if !authored_definitions_equal(installed, requested) => {
            ConnectApprovalErrorKind::ModuleConflict {
                module_uri: requested.module.clone(),
                detail: message,
            }
        }
        _ => ConnectApprovalErrorKind::InstalledKeyConflict {
            module_uri: requested.module.clone(),
            detail: message,
        },
    };
    module_error(phase, kind)
}

/// Whether the requested URI is already in normalized URL form.
fn is_normalized_module_uri(requested: &Definition) -> bool {
    is_normalized_module_uri_uri(&requested.module)
}

fn is_normalized_module_uri_uri(module: &str) -> bool {
    let Ok(mut url) = url::Url::parse(module) else {
        return false;
    };
    url.set_query(None);
    url.set_fragment(None);
    let mut normalized = url.to_string();
    if normalized.ends_with('/') {
        normalized.pop();
    }
    normalized == module
}

/// Structural setup status without key verification.
pub(crate) fn get_module_setup_status(
    installed_definition: Option<&Definition>,
    requested_definition: &Definition,
) -> ModuleSetupStatus {
    if !is_normalized_module_uri(requested_definition)
        || definition_has_key_agreement(requested_definition)
    {
        return ModuleSetupStatus::Conflict;
    }
    let Some(installed) = installed_definition else {
        return ModuleSetupStatus::Install;
    };
    if !authored_definitions_equal(installed, requested_definition) {
        return ModuleSetupStatus::Conflict;
    }
    ModuleSetupStatus::Configured
}

pub(crate) fn get_module_setup_conflict_message(
    installed_definition: Option<&Definition>,
    requested_definition: &Definition,
) -> String {
    if !is_normalized_module_uri(requested_definition) {
        return format!(
            "Module URI '{}' is not normalized.",
            requested_definition.module
        );
    }
    if definition_has_key_agreement(requested_definition) {
        return format!(
            "Module '{}' contains wallet-managed encryption keys. Requesters must provide the module definition without $keyAgreement metadata.",
            requested_definition.module
        );
    }
    if let Some(installed) = installed_definition {
        if !authored_definitions_equal(installed, requested_definition) {
            return format!(
                "Module '{}' is already installed with a different definition. Replacement requires explicit owner approval and owner-derived encryption keys.",
                requested_definition.module
            );
        }
    }
    format!(
        "Module '{}' has encryption keys that do not match this wallet owner.",
        requested_definition.module
    )
}

/// Returns a copy of `definition` with wallet-managed encryption metadata
/// stripped.
pub(crate) fn copy_authored_definition(definition: &Definition) -> Definition {
    let mut clone = definition.clone();
    clone.key_agreement = None;
    strip_rule_set_keys(&mut clone.structure);
    clone
}

fn strip_rule_set_keys(rules: &mut BTreeMap<String, RuleSet>) {
    for rule_set in rules.values_mut() {
        rule_set.key_agreement = None;
        strip_rule_set_keys(&mut rule_set.rules);
    }
}

fn public_keys_match(left: &JWK, right: &JWK) -> bool {
    match (
        left.to_public().thumbprint(),
        right.to_public().thumbprint(),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

async fn derive_expected_public_key(
    key_manager: &dyn AgentKeyManager,
    root_key_id: &str,
    module_uri: &str,
    relative_path: &[String],
) -> ConnectApprovalResult<JWK> {
    let mut path = vec!["modulePath".to_string(), module_uri.to_string()];
    path.extend(relative_path.iter().cloned());
    key_manager
        .derive_public_jwk(root_key_id, path)
        .await
        .map_err(|error| {
            planning_error(ConnectApprovalErrorKind::KeyDerivationFailed {
                detail: error.to_string(),
            })
        })
}

fn inspect_structure<'a>(
    key_manager: &'a dyn AgentKeyManager,
    root_key_id: &'a str,
    module_uri: &'a str,
    requested: &'a BTreeMap<String, RuleSet>,
    installed: &'a BTreeMap<String, RuleSet>,
    parent_path: &'a [String],
) -> Pin<Box<dyn Future<Output = ConnectApprovalResult<EncryptionKeyState>> + Send + 'a>> {
    Box::pin(async move {
        let mut missing = false;
        for (name, requested_rule_set) in requested {
            if name.starts_with('$') {
                continue;
            }
            let Some(installed_rule_set) = installed.get(name) else {
                return Ok(EncryptionKeyState::Missing);
            };
            let mut path = parent_path.to_vec();
            path.push(name.clone());
            if requested_rule_set.reference.is_none() {
                match &installed_rule_set.key_agreement {
                    None => missing = true,
                    Some(agreement) => {
                        let expected =
                            derive_expected_public_key(key_manager, root_key_id, module_uri, &path)
                                .await?;
                        if !public_keys_match(&agreement.public_key_jwk, &expected) {
                            return Ok(EncryptionKeyState::Conflict);
                        }
                    }
                }
            }
            match Box::pin(inspect_structure(
                key_manager,
                root_key_id,
                module_uri,
                &requested_rule_set.rules,
                &installed_rule_set.rules,
                &path,
            ))
            .await?
            {
                EncryptionKeyState::Conflict => return Ok(EncryptionKeyState::Conflict),
                EncryptionKeyState::Missing => missing = true,
                EncryptionKeyState::Configured => {}
            }
        }
        Ok(if missing {
            EncryptionKeyState::Missing
        } else {
            EncryptionKeyState::Configured
        })
    })
}

/// Checks every installed `$keyAgreement` public key of `installed` against the
/// owner-derived key for the requested structure.
pub(crate) async fn installed_encryption_key_state(
    key_manager: &dyn AgentKeyManager,
    root_key_id: &str,
    installed: &Definition,
    requested: &Definition,
) -> ConnectApprovalResult<EncryptionKeyState> {
    let mut missing = false;
    let expected_root =
        derive_expected_public_key(key_manager, root_key_id, &requested.module, &[]).await?;
    match &installed.key_agreement {
        None => missing = true,
        Some(agreement) => {
            if !public_keys_match(&agreement.public_key_jwk, &expected_root) {
                return Ok(EncryptionKeyState::Conflict);
            }
        }
    }
    match Box::pin(inspect_structure(
        key_manager,
        root_key_id,
        &requested.module,
        &requested.structure,
        &installed.structure,
        &[],
    ))
    .await?
    {
        EncryptionKeyState::Conflict => Ok(EncryptionKeyState::Conflict),
        EncryptionKeyState::Missing => Ok(EncryptionKeyState::Missing),
        EncryptionKeyState::Configured => {
            if missing {
                Ok(EncryptionKeyState::Missing)
            } else {
                Ok(EncryptionKeyState::Configured)
            }
        }
    }
}

/// Setup status including owner-derived encryption-key verification.
pub(crate) async fn get_verified_module_setup_status(
    key_manager: &dyn AgentKeyManager,
    root_key_id: &str,
    installed_definition: Option<&Definition>,
    requested_definition: &Definition,
) -> ConnectApprovalResult<ModuleSetupStatus> {
    let structural = get_module_setup_status(installed_definition, requested_definition);
    if matches!(
        structural,
        ModuleSetupStatus::Conflict | ModuleSetupStatus::Install
    ) || !requested_definition.requires_key_agreement()
    {
        return Ok(structural);
    }
    let Some(installed) = installed_definition else {
        return Ok(structural);
    };
    let key_state =
        installed_encryption_key_state(key_manager, root_key_id, installed, requested_definition)
            .await?;
    Ok(match key_state {
        EncryptionKeyState::Conflict => ModuleSetupStatus::Conflict,
        EncryptionKeyState::Missing => ModuleSetupStatus::Upgrade,
        EncryptionKeyState::Configured => ModuleSetupStatus::Configured,
    })
}

/// Whether owner consent may replace an authored-definition conflict without
/// permitting a foreign-key conflict.
pub(crate) async fn is_replaceable_authored_definition_conflict(
    key_manager: &dyn AgentKeyManager,
    root_key_id: &str,
    installed_definition: Option<&Definition>,
    requested_definition: &Definition,
) -> ConnectApprovalResult<bool> {
    let Some(installed) = installed_definition else {
        return Ok(false);
    };
    if !is_normalized_module_uri(requested_definition)
        || definition_has_key_agreement(requested_definition)
        || authored_definitions_equal(installed, requested_definition)
    {
        return Ok(false);
    }
    if !installed.requires_key_agreement() {
        return Ok(true);
    }
    Ok(
        installed_encryption_key_state(key_manager, root_key_id, installed, installed).await?
            != EncryptionKeyState::Conflict,
    )
}

fn uses_targets(definitions: &BTreeMap<String, Definition>) -> Vec<String> {
    let mut targets: Vec<String> = definitions
        .values()
        .flat_map(|definition| definition.uses.iter().flat_map(|uses| uses.values()))
        .cloned()
        .collect();
    targets.sort();
    targets.dedup();
    targets
}

struct PlanResolver<'a> {
    processor: &'a dyn StoreDwnProcessor,
    signer: &'a dyn StoreDwnSigner,
    key_manager: &'a dyn AgentKeyManager,
    owner: &'a PortableDid,
    root_key_id: String,
    approved_module_overrides: &'a BTreeSet<String>,
    inferred_provider_uris: &'a BTreeSet<String>,
    requested_definitions: BTreeMap<String, Definition>,
    now: DateTime<Utc>,
    installed: Mutex<BTreeMap<String, Option<Definition>>>,
    selected: Mutex<BTreeMap<String, Option<Definition>>>,
    selected_order: Mutex<Vec<String>>,
    requested_graphs: Mutex<BTreeMap<String, ResolvedModuleGraph>>,
    selected_graphs: Mutex<BTreeMap<String, ResolvedModuleGraph>>,
}

impl<'a> PlanResolver<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        processor: &'a dyn StoreDwnProcessor,
        signer: &'a dyn StoreDwnSigner,
        key_manager: &'a dyn AgentKeyManager,
        owner: &'a PortableDid,
        approved_module_overrides: &'a BTreeSet<String>,
        inferred_provider_uris: &'a BTreeSet<String>,
        requested_definitions: BTreeMap<String, Definition>,
        now: DateTime<Utc>,
    ) -> ConnectApprovalResult<Self> {
        let root_key_id = key_agreement_root_key_id_for_document(
            &owner.uri,
            &owner.document,
            AgentIdentityError::module_agreement,
            AgentIdentityError::module_x25519,
        )
        .map_err(|error| {
            planning_error(ConnectApprovalErrorKind::KeyDerivationFailed {
                detail: error.to_string(),
            })
        })?;
        Ok(Self {
            processor,
            signer,
            key_manager,
            owner,
            root_key_id,
            approved_module_overrides,
            inferred_provider_uris,
            requested_definitions,
            now,
            installed: Mutex::new(BTreeMap::new()),
            selected: Mutex::new(BTreeMap::new()),
            selected_order: Mutex::new(Vec::new()),
            requested_graphs: Mutex::new(BTreeMap::new()),
            selected_graphs: Mutex::new(BTreeMap::new()),
        })
    }

    async fn fetch_installed(&self, uri: &str) -> ConnectApprovalResult<Option<Definition>> {
        if let Some(cached) = self.installed.lock().unwrap().get(uri).cloned() {
            return Ok(cached);
        }
        let query = query_local_module(
            self.processor,
            self.signer,
            &self.owner.uri,
            uri,
            self.now,
            ConnectApprovalPhase::Planning,
        )
        .await?;
        let definition = query.entry.map(|entry| entry.definition);
        self.installed
            .lock()
            .unwrap()
            .insert(uri.to_string(), definition.clone());
        Ok(definition)
    }

    async fn fetch_selected(&self, uri: &str) -> ConnectApprovalResult<Option<Definition>> {
        if let Some(cached) = self.selected.lock().unwrap().get(uri).cloned() {
            return Ok(cached);
        }
        let installed = self.fetch_installed(uri).await?;
        let requested = self.requested_definitions.get(uri).cloned();
        let inferred = self.inferred_provider_uris.contains(uri);
        let definition = self
            .select_preparation_definition(uri, installed, requested, inferred)
            .await?;
        {
            let mut selected = self.selected.lock().unwrap();
            if !selected.contains_key(uri) && definition.is_some() {
                self.selected_order.lock().unwrap().push(uri.to_string());
            }
            selected.insert(uri.to_string(), definition.clone());
        }
        Ok(definition)
    }

    async fn select_preparation_definition(
        &self,
        uri: &str,
        installed_definition: Option<Definition>,
        requested_definition: Option<Definition>,
        inferred_provider: bool,
    ) -> ConnectApprovalResult<Option<Definition>> {
        let Some(requested) = requested_definition else {
            let Some(installed) = installed_definition else {
                return Ok(None);
            };
            let authored = copy_authored_definition(&installed);
            let status = get_verified_module_setup_status(
                self.key_manager,
                &self.root_key_id,
                Some(&installed),
                &authored,
            )
            .await?;
            if status != ModuleSetupStatus::Configured {
                return Err(planning_error(
                    ConnectApprovalErrorKind::InstalledDependencyInvalid {
                        module_uri: uri.to_string(),
                        detail: format!(
                            "Installed dependency '{uri}' requires owner repair of its encryption metadata."
                        ),
                    },
                ));
            }
            return Ok(Some(installed));
        };
        let definition = match (inferred_provider, &installed_definition) {
            (true, Some(installed)) => copy_authored_definition(installed),
            _ => requested,
        };
        let status = get_verified_module_setup_status(
            self.key_manager,
            &self.root_key_id,
            installed_definition.as_ref(),
            &definition,
        )
        .await?;
        let override_allowed = !inferred_provider
            && self.approved_module_overrides.contains(uri)
            && is_replaceable_authored_definition_conflict(
                self.key_manager,
                &self.root_key_id,
                installed_definition.as_ref(),
                &definition,
            )
            .await?;
        if status == ModuleSetupStatus::Conflict && !override_allowed {
            return Err(module_conflict_error(
                installed_definition.as_ref(),
                &definition,
                ConnectApprovalPhase::Planning,
            ));
        }
        Ok(Some(definition))
    }

    async fn load_requested_definitions(
        &self,
        root: Definition,
    ) -> ConnectApprovalResult<BTreeMap<String, Definition>> {
        let mut definitions = BTreeMap::new();
        definitions.insert(root.module.clone(), root);
        let mut pending = uses_targets(&definitions);
        while let Some(uri) = pending.pop() {
            if definitions.contains_key(&uri) {
                continue;
            }
            let definition = match self.requested_definitions.get(&uri).cloned() {
                Some(definition) => Some(definition),
                None => self.fetch_installed(&uri).await?,
            };
            let Some(definition) = definition else {
                return Err(planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.clone(),
                    detail: format!("composed module '{uri}' is not installed"),
                }));
            };
            if definition.module != uri {
                return Err(planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.clone(),
                    detail: format!(
                        "lookup for '{uri}' returned definition '{}'",
                        definition.module
                    ),
                }));
            }
            pending.extend(
                definition
                    .uses
                    .iter()
                    .flat_map(|uses| uses.values())
                    .filter(|uri| !definitions.contains_key(*uri))
                    .cloned(),
            );
            definitions.insert(uri, definition);
        }
        Ok(definitions)
    }

    async fn load_selected_definitions(
        &self,
        root: Definition,
    ) -> ConnectApprovalResult<BTreeMap<String, Definition>> {
        let mut definitions = BTreeMap::new();
        definitions.insert(root.module.clone(), root);
        let mut pending = uses_targets(&definitions);
        while let Some(uri) = pending.pop() {
            if definitions.contains_key(&uri) {
                continue;
            }
            let Some(definition) = self.fetch_selected(&uri).await? else {
                return Err(planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.clone(),
                    detail: format!("composed module '{uri}' is not installed"),
                }));
            };
            if definition.module != uri {
                return Err(planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.clone(),
                    detail: format!(
                        "lookup for '{uri}' returned definition '{}'",
                        definition.module
                    ),
                }));
            }
            pending.extend(
                definition
                    .uses
                    .iter()
                    .flat_map(|uses| uses.values())
                    .filter(|uri| !definitions.contains_key(*uri))
                    .cloned(),
            );
            definitions.insert(uri, definition);
        }
        Ok(definitions)
    }

    fn resolve_graph(
        root: Definition,
        definitions: &BTreeMap<String, Definition>,
    ) -> ConnectApprovalResult<ResolvedModuleGraph> {
        let module_uri = root.module.clone();
        let lookup = |uri: &str| definitions.get(uri).cloned();
        resolve_module_graph(root, &lookup, false).map_err(|error| {
            planning_error(ConnectApprovalErrorKind::ModuleGraph {
                module_uri,
                detail: error.to_string(),
            })
        })
    }

    async fn requested_graph(&self, uri: &str) -> ConnectApprovalResult<ResolvedModuleGraph> {
        if let Some(cached) = self.requested_graphs.lock().unwrap().get(uri).cloned() {
            return Ok(cached);
        }
        let root = self
            .requested_definitions
            .get(uri)
            .cloned()
            .ok_or_else(|| {
                planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.to_string(),
                    detail: "requested module definition is missing".to_string(),
                })
            })?;
        let definitions = self.load_requested_definitions(root).await?;
        let root = definitions.get(uri).cloned().ok_or_else(|| {
            planning_error(ConnectApprovalErrorKind::ModuleGraph {
                module_uri: uri.to_string(),
                detail: "requested module definition is missing".to_string(),
            })
        })?;
        let graph = Self::resolve_graph(root, &definitions)?;
        self.requested_graphs
            .lock()
            .unwrap()
            .insert(uri.to_string(), graph.clone());
        Ok(graph)
    }

    async fn load_installed_definitions(
        &self,
        root: Definition,
    ) -> ConnectApprovalResult<BTreeMap<String, Definition>> {
        let mut definitions = BTreeMap::new();
        definitions.insert(root.module.clone(), root);
        let mut pending = uses_targets(&definitions);
        while let Some(uri) = pending.pop() {
            if definitions.contains_key(&uri) {
                continue;
            }
            let Some(definition) = self.fetch_installed(&uri).await? else {
                return Err(planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.clone(),
                    detail: format!("composed module '{uri}' is not installed"),
                }));
            };
            if definition.module != uri {
                return Err(planning_error(ConnectApprovalErrorKind::ModuleGraph {
                    module_uri: uri.clone(),
                    detail: format!(
                        "lookup for '{uri}' returned definition '{}'",
                        definition.module
                    ),
                }));
            }
            pending.extend(
                definition
                    .uses
                    .iter()
                    .flat_map(|uses| uses.values())
                    .filter(|uri| !definitions.contains_key(*uri))
                    .cloned(),
            );
            definitions.insert(uri, definition);
        }
        Ok(definitions)
    }

    async fn installed_graph(
        &self,
        root: Definition,
    ) -> ConnectApprovalResult<ResolvedModuleGraph> {
        let uri = root.module.clone();
        let definitions = self.load_installed_definitions(root).await?;
        let root = definitions.get(&uri).cloned().ok_or_else(|| {
            planning_error(ConnectApprovalErrorKind::ModuleGraph {
                module_uri: uri,
                detail: "installed module definition is missing".to_string(),
            })
        })?;
        Self::resolve_graph(root, &definitions)
    }

    async fn selected_graph(&self, uri: &str) -> ConnectApprovalResult<ResolvedModuleGraph> {
        if let Some(cached) = self.selected_graphs.lock().unwrap().get(uri).cloned() {
            return Ok(cached);
        }
        let definition = self
            .selected
            .lock()
            .unwrap()
            .get(uri)
            .cloned()
            .flatten()
            .ok_or_else(|| {
                planning_error(ConnectApprovalErrorKind::ModuleConflict {
                    module_uri: uri.to_string(),
                    detail: "selected module definition is missing".to_string(),
                })
            })?;
        let definitions = self.load_selected_definitions(definition).await?;
        let root = definitions.get(uri).cloned().ok_or_else(|| {
            planning_error(ConnectApprovalErrorKind::ModuleConflict {
                module_uri: uri.to_string(),
                detail: "selected module definition is missing".to_string(),
            })
        })?;
        let graph = Self::resolve_graph(root, &definitions)?;
        self.selected_graphs
            .lock()
            .unwrap()
            .insert(uri.to_string(), graph.clone());
        Ok(graph)
    }

    async fn validate_requested_module_imports(
        &self,
        permission_requests: &[ConnectPermissionRequest],
    ) -> ConnectApprovalResult<()> {
        for request in permission_requests {
            let uri = &request.module_definition.module;
            if self.inferred_provider_uris.contains(uri) {
                continue;
            }
            let selected = self.fetch_selected(uri).await?.ok_or_else(|| {
                planning_error(ConnectApprovalErrorKind::ModuleConflict {
                    module_uri: uri.clone(),
                    detail: "selected module definition is missing".to_string(),
                })
            })?;
            let selected_graph = self.load_selected_or_cached(uri, selected).await?;
            let requested_graph = self.requested_graph(uri).await?;
            validate_imported_module_contracts(&requested_graph, &selected_graph).map_err(
                |error| {
                    planning_error(ConnectApprovalErrorKind::ImportedContractMismatch {
                        module_uri: uri.clone(),
                        detail: error.to_string(),
                    })
                },
            )?;
        }
        Ok(())
    }

    async fn load_selected_or_cached(
        &self,
        uri: &str,
        definition: Definition,
    ) -> ConnectApprovalResult<ResolvedModuleGraph> {
        if let Some(cached) = self.selected_graphs.lock().unwrap().get(uri).cloned() {
            return Ok(cached);
        }
        let definitions = self.load_selected_definitions(definition).await?;
        let root = definitions.get(uri).cloned().ok_or_else(|| {
            planning_error(ConnectApprovalErrorKind::ModuleConflict {
                module_uri: uri.to_string(),
                detail: "selected module definition is missing".to_string(),
            })
        })?;
        let graph = Self::resolve_graph(root, &definitions)?;
        self.selected_graphs
            .lock()
            .unwrap()
            .insert(uri.to_string(), graph.clone());
        Ok(graph)
    }

    async fn validate_selected_provider_imports(&self) -> ConnectApprovalResult<()> {
        let mut index = 0;
        loop {
            let uri = {
                let order = self.selected_order.lock().unwrap();
                match order.get(index) {
                    Some(uri) => uri.clone(),
                    None => break,
                }
            };
            index += 1;
            let Some(definition) = self.selected.lock().unwrap().get(&uri).cloned().flatten()
            else {
                continue;
            };
            if self.requested_definitions.contains_key(&uri)
                && !self.inferred_provider_uris.contains(&uri)
            {
                continue;
            }
            let installed_definition = self.fetch_installed(&uri).await?;
            let expected_graph = if let Some(installed) = installed_definition {
                self.installed_graph(installed).await?
            } else {
                self.requested_graph(&uri).await?
            };
            let selected_graph = self.load_selected_or_cached(&uri, definition).await?;
            validate_imported_module_contracts(&expected_graph, &selected_graph).map_err(
                |error| {
                    planning_error(ConnectApprovalErrorKind::ImportedContractMismatch {
                        module_uri: uri.clone(),
                        detail: error.to_string(),
                    })
                },
            )?;
        }
        Ok(())
    }

    fn check_role_audience_encryption(graph: &ResolvedModuleGraph) -> ConnectApprovalResult<()> {
        for (path, node) in &graph.nodes_by_declared_path {
            let encrypted = graph
                .definitions_by_uri
                .get(&node.owning_module_uri)
                .and_then(|definition| definition.types.get(&node.type_name))
                .and_then(|module_type| module_type.encryption_required)
                == Some(true);
            if !encrypted {
                continue;
            }
            let role_can_read = node.actions.iter().any(|action| {
                action.resolved_role.is_some() && action.rule.can().contains(&Can::Read)
            });
            if role_can_read {
                return Err(planning_error(
                    ConnectApprovalErrorKind::RoleAudienceEncryption {
                        module_uri: graph.root_module_uri.clone(),
                        module_path: path.clone(),
                    },
                ));
            }
        }
        Ok(())
    }
}

/// Resolves the Connect module preparation plan against the owner's local
/// modules before any delegate is minted or anything is written.
pub(crate) async fn resolve_connect_module_preparation_plan(
    processor: &dyn StoreDwnProcessor,
    signer: &dyn StoreDwnSigner,
    key_manager: &dyn AgentKeyManager,
    owner: &PortableDid,
    permission_requests: &[ConnectPermissionRequest],
    approved_module_overrides: &BTreeSet<String>,
    now: DateTime<Utc>,
) -> ConnectApprovalResult<ConnectModulePreparationPlan> {
    if permission_requests.is_empty() {
        return Ok(ConnectModulePreparationPlan {
            permission_requests: Vec::new(),
            inferred_provider_uris: BTreeSet::new(),
        });
    }
    let used_uris: BTreeSet<String> = permission_requests
        .iter()
        .flat_map(|request| {
            request
                .module_definition
                .uses
                .iter()
                .flat_map(|uses| uses.values())
        })
        .cloned()
        .collect();
    let inferred_provider_uris: BTreeSet<String> = permission_requests
        .iter()
        .filter(|request| {
            request.permission_scopes.is_empty()
                && used_uris.contains(&request.module_definition.module)
        })
        .map(|request| request.module_definition.module.clone())
        .collect();
    let mut requested_definitions: BTreeMap<String, Definition> = BTreeMap::new();
    for request in permission_requests {
        if requested_definitions
            .insert(
                request.module_definition.module.clone(),
                request.module_definition.clone(),
            )
            .is_some()
        {
            return Err(planning_error(
                ConnectApprovalErrorKind::DuplicateModuleUri(
                    request.module_definition.module.clone(),
                ),
            ));
        }
    }
    let resolver = PlanResolver::new(
        processor,
        signer,
        key_manager,
        owner,
        approved_module_overrides,
        &inferred_provider_uris,
        requested_definitions,
        now,
    )?;

    // Resolve every explicitly requested module graph first.
    for request in permission_requests {
        let uri = &request.module_definition.module;
        resolver.requested_graph(uri).await?;
    }
    resolver
        .validate_requested_module_imports(permission_requests)
        .await?;
    resolver.validate_selected_provider_imports().await?;

    let plan_requests: Vec<ConnectPermissionRequest> = permission_requests
        .iter()
        .filter_map(|request| {
            let selected = resolver
                .selected
                .lock()
                .unwrap()
                .get(&request.module_definition.module)
                .cloned()
                .flatten()?;
            Some(ConnectPermissionRequest {
                module_definition: selected,
                permission_scopes: request.permission_scopes.clone(),
            })
        })
        .collect();

    for request in &plan_requests {
        let graph = resolver
            .selected_graph(&request.module_definition.module)
            .await?;
        PlanResolver::check_role_audience_encryption(&graph)?;
    }

    Ok(ConnectModulePreparationPlan {
        permission_requests: plan_requests,
        inferred_provider_uris,
    })
}

/// Groups module requests into dependency levels: every request in a level has
/// its in-batch `uses` targets in an earlier level. A cycle emits the remaining
/// requests as a final level so downstream verification surfaces the conflict.
pub(crate) fn order_permission_requests_by_uses_dependencies(
    permission_requests: &[ConnectPermissionRequest],
) -> Vec<Vec<ConnectPermissionRequest>> {
    let in_batch: BTreeSet<&str> = permission_requests
        .iter()
        .map(|request| request.module_definition.module.as_str())
        .collect();
    let in_batch_dependencies = |request: &ConnectPermissionRequest| -> Vec<String> {
        request
            .module_definition
            .uses
            .iter()
            .flat_map(|uses| uses.values())
            .filter(|uri| {
                *uri != &request.module_definition.module && in_batch.contains(uri.as_str())
            })
            .cloned()
            .collect()
    };
    let mut remaining: Vec<usize> = (0..permission_requests.len()).collect();
    let mut prepared: BTreeSet<String> = BTreeSet::new();
    let mut levels = Vec::new();
    while !remaining.is_empty() {
        let mut level = Vec::new();
        let mut rest = Vec::new();
        for &index in &remaining {
            let request = &permission_requests[index];
            let ready = in_batch_dependencies(request)
                .iter()
                .all(|uri| prepared.contains(uri));
            if ready {
                level.push(index);
            } else {
                rest.push(index);
            }
        }
        if level.is_empty() {
            levels.push(
                remaining
                    .iter()
                    .map(|&index| permission_requests[index].clone())
                    .collect(),
            );
            break;
        }
        for &index in &level {
            prepared.insert(permission_requests[index].module_definition.module.clone());
        }
        levels.push(
            level
                .iter()
                .map(|&index| permission_requests[index].clone())
                .collect(),
        );
        remaining = rest;
    }
    levels
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{x25519_private_jwk, MemoryKeyManager};
    use crate::connect::types::ConnectPermissionRequest;
    use crate::stores::{StoreError, StoreFuture, StoreSigningPayload};
    use dwn_rs_core::auth::Jws;
    use dwn_rs_core::descriptors::modules::ModulesConfigureDescriptor;
    use dwn_rs_core::descriptors::Descriptor;
    use dwn_rs_core::interfaces::messages::modules::{
        Action, ActionRole, ModuleKeyAgreement, Type,
    };
    use dwn_rs_core::permissions::{PermissionScope, RecordsMethod, RecordsScope};
    use dwn_rs_core::replies::modules as module_replies;
    use dwn_rs_core::replies::Status;
    use dwn_rs_core::{Message, Reply, Response};
    use serde_json::{json, Value};
    use ssi_dids_core::Document;

    const OWNER: &str = "did:example:owner";
    const OWNER_ENC: &str = "did:example:owner#enc";
    const MODULE_A: &str = "https://example.com/modules/a";
    const MODULE_B: &str = "https://example.com/modules/b";

    fn at() -> DateTime<Utc> {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    fn keyed(seed: u8) -> ModuleKeyAgreement {
        ModuleKeyAgreement {
            public_key_jwk: x25519_private_jwk([seed; 32]).to_public(),
        }
    }

    fn note_type(encrypted: bool) -> Type {
        Type {
            schema: None,
            data_formats: Some(vec!["application/json".to_string()]),
            encryption_required: encrypted.then_some(true),
        }
    }

    fn definition(module: &str) -> Definition {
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

    fn read_scope(module: &str) -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            module: module.to_string(),
            method: RecordsMethod::Read,
            selector: None,
        })
    }

    fn request(definition: Definition, scopes: Vec<PermissionScope>) -> ConnectPermissionRequest {
        ConnectPermissionRequest {
            module_definition: definition,
            permission_scopes: scopes,
        }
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

    fn owner_root_key_id(owner: &PortableDid) -> String {
        key_agreement_root_key_id_for_document(
            &owner.uri,
            &owner.document,
            AgentIdentityError::module_agreement,
            AgentIdentityError::module_x25519,
        )
        .unwrap()
    }

    struct FakeLocalDwn {
        definitions: BTreeMap<String, Definition>,
    }

    impl FakeLocalDwn {
        fn new(definitions: Vec<Definition>) -> Self {
            Self {
                definitions: definitions
                    .into_iter()
                    .map(|definition| (definition.module.clone(), definition))
                    .collect(),
            }
        }
    }

    impl StoreDwnProcessor for FakeLocalDwn {
        fn process<'a>(
            &'a self,
            _tenant: &'a str,
            message: Value,
            _data: Option<Vec<u8>>,
        ) -> StoreFuture<'a, Result<Response<Reply>, StoreError>> {
            let module = message["descriptor"]["filter"]["module"]
                .as_str()
                .map(str::to_string);
            let definition = module.and_then(|module| self.definitions.get(&module).cloned());
            Box::pin(async move {
                let mut entries = Vec::new();
                if let Some(definition) = definition {
                    let descriptor = ModulesConfigureDescriptor {
                        message_timestamp: at(),
                        definition,
                        permission_grant_id: None,
                    };
                    let entry = serde_json::from_value::<Message<Descriptor>>(json!({
                        "descriptor": serde_json::to_value(&descriptor).unwrap(),
                        "authorization": {"signature": {}},
                    }))
                    .unwrap();
                    entries.push(entry);
                }
                Ok(Response::new(
                    Status::new(200, "OK"),
                    Reply::ModulesQuery(Box::new(module_replies::Query {
                        entries: Some(entries),
                    })),
                ))
            })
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

    async fn plan(
        local: &FakeLocalDwn,
        key_manager: &MemoryKeyManager,
        requests: &[ConnectPermissionRequest],
        overrides: &[&str],
    ) -> ConnectApprovalResult<ConnectModulePreparationPlan> {
        let overrides: BTreeSet<String> = overrides.iter().map(|uri| uri.to_string()).collect();
        resolve_connect_module_preparation_plan(
            local,
            &FakeSigner,
            key_manager,
            &owner(),
            requests,
            &overrides,
            at(),
        )
        .await
    }

    #[tokio::test]
    async fn plan_definition_conflict_needs_override_and_override_accepts() {
        // Covers: ENBOX-CONNECT-004
        let installed = definition(MODULE_A);
        let mut changed = definition(MODULE_A);
        changed.types.insert("extra".to_string(), note_type(false));
        changed
            .structure
            .insert("extra".to_string(), RuleSet::default());
        let local = FakeLocalDwn::new(vec![installed]);
        let key_manager = key_manager().await;
        let requests = vec![request(changed.clone(), vec![read_scope(MODULE_A)])];

        let error = plan(&local, &key_manager, &requests, &[])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "module_conflict");
        assert_eq!(error.phase(), ConnectApprovalPhase::Planning);

        let accepted = plan(&local, &key_manager, &requests, &[MODULE_A])
            .await
            .expect("owner override replaces the definition");
        assert_eq!(accepted.permission_requests.len(), 1);
        assert_eq!(accepted.permission_requests[0].module_definition, changed);
    }

    #[tokio::test]
    async fn plan_override_never_permits_foreign_keys() {
        // Covers: ENBOX-CONNECT-004
        let mut installed = definition(MODULE_A);
        installed.types.insert("note".to_string(), note_type(true));
        installed.key_agreement = Some(keyed(99)); // not owner-derived
        installed.structure.get_mut("note").unwrap().key_agreement = Some(keyed(99));
        let mut changed = definition(MODULE_A);
        changed.types.insert("note".to_string(), note_type(true));

        let local = FakeLocalDwn::new(vec![installed]);
        let key_manager = key_manager().await;
        let requests = vec![request(changed, vec![read_scope(MODULE_A)])];
        let error = plan(&local, &key_manager, &requests, &[MODULE_A])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "installed_key_conflict");
    }

    #[tokio::test]
    async fn plan_accepts_owner_derived_keys_with_override() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let root_key_id = owner_root_key_id(&owner());
        let root_public = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec!["modulePath".to_string(), MODULE_A.to_string()],
            )
            .await
            .unwrap();
        let note_public = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec![
                    "modulePath".to_string(),
                    MODULE_A.to_string(),
                    "note".to_string(),
                ],
            )
            .await
            .unwrap();
        let mut installed = definition(MODULE_A);
        installed.types.insert("note".to_string(), note_type(true));
        installed.key_agreement = Some(ModuleKeyAgreement {
            public_key_jwk: root_public,
        });
        installed.structure.get_mut("note").unwrap().key_agreement = Some(ModuleKeyAgreement {
            public_key_jwk: note_public,
        });
        let mut changed = definition(MODULE_A);
        changed.types.insert("note".to_string(), note_type(true));
        changed.types.insert("second".to_string(), note_type(false));
        changed
            .structure
            .insert("second".to_string(), RuleSet::default());

        let local = FakeLocalDwn::new(vec![installed]);
        let requests = vec![request(changed, vec![read_scope(MODULE_A)])];
        let accepted = plan(&local, &key_manager, &requests, &[MODULE_A])
            .await
            .expect("owner-derived keys allow the override");
        assert_eq!(accepted.permission_requests.len(), 1);
    }

    #[tokio::test]
    async fn plan_inferred_provider_keeps_the_installed_definition() {
        // Covers: ENBOX-CONNECT-004
        // Installed A differs from the packaged A; B uses A and A is requested
        // with zero scopes, so A is an inferred provider whose install wins.
        let mut packaged_a = definition(MODULE_A);
        packaged_a
            .types
            .insert("packaged".to_string(), note_type(false));
        let mut installed_a = definition(MODULE_A);
        installed_a
            .types
            .insert("installed".to_string(), note_type(false));
        installed_a
            .structure
            .insert("installed".to_string(), RuleSet::default());
        let mut b = definition(MODULE_B);
        b.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));

        let local = FakeLocalDwn::new(vec![installed_a.clone()]);
        let key_manager = key_manager().await;
        let requests = vec![
            request(b, vec![read_scope(MODULE_B)]),
            request(packaged_a, vec![]),
        ];
        let accepted = plan(&local, &key_manager, &requests, &[])
            .await
            .expect("inferred provider uses installed definition");
        let selected_a = accepted
            .permission_requests
            .iter()
            .find(|request| request.module_definition.module == MODULE_A)
            .expect("inferred provider present");
        assert_eq!(selected_a.module_definition, installed_a);
        assert!(accepted.inferred_provider_uris.contains(MODULE_A));
    }

    fn role_definition(module: &str, encrypted: bool, role_action_read: bool) -> Definition {
        let mut definition = definition(module);
        if encrypted {
            definition.types.insert("note".to_string(), note_type(true));
        }
        definition
            .types
            .insert("member".to_string(), note_type(false));
        definition.structure.insert(
            "member".to_string(),
            RuleSet {
                role: Some(true),
                ..Default::default()
            },
        );
        definition.structure.get_mut("note").unwrap().actions = vec![Action::Role(ActionRole {
            role: "member".to_string(),
            can: if role_action_read {
                vec![Can::Read]
            } else {
                vec![Can::Create]
            },
        })];
        definition
    }

    #[tokio::test]
    async fn plan_refuses_encrypted_path_with_local_role_read() {
        // Covers: ENBOX-CONNECT-004
        let local = FakeLocalDwn::new(vec![]);
        let key_manager = key_manager().await;
        let requests = vec![request(
            role_definition(MODULE_A, true, true),
            vec![read_scope(MODULE_A)],
        )];
        let error = plan(&local, &key_manager, &requests, &[])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "role_audience_encryption_unsupported");
        assert_eq!(error.phase(), ConnectApprovalPhase::Planning);
    }

    #[tokio::test]
    async fn plan_refuses_encrypted_path_with_cross_module_role_installed_out_of_batch() {
        // Covers: ENBOX-CONNECT-004
        let key_manager = key_manager().await;
        let root_key_id = owner_root_key_id(&owner());
        let root_public = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec!["modulePath".to_string(), MODULE_A.to_string()],
            )
            .await
            .unwrap();
        let member_public = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec![
                    "modulePath".to_string(),
                    MODULE_A.to_string(),
                    "member".to_string(),
                ],
            )
            .await
            .unwrap();
        let note_public = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec![
                    "modulePath".to_string(),
                    MODULE_A.to_string(),
                    "note".to_string(),
                ],
            )
            .await
            .unwrap();
        let mut role_provider = definition(MODULE_A);
        role_provider
            .types
            .insert("member".to_string(), note_type(false));
        role_provider.key_agreement = Some(ModuleKeyAgreement {
            public_key_jwk: root_public,
        });
        role_provider
            .structure
            .get_mut("note")
            .unwrap()
            .key_agreement = Some(ModuleKeyAgreement {
            public_key_jwk: note_public,
        });
        role_provider.structure.insert(
            "member".to_string(),
            RuleSet {
                role: Some(true),
                key_agreement: Some(ModuleKeyAgreement {
                    public_key_jwk: member_public,
                }),
                ..Default::default()
            },
        );
        let mut consumer = definition(MODULE_B);
        consumer.types.insert("note".to_string(), note_type(true));
        consumer.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
        consumer.structure.get_mut("note").unwrap().actions = vec![Action::Role(ActionRole {
            role: "a:member".to_string(),
            can: vec![Can::Read],
        })];

        let local = FakeLocalDwn::new(vec![role_provider]);
        let requests = vec![request(consumer, vec![read_scope(MODULE_B)])];
        let error = plan(&local, &key_manager, &requests, &[])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "role_audience_encryption_unsupported");
    }

    #[tokio::test]
    async fn plan_accepts_plaintext_role_module_and_encrypted_write_only_role() {
        // Covers: ENBOX-CONNECT-007
        let local = FakeLocalDwn::new(vec![]);
        let key_manager = key_manager().await;
        let plaintext = role_definition(MODULE_A, false, true);
        let accepted = plan(
            &local,
            &key_manager,
            &[request(plaintext, vec![read_scope(MODULE_A)])],
            &[],
        )
        .await
        .expect("plaintext role module is accepted");
        assert_eq!(accepted.permission_requests.len(), 1);

        let write_only = role_definition(MODULE_B, true, false);
        let accepted = plan(
            &local,
            &key_manager,
            &[request(write_only, vec![read_scope(MODULE_B)])],
            &[],
        )
        .await
        .expect("encrypted role that only writes is accepted");
        assert_eq!(accepted.permission_requests.len(), 1);
    }

    #[tokio::test]
    async fn installed_dependency_with_missing_keys_is_refused() {
        // Covers: ENBOX-CONNECT-004
        let mut installed_a = definition(MODULE_A);
        installed_a
            .types
            .insert("member".to_string(), note_type(false));
        installed_a.structure.insert(
            "member".to_string(),
            RuleSet {
                role: Some(true),
                ..Default::default()
            },
        );
        // Role module installed before owner keys existed: missing keys.
        let mut b = definition(MODULE_B);
        b.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
        let local = FakeLocalDwn::new(vec![installed_a]);
        let key_manager = key_manager().await;
        let requests = vec![request(b, vec![read_scope(MODULE_B)])];
        let error = plan(&local, &key_manager, &requests, &[])
            .await
            .unwrap_err();
        assert_eq!(error.code(), "installed_dependency_invalid");
    }

    #[test]
    fn uses_dependency_levels_prepare_dependencies_first() {
        // Covers: ENBOX-CONNECT-004
        let mut b = definition(MODULE_B);
        b.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
        let requests = vec![
            request(b, vec![read_scope(MODULE_B)]),
            request(definition(MODULE_A), vec![read_scope(MODULE_A)]),
        ];
        let levels = order_permission_requests_by_uses_dependencies(&requests);
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0][0].module_definition.module, MODULE_A);
        assert_eq!(levels[1][0].module_definition.module, MODULE_B);

        // A cycle emits the remaining requests together instead of looping.
        let mut a = definition(MODULE_A);
        a.uses = Some(BTreeMap::from([("b".to_string(), MODULE_B.to_string())]));
        let mut b = definition(MODULE_B);
        b.uses = Some(BTreeMap::from([("a".to_string(), MODULE_A.to_string())]));
        let cyclic = vec![
            request(a, vec![read_scope(MODULE_A)]),
            request(b, vec![read_scope(MODULE_B)]),
        ];
        let levels = order_permission_requests_by_uses_dependencies(&cyclic);
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0].len(), 2);
    }
}

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as JsonValue;

use serde::{Deserialize, Serialize};
use serde_json::Number;
use serde_with::skip_serializing_none;
use ssi_jwk::JWK;
use thiserror::Error;
use url::Url;

use crate::encryption::ENCRYPTION_CONTROL_ROOT_PATH;
use crate::errors::{DwnError, DwnErrorCode};

pub mod graph;

/// Upper bound on `$recordLimit.max`, matching the TypeScript `DwnConstant.maxRecordLimit`.
const MAX_RECORD_LIMIT: u64 = 1_000;

/// Upper bound on declared and resolved physical record nesting depth.
pub const MAX_RECORD_NESTING_DEPTH: usize = 10;

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Type {
    pub schema: Option<String>,
    #[serde(rename = "dataFormats")]
    pub data_formats: Option<Vec<String>>,
    #[serde(rename = "encryptionRequired")]
    pub encryption_required: Option<bool>,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Default, Clone)]
pub struct Definition {
    pub module: String,
    pub published: bool,
    pub uses: Option<BTreeMap<String, String>>,
    #[serde(rename = "$keyAgreement")]
    pub key_agreement: Option<ModuleKeyAgreement>,
    pub types: BTreeMap<String, Type>,
    pub structure: BTreeMap<String, RuleSet>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub enum Who {
    #[serde(rename = "anyone")]
    Anyone,
    #[serde(rename = "author")]
    Author,
    #[serde(rename = "recipient")]
    Recipient,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub enum Can {
    #[serde(rename = "co-delete")]
    CoDelete,
    #[serde(rename = "co-prune")]
    CoPrune,
    #[serde(rename = "co-update")]
    CoUpdate,
    #[serde(rename = "create")]
    Create,
    #[serde(rename = "delete")]
    Delete,
    #[serde(rename = "prune")]
    Prune,
    #[serde(rename = "read")]
    Read,
    #[serde(rename = "update")]
    Update,
    #[serde(rename = "subscribe")]
    Subscribe,
    #[serde(rename = "query")]
    Query,
    #[serde(rename = "squash")]
    Squash,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
#[skip_serializing_none]
pub struct ActionWho {
    pub who: Who,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
    pub can: Vec<Can>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct ActionRole {
    pub role: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub can: Vec<Can>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[skip_serializing_none]
#[serde(untagged)]
pub enum Action {
    Who(ActionWho),
    Role(ActionRole),
}

impl Action {
    /// The actions this rule grants, regardless of actor or role selector.
    pub fn can(&self) -> &[Can] {
        match self {
            Self::Who(action) => &action.can,
            Self::Role(action) => &action.can,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
#[skip_serializing_none]
pub struct ModuleKeyAgreement {
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: JWK,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Size {
    pub min: Option<u64>,
    pub max: Option<u64>,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Default, Debug, PartialEq, Clone)]
pub struct RuleSet {
    #[serde(rename = "$keyAgreement")]
    pub key_agreement: Option<ModuleKeyAgreement>,
    #[serde(rename = "$actions", default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
    #[serde(rename = "$role")]
    pub role: Option<bool>,
    #[serde(rename = "$ref")]
    pub reference: Option<String>,
    #[serde(rename = "$size")]
    pub size: Option<Size>,
    #[serde(rename = "$tags")]
    pub tags: Option<Tags>,
    #[serde(rename = "$recordLimit")]
    pub record_limit: Option<RecordLimit>,
    #[serde(rename = "$immutable")]
    pub immutable: Option<bool>,
    #[serde(rename = "$delivery")]
    pub delivery: Option<String>,
    #[serde(rename = "$squash")]
    pub squash: Option<bool>,
    #[serde(flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RuleSet>,
}

impl RuleSet {
    /// The actions an initial write at this path seeks. A rule set that names
    /// `squash` makes it exclusive; `create` is a fallback only when no rule
    /// names `squash`, so an ordinary create-only writer cannot craft a squash
    /// against a path that declares one.
    pub fn initial_write_actions(&self, squash: bool) -> Vec<Can> {
        if !squash {
            return vec![Can::Create];
        }
        let declares_squash = self.actions.iter().any(|action| match action {
            Action::Who(action) => action.can.contains(&Can::Squash),
            Action::Role(action) => action.can.contains(&Can::Squash),
        });
        if declares_squash {
            vec![Can::Squash]
        } else {
            vec![Can::Squash, Can::Create]
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct RecordLimit {
    pub max: u64,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct Tags {
    #[serde(
        rename = "$requiredTags",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub required_tags: Vec<String>,
    #[serde(rename = "$allowUndefinedTags")]
    pub allow_undefined_tags: Option<bool>,
    #[serde(flatten)]
    pub tags: BTreeMap<String, ProvidedTags>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub enum TagType {
    #[serde(rename = "string")]
    String,
    #[serde(rename = "number")]
    Number,
    #[serde(rename = "integer")]
    Integer,
    #[serde(rename = "boolean")]
    Boolean,
    #[serde(rename = "array")]
    Array,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub enum ItemType {
    #[serde(rename = "string")]
    String,
    #[serde(rename = "number")]
    Number,
    #[serde(rename = "integer")]
    Integer,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(untagged)]
pub enum TagValue {
    String(String),
    Number(Number),
    Boolean(bool),
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct ProvidedTags {
    #[serde(rename = "type")]
    pub tag_type: TagType,
    pub items: Option<TagItems>,
    pub contains: Option<TagContains>,
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<TagValue>,
    #[serde(rename = "maxLength")]
    pub max_length: Option<usize>,
    #[serde(rename = "minLength")]
    pub min_length: Option<usize>,
    pub minimum: Option<usize>,
    pub maximum: Option<usize>,
    #[serde(rename = "exclusiveMinimum")]
    pub exclusive_minimum: Option<usize>,
    #[serde(rename = "exclusiveMaximum")]
    pub exclusive_maximum: Option<usize>,
    #[serde(rename = "minItems")]
    pub min_items: Option<usize>,
    #[serde(rename = "maxItems")]
    pub max_items: Option<usize>,
    #[serde(rename = "uniqueItems")]
    pub unique_items: Option<bool>,
    #[serde(rename = "minContains")]
    pub min_contains: Option<usize>,
    #[serde(rename = "maxContains")]
    pub max_contains: Option<usize>,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct TagItems {
    #[serde(rename = "type")]
    pub tag_type: ItemType,
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<TagValue>,
    pub minimum: Option<usize>,
    pub maximum: Option<usize>,
    #[serde(rename = "exclusiveMinimum")]
    pub exclusive_minimum: Option<usize>,
    #[serde(rename = "exclusiveMaximum")]
    pub exclusive_maximum: Option<usize>,
    #[serde(rename = "minLength")]
    pub min_length: Option<usize>,
    #[serde(rename = "maxLength")]
    pub max_length: Option<usize>,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct TagContains {
    #[serde(rename = "type")]
    pub tag_type: ItemType,
    #[serde(rename = "enum", default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<TagValue>,
    pub minimum: Option<usize>,
    pub maximum: Option<usize>,
    #[serde(rename = "exclusiveMinimum")]
    pub exclusive_minimum: Option<usize>,
    #[serde(rename = "exclusiveMaximum")]
    pub exclusive_maximum: Option<usize>,
    #[serde(rename = "minLength")]
    pub min_length: Option<usize>,
    #[serde(rename = "maxLength")]
    pub max_length: Option<usize>,
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("{code}: {message}")]
pub struct ModuleDefinitionError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossModuleRef<'a> {
    pub alias: &'a str,
    pub module_path: &'a str,
}

pub fn validate_definition(definition: &Definition) -> Result<(), ModuleDefinitionError> {
    validate_definition_with_options(definition, true)
}

pub fn validate_definition_with_options(
    definition: &Definition,
    require_key_agreement: bool,
) -> Result<(), ModuleDefinitionError> {
    validate_normalized_module_url(&definition.module)?;

    for (type_name, module_type) in &definition.types {
        if let Some(schema) = &module_type.schema {
            validate_normalized_schema_url(schema).map_err(|_| {
                module_error(
                    "UrlSchemaNotNormalized",
                    format!("Schema URI {schema} for type {type_name} must be normalized."),
                )
            })?;
        }
    }

    if let Some(uses) = &definition.uses {
        validate_uses(uses, &definition.module)?;
    }

    validate_structure(definition, require_key_agreement)
}

impl Definition {
    /// The rule set governing a slash-joined module path. `structure` is
    /// keyed by root segment; nesting lives under each rule set's `rules`.
    pub fn rule_at(&self, module_path: &str) -> Option<&RuleSet> {
        rule_set_at_path(module_path, &self.structure)
    }

    /// Whether any declared type requires encryption.
    pub fn requires_encryption(&self) -> bool {
        self.types
            .values()
            .any(|module_type| module_type.encryption_required == Some(true))
    }

    /// Whether the module needs owner-derived key agreement: an encrypted
    /// type or any role rule set.
    pub fn requires_key_agreement(&self) -> bool {
        self.requires_encryption() || self.structure.values().any(rule_set_has_role)
    }

    /// Whether any rule set carries injected key agreement.
    pub fn has_encryption(&self) -> bool {
        self.structure.values().any(rule_set_has_encryption)
    }

    /// Whether any path admits a multi-party reader: a role record, or an
    /// author/recipient read rule that does not pin its own context.
    pub fn allows_multi_party(&self) -> bool {
        self.structure
            .values()
            .any(|rule_set| rule_set_allows_multi_party(rule_set, None))
    }

    /// The referenced position for a record written exactly at a `$ref`
    /// attachment root. Deeper paths belong to the composing module and
    /// yield `None`.
    pub fn ref_position(&self, module_path: &str) -> Option<CrossModuleRef<'_>> {
        let mut segments = module_path.split('/');
        let root_segment = segments.next().unwrap_or_default();
        if segments.next().is_some() {
            return None;
        }
        let reference = self
            .structure
            .get(root_segment)
            .and_then(|rule_set| rule_set.reference.as_deref())?;
        parse_cross_module_ref(reference)
    }
}

pub fn get_rule_set_at_path<'a>(
    module_path: &str,
    structure: &'a BTreeMap<String, RuleSet>,
) -> Option<&'a RuleSet> {
    rule_set_at_path(module_path, structure)
}

fn rule_set_has_role(rule_set: &RuleSet) -> bool {
    rule_set.role == Some(true)
        || rule_set
            .rules
            .iter()
            .any(|(name, child)| !name.starts_with('$') && rule_set_has_role(child))
}

fn rule_set_has_encryption(rule_set: &RuleSet) -> bool {
    rule_set.key_agreement.is_some() || rule_set.rules.values().any(rule_set_has_encryption)
}

fn rule_set_allows_multi_party(rule_set: &RuleSet, current_path: Option<&str>) -> bool {
    if rule_set.role == Some(true) {
        return true;
    }
    if rule_set.actions.iter().any(|action| match action {
        Action::Who(action) => {
            matches!(action.who, Who::Author | Who::Recipient)
                && action.can.contains(&Can::Read)
                && (current_path.is_none() || action.of.is_some())
        }
        Action::Role(_) => false,
    }) {
        return true;
    }
    rule_set
        .rules
        .iter()
        .any(|(path, child)| rule_set_allows_multi_party(child, Some(path.as_str())))
}

fn rule_set_at_path<'a>(
    module_path: &str,
    structure: &'a BTreeMap<String, RuleSet>,
) -> Option<&'a RuleSet> {
    let mut current = structure;
    let mut rule_set = None;
    for segment in module_path.split('/').filter(|segment| !segment.is_empty()) {
        let next = current.get(segment)?;
        rule_set = Some(next);
        current = &next.rules;
    }
    rule_set
}

/// Whether two module definitions carry the same authored policy, ignoring
/// runtime-injected `$keyAgreement` metadata. Comparison only; schema
/// validation stays strict and independent. Legacy `$encryption` needs no
/// handling here: typed parsing and the strict schemas already reject it.
pub fn authored_definitions_equal(left: &Definition, right: &Definition) -> bool {
    stripped_definition(left) == stripped_definition(right)
}

fn stripped_definition(definition: &Definition) -> Definition {
    let mut clone = definition.clone();
    clone.key_agreement = None;
    strip_rule_sets(&mut clone.structure);
    clone
}

fn strip_rule_sets(rules: &mut BTreeMap<String, RuleSet>) {
    for rule_set in rules.values_mut() {
        rule_set.key_agreement = None;
        strip_rule_sets(&mut rule_set.rules);
    }
}

pub fn parse_cross_module_ref(value: &str) -> Option<CrossModuleRef<'_>> {
    let (alias, module_path) = value.split_once(':')?;
    if alias.is_empty() || module_path.is_empty() || module_path.contains(':') {
        return None;
    }
    Some(CrossModuleRef { alias, module_path })
}

fn validate_uses(
    uses: &BTreeMap<String, String>,
    own_module_uri: &str,
) -> Result<(), ModuleDefinitionError> {
    let mut target_uris = BTreeSet::new();
    for (alias, module_uri) in uses {
        if !is_valid_uses_alias(alias) {
            return Err(module_error(
                "ModulesConfigureInvalidUsesAlias",
                format!("invalid 'uses' alias '{alias}'"),
            ));
        }

        validate_normalized_module_url(module_uri).map_err(|_| {
            module_error(
                "ModulesConfigureInvalidUsesModuleUrl",
                format!(
                    "invalid 'uses' module URL for alias '{alias}': '{module_uri}' is not a valid normalized module URL."
                ),
            )
        })?;

        if module_uri == own_module_uri {
            return Err(module_error(
                "ModulesConfigureInvalidUsesSelfReference",
                format!(
                    "'uses' alias '{alias}' references the module's own URI '{own_module_uri}'."
                ),
            ));
        }

        if !target_uris.insert(module_uri.as_str()) {
            return Err(module_error(
                "ModulesConfigureDuplicateUsesModule",
                format!("multiple aliases reference module '{module_uri}'; use one alias per module URI"),
            ));
        }
    }
    Ok(())
}

fn validate_structure(
    definition: &Definition,
    require_key_agreement: bool,
) -> Result<(), ModuleDefinitionError> {
    if require_key_agreement
        && definition.requires_encryption()
        && definition.key_agreement.is_none()
    {
        return Err(module_error(
            "ModulesConfigureMissingTopLevelKeyAgreement",
            format!(
                "Module '{}' declares encrypted types but has no top-level $keyAgreement.",
                definition.module
            ),
        ));
    }

    let record_types = definition.types.keys().cloned().collect::<Vec<_>>();
    let mut roles = Vec::new();
    fetch_role_paths("", &definition.structure, &mut roles)?;
    validate_structure_depth(&definition.structure, 0)?;
    validate_ref_type_collisions(definition)?;

    validate_rule_map(
        "",
        &definition.structure,
        &record_types,
        &roles,
        definition.uses.as_ref(),
        &definition.types,
        &definition.structure,
        require_key_agreement,
    )
}

/// Rejects any declared record path deeper than the nesting cap.
fn validate_structure_depth(
    rules: &BTreeMap<String, RuleSet>,
    depth: usize,
) -> Result<(), ModuleDefinitionError> {
    for (record_type, rule_set) in rules {
        if record_type.starts_with('$') {
            continue;
        }
        let child_depth = depth + 1;
        if child_depth > MAX_RECORD_NESTING_DEPTH {
            return Err(module_error(
                "ModulesConfigureRecordNestingDepthExceeded",
                format!("record nesting depth exceeded {MAX_RECORD_NESTING_DEPTH} levels."),
            ));
        }
        validate_structure_depth(&rule_set.rules, child_depth)?;
    }
    Ok(())
}

/// An attachment name may not also be a declared type unless some local record
/// node uses it, so a `$ref` node never silently rebinds a local type.
fn validate_ref_type_collisions(definition: &Definition) -> Result<(), ModuleDefinitionError> {
    let mut local_type_names = BTreeSet::new();
    collect_local_type_names(&definition.structure, &mut local_type_names);
    for (name, rule_set) in &definition.structure {
        if rule_set.reference.is_some()
            && definition.types.contains_key(name)
            && !local_type_names.contains(name)
        {
            return Err(module_error(
                "ModulesConfigureInvalidRefTypeCollision",
                format!(
                    "attachment '{name}' cannot declare a local type unless a local record node also uses that type"
                ),
            ));
        }
    }
    Ok(())
}

fn collect_local_type_names(rules: &BTreeMap<String, RuleSet>, names: &mut BTreeSet<String>) {
    for (name, rule_set) in rules {
        if name.starts_with('$') {
            continue;
        }
        if rule_set.reference.is_none() {
            names.insert(name.clone());
        }
        collect_local_type_names(&rule_set.rules, names);
    }
}

fn fetch_role_paths(
    module_path: &str,
    rules: &BTreeMap<String, RuleSet>,
    roles: &mut Vec<String>,
) -> Result<(), ModuleDefinitionError> {
    for (record_type, rule_set) in rules {
        let child_path = child_module_path(module_path, record_type);
        if rule_set.role == Some(true) {
            roles.push(child_path);
        } else {
            fetch_role_paths(&child_path, &rule_set.rules, roles)?;
        }
    }

    Ok(())
}

fn validate_rule_map(
    module_path: &str,
    rules: &BTreeMap<String, RuleSet>,
    record_types: &[String],
    roles: &[String],
    uses: Option<&BTreeMap<String, String>>,
    types: &BTreeMap<String, Type>,
    root_structure: &BTreeMap<String, RuleSet>,
    require_key_agreement: bool,
) -> Result<(), ModuleDefinitionError> {
    for (record_type, rule_set) in rules {
        if record_type.starts_with('$') {
            return Err(module_error(
                "ModulesConfigureInvalidRuleSetDirective",
                format!(
                    "Rule set at module path '{module_path}' contains unknown directive '{record_type}'."
                ),
            ));
        }
        if rule_set.reference.is_none()
            && !record_types
                .iter()
                .any(|candidate| candidate == record_type)
        {
            return Err(module_error(
                "ModulesConfigureInvalidRuleSetRecordType",
                format!(
                    "Rule set {record_type} is not declared as an allowed type in the module definition."
                ),
            ));
        }

        let child_path = child_module_path(module_path, record_type);
        validate_rule_set(
            &child_path,
            rule_set,
            roles,
            uses,
            types,
            root_structure,
            require_key_agreement,
        )?;
        validate_rule_map(
            &child_path,
            &rule_set.rules,
            record_types,
            roles,
            uses,
            types,
            root_structure,
            require_key_agreement,
        )?;
    }

    Ok(())
}

fn validate_rule_set(
    module_path: &str,
    rule_set: &RuleSet,
    roles: &[String],
    uses: Option<&BTreeMap<String, String>>,
    types: &BTreeMap<String, Type>,
    root_structure: &BTreeMap<String, RuleSet>,
    require_key_agreement: bool,
) -> Result<(), ModuleDefinitionError> {
    if rule_set.reference.is_some() {
        if module_path.contains('/') {
            return Err(module_error(
                "ModulesConfigureInvalidRefNotAtRoot",
                format!(
                    "'$ref' at module path '{module_path}' is not allowed: '$ref' nodes are only supported at the root level of the structure."
                ),
            ));
        }
        validate_ref_node(module_path, rule_set, uses)?;
    }

    if let Some(delivery) = &rule_set.delivery {
        if delivery != "direct" && delivery != "subscribe" {
            return Err(module_error(
                "ModulesConfigureInvalidDelivery",
                format!(
                    "Invalid $delivery value '{delivery}' at module path '{module_path}': must be 'direct' or 'subscribe'."
                ),
            ));
        }
    }

    if let Some(size) = &rule_set.size {
        let min = size.min.unwrap_or(0);
        if let Some(max) = size.max {
            if max < min {
                return Err(module_error(
                    "ModulesConfigureInvalidSize",
                    format!(
                        "Invalid size range found: max limit {max} less than min limit {min} at module path '{module_path}'"
                    ),
                ));
            }
        }
    }

    if let Some(record_limit) = &rule_set.record_limit {
        if record_limit.max < 1 {
            return Err(module_error(
                "ModulesConfigureInvalidRecordLimit",
                format!("Invalid $recordLimit at module path '{module_path}': max must be >= 1."),
            ));
        }
        if record_limit.max > MAX_RECORD_LIMIT {
            return Err(module_error(
                "ModulesConfigureInvalidRecordLimit",
                format!(
                    "Invalid $recordLimit at module path '{module_path}': max must be <= {MAX_RECORD_LIMIT}."
                ),
            ));
        }
        if rule_set.role == Some(true) {
            return Err(module_error(
                "ModulesConfigureInvalidRoleRecordLimit",
                format!(
                    "'$recordLimit' cannot be used on role path '{module_path}'; hidden role assignments would remain authorization capabilities."
                ),
            ));
        }
    }

    validate_actions(module_path, &rule_set.actions, roles, uses, root_structure)?;
    validate_role_record_issuance(module_path, rule_set)?;
    validate_encrypted_path(
        module_path,
        rule_set,
        types,
        root_structure,
        require_key_agreement,
    )?;

    Ok(())
}

/// Whether the rule set at `module_path` sits under a root `$ref` attachment,
/// whose local declarations defer to graph resolution.
fn path_starts_at_reference(module_path: &str, root_structure: &BTreeMap<String, RuleSet>) -> bool {
    module_path
        .split('/')
        .next()
        .and_then(|root| root_structure.get(root))
        .is_some_and(|rule_set| rule_set.reference.is_some())
}

/// Rejects invalid encrypted-reader configurations for a path whose type
/// requires encryption, and rejects role-record paths that resolve to an
/// encrypted type. Role references were already resolved against the local
/// role list by [`validate_actions`]; cross-module aliases by `uses`.
fn validate_encrypted_path(
    module_path: &str,
    rule_set: &RuleSet,
    types: &BTreeMap<String, Type>,
    root_structure: &BTreeMap<String, RuleSet>,
    require_key_agreement: bool,
) -> Result<(), ModuleDefinitionError> {
    if module_path.is_empty() || rule_set.reference.is_some() {
        return Ok(());
    }
    let type_name = module_path.split('/').next_back().unwrap_or_default();
    let path_encrypted = types
        .get(type_name)
        .and_then(|module_type| module_type.encryption_required)
        == Some(true);

    if rule_set.role == Some(true) && path_encrypted {
        return Err(module_error(
            "ModulesConfigureInvalidEncryptedRoleType",
            format!(
                "Role path '{module_path}' resolves to encrypted type '{type_name}'; role records cannot be encrypted."
            ),
        ));
    }

    if !path_encrypted {
        return Ok(());
    }

    if require_key_agreement && rule_set.key_agreement.is_none() {
        return Err(module_error(
            "ModulesConfigureMissingEncryptedPathKeyAgreement",
            format!("Encrypted module path '{module_path}' has no $keyAgreement."),
        ));
    }

    let anyone_can_read = rule_set.actions.iter().any(|action| {
        matches!(action, Action::Who(who) if who.who == Who::Anyone && who.can.contains(&Can::Read))
    });
    if anyone_can_read {
        return Err(module_error(
            "ModulesConfigureInvalidEncryptedAnyoneRead",
            format!(
                "Encrypted module path '{module_path}' allows {{ who: 'anyone', can: ['read'] }}."
            ),
        ));
    }

    for action in &rule_set.actions {
        let Action::Role(role) = action else {
            continue;
        };
        if !role.can.contains(&Can::Read) {
            continue;
        }
        // Composed and attached paths defer role key resolution to the graph.
        if !require_key_agreement
            || parse_cross_module_ref(&role.role).is_some()
            || path_starts_at_reference(module_path, root_structure)
            || path_starts_at_reference(&role.role, root_structure)
        {
            continue;
        }
        let role_keyed = get_rule_set_at_path(&role.role, root_structure)
            .and_then(|role_rule_set| role_rule_set.key_agreement.as_ref())
            .is_some();
        if !role_keyed {
            return Err(module_error(
                "ModulesConfigureInvalidEncryptedRoleMissingKeyAgreement",
                format!(
                    "Encrypted module path '{module_path}' references role '{}' with no $keyAgreement.",
                    role.role
                ),
            ));
        }
    }

    Ok(())
}

fn validate_ref_node(
    module_path: &str,
    rule_set: &RuleSet,
    uses: Option<&BTreeMap<String, String>>,
) -> Result<(), ModuleDefinitionError> {
    let reference = rule_set.reference.as_deref().unwrap_or_default();
    let parsed = parse_cross_module_ref(reference).ok_or_else(|| {
        module_error(
            "ModulesConfigureInvalidRefAlias",
            format!(
                "'$ref' value '{reference}' at module path '{module_path}' must be in 'alias:typePath' format."
            ),
        )
    })?;

    if uses.and_then(|uses| uses.get(parsed.alias)).is_none() {
        return Err(module_error(
            "ModulesConfigureInvalidRefAlias",
            format!(
                "'$ref' alias '{}' at module path '{}' does not exist in the 'uses' map.",
                parsed.alias, module_path
            ),
        ));
    }

    if rule_set.role.is_some()
        || rule_set.size.is_some()
        || rule_set.tags.is_some()
        || rule_set.key_agreement.is_some()
        || rule_set.record_limit.is_some()
        || rule_set.immutable.is_some()
        || rule_set.delivery.is_some()
        || rule_set.squash.is_some()
    {
        return Err(module_error(
            "ModulesConfigureInvalidRefNodeHasDirectives",
            format!("'$ref' node at module path '{module_path}' must not have directives."),
        ));
    }

    if !rule_set.rules.keys().any(|name| !name.starts_with('$')) {
        return Err(module_error(
            "ModulesConfigureInvalidRefWithoutChildren",
            format!("attachment '{module_path}' requires at least one local child record"),
        ));
    }

    Ok(())
}

fn validate_actions(
    module_path: &str,
    actions: &[Action],
    roles: &[String],
    uses: Option<&BTreeMap<String, String>>,
    root_structure: &BTreeMap<String, RuleSet>,
) -> Result<(), ModuleDefinitionError> {
    let mut seen_roles = Vec::<String>::new();
    let mut seen_actors = Vec::<(Who, Option<String>)>::new();
    let attached = path_starts_at_reference(module_path, root_structure);

    for action in actions {
        match action {
            Action::Role(action) => {
                if parse_cross_module_ref(&action.role).is_some() {
                    validate_cross_module_alias(
                        &action.role,
                        uses,
                        module_path,
                        "role",
                        "ModulesConfigureInvalidCrossModuleRole",
                    )?;
                } else if !attached && !path_starts_at_reference(&action.role, root_structure) {
                    if !roles.iter().any(|role| role == &action.role) {
                        return Err(module_error(
                            "ModulesConfigureRoleDoesNotExistAtGivenPath",
                            format!(
                                "Role '{}' for rule set {} does not exist.",
                                action.role, module_path
                            ),
                        ));
                    }
                    validate_role_parent_context_depth(&action.role, module_path)?;
                }

                if seen_roles.iter().any(|role| role == &action.role) {
                    return Err(module_error(
                        "ModulesConfigureDuplicateRoleInRuleSet",
                        format!(
                            "More than one action rule per role {} not allowed within a rule set.",
                            action.role
                        ),
                    ));
                }
                seen_roles.push(action.role.clone());
                validate_action_can(module_path, &action.can)?;
            }
            Action::Who(action) => {
                if action.who == Who::Anyone && action.of.is_some() {
                    return Err(module_error(
                        "ModulesConfigureInvalidActionOfNotAllowed",
                        format!("'of' is not allowed at rule set module path ({module_path})"),
                    ));
                }

                if action.who == Who::Recipient && action.of.is_none() {
                    let allowed = [Can::CoUpdate, Can::CoDelete, Can::CoPrune];
                    if action.can.iter().any(|can| !allowed.contains(can)) {
                        return Err(module_error(
                            "ModulesConfigureInvalidRecipientOfAction",
                            "Rules for `recipient` without `of` property must have can containing only co-update, co-delete, and co-prune.",
                        ));
                    }
                }

                if action.who == Who::Author && action.of.is_none() {
                    return Err(module_error(
                        "ModulesConfigureInvalidActionMissingOf",
                        "'of' is required when 'author' is specified as 'who'",
                    ));
                }

                if let Some(of) = &action.of {
                    if parse_cross_module_ref(of).is_some() {
                        validate_cross_module_alias(
                            of,
                            uses,
                            module_path,
                            "of",
                            "ModulesConfigureInvalidCrossModuleOf",
                        )?;
                    } else if !attached
                        && !path_starts_at_reference(of, root_structure)
                        && !module_path.is_empty()
                        && module_path != of
                        && !module_path.starts_with(&format!("{of}/"))
                    {
                        return Err(module_error(
                            "ModulesConfigureInvalidActionOfNotAnAncestor",
                            format!(
                                "'of' value '{of}' is not an ancestor of module path '{module_path}'."
                            ),
                        ));
                    }
                }

                if seen_actors
                    .iter()
                    .any(|(who, of)| who == &action.who && of == &action.of)
                {
                    return Err(module_error(
                        "ModulesConfigureDuplicateActorInRuleSet",
                        format!(
                            "More than one action rule per actor {:?} of {:?} not allowed within a rule set.",
                            action.who, action.of
                        ),
                    ));
                }
                seen_actors.push((action.who.clone(), action.of.clone()));
                validate_action_can(module_path, &action.can)?;
            }
        }
    }

    Ok(())
}

/// Rejects a local role reference whose parent context depth exceeds the
/// context segments records at `module_path` can supply.
fn validate_role_parent_context_depth(
    role_path: &str,
    module_path: &str,
) -> Result<(), ModuleDefinitionError> {
    let role_parent_depth = role_path.split('/').count().saturating_sub(1);
    if role_parent_depth == 0 {
        return Ok(());
    }
    let module_segments = module_path.split('/').count();
    if module_path.is_empty() || module_segments < role_parent_depth {
        return Err(module_error(
            "ModulesConfigureRoleParentContextDepthExceeded",
            format!(
                "role '{role_path}' at module path '{module_path}' requires a context that records at the rule path cannot provide."
            ),
        ));
    }
    Ok(())
}

/// Rejects role paths that let any unrestricted caller issue a role, matching
/// upstream `ModulesConfigure.validateRoleRecordIssuance`: a `$role: true`
/// rule set must not let `anyone` create or squash the initial role record.
fn validate_role_record_issuance(
    module_path: &str,
    rule_set: &RuleSet,
) -> Result<(), ModuleDefinitionError> {
    if rule_set.role != Some(true) {
        return Ok(());
    }

    let anyone_can_issue_role = rule_set.actions.iter().any(|action| match action {
        Action::Who(action) => {
            action.who == Who::Anyone
                && (action.can.contains(&Can::Create) || action.can.contains(&Can::Squash))
        }
        Action::Role(_) => false,
    });
    if !anyone_can_issue_role {
        return Ok(());
    }

    Err(module_error(
        "ModulesConfigureInvalidRoleIssuance",
        format!(
            "role assignments at module path '{module_path}' require an authorized issuer; 'anyone' cannot create or squash an initial role record."
        ),
    ))
}

fn validate_action_can(module_path: &str, can: &[Can]) -> Result<(), ModuleDefinitionError> {
    let has_create = can.contains(&Can::Create);
    for (action, code) in [
        (
            Can::Update,
            "ModulesConfigureInvalidActionUpdateWithoutCreate",
        ),
        (
            Can::Delete,
            "ModulesConfigureInvalidActionDeleteWithoutCreate",
        ),
        (
            Can::Prune,
            "ModulesConfigureInvalidActionPruneWithoutCreate",
        ),
    ] {
        if can.contains(&action) && !has_create {
            return Err(module_error(
                code,
                format!("Action rule at module path '{module_path}' contains {action:?} but missing create."),
            ));
        }
    }
    Ok(())
}

fn validate_cross_module_alias(
    value: &str,
    uses: Option<&BTreeMap<String, String>>,
    module_path: &str,
    field_name: &str,
    code: &'static str,
) -> Result<(), ModuleDefinitionError> {
    let parsed = parse_cross_module_ref(value).ok_or_else(|| {
        module_error(
            code,
            format!(
                "cross-module '{field_name}' reference '{value}' at module path '{module_path}' could not be parsed."
            ),
        )
    })?;

    if uses.and_then(|uses| uses.get(parsed.alias)).is_none() {
        return Err(module_error(
            code,
            format!(
                "cross-module '{field_name}' alias '{}' in '{}' at module path '{}' does not exist in the 'uses' map.",
                parsed.alias, value, module_path
            ),
        ));
    }
    Ok(())
}

pub(crate) fn validate_normalized_module_url(value: &str) -> Result<(), ModuleDefinitionError> {
    let normalized = normalize_module_url(value).map_err(|_| {
        module_error(
            "UrlModuleNotNormalized",
            format!("Module URI {value} must be normalized."),
        )
    })?;
    if value != normalized {
        return Err(module_error(
            "UrlModuleNotNormalized",
            format!("Module URI {value} must be normalized."),
        ));
    }
    Ok(())
}

fn validate_normalized_schema_url(value: &str) -> Result<(), ModuleDefinitionError> {
    let normalized = normalize_module_url(value).map_err(|_| {
        module_error(
            "UrlSchemaNotNormalized",
            format!("Schema URI {value} must be normalized."),
        )
    })?;
    if value != normalized {
        return Err(module_error(
            "UrlSchemaNotNormalized",
            format!("Schema URI {value} must be normalized."),
        ));
    }
    Ok(())
}

fn normalize_module_url(value: &str) -> Result<String, url::ParseError> {
    let full_url = if has_url_scheme(value) {
        value.to_string()
    } else {
        format!("http://{value}")
    };
    let mut url = Url::parse(&full_url)?;
    url.set_query(None);
    url.set_fragment(None);
    let mut normalized = url.to_string();
    if normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

fn has_url_scheme(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && (!rest.starts_with('/') || rest.starts_with("//"))
}

fn is_valid_uses_alias(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn child_module_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_string()
    } else {
        format!("{parent}/{child}")
    }
}

impl Definition {
    /// Rejects the reserved `$encryption` namespace in an already-typed
    /// definition, for callers building one locally rather than parsing it.
    ///
    /// Delegates to [`validate_reserved_control_namespace`] so the rule has one
    /// implementation. The round-trip is what buys that: a second typed walk
    /// would be cheaper but free to drift, and a `Definition` cannot represent
    /// every input the raw scan must reject anyway.
    pub fn validate_reserved_control_namespace(&self) -> Result<(), DwnError> {
        // A `Definition` has string keys and no non-finite numbers, so this
        // cannot fail; it is mapped rather than unwrapped to keep the panic out
        // of a validation path.
        let definition = serde_json::to_value(self)
            .map_err(|error| DwnError::new(DwnErrorCode::MessageParseFailed, error.to_string()))?;
        validate_reserved_control_namespace(&definition)
    }
}

/// Rejects the reserved `$encryption` namespace in a *raw* module definition.
///
/// Takes unvalidated JSON and runs before JSON Schema validation, which is the
/// whole point: `types`, `structure` and nested rule sets already exclude every
/// `$`-prefixed key, so the schema alone refuses a reserved entry — but only as
/// an anonymous `SchemaValidatorFailure`. Diagnosing the reservation first is
/// what lets it name itself. The schema remains an independent backstop; this
/// check adds specificity, not coverage.
///
/// Malformed shapes pass through untouched: reporting that a definition is not
/// an object belongs to schema validation, not here.
///
/// This is the raw counterpart to [`validate_definition`], which validates the
/// typed [`Definition`] once a message has been parsed.
pub fn validate_reserved_control_namespace(definition: &JsonValue) -> Result<(), DwnError> {
    let Some(definition) = definition.as_object() else {
        return Ok(());
    };
    if let Some(types) = definition.get("types").and_then(JsonValue::as_object) {
        if types.contains_key(ENCRYPTION_CONTROL_ROOT_PATH) {
            return Err(reserved_namespace_error(format!(
                "module type '{ENCRYPTION_CONTROL_ROOT_PATH}' is reserved for DWN encryption control records."
            )));
        }
    }
    scan_reserved_namespace(definition.get("structure"), "")
}

/// Walks every record type in `structure`, naming a reserved entry wherever it
/// appears. Recursion is bounded by the depth of the already-parsed JSON, so
/// this carries no nesting limit of its own — `validate_definition` owns the
/// module's actual depth rule, and duplicating the constant here would just
/// create two places to disagree.
fn scan_reserved_namespace(
    rule_set: Option<&JsonValue>,
    module_path: &str,
) -> Result<(), DwnError> {
    let Some(rule_set) = rule_set.and_then(JsonValue::as_object) else {
        return Ok(());
    };
    for (record_type, child) in rule_set {
        if record_type == ENCRYPTION_CONTROL_ROOT_PATH {
            let child_path = child_module_path(module_path, record_type);
            return Err(reserved_namespace_error(format!(
                "module structure path '{child_path}' is reserved for DWN encryption control records."
            )));
        }
        // Every other `$` key is a rule-set keyword (`$actions`, `$role`, …),
        // not a child record type, so it holds no nested structure to scan.
        if record_type.starts_with('$') {
            continue;
        }
        scan_reserved_namespace(Some(child), &child_module_path(module_path, record_type))?;
    }
    Ok(())
}

fn reserved_namespace_error(detail: String) -> DwnError {
    DwnError::new(
        DwnErrorCode::ModulesConfigureReservedEncryptionControlPath,
        detail,
    )
}

fn module_error(code: &'static str, message: impl Into<String>) -> ModuleDefinitionError {
    ModuleDefinitionError {
        code,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key_agreement() -> ModuleKeyAgreement {
        ModuleKeyAgreement {
            public_key_jwk: serde_json::from_value(json!({
                "kty": "OKP",
                "crv": "X25519",
                "x": "GDW9p9yD8p7p9yD8p7p9yD8p7p9yD8p7p9yD8p4"
            }))
            .unwrap(),
        }
    }

    fn note_definition(keyed: bool, encrypted: bool) -> Definition {
        Definition {
            module: "https://module.example/notes".to_string(),
            published: true,
            uses: None,
            key_agreement: keyed.then(key_agreement),
            types: BTreeMap::from([(
                "note".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["text/plain".to_string()]),
                    encryption_required: Some(encrypted),
                },
            )]),
            structure: BTreeMap::from([(
                "note".to_string(),
                RuleSet {
                    key_agreement: keyed.then(key_agreement),
                    ..Default::default()
                },
            )]),
        }
    }

    // Covers: DWN-PROTO-005
    #[test]
    fn rule_at_walks_nested_segments() {
        let definition = Definition {
            module: "https://module.example/composed".to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: BTreeMap::new(),
            structure: BTreeMap::from([(
                "post".to_string(),
                RuleSet {
                    rules: BTreeMap::from([("comment".to_string(), RuleSet::default())]),
                    ..Default::default()
                },
            )]),
        };
        assert!(definition.rule_at("post").is_some());
        assert!(definition.rule_at("post/comment").is_some());
        assert!(definition.rule_at("post/missing").is_none());
        assert!(definition.rule_at("missing").is_none());
    }

    // Covers: DWN-PROTO-005
    #[test]
    fn ref_position_only_matches_ref_attachment_roots() {
        let definition = Definition {
            module: "https://module.example/composed".to_string(),
            published: true,
            uses: Some(BTreeMap::from([(
                "blog".to_string(),
                "https://module.example/blog".to_string(),
            )])),
            key_agreement: None,
            types: BTreeMap::new(),
            structure: BTreeMap::from([(
                "post".to_string(),
                RuleSet {
                    reference: Some("blog:post".to_string()),
                    rules: BTreeMap::from([("comment".to_string(), RuleSet::default())]),
                    ..Default::default()
                },
            )]),
        };
        let position = definition
            .ref_position("post")
            .expect("ref root must resolve");
        assert_eq!(position.alias, "blog");
        assert_eq!(position.module_path, "post");
        assert!(definition.ref_position("post/comment").is_none());
        assert!(definition.ref_position("missing").is_none());
    }

    #[test]
    fn requires_key_agreement_covers_roles_as_well_as_encryption() {
        // Covers: ENBOX-ENC-002
        assert!(note_definition(true, true).requires_key_agreement());
        let mut plain_role = note_definition(false, false);
        plain_role.structure.get_mut("note").unwrap().role = Some(true);
        assert!(plain_role.requires_key_agreement());
        assert!(!note_definition(false, false).requires_key_agreement());
    }

    #[test]
    fn authored_encrypted_definition_passes_without_key_agreement_requirement() {
        let definition = note_definition(false, true);
        assert!(validate_definition(&definition).is_err());
        assert!(validate_definition_with_options(&definition, false).is_ok());
        let mut anyone_read = note_definition(false, true);
        anyone_read.structure.get_mut("note").unwrap().actions = vec![Action::Who(ActionWho {
            who: Who::Anyone,
            can: vec![Can::Read],
            of: None,
        })];
        assert!(validate_definition_with_options(&anyone_read, false).is_err());
        // An encrypted role path stays rejected even without key agreement.
        let mut encrypted_role = note_definition(false, true);
        encrypted_role.structure.get_mut("note").unwrap().role = Some(true);
        assert!(validate_definition_with_options(&encrypted_role, false).is_err());
    }

    // Covers: DWN-PROTO-001
    #[test]
    fn authored_definitions_equal_ignores_key_material_but_not_policy() {
        assert!(authored_definitions_equal(
            &note_definition(true, true),
            &note_definition(false, true)
        ));

        assert!(!authored_definitions_equal(
            &note_definition(true, true),
            &note_definition(true, false)
        ));
    }

    fn definition_with_types(
        structure: BTreeMap<String, RuleSet>,
        type_names: &[&str],
    ) -> Definition {
        Definition {
            module: "https://module.example/notes".to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: type_names
                .iter()
                .map(|name| {
                    (
                        (*name).to_string(),
                        Type {
                            schema: None,
                            data_formats: None,
                            encryption_required: None,
                        },
                    )
                })
                .collect(),
            structure,
        }
    }

    fn role_action(role: &str) -> Action {
        Action::Role(ActionRole {
            role: role.to_string(),
            can: vec![Can::Read],
        })
    }

    #[test]
    fn nested_structs_reject_unknown_fields() {
        assert!(serde_json::from_value::<Type>(json!({ "bogus": true })).is_err());
        assert!(serde_json::from_value::<Type>(json!({ "encryption": true })).is_err());
        assert!(serde_json::from_value::<ActionWho>(
            json!({ "who": "anyone", "can": ["read"], "bogus": 1 })
        )
        .is_err());
        assert!(serde_json::from_value::<ActionRole>(
            json!({ "role": "note/role", "can": ["read"], "bogus": 1 })
        )
        .is_err());
        assert!(serde_json::from_value::<ModuleKeyAgreement>(json!({
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "GDW9p9yD8p7p9yD8p7p9yD8p7p9yD8p7p9yD8p4"
            },
            "bogus": 1
        }))
        .is_err());
        assert!(serde_json::from_value::<Size>(json!({ "min": 1, "bogus": 2 })).is_err());
        assert!(serde_json::from_value::<RecordLimit>(json!({ "max": 1, "bogus": 2 })).is_err());
        assert!(
            serde_json::from_value::<ProvidedTags>(json!({ "type": "string", "bogus": 1 }))
                .is_err()
        );
        assert!(
            serde_json::from_value::<TagItems>(json!({ "type": "string", "bogus": 1 })).is_err()
        );
        assert!(
            serde_json::from_value::<TagContains>(json!({ "type": "string", "bogus": 1 })).is_err()
        );
        assert!(serde_json::from_value::<Definition>(json!({
            "module": "https://module.example/notes",
            "published": true,
            "types": { "note": { "bogus": 1 } },
            "structure": {}
        }))
        .is_err());
    }

    #[test]
    fn unknown_dollar_rule_set_key_is_rejected() {
        let nested = BTreeMap::from([(
            "note".to_string(),
            RuleSet {
                rules: BTreeMap::from([("$bogus".to_string(), RuleSet::default())]),
                ..Default::default()
            },
        )]);
        let error = validate_definition(&definition_with_types(nested, &["note"])).unwrap_err();
        assert_eq!(error.code, "ModulesConfigureInvalidRuleSetDirective");

        let root = BTreeMap::from([("$bogus".to_string(), RuleSet::default())]);
        let error = validate_definition(&definition_with_types(root, &[])).unwrap_err();
        assert_eq!(error.code, "ModulesConfigureInvalidRuleSetDirective");
    }

    #[test]
    fn invalid_delivery_is_rejected_and_valid_delivery_passes() {
        for delivery in ["direct", "subscribe"] {
            let structure = BTreeMap::from([(
                "note".to_string(),
                RuleSet {
                    delivery: Some(delivery.to_string()),
                    ..Default::default()
                },
            )]);
            assert!(validate_definition(&definition_with_types(structure, &["note"])).is_ok());
        }

        let structure = BTreeMap::from([(
            "note".to_string(),
            RuleSet {
                delivery: Some("push".to_string()),
                ..Default::default()
            },
        )]);
        let error = validate_definition(&definition_with_types(structure, &["note"])).unwrap_err();
        assert_eq!(error.code, "ModulesConfigureInvalidDelivery");
    }

    #[test]
    fn record_limit_on_role_path_is_rejected() {
        let structure = BTreeMap::from([(
            "note".to_string(),
            RuleSet {
                role: Some(true),
                record_limit: Some(RecordLimit { max: 5 }),
                ..Default::default()
            },
        )]);
        let error = validate_definition(&definition_with_types(structure, &["note"])).unwrap_err();
        assert_eq!(error.code, "ModulesConfigureInvalidRoleRecordLimit");
    }

    #[test]
    fn role_parent_context_depth_is_enforced_for_local_roles() {
        let too_deep = BTreeMap::from([(
            "thread".to_string(),
            RuleSet {
                actions: vec![role_action("thread/comment/participant")],
                rules: BTreeMap::from([(
                    "comment".to_string(),
                    RuleSet {
                        rules: BTreeMap::from([(
                            "participant".to_string(),
                            RuleSet {
                                role: Some(true),
                                ..Default::default()
                            },
                        )]),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            },
        )]);
        let error = validate_definition(&definition_with_types(
            too_deep,
            &["thread", "comment", "participant"],
        ))
        .unwrap_err();
        assert_eq!(error.code, "ModulesConfigureRoleParentContextDepthExceeded");

        let same_depth = BTreeMap::from([(
            "thread".to_string(),
            RuleSet {
                rules: BTreeMap::from([(
                    "comment".to_string(),
                    RuleSet {
                        actions: vec![role_action("thread/comment/participant")],
                        rules: BTreeMap::from([(
                            "participant".to_string(),
                            RuleSet {
                                role: Some(true),
                                ..Default::default()
                            },
                        )]),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            },
        )]);
        assert!(validate_definition(&definition_with_types(
            same_depth,
            &["thread", "comment", "participant"],
        ))
        .is_ok());

        let shallower = BTreeMap::from([(
            "thread".to_string(),
            RuleSet {
                rules: BTreeMap::from([
                    (
                        "role".to_string(),
                        RuleSet {
                            role: Some(true),
                            ..Default::default()
                        },
                    ),
                    (
                        "comment".to_string(),
                        RuleSet {
                            actions: vec![role_action("thread/role")],
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        )]);
        assert!(validate_definition(&definition_with_types(
            shallower,
            &["thread", "role", "comment"],
        ))
        .is_ok());
    }

    #[test]
    fn role_parent_context_depth_skips_cross_module_and_attached_roles() {
        let mut cross_module = definition_with_types(
            BTreeMap::from([(
                "note".to_string(),
                RuleSet {
                    actions: vec![role_action("shared:thread/comment/participant")],
                    ..Default::default()
                },
            )]),
            &["note"],
        );
        cross_module.uses = Some(BTreeMap::from([(
            "shared".to_string(),
            "https://module.example/shared".to_string(),
        )]));
        assert!(validate_definition(&cross_module).is_ok());

        let mut attached = definition_with_types(
            BTreeMap::from([(
                "post".to_string(),
                RuleSet {
                    reference: Some("shared:post".to_string()),
                    rules: BTreeMap::from([(
                        "note".to_string(),
                        RuleSet {
                            actions: vec![role_action("thread/comment/participant")],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            )]),
            &["note"],
        );
        attached.uses = Some(BTreeMap::from([(
            "shared".to_string(),
            "https://module.example/shared".to_string(),
        )]));
        assert!(validate_definition(&attached).is_ok());
    }
}

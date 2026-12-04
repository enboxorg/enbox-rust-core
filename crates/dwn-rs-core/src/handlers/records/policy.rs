//! The effective policy governing one records write: the definition,
//! rule set, type, and key agreement resolved for the record timestamp.
//!
//! Resolution loads the module dependency graph at the governing timestamp so
//! composed paths, physical ancestry, and rendered types are all decided in
//! one place (`DWN-PROTO-004`, `DWN-PROTO-005`). Enforcement stays with the
//! caller.

use crate::descriptors::records::records_write_descriptor;
use crate::descriptors::Descriptor;
use crate::dwn::core_module::CoreModuleRegistry;
use crate::errors::{DwnError, DwnErrorCode};
use crate::handlers::modules::configure::fetch_module_definition;
use crate::interfaces::messages::modules::graph::{
    load_module_graph, ModuleGraphLoadError, ResolvedModuleGraph, ResolvedModuleNode,
    ResolvedModuleNodeKind,
};
use crate::interfaces::messages::modules::{Definition, ModuleKeyAgreement, RuleSet};
use crate::Message;

use super::common::governing_timestamp;
use super::write::RecordsWriteValidationError;

/// The module rules governing one write, resolved for its timestamp.
pub(crate) struct EffectivePolicy {
    pub definition: Definition,
    pub rule_set: RuleSet,
    pub type_name: String,
    pub encryption_required: bool,
    pub key_agreement: Option<ModuleKeyAgreement>,
    pub node: ResolvedModuleNode,
}

impl EffectivePolicy {
    pub(crate) async fn resolve<MessageStore>(
        tenant: &str,
        message: &Message<Descriptor>,
        author: &str,
        registry: &CoreModuleRegistry,
        message_store: &MessageStore,
    ) -> Result<Self, RecordsWriteValidationError>
    where
        MessageStore: crate::stores::MessageStore + Sync,
    {
        let descriptor = records_write_descriptor(message).map_err(|error| error.to_string())?;
        let governing_timestamp =
            governing_timestamp(tenant, message, message_store, author).await?;

        // check if module is defined in the core_module_registry and use that
        // definition, otherwise fetch the module definition from the message store
        let root_definition = if registry.has(&descriptor.module) {
            registry.get_definition(&descriptor.module).ok_or_else(|| {
                format!(
                    "ModuleAuthorizationInvalidModule: {} is not defined",
                    descriptor.module
                )
            })?
        } else {
            fetch_module_definition(
                tenant,
                &descriptor.module,
                message_store,
                Some(&governing_timestamp),
            )
            .await?
        };

        // Covers: DWN-PROTO-001, DWN-PROTO-004, DWN-PROTO-005
        // The whole dependency closure resolves at the record's governing
        // timestamp; declared path depth never decides physical ancestry.
        let graph = load_definition_graph(
            root_definition,
            tenant,
            message_store,
            Some(governing_timestamp.as_str()),
        )
        .await?;
        let definition = graph
            .definitions_by_uri
            .get(&descriptor.module)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "ModuleAuthorizationInvalidModule: {} is not defined",
                    descriptor.module
                )
            })?;
        let node = graph
            .record_node(&descriptor.module_path)
            .cloned()
            .ok_or_else(|| {
                DwnError::new(
                    DwnErrorCode::ModuleAuthorizationInvalidType,
                    format!(
                        "no local record type defined for modulePath {}",
                        descriptor.module_path
                    ),
                )
            })?;
        if node.kind == ResolvedModuleNodeKind::Ref {
            return Err(DwnError::new(
                DwnErrorCode::ModuleAuthorizationRefNodeWriteNotAllowed,
                format!(
                    "modulePath '{}' is a virtual reference, not a local record.",
                    descriptor.module_path
                ),
            )
            .into());
        }

        let module_type = governing_type(&graph, &node)?;
        // A type's `schema` and `dataFormats` constrain the record's content
        // descriptor: absent means unconstrained, present means an exact match.
        if let Some(expected_schema) = module_type.schema.as_deref() {
            if descriptor.schema.as_deref() != Some(expected_schema) {
                return Err(DwnError::new(
                    DwnErrorCode::ModuleAuthorizationInvalidSchema,
                    format!(
                        "type '{}' must have schema '{expected_schema}', instead has '{}'",
                        node.type_name,
                        descriptor.schema.as_deref().unwrap_or("undefined")
                    ),
                )
                .into());
            }
        }
        if let Some(allowed_formats) = module_type.data_formats.as_ref() {
            if !allowed_formats
                .iter()
                .any(|format| format == &descriptor.data_format)
            {
                return Err(DwnError::new(
                    DwnErrorCode::ModuleAuthorizationIncorrectDataFormat,
                    format!(
                        "type '{}' must have data format in ({}), instead has '{}'",
                        node.type_name,
                        allowed_formats.join(", "),
                        descriptor.data_format
                    ),
                )
                .into());
            }
        }

        let encryption_required = module_type.encryption_required == Some(true);
        let key_agreement = node.rule_set.key_agreement.clone();

        Ok(Self {
            definition,
            rule_set: node.rule_set.clone(),
            type_name: node.type_name.clone(),
            encryption_required,
            key_agreement,
            node,
        })
    }
}

/// The type that governs a resolved node, taken from the module that owns the
/// node rather than from the root definition alone.
fn governing_type<'a>(
    graph: &'a ResolvedModuleGraph,
    node: &ResolvedModuleNode,
) -> Result<&'a crate::interfaces::messages::modules::Type, RecordsWriteValidationError> {
    graph
        .definitions_by_uri
        .get(&node.owning_module_uri)
        .and_then(|definition| definition.types.get(&node.type_name))
        .ok_or_else(|| {
            DwnError::new(
                DwnErrorCode::ModuleAuthorizationInvalidType,
                format!(
                    "type '{}' is not defined in module '{}'",
                    node.type_name, node.owning_module_uri
                ),
            )
            .into()
        })
}

/// Loads a definition's dependency closure at one governing snapshot.
pub(crate) async fn load_definition_graph<MessageStore>(
    root_definition: Definition,
    tenant: &str,
    message_store: &MessageStore,
    message_timestamp: Option<&str>,
) -> Result<ResolvedModuleGraph, RecordsWriteValidationError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let tenant = tenant.to_string();
    let message_timestamp = message_timestamp.map(str::to_string);
    load_module_graph(root_definition, move |uri| {
        let tenant = tenant.clone();
        let message_timestamp = message_timestamp.clone();
        let message_store = message_store;
        async move {
            match fetch_module_definition(
                &tenant,
                &uri,
                message_store,
                message_timestamp.as_deref(),
            )
            .await
            {
                Ok(definition) => Ok(Some(definition)),
                Err(
                    crate::handlers::modules::configure::ModuleDefinitionLookupError::NotFound(_),
                ) => Ok(None),
                Err(error) => Err(ModuleGraphLoadError::Store(error.to_string())),
            }
        }
    })
    .await
    .map_err(graph_validation_error)
}

/// Maps a graph load failure onto the write handler's error classes.
pub(crate) fn graph_validation_error(error: ModuleGraphLoadError) -> RecordsWriteValidationError {
    match error {
        ModuleGraphLoadError::Store(detail) => RecordsWriteValidationError::Internal(detail),
        ModuleGraphLoadError::Definition(error) => match DwnErrorCode::try_from(error.code) {
            Ok(code) => RecordsWriteValidationError::Dwn(DwnError::new(code, error.message)),
            Err(_) => RecordsWriteValidationError::Detail(error.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::interfaces::messages::modules::graph::resolve_module_graph;
    use crate::interfaces::messages::modules::{Definition, RuleSet, Type};

    const PROVIDER: &str = "https://provider.example/blog";
    const COMPOSER: &str = "https://composer.example/comments";
    const SCHEMA: &str = "https://schema.example/post";

    fn module_type(schema: Option<&str>) -> Type {
        Type {
            schema: schema.map(str::to_string),
            data_formats: None,
            encryption_required: None,
        }
    }

    fn provider() -> Definition {
        Definition {
            module: PROVIDER.to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: BTreeMap::from([("post".to_string(), module_type(Some(SCHEMA)))]),
            structure: BTreeMap::from([("post".to_string(), RuleSet::default())]),
        }
    }

    fn composer() -> Definition {
        Definition {
            module: COMPOSER.to_string(),
            published: true,
            uses: Some(BTreeMap::from([("blog".to_string(), PROVIDER.to_string())])),
            key_agreement: None,
            types: BTreeMap::from([("comment".to_string(), module_type(None))]),
            structure: BTreeMap::from([(
                "post".to_string(),
                RuleSet {
                    reference: Some("blog:post".to_string()),
                    rules: BTreeMap::from([("comment".to_string(), RuleSet::default())]),
                    ..Default::default()
                },
            )]),
        }
    }

    // Covers: DWN-PROTO-005
    #[test]
    fn governing_type_comes_from_the_owning_module() {
        let graph = resolve_module_graph(composer(), &|_| Some(provider()), true).unwrap();
        let node = graph.record_node("post").expect("ref node resolves");
        assert_eq!(node.owning_module_uri, PROVIDER);
        assert_eq!(
            governing_type(&graph, node).unwrap().schema.as_deref(),
            Some(SCHEMA),
            "the composed module's root type must not shadow the owning type"
        );
    }

    // Covers: ENBOX-ERR-001
    #[test]
    fn absent_owning_type_is_rejected() {
        let mut graph = resolve_module_graph(provider(), &|_| None, true).unwrap();
        let node = graph
            .record_node("post")
            .expect("record node resolves")
            .clone();
        graph
            .definitions_by_uri
            .get_mut(PROVIDER)
            .expect("owning definition is loaded")
            .types
            .clear();

        match governing_type(&graph, &node) {
            Err(RecordsWriteValidationError::Dwn(error)) => {
                assert_eq!(error.code, DwnErrorCode::ModuleAuthorizationInvalidType)
            }
            other => panic!("expected ModuleAuthorizationInvalidType, got {other:?}"),
        }
    }
}

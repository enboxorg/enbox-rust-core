//! Local DWN module query helpers shared by planning and preparation.

use chrono::{DateTime, Utc};
use dwn_rs_core::descriptors::modules::{ModulesQueryDescriptor, QueryFilter};
use dwn_rs_core::descriptors::{Descriptor, MessageDescriptor, Modules};
use dwn_rs_core::interfaces::messages::modules::Definition;
use dwn_rs_core::Reply;
use serde_json::{json, Value};

use crate::stores::{StoreDwnProcessor, StoreDwnSigner, StoreSigningPayload};

use super::{
    ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult,
};

/// One locally installed module configuration.
#[derive(Clone, Debug)]
pub(crate) struct LocalModuleEntry {
    pub definition: Definition,
    /// The signed `ModulesConfigure` message, reused for remote fan-out.
    pub message: Value,
}

/// A local module query: the signed `ModulesQuery` message plus the installed
/// configuration when present.
#[derive(Clone, Debug)]
pub(crate) struct LocalModuleQuery {
    pub message: Value,
    pub entry: Option<LocalModuleEntry>,
}

pub(crate) fn module_error(
    phase: ConnectApprovalPhase,
    kind: ConnectApprovalErrorKind,
) -> ConnectApprovalError {
    ConnectApprovalError::new(phase, kind)
}

/// Signs a descriptor-only message (`ModulesQuery`, `ModulesConfigure`).
pub(crate) async fn sign_generic_descriptor<D: MessageDescriptor>(
    signer: &dyn StoreDwnSigner,
    owner_did: &str,
    descriptor: &D,
    phase: ConnectApprovalPhase,
) -> ConnectApprovalResult<Value> {
    let payload = StoreSigningPayload::generic(descriptor.cid().to_string());
    let signature = signer.sign(owner_did, payload).await.map_err(|error| {
        module_error(
            phase,
            ConnectApprovalErrorKind::ModuleSigningFailed {
                detail: error.to_string(),
            },
        )
    })?;
    let descriptor = serde_json::to_value(descriptor).map_err(|error| {
        module_error(
            phase,
            ConnectApprovalErrorKind::ModuleSigningFailed {
                detail: error.to_string(),
            },
        )
    })?;
    Ok(json!({
        "descriptor": descriptor,
        "authorization": { "signature": signature },
    }))
}

/// Queries the owner's local DWN for one module definition and its signed
/// configure message.
pub(crate) async fn query_local_module(
    processor: &dyn StoreDwnProcessor,
    signer: &dyn StoreDwnSigner,
    owner_did: &str,
    module_uri: &str,
    now: DateTime<Utc>,
    phase: ConnectApprovalPhase,
) -> ConnectApprovalResult<LocalModuleQuery> {
    let descriptor = ModulesQueryDescriptor {
        message_timestamp: now,
        filter: Some(QueryFilter {
            module: Some(module_uri.to_string()),
            recipient: None,
        }),
        permission_grant_id: None,
    };
    let message = sign_generic_descriptor(signer, owner_did, &descriptor, phase).await?;
    let response = processor
        .process(owner_did, message.clone(), None)
        .await
        .map_err(|error| {
            module_error(
                phase,
                ConnectApprovalErrorKind::ModuleLookupFailed {
                    module_uri: module_uri.to_string(),
                    code: 500,
                    detail: error.to_string(),
                },
            )
        })?;
    if response.status.code != 200 {
        return Err(module_error(
            phase,
            ConnectApprovalErrorKind::ModuleLookupFailed {
                module_uri: module_uri.to_string(),
                code: response.status.code,
                detail: response.status.detail,
            },
        ));
    }
    let Reply::ModulesQuery(query) = response.reply else {
        return Err(module_error(
            phase,
            ConnectApprovalErrorKind::ModuleLookupFailed {
                module_uri: module_uri.to_string(),
                code: response.status.code,
                detail: "local DWN returned a non-query reply".to_string(),
            },
        ));
    };
    let Some(entry) = query.entries.unwrap_or_default().into_iter().next() else {
        return Ok(LocalModuleQuery {
            message,
            entry: None,
        });
    };
    let Descriptor::Modules(modules) = &entry.descriptor else {
        return Err(module_error(
            phase,
            ConnectApprovalErrorKind::ModuleLookupFailed {
                module_uri: module_uri.to_string(),
                code: response.status.code,
                detail: "module query entry is not a Modules message".to_string(),
            },
        ));
    };
    let Modules::Configure(configure) = modules.as_ref() else {
        return Err(module_error(
            phase,
            ConnectApprovalErrorKind::ModuleLookupFailed {
                module_uri: module_uri.to_string(),
                code: response.status.code,
                detail: "module query entry is not a ModulesConfigure message".to_string(),
            },
        ));
    };
    if configure.definition.module != module_uri {
        return Err(module_error(
            phase,
            ConnectApprovalErrorKind::ModuleLookupFailed {
                module_uri: module_uri.to_string(),
                code: response.status.code,
                detail: format!(
                    "module query for '{module_uri}' returned '{}'",
                    configure.definition.module
                ),
            },
        ));
    }
    let entry_message = serde_json::to_value(&entry).map_err(|error| {
        module_error(
            phase,
            ConnectApprovalErrorKind::ModuleLookupFailed {
                module_uri: module_uri.to_string(),
                code: response.status.code,
                detail: error.to_string(),
            },
        )
    })?;
    Ok(LocalModuleQuery {
        message,
        entry: Some(LocalModuleEntry {
            definition: configure.definition.clone(),
            message: entry_message,
        }),
    })
}

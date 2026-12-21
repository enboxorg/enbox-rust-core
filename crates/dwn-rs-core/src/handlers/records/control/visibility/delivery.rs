//! Whether a reader may reach a delivery record.
//!
//! A delivery is addressed key material, so it is not reachable by naming
//! it. Beyond its own parties, only a grant that joins the reader to this
//! recipient and covers the delivered role opens it.

use crate::permissions::grant_key_coverage::{
    eligible_grant_scope, read_grant_covers_delivered_scope, DeliveredScope,
};

use super::super::*;
use super::request_timestamp;

/// Whether a grant connects the delivery's recipient to the reader and covers
/// the delivered role.
///
/// The primary grant is the delegated grant when present, else the tenant
/// grant; the recipient must be its grantor or grantee. That party rule keeps
/// a tenant's delegate to deliveries addressed to its grantor (or itself as
/// grantee) rather than every recipient's key material. Context-scoped grants
/// are excluded: a delivery is addressed by role, not by context, so a
/// context scope would be matching on a dimension the target does not have.
/// When both grants are present, the tenant grant must also cover the
/// delivered role.
pub(super) async fn delivery_reachable_by_grant<MessageStore>(
    tenant: &str,
    read_message: &Message<Descriptor>,
    control: &Message<Descriptor>,
    id: &AudienceId,
    delegated_grant: Option<&PermissionGrant>,
    tenant_grant: Option<&PermissionGrant>,
    message_store: &MessageStore,
) -> Result<bool, ControlValidationError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(primary_grant) = delegated_grant.or(tenant_grant) else {
        return Ok(false);
    };
    let recipient = records_write_descriptor(control)
        .map_err(|error| unexpected(error.to_string()))?
        .recipient
        .clone();
    let Some(recipient) = recipient else {
        return Ok(false);
    };
    // The grant must join the recipient — as either party — to the requester.
    if recipient != primary_grant.grantor && recipient != primary_grant.grantee {
        return Ok(false);
    }

    let mut module_definition = None;
    if !grant_covers_delivered_role(
        tenant,
        read_message,
        id,
        primary_grant,
        &mut module_definition,
        message_store,
    )
    .await?
    {
        return Ok(false);
    }

    if let (Some(_), Some(tenant_grant)) = (delegated_grant, tenant_grant) {
        if !grant_covers_delivered_role(
            tenant,
            read_message,
            id,
            tenant_grant,
            &mut module_definition,
            message_store,
        )
        .await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `grant` is an eligible Read grant whose scope covers the delivered
/// role, resolving the module definition at the request timestamp only when the
/// direct subtree check cannot decide.
async fn grant_covers_delivered_role<MessageStore>(
    tenant: &str,
    read_message: &Message<Descriptor>,
    id: &AudienceId,
    grant: &PermissionGrant,
    module_definition: &mut Option<Definition>,
    message_store: &MessageStore,
) -> Result<bool, ControlValidationError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    let Some(scope) = eligible_grant_scope(&grant.scope) else {
        return Ok(false);
    };
    if scope.method != RecordsMethod::Read {
        return Ok(false);
    }

    let delivered = DeliveredScope {
        module: &id.scope.module,
        module_path: Some(&id.scope.role_path),
    };
    // Whole-module and direct-subtree coverage are decidable without a
    // definition, so they are answered before paying for a lookup.
    if read_grant_covers_delivered_scope(&scope, &delivered, None) {
        return Ok(true);
    }

    if module_definition.is_none() {
        let timestamp = request_timestamp(read_message)?;
        let definition = match fetch_module_definition(
            tenant,
            &id.scope.module,
            message_store,
            Some(&timestamp),
        )
        .await
        {
            Ok(definition) => definition,
            Err(ModuleDefinitionLookupError::Store(detail)) => {
                return Err(ControlValidationError::Internal(detail))
            }
            // Without a definition the exception is undecidable, and undecidable
            // is not reachable.
            Err(_) => return Ok(false),
        };
        *module_definition = Some(definition);
    }

    Ok(read_grant_covers_delivered_scope(
        &scope,
        &delivered,
        module_definition.as_ref(),
    ))
}

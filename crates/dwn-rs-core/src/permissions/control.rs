//! Who a control write acts as.
//!
//! A control record is admitted on behalf of exactly one actor, and which DID
//! that is does not follow from any single field. A message can be signed by a
//! delegate, countersigned by the owner, countersigned by an *owner's*
//! delegate, or simply signed by its author — each of those resolves to the
//! grantor whose authority is evaluated as if it had signed directly.
//!
//! A delegated grant only proves that its grantee signed for its grantor: it
//! must be valid and cover the referenced role path, but it never confers
//! authority of its own.

use super::{
    fetch_grant, perform_base_validation, verify_records_write_conditions, AuthorizationContext,
    AuthorizationValidationError, PermissionError, PermissionGrant, PermissionScope, RecordsMethod,
};
use crate::permissions::scopes::ModuleScopeTarget;
use crate::{Descriptor, Message};

/// The DID a control write acts as, with the grant that established it.
///
/// `grant` is `None` when the actor stands on its own identity (a verified
/// owner, a tenant, an author acting directly, or a delegated write evaluated
/// against its grantor); it is `Some` when the actor invokes a tenant-issued
/// grant directly, and then the grant bounds what the actor may do.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlActor {
    pub did: String,
    pub grant: Option<PermissionGrant>,
}

impl ControlActor {
    fn new(did: impl Into<String>, grant: Option<PermissionGrant>) -> Self {
        Self {
            did: did.into(),
            grant,
        }
    }
}

/// Resolves the actor for a control write, verifying every grant it leans on.
///
/// Delegated grants (author or owner) are validated and must cover the role
/// path, but authority is evaluated for the grantor. Precedence, highest
/// first:
///
/// 1. **verified owner** — countersigned by the owner directly or through a
///    validated covering owner-delegated grant;
/// 2. **tenant author** — the semantic author is the tenant, which needs no
///    grant;
/// 3. **author with direct tenant grant** — plain author invoking a
///    tenant-issued grant;
/// 4. **plain author** — standing on its own identity.
///
/// An *invalid* grant fails the write rather than quietly demoting it, so a
/// writer cannot improve its position by invoking a grant that does not hold.
pub async fn resolve_control_actor<MessageStore>(
    tenant: &str,
    message: &Message<Descriptor>,
    signature: &AuthorizationContext,
    module: &str,
    role_path: &str,
    message_store: &MessageStore,
) -> Result<ControlActor, PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    // Requirement 8: an asserted owner must be the tenant. Checked *before* the
    // precedence branches, not inside the owner branch — otherwise a message
    // countersigned by some other DWN's owner would be silently ignored
    // whenever author delegation happened to win, admitting a write that
    // asserts an owner nobody verified against this tenant.
    if let Some(owner) = &signature.owner {
        if owner.owner != tenant {
            return Err(AuthorizationValidationError::Unauthorized(format!(
                "owner '{}' is not the tenant '{tenant}'",
                owner.owner
            ))
            .into());
        }
    }

    if let Some(grant) = &signature.author_delegated_grant {
        validate_control_grant(
            message,
            &signature.author,
            &signature.signer,
            grant,
            message_store,
        )
        .await?;
        verify_delegated_grant_covers_role(grant, module, role_path)?;
    }

    if let Some(owner) = &signature.owner {
        if let Some(grant) = &owner.delegated_grant {
            validate_control_grant(message, &owner.owner, &owner.signer, grant, message_store)
                .await?;
            verify_delegated_grant_covers_role(grant, module, role_path)?;
        }
        return Ok(ControlActor::new(&owner.owner, None));
    }

    // As in ordinary write authorization, the tenant needs no grant, so a
    // grant it invokes is not evaluated.
    if signature.author == tenant {
        return Ok(ControlActor::new(tenant, None));
    }

    // A plain author may still invoke a grant the tenant issued it directly.
    let Some(grant_id) = signature.permission_grant_id() else {
        return Ok(ControlActor::new(&signature.author, None));
    };
    let grant = fetch_grant(tenant, message_store, grant_id).await?;
    validate_control_grant(message, tenant, &signature.author, &grant, message_store).await?;
    Ok(ControlActor::new(&signature.author, Some(grant)))
}

fn verify_delegated_grant_covers_role(
    grant: &PermissionGrant,
    module: &str,
    role_path: &str,
) -> Result<(), PermissionError> {
    if !grant_covers_role_create(&grant.scope, module, role_path) {
        return Err(AuthorizationValidationError::Unauthorized(
            "a delegated grant for a control record must cover the referenced role path."
                .to_string(),
        )
        .into());
    }
    Ok(())
}

/// Whether a Records Write grant scope covers creating a role at this path.
///
/// Scope comparison is exact module plus a path-boundary subtree, and a
/// context-scoped grant does not match: the target has no context dimension
/// to compare against.
pub(crate) fn grant_covers_role_create(
    scope: &PermissionScope,
    module: &str,
    role_path: &str,
) -> bool {
    let PermissionScope::Records(records) = scope else {
        return false;
    };
    if records.method != RecordsMethod::Write {
        return false;
    }
    scope.matches_module_target(&ModuleScopeTarget {
        module: Some(module),
        module_path: Some(role_path),
        context_id: None,
    })
}

/// Validates a grant a control write leans on.
///
/// Pairs the ordinary grant gate — grantor and grantee, the
/// `dateGranted <= messageTimestamp < dateExpires` window, revocation at or
/// before that timestamp, and interface/method scope — with the publication
/// conditions, which are separate in the TypeScript and easy to invoke one without the
/// other. Control records are never published, so a grant requiring
/// publication cannot authorize one.
pub(crate) async fn validate_control_grant<MessageStore>(
    message: &Message<Descriptor>,
    expected_grantor: &str,
    expected_grantee: &str,
    grant: &PermissionGrant,
    message_store: &MessageStore,
) -> Result<(), PermissionError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    perform_base_validation(
        message,
        expected_grantor,
        expected_grantee,
        grant,
        message_store,
    )
    .await?;
    verify_records_write_conditions(message, grant.conditions.as_ref())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jws::{AuthorizationPayloadData, PermissionGrantInvocation};
    use crate::permissions::{
        OwnerAuthorization, PermissionConditionPublication, PermissionConditions, PermissionScope,
        RecordsMethod, RecordsScope, VerifiedAuthorizationPayload,
    };
    use crate::stores::memory::MemoryMessageStore;

    const TENANT: &str = "did:example:alice";
    const AUTHOR: &str = "did:example:bob";
    const DELEGATE: &str = "did:example:carol";
    const MODULE: &str = "https://example.com/module/threads";

    fn parse_time(value: &str) -> chrono::DateTime<chrono::Utc> {
        value.parse().expect("valid timestamp")
    }

    fn grant(id: &str, grantor: &str, grantee: &str) -> PermissionGrant {
        PermissionGrant {
            id: id.to_string(),
            grantor: grantor.to_string(),
            grantee: grantee.to_string(),
            date_granted: parse_time("2025-01-01T00:00:00.000000Z"),
            date_expires: parse_time("2025-02-01T00:00:00.000000Z"),
            delegated: Some(true),
            scope: PermissionScope::Records(RecordsScope {
                module: MODULE.to_string(),
                method: RecordsMethod::Write,
                selector: None,
            }),
            conditions: None,
            description: None,
            request_id: None,
            connect_session: None,
        }
    }

    fn control_write() -> Message<Descriptor> {
        serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Records",
                "method": "Write",
                "module": MODULE,
                "modulePath": "$encryption/audience",
                "dataCid": "bafkreighhqlnlu3xumutodqyjeg6dkd6bhuhqydnemkjgoyn7eveukkfai",
                "dataSize": 0,
                "dataFormat": "application/json",
                "dateCreated": "2025-01-10T00:00:00.000000Z",
                "messageTimestamp": "2025-01-10T00:00:00.000000Z"
            },
            "recordId": "control-record"
        }))
        .expect("control write fixture")
    }

    fn context(signer: &str, author: &str) -> AuthorizationContext {
        AuthorizationContext {
            signer: signer.to_string(),
            author: author.to_string(),
            payload: VerifiedAuthorizationPayload::Generic(AuthorizationPayloadData {
                descriptor_cid: String::new(),
                delegated_grant_id: None,
                permission_grant_id: None,
                permission_grant_ids: None,
                module_role: None,
            }),
            permission_grant_invocation: PermissionGrantInvocation::None,
            author_delegated_grant: None,
            owner: None,
        }
    }

    async fn resolve_actor(
        message: &Message<Descriptor>,
        signature: &AuthorizationContext,
        store: &MemoryMessageStore,
    ) -> Result<ControlActor, PermissionError> {
        resolve_control_actor(TENANT, message, signature, MODULE, "member", store).await
    }

    // Covers: DWN-AUTH-001, DWN-AUTH-002, DWN-PROTO-003
    // Signer, semantic author and owner stay distinct. Each branch resolves to
    // the grantor whose authority is evaluated, never to a delegate's own
    // position.
    #[tokio::test]
    async fn actor_precedence_resolves_grantor_not_delegate() {
        let store = MemoryMessageStore::default();
        let message = control_write();

        // 1. Author-delegate resolves to the grantor; the delegated grant
        // proves signature authority but is not attached as the actor's grant.
        let mut delegated = context(DELEGATE, AUTHOR);
        delegated.author_delegated_grant = Some(grant("g1", AUTHOR, DELEGATE));
        let actor = resolve_actor(&message, &delegated, &store)
            .await
            .expect("author delegation resolves");
        assert_eq!(actor.did, AUTHOR, "the grantor is the effective actor");
        assert!(
            actor.grant.is_none(),
            "delegated grant confers no authority"
        );

        // 2. Owner-delegate resolves to the owner, with no grant attached.
        let mut owner_delegated = context(AUTHOR, AUTHOR);
        owner_delegated.owner = Some(OwnerAuthorization {
            owner: TENANT.to_string(),
            signer: DELEGATE.to_string(),
            delegated_grant: Some(grant("g2", TENANT, DELEGATE)),
        });
        let actor = resolve_actor(&message, &owner_delegated, &store)
            .await
            .expect("owner delegation resolves");
        assert_eq!(actor.did, TENANT);
        assert!(actor.grant.is_none());

        // 3. Verified owner stands on its own identity, with no grant.
        let mut owned = context(AUTHOR, AUTHOR);
        owned.owner = Some(OwnerAuthorization {
            owner: TENANT.to_string(),
            signer: TENANT.to_string(),
            delegated_grant: None,
        });
        let actor = resolve_actor(&message, &owned, &store)
            .await
            .expect("verified owner resolves");
        assert_eq!(actor.did, TENANT);
        assert!(actor.grant.is_none());

        // 4. Plain author, nothing invoked.
        let actor = resolve_actor(&message, &context(AUTHOR, AUTHOR), &store)
            .await
            .expect("plain author resolves");
        assert_eq!(actor.did, AUTHOR);
        assert!(actor.grant.is_none());
    }

    // Covers: DWN-AUTH-002
    // A delegate acting for the tenant is evaluated as the tenant grantor, not
    // as the delegate's own identity.
    #[tokio::test]
    async fn tenant_delegate_resolves_to_the_tenant_grantor() {
        let store = MemoryMessageStore::default();
        let message = control_write();

        let mut tenant_delegated = context(DELEGATE, TENANT);
        tenant_delegated.author_delegated_grant = Some(grant("g3", TENANT, DELEGATE));
        let actor = resolve_actor(&message, &tenant_delegated, &store)
            .await
            .expect("tenant delegation resolves");
        assert_eq!(
            actor.did, TENANT,
            "a delegate of the tenant resolves to the tenant grantor"
        );
    }

    // Covers: DWN-AUTH-002
    // A delegated grant that does not cover the referenced role path fails the
    // write rather than falling through to role-action checks.
    #[tokio::test]
    async fn delegated_grant_must_cover_the_role_path() {
        let store = MemoryMessageStore::default();
        let message = control_write();

        let mut unrelated = grant("g11", AUTHOR, DELEGATE);
        unrelated.scope = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: MODULE.to_string(),
            selector: Some(crate::permissions::RecordsSelector::ModulePath(
                crate::permissions::ModulePath("other".to_string()),
            )),
        });
        let mut delegated = context(DELEGATE, AUTHOR);
        delegated.author_delegated_grant = Some(unrelated);
        assert!(
            resolve_actor(&message, &delegated, &store).await.is_err(),
            "a delegated grant over another module path must not cover the role"
        );
    }

    // Covers: DWN-AUTH-001, DWN-PROTO-003
    // Requirement 8: an asserted owner must be the tenant. The author-delegate
    // branch is validated before owner selection, so without an up-front check
    // a write asserting a foreign owner would be admitted with that assertion
    // never examined.
    #[tokio::test]
    async fn an_owner_that_is_not_the_tenant_is_rejected_whichever_branch_would_win() {
        let store = MemoryMessageStore::default();
        let message = control_write();
        let foreign = |signature: &mut AuthorizationContext| {
            signature.owner = Some(OwnerAuthorization {
                owner: "did:example:other-dwn".to_string(),
                signer: "did:example:other-dwn".to_string(),
                delegated_grant: None,
            });
        };

        // Owner branch: nothing else could have admitted this.
        let mut owned = context(AUTHOR, AUTHOR);
        foreign(&mut owned);
        assert!(
            resolve_actor(&message, &owned, &store).await.is_err(),
            "an owner from another tenant must not authorize a control write"
        );

        // Author-delegate branch, which validates before owner selection: the
        // foreign owner must still be rejected rather than shadowed.
        let mut shadowed = context(DELEGATE, AUTHOR);
        shadowed.author_delegated_grant = Some(grant("g7", AUTHOR, DELEGATE));
        foreign(&mut shadowed);
        assert!(
            resolve_actor(&message, &shadowed, &store).await.is_err(),
            "a foreign owner assertion must not be ignored because another branch wins"
        );

        // The same delegation without the foreign assertion is fine, so the
        // rejection above is the owner check and not the delegation.
        let mut clean = context(DELEGATE, AUTHOR);
        clean.author_delegated_grant = Some(grant("g7", AUTHOR, DELEGATE));
        assert!(
            resolve_actor(&message, &clean, &store).await.is_ok(),
            "the delegation itself is valid"
        );
    }

    // Covers: DWN-AUTH-004, DWN-AUTH-005
    // A grant's window is checked against the message's own timestamp, not the
    // clock. Revoking a grant stops writes made after the revocation without
    // retroactively unmaking ones that were valid when they happened — the same
    // reason repair never re-fetches grants.
    #[tokio::test]
    async fn grant_validity_is_judged_at_the_message_timestamp() {
        let store = MemoryMessageStore::default();
        let message = control_write();

        // Message is dated 2025-01-10. A grant starting after it is not yet
        // active, whatever the wall clock says.
        let mut not_yet = grant("g8", AUTHOR, DELEGATE);
        not_yet.date_granted = parse_time("2025-02-01T00:00:00.000000Z");
        let mut future = context(DELEGATE, AUTHOR);
        future.author_delegated_grant = Some(not_yet);
        assert!(
            resolve_actor(&message, &future, &store).await.is_err(),
            "a grant that had not started confers nothing"
        );

        // Expiring exactly at the message timestamp is expired: the window is
        // half-open, so a message at the boundary is outside it.
        let mut at_expiry = grant("g9", AUTHOR, DELEGATE);
        at_expiry.date_expires = parse_time("2025-01-10T00:00:00.000000Z");
        let mut boundary = context(DELEGATE, AUTHOR);
        boundary.author_delegated_grant = Some(at_expiry);
        assert!(
            resolve_actor(&message, &boundary, &store).await.is_err(),
            "a grant expiring at the message timestamp does not cover it"
        );

        // One instant earlier still covers it.
        let mut just_before = grant("g10", AUTHOR, DELEGATE);
        just_before.date_expires = parse_time("2025-01-10T00:00:00.000001Z");
        let mut inside = context(DELEGATE, AUTHOR);
        inside.author_delegated_grant = Some(just_before);
        assert!(
            resolve_actor(&message, &inside, &store).await.is_ok(),
            "a timestamp inside the window remains valid"
        );
    }

    // Covers: DWN-AUTH-004
    #[tokio::test]
    async fn an_invalid_grant_fails_the_write_rather_than_being_ignored() {
        let store = MemoryMessageStore::default();
        let message = control_write();

        // Grantee mismatch: the grant names someone other than the signer.
        let mut wrong_grantee = context(DELEGATE, AUTHOR);
        wrong_grantee.author_delegated_grant = Some(grant("g4", AUTHOR, "did:example:mallory"));
        assert!(
            resolve_actor(&message, &wrong_grantee, &store)
                .await
                .is_err(),
            "a grant issued to someone else must not authorize this signer"
        );

        // Expired before the message timestamp.
        let mut expired_grant = grant("g5", AUTHOR, DELEGATE);
        expired_grant.date_expires = parse_time("2025-01-02T00:00:00.000000Z");
        let mut expired = context(DELEGATE, AUTHOR);
        expired.author_delegated_grant = Some(expired_grant);
        assert!(
            resolve_actor(&message, &expired, &store).await.is_err(),
            "an expired grant confers nothing"
        );

        // Publication-required cannot authorize a control record, which is
        // never published.
        let mut publish_required = grant("g6", AUTHOR, DELEGATE);
        publish_required.conditions = Some(PermissionConditions {
            publication: Some(PermissionConditionPublication::Required),
        });
        let mut conditioned = context(DELEGATE, AUTHOR);
        conditioned.author_delegated_grant = Some(publish_required);
        assert!(
            resolve_actor(&message, &conditioned, &store).await.is_err(),
            "a grant requiring publication cannot authorize an unpublished control"
        );
    }
}

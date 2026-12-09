//! Canonical Records collection visibility plan.
//!
//! Covers `DWN-REC-001`: every read surface derives its visible population
//! from this one plan, so a record readable by one method is readable by all
//! for equivalent input. Covers `DWN-REC-005`: snapshot and event selection
//! stay distinct projections over the same authorization.
//!
//! Query, Count, and both Subscribe paths previously built their
//! authorization and store filters in four parallel inline blocks. This module
//! is the single implementation behind all of them: [`authorize_collection`]
//! resolves who the requester is, and [`collection_filters`] projects that
//! outcome onto store filters for one [`PlanMode`]. Authorization and
//! projection stay distinct phases sharing one auth outcome, so the
//! event-log path builds both filter sets without authorizing twice.

use crate::descriptors::records::DateSort;
use crate::filters::message_filters::Records as RecordsFilter;
use crate::filters::Filters;
use crate::permissions::{self, AuthorizationContext};
use crate::{Descriptor, Message};

use super::common::{
    authorize_module_query_or_subscribe, filter_includes_published_records,
    grant_authorization_error, non_owner_records_event_filters, non_owner_records_filters,
    owner_records_event_filter, owner_records_filter, published_records_event_filter,
    published_records_filter, should_module_authorize, ModuleAuthorizationError,
};
use super::control;
use super::RecordsAuthorizationKind;

/// Which projection of visible state a filter set selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanMode {
    /// Current latest writes only.
    Snapshot,
    /// Writes and deletes for event delivery.
    Event,
}

/// Who a collection request is authorized as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityClass {
    Owner,
    Published,
    NonOwner,
}

/// The outcome of collection authorization: everything [`collection_filters`]
/// needs, and nothing it must recompute.
#[derive(Debug, Clone)]
pub(crate) struct CollectionAuthorization {
    pub visibility: VisibilityClass,
    pub author: Option<String>,
    pub module_authorized: bool,
    /// Whether an invoked grant covered the request at open. Retained for
    /// delivery-time revalidation of mutable grant state.
    pub grant_authorized: bool,
}

/// Resolves the visibility plan for one collection request: anonymous
/// published fast path, grant check, invoked-role check, then owner versus
/// non-owner classification. Role policy is resolved at `request_timestamp`,
/// never blindly newest.
pub(crate) async fn authorize_collection<MessageStore>(
    tenant: &str,
    message: &Message<Descriptor>,
    filter: &RecordsFilter,
    signature: Option<&AuthorizationContext>,
    message_store: &MessageStore,
    request_timestamp: &str,
    kind: RecordsAuthorizationKind,
) -> Result<CollectionAuthorization, ModuleAuthorizationError>
where
    MessageStore: crate::stores::MessageStore + Sync,
{
    if filter_includes_published_records(filter) && signature.is_none() {
        return Ok(CollectionAuthorization {
            visibility: VisibilityClass::Published,
            author: None,
            module_authorized: false,
            grant_authorized: false,
        });
    }
    let signature = signature
        .ok_or_else(|| "AuthenticateJwsMissing: authorization signature is required".to_string())?;

    let control_only = control::filter_targets_only_controls(filter);
    if control_only {
        control::authorize_control_read_request(tenant, message, signature, message_store)
            .await
            .map_err(|error| match error {
                control::ControlValidationError::Internal(detail) => {
                    ModuleAuthorizationError::internal(detail)
                }
                error => ModuleAuthorizationError::Detail(error.to_string()),
            })?;
        // The invoked role or grant was just validated above, so it carries
        // the same candidate weight it would on any other request. Discarding
        // it here would leave a legitimately grant-bearing requester with no
        // branch at all.
        let invoked =
            should_module_authorize(signature) || signature.permission_grant_id().is_some();
        return Ok(CollectionAuthorization {
            visibility: if signature.author == tenant {
                VisibilityClass::Owner
            } else {
                VisibilityClass::NonOwner
            },
            author: Some(signature.author.clone()),
            module_authorized: invoked,
            grant_authorized: invoked,
        });
    }

    let grant_authorized = {
        permissions::authorize_delegated_records_query_or_subscribe(
            message,
            filter,
            signature,
            message_store,
        )
        .await
        .map_err(grant_authorization_error)?;
        permissions::authorize_records_query_or_subscribe_with_grant(
            tenant,
            message,
            filter,
            signature,
            message_store,
        )
        .await
        .map_err(grant_authorization_error)?
    };
    if should_module_authorize(signature) {
        authorize_module_query_or_subscribe(
            tenant,
            filter,
            signature,
            message_store,
            request_timestamp,
            kind,
        )
        .await?;
    }
    let module_authorized = should_module_authorize(signature) || grant_authorized;
    if signature.author == tenant {
        Ok(CollectionAuthorization {
            visibility: VisibilityClass::Owner,
            author: Some(signature.author.clone()),
            module_authorized,
            grant_authorized,
        })
    } else {
        Ok(CollectionAuthorization {
            visibility: VisibilityClass::NonOwner,
            author: Some(signature.author.clone()),
            module_authorized,
            grant_authorized,
        })
    }
}

/// Projects an authorized plan onto store filters for one [`PlanMode`].
pub(crate) fn collection_filters(
    auth: &CollectionAuthorization,
    filter: &RecordsFilter,
    date_sort: Option<&DateSort>,
    mode: PlanMode,
) -> Filters {
    match (auth.visibility, mode) {
        (VisibilityClass::Published, PlanMode::Snapshot) => {
            Filters::from(published_records_filter(filter, date_sort))
        }
        (VisibilityClass::Published, PlanMode::Event) => {
            Filters::from(published_records_event_filter(filter))
        }
        (VisibilityClass::Owner, PlanMode::Snapshot) => {
            Filters::from(owner_records_filter(filter, date_sort))
        }
        (VisibilityClass::Owner, PlanMode::Event) => {
            Filters::from(owner_records_event_filter(filter))
        }
        (VisibilityClass::NonOwner, PlanMode::Snapshot) => {
            let author = auth
                .author
                .as_deref()
                .expect("non-owner authorization always carries the semantic author");
            Filters::from(non_owner_records_filters(
                filter,
                date_sort,
                author,
                auth.module_authorized,
                control::filter_pins_an_audience_scope(filter),
            ))
        }
        (VisibilityClass::NonOwner, PlanMode::Event) => {
            let author = auth
                .author
                .as_deref()
                .expect("non-owner authorization always carries the semantic author");
            Filters::from(non_owner_records_event_filters(
                filter,
                author,
                auth.module_authorized,
                control::filter_pins_an_audience_scope(filter),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::auth::jws::{AuthorizationPayloadData, PermissionGrantInvocation};
    use crate::descriptors::MessageDescriptor;
    use crate::encryption::ENCRYPTION_CONTROL_AUDIENCE_PATH;
    use crate::permissions::VerifiedAuthorizationPayload;
    use crate::stores::memory::MemoryMessageStore;
    use crate::stores::{KeyValues, MessageQueryResult, MessageStore};
    use crate::{Filter, FilterKey, MessageSort, Pagination, Value};

    const PLAN_TENANT: &str = "did:example:alice";
    const PLAN_AUTHOR: &str = "did:example:bob";

    fn auth_ctx(author: &str) -> AuthorizationContext {
        AuthorizationContext {
            signer: author.to_string(),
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

    fn write_row(record_id: &str, published: bool) -> (Message<Descriptor>, KeyValues) {
        let message: Message<Descriptor> = serde_json::from_value(json!({
            "descriptor": {
                "interface": "Records",
                "method": "Write",
                "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                "dateCreated": "2025-01-01T00:00:00.000000Z",
                "dataCid": "bafkreighhqlnlu3xumutodqyjeg6dkd6bhuhqydnemkjgoyn7eveukkfai",
                "dataSize": 0,
                "dataFormat": "application/json",
                "module": "https://example.com/module/threads",
                "modulePath": "thread/message",
                "recipient": PLAN_TENANT
            },
            "recordId": record_id,
            "contextId": "thread-1"
        }))
        .expect("write row must deserialize");
        let indexes = BTreeMap::from([
            (
                "interface".to_string(),
                Value::String("Records".to_string()),
            ),
            ("method".to_string(), Value::String("Write".to_string())),
            ("recordId".to_string(), Value::String(record_id.to_string())),
            ("published".to_string(), Value::Bool(published)),
            ("isLatestBaseState".to_string(), Value::Bool(true)),
            (
                "messageTimestamp".to_string(),
                Value::String("2025-01-01T00:00:00.000000Z".to_string()),
            ),
        ]);
        (message, indexes)
    }

    fn published_clause(set: &BTreeMap<FilterKey, Filter<Value>>) -> Option<bool> {
        match set.get(&FilterKey::Index("published".to_string())) {
            Some(Filter::Equal(Value::Bool(published))) => Some(*published),
            _ => None,
        }
    }

    // Covers: DWN-REC-001, DWN-AUTH-001
    #[test]
    fn visibility_classes_select_expected_filter_shapes() {
        let filter = RecordsFilter::default();

        let owner = CollectionAuthorization {
            visibility: VisibilityClass::Owner,
            author: Some(PLAN_TENANT.to_string()),
            module_authorized: false,
            grant_authorized: false,
        };
        let owner_sets = collection_filters(&owner, &filter, None, PlanMode::Snapshot).set;
        assert_eq!(owner_sets.len(), 1, "owner sees one un-narrowed set");
        assert!(
            !owner_sets[0].contains_key(&FilterKey::Index("author".to_string())),
            "owner set must not narrow by author"
        );
        assert!(
            !owner_sets[0].contains_key(&FilterKey::Index("recipient".to_string())),
            "owner set must not narrow by recipient"
        );

        let published = CollectionAuthorization {
            visibility: VisibilityClass::Published,
            author: None,
            module_authorized: false,
            grant_authorized: false,
        };
        let published_sets = collection_filters(&published, &filter, None, PlanMode::Snapshot).set;
        assert_eq!(published_sets.len(), 1);
        assert_eq!(
            published_clause(&published_sets[0]),
            Some(true),
            "published set exposes published records only"
        );

        let non_owner = CollectionAuthorization {
            visibility: VisibilityClass::NonOwner,
            author: Some(PLAN_AUTHOR.to_string()),
            module_authorized: false,
            grant_authorized: false,
        };
        let non_owner_sets = collection_filters(&non_owner, &filter, None, PlanMode::Snapshot).set;
        assert_eq!(
            non_owner_sets.len(),
            3,
            "non-owner without grant/role sees published plus author plus recipient sets"
        );
        assert!(non_owner_sets
            .iter()
            .any(|set| published_clause(set) == Some(true)));
        assert!(non_owner_sets.iter().any(|set| {
            set.get(&FilterKey::Index("author".to_string()))
                == Some(&Filter::Equal(Value::String(PLAN_AUTHOR.to_string())))
        }));
    }

    // Covers: DWN-REC-005
    #[test]
    fn snapshot_and_event_modes_differ_only_in_method_selection() {
        let owner = CollectionAuthorization {
            visibility: VisibilityClass::Owner,
            author: Some(PLAN_TENANT.to_string()),
            module_authorized: false,
            grant_authorized: false,
        };
        let filter = RecordsFilter::default();
        let snapshot = collection_filters(&owner, &filter, None, PlanMode::Snapshot).set;
        let event = collection_filters(&owner, &filter, None, PlanMode::Event).set;
        assert_eq!(snapshot.len(), 1);
        assert_eq!(event.len(), 1);

        assert_eq!(
            snapshot[0].get(&FilterKey::Index("method".to_string())),
            Some(&Filter::Equal(Value::String("Write".to_string()))),
            "snapshot selects latest writes only"
        );
        assert!(
            snapshot[0].contains_key(&FilterKey::Index("isLatestBaseState".to_string())),
            "snapshot is pinned to latest base state"
        );
        match event[0].get(&FilterKey::Index("method".to_string())) {
            Some(Filter::OneOf(methods)) => assert!(
                methods.contains(&Value::String("Write".to_string()))
                    && methods.contains(&Value::String("Delete".to_string())),
                "event selects writes and deletes, got {methods:?}"
            ),
            other => panic!("event must select writes and deletes, got {other:?}"),
        }
        assert!(
            !event[0].contains_key(&FilterKey::Index("isLatestBaseState".to_string())),
            "event delivery is not pinned to latest base state"
        );
    }

    // Covers: DWN-REC-001
    #[tokio::test]
    async fn owner_and_anonymous_agree_on_published_population() {
        let store = MemoryMessageStore::default();
        for (record_id, published) in [("published-record", true), ("private-record", false)] {
            let (message, indexes) = write_row(record_id, published);
            store
                .put(PLAN_TENANT, message, indexes)
                .await
                .expect("seed row must store");
        }
        let filter = RecordsFilter::default();

        let owner_ctx = auth_ctx(PLAN_TENANT);
        let (probe, _) = write_row("probe", true);
        let owner = authorize_collection(
            PLAN_TENANT,
            &probe,
            &filter,
            Some(&owner_ctx),
            &store,
            "2025-01-01T00:00:00.000000Z",
            RecordsAuthorizationKind::Query,
        )
        .await
        .expect("owner must authorize");
        assert_eq!(owner.visibility, VisibilityClass::Owner);
        let owner_filters = collection_filters(&owner, &filter, None, PlanMode::Snapshot);
        let owner_found = store
            .query(PLAN_TENANT, owner_filters.clone(), None, None, None)
            .await
            .expect("owner query must succeed");
        assert_eq!(owner_found.messages.len(), 2);
        let owner_count = store
            .count(PLAN_TENANT, owner_filters, None, None)
            .await
            .expect("owner count must succeed");
        assert_eq!(
            owner_count, 2,
            "count over the same plan must equal the query population"
        );

        let anonymous = authorize_collection(
            PLAN_TENANT,
            &probe,
            &filter,
            None,
            &store,
            "2025-01-01T00:00:00.000000Z",
            RecordsAuthorizationKind::Query,
        )
        .await
        .expect("anonymous published request must authorize");
        assert_eq!(anonymous.visibility, VisibilityClass::Published);
        let anon_found = store
            .query(
                PLAN_TENANT,
                collection_filters(&anonymous, &filter, None, PlanMode::Snapshot),
                None,
                None,
                None,
            )
            .await
            .expect("anonymous query must succeed");
        assert_eq!(
            anon_found.messages.len(),
            1,
            "anonymous sees published only"
        );
    }

    fn grant_ctx(author: &str, grant_id: &str) -> AuthorizationContext {
        AuthorizationContext {
            signer: author.to_string(),
            author: author.to_string(),
            payload: VerifiedAuthorizationPayload::Generic(AuthorizationPayloadData {
                descriptor_cid: String::new(),
                delegated_grant_id: None,
                permission_grant_id: Some(grant_id.to_string()),
                permission_grant_ids: None,
                module_role: None,
            }),
            permission_grant_invocation: PermissionGrantInvocation::Single(grant_id.to_string()),
            author_delegated_grant: None,
            owner: None,
        }
    }

    struct FailingGrantStore;

    impl crate::stores::MessageStore for FailingGrantStore {
        async fn open(&mut self) -> Result<(), crate::errors::MessageStoreError> {
            Ok(())
        }

        async fn close(&mut self) {}

        async fn put<D>(
            &self,
            _tenant: &str,
            _message: Message<D>,
            _indexes: KeyValues,
        ) -> Result<(), crate::errors::MessageStoreError>
        where
            D: MessageDescriptor + Send,
            Message<Descriptor>: From<Message<D>>,
        {
            unimplemented!("grant lookup stub never stores")
        }

        async fn get(
            &self,
            _tenant: &str,
            _cid: &str,
        ) -> Result<Option<Message<Descriptor>>, crate::errors::MessageStoreError> {
            unimplemented!("grant lookup stub never reads by cid")
        }

        async fn query(
            &self,
            _tenant: &str,
            _filters: Filters,
            _sort: Option<MessageSort>,
            _pagination: Option<Pagination>,
            _record_limit: Option<crate::stores::RecordLimitOccupancy>,
        ) -> Result<MessageQueryResult, crate::errors::MessageStoreError> {
            Err(crate::errors::MessageStoreError::StoreError(
                crate::errors::StoreError::InternalException(
                    "injected grant lookup failure".to_string(),
                ),
            ))
        }

        async fn count(
            &self,
            _tenant: &str,
            _filters: Filters,
            _sort: Option<MessageSort>,
            _record_limit: Option<crate::stores::RecordLimitOccupancy>,
        ) -> Result<u64, crate::errors::MessageStoreError> {
            unimplemented!("grant lookup stub never counts")
        }

        async fn delete(
            &self,
            _tenant: &str,
            _cid: &str,
        ) -> Result<(), crate::errors::MessageStoreError> {
            unimplemented!("grant lookup stub never deletes")
        }

        async fn clear(&self) -> Result<(), crate::errors::MessageStoreError> {
            unimplemented!("grant lookup stub never clears")
        }
    }

    async fn authorize_with_grant<S>(
        store: &S,
        filter: &RecordsFilter,
        grant_id: &str,
    ) -> Result<CollectionAuthorization, ModuleAuthorizationError>
    where
        S: crate::stores::MessageStore + Sync,
    {
        let (probe, _) = write_row("probe", true);
        authorize_collection(
            PLAN_TENANT,
            &probe,
            filter,
            Some(&grant_ctx(PLAN_AUTHOR, grant_id)),
            store,
            "2025-01-01T00:00:00.000000Z",
            RecordsAuthorizationKind::Query,
        )
        .await
    }

    // A store failure while resolving the invoked grant says nothing about
    // the requester's authority, so it must propagate as 500, not deny.
    #[tokio::test]
    async fn grant_store_failure_is_internal_not_denial() {
        let error =
            authorize_with_grant(&FailingGrantStore, &RecordsFilter::default(), "bogus-grant")
                .await
                .expect_err("grant lookup failure must fail authorization");
        assert!(
            matches!(error, ModuleAuthorizationError::Internal(_)),
            "store failure must be Internal, got: {error}"
        );
        assert!(!error.is_denial(), "store failure must not count as denial");
        assert_eq!(error.into_status().code, 500);
    }

    // The same holds on the control-only path: a grant lookup failure during
    // control authorization is operational, not a denial.
    #[tokio::test]
    async fn control_grant_store_failure_is_internal_not_denial() {
        let filter = RecordsFilter {
            module_path: Some(ENCRYPTION_CONTROL_AUDIENCE_PATH.to_string()),
            ..Default::default()
        };
        let error = authorize_with_grant(&FailingGrantStore, &filter, "bogus-grant")
            .await
            .expect_err("control grant lookup failure must fail authorization");
        assert!(
            matches!(error, ModuleAuthorizationError::Internal(_)),
            "control store failure must be Internal, got: {error}"
        );
        assert!(
            !error.is_denial(),
            "control store failure must not count as denial"
        );
        assert_eq!(error.into_status().code, 500);
    }

    // A classified grant denial (here: no such grant) stays a 401.
    #[tokio::test]
    async fn missing_grant_is_denial_not_internal() {
        let store = MemoryMessageStore::default();
        let error = authorize_with_grant(&store, &RecordsFilter::default(), "bogus-grant")
            .await
            .expect_err("missing grant must fail authorization");
        assert!(
            matches!(error, ModuleAuthorizationError::Detail(_)),
            "missing grant must be Detail, got: {error}"
        );
        assert!(error.is_denial(), "missing grant must count as denial");
        assert_eq!(error.into_status().code, 401);
    }
}

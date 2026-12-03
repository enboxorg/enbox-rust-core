use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use chrono::Utc;

use crate::auth::resolver::DidResolver;
use crate::descriptors::records::{records_write_descriptor, strip_encoded_data, write_fields};
use crate::descriptors::{
    Descriptor, MessageDescriptor, Messages, MessagesSubscribeDescriptor, Records,
    RecordsWriteDescriptor as WriteDescriptor,
};
use crate::dwn::HandlerContext;
use crate::events::MessageEvent;
use crate::filters::matches_filters;
use crate::filters::{Filter, FilterKey, Filters};
use crate::handlers::guarded_subscription::{
    create_guarded_subscription, DeliveryDecision, GuardedSubscription,
};
use crate::handlers::messages::authorization::{
    authorize_query_or_subscribe, MessageAuthorizationKind, MessagesAuthorization,
};
use crate::handlers::messages::query::query_fingerprint_scopes;
use crate::handlers::records::common::message_record_id;
use crate::permissions::{self};
use crate::replies::messages;
use crate::stores::replication_feed_reader::build_token;
use crate::stores::{
    EventLogSubscribeOptions, EventSubscription, MessageStore, ReplicationFeedReader,
    SubscriptionError, SubscriptionErrorCode, SubscriptionListener, SubscriptionMessage,
};
use crate::{Handler, Response, Value};
use crate::{MapValue, Message};

use super::common::*;

#[derive(Clone)]
pub struct MessagesSubscribeHandler<MessageStore, EventLog, FeedReader> {
    message_store: MessageStore,
    event_log: EventLog,
    replication_feed_reader: Option<FeedReader>,
    did_resolver: Option<Arc<dyn DidResolver>>,
}

pub struct SubscribeReply {
    pub reply: Response<messages::Subscription>,
    /// The live subscription handle from the store-driven path. The one-shot request handler reads
    /// only `reply`, so this is unread within the lib build (it is exercised by tests and mirrors
    /// [`super::super::records::RecordsSubscribeReply`], whose handle is consumed by the desktop
    /// websocket runtime).
    #[allow(dead_code)]
    pub subscription: Option<EventSubscription>,
}

impl<MessageStore, EventLog, FeedReader> Handler
    for MessagesSubscribeHandler<MessageStore, EventLog, FeedReader>
where
    MessageStore: crate::stores::MessageStore + Clone + Send + Sync + 'static,
    EventLog: crate::stores::EventLog + Clone + Send + Sync + 'static,
    FeedReader: ReplicationFeedReader + Clone + Send + Sync + 'static,
{
    type Reply = messages::Subscription;
    type Descriptor = MessagesSubscribeDescriptor;

    fn handle(
        &self,
        ctx: HandlerContext<'_, Self::Descriptor>,
    ) -> impl Future<Output = Response<messages::Subscription>> + Send {
        // `handle_subscribe` is shared with the store-driven subscription path (which supplies a
        // real listener), so it stays an inherent method and re-parses internally. Here we drive it
        // with a no-op listener for the one-shot request path.
        async move {
            self.handle_subscribe(ctx.tenant, &ctx.message, Box::new(|_| {}))
                .await
                .reply
        }
    }
}

impl<MessageStore, EventLog, FeedReader>
    MessagesSubscribeHandler<MessageStore, EventLog, FeedReader>
{
    pub fn new(
        message_store: MessageStore,
        event_log: EventLog,
        replication_feed_reader: Option<FeedReader>,
        did_resolver: Option<Arc<dyn DidResolver>>,
    ) -> Self {
        Self {
            message_store,
            event_log,
            replication_feed_reader,
            did_resolver,
        }
    }
}

impl<MessageStore, EventLog, FeedReader>
    MessagesSubscribeHandler<MessageStore, EventLog, FeedReader>
where
    MessageStore: crate::stores::MessageStore + Clone + Send + Sync + 'static,
    EventLog: crate::stores::EventLog + Clone + Send + Sync + 'static,
    FeedReader: ReplicationFeedReader + Clone + Send + Sync + 'static,
{
    pub async fn handle_subscribe(
        &self,
        tenant: &str,
        message: &Message<Descriptor>,
        listener: SubscriptionListener,
    ) -> SubscribeReply {
        let descriptor = match messages_subscribe_descriptor(message) {
            Ok(descriptor) => descriptor,
            Err(detail) => return subscribe_reply(Response::bad_request(detail.to_string()), None),
        };

        let auth_context = match permissions::validate_authorization_signature(
            message,
            self.did_resolver.as_deref(),
            true,
        )
        .await
        {
            Ok(Some(authorization)) => authorization,
            Ok(None) => {
                return subscribe_reply(
                    Response::unauthorized(
                        "MessagesSubscribeAuthorizationFailed: message failed authorization"
                            .to_string(),
                    ),
                    None,
                )
            }
            Err(permissions::AuthorizationValidationError::BadRequest(detail)) => {
                return subscribe_reply(Response::bad_request(detail.to_string()), None)
            }
            Err(permissions::AuthorizationValidationError::Unauthorized(detail)) => {
                return subscribe_reply(Response::unauthorized(detail.to_string()), None)
            }
            Err(error) => return subscribe_reply(Response::bad_request(error.to_string()), None),
        };

        let authorization = match authorize_query_or_subscribe(
            tenant,
            message,
            &descriptor.filters,
            &auth_context,
            &self.message_store,
            MessageAuthorizationKind::Subscribe,
        )
        .await
        {
            Ok(authorization) => authorization,
            Err(details) => {
                return subscribe_reply(
                    Response::unauthorized(format!(
                        "MessagesSubscribeAuthorizationFailed: {details}"
                    )),
                    None,
                );
            }
        };

        let subscription_id = match message.cid() {
            Ok(cid) => cid.to_string(),
            Err(err) => {
                return subscribe_reply(
                    Response::bad_request(format!("MessagesSubscribeCidFailed: {err}")),
                    None,
                )
            }
        };

        let caller_filters = messages_filters_to_filters(
            &descriptor.filters,
            authorization.include_shadow_filters(),
        );
        let filters = subscription_filters(caller_filters.clone(), &authorization);
        let (guarded_listener, guard) = guarded_subscription_listener(
            tenant.to_string(),
            message.clone(),
            descriptor.filters.clone(),
            caller_filters,
            auth_context,
            authorization.clone(),
            self.message_store.clone(),
            listener,
        );
        let subscription = match self
            .event_log
            .subscribe(
                tenant,
                &subscription_id,
                guarded_listener,
                Some(EventLogSubscribeOptions {
                    cursor: descriptor.cursor.clone(),
                    filters,
                }),
            )
            .await
        {
            Ok(subscription) => subscription,
            Err(err) => return subscribe_reply(event_log_error_reply(err), None),
        };
        guard.install_close(subscription.close.clone()).await;
        guard.flush().await;
        let mut reply = messages::Subscription {
            subscription_id: Some(subscription.id.clone()),
            role_record_id: authorization.role_record_id().map(str::to_string),
            ..Default::default()
        };
        if authorization.role_record_id().is_none() {
            if let Ok(Some((head, fingerprint))) =
                self.feed_snapshot(tenant, &descriptor.filters).await
            {
                reply.head = Some(head);
                reply.fingerprint = fingerprint;
            }
        }
        subscribe_reply(Response::ok().with_reply(reply), Some(subscription))
    }

    /// Captures a post-installation feed head and its canonical scope fingerprint. Snapshot
    /// failure is best-effort because returning an error after subscription installation would
    /// orphan a live listener.
    async fn feed_snapshot(
        &self,
        tenant: &str,
        filters: &[crate::message_filters::Messages],
    ) -> Result<Option<(crate::ProgressToken, Option<String>)>, crate::errors::EventLogError> {
        let Some(reader) = &self.replication_feed_reader else {
            return Ok(None);
        };

        let head = match reader.log_bounds(tenant).await? {
            Some((_, latest)) => latest,
            None => {
                let epoch = reader.epoch().await?;
                build_token(tenant, &epoch, 0, None)
            }
        };
        let fingerprint = match query_fingerprint_scopes(filters) {
            Some(scopes) => Some(reader.fingerprint(tenant, &scopes).await?.hex()),
            None => None,
        };
        Ok(Some((head, fingerprint)))
    }
}

#[allow(clippy::too_many_arguments)]
fn guarded_subscription_listener<MS>(
    tenant: String,
    request: Message<Descriptor>,
    signed_filters: Vec<crate::message_filters::Messages>,
    caller_filters: Option<Filters>,
    auth_context: permissions::AuthorizationContext,
    authorization: MessagesAuthorization,
    message_store: MS,
    listener: SubscriptionListener,
) -> (SubscriptionListener, GuardedSubscription)
where
    MS: MessageStore + Clone + Send + Sync + 'static,
{
    create_guarded_subscription(listener, move |message| {
        let tenant = tenant.clone();
        let request = request.clone();
        let signed_filters = signed_filters.clone();
        let caller_filters = caller_filters.clone();
        let auth_context = auth_context.clone();
        let authorization = authorization.clone();
        let message_store = message_store.clone();
        async move {
            let SubscriptionMessage::Event { cursor, .. } = &message else {
                return DeliveryDecision::Forward(message);
            };
            let cursor = cursor.clone();

            if let Err(detail) = authorize_delivery(
                &tenant,
                &request,
                &signed_filters,
                &auth_context,
                &authorization,
                &message_store,
            )
            .await
            {
                return DeliveryDecision::Fail {
                    cursor,
                    error: SubscriptionError {
                        code: SubscriptionErrorCode::DeliveryAuthorizationFailed,
                        detail,
                    },
                };
            }

            if is_internal_role_wake(&message, &authorization)
                && !event_matches_caller_filters(&message, caller_filters.as_ref())
            {
                return DeliveryDecision::Suppress;
            }

            if authorization.metadata_only() {
                match to_metadata_only(message) {
                    Ok(message) => DeliveryDecision::Forward(message),
                    Err(detail) => DeliveryDecision::Fail {
                        cursor,
                        error: SubscriptionError {
                            code: SubscriptionErrorCode::DeliveryFailed,
                            detail,
                        },
                    },
                }
            } else {
                DeliveryDecision::Forward(message)
            }
        }
    })
}

async fn authorize_delivery<MS>(
    tenant: &str,
    request: &Message<Descriptor>,
    filters: &[crate::message_filters::Messages],
    auth_context: &permissions::AuthorizationContext,
    expected: &MessagesAuthorization,
    message_store: &MS,
) -> Result<(), String>
where
    MS: MessageStore + Clone + Send + Sync + 'static,
{
    if matches!(expected, MessagesAuthorization::Owner) {
        return Ok(());
    }

    // Signature authentication happened when the subscription opened. This projection changes
    // only the effective authorization time consumed by the grant validators.
    let mut delivery_request = request.clone();
    let Descriptor::Messages(messages) = &mut delivery_request.descriptor else {
        return Err("MessagesSubscribe descriptor expected during delivery".to_string());
    };
    let Messages::Subscribe(descriptor) = messages.as_mut() else {
        return Err("MessagesSubscribe descriptor expected during delivery".to_string());
    };
    descriptor.message_timestamp = Utc::now();

    let current = authorize_query_or_subscribe(
        tenant,
        &delivery_request,
        filters,
        auth_context,
        message_store,
        MessageAuthorizationKind::Subscribe,
    )
    .await
    .map_err(|error| error.to_string())?;

    match (expected, current) {
        (MessagesAuthorization::Grant { .. }, MessagesAuthorization::Grant { .. }) => Ok(()),
        (MessagesAuthorization::Role(expected), MessagesAuthorization::Role(current))
            if expected.resolved_role == current.resolved_role =>
        {
            Ok(())
        }
        _ => Err("subscription authorization changed during delivery".to_string()),
    }
}

fn is_internal_role_wake(
    message: &SubscriptionMessage,
    authorization: &MessagesAuthorization,
) -> bool {
    let Some(role_record_id) = authorization.role_record_id() else {
        return false;
    };
    let SubscriptionMessage::Event { event, .. } = message else {
        return false;
    };
    message_record_id(&event.message).as_deref() == Some(role_record_id)
        || event
            .initial_write
            .as_ref()
            .and_then(|write| message_record_id(&write.clone().into()))
            .as_deref()
            == Some(role_record_id)
}

fn event_matches_caller_filters(message: &SubscriptionMessage, filters: Option<&Filters>) -> bool {
    let SubscriptionMessage::Event { event, .. } = message else {
        return false;
    };
    let indexes = event_indexes(event);
    matches_filters(&indexes, filters)
}

fn event_indexes(event: &MessageEvent<Descriptor>) -> MapValue {
    let mut indexes = MapValue::new();
    indexes.insert(
        "interface".to_string(),
        Value::String(event.message.descriptor.interface().to_string()),
    );
    indexes.insert(
        "method".to_string(),
        Value::String(event.message.descriptor.method().to_string()),
    );

    let write = match &event.message.descriptor {
        Descriptor::Records(records) if matches!(records.as_ref(), Records::Write(_)) => {
            Some(event.message.clone())
        }
        Descriptor::Records(records) if matches!(records.as_ref(), Records::Delete(_)) => {
            event.initial_write.clone().map(Into::into)
        }
        _ => None,
    };
    if let Some(write) = write {
        if let Ok(descriptor) = records_write_descriptor(&write) {
            indexes.insert(
                "module".to_string(),
                Value::String(descriptor.module.clone()),
            );
            indexes.insert(
                "modulePath".to_string(),
                Value::String(descriptor.module_path.clone()),
            );
        }
        if let Ok(fields) = write_fields(&write) {
            if let Some(context_id) = &fields.context_id {
                indexes.insert("contextId".to_string(), Value::String(context_id.clone()));
            }
        }
    }
    if let Ok(descriptor) = serde_json::to_value(&event.message.descriptor) {
        if let Some(timestamp) = descriptor.get("messageTimestamp").and_then(|v| v.as_str()) {
            indexes.insert(
                "messageTimestamp".to_string(),
                Value::String(timestamp.to_string()),
            );
        }
    }
    indexes
}

fn to_metadata_only(mut message: SubscriptionMessage) -> Result<SubscriptionMessage, String> {
    let SubscriptionMessage::Event {
        event,
        encoded_data,
        ..
    } = &mut message
    else {
        return Ok(message);
    };

    *encoded_data = None;
    if matches!(event.message.descriptor, Descriptor::Records(_)) {
        strip_encoded_data(&mut event.message).map_err(|error| error.to_string())?;
    }
    if let Some(initial_write) = &mut event.initial_write {
        let mut generic: Message<Descriptor> = initial_write.clone().into();
        strip_encoded_data(&mut generic).map_err(|error| error.to_string())?;
        *initial_write =
            Message::<WriteDescriptor>::try_from(generic).map_err(|error| error.to_string())?;
    }
    Ok(message)
}

fn subscription_filters(
    caller_filters: Option<Filters>,
    authorization: &MessagesAuthorization,
) -> Option<Filters> {
    let Some(role_record_id) = authorization.role_record_id() else {
        return caller_filters;
    };

    let mut filters = caller_filters
        .map(IntoIterator::into_iter)
        .map(Iterator::collect::<Vec<_>>)
        .unwrap_or_default();
    filters.push(BTreeMap::from([
        (
            FilterKey::Index("interface".to_string()),
            Filter::Equal(Value::String("Records".to_string())),
        ),
        (
            FilterKey::Index("recordId".to_string()),
            Filter::Equal(Value::String(role_record_id.to_string())),
        ),
    ]));

    Some(Filters::from(filters))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::messages::authorization::MessagesRoleAuthorization;
    use crate::handlers::records::common::ResolvedModuleRole;
    use crate::stores::replication_feed_reader::build_token;

    const MODULE: &str = "https://example.com/chat";
    const ROLE_PATH: &str = "thread/participant";
    const CONTEXT: &str = "thread-1";
    const FILTER_CONTEXT: &str = "thread-1/message-1";
    const ROLE_ID: &str = "role-record-1";

    fn role_authorization(metadata_only: bool) -> MessagesAuthorization {
        MessagesAuthorization::Role(MessagesRoleAuthorization {
            author: "did:example:bob".to_string(),
            metadata_only,
            resolved_role: ResolvedModuleRole {
                module: MODULE.to_string(),
                module_path: ROLE_PATH.to_string(),
                context_id_prefix: Some(FILTER_CONTEXT.to_string()),
                role_record_id: ROLE_ID.to_string(),
            },
        })
    }

    fn role_write() -> Message<Descriptor> {
        serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Records",
                "method": "Write",
                "messageTimestamp": "2026-01-01T00:00:00.000000Z",
                "dateCreated": "2026-01-01T00:00:00.000000Z",
                "dataCid": "bafkreighhqlnlu3xumutodqyjeg6dkd6bhuhqydnemkjgoyn7eveukkfai",
                "dataSize": 3,
                "dataFormat": "text/plain",
                "module": MODULE,
                "modulePath": ROLE_PATH,
                "recipient": "did:example:bob"
            },
            "recordId": ROLE_ID,
            "contextId": CONTEXT,
            "encodedData": "YWJj"
        }))
        .unwrap()
    }

    fn event_message() -> SubscriptionMessage {
        SubscriptionMessage::Event {
            cursor: build_token("did:example:alice", "epoch", 1, Some("cid-1")),
            event: Box::new(MessageEvent {
                message: role_write(),
                initial_write: None,
            }),
            seq: Some("1".to_string()),
            message_cid: Some("cid-1".to_string()),
            is_latest_base_state: Some(true),
            module: Some(MODULE.to_string()),
            encoded_data: Some("YWJj".to_string()),
        }
    }

    fn subscribe_request() -> Message<Descriptor> {
        serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Messages",
                "method": "Subscribe",
                "messageTimestamp": "2026-01-01T00:00:00.000000Z",
                "filters": [{
                    "interface": "Records",
                    "module": MODULE,
                    "modulePath": "thread/message",
                    "contextIdPrefix": "thread-1/message-1"
                }]
            }
        }))
        .unwrap()
    }

    #[test]
    fn role_subscription_adds_an_internal_record_wake_filter() {
        let caller = Filters::from(BTreeMap::from([(
            FilterKey::Index("module".to_string()),
            Filter::Equal(Value::String(MODULE.to_string())),
        )]));

        let filters = subscription_filters(Some(caller), &role_authorization(false)).unwrap();
        let filters = filters.into_iter().collect::<Vec<_>>();
        assert_eq!(filters.len(), 2);
        assert_eq!(
            filters[1].get(&FilterKey::Index("recordId".to_string())),
            Some(&Filter::Equal(Value::String(ROLE_ID.to_string())))
        );
    }

    #[test]
    fn metadata_projection_removes_detached_and_inline_data() {
        let projected = to_metadata_only(event_message()).unwrap();
        let SubscriptionMessage::Event {
            event,
            encoded_data,
            ..
        } = projected
        else {
            panic!("event expected");
        };
        assert!(encoded_data.is_none());
        assert!(serde_json::to_value(&event.message)
            .unwrap()
            .get("encodedData")
            .is_none());
    }

    #[test]
    fn role_wake_is_forwarded_only_when_it_matches_the_signed_filters() {
        let event = event_message();
        let authorization = role_authorization(false);
        assert!(is_internal_role_wake(&event, &authorization));

        let matching = messages_filters_to_filters(
            &[crate::message_filters::Messages {
                interface: Some("Records".to_string()),
                module: Some(MODULE.to_string()),
                module_path: Some(ROLE_PATH.to_string()),
                context_id_prefix: Some(CONTEXT.to_string()),
                ..Default::default()
            }],
            false,
        );
        assert!(event_matches_caller_filters(&event, matching.as_ref()));

        let nonmatching = messages_filters_to_filters(
            &[crate::message_filters::Messages {
                interface: Some("Records".to_string()),
                module: Some(MODULE.to_string()),
                module_path: Some("thread/message".to_string()),
                context_id_prefix: Some(CONTEXT.to_string()),
                ..Default::default()
            }],
            false,
        );
        assert!(!event_matches_caller_filters(&event, nonmatching.as_ref()));
    }

    #[tokio::test]
    async fn role_delivery_rejects_after_the_resolved_role_record_disappears() {
        use crate::handlers::messages::authorization::tests::{
            exact_filter, role_authorization as auth_context, role_record, role_store, TENANT,
        };

        let (store, _) = role_store().await;
        let request = subscribe_request();
        let filters = vec![exact_filter("thread/message")];
        let auth_context = auth_context();
        let expected = authorize_query_or_subscribe(
            TENANT,
            &request,
            &filters,
            &auth_context,
            &store,
            MessageAuthorizationKind::Subscribe,
        )
        .await
        .expect("active role must authorize subscription");

        authorize_delivery(TENANT, &request, &filters, &auth_context, &expected, &store)
            .await
            .expect("active role must authorize delivery");

        let role_cid = role_record().cid().unwrap().to_string();
        store.delete(TENANT, &role_cid).await.unwrap();
        assert!(
            authorize_delivery(TENANT, &request, &filters, &auth_context, &expected, &store,)
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod feed_tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::cid::generate_dag_pb_cid_from_bytes;
    use crate::encryption::{ENCRYPTION_MODULE_GRANT_KEY_PATH, ENCRYPTION_MODULE_URI};
    use crate::handlers::messages::query::query_fingerprint_scopes;
    use crate::permissions::{PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI};
    use crate::stores::durable_event_log::DurableEventLog;
    use crate::stores::memory::MemoryMessageStore;
    use crate::stores::replication_feed_reader::cid_contribution;
    use crate::stores::wake::InProcessWakeBus;
    use crate::stores::write_resolver::MessageStoreInitialWriteResolver;
    use crate::stores::{EventLog, SubscriptionMessage};
    use crate::testing::{bob_signer, signed_write_message, test_resolver, test_signer, WriteSpec};
    use crate::{message_filters, Descriptor, MapValue, Message, Value};
    use base64::Engine as _;

    const APP: &str = "https://example.com/app";
    const FEED_TENANT: &str = "did:example:alice";
    const GRANTEE: &str = "did:example:bob";

    struct Feed {
        store: MemoryMessageStore,
        event_log: DurableEventLog<MemoryMessageStore, InProcessWakeBus>,
    }

    impl Feed {
        async fn new() -> Self {
            let bus = InProcessWakeBus::new();
            let store = MemoryMessageStore::default().with_waker_publisher(bus.clone());
            let resolver = Arc::new(MessageStoreInitialWriteResolver::new(Arc::new(
                store.clone(),
            )));
            let mut event_log = DurableEventLog::new(store.clone(), bus, Some(resolver), None);
            event_log.open().await.expect("event log opens");
            Self { store, event_log }
        }

        fn handler(
            &self,
        ) -> MessagesSubscribeHandler<
            MemoryMessageStore,
            DurableEventLog<MemoryMessageStore, InProcessWakeBus>,
            MemoryMessageStore,
        > {
            MessagesSubscribeHandler::new(
                self.store.clone(),
                self.event_log.clone(),
                Some(self.store.clone()),
                Some(Arc::new(test_resolver())),
            )
        }

        async fn put(&self, message: serde_json::Value, indexes: MapValue) -> String {
            let parsed: Message<Descriptor> =
                serde_json::from_value(message).expect("fixture message");
            let cid = parsed.cid().expect("fixture cid").to_string();
            self.store
                .put(FEED_TENANT, parsed, indexes)
                .await
                .expect("feed put");
            cid
        }

        async fn put_note(&self, timestamp: &str) -> String {
            let message = signed_write_message(WriteSpec {
                module: APP.to_string(),
                module_path: "note".to_string(),
                published: Some(true),
                ..WriteSpec::new(timestamp)
            })
            .await;
            self.put(
                message,
                MapValue::from([
                    (
                        "interface".to_string(),
                        Value::String("Records".to_string()),
                    ),
                    ("method".to_string(), Value::String("Write".to_string())),
                    ("module".to_string(), Value::String(APP.to_string())),
                    ("modulePath".to_string(), Value::String("note".to_string())),
                    (
                        "messageTimestamp".to_string(),
                        Value::String(timestamp.to_string()),
                    ),
                    ("isLatestBaseState".to_string(), Value::Bool(true)),
                ]),
            )
            .await
        }

        async fn put_note_with_data(&self, timestamp: &str) -> String {
            let data = bytes::Bytes::from_static(b"inline-note");
            let mut message = signed_write_message(WriteSpec {
                module: APP.to_string(),
                module_path: "note".to_string(),
                published: Some(true),
                data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
                data_size: data.len() as u64,
                ..WriteSpec::new(timestamp)
            })
            .await;
            message["encodedData"] =
                serde_json::json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data));
            let record_id = message["recordId"]
                .as_str()
                .expect("note record id")
                .to_string();
            self.put(
                message,
                MapValue::from([
                    (
                        "interface".to_string(),
                        Value::String("Records".to_string()),
                    ),
                    ("method".to_string(), Value::String("Write".to_string())),
                    ("module".to_string(), Value::String(APP.to_string())),
                    ("modulePath".to_string(), Value::String("note".to_string())),
                    ("contextId".to_string(), Value::String(record_id)),
                    (
                        "messageTimestamp".to_string(),
                        Value::String(timestamp.to_string()),
                    ),
                    ("isLatestBaseState".to_string(), Value::Bool(true)),
                ]),
            )
            .await
        }

        async fn put_configure(&self, timestamp: &str) -> String {
            let message = serde_json::json!({
                "descriptor": {
                    "interface": "Modules",
                    "method": "Configure",
                    "messageTimestamp": timestamp,
                    "definition": {
                        "module": APP,
                        "published": true,
                        "types": { "note": {} },
                        "structure": { "note": {} }
                    }
                }
            });
            self.put(
                message,
                MapValue::from([
                    (
                        "interface".to_string(),
                        Value::String("Modules".to_string()),
                    ),
                    ("method".to_string(), Value::String("Configure".to_string())),
                    ("module".to_string(), Value::String(APP.to_string())),
                    (
                        "messageTimestamp".to_string(),
                        Value::String(timestamp.to_string()),
                    ),
                    ("isLatestBaseState".to_string(), Value::Bool(true)),
                ]),
            )
            .await
        }

        async fn put_grant(&self, scope: serde_json::Value, timestamp: &str) -> (String, String) {
            let data = serde_json::to_vec(&serde_json::json!({
                "dateExpires": "2099-01-01T00:00:00.000000Z",
                "scope": scope,
                "delegated": true,
            }))
            .expect("grant data");
            let mut message = signed_write_message(WriteSpec {
                module: PERMISSIONS_MODULE_URI.to_string(),
                module_path: PERMISSIONS_GRANT_PATH.to_string(),
                recipient: Some(GRANTEE.to_string()),
                tags: Some(MapValue::from([(
                    "module".to_string(),
                    Value::String(APP.to_string()),
                )])),
                data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
                data_size: data.len() as u64,
                data_format: "application/json".to_string(),
                ..WriteSpec::new(timestamp)
            })
            .await;
            let record_id = message["recordId"]
                .as_str()
                .expect("grant record id")
                .to_string();
            // Grants carry their payload inline so `fetch_grant` can parse them.
            message["encodedData"] =
                serde_json::json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data));
            let cid = self
                .put(
                    message,
                    MapValue::from([
                        (
                            "interface".to_string(),
                            Value::String("Records".to_string()),
                        ),
                        ("method".to_string(), Value::String("Write".to_string())),
                        (
                            "module".to_string(),
                            Value::String(PERMISSIONS_MODULE_URI.to_string()),
                        ),
                        (
                            "modulePath".to_string(),
                            Value::String(PERMISSIONS_GRANT_PATH.to_string()),
                        ),
                        ("recordId".to_string(), Value::String(record_id.clone())),
                        ("tag.module".to_string(), Value::String(APP.to_string())),
                        (
                            "messageTimestamp".to_string(),
                            Value::String(timestamp.to_string()),
                        ),
                        ("isLatestBaseState".to_string(), Value::Bool(true)),
                    ]),
                )
                .await;
            (record_id, cid)
        }

        async fn put_delivery(&self, path: &str, timestamp: &str) -> String {
            let data = bytes::Bytes::from_static(b"delivery-blob");
            let message = signed_write_message(WriteSpec {
                module: ENCRYPTION_MODULE_URI.to_string(),
                module_path: path.to_string(),
                recipient: Some(GRANTEE.to_string()),
                tags: Some(MapValue::from([
                    ("grantId".to_string(), Value::String("grant-1".to_string())),
                    ("module".to_string(), Value::String(APP.to_string())),
                ])),
                data_cid: generate_dag_pb_cid_from_bytes(&data).to_string(),
                data_size: data.len() as u64,
                ..WriteSpec::new(timestamp)
            })
            .await;
            self.put(
                message,
                MapValue::from([
                    (
                        "interface".to_string(),
                        Value::String("Records".to_string()),
                    ),
                    ("method".to_string(), Value::String("Write".to_string())),
                    (
                        "module".to_string(),
                        Value::String(ENCRYPTION_MODULE_URI.to_string()),
                    ),
                    ("modulePath".to_string(), Value::String(path.to_string())),
                    ("tag.module".to_string(), Value::String(APP.to_string())),
                    (
                        "messageTimestamp".to_string(),
                        Value::String(timestamp.to_string()),
                    ),
                    ("isLatestBaseState".to_string(), Value::Bool(true)),
                ]),
            )
            .await
        }

        async fn put_revocation(&self, grant_id: &str, timestamp: &str) -> String {
            let message = signed_write_message(WriteSpec {
                module: PERMISSIONS_MODULE_URI.to_string(),
                module_path: "grant/revocation".to_string(),
                parent_id: Some(grant_id.to_string()),
                parent_context_id: Some(grant_id.to_string()),
                tags: Some(MapValue::from([(
                    "module".to_string(),
                    Value::String(APP.to_string()),
                )])),
                data_cid: generate_dag_pb_cid_from_bytes(br#"{"description":"revoke"}"#)
                    .to_string(),
                data_size: br#"{"description":"revoke"}"#.len() as u64,
                data_format: "application/json".to_string(),
                ..WriteSpec::new(timestamp)
            })
            .await;
            self.put(
                message,
                MapValue::from([
                    (
                        "interface".to_string(),
                        Value::String("Records".to_string()),
                    ),
                    ("method".to_string(), Value::String("Write".to_string())),
                    (
                        "module".to_string(),
                        Value::String(PERMISSIONS_MODULE_URI.to_string()),
                    ),
                    (
                        "modulePath".to_string(),
                        Value::String("grant/revocation".to_string()),
                    ),
                    ("parentId".to_string(), Value::String(grant_id.to_string())),
                    (
                        "messageTimestamp".to_string(),
                        Value::String(timestamp.to_string()),
                    ),
                    ("isLatestBaseState".to_string(), Value::Bool(true)),
                ]),
            )
            .await
        }
    }

    async fn subscribe_message(
        filters: Vec<message_filters::Messages>,
        grants: Option<Vec<String>>,
        module_role: Option<&str>,
        signer: crate::auth::PrivateJwkSigner,
    ) -> Message<Descriptor> {
        subscribe_message_from(filters, grants, module_role, signer, None).await
    }

    async fn subscribe_message_from(
        filters: Vec<message_filters::Messages>,
        grants: Option<Vec<String>>,
        module_role: Option<&str>,
        signer: crate::auth::PrivateJwkSigner,
        cursor: Option<crate::ProgressToken>,
    ) -> Message<Descriptor> {
        let mut descriptor = serde_json::json!({
            "interface": "Messages",
            "method": "Subscribe",
            "messageTimestamp": "2025-01-02T00:00:00.000000Z",
            "filters": filters,
        });
        if let Some(cursor) = &cursor {
            descriptor["cursor"] = serde_json::to_value(cursor).expect("cursor");
        }
        if let Some(grants) = &grants {
            descriptor["permissionGrantIds"] = serde_json::json!(grants);
        }
        signed_subscribe_message(descriptor, grants, module_role, signer).await
    }

    /// Builds a subscribe request whose `filters` are raw wire JSON, so
    /// `messageTimestamp` range deserialization is exercised.
    async fn subscribe_message_with_wire_filters(
        filters: serde_json::Value,
        cursor: Option<crate::ProgressToken>,
        signer: crate::auth::PrivateJwkSigner,
    ) -> Message<Descriptor> {
        let mut descriptor = serde_json::json!({
            "interface": "Messages",
            "method": "Subscribe",
            "messageTimestamp": "2025-01-02T00:00:00.000000Z",
            "filters": filters,
        });
        if let Some(cursor) = &cursor {
            descriptor["cursor"] = serde_json::to_value(cursor).expect("cursor");
        }
        signed_subscribe_message(descriptor, None, None, signer).await
    }

    async fn signed_subscribe_message(
        descriptor: serde_json::Value,
        grants: Option<Vec<String>>,
        module_role: Option<&str>,
        signer: crate::auth::PrivateJwkSigner,
    ) -> Message<Descriptor> {
        let parsed: Descriptor = serde_json::from_value(descriptor).expect("subscribe descriptor");
        let descriptor = serde_json::to_value(&parsed).expect("canonical descriptor");
        let mut payload = serde_json::json!({
            "descriptorCid": crate::cid::generate_cid_from_serialized(&parsed)
                .expect("descriptor cid")
                .to_string(),
        });
        if let Some(grants) = &grants {
            payload["permissionGrantIds"] = serde_json::json!(grants);
        }
        if let Some(role) = module_role {
            payload["moduleRole"] = serde_json::json!(role);
        }
        let signature = crate::auth::Jws::create(
            serde_json::to_vec(&payload).expect("payload").as_slice(),
            &[signer],
        )
        .await
        .expect("signature");
        serde_json::from_value(serde_json::json!({
            "descriptor": descriptor,
            "authorization": { "signature": signature },
        }))
        .expect("subscribe message")
    }

    fn module_filter() -> message_filters::Messages {
        message_filters::Messages {
            module: Some(APP.to_string()),
            ..Default::default()
        }
    }

    fn collected(events: &Arc<Mutex<Vec<SubscriptionMessage>>>) -> BTreeSet<String> {
        events
            .lock()
            .expect("events")
            .iter()
            .filter_map(|message| match message {
                SubscriptionMessage::Event { message_cid, .. } => message_cid.clone(),
                _ => None,
            })
            .collect()
    }

    async fn wait_for(
        events: &Arc<Mutex<Vec<SubscriptionMessage>>>,
        predicate: impl Fn(&SubscriptionMessage) -> bool,
    ) -> bool {
        for _ in 0..200 {
            if events.lock().expect("events").iter().any(&predicate) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }

    async fn seed(feed: &Feed) -> (BTreeSet<String>, String) {
        let configure = feed.put_configure("2025-01-01T00:00:00.000000Z").await;
        let note = feed.put_note("2025-01-01T00:00:01.000000Z").await;
        let (_, grant) = feed
            .put_grant(
                serde_json::json!({"interface": "Records", "method": "Read", "module": APP}),
                "2025-01-01T00:00:02.000000Z",
            )
            .await;
        let grant_key = feed
            .put_delivery(
                ENCRYPTION_MODULE_GRANT_KEY_PATH,
                "2025-01-01T00:00:03.000000Z",
            )
            .await;
        let wrapped = feed
            .put_delivery(
                crate::encryption::ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
                "2025-01-01T00:00:04.000000Z",
            )
            .await;

        (
            BTreeSet::from([configure, note, grant, grant_key.clone(), wrapped]),
            grant_key,
        )
    }

    // Covers: ENBOX-SYNC-001, DWN-SYNC-004
    #[tokio::test]
    async fn replay_delivers_the_shadow_inventory_before_the_snapshot() {
        let feed = Feed::new().await;
        let (expected, _) = seed(&feed).await;

        let events: Arc<Mutex<Vec<SubscriptionMessage>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listener: SubscriptionListener =
            Box::new(move |message| sink.lock().expect("events").push(message));

        let epoch = feed.store.epoch().await.expect("epoch");
        let cursor = build_token(FEED_TENANT, &epoch, 0, None);
        let message = subscribe_message_from(
            vec![module_filter()],
            None,
            None,
            test_signer(),
            Some(cursor),
        )
        .await;
        let reply = feed
            .handler()
            .handle_subscribe(FEED_TENANT, &message, listener)
            .await;

        assert_eq!(
            reply.reply.status.code, 200,
            "{}",
            reply.reply.status.detail
        );
        assert!(reply.subscription.is_some());
        assert_eq!(
            collected(&events),
            expected,
            "replay covers tagged core records"
        );

        let scopes = query_fingerprint_scopes(&[module_filter()]).expect("canonical module scopes");
        let mut fingerprint = crate::stores::replication_feed_reader::Fingerprint::default();
        for cid in &expected {
            crate::stores::replication_feed_reader::xor_in_place(
                &mut fingerprint,
                &cid_contribution(cid),
            );
        }
        assert_eq!(
            reply.reply.reply.fingerprint.as_deref(),
            Some(fingerprint.hex().as_str()),
            "snapshot fingerprint matches the replayed inventory"
        );
        assert_eq!(
            feed.store
                .fingerprint(FEED_TENANT, &scopes)
                .await
                .expect("store fingerprint")
                .hex(),
            fingerprint.hex()
        );
        assert!(reply.reply.reply.head.is_some(), "head is observed");
    }

    #[tokio::test]
    async fn wire_message_timestamp_ranges_filter_the_replay() {
        let feed = Feed::new().await;
        let early = feed.put_note("2025-01-01T00:00:01.000000Z").await;
        let boundary = feed.put_note("2025-01-01T00:00:05.000000Z").await;
        let late = feed.put_note("2025-01-01T00:00:10.000000Z").await;

        let events: Arc<Mutex<Vec<SubscriptionMessage>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listener: SubscriptionListener =
            Box::new(move |message| sink.lock().expect("events").push(message));

        let epoch = feed.store.epoch().await.expect("epoch");
        let cursor = build_token(FEED_TENANT, &epoch, 0, None);
        let message = subscribe_message_with_wire_filters(
            serde_json::json!([{
                "messageTimestamp": {
                    "from": "2025-01-01T00:00:00.000000Z",
                    "to": "2025-01-01T00:00:05.000000Z",
                },
            }]),
            Some(cursor),
            test_signer(),
        )
        .await;
        let reply = feed
            .handler()
            .handle_subscribe(FEED_TENANT, &message, listener)
            .await;

        assert_eq!(
            reply.reply.status.code, 200,
            "{}",
            reply.reply.status.detail
        );
        assert!(reply.subscription.is_some());
        assert_eq!(
            collected(&events),
            BTreeSet::from([early]),
            "only timestamps inside [from, to) are replayed; boundary {boundary} and {late} stay out"
        );
    }

    // Covers: ENBOX-SYNC-001
    #[tokio::test]
    async fn live_commit_delivers_a_new_tagged_delivery() {
        let feed = Feed::new().await;
        seed(&feed).await;

        let events: Arc<Mutex<Vec<SubscriptionMessage>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listener: SubscriptionListener =
            Box::new(move |message| sink.lock().expect("events").push(message));
        let message = subscribe_message(vec![module_filter()], None, None, test_signer()).await;
        let reply = feed
            .handler()
            .handle_subscribe(FEED_TENANT, &message, listener)
            .await;
        assert_eq!(reply.reply.status.code, 200);

        let live = feed
            .put_delivery(
                crate::encryption::ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
                "2025-01-02T00:00:00.000000Z",
            )
            .await;
        assert!(
            wait_for(&events, |message| {
                matches!(message, SubscriptionMessage::Event { message_cid: Some(cid), .. } if cid == &live)
            })
            .await,
            "live commit must reach the subscription"
        );
    }

    // Covers: DWN-AUTH-005, ENBOX-SYNC-001
    #[tokio::test]
    async fn grant_authorized_subscription_replays_and_stops_after_revocation() {
        let feed = Feed::new().await;
        let (mut expected, _) = seed(&feed).await;
        let (grant_id, grant_cid) = feed
            .put_grant(
                serde_json::json!({"interface": "Messages", "method": "Read", "module": APP}),
                "2025-01-01T00:00:05.000000Z",
            )
            .await;
        // The delegate's own grant is a tagged Permissions record in the app feed.
        expected.insert(grant_cid);

        let events: Arc<Mutex<Vec<SubscriptionMessage>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listener: SubscriptionListener =
            Box::new(move |message| sink.lock().expect("events").push(message));
        let epoch = feed.store.epoch().await.expect("epoch");
        let cursor = build_token(FEED_TENANT, &epoch, 0, None);
        let message = subscribe_message_from(
            vec![module_filter()],
            Some(vec![grant_id.clone()]),
            None,
            bob_signer(),
            Some(cursor),
        )
        .await;
        let reply = feed
            .handler()
            .handle_subscribe(FEED_TENANT, &message, listener)
            .await;
        assert_eq!(
            reply.reply.status.code, 200,
            "{}",
            reply.reply.status.detail
        );
        assert!(
            reply.reply.reply.fingerprint.is_some(),
            "grant-authorized snapshots still report a canonical fingerprint"
        );
        assert_eq!(collected(&events), expected);

        feed.put_revocation(&grant_id, "2025-01-02T00:00:01.000000Z")
            .await;
        let blocked = feed
            .put_delivery(
                ENCRYPTION_MODULE_GRANT_KEY_PATH,
                "2025-01-02T00:00:02.000000Z",
            )
            .await;

        assert!(
            wait_for(&events, |message| {
                matches!(message, SubscriptionMessage::Error { .. })
            })
            .await,
            "delivery authorization failure must terminate the subscription"
        );
        assert!(
            !collected(&events).contains(&blocked),
            "a revoked grant must not receive new commits"
        );
    }

    fn subtree_grant_scope() -> serde_json::Value {
        serde_json::json!({
            "interface": "Messages",
            "method": "Read",
            "module": APP,
            "modulePath": "note"
        })
    }

    // Covers: ENBOX-SYNC-001, DWN-AUTH-005
    #[tokio::test]
    async fn subtree_grant_subscription_replays_only_its_subtree_metadata() {
        let feed = Feed::new().await;
        let configure = feed.put_configure("2025-01-01T00:00:00.000000Z").await;
        let note = feed.put_note("2025-01-01T00:00:01.000000Z").await;
        let data_note = feed.put_note_with_data("2025-01-01T00:00:02.000000Z").await;
        let (grant_id, _) = feed
            .put_grant(subtree_grant_scope(), "2025-01-01T00:00:03.000000Z")
            .await;
        let grant_key = feed
            .put_delivery(
                ENCRYPTION_MODULE_GRANT_KEY_PATH,
                "2025-01-01T00:00:04.000000Z",
            )
            .await;
        let wrapped = feed
            .put_delivery(
                crate::encryption::ENCRYPTION_MODULE_WRAPPED_GRANT_KEY_PATH,
                "2025-01-01T00:00:05.000000Z",
            )
            .await;

        // A subtree grant only authorizes filters narrowed into its subtree;
        // such filters are not canonical, so no fingerprint is reported.
        let events: Arc<Mutex<Vec<SubscriptionMessage>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listener: SubscriptionListener =
            Box::new(move |message| sink.lock().expect("events").push(message));
        let epoch = feed.store.epoch().await.expect("epoch");
        let cursor = build_token(FEED_TENANT, &epoch, 0, None);
        let message = subscribe_message_from(
            vec![message_filters::Messages {
                module: Some(APP.to_string()),
                module_path: Some("note".to_string()),
                ..Default::default()
            }],
            Some(vec![grant_id]),
            None,
            bob_signer(),
            Some(cursor),
        )
        .await;
        let reply = feed
            .handler()
            .handle_subscribe(FEED_TENANT, &message, listener)
            .await;

        assert_eq!(
            reply.reply.status.code, 200,
            "{}",
            reply.reply.status.detail
        );
        assert!(reply.reply.reply.head.is_some(), "head is observed");
        assert!(
            reply.reply.reply.fingerprint.is_none(),
            "narrowed filters are not canonical"
        );

        let delivered = collected(&events);
        assert_eq!(
            delivered,
            BTreeSet::from([note, data_note.clone()]),
            "only the grant's subtree records are delivered"
        );
        for hidden in [&configure, &grant_key, &wrapped] {
            assert!(
                !delivered.contains(hidden),
                "configure and tagged support rows stay hidden"
            );
        }

        let events = events.lock().expect("events");
        let (event, encoded_data) = events
            .iter()
            .find_map(|message| match message {
                SubscriptionMessage::Event {
                    message_cid: Some(cid),
                    event,
                    encoded_data,
                    ..
                } if cid == &data_note => Some((event, encoded_data)),
                _ => None,
            })
            .expect("inline note is replayed");
        assert!(encoded_data.is_none(), "detached data is stripped");
        assert!(
            serde_json::to_value(&event.message)
                .expect("delivered message")
                .get("encodedData")
                .is_none(),
            "inline data is stripped from the delivered message"
        );
    }

    fn role_module_definition() -> crate::interfaces::messages::modules::Definition {
        let descriptor: crate::descriptors::ModulesConfigureDescriptor =
            serde_json::from_value(serde_json::json!({
                "interface": "Modules",
                "method": "Configure",
                "messageTimestamp": "2024-12-31T00:00:00.000000Z",
                "definition": {
                    "module": crate::handlers::messages::authorization::tests::MODULE,
                    "published": false,
                    "types": {
                        "thread": {},
                        "participant": {},
                        "message": {}
                    },
                    "structure": {
                        "thread": {
                            "participant": { "$role": true },
                            "message": {
                                "$actions": [{ "role": "thread/participant", "can": ["read"] }]
                            }
                        }
                    }
                }
            }))
            .expect("role module descriptor");
        descriptor.definition
    }

    // Covers: DWN-AUTH-005
    #[tokio::test]
    async fn role_subscription_reports_no_head_and_no_fingerprint() {
        let feed = Feed::new().await;
        crate::testing::put_module_definition(
            FEED_TENANT,
            &feed.store,
            role_module_definition(),
            "2024-12-31T00:00:00.000000Z",
        )
        .await;
        let role: Message<Descriptor> = serde_json::from_value(serde_json::json!({
            "descriptor": {
                "interface": "Records",
                "method": "Write",
                "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                "dateCreated": "2025-01-01T00:00:00.000000Z",
                "dataCid": "bafkreighhqlnlu3xumutodqyjeg6dkd6bhuhqydnemkjgoyn7eveukkfai",
                "dataSize": 0,
                "dataFormat": "application/json",
                "module": crate::handlers::messages::authorization::tests::MODULE,
                "modulePath": crate::handlers::messages::authorization::tests::ROLE,
                "recipient": GRANTEE
            },
            "recordId": "role-record-1",
            "contextId": "thread-1"
        }))
        .expect("role record");
        feed.store
            .put(
                FEED_TENANT,
                role,
                MapValue::from([
                    (
                        "interface".to_string(),
                        Value::String("Records".to_string()),
                    ),
                    ("method".to_string(), Value::String("Write".to_string())),
                    (
                        "module".to_string(),
                        Value::String(
                            crate::handlers::messages::authorization::tests::MODULE.to_string(),
                        ),
                    ),
                    (
                        "modulePath".to_string(),
                        Value::String(
                            crate::handlers::messages::authorization::tests::ROLE.to_string(),
                        ),
                    ),
                    ("recipient".to_string(), Value::String(GRANTEE.to_string())),
                    (
                        "contextId".to_string(),
                        Value::String("thread-1".to_string()),
                    ),
                    (
                        "recordId".to_string(),
                        Value::String("role-record-1".to_string()),
                    ),
                    (
                        "messageTimestamp".to_string(),
                        Value::String("2025-01-01T00:00:00.000000Z".to_string()),
                    ),
                    ("isLatestBaseState".to_string(), Value::Bool(true)),
                ]),
            )
            .await
            .expect("role record put");

        let filter =
            crate::handlers::messages::authorization::tests::exact_filter("thread/message");
        let message =
            subscribe_message(vec![filter], None, Some("thread/participant"), bob_signer()).await;

        let events: Arc<Mutex<Vec<SubscriptionMessage>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listener: SubscriptionListener =
            Box::new(move |message| sink.lock().expect("events").push(message));
        let reply = feed
            .handler()
            .handle_subscribe(FEED_TENANT, &message, listener)
            .await;

        assert_eq!(
            reply.reply.status.code, 200,
            "{}",
            reply.reply.status.detail
        );
        assert!(reply.reply.reply.role_record_id.is_some());
        assert!(
            reply.reply.reply.head.is_none(),
            "role subscriptions do not observe the feed head"
        );
        assert!(reply.reply.reply.fingerprint.is_none());
    }
}

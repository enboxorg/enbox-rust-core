pub mod messages;
pub mod modules;
pub mod records;

#[cfg(test)]
use std::collections::BTreeMap;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use crate::descriptors::{
    messages::MessagesMethod, modules::ModulesMethod, records::RecordsMethod, MessageKind,
};
use crate::errors::{DwnError, DwnErrorInfo};
use crate::stores::ProgressGapInfo;

/// Implemented by reply bodies that can report a state-index progress gap.
pub trait HasProgressGapInfo: Default {
    fn with_progress_gap_info(error: ProgressGapInfo) -> Self;
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct Status {
    pub code: i32,
    pub detail: String,
    #[serde(rename = "errorCode", skip_serializing_if = "Option::is_none", default)]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub info: Option<DwnErrorInfo>,
}

impl Status {
    pub fn new(code: i32, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            error_code: None,
            info: None,
        }
    }

    pub fn from_error(code: i32, error: DwnError) -> Self {
        Self {
            code,
            detail: error.to_string(),
            error_code: Some(error.code.to_string()),
            info: error.info,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(bound(serialize = "R: Serialize", deserialize = "R: DeserializeOwned"))]
pub struct Response<R> {
    pub status: Status,
    #[serde(flatten)]
    pub reply: R,
}

impl<R> Response<R> {
    pub fn new(status: Status, reply: R) -> Self {
        Self { status, reply }
    }

    pub fn ok() -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(200, "OK"),
            reply: R::default(),
        }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(400, detail),
            reply: R::default(),
        }
    }

    pub fn bad_request_error(error: DwnError) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::from_error(400, error),
            reply: R::default(),
        }
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(401, detail),
            reply: R::default(),
        }
    }

    pub fn not_implemented(detail: impl Into<String>) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(501, detail),
            reply: R::default(),
        }
    }

    pub fn internal_error(detail: String) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(500, detail),
            reply: R::default(),
        }
    }

    pub fn not_found() -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(404, "Not Found"),
            reply: R::default(),
        }
    }

    pub fn not_found_with_reply(reply: R) -> Self {
        Self {
            status: Status::new(404, "Not Found"),
            reply,
        }
    }

    pub fn gone(detail: String, reply: R) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(410, detail),
            reply,
        }
    }

    pub fn conflict() -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(409, "Conflict"),
            reply: R::default(),
        }
    }

    pub fn conflict_error(error: DwnError) -> Self
    where
        R: Default,
    {
        Self {
            status: Status::from_error(409, error),
            reply: R::default(),
        }
    }

    pub fn no_content() -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(204, "No Content"),
            reply: R::default(),
        }
    }

    pub fn accepted() -> Self
    where
        R: Default,
    {
        Self {
            status: Status::new(202, "Accepted"),
            reply: R::default(),
        }
    }

    pub fn with_reply(&self, reply: R) -> Self {
        Self {
            status: self.status.clone(),
            reply,
        }
    }
}

/// The reply bodies of every DWN method, untagged on the wire.
///
/// A reply body can only be interpreted together with the request method that
/// produced it: several methods share an empty or partial body shape, so the
/// bytes alone do not identify the variant. Decode through
/// [`Reply::decode_for_method`] instead of a context-free deserializer.
///
/// ```compile_fail
/// let _: dwn_rs_core::Reply = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Serialize, Default, Debug, PartialEq, Clone)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum Reply {
    #[default]
    Empty,
    RecordsCount(Box<records::Count>),
    RecordsRead(Box<records::Read>),
    RecordsWrite(Box<records::Write>),
    RecordsQuery(Box<records::Query>),
    MessageRead(Box<messages::Read>),
    MessageQuery(Box<messages::Query>),
    MessageSync(Box<messages::Sync>),
    MessageSubscription(Box<messages::Subscription>),
    ModulesQuery(Box<modules::Query>),
    RecordsSubscribe(Box<records::Subscribe>),
    #[cfg(test)]
    General(BTreeMap<String, String>),
}

impl Reply {
    /// Decode the method-specific reply body for the expected request method.
    ///
    /// Only the expected method's body is parsed. A present member that does not
    /// match that body's type is an error; it is never retried as another method's
    /// body. Members the expected body does not model are ignored.
    pub fn decode_for_method(kind: &MessageKind, body: Value) -> Result<Self, serde_json::Error> {
        fn decode<B: DeserializeOwned + Into<Reply>>(
            body: Value,
        ) -> Result<Reply, serde_json::Error> {
            serde_json::from_value::<B>(body).map(Into::into)
        }

        match kind {
            MessageKind::Records(RecordsMethod::Write) => decode::<records::Write>(body),
            MessageKind::Records(RecordsMethod::Delete) => Ok(Reply::Empty),
            MessageKind::Records(RecordsMethod::Count) => decode::<records::Count>(body),
            MessageKind::Records(RecordsMethod::Read) => decode::<records::Read>(body),
            MessageKind::Records(RecordsMethod::Query) => decode::<records::Query>(body),
            MessageKind::Records(RecordsMethod::Subscribe) => decode::<records::Subscribe>(body),
            MessageKind::Messages(MessagesMethod::Read) => decode::<messages::Read>(body),
            MessageKind::Messages(MessagesMethod::Query) => decode::<messages::Query>(body),
            MessageKind::Messages(MessagesMethod::Sync) => decode::<messages::Sync>(body),
            MessageKind::Messages(MessagesMethod::Subscribe) => {
                decode::<messages::Subscription>(body)
            }
            MessageKind::Modules(ModulesMethod::Configure) => Ok(Reply::Empty),
            MessageKind::Modules(ModulesMethod::Query) => decode::<modules::Query>(body),
        }
    }
}

impl From<()> for Reply {
    fn from(_: ()) -> Self {
        Reply::Empty
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::DwnErrorCode;

    #[test]
    fn status_omits_absent_error_metadata() {
        assert_eq!(
            serde_json::to_value(Status::new(409, "Conflict")).unwrap(),
            serde_json::json!({ "code": 409, "detail": "Conflict" })
        );
    }

    #[test]
    fn status_serializes_structured_dwn_error_metadata() {
        let error = DwnError::new(
            DwnErrorCode::RecordsWriteGetInitialWriteNotFound,
            "example failure",
        )
        .with_info(
            [("recordId".to_string(), serde_json::json!("record-1"))]
                .into_iter()
                .collect(),
        );
        assert_eq!(
            serde_json::to_value(Status::from_error(400, error)).unwrap(),
            serde_json::json!({
                "code": 400,
                "detail": "RecordsWriteGetInitialWriteNotFound: example failure",
                "errorCode": "RecordsWriteGetInitialWriteNotFound",
                "info": { "recordId": "record-1" }
            })
        );
    }

    mod method_bound {
        use cid::Cid;
        use serde_json::json;

        use super::*;
        use crate::stores::{ProgressGapCode, ProgressGapInfo, ProgressGapReason};
        use crate::{Cursor, ProgressToken};

        const CID: &str = "bafyreig5jnuu2ecv7mksrpf7mwc5wtnvfcu3cio5ithj5d5tflfspyt3ju";

        fn token(suffix: &str) -> ProgressToken {
            ProgressToken {
                stream_id: format!("stream-{suffix}"),
                epoch: "epoch".to_string(),
                position: "1".to_string(),
                message_cid: Some(format!("cid-{suffix}")),
            }
        }

        fn gap() -> ProgressGapInfo {
            ProgressGapInfo {
                requested: token("requested"),
                oldest_available: token("oldest"),
                latest_available: token("latest"),
                reason: ProgressGapReason::TokenTooOld,
                code: ProgressGapCode::ProgressGap,
            }
        }

        fn cid() -> Cid {
            CID.parse().expect("valid CID")
        }

        fn gap_json() -> Value {
            serde_json::to_value(gap()).expect("gap serializes")
        }

        fn token_json(suffix: &str) -> Value {
            serde_json::to_value(token(suffix)).expect("token serializes")
        }

        fn decode(kind: MessageKind, body: Value) -> Reply {
            Reply::decode_for_method(&kind, body)
                .unwrap_or_else(|err| panic!("{} body should decode: {err}", kind.as_str()))
        }

        #[test]
        fn selects_the_expected_body_for_every_method() {
            use MessageKind::{Messages, Modules, Records};

            let cursor = Cursor {
                cursor: cid(),
                value: None,
            };
            let cases = vec![
                (
                    Records(RecordsMethod::Write),
                    json!({ "error": gap_json() }),
                    records::Write::with_progress_gap_info(gap()).into(),
                ),
                (Records(RecordsMethod::Delete), json!({}), Reply::Empty),
                (
                    Records(RecordsMethod::Count),
                    json!({ "count": 0 }),
                    records::Count { count: Some(0) }.into(),
                ),
                (
                    Records(RecordsMethod::Read),
                    json!({ "entry": { "encodedData": "ZGF0YQ" } }),
                    records::Read {
                        entry: Some(records::ReadEntry {
                            encoded_data: Some("ZGF0YQ".to_string()),
                            ..Default::default()
                        }),
                    }
                    .into(),
                ),
                (
                    Records(RecordsMethod::Query),
                    json!({ "entries": [], "cursor": cursor, "error": gap_json() }),
                    records::Query {
                        entries: Some(Vec::new()),
                        cursor: Some(cursor),
                        error: Some(gap()),
                    }
                    .into(),
                ),
                (
                    Records(RecordsMethod::Subscribe),
                    json!({
                        "entries": [],
                        "subscription_id": "subscribe-1",
                        "error": gap_json(),
                    }),
                    records::Subscribe {
                        entries: Some(Vec::new()),
                        subscription_id: Some("subscribe-1".to_string()),
                        cursor: None,
                        error: Some(gap()),
                    }
                    .into(),
                ),
                (
                    Messages(MessagesMethod::Read),
                    json!({ "entry": { "messageCid": "message-1", "encodedData": "ZGF0YQ" } }),
                    messages::Read {
                        entry: Some(messages::ReadEntry {
                            cid: "message-1".to_string(),
                            message: None,
                            encoded_data: Some("ZGF0YQ".to_string()),
                        }),
                    }
                    .into(),
                ),
                (
                    Messages(MessagesMethod::Query),
                    json!({
                        "entries": [],
                        "cursor": token_json("requested"),
                        "drained": true,
                        "fingerprint": "fingerprint",
                        "roleRecordId": "role",
                        "error": gap_json(),
                    }),
                    messages::Query {
                        entries: Some(Vec::new()),
                        cursor: Some(token("requested")),
                        drained: Some(true),
                        fingerprint: Some("fingerprint".to_string()),
                        error: Some(gap()),
                        role_record_id: Some("role".to_string()),
                    }
                    .into(),
                ),
                (
                    Messages(MessagesMethod::Sync),
                    json!({
                        "root": "root",
                        "hash": "hash",
                        "entries": ["cid-1"],
                        "onlyRemote": [],
                        "onlyLocal": [],
                    }),
                    messages::Sync {
                        root: Some("root".to_string()),
                        hash: Some("hash".to_string()),
                        entries: Some(vec!["cid-1".to_string()]),
                        only_remote: Some(Vec::new()),
                        only_local: Some(Vec::new()),
                    }
                    .into(),
                ),
                (
                    Messages(MessagesMethod::Subscribe),
                    json!({
                        "subscriptionId": "subscribe-1",
                        "roleRecordId": "role",
                        "head": token_json("requested"),
                        "fingerprint": "fingerprint",
                        "error": gap_json(),
                    }),
                    messages::Subscription {
                        subscription_id: Some("subscribe-1".to_string()),
                        role_record_id: Some("role".to_string()),
                        head: Some(token("requested")),
                        fingerprint: Some("fingerprint".to_string()),
                        error: Some(gap()),
                    }
                    .into(),
                ),
                (Modules(ModulesMethod::Configure), json!({}), Reply::Empty),
                (
                    Modules(ModulesMethod::Query),
                    json!({ "entries": [] }),
                    modules::Query {
                        entries: Some(Vec::new()),
                    }
                    .into(),
                ),
            ];

            for (kind, body, expected) in cases {
                assert_eq!(decode(kind.clone(), body), expected, "{}", kind.as_str());
            }
        }

        #[test]
        fn empty_entries_are_distinct_from_absent_entries() {
            // Covers: ENBOX-SYNC-001
            use MessageKind::{Messages, Modules, Records};

            let empty = decode(Messages(MessagesMethod::Query), json!({ "entries": [] }));
            let absent = decode(Messages(MessagesMethod::Query), json!({}));
            let Reply::MessageQuery(empty) = empty else {
                panic!("expected a MessagesQuery body");
            };
            let Reply::MessageQuery(absent) = absent else {
                panic!("expected a MessagesQuery body");
            };
            assert_eq!(empty.entries, Some(Vec::new()));
            assert_eq!(absent.entries, None);

            assert_eq!(
                decode(Records(RecordsMethod::Query), json!({ "entries": [] })),
                records::Query {
                    entries: Some(Vec::new()),
                    ..Default::default()
                }
                .into()
            );
            assert_eq!(
                decode(Modules(ModulesMethod::Query), json!({ "entries": [] })),
                modules::Query {
                    entries: Some(Vec::new()),
                }
                .into()
            );
        }

        #[test]
        fn status_only_bodies_use_the_expected_method_default() {
            use MessageKind::{Messages, Modules, Records};

            let status_only = json!({});
            let cases = [
                (
                    Records(RecordsMethod::Write),
                    Reply::from(records::Write::default()),
                ),
                (Records(RecordsMethod::Delete), Reply::Empty),
                (
                    Records(RecordsMethod::Count),
                    Reply::from(records::Count::default()),
                ),
                (
                    Records(RecordsMethod::Read),
                    Reply::from(records::Read::default()),
                ),
                (
                    Records(RecordsMethod::Query),
                    Reply::from(records::Query::default()),
                ),
                (
                    Records(RecordsMethod::Subscribe),
                    Reply::from(records::Subscribe::default()),
                ),
                (
                    Messages(MessagesMethod::Read),
                    Reply::from(messages::Read::default()),
                ),
                (
                    Messages(MessagesMethod::Query),
                    Reply::from(messages::Query::default()),
                ),
                (
                    Messages(MessagesMethod::Sync),
                    Reply::from(messages::Sync::default()),
                ),
                (
                    Messages(MessagesMethod::Subscribe),
                    Reply::from(messages::Subscription::default()),
                ),
                (Modules(ModulesMethod::Configure), Reply::Empty),
                (
                    Modules(ModulesMethod::Query),
                    Reply::from(modules::Query::default()),
                ),
            ];

            for (kind, expected) in cases {
                assert_eq!(
                    decode(kind.clone(), status_only.clone()),
                    expected,
                    "{}",
                    kind.as_str()
                );
            }
        }

        #[test]
        fn malformed_known_members_are_errors() {
            use MessageKind::{Messages, Modules, Records};

            let cases = vec![
                (Records(RecordsMethod::Count), json!({ "count": "42" })),
                (Records(RecordsMethod::Count), json!({ "count": -1 })),
                (Records(RecordsMethod::Write), json!({ "error": "gap" })),
                (Records(RecordsMethod::Read), json!({ "entry": [] })),
                (Records(RecordsMethod::Query), json!({ "entries": 42 })),
                (Records(RecordsMethod::Query), json!({ "entries": [{}] })),
                (
                    Records(RecordsMethod::Query),
                    json!({ "cursor": { "messageCid": "not-a-cid" } }),
                ),
                (Messages(MessagesMethod::Read), json!({ "entry": {} })),
                (
                    Messages(MessagesMethod::Read),
                    json!({ "entry": { "messageCid": 7 } }),
                ),
                (Messages(MessagesMethod::Query), json!({ "drained": "yes" })),
                (Messages(MessagesMethod::Query), json!({ "fingerprint": 7 })),
                (
                    Messages(MessagesMethod::Query),
                    json!({ "roleRecordId": 7 }),
                ),
                (Messages(MessagesMethod::Sync), json!({ "entries": "cid" })),
                (Modules(ModulesMethod::Query), json!({ "entries": {} })),
            ];

            for (kind, body) in cases {
                assert!(
                    Reply::decode_for_method(&kind, body.clone()).is_err(),
                    "{} should reject {body}",
                    kind.as_str()
                );
            }
        }

        #[test]
        fn unknown_members_are_ignored_without_steering_selection() {
            use MessageKind::{Messages, Records};

            let count = decode(
                Records(RecordsMethod::Count),
                json!({ "entries": [], "position": { "malformed": true } }),
            );
            assert_eq!(count, records::Count { count: None }.into());

            let query = decode(
                Messages(MessagesMethod::Query),
                json!({ "count": 42, "entries": [] }),
            );
            let Reply::MessageQuery(query) = query else {
                panic!("expected a MessagesQuery body");
            };
            assert_eq!(query.entries, Some(Vec::new()));

            let records = decode(Records(RecordsMethod::Query), json!({ "count": 42 }));
            assert_eq!(records, records::Query::default().into());
        }

        #[test]
        fn nonempty_messages_query_entries_are_bound_to_the_expected_body() {
            // Covers: ENBOX-SYNC-001
            let kind = MessageKind::Messages(MessagesMethod::Query);

            // Both entries carry a canonical CID string, matching the cidsOnly and
            // full reply shapes the MessagesQuery handler builds.
            let cids_only = json!({
                "seq": "1",
                "messageCid": CID,
                "isLatestBaseState": true,
            });
            let full_cid = "bafyreid4sryquow54mk2izkkibglbnxsld67kpopa4xqd6dnfm5yn4c64m";
            let full = json!({
                "seq": "2",
                "messageCid": full_cid,
                "isLatestBaseState": true,
                "message": {
                    "descriptor": {
                        "interface": "Records",
                        "method": "Write",
                        "module": "http://example.com/notes",
                        "modulePath": "note",
                        "dataCid": "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e",
                        "dataSize": 5,
                        "dateCreated": "2025-01-01T00:00:00.000000Z",
                        "messageTimestamp": "2025-01-01T00:00:00.000000Z",
                        "dataFormat": "text/plain",
                    },
                    "recordId": "record-1",
                    "contextId": "record-1",
                },
                "encodedData": "aGVsbG8gcXVlcnk",
            });

            for (shape, entry, cid, has_payload) in [
                ("cidsOnly", cids_only, CID, false),
                ("full", full, full_cid, true),
            ] {
                let reply = Reply::decode_for_method(&kind, json!({ "entries": [entry] }))
                    .unwrap_or_else(|err| panic!("{shape} entry should decode: {err}"));
                let Reply::MessageQuery(query) = reply else {
                    panic!("expected a MessagesQuery body for the {shape} entry");
                };
                let entries = query.entries.expect("entries");
                assert_eq!(entries.len(), 1, "{shape}");
                assert_eq!(entries[0].cid.to_string(), cid, "{shape}");
                assert!(entries[0].is_latest_base_state, "{shape}");
                assert_eq!(entries[0].message.is_some(), has_payload, "{shape}");
                assert_eq!(entries[0].encoded_data.is_some(), has_payload, "{shape}");
            }
        }

        #[test]
        fn serialization_keeps_existing_wire_shapes() {
            let status = Status::new(200, "OK");

            assert_eq!(
                serde_json::to_value(Response::new(status.clone(), Reply::Empty)).unwrap(),
                json!({ "status": { "code": 200, "detail": "OK" } })
            );
            assert_eq!(
                serde_json::to_value(Response::<Reply>::new(
                    status.clone(),
                    records::Count { count: Some(0) }.into()
                ))
                .unwrap(),
                json!({ "status": { "code": 200, "detail": "OK" }, "count": 0 })
            );
            assert_eq!(
                serde_json::to_value(Response::<Reply>::new(
                    status,
                    records::Query {
                        entries: Some(Vec::new()),
                        ..Default::default()
                    }
                    .into()
                ))
                .unwrap(),
                json!({ "status": { "code": 200, "detail": "OK" }, "entries": [], "cursor": null })
            );
        }

        #[test]
        fn concrete_response_bodies_still_deserialize() {
            let response: Response<records::Count> = serde_json::from_value(
                json!({ "status": { "code": 200, "detail": "OK" }, "count": 0 }),
            )
            .expect("concrete body decodes");

            assert_eq!(response.reply.count, Some(0));
        }
    }
}

use std::{future::Future, pin::Pin};

use bytes::Bytes;
use dwn_rs_core::utils::http_rpc_framing::{self, HTTP_DWN_RPC_MEDIA_TYPE};
use dwn_rs_core::{MessageKind, Reply, Response as DWNResponse};
use futures_core::{stream::BoxStream, TryStream};
use futures_util::{StreamExt, TryStreamExt};
use http::header;
use serde_json::Value;
use tower::Service;
use tracing::trace;

use crate::jsonrpc::ResultError;

use super::{JSONRpcError, JSONRpcErrorCodes, Request, Response};

pub const USER_AGENT: &str = concat!(
    "rpc-",
    env!("CARGO_PKG_NAME"),
    "/",
    env!("CARGO_PKG_VERSION"),
    "(",
    env!("CARGO_CRATE_NAME"),
    ")"
);

pub struct HTTPTransport {
    url: String,
    client: reqwest::Client,
}

impl<S> Service<(Request, Option<S>)> for HTTPTransport
where
    S: TryStream + Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    Bytes: From<S::Ok>,
{
    type Response = Response<(
        DWNResponse<Reply>,
        BoxStream<'static, Result<Bytes, JSONRpcError>>,
    )>;
    type Error = JSONRpcError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&mut self, request: (Request, Option<S>)) -> Self::Future {
        let url = self.url.clone();
        let mut client = self.client.clone();

        Box::pin(async move {
            let stream = request.1;
            let kind = request.0.message_kind().ok_or_else(|| JSONRpcError {
                code: JSONRpcErrorCodes::InvalidParams,
                message: "request does not name a supported DWN interface/method".to_string(),
                data: None,
            })?;
            let envelope = serde_json::to_vec(&request.0)?;
            let prefix = http_rpc_framing::frame_request_header(&envelope, stream.is_some())
                .map_err(|err| JSONRpcError {
                    code: JSONRpcErrorCodes::InternalError,
                    message: err.to_string(),
                    data: None,
                })?;

            let mut rb = client
                .clone()
                .request(http::method::Method::POST, url)
                .header(header::CONTENT_TYPE, HTTP_DWN_RPC_MEDIA_TYPE);

            rb = match stream {
                Some(data) => {
                    let data = data
                        .map_ok(Bytes::from)
                        .map_err(|err| std::io::Error::other(err.into().to_string()));
                    type BodyStream = BoxStream<'static, Result<Bytes, std::io::Error>>;
                    let body: BodyStream =
                        futures_util::stream::once(async move { Ok::<_, std::io::Error>(prefix) })
                            .chain(data)
                            .boxed();
                    rb.body(reqwest::Body::wrap_stream::<BodyStream>(body))
                }
                None => rb.body(prefix),
            };

            let req = rb.build()?;

            let res = client.call(req).await?;

            trace!(?res, "Received response");

            let resp = match res.headers().get("dwn-response") {
                Some(h) => {
                    let resp = decode_response(&kind, h.as_bytes())?;
                    let body = Box::pin(
                        res.bytes_stream()
                            .map_err(JSONRpcError::from)
                            .map_ok(|b| b)
                            .into_stream(),
                    )
                        as BoxStream<'static, Result<Bytes, JSONRpcError>>;

                    (resp, body)
                }
                None => {
                    let body = res.bytes().await?;

                    let resp = decode_response(&kind, &body)?;
                    trace!(?resp, "Response in body");
                    let empty =
                        Box::pin(futures_util::stream::empty::<Result<Bytes, JSONRpcError>>())
                            as BoxStream<'static, Result<Bytes, JSONRpcError>>;

                    (resp, empty)
                }
            };

            let msg = match resp.0.result {
                ResultError::Result(m) => Ok(m.result),
                ResultError::Error(e) => Err(JSONRpcError::from(e)),
            }?
            .reply;
            let body = resp.1;

            Ok(Response::new_v2(resp.0.id, (msg, body)))
        })
    }

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
        self.client.poll_ready(cx).map_err(|e| JSONRpcError {
            code: JSONRpcErrorCodes::InternalError,
            message: e.to_string(),
            data: None,
        })
    }
}

/// Decode a JSON-RPC response using the method of the originating request.
fn decode_response(
    kind: &MessageKind,
    bytes: &[u8],
) -> Result<Response<DWNResponse<Reply>>, JSONRpcError> {
    let response = serde_json::from_slice::<Response<DWNResponse<Value>>>(bytes)?;

    response.try_map_result(|dwn| {
        let reply = Reply::decode_for_method(kind, dwn.reply).map_err(|err| JSONRpcError {
            code: JSONRpcErrorCodes::InternalError,
            message: format!("{} reply decode failed: {err}", kind.as_str()),
            data: None,
        })?;

        Ok::<_, JSONRpcError>(DWNResponse::new(dwn.status, reply))
    })
}

impl HTTPTransport {
    pub fn new(uri: String) -> Result<Self, JSONRpcError> {
        let content_type = HTTP_DWN_RPC_MEDIA_TYPE.parse().map_err(|e| JSONRpcError {
            code: JSONRpcErrorCodes::InternalError,
            message: format!("Failed to parse Content-Type header: {}", e),
            data: None,
        })?;

        let c = reqwest::ClientBuilder::new()
            .user_agent(USER_AGENT)
            .default_headers(header::HeaderMap::from_iter(vec![(
                header::CONTENT_TYPE,
                content_type,
            )]))
            .deflate(true)
            .gzip(true)
            .build()
            .map_err(|e| JSONRpcError {
                code: JSONRpcErrorCodes::InternalError,
                message: e.to_string(),
                data: None,
            });

        Ok(Self {
            url: uri,
            client: c?,
        })
    }
}

#[cfg(test)]
mod tests {
    use dwn_rs_core::descriptors::{
        messages::MessagesMethod, modules::ModulesMethod, records::RecordsMethod,
    };
    use dwn_rs_core::interfaces::replies::{messages, records, Status};
    use serde_json::json;

    use super::*;

    fn token(suffix: &str) -> Value {
        json!({
            "streamId": suffix,
            "epoch": "epoch",
            "position": "1",
            "messageCid": "cid",
        })
    }

    fn gap() -> Value {
        json!({
            "requested": token("requested"),
            "oldestAvailable": token("oldest"),
            "latestAvailable": token("latest"),
            "reason": "token_too_old",
            "code": "ProgressGap",
        })
    }

    fn envelope(reply: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": "1", "result": { "reply": reply } })
    }

    fn decode_wire(kind: &MessageKind, wire: &Value) -> Result<DWNResponse<Reply>, JSONRpcError> {
        let bytes = serde_json::to_vec(wire).expect("wire response serializes");
        decode_response(kind, &bytes).map(|response| match response.result {
            ResultError::Result(rpc) => rpc.result.reply,
            ResultError::Error(error) => panic!("unexpected JSON-RPC error: {error:?}"),
        })
    }

    fn decode_reply(kind: &MessageKind, reply: Value) -> Result<DWNResponse<Reply>, JSONRpcError> {
        decode_wire(kind, &envelope(reply))
    }

    #[test]
    fn wire_decode_retains_method_body_and_status() {
        // Covers: ENBOX-SYNC-001
        let kind = MessageKind::Messages(MessagesMethod::Query);
        let dwn = decode_reply(
            &kind,
            json!({
                "status": { "code": 200, "detail": "OK" },
                "entries": [],
                "cursor": token("requested"),
                "drained": true,
                "fingerprint": "fingerprint",
                "roleRecordId": "role",
            }),
        )
        .expect("message query decodes");

        assert_eq!(dwn.status, Status::new(200, "OK"));
        let Reply::MessageQuery(query) = dwn.reply else {
            panic!("expected a MessagesQuery body");
        };
        assert_eq!(query.entries, Some(Vec::new()));
        assert_eq!(query.drained, Some(true));
        assert_eq!(query.fingerprint.as_deref(), Some("fingerprint"));
        assert_eq!(query.role_record_id.as_deref(), Some("role"));
        assert_eq!(query.cursor.expect("cursor").position, "1");
    }

    #[test]
    fn wire_decode_binds_identical_empty_bodies_to_the_expected_method() {
        let wire = json!({ "status": { "code": 200, "detail": "OK" }, "entries": [] });

        let records = decode_reply(&MessageKind::Records(RecordsMethod::Query), wire.clone())
            .expect("records query decodes");
        assert!(matches!(records.reply, Reply::RecordsQuery(_)));

        let messages = decode_reply(&MessageKind::Messages(MessagesMethod::Query), wire.clone())
            .expect("messages query decodes");
        assert!(matches!(messages.reply, Reply::MessageQuery(_)));

        let modules = decode_reply(&MessageKind::Modules(ModulesMethod::Query), wire)
            .expect("modules query decodes");
        assert!(matches!(modules.reply, Reply::ModulesQuery(_)));
    }

    #[test]
    fn wire_decode_distinguishes_empty_from_absent_entries() {
        // Covers: ENBOX-SYNC-001
        let kind = MessageKind::Messages(MessagesMethod::Query);
        let empty = decode_reply(
            &kind,
            json!({ "status": { "code": 200, "detail": "OK" }, "entries": [] }),
        )
        .expect("empty page decodes");
        let absent = decode_reply(&kind, json!({ "status": { "code": 200, "detail": "OK" } }))
            .expect("absent page decodes");

        let (Reply::MessageQuery(empty), Reply::MessageQuery(absent)) = (empty.reply, absent.reply)
        else {
            panic!("expected MessagesQuery bodies");
        };
        assert_eq!(empty.entries, Some(Vec::new()));
        assert_eq!(absent.entries, None);
    }

    #[test]
    fn wire_decode_status_only_uses_the_expected_method_default() {
        for (code, detail) in [
            (200, "OK"),
            (202, "Accepted"),
            (400, "Bad Request"),
            (401, "Unauthorized"),
            (404, "Not Found"),
            (409, "Conflict"),
            (410, "Gone"),
            (501, "Not Implemented"),
        ] {
            let status = json!({ "status": { "code": code, "detail": detail } });

            let messages = decode_reply(
                &MessageKind::Messages(MessagesMethod::Query),
                status.clone(),
            )
            .expect("status-only reply decodes");
            assert_eq!(messages.status.code, code);
            let Reply::MessageQuery(query) = messages.reply else {
                panic!("expected a MessagesQuery body");
            };
            assert_eq!(*query, messages::Query::default(), "{code}");

            let delete = decode_reply(&MessageKind::Records(RecordsMethod::Delete), status.clone())
                .expect("unit reply decodes");
            assert_eq!(delete.status.code, code);
            assert_eq!(delete.reply, Reply::Empty, "{code}");

            let configure = decode_reply(&MessageKind::Modules(ModulesMethod::Configure), status)
                .expect("unit reply decodes");
            assert_eq!(configure.status.code, code);
            assert_eq!(configure.reply, Reply::Empty, "{code}");
        }
    }

    #[test]
    fn wire_decode_preserves_structured_gap_error() {
        // Covers: DWN-SYNC-004
        let kind = MessageKind::Records(RecordsMethod::Query);
        let dwn = decode_reply(
            &kind,
            json!({ "status": { "code": 410, "detail": "Gone" }, "error": gap() }),
        )
        .expect("gap reply decodes");

        assert_eq!(dwn.status.code, 410);
        let Reply::RecordsQuery(query) = dwn.reply else {
            panic!("expected a RecordsQuery body");
        };
        let error = query.error.expect("gap error");
        assert_eq!(error.code.as_str(), "ProgressGap");
        assert_eq!(error.requested.stream_id, "requested");
        assert_eq!(error.latest_available.stream_id, "latest");
    }

    #[test]
    fn wire_decode_zero_count_is_retained() {
        let dwn = decode_reply(
            &MessageKind::Records(RecordsMethod::Count),
            json!({ "status": { "code": 200, "detail": "OK" }, "count": 0 }),
        )
        .expect("count decodes");

        assert_eq!(
            dwn.reply,
            Reply::RecordsCount(Box::new(records::Count { count: Some(0) }))
        );
    }

    #[test]
    fn wire_decode_malformed_known_member_errors_without_fallback() {
        let error = decode_reply(
            &MessageKind::Records(RecordsMethod::Count),
            json!({ "status": { "code": 200, "detail": "OK" }, "count": "42" }),
        )
        .expect_err("a malformed count must not fall back to another body");

        assert_eq!(error.code, JSONRpcErrorCodes::InternalError);
        assert!(error.message.contains("RecordsCount"), "{}", error.message);
        assert!(error.message.contains("u64"), "{}", error.message);
    }

    #[test]
    fn wire_decode_rejects_malformed_envelopes() {
        let kind = MessageKind::Records(RecordsMethod::Count);
        let cases = [
            json!({ "status": { "code": "200", "detail": "OK" } }),
            json!({ "status": { "detail": "OK" } }),
            json!({ "status": { "code": 200 } }),
            json!({ "detail": "OK" }),
            Value::Null,
            json!([]),
        ];

        for reply in cases {
            assert!(
                decode_reply(&kind, reply.clone()).is_err(),
                "malformed envelope should fail: {reply}"
            );
        }
    }

    #[test]
    fn wire_decode_leaves_jsonrpc_errors_unmapped() {
        let bytes = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": "1",
            "error": { "code": -32601, "message": "Method not found" },
        }))
        .expect("error envelope serializes");

        let response = decode_response(&MessageKind::Records(RecordsMethod::Count), &bytes)
            .expect("error envelope parses");
        assert!(matches!(response.result, ResultError::Error(_)));
    }

    #[tokio::test]
    async fn wire_call_rejects_a_request_without_a_known_method() {
        let mut transport =
            HTTPTransport::new("http://127.0.0.1:1".to_string()).expect("transport");
        let request: Request = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "dwn.processMessage",
            "params": {
                "target": "did:example:alice",
                "message": {
                    "descriptor": { "interface": "Messages", "method": "Bogus" },
                    "authorization": {},
                },
            },
        }))
        .expect("request parses");

        let error = match transport
            .call((
                request,
                None::<futures_util::stream::Empty<Result<Bytes, std::io::Error>>>,
            ))
            .await
        {
            Ok(_) => panic!("an unknown method must not be sent"),
            Err(error) => error,
        };

        assert_eq!(error.code, JSONRpcErrorCodes::InvalidParams);
    }

    #[test]
    fn wire_decode_ignores_unknown_and_unmodeled_members() {
        let dwn = decode_reply(
            &MessageKind::Messages(MessagesMethod::Query),
            json!({
                "status": { "code": 200, "detail": "OK" },
                "entries": [],
                "position": { "unexpected": true },
                "support": 7,
            }),
        )
        .expect("unknown members are tolerated");

        assert!(matches!(dwn.reply, Reply::MessageQuery(_)));
    }

    #[test]
    fn wire_decode_preserves_structured_status_error_metadata() {
        // Covers: ENBOX-ERR-001
        let dwn = decode_reply(
            &MessageKind::Records(RecordsMethod::Query),
            json!({
                "status": {
                    "code": 410,
                    "detail": "ProgressGap: requested position is no longer available",
                    "errorCode": "ProgressGap",
                    "info": { "recordId": "record-1" },
                },
            }),
        )
        .expect("status-only error reply decodes");

        assert_eq!(dwn.status.code, 410);
        assert_eq!(dwn.status.error_code.as_deref(), Some("ProgressGap"));
        assert_eq!(
            dwn.status
                .info
                .as_ref()
                .and_then(|info| info.get("recordId")),
            Some(&json!("record-1"))
        );
    }
}

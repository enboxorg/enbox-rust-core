use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use dwn_rs_core::auth::resolver::recipient::resolve_key_agreement_key;
use dwn_rs_core::auth::resolver::DidResolver;
use dwn_rs_core::auth::{
    Jws, JwsSignature, PrivateJwkSigner, StaticPublicKeyResolver, UniversalResolver, JWK,
};
use dwn_rs_core::cid::{
    generate_cid_from_json, generate_dag_pb_cid_from_bytes, generate_dag_pb_cid_from_stream,
};
use dwn_rs_core::descriptors::{
    DeleteDescriptor, MessagesQueryDescriptor, MessagesReadDescriptor, MessagesSubscribeDescriptor,
    MessagesSyncDescriptor, ModulesConfigureDescriptor, ModulesQueryDescriptor, ReadDescriptor,
    RecordsCountDescriptor, RecordsQueryDescriptor, RecordsWriteDescriptor,
    SubscribeDescriptor as RecordsSubscribeDescriptor,
};
use dwn_rs_core::dwn::validation as message_validation;
use dwn_rs_core::dwn::{current_handler_kinds, Dwn, MessageKind};
use dwn_rs_core::interfaces::messages::modules as module_types;
use dwn_rs_core::stores::replication_feed_reader::build_token;
use dwn_rs_core::stores::state_index::MemoryStateIndex;
use dwn_rs_core::stores::{MessageStore as _, ReplicationFeedReader as _, StateIndex};
use dwn_rs_core::testing::{
    messages_query_without_reader, register_reply_stub, signature_for_descriptor,
};
use dwn_rs_core::{Descriptor, MapValue, Message, Reply, Response};
use dwn_rs_stores::{SqliteNativeDwn, SqliteStore};
use futures_util::stream;
use serde::Deserialize;
use serde_json::Value;
use ssi_jwk::Algorithm;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::{Path, PathBuf};

const GRANT_KEY_COVERAGE_ASSERTION: &str = "encryption.grant-key-coverage";
const CID_MESSAGE_ASSERTION: &str = "cid.message";
const CID_DESCRIPTOR_ASSERTION: &str = "cid.descriptor";
const CID_JSON_ASSERTION: &str = "cid.json";
const CID_DAG_PB_BYTES_ASSERTION: &str = "cid.dagpb.bytes";
const CID_DAG_PB_STREAM_ASSERTION: &str = "cid.dagpb.stream";
const JWS_GENERAL_SIGN_ASSERTION: &str = "jws.general.sign";
const JWS_GENERAL_VERIFY_ASSERTION: &str = "jws.general.verify";
const JWS_GENERAL_PAYLOAD_ASSERTION: &str = "jws.general.payload";
const JWE_ENVELOPE_ASSERTION: &str = "jwe.envelope";
const JWE_AEAD_ASSERTION: &str = "jwe.aead";
const JWE_KEYWRAP_ASSERTION: &str = "jwe.keywrap";
const JWE_DECRYPT_ASSERTION: &str = "jwe.decrypt";
const JWE_SEAL_ASSERTION: &str = "jwe.seal";
const STATE_INDEX_OPERATIONS_ASSERTION: &str = "state-index.operations";
const MESSAGES_SYNC_REPLIES_ASSERTION: &str = "messages-sync.replies";
const MESSAGES_QUERY_REPLIES_ASSERTION: &str = "messages-query.replies";
const MESSAGE_PROCESS_ASSERTION: &str = "message.process";
const PROTOCOL_AUTHORIZATION_CORPUS_ASSERTION: &str = "protocol.authorization-corpus";
const DESCRIPTOR_ROUNDTRIP_ASSERTION: &str = "descriptor.roundtrip";

const EXPECTED_DEFERRED_MESSAGES_QUERY_CASES: &[&str] = &[];
const EXPECTED_EXECUTED_MESSAGES_QUERY_CASES: &[(&str, &str)] = &[
    ("messages-query-empty-feed", "query"),
    ("messages-query-full-entry-detaches-inline-data", "query"),
    ("messages-query-cids-only-pagination", "query"),
    ("messages-query-filtered-high-water-without-entry", "query"),
    (
        "messages-query-same-cid-transition-keeps-position",
        "storeTransition",
    ),
    ("messages-query-scoped-metadata-feed", "grant"),
    ("messages-query-progress-gap", "query"),
    ("messages-query-feed-unavailable", "readerLess"),
];

mod conformance_helpers;
use conformance_helpers::read_fixture;

const MAX_INLINE_DATA_SIZE: usize = 30_000;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureManifest {
    schema_version: u64,
    suites: Vec<FixtureSuiteRef>,
}

#[derive(Debug, Deserialize)]
struct FixtureSuiteRef {
    id: String,
    path: String,
    assertions: Vec<String>,
}

#[derive(Debug)]
struct LoadedFixtureSuite {
    suite_ref: FixtureSuiteRef,
    fixture_set: FixtureSet,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureSet {
    schema_version: u64,
    keys: Option<BTreeMap<String, FixtureJwsKey>>,
    definitions: Option<BTreeMap<String, Value>>,
    seed_sets: Option<BTreeMap<String, Vec<MessagesSyncSeedEntry>>>,
    query_seed_sets: Option<BTreeMap<String, Vec<QuerySeedEntry>>>,
    permission_grants: Option<BTreeMap<String, PermissionGrantFixture>>,
    cases: Vec<FixtureCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureCase {
    id: String,
    rust_status: RustStatus,
    cek: Option<FixtureData>,
    ciphertext: Option<FixtureData>,
    content_encryption_algorithm: Option<String>,
    descriptor_cid: Option<String>,
    derivation_scheme: Option<String>,
    derived_private_jwk: Option<FixtureDerivedPrivateJwk>,
    ephemeral_private_jwk: Option<FixtureX25519PrivateJwk>,
    ephemeral_public_jwk: Option<FixtureX25519PublicJwk>,
    encryption: Option<Value>,
    message_cid: Option<String>,
    message: Option<Value>,
    cid: Option<String>,
    data: Option<FixtureData>,
    expected_error_code: Option<String>,
    expected_signers: Option<Vec<String>>,
    iv: Option<FixtureData>,
    jws: Option<Jws>,
    key_agreement_algorithm: Option<String>,
    key_id: Option<String>,
    payload: Option<FixtureJwsPayload>,
    plaintext: Option<FixtureData>,
    module: Option<String>,
    recipient_private_jwk: Option<FixtureX25519PrivateJwk>,
    recipient_public_jwk: Option<FixtureX25519PublicJwk>,
    record: Option<Value>,
    role_path: Option<String>,
    seal: Option<Value>,
    seal_context: Option<SealContextFixture>,
    sealing_private_jwk: Option<FixtureX25519PrivateJwk>,
    audience_private_jwk: Option<FixtureX25519PrivateJwk>,
    signer_ids: Option<Vec<String>>,
    tenants: Option<Vec<String>>,
    operations: Option<Vec<StateIndexOperation>>,
    process: Option<MessageProcessFixture>,
    query: Option<Value>,
    protocol_authorization: Option<ProtocolAuthorizationFixture>,
    grant_authorization: Option<GrantAuthorizationFixture>,
    grant_key_coverage: Option<GrantKeyCoverageFixture>,
    sync: Option<MessagesSyncFixture>,
    value: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageProcessFixture {
    tenant: String,
    handler: Option<String>,
    valid: bool,
    #[serde(default)]
    register_handler: bool,
    #[serde(default)]
    stub_reply: bool,
    reply: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolAuthorizationFixture {
    directives: Vec<String>,
    definition: Value,
    expected_status_code: u16,
    expected_error_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantAuthorizationFixture {
    grant_id: String,
    grantor: String,
    grantee: String,
    delegated: bool,
    revoked: Option<bool>,
    revocation_id: Option<String>,
    revoked_at: Option<String>,
    date_granted: Option<String>,
    date_expires: Option<String>,
    message_timestamp: Option<String>,
    scope: GrantScopeFixture,
    conditions: Option<Value>,
    incoming_message: Value,
    expected_status_code: u16,
    expected_error_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantScopeFixture {
    interface: String,
    method: String,
    module: Option<String>,
    module_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagesSyncSeedEntry {
    id: String,
    #[serde(rename = "messageCid")]
    message_cid: String,
    indexes: BTreeMap<String, Value>,
    message: Value,
    encoded_data: Option<String>,
    data: Option<FixtureData>,
}

/// One row of the grant-key coverage truth table: does this grant scope reach
/// this delivered key, with or without the governing definition in hand?
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantKeyCoverageFixture {
    grant_scope: Value,
    delivered_scope: DeliveredScopeFixture,
    /// Names an entry in the suite's `definitions`, or is absent for the cases
    /// that must stay decidable without one.
    definition: Option<String>,
    expected_eligible: bool,
    expected_covers: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeliveredScopeFixture {
    module: String,
    module_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagesSyncFixture {
    tenant: String,
    seed_set: String,
    request: Value,
    reply: Value,
}

/// One retained feed row declared by a MessagesQuery fixture. `message` is the
/// complete signed message; `position` is the declared feed position.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuerySeedEntry {
    id: String,
    position: String,
    message_cid: String,
    indexes: BTreeMap<String, Value>,
    is_latest_base_state: bool,
    message: Value,
    #[serde(default)]
    data: Option<FixtureData>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagesQueryFixture {
    tenant: String,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    seed_set: Option<String>,
    #[serde(default)]
    lane: Option<String>,
    #[serde(default)]
    store_capabilities: Option<Vec<Value>>,
    #[serde(default)]
    request: Option<Value>,
    reply: Value,
    #[serde(default)]
    resume: Option<Value>,
    #[serde(default)]
    transition: Option<Value>,
    #[serde(default)]
    grant: Option<String>,
    #[serde(default)]
    controls: Option<Vec<QueryGrantControlFixture>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PermissionGrantFixture {
    message: Value,
    data: FixtureData,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueryGrantControlFixture {
    id: String,
    #[serde(default)]
    grant: Option<String>,
    permission_grant_ids: Vec<String>,
    expected_status_code: u64,
    #[serde(default)]
    expected_detail_contains: Option<String>,
    #[serde(default)]
    message_cid: Option<String>,
    #[serde(default)]
    encoded_data: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryLane {
    Query,
    StoreTransition,
    Grant,
    ReaderLess,
}

impl QueryLane {
    fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::StoreTransition => "storeTransition",
            Self::Grant => "grant",
            Self::ReaderLess => "readerLess",
        }
    }

    fn parse(case_id: &str, lane: Option<&str>) -> Self {
        match lane.unwrap_or("query") {
            "query" => Self::Query,
            "storeTransition" => Self::StoreTransition,
            "grant" => Self::Grant,
            "readerLess" => Self::ReaderLess,
            other => panic!("{case_id} declares unknown MessagesQuery lane {other}"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "encoding")]
enum FixtureData {
    #[serde(rename = "base64url")]
    Base64Url { value: String },
    #[serde(rename = "hex")]
    Hex { value: String },
    #[serde(rename = "repeatByte")]
    RepeatByte { byte: u8, length: usize },
    #[serde(rename = "utf8")]
    Utf8 { value: String },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureJwsKey {
    kid: String,
    algorithm: Algorithm,
    public_jwk: JWK,
    private_jwk: Option<JWK>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "encoding")]
enum FixtureJwsPayload {
    #[serde(rename = "base64url")]
    Base64Url { value: String },
    #[serde(rename = "json")]
    Json { value: Value },
    #[serde(rename = "utf8")]
    Utf8 { value: String },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", tag = "type")]
enum StateIndexOperation {
    #[serde(rename = "insert")]
    Insert {
        tenant: String,
        #[serde(rename = "messageCid")]
        message_cid: String,
        indexes: BTreeMap<String, Value>,
    },
    #[serde(rename = "delete")]
    Delete {
        tenant: String,
        #[serde(rename = "messageCids")]
        message_cids: Vec<String>,
    },
    #[serde(rename = "getRoot")]
    GetRoot { tenant: String, expected: String },
    #[serde(rename = "getProtocolRoot")]
    GetProtocolRoot {
        tenant: String,
        module: String,
        expected: String,
    },
    #[serde(rename = "getSubtreeHash")]
    GetSubtreeHash {
        tenant: String,
        prefix: String,
        expected: String,
    },
    #[serde(rename = "getProtocolSubtreeHash")]
    GetProtocolSubtreeHash {
        tenant: String,
        module: String,
        prefix: String,
        expected: String,
    },
    #[serde(rename = "getLeaves")]
    GetLeaves {
        tenant: String,
        prefix: String,
        expected: Vec<String>,
    },
    #[serde(rename = "getProtocolLeaves")]
    GetProtocolLeaves {
        tenant: String,
        module: String,
        prefix: String,
        expected: Vec<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureDerivedPrivateJwk {
    #[allow(dead_code)]
    root_key_id: String,
    derivation_scheme: String,
    derivation_path: Vec<String>,
    #[allow(dead_code)]
    derived_private_key: FixtureX25519PrivateJwk,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealContextFixture {
    module: String,
    role_path: String,
    context_id: String,
    audience_key_id: String,
}

#[derive(Debug, Deserialize)]
struct FixtureX25519PublicJwk {
    #[allow(dead_code)]
    kty: String,
    #[allow(dead_code)]
    crv: String,
    x: String,
    #[allow(dead_code)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FixtureX25519PrivateJwk {
    kty: String,
    crv: String,
    d: String,
    x: String,
    kid: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum RustStatus {
    Supported,
    KnownGap,
}

#[test]
fn fixture_message_cids_match_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(CID_MESSAGE_ASSERTION)
            && !suite.has_assertion(CID_DESCRIPTOR_ASSERTION)
        {
            continue;
        }

        let check_message_cid = suite.has_assertion(CID_MESSAGE_ASSERTION);
        let check_descriptor_cid = suite.has_assertion(CID_DESCRIPTOR_ASSERTION);

        for case in &suite.fixture_set.cases {
            if check_message_cid {
                assert_eq!(
                    compute_cid(message(case)),
                    expected_message_cid(case),
                    "{}",
                    case.id
                );
            }

            if check_descriptor_cid {
                let descriptor = descriptor(case);
                assert_eq!(
                    compute_cid(descriptor),
                    expected_descriptor_cid(case),
                    "{}",
                    case.id
                );
            }
        }
    }
}

#[test]
fn fixture_json_cids_match_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(CID_JSON_ASSERTION) {
            continue;
        }

        for case in &suite.fixture_set.cases {
            assert_eq!(
                compute_cid(json_value(case)),
                expected_json_cid(case),
                "{}",
                case.id
            );
        }
    }
}

#[tokio::test]
async fn fixture_messages_route_through_dwn_dispatch() {
    let mut dwn = Dwn::default();
    let current_kinds = current_handler_kinds();
    for kind in current_kinds.clone() {
        register_reply_stub(&mut dwn, kind, Response::ok());
    }

    let mut routed = 0usize;
    for suite in load_fixture_suites() {
        for case in &suite.fixture_set.cases {
            let Some(message) = &case.message else {
                continue;
            };
            let kind = match MessageKind::from_message(message) {
                Ok(kind) => kind,
                Err(_)
                    if case
                        .process
                        .as_ref()
                        .is_some_and(|process| !process.register_handler) =>
                {
                    continue;
                }
                Err(err) => panic!("{} fixture message must have route: {err:?}", case.id),
            };
            if !current_kinds.contains(&kind) {
                continue;
            }
            if message_validation::validate_message(message).is_err() {
                continue;
            }

            let reply = dwn
                .process_message("did:example:alice", message.clone())
                .await;
            assert_eq!(reply.status.code, 200, "{} route status", case.id);
            routed += 1;
        }
    }

    assert!(routed > 0, "at least one fixture message must route");
}

#[tokio::test]
async fn fixture_dag_pb_cids_match_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(CID_DAG_PB_BYTES_ASSERTION)
            && !suite.has_assertion(CID_DAG_PB_STREAM_ASSERTION)
        {
            continue;
        }

        let check_bytes_cid = suite.has_assertion(CID_DAG_PB_BYTES_ASSERTION);
        let check_stream_cid = suite.has_assertion(CID_DAG_PB_STREAM_ASSERTION);

        for case in suite
            .fixture_set
            .cases
            .iter()
            .filter(|case| case.rust_status == RustStatus::Supported)
        {
            let data = fixture_data(case);

            if check_bytes_cid {
                assert_eq!(
                    generate_dag_pb_cid_from_bytes(&data).to_string(),
                    expected_cid(case),
                    "{}",
                    case.id
                );
            }

            if check_stream_cid {
                let stream = stream::iter(
                    data.chunks(65_536)
                        .map(|chunk| Ok::<_, Infallible>(Bytes::copy_from_slice(chunk)))
                        .collect::<Vec<_>>(),
                );
                assert_eq!(
                    generate_dag_pb_cid_from_stream(stream)
                        .await
                        .expect("infallible fixture stream")
                        .to_string(),
                    expected_cid(case),
                    "{}",
                    case.id
                );
            }
        }
    }
}

#[tokio::test]
async fn fixture_general_jws_matches_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(JWS_GENERAL_SIGN_ASSERTION)
            && !suite.has_assertion(JWS_GENERAL_VERIFY_ASSERTION)
            && !suite.has_assertion(JWS_GENERAL_PAYLOAD_ASSERTION)
        {
            continue;
        }

        let check_signing = suite.has_assertion(JWS_GENERAL_SIGN_ASSERTION);
        let check_verification = suite.has_assertion(JWS_GENERAL_VERIFY_ASSERTION);
        let check_payload = suite.has_assertion(JWS_GENERAL_PAYLOAD_ASSERTION);

        for case in suite
            .fixture_set
            .cases
            .iter()
            .filter(|case| case.rust_status == RustStatus::Supported)
        {
            if check_payload {
                assert_eq!(
                    Some(URL_SAFE_NO_PAD.encode(jws_payload_bytes(case))),
                    jws(case).payload,
                    "{}",
                    case.id
                );
            }

            if check_signing && case.expected_error_code.is_none() {
                assert_general_jws_signing(&suite.fixture_set, case).await;
            }

            if check_verification {
                match case.expected_error_code.as_deref() {
                    Some(expected_error_code) => assert_eq!(
                        verify_general_jws(&suite.fixture_set, case)
                            .await
                            .unwrap_err(),
                        expected_error_code,
                        "{}",
                        case.id
                    ),
                    None => assert_eq!(
                        verify_general_jws(&suite.fixture_set, case).await.unwrap(),
                        expected_signers(case),
                        "{}",
                        case.id
                    ),
                }
            }
        }
    }
}

#[test]
fn fixture_jwe_matches_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(JWE_ENVELOPE_ASSERTION)
            && !suite.has_assertion(JWE_AEAD_ASSERTION)
            && !suite.has_assertion(JWE_KEYWRAP_ASSERTION)
            && !suite.has_assertion(JWE_DECRYPT_ASSERTION)
        {
            continue;
        }

        let check_envelope = suite.has_assertion(JWE_ENVELOPE_ASSERTION);
        let check_aead = suite.has_assertion(JWE_AEAD_ASSERTION);
        let check_keywrap = suite.has_assertion(JWE_KEYWRAP_ASSERTION);
        let check_decrypt = suite.has_assertion(JWE_DECRYPT_ASSERTION);
        let check_seal = suite.has_assertion(JWE_SEAL_ASSERTION);

        for case in suite
            .fixture_set
            .cases
            .iter()
            .filter(|case| case.rust_status == RustStatus::Supported)
        {
            if case.seal.is_some() {
                if check_seal {
                    assert_jwe_seal(case);
                }
                continue;
            }

            assert_jwe_production_model(case);

            if check_envelope {
                assert_jwe_envelope(case);
            }

            if check_aead && case.expected_error_code.is_none() {
                assert_jwe_aead(case);
            }

            if check_keywrap && case.expected_error_code.is_none() {
                assert_jwe_keywrap(case);
            }

            if check_decrypt {
                assert_jwe_decrypt(case);
            }
        }
    }
}

#[test]
fn supported_fixture_descriptors_roundtrip_through_rust_models() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(DESCRIPTOR_ROUNDTRIP_ASSERTION) {
            continue;
        }

        for case in suite
            .fixture_set
            .cases
            .iter()
            .filter(|case| case.rust_status == RustStatus::Supported)
        {
            assert_supported_descriptor_roundtrip(case);
        }
    }
}

#[tokio::test]
async fn fixture_state_index_operations_match_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(STATE_INDEX_OPERATIONS_ASSERTION) {
            continue;
        }

        for case in &suite.fixture_set.cases {
            assert_state_index_operation_fixture_shape(case);
            if case.rust_status == RustStatus::Supported {
                assert_state_index_operations(case).await;
            }
        }
    }
}

#[tokio::test]
async fn fixture_messages_sync_replies_match_typescript() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(MESSAGES_SYNC_REPLIES_ASSERTION) {
            continue;
        }

        for case in &suite.fixture_set.cases {
            assert_messages_sync_fixture_shape(&suite.fixture_set, case);
            if case.rust_status == RustStatus::Supported {
                assert_messages_sync_reply(&suite.fixture_set, case).await;
            }
        }
    }
}

// Covers: DWN-SYNC-004
#[tokio::test]
async fn fixture_messages_query_replies_match_typescript() {
    let mut executed = BTreeMap::new();
    let mut deferred = BTreeSet::new();

    for suite in load_fixture_suites() {
        if !suite.has_assertion(MESSAGES_QUERY_REPLIES_ASSERTION) {
            continue;
        }

        for case in &suite.fixture_set.cases {
            if case.rust_status != RustStatus::Supported {
                deferred.insert(case.id.clone());
                continue;
            }

            let query = messages_query_fixture(case);
            let lane = assert_messages_query_fixture_shape(case, &query);

            match lane {
                QueryLane::Query => {
                    assert_messages_query_case(&suite.fixture_set, case, &query).await
                }
                QueryLane::StoreTransition => {
                    assert_messages_query_transition_case(&suite.fixture_set, case, &query).await
                }
                QueryLane::Grant => {
                    assert_messages_query_grant_case(&suite.fixture_set, case, &query).await
                }
                QueryLane::ReaderLess => {
                    assert_messages_query_reader_less_case(&suite.fixture_set, case, &query).await
                }
            }

            executed.insert(case.id.clone(), lane.as_str().to_string());
        }
    }

    // Every unsupported case remains listed explicitly; a promoted case that
    // silently stops executing fails here instead of passing on an empty feed.
    assert_eq!(
        deferred,
        EXPECTED_DEFERRED_MESSAGES_QUERY_CASES
            .iter()
            .map(|id| id.to_string())
            .collect::<BTreeSet<_>>(),
        "MessagesQuery known_gap cases changed without a repair"
    );

    let expected = EXPECTED_EXECUTED_MESSAGES_QUERY_CASES
        .iter()
        .map(|(id, lane)| (id.to_string(), lane.to_string()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(executed, expected, "MessagesQuery scenario lanes");
}

#[tokio::test]
async fn fixture_process_replies_are_measurable_by_handler() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(MESSAGE_PROCESS_ASSERTION) {
            continue;
        }

        let expected_handlers = current_handler_keys();
        let mut valid_handlers = BTreeSet::new();
        let mut invalid_handlers = BTreeSet::new();

        for case in &suite.fixture_set.cases {
            assert_message_process_fixture_shape(case);
            let process = message_process_fixture(case);
            if let Some(handler) = &process.handler {
                if process.valid {
                    valid_handlers.insert(handler.clone());
                } else {
                    invalid_handlers.insert(handler.clone());
                }
            }

            if case.rust_status == RustStatus::Supported {
                assert_message_process_reply(case).await;
            }
        }

        assert_handler_coverage(
            &suite.suite_ref.id,
            "valid",
            &expected_handlers,
            &valid_handlers,
        );
        assert_handler_coverage(
            &suite.suite_ref.id,
            "invalid",
            &expected_handlers,
            &invalid_handlers,
        );
    }
}

#[test]
fn fixture_stub_replies_decode_for_their_known_method() {
    let expected = [
        ("process-messages-read-valid", "MessagesRead"),
        ("process-messages-subscribe-valid", "MessagesSubscribe"),
        ("process-messages-sync-valid", "MessagesSync"),
        ("process-protocols-configure-valid", "ModulesConfigure"),
        ("process-records-delete-valid", "RecordsDelete"),
        ("process-records-write-valid", "RecordsWrite"),
    ];
    let mut found = BTreeSet::new();

    for suite in load_fixture_suites() {
        for case in &suite.fixture_set.cases {
            let Some((_, handler)) = expected.iter().find(|(id, _)| *id == case.id) else {
                continue;
            };
            let process = message_process_fixture(case);
            assert!(process.stub_reply, "{} must be a stub reply", case.id);

            let kind = MessageKind::from_message(message(case))
                .unwrap_or_else(|err| panic!("{} stub message must route: {err:?}", case.id));
            assert_eq!(kind.as_str(), *handler, "{} handler", case.id);

            let reply = process_reply(case, &kind);
            assert_eq!(
                reply.status.code as u64,
                process.reply["status"]["code"]
                    .as_u64()
                    .unwrap_or_else(|| panic!("{} fixture status code", case.id)),
                "{} status",
                case.id
            );
            match *handler {
                "MessagesRead" => assert!(matches!(reply.reply, Reply::MessageRead(_))),
                "MessagesSubscribe" => {
                    assert!(matches!(reply.reply, Reply::MessageSubscription(_)))
                }
                "MessagesSync" => assert!(matches!(reply.reply, Reply::MessageSync(_))),
                "ModulesConfigure" | "RecordsDelete" => assert_eq!(reply.reply, Reply::Empty),
                "RecordsWrite" => assert!(matches!(reply.reply, Reply::RecordsWrite(_))),
                other => panic!("{} unexpected stub handler {other}", case.id),
            }

            found.insert(case.id.clone());
        }
    }

    assert_eq!(
        found.len(),
        expected.len(),
        "every stub reply fixture must be decoded: {found:?}"
    );
}

#[test]
fn fixture_protocol_authorization_corpus_matches_expected_validation() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(PROTOCOL_AUTHORIZATION_CORPUS_ASSERTION) {
            continue;
        }

        let mut directives = BTreeSet::new();
        let mut grant_interfaces = BTreeSet::new();
        let mut grant_behavior_set = BTreeSet::new();
        let mut valid_protocol_cases = 0usize;
        let mut invalid_protocol_cases = 0usize;

        for case in &suite.fixture_set.cases {
            if let Some(protocol) = &case.protocol_authorization {
                assert_protocol_authorization_fixture(case, protocol);
                directives.extend(protocol.directives.iter().cloned());
                if protocol.expected_status_code < 400 {
                    valid_protocol_cases += 1;
                } else {
                    invalid_protocol_cases += 1;
                }
            }

            if let Some(grant) = &case.grant_authorization {
                assert_grant_authorization_fixture(case, grant);
                grant_interfaces.insert(grant.scope.interface.clone());
                grant_behavior_set.extend(grant_behaviors(case, grant));
            }
        }

        assert_protocol_directive_coverage(&suite.suite_ref.id, &directives);
        assert!(
            valid_protocol_cases > 0,
            "{} must include valid protocol cases",
            suite.suite_ref.id
        );
        assert!(
            invalid_protocol_cases > 0,
            "{} must include invalid protocol cases",
            suite.suite_ref.id
        );
        assert_grant_scope_coverage(&suite.suite_ref.id, &grant_interfaces);
        assert_grant_behavior_coverage(&suite.suite_ref.id, &grant_behavior_set);
    }
}

impl LoadedFixtureSuite {
    fn has_assertion(&self, assertion: &str) -> bool {
        self.suite_ref
            .assertions
            .iter()
            .any(|candidate| candidate == assertion)
    }
}

fn load_fixture_suites() -> Vec<LoadedFixtureSuite> {
    let root = fixtures_root();
    let manifest_path = root.join("manifest.json");
    let manifest = read_json::<FixtureManifest>(&manifest_path);

    assert_eq!(
        manifest.schema_version, 1,
        "fixture manifest schema version"
    );

    manifest
        .suites
        .into_iter()
        .map(|suite_ref| {
            let fixture_path = root.join(&suite_ref.path);
            let fixture_set = read_json::<FixtureSet>(&fixture_path);

            assert_eq!(
                fixture_set.schema_version, 1,
                "{} schema version",
                suite_ref.id
            );

            LoadedFixtureSuite {
                suite_ref,
                fixture_set,
            }
        })
        .collect()
}

fn read_json<T>(path: &Path) -> T
where
    T: serde::de::DeserializeOwned,
{
    read_fixture(path)
}

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn assert_message_process_fixture_shape(case: &FixtureCase) {
    let process = message_process_fixture(case);
    assert!(
        !process.tenant.is_empty(),
        "{} process tenant must not be empty",
        case.id
    );
    if let Some(handler) = &process.handler {
        assert!(
            !handler.is_empty(),
            "{} process handler must not be empty",
            case.id
        );
    }
    assert!(
        process.reply.get("status").is_some(),
        "{} process reply must include status",
        case.id
    );
    assert!(
        process
            .reply
            .get("status")
            .and_then(|status| status.get("code"))
            .and_then(Value::as_u64)
            .is_some(),
        "{} process reply status.code must be numeric",
        case.id
    );
    assert!(
        process
            .reply
            .get("status")
            .and_then(|status| status.get("detail"))
            .and_then(Value::as_str)
            .is_some(),
        "{} process reply status.detail must be a string",
        case.id
    );
}

async fn assert_message_process_reply(case: &FixtureCase) {
    let process = message_process_fixture(case);
    let raw_message = message(case).clone();
    let mut node = SqliteNativeDwn::open_in_memory(conformance_process_resolver())
        .await
        .unwrap_or_else(|err| panic!("{} failed to open SqliteNativeDwn: {err}", case.id));

    // Expectations come from the same admission boundary the node uses, rendered the same
    // way, so a fixture that is rejected at ingress pins the exact reply the node produces.
    if let Err(error) = message_validation::ingest_message(&raw_message) {
        let expected: Response<Reply> = message_validation::ingress_rejection(error);
        let reply = node
            .dwn()
            .process_message(&process.tenant, raw_message)
            .await;
        assert_eq!(
            reply.status.code, 400,
            "{} schema validation status",
            case.id
        );
        assert_eq!(
            reply.status.detail, expected.status.detail,
            "{} schema validation detail",
            case.id
        );
        assert_eq!(
            reply.status.error_code, expected.status.error_code,
            "{} schema validation error code",
            case.id
        );
        return;
    }

    if process.register_handler || process.stub_reply {
        let kind = MessageKind::from_message(message(case)).unwrap_or_else(|err| {
            panic!(
                "{} process fixture with registerHandler/stubReply must route: {err:?}",
                case.id
            )
        });
        if let Some(handler) = &process.handler {
            assert_eq!(kind.as_str(), *handler, "{} process handler key", case.id);
        }
        let reply = process_reply(case, &kind);
        register_reply_stub(node.dwn_mut(), kind, reply);
    }

    let reply = node
        .dwn()
        .process_message(&process.tenant, raw_message)
        .await;
    assert_eq!(
        serde_json::to_value(reply).expect("Response<Reply> must serialize"),
        process.reply,
        "{} process reply",
        case.id
    );
}

fn conformance_process_resolver() -> StaticPublicKeyResolver {
    StaticPublicKeyResolver::new(BTreeMap::new())
}

fn assert_handler_coverage(
    suite_id: &str,
    label: &str,
    expected_handlers: &BTreeSet<String>,
    actual_handlers: &BTreeSet<String>,
) {
    let missing = expected_handlers
        .difference(actual_handlers)
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "{} missing {} process fixtures for handlers: {:?}",
        suite_id,
        label,
        missing
    );
}

fn current_handler_keys() -> BTreeSet<String> {
    current_handler_kinds()
        .into_iter()
        .map(|kind| kind.as_str().to_string())
        .collect()
}

fn message_process_fixture(case: &FixtureCase) -> &MessageProcessFixture {
    case.process
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include process fixture", case.id))
}

fn messages_query_fixture(case: &FixtureCase) -> MessagesQueryFixture {
    let value = case
        .query
        .clone()
        .unwrap_or_else(|| panic!("{} must include a MessagesQuery fixture", case.id));
    serde_json::from_value(value).unwrap_or_else(|err| {
        panic!(
            "{} MessagesQuery fixture must deserialize: {}",
            case.id, err
        )
    })
}

fn assert_messages_query_fixture_shape(
    case: &FixtureCase,
    query: &MessagesQueryFixture,
) -> QueryLane {
    let lane = QueryLane::parse(&case.id, query.lane.as_deref());

    assert!(
        !query.tenant.is_empty(),
        "{} MessagesQuery fixture tenant must not be empty",
        case.id
    );
    assert!(
        query
            .author
            .as_deref()
            .is_some_and(|author| !author.is_empty()),
        "{} MessagesQuery fixture must declare its author",
        case.id
    );
    assert!(
        query.reply.is_object(),
        "{} MessagesQuery fixture must include an object reply",
        case.id
    );

    match lane {
        QueryLane::Query => {
            assert!(
                query.request.as_ref().and_then(Value::as_object).is_some(),
                "{} MessagesQuery fixture must include an object request",
                case.id
            );
            assert!(
                query.transition.is_none(),
                "{} query lane must not declare transition observations",
                case.id
            );
        }
        QueryLane::StoreTransition => {
            assert!(
                query
                    .transition
                    .as_ref()
                    .and_then(Value::as_object)
                    .is_some(),
                "{} store-transition lane must declare transition observations",
                case.id
            );
            assert!(
                query.request.is_none(),
                "{} store-transition observations are not a query request",
                case.id
            );
        }
        QueryLane::Grant => {
            assert!(
                query.request.as_ref().and_then(Value::as_object).is_some(),
                "{} grant lane must include an object request",
                case.id
            );
            assert!(
                query
                    .grant
                    .as_deref()
                    .is_some_and(|grant| !grant.is_empty()),
                "{} grant lane must reference a declared permission grant",
                case.id
            );
            assert!(
                query
                    .controls
                    .as_ref()
                    .is_some_and(|controls| !controls.is_empty()),
                "{} grant lane must declare its controls",
                case.id
            );
        }
        QueryLane::ReaderLess => {
            assert!(
                query.request.as_ref().and_then(Value::as_object).is_some(),
                "{} reader-less lane must include an object request",
                case.id
            );
            assert_eq!(
                query.store_capabilities.as_deref(),
                Some(&[][..]),
                "{} reader-less lane declares an empty store capability set",
                case.id
            );
        }
    }

    lane
}

fn messages_query_author(query: &MessagesQueryFixture) -> &str {
    query.author.as_deref().unwrap_or(&query.tenant)
}

fn query_seed_rows<'a>(
    fixture_set: &'a FixtureSet,
    case_id: &str,
    seed_set: &str,
) -> &'a [QuerySeedEntry] {
    fixture_set
        .query_seed_sets
        .as_ref()
        .and_then(|seed_sets| seed_sets.get(seed_set))
        .map(Vec::as_slice)
        .unwrap_or_else(|| {
            panic!("{case_id} must reference an existing MessagesQuery seed set {seed_set}")
        })
}

fn query_signer(fixture_set: &FixtureSet, case_id: &str, did: &str) -> PrivateJwkSigner {
    let keys = fixture_set
        .keys
        .as_ref()
        .unwrap_or_else(|| panic!("{case_id} MessagesQuery fixture must declare keys"));
    let key_id = format!("{did}#");
    let key = keys
        .values()
        .find(|key| key.kid.starts_with(&key_id))
        .unwrap_or_else(|| panic!("{case_id} MessagesQuery fixture has no key for {did}"));
    let private_jwk = key
        .private_jwk
        .clone()
        .unwrap_or_else(|| panic!("{case_id} signer {} must include a privateJwk", key.kid));

    PrivateJwkSigner::new(key.kid.clone(), key.algorithm, private_jwk)
}

fn query_resolver(fixture_set: &FixtureSet, case_id: &str) -> StaticPublicKeyResolver {
    let keys = fixture_set
        .keys
        .as_ref()
        .unwrap_or_else(|| panic!("{case_id} MessagesQuery fixture must declare keys"));
    StaticPublicKeyResolver::new(
        keys.values()
            .map(|key| (key.kid.clone(), key.public_jwk.clone()))
            .collect(),
    )
}

async fn open_query_node(fixture_set: &FixtureSet, case_id: &str) -> SqliteNativeDwn {
    SqliteNativeDwn::open_in_memory(query_resolver(fixture_set, case_id))
        .await
        .unwrap_or_else(|err| panic!("{case_id} failed to open SqliteNativeDwn: {err}"))
}

async fn seed_query_node(
    node: &SqliteNativeDwn,
    fixture_set: &FixtureSet,
    case_id: &str,
    query: &MessagesQueryFixture,
) {
    let Some(seed_set) = query.seed_set.as_deref() else {
        return;
    };

    for row in query_seed_rows(fixture_set, case_id, seed_set) {
        let message: Message<Descriptor> = serde_json::from_value(row.message.clone())
            .unwrap_or_else(|err| {
                panic!(
                    "{case_id} seed {} message must deserialize: {}",
                    row.id, err
                )
            });
        assert_eq!(
            message.cid().expect("seed message CID").to_string(),
            row.message_cid,
            "{case_id} seed {} declared messageCid",
            row.id
        );

        let reply = match row.data.as_ref() {
            Some(data) => {
                node.process_message_with_data(
                    &query.tenant,
                    row.message.clone(),
                    Some(Bytes::from(fixture_data_bytes(data, case_id))),
                )
                .await
            }
            None => {
                node.dwn()
                    .process_message(&query.tenant, row.message.clone())
                    .await
            }
        };
        assert_eq!(
            reply.status.code, 202,
            "{case_id} seed {} admission: {}",
            row.id, reply.status.detail
        );

        if let Some(data) = row.data.as_ref() {
            let inline = URL_SAFE_NO_PAD.encode(fixture_data_bytes(data, case_id));
            let stored = node
                .store()
                .get(&query.tenant, &row.message_cid)
                .await
                .unwrap_or_else(|err| panic!("{case_id} seed {} lookup: {err}", row.id))
                .unwrap_or_else(|| panic!("{case_id} seed {} is missing", row.id));
            let stored = serde_json::to_value(stored).expect("seed message must serialize");
            assert_eq!(
                stored.get("encodedData").and_then(Value::as_str),
                Some(inline.as_str()),
                "{case_id} seed {} must carry its declared inline data",
                row.id
            );
        }
    }

    let page = node
        .store()
        .log_read(&query.tenant, Default::default())
        .await
        .unwrap_or_else(|err| panic!("{case_id} seeded feed read: {err}"));
    for row in query_seed_rows(fixture_set, case_id, seed_set) {
        let event = page
            .events
            .iter()
            .find(|event| event.message_cid.as_deref() == Some(row.message_cid.as_str()))
            .unwrap_or_else(|| panic!("{case_id} seed {} is missing from the feed", row.id));
        assert_eq!(
            event.seq, row.position,
            "{case_id} seed {} declared feed position",
            row.id
        );
    }
}

async fn messages_query_request(
    case_id: &str,
    query: &MessagesQueryFixture,
    signer: PrivateJwkSigner,
    cursor_override: Option<Value>,
    grant_ids_override: Option<&[String]>,
) -> Value {
    let request = query
        .request
        .as_ref()
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{case_id} MessagesQuery request must be an object"));

    let mut descriptor = serde_json::Map::from_iter([
        (
            "interface".to_string(),
            Value::String("Messages".to_string()),
        ),
        ("method".to_string(), Value::String("Query".to_string())),
    ]);
    descriptor.extend(request.clone());

    assert!(
        descriptor
            .get("messageTimestamp")
            .and_then(Value::as_str)
            .is_some(),
        "{case_id} MessagesQuery fixture must declare messageTimestamp"
    );

    if let Some(cursor) = cursor_override {
        descriptor.insert("cursor".to_string(), cursor);
    }
    if let Some(grant_ids) = grant_ids_override {
        descriptor.insert(
            "permissionGrantIds".to_string(),
            serde_json::to_value(grant_ids).expect("grant IDs must serialize"),
        );
    }

    let descriptor: MessagesQueryDescriptor = serde_json::from_value(Value::Object(descriptor))
        .unwrap_or_else(|err| panic!("{case_id} MessagesQuery descriptor must deserialize: {err}"));
    let permission_grant_ids = descriptor.permission_grant_ids.clone();
    let descriptor = serde_json::to_value(&descriptor).expect("descriptor must serialize");
    let mut payload = serde_json::Map::new();
    if let Some(grant_ids) = permission_grant_ids {
        payload.insert(
            "permissionGrantIds".to_string(),
            serde_json::to_value(grant_ids).expect("grant IDs must serialize"),
        );
    }
    let signature = signature_for_descriptor(&descriptor, Value::Object(payload), signer).await;

    serde_json::json!({
        "descriptor": descriptor,
        "authorization": { "signature": signature },
    })
}

fn normalized_messages_query_cursor(
    case_id: &str,
    query: &MessagesQueryFixture,
    epoch: &str,
) -> Option<Value> {
    let cursor = query.request.as_ref()?.get("cursor")?;
    let cursor = cursor
        .as_object()
        .unwrap_or_else(|| panic!("{case_id} MessagesQuery cursor must be an object"));

    if cursor.get("streamId").is_some() && cursor.get("epoch").is_some() {
        return Some(Value::Object(cursor.clone()));
    }

    let position = cursor
        .get("position")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{case_id} cursor fragment must declare a position"));
    let message_cid = cursor.get("messageCid").and_then(Value::as_str);
    let position = position
        .parse::<u64>()
        .unwrap_or_else(|err| panic!("{case_id} cursor fragment position must be decimal: {err}"));
    let token = build_token(&query.tenant, epoch, position, message_cid);

    Some(serde_json::to_value(token).expect("progress token must serialize"))
}

// Covers: DWN-SYNC-004
// Covers: DWN-REC-005
async fn assert_messages_query_case(
    fixture_set: &FixtureSet,
    case: &FixtureCase,
    query: &MessagesQueryFixture,
) {
    let node = open_query_node(fixture_set, &case.id).await;
    seed_query_node(&node, fixture_set, &case.id, query).await;

    let epoch = node
        .store()
        .epoch()
        .await
        .unwrap_or_else(|err| panic!("{} tenant epoch: {}", case.id, err));
    let cursor = normalized_messages_query_cursor(&case.id, query, &epoch);
    let signer = query_signer(fixture_set, &case.id, messages_query_author(query));
    let request = messages_query_request(&case.id, query, signer, cursor, None).await;
    let actual = node.dwn().process_message(&query.tenant, request).await;
    let actual = serde_json::to_value(actual).expect("query reply must serialize");
    assert_messages_query_reply(&query.reply, &actual, &case.id, query);

    if actual
        .get("status")
        .and_then(|status| status.get("code"))
        .and_then(Value::as_u64)
        == Some(410)
    {
        let error = actual
            .get("error")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{} progress gap must carry an error object", case.id));
        for key in ["requested", "oldestAvailable", "latestAvailable"] {
            assert!(
                error.get(key).is_some_and(Value::is_object),
                "{} progress gap must preserve {key}",
                case.id
            );
        }
    }

    if let Some(resume) = query.resume.as_ref().and_then(Value::as_object) {
        let actual_cursor = actual
            .get("cursor")
            .cloned()
            .unwrap_or_else(|| panic!("{} first page must return a cursor", case.id));
        let declared_position = resume
            .get("cursor")
            .and_then(|cursor| cursor.get("position"))
            .cloned()
            .unwrap_or_else(|| panic!("{} resume must declare a cursor position", case.id));
        assert_eq!(
            actual_cursor.get("position"),
            Some(&declared_position),
            "{} resume uses the captured page cursor",
            case.id
        );

        let signer = query_signer(fixture_set, &case.id, messages_query_author(query));
        let request =
            messages_query_request(&case.id, query, signer, Some(actual_cursor), None).await;
        let second = node.dwn().process_message(&query.tenant, request).await;
        let second = serde_json::to_value(second).expect("resume reply must serialize");
        let expected = resume
            .get("reply")
            .unwrap_or_else(|| panic!("{} resume must declare a reply", case.id));
        assert_messages_query_reply(expected, &second, &case.id, query);
    }

    // Detachment exposes inline data beside a clone of the retained message,
    // so the stored representation must still carry it after the query. A
    // delete admission retains its initial write without inline data, so only
    // seed sets without a delete make this observable.
    if let Some(seed_set) = query.seed_set.as_deref() {
        let seed = query_seed_rows(fixture_set, &case.id, seed_set);
        let has_delete = seed
            .iter()
            .any(|row| row.indexes.get("method").and_then(Value::as_str) == Some("Delete"));
        if !has_delete {
            for row in seed {
                let Some(data) = row.data.as_ref() else {
                    continue;
                };
                let inline = URL_SAFE_NO_PAD.encode(fixture_data_bytes(data, &case.id));
                let stored = node
                    .store()
                    .get(&query.tenant, &row.message_cid)
                    .await
                    .unwrap_or_else(|err| panic!("{} retained message lookup: {}", case.id, err))
                    .unwrap_or_else(|| {
                        panic!("{} retained message {} is missing", case.id, row.id)
                    });
                let stored = serde_json::to_value(stored).expect("retained message must serialize");
                assert_eq!(
                    stored.get("encodedData").and_then(Value::as_str),
                    Some(inline.as_str()),
                    "{} query must not mutate retained message {}",
                    case.id,
                    row.id
                );
            }
        }
    }
}

// Covers: DWN-AUTH-003
async fn assert_messages_query_grant_case(
    fixture_set: &FixtureSet,
    case: &FixtureCase,
    query: &MessagesQueryFixture,
) {
    let node = open_query_node(fixture_set, &case.id).await;
    seed_query_node(&node, fixture_set, &case.id, query).await;

    let grant_id = query
        .grant
        .as_deref()
        .unwrap_or_else(|| panic!("{} must reference a permission grant", case.id));
    let declared_grant_id = permission_grant_record_id(fixture_set, &case.id, grant_id);
    let requested = query
        .request
        .as_ref()
        .and_then(|request| request.get("permissionGrantIds"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{} grant request must declare permissionGrantIds", case.id));
    assert_eq!(
        requested.first().and_then(Value::as_str),
        Some(declared_grant_id.as_str()),
        "{} primary grant request must invoke the declared grant",
        case.id
    );

    admit_permission_grant(&node, fixture_set, &case.id, &query.tenant, grant_id).await;

    let signer = query_signer(fixture_set, &case.id, messages_query_author(query));
    let request = messages_query_request(&case.id, query, signer, None, None).await;
    let actual = node.dwn().process_message(&query.tenant, request).await;
    let actual = serde_json::to_value(actual).expect("grant query reply must serialize");
    assert_messages_query_reply(&query.reply, &actual, &case.id, query);

    for control in query
        .controls
        .as_ref()
        .unwrap_or_else(|| panic!("{} must declare grant controls", case.id))
    {
        if let Some(grant) = control.grant.as_deref() {
            admit_permission_grant(&node, fixture_set, &case.id, &query.tenant, grant).await;
        }

        let signer = query_signer(fixture_set, &case.id, messages_query_author(query));
        let request = messages_query_request(
            &case.id,
            query,
            signer,
            None,
            Some(&control.permission_grant_ids),
        )
        .await;
        let actual = node.dwn().process_message(&query.tenant, request).await;
        let actual = serde_json::to_value(actual).expect("grant control reply must serialize");

        assert_eq!(
            actual
                .get("status")
                .and_then(|status| status.get("code"))
                .and_then(Value::as_u64),
            Some(control.expected_status_code),
            "{} control {} status",
            case.id,
            control.id
        );

        if control.expected_status_code == 200 {
            let target = control.message_cid.as_deref().unwrap_or_else(|| {
                panic!(
                    "{} control {} must declare a messageCid",
                    case.id, control.id
                )
            });
            let entry = actual
                .get("entries")
                .and_then(Value::as_array)
                .and_then(|entries| {
                    entries.iter().find(|entry| {
                        entry.get("messageCid").and_then(Value::as_str) == Some(target)
                    })
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{} control {} must return the target entry",
                        case.id, control.id
                    )
                });
            assert_eq!(
                entry.get("encodedData").and_then(Value::as_str),
                control.encoded_data.as_deref(),
                "{} control {} encoded data",
                case.id,
                control.id
            );
            let message = entry
                .get("message")
                .and_then(Value::as_object)
                .unwrap_or_else(|| {
                    panic!("{} control {} must return a message", case.id, control.id)
                });
            assert!(
                !message.contains_key("encodedData"),
                "{} control {} message must not retain inline data",
                case.id,
                control.id
            );
        } else {
            assert!(
                actual.get("entries").is_none(),
                "{} control {} must not return feed entries",
                case.id,
                control.id
            );
            let expected_detail =
                control
                    .expected_detail_contains
                    .as_deref()
                    .unwrap_or_else(|| {
                        panic!(
                            "{} control {} must declare its expected denial detail",
                            case.id, control.id
                        )
                    });
            let detail = actual
                .get("status")
                .and_then(|status| status.get("detail"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| {
                    panic!(
                        "{} control {} must return a status detail",
                        case.id, control.id
                    )
                });
            assert!(
                detail.contains(expected_detail),
                "{} control {} denial detail {:?} must contain {:?}",
                case.id,
                control.id,
                detail,
                expected_detail
            );
        }
    }
}

fn permission_grant_fixture<'a>(
    fixture_set: &'a FixtureSet,
    case_id: &str,
    grant_id: &str,
) -> &'a PermissionGrantFixture {
    fixture_set
        .permission_grants
        .as_ref()
        .and_then(|grants| grants.get(grant_id))
        .unwrap_or_else(|| panic!("{case_id} references undeclared permission grant {grant_id}"))
}

fn permission_grant_record_id(fixture_set: &FixtureSet, case_id: &str, grant_id: &str) -> String {
    permission_grant_fixture(fixture_set, case_id, grant_id)
        .message
        .get("recordId")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{case_id} permission grant {grant_id} must declare a recordId"))
        .to_string()
}

async fn admit_permission_grant(
    node: &SqliteNativeDwn,
    fixture_set: &FixtureSet,
    case_id: &str,
    tenant: &str,
    grant_id: &str,
) {
    let grant = permission_grant_fixture(fixture_set, case_id, grant_id);
    let data = fixture_data_bytes(&grant.data, case_id);
    let message: Message<Descriptor> = serde_json::from_value(grant.message.clone())
        .unwrap_or_else(|err| {
            panic!("{case_id} permission grant {grant_id} must deserialize: {err}")
        });
    message
        .cid()
        .unwrap_or_else(|err| panic!("{case_id} permission grant {grant_id} CID: {err}"));

    let reply = node
        .process_message_with_data(tenant, grant.message.clone(), Some(Bytes::from(data)))
        .await;
    assert_eq!(
        reply.status.code, 202,
        "{case_id} permission grant {grant_id} admission: {}",
        reply.status.detail
    );
}

fn assert_messages_query_transition_reply_members(
    expected: &serde_json::Map<String, Value>,
    case_id: &str,
) {
    for key in expected.keys() {
        match key.as_str() {
            "entryCount" | "messageCidOccurrences" | "position" => {}
            other => panic!("{case_id} unknown store-transition reply member {other}"),
        }
    }
}

// Covers: DWN-REC-007
async fn assert_messages_query_transition_case(
    fixture_set: &FixtureSet,
    case: &FixtureCase,
    query: &MessagesQueryFixture,
) {
    let transition = query
        .transition
        .as_ref()
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{} must declare transition observations", case.id));
    let target_cid = transition
        .get("messageCid")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{} transition must declare a messageCid", case.id));
    let from = transition
        .get("from")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{} transition must declare from", case.id));
    let to = transition
        .get("to")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{} transition must declare to", case.id));
    let expected = query.reply.as_object().expect("transition reply object");
    assert_messages_query_transition_reply_members(expected, &case.id);

    let seed_set = query
        .seed_set
        .as_deref()
        .unwrap_or_else(|| panic!("{} transition must declare a seed set", case.id));
    let seed = query_seed_rows(fixture_set, &case.id, seed_set);

    let mut store = SqliteStore::in_memory(None);
    store
        .open()
        .await
        .unwrap_or_else(|err| panic!("{} store open: {}", case.id, err));

    for row in seed {
        let message: Message<Descriptor> = serde_json::from_value(row.message.clone())
            .unwrap_or_else(|err| {
                panic!(
                    "{} seed {} message must deserialize: {}",
                    case.id, row.id, err
                )
            });
        assert_eq!(
            message.cid().expect("seed CID").to_string(),
            row.message_cid,
            "{} seed {} declared messageCid",
            case.id,
            row.id
        );

        let mut value = row.message.clone();
        if row.message_cid == target_cid {
            let completed_inline = to
                .get("encodedData")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{} transition to.encodedData", case.id));
            if let Some(data) = row.data.as_ref() {
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(fixture_data_bytes(data, &case.id)),
                    completed_inline,
                    "{} transition declares the seed's inline representation",
                    case.id
                );
            }
            value
                .as_object_mut()
                .expect("seed message object")
                .remove("encodedData");
            assert!(
                from.get("encodedData").is_some_and(Value::is_null),
                "{} transition must declare a metadata-only starting representation",
                case.id
            );
        }
        let message: Message<Descriptor> = serde_json::from_value(value)
            .unwrap_or_else(|err| panic!("{} seed {} representation: {}", case.id, row.id, err));
        assert_eq!(
            message.cid().expect("representation CID").to_string(),
            row.message_cid,
            "{} seed {} representation preserves its CID",
            case.id,
            row.id
        );

        let indexes = seed_indexes(row);
        store
            .put(&query.tenant, message, indexes)
            .await
            .unwrap_or_else(|err| panic!("{} seed {} put: {}", case.id, row.id, err));
    }

    let before = store
        .log_read(&query.tenant, Default::default())
        .await
        .unwrap_or_else(|err| panic!("{} transition feed read: {}", case.id, err));
    let target = before
        .events
        .iter()
        .filter(|event| event.message_cid.as_deref() == Some(target_cid))
        .collect::<Vec<_>>();
    assert_eq!(
        target.len(),
        1,
        "{} transition target must occur exactly once",
        case.id
    );
    assert_eq!(
        Some(target[0].seq.as_str()),
        from.get("position").and_then(Value::as_str),
        "{} transition records the original position",
        case.id
    );
    assert!(target[0].encoded_data.is_none());

    let target_row = seed
        .iter()
        .find(|row| row.message_cid == target_cid)
        .expect("transition target seed");
    let mut completed_value = target_row.message.clone();
    completed_value["encodedData"] = to
        .get("encodedData")
        .cloned()
        .expect("transition completed encoded data");
    let completed: Message<Descriptor> =
        serde_json::from_value(completed_value).expect("completed representation");
    store
        .put(&query.tenant, completed, seed_indexes(target_row))
        .await
        .unwrap_or_else(|err| panic!("{} data completion put: {}", case.id, err));

    let after = store
        .log_read(&query.tenant, Default::default())
        .await
        .unwrap_or_else(|err| panic!("{} transition feed re-read: {}", case.id, err));
    assert_eq!(
        after.events.len() as u64,
        expected
            .get("entryCount")
            .and_then(Value::as_u64)
            .expect("transition entryCount"),
        "{} transition keeps membership count",
        case.id
    );
    let occurrences = after
        .events
        .iter()
        .filter(|event| event.message_cid.as_deref() == Some(target_cid))
        .count() as u64;
    assert_eq!(
        occurrences,
        expected
            .get("messageCidOccurrences")
            .and_then(Value::as_u64)
            .expect("transition messageCidOccurrences"),
        "{} transition keeps one membership for the target CID",
        case.id
    );
    let target_after = after
        .events
        .iter()
        .find(|event| event.message_cid.as_deref() == Some(target_cid))
        .expect("completed target");
    assert_eq!(
        target_after.seq.as_str(),
        to.get("position")
            .and_then(Value::as_str)
            .expect("transition completed position"),
        "{} data completion preserves the position",
        case.id
    );
    assert_eq!(
        target_after.encoded_data.as_deref(),
        to.get("encodedData").and_then(Value::as_str),
        "{} data completion exposes the declared data",
        case.id
    );
    assert_eq!(
        expected
            .get("position")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{} transition reply must declare position", case.id)),
        target_after.seq.as_str(),
        "{} transition reply position matches the observed completed position",
        case.id
    );
    assert_eq!(
        before
            .cursor
            .as_ref()
            .map(|cursor| cursor.position.as_str()),
        after.cursor.as_ref().map(|cursor| cursor.position.as_str()),
        "{} data completion does not allocate a second position",
        case.id
    );

    let mut different_value = target_row.message.clone();
    different_value["descriptor"]["messageTimestamp"] =
        Value::String("2025-01-01T00:03:09.000000Z".to_string());
    let different: Message<Descriptor> =
        serde_json::from_value(different_value).expect("control message");
    let different_cid = different.cid().expect("control CID").to_string();
    assert_ne!(different_cid, target_cid);
    store
        .put(&query.tenant, different, seed_indexes(target_row))
        .await
        .unwrap_or_else(|err| panic!("{} distinct-CID control put: {}", case.id, err));
    let control = store
        .log_read(&query.tenant, Default::default())
        .await
        .unwrap_or_else(|err| panic!("{} control feed read: {}", case.id, err));
    assert_eq!(
        control.events.len() as u64,
        expected
            .get("entryCount")
            .and_then(Value::as_u64)
            .expect("transition entryCount")
            + 1,
        "{} a distinct CID allocates a new position",
        case.id
    );
    assert_eq!(
        control.events.last().map(|event| event.seq.as_str()),
        Some("4"),
        "{} distinct CID control position",
        case.id
    );
}

fn seed_indexes(row: &QuerySeedEntry) -> MapValue {
    let mut indexes = row
        .indexes
        .iter()
        .map(|(key, value)| {
            (
                key.clone(),
                serde_json::from_value(value.clone()).expect("seed index value"),
            )
        })
        .collect::<MapValue>();
    indexes.insert(
        "isLatestBaseState".to_string(),
        dwn_rs_core::Value::Bool(row.is_latest_base_state),
    );
    indexes
}

#[tokio::test]
async fn fixture_messages_query_reader_less_returns_501_without_error() {
    for suite in load_fixture_suites() {
        if !suite.has_assertion(MESSAGES_QUERY_REPLIES_ASSERTION) {
            continue;
        }
        for case in &suite.fixture_set.cases {
            if case.rust_status != RustStatus::Supported {
                continue;
            }
            let query = messages_query_fixture(case);
            if QueryLane::parse(&case.id, query.lane.as_deref()) != QueryLane::ReaderLess {
                continue;
            }

            assert_messages_query_reader_less_case(&suite.fixture_set, case, &query).await;
        }
    }
}

// Covers: DWN-REC-001
async fn assert_messages_query_reader_less_case(
    fixture_set: &FixtureSet,
    case: &FixtureCase,
    query: &MessagesQueryFixture,
) {
    let mut store = SqliteStore::in_memory(None);
    store
        .open()
        .await
        .unwrap_or_else(|err| panic!("{} store open: {}", case.id, err));

    let signer = query_signer(fixture_set, &case.id, messages_query_author(query));
    let request = messages_query_request(&case.id, query, signer, None, None).await;
    let actual = messages_query_without_reader(
        &query.tenant,
        &request,
        store,
        Some(std::sync::Arc::new(query_resolver(fixture_set, &case.id))),
    )
    .await;
    let actual = serde_json::to_value(actual).expect("reader-less reply must serialize");
    assert_messages_query_reply(&query.reply, &actual, &case.id, query);

    assert_eq!(
        actual
            .get("status")
            .and_then(|status| status.get("code"))
            .and_then(Value::as_u64),
        Some(501),
        "{} reader-less status",
        case.id
    );
    assert!(
        actual.get("error").is_none(),
        "{} reader-less reply must not carry a structured error",
        case.id
    );
}

fn control_query(cids_only: bool) -> MessagesQueryFixture {
    MessagesQueryFixture {
        tenant: "did:example:alice".to_string(),
        author: Some("did:example:alice".to_string()),
        seed_set: None,
        lane: Some("query".to_string()),
        store_capabilities: None,
        request: Some(serde_json::json!({ "filters": [], "cidsOnly": cids_only })),
        reply: serde_json::json!({}),
        resume: None,
        transition: None,
        grant: None,
        controls: None,
    }
}

fn assert_projection_rejected(case_id: &str, expected: Value, actual: Value, cids_only: bool) {
    let query = control_query(cids_only);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_messages_query_reply(&expected, &actual, case_id, &query);
    }));
    assert!(result.is_err(), "{case_id} mutation must be rejected");
}

// Covers: DWN-REC-005
#[test]
fn messages_query_projection_controls_reject_mutations() {
    let query = control_query(false);
    let expected = serde_json::json!({
        "status": { "code": 200 },
        "entries": [{ "messageCid": "cid-1", "encodedData": null, "messageHasEncodedData": false }]
    });
    let actual = serde_json::json!({
        "status": { "code": 200 },
        "entries": [{ "messageCid": "cid-1", "seq": "1", "message": {} }]
    });
    assert_messages_query_reply(&expected, &actual, "positive", &query);

    assert_projection_rejected(
        "wrong-cid",
        expected.clone(),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-2", "seq": "1", "message": {} }]
        }),
        false,
    );
    assert_projection_rejected(
        "byte-array-cid",
        expected.clone(),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": [1, 2, 3], "seq": "1", "message": {} }]
        }),
        false,
    );
    assert_projection_rejected(
        "wrong-order",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }, { "messageCid": "cid-2" }]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-2" }, { "messageCid": "cid-1" }]
        }),
        false,
    );
    assert_projection_rejected(
        "wrong-count",
        expected.clone(),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [
                { "messageCid": "cid-1", "seq": "1", "message": {} },
                { "messageCid": "cid-1", "seq": "2", "message": {} }
            ]
        }),
        false,
    );
    assert_projection_rejected(
        "present-message-missing",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "message": "present" }]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }]
        }),
        false,
    );
    assert_projection_rejected(
        "inline-data-present",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "messageHasEncodedData": false }]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "message": { "encodedData": "aGVsbG8" } }]
        }),
        false,
    );
    assert_projection_rejected(
        "inline-data-absent",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "messageHasEncodedData": true }]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "message": {} }]
        }),
        false,
    );
    assert_projection_rejected(
        "unknown-reply-directive",
        serde_json::json!({ "replyOnly": true }),
        serde_json::json!({ "status": { "code": 200 }, "replyOnly": true }),
        false,
    );
    assert_projection_rejected(
        "unknown-entry-directive",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "bogus": true }]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }]
        }),
        false,
    );
    assert_projection_rejected(
        "unknown-omission-directive",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }],
            "entryFieldsOmitted": ["bogus"]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }]
        }),
        false,
    );

    let cids_only_expected = serde_json::json!({
        "status": { "code": 200 },
        "entries": [{ "messageCid": "cid-1" }],
        "entryFieldsOmitted": ["message", "encodedData"]
    });
    assert_projection_rejected(
        "cids-only-missing-initial-write-control",
        cids_only_expected.clone(),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }]
        }),
        true,
    );
    assert_projection_rejected(
        "cids-only-initial-write-present",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }],
            "entryFieldsOmitted": ["message", "encodedData", "initialWrite"]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "initialWrite": null }]
        }),
        true,
    );
    assert_projection_rejected(
        "omission-rejects-null",
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1" }],
            "entryFieldsOmitted": ["message"]
        }),
        serde_json::json!({
            "status": { "code": 200 },
            "entries": [{ "messageCid": "cid-1", "message": null }]
        }),
        false,
    );
}

// Covers: DWN-REC-007
#[test]
fn messages_query_transition_controls_reject_unknown_members() {
    let result = std::panic::catch_unwind(|| {
        let expected = serde_json::json!({
            "entryCount": 3,
            "messageCidOccurrences": 1,
            "position": "2",
            "bogus": true
        });
        assert_messages_query_transition_reply_members(
            expected.as_object().expect("transition reply"),
            "unknown-transition-member",
        );
    });
    assert!(
        result.is_err(),
        "unknown transition observations must fail loudly"
    );
}

// Covers: DWN-REC-001
#[tokio::test]
async fn messages_query_rejects_unsigned_and_position_only_requests() {
    let suite = load_fixture_suites()
        .into_iter()
        .find(|suite| suite.has_assertion(MESSAGES_QUERY_REPLIES_ASSERTION))
        .expect("MessagesQuery suite");
    let case = suite
        .fixture_set
        .cases
        .iter()
        .find(|case| case.id == "messages-query-empty-feed")
        .expect("empty-feed case");
    let query = messages_query_fixture(case);
    let node = open_query_node(&suite.fixture_set, &case.id).await;
    let signer = query_signer(&suite.fixture_set, &case.id, messages_query_author(&query));

    let mut unsigned = messages_query_request(&case.id, &query, signer.clone(), None, None).await;
    unsigned["authorization"] = serde_json::json!({});
    let reply = node.dwn().process_message(&query.tenant, unsigned).await;
    assert_eq!(reply.status.code, 400, "unsigned query status");

    let fragment = serde_json::json!({
        "descriptor": {
            "interface": "Messages",
            "method": "Query",
            "messageTimestamp": "2025-02-02T00:00:00.000000Z",
            "filters": [],
            "cursor": { "position": "0" }
        }
    });
    let signature = signature_for_descriptor(
        &fragment["descriptor"],
        serde_json::json!({}),
        query_signer(&suite.fixture_set, &case.id, messages_query_author(&query)),
    )
    .await;
    let mut request = fragment;
    request["authorization"] = serde_json::json!({ "signature": signature });
    let reply = node.dwn().process_message(&query.tenant, request).await;
    assert_eq!(
        reply.status.code, 400,
        "literal position-only cursor status"
    );
}

#[test]
fn messages_query_missing_seed_set_fails() {
    let suite = load_fixture_suites()
        .into_iter()
        .find(|suite| suite.has_assertion(MESSAGES_QUERY_REPLIES_ASSERTION))
        .expect("MessagesQuery suite");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        query_seed_rows(&suite.fixture_set, "missing-seed", "missing-set");
    }));
    assert!(result.is_err(), "missing seed set must fail loudly");
}

// Covers: DWN-REC-005
fn assert_messages_query_reply(
    expected: &Value,
    actual: &Value,
    case_id: &str,
    query: &MessagesQueryFixture,
) {
    let expected = expected
        .as_object()
        .unwrap_or_else(|| panic!("{case_id} expected reply must be an object"));
    let actual = actual
        .as_object()
        .unwrap_or_else(|| panic!("{case_id} actual reply must be an object"));

    for (key, value) in expected {
        match key.as_str() {
            "status" => assert_messages_query_status(value, actual.get("status"), case_id),
            "entries" => {
                assert_messages_query_entries(value, actual.get("entries"), case_id, query)
            }
            "cursor" => assert_messages_query_cursor(value, actual.get("cursor"), case_id),
            "drained" => assert_eq!(
                actual.get("drained"),
                Some(value),
                "{case_id} reply drained"
            ),
            "fingerprint" => assert_eq!(
                actual.get("fingerprint"),
                Some(value),
                "{case_id} reply fingerprint"
            ),
            "error" => assert_messages_query_error(value, actual.get("error"), case_id),
            "entryFieldsOmitted" => {
                assert_messages_query_omission(value, actual.get("entries"), case_id, query)
            }
            other => panic!("{case_id} unknown MessagesQuery reply directive {other}"),
        }
    }
}

fn assert_messages_query_status(expected: &Value, actual: Option<&Value>, case_id: &str) {
    let expected = expected
        .as_object()
        .unwrap_or_else(|| panic!("{case_id} expected status must be an object"));
    let actual = actual
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{case_id} reply is missing status"));

    for (key, value) in expected {
        match key.as_str() {
            "code" => assert_eq!(
                actual.get("code"),
                Some(value),
                "{case_id} reply status.code"
            ),
            "detail" => assert_eq!(
                actual.get("detail"),
                Some(value),
                "{case_id} reply status.detail"
            ),
            other => panic!("{case_id} unknown status field {other}"),
        }
    }
}

fn assert_messages_query_cursor(expected: &Value, actual: Option<&Value>, case_id: &str) {
    let expected = expected
        .as_object()
        .unwrap_or_else(|| panic!("{case_id} expected cursor must be an object"));
    let actual = actual
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{case_id} reply is missing a cursor"));

    for (key, value) in expected {
        match key.as_str() {
            "position" | "streamId" | "epoch" | "messageCid" => {
                assert_eq!(actual.get(key), Some(value), "{case_id} cursor {key}")
            }
            other => panic!("{case_id} unknown cursor field {other}"),
        }
    }
}

fn assert_messages_query_error(expected: &Value, actual: Option<&Value>, case_id: &str) {
    let expected = expected
        .as_object()
        .unwrap_or_else(|| panic!("{case_id} expected error must be an object"));
    let actual = actual
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{case_id} reply is missing error"));

    for (key, value) in expected {
        match key.as_str() {
            "code" | "reason" => {
                assert_eq!(actual.get(key), Some(value), "{case_id} error {key}")
            }
            "requested" | "oldestAvailable" | "latestAvailable" => {
                assert_messages_query_cursor(value, actual.get(key), case_id)
            }
            other => panic!("{case_id} unknown ProgressGap field {other}"),
        }
    }
}

fn assert_messages_query_entries(
    expected: &Value,
    actual: Option<&Value>,
    case_id: &str,
    query: &MessagesQueryFixture,
) {
    let expected = expected
        .as_array()
        .unwrap_or_else(|| panic!("{case_id} expected entries must be an array"));
    let actual = actual
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    assert_eq!(
        actual.len(),
        expected.len(),
        "{case_id} reply entries length"
    );

    for (index, (expected, actual)) in expected.iter().zip(actual).enumerate() {
        let expected = expected
            .as_object()
            .unwrap_or_else(|| panic!("{case_id} entry {index} must be an object"));
        let actual = actual
            .as_object()
            .unwrap_or_else(|| panic!("{case_id} entry {index} must be an object"));

        for (key, value) in expected {
            match key.as_str() {
                "messageCid" | "isLatestBaseState" | "module" => assert_eq!(
                    actual.get(key),
                    Some(value),
                    "{case_id} entry {index} {key}"
                ),
                "encodedData" => match value {
                    Value::Null => {
                        if let Some(encoded) = actual.get("encodedData") {
                            assert!(
                                encoded.is_null(),
                                "{case_id} entry {index} encodedData must be absent or null"
                            );
                        }
                    }
                    other => assert_eq!(
                        actual.get("encodedData"),
                        Some(other),
                        "{case_id} entry {index} encodedData"
                    ),
                },
                "message" => match value {
                    Value::String(present) if present == "present" => {
                        assert!(
                            actual.get("message").is_some_and(Value::is_object),
                            "{case_id} entry {index} message must be present as an object"
                        );
                    }
                    Value::Object(_) => {
                        let message = actual.get("message").unwrap_or_else(|| {
                            panic!("{case_id} entry {index} message must be present")
                        });
                        assert_json_subset(value, message, case_id);
                    }
                    other => {
                        panic!("{case_id} entry {index} unsupported message directive {other:?}")
                    }
                },
                "messageHasEncodedData" => {
                    let expected = value.as_bool().unwrap_or_else(|| {
                        panic!("{case_id} entry {index} messageHasEncodedData must be a bool")
                    });
                    let message = actual
                        .get("message")
                        .and_then(Value::as_object)
                        .unwrap_or_else(|| {
                            panic!(
                                "{case_id} entry {index} messageHasEncodedData requires a message object"
                            )
                        });
                    assert_eq!(
                        message.contains_key("encodedData"),
                        expected,
                        "{case_id} entry {index} messageHasEncodedData"
                    );
                }
                other => panic!("{case_id} entry {index} unknown directive {other}"),
            }
        }
    }

    if messages_query_cids_only(query) {
        for entry in actual {
            let entry = entry
                .as_object()
                .unwrap_or_else(|| panic!("{case_id} cidsOnly entry must be an object"));
            for key in ["message", "encodedData", "initialWrite"] {
                assert!(
                    !entry.contains_key(key),
                    "{case_id} cidsOnly entry must omit {key}"
                );
            }
        }
    }
}

fn assert_messages_query_omission(
    expected: &Value,
    actual: Option<&Value>,
    case_id: &str,
    query: &MessagesQueryFixture,
) {
    let names = expected
        .as_array()
        .unwrap_or_else(|| panic!("{case_id} entryFieldsOmitted must be an array"));
    let entries = actual
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{case_id} omission control requires entries"));

    let names = names
        .iter()
        .map(|name| {
            name.as_str()
                .unwrap_or_else(|| panic!("{case_id} entryFieldsOmitted names must be strings"))
        })
        .collect::<Vec<_>>();

    for name in &names {
        assert!(
            matches!(*name, "message" | "encodedData" | "initialWrite" | "module"),
            "{case_id} unknown omission directive {name}"
        );
    }

    if messages_query_cids_only(query) {
        for required in ["message", "encodedData", "initialWrite"] {
            assert!(
                names.contains(&required),
                "{case_id} cidsOnly omission control must assert {required}"
            );
        }
    }

    for entry in entries {
        let entry = entry
            .as_object()
            .unwrap_or_else(|| panic!("{case_id} omission entry must be an object"));
        for name in &names {
            assert!(
                !entry.contains_key(*name),
                "{case_id} omission control requires absent {name}"
            );
        }
    }
}

fn messages_query_cids_only(query: &MessagesQueryFixture) -> bool {
    query
        .request
        .as_ref()
        .and_then(|request| request.get("cidsOnly"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn assert_json_subset(expected: &Value, actual: &Value, case_id: &str) {
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            for (key, expected_value) in expected {
                let actual_value = actual
                    .get(key)
                    .unwrap_or_else(|| panic!("{case_id} reply is missing expected field {key}"));
                assert_json_subset(expected_value, actual_value, case_id);
            }
        }
        (Value::Array(expected), Value::Array(actual)) => {
            assert_eq!(actual.len(), expected.len(), "{case_id} reply array length");
            for (expected_value, actual_value) in expected.iter().zip(actual) {
                assert_json_subset(expected_value, actual_value, case_id);
            }
        }
        _ => assert_eq!(actual, expected, "{case_id} reply field"),
    }
}

fn process_reply(case: &FixtureCase, kind: &MessageKind) -> Response<Reply> {
    let envelope: Response<Value> =
        serde_json::from_value(message_process_fixture(case).reply.clone()).unwrap_or_else(|err| {
            panic!(
                "{} process reply envelope must deserialize: {}",
                case.id, err
            )
        });
    let reply = Reply::decode_for_method(kind, envelope.reply).unwrap_or_else(|err| {
        panic!(
            "{} process reply must decode for {}: {}",
            case.id,
            kind.as_str(),
            err
        )
    });

    Response::new(envelope.status, reply)
}

fn assert_protocol_authorization_fixture(
    case: &FixtureCase,
    protocol: &ProtocolAuthorizationFixture,
) {
    assert!(
        !protocol.directives.is_empty(),
        "{} protocol directives must not be empty",
        case.id
    );
    assert!(
        matches!(protocol.expected_status_code, 200..=299 | 400..=499),
        "{} protocol expectedStatusCode must be explicit",
        case.id
    );

    let definition: module_types::Definition = serde_json::from_value(protocol.definition.clone())
        .unwrap_or_else(|err| panic!("{} protocol definition must deserialize: {}", case.id, err));
    let validation = module_types::validate_definition(&definition);

    if protocol.expected_status_code < 400 {
        validation.unwrap_or_else(|err| {
            panic!(
                "{} protocol definition should validate, got {}",
                case.id, err
            )
        });
    } else {
        let err = match validation {
            Ok(()) => panic!(
                "{} protocol definition should fail with {:?}",
                case.id, protocol.expected_error_code
            ),
            Err(err) => err,
        };
        if let Some(expected_error_code) = &protocol.expected_error_code {
            assert_eq!(err.code, *expected_error_code, "{} protocol error", case.id);
        }
    }
}

fn assert_grant_authorization_fixture(case: &FixtureCase, grant: &GrantAuthorizationFixture) {
    assert!(!grant.grant_id.is_empty(), "{} grantId", case.id);
    assert!(!grant.grantor.is_empty(), "{} grantor", case.id);
    assert!(!grant.grantee.is_empty(), "{} grantee", case.id);
    assert!(
        matches!(
            grant.scope.interface.as_str(),
            "Records" | "Modules" | "Messages"
        ),
        "{} grant scope interface must be a DWN interface",
        case.id
    );
    assert!(
        !grant.scope.method.is_empty(),
        "{} grant scope method must not be empty",
        case.id
    );
    assert!(
        grant.incoming_message.get("interface").is_some(),
        "{} incomingMessage.interface must be present",
        case.id
    );
    assert!(
        grant.incoming_message.get("method").is_some(),
        "{} incomingMessage.method must be present",
        case.id
    );
    assert!(
        matches!(grant.expected_status_code, 200..=299 | 400..=499),
        "{} grant expectedStatusCode must be explicit",
        case.id
    );
    if grant.expected_status_code >= 400 {
        assert!(
            grant.expected_error_code.is_some(),
            "{} rejected grant cases must include expectedErrorCode",
            case.id
        );
    }
    if grant.revoked == Some(true) {
        assert!(
            grant
                .revocation_id
                .as_ref()
                .is_some_and(|value| !value.is_empty()),
            "{} revoked grant cases must include revocationId",
            case.id
        );
        assert!(
            grant
                .revoked_at
                .as_ref()
                .is_some_and(|value| !value.is_empty()),
            "{} revoked grant cases must include revokedAt",
            case.id
        );
    }
    if grant.date_expires.is_some() {
        assert!(
            grant
                .message_timestamp
                .as_ref()
                .is_some_and(|value| !value.is_empty()),
            "{} expiry cases must include messageTimestamp",
            case.id
        );
    }
    match evaluate_grant_authorization_fixture(case, grant) {
        Ok(()) => assert!(
            grant.expected_status_code < 400,
            "{} grant fixture should have failed with {:?}",
            case.id,
            grant.expected_error_code
        ),
        Err(actual_error_code) => {
            assert!(
                grant.expected_status_code >= 400,
                "{} grant fixture failed unexpectedly with {}",
                case.id,
                actual_error_code
            );
            assert_eq!(
                Some(actual_error_code.as_str()),
                grant.expected_error_code.as_deref(),
                "{} grant error",
                case.id
            );
        }
    }
}

fn evaluate_grant_authorization_fixture(
    case: &FixtureCase,
    grant: &GrantAuthorizationFixture,
) -> Result<(), String> {
    let incoming_timestamp = grant_timestamp(
        case,
        grant
            .message_timestamp
            .as_deref()
            .unwrap_or("2025-01-01T12:00:00.000000Z"),
        "messageTimestamp",
    );
    let date_granted = grant_timestamp(
        case,
        grant
            .date_granted
            .as_deref()
            .unwrap_or("2025-01-01T00:00:00.000000Z"),
        "dateGranted",
    );
    let date_expires = grant_timestamp(
        case,
        grant
            .date_expires
            .as_deref()
            .unwrap_or("2026-01-01T00:00:00.000000Z"),
        "dateExpires",
    );

    if incoming_timestamp < date_granted {
        return Err("GrantAuthorizationGrantNotYetActive".to_string());
    }
    if incoming_timestamp >= date_expires {
        return Err("GrantAuthorizationGrantExpired".to_string());
    }
    if grant.revoked == Some(true) {
        let revoked_at = grant_timestamp(
            case,
            grant.revoked_at.as_deref().unwrap_or_default(),
            "revokedAt",
        );
        if revoked_at <= incoming_timestamp {
            return Err("GrantAuthorizationGrantRevoked".to_string());
        }
    }

    let incoming_interface = incoming_message_str(case, grant, "interface");
    let incoming_method = incoming_message_str(case, grant, "method");
    if incoming_interface != grant.scope.interface {
        return Err("GrantAuthorizationInterfaceMismatch".to_string());
    }
    if grant.scope.interface == "Messages" {
        // ponytail: duplicates PermissionScope::covers; unify only by building
        // real PermissionScope/Descriptor values from the string fixture.
        if grant.scope.method != "Read"
            || !matches!(incoming_method, "Read" | "Query" | "Subscribe")
        {
            return Err("GrantAuthorizationMethodMismatch".to_string());
        }
    } else if incoming_method != grant.scope.method {
        return Err("GrantAuthorizationMethodMismatch".to_string());
    }

    match grant.scope.interface.as_str() {
        "Records" => evaluate_records_grant_authorization(case, grant),
        "Modules" => evaluate_modules_grant_authorization(case, grant),
        "Messages" => evaluate_messages_grant_authorization(case, grant),
        _ => Ok(()),
    }
}

fn evaluate_records_grant_authorization(
    case: &FixtureCase,
    grant: &GrantAuthorizationFixture,
) -> Result<(), String> {
    if grant.scope.module.as_deref() != incoming_message_str_optional(grant, "module") {
        return Err("RecordsGrantAuthorizationScopeModuleMismatch".to_string());
    }
    if let Some(scope_module_path) = grant.scope.module_path.as_deref() {
        if incoming_message_str_optional(grant, "modulePath") != Some(scope_module_path) {
            return Err("RecordsGrantAuthorizationScopeModulePathMismatch".to_string());
        }
    }

    match grant
        .conditions
        .as_ref()
        .and_then(|conditions| conditions.get("publication"))
        .and_then(Value::as_str)
    {
        Some("Required") if incoming_message_bool(grant, "published") != Some(true) => {
            Err("RecordsGrantAuthorizationConditionPublicationRequired".to_string())
        }
        Some("Prohibited") if incoming_message_bool(grant, "published") == Some(true) => {
            Err("RecordsGrantAuthorizationConditionPublicationProhibited".to_string())
        }
        Some(value) if !matches!(value, "Required" | "Prohibited") => {
            panic!("{} unsupported publication condition {}", case.id, value)
        }
        _ => Ok(()),
    }
}

fn evaluate_modules_grant_authorization(
    _case: &FixtureCase,
    grant: &GrantAuthorizationFixture,
) -> Result<(), String> {
    let Some(scope_module) = grant.scope.module.as_deref() else {
        return Ok(());
    };
    if incoming_message_str_optional(grant, "module").is_some_and(|module| module != scope_module) {
        return Err("ModulesGrantAuthorizationQueryModuleScopeMismatch".to_string());
    }
    Ok(())
}

fn evaluate_messages_grant_authorization(
    _case: &FixtureCase,
    grant: &GrantAuthorizationFixture,
) -> Result<(), String> {
    let Some(scope_module) = grant.scope.module.as_deref() else {
        return Ok(());
    };
    let incoming_modules = incoming_message_modules(grant);
    if incoming_modules.is_empty()
        || incoming_modules
            .iter()
            .any(|module| *module != scope_module)
    {
        return Err("MessagesGrantAuthorizationMismatchedModule".to_string());
    }
    Ok(())
}

fn incoming_message_str<'a>(
    case: &FixtureCase,
    grant: &'a GrantAuthorizationFixture,
    field: &str,
) -> &'a str {
    incoming_message_str_optional(grant, field)
        .unwrap_or_else(|| panic!("{} incomingMessage.{} must be a string", case.id, field))
}

fn incoming_message_str_optional<'a>(
    grant: &'a GrantAuthorizationFixture,
    field: &str,
) -> Option<&'a str> {
    grant.incoming_message.get(field).and_then(Value::as_str)
}

fn incoming_message_bool(grant: &GrantAuthorizationFixture, field: &str) -> Option<bool> {
    grant.incoming_message.get(field).and_then(Value::as_bool)
}

fn incoming_message_modules(grant: &GrantAuthorizationFixture) -> Vec<&str> {
    let mut modules = Vec::new();
    if let Some(module) = incoming_message_str_optional(grant, "module") {
        modules.push(module);
    }
    if let Some(filters) = grant
        .incoming_message
        .get("filters")
        .and_then(Value::as_array)
    {
        modules.extend(
            filters
                .iter()
                .filter_map(|filter| filter.get("module"))
                .filter_map(Value::as_str),
        );
    }
    modules
}

fn grant_timestamp(case: &FixtureCase, value: &str, field: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(value)
        .unwrap_or_else(|err| panic!("{} invalid {}: {}", case.id, field, err))
        .with_timezone(&chrono::Utc)
}

fn assert_protocol_directive_coverage(suite_id: &str, actual: &BTreeSet<String>) {
    let expected = [
        "uses",
        "$ref",
        "crossProtocolRole",
        "$role",
        "$size",
        "$tags",
        "$recordLimit",
        "$immutable",
        "$delivery",
        "$squash",
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<BTreeSet<_>>();
    let missing = expected.difference(actual).cloned().collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "{} missing protocol directive fixtures: {:?}",
        suite_id,
        missing
    );
}

fn assert_grant_scope_coverage(suite_id: &str, actual: &BTreeSet<String>) {
    let expected = ["Records", "Modules", "Messages"]
        .into_iter()
        .map(str::to_string)
        .collect::<BTreeSet<_>>();
    let missing = expected.difference(actual).cloned().collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "{} missing grant scope fixtures: {:?}",
        suite_id,
        missing
    );
}

fn assert_grant_behavior_coverage(suite_id: &str, actual: &BTreeSet<String>) {
    let expected = ["scope", "condition", "expiry", "revocation", "delegate"]
        .into_iter()
        .map(str::to_string)
        .collect::<BTreeSet<_>>();
    let missing = expected.difference(actual).cloned().collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "{} missing grant behavior fixtures: {:?}",
        suite_id,
        missing
    );
}

fn grant_behaviors(case: &FixtureCase, grant: &GrantAuthorizationFixture) -> BTreeSet<String> {
    let mut behaviors = BTreeSet::from(["scope".to_string()]);
    if grant.conditions.is_some() {
        behaviors.insert("condition".to_string());
    }
    if grant.date_expires.is_some() {
        behaviors.insert("expiry".to_string());
    }
    if grant.revoked == Some(true) {
        behaviors.insert("revocation".to_string());
    }
    if grant.delegated {
        behaviors.insert("delegate".to_string());
    }
    if grant.scope.module_path.is_some() {
        behaviors.insert("scope".to_string());
    }
    if grant.scope.module.is_none() && grant.scope.interface == "Records" {
        panic!("{} Records grants must include module scope", case.id);
    }
    behaviors
}

fn compute_cid(value: &Value) -> String {
    generate_cid_from_json(value)
        .expect("fixture value must be DAG-CBOR encodable")
        .to_string()
}

fn assert_state_index_operation_fixture_shape(case: &FixtureCase) {
    let tenants = case
        .tenants
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include StateIndex tenants", case.id));
    assert!(
        !tenants.is_empty(),
        "{} must include at least one StateIndex tenant",
        case.id
    );
    for tenant in tenants {
        assert!(!tenant.is_empty(), "{} tenant must not be empty", case.id);
    }

    let operations = case
        .operations
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include StateIndex operations", case.id));
    assert!(
        !operations.is_empty(),
        "{} must include at least one StateIndex operation",
        case.id
    );

    for operation in operations {
        match operation {
            StateIndexOperation::Insert {
                tenant,
                message_cid,
                indexes,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert!(
                    !message_cid.is_empty(),
                    "{} insert messageCid must not be empty",
                    case.id
                );
                assert!(
                    !indexes.is_empty(),
                    "{} insert indexes must not be empty",
                    case.id
                );
            }
            StateIndexOperation::Delete {
                tenant,
                message_cids,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert!(
                    !message_cids.is_empty(),
                    "{} delete messageCids must not be empty",
                    case.id
                );
                for message_cid in message_cids {
                    assert!(
                        !message_cid.is_empty(),
                        "{} delete messageCid must not be empty",
                        case.id
                    );
                }
            }
            StateIndexOperation::GetRoot { tenant, expected } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert_state_hash_hex(case, expected);
            }
            StateIndexOperation::GetProtocolRoot {
                tenant,
                module,
                expected,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert_state_index_protocol(case, module);
                assert_state_hash_hex(case, expected);
            }
            StateIndexOperation::GetSubtreeHash {
                tenant,
                prefix,
                expected,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert_bit_prefix(case, prefix);
                assert_state_hash_hex(case, expected);
            }
            StateIndexOperation::GetProtocolSubtreeHash {
                tenant,
                module,
                prefix,
                expected,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert_state_index_protocol(case, module);
                assert_bit_prefix(case, prefix);
                assert_state_hash_hex(case, expected);
            }
            StateIndexOperation::GetLeaves {
                tenant,
                prefix,
                expected,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert_bit_prefix(case, prefix);
                assert_state_index_leaves(case, expected);
            }
            StateIndexOperation::GetProtocolLeaves {
                tenant,
                module,
                prefix,
                expected,
            } => {
                assert_state_index_tenant(case, tenants, tenant);
                assert_state_index_protocol(case, module);
                assert_bit_prefix(case, prefix);
                assert_state_index_leaves(case, expected);
            }
        }
    }
}

fn assert_state_index_tenant(case: &FixtureCase, tenants: &[String], tenant: &str) {
    assert!(
        tenants.iter().any(|candidate| candidate == tenant),
        "{} operation tenant {} must be listed in case tenants",
        case.id,
        tenant
    );
}

fn assert_state_index_protocol(case: &FixtureCase, protocol: &str) {
    assert!(
        !protocol.is_empty(),
        "{} StateIndex protocol must not be empty",
        case.id
    );
}

fn assert_state_hash_hex(case: &FixtureCase, value: &str) {
    assert_eq!(
        value.len(),
        64,
        "{} StateIndex hash must be 32-byte hex",
        case.id
    );
    assert!(
        value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{} StateIndex hash must be hex",
        case.id
    );
}

fn assert_bit_prefix(case: &FixtureCase, prefix: &str) {
    assert!(
        prefix.bytes().all(|byte| byte == b'0' || byte == b'1'),
        "{} StateIndex prefix must be a bit string",
        case.id
    );
    assert!(
        prefix.len() <= 256,
        "{} StateIndex prefix must be no longer than 256 bits",
        case.id
    );
}

fn assert_state_index_leaves(case: &FixtureCase, leaves: &[String]) {
    for leaf in leaves {
        assert!(
            !leaf.is_empty(),
            "{} StateIndex leaf CID must not be empty",
            case.id
        );
    }
}

async fn assert_state_index_operations(case: &FixtureCase) {
    let mut state_index = MemoryStateIndex::default();
    state_index
        .open()
        .await
        .unwrap_or_else(|err| panic!("{} StateIndex open failed: {}", case.id, err));

    for operation in state_index_operations(case) {
        match operation {
            StateIndexOperation::Insert {
                tenant,
                message_cid,
                indexes,
            } => {
                state_index
                    .insert(tenant, message_cid, state_index_indexes(case, indexes))
                    .await
                    .unwrap_or_else(|err| panic!("{} StateIndex insert failed: {}", case.id, err));
            }
            StateIndexOperation::Delete {
                tenant,
                message_cids,
            } => {
                state_index
                    .delete(tenant, message_cids)
                    .await
                    .unwrap_or_else(|err| panic!("{} StateIndex delete failed: {}", case.id, err));
            }
            StateIndexOperation::GetRoot { tenant, expected } => {
                assert_eq!(
                    state_hash_hex(&state_index.get_root(tenant).await.unwrap_or_else(|err| {
                        panic!("{} StateIndex getRoot failed: {}", case.id, err)
                    })),
                    *expected,
                    "{} getRoot {}",
                    case.id,
                    tenant
                );
            }
            StateIndexOperation::GetProtocolRoot {
                tenant,
                module,
                expected,
            } => {
                assert_eq!(
                    state_hash_hex(
                        &state_index
                            .get_module_root(tenant, module)
                            .await
                            .unwrap_or_else(|err| {
                                panic!("{} StateIndex getModuleRoot failed: {}", case.id, err)
                            })
                    ),
                    *expected,
                    "{} getModuleRoot {} {}",
                    case.id,
                    tenant,
                    module
                );
            }
            StateIndexOperation::GetSubtreeHash {
                tenant,
                prefix,
                expected,
            } => {
                assert_eq!(
                    state_hash_hex(
                        &state_index
                            .get_subtree_hash(tenant, &bit_prefix(prefix))
                            .await
                            .unwrap_or_else(|err| {
                                panic!("{} StateIndex getSubtreeHash failed: {}", case.id, err)
                            })
                    ),
                    *expected,
                    "{} getSubtreeHash {} {}",
                    case.id,
                    tenant,
                    prefix
                );
            }
            StateIndexOperation::GetProtocolSubtreeHash {
                tenant,
                module,
                prefix,
                expected,
            } => {
                assert_eq!(
                    state_hash_hex(
                        &state_index
                            .get_module_subtree_hash(tenant, module, &bit_prefix(prefix))
                            .await
                            .unwrap_or_else(|err| {
                                panic!(
                                    "{} StateIndex getModuleSubtreeHash failed: {}",
                                    case.id, err
                                )
                            })
                    ),
                    *expected,
                    "{} getModuleSubtreeHash {} {} {}",
                    case.id,
                    tenant,
                    module,
                    prefix
                );
            }
            StateIndexOperation::GetLeaves {
                tenant,
                prefix,
                expected,
            } => {
                let mut leaves = state_index
                    .get_leaves(tenant, &bit_prefix(prefix))
                    .await
                    .unwrap_or_else(|err| {
                        panic!("{} StateIndex getLeaves failed: {}", case.id, err)
                    });
                leaves.sort();
                assert_eq!(
                    leaves, *expected,
                    "{} getLeaves {} {}",
                    case.id, tenant, prefix
                );
            }
            StateIndexOperation::GetProtocolLeaves {
                tenant,
                module,
                prefix,
                expected,
            } => {
                let mut leaves = state_index
                    .get_module_leaves(tenant, module, &bit_prefix(prefix))
                    .await
                    .unwrap_or_else(|err| {
                        panic!("{} StateIndex getModuleLeaves failed: {}", case.id, err)
                    });
                leaves.sort();
                assert_eq!(
                    leaves, *expected,
                    "{} getModuleLeaves {} {} {}",
                    case.id, tenant, module, prefix
                );
            }
        }
    }
}

fn state_index_operations(case: &FixtureCase) -> &[StateIndexOperation] {
    case.operations
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include StateIndex operations", case.id))
}

fn state_index_indexes(
    case: &FixtureCase,
    indexes: &BTreeMap<String, Value>,
) -> dwn_rs_core::MapValue {
    let value = serde_json::to_value(indexes)
        .unwrap_or_else(|err| panic!("{} StateIndex indexes must serialize: {}", case.id, err));
    serde_json::from_value(value)
        .unwrap_or_else(|err| panic!("{} StateIndex indexes must deserialize: {}", case.id, err))
}

fn bit_prefix(prefix: &str) -> Vec<bool> {
    prefix.bytes().map(|byte| byte == b'1').collect()
}

fn state_hash_hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn assert_messages_sync_fixture_shape(fixture_set: &FixtureSet, case: &FixtureCase) {
    let sync = messages_sync_fixture(case);
    assert!(
        !sync.tenant.is_empty(),
        "{} MessagesSync tenant must not be empty",
        case.id
    );

    let seed = messages_sync_seed(fixture_set, case, sync);
    assert!(
        !seed.is_empty(),
        "{} MessagesSync seed set must not be empty",
        case.id
    );

    for entry in seed {
        assert!(
            !entry.id.is_empty(),
            "{} MessagesSync seed entry id must not be empty",
            case.id
        );
        assert!(
            !entry.message_cid.is_empty(),
            "{} MessagesSync seed messageCid must not be empty",
            case.id
        );
        assert!(
            !entry.indexes.is_empty(),
            "{} MessagesSync seed indexes must not be empty",
            case.id
        );
        assert_eq!(
            compute_cid(&entry.message),
            entry.message_cid,
            "{} MessagesSync seed {} messageCid",
            case.id,
            entry.id
        );
        assert_messages_sync_seed_data(case, entry);
    }

    let descriptor = messages_sync_descriptor(case, sync);
    assert_eq!(
        descriptor
            .get("interface")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "Messages",
        "{} MessagesSync request interface",
        case.id
    );
    assert_eq!(
        descriptor
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        "Sync",
        "{} MessagesSync request method",
        case.id
    );

    match messages_sync_action(case, descriptor) {
        "root" => {}
        "subtree" | "leaves" => assert_bit_prefix(case, messages_sync_prefix(case, descriptor)),
        "diff" => {
            let depth = messages_sync_depth(case, descriptor);
            assert!(
                depth <= 16,
                "{} MessagesSync diff fixture depth must be <= 16 for exhaustive native checking",
                case.id
            );
            for (prefix, hash) in messages_sync_hashes(case, descriptor) {
                assert_bit_prefix(case, prefix);
                assert_state_hash_hex(
                    case,
                    hash.as_str()
                        .unwrap_or_else(|| panic!("{} diff hash must be a string", case.id)),
                );
            }
        }
        action => panic!("{} unsupported MessagesSync action {}", case.id, action),
    }

    assert_eq!(
        sync.reply
            .get("status")
            .and_then(|status| status.get("code"))
            .and_then(Value::as_u64),
        Some(200),
        "{} MessagesSync reply must be a successful reply",
        case.id
    );
}

async fn assert_messages_sync_reply(fixture_set: &FixtureSet, case: &FixtureCase) {
    let sync = messages_sync_fixture(case);
    let seed = messages_sync_seed(fixture_set, case, sync);
    let mut state_index = MemoryStateIndex::default();
    state_index
        .open()
        .await
        .unwrap_or_else(|err| panic!("{} MessagesSync StateIndex open failed: {}", case.id, err));

    for entry in seed {
        state_index
            .insert(
                &sync.tenant,
                &entry.message_cid,
                state_index_indexes(case, &entry.indexes),
            )
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "{} MessagesSync StateIndex seed insert {} failed: {}",
                    case.id, entry.id, err
                )
            });
    }

    let actual = messages_sync_reply(case, &state_index, seed, sync).await;
    assert_eq!(actual, sync.reply, "{} MessagesSync reply", case.id);
}

async fn messages_sync_reply(
    case: &FixtureCase,
    state_index: &MemoryStateIndex,
    seed: &[MessagesSyncSeedEntry],
    sync: &MessagesSyncFixture,
) -> Value {
    let descriptor = messages_sync_descriptor(case, sync);
    let module = descriptor.get("module").and_then(Value::as_str);

    match messages_sync_action(case, descriptor) {
        "root" => {
            let root = match module {
                Some(module) => state_index
                    .get_module_root(&sync.tenant, module)
                    .await
                    .unwrap_or_else(|err| {
                        panic!("{} MessagesSync getModuleRoot failed: {}", case.id, err)
                    }),
                None => state_index
                    .get_root(&sync.tenant)
                    .await
                    .unwrap_or_else(|err| {
                        panic!("{} MessagesSync getRoot failed: {}", case.id, err)
                    }),
            };
            serde_json::json!({
                "status": { "code": 200, "detail": "OK" },
                "root": state_hash_hex(&root),
            })
        }
        "subtree" => {
            let prefix = bit_prefix(messages_sync_prefix(case, descriptor));
            let hash =
                messages_sync_subtree_hash(case, state_index, &sync.tenant, module, &prefix).await;
            serde_json::json!({
                "status": { "code": 200, "detail": "OK" },
                "hash": hash,
            })
        }
        "leaves" => {
            let prefix = bit_prefix(messages_sync_prefix(case, descriptor));
            let entries =
                messages_sync_leaves(case, state_index, &sync.tenant, module, &prefix).await;
            serde_json::json!({
                "status": { "code": 200, "detail": "OK" },
                "entries": entries,
            })
        }
        "diff" => messages_sync_diff_reply(case, state_index, seed, sync, descriptor).await,
        action => panic!("{} unsupported MessagesSync action {}", case.id, action),
    }
}

async fn messages_sync_diff_reply(
    case: &FixtureCase,
    state_index: &MemoryStateIndex,
    seed: &[MessagesSyncSeedEntry],
    sync: &MessagesSyncFixture,
    descriptor: &Value,
) -> Value {
    let module = descriptor.get("module").and_then(Value::as_str);
    let depth = messages_sync_depth(case, descriptor);
    let client_hashes = messages_sync_hashes(case, descriptor);
    let default_hash = default_messages_sync_hash_hex(depth).await;
    let server_hashes = collect_messages_sync_subtree_hashes(
        case,
        state_index,
        &sync.tenant,
        module,
        depth,
        &default_hash,
    )
    .await;

    let mut all_prefixes = BTreeSet::new();
    for (prefix, hash) in client_hashes {
        let hash = hash
            .as_str()
            .unwrap_or_else(|| panic!("{} diff hash must be a string", case.id));
        if hash != default_hash {
            all_prefixes.insert(prefix.clone());
        }
    }
    all_prefixes.extend(server_hashes.keys().cloned());

    let mut only_remote_cids = Vec::new();
    let mut only_local = Vec::new();
    for prefix in all_prefixes {
        let client_hash = client_hashes.get(&prefix).and_then(Value::as_str);
        let server_hash = server_hashes.get(&prefix).map(String::as_str);

        if client_hash == server_hash {
            continue;
        }

        if server_hash.is_none() {
            only_local.push(prefix);
            continue;
        }

        if client_hash.is_none() {
            only_remote_cids.extend(
                messages_sync_leaves(
                    case,
                    state_index,
                    &sync.tenant,
                    module,
                    &bit_prefix(&prefix),
                )
                .await,
            );
            continue;
        }

        only_remote_cids.extend(
            messages_sync_leaves(
                case,
                state_index,
                &sync.tenant,
                module,
                &bit_prefix(&prefix),
            )
            .await,
        );
        only_local.push(prefix);
    }

    serde_json::json!({
        "status": { "code": 200, "detail": "OK" },
        "onlyRemote": messages_sync_diff_entries(case, seed, &only_remote_cids),
        "onlyLocal": only_local,
    })
}

async fn collect_messages_sync_subtree_hashes(
    case: &FixtureCase,
    state_index: &MemoryStateIndex,
    tenant: &str,
    module: Option<&str>,
    depth: usize,
    default_hash: &str,
) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    for prefix in bit_prefixes(depth) {
        let hash =
            messages_sync_subtree_hash(case, state_index, tenant, module, &bit_prefix(&prefix))
                .await;
        if hash != default_hash {
            hashes.insert(prefix, hash);
        }
    }
    hashes
}

async fn messages_sync_subtree_hash(
    case: &FixtureCase,
    state_index: &MemoryStateIndex,
    tenant: &str,
    module: Option<&str>,
    prefix: &[bool],
) -> String {
    let hash = match module {
        Some(module) => state_index
            .get_module_subtree_hash(tenant, module, prefix)
            .await
            .unwrap_or_else(|err| {
                panic!(
                    "{} MessagesSync getModuleSubtreeHash failed: {}",
                    case.id, err
                )
            }),
        None => state_index
            .get_subtree_hash(tenant, prefix)
            .await
            .unwrap_or_else(|err| {
                panic!("{} MessagesSync getSubtreeHash failed: {}", case.id, err)
            }),
    };
    state_hash_hex(&hash)
}

async fn messages_sync_leaves(
    case: &FixtureCase,
    state_index: &MemoryStateIndex,
    tenant: &str,
    module: Option<&str>,
    prefix: &[bool],
) -> Vec<String> {
    match module {
        Some(module) => state_index
            .get_module_leaves(tenant, module, prefix)
            .await
            .unwrap_or_else(|err| {
                panic!("{} MessagesSync getModuleLeaves failed: {}", case.id, err)
            }),
        None => state_index
            .get_leaves(tenant, prefix)
            .await
            .unwrap_or_else(|err| panic!("{} MessagesSync getLeaves failed: {}", case.id, err)),
    }
}

async fn default_messages_sync_hash_hex(depth: usize) -> String {
    let mut state_index = MemoryStateIndex::default();
    state_index
        .open()
        .await
        .expect("default MessagesSync StateIndex must open");
    let prefix = vec![false; depth];
    state_hash_hex(
        &state_index
            .get_subtree_hash("did:example:empty", &prefix)
            .await
            .expect("default MessagesSync subtree hash"),
    )
}

fn messages_sync_diff_entries(
    case: &FixtureCase,
    seed: &[MessagesSyncSeedEntry],
    message_cids: &[String],
) -> Vec<Value> {
    let seed_by_cid = seed
        .iter()
        .map(|entry| (entry.message_cid.as_str(), entry))
        .collect::<BTreeMap<_, _>>();

    message_cids
        .iter()
        .map(|message_cid| {
            let entry = seed_by_cid.get(message_cid.as_str()).unwrap_or_else(|| {
                panic!(
                    "{} MessagesSync diff seed missing messageCid {}",
                    case.id, message_cid
                )
            });
            let mut value = serde_json::Map::new();
            value.insert("messageCid".to_string(), Value::String(message_cid.clone()));
            value.insert("message".to_string(), entry.message.clone());
            if let Some(encoded_data) = messages_sync_inline_data(case, entry) {
                value.insert("encodedData".to_string(), Value::String(encoded_data));
            }
            Value::Object(value)
        })
        .collect()
}

fn messages_sync_inline_data(case: &FixtureCase, entry: &MessagesSyncSeedEntry) -> Option<String> {
    if let Some(encoded_data) = &entry.encoded_data {
        return Some(encoded_data.clone());
    }

    let data = entry
        .data
        .as_ref()
        .map(|data| fixture_data_bytes(data, &case.id))?;
    (data.len() <= MAX_INLINE_DATA_SIZE).then(|| URL_SAFE_NO_PAD.encode(data))
}

fn assert_messages_sync_seed_data(case: &FixtureCase, entry: &MessagesSyncSeedEntry) {
    let Some(data) = messages_sync_seed_data(case, entry) else {
        return;
    };

    if let Some(data_size) = messages_sync_descriptor_data_size(&entry.message) {
        assert_eq!(
            data.len(),
            data_size,
            "{} MessagesSync seed {} dataSize",
            case.id,
            entry.id
        );
    }

    if let Some(data_cid) = messages_sync_descriptor_data_cid(&entry.message) {
        assert_eq!(
            generate_dag_pb_cid_from_bytes(&data).to_string(),
            data_cid,
            "{} MessagesSync seed {} dataCid",
            case.id,
            entry.id
        );
    }
}

fn messages_sync_seed_data(case: &FixtureCase, entry: &MessagesSyncSeedEntry) -> Option<Vec<u8>> {
    if let Some(encoded_data) = &entry.encoded_data {
        return Some(URL_SAFE_NO_PAD.decode(encoded_data).unwrap_or_else(|err| {
            panic!(
                "{} MessagesSync seed {} encodedData must be base64url: {}",
                case.id, entry.id, err
            )
        }));
    }

    entry
        .data
        .as_ref()
        .map(|data| fixture_data_bytes(data, &case.id))
}

fn messages_sync_fixture(case: &FixtureCase) -> &MessagesSyncFixture {
    case.sync
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include MessagesSync fixture data", case.id))
}

fn messages_sync_seed<'a>(
    fixture_set: &'a FixtureSet,
    case: &FixtureCase,
    sync: &MessagesSyncFixture,
) -> &'a [MessagesSyncSeedEntry] {
    fixture_set
        .seed_sets
        .as_ref()
        .and_then(|seed_sets| seed_sets.get(&sync.seed_set))
        .map(Vec::as_slice)
        .unwrap_or_else(|| {
            panic!(
                "{} must reference an existing MessagesSync seed set {}",
                case.id, sync.seed_set
            )
        })
}

fn messages_sync_descriptor<'a>(case: &FixtureCase, sync: &'a MessagesSyncFixture) -> &'a Value {
    sync.request
        .get("descriptor")
        .unwrap_or_else(|| panic!("{} MessagesSync request must include descriptor", case.id))
}

fn messages_sync_action<'a>(case: &FixtureCase, descriptor: &'a Value) -> &'a str {
    descriptor
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{} MessagesSync descriptor must include action", case.id))
}

fn messages_sync_prefix<'a>(case: &FixtureCase, descriptor: &'a Value) -> &'a str {
    descriptor
        .get("prefix")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{} MessagesSync descriptor must include prefix", case.id))
}

fn messages_sync_depth(case: &FixtureCase, descriptor: &Value) -> usize {
    descriptor
        .get("depth")
        .and_then(Value::as_u64)
        .and_then(|depth| usize::try_from(depth).ok())
        .unwrap_or_else(|| {
            panic!(
                "{} MessagesSync diff descriptor must include depth",
                case.id
            )
        })
}

fn messages_sync_hashes<'a>(
    case: &FixtureCase,
    descriptor: &'a Value,
) -> &'a serde_json::Map<String, Value> {
    descriptor
        .get("hashes")
        .and_then(Value::as_object)
        .unwrap_or_else(|| {
            panic!(
                "{} MessagesSync diff descriptor must include hashes",
                case.id
            )
        })
}

fn messages_sync_descriptor_data_cid(message: &Value) -> Option<&str> {
    message
        .get("descriptor")
        .and_then(|descriptor| descriptor.get("dataCid"))
        .and_then(Value::as_str)
}

fn messages_sync_descriptor_data_size(message: &Value) -> Option<usize> {
    message
        .get("descriptor")
        .and_then(|descriptor| descriptor.get("dataSize"))
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
}

fn bit_prefixes(depth: usize) -> Vec<String> {
    if depth == 0 {
        return vec![String::new()];
    }

    (0..(1usize << depth))
        .map(|value| format!("{value:0depth$b}"))
        .collect()
}

fn message(case: &FixtureCase) -> &Value {
    case.message
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a message", case.id))
}

fn descriptor(case: &FixtureCase) -> &Value {
    message(case)
        .get("descriptor")
        .unwrap_or_else(|| panic!("{} must include a descriptor", case.id))
}

fn json_value(case: &FixtureCase) -> &Value {
    case.value
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a JSON value", case.id))
}

fn fixture_data(case: &FixtureCase) -> Vec<u8> {
    fixture_data_bytes(
        case.data
            .as_ref()
            .unwrap_or_else(|| panic!("{} must include byte data", case.id)),
        &case.id,
    )
}

fn fixture_data_bytes(data: &FixtureData, fixture_id: &str) -> Vec<u8> {
    match data {
        FixtureData::Base64Url { value } => URL_SAFE_NO_PAD
            .decode(value)
            .unwrap_or_else(|err| panic!("{fixture_id} must include valid base64url data: {err}")),
        FixtureData::Hex { value } => decode_hex(value, fixture_id),
        FixtureData::RepeatByte { byte, length } => vec![*byte; *length],
        FixtureData::Utf8 { value } => value.as_bytes().to_vec(),
    }
}

fn jws_payload_bytes(case: &FixtureCase) -> Vec<u8> {
    match case
        .payload
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a JWS payload", case.id))
    {
        FixtureJwsPayload::Base64Url { value } => {
            URL_SAFE_NO_PAD.decode(value).unwrap_or_else(|err| {
                panic!("{} must include valid base64url payload: {}", case.id, err)
            })
        }
        FixtureJwsPayload::Json { value } => {
            serde_json::to_vec(value).expect("JWS JSON payload must serialize")
        }
        FixtureJwsPayload::Utf8 { value } => value.as_bytes().to_vec(),
    }
}

fn assert_jwe_production_model(case: &FixtureCase) {
    let encryption_value = record(case)
        .get("encryption")
        .unwrap_or_else(|| panic!("{} record must include encryption", case.id));
    let encryption: dwn_rs_core::encryption::EncryptionEnvelope =
        serde_json::from_value(encryption_value.clone())
            .unwrap_or_else(|err| panic!("{} production JWE model decode failed: {err}", case.id));
    assert_eq!(
        serde_json::to_value(&encryption).unwrap(),
        *encryption_value,
        "{} production JWE model roundtrip",
        case.id
    );

    let ciphertext = fixture_value_bytes(case, &case.ciphertext, "ciphertext");
    let private_jwk = fixture_private_jwk_to_jwk(recipient_private_jwk(case));
    let decrypt_result = encryption.decrypt(&private_jwk, &ciphertext);
    match case.expected_error_code.as_deref() {
        Some(error_code) => assert!(
            decrypt_result.is_err(),
            "{} production JWE decrypt must fail with {error_code}",
            case.id
        ),
        None => assert_eq!(
            decrypt_result
                .unwrap_or_else(|err| panic!("{} production JWE decrypt failed: {err}", case.id)),
            fixture_value_bytes(case, &case.plaintext, "plaintext"),
            "{} production JWE decrypt",
            case.id
        ),
    }
}

fn assert_jwe_envelope(case: &FixtureCase) {
    let encryption_value = record(case)
        .get("encryption")
        .unwrap_or_else(|| panic!("{} record must include encryption", case.id));
    let encryption: dwn_rs_core::encryption::EncryptionEnvelope =
        serde_json::from_value(encryption_value.clone())
            .unwrap_or_else(|err| panic!("{} JWE envelope decode failed: {err}", case.id));

    let top_level_encryption = case
        .encryption
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a top-level encryption envelope", case.id));
    assert_eq!(
        top_level_encryption, encryption_value,
        "{} top-level encryption must match record.encryption",
        case.id
    );

    assert_eq!(
        encryption.algorithm,
        dwn_rs_core::encryption::ContentEncryptionAlgorithm::A256Ctr,
        "{} content encryption algorithm",
        case.id
    );
    assert_eq!(
        content_encryption_algorithm(case),
        "A256CTR",
        "{} content encryption algorithm fixture",
        case.id
    );
    assert_eq!(
        encryption.initialization_vector,
        fixture_value_base64url(case, &case.iv, "IV"),
        "{} initialization vector",
        case.id
    );

    let key_encryption = single_key_encryption(case);
    assert_eq!(
        key_encryption.algorithm().as_str(),
        key_agreement_algorithm(case),
        "{} key agreement algorithm",
        case.id
    );
    assert_eq!(key_encryption.key_id(), key_id(case), "{} keyId", case.id);
    assert_eq!(
        key_encryption.derivation_scheme().as_str(),
        derivation_scheme(case),
        "{} derivation scheme",
        case.id
    );
    match key_encryption.derivation_scheme() {
        dwn_rs_core::encryption::DerivationScheme::ModulePath => {
            assert_eq!(
                key_encryption.module(),
                None,
                "{} modulePath entries must not carry module",
                case.id
            );
        }
        dwn_rs_core::encryption::DerivationScheme::RoleAudience => {
            assert_eq!(
                key_encryption.module(),
                case.module.as_deref(),
                "{} roleAudience module",
                case.id
            );
            assert_eq!(
                key_encryption.role_path(),
                case.role_path.as_deref(),
                "{} roleAudience rolePath",
                case.id
            );
        }
    }
    assert_eq!(
        x25519_public_key_bytes(key_encryption.ephemeral_public_key()),
        Some(decode_base64url_array_fixture::<32>(
            &ephemeral_public_jwk(case).x,
            &case.id,
            "ephemeral public key"
        )),
        "{} ephemeral public key",
        case.id
    );
    assert!(
        !key_encryption.encrypted_key().is_empty(),
        "{} encryptedKey must not be empty",
        case.id
    );
}

fn assert_jwe_aead(case: &FixtureCase) {
    let cek = fixture_value_bytes(case, &case.cek, "CEK");
    let iv = fixture_value_bytes(case, &case.iv, "IV");
    let plaintext = fixture_value_bytes(case, &case.plaintext, "plaintext");
    let ciphertext = jwe_ctr_encrypt(content_encryption_algorithm(case), &cek, &iv, &plaintext)
        .unwrap_or_else(|err| panic!("{} A256CTR encrypt failed: {}", case.id, err));

    assert_eq!(
        URL_SAFE_NO_PAD.encode(&ciphertext),
        fixture_value_base64url(case, &case.ciphertext, "ciphertext"),
        "{} ciphertext",
        case.id
    );

    let decrypted = jwe_ctr_decrypt(content_encryption_algorithm(case), &cek, &iv, &ciphertext)
        .unwrap_or_else(|err| panic!("{} A256CTR decrypt failed: {}", case.id, err));
    assert_eq!(decrypted, plaintext, "{} plaintext", case.id);
}

fn assert_jwe_keywrap(case: &FixtureCase) {
    let key_encryption = single_key_encryption(case);
    let cek = fixture_value_bytes(case, &case.cek, "CEK");
    let wrapped = x25519_hkdf_a256kw_wrap(
        &decode_base64url_array_fixture(
            &ephemeral_private_jwk(case).d,
            &case.id,
            "ephemeral private key",
        ),
        &decode_base64url_array_fixture(
            &recipient_public_jwk(case).x,
            &case.id,
            "recipient public key",
        ),
        key_encryption.key_id(),
        key_encryption.derivation_scheme(),
        key_encryption.module(),
        key_encryption.role_path(),
        &cek,
    )
    .unwrap_or_else(|err| panic!("{} X25519-HKDF wrap failed: {}", case.id, err));

    assert_eq!(
        URL_SAFE_NO_PAD.encode(&wrapped),
        key_encryption.encrypted_key(),
        "{} encryptedKey",
        case.id
    );

    let unwrapped = x25519_hkdf_a256kw_unwrap(
        &decode_base64url_array_fixture(
            &recipient_private_jwk(case).d,
            &case.id,
            "recipient private key",
        ),
        &x25519_public_key_bytes(key_encryption.ephemeral_public_key()).unwrap(),
        key_encryption.key_id(),
        key_encryption.derivation_scheme(),
        key_encryption.module(),
        key_encryption.role_path(),
        &wrapped,
    )
    .unwrap_or_else(|err| panic!("{} X25519-HKDF unwrap failed: {}", case.id, err));
    assert_eq!(unwrapped, cek, "{} unwrapped CEK", case.id);
}

fn assert_jwe_decrypt(case: &FixtureCase) {
    let decrypt_result = decrypt_jwe_case(case);

    match case.expected_error_code.as_deref() {
        Some(error_code) => assert!(
            decrypt_result.is_err(),
            "{} must fail JWE decryption with {error_code}",
            case.id
        ),
        None => assert_eq!(
            decrypt_result.unwrap_or_else(|err| panic!("{} JWE decrypt failed: {}", case.id, err)),
            fixture_value_bytes(case, &case.plaintext, "plaintext"),
            "{} decrypted plaintext",
            case.id
        ),
    }
}

fn decrypt_jwe_case(case: &FixtureCase) -> Result<Vec<u8>, String> {
    let key_encryption = single_key_encryption(case);
    let derived_private_jwk = derived_private_jwk(case);

    assert_eq!(
        key_encryption.key_id(),
        key_id(case),
        "{} recipient keyId",
        case.id
    );
    assert_eq!(
        key_encryption.derivation_scheme().as_str(),
        derived_private_jwk.derivation_scheme,
        "{} recipient derivationScheme",
        case.id
    );
    assert_eq!(
        construct_jwe_derivation_path(case),
        derived_private_jwk.derivation_path,
        "{} derivation path",
        case.id
    );

    let encrypted_key = decode_base64url(key_encryption.encrypted_key(), &case.id, "encryptedKey");
    let cek = x25519_hkdf_a256kw_unwrap(
        &decode_base64url_array_fixture(
            &recipient_private_jwk(case).d,
            &case.id,
            "recipient private key",
        ),
        &x25519_public_key_bytes(key_encryption.ephemeral_public_key()).unwrap(),
        key_encryption.key_id(),
        key_encryption.derivation_scheme(),
        key_encryption.module(),
        key_encryption.role_path(),
        &encrypted_key,
    )?;
    assert_eq!(
        cek,
        fixture_value_bytes(case, &case.cek, "CEK"),
        "{} unwrapped decrypt CEK",
        case.id
    );

    jwe_ctr_decrypt(
        content_encryption_algorithm(case),
        &cek,
        &decode_base64url(
            &fixture_value_base64url(case, &case.iv, "IV"),
            &case.id,
            "initialization vector",
        ),
        &fixture_value_bytes(case, &case.ciphertext, "ciphertext"),
    )
}

fn assert_jwe_seal(case: &FixtureCase) {
    let seal_value = case
        .seal
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a seal", case.id));
    let seal: dwn_rs_core::encryption::SealKeyWrap = serde_json::from_value(seal_value.clone())
        .unwrap_or_else(|err| panic!("{} seal decode failed: {err}", case.id));
    assert_eq!(
        serde_json::to_value(&seal).unwrap(),
        *seal_value,
        "{} seal roundtrip",
        case.id
    );
    assert_eq!(
        seal.algorithm().as_str(),
        key_agreement_algorithm(case),
        "{} seal algorithm",
        case.id
    );
    assert!(
        !seal.encrypted_key().is_empty(),
        "{} seal encryptedKey must not be empty",
        case.id
    );

    let context = case
        .seal_context
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include sealContext", case.id));
    let sealing_private_jwk = case
        .sealing_private_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include sealingPrivateJwk", case.id));

    // Opening the seal with the sealing private key must recover the audience
    // private key bytes.
    let unwrapped = dwn_rs_core::encryption::seal_unwrap(
        &decode_base64url_array_fixture(&sealing_private_jwk.d, &case.id, "sealing private key"),
        &seal,
        &context.module,
        &context.role_path,
        &context.context_id,
        &context.audience_key_id,
    )
    .unwrap_or_else(|err| panic!("{} seal unwrap failed: {err}", case.id));

    let audience_private_jwk = case
        .audience_private_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include audiencePrivateJwk", case.id));
    assert_eq!(
        unwrapped,
        decode_base64url(&audience_private_jwk.d, &case.id, "audience private key"),
        "{} unwrapped audience private key",
        case.id
    );
}

fn jwe_ctr_encrypt(
    algorithm: &str,
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    match algorithm {
        "A256CTR" => dwn_rs_core::encryption::EncryptionEnvelope::ctr_encrypt(key, iv, plaintext)
            .map_err(|err| err.to_string()),
        _ => Err(format!(
            "unsupported content encryption algorithm {algorithm}"
        )),
    }
}

fn jwe_ctr_decrypt(
    algorithm: &str,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    match algorithm {
        "A256CTR" => dwn_rs_core::encryption::EncryptionEnvelope::ctr_decrypt(key, iv, ciphertext)
            .map_err(|err| err.to_string()),
        _ => Err(format!(
            "unsupported content encryption algorithm {algorithm}"
        )),
    }
}

fn x25519_hkdf_a256kw_wrap(
    ephemeral_private_key: &[u8; 32],
    recipient_public_key: &[u8; 32],
    key_id: &str,
    derivation_scheme: dwn_rs_core::encryption::DerivationScheme,
    protocol: Option<&str>,
    role_path: Option<&str>,
    cek: &[u8],
) -> Result<Vec<u8>, String> {
    dwn_rs_core::encryption::x25519_hkdf_a256kw_wrap(
        ephemeral_private_key,
        recipient_public_key,
        key_id,
        derivation_scheme,
        protocol,
        role_path,
        cek,
    )
    .map_err(|err| err.to_string())
}

fn x25519_hkdf_a256kw_unwrap(
    recipient_private_key: &[u8; 32],
    ephemeral_public_key: &[u8; 32],
    key_id: &str,
    derivation_scheme: dwn_rs_core::encryption::DerivationScheme,
    protocol: Option<&str>,
    role_path: Option<&str>,
    wrapped_key: &[u8],
) -> Result<Vec<u8>, String> {
    dwn_rs_core::encryption::x25519_hkdf_a256kw_unwrap(
        recipient_private_key,
        ephemeral_public_key,
        key_id,
        derivation_scheme,
        protocol,
        role_path,
        wrapped_key,
    )
    .map_err(|err| err.to_string())
}

fn decode_base64url_array_fixture<const N: usize>(
    value: &str,
    case_id: &str,
    label: &str,
) -> [u8; N] {
    let bytes = decode_base64url(value, case_id, label);
    assert_eq!(bytes.len(), N, "{} {} must be {N} bytes", case_id, label);
    bytes.try_into().expect("checked byte length")
}

fn x25519_public_key_bytes(jwk: &ssi_jwk::JWK) -> Option<[u8; 32]> {
    match &jwk.params {
        ssi_jwk::Params::OKP(octet_params) => octet_params.public_key.0.clone().try_into().ok(),
        _ => None,
    }
}

fn construct_jwe_derivation_path(case: &FixtureCase) -> Vec<String> {
    let record = record(case);
    let descriptor = record
        .get("descriptor")
        .unwrap_or_else(|| panic!("{} JWE record must include descriptor", case.id));

    match derivation_scheme(case) {
        "modulePath" => {
            let module = descriptor
                .get("module")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{} descriptor must include module", case.id));
            let module_path = descriptor
                .get("modulePath")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{} descriptor must include modulePath", case.id));
            let mut path = vec!["modulePath".to_string(), module.to_string()];
            path.extend(module_path.split('/').map(str::to_string));
            path
        }
        "roleAudience" => vec!["roleAudience".to_string()],
        scheme => panic!("{} unsupported derivation scheme {}", case.id, scheme),
    }
}

fn fixture_value_bytes(case: &FixtureCase, data: &Option<FixtureData>, label: &str) -> Vec<u8> {
    match data
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include {}", case.id, label))
    {
        FixtureData::Base64Url { value } => URL_SAFE_NO_PAD.decode(value).unwrap_or_else(|err| {
            panic!(
                "{} must include valid base64url {}: {}",
                case.id, label, err
            )
        }),
        FixtureData::Hex { value } => decode_hex(value, &case.id),
        FixtureData::RepeatByte { byte, length } => vec![*byte; *length],
        FixtureData::Utf8 { value } => value.as_bytes().to_vec(),
    }
}

fn fixture_value_base64url(case: &FixtureCase, data: &Option<FixtureData>, label: &str) -> String {
    URL_SAFE_NO_PAD.encode(fixture_value_bytes(case, data, label))
}

async fn assert_general_jws_signing(fixture_set: &FixtureSet, case: &FixtureCase) {
    let actual = Jws::create(&jws_payload_bytes(case), &signing_keys(fixture_set, case))
        .await
        .unwrap_or_else(|err| panic!("{} General JWS signing failed: {}", case.id, err));

    assert_eq!(actual, *jws(case), "{}", case.id);
}

async fn verify_general_jws(
    fixture_set: &FixtureSet,
    case: &FixtureCase,
) -> Result<Vec<String>, &'static str> {
    let resolver = public_key_resolver(fixture_set, case);
    jws(case)
        .verify_signatures(&resolver)
        .await
        .map_err(|err| err.code())
}

fn signing_keys(fixture_set: &FixtureSet, case: &FixtureCase) -> Vec<PrivateJwkSigner> {
    signer_ids(case)
        .iter()
        .map(|signer_id| {
            let key = fixture_jws_key(fixture_set, case, signer_id);
            let private_jwk = key.private_jwk.clone().unwrap_or_else(|| {
                panic!("{} signer {} must include a privateJwk", case.id, signer_id)
            });

            PrivateJwkSigner::new(key.kid.clone(), key.algorithm, private_jwk)
        })
        .collect()
}

fn public_key_resolver(fixture_set: &FixtureSet, case: &FixtureCase) -> StaticPublicKeyResolver {
    let public_keys = signer_ids(case)
        .iter()
        .map(|signer_id| {
            let key = fixture_jws_key(fixture_set, case, signer_id);
            (key.kid.clone(), key.public_jwk.clone())
        })
        .collect();

    StaticPublicKeyResolver::new(public_keys)
}

fn decode_base64url(value: &str, case_id: &str, label: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value).unwrap_or_else(|err| {
        panic!(
            "{} must include valid base64url {}: {}",
            case_id, label, err
        )
    })
}

fn decode_hex(value: &str, case_id: &str) -> Vec<u8> {
    assert_eq!(
        value.len() % 2,
        0,
        "{} hex data length must be even",
        case_id
    );

    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| (hex_digit(chunk[0], case_id) << 4) | hex_digit(chunk[1], case_id))
        .collect()
}

fn hex_digit(value: u8, case_id: &str) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        b'A'..=b'F' => value - b'A' + 10,
        _ => panic!("{} hex data contains an invalid digit", case_id),
    }
}

fn expected_message_cid(case: &FixtureCase) -> &str {
    case.message_cid
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include a messageCid", case.id))
}

fn expected_descriptor_cid(case: &FixtureCase) -> &str {
    case.descriptor_cid
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include a descriptorCid", case.id))
}

fn expected_json_cid(case: &FixtureCase) -> &str {
    expected_cid(case)
}

fn expected_cid(case: &FixtureCase) -> &str {
    case.cid
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include a cid", case.id))
}

fn expected_signers(case: &FixtureCase) -> Vec<String> {
    case.expected_signers
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include expectedSigners", case.id))
        .clone()
}

fn signer_ids(case: &FixtureCase) -> &[String] {
    case.signer_ids
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include signerIds", case.id))
}

fn fixture_jws_key<'a>(
    fixture_set: &'a FixtureSet,
    case: &FixtureCase,
    signer_id: &str,
) -> &'a FixtureJwsKey {
    fixture_set
        .keys
        .as_ref()
        .and_then(|keys| keys.get(signer_id))
        .unwrap_or_else(|| panic!("{} references missing signer {}", case.id, signer_id))
}

fn jws(case: &FixtureCase) -> &Jws {
    case.jws
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a JWS", case.id))
}

fn recipient_private_jwk(case: &FixtureCase) -> &FixtureX25519PrivateJwk {
    case.recipient_private_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include recipientPrivateJwk", case.id))
}

fn recipient_public_jwk(case: &FixtureCase) -> &FixtureX25519PublicJwk {
    case.recipient_public_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include recipientPublicJwk", case.id))
}

fn ephemeral_private_jwk(case: &FixtureCase) -> &FixtureX25519PrivateJwk {
    case.ephemeral_private_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include ephemeralPrivateJwk", case.id))
}

fn ephemeral_public_jwk(case: &FixtureCase) -> &FixtureX25519PublicJwk {
    case.ephemeral_public_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include ephemeralPublicJwk", case.id))
}

fn derived_private_jwk(case: &FixtureCase) -> &FixtureDerivedPrivateJwk {
    case.derived_private_jwk
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include derivedPrivateJwk", case.id))
}

fn key_agreement_algorithm(case: &FixtureCase) -> &str {
    case.key_agreement_algorithm
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include keyAgreementAlgorithm", case.id))
}

fn content_encryption_algorithm(case: &FixtureCase) -> &str {
    case.content_encryption_algorithm
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include contentEncryptionAlgorithm", case.id))
}

fn derivation_scheme(case: &FixtureCase) -> &str {
    case.derivation_scheme
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include derivationScheme", case.id))
}

fn key_id(case: &FixtureCase) -> &str {
    case.key_id
        .as_deref()
        .unwrap_or_else(|| panic!("{} must include keyId", case.id))
}

fn single_key_encryption(case: &FixtureCase) -> dwn_rs_core::encryption::KeyEncryption {
    let encryption_value = record(case)
        .get("encryption")
        .unwrap_or_else(|| panic!("{} record must include encryption", case.id));
    let encryption: dwn_rs_core::encryption::EncryptionEnvelope =
        serde_json::from_value(encryption_value.clone())
            .unwrap_or_else(|err| panic!("{} JWE envelope decode failed: {err}", case.id));
    assert_eq!(
        encryption.key_encryption.len(),
        1,
        "{} keyEncryption entry count",
        case.id
    );
    encryption.key_encryption[0].clone()
}

fn record(case: &FixtureCase) -> &Value {
    case.record
        .as_ref()
        .unwrap_or_else(|| panic!("{} must include a record", case.id))
}

fn fixture_private_jwk_to_jwk(jwk: &FixtureX25519PrivateJwk) -> ssi_jwk::JWK {
    let mut value = serde_json::json!({
        "kty": jwk.kty.clone(),
        "crv": jwk.crv.clone(),
        "d": jwk.d.clone(),
        "x": jwk.x.clone(),
    });
    if let Some(kid) = &jwk.kid {
        value
            .as_object_mut()
            .expect("private JWK must be an object")
            .insert("kid".to_string(), Value::String(kid.clone()));
    }
    serde_json::from_value(value).expect("fixture private JWK must deserialize")
}

fn assert_supported_descriptor_roundtrip(case: &FixtureCase) {
    let descriptor = descriptor(case);
    let interface = descriptor
        .get("interface")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{} descriptor must include interface", case.id));
    let method = descriptor
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{} descriptor must include method", case.id));

    let roundtrip = match (interface, method) {
        ("Records", "Read") => roundtrip_descriptor::<ReadDescriptor>(descriptor),
        ("Records", "Count") => roundtrip_descriptor::<RecordsCountDescriptor>(descriptor),
        ("Records", "Query") => roundtrip_descriptor::<RecordsQueryDescriptor>(descriptor),
        ("Records", "Write") => roundtrip_descriptor::<RecordsWriteDescriptor>(descriptor),
        ("Records", "Delete") => roundtrip_descriptor::<DeleteDescriptor>(descriptor),
        ("Records", "Subscribe") => roundtrip_descriptor::<RecordsSubscribeDescriptor>(descriptor),
        ("Modules", "Configure") => roundtrip_descriptor::<ModulesConfigureDescriptor>(descriptor),
        ("Modules", "Query") => roundtrip_descriptor::<ModulesQueryDescriptor>(descriptor),
        ("Messages", "Read") => roundtrip_descriptor::<MessagesReadDescriptor>(descriptor),
        ("Messages", "Query") => roundtrip_descriptor::<MessagesQueryDescriptor>(descriptor),
        ("Messages", "Subscribe") => {
            roundtrip_descriptor::<MessagesSubscribeDescriptor>(descriptor)
        }
        ("Messages", "Sync") => roundtrip_descriptor::<MessagesSyncDescriptor>(descriptor),
        _ => panic!("{} has no Rust descriptor roundtrip mapping", case.id),
    };

    assert_eq!(roundtrip, *descriptor, "{}", case.id);
}

fn roundtrip_descriptor<T>(descriptor: &Value) -> Value
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    let typed: T = serde_json::from_value(descriptor.clone()).expect("descriptor must deserialize");
    serde_json::to_value(typed).expect("descriptor must serialize")
}

// ---------------------------------------------------------------------------
// Track A: spec-conformance floor (fixtures/spec)
//
// This is a SEPARATE oracle from the TS-parity fixtures above. Spec fixtures
// declare `oracle: "spec"` and carry their expected values from an external
// published specification or test vector — never from the enbox TypeScript
// implementation. They are intentionally NOT forced through `FixtureCase`.
// ---------------------------------------------------------------------------

const SPEC_DESCRIPTOR_CID_ASSERTION: &str = "spec.descriptorCid";
const SPEC_CID_DAGCBOR_ASSERTION: &str = "spec.cid.dagcbor";
const SPEC_DID_RESOLVE_ASSERTION: &str = "spec.did.resolve";
const SPEC_DID_KEY_AGREEMENT_ASSERTION: &str = "spec.did.keyAgreement";
const SPEC_JWS_VERIFY_ASSERTION: &str = "spec.jws.verify";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecFixtureManifest {
    schema_version: u64,
    oracle: String,
    sets: Vec<SpecFixtureSetRef>,
}

#[derive(Debug, Deserialize)]
struct SpecFixtureSetRef {
    id: String,
    path: String,
    assertions: Vec<String>,
}

#[derive(Debug)]
struct LoadedSpecFixtureSet {
    set_ref: SpecFixtureSetRef,
    fixture_set: SpecFixtureSet,
}

impl LoadedSpecFixtureSet {
    fn has_assertion(&self, assertion: &str) -> bool {
        self.set_ref
            .assertions
            .iter()
            .any(|candidate| candidate == assertion)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecFixtureSet {
    schema_version: u64,
    oracle: String,
    source: SpecSource,
    cases: Vec<SpecFixtureCase>,
}

#[derive(Debug, Deserialize)]
struct SpecSource {
    spec: SpecReference,
}

#[derive(Debug, Deserialize)]
struct SpecReference {
    name: String,
    url: String,
    section: String,
}

#[derive(Debug, Deserialize)]
struct SpecFixtureCase {
    id: String,
    #[serde(default)]
    descriptor: Option<Value>,
    #[serde(default)]
    object: Option<Value>,
    #[serde(default)]
    did: Option<String>,
    /// Inline DID document for `spec.did.keyAgreement` cases. These vectors
    /// assert recipient selection over a published document rather than
    /// network resolution, so the document is supplied instead of resolved.
    #[serde(default)]
    document: Option<Value>,
    #[serde(default)]
    jws: Option<SpecJwsInput>,
    #[serde(default, rename = "publicJwk")]
    public_jwk: Option<JWK>,
    expected: SpecExpected,
}

/// Raw compact-JWS segments for a `spec.jws.verify` case: the base64url
/// protected header, the base64url payload, and the base64url signature. The
/// test reassembles these into a [`Jws`] and verifies it against `publicJwk`.
#[derive(Debug, Deserialize)]
struct SpecJwsInput {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecExpected {
    #[serde(default)]
    descriptor_cid: Option<String>,
    #[serde(default)]
    cid: Option<String>,
    #[serde(default)]
    public_key: Option<SpecExpectedPublicKey>,
    #[serde(default)]
    verify: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct SpecExpectedPublicKey {
    kty: String,
    crv: String,
    x: String,
    #[serde(default, rename = "use")]
    public_key_use: Option<String>,
    #[serde(default)]
    y: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
}

fn load_spec_fixture_sets() -> Vec<LoadedSpecFixtureSet> {
    let root = fixtures_root().join("spec");
    let manifest_path = root.join("manifest.json");
    let manifest = read_json::<SpecFixtureManifest>(&manifest_path);

    assert_eq!(
        manifest.schema_version, 1,
        "spec fixture manifest schema version"
    );
    assert_eq!(
        manifest.oracle, "spec",
        "spec fixture manifest must declare oracle=spec"
    );

    manifest
        .sets
        .into_iter()
        .map(|set_ref| {
            let fixture_path = root.join(&set_ref.path);
            let fixture_set = read_json::<SpecFixtureSet>(&fixture_path);

            assert_eq!(
                fixture_set.schema_version, 1,
                "{} spec set schema version",
                set_ref.id
            );
            assert_eq!(
                fixture_set.oracle, "spec",
                "{} spec set must declare oracle=spec",
                set_ref.id
            );

            LoadedSpecFixtureSet {
                set_ref,
                fixture_set,
            }
        })
        .collect()
}

/// Track A conformance: the impl's DAG-CBOR CID of a RecordsWrite descriptor
/// must equal the descriptorCid literal independently derived from the DWN
/// spec's CIDv1/DAG-CBOR/sha2-256/base32 algorithm. The expected side is a
/// hardcoded spec-derived literal — it is NOT recomputed by the impl, so this
/// is a genuine spec assertion rather than a tautology.
#[test]
fn fixture_descriptor_cid_match_spec() {
    let mut checked = 0usize;
    for set in load_spec_fixture_sets() {
        if !set.has_assertion(SPEC_DESCRIPTOR_CID_ASSERTION) {
            continue;
        }

        // Spec provenance must be present and meaningful.
        let source = &set.fixture_set.source.spec;
        assert!(!source.name.is_empty(), "{} spec name", set.set_ref.id);
        assert!(!source.url.is_empty(), "{} spec url", set.set_ref.id);
        assert!(
            !source.section.is_empty(),
            "{} spec section",
            set.set_ref.id
        );

        for case in &set.fixture_set.cases {
            let descriptor = case.descriptor.as_ref().unwrap_or_else(|| {
                panic!("{} descriptorCid case must include a descriptor", case.id)
            });
            let expected_cid = case.expected.descriptor_cid.as_deref().unwrap_or_else(|| {
                panic!(
                    "{} descriptorCid case must include expected.descriptorCid",
                    case.id
                )
            });
            assert_eq!(
                compute_cid(descriptor),
                expected_cid,
                "{} descriptorCid must match the spec-derived literal",
                case.id
            );
            checked += 1;
        }
    }

    assert!(
        checked > 0,
        "at least one spec descriptorCid case must be checked"
    );
}

/// Track A conformance: the impl's DAG-CBOR CIDv1 of an arbitrary IPLD map must
/// equal the CID literal independently derived from the IPLD DAG-CBOR spec
/// (length-first canonical map-key ordering, sha2-256, CIDv1, base32-lower). The
/// expected side is a hardcoded spec-derived literal produced by a separate
/// pure-Python encoder — NOT recomputed by the impl — so this is a genuine spec
/// assertion, not a tautology.
///
/// The corpus deliberately includes ORDERING-DIVERGENT maps whose keys sort
/// differently under length-first canonical ordering than under plain bytewise
/// lexicographic ordering (e.g. `{"z":1,"aa":2}`: canonical "z" before "aa",
/// lexicographic "aa" before "z"). These pin down that `serde_ipld_dagcbor`
/// emits canonical length-first ordering even though the impl feeds it a Rust
/// `BTreeMap` (byte-lexicographic). A regression to lexicographic encoding would
/// flip these CIDs and fail loudly here.
#[test]
fn fixture_cid_dagcbor_match_spec() {
    let mut checked = 0usize;
    let mut divergent_checked = 0usize;
    for set in load_spec_fixture_sets() {
        if !set.has_assertion(SPEC_CID_DAGCBOR_ASSERTION) {
            continue;
        }

        // Spec provenance must be present and meaningful.
        let source = &set.fixture_set.source.spec;
        assert!(!source.name.is_empty(), "{} spec name", set.set_ref.id);
        assert!(!source.url.is_empty(), "{} spec url", set.set_ref.id);
        assert!(
            !source.section.is_empty(),
            "{} spec section",
            set.set_ref.id
        );

        for case in &set.fixture_set.cases {
            let object = case
                .object
                .as_ref()
                .unwrap_or_else(|| panic!("{} dagcbor case must include an object", case.id));
            let expected_cid =
                case.expected.cid.as_deref().unwrap_or_else(|| {
                    panic!("{} dagcbor case must include expected.cid", case.id)
                });
            assert_eq!(
                compute_cid(object),
                expected_cid,
                "{} DAG-CBOR CIDv1 must match the spec-derived literal",
                case.id
            );
            checked += 1;
            if case.id.contains("divergent") {
                divergent_checked += 1;
            }
        }
    }

    assert!(
        checked > 0,
        "at least one spec DAG-CBOR CID case must be checked"
    );
    assert!(
        divergent_checked > 0,
        "the DAG-CBOR corpus must include at least one ordering-divergent vector"
    );
}

/// Track A conformance: the `UniversalResolver` must resolve a `did:key`
/// (Ed25519) and a `did:jwk` DID to the public-key material fixed by the
/// respective external method specifications. The expected JWK material on each
/// case is a hardcoded spec-vector literal (the did:key Ed25519/X25519 worked
/// example from W3C-CCG, and the did:jwk Examples), NOT recomputed by the impl
/// on the expected side — so this is a genuine spec assertion, not a tautology.
#[tokio::test]
async fn fixture_did_resolution_match_spec() {
    let resolver = UniversalResolver::new();
    let mut checked = 0usize;
    for set in load_spec_fixture_sets() {
        if !set.has_assertion(SPEC_DID_RESOLVE_ASSERTION) {
            continue;
        }

        // Spec provenance must be present and meaningful.
        let source = &set.fixture_set.source.spec;
        assert!(!source.name.is_empty(), "{} spec name", set.set_ref.id);
        assert!(!source.url.is_empty(), "{} spec url", set.set_ref.id);
        assert!(
            !source.section.is_empty(),
            "{} spec section",
            set.set_ref.id
        );

        for case in &set.fixture_set.cases {
            let did = case
                .did
                .as_deref()
                .unwrap_or_else(|| panic!("{} DID resolution case must include a did", case.id));
            let expected = case.expected.public_key.as_ref().unwrap_or_else(|| {
                panic!(
                    "{} DID resolution case must include expected.publicKey",
                    case.id
                )
            });

            let expected_jwk: JWK = serde_json::from_value(serde_json::json!({
                "kty": expected.kty,
                "crv": expected.crv,
                "x": expected.x,
                "use": expected.public_key_use,
                "y": expected.y,
                "kid": expected.kid,
                "alg": expected.alg,
            }))
            .unwrap_or_else(|error| panic!("{} expected JWK is invalid: {error}", case.id));

            let base_did = did.split('#').next().unwrap_or(did);
            let resolution = resolver.resolve(base_did).await.unwrap_or_else(|error| {
                panic!("{} resolver failed to resolve {base_did}: {error}", case.id)
            });
            let method = resolution
                .document
                .verification_method
                .first()
                .unwrap_or_else(|| panic!("{} resolver yielded no key for {did}", case.id));
            let resolved: JWK = serde_json::from_value(
                method
                    .properties
                    .get("publicKeyJwk")
                    .unwrap_or_else(|| {
                        panic!("{} verification method has no publicKeyJwk", case.id)
                    })
                    .clone(),
            )
            .unwrap_or_else(|error| panic!("{} resolved JWK is invalid: {error}", case.id));

            assert!(
                resolved.equals_public(&expected_jwk),
                "{} resolved public key must match the spec-vector literal",
                case.id
            );
            assert_eq!(
                resolved.public_key_use, expected_jwk.public_key_use,
                "{} resolved public-key use must match the spec-vector literal",
                case.id
            );
            assert_eq!(
                resolved.get_algorithm(),
                expected_jwk.get_algorithm(),
                "{} effective algorithm must match the spec-vector literal",
                case.id
            );
            if let Some(expected_method_id) = expected_jwk.key_id.as_deref() {
                assert_eq!(
                    method.id.as_str(),
                    expected_method_id,
                    "{} verification-method id must match the spec-vector literal",
                    case.id
                );
            }
            checked += 1;
        }
    }

    assert!(
        checked > 0,
        "at least one spec DID resolution case must be checked"
    );
}

/// Serves one fixture-supplied DID document for every DID asked of it, so a
/// published vector can drive recipient selection without network resolution.
#[derive(Clone)]
struct SpecDocumentResolver {
    document: ssi_dids_core::Document,
}

impl DidResolver for SpecDocumentResolver {
    fn resolve<'a>(
        &'a self,
        _did: &'a str,
    ) -> dwn_rs_core::auth::resolver::ResolverFuture<
        'a,
        Result<dwn_rs_core::auth::resolver::Resolution, dwn_rs_core::auth::resolver::ResolverError>,
    > {
        let document = self.document.clone();
        Box::pin(async move { Ok(dwn_rs_core::auth::resolver::Resolution::new(document)) })
    }
}

/// Track A conformance: key-agreement recipient selection must pick the key a
/// published DID-method vector declares for `keyAgreement`, preserve that
/// verification method's id, and — where the declared key is Ed25519 — return
/// the X25519 counterpart the did:key spec publishes for it. Every expected
/// value is a spec literal; none is recomputed by the impl on the expected
/// side.
#[tokio::test]
async fn fixture_did_key_agreement_selection_matches_spec() {
    let mut checked = 0usize;
    for set in load_spec_fixture_sets() {
        if !set.has_assertion(SPEC_DID_KEY_AGREEMENT_ASSERTION) {
            continue;
        }

        let source = &set.fixture_set.source.spec;
        assert!(!source.name.is_empty(), "{} spec name", set.set_ref.id);
        assert!(!source.url.is_empty(), "{} spec url", set.set_ref.id);
        assert!(
            !source.section.is_empty(),
            "{} spec section",
            set.set_ref.id
        );

        for case in &set.fixture_set.cases {
            let did = case
                .did
                .as_deref()
                .unwrap_or_else(|| panic!("{} key-agreement case must include a did", case.id));
            let document_value = case.document.as_ref().unwrap_or_else(|| {
                panic!("{} key-agreement case must include a document", case.id)
            });
            let expected = case.expected.public_key.as_ref().unwrap_or_else(|| {
                panic!(
                    "{} key-agreement case must include expected.publicKey",
                    case.id
                )
            });

            let document: ssi_dids_core::Document = serde_json::from_value(document_value.clone())
                .unwrap_or_else(|error| {
                    panic!(
                        "{} fixture document is not a DID document: {error}",
                        case.id
                    )
                });
            let resolver = SpecDocumentResolver { document };

            let recipients = resolve_key_agreement_key(did, &resolver)
                .await
                .unwrap_or_else(|error| {
                    panic!("{} key-agreement selection failed: {error}", case.id)
                });

            assert_eq!(
                recipients.len(),
                1,
                "{} vector declares exactly one key-agreement key",
                case.id
            );
            let recipient = &recipients[0];

            let expected_jwk: JWK = serde_json::from_value(serde_json::json!({
                "kty": expected.kty,
                "crv": expected.crv,
                "x": expected.x,
            }))
            .unwrap_or_else(|error| panic!("{} expected JWK is invalid: {error}", case.id));

            assert!(
                recipient.public_key.equals_public(&expected_jwk),
                "{} selected key must match the spec-vector literal",
                case.id
            );
            assert!(
                recipient.public_key.is_public(),
                "{} selected key must carry no private material",
                case.id
            );
            if let Some(expected_key_id) = expected.kid.as_deref() {
                assert_eq!(
                    recipient.key_id, expected_key_id,
                    "{} recipient key id must be the source verification-method id",
                    case.id
                );
            }
            checked += 1;
        }
    }

    assert!(
        checked > 0,
        "at least one spec key-agreement case must be checked"
    );
}

/// Track A conformance: `Jws::verify_signatures_public_jwk` must accept the
/// Ed25519 (EdDSA) JWS example published in RFC 8037 Appendix A.4 and reject a
/// one-character-tampered copy of its signature. The compact segments, the
/// signature, and the public JWK (RFC 8037 A.2) are spec literals; the expected
/// accept/reject boolean is fixed by the RFC, not computed by the impl on the
/// expected side — so this is a genuine spec assertion, not a tautology.
#[test]
fn fixture_jws_ed25519_match_spec() {
    let mut checked = 0usize;
    for set in load_spec_fixture_sets() {
        if !set.has_assertion(SPEC_JWS_VERIFY_ASSERTION) {
            continue;
        }

        // Spec provenance must be present and meaningful.
        let source = &set.fixture_set.source.spec;
        assert!(!source.name.is_empty(), "{} spec name", set.set_ref.id);
        assert!(!source.url.is_empty(), "{} spec url", set.set_ref.id);
        assert!(
            !source.section.is_empty(),
            "{} spec section",
            set.set_ref.id
        );

        for case in &set.fixture_set.cases {
            let input = case
                .jws
                .as_ref()
                .unwrap_or_else(|| panic!("{} jws.verify case must include jws segments", case.id));
            let public_jwk = case
                .public_jwk
                .as_ref()
                .unwrap_or_else(|| panic!("{} jws.verify case must include publicJwk", case.id));
            let expected = case.expected.verify.unwrap_or_else(|| {
                panic!("{} jws.verify case must include expected.verify", case.id)
            });

            let jws = Jws {
                payload: Some(input.payload.clone()),
                signatures: Some(vec![JwsSignature {
                    protected: Some(input.protected.clone()),
                    signature: Some(input.signature.clone()),
                    ..Default::default()
                }]),
                ..Default::default()
            };

            let verified = jws
                .verify_signatures_public_jwk(public_jwk)
                .unwrap_or_else(|err| {
                    panic!("{} verify_signatures_public_jwk errored: {err:?}", case.id)
                });
            assert_eq!(
                verified, expected,
                "{} verification result must match the RFC 8037 expectation",
                case.id
            );
            checked += 1;
        }
    }

    assert!(
        checked > 0,
        "at least one spec JWS verify case must be checked"
    );
}

// ---------------------------------------------------------------------------
// Track B: historical DIF divergence ledger (fixtures/spec/divergence/ledger.json)
//
// The ledger preserves a historical DIF DWN draft oracle and its executable
// proof, and separately records how the current Enbox draft and implementations
// map the same surface. This is a provenance/preservation control: it is not a
// conformance suite, and a formula vector is not evidence that a signed message
// is admitted.
// ---------------------------------------------------------------------------

const DIVERGENCE_HISTORICAL_COMMIT: &str = "fbde42a6c26eafe895f9bb6eb60bfaf02a401a4b";
const DIVERGENCE_CURRENT_TARGET_COMMIT: &str = "e3f64910206b41a393c097b87137277d733772df";
const DIVERGENCE_TS_COMMIT: &str = "1d02b19555f256ecb9f7df5a47048425c549a6d7";
const DIVERGENCE_RUST_ADMISSION_COMMIT: &str = "5268b19d96adb5729e207c603d6200085e180a54";
const DIVERGENCE_RUST_CONSTRUCTOR_COMMIT: &str = "4b7a039f8b11c672983a9922f040fc088b28069d";
const DIVERGENCE_HISTORICAL_VERIFIED_ON: &str = "2026-06-11";
const DIVERGENCE_CURRENT_RECORDED_ON: &str = "2026-12-01";

const DIVERGENCE_ENTRY_RECORD_ID: &str = "records-write-recordid-author";
const DIVERGENCE_ENTRY_CONTEXT_ID: &str = "records-write-contextid-todo";

const DIVERGENCE_RECORD_ID_FORMULA: &str = "CID({ ...descriptor, author })";
const DIVERGENCE_CONTEXT_FORMULA: &str =
    "root contextId = recordId; child contextId = parentContextId + '/' + recordId";

const DIVERGENCE_DESCRIPTOR_CID: &str =
    "bafyreidgpqe6zujtci3k7gze4dh7e7prapj3tqer6cvpzhuyzil7ju6wo4";
const DIVERGENCE_IMPL_RECORD_ID: &str =
    "bafyreig7m4ezumnhkzmnn6gvlxm63lqm63rppi5pt67shyyke7jaasabxa";
const DIVERGENCE_HISTORICAL_RECORD_ID: &str =
    "bafyreicroejdjo7rmrvzohxukhwzefknntzgdhxqxkorbsutqlidm5p7di";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceLedger {
    schema_version: u64,
    oracle: String,
    archival: DivergenceArchival,
    source: DivergenceSource,
    verification: DivergenceVerification,
    entries: Vec<DivergenceEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceArchival {
    status: String,
    recorded_on: String,
    statement: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceSource {
    spec: DivergenceHistoricalSource,
    current_target: DivergenceCurrentTarget,
    observation: DivergenceObservation,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceHistoricalSource {
    organization: String,
    repository: String,
    commit: String,
    verified_on: String,
    anchors: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceCurrentTarget {
    repository: String,
    commit: String,
    anchors: Vec<String>,
    supporting_evidence: Vec<DivergenceEvidencePin>,
}

#[derive(Debug, Deserialize)]
struct DivergenceEvidencePin {
    source: String,
    repository: String,
    commit: String,
    anchors: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceObservation {
    performed_on: String,
    path: String,
    matches_commit: String,
    statement: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceVerification {
    performed_on: String,
    basis: Vec<String>,
    current_behaviour: DivergenceCurrentBehaviour,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceCurrentBehaviour {
    recorded_on: String,
    repository: String,
    commit: String,
    anchors: Vec<String>,
    says: String,
}

#[derive(Debug, Deserialize)]
struct DivergenceEntry {
    id: String,
    surface: String,
    #[serde(rename = "impl")]
    impl_side: DivergenceImpl,
    spec: DivergenceSpec,
    #[serde(rename = "currentTarget")]
    current_target: DivergenceEntryTarget,
    proof: DivergenceProof,
    disposition: String,
    upstream: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct DivergenceImpl {
    behavior: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Debug, Deserialize)]
struct DivergenceSpec {
    says: String,
    class: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceEntryTarget {
    status: String,
    formula: String,
    anchors: Vec<String>,
    typescript_anchors: Vec<String>,
    rust_anchors: Vec<String>,
    note: String,
    current_behaviour: Option<String>,
    historical_behaviour_note: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DivergenceProof {
    executable: bool,
    // Populated only for executable proofs (e.g. recordId).
    algorithm: Option<String>,
    descriptor: Option<Value>,
    author: Option<String>,
    descriptor_cid: Option<String>,
    impl_record_id: Option<String>,
    spec_record_id: Option<String>,
}

fn divergence_ledger_path() -> PathBuf {
    fixtures_root()
        .join("spec")
        .join("divergence")
        .join("ledger.json")
}

fn divergence_ledger_value() -> Value {
    read_json::<Value>(&divergence_ledger_path())
}

fn divergence_entry_mut<'a>(value: &'a mut Value, id: &str) -> &'a mut Value {
    value["entries"]
        .as_array_mut()
        .expect("divergence ledger entries")
        .iter_mut()
        .find(|entry| entry["id"].as_str() == Some(id))
        .expect("divergence ledger entry")
}

fn require_divergence_anchors(
    anchors: &[String],
    expected: &[&str],
    context: &str,
) -> Result<(), String> {
    if anchors.is_empty() {
        return Err(format!("{context} must declare source anchors"));
    }
    for expected_anchor in expected {
        if !anchors.iter().any(|anchor| anchor == expected_anchor) {
            return Err(format!("{context} must include anchor {expected_anchor}"));
        }
    }
    Ok(())
}

fn require_divergence_evidence(
    evidence: &[DivergenceEvidencePin],
    source: &str,
    repository: &str,
    commit: &str,
) -> Result<(), String> {
    let pin = evidence
        .iter()
        .find(|pin| pin.source == source)
        .ok_or_else(|| format!("currentTarget supportingEvidence must include source {source}"))?;
    if pin.repository != repository {
        return Err(format!(
            "currentTarget supportingEvidence {source} repository must be {repository}"
        ));
    }
    if pin.commit != commit {
        return Err(format!(
            "currentTarget supportingEvidence {source} commit must be {commit}"
        ));
    }
    require_divergence_anchors(&pin.anchors, &[], &format!("supportingEvidence {source}"))
}

fn validate_divergence_ledger(value: &Value) -> Result<DivergenceLedger, String> {
    let ledger: DivergenceLedger = serde_json::from_value(value.clone())
        .map_err(|error| format!("divergence ledger shape: {error}"))?;

    if ledger.schema_version != 2 {
        return Err(format!(
            "divergence ledger schemaVersion must be 2, got {}",
            ledger.schema_version
        ));
    }
    if ledger.oracle != "spec" {
        return Err("divergence ledger must declare oracle=spec".to_string());
    }

    if ledger.archival.status != "historical-provenance" {
        return Err("divergence ledger must record historical-provenance status".to_string());
    }
    if ledger.archival.recorded_on != DIVERGENCE_CURRENT_RECORDED_ON {
        return Err("divergence ledger archival date must be recorded".to_string());
    }
    if ledger.archival.statement.is_empty() {
        return Err("divergence ledger archival statement must not be empty".to_string());
    }

    let historical = &ledger.source.spec;
    if historical.organization != "Decentralized Identity Foundation" {
        return Err("historical source organization must name DIF".to_string());
    }
    if historical.repository != "decentralized-identity/decentralized-web-node" {
        return Err("historical source repository must be the DIF DWN repository".to_string());
    }
    if historical.commit != DIVERGENCE_HISTORICAL_COMMIT {
        return Err(format!(
            "historical source commit must be {DIVERGENCE_HISTORICAL_COMMIT}"
        ));
    }
    if historical.verified_on != DIVERGENCE_HISTORICAL_VERIFIED_ON {
        return Err(format!(
            "historical source verification date must be {DIVERGENCE_HISTORICAL_VERIFIED_ON}"
        ));
    }
    require_divergence_anchors(
        &historical.anchors,
        &[
            "spec/spec.md:375-377",
            "spec/spec.md:1028",
            "spec/spec.md:1174-1178",
            "spec/spec.md:1186",
        ],
        "historical source",
    )?;

    let current = &ledger.source.current_target;
    if current.repository != "enboxorg/dwn-spec" {
        return Err("current target repository must be the Enbox DWN draft".to_string());
    }
    if current.commit != DIVERGENCE_CURRENT_TARGET_COMMIT {
        return Err(format!(
            "current target commit must be {DIVERGENCE_CURRENT_TARGET_COMMIT}"
        ));
    }
    require_divergence_anchors(
        &current.anchors,
        &[
            "spec/spec.md:645-655",
            "spec/spec.md:1151-1152",
            "spec/spec.md:1395-1428",
        ],
        "current target",
    )?;
    if historical.commit == current.commit {
        return Err("historical and current source identities must stay distinct".to_string());
    }
    require_divergence_evidence(
        &current.supporting_evidence,
        "typescript",
        "enboxorg/enbox",
        DIVERGENCE_TS_COMMIT,
    )?;
    require_divergence_evidence(
        &current.supporting_evidence,
        "rust-admission",
        "enboxorg/enbox-rust-core",
        DIVERGENCE_RUST_ADMISSION_COMMIT,
    )?;
    require_divergence_evidence(
        &current.supporting_evidence,
        "rust-constructor",
        "enboxorg/enbox-rust-core",
        DIVERGENCE_RUST_CONSTRUCTOR_COMMIT,
    )?;

    let observation = &ledger.source.observation;
    if observation.performed_on != DIVERGENCE_CURRENT_RECORDED_ON {
        return Err("upstream observation must record its check date".to_string());
    }
    if observation.path != "spec/spec.md" {
        return Err("upstream observation must be scoped to spec/spec.md".to_string());
    }
    if observation.matches_commit != historical.commit {
        return Err("upstream observation must match the historical commit".to_string());
    }
    if observation.statement.is_empty() {
        return Err("upstream observation must describe its scope".to_string());
    }

    let verification = &ledger.verification;
    if verification.performed_on != DIVERGENCE_HISTORICAL_VERIFIED_ON {
        return Err("historical verification date must be preserved".to_string());
    }
    if verification.basis.len() != 4 {
        return Err("historical verification basis must keep all recorded entries".to_string());
    }
    if !verification
        .basis
        .iter()
        .any(|line| line.contains("fbde42a6"))
    {
        return Err("historical verification basis must retain the DIF commit".to_string());
    }
    if !verification
        .basis
        .iter()
        .any(|line| line.contains("descriptor.protocol"))
    {
        return Err(
            "historical verification basis must retain the dated protocol-gate record".to_string(),
        );
    }
    let current_behaviour = &verification.current_behaviour;
    if current_behaviour.recorded_on != DIVERGENCE_CURRENT_RECORDED_ON {
        return Err("current-behaviour annotation must record its date".to_string());
    }
    if current_behaviour.repository != "enboxorg/enbox-rust-core"
        || current_behaviour.commit != DIVERGENCE_RUST_ADMISSION_COMMIT
    {
        return Err("current-behaviour annotation must pin the Rust admission source".to_string());
    }
    require_divergence_anchors(
        &current_behaviour.anchors,
        &["crates/dwn-rs-core/src/handlers/records/common.rs:72-144"],
        "current-behaviour annotation",
    )?;
    if current_behaviour.says.is_empty() {
        return Err("current-behaviour annotation must describe current behaviour".to_string());
    }

    let expected_ids = [DIVERGENCE_ENTRY_RECORD_ID, DIVERGENCE_ENTRY_CONTEXT_ID];
    let actual_ids = ledger
        .entries
        .iter()
        .map(|entry| entry.id.as_str())
        .collect::<BTreeSet<_>>();
    let expected_ids = expected_ids.into_iter().collect::<BTreeSet<_>>();
    if actual_ids != expected_ids {
        return Err(format!(
            "divergence ledger entries must be exactly {expected_ids:?}, got {actual_ids:?}"
        ));
    }

    for entry in &ledger.entries {
        if entry.surface.is_empty() {
            return Err(format!("{} surface must not be empty", entry.id));
        }
        if entry.impl_side.behavior.is_empty() || entry.impl_side.reference.is_empty() {
            return Err(format!("{} impl record must be intact", entry.id));
        }
        if entry.spec.says.is_empty() || entry.spec.reference.is_empty() {
            return Err(format!(
                "{} historical spec record must be intact",
                entry.id
            ));
        }
        let expected_class = match entry.id.as_str() {
            DIVERGENCE_ENTRY_RECORD_ID => "spec-wrong",
            DIVERGENCE_ENTRY_CONTEXT_ID => "spec-todo",
            other => return Err(format!("unexpected divergence entry {other}")),
        };
        if entry.spec.class != expected_class {
            return Err(format!(
                "{} historical class must stay {expected_class}",
                entry.id
            ));
        }
        if entry.disposition != "contribute-upstream" {
            return Err(format!(
                "{} historical disposition must stay contribute-upstream",
                entry.id
            ));
        }
        if entry.upstream.is_some() {
            return Err(format!("{} upstream link must stay null", entry.id));
        }
        if entry.current_target.status != "aligned" {
            return Err(format!(
                "{} current target status must stay aligned for the scoped formula",
                entry.id
            ));
        }
        if entry.current_target.formula.is_empty() || entry.current_target.note.is_empty() {
            return Err(format!(
                "{} current target mapping must be complete",
                entry.id
            ));
        }
        // Each entry's mapping must name the scoped formula exactly, so silent
        // prose drift in that one field cannot pass as aligned.
        let expected_formula = match entry.id.as_str() {
            DIVERGENCE_ENTRY_RECORD_ID => DIVERGENCE_RECORD_ID_FORMULA,
            DIVERGENCE_ENTRY_CONTEXT_ID => DIVERGENCE_CONTEXT_FORMULA,
            other => return Err(format!("unexpected divergence entry {other}")),
        };
        if entry.current_target.formula != expected_formula {
            return Err(format!(
                "{} current target formula must stay {expected_formula}",
                entry.id
            ));
        }
        require_divergence_anchors(
            &entry.current_target.anchors,
            &[],
            &format!("{} current target", entry.id),
        )?;
        require_divergence_anchors(
            &entry.current_target.typescript_anchors,
            &[],
            &format!("{} current target TypeScript evidence", entry.id),
        )?;
        require_divergence_anchors(
            &entry.current_target.rust_anchors,
            &[],
            &format!("{} current target Rust evidence", entry.id),
        )?;
        if entry.id == DIVERGENCE_ENTRY_CONTEXT_ID {
            if entry
                .current_target
                .current_behaviour
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                return Err(
                    "context entry must record current behaviour beside the historical prose"
                        .to_string(),
                );
            }
            if entry
                .current_target
                .historical_behaviour_note
                .as_deref()
                .unwrap_or("")
                .is_empty()
            {
                return Err(
                    "context entry must mark impl.behavior as historical evidence".to_string(),
                );
            }
        }

        // The recordId entry's proof is the executable preservation control. If
        // its flag can be switched off, the descriptor pin, literal
        // recomputation and historical inequality are all skipped silently.
        if entry.id == DIVERGENCE_ENTRY_RECORD_ID && !entry.proof.executable {
            return Err(format!("{} proof must stay executable", entry.id));
        }

        if !entry.proof.executable {
            // spec-todo: the historical prose has no algorithm to recompute, so
            // the entry is documentation-only. Assert it makes no false claim.
            if entry.proof.algorithm.is_some() {
                return Err(format!(
                    "{} non-executable proof must not claim an algorithm",
                    entry.id
                ));
            }
            continue;
        }

        if entry.id != DIVERGENCE_ENTRY_RECORD_ID {
            return Err(format!("{} is not an executable proof entry", entry.id));
        }
        if entry.proof.algorithm.as_deref() != Some("recordId") {
            return Err("only the recordId algorithm is executable".to_string());
        }
        let descriptor = entry
            .proof
            .descriptor
            .as_ref()
            .ok_or_else(|| format!("{} executable proof must include descriptor", entry.id))?;
        // Independent input pin: a coordinated regeneration of the descriptor
        // and every derived literal must still fail this preservation control.
        if descriptor
            != &serde_json::json!({
                "interface": "Records",
                "method": "Write",
                "messageTimestamp": "2025-01-01T00:00:06.000000Z",
                "dateCreated": "2025-01-01T00:00:06.000000Z",
                "dataCid": "bafyreietui4xdkiu4xvmx4fi2jivjtndbhb4drzpxomrjvd4mdz4w2avra",
                "dataSize": 11,
                "dataFormat": "text/plain"
            })
        {
            return Err(format!(
                "{} proof descriptor must match the pinned historical vector",
                entry.id
            ));
        }
        if entry.proof.author.as_deref() != Some("did:example:alice") {
            return Err(format!("{} proof author must be pinned", entry.id));
        }
        let author = entry.proof.author.as_deref().expect("author checked");
        let descriptor_cid =
            entry.proof.descriptor_cid.as_deref().ok_or_else(|| {
                format!("{} executable proof must include descriptorCid", entry.id)
            })?;
        let expected_impl =
            entry.proof.impl_record_id.as_deref().ok_or_else(|| {
                format!("{} executable proof must include implRecordId", entry.id)
            })?;
        let expected_historical =
            entry.proof.spec_record_id.as_deref().ok_or_else(|| {
                format!("{} executable proof must include specRecordId", entry.id)
            })?;

        if descriptor_cid != DIVERGENCE_DESCRIPTOR_CID
            || expected_impl != DIVERGENCE_IMPL_RECORD_ID
            || expected_historical != DIVERGENCE_HISTORICAL_RECORD_ID
        {
            return Err(format!(
                "{} proof literals must stay byte-identical to the recorded evidence",
                entry.id
            ));
        }

        if compute_cid(descriptor) != descriptor_cid {
            return Err(format!("{} proof descriptorCid drifted", entry.id));
        }
        let mut impl_input = descriptor.clone();
        impl_input
            .as_object_mut()
            .expect("descriptor must be an object")
            .insert("author".to_string(), Value::String(author.to_string()));
        let impl_record_id = compute_cid(&impl_input);
        if impl_record_id != expected_impl {
            return Err(format!("{} impl recordId drifted", entry.id));
        }

        let historical_input = serde_json::json!({ "descriptorCid": descriptor_cid });
        let historical_record_id = compute_cid(&historical_input);
        if historical_record_id != expected_historical {
            return Err(format!(
                "{} historical DIF recordId drifted from the recorded literal",
                entry.id
            ));
        }
        if impl_record_id == historical_record_id {
            return Err(format!(
                "{} divergence resolved (impl recordId now equals historical DIF recordId)",
                entry.id
            ));
        }
    }

    Ok(ledger)
}

fn assert_divergence_ledger_rejected(value: &Value, context: &str) {
    assert!(
        validate_divergence_ledger(value).is_err(),
        "{context} must be rejected by divergence ledger validation"
    );
}

// Covers: DWN-REC-002
// Covers: DWN-AUTH-001
#[test]
fn ledger_divergences_still_hold() {
    let value = divergence_ledger_value();
    let ledger = validate_divergence_ledger(&value)
        .unwrap_or_else(|error| panic!("divergence ledger validation failed: {error}"));
    assert_eq!(
        ledger.entries.len(),
        2,
        "the two historical divergence entries must stay present"
    );
}

#[test]
fn ledger_validation_rejects_collapsed_source_identity() {
    let mut value = divergence_ledger_value();
    value["source"]["currentTarget"]["commit"] =
        Value::String(DIVERGENCE_HISTORICAL_COMMIT.to_string());
    assert_divergence_ledger_rejected(&value, "collapsed historical/current commit");
}

#[test]
fn ledger_validation_rejects_missing_historical_identity() {
    let mut value = divergence_ledger_value();
    value["source"]["spec"]
        .as_object_mut()
        .expect("historical source object")
        .remove("commit");
    assert_divergence_ledger_rejected(&value, "missing historical commit");
}

#[test]
fn ledger_validation_rejects_missing_historical_anchors() {
    let mut value = divergence_ledger_value();
    value["source"]["spec"]["anchors"] = serde_json::json!([]);
    assert_divergence_ledger_rejected(&value, "missing historical anchors");
}

#[test]
fn ledger_validation_rejects_omitted_author() {
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID)["proof"]
        .as_object_mut()
        .expect("proof object")
        .remove("author");
    assert_divergence_ledger_rejected(&value, "omitted proof author");
}

#[test]
fn ledger_validation_rejects_changed_proof_literal() {
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID)["proof"]["implRecordId"] =
        Value::String("bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
    assert_divergence_ledger_rejected(&value, "changed proof literal");
}

#[test]
fn ledger_validation_rejects_coordinated_proof_regeneration() {
    for disable_proof in [false, true] {
        let mut value = divergence_ledger_value();
        let entry = divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID);
        let proof = entry["proof"].as_object_mut().expect("proof object");
        let mut descriptor = proof["descriptor"].clone();
        descriptor["dataSize"] = Value::from(12);
        let descriptor_cid = compute_cid(&descriptor);
        let mut impl_input = descriptor.clone();
        impl_input
            .as_object_mut()
            .expect("descriptor object")
            .insert("author".to_string(), proof["author"].clone());
        let impl_record_id = compute_cid(&impl_input);
        let historical_record_id =
            compute_cid(&serde_json::json!({ "descriptorCid": descriptor_cid }));
        proof.insert("descriptor".to_string(), descriptor);
        proof.insert("descriptorCid".to_string(), Value::String(descriptor_cid));
        proof.insert("implRecordId".to_string(), Value::String(impl_record_id));
        proof.insert(
            "specRecordId".to_string(),
            Value::String(historical_record_id),
        );
        if disable_proof {
            proof.insert("executable".to_string(), Value::Bool(false));
            proof.remove("algorithm");
        }
        assert_divergence_ledger_rejected(&value, "coordinated proof regeneration");
    }
}

#[test]
fn ledger_validation_rejects_disabled_executable_proof() {
    // Turning the executable flag off and dropping the algorithm is the silent
    // bypass: validation would treat the entry as documentation-only and skip
    // the pinned descriptor, literals and recomputation.
    let mut value = divergence_ledger_value();
    let proof = divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID)["proof"]
        .as_object_mut()
        .expect("proof object");
    proof.insert("executable".to_string(), Value::Bool(false));
    proof.remove("algorithm");
    assert_divergence_ledger_rejected(&value, "disabled executable proof");

    // Keeping the algorithm does not make a non-executable proof acceptable.
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID)["proof"]["executable"] =
        Value::Bool(false);
    assert_divergence_ledger_rejected(&value, "non-executable proof with algorithm");
}

#[test]
fn ledger_validation_rejects_removed_stable_entry() {
    let mut value = divergence_ledger_value();
    value["entries"]
        .as_array_mut()
        .expect("entries array")
        .retain(|entry| entry["id"].as_str() != Some(DIVERGENCE_ENTRY_CONTEXT_ID));
    assert_divergence_ledger_rejected(&value, "removed stable entry");
}

#[test]
fn ledger_validation_rejects_resurrected_retired_entry() {
    let mut value = divergence_ledger_value();
    let mut retired = divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID).clone();
    retired["id"] = Value::String("records-write-contextid-protocol-guard".to_string());
    value["entries"]
        .as_array_mut()
        .expect("entries array")
        .push(retired);
    assert_divergence_ledger_rejected(&value, "resurrected retired entry");
}

#[test]
fn ledger_validation_rejects_relabelled_historical_class() {
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_RECORD_ID)["spec"]["class"] =
        Value::String("aligned".to_string());
    assert_divergence_ledger_rejected(&value, "relabelled historical class");
}

#[test]
fn ledger_validation_rejects_wrong_context_formula() {
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_CONTEXT_ID)["currentTarget"]["formula"] =
        Value::String("contextId = entryId".to_string());
    assert_divergence_ledger_rejected(&value, "context formula joining entryId");
}

#[test]
fn ledger_validation_rejects_divergent_current_target_status() {
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_CONTEXT_ID)["currentTarget"]["status"] =
        Value::String("divergent".to_string());
    assert_divergence_ledger_rejected(&value, "divergent current-target status");
}

#[test]
fn ledger_validation_rejects_missing_current_target_mapping() {
    let mut value = divergence_ledger_value();
    divergence_entry_mut(&mut value, DIVERGENCE_ENTRY_CONTEXT_ID)
        .as_object_mut()
        .expect("entry object")
        .remove("currentTarget");
    assert_divergence_ledger_rejected(&value, "missing current-target mapping");
}

// Covers: ENBOX-ENC-003
// Whether a grant reaches a delivered encryption key is the same question in
// both implementations, and it is the most security-sensitive rule in the
// encryption work. The expected values in this fixture were produced by
// running the TypeScript `grantKeyScopeCoversDeliveredScope`, so this is
// parity against the implementation rather than against a reading of it.
#[test]
fn grant_key_coverage_matches_typescript() {
    use dwn_rs_core::modules::Definition;
    use dwn_rs_core::permissions::grant_key_coverage::{
        eligible_grant_scope, read_grant_covers_delivered_scope, DeliveredScope,
    };
    use dwn_rs_core::permissions::PermissionScope;

    let mut checked = 0;
    for suite in load_fixture_suites() {
        if !suite.has_assertion(GRANT_KEY_COVERAGE_ASSERTION) {
            continue;
        }
        let definitions = suite
            .fixture_set
            .definitions
            .as_ref()
            .expect("a coverage suite must carry the definitions its cases name");

        for case in &suite.fixture_set.cases {
            let Some(coverage) = &case.grant_key_coverage else {
                continue;
            };
            let label = format!("{}/{}", suite.suite_ref.id, case.id);

            let scope: PermissionScope = serde_json::from_value(coverage.grant_scope.clone())
                .unwrap_or_else(|error| panic!("{label}: grant scope must parse: {error}"));
            let eligible = eligible_grant_scope(&scope);
            assert_eq!(
                eligible.is_some(),
                coverage.expected_eligible,
                "{label}: eligibility must agree with the TypeScript"
            );

            let covers = match &eligible {
                None => false,
                Some(eligible) => {
                    let definition = coverage.definition.as_ref().map(|name| {
                        let raw = definitions
                            .get(name)
                            .unwrap_or_else(|| panic!("{label}: no definition named {name}"));
                        serde_json::from_value::<Definition>(raw.clone()).unwrap_or_else(|error| {
                            panic!("{label}: definition {name} must parse: {error}")
                        })
                    });
                    read_grant_covers_delivered_scope(
                        eligible,
                        &DeliveredScope {
                            module: &coverage.delivered_scope.module,
                            module_path: coverage.delivered_scope.module_path.as_deref(),
                        },
                        definition.as_ref(),
                    )
                }
            };
            assert_eq!(
                covers, coverage.expected_covers,
                "{label}: coverage must agree with the TypeScript"
            );
            checked += 1;
        }
    }

    assert!(
        checked > 0,
        "the coverage suite must be reached, or this test proves nothing"
    );
}

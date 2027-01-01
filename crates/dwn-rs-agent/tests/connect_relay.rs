//! Connect relay exchange end-to-end: the Rust app-side `ConnectClient` over a
//! fake in-process relay, with the wallet side driven through the relay
//! helpers (fetch request, publish handshake, verify SAS, seal response, post
//! callback, poll completion).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dwn_rs_agent::connect::client::{
    random_token, ConnectClient, ConnectClientAuthenticateParams, ConnectClientParams,
};
use dwn_rs_agent::connect::envelope::{
    now_unix_seconds, open_request, seal_response, ConnectRequestDecryption,
};
use dwn_rs_agent::connect::jwe::b64u_encode;
use dwn_rs_agent::connect::jwt::JwtSigner;
use dwn_rs_agent::connect::owner_authentication::{
    create_owner_authentication_proof, ConnectAuthenticationError, OwnerAuthenticationSigner,
    PrepareOwnerAuthenticationProofParams, SigningAlgorithm,
};
use dwn_rs_agent::connect::provider::{ConnectApproval, ConnectProvider};
use dwn_rs_agent::connect::sas::{create_verification_handshake, VerificationSymbol};
use dwn_rs_agent::connect::transport::relay::{
    fetch_relay_request, poll_relay_complete, post_relay_handshake, post_relay_response,
    RelayClientTransport,
};
use dwn_rs_agent::connect::transport::{
    ConnectTransportError, RelayHttp, RelayHttpFuture, RelayHttpMethod, RelayHttpRequest,
    RelayHttpResponse, WalletUriHandoff,
};
use dwn_rs_agent::connect::types::{
    ConnectAuthenticationParams, ConnectRequestType, ConnectResponse, ReplyDescriptor,
    SealedDelegateDid, SessionRevocation, CONNECT_DENIED_TOKEN,
};
use dwn_rs_agent::connect::uri::parse_wallet_connect_uri;
use serde_json::{json, Value};
use ssi_dids_core::Document;
use ssi_jwk::JWK;
use std::future::Future;
use std::pin::Pin;
use tokio::sync::Notify;

const CONNECT_SERVER_URL: &str = "https://relay.example/connect";
const WALLET_URI: &str = "https://wallet.example/connect/app";
const PROVIDER_DID: &str = "did:example:provider";

#[derive(Default)]
struct RelayState {
    requests: HashMap<String, String>,
    next_request_id: usize,
    claimed: HashSet<String>,
    handshakes: HashMap<String, Value>,
    tokens: HashMap<String, String>,
    completed: HashSet<String>,
    complete_posts: usize,
    par_count: usize,
}

struct FakeRelay {
    state: Mutex<RelayState>,
}

impl FakeRelay {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RelayState::default()),
        })
    }

    fn route(&self, request: RelayHttpRequest) -> Result<RelayHttpResponse, ConnectTransportError> {
        let parsed = url::Url::parse(&request.url)
            .map_err(|_| ConnectTransportError::InvalidRequest("invalid URL"))?;
        let path = parsed.path().trim_start_matches("/connect");
        let mut state = self.state.lock().unwrap();
        match (request.method, path) {
            (RelayHttpMethod::Post, "/par") => {
                let body: Value = serde_json::from_slice(request.body.as_deref().unwrap_or(&[]))
                    .map_err(|_| ConnectTransportError::InvalidRequest("bad PAR body"))?;
                let jwe = body
                    .get("request")
                    .and_then(Value::as_str)
                    .ok_or(ConnectTransportError::InvalidRequest("missing request"))?
                    .to_string();
                state.par_count += 1;
                state.next_request_id += 1;
                let request_id = format!("r{}", state.next_request_id);
                state.requests.insert(request_id.clone(), jwe);
                Ok(json_response(
                    201,
                    json!({
                        "request_uri": format!("{CONNECT_SERVER_URL}/authorize/{request_id}.jwt"),
                        "expires_in": 600
                    }),
                ))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/authorize/") => {
                let request_id = path
                    .trim_start_matches("/authorize/")
                    .trim_end_matches(".jwt");
                match state.requests.remove(request_id) {
                    Some(jwe) => {
                        state.claimed.insert(request_id.to_string());
                        Ok(text_response(200, &jwe))
                    }
                    None => Ok(text_response(404, "Not Found")),
                }
            }
            (RelayHttpMethod::Post, "/handshake") => {
                let body: Value = serde_json::from_slice(request.body.as_deref().unwrap_or(&[]))
                    .map_err(|_| ConnectTransportError::InvalidRequest("bad handshake body"))?;
                let correlator = body
                    .get("state")
                    .and_then(Value::as_str)
                    .ok_or(ConnectTransportError::InvalidRequest("missing state"))?
                    .to_string();
                if state.handshakes.contains_key(&correlator) {
                    return Ok(text_response(409, "Conflict"));
                }
                state.handshakes.insert(
                    correlator,
                    body.get("walletEpk").cloned().unwrap_or(Value::Null),
                );
                Ok(json_response(201, json!({"ok": true})))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/handshake/") => {
                let correlator = path.trim_start_matches("/handshake/");
                match state.handshakes.get(correlator) {
                    Some(wallet_epk) => Ok(json_response(
                        200,
                        json!({"ready": true, "walletEpk": wallet_epk}),
                    )),
                    None => Ok(json_response(200, json!({"ready": false}))),
                }
            }
            (RelayHttpMethod::Post, "/callback") => {
                let body = String::from_utf8_lossy(request.body.as_deref().unwrap_or(&[]));
                let mut state_value = None;
                let mut id_token = None;
                for (name, value) in url::form_urlencoded::parse(body.as_bytes()) {
                    match name.as_ref() {
                        "state" => state_value = Some(value.into_owned()),
                        "id_token" => id_token = Some(value.into_owned()),
                        _ => {}
                    }
                }
                let (Some(state_value), Some(id_token)) = (state_value, id_token) else {
                    return Ok(text_response(400, "Bad Request"));
                };
                state.tokens.insert(state_value, id_token);
                Ok(json_response(201, json!({"ok": true})))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/token/") => {
                let correlator = path.trim_start_matches("/token/").trim_end_matches(".jwt");
                match state.tokens.remove(correlator) {
                    Some(token) => Ok(text_response(200, &token)),
                    None => Ok(text_response(204, "")),
                }
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/status/") => {
                let request_id = path.trim_start_matches("/status/");
                Ok(json_response(
                    200,
                    json!({"claimed": state.claimed.contains(request_id)}),
                ))
            }
            (RelayHttpMethod::Post, "/complete") => {
                let body: Value = serde_json::from_slice(request.body.as_deref().unwrap_or(&[]))
                    .map_err(|_| ConnectTransportError::InvalidRequest("bad complete body"))?;
                let correlator = body
                    .get("state")
                    .and_then(Value::as_str)
                    .ok_or(ConnectTransportError::InvalidRequest("missing state"))?
                    .to_string();
                state.completed.insert(correlator);
                state.complete_posts += 1;
                Ok(json_response(201, json!({"ok": true})))
            }
            (RelayHttpMethod::Get, path) if path.starts_with("/complete/") => {
                let correlator = path.trim_start_matches("/complete/");
                Ok(json_response(
                    200,
                    json!({"completed": state.completed.contains(correlator)}),
                ))
            }
            _ => Ok(text_response(404, "Not Found")),
        }
    }
}

impl RelayHttp for FakeRelay {
    fn request<'a>(
        &'a self,
        request: RelayHttpRequest,
    ) -> RelayHttpFuture<'a, Result<RelayHttpResponse, ConnectTransportError>> {
        Box::pin(async move { self.route(request) })
    }
}

fn json_response(status: u16, value: Value) -> RelayHttpResponse {
    RelayHttpResponse {
        status,
        headers: Vec::new(),
        body: serde_json::to_vec(&value).unwrap(),
    }
}

fn text_response(status: u16, body: &str) -> RelayHttpResponse {
    RelayHttpResponse {
        status,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
    }
}

fn sealed_delegate(uri: &str) -> SealedDelegateDid {
    SealedDelegateDid::new(
        uri.to_string(),
        json!({"id": uri}),
        json!({"published": false}),
        Some(vec![json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        })]),
    )
    .unwrap()
}

type WalletApproval = (String, ConnectApproval);

fn minted_delegate_approval(seed: u8) -> WalletApproval {
    let signer = JwtSigner::from_seed([seed; 32]);
    let delegate_uri = signer.did().to_string();
    (
        delegate_uri.clone(),
        ConnectApproval {
            delegate_did: delegate_uri.clone(),
            delegate_portable_did: Some(sealed_delegate(&delegate_uri)),
            delegate_grants: vec![
                json!({"recordId": "grant-1", "encodedData": "ZW5jb2RlZC1ncmFudC0x"}),
            ],
            session_revocations: vec![SessionRevocation {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "revocation-1".to_string(),
            }],
            authentication_proof: None,
        },
    )
}

fn approve_and_seal(
    request: &dwn_rs_agent::connect::types::ConnectRequest,
    approval: ConnectApproval,
    signer: &JwtSigner,
    handshake_key: Option<&dwn_rs_agent::connect::types::X25519PublicJwk>,
) -> String {
    ConnectProvider::seal_approved_response(
        request,
        PROVIDER_DID,
        approval,
        signer,
        handshake_key,
        None,
        now_unix_seconds(),
    )
    .unwrap()
}

#[tokio::test]
async fn rust_app_and_wallet_complete_a_relay_connect_with_sas_gating() {
    // Covers: ENBOX-CONNECT-003
    let relay = FakeRelay::new();
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_notify = Arc::new(Notify::new());
    let verification_notify = Arc::new(Notify::new());
    let app_symbols = Arc::new(Mutex::new(None::<[VerificationSymbol; 3]>));
    let wallet_symbols = Arc::new(Mutex::new(None::<[VerificationSymbol; 3]>));
    let claimed_seen = Arc::new(AtomicUsize::new(0));
    let claimed_notify = Arc::new(Notify::new());

    let wallet_task = {
        let relay = relay.clone();
        let handoff = handoff.clone();
        let handoff_notify = handoff_notify.clone();
        let verification_notify = verification_notify.clone();
        let wallet_symbols = wallet_symbols.clone();
        let claimed_notify = claimed_notify.clone();
        tokio::spawn(async move {
            handoff_notify.notified().await;
            let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
            let params = parse_wallet_connect_uri(&handoff.wallet_uri)
                .expect("wallet URI carries request_uri and key");
            let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
                .await
                .expect("request fetched");
            let request = open_request(
                &request_jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &params.encryption_key,
                },
            )
            .expect("request opens");
            let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
                panic!("relay requests reply by direct_post");
            };
            let callback_url = callback_url.clone();
            let correlator = request.state.clone();
            let mut handshake =
                create_verification_handshake(&request, &request_jwe).expect("handshake");
            *wallet_symbols.lock().unwrap() = Some(*handshake.symbols());
            // Wait for the app's claimed status poll to observe the fetch.
            claimed_notify.notified().await;
            post_relay_handshake(
                relay.as_ref(),
                &callback_url,
                &correlator,
                handshake.wallet_epk(),
            )
            .await
            .expect("handshake posted");

            // The wallet waits for the app to show the same symbols before approving.
            verification_notify.notified().await;
            let targets: Vec<u8> = handshake.symbols().iter().map(|symbol| symbol.id).collect();
            let verified = handshake
                .verify_selection(&targets)
                .expect("selection matches");
            let (delegate_uri, approval) = minted_delegate_approval(21);
            let delegate_signer = JwtSigner::from_seed([21; 32]);
            let response_jwe = approve_and_seal(
                &request,
                approval,
                &delegate_signer,
                Some(verified.wallet_epk()),
            );
            post_relay_response(relay.as_ref(), &callback_url, &correlator, &response_jwe)
                .await
                .expect("response posted");
            let completed = poll_relay_complete(
                relay.as_ref(),
                &callback_url,
                &correlator,
                Duration::from_secs(10),
                Duration::from_millis(5),
            )
            .await;
            (completed, delegate_uri)
        })
    };

    let transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, relay.clone())
        .with_poll_interval(Duration::from_millis(2))
        .with_timeout(Duration::from_secs(10))
        .with_on_claimed({
            let claimed_seen = claimed_seen.clone();
            let claimed_notify = claimed_notify.clone();
            move || {
                claimed_seen.fetch_add(1, Ordering::SeqCst);
                claimed_notify.notify_one();
            }
        });
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_notify = handoff_notify.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_notify.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready({
            let app_symbols = app_symbols.clone();
            let verification_notify = verification_notify.clone();
            move |symbols| {
                *app_symbols.lock().unwrap() = Some(*symbols);
                verification_notify.notify_one();
                Ok(())
            }
        });

    let result = client
        .connect(ConnectClientParams {
            app_name: "Relay App".to_string(),
            ..Default::default()
        })
        .await
        .expect("connect completes")
        .expect("wallet approved");
    let (completed, delegate_uri) = wallet_task.await.unwrap();

    // Both sides independently derived the exact same SAS symbols.
    let app = app_symbols.lock().unwrap().expect("app symbols");
    let wallet = wallet_symbols.lock().unwrap().expect("wallet symbols");
    assert_eq!(app, wallet);
    assert!(completed, "app signalled the completion marker");
    assert_eq!(result.connected_did, PROVIDER_DID);
    assert_eq!(result.delegate_portable_did.uri(), delegate_uri);
    assert_eq!(result.delegate_grants.len(), 1);
    assert_eq!(result.session_revocations.len(), 1);
    assert!(
        claimed_seen.load(Ordering::SeqCst) >= 1,
        "claimed status observed"
    );
    let state = relay.state.lock().unwrap();
    assert_eq!(state.complete_posts, 1);
}

#[tokio::test]
async fn rust_app_maps_a_wallet_denial_to_no_session() {
    let relay = FakeRelay::new();
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_notify = Arc::new(Notify::new());
    let verification_calls = Arc::new(AtomicUsize::new(0));

    let wallet_task = {
        let relay = relay.clone();
        let handoff = handoff.clone();
        let handoff_notify = handoff_notify.clone();
        tokio::spawn(async move {
            handoff_notify.notified().await;
            let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
            let params = parse_wallet_connect_uri(&handoff.wallet_uri).unwrap();
            let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
                .await
                .unwrap();
            let request = open_request(
                &request_jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &params.encryption_key,
                },
            )
            .unwrap();
            let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
                panic!("relay requests reply by direct_post");
            };
            post_relay_response(
                relay.as_ref(),
                callback_url,
                &request.state,
                CONNECT_DENIED_TOKEN,
            )
            .await
            .unwrap();
        })
    };

    let transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, relay.clone())
        .with_poll_interval(Duration::from_millis(2))
        .with_timeout(Duration::from_secs(10));
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_notify = handoff_notify.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_notify.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready({
            let verification_calls = verification_calls.clone();
            move |_| {
                verification_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        });

    let result = client
        .connect(ConnectClientParams {
            app_name: "Denied Relay App".to_string(),
            ..Default::default()
        })
        .await
        .expect("denial is not an error");
    assert!(result.is_none());
    wallet_task.await.unwrap();
    let state = relay.state.lock().unwrap();
    assert_eq!(
        state.handshakes.len(),
        0,
        "wallet never published a handshake"
    );
    assert_eq!(
        state.complete_posts, 0,
        "denial never fires the completion marker"
    );
}

#[tokio::test]
async fn rust_app_refuses_a_relay_response_without_a_verified_handshake() {
    // Covers: ENBOX-CONNECT-003
    let relay = FakeRelay::new();
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_notify = Arc::new(Notify::new());
    let verification_calls = Arc::new(AtomicUsize::new(0));

    let rogue_task = {
        let relay = relay.clone();
        let handoff = handoff.clone();
        let handoff_notify = handoff_notify.clone();
        tokio::spawn(async move {
            handoff_notify.notified().await;
            let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
            let params = parse_wallet_connect_uri(&handoff.wallet_uri).unwrap();
            let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
                .await
                .unwrap();
            let request = open_request(
                &request_jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &params.encryption_key,
                },
            )
            .unwrap();
            let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
                panic!("relay requests reply by direct_post");
            };
            // A wallet that never publishes its handshake key seals a response
            // without the apv binding the SAS gate requires.
            let delegate_signer = JwtSigner::from_seed([31; 32]);
            let delegate_uri = delegate_signer.did().to_string();
            let now = now_unix_seconds();
            let response = ConnectResponse {
                provider_did: PROVIDER_DID.to_string(),
                delegate_did: delegate_uri.clone(),
                aud: request.client_did.clone(),
                iat: now,
                exp: now + 600,
                nonce: request.nonce.clone(),
                state: request.state.clone(),
                delegate_grants: Vec::new(),
                delegate_portable_did: Some(sealed_delegate(&delegate_uri)),
                session_revocations: Vec::new(),
                authentication_proof: None,
                response_type: None,
            };
            let response_jwe = seal_response(
                &response,
                &delegate_signer,
                &request.response_key,
                None,
                None,
            )
            .unwrap();
            post_relay_response(relay.as_ref(), callback_url, &request.state, &response_jwe)
                .await
                .unwrap();
        })
    };

    let transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, relay.clone())
        .with_poll_interval(Duration::from_millis(2))
        .with_timeout(Duration::from_secs(10));
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_notify = handoff_notify.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_notify.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready({
            let verification_calls = verification_calls.clone();
            move |_| {
                verification_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        });

    let error = client
        .connect(ConnectClientParams {
            app_name: "Unverified Relay App".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "unverified_handshake");
    assert!(error
        .to_string()
        .contains("without a verified wallet handshake"));
    rogue_task.await.unwrap();
    assert_eq!(verification_calls.load(Ordering::SeqCst), 0);
    assert_eq!(relay.state.lock().unwrap().complete_posts, 0);
}

struct OwnerKeySigner {
    key_id: String,
    jwk: JWK,
}

impl OwnerAuthenticationSigner for OwnerKeySigner {
    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::EdDsa
    }

    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn sign<'a>(
        &'a self,
        signing_input: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ConnectAuthenticationError>> + Send + 'a>>
    {
        Box::pin(async move {
            ssi_jws::sign_bytes(ssi_jwk::Algorithm::EdDSA, signing_input, &self.jwk).map_err(
                |_| {
                    ConnectAuthenticationError::from(
                        dwn_rs_agent::connect::owner_authentication::ConnectAuthenticationFailure::InvalidSignature,
                    )
                },
            )
        })
    }
}

struct OwnerIdentity {
    did: String,
    document: Document,
    signer: Arc<dyn OwnerAuthenticationSigner>,
}

fn owner_identity() -> OwnerIdentity {
    let jwk = JWK::generate_ed25519().unwrap();
    let public = jwk.to_public();
    let did = format!(
        "did:jwk:{}",
        b64u_encode(&serde_json::to_vec(&public).unwrap())
    );
    let method_id = format!("{did}#0");
    let document: Document = serde_json::from_value(json!({
        "id": did,
        "verificationMethod": [{
            "id": method_id,
            "type": "JsonWebKey2020",
            "controller": did,
            "publicKeyJwk": serde_json::to_value(&public).unwrap(),
        }],
        "authentication": [method_id],
    }))
    .unwrap();
    let signer: Arc<dyn OwnerAuthenticationSigner> = Arc::new(OwnerKeySigner {
        key_id: method_id,
        jwk,
    });
    OwnerIdentity {
        did,
        document,
        signer,
    }
}

#[tokio::test]
async fn rust_app_authenticates_over_relay_and_verifies_the_owner_proof() {
    // Covers: ENBOX-CONNECT-013
    let owner = owner_identity();
    let relay = FakeRelay::new();
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_notify = Arc::new(Notify::new());
    let challenge = random_token();

    let wallet_task = {
        let relay = relay.clone();
        let handoff = handoff.clone();
        let handoff_notify = handoff_notify.clone();
        let provider_did = owner.did.clone();
        let document = owner.document.clone();
        let signer = owner.signer.clone();
        tokio::spawn(async move {
            handoff_notify.notified().await;
            let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
            let params = parse_wallet_connect_uri(&handoff.wallet_uri).unwrap();
            let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
                .await
                .unwrap();
            let request = open_request(
                &request_jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &params.encryption_key,
                },
            )
            .unwrap();
            assert_eq!(request.request_type, Some(ConnectRequestType::Authenticate));
            let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
                panic!("relay requests reply by direct_post");
            };
            let callback_url = callback_url.clone();
            let handshake = create_verification_handshake(&request, &request_jwe).unwrap();
            post_relay_handshake(
                relay.as_ref(),
                &callback_url,
                &request.state,
                handshake.wallet_epk(),
            )
            .await
            .unwrap();
            let request_payload = serde_json::to_value(&request).unwrap();
            let proof = create_owner_authentication_proof(
                PrepareOwnerAuthenticationProofParams {
                    request_payload: &request_payload,
                    subject: &provider_did,
                    document: &document,
                    method_id: None,
                    signer,
                },
                now_unix_seconds(),
            )
            .await
            .unwrap();
            let response_signer = JwtSigner::from_seed([41u8; 32]);
            let response_jwe = ConnectProvider::seal_authentication_response(
                &request,
                &provider_did,
                &proof,
                &response_signer,
                Some(handshake.wallet_epk()),
                None,
                now_unix_seconds(),
            )
            .unwrap();
            post_relay_response(relay.as_ref(), &callback_url, &request.state, &response_jwe)
                .await
                .unwrap();
        })
    };

    let transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, relay.clone())
        .with_poll_interval(Duration::from_millis(2))
        .with_timeout(Duration::from_secs(10));
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_notify = handoff_notify.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_notify.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready(|_| Ok(()));

    let result = client
        .authenticate(ConnectClientAuthenticateParams {
            app_name: "Auth Relay App".to_string(),
            app_icon: None,
            application_id: None,
            client_metadata: None,
            authentication: ConnectAuthenticationParams {
                version: 1,
                audience: "https://app.example".to_string(),
                challenge: challenge.clone(),
            },
            expected_provider_did: Some(owner.did.clone()),
            supported_did_methods: Some(vec!["did:jwk".to_string()]),
        })
        .await
        .expect("authenticate completes")
        .expect("wallet approved");
    wallet_task.await.unwrap();
    assert_eq!(result.connected_did, owner.did);
    assert_eq!(result.authentication.subject, owner.did);
    assert_eq!(result.authentication.challenge, challenge);
    assert_eq!(result.authentication.audience, "https://app.example");
    assert_eq!(relay.state.lock().unwrap().complete_posts, 1);
}

#[tokio::test]
async fn rust_app_maps_an_authentication_wallet_denial_to_no_result() {
    // Covers: ENBOX-CONNECT-013
    let relay = FakeRelay::new();
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_notify = Arc::new(Notify::new());

    let wallet_task = {
        let relay = relay.clone();
        let handoff = handoff.clone();
        let handoff_notify = handoff_notify.clone();
        tokio::spawn(async move {
            handoff_notify.notified().await;
            let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
            let params = parse_wallet_connect_uri(&handoff.wallet_uri).unwrap();
            let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
                .await
                .unwrap();
            let request = open_request(
                &request_jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &params.encryption_key,
                },
            )
            .unwrap();
            let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
                panic!("relay requests reply by direct_post");
            };
            post_relay_response(
                relay.as_ref(),
                callback_url,
                &request.state,
                CONNECT_DENIED_TOKEN,
            )
            .await
            .unwrap();
        })
    };

    let transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, relay.clone())
        .with_poll_interval(Duration::from_millis(2))
        .with_timeout(Duration::from_secs(10));
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_notify = handoff_notify.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_notify.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready(|_| Ok(()));

    let result = client
        .authenticate(ConnectClientAuthenticateParams {
            app_name: "Auth Denied App".to_string(),
            app_icon: None,
            application_id: None,
            client_metadata: None,
            authentication: ConnectAuthenticationParams {
                version: 1,
                audience: "https://app.example".to_string(),
                challenge: random_token(),
            },
            expected_provider_did: None,
            supported_did_methods: Some(vec!["did:jwk".to_string()]),
        })
        .await
        .expect("denial is not an error");
    assert!(result.is_none());
    wallet_task.await.unwrap();
    assert_eq!(relay.state.lock().unwrap().complete_posts, 0);
}

#[tokio::test]
async fn rust_app_refuses_an_authentication_response_carrying_delegate_fields() {
    // Covers: ENBOX-CONNECT-013
    let relay = FakeRelay::new();
    let handoff = Arc::new(Mutex::new(None::<WalletUriHandoff>));
    let handoff_notify = Arc::new(Notify::new());

    let wallet_task = {
        let relay = relay.clone();
        let handoff = handoff.clone();
        let handoff_notify = handoff_notify.clone();
        tokio::spawn(async move {
            handoff_notify.notified().await;
            let handoff = handoff.lock().unwrap().clone().expect("wallet uri ready");
            let params = parse_wallet_connect_uri(&handoff.wallet_uri).unwrap();
            let request_jwe = fetch_relay_request(relay.as_ref(), &params.request_uri)
                .await
                .unwrap();
            let request = open_request(
                &request_jwe,
                &ConnectRequestDecryption::Dir {
                    request_key: &params.encryption_key,
                },
            )
            .unwrap();
            let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
                panic!("relay requests reply by direct_post");
            };
            let callback_url = callback_url.clone();
            let handshake = create_verification_handshake(&request, &request_jwe).unwrap();
            post_relay_handshake(
                relay.as_ref(),
                &callback_url,
                &request.state,
                handshake.wallet_epk(),
            )
            .await
            .unwrap();
            let delegate_signer = JwtSigner::from_seed([51u8; 32]);
            let delegate_uri = delegate_signer.did().to_string();
            let now = now_unix_seconds();
            let response = ConnectResponse {
                provider_did: PROVIDER_DID.to_string(),
                delegate_did: delegate_uri.clone(),
                aud: request.client_did.clone(),
                iat: now,
                exp: now + 600,
                nonce: request.nonce.clone(),
                state: request.state.clone(),
                delegate_grants: Vec::new(),
                delegate_portable_did: Some(sealed_delegate(&delegate_uri)),
                session_revocations: Vec::new(),
                authentication_proof: None,
                response_type: None,
            };
            let response_jwe = seal_response(
                &response,
                &delegate_signer,
                &request.response_key,
                Some(handshake.wallet_epk()),
                None,
            )
            .unwrap();
            post_relay_response(relay.as_ref(), &callback_url, &request.state, &response_jwe)
                .await
                .unwrap();
        })
    };

    let transport = RelayClientTransport::new(CONNECT_SERVER_URL, WALLET_URI, relay.clone())
        .with_poll_interval(Duration::from_millis(2))
        .with_timeout(Duration::from_secs(10));
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready({
            let handoff = handoff.clone();
            let handoff_notify = handoff_notify.clone();
            move |value| {
                *handoff.lock().unwrap() = Some(value.clone());
                handoff_notify.notify_one();
                Ok(())
            }
        })
        .with_on_verification_ready(|_| Ok(()));

    let error = client
        .authenticate(ConnectClientAuthenticateParams {
            app_name: "Auth Delegate Response App".to_string(),
            app_icon: None,
            application_id: None,
            client_metadata: None,
            authentication: ConnectAuthenticationParams {
                version: 1,
                audience: "https://app.example".to_string(),
                challenge: random_token(),
            },
            expected_provider_did: None,
            supported_did_methods: Some(vec!["did:jwk".to_string()]),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "invalid_response");
    wallet_task.await.unwrap();
    assert_eq!(relay.state.lock().unwrap().complete_posts, 0);
}

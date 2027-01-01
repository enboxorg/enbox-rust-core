//! Cross-runtime Connect e2e over the real TypeScript dwn-server relay.
//!
//! Both tests are ignored by default and need `ENBOX_TS_ROOT` pointing at an
//! `enbox` checkout with workspace dependencies built, plus `bun` on PATH
//! (override with `ENBOX_BUN`):
//!
//! ```text
//! ENBOX_TS_ROOT=/path/to/enbox cargo test -p dwn-rs-agent --test connect_relay_e2e -- --ignored --nocapture
//! ```
//!
//! Without the prerequisites each test prints a skip note and returns.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use dwn_rs_agent::connect::client::{ConnectClient, ConnectClientParams};
use dwn_rs_agent::connect::envelope::{now_unix_seconds, open_request, ConnectRequestDecryption};
use dwn_rs_agent::connect::jwt::JwtSigner;
use dwn_rs_agent::connect::provider::{ConnectApproval, ConnectProvider};
use dwn_rs_agent::connect::sas::create_verification_handshake;
use dwn_rs_agent::connect::transport::relay::{
    fetch_relay_request, poll_relay_complete, post_relay_handshake, post_relay_response,
    RelayClientTransport,
};
use dwn_rs_agent::connect::transport::{
    ConnectTransportError, RelayHttp, RelayHttpFuture, RelayHttpMethod, RelayHttpRequest,
    RelayHttpResponse,
};
use dwn_rs_agent::connect::types::{
    ConnectPermissionRequest, ReplyDescriptor, SealedDelegateDid, SessionRevocation,
};
use dwn_rs_agent::connect::uri::parse_wallet_connect_uri;
use dwn_rs_core::interfaces::messages::modules::{Definition, RuleSet, Type};
use dwn_rs_core::permissions::{
    ModulePath, PermissionScope, RecordsMethod, RecordsScope, RecordsSelector,
};
use serde_json::{json, Value};
use tokio::process::Child;

const MODULE: &str = "https://example.com/modules/notes";
const WALLET_URI: &str = "https://wallet.example/connect/app";
const PROVIDER_DID: &str = "did:example:provider";
const FIXTURE_TIMEOUT: Duration = Duration::from_secs(120);
const FILE_TIMEOUT: Duration = Duration::from_secs(60);

struct Prerequisites {
    ts_root: PathBuf,
    bun: String,
}

fn prerequisites() -> Option<Prerequisites> {
    let ts_root = std::env::var("ENBOX_TS_ROOT").ok()?;
    if ts_root.is_empty() {
        return None;
    }
    let bun = std::env::var("ENBOX_BUN").unwrap_or_else(|_| "bun".to_string());
    let available = std::process::Command::new(&bun)
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);
    available.then(|| Prerequisites {
        ts_root: PathBuf::from(ts_root),
        bun,
    })
}

fn notes_request() -> Vec<ConnectPermissionRequest> {
    vec![ConnectPermissionRequest {
        module_definition: Definition {
            module: MODULE.to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: BTreeMap::from([(
                "note".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["application/json".to_string()]),
                    encryption_required: None,
                },
            )]),
            structure: BTreeMap::from([("note".to_string(), RuleSet::default())]),
        },
        permission_scopes: vec![PermissionScope::Records(RecordsScope {
            module: MODULE.to_string(),
            method: RecordsMethod::Read,
            selector: Some(RecordsSelector::ModulePath(ModulePath("note".to_string()))),
        })],
    }]
}

struct ReqwestRelayHttp {
    follow: reqwest::Client,
    no_follow: reqwest::Client,
}

impl ReqwestRelayHttp {
    fn new() -> Self {
        let follow = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
            .expect("follow-redirects client");
        let no_follow = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("no-redirects client");
        Self { follow, no_follow }
    }
}

impl RelayHttp for ReqwestRelayHttp {
    fn request<'a>(
        &'a self,
        request: RelayHttpRequest,
    ) -> RelayHttpFuture<'a, Result<RelayHttpResponse, ConnectTransportError>> {
        Box::pin(async move {
            let client = if request.follow_redirects {
                &self.follow
            } else {
                &self.no_follow
            };
            let method = match request.method {
                RelayHttpMethod::Get => reqwest::Method::GET,
                RelayHttpMethod::Post => reqwest::Method::POST,
            };
            let mut builder = client
                .request(method, &request.url)
                .timeout(request.timeout);
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            if let Some(body) = request.body {
                builder = builder.body(body);
            }
            let response = builder.send().await.map_err(|error| {
                if error.is_timeout() {
                    ConnectTransportError::HttpTimeout
                } else {
                    ConnectTransportError::Http(error.to_string())
                }
            })?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter_map(|(name, value)| {
                    value
                        .to_str()
                        .ok()
                        .map(|value| (name.as_str().to_string(), value.to_string()))
                })
                .collect();
            let body = response
                .bytes()
                .await
                .map_err(|error| ConnectTransportError::Http(error.to_string()))?
                .to_vec();
            Ok(RelayHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

fn write_json(path: &Path, value: &Value) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(value).unwrap()).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

async fn wait_for_json(path: &Path, timeout: Duration) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(value) = serde_json::from_str(&text) {
                return value;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn spawn_fixture(mode: &str, workdir: &Path, prerequisites: &Prerequisites) -> Child {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/connect-relay-e2e.ts");
    tokio::process::Command::new(&prerequisites.bun)
        .arg(script)
        .arg(mode)
        .arg(workdir)
        .env("ENBOX_TS_ROOT", &prerequisites.ts_root)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn bun fixture")
}

async fn finish_fixture(mut child: Child, label: &str) {
    let status = tokio::time::timeout(FIXTURE_TIMEOUT, child.wait())
        .await
        .unwrap_or_else(|_| panic!("{label} fixture timed out"))
        .expect("wait for bun fixture");
    assert!(status.success(), "{label} fixture exited with {status}");
}

fn minted_wallet_approval() -> (ConnectApproval, JwtSigner) {
    let signer = JwtSigner::from_seed([0x5a; 32]);
    let delegate_did = signer.did().to_string();
    let portable = SealedDelegateDid::new(
        delegate_did.clone(),
        json!({"id": delegate_did}),
        json!({"published": false}),
        Some(vec![json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        })]),
    )
    .expect("portable delegate");
    let approval = ConnectApproval {
        delegate_did: delegate_did.clone(),
        delegate_portable_did: Some(portable),
        delegate_grants: vec![json!({
            "recordId": "grant-1",
            "encodedData": "ZW5jb2RlZC1ncmFudC0x"
        })],
        session_revocations: vec![SessionRevocation {
            grant_id: "grant-1".to_string(),
            revocation_grant_id: "revocation-1".to_string(),
        }],
        authentication_proof: None,
    };
    (approval, signer)
}

#[tokio::test]
#[ignore = "requires ENBOX_TS_ROOT and bun; run with --ignored"]
async fn ts_app_completes_connect_against_the_rust_wallet() {
    let Some(prerequisites) = prerequisites() else {
        eprintln!(
            "skipping ts_app_completes_connect_against_the_rust_wallet: set ENBOX_TS_ROOT and install bun"
        );
        return;
    };
    let workdir = tempfile::tempdir().expect("tempdir");
    let child = spawn_fixture("ts-app", workdir.path(), &prerequisites);

    let relay = wait_for_json(&workdir.path().join("relay.json"), FILE_TIMEOUT).await;
    assert!(
        relay["connectServerUrl"].is_string(),
        "fixture wrote the relay URL"
    );
    let handoff = wait_for_json(&workdir.path().join("wallet-uri.json"), FILE_TIMEOUT).await;
    let wallet_uri = handoff["walletUri"]
        .as_str()
        .expect("wallet URI")
        .to_string();
    let parsed = parse_wallet_connect_uri(&wallet_uri).expect("wallet URI parses");

    let http = Arc::new(ReqwestRelayHttp::new());
    let request_jwe = fetch_relay_request(http.as_ref(), &parsed.request_uri)
        .await
        .expect("request fetched");
    let request = open_request(
        &request_jwe,
        &ConnectRequestDecryption::Dir {
            request_key: &parsed.encryption_key,
        },
    )
    .expect("request opens");
    let ReplyDescriptor::DirectPost { callback_url } = &request.reply else {
        panic!("relay requests reply by direct_post");
    };
    let callback_url = callback_url.clone();
    let mut handshake = create_verification_handshake(&request, &request_jwe).expect("handshake");
    let wallet_symbols: Vec<u8> = handshake.symbols().iter().map(|symbol| symbol.id).collect();
    post_relay_handshake(
        http.as_ref(),
        &callback_url,
        &request.state,
        handshake.wallet_epk(),
    )
    .await
    .expect("handshake posted");
    write_json(
        &workdir.path().join("wallet-sas.json"),
        &json!({"symbols": wallet_symbols}),
    );

    // The app shows the derived symbols before the wallet approves.
    let app_sas = wait_for_json(&workdir.path().join("app-sas.json"), FILE_TIMEOUT).await;
    assert_eq!(
        app_sas["symbols"],
        json!(wallet_symbols),
        "app and wallet derived the same SAS symbols"
    );

    let evidence = handshake
        .verify_selection(&wallet_symbols)
        .expect("selection matches");
    let (approval, delegate_signer) = minted_wallet_approval();
    let delegate_did = approval.delegate_did.clone();
    let grant_count = approval.delegate_grants.len();
    let revocation_count = approval.session_revocations.len();
    let response_jwe = ConnectProvider::seal_approved_response(
        &request,
        PROVIDER_DID,
        approval,
        &delegate_signer,
        Some(evidence.wallet_epk()),
        None,
        now_unix_seconds(),
    )
    .expect("approval seals");
    post_relay_response(http.as_ref(), &callback_url, &request.state, &response_jwe)
        .await
        .expect("response posted");
    let completed = poll_relay_complete(
        http.as_ref(),
        &callback_url,
        &request.state,
        FILE_TIMEOUT,
        Duration::from_millis(25),
    )
    .await;
    assert!(completed, "the TS app signalled completion");

    let result = wait_for_json(&workdir.path().join("ts-result.json"), FILE_TIMEOUT).await;
    assert_eq!(result["connectedDid"].as_str(), Some(PROVIDER_DID));
    assert_eq!(result["delegateDid"].as_str(), Some(delegate_did.as_str()));
    assert_eq!(
        result["delegateGrantCount"].as_u64(),
        Some(grant_count as u64)
    );
    assert_eq!(
        result["sessionRevocationCount"].as_u64(),
        Some(revocation_count as u64)
    );
    assert_eq!(result["appSymbols"], json!(wallet_symbols));
    write_json(
        &workdir.path().join("rust-done.json"),
        &json!({"done": true}),
    );
    finish_fixture(child, "ts-app").await;
}

#[tokio::test]
#[ignore = "requires ENBOX_TS_ROOT and bun; run with --ignored"]
async fn rust_app_completes_connect_against_the_ts_wallet() {
    let Some(prerequisites) = prerequisites() else {
        eprintln!(
            "skipping rust_app_completes_connect_against_the_ts_wallet: set ENBOX_TS_ROOT and install bun"
        );
        return;
    };
    let workdir = tempfile::tempdir().expect("tempdir");
    let child = spawn_fixture("ts-wallet", workdir.path(), &prerequisites);

    let relay = wait_for_json(&workdir.path().join("relay.json"), FILE_TIMEOUT).await;
    let connect_server_url = relay["connectServerUrl"]
        .as_str()
        .expect("relay URL")
        .to_string();
    let http = Arc::new(ReqwestRelayHttp::new());
    let transport = RelayClientTransport::new(&connect_server_url, WALLET_URI, http)
        .with_poll_interval(Duration::from_millis(50))
        .with_timeout(FILE_TIMEOUT);
    let uri_workdir = workdir.path().to_path_buf();
    let sas_workdir = workdir.path().to_path_buf();
    let mut client = ConnectClient::new(transport)
        .with_on_wallet_uri_ready(move |handoff| {
            write_json(
                &uri_workdir.join("wallet-uri.json"),
                &json!({
                    "walletUri": handoff.wallet_uri,
                    "requestUri": handoff.request_uri,
                }),
            );
            Ok(())
        })
        .with_on_verification_ready(move |symbols| {
            let ids: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
            write_json(&sas_workdir.join("app-sas.json"), &json!({"symbols": ids}));
            Ok(())
        });

    let result = client
        .connect(ConnectClientParams {
            app_name: "Rust Relay App".to_string(),
            application_id: Some("rust-app-1".to_string()),
            permission_requests: notes_request(),
            ..Default::default()
        })
        .await
        .expect("connect completes")
        .expect("wallet approved");

    let ts_done = wait_for_json(&workdir.path().join("ts-done.json"), FILE_TIMEOUT).await;
    finish_fixture(child, "ts-wallet").await;

    let ts_wallet_sas =
        wait_for_json(&workdir.path().join("ts-wallet-sas.json"), FILE_TIMEOUT).await;
    let app_sas = wait_for_json(&workdir.path().join("app-sas.json"), FILE_TIMEOUT).await;
    assert_eq!(app_sas["symbols"], ts_wallet_sas["symbols"]);

    assert_eq!(
        ts_done["providerDid"].as_str(),
        Some(result.connected_did.as_str())
    );
    assert_eq!(
        ts_done["delegateDid"].as_str(),
        Some(result.delegate_portable_did.uri())
    );
    assert!(result.delegate_portable_did.has_private_keys());
    assert_eq!(
        ts_done["delegateGrantCount"].as_u64(),
        Some(result.delegate_grants.len() as u64)
    );
    assert_eq!(
        ts_done["sessionRevocationCount"].as_u64(),
        Some(result.session_revocations.len() as u64)
    );
    assert_eq!(ts_done["completed"].as_bool(), Some(true));
    let curves = ts_done["delegateKeyCurves"]
        .as_array()
        .expect("delegate key curves");
    assert!(curves.iter().any(|curve| curve == "Ed25519"));
    assert!(curves.iter().any(|curve| curve == "X25519"));
}

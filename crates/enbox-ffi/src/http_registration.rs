//! HTTP-backed [`TenantRegistrationClient`] for `@enbox/dwn-server`-style
//! servers.
//!
//! Endpoints used (paths are relative to the registered DWN URL):
//!
//! | Method | Path | Body |
//! |---|---|---|
//! | `GET` | `/info` | — (returns [`DwnServerInfo`]) |
//! | `POST` | `/registration` | `{ "did": "..." }` (anonymous) or `{ "did": "...", "registrationToken": "..." }` (provider-auth-v0) |
//! | `POST` | `<token_url>` | `{ "grantType": "authorization_code", "code": "...", "redirectUri": "..." }` (returns [`RegistrationTokenData`]) |
//! | `POST` | `<refresh_url>` | `{ "grantType": "refresh_token", "refreshToken": "..." }` (returns [`RegistrationTokenData`]) |
//!
//! All non-2xx responses surface as `AgentIdentityError` with a stable
//! `code` so FFI callers can distinguish transport failures from server
//! rejections.

use dwn_rs_agent::agent::{AgentIdentityError, AgentIdentityResult};
use dwn_rs_agent::auth::setup::{
    DwnServerInfo, RegistrationTokenData, SetupFuture, TenantRegistrationClient,
};
use serde::Serialize;

const SERVER_INFO_PATH: &str = "/info";
const REGISTRATION_PATH: &str = "/registration";

#[derive(Clone)]
pub struct HttpTenantRegistrationClient {
    client: reqwest::Client,
}

impl HttpTenantRegistrationClient {
    pub fn new() -> AgentIdentityResult<Self> {
        let client = reqwest::Client::builder()
            .user_agent(format!("enbox-ffi/{}", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|err| {
                AgentIdentityError::new("HttpRegistrationClientBuildFailed", err.to_string())
            })?;
        Ok(Self { client })
    }

    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }

    async fn post_registration<T: Serialize + ?Sized>(
        &self,
        endpoint: &str,
        body: &T,
    ) -> AgentIdentityResult<()> {
        let url = join_url(endpoint, REGISTRATION_PATH);
        let response = self
            .client
            .post(&url)
            .json(body)
            .send()
            .await
            .map_err(|err| {
                AgentIdentityError::new("HttpRegistrationTransportFailed", err.to_string())
            })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AgentIdentityError::new(
                "HttpRegistrationRejected",
                format!("server returned HTTP {status} for {url}: {body}"),
            ));
        }
        Ok(())
    }
}

impl TenantRegistrationClient for HttpTenantRegistrationClient {
    fn server_info<'a>(&'a self, endpoint: &'a str) -> SetupFuture<'a, DwnServerInfo> {
        Box::pin(async move {
            let url = join_url(endpoint, SERVER_INFO_PATH);
            let response = self.client.get(&url).send().await.map_err(|err| {
                AgentIdentityError::new("HttpRegistrationTransportFailed", err.to_string())
            })?;
            if !response.status().is_success() {
                return Err(AgentIdentityError::new(
                    "HttpRegistrationServerInfoFailed",
                    format!("server returned HTTP {} for {url}", response.status()),
                ));
            }
            response.json::<DwnServerInfo>().await.map_err(|err| {
                AgentIdentityError::new("HttpRegistrationServerInfoFailed", err.to_string())
            })
        })
    }

    fn register_tenant<'a>(&'a self, endpoint: &'a str, did: &'a str) -> SetupFuture<'a, ()> {
        let body = serde_json::json!({ "did": did });
        Box::pin(async move { self.post_registration(endpoint, &body).await })
    }

    fn register_tenant_with_token<'a>(
        &'a self,
        endpoint: &'a str,
        did: &'a str,
        registration_token: &'a str,
    ) -> SetupFuture<'a, ()> {
        let body = serde_json::json!({
            "did": did,
            "registrationToken": registration_token,
        });
        Box::pin(async move { self.post_registration(endpoint, &body).await })
    }

    fn exchange_auth_code<'a>(
        &'a self,
        token_url: &'a str,
        code: &'a str,
        dwn_endpoint: &'a str,
    ) -> SetupFuture<'a, RegistrationTokenData> {
        Box::pin(async move {
            let response = self
                .client
                .post(token_url)
                .json(&serde_json::json!({
                    "grantType": "authorization_code",
                    "code": code,
                    "redirectUri": dwn_endpoint,
                }))
                .send()
                .await
                .map_err(|err| {
                    AgentIdentityError::new("HttpRegistrationTransportFailed", err.to_string())
                })?;
            if response.status().as_u16() != 200 {
                let status = response.status();
                return Err(AgentIdentityError::new(
                    "HttpRegistrationExchangeFailed",
                    format!("token exchange returned HTTP {status} for {token_url}"),
                ));
            }
            let body: serde_json::Value = response.json().await.map_err(|err| {
                AgentIdentityError::new("HttpRegistrationExchangeFailed", err.to_string())
            })?;
            parse_token_exchange_response(&body, token_url, "HttpRegistrationExchangeFailed")
        })
    }

    fn refresh_registration_token<'a>(
        &'a self,
        refresh_url: &'a str,
        refresh_token: &'a str,
    ) -> SetupFuture<'a, RegistrationTokenData> {
        Box::pin(async move {
            let response = self
                .client
                .post(refresh_url)
                .json(&serde_json::json!({
                    "grantType": "refresh_token",
                    "refreshToken": refresh_token,
                }))
                .send()
                .await
                .map_err(|err| {
                    AgentIdentityError::new("HttpRegistrationTransportFailed", err.to_string())
                })?;
            if !response.status().is_success() {
                return Err(AgentIdentityError::new(
                    "HttpRegistrationRefreshFailed",
                    format!(
                        "refresh returned HTTP {} for {refresh_url}",
                        response.status()
                    ),
                ));
            }
            let body: serde_json::Value = response.json().await.map_err(|err| {
                AgentIdentityError::new("HttpRegistrationRefreshFailed", err.to_string())
            })?;
            parse_token_exchange_response(&body, "", "HttpRegistrationRefreshFailed")
        })
    }
}

fn parse_token_exchange_response(
    body: &serde_json::Value,
    token_url: &str,
    error_code: &'static str,
) -> AgentIdentityResult<RegistrationTokenData> {
    let registration_token = body
        .get("registrationToken")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            AgentIdentityError::new(error_code, "token response is missing registrationToken")
        })?
        .to_string();
    let refresh_token = match body.get("refreshToken") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(token)) => Some(token.clone()),
        Some(_) => {
            return Err(AgentIdentityError::new(
                error_code,
                "token response refreshToken must be a string",
            ));
        }
    };
    let expires_at = match body.get("expiresIn") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => {
            let seconds = value
                .as_f64()
                .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
                .ok_or_else(|| {
                    AgentIdentityError::new(
                        error_code,
                        "token response expiresIn must be a non-negative finite number",
                    )
                })?;
            Some(chrono::Utc::now().timestamp_millis() + (seconds * 1000.0).round() as i64)
        }
    }
    .or_else(|| body.get("expiresAt").and_then(serde_json::Value::as_i64));
    let token_url = match body.get("tokenUrl") {
        Some(serde_json::Value::String(value)) if !value.is_empty() => value.clone(),
        _ => token_url.to_string(),
    };
    let refresh_url = match body.get("refreshUrl") {
        Some(serde_json::Value::String(value)) => Some(value.clone()),
        _ => None,
    };
    Ok(RegistrationTokenData {
        registration_token,
        refresh_token,
        expires_at,
        token_url,
        refresh_url,
    })
}

fn join_url(base: &str, path: &str) -> String {
    let trimmed_base = base.trim_end_matches('/');
    let trimmed_path = path.trim_start_matches('/');
    format!("{trimmed_base}/{trimmed_path}")
}

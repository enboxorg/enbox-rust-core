//! Explicit DWN tenant registration over the host registration client.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value;
use url::Url;

use crate::agent::{
    normalize_dwn_endpoints, AgentIdentityError, AgentIdentityResult, CredentialStore,
};

use super::setup::{
    save_registration_tokens, DwnServerInfo, RegistrationTokenData, TenantRegistrationClient,
    REGISTRATION_TOKENS_KEY,
};

const PROVIDER_AUTH_V0: &str = "provider-auth-v0";

/// Explicit registration topology request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DwnTenantRegistrationOptions {
    pub dids: Vec<String>,
    pub dwn_endpoints: Vec<String>,
}

impl DwnTenantRegistrationOptions {
    pub fn new(dids: Vec<String>, dwn_endpoints: Vec<String>) -> Self {
        Self {
            dids,
            dwn_endpoints,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DwnTenantRegistrationPair {
    pub did: String,
    pub endpoint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DwnTenantRegistrationFailure {
    pub did: String,
    pub endpoint: String,
    pub code: String,
    pub detail: String,
}

/// Completed pair outcomes; partial failures carry both lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DwnTenantRegistrationResult {
    pub registered: Vec<DwnTenantRegistrationPair>,
    pub failed: Vec<DwnTenantRegistrationFailure>,
}

impl DwnTenantRegistrationResult {
    pub fn is_success(&self) -> bool {
        self.failed.is_empty()
    }
}

impl fmt::Display for DwnTenantRegistrationResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} registered, {} failed",
            self.registered.len(),
            self.failed.len()
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProviderAuthParams {
    pub authorize_url: String,
    pub dwn_endpoint: String,
    pub state: String,
}

impl fmt::Debug for ProviderAuthParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderAuthParams")
            .field("has_authorize_url", &!self.authorize_url.is_empty())
            .field("dwn_endpoint", &self.dwn_endpoint)
            .field("has_state", &!self.state.is_empty())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProviderAuthResult {
    pub code: String,
    pub state: String,
}

impl fmt::Debug for ProviderAuthResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProviderAuthResult")
            .field("has_code", &!self.code.is_empty())
            .field("has_state", &!self.state.is_empty())
            .finish()
    }
}

pub type ProviderAuthFuture =
    Pin<Box<dyn Future<Output = Result<ProviderAuthResult, AgentIdentityError>> + Send + 'static>>;
pub type ProviderAuthCallback =
    Arc<dyn Fn(ProviderAuthParams) -> ProviderAuthFuture + Send + Sync + 'static>;

pub type RegistrationTokensFuture =
    Pin<Box<dyn Future<Output = Result<(), AgentIdentityError>> + Send + 'static>>;
pub type RegistrationTokensCallback = Arc<
    dyn Fn(BTreeMap<String, RegistrationTokenData>) -> RegistrationTokensFuture
        + Send
        + Sync
        + 'static,
>;

/// Provider authorization and encrypted token policy.
#[derive(Clone)]
pub struct TenantRegistrationOptions {
    pub on_provider_auth_required: Option<ProviderAuthCallback>,
    pub registration_tokens: BTreeMap<String, RegistrationTokenData>,
    pub on_registration_tokens: Option<RegistrationTokensCallback>,
    pub persist_tokens: bool,
}

impl Default for TenantRegistrationOptions {
    fn default() -> Self {
        Self {
            on_provider_auth_required: None,
            registration_tokens: BTreeMap::new(),
            on_registration_tokens: None,
            persist_tokens: true,
        }
    }
}

impl fmt::Debug for TenantRegistrationOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TenantRegistrationOptions")
            .field(
                "has_provider_auth_callback",
                &self.on_provider_auth_required.is_some(),
            )
            .field(
                "registration_token_endpoints",
                &self.registration_tokens.keys().collect::<Vec<_>>(),
            )
            .field(
                "has_registration_tokens_callback",
                &self.on_registration_tokens.is_some(),
            )
            .field("persist_tokens", &self.persist_tokens)
            .finish()
    }
}

/// Validates and deduplicates requested DIDs.
pub fn normalize_registration_dids(dids: &[String]) -> Result<Vec<String>, String> {
    let mut seen = std::collections::BTreeSet::new();
    let dids: Vec<String> = dids
        .iter()
        .filter(|did| seen.insert((*did).clone()))
        .cloned()
        .collect();
    if dids.is_empty() || dids.iter().any(|did| !did.starts_with("did:")) {
        return Err(
            "DWN tenant registration requires owner DIDs and non-empty HTTP(S) endpoints without queries or fragments."
                .to_string(),
        );
    }
    Ok(dids)
}

/// Validates and normalizes requested DWN endpoints.
pub fn normalize_registration_endpoints(endpoints: &[String]) -> Result<Vec<String>, String> {
    normalize_dwn_endpoints(endpoints).ok_or_else(|| {
        "DWN tenant registration requires owner DIDs and non-empty HTTP(S) endpoints without queries or fragments."
            .to_string()
    })
}

fn storage_error(detail: impl Into<String>) -> AgentIdentityError {
    AgentIdentityError::new("RegistrationTokenStorageError", detail)
}

fn is_http_url(value: &str) -> bool {
    Url::parse(value)
        .map(|url| matches!(url.scheme(), "http" | "https"))
        .unwrap_or(false)
}

/// Validates one registration token record.
pub fn validate_registration_token(token: &RegistrationTokenData) -> AgentIdentityResult<()> {
    if token.registration_token.is_empty() {
        return Err(storage_error(
            "Stored DWN registration credentials are invalid.",
        ));
    }
    if let Some(refresh_url) = &token.refresh_url {
        if !is_http_url(refresh_url) {
            return Err(storage_error(
                "Stored DWN registration credentials are invalid.",
            ));
        }
    }
    if !token.token_url.is_empty() && !is_http_url(&token.token_url) {
        return Err(storage_error(
            "Stored DWN registration credentials are invalid.",
        ));
    }
    Ok(())
}

/// Validates and canonicalizes a token map keyed by endpoint.
pub fn validate_registration_tokens_map(
    tokens: &BTreeMap<String, RegistrationTokenData>,
) -> AgentIdentityResult<BTreeMap<String, RegistrationTokenData>> {
    let mut normalized = BTreeMap::new();
    for (endpoint, token) in tokens {
        let endpoints = normalize_dwn_endpoints(std::slice::from_ref(endpoint))
            .ok_or_else(|| storage_error("Stored DWN registration credentials are invalid."))?;
        let canonical = &endpoints[0];
        validate_registration_token(token)?;
        if let Some(existing) = normalized.get(canonical) {
            if existing != token {
                return Err(storage_error(format!(
                    "Conflicting DWN registration credentials for '{canonical}'."
                )));
            }
        } else {
            normalized.insert(canonical.clone(), token.clone());
        }
    }
    Ok(normalized)
}

fn token_from_value(value: &Value) -> AgentIdentityResult<RegistrationTokenData> {
    let invalid = || storage_error("Stored DWN registration credentials are invalid.");
    let object = value.as_object().ok_or_else(invalid)?;
    let registration_token = object
        .get("registrationToken")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(invalid)?
        .to_string();
    let refresh_token = match object.get("refreshToken") {
        None => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => return Err(invalid()),
    };
    let refresh_url = match object.get("refreshUrl") {
        None => None,
        Some(Value::String(value)) if is_http_url(value) => Some(value.clone()),
        Some(_) => return Err(invalid()),
    };
    let expires_at = match object.get("expiresAt") {
        None => None,
        Some(Value::Number(number)) => {
            let value = number
                .as_f64()
                .filter(|value| value.is_finite())
                .ok_or_else(invalid)?;
            Some(value as i64)
        }
        Some(_) => return Err(invalid()),
    };
    let token_url = match object.get("tokenUrl") {
        None => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(_) => return Err(invalid()),
    };
    let token = RegistrationTokenData {
        registration_token,
        refresh_token,
        expires_at,
        token_url,
        refresh_url,
    };
    validate_registration_token(&token)?;
    Ok(token)
}

/// Loads and validates persisted registration tokens from the credential store.
pub async fn load_validated_registration_tokens<S>(
    credential_store: &S,
) -> AgentIdentityResult<BTreeMap<String, RegistrationTokenData>>
where
    S: CredentialStore + ?Sized,
{
    let Some(bytes) = credential_store.get(REGISTRATION_TOKENS_KEY).await? else {
        return Ok(BTreeMap::new());
    };
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| storage_error("Stored DWN registration credentials are invalid."))?;
    let object = value
        .as_object()
        .ok_or_else(|| storage_error("Stored DWN registration credentials are invalid."))?;
    let mut raw = BTreeMap::new();
    for (endpoint, token_value) in object {
        raw.insert(endpoint.clone(), token_from_value(token_value)?);
    }
    validate_registration_tokens_map(&raw)
}

/// Persists registration tokens to the shared credential-store key.
pub async fn persist_registration_tokens<S>(
    credential_store: &S,
    tokens: &BTreeMap<String, RegistrationTokenData>,
) -> AgentIdentityResult<()>
where
    S: CredentialStore + ?Sized,
{
    save_registration_tokens(credential_store, tokens).await
}

/// Whether the token is expired at `now_ms`.
pub fn registration_token_expired(token: &RegistrationTokenData, now_ms: i64) -> bool {
    token
        .expires_at
        .is_some_and(|expires_at| expires_at <= now_ms)
}

/// Fresh CSRF state for a provider authorization request.
pub fn new_provider_auth_state() -> AgentIdentityResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| storage_error(error.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Appends `redirect_uri` and `state` to a provider authorize URL.
pub fn build_authorize_url(
    authorize_url: &str,
    dwn_endpoint: &str,
    state: &str,
) -> AgentIdentityResult<String> {
    let mut url = Url::parse(authorize_url)
        .map_err(|error| storage_error(format!("invalid provider authorize URL: {error}")))?;
    let existing: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "redirect_uri" && key != "state")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.clear();
        for (key, value) in existing {
            pairs.append_pair(&key, &value);
        }
        pairs.append_pair("redirect_uri", dwn_endpoint);
        pairs.append_pair("state", state);
    }
    Ok(url.to_string())
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

/// Resolves a provider-auth registration token for `endpoint`.
pub async fn resolve_provider_registration_token(
    client: &dyn TenantRegistrationClient,
    endpoint: &str,
    server_info: &DwnServerInfo,
    existing: Option<&RegistrationTokenData>,
    options: &TenantRegistrationOptions,
    now_ms: i64,
    assert_active: &(dyn Fn() -> AgentIdentityResult<()> + Send + Sync),
) -> AgentIdentityResult<Option<RegistrationTokenData>> {
    let has_provider_auth = server_info
        .registration_requirements
        .iter()
        .any(|requirement| requirement == PROVIDER_AUTH_V0);
    let Some(provider) = server_info.provider_auth.as_ref() else {
        return Ok(None);
    };
    if !has_provider_auth {
        return Ok(None);
    }
    let has_proof_of_work = server_info
        .registration_requirements
        .iter()
        .any(|requirement| requirement == "proof-of-work-sha256-v0");
    let use_provider_auth =
        options.on_provider_auth_required.is_some() || existing.is_some() || !has_proof_of_work;
    if !use_provider_auth {
        return Ok(None);
    }

    if let Some(token) = existing {
        if !registration_token_expired(token, now_ms) {
            return Ok(Some(token.clone()));
        }
        if let (Some(refresh_url), Some(refresh_token)) = (&token.refresh_url, &token.refresh_token)
        {
            assert_active()?;
            let mut refreshed = client
                .refresh_registration_token(refresh_url, refresh_token)
                .await?;
            assert_active()?;
            if refreshed.token_url.is_empty() {
                refreshed.token_url = if token.token_url.is_empty() {
                    provider.token_url.clone()
                } else {
                    token.token_url.clone()
                };
            }
            if refreshed.refresh_token.is_none() {
                refreshed.refresh_token = token.refresh_token.clone();
            }
            if refreshed.refresh_url.is_none() {
                refreshed.refresh_url = token.refresh_url.clone();
            }
            validate_registration_token(&refreshed)?;
            return Ok(Some(refreshed));
        }
    }

    let callback = options.on_provider_auth_required.as_ref().ok_or_else(|| {
        AgentIdentityError::new(
            "ProviderAuthRequired",
            format!(
                "DWN '{endpoint}' requires provider authorization; supply onProviderAuthRequired."
            ),
        )
    })?;
    let state = new_provider_auth_state()?;
    let authorize_url = build_authorize_url(&provider.authorize_url, endpoint, &state)?;
    assert_active()?;
    let authorization = callback(ProviderAuthParams {
        authorize_url,
        dwn_endpoint: endpoint.to_string(),
        state: state.clone(),
    })
    .await?;
    assert_active()?;
    if !constant_time_eq(&authorization.state, &state) {
        return Err(AgentIdentityError::new(
            "ProviderAuthStateMismatch",
            "Provider auth state mismatch — possible CSRF attack.",
        ));
    }
    assert_active()?;
    let mut exchanged = client
        .exchange_auth_code(&provider.token_url, &authorization.code, endpoint)
        .await?;
    assert_active()?;
    if exchanged.token_url.is_empty() {
        exchanged.token_url = provider.token_url.clone();
    }
    if exchanged.refresh_url.is_none() {
        exchanged.refresh_url = provider.refresh_url.clone();
    }
    validate_registration_token(&exchanged)?;
    Ok(Some(exchanged))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(registration_token: &str) -> RegistrationTokenData {
        RegistrationTokenData {
            registration_token: registration_token.to_string(),
            refresh_token: Some("refresh".to_string()),
            expires_at: Some(10),
            token_url: "https://auth.example/token".to_string(),
            refresh_url: Some("https://auth.example/refresh".to_string()),
        }
    }

    #[test]
    fn validate_token_map_canonicalizes_endpoints_and_rejects_conflicts() {
        let raw = BTreeMap::from([
            ("https://dwn.example/".to_string(), token("a")),
            ("https://dwn.example".to_string(), token("a")),
        ]);
        let validated = validate_registration_tokens_map(&raw).unwrap();
        assert_eq!(validated.len(), 1);
        assert_eq!(validated["https://dwn.example"].registration_token, "a");

        let conflict = BTreeMap::from([
            ("https://dwn.example/".to_string(), token("a")),
            ("https://dwn.example".to_string(), token("b")),
        ]);
        let error = validate_registration_tokens_map(&conflict).unwrap_err();
        assert_eq!(error.code(), "RegistrationTokenStorageError");
        assert!(error.detail().contains("Conflicting"));

        let invalid = BTreeMap::from([("ftp://dwn.example".to_string(), token("a"))]);
        assert_eq!(
            validate_registration_tokens_map(&invalid)
                .unwrap_err()
                .code(),
            "RegistrationTokenStorageError"
        );
    }

    #[test]
    fn token_value_rejects_malformed_fields() {
        assert!(token_from_value(&serde_json::json!({
            "registrationToken": "abc",
            "expiresAt": 5,
        }))
        .is_ok());
        assert!(token_from_value(&serde_json::json!({
            "registrationToken": "",
        }))
        .is_err());
        assert!(token_from_value(&serde_json::json!({
            "registrationToken": "abc",
            "refreshToken": null,
        }))
        .is_err());
        assert!(token_from_value(&serde_json::json!({
            "registrationToken": "abc",
            "refreshUrl": "ftp://bad",
        }))
        .is_err());
    }

    #[test]
    fn authorize_url_sets_redirect_and_state() {
        let url = build_authorize_url(
            "https://auth.example/authorize?client_id=app&state=old",
            "http://127.0.0.1:55500",
            "csrf-state",
        )
        .unwrap();
        let parsed = Url::parse(&url).unwrap();
        let pairs: BTreeMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("client_id").map(String::as_str), Some("app"));
        assert_eq!(pairs.get("state").map(String::as_str), Some("csrf-state"));
        assert_eq!(
            pairs.get("redirect_uri").map(String::as_str),
            Some("http://127.0.0.1:55500")
        );
        assert_eq!(pairs.get("state").unwrap().matches("old").count(), 0);
    }

    #[test]
    fn csrf_state_comparison_requires_an_exact_match() {
        assert!(constant_time_eq("state-value", "state-value"));
        assert!(!constant_time_eq("state-value", "state-valuE"));
        assert!(!constant_time_eq("state-value", "state-valu"));
        assert!(!constant_time_eq("", "state"));
    }

    #[test]
    fn provider_auth_debug_omits_state_and_authorize_url() {
        let params = ProviderAuthParams {
            authorize_url: "https://auth.example/authorize?state=secret-state".to_string(),
            dwn_endpoint: "https://dwn.example".to_string(),
            state: "secret-state".to_string(),
        };
        let rendered = format!("{params:?}");
        assert!(!rendered.contains("secret-state"));
        assert!(!rendered.contains("https://auth.example/authorize"));
        assert!(rendered.contains("https://dwn.example"));
        assert!(rendered.contains("has_state: true"));

        let result = ProviderAuthResult {
            code: "secret-code".to_string(),
            state: "secret-state".to_string(),
        };
        let rendered = format!("{result:?}");
        assert!(!rendered.contains("secret-code"));
        assert!(!rendered.contains("secret-state"));
        assert!(rendered.contains("has_code: true"));
        assert!(rendered.contains("has_state: true"));
    }

    #[test]
    fn csrf_states_are_nonempty_and_distinct() {
        let first = new_provider_auth_state().unwrap();
        let second = new_provider_auth_state().unwrap();
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }
}

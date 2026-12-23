use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use crate::agent::{
    key_agreement_root_key_id, now_utc, AgentIdentityError, AgentIdentityResult, AgentKeyManager,
    CredentialStore, PortableDid,
};
use dwn_rs_core::interfaces::messages::modules::{Definition, ModuleKeyAgreement, RuleSet};
use serde::{Deserialize, Serialize};
use ssi_jwk::JWK;

pub type SetupFuture<'a, T> = Pin<Box<dyn Future<Output = AgentIdentityResult<T>> + Send + 'a>>;

pub const REGISTRATION_TOKENS_KEY: &str = "enbox:auth:registrationTokens";
const PROVIDER_AUTH_V0: &str = "provider-auth-v0";
const MODULE_PATH_DERIVATION_SCHEME: &str = "modulePath";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationTokenData {
    pub registration_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub token_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
}

impl std::fmt::Debug for RegistrationTokenData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegistrationTokenData")
            .field("expires_at", &self.expires_at)
            .field("token_url", &self.token_url)
            .field("refresh_url", &self.refresh_url)
            .finish_non_exhaustive()
    }
}

impl RegistrationTokenData {
    fn is_expired(&self, now_ms: i64) -> bool {
        self.expires_at
            .is_some_and(|expires_at| expires_at < now_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderAuthConfig {
    pub authorize_url: String,
    pub token_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DwnServerInfo {
    #[serde(default)]
    pub registration_requirements: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_auth: Option<ProviderAuthConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMethod {
    /// The DWN endpoint did not advertise any registration requirement.
    NotRequired,
    /// The DWN endpoint advertised `provider-auth-v0` and the agent provided
    /// a registration token via [`TenantRegistrationClient`].
    ProviderAuthToken,
    /// The DWN endpoint advertised a registration requirement that this
    /// crate does not yet implement (the inherited TypeScript implementation
    /// computes a proof-of-work token; the Rust port is tracked as a
    /// follow-up). [`TenantRegistrationClient::register_tenant`] is invoked
    /// without a token; the server will reject the request unless it
    /// accepts unauthenticated registration.
    Anonymous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantRegistrationRecord {
    pub endpoint: String,
    pub did: String,
    pub method: RegistrationMethod,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantRegistrationRequest {
    pub dwn_endpoints: Vec<String>,
    pub agent_did: String,
    pub connected_did: String,
    #[serde(default)]
    pub persist_tokens: bool,
    #[serde(default)]
    pub registration_tokens: BTreeMap<String, RegistrationTokenData>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantRegistrationResult {
    pub records: Vec<TenantRegistrationRecord>,
    pub registration_tokens: BTreeMap<String, RegistrationTokenData>,
}

/// Host seam for tenant registration against a DWN server (server info, anonymous and token registration, token refresh).
///
/// Dyn-compatible so hosts supply backends at runtime as `Arc<dyn TenantRegistrationClient>`.
pub trait TenantRegistrationClient: Send + Sync + 'static {
    fn server_info<'a>(&'a self, endpoint: &'a str) -> SetupFuture<'a, DwnServerInfo>;

    fn register_tenant<'a>(&'a self, endpoint: &'a str, did: &'a str) -> SetupFuture<'a, ()>;

    fn register_tenant_with_token<'a>(
        &'a self,
        endpoint: &'a str,
        did: &'a str,
        registration_token: &'a str,
    ) -> SetupFuture<'a, ()>;

    fn refresh_registration_token<'a>(
        &'a self,
        refresh_url: &'a str,
        refresh_token: &'a str,
    ) -> SetupFuture<'a, RegistrationTokenData>;

    /// Exchange a provider authorization code for registration credentials.
    fn exchange_auth_code<'a>(
        &'a self,
        _token_url: &'a str,
        _code: &'a str,
        _dwn_endpoint: &'a str,
    ) -> SetupFuture<'a, RegistrationTokenData> {
        Box::pin(async move {
            Err(AgentIdentityError::new(
                "TenantRegistrationUnsupported",
                "provider auth code exchange is not supported by this registration client",
            ))
        })
    }
}

impl<T: ?Sized + TenantRegistrationClient> TenantRegistrationClient for Arc<T> {
    fn server_info<'a>(&'a self, endpoint: &'a str) -> SetupFuture<'a, DwnServerInfo> {
        (**self).server_info(endpoint)
    }

    fn register_tenant<'a>(&'a self, endpoint: &'a str, did: &'a str) -> SetupFuture<'a, ()> {
        (**self).register_tenant(endpoint, did)
    }

    fn register_tenant_with_token<'a>(
        &'a self,
        endpoint: &'a str,
        did: &'a str,
        registration_token: &'a str,
    ) -> SetupFuture<'a, ()> {
        (**self).register_tenant_with_token(endpoint, did, registration_token)
    }

    fn refresh_registration_token<'a>(
        &'a self,
        refresh_url: &'a str,
        refresh_token: &'a str,
    ) -> SetupFuture<'a, RegistrationTokenData> {
        (**self).refresh_registration_token(refresh_url, refresh_token)
    }

    fn exchange_auth_code<'a>(
        &'a self,
        token_url: &'a str,
        code: &'a str,
        dwn_endpoint: &'a str,
    ) -> SetupFuture<'a, RegistrationTokenData> {
        (**self).exchange_auth_code(token_url, code, dwn_endpoint)
    }
}

/// Load persisted registration tokens; undecodable stored JSON falls back to an empty map.
pub async fn load_registration_tokens<S>(
    secret_store: &S,
) -> AgentIdentityResult<BTreeMap<String, RegistrationTokenData>>
where
    S: CredentialStore + ?Sized,
{
    let Some(bytes) = secret_store.get(REGISTRATION_TOKENS_KEY).await? else {
        return Ok(BTreeMap::new());
    };
    Ok(serde_json::from_slice(&bytes).unwrap_or_default())
}

/// Persist registration tokens to the secret store.
pub async fn save_registration_tokens<S>(
    secret_store: &S,
    tokens: &BTreeMap<String, RegistrationTokenData>,
) -> AgentIdentityResult<()>
where
    S: CredentialStore + ?Sized,
{
    let bytes = serde_json::to_vec(tokens)
        .map_err(|err| AgentIdentityError::registration_token_store(err.to_string()))?;
    secret_store.put(REGISTRATION_TOKENS_KEY, bytes, None).await
}

/// Register the agent and connected DIDs against each endpoint, refreshing provider-auth tokens as needed.
pub async fn register_with_dwn_endpoints<C, S>(
    client: &C,
    secret_store: Option<&S>,
    request: TenantRegistrationRequest,
) -> AgentIdentityResult<TenantRegistrationResult>
where
    C: TenantRegistrationClient,
    S: CredentialStore + ?Sized,
{
    let mut tokens = if request.persist_tokens {
        match secret_store {
            Some(secret_store) => load_registration_tokens(secret_store).await?,
            None => BTreeMap::new(),
        }
    } else {
        request.registration_tokens
    };
    let mut records = Vec::new();
    let now_ms = now_utc().timestamp_millis();
    let dids = unique_dids([request.agent_did, request.connected_did]);

    for endpoint in request.dwn_endpoints {
        let server_info = client.server_info(&endpoint).await?;
        if server_info.registration_requirements.is_empty() {
            records.extend(dids.iter().map(|did| TenantRegistrationRecord {
                endpoint: endpoint.clone(),
                did: did.clone(),
                method: RegistrationMethod::NotRequired,
            }));
            continue;
        }

        let has_provider_auth = server_info
            .registration_requirements
            .iter()
            .any(|requirement| requirement == PROVIDER_AUTH_V0)
            && server_info.provider_auth.is_some();
        let token = if has_provider_auth {
            usable_or_refreshed_token(client, &mut tokens, &endpoint, now_ms).await?
        } else {
            None
        };

        for did in &dids {
            if let Some(token) = &token {
                client
                    .register_tenant_with_token(&endpoint, did, &token.registration_token)
                    .await?;
                records.push(TenantRegistrationRecord {
                    endpoint: endpoint.clone(),
                    did: did.clone(),
                    method: RegistrationMethod::ProviderAuthToken,
                });
            } else {
                client.register_tenant(&endpoint, did).await?;
                records.push(TenantRegistrationRecord {
                    endpoint: endpoint.clone(),
                    did: did.clone(),
                    method: RegistrationMethod::Anonymous,
                });
            }
        }
    }

    if request.persist_tokens {
        if let Some(secret_store) = secret_store {
            save_registration_tokens(secret_store, &tokens).await?;
        }
    }

    Ok(TenantRegistrationResult {
        records,
        registration_tokens: tokens,
    })
}

async fn usable_or_refreshed_token<C>(
    client: &C,
    tokens: &mut BTreeMap<String, RegistrationTokenData>,
    endpoint: &str,
    now_ms: i64,
) -> AgentIdentityResult<Option<RegistrationTokenData>>
where
    C: TenantRegistrationClient,
{
    let Some(existing) = tokens.get(endpoint).cloned() else {
        return Ok(None);
    };
    if !existing.is_expired(now_ms) {
        return Ok(Some(existing));
    }
    match (&existing.refresh_url, &existing.refresh_token) {
        (Some(refresh_url), Some(refresh_token)) => {
            let mut refreshed = client
                .refresh_registration_token(refresh_url, refresh_token)
                .await?;
            if refreshed.token_url.is_empty() {
                refreshed.token_url = existing.token_url;
            }
            if refreshed.refresh_url.is_none() {
                refreshed.refresh_url = existing.refresh_url;
            }
            tokens.insert(endpoint.to_string(), refreshed.clone());
            Ok(Some(refreshed))
        }
        _ => Ok(None),
    }
}

fn unique_dids(dids: [String; 2]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    dids.into_iter()
        .filter(|did| seen.insert(did.clone()))
        .collect()
}

/// Host seam for module install/query against a DWN (local engine or remote server).
///
/// Dyn-compatible so hosts supply backends at runtime as `Arc<dyn ModuleEndpoint>`.
pub trait ModuleEndpoint: Send + Sync + 'static {
    fn query_module<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
    ) -> SetupFuture<'a, Option<Definition>>;

    fn configure_module<'a>(
        &'a self,
        tenant: &'a str,
        definition: Definition,
    ) -> SetupFuture<'a, ()>;
}

impl<T: ?Sized + ModuleEndpoint> ModuleEndpoint for Arc<T> {
    fn query_module<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
    ) -> SetupFuture<'a, Option<Definition>> {
        (**self).query_module(tenant, module)
    }

    fn configure_module<'a>(
        &'a self,
        tenant: &'a str,
        definition: Definition,
    ) -> SetupFuture<'a, ()> {
        (**self).configure_module(tenant, definition)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleInstallResult {
    pub module: String,
    pub installed: bool,
    pub encryption_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreFlowStep {
    AgentDidSync,
    ModuleInstall,
    ModulePush,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreFlowResult {
    pub steps: Vec<RestoreFlowStep>,
    pub local_installs: Vec<ModuleInstallResult>,
    pub remote_pushes: Vec<ModuleInstallResult>,
}

/// Install a module locally when the endpoint does not already serve it.
pub async fn install_module_if_needed<E, K>(
    endpoint: &E,
    key_manager: &K,
    tenant_did: &PortableDid,
    definition: Definition,
) -> AgentIdentityResult<ModuleInstallResult>
where
    E: ModuleEndpoint,
    K: AgentKeyManager,
{
    let installed = endpoint
        .query_module(&tenant_did.uri, &definition.module)
        .await?;
    let requires_key_agreement = definition.requires_key_agreement();
    if let Some(installed) = installed {
        return Ok(ModuleInstallResult {
            module: definition.module,
            installed: false,
            encryption_active: requires_key_agreement && installed.has_encryption(),
        });
    }

    let encryption_active = requires_key_agreement;
    let definition = if requires_key_agreement {
        inject_module_encryption(&definition, key_manager, tenant_did).await?
    } else {
        definition
    };
    let module = definition.module.clone();
    endpoint
        .configure_module(&tenant_did.uri, definition)
        .await?;
    Ok(ModuleInstallResult {
        module,
        installed: true,
        encryption_active,
    })
}

/// Push a module to a remote endpoint when it does not already serve it.
pub async fn push_module_if_needed<E, K>(
    endpoint: &E,
    key_manager: &K,
    tenant_did: &PortableDid,
    definition: Definition,
) -> AgentIdentityResult<ModuleInstallResult>
where
    E: ModuleEndpoint,
    K: AgentKeyManager,
{
    install_module_if_needed(endpoint, key_manager, tenant_did, definition).await
}

/// Replay local installs then remote pushes for a recovered agent.
///
/// Portable identities are out of scope; callers restore them separately.
pub async fn run_restore_flow<L, R, K>(
    local: &L,
    remote: &R,
    key_manager: &K,
    agent_did: &PortableDid,
    module_definitions: Vec<Definition>,
) -> AgentIdentityResult<RestoreFlowResult>
where
    L: ModuleEndpoint,
    R: ModuleEndpoint,
    K: AgentKeyManager,
{
    let mut result = RestoreFlowResult::default();
    result.steps.push(RestoreFlowStep::AgentDidSync);
    result.steps.push(RestoreFlowStep::ModuleInstall);
    for definition in module_definitions.clone() {
        result
            .local_installs
            .push(install_module_if_needed(local, key_manager, agent_did, definition).await?);
    }
    result.steps.push(RestoreFlowStep::ModulePush);
    for definition in module_definitions {
        result
            .remote_pushes
            .push(push_module_if_needed(remote, key_manager, agent_did, definition).await?);
    }
    Ok(result)
}

/// Return a copy of the module definition with per-path key-agreement encryption injected.
///
/// Pure: touches no DWN endpoint.
pub async fn inject_module_encryption<K>(
    definition: &Definition,
    key_manager: &K,
    tenant_did: &PortableDid,
) -> AgentIdentityResult<Definition>
where
    K: AgentKeyManager + ?Sized,
{
    let mut clone = definition.clone();
    let root_key_id = key_agreement_root_key_id(
        tenant_did,
        AgentIdentityError::module_agreement,
        AgentIdentityError::module_x25519,
    )?;
    let root_key_jwk = key_manager
        .derive_public_jwk(
            &root_key_id,
            vec![
                MODULE_PATH_DERIVATION_SCHEME.to_string(),
                clone.module.clone(),
            ],
        )
        .await?;
    clone.key_agreement = Some(ModuleKeyAgreement {
        public_key_jwk: root_key_jwk,
    });
    let mut paths = Vec::new();
    for (root, rule_set) in &clone.structure {
        collect_module_paths(rule_set, vec![root.clone()], &mut paths);
    }
    for relative_path in paths {
        let mut derivation_path = vec![
            MODULE_PATH_DERIVATION_SCHEME.to_string(),
            clone.module.clone(),
        ];
        derivation_path.extend(relative_path.clone());
        let public_key_jwk = key_manager
            .derive_public_jwk(&root_key_id, derivation_path)
            .await?;
        set_path_encryption(&mut clone, &relative_path, public_key_jwk)?;
    }
    Ok(clone)
}

fn collect_module_paths(
    rule_set: &RuleSet,
    current_path: Vec<String>,
    paths: &mut Vec<Vec<String>>,
) {
    if rule_set.reference.is_none() {
        paths.push(current_path.clone());
    }
    for (child_name, child_rule_set) in &rule_set.rules {
        let mut child_path = current_path.clone();
        child_path.push(child_name.clone());
        collect_module_paths(child_rule_set, child_path, paths);
    }
}

fn set_path_encryption(
    definition: &mut Definition,
    relative_path: &[String],
    public_key_jwk: JWK,
) -> AgentIdentityResult<()> {
    let Some((root, rest)) = relative_path.split_first() else {
        return Err(AgentIdentityError::module_path(
            "module path must not be empty",
        ));
    };
    let mut rule_set = definition.structure.get_mut(root).ok_or_else(|| {
        AgentIdentityError::module_path(format!(
            "module path {} was not found",
            relative_path.join("/")
        ))
    })?;
    for segment in rest {
        rule_set = rule_set.rules.get_mut(segment).ok_or_else(|| {
            AgentIdentityError::module_path(format!(
                "module path {} was not found",
                relative_path.join("/")
            ))
        })?;
    }
    rule_set.key_agreement = Some(ModuleKeyAgreement {
        public_key_jwk: public_key_jwk.to_public(),
    });
    Ok(())
}

/// In-memory `ModuleEndpoint` for development, tests, and the wallet
/// recovery reference flow. Holds module definitions per `(tenant,
/// module)`. **Not durable.** Production setups will use a real DWN
/// (local or remote) as the endpoint.
#[derive(Clone, Default)]
pub struct MemoryModuleEndpoint {
    modules: Arc<RwLock<BTreeMap<(String, String), Definition>>>,
}

impl MemoryModuleEndpoint {
    pub fn module(&self, tenant: &str, module: &str) -> AgentIdentityResult<Option<Definition>> {
        Ok(self
            .modules
            .read()
            .map_err(AgentIdentityError::lock_poisoned)?
            .get(&(tenant.to_string(), module.to_string()))
            .cloned())
    }
}

impl ModuleEndpoint for MemoryModuleEndpoint {
    fn query_module<'a>(
        &'a self,
        tenant: &'a str,
        module: &'a str,
    ) -> SetupFuture<'a, Option<Definition>> {
        Box::pin(async move {
            Ok(self
                .modules
                .read()
                .map_err(AgentIdentityError::lock_poisoned)?
                .get(&(tenant.to_string(), module.to_string()))
                .cloned())
        })
    }

    fn configure_module<'a>(
        &'a self,
        tenant: &'a str,
        definition: Definition,
    ) -> SetupFuture<'a, ()> {
        Box::pin(async move {
            self.modules
                .write()
                .map_err(AgentIdentityError::lock_poisoned)?
                .insert((tenant.to_string(), definition.module.clone()), definition);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{
        jwk_curve, AgentIdentityInitializeRequest, AgentIdentityService,
        DeterministicDidJwkProvider, MemoryKeyManager, MemoryPortableDidStore, MemorySecretStore,
    };
    use chrono::Utc;
    use dwn_rs_core::interfaces::messages::modules::{Type, Who};
    use serde_json::Value as JsonValue;

    #[tokio::test]
    async fn registration_refreshes_provider_token_and_persists_to_secret_store() {
        let client = MockRegistrationClient::default();
        client.set_server_info(
            "https://dwn.example",
            DwnServerInfo {
                registration_requirements: vec![PROVIDER_AUTH_V0.to_string()],
                provider_auth: Some(ProviderAuthConfig {
                    authorize_url: "https://auth.example/authorize".to_string(),
                    token_url: "https://auth.example/token".to_string(),
                    refresh_url: Some("https://auth.example/refresh".to_string()),
                }),
            },
        );
        client.set_refresh_token(RegistrationTokenData {
            registration_token: "fresh-token".to_string(),
            refresh_token: Some("new-refresh".to_string()),
            expires_at: Some(Utc::now().timestamp_millis() + 60_000),
            token_url: String::new(),
            refresh_url: None,
        });
        let raw_store = Arc::new(MemorySecretStore::default());
        let vault = Arc::new(crate::agent::test_support::offline_vault(
            raw_store.clone(),
            Arc::new(DeterministicDidJwkProvider::default()),
            1,
        ));
        vault
            .initialize("test-password", Some(crate::agent::RECOVERY_PHRASE), vec![])
            .await
            .unwrap();
        let secret_store = crate::agent::VaultBackedSecretStore::new(vault, raw_store.clone());
        save_registration_tokens(
            &secret_store,
            &BTreeMap::from([(
                "https://dwn.example".to_string(),
                RegistrationTokenData {
                    registration_token: "expired-token".to_string(),
                    refresh_token: Some("old-refresh".to_string()),
                    expires_at: Some(1),
                    token_url: "https://auth.example/token".to_string(),
                    refresh_url: Some("https://auth.example/refresh".to_string()),
                },
            )]),
        )
        .await
        .unwrap();

        let result = register_with_dwn_endpoints(
            &client,
            Some(&secret_store),
            TenantRegistrationRequest {
                dwn_endpoints: vec!["https://dwn.example".to_string()],
                agent_did: "did:example:agent".to_string(),
                connected_did: "did:example:owner".to_string(),
                persist_tokens: true,
                registration_tokens: BTreeMap::new(),
            },
        )
        .await
        .unwrap();

        assert_eq!(result.records.len(), 2);
        assert!(result
            .records
            .iter()
            .all(|record| record.method == RegistrationMethod::ProviderAuthToken));
        assert_eq!(
            client.registered_with_tokens(),
            vec![
                (
                    "https://dwn.example".to_string(),
                    "did:example:agent".to_string(),
                    "fresh-token".to_string()
                ),
                (
                    "https://dwn.example".to_string(),
                    "did:example:owner".to_string(),
                    "fresh-token".to_string()
                ),
            ]
        );
        use crate::agent::SecretStore;
        let bytes = raw_store
            .get(REGISTRATION_TOKENS_KEY)
            .await
            .unwrap()
            .unwrap();
        let envelope: JsonValue = serde_json::from_slice(&bytes).unwrap();
        assert!(envelope["jwe"].is_string());
        assert!(!String::from_utf8(bytes).unwrap().contains("fresh-token"));
        let saved = load_registration_tokens(&secret_store).await.unwrap();
        assert_eq!(
            saved["https://dwn.example"].registration_token,
            "fresh-token"
        );
    }

    #[tokio::test]
    async fn module_install_injects_encryption_keys_and_pushes_remote() {
        let (agent_did, key_manager) = agent_did_with_keys().await;
        let local = MemoryModuleEndpoint::default();
        let remote = MemoryModuleEndpoint::default();
        let definition = encrypted_module();

        let result = run_restore_flow(
            &local,
            &remote,
            &key_manager,
            &agent_did,
            vec![definition.clone()],
        )
        .await
        .unwrap();

        assert_eq!(
            result.steps,
            vec![
                RestoreFlowStep::AgentDidSync,
                RestoreFlowStep::ModuleInstall,
                RestoreFlowStep::ModulePush,
            ]
        );
        assert!(result.local_installs[0].installed);
        assert!(result.remote_pushes[0].installed);
        let installed = local
            .module(&agent_did.uri, &definition.module)
            .unwrap()
            .expect("installed module");
        assert!(installed.key_agreement.is_some());
        let rule = installed.structure.get("note").unwrap();
        let key_agreement = rule.key_agreement.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(&key_agreement.public_key_jwk).unwrap()["crv"],
            JsonValue::String("X25519".to_string())
        );
        assert!(remote
            .module(&agent_did.uri, &definition.module)
            .unwrap()
            .is_some());
    }

    // Covers: DWN-PROTO-005
    #[tokio::test]
    async fn inject_clones_input_injects_root_key_and_skips_ref_nodes() {
        let (agent_did, key_manager) = agent_did_with_keys().await;
        let definition = composed_notes_definition();
        let snapshot = definition.clone();

        let augmented = inject_module_encryption(&definition, &key_manager, &agent_did)
            .await
            .unwrap();
        assert_eq!(definition, snapshot);

        let root_key_id = key_agreement_root_key_id(
            &agent_did,
            AgentIdentityError::module_agreement,
            AgentIdentityError::module_x25519,
        )
        .unwrap();
        let expected_root = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec![
                    MODULE_PATH_DERIVATION_SCHEME.to_string(),
                    definition.module.clone(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            augmented.key_agreement.unwrap().public_key_jwk,
            expected_root
        );

        let post = augmented.structure.get("post").unwrap();
        assert!(post.key_agreement.is_none());
        let expected_child = key_manager
            .derive_public_jwk(
                &root_key_id,
                vec![
                    MODULE_PATH_DERIVATION_SCHEME.to_string(),
                    definition.module.clone(),
                    "post".to_string(),
                    "comment".to_string(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            post.rules
                .get("comment")
                .unwrap()
                .key_agreement
                .clone()
                .unwrap()
                .public_key_jwk,
            expected_child
        );
    }

    #[tokio::test]
    async fn plaintext_role_module_install_gains_owner_keys() {
        // Covers: ENBOX-ENC-002
        let (agent_did, key_manager) = agent_did_with_keys().await;
        let endpoint = MemoryModuleEndpoint::default();
        let mut definition = encrypted_module();
        definition
            .types
            .get_mut("note")
            .unwrap()
            .encryption_required = None;
        definition.structure.get_mut("note").unwrap().role = Some(true);

        let result = install_module_if_needed(&endpoint, &key_manager, &agent_did, definition)
            .await
            .unwrap();
        assert!(result.installed);
        assert!(result.encryption_active);
        let installed = endpoint
            .module(&agent_did.uri, "https://module.example/notes")
            .unwrap()
            .expect("installed module");
        assert!(installed.key_agreement.is_some());
        assert!(installed
            .structure
            .get("note")
            .unwrap()
            .key_agreement
            .is_some());
    }

    #[tokio::test]
    async fn encrypted_module_install_fails_without_x25519_key_agreement() {
        let (mut agent_did, key_manager) = agent_did_with_keys().await;
        agent_did
            .document
            .verification_relationships
            .key_agreement
            .clear();
        if let Some(private_keys) = &mut agent_did.private_keys {
            private_keys.retain(|jwk| jwk_curve(jwk) != Some("X25519"));
        }
        let endpoint = MemoryModuleEndpoint::default();

        let error =
            install_module_if_needed(&endpoint, &key_manager, &agent_did, encrypted_module())
                .await
                .unwrap_err();

        assert_eq!(error.code(), "ModuleInstallMissingKeyAgreement");
    }

    #[derive(Clone, Default)]
    struct MockRegistrationClient {
        state: Arc<RwLock<MockRegistrationState>>,
    }

    #[derive(Default)]
    struct MockRegistrationState {
        server_info: BTreeMap<String, DwnServerInfo>,
        refresh_token: Option<RegistrationTokenData>,
        registered_pow: Vec<(String, String)>,
        registered_tokens: Vec<(String, String, String)>,
    }

    impl MockRegistrationClient {
        fn set_server_info(&self, endpoint: &str, server_info: DwnServerInfo) {
            self.state
                .write()
                .unwrap()
                .server_info
                .insert(endpoint.to_string(), server_info);
        }

        fn set_refresh_token(&self, token: RegistrationTokenData) {
            self.state.write().unwrap().refresh_token = Some(token);
        }

        fn registered_with_tokens(&self) -> Vec<(String, String, String)> {
            self.state.read().unwrap().registered_tokens.clone()
        }
    }

    impl TenantRegistrationClient for MockRegistrationClient {
        fn server_info<'a>(&'a self, endpoint: &'a str) -> SetupFuture<'a, DwnServerInfo> {
            Box::pin(async move {
                Ok(self
                    .state
                    .read()
                    .unwrap()
                    .server_info
                    .get(endpoint)
                    .cloned()
                    .unwrap_or_default())
            })
        }

        fn register_tenant<'a>(&'a self, endpoint: &'a str, did: &'a str) -> SetupFuture<'a, ()> {
            Box::pin(async move {
                self.state
                    .write()
                    .unwrap()
                    .registered_pow
                    .push((endpoint.to_string(), did.to_string()));
                Ok(())
            })
        }

        fn register_tenant_with_token<'a>(
            &'a self,
            endpoint: &'a str,
            did: &'a str,
            registration_token: &'a str,
        ) -> SetupFuture<'a, ()> {
            Box::pin(async move {
                self.state.write().unwrap().registered_tokens.push((
                    endpoint.to_string(),
                    did.to_string(),
                    registration_token.to_string(),
                ));
                Ok(())
            })
        }

        fn refresh_registration_token<'a>(
            &'a self,
            _refresh_url: &'a str,
            _refresh_token: &'a str,
        ) -> SetupFuture<'a, RegistrationTokenData> {
            Box::pin(async move {
                self.state
                    .read()
                    .unwrap()
                    .refresh_token
                    .clone()
                    .ok_or_else(|| {
                        AgentIdentityError::new(
                            "RegistrationRefreshFailed",
                            "missing refresh token",
                        )
                    })
            })
        }
    }

    async fn agent_did_with_keys() -> (PortableDid, MemoryKeyManager) {
        let key_manager = MemoryKeyManager::default();
        let service = AgentIdentityService::new(
            DeterministicDidJwkProvider::default(),
            key_manager.clone(),
            MemoryPortableDidStore::default(),
        );
        let initialization = service
            .derive_from_recovery(AgentIdentityInitializeRequest {
                recovery_phrase: Some(
                    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
                        .to_string(),
                ),
                dwn_endpoints: Vec::new(),
            })
            .await
            .unwrap();
        (initialization.portable_did, key_manager)
    }

    fn composed_notes_definition() -> Definition {
        Definition {
            module: "https://module.example/composed-notes".to_string(),
            published: true,
            uses: Some(BTreeMap::from([(
                "blog".to_string(),
                "https://module.example/blog".to_string(),
            )])),
            key_agreement: None,
            types: BTreeMap::from([(
                "comment".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["text/plain".to_string()]),
                    encryption_required: Some(true),
                },
            )]),
            structure: BTreeMap::from([(
                "post".to_string(),
                RuleSet {
                    reference: Some("blog:post".to_string()),
                    rules: BTreeMap::from([("comment".to_string(), RuleSet::default())]),
                    ..Default::default()
                },
            )]),
        }
    }

    fn encrypted_module() -> Definition {
        Definition {
            module: "https://module.example/notes".to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: BTreeMap::from([(
                "note".to_string(),
                Type {
                    schema: None,
                    data_formats: Some(vec!["text/plain".to_string()]),
                    encryption_required: Some(true),
                },
            )]),
            structure: BTreeMap::from([(
                "note".to_string(),
                RuleSet {
                    actions: vec![dwn_rs_core::interfaces::messages::modules::Action::Who(
                        dwn_rs_core::interfaces::messages::modules::ActionWho {
                            who: Who::Anyone,
                            of: None,
                            can: vec![dwn_rs_core::interfaces::messages::modules::Can::Create],
                        },
                    )],
                    ..Default::default()
                },
            )]),
        }
    }
}

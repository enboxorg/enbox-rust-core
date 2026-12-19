use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::agent::{
    now_utc, AgentIdentityError, AgentIdentityResult, AgentKeyManager, DidProvider, PortableDid,
};
use dwn_rs_core::interfaces::messages::modules::Definition;
use dwn_rs_core::permissions::PermissionScope;

pub const SESSION_REVOCATIONS_KEY: &str = "enbox:auth:sessionRevocations";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectPermissionRequest {
    pub module_definition: Definition,
    pub permission_scopes: Vec<PermissionScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionRequestRecord {
    pub id: String,
    pub requester: String,
    pub delegated: bool,
    pub scope: PermissionScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegateGrant {
    pub id: String,
    pub grantor: String,
    pub grantee: String,
    pub date_granted: DateTime<Utc>,
    pub date_expires: DateTime<Utc>,
    pub delegated: bool,
    pub scope: PermissionScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRevocation {
    pub grant_id: String,
    pub revocation_grant_id: String,
    pub grantor: String,
    pub grantee: String,
    pub date_revoked: DateTime<Utc>,
}

/// Build a permission request record for UI approval.
pub fn create_permission_request(
    requester: impl Into<String>,
    scope: PermissionScope,
    delegated: bool,
    description: Option<String>,
) -> PermissionRequestRecord {
    PermissionRequestRecord {
        id: Ulid::generate().to_string(),
        requester: requester.into(),
        delegated,
        scope,
        description,
    }
}

/// Mint a delegate grant after the user approves a permission request.
pub fn create_delegate_grant(
    grantor: impl Into<String>,
    grantee: impl Into<String>,
    scope: PermissionScope,
    date_expires: DateTime<Utc>,
    description: Option<String>,
) -> DelegateGrant {
    DelegateGrant {
        id: Ulid::generate().to_string(),
        grantor: grantor.into(),
        grantee: grantee.into(),
        date_granted: now_utc(),
        date_expires,
        delegated: true,
        scope,
        description,
    }
}

/// Build a revocation record for an existing delegate grant.
pub fn create_grant_revocation(
    grant: &DelegateGrant,
    revocation_grant_id: impl Into<String>,
) -> GrantRevocation {
    GrantRevocation {
        grant_id: grant.id.clone(),
        revocation_grant_id: revocation_grant_id.into(),
        grantor: grant.grantor.clone(),
        grantee: grant.grantee.clone(),
        date_revoked: now_utc(),
    }
}

pub async fn import_delegate_did<D, K>(
    did_provider: &D,
    key_manager: &K,
    portable_did: PortableDid,
) -> AgentIdentityResult<PortableDid>
where
    D: DidProvider,
    K: AgentKeyManager,
{
    let imported = did_provider.import_did(portable_did).await?;
    for private_jwk in imported.private_keys.iter().flatten() {
        key_manager.import_private_jwk(private_jwk.clone()).await?;
    }
    Ok(imported)
}

#[derive(Clone, Default)]
pub struct DelegateSessionCache {
    state: Arc<RwLock<DelegateSessionState>>,
}

#[derive(Default)]
struct DelegateSessionState {
    grants: BTreeMap<String, DelegateGrant>,
    revocations: Vec<GrantRevocation>,
}

impl DelegateSessionCache {
    pub fn insert_grant(&self, grant: DelegateGrant) -> AgentIdentityResult<()> {
        self.state
            .write()
            .map_err(AgentIdentityError::lock_poisoned)?
            .grants
            .insert(grant.id.clone(), grant);
        Ok(())
    }

    pub fn revoke_grant(
        &self,
        grant_id: &str,
        revocation_grant_id: &str,
    ) -> AgentIdentityResult<bool> {
        let mut state = self
            .state
            .write()
            .map_err(AgentIdentityError::lock_poisoned)?;
        let Some(grant) = state.grants.remove(grant_id) else {
            return Ok(false);
        };
        state
            .revocations
            .push(create_grant_revocation(&grant, revocation_grant_id));
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::agent::{
        AgentIdentityInitializeRequest, AgentIdentityService, DeterministicDidJwkProvider,
        MemoryKeyManager, MemoryPortableDidStore,
    };
    use dwn_rs_core::permissions::{ModulePath, RecordsMethod, RecordsScope, RecordsSelector};

    #[test]
    fn revocation_removes_the_grant() {
        let cache = DelegateSessionCache::default();
        let grant = create_delegate_grant(
            "did:example:owner",
            "did:example:delegate",
            records_scope("Read", None),
            Utc::now() + Duration::days(1),
            None,
        );
        cache.insert_grant(grant.clone()).unwrap();

        assert!(cache.revoke_grant(&grant.id, "revocation-grant").unwrap());

        assert!(!cache.revoke_grant(&grant.id, "revocation-grant").unwrap());
    }

    #[tokio::test]
    async fn delegate_did_import_imports_private_keys_into_key_manager() {
        let (delegate_did, _) = owner_did_with_keys().await;
        let provider = DeterministicDidJwkProvider::default();
        let key_manager = MemoryKeyManager::default();

        let imported = import_delegate_did(&provider, &key_manager, delegate_did)
            .await
            .unwrap();

        for private_jwk in imported.private_keys.unwrap_or_default() {
            let key_uri = private_jwk.key_id.unwrap();
            assert!(key_manager
                .export_private_jwk(&key_uri)
                .await
                .unwrap()
                .is_some());
        }
    }

    async fn owner_did_with_keys() -> (PortableDid, MemoryKeyManager) {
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

    fn records_scope(method: &str, module_path: Option<&str>) -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            method: match method {
                "Read" => RecordsMethod::Read,
                "Write" => RecordsMethod::Write,
                "Delete" => RecordsMethod::Delete,
                _ => panic!("unsupported Records permission method in test: {method}"),
            },
            module: "https://module.example/notes".to_string(),
            selector: module_path
                .map(|path| RecordsSelector::ModulePath(ModulePath(path.to_string()))),
        })
    }
}

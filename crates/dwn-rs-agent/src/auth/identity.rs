//! Local identity discovery over the DWN-backed identity, DID, and key stores.

use std::sync::Arc;

use ssi_jwk::JWK;

use crate::agent::{
    ed25519_private_to_x25519_jwk, jwk_curve, verification_method_jwk, IdentityMetadata,
    PortableDid, PortableIdentity,
};
use crate::stores::{AgentDataStore, StoreError, KEY_URI_PREFIX_JWK};

use super::session_state::PersistedSession;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityDiscoveryError {
    #[error("AuthIdentityNotFound: {did}")]
    NotFound { did: String },
    #[error("AuthIdentityStoreFailed: {detail}")]
    Store { detail: String },
}

impl IdentityDiscoveryError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "AuthIdentityNotFound",
            Self::Store { .. } => "AuthIdentityStoreFailed",
        }
    }
}

impl From<StoreError> for IdentityDiscoveryError {
    fn from(error: StoreError) -> Self {
        Self::Store {
            detail: error.to_string(),
        }
    }
}

/// Resolved session identity DIDs from stored identity metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentityDids {
    pub connected_did: String,
    pub delegate_did: Option<String>,
}

/// Derives the connected and delegate DIDs for one stored identity.
///
/// A local identity is its own connected DID; a wallet-connected identity keeps
/// the wallet's DID as connected and its local DID as the delegate.
pub fn resolve_identity_dids(identity: &IdentityMetadata) -> ResolvedIdentityDids {
    match &identity.connected_did {
        Some(connected_did) => ResolvedIdentityDids {
            connected_did: connected_did.clone(),
            delegate_did: Some(identity.uri.clone()),
        },
        None => ResolvedIdentityDids {
            connected_did: identity.uri.clone(),
            delegate_did: None,
        },
    }
}

/// Picks the identity matching the persisted session, falling back to the first.
pub fn select_identity<'a>(
    identities: &'a [IdentityMetadata],
    persisted: Option<&PersistedSession>,
) -> Option<&'a IdentityMetadata> {
    if let Some(persisted) = persisted {
        let saved_did = persisted
            .delegate_did
            .as_deref()
            .unwrap_or(persisted.connected_did.as_str());
        if let Some(identity) = identities.iter().find(|identity| identity.uri == saved_did) {
            return Some(identity);
        }
    }
    identities.first()
}

/// Identity discovery and lifecycle helpers over the agent stores.
pub struct IdentityDiscovery {
    identities: Arc<dyn AgentDataStore<IdentityMetadata>>,
    dids: Arc<dyn AgentDataStore<PortableDid>>,
    keys: Arc<dyn AgentDataStore<JWK>>,
}

impl IdentityDiscovery {
    pub fn new(
        identities: Arc<dyn AgentDataStore<IdentityMetadata>>,
        dids: Arc<dyn AgentDataStore<PortableDid>>,
        keys: Arc<dyn AgentDataStore<JWK>>,
    ) -> Self {
        Self {
            identities,
            dids,
            keys,
        }
    }

    /// Lists stored identities for the tenant.
    pub async fn list(
        &self,
        tenant: &str,
    ) -> Result<Vec<IdentityMetadata>, IdentityDiscoveryError> {
        Ok(self.identities.list(Some(tenant)).await?)
    }

    /// Returns one stored identity, if present.
    pub async fn get(
        &self,
        tenant: &str,
        did_uri: &str,
    ) -> Result<Option<IdentityMetadata>, IdentityDiscoveryError> {
        Ok(self.identities.get(Some(tenant), did_uri, false).await?)
    }

    /// Exports one identity as a [`PortableIdentity`].
    pub async fn export(
        &self,
        tenant: &str,
        did_uri: &str,
    ) -> Result<PortableIdentity, IdentityDiscoveryError> {
        let metadata =
            self.get(tenant, did_uri)
                .await?
                .ok_or_else(|| IdentityDiscoveryError::NotFound {
                    did: did_uri.to_string(),
                })?;
        let mut portable_did = self
            .dids
            .get(Some(tenant), did_uri, false)
            .await?
            .ok_or_else(|| IdentityDiscoveryError::NotFound {
                did: did_uri.to_string(),
            })?;
        portable_did.private_keys = None;
        Ok(PortableIdentity {
            portable_did,
            metadata,
        })
    }

    /// Deletes an identity's referenced keys, portable DID, and metadata record.
    pub async fn delete(&self, tenant: &str, did_uri: &str) -> Result<(), IdentityDiscoveryError> {
        if self.get(tenant, did_uri).await?.is_none() {
            return Err(IdentityDiscoveryError::NotFound {
                did: did_uri.to_string(),
            });
        }
        if let Some(portable_did) = self.dids.get(Some(tenant), did_uri, false).await? {
            let mut derived_x25519_key_ids = Vec::new();
            for method in &portable_did.document.verification_method {
                let Some(jwk) = verification_method_jwk(method) else {
                    continue;
                };
                let Ok(thumbprint) = jwk.thumbprint() else {
                    continue;
                };
                let key_id = format!("{KEY_URI_PREFIX_JWK}{thumbprint}");
                if jwk_curve(&jwk) == Some("Ed25519") {
                    if let Some(private_key) =
                        self.keys.get(Some(tenant), &key_id, false).await?
                    {
                        if let Ok(derived) = ed25519_private_to_x25519_jwk(&private_key) {
                            if let Ok(derived_thumbprint) = derived.thumbprint() {
                                derived_x25519_key_ids
                                    .push(format!("{KEY_URI_PREFIX_JWK}{derived_thumbprint}"));
                            }
                        }
                    }
                }
                self.keys.delete(Some(tenant), &key_id).await?;
            }
            for key_id in derived_x25519_key_ids {
                self.keys.delete(Some(tenant), &key_id).await?;
            }
            self.dids.delete(Some(tenant), did_uri).await?;
        }
        self.identities.delete(Some(tenant), did_uri).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::DidMetadata;
    use crate::stores::{
        InMemoryDidStore, InMemoryIdentityStore, InMemoryKeyStore, SetOptions, StoreError,
        StoreFuture,
    };
    use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
    use serde_json::json;

    const TENANT: &str = "did:example:owner";

    fn identity(uri: &str, name: &str, connected_did: Option<&str>) -> IdentityMetadata {
        IdentityMetadata {
            name: name.to_string(),
            tenant: TENANT.to_string(),
            uri: uri.to_string(),
            connected_did: connected_did.map(str::to_string),
        }
    }

    fn public_jwk(seed: u8) -> JWK {
        let x = base64url.encode([seed; 32]);
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
        }))
        .unwrap()
    }

    fn private_jwk(seed: u8) -> JWK {
        let x = base64url.encode([seed; 32]);
        let d = base64url.encode([seed.wrapping_add(1); 32]);
        serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
            "d": d,
        }))
        .unwrap()
    }

    fn portable_did(uri: &str, seed: u8) -> (PortableDid, JWK) {
        let public = public_jwk(seed);
        let document = json!({
            "id": uri,
            "verificationMethod": [{
                "id": format!("{uri}#0"),
                "type": "JsonWebKey2020",
                "controller": uri,
                "publicKeyJwk": serde_json::to_value(&public).unwrap(),
            }],
        });
        let portable = PortableDid {
            uri: uri.to_string(),
            document: serde_json::from_value(document).unwrap(),
            metadata: DidMetadata::default(),
            private_keys: None,
        };
        (portable, private_jwk(seed))
    }

    struct Fixture {
        discovery: IdentityDiscovery,
        identities: Arc<InMemoryIdentityStore>,
        dids: Arc<InMemoryDidStore>,
        keys: Arc<InMemoryKeyStore>,
    }

    impl Fixture {
        fn new() -> Self {
            let identities = Arc::new(InMemoryIdentityStore::default());
            let dids = Arc::new(InMemoryDidStore::default());
            let keys = Arc::new(InMemoryKeyStore::default());
            let discovery = IdentityDiscovery::new(identities.clone(), dids.clone(), keys.clone());
            Self {
                discovery,
                identities,
                dids,
                keys,
            }
        }

        async fn store_identity(&self, metadata: IdentityMetadata, seed: u8) -> JWK {
            let uri = metadata.uri.clone();
            let (portable, key) = portable_did(&uri, seed);
            let key_id = format!("{KEY_URI_PREFIX_JWK}{}", key.thumbprint().unwrap());
            self.keys
                .set(Some(TENANT), &key_id, key.clone(), SetOptions::default())
                .await
                .unwrap();
            self.dids
                .set(Some(TENANT), &uri, portable, SetOptions::default())
                .await
                .unwrap();
            self.identities
                .set(Some(TENANT), &uri, metadata, SetOptions::default())
                .await
                .unwrap();
            let mut stored = key;
            stored.key_id = Some(key_id);
            stored
        }
    }

    #[test]
    fn resolves_local_and_wallet_connected_dids() {
        let local = identity("did:example:local", "Local", None);
        assert_eq!(
            resolve_identity_dids(&local),
            ResolvedIdentityDids {
                connected_did: "did:example:local".to_string(),
                delegate_did: None,
            }
        );
        let delegated = identity(
            "did:example:delegate",
            "Delegate",
            Some("did:example:owner"),
        );
        assert_eq!(
            resolve_identity_dids(&delegated),
            ResolvedIdentityDids {
                connected_did: "did:example:owner".to_string(),
                delegate_did: Some("did:example:delegate".to_string()),
            }
        );
    }

    #[test]
    fn selects_the_persisted_identity_else_first() {
        let identities = vec![
            identity("did:example:first", "First", None),
            identity(
                "did:example:delegate",
                "Delegate",
                Some("did:example:owner"),
            ),
        ];
        assert_eq!(select_identity(&[], None), None);
        assert_eq!(
            select_identity(&identities, None).unwrap().uri,
            "did:example:first"
        );
        let persisted = PersistedSession {
            connected_did: "did:example:owner".to_string(),
            delegate_did: Some("did:example:delegate".to_string()),
            revocations: Vec::new(),
        };
        assert_eq!(
            select_identity(&identities, Some(&persisted)).unwrap().uri,
            "did:example:delegate"
        );
        let persisted = PersistedSession {
            connected_did: "did:example:first".to_string(),
            delegate_did: None,
            revocations: Vec::new(),
        };
        assert_eq!(
            select_identity(&identities, Some(&persisted)).unwrap().uri,
            "did:example:first"
        );
        let unmatched = PersistedSession {
            connected_did: "did:example:missing".to_string(),
            delegate_did: None,
            revocations: Vec::new(),
        };
        assert_eq!(
            select_identity(&identities, Some(&unmatched)).unwrap().uri,
            "did:example:first"
        );
    }

    struct LeakyDidStore {
        inner: InMemoryDidStore,
        leaked: PortableDid,
    }

    impl AgentDataStore<PortableDid> for LeakyDidStore {
        fn set<'a>(
            &'a self,
            tenant: Option<&'a str>,
            id: &'a str,
            data: PortableDid,
            options: SetOptions,
        ) -> StoreFuture<'a, Result<(), StoreError>> {
            self.inner.set(tenant, id, data, options)
        }

        fn get<'a>(
            &'a self,
            _tenant: Option<&'a str>,
            _id: &'a str,
            _use_cache: bool,
        ) -> StoreFuture<'a, Result<Option<PortableDid>, StoreError>> {
            Box::pin(async move { Ok(Some(self.leaked.clone())) })
        }

        fn list<'a>(
            &'a self,
            tenant: Option<&'a str>,
        ) -> StoreFuture<'a, Result<Vec<PortableDid>, StoreError>> {
            self.inner.list(tenant)
        }

        fn delete<'a>(
            &'a self,
            tenant: Option<&'a str>,
            id: &'a str,
        ) -> StoreFuture<'a, Result<bool, StoreError>> {
            self.inner.delete(tenant, id)
        }

        fn clear_caches(&self) {
            self.inner.clear_caches();
        }
    }

    #[tokio::test]
    async fn export_strips_private_keys_even_from_a_leaky_did_store() {
        let identities = Arc::new(InMemoryIdentityStore::default());
        let keys: Arc<InMemoryKeyStore> = Arc::new(InMemoryKeyStore::default());
        let metadata = identity("did:example:local", "Local", None);
        identities
            .set(
                Some(TENANT),
                &metadata.uri,
                metadata.clone(),
                SetOptions::default(),
            )
            .await
            .unwrap();
        let (mut leaked, _) = portable_did("did:example:local", 1);
        leaked.private_keys = Some(vec![private_jwk(9)]);
        let discovery = IdentityDiscovery::new(
            identities,
            Arc::new(LeakyDidStore {
                inner: InMemoryDidStore::default(),
                leaked,
            }),
            keys,
        );
        let exported = discovery.export(TENANT, "did:example:local").await.unwrap();
        assert_eq!(exported.metadata, metadata);
        assert!(exported.portable_did.private_keys.is_none());
    }

    #[tokio::test]
    async fn lists_exports_and_deletes_identity_records_and_keys() {
        let fixture = Fixture::new();
        let metadata = identity("did:example:local", "Local", None);
        let key = fixture.store_identity(metadata.clone(), 7).await;
        let key_id = key.key_id.clone().unwrap();

        assert_eq!(
            fixture.discovery.list(TENANT).await.unwrap(),
            vec![metadata.clone()]
        );
        let exported = fixture
            .discovery
            .export(TENANT, "did:example:local")
            .await
            .unwrap();
        assert_eq!(exported.metadata, metadata);
        assert_eq!(exported.portable_did.uri, "did:example:local");

        assert!(fixture
            .keys
            .get(Some(TENANT), &key_id, false)
            .await
            .unwrap()
            .is_some());
        fixture
            .discovery
            .delete(TENANT, "did:example:local")
            .await
            .unwrap();
        assert!(fixture.discovery.list(TENANT).await.unwrap().is_empty());
        assert!(fixture
            .dids
            .get(Some(TENANT), "did:example:local", false)
            .await
            .unwrap()
            .is_none());
        assert!(fixture
            .keys
            .get(Some(TENANT), &key_id, false)
            .await
            .unwrap()
            .is_none());

        let error = fixture
            .discovery
            .delete(TENANT, "did:example:local")
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthIdentityNotFound");
    }

    #[tokio::test]
    async fn deletes_derived_x25519_key_alongside_documented_keys() {
        let fixture = Fixture::new();
        let metadata = identity(
            "did:example:delegate",
            "Delegate",
            Some("did:example:owner"),
        );
        let ed25519_key = fixture.store_identity(metadata, 7).await;
        let ed25519_key_id = ed25519_key.key_id.clone().unwrap();
        let derived = crate::agent::ed25519_private_to_x25519_jwk(&ed25519_key).unwrap();
        let derived_key_id = format!(
            "{KEY_URI_PREFIX_JWK}{}",
            derived.thumbprint().unwrap()
        );
        fixture
            .keys
            .set(
                Some(TENANT),
                &derived_key_id,
                derived,
                SetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(fixture.keys.list(Some(TENANT)).await.unwrap().len(), 2);

        fixture
            .discovery
            .delete(TENANT, "did:example:delegate")
            .await
            .unwrap();

        assert!(fixture.keys.list(Some(TENANT)).await.unwrap().is_empty());
        assert!(fixture
            .keys
            .get(Some(TENANT), &ed25519_key_id, false)
            .await
            .unwrap()
            .is_none());
    }
}

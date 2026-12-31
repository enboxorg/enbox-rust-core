//! Local identity discovery over the DWN-backed identity, DID, and key stores.

use std::sync::Arc;

use dwn_rs_core::auth::resolver::{DidMethodResolver, JwkResolver};
use ssi_dids_core::Document;
use ssi_jwk::{OctetParams, Params, JWK};

use crate::agent::{
    ed25519_private_to_x25519_jwk, jwk_curve, verification_method_jwk, DidMetadata,
    IdentityMetadata, PortableDid, PortableIdentity,
};
use crate::connect::types::SealedDelegateDid;

fn okp(jwk: &JWK) -> Option<&OctetParams> {
    match &jwk.params {
        Params::OKP(params) => Some(params),
        _ => None,
    }
}

fn same_public_key(left: &JWK, right: &JWK) -> bool {
    match (okp(left), okp(right)) {
        (Some(left), Some(right)) => {
            left.curve == right.curve && left.public_key.0 == right.public_key.0
        }
        _ => false,
    }
}

fn same_key_material(left: &JWK, right: &JWK) -> bool {
    match (okp(left), okp(right)) {
        (Some(left), Some(right)) => {
            left.curve == right.curve
                && left.public_key.0 == right.public_key.0
                && left.private_key.as_ref().map(|value| &value.0)
                    == right.private_key.as_ref().map(|value| &value.0)
        }
        _ => false,
    }
}

use crate::stores::{AgentDataStore, StoreError, KEY_URI_PREFIX_JWK};

use super::session_state::PersistedSession;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityDiscoveryError {
    #[error("AuthIdentityNotFound: {did}")]
    NotFound { did: String },
    #[error("AuthIdentityStoreFailed: {detail}")]
    Store { detail: String },
    #[error("AuthIdentityInvalidDelegateDid: {detail}")]
    InvalidDelegateDid { detail: String },
    #[error("AuthIdentityInvalidDelegateKeys: {detail}")]
    InvalidDelegateKeys { detail: String },
}

impl IdentityDiscoveryError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "AuthIdentityNotFound",
            Self::Store { .. } => "AuthIdentityStoreFailed",
            Self::InvalidDelegateDid { .. } => "AuthIdentityInvalidDelegateDid",
            Self::InvalidDelegateKeys { .. } => "AuthIdentityInvalidDelegateKeys",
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

    /// Imports a wallet-connected delegate identity and its private keys.
    ///
    /// The portable DID URI and document must resolve locally to the supplied
    /// delegate DID. Only the Ed25519 private key matching the document and,
    /// when present, its derived X25519 key are accepted; a missing X25519 key
    /// is derived. The stored DID never carries private keys.
    pub async fn import(
        &self,
        tenant: &str,
        connected_did: &str,
        delegate_did: &str,
        name: &str,
        portable: &SealedDelegateDid,
    ) -> Result<IdentityMetadata, IdentityDiscoveryError> {
        if portable.uri() != delegate_did {
            return Err(IdentityDiscoveryError::InvalidDelegateDid {
                detail: format!(
                    "portable DID URI '{}' does not match delegate DID '{delegate_did}'",
                    portable.uri()
                ),
            });
        }
        let document: Document =
            serde_json::from_value(portable.document().clone()).map_err(|_| {
                IdentityDiscoveryError::InvalidDelegateDid {
                    detail: "portable DID document is invalid".to_string(),
                }
            })?;
        let parsed_did: ssi_dids_core::DIDBuf =
            delegate_did
                .parse()
                .map_err(|_| IdentityDiscoveryError::InvalidDelegateDid {
                    detail: "delegate DID is not a valid DID".to_string(),
                })?;
        if document.id != parsed_did {
            return Err(IdentityDiscoveryError::InvalidDelegateDid {
                detail: "portable DID document id does not match the delegate DID".to_string(),
            });
        }
        let metadata: DidMetadata =
            serde_json::from_value(portable.metadata().clone()).map_err(|_| {
                IdentityDiscoveryError::InvalidDelegateDid {
                    detail: "portable DID metadata is invalid".to_string(),
                }
            })?;
        if parsed_did.method_name() != "jwk" {
            return Err(IdentityDiscoveryError::InvalidDelegateDid {
                detail: "delegate DID method cannot be resolved locally".to_string(),
            });
        }
        let resolution = JwkResolver.resolve(&parsed_did).await.map_err(|_| {
            IdentityDiscoveryError::InvalidDelegateDid {
                detail: "delegate DID does not resolve locally".to_string(),
            }
        })?;
        let resolved = serde_json::to_value(&resolution.document).map_err(|_| {
            IdentityDiscoveryError::InvalidDelegateDid {
                detail: "delegate DID document cannot be serialized".to_string(),
            }
        })?;
        let supplied = serde_json::to_value(&document).map_err(|_| {
            IdentityDiscoveryError::InvalidDelegateDid {
                detail: "delegate DID document cannot be serialized".to_string(),
            }
        })?;
        if resolved != supplied {
            return Err(IdentityDiscoveryError::InvalidDelegateDid {
                detail: format!(
                    "delegate DID '{delegate_did}' does not resolve to the supplied document"
                ),
            });
        }

        let private_keys = portable
            .private_keys()
            .into_iter()
            .map(|value| {
                serde_json::from_value::<JWK>(value).map_err(|_| {
                    IdentityDiscoveryError::InvalidDelegateKeys {
                        detail: "delegate private key is malformed".to_string(),
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut ed25519_private = None;
        let mut x25519_private = None;
        for key in private_keys {
            if key.is_public() {
                return Err(IdentityDiscoveryError::InvalidDelegateKeys {
                    detail: "delegate private key is missing private material".to_string(),
                });
            }
            match jwk_curve(&key) {
                Some("Ed25519") if ed25519_private.is_none() => ed25519_private = Some(key),
                Some("X25519") if x25519_private.is_none() => x25519_private = Some(key),
                _ => {
                    return Err(IdentityDiscoveryError::InvalidDelegateKeys {
                        detail: "delegate private keys must be exactly Ed25519 and derived X25519"
                            .to_string(),
                    })
                }
            }
        }
        let ed25519_private =
            ed25519_private.ok_or(IdentityDiscoveryError::InvalidDelegateKeys {
                detail: "delegate Ed25519 private key is missing".to_string(),
            })?;
        let document_signing_keys: Vec<JWK> = document
            .verification_method
            .iter()
            .filter_map(verification_method_jwk)
            .filter(|jwk| jwk_curve(jwk) == Some("Ed25519"))
            .collect();
        if document_signing_keys.len() != 1
            || !same_public_key(&document_signing_keys[0], &ed25519_private)
        {
            return Err(IdentityDiscoveryError::InvalidDelegateKeys {
                detail: "delegate Ed25519 private key does not match the DID document".to_string(),
            });
        }
        let derived_x25519 = ed25519_private_to_x25519_jwk(&ed25519_private).map_err(|_| {
            IdentityDiscoveryError::InvalidDelegateKeys {
                detail: "delegate X25519 key cannot be derived".to_string(),
            }
        })?;
        if let Some(supplied_x25519) = &x25519_private {
            if !same_key_material(&derived_x25519, supplied_x25519) {
                return Err(IdentityDiscoveryError::InvalidDelegateKeys {
                    detail: "delegate X25519 private key is not derived from the Ed25519 key"
                        .to_string(),
                });
            }
        }

        let mut stored_keys = Vec::new();
        let key_result: Result<(), IdentityDiscoveryError> = async {
            for key in [ed25519_private, derived_x25519] {
                let thumbprint =
                    key.thumbprint()
                        .map_err(|_| IdentityDiscoveryError::InvalidDelegateKeys {
                            detail: "delegate key cannot be thumbprinted".to_string(),
                        })?;
                let key_id = format!("{KEY_URI_PREFIX_JWK}{thumbprint}");
                let mut stored = key;
                stored.key_id = Some(key_id.clone());
                self.keys
                    .set(Some(tenant), &key_id, stored, Default::default())
                    .await?;
                stored_keys.push(key_id);
            }
            Ok(())
        }
        .await;
        if let Err(error) = key_result {
            for key_id in &stored_keys {
                let _ = self.keys.delete(Some(tenant), key_id).await;
            }
            return Err(error);
        }
        let stored_did = PortableDid {
            uri: delegate_did.to_string(),
            document,
            metadata,
            private_keys: None,
        };
        if let Err(error) = self
            .dids
            .set(Some(tenant), delegate_did, stored_did, Default::default())
            .await
        {
            for key_id in &stored_keys {
                let _ = self.keys.delete(Some(tenant), key_id).await;
            }
            return Err(error.into());
        }
        let metadata = IdentityMetadata {
            name: name.to_string(),
            tenant: tenant.to_string(),
            uri: delegate_did.to_string(),
            connected_did: Some(connected_did.to_string()),
        };
        if let Err(error) = self
            .identities
            .set(
                Some(tenant),
                delegate_did,
                metadata.clone(),
                Default::default(),
            )
            .await
        {
            let _ = self.dids.delete(Some(tenant), delegate_did).await;
            for key_id in &stored_keys {
                let _ = self.keys.delete(Some(tenant), key_id).await;
            }
            return Err(error.into());
        }
        Ok(metadata)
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
                    if let Some(private_key) = self.keys.get(Some(tenant), &key_id, false).await? {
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

    fn sealed_delegate_did(
        uri: &str,
        document: serde_json::Value,
        private_keys: Vec<serde_json::Value>,
    ) -> SealedDelegateDid {
        SealedDelegateDid::new(uri.to_string(), document, json!({}), Some(private_keys)).unwrap()
    }

    fn jwk_value(key: &JWK) -> serde_json::Value {
        serde_json::to_value(key).unwrap()
    }

    fn did_jwk_delegate(seed: u8) -> (String, serde_json::Value, JWK) {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let public = base64url.encode(signing.verifying_key().as_bytes());
        let private = base64url.encode(signing.as_bytes());
        let public_jwk: JWK = serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": public,
            "alg": "EdDSA"
        }))
        .unwrap();
        let encoded = base64url.encode(serde_json::to_vec(&public_jwk).unwrap());
        let did = format!("did:jwk:{encoded}");
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#0"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": public,
                    "alg": "EdDSA"
                }
            }],
            "authentication": [format!("{did}#0")],
            "assertionMethod": [format!("{did}#0")],
            "keyAgreement": [format!("{did}#0")],
            "capabilityInvocation": [format!("{did}#0")],
            "capabilityDelegation": [format!("{did}#0")]
        });
        let private_jwk: JWK = serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": public,
            "d": private
        }))
        .unwrap();
        (did, document, private_jwk)
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn imports_delegate_identity_deriving_missing_x25519_key() {
        let fixture = Fixture::new();
        let (did, document, private_key) = did_jwk_delegate(9);
        let portable = sealed_delegate_did(&did, document, vec![jwk_value(&private_key)]);

        let metadata = fixture
            .discovery
            .import(TENANT, "did:example:owner", &did, "Default", &portable)
            .await
            .unwrap();

        assert_eq!(metadata.uri, did);
        assert_eq!(metadata.connected_did.as_deref(), Some("did:example:owner"));
        let stored = fixture
            .dids
            .get(Some(TENANT), &did, false)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.private_keys.is_none());
        let keys = fixture.keys.list(Some(TENANT)).await.unwrap();
        assert_eq!(keys.len(), 2);
        let derived = ed25519_private_to_x25519_jwk(&private_key).unwrap();
        assert!(keys.iter().any(|key| jwk_curve(key) == Some("Ed25519")));
        assert!(keys.iter().any(|key| same_key_material(key, &derived)));
    }

    #[tokio::test]
    // Covers: ENBOX-CONNECT-008
    async fn import_rejects_delegate_uri_document_and_key_mismatches_without_writes() {
        let fixture = Fixture::new();
        let (did, document, private_key) = did_jwk_delegate(10);
        let other = did_jwk_delegate(11);

        // URI mismatch.
        let portable = sealed_delegate_did(&did, document.clone(), vec![jwk_value(&private_key)]);
        let error = fixture
            .discovery
            .import(TENANT, "did:example:owner", &other.0, "Default", &portable)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthIdentityInvalidDelegateDid");

        // Document does not resolve from the DID.
        let mut tampered_document = document.clone();
        tampered_document["verificationMethod"][0]["publicKeyJwk"]["x"] =
            json!(base64url.encode([99u8; 32]));
        let portable = sealed_delegate_did(&did, tampered_document, vec![jwk_value(&private_key)]);
        assert_eq!(
            fixture
                .discovery
                .import(TENANT, "did:example:owner", &did, "Default", &portable)
                .await
                .unwrap_err()
                .code(),
            "AuthIdentityInvalidDelegateDid"
        );

        // Private key does not match the document; the error carries no key material.
        let portable = sealed_delegate_did(&did, document.clone(), vec![jwk_value(&other.2)]);
        let error = fixture
            .discovery
            .import(TENANT, "did:example:owner", &did, "Default", &portable)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthIdentityInvalidDelegateKeys");
        let secret = base64url.encode([11u8; 32]);
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(&secret));
        assert!(!rendered.contains("\"d\""));

        // Wrong X25519 key.
        let wrong_x = x25519_dalek::StaticSecret::from([3u8; 32]);
        let wrong_x_public = x25519_dalek::PublicKey::from(&wrong_x);
        let wrong_x_jwk: JWK = serde_json::from_value(json!({
            "kty": "OKP",
            "crv": "X25519",
            "x": base64url.encode(wrong_x_public.as_bytes()),
            "d": base64url.encode(wrong_x.to_bytes())
        }))
        .unwrap();
        let portable = sealed_delegate_did(
            &did,
            document,
            vec![jwk_value(&private_key), jwk_value(&wrong_x_jwk)],
        );
        assert_eq!(
            fixture
                .discovery
                .import(TENANT, "did:example:owner", &did, "Default", &portable)
                .await
                .unwrap_err()
                .code(),
            "AuthIdentityInvalidDelegateKeys"
        );
        assert!(fixture.keys.list(Some(TENANT)).await.unwrap().is_empty());
        assert!(fixture.dids.list(Some(TENANT)).await.unwrap().is_empty());
    }

    struct FailingKeyStore {
        inner: InMemoryKeyStore,
        sets: std::sync::atomic::AtomicUsize,
    }

    impl crate::stores::AgentDataStore<JWK> for FailingKeyStore {
        fn set<'a>(
            &'a self,
            tenant: Option<&'a str>,
            id: &'a str,
            data: JWK,
            options: SetOptions,
        ) -> StoreFuture<'a, Result<(), StoreError>> {
            if self.sets.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                return Box::pin(async {
                    Err(StoreError::Client("injected key store failure".to_string()))
                });
            }
            self.inner.set(tenant, id, data, options)
        }

        fn get<'a>(
            &'a self,
            tenant: Option<&'a str>,
            id: &'a str,
            use_cache: bool,
        ) -> StoreFuture<'a, Result<Option<JWK>, StoreError>> {
            self.inner.get(tenant, id, use_cache)
        }

        fn list<'a>(
            &'a self,
            tenant: Option<&'a str>,
        ) -> StoreFuture<'a, Result<Vec<JWK>, StoreError>> {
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
    async fn import_removes_both_keys_when_second_key_write_fails() {
        let identities = Arc::new(InMemoryIdentityStore::default());
        let dids = Arc::new(InMemoryDidStore::default());
        let keys = Arc::new(FailingKeyStore {
            inner: InMemoryKeyStore::default(),
            sets: std::sync::atomic::AtomicUsize::new(0),
        });
        let discovery = IdentityDiscovery::new(identities.clone(), dids.clone(), keys.clone());
        let (did, document, private_key) = did_jwk_delegate(31);
        let portable = sealed_delegate_did(&did, document, vec![jwk_value(&private_key)]);

        let error = discovery
            .import(TENANT, "did:example:owner", &did, "Default", &portable)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "AuthIdentityStoreFailed");
        assert!(keys.list(Some(TENANT)).await.unwrap().is_empty());
        assert!(dids.list(Some(TENANT)).await.unwrap().is_empty());
        assert!(identities.list(Some(TENANT)).await.unwrap().is_empty());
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
        let derived_key_id = format!("{KEY_URI_PREFIX_JWK}{}", derived.thumbprint().unwrap());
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

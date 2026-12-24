//! Delegate DID minting for the approval ceremony.

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD as base64url};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use ssi_jwk::{Base64urlUInt, OctetParams, Params, JWK};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::connect::jwt::JwtSigner;
use crate::connect::types::SealedDelegateDid;
use crate::grant_keys::GranteeRootKey;

use super::{
    ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult,
};

fn delegate_error(kind: ConnectApprovalErrorKind) -> ConnectApprovalError {
    ConnectApprovalError::new(ConnectApprovalPhase::Delegate, kind)
}

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("random source available");
    seed
}

fn did_jwk_document(did_uri: &str, public_x: &str) -> Value {
    let method_id = format!("{did_uri}#0");
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did_uri,
        "verificationMethod": [{
            "id": method_id,
            "type": "JsonWebKey",
            "controller": did_uri,
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": public_x},
        }],
        "authentication": [method_id],
        "assertionMethod": [method_id],
        "capabilityInvocation": [method_id],
        "capabilityDelegation": [method_id],
        "keyAgreement": [method_id],
    })
}

fn private_jwk_with_kid(mut jwk: JWK) -> Value {
    let thumbprint = jwk
        .to_public()
        .thumbprint()
        .expect("OKP public key has a thumbprint");
    jwk.key_id = Some(thumbprint);
    serde_json::to_value(&jwk).expect("private JWK serializes")
}

fn ed25519_private_jwk(seed: [u8; 32], public: [u8; 32]) -> JWK {
    JWK::from(Params::OKP(OctetParams {
        curve: "Ed25519".to_string(),
        public_key: Base64urlUInt(public.to_vec()),
        private_key: Some(Base64urlUInt(seed.to_vec())),
    }))
}

fn x25519_private_jwk(scalar: [u8; 32]) -> JWK {
    let secret = X25519StaticSecret::from(scalar);
    let public = X25519PublicKey::from(&secret).to_bytes();
    JWK::from(Params::OKP(OctetParams {
        curve: "X25519".to_string(),
        public_key: Base64urlUInt(public.to_vec()),
        private_key: Some(Base64urlUInt(scalar.to_vec())),
    }))
}

/// The X25519 private key derived from an Ed25519 signing key's seed. The
/// conversion clamps the expanded scalar the same way an Ed25519 key does.
fn ed25519_to_x25519_scalar(seed: [u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(&seed).to_scalar_bytes()
}

/// A freshly minted delegate DID together with the key material needed to sign
/// the response and deliver grant keys. Private material stays in redacting
/// carriers: [`JwtSigner`], [`SealedDelegateDid`] and [`GranteeRootKey`].
#[derive(Debug)]
pub struct MintedConnectDelegate {
    portable_did: SealedDelegateDid,
    signer: JwtSigner,
    grantee_root_key: GranteeRootKey,
}

impl MintedConnectDelegate {
    /// Mints a fresh Ed25519 `did:jwk` with the derived X25519 private key in
    /// its portable form.
    pub fn mint() -> ConnectApprovalResult<Self> {
        Self::from_seed(random_seed())
    }

    pub(crate) fn from_seed(seed: [u8; 32]) -> ConnectApprovalResult<Self> {
        let signer = JwtSigner::from_seed(seed);
        let did_uri = signer.did().to_string();
        let verifying = SigningKey::from_bytes(&seed).verifying_key();
        let public = verifying.to_bytes();
        let public_x = base64url.encode(public);

        let ed_value = private_jwk_with_kid(ed25519_private_jwk(seed, public));
        let x25519 = x25519_private_jwk(ed25519_to_x25519_scalar(seed));
        let x_value = private_jwk_with_kid(x25519.clone());

        let portable_did = SealedDelegateDid::new(
            did_uri.clone(),
            did_jwk_document(&did_uri, &public_x),
            json!({}),
            Some(vec![ed_value, x_value]),
        )
        .map_err(|error| {
            delegate_error(ConnectApprovalErrorKind::DelegateMintFailed {
                detail: error.to_string(),
            })
        })?;

        Ok(Self {
            portable_did,
            signer,
            grantee_root_key: GranteeRootKey::PrivateKey(x25519),
        })
    }

    /// The minted delegate's DID URI.
    pub fn delegate_did(&self) -> &str {
        self.signer.did()
    }

    /// The portable DID returned to the app; carries the Ed25519 and derived
    /// X25519 private keys.
    pub fn portable_did(&self) -> &SealedDelegateDid {
        &self.portable_did
    }

    /// The JWT signer for the returned response (the delegate itself).
    pub fn signer(&self) -> &JwtSigner {
        &self.signer
    }

    /// The grantee root key used to deliver grant keys.
    pub fn grantee_root_key(&self) -> &GranteeRootKey {
        &self.grantee_root_key
    }

    /// Consumes the minted delegate into its ceremony parts.
    pub fn into_parts(self) -> (SealedDelegateDid, JwtSigner, GranteeRootKey) {
        (self.portable_did, self.signer, self.grantee_root_key)
    }
}

/// A fresh unrelated `did:jwk` signer for a supplied-delegate response.
pub(crate) fn fresh_response_signer() -> JwtSigner {
    JwtSigner::from_seed(random_seed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dwn_rs_core::auth::resolver::recipient::resolve_key_agreement_key;
    use dwn_rs_core::auth::resolver::{
        DidMethodResolver, DidResolver, JwkResolver, Resolution, ResolverError, ResolverFuture,
    };
    use ssi_dids_core::DIDBuf;

    struct JwkOnlyResolver;

    impl DidResolver for JwkOnlyResolver {
        fn resolve<'a>(
            &'a self,
            did: &'a str,
        ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
            Box::pin(async move {
                let parsed: DIDBuf = did.parse().map_err(|_| ResolverError::InvalidDid)?;
                JwkResolver.resolve(&parsed).await
            })
        }
    }

    #[tokio::test]
    async fn minted_delegate_key_agreement_resolves_to_derived_key() {
        // Covers: ENBOX-CONNECT-007
        let seed = [0x11u8; 32];
        let minted = MintedConnectDelegate::from_seed(seed).expect("mint");
        let did = minted.delegate_did().to_string();
        let portable = minted.portable_did().clone();
        assert_eq!(portable.uri(), did);
        assert_eq!(portable.metadata(), &json!({}));

        let keys = resolve_key_agreement_key(&did, &JwkOnlyResolver)
            .await
            .expect("minted did:jwk resolves its key agreement");
        assert_eq!(keys.len(), 1);

        let keys_in_portable = portable.private_keys();
        assert_eq!(keys_in_portable.len(), 2);
        assert_eq!(keys_in_portable[0]["crv"], "Ed25519");
        assert_eq!(keys_in_portable[1]["crv"], "X25519");
        let x_private: JWK = serde_json::from_value(keys_in_portable[1].clone()).unwrap();
        assert_eq!(
            x_private.to_public().thumbprint().unwrap(),
            keys[0].public_key.thumbprint().unwrap()
        );
        assert!(keys[0].public_key.equals_public(&x_private.to_public()));

        // The public X25519 key also equals the Ed25519 verifying key's
        // Montgomery form.
        let verifying = SigningKey::from_bytes(&seed).verifying_key();
        let expected =
            X25519PublicKey::from(&X25519StaticSecret::from(ed25519_to_x25519_scalar(seed)));
        assert_eq!(expected.to_bytes(), verifying.to_montgomery().to_bytes());
        let public_value = serde_json::to_value(keys[0].public_key.to_public()).unwrap();
        assert_eq!(
            public_value["x"].as_str().unwrap(),
            base64url.encode(expected.to_bytes())
        );

        // The document carries the single TS-compatible did:jwk method.
        let document = portable.document();
        assert_eq!(
            document["@context"],
            json!(["https://www.w3.org/ns/did/v1"])
        );
        assert_eq!(document["verificationMethod"][0]["type"], "JsonWebKey");
        assert_eq!(document["verificationMethod"][0]["id"], format!("{did}#0"));
        let public_jwk: JWK =
            serde_json::from_value(document["verificationMethod"][0]["publicKeyJwk"].clone())
                .unwrap();
        let identifier = did.strip_prefix("did:jwk:").unwrap();
        let identifier_jwk: JWK =
            serde_json::from_slice(&base64url.decode(identifier).unwrap()).unwrap();
        assert_eq!(
            public_jwk.thumbprint().unwrap(),
            identifier_jwk.thumbprint().unwrap()
        );
    }

    #[test]
    fn minted_delegate_redacts_private_material() {
        // Covers: ENBOX-CONNECT-007
        let minted = MintedConnectDelegate::from_seed([0x22u8; 32]).unwrap();
        // SealedDelegateDid Debug omits private keys, and the signer debug
        // omits its seed.
        let sealed_debug = format!("{:?}", minted.portable_did());
        let seed_d = base64url.encode([0x22u8; 32]);
        assert!(!sealed_debug.contains(&seed_d));
        let signer_debug = format!("{:?}", minted.signer());
        assert!(!signer_debug.contains(&seed_d));
    }
}

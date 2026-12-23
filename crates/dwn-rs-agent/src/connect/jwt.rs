//! EdDSA `did:jwk` JWT signing and local verification. Resolution is a pure
//! local computation: the `did:jwk` segment is base64url JSON, decoded
//! in-process with no network I/O.

use super::error::{ConnectError, ConnectResult};
use super::jwe::{b64u_decode, b64u_encode, is_canonical_32};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;
use std::fmt;
use zeroize::Zeroizing;

/// A `did:jwk` Ed25519 signer. The seed is zeroized on drop and never
/// printed by `Debug`.
pub struct JwtSigner {
    kid: String,
    seed: Zeroizing<[u8; 32]>,
}

impl JwtSigner {
    /// Builds a signer from a 32-byte seed, deriving the `did:jwk` URI and
    /// `{did}#0` kid from its public key.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let public = SigningKey::from_bytes(&seed).verifying_key();
        let jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": b64u_encode(public.as_bytes())});
        let did = format!(
            "did:jwk:{}",
            b64u_encode(&serde_json::to_vec(&jwk).expect("JWK serializes"))
        );
        Self {
            kid: format!("{did}#0"),
            seed: Zeroizing::new(seed),
        }
    }

    /// Builds a signer around an externally supplied kid (e.g. imported DID).
    pub fn with_kid(kid: String, seed: [u8; 32]) -> Self {
        Self {
            kid,
            seed: Zeroizing::new(seed),
        }
    }

    /// The signer's DID URI (the kid without its fragment).
    pub fn did(&self) -> &str {
        self.kid.split('#').next().unwrap_or_default()
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }
}

impl fmt::Debug for JwtSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwtSigner")
            .field("kid", &self.kid)
            .field("seed", &"<redacted>")
            .finish()
    }
}

/// The parsed payload and signer DID from a verified JWT.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJwt {
    pub payload: Value,
    pub signer_did: String,
}

/// Signs `payload` as an EdDSA JWT under the signer's first verification
/// method (`kid`).
pub fn sign_jwt(signer: &JwtSigner, payload: &Value) -> ConnectResult<String> {
    let header = serde_json::json!({"alg": "EdDSA", "kid": signer.kid, "typ": "JWT"});
    let header_segment = b64u_encode(
        &serde_json::to_vec(&header)
            .map_err(|_| ConnectError::MalformedJwt("header must serialize"))?,
    );
    let payload_segment = b64u_encode(
        &serde_json::to_vec(payload)
            .map_err(|_| ConnectError::MalformedJwt("payload must serialize"))?,
    );
    let signing_input = format!("{header_segment}.{payload_segment}");
    let signature = SigningKey::from_bytes(&signer.seed).sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        b64u_encode(&signature.to_bytes())
    ))
}

fn resolve_did_jwk_public_key(signer_did: &str) -> ConnectResult<[u8; 32]> {
    let encoded = signer_did
        .strip_prefix("did:jwk:")
        .ok_or(ConnectError::UnsupportedKidMethod)?;
    let jwk_bytes = b64u_decode(encoded)?;
    let jwk: Value = serde_json::from_slice(&jwk_bytes)
        .map_err(|_| ConnectError::MalformedJwt("did:jwk must resolve to a JWK"))?;
    let object = jwk
        .as_object()
        .ok_or(ConnectError::MalformedJwt("did:jwk must resolve to a JWK"))?;
    if object.contains_key("d") {
        return Err(ConnectError::InvalidKey("did:jwk must be a public key"));
    }
    if object.get("kty").and_then(Value::as_str) != Some("OKP")
        || object.get("crv").and_then(Value::as_str) != Some("Ed25519")
    {
        return Err(ConnectError::InvalidKey(
            "did:jwk must be an Ed25519 OKP key",
        ));
    }
    let x = object
        .get("x")
        .and_then(Value::as_str)
        .ok_or(ConnectError::InvalidKey("did:jwk x must be a string"))?;
    if !is_canonical_32(x) {
        return Err(ConnectError::InvalidKey(
            "did:jwk x must be canonical base64url32",
        ));
    }
    Ok(b64u_decode(x)?.try_into().expect("canonical 32-byte value"))
}

/// Verifies an EdDSA JWT pinned to `did:jwk`, returning the payload object
/// and the signer DID.
pub fn verify_jwt(jwt: &str) -> ConnectResult<VerifiedJwt> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(ConnectError::MalformedJwt("JWT must have 3 parts"));
    }
    let [header_segment, payload_segment, signature_segment] = parts[..] else {
        unreachable!("length checked above");
    };
    let header_bytes = b64u_decode(header_segment)
        .map_err(|_| ConnectError::MalformedJwt("malformed JWT header"))?;
    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| ConnectError::MalformedJwt("malformed JWT header"))?;
    let header = header
        .as_object()
        .ok_or(ConnectError::MalformedJwt("malformed JWT header"))?;
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
        return Err(ConnectError::UnsupportedJwtAlg);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(ConnectError::MalformedJwt("missing kid header"))?;
    let signer_did = kid.split('#').next().unwrap_or_default();
    if !signer_did.starts_with("did:jwk:") {
        return Err(ConnectError::UnsupportedKidMethod);
    }
    // The did:jwk document carries a single verification method, `#0`; any
    // other fragment (or none) does not match a verification method.
    if kid != format!("{signer_did}#0") {
        return Err(ConnectError::KidFragmentMismatch);
    }
    let public_key = resolve_did_jwk_public_key(signer_did)?;
    let signature_bytes = b64u_decode(signature_segment)?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| ConnectError::InvalidSignature)?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| ConnectError::InvalidKey("invalid Ed25519 public key"))?;
    let signing_input = format!("{header_segment}.{payload_segment}");
    verifying_key
        .verify(
            signing_input.as_bytes(),
            &Signature::from_bytes(&signature_array),
        )
        .map_err(|_| ConnectError::InvalidSignature)?;
    let payload_bytes = b64u_decode(payload_segment)?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ConnectError::MalformedJwt("malformed JWT payload"))?;
    if !payload.is_object() {
        return Err(ConnectError::NonObjectPayload);
    }
    Ok(VerifiedJwt {
        payload,
        signer_did: signer_did.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn segment(value: &Value) -> String {
        b64u_encode(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn round_trip() {
        let signer = JwtSigner::from_seed([5u8; 32]);
        let jwt = sign_jwt(&signer, &json!({"hello": "world", "count": 42})).unwrap();
        let verified = verify_jwt(&jwt).unwrap();
        assert_eq!(verified.payload, json!({"hello": "world", "count": 42}));
        assert_eq!(verified.signer_did, signer.did());
        assert!(signer.kid().ends_with("#0"));
    }

    #[test]
    fn rejections() {
        let signer = JwtSigner::from_seed([5u8; 32]);
        let jwt = sign_jwt(&signer, &json!({"hello": "world"})).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();

        // Tampered payload.
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            segment(&json!({"hello": "tampered"})),
            parts[2]
        );
        assert_eq!(verify_jwt(&forged), Err(ConnectError::InvalidSignature));
        // Wrong part count.
        assert!(matches!(
            verify_jwt("only.two"),
            Err(ConnectError::MalformedJwt(_))
        ));
        // Malformed header.
        assert!(matches!(
            verify_jwt("!!!.AAAA.AAAA"),
            Err(ConnectError::MalformedJwt(_))
        ));
        // Wrong alg.
        let header = segment(&json!({"alg": "ES256K", "kid": "did:jwk:abc#0", "typ": "JWT"}));
        assert_eq!(
            verify_jwt(&format!("{header}.AAAA.AAAA")),
            Err(ConnectError::UnsupportedJwtAlg)
        );
        // Missing kid.
        let header = segment(&json!({"alg": "EdDSA", "typ": "JWT"}));
        assert!(matches!(
            verify_jwt(&format!("{header}.AAAA.AAAA")),
            Err(ConnectError::MalformedJwt(_))
        ));
        // Non-did:jwk kid.
        let header = segment(&json!({"alg": "EdDSA", "kid": "did:dht:abc#0", "typ": "JWT"}));
        assert_eq!(
            verify_jwt(&format!("{header}.AAAA.AAAA")),
            Err(ConnectError::UnsupportedKidMethod)
        );
        // Fragment mismatch.
        let header =
            segment(&json!({"alg": "EdDSA", "kid": format!("{}#1", signer.did()), "typ": "JWT"}));
        assert_eq!(
            verify_jwt(&format!("{header}.AAAA.AAAA")),
            Err(ConnectError::KidFragmentMismatch)
        );
        // Validly signed non-object payload.
        let array_jwt = sign_jwt(&signer, &json!([1, 2, 3])).unwrap();
        assert_eq!(verify_jwt(&array_jwt), Err(ConnectError::NonObjectPayload));
    }

    fn jwt_with_kid(kid: String) -> String {
        let signer = JwtSigner::with_kid(kid, [5u8; 32]);
        sign_jwt(&signer, &json!({"hello": "world"})).unwrap()
    }

    fn did_jwk_for(jwk: &Value) -> String {
        format!("did:jwk:{}", b64u_encode(&serde_json::to_vec(jwk).unwrap()))
    }

    #[test]
    fn did_jwk_resolution_rejections() {
        let public_x = b64u_encode(
            &ed25519_dalek::SigningKey::from_bytes(&[5u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        // Private material in the resolved did:jwk is rejected.
        let kid = format!(
            "{}#0",
            did_jwk_for(&json!({"kty": "OKP", "crv": "Ed25519", "x": public_x, "d": public_x}))
        );
        assert!(matches!(
            verify_jwt(&jwt_with_kid(kid)),
            Err(ConnectError::InvalidKey(_))
        ));
        // Wrong curve.
        let kid = format!(
            "{}#0",
            did_jwk_for(&json!({"kty": "OKP", "crv": "X25519", "x": public_x}))
        );
        assert!(matches!(
            verify_jwt(&jwt_with_kid(kid)),
            Err(ConnectError::InvalidKey(_))
        ));
        // Non-canonical x (non-zero trailing bits).
        let kid = format!(
            "{}#0",
            did_jwk_for(
                &json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"})
            )
        );
        assert!(matches!(
            verify_jwt(&jwt_with_kid(kid)),
            Err(ConnectError::InvalidKey(_))
        ));
        // did:key is not resolvable by the pinned local method.
        assert_eq!(
            verify_jwt(&jwt_with_kid(
                "did:key:z6MkhaXgZzdT5JjUserv6vFxTSKz6p5hBgkBH4xLEKqSXYDQQ#0".to_string()
            )),
            Err(ConnectError::UnsupportedKidMethod)
        );
    }
}

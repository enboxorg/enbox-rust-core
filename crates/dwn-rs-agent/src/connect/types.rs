//! Connect v2 wire types and boundary validation.

use super::error::{ConnectError, ConnectResult, KEY_BYTE_LENGTH};
use super::jwe::{b64u_encode, decode_canonical_32, is_canonical_32};
use dwn_rs_core::interfaces::messages::modules::{validate_definition_with_options, Definition};
use dwn_rs_core::permissions::PermissionScope;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use std::collections::BTreeMap;
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Opaque token delivered in place of a sealed response on denial.
pub const CONNECT_DENIED_TOKEN: &str = "DENIED";

const MAX_URL_LENGTH: usize = 2048;
const LOCAL_HTTP_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// A public X25519 OKP JWK with a canonical 32-byte `x` coordinate.
#[derive(Clone, PartialEq, Eq)]
pub struct X25519PublicJwk {
    x: String,
}

impl X25519PublicJwk {
    pub fn from_bytes(bytes: [u8; KEY_BYTE_LENGTH]) -> Self {
        Self {
            x: b64u_encode(&bytes),
        }
    }

    pub fn from_canonical_x(x: &str) -> ConnectResult<Self> {
        decode_canonical_32(x)?;
        Ok(Self { x: x.to_string() })
    }

    pub fn x(&self) -> &str {
        &self.x
    }

    pub fn x_bytes(&self) -> [u8; KEY_BYTE_LENGTH] {
        decode_canonical_32(&self.x).expect("validated at construction")
    }

    pub fn to_value(&self) -> Value {
        serde_json::json!({"kty": "OKP", "crv": "X25519", "x": self.x})
    }
}

impl fmt::Debug for X25519PublicJwk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("X25519PublicJwk")
            .field("x", &self.x)
            .finish()
    }
}

impl Serialize for X25519PublicJwk {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for X25519PublicJwk {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("JWK must be an object"))?;
        if object.contains_key("d") {
            return Err(serde::de::Error::custom(
                "public JWK must not carry private key material",
            ));
        }
        if object.get("kty").and_then(Value::as_str) != Some("OKP")
            || object.get("crv").and_then(Value::as_str) != Some("X25519")
        {
            return Err(serde::de::Error::custom("JWK must be OKP X25519"));
        }
        let x = object
            .get("x")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("JWK x must be a string"))?;
        if !is_canonical_32(x) {
            return Err(serde::de::Error::custom(
                "JWK x must be canonical base64url32",
            ));
        }
        Ok(Self { x: x.to_string() })
    }
}

/// A private X25519 OKP JWK. The `d` coordinate is zeroized on drop and
/// never printed by `Debug`.
pub struct X25519PrivateJwk {
    x: String,
    d: Zeroizing<Vec<u8>>,
}

impl X25519PrivateJwk {
    pub fn from_bytes(d: [u8; KEY_BYTE_LENGTH]) -> Self {
        let secret = StaticSecret::from(d);
        Self {
            x: b64u_encode(PublicKey::from(&secret).as_bytes()),
            d: Zeroizing::new(d.to_vec()),
        }
    }

    pub fn from_canonical(x: &str, d: &[u8; KEY_BYTE_LENGTH]) -> ConnectResult<Self> {
        decode_canonical_32(x)?;
        Ok(Self {
            x: x.to_string(),
            d: Zeroizing::new(d.to_vec()),
        })
    }

    pub fn x(&self) -> &str {
        &self.x
    }

    pub fn x_bytes(&self) -> [u8; KEY_BYTE_LENGTH] {
        decode_canonical_32(&self.x).expect("validated at construction")
    }

    pub fn d_bytes(&self) -> Zeroizing<[u8; KEY_BYTE_LENGTH]> {
        Zeroizing::new(self.d.as_slice().try_into().expect("32-byte private key"))
    }

    pub fn to_public(&self) -> X25519PublicJwk {
        X25519PublicJwk { x: self.x.clone() }
    }

    pub fn to_value(&self) -> Value {
        serde_json::json!({"kty": "OKP", "crv": "X25519", "x": self.x, "d": b64u_encode(&self.d)})
    }
}

impl Clone for X25519PrivateJwk {
    fn clone(&self) -> Self {
        Self {
            x: self.x.clone(),
            d: Zeroizing::new(self.d.to_vec()),
        }
    }
}

impl PartialEq for X25519PrivateJwk {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && *self.d == *other.d
    }
}

impl fmt::Debug for X25519PrivateJwk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("X25519PrivateJwk")
            .field("x", &self.x)
            .field("d", &"<redacted>")
            .finish()
    }
}

impl Serialize for X25519PrivateJwk {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for X25519PrivateJwk {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("JWK must be an object"))?;
        if object.get("kty").and_then(Value::as_str) != Some("OKP")
            || object.get("crv").and_then(Value::as_str) != Some("X25519")
        {
            return Err(serde::de::Error::custom("JWK must be OKP X25519"));
        }
        let x = object
            .get("x")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("JWK x must be a string"))?;
        let d = object
            .get("d")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("JWK d must be a string"))?;
        if !is_canonical_32(x) || !is_canonical_32(d) {
            return Err(serde::de::Error::custom(
                "JWK coordinates must be canonical base64url32",
            ));
        }
        Ok(Self {
            x: x.to_string(),
            d: Zeroizing::new(
                decode_canonical_32(d)
                    .map_err(serde::de::Error::custom)?
                    .to_vec(),
            ),
        })
    }
}

/// The delegate's portable DID, carried only as a redacting secret: `Debug`
/// omits private keys and the key material is zeroized on drop, while serde
/// shape stays the exact upstream `{ uri, document, metadata, privateKeys }`.
pub struct SealedDelegateDid {
    uri: String,
    document: Value,
    metadata: Value,
    private_keys: Option<Vec<Zeroizing<String>>>,
}

impl SealedDelegateDid {
    pub fn new(
        uri: String,
        document: Value,
        metadata: Value,
        private_keys: Option<Vec<Value>>,
    ) -> ConnectResult<Self> {
        if !document.is_object() || !metadata.is_object() {
            return Err(ConnectError::InvalidResponse(
                "delegatePortableDid document/metadata must be objects",
            ));
        }
        let private_keys = private_keys.map(|keys| {
            keys.iter()
                .map(|key| Zeroizing::new(serde_json::to_string(key).expect("value serializes")))
                .collect()
        });
        Ok(Self {
            uri,
            document,
            metadata,
            private_keys,
        })
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    pub fn document(&self) -> &Value {
        &self.document
    }

    pub fn metadata(&self) -> &Value {
        &self.metadata
    }

    /// Private key JWKs as parsed values. Callers own the returned copies.
    pub fn private_keys(&self) -> Vec<Value> {
        self.private_keys
            .as_deref()
            .map(|keys| {
                keys.iter()
                    .map(|key| serde_json::from_str(key).expect("stored serialized JWK"))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn has_private_keys(&self) -> bool {
        self.private_keys
            .as_ref()
            .is_some_and(|keys| !keys.is_empty())
    }
}

impl Clone for SealedDelegateDid {
    fn clone(&self) -> Self {
        Self {
            uri: self.uri.clone(),
            document: self.document.clone(),
            metadata: self.metadata.clone(),
            private_keys: self.private_keys.clone(),
        }
    }
}

impl PartialEq for SealedDelegateDid {
    fn eq(&self, other: &Self) -> bool {
        self.uri == other.uri
            && self.document == other.document
            && self.metadata == other.metadata
            && self.private_keys() == other.private_keys()
    }
}

impl fmt::Debug for SealedDelegateDid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedDelegateDid")
            .field("uri", &self.uri)
            .field("privateKeys", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Serialize for SealedDelegateDid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serde_json::Map::new();
        map.insert("uri".to_string(), Value::String(self.uri.clone()));
        map.insert("document".to_string(), self.document.clone());
        map.insert("metadata".to_string(), self.metadata.clone());
        if let Some(keys) = &self.private_keys {
            let values: Vec<Value> = keys
                .iter()
                .map(|key| serde_json::from_str(key).expect("stored serialized JWK"))
                .collect();
            map.insert("privateKeys".to_string(), Value::Array(values));
        }
        map.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SealedDelegateDid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("delegatePortableDid must be an object"))?;
        let uri = object
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| serde::de::Error::custom("delegatePortableDid.uri must be a string"))?
            .to_string();
        let document = object
            .get("document")
            .filter(|candidate| candidate.is_object())
            .cloned()
            .ok_or_else(|| {
                serde::de::Error::custom("delegatePortableDid.document must be an object")
            })?;
        let metadata = object
            .get("metadata")
            .filter(|candidate| candidate.is_object())
            .cloned()
            .ok_or_else(|| {
                serde::de::Error::custom("delegatePortableDid.metadata must be an object")
            })?;
        let private_keys = match object.get("privateKeys") {
            None => None,
            Some(Value::Array(keys)) => Some(
                keys.iter()
                    .map(|key| {
                        if !key.is_object() {
                            return Err(serde::de::Error::custom(
                                "delegatePortableDid.privateKeys entries must be objects",
                            ));
                        }
                        Ok(Zeroizing::new(
                            serde_json::to_string(key).expect("value serializes"),
                        ))
                    })
                    .collect::<Result<Vec<_>, D::Error>>()?,
            ),
            Some(_) => {
                return Err(serde::de::Error::custom(
                    "delegatePortableDid.privateKeys must be an array",
                ))
            }
        };
        Ok(Self {
            uri,
            document,
            metadata,
            private_keys,
        })
    }
}

/// One requested module definition plus its permission scopes. Exactly these
/// two keys are admitted at the wire boundary.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectPermissionRequest {
    pub module_definition: Definition,
    pub permission_scopes: Vec<PermissionScope>,
}

/// Self-reported client/environment display hints (unauthenticated).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(default)]
pub struct ConnectClientMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(rename = "userAgent", skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub languages: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Unknown keys are preserved so canonical request digests stay exact.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The user-facing purpose of a connect request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectRequestType {
    Connect,
    Refresh,
    Authenticate,
}

/// Versioned owner authentication requested in addition to, or without,
/// DWN permissions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectAuthenticationParams {
    pub version: u8,
    pub audience: String,
    pub challenge: String,
}

/// How the wallet must deliver its sealed response back to the app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum ReplyDescriptor {
    DirectPost {
        callback_url: String,
    },
    Redirect {
        callback_url: String,
        redirect_uri: String,
    },
    PostMessage,
}

impl ReplyDescriptor {
    pub fn mode(&self) -> &'static str {
        match self {
            Self::DirectPost { .. } => "direct_post",
            Self::Redirect { .. } => "redirect",
            Self::PostMessage => "post_message",
        }
    }
}

/// A connect request from an app to a wallet.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    pub client_did: String,
    pub app_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_metadata: Option<ConnectClientMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<ConnectAuthenticationParams>,
    pub permission_requests: Vec<ConnectPermissionRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_session_ttl_seconds: Option<Number>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegate_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_type: Option<ConnectRequestType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_provider_did: Option<String>,
    pub supported_did_methods: Vec<String>,
    pub nonce: String,
    pub state: String,
    pub response_key: X25519PublicJwk,
    pub reply: ReplyDescriptor,
}

/// Per-grant revocation mapping for session-bound self-revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRevocation {
    pub grant_id: String,
    pub revocation_grant_id: String,
}

/// A connect response from a wallet, granting DWN permissions.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectResponse {
    pub provider_did: String,
    pub delegate_did: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub nonce: String,
    pub state: String,
    pub delegate_grants: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegate_portable_did: Option<SealedDelegateDid>,
    pub session_revocations: Vec<SessionRevocation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_proof: Option<String>,
    /// Present only on authentication-only responses; delegation opening
    /// rejects any response carrying it.
    #[serde(rename = "responseType", skip_serializing_if = "Option::is_none")]
    pub response_type: Option<String>,
}

impl fmt::Debug for ConnectResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectResponse")
            .field("providerDid", &self.provider_did)
            .field("delegateDid", &self.delegate_did)
            .field("aud", &self.aud)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .field("nonce", &self.nonce)
            .field("state", &self.state)
            .field("delegatePortableDid", &self.delegate_portable_did)
            .finish_non_exhaustive()
    }
}

/// Authentication-only wire response. Delegation fields are forbidden, not
/// empty placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectAuthenticationResponse {
    pub response_type: String,
    pub provider_did: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub nonce: String,
    pub state: String,
    pub authentication_proof: String,
}

/// Whether `origin` is a canonical `https:` origin or loopback `http:` origin.
pub fn is_safe_connect_origin(origin: &str) -> bool {
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    parsed.origin().ascii_serialization() == origin
        && parsed.port() != Some(0)
        && (parsed.scheme() == "https"
            || (parsed.scheme() == "http"
                && parsed
                    .host_str()
                    .is_some_and(|host| LOCAL_HTTP_HOSTS.contains(&host))))
}

fn parse_safe_connect_url(
    value: &str,
    request_error: fn(&'static str) -> ConnectError,
) -> ConnectResult<url::Url> {
    if value.is_empty() || value.chars().count() > MAX_URL_LENGTH {
        return Err(request_error(
            "URL must be a non-empty string of at most 2048 characters",
        ));
    }
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || (ch as u32) < 0x20 || ch as u32 == 0x7f || ch == '\\')
    {
        return Err(request_error(
            "URL must not contain whitespace, control characters, or backslashes",
        ));
    }
    let parsed = url::Url::parse(value).map_err(|_| request_error("URL must be a valid URL"))?;
    let is_local_http = parsed.scheme() == "http"
        && parsed
            .host_str()
            .is_some_and(|host| LOCAL_HTTP_HOSTS.contains(&host));
    if parsed.scheme() != "https" && !is_local_http {
        return Err(request_error("URL must use HTTPS (or http on localhost)"));
    }
    if parsed.port() == Some(0) {
        return Err(request_error("URL must not use port 0"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(request_error("URL must not contain credentials"));
    }
    if parsed.fragment().is_some() || value.contains('#') {
        return Err(request_error("URL must not contain a fragment"));
    }
    Ok(parsed)
}

pub(crate) fn validate_callback_url(value: &str) -> ConnectResult<()> {
    parse_safe_connect_url(value, ConnectError::InvalidRequest)?;
    Ok(())
}

pub(crate) fn validate_redirect_uri(value: &str) -> ConnectResult<()> {
    let parsed = parse_safe_connect_url(value, ConnectError::InvalidRequest)?;
    if !parsed.query().unwrap_or_default().is_empty() || value.contains('?') {
        return Err(ConnectError::InvalidRequest(
            "reply.redirectUri must not contain a query string",
        ));
    }
    if parsed.to_string() != value && parsed.origin().ascii_serialization() != value {
        return Err(ConnectError::InvalidRequest(
            "reply.redirectUri must be in canonical URL form",
        ));
    }
    Ok(())
}

pub(crate) fn is_relay_state(state: &str) -> bool {
    !state.is_empty()
        && state.chars().count() <= 256
        && state
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

/// Validates a connect request at the boundary, before any consent or
/// approval side effects. Authentication-bearing requests are validated
/// against the owner authentication rules.
pub fn validate_connect_request(request: &ConnectRequest) -> ConnectResult<()> {
    if request.authentication.is_some()
        || request.request_type == Some(ConnectRequestType::Authenticate)
    {
        let raw = serde_json::to_value(request)
            .map_err(|_| ConnectError::InvalidRequest("request must serialize"))?;
        super::owner_authentication::assert_connect_request_authentication(&raw)
            .map_err(|_| ConnectError::InvalidRequest("invalid connect authentication request"))?;
    }
    match &request.reply {
        ReplyDescriptor::DirectPost { callback_url } => validate_callback_url(callback_url)?,
        ReplyDescriptor::Redirect {
            callback_url,
            redirect_uri,
        } => {
            validate_callback_url(callback_url)?;
            validate_redirect_uri(redirect_uri)?;
            if request.delegate_did.is_some()
                && request.request_type != Some(ConnectRequestType::Refresh)
            {
                return Err(ConnectError::InvalidRequest(
                    "delegateDid cannot be pre-supplied on a new redirect request",
                ));
            }
        }
        ReplyDescriptor::PostMessage => {}
    }
    if request.request_type == Some(ConnectRequestType::Refresh) && request.delegate_did.is_none() {
        return Err(ConnectError::InvalidRequest(
            "delegateDid is required when requestType is refresh",
        ));
    }
    if request.nonce.is_empty() {
        return Err(ConnectError::InvalidRequest(
            "nonce must be a non-empty string",
        ));
    }
    if request.state.is_empty() {
        return Err(ConnectError::InvalidRequest(
            "state must be a non-empty string",
        ));
    }
    if matches!(
        request.reply,
        ReplyDescriptor::DirectPost { .. } | ReplyDescriptor::Redirect { .. }
    ) && !is_relay_state(&request.state)
    {
        return Err(ConnectError::InvalidRequest(
            "state must contain 1-256 URL-safe characters",
        ));
    }
    for permission_request in &request.permission_requests {
        permission_request
            .module_definition
            .validate_reserved_control_namespace()
            .map_err(|error| ConnectError::InvalidModuleDefinition(error.to_string()))?;
        validate_definition_with_options(&permission_request.module_definition, false).map_err(
            |error| {
                ConnectError::InvalidModuleDefinition(format!("{}: {}", error.code, error.message))
            },
        )?;
        for scope in &permission_request.permission_scopes {
            scope
                .validate()
                .map_err(ConnectError::InvalidPermissionScope)?;
        }
    }
    Ok(())
}

/// Validates a connect response at the boundary. Authentication-only
/// responses are rejected here; they are never delegation responses.
pub fn validate_connect_response(response: &ConnectResponse) -> ConnectResult<()> {
    if response.response_type.is_some() {
        return Err(ConnectError::InvalidResponse(
            "responseType is not a delegation response",
        ));
    }
    Ok(())
}

/// Validates an authentication-only response: exact 8-key shape with only
/// authentication fields and safe-integer timestamps.
pub fn validate_connect_authentication_response(
    response: &ConnectAuthenticationResponse,
) -> ConnectResult<()> {
    const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
    if response.response_type != "authentication" {
        return Err(ConnectError::InvalidResponse(
            "responseType must identify only authentication fields",
        ));
    }
    if response.iat.abs() > MAX_SAFE_INTEGER || response.exp.abs() > MAX_SAFE_INTEGER {
        return Err(ConnectError::InvalidResponse(
            "iat and exp must be safe integers",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_request() -> ConnectRequest {
        serde_json::from_value(json!({
            "clientDid": "did:jwk:eyJr",
            "appName": "Test App",
            "permissionRequests": [{
                "moduleDefinition": {
                    "module": "https://example.com/modules/notes",
                    "published": true,
                    "types": {"note": {"dataFormats": ["text/plain"], "encryptionRequired": true}},
                    "structure": {"note": {}}
                },
                "permissionScopes": [{"interface": "Records", "method": "Read", "module": "https://example.com/modules/notes", "modulePath": "note"}]
            }],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1",
            "state": "state_1",
            "responseKey": {"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
            "reply": {"mode": "direct_post", "callbackUrl": "https://relay.example/callback"}
        }))
        .expect("fixture request parses")
    }

    #[test]
    fn authored_encrypted_module_without_key_agreement_is_admitted() {
        // Covers: ENBOX-CONNECT-001
        assert!(validate_connect_request(&valid_request()).is_ok());
    }

    #[test]
    fn authentication_requests_are_validated_fail_closed() {
        // Covers: ENBOX-CONNECT-013
        let mut authenticate = valid_request();
        authenticate.permission_requests.clear();
        authenticate.nonce = "abcdefghijklmnopqrstuv".to_string();
        authenticate.state = "zyxwvutsrqponmlkjihgfea".to_string();
        authenticate.request_type = Some(ConnectRequestType::Authenticate);
        authenticate.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        assert!(validate_connect_request(&authenticate).is_ok());

        let mut hybrid = valid_request();
        hybrid.nonce = "abcdefghijklmnopqrstuv".to_string();
        hybrid.state = "zyxwvutsrqponmlkjihgfea".to_string();
        hybrid.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        assert!(validate_connect_request(&hybrid).is_ok());

        let mut bad_version = authenticate.clone();
        bad_version.authentication.as_mut().unwrap().version = 2;
        assert!(matches!(
            validate_connect_request(&bad_version),
            Err(ConnectError::InvalidRequest(_))
        ));
        let mut bad_challenge = authenticate.clone();
        bad_challenge.authentication.as_mut().unwrap().challenge = "challenge".to_string();
        assert!(matches!(
            validate_connect_request(&bad_challenge),
            Err(ConnectError::InvalidRequest(_))
        ));
        let mut authenticate_with_permissions = authenticate;
        authenticate_with_permissions.permission_requests = vec![ConnectPermissionRequest {
            module_definition: valid_request().permission_requests[0]
                .module_definition
                .clone(),
            permission_scopes: vec![],
        }];
        assert!(matches!(
            validate_connect_request(&authenticate_with_permissions),
            Err(ConnectError::InvalidRequest(_))
        ));

        // Authentication params and responses reject extra keys.
        let mut params = serde_json::to_value(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        })
        .unwrap();
        params["extra"] = json!(true);
        assert!(serde_json::from_value::<ConnectAuthenticationParams>(params).is_err());
        let mut response = serde_json::to_value(ConnectAuthenticationResponse {
            response_type: "authentication".to_string(),
            provider_did: "did:jwk:provider".to_string(),
            aud: "did:jwk:client".to_string(),
            iat: 100,
            exp: 700,
            nonce: "n".to_string(),
            state: "s".to_string(),
            authentication_proof: "proof".to_string(),
        })
        .unwrap();
        response["delegateDid"] = json!("did:jwk:delegate");
        assert!(serde_json::from_value::<ConnectAuthenticationResponse>(response).is_err());
    }

    #[test]
    fn authentication_response_validation_matrix() {
        // Covers: ENBOX-CONNECT-013
        let valid = ConnectAuthenticationResponse {
            response_type: "authentication".to_string(),
            provider_did: "did:jwk:provider".to_string(),
            aud: "did:jwk:client".to_string(),
            iat: 100,
            exp: 700,
            nonce: "n".to_string(),
            state: "s".to_string(),
            authentication_proof: "proof".to_string(),
        };
        assert!(validate_connect_authentication_response(&valid).is_ok());
        let mut wrong_type = valid.clone();
        wrong_type.response_type = "connect".to_string();
        assert!(matches!(
            validate_connect_authentication_response(&wrong_type),
            Err(ConnectError::InvalidResponse(_))
        ));
        let mut unsafe_time = valid;
        unsafe_time.iat = 9_007_199_254_740_992;
        assert!(matches!(
            validate_connect_authentication_response(&unsafe_time),
            Err(ConnectError::InvalidResponse(_))
        ));
    }

    #[test]
    fn bad_fields_are_rejected() {
        let mut request = valid_request();
        request.nonce = String::new();
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));

        let mut request = valid_request();
        request.state = "bad state!".to_string();
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));

        let mut request = valid_request();
        request.request_type = Some(ConnectRequestType::Refresh);
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));

        let mut request = valid_request();
        request.reply = ReplyDescriptor::DirectPost {
            callback_url: "http://evil.example/cb".to_string(),
        };
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));

        let mut request = valid_request();
        request.reply = ReplyDescriptor::Redirect {
            callback_url: "https://relay.example/cb".to_string(),
            redirect_uri: "https://app.example/return?open=1".to_string(),
        };
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));

        let mut request = valid_request();
        request.reply = ReplyDescriptor::Redirect {
            callback_url: "https://relay.example/cb".to_string(),
            redirect_uri: "https://app.example/return".to_string(),
        };
        request.delegate_did = Some("did:example:delegate".to_string());
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));

        let mut request = valid_request();
        request.permission_requests[0].module_definition.module = "not a url".to_string();
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidModuleDefinition(_))
        ));
    }

    #[test]
    fn permission_request_extra_key_fails_deserialization() {
        let value = serde_json::to_value(valid_request()).unwrap();
        let mut with_extra = value.clone();
        with_extra["permissionRequests"][0]["unexpected"] = json!(true);
        assert!(serde_json::from_value::<ConnectRequest>(with_extra).is_err());
    }

    #[test]
    fn sealed_delegate_did_redacts_and_round_trips_wire_shape() {
        let sealed: SealedDelegateDid = serde_json::from_value(json!({
            "uri": "did:jwk:abc",
            "document": {"id": "did:jwk:abc"},
            "metadata": {"name": "delegate"},
            "privateKeys": [{"kty": "OKP", "crv": "Ed25519", "x": "pub", "d": "SECRET-D-VALUE"}]
        }))
        .unwrap();
        let debug = format!("{sealed:?}");
        assert!(
            !debug.contains("SECRET-D-VALUE"),
            "Debug leaked key material: {debug}"
        );
        let wire = serde_json::to_value(&sealed).unwrap();
        assert_eq!(wire["privateKeys"][0]["d"], "SECRET-D-VALUE");
        assert_eq!(wire["uri"], "did:jwk:abc");
        let parsed_back: SealedDelegateDid = serde_json::from_value(wire).unwrap();
        assert_eq!(parsed_back, sealed);
        assert!(sealed.has_private_keys());
    }

    #[test]
    fn client_metadata_preserves_unknown_keys() {
        let metadata: ConnectClientMetadata = serde_json::from_value(json!({
            "origin": "https://app.example",
            "language": "en",
            "timezone": "UTC",
            "futureHint": {"nested": [1, 2]},
            "custom": "kept"
        }))
        .unwrap();
        assert_eq!(metadata.origin.as_deref(), Some("https://app.example"));
        assert_eq!(metadata.extra.len(), 2);
        assert_eq!(metadata.extra["custom"], json!("kept"));
        let wire = serde_json::to_value(&metadata).unwrap();
        assert_eq!(wire["futureHint"], json!({"nested": [1, 2]}));
        assert_eq!(wire["custom"], json!("kept"));
        let parsed_back: ConnectClientMetadata = serde_json::from_value(wire).unwrap();
        assert_eq!(parsed_back, metadata);
    }

    #[test]
    fn x25519_jwk_validation() {
        let public: X25519PublicJwk = serde_json::from_value(json!({"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})).unwrap();
        assert_eq!(public.x_bytes(), [0u8; 32]);
        // A private coordinate is rejected for the public type.
        assert!(serde_json::from_value::<X25519PublicJwk>(json!({"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "d": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})).is_err());
        // Non-canonical trailing bits are rejected.
        assert!(
            X25519PublicJwk::from_canonical_x("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB")
                .is_err()
        );
        let private = X25519PrivateJwk::from_bytes([3u8; 32]);
        assert!(!format!("{private:?}").contains(&b64u_encode(&[3u8; 32])));
        assert_eq!(private.to_public().x(), private.x());
    }

    #[test]
    fn response_with_response_type_is_rejected() {
        let mut response: ConnectResponse = serde_json::from_value(json!({
            "providerDid": "did:example:provider",
            "delegateDid": "did:example:delegate",
            "aud": "did:jwk:abc",
            "iat": 100,
            "exp": 700,
            "nonce": "n",
            "state": "s",
            "delegateGrants": [],
            "sessionRevocations": []
        }))
        .unwrap();
        assert!(validate_connect_response(&response).is_ok());
        response.response_type = Some("authentication".to_string());
        assert!(matches!(
            validate_connect_response(&response),
            Err(ConnectError::InvalidResponse(_))
        ));
    }

    #[test]
    fn loopback_hosts_and_safe_origins() {
        // Covers: ENBOX-CONNECT-001
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            assert!(
                is_safe_connect_origin(&format!("http://{host}:8080")),
                "{host}"
            );
            assert!(
                validate_callback_url(&format!("http://{host}/cb")).is_ok(),
                "{host}"
            );
            assert!(
                validate_redirect_uri(&format!("http://{host}/return")).is_ok(),
                "{host}"
            );
        }
        assert!(is_safe_connect_origin("https://wallet.example"));
        assert!(!is_safe_connect_origin("http://wallet.example"));
        assert!(!is_safe_connect_origin("https://wallet.example/connect"));
        assert!(!is_safe_connect_origin("https://wallet.example:0"));
    }

    #[test]
    fn url_rejection_matrix() {
        for bad in [
            "https://relay.example/cb#fragment".to_string(),
            "https://user:pass@relay.example/cb".to_string(),
            "https://relay.example:0/cb".to_string(),
            "https://relay.example\\cb".to_string(),
            "https://relay.example/cb\u{1}".to_string(),
            "https://relay.example/c b".to_string(),
            format!("https://relay.example/{}", "a".repeat(2050)),
            "http://relay.example/cb".to_string(),
        ] {
            assert!(validate_callback_url(&bad).is_err(), "{bad:?}");
        }
        // Non-canonical redirect URIs: explicit default port and query string.
        assert!(validate_redirect_uri("https://app.example:443/return").is_err());
        assert!(validate_redirect_uri("https://app.example/return?open=1").is_err());
        assert!(validate_redirect_uri("https://APP.example/return").is_err());
    }

    #[test]
    fn overlong_relay_state_is_rejected() {
        let mut request = valid_request();
        request.state = "a".repeat(257);
        assert!(matches!(
            validate_connect_request(&request),
            Err(ConnectError::InvalidRequest(_))
        ));
        request.state = "a".repeat(256);
        assert!(validate_connect_request(&request).is_ok());
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let signer = crate::connect::jwt::JwtSigner::from_seed([5u8; 32]);
        let debug = format!("{signer:?}");
        assert!(!debug.contains(&b64u_encode(&[5u8; 32])));
        let sealed: SealedDelegateDid = serde_json::from_value(json!({
            "uri": "did:jwk:abc",
            "document": {"id": "did:jwk:abc"},
            "metadata": {},
            "privateKeys": [{"kty": "OKP", "crv": "Ed25519", "x": "pub", "d": "SECRET-D-VALUE"}]
        }))
        .unwrap();
        let response: ConnectResponse = serde_json::from_value(json!({
            "providerDid": "did:example:provider",
            "delegateDid": "did:jwk:abc",
            "aud": "did:jwk:client",
            "iat": 100,
            "exp": 700,
            "nonce": "n",
            "state": "s",
            "delegateGrants": [],
            "delegatePortableDid": serde_json::to_value(&sealed).unwrap(),
            "sessionRevocations": []
        }))
        .unwrap();
        let debug = format!("{response:?}");
        assert!(!debug.contains("SECRET-D-VALUE"), "{debug}");
    }
}

//! Connect owner authentication kernel: canonical request digest and the
//! request-shape checks shared by the wallet and the verifying client.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use dwn_rs_core::auth::resolver::{
    new_dht_resolver, DhtResolver, DhtResolverConfig, DidMethodResolver, DidResolver, JwkResolver,
    Resolution, ResolverError, ResolverFuture,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use ssi_dids_core::document::verification_method::ValueOrReference;
use ssi_dids_core::{DIDBuf, Document};
use ssi_jwk::JWK;

use super::jwe::{b64u_decode, b64u_encode};
use super::types::{validate_callback_url, validate_redirect_uri, X25519PublicJwk};

/// JWT `typ` of an owner authentication proof.
pub const CONNECT_OWNER_AUTHENTICATION_TYP: &str = "enbox-connect-owner-authentication+jwt";
/// Maximum proof lifetime in seconds.
pub const CONNECT_AUTHENTICATION_MAX_AGE_SECONDS: i64 = 300;
/// Maximum canonical request size accepted for authentication.
pub const CONNECT_AUTHENTICATION_MAX_REQUEST_BYTES: usize = 262_144;
/// Maximum proof length in bytes.
pub const MAX_PROOF_BYTES: usize = 16_384;
/// Allowed clock skew for proof `iat` in seconds.
pub const CLOCK_SKEW_SECONDS: i64 = 30;
/// Fixed proof purpose claim.
pub const PURPOSE: &str = "enbox-connect-authentication";

/// Stable failure codes for owner authentication, matching the TS error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectAuthenticationFailure {
    InvalidRequest,
    InvalidProof,
    UnsupportedKey,
    InvalidSignature,
    ContextMismatch,
    ExpiredProof,
    DidResolution,
    ReplayedProof,
}

impl ConnectAuthenticationFailure {
    /// Fixed hyphenated code used on the wire and by TS callers.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid-request",
            Self::InvalidProof => "invalid-proof",
            Self::UnsupportedKey => "unsupported-key",
            Self::InvalidSignature => "invalid-signature",
            Self::ContextMismatch => "context-mismatch",
            Self::ExpiredProof => "expired-proof",
            Self::DidResolution => "did-resolution",
            Self::ReplayedProof => "replayed-proof",
        }
    }
}

/// Owner authentication failure with a fixed public message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectAuthenticationError {
    failure: ConnectAuthenticationFailure,
}

impl ConnectAuthenticationError {
    pub fn new(failure: ConnectAuthenticationFailure) -> Self {
        Self { failure }
    }

    pub fn failure(&self) -> ConnectAuthenticationFailure {
        self.failure
    }

    pub fn code(&self) -> &'static str {
        self.failure.code()
    }
}

impl fmt::Display for ConnectAuthenticationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Connect authentication failed: {}.", self.code())
    }
}

impl std::error::Error for ConnectAuthenticationError {}

impl From<ConnectAuthenticationFailure> for ConnectAuthenticationError {
    fn from(failure: ConnectAuthenticationFailure) -> Self {
        Self::new(failure)
    }
}

fn invalid_request() -> ConnectAuthenticationError {
    ConnectAuthenticationFailure::InvalidRequest.into()
}

/// Canonical JSON matching the v1 wire format: UTF-16 code-unit key order,
/// ECMAScript number formatting, no insignificant whitespace, depth <= 32.
pub fn canonical_json(value: &Value) -> Result<String, ConnectAuthenticationError> {
    let mut output = String::new();
    write_canonical(value, 0, &mut output)?;
    Ok(output)
}

fn write_canonical(
    value: &Value,
    depth: usize,
    output: &mut String,
) -> Result<(), ConnectAuthenticationError> {
    if depth > 32 {
        return Err(invalid_request());
    }
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(true) => output.push_str("true"),
        Value::Bool(false) => output.push_str("false"),
        Value::String(text) => {
            output.push_str(&serde_json::to_string(text).map_err(|_| invalid_request())?);
        }
        Value::Number(number) => {
            let value = number.as_f64().ok_or_else(invalid_request)?;
            if !value.is_finite() {
                return Err(invalid_request());
            }
            if value == 0.0 {
                output.push('0');
            } else {
                let mut buffer = ryu_js::Buffer::new();
                output.push_str(buffer.format_finite(value));
            }
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical(item, depth + 1, output)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| compare_code_units(left, right));
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&serde_json::to_string(key).map_err(|_| invalid_request())?);
                output.push(':');
                write_canonical(&map[*key], depth + 1, output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

/// Compare strings by UTF-16 code units, independently of locale.
fn compare_code_units(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

fn is_url_safe_token(value: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Validate `authentication` params independently of delegation.
pub fn assert_connect_authentication_params(
    value: &Value,
) -> Result<(), ConnectAuthenticationError> {
    let object = value.as_object().ok_or_else(invalid_request)?;
    if object.len() != 3
        || !object.contains_key("version")
        || !object.contains_key("audience")
        || !object.contains_key("challenge")
    {
        return Err(invalid_request());
    }
    let version = object
        .get("version")
        .and_then(Value::as_f64)
        .filter(|version| *version == 1.0)
        .ok_or_else(invalid_request)?;
    let _ = version;
    let audience = object
        .get("audience")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    let challenge = object
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    if utf16_len(audience) > 2_048 || !is_url_safe_token(challenge, 22, 128) {
        return Err(invalid_request());
    }
    let parsed = url::Url::parse(audience).map_err(|_| invalid_request())?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.query().is_some()
    {
        return Err(invalid_request());
    }
    let origin = parsed.origin().ascii_serialization();
    if parsed.as_str() != audience && origin != audience {
        return Err(invalid_request());
    }
    Ok(())
}

/// Digest of the raw request payload, covering the full request before any
/// transport display-metadata overrides.
pub fn connect_authentication_request_digest(
    raw_payload: &Value,
) -> Result<String, ConnectAuthenticationError> {
    assert_connect_request_authentication(raw_payload)?;
    let encoded = canonical_json(raw_payload)?;
    let digest = Sha256::digest(encoded.as_bytes());
    Ok(b64u_encode(&digest))
}

/// Authentication-only requests never carry a delegated permission or
/// credential request.
pub fn assert_connect_authentication_request(
    payload: &Value,
) -> Result<(), ConnectAuthenticationError> {
    assert_connect_request_authentication(payload)?;
    if payload.get("requestType").and_then(Value::as_str) != Some("authenticate") {
        return Err(invalid_request());
    }
    Ok(())
}

fn assert_authentication_reply(
    payload: &Value,
    audience: &str,
    request_type: Option<&str>,
    delegate_did_present: bool,
) -> Result<(), ConnectAuthenticationError> {
    let reply = payload
        .get("reply")
        .and_then(Value::as_object)
        .ok_or_else(invalid_request)?;
    let mode = reply
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    if !matches!(mode, "post_message" | "direct_post" | "redirect") {
        return Err(invalid_request());
    }
    if mode == "post_message" {
        return Ok(());
    }
    let callback_url = reply
        .get("callbackUrl")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    validate_callback_url(callback_url).map_err(|_| invalid_request())?;
    let redirect_uri = if mode == "redirect" {
        let redirect_uri = reply
            .get("redirectUri")
            .and_then(Value::as_str)
            .ok_or_else(invalid_request)?;
        validate_redirect_uri(redirect_uri).map_err(|_| invalid_request())?;
        Some(redirect_uri)
    } else {
        None
    };
    let Some(redirect_uri) = redirect_uri else {
        return Ok(());
    };
    let parsed_redirect = url::Url::parse(redirect_uri).map_err(|_| invalid_request())?;
    let parsed_audience = url::Url::parse(audience).map_err(|_| invalid_request())?;
    if parsed_redirect.scheme() != "https"
        || parsed_redirect.origin().ascii_serialization()
            != parsed_audience.origin().ascii_serialization()
    {
        return Err(invalid_request());
    }
    if delegate_did_present && request_type != Some("refresh") {
        return Err(invalid_request());
    }
    Ok(())
}

fn assert_authentication_request_fields(payload: &Value) -> Result<(), ConnectAuthenticationError> {
    let object = payload.as_object().ok_or_else(invalid_request)?;
    let client_did = object
        .get("clientDid")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    let nonce = object
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    let state = object
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    let parsed_client = client_did
        .parse::<DIDBuf>()
        .map_err(|_| invalid_request())?;
    if parsed_client.as_str() != client_did || parsed_client.method_name() != "jwk" {
        return Err(invalid_request());
    }
    let app_name = object
        .get("appName")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;
    let app_name_len = utf16_len(app_name);
    if app_name_len == 0 || app_name_len > 256 {
        return Err(invalid_request());
    }
    if !is_url_safe_token(nonce, 22, 128) || !is_url_safe_token(state, 22, 128) {
        return Err(invalid_request());
    }
    let permission_requests = object
        .get("permissionRequests")
        .and_then(Value::as_array)
        .ok_or_else(invalid_request)?;
    if permission_requests.len() > 32 {
        return Err(invalid_request());
    }
    let supported_methods = object
        .get("supportedDidMethods")
        .and_then(Value::as_array)
        .ok_or_else(invalid_request)?;
    if supported_methods.is_empty() || supported_methods.len() > 8 {
        return Err(invalid_request());
    }
    let mut seen_methods: Vec<&str> = Vec::with_capacity(supported_methods.len());
    for method in supported_methods {
        let method = method.as_str().ok_or_else(invalid_request)?;
        if !method.strip_prefix("did:").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        }) || seen_methods.contains(&method)
        {
            return Err(invalid_request());
        }
        seen_methods.push(method);
    }
    let response_key = object
        .get("responseKey")
        .ok_or_else(invalid_request)?
        .clone();
    serde_json::from_value::<X25519PublicJwk>(response_key).map_err(|_| invalid_request())?;
    Ok(())
}

/// Validate the complete JSON context of combined and authentication-only
/// requests before consent.
pub fn assert_connect_request_authentication(
    payload: &Value,
) -> Result<(), ConnectAuthenticationError> {
    let object = payload.as_object().ok_or_else(invalid_request)?;
    let authentication = object.get("authentication").ok_or_else(invalid_request)?;
    assert_connect_authentication_params(authentication)?;
    assert_authentication_request_fields(payload)?;
    let audience = authentication
        .get("audience")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?;

    let request_type = match object.get("requestType") {
        None => None,
        Some(Value::String(request_type)) => match request_type.as_str() {
            "connect" | "refresh" | "authenticate" => Some(request_type.as_str()),
            _ => return Err(invalid_request()),
        },
        Some(_) => return Err(invalid_request()),
    };
    let delegate_did_present = object.contains_key("delegateDid");
    let ttl_present = object.contains_key("requestedSessionTtlSeconds");

    assert_authentication_reply(payload, audience, request_type, delegate_did_present)?;

    if request_type == Some("authenticate") {
        let permission_requests = object
            .get("permissionRequests")
            .and_then(Value::as_array)
            .ok_or_else(invalid_request)?;
        if !permission_requests.is_empty() || delegate_did_present || ttl_present {
            return Err(invalid_request());
        }
    }
    if request_type == Some("refresh") && !delegate_did_present {
        return Err(invalid_request());
    }
    let canonical = canonical_json(payload)?;
    if canonical.len() > CONNECT_AUTHENTICATION_MAX_REQUEST_BYTES {
        return Err(invalid_request());
    }
    Ok(())
}

/// Signing algorithms allowed for owner authentication proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningAlgorithm {
    EdDsa,
    Es256K,
    Es256,
}

impl SigningAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256K => "ES256K",
            Self::Es256 => "ES256",
        }
    }

    fn from_jws_alg(value: &str) -> Option<Self> {
        match value {
            "EdDSA" => Some(Self::EdDsa),
            "ES256K" => Some(Self::Es256K),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }

    fn jws_algorithm(&self) -> ssi_jwk::Algorithm {
        match self {
            Self::EdDsa => ssi_jwk::Algorithm::EdDSA,
            Self::Es256K => ssi_jwk::Algorithm::ES256K,
            Self::Es256 => ssi_jwk::Algorithm::ES256,
        }
    }
}

/// Host-supplied signer mirroring TS `getSigner`: the wallet signs through
/// its key manager and never exports owner key material.
pub trait OwnerAuthenticationSigner: Send + Sync {
    fn algorithm(&self) -> SigningAlgorithm;
    fn key_id(&self) -> &str;
    fn sign<'a>(
        &'a self,
        signing_input: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ConnectAuthenticationError>> + Send + 'a>>;
}

/// Binding facts checked when consuming a service-issued challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectAuthenticationReplayBinding {
    pub audience: String,
    pub challenge: String,
    pub subject: String,
    pub request_digest: String,
    pub expires_at: i64,
}

/// Service-owned atomic replay store keyed by (audience, challenge).
/// Returns `false` for a challenge the service never issued, an expired or
/// consumed transaction, or a binding that differs from the stored context.
pub trait ConnectAuthenticationReplayStore: Send + Sync {
    fn consume<'a>(
        &'a self,
        binding: ConnectAuthenticationReplayBinding,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
}

/// Cryptographically verified proof facts. Does not assert that the service
/// consumed the challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedConnectAuthentication {
    pub proof: String,
    pub subject: String,
    pub audience: String,
    pub challenge: String,
    pub request_digest: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub method_id: String,
}

/// Independent service expectation for a proof verification.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedAuthentication<'a> {
    pub audience: &'a str,
    pub challenge: &'a str,
}

/// Inputs for preflighting an owner authentication proof before side effects.
pub struct PrepareOwnerAuthenticationProofParams<'a> {
    pub request_payload: &'a Value,
    pub subject: &'a str,
    pub document: &'a Document,
    pub method_id: Option<&'a str>,
    pub signer: Arc<dyn OwnerAuthenticationSigner>,
}

/// A preflighted proof whose 300 s lifetime starts only at [`Self::sign`].
pub struct PreparedOwnerAuthenticationProof {
    subject: String,
    audience: String,
    challenge: String,
    request_digest: String,
    algorithm: SigningAlgorithm,
    method_id: String,
    signer: Arc<dyn OwnerAuthenticationSigner>,
}

impl fmt::Debug for PreparedOwnerAuthenticationProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedOwnerAuthenticationProof")
            .field("subject", &self.subject)
            .field("audience", &self.audience)
            .field("algorithm", &self.algorithm)
            .field("method_id", &self.method_id)
            .finish_non_exhaustive()
    }
}

impl PreparedOwnerAuthenticationProof {
    /// Mints the proof once the approved operation is ready. `now` is Unix
    /// seconds; the proof lifetime starts here, not during preflight.
    pub async fn sign(&self, now: i64) -> Result<String, ConnectAuthenticationError> {
        assert_now(now)?;
        let header_value = json!({
            "alg": self.algorithm.as_str(),
            "kid": self.method_id,
            "typ": CONNECT_OWNER_AUTHENTICATION_TYP,
        });
        let payload_value = json!({
            "iss": self.subject,
            "sub": self.subject,
            "aud": self.audience,
            "nonce": self.challenge,
            "request_hash": self.request_digest,
            "purpose": PURPOSE,
            "iat": now,
            "exp": now + CONNECT_AUTHENTICATION_MAX_AGE_SECONDS,
        });
        let header = b64u_encode(canonical_json(&header_value)?.as_bytes());
        let payload = b64u_encode(canonical_json(&payload_value)?.as_bytes());
        let signing_input = format!("{header}.{payload}");
        let signature = self.signer.sign(signing_input.as_bytes()).await?;
        Ok(format!("{signing_input}.{}", b64u_encode(&signature)))
    }
}

/// Snapshot the full request and validate its owner authentication key
/// before any permission side effects.
pub fn prepare_owner_authentication_proof(
    params: PrepareOwnerAuthenticationProofParams<'_>,
) -> Result<PreparedOwnerAuthenticationProof, ConnectAuthenticationError> {
    let PrepareOwnerAuthenticationProofParams {
        request_payload,
        subject,
        document,
        method_id,
        signer,
    } = params;
    let snapshot = request_payload.clone();
    let request_digest = connect_authentication_request_digest(&snapshot)?;
    assert_provider(&snapshot, subject)?;
    let method = authentication_method(document, subject, method_id)?;
    assert_live_signing_method(document, subject, &method)?;
    if signer.algorithm() != method.algorithm
        || absolute_method_id(signer.key_id(), subject) != method.id
    {
        return Err(ConnectAuthenticationFailure::UnsupportedKey.into());
    }
    // Re-check the live binding after signer acquisition, mirroring the TS
    // preparation sequence.
    assert_live_signing_method(document, subject, &method)?;
    let authentication = snapshot
        .get("authentication")
        .and_then(Value::as_object)
        .ok_or_else(invalid_request)?;
    let audience = authentication
        .get("audience")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?
        .to_string();
    let challenge = authentication
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?
        .to_string();
    Ok(PreparedOwnerAuthenticationProof {
        subject: subject.to_string(),
        audience,
        challenge,
        request_digest,
        algorithm: method.algorithm,
        method_id: method.id,
        signer,
    })
}

/// Sign with an owner authentication method through its KMS; never export an
/// owner key.
pub async fn create_owner_authentication_proof(
    params: PrepareOwnerAuthenticationProofParams<'_>,
    now: i64,
) -> Result<String, ConnectAuthenticationError> {
    prepare_owner_authentication_proof(params)?.sign(now).await
}

/// Verify an owner proof against this exact request, independently of the
/// outer ephemeral Connect signer. Default DID resolution has no persistent
/// cache. `expected` must come from the service's configured audience and its
/// own outstanding transaction; `request_payload` must be that transaction's
/// stored raw request.
pub async fn verify_owner_authentication_proof(
    proof: &str,
    request_payload: &Value,
    expected: ExpectedAuthentication<'_>,
    provider_did: &str,
    resolver: &dyn DidResolver,
    clock: &(dyn Fn() -> i64 + Send + Sync),
    replay_store: &dyn ConnectAuthenticationReplayStore,
) -> Result<VerifiedConnectAuthentication, ConnectAuthenticationError> {
    let expected_params = json!({
        "version": 1,
        "audience": expected.audience,
        "challenge": expected.challenge,
    });
    assert_connect_authentication_params(&expected_params)?;
    let snapshot = request_payload.clone();
    assert_connect_request_authentication(&snapshot)?;
    let authentication = snapshot
        .get("authentication")
        .and_then(Value::as_object)
        .ok_or_else(invalid_request)?;
    let audience = authentication
        .get("audience")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?
        .to_string();
    let challenge = authentication
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(invalid_request)?
        .to_string();
    if audience != expected.audience || challenge != expected.challenge {
        return Err(ConnectAuthenticationFailure::ContextMismatch.into());
    }
    let request_digest = connect_authentication_request_digest(&snapshot)?;
    assert_provider(&snapshot, provider_did)?;

    let invalid_proof =
        || ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidProof);
    if utf16_len(proof) > MAX_PROOF_BYTES {
        return Err(invalid_proof());
    }
    let parts: Vec<&str> = proof.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    {
        return Err(invalid_proof());
    }
    let (encoded_header, encoded_payload, encoded_signature) = (parts[0], parts[1], parts[2]);
    let header = decode_jwt_object(encoded_header)?;
    let payload = decode_jwt_object(encoded_payload)?;
    if header.len() != 3
        || !["alg", "kid", "typ"]
            .iter()
            .all(|key| header.contains_key(*key))
    {
        return Err(invalid_proof());
    }
    if header.get("typ").and_then(Value::as_str) != Some(CONNECT_OWNER_AUTHENTICATION_TYP) {
        return Err(invalid_proof());
    }
    let header_kid = header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| utf16_len(kid) <= 2_048)
        .ok_or_else(invalid_proof)?
        .to_string();
    let header_alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(SigningAlgorithm::from_jws_alg)
        .ok_or_else(invalid_proof)?;
    const PAYLOAD_KEYS: [&str; 8] = [
        "iss",
        "sub",
        "aud",
        "nonce",
        "request_hash",
        "purpose",
        "iat",
        "exp",
    ];
    if payload.len() != PAYLOAD_KEYS.len()
        || !PAYLOAD_KEYS.iter().all(|key| payload.contains_key(*key))
    {
        return Err(invalid_proof());
    }

    let context_matches = payload.get("iss").and_then(Value::as_str) == Some(provider_did)
        && payload.get("sub").and_then(Value::as_str) == Some(provider_did)
        && payload.get("aud").and_then(Value::as_str) == Some(audience.as_str())
        && payload.get("nonce").and_then(Value::as_str) == Some(challenge.as_str())
        && payload.get("request_hash").and_then(Value::as_str) == Some(request_digest.as_str())
        && payload.get("purpose").and_then(Value::as_str) == Some(PURPOSE);
    if !context_matches {
        return Err(ConnectAuthenticationFailure::ContextMismatch.into());
    }
    let (issued_at, expires_at) = assert_proof_time_window(&payload, clock())?;

    let resolution = resolver.resolve(provider_did).await.map_err(|_| {
        ConnectAuthenticationError::from(ConnectAuthenticationFailure::DidResolution)
    })?;
    if resolution.document_metadata.deactivated == Some(true) {
        return Err(ConnectAuthenticationFailure::DidResolution.into());
    }
    let method = authentication_method(&resolution.document, provider_did, Some(&header_kid))?;
    if method.algorithm != header_alg {
        return Err(ConnectAuthenticationFailure::UnsupportedKey.into());
    }
    verify_proof_signature(
        &method.public_key_jwk,
        method.algorithm,
        encoded_header,
        encoded_payload,
        encoded_signature,
    )?;
    let _ = assert_proof_time_window(&payload, clock())?;
    let verified = VerifiedConnectAuthentication {
        proof: proof.to_string(),
        subject: provider_did.to_string(),
        audience,
        challenge,
        request_digest,
        issued_at,
        expires_at,
        method_id: method.id.clone(),
    };
    let binding = ConnectAuthenticationReplayBinding {
        audience: verified.audience.clone(),
        challenge: verified.challenge.clone(),
        subject: verified.subject.clone(),
        request_digest: verified.request_digest.clone(),
        expires_at: verified.expires_at,
    };
    if !replay_store.consume(binding).await {
        return Err(ConnectAuthenticationFailure::ReplayedProof.into());
    }
    let _ = assert_proof_time_window(&payload, clock())?;
    Ok(verified)
}

fn decode_jwt_object(segment: &str) -> Result<Map<String, Value>, ConnectAuthenticationError> {
    let bytes = b64u_decode(segment).map_err(|_| {
        ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidProof)
    })?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
        ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidProof)
    })?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidProof))
}

fn verify_proof_signature(
    key: &Value,
    algorithm: SigningAlgorithm,
    encoded_header: &str,
    encoded_payload: &str,
    encoded_signature: &str,
) -> Result<(), ConnectAuthenticationError> {
    let invalid_signature =
        || ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidSignature);
    let signature = b64u_decode(encoded_signature).map_err(|_| invalid_signature())?;
    if signature.len() != 64 {
        return Err(invalid_signature());
    }
    let jwk: JWK = serde_json::from_value(key.clone()).map_err(|_| invalid_signature())?;
    let signing_input = format!("{encoded_header}.{encoded_payload}");
    ssi_jws::verify_bytes(
        algorithm.jws_algorithm(),
        signing_input.as_bytes(),
        &jwk,
        &signature,
    )
    .map_err(|_| invalid_signature())
}

fn assert_provider(request: &Value, provider_did: &str) -> Result<(), ConnectAuthenticationError> {
    let mismatch =
        || ConnectAuthenticationError::from(ConnectAuthenticationFailure::ContextMismatch);
    let parsed = provider_did.parse::<DIDBuf>().map_err(|_| mismatch())?;
    if parsed.as_str() != provider_did || utf16_len(provider_did) > 2_048 {
        return Err(mismatch());
    }
    let object = request.as_object().ok_or_else(mismatch)?;
    if object.get("clientDid").and_then(Value::as_str) == Some(provider_did)
        || object.get("delegateDid").and_then(Value::as_str) == Some(provider_did)
    {
        return Err(mismatch());
    }
    let method_uri = format!("did:{}", parsed.method_name());
    let supported = object
        .get("supportedDidMethods")
        .and_then(Value::as_array)
        .is_some_and(|methods| {
            methods
                .iter()
                .any(|method| method.as_str() == Some(method_uri.as_str()))
        });
    if !supported {
        return Err(mismatch());
    }
    if let Some(expected_provider) = object.get("expectedProviderDid") {
        if expected_provider.as_str() != Some(provider_did) {
            return Err(mismatch());
        }
    }
    Ok(())
}

fn assert_now(now: i64) -> Result<(), ConnectAuthenticationError> {
    const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
    if !(0..=MAX_SAFE_INTEGER - CONNECT_AUTHENTICATION_MAX_AGE_SECONDS).contains(&now) {
        return Err(ConnectAuthenticationFailure::ExpiredProof.into());
    }
    Ok(())
}

fn safe_integer_value(value: &Value) -> Option<i64> {
    let number = value.as_f64()?;
    if !number.is_finite() || number.fract() != 0.0 {
        return None;
    }
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    if number < -MAX_SAFE || number > MAX_SAFE {
        return None;
    }
    Some(number as i64)
}

fn assert_proof_time_window(
    payload: &Map<String, Value>,
    checked_at: i64,
) -> Result<(i64, i64), ConnectAuthenticationError> {
    assert_now(checked_at)?;
    let expired = || ConnectAuthenticationError::from(ConnectAuthenticationFailure::ExpiredProof);
    let issued_at = payload
        .get("iat")
        .and_then(safe_integer_value)
        .ok_or_else(expired)?;
    let expires_at = payload
        .get("exp")
        .and_then(safe_integer_value)
        .ok_or_else(expired)?;
    if issued_at < 0
        || expires_at <= issued_at
        || expires_at - issued_at > CONNECT_AUTHENTICATION_MAX_AGE_SECONDS
        || issued_at > checked_at.saturating_add(CLOCK_SKEW_SECONDS)
        || checked_at >= expires_at
    {
        return Err(expired());
    }
    Ok((issued_at, expires_at))
}

struct SelectedAuthenticationMethod {
    id: String,
    algorithm: SigningAlgorithm,
    public_key_jwk: Value,
}

fn absolute_method_id(value: &str, subject: &str) -> String {
    if value.starts_with('#') {
        format!("{subject}{value}")
    } else {
        value.to_string()
    }
}

fn auth_entry_absolute_id(entry: &ValueOrReference, document: &Document, subject: &str) -> String {
    let raw = match entry {
        ValueOrReference::Reference(reference) => {
            reference.resolve(&document.id).as_str().to_string()
        }
        ValueOrReference::Value(method) => method.id.to_string(),
    };
    absolute_method_id(&raw, subject)
}

fn authentication_method(
    document: &Document,
    subject: &str,
    selected: Option<&str>,
) -> Result<SelectedAuthenticationMethod, ConnectAuthenticationError> {
    let unsupported =
        || ConnectAuthenticationError::from(ConnectAuthenticationFailure::UnsupportedKey);
    if document.id.as_str() != subject {
        return Err(unsupported());
    }
    let authentication = &document.verification_relationships.authentication;
    if authentication.is_empty()
        || authentication.len() > 64
        || document.verification_method.len() > 64
    {
        return Err(unsupported());
    }
    let first_id = auth_entry_absolute_id(&authentication[0], document, subject);
    let selected_id = match selected {
        Some(selected) => absolute_method_id(selected, subject),
        None => first_id,
    };
    let mut matching: Vec<&ValueOrReference> = Vec::new();
    for entry in authentication {
        if auth_entry_absolute_id(entry, document, subject) == selected_id {
            matching.push(entry);
        }
    }
    if matching.len() != 1 {
        return Err(unsupported());
    }
    let prefix = format!("{subject}#");
    if !selected_id.starts_with(&prefix) || selected_id.len() <= prefix.len() {
        return Err(unsupported());
    }
    let mut resolved: Vec<&ssi_dids_core::document::DIDVerificationMethod> = Vec::new();
    match matching[0] {
        ValueOrReference::Reference(_) => {
            for method in &document.verification_method {
                if absolute_method_id(&method.id.to_string(), subject) == selected_id {
                    resolved.push(method);
                }
            }
        }
        ValueOrReference::Value(method) => resolved.push(method),
    }
    if resolved.len() != 1 {
        return Err(unsupported());
    }
    let method = resolved[0];
    if method.controller.as_str() != subject {
        return Err(unsupported());
    }
    let public_key_jwk = method
        .properties
        .get("publicKeyJwk")
        .cloned()
        .ok_or_else(unsupported)?;
    let algorithm = signing_algorithm(&public_key_jwk)?;
    Ok(SelectedAuthenticationMethod {
        id: selected_id,
        algorithm,
        public_key_jwk,
    })
}

/// BearerDid signs from `verificationMethod`, including when `authentication`
/// embeds the same method.
fn assert_live_signing_method(
    document: &Document,
    subject: &str,
    approved: &SelectedAuthenticationMethod,
) -> Result<(), ConnectAuthenticationError> {
    let unsupported =
        || ConnectAuthenticationError::from(ConnectAuthenticationFailure::UnsupportedKey);
    let live = authentication_method(document, subject, Some(&approved.id))?;
    let mut matching: Vec<&ssi_dids_core::document::DIDVerificationMethod> = Vec::new();
    for method in &document.verification_method {
        if absolute_method_id(&method.id.to_string(), subject) == approved.id {
            matching.push(method);
        }
    }
    if matching.len() != 1 {
        return Err(unsupported());
    }
    let method = matching[0];
    if method.controller.as_str() != subject {
        return Err(unsupported());
    }
    let live_key = method
        .properties
        .get("publicKeyJwk")
        .ok_or_else(unsupported)?;
    if !same_signing_key(&live.public_key_jwk, &approved.public_key_jwk)?
        || !same_signing_key(live_key, &approved.public_key_jwk)?
    {
        return Err(unsupported());
    }
    Ok(())
}

fn same_signing_key(left: &Value, right: &Value) -> Result<bool, ConnectAuthenticationError> {
    let left_algorithm = signing_algorithm(left)?;
    let right_algorithm = signing_algorithm(right)?;
    Ok(left_algorithm == right_algorithm
        && left.get("kty") == right.get("kty")
        && left.get("crv") == right.get("crv")
        && left.get("x") == right.get("x")
        && left.get("y") == right.get("y"))
}

fn signing_algorithm(key: &Value) -> Result<SigningAlgorithm, ConnectAuthenticationError> {
    let unsupported =
        || ConnectAuthenticationError::from(ConnectAuthenticationFailure::UnsupportedKey);
    let object = key.as_object().ok_or_else(unsupported)?;
    if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
        .iter()
        .any(|parameter| object.contains_key(*parameter))
    {
        return Err(unsupported());
    }
    let algorithm = match object.get("kty").and_then(Value::as_str) {
        Some("OKP") => {
            if !object.contains_key("x") {
                return Err(unsupported());
            }
            match object.get("crv").and_then(Value::as_str) {
                Some("Ed25519") => SigningAlgorithm::EdDsa,
                _ => return Err(unsupported()),
            }
        }
        Some("EC") => {
            if !object.contains_key("x") {
                return Err(unsupported());
            }
            match object.get("crv").and_then(Value::as_str) {
                Some("secp256k1") => SigningAlgorithm::Es256K,
                Some("P-256") => SigningAlgorithm::Es256,
                _ => return Err(unsupported()),
            }
        }
        _ => return Err(unsupported()),
    };
    if let Some(key_alg) = object.get("alg") {
        if key_alg.as_str() != Some(algorithm.as_str()) {
            return Err(unsupported());
        }
    }
    Ok(algorithm)
}

/// Uncached resolver over exactly the two DID methods owner authentication
/// allows: `did:dht` and `did:jwk`.
pub struct DefaultAuthenticationResolver {
    dht: DhtResolver,
}

impl DefaultAuthenticationResolver {
    pub fn new() -> Self {
        Self {
            dht: new_dht_resolver(DhtResolverConfig::default()),
        }
    }
}

impl Default for DefaultAuthenticationResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DidResolver for DefaultAuthenticationResolver {
    fn resolve<'a>(
        &'a self,
        did: &'a str,
    ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
        Box::pin(async move {
            let parsed: DIDBuf = did.parse().map_err(|_| ResolverError::InvalidDid)?;
            match parsed.method_name() {
                "jwk" => JwkResolver.resolve(&parsed).await,
                "dht" => DidMethodResolver::resolve(&self.dht, &parsed).await,
                method => Err(ResolverError::MethodNotSupported(method.to_string())),
            }
        })
    }
}

/// Builds the uncached `[did:dht, did:jwk]` resolver helper.
pub fn uncached_authentication_resolver() -> DefaultAuthenticationResolver {
    DefaultAuthenticationResolver::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn golden_request(entries_reversed: bool) -> Value {
        let client_did = "did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IjExcVlBWUt4Q3JmVlNfN1R5V1FIT2c3aGN2UGFwaU1scndJYWFQY0hVUm8ifQ";
        let entries: Vec<(&str, &str)> = vec![
            ("\u{E000}", "private-use"),
            ("\u{10000}", "supplementary"),
            ("é", "composed"),
            ("e\u{0301}", "decomposed"),
            ("a", "lower"),
            ("Z", "upper-late"),
            ("A", "upper-early"),
        ];
        let mut client_metadata = serde_json::Map::new();
        if entries_reversed {
            for (key, value) in entries.iter().rev() {
                client_metadata.insert((*key).to_string(), json!(value));
            }
        } else {
            for (key, value) in entries.iter() {
                client_metadata.insert((*key).to_string(), json!(value));
            }
        }
        json!({
            "clientDid": client_did,
            "appName": "Canonical fixture",
            "permissionRequests": [],
            "requestType": "authenticate",
            "authentication": {
                "version": 1,
                "audience": "https://identity.example",
                "challenge": "ABCDEFGHIJKLMNOPQRSTUV"
            },
            "nonce": "abcdefghijklmnopqrstuv",
            "state": "zyxwvutsrqponmlkjihgfea",
            "supportedDidMethods": ["did:jwk"],
            "responseKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            },
            "reply": {"mode": "post_message"},
            "clientMetadata": client_metadata
        })
    }

    #[test]
    fn golden_digest_matches_ts_vector_and_key_order() {
        // Covers: ENBOX-CONNECT-013
        let expected = "1wk99C4CLgQLCBI5q_0_t_XB7Jr04RE7_sac9CGephE";
        assert_eq!(
            connect_authentication_request_digest(&golden_request(false)).unwrap(),
            expected
        );
        assert_eq!(
            connect_authentication_request_digest(&golden_request(true)).unwrap(),
            expected
        );
    }

    #[test]
    fn canonical_numbers_follow_ecmascript_formatting() {
        // Covers: ENBOX-CONNECT-013
        let cases = [
            (json!(3600.0), "3600"),
            (json!(-0.0), "0"),
            (json!(1e21), "1e+21"),
            (json!(1e-7), "1e-7"),
            (json!(0.000001), "0.000001"),
            (json!(9007199254740993u64), "9007199254740992"),
        ];
        for (value, expected) in cases {
            assert_eq!(canonical_json(&value).unwrap(), expected, "{value:?}");
        }
    }

    #[test]
    fn canonical_depth_is_bounded() {
        // Covers: ENBOX-CONNECT-013
        let mut nested = json!(null);
        for _ in 0..33 {
            nested = json!([nested]);
        }
        assert!(canonical_json(&nested).is_err());
        let mut at_limit = json!(null);
        for _ in 0..32 {
            at_limit = json!([at_limit]);
        }
        assert!(canonical_json(&at_limit).is_ok());
    }

    fn valid_authenticate_request() -> Value {
        json!({
            "clientDid": "did:jwk:eyJr",
            "appName": "Test App",
            "permissionRequests": [],
            "requestType": "authenticate",
            "authentication": {
                "version": 1,
                "audience": "https://identity.example",
                "challenge": "ABCDEFGHIJKLMNOPQRSTUV"
            },
            "nonce": "abcdefghijklmnopqrstuv",
            "state": "zyxwvutsrqponmlkjihgfea",
            "supportedDidMethods": ["did:dht", "did:jwk"],
            "responseKey": {
                "kty": "OKP",
                "crv": "X25519",
                "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            },
            "reply": {"mode": "direct_post", "callbackUrl": "https://identity.example/callback"}
        })
    }

    #[test]
    fn malformed_authentication_params_matrix() {
        // Covers: ENBOX-CONNECT-013
        let base = valid_authenticate_request();
        let mut cases: Vec<(&str, Value)> = Vec::new();
        let mut params = base["authentication"].clone();
        params["version"] = json!(2);
        cases.push(("version", json!({"authentication": params})));
        let mut params = base["authentication"].clone();
        params["extra"] = json!(true);
        cases.push(("extra key", json!({"authentication": params})));
        for audience in [
            "http://identity.example",
            "https://identity.example?x=1",
            "https://identity.example#frag",
            "https://user:pass@identity.example",
            "https://IDENTITY.example",
        ] {
            let mut params = base["authentication"].clone();
            params["audience"] = json!(audience);
            cases.push(("audience", json!({"authentication": params})));
        }
        for challenge in ["too-short", "ABCDEFGHIJKLMNOPQRST!", &"A".repeat(129)] {
            let mut params = base["authentication"].clone();
            params["challenge"] = json!(challenge);
            cases.push(("challenge", json!({"authentication": params})));
        }
        for (label, mutation) in cases {
            let mut request = base.clone();
            request["authentication"] = mutation["authentication"].clone();
            assert!(
                connect_authentication_request_digest(&request).is_err(),
                "{label}"
            );
            assert!(
                assert_connect_request_authentication(&request).is_err(),
                "{label}"
            );
        }
    }

    #[test]
    fn malformed_auth_request_matrix() {
        // Covers: ENBOX-CONNECT-013
        let base = valid_authenticate_request();
        type Mutation = Box<dyn Fn(&mut Value)>;
        let mutations: Vec<(&str, Mutation)> = vec![
            (
                "client not did:jwk",
                Box::new(|r| r["clientDid"] = json!("did:dht:abc")),
            ),
            (
                "client path",
                Box::new(|r| r["clientDid"] = json!("did:jwk:eyJr/path")),
            ),
            ("appName empty", Box::new(|r| r["appName"] = json!(""))),
            (
                "appName long",
                Box::new(|r| r["appName"] = json!("a".repeat(257))),
            ),
            ("nonce short", Box::new(|r| r["nonce"] = json!("short"))),
            (
                "state invalid",
                Box::new(|r| r["state"] = json!("bad state!")),
            ),
            (
                "permission on authenticate",
                Box::new(|r| r["permissionRequests"] = json!([{}])),
            ),
            (
                "delegate on authenticate",
                Box::new(|r| r["delegateDid"] = json!("did:example:d")),
            ),
            (
                "ttl on authenticate",
                Box::new(|r| r["requestedSessionTtlSeconds"] = json!(60)),
            ),
            (
                "refresh without delegate",
                Box::new(|r| r["requestType"] = json!("refresh")),
            ),
            (
                "unknown requestType",
                Box::new(|r| r["requestType"] = json!("other")),
            ),
            (
                "null requestType",
                Box::new(|r| r["requestType"] = json!(null)),
            ),
            (
                "methods empty",
                Box::new(|r| r["supportedDidMethods"] = json!([])),
            ),
            (
                "methods duplicate",
                Box::new(|r| r["supportedDidMethods"] = json!(["did:jwk", "did:jwk"])),
            ),
            (
                "methods invalid",
                Box::new(|r| r["supportedDidMethods"] = json!(["jwk"])),
            ),
            (
                "methods too many",
                Box::new(|r| {
                    r["supportedDidMethods"] = json!([
                        "did:a", "did:b", "did:c", "did:d", "did:e", "did:f", "did:g", "did:h",
                        "did:i"
                    ])
                }),
            ),
            (
                "responseKey private",
                Box::new(|r| {
                    r["responseKey"]["d"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                }),
            ),
            (
                "reply unknown mode",
                Box::new(|r| r["reply"] = json!({"mode": "other"})),
            ),
            (
                "redirect http",
                Box::new(
                    |r| r["reply"] = json!({"mode":"redirect","callbackUrl":"https://identity.example/callback","redirectUri":"http://identity.example/return"}),
                ),
            ),
            (
                "redirect origin mismatch",
                Box::new(
                    |r| r["reply"] = json!({"mode":"redirect","callbackUrl":"https://identity.example/callback","redirectUri":"https://other.example/return"}),
                ),
            ),
            (
                "redirect delegate",
                Box::new(|r| {
                    r["reply"] = json!({"mode":"redirect","callbackUrl":"https://identity.example/callback","redirectUri":"https://identity.example/return"});
                    r["delegateDid"] = json!("did:example:d");
                    r["requestType"] = json!("connect");
                    r["permissionRequests"] = json!([]);
                }),
            ),
            (
                "oversized request",
                Box::new(|r| r["clientMetadata"] = json!({"blob": "a".repeat(262_200)})),
            ),
        ];
        for (label, mutate) in mutations {
            let mut request = base.clone();
            mutate(&mut request);
            assert!(
                connect_authentication_request_digest(&request).is_err(),
                "{label}"
            );
        }
        // Sanity: a well-formed request and a refresh-with-delegate both pass.
        assert!(connect_authentication_request_digest(&base).is_ok());
        let mut refresh = base.clone();
        refresh["requestType"] = json!("refresh");
        refresh["delegateDid"] = json!("did:example:delegate");
        assert!(connect_authentication_request_digest(&refresh).is_ok());
        // An authentication-bearing hybrid connect request also passes.
        let mut hybrid = base.clone();
        hybrid["requestType"] = json!("connect");
        assert!(connect_authentication_request_digest(&hybrid).is_ok());
    }

    #[test]
    fn lone_surrogates_are_rejected_at_json_parse() {
        // Covers: ENBOX-CONNECT-013
        // Documented divergence: TS carries lone UTF-16 surrogates through JSON;
        // serde_json rejects them because Rust strings are strictly UTF-8.
        assert!(serde_json::from_str::<Value>(r#"{"appName":"high\ud800"}"#).is_err());
        assert!(serde_json::from_str::<Value>(r#"{"appName":"low\udfff"}"#).is_err());
        assert!(serde_json::from_str::<Value>(r#"{"appName":"paired\ud800\udc00"}"#).is_ok());
    }

    #[test]
    fn authentication_only_requires_authenticate_type() {
        // Covers: ENBOX-CONNECT-013
        let base = valid_authenticate_request();
        assert!(assert_connect_authentication_request(&base).is_ok());
        let mut hybrid = base;
        hybrid["requestType"] = json!("connect");
        assert!(assert_connect_request_authentication(&hybrid).is_ok());
        assert!(assert_connect_authentication_request(&hybrid).is_err());
    }

    mod proof {
        use super::*;
        use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use dwn_rs_core::auth::resolver::{Resolution, ResolverError, ResolverFuture};
        use serde_json::Map;
        use ssi_dids_core::Document;

        const NOW: i64 = 1_800_000_000;
        const AUDIENCE: &str = "https://identity.example";
        const CHALLENGE: &str = "ABCDEFGHIJKLMNOPQRSTUV";

        struct TestSigner {
            algorithm: SigningAlgorithm,
            key_id: String,
            jwk: JWK,
        }

        impl OwnerAuthenticationSigner for TestSigner {
            fn algorithm(&self) -> SigningAlgorithm {
                self.algorithm
            }

            fn key_id(&self) -> &str {
                &self.key_id
            }

            fn sign<'a>(
                &'a self,
                signing_input: &'a [u8],
            ) -> Pin<
                Box<dyn Future<Output = Result<Vec<u8>, ConnectAuthenticationError>> + Send + 'a>,
            > {
                Box::pin(async move {
                    ssi_jws::sign_bytes(self.algorithm.jws_algorithm(), signing_input, &self.jwk)
                        .map_err(|_| ConnectAuthenticationFailure::InvalidSignature.into())
                })
            }
        }

        struct Owner {
            did: String,
            method_id: String,
            document: Document,
            signer: Arc<TestSigner>,
        }

        fn owner_for(algorithm: &str) -> Owner {
            let (signing_algorithm, jwk) = match algorithm {
                "EdDSA" => (
                    SigningAlgorithm::EdDsa,
                    JWK::generate_ed25519().expect("ed25519 key"),
                ),
                "ES256K" => (SigningAlgorithm::Es256K, JWK::generate_secp256k1()),
                "ES256" => (SigningAlgorithm::Es256, JWK::generate_p256()),
                other => panic!("unknown algorithm {other}"),
            };
            let did = "did:example:owner".to_string();
            let method_id = format!("{did}#login");
            let document: Document = serde_json::from_value(json!({
                "id": did,
                "verificationMethod": [{
                    "id": method_id,
                    "type": "JsonWebKey2020",
                    "controller": did,
                    "publicKeyJwk": serde_json::to_value(jwk.to_public()).unwrap(),
                }],
                "authentication": [method_id]
            }))
            .expect("owner document");
            let signer = Arc::new(TestSigner {
                algorithm: signing_algorithm,
                key_id: method_id.clone(),
                jwk,
            });
            Owner {
                did,
                method_id,
                document,
                signer,
            }
        }

        fn request_for(_owner_did: &str) -> Value {
            json!({
                "clientDid": "did:jwk:eyJr",
                "appName": "Test identity provider",
                "permissionRequests": [],
                "requestType": "authenticate",
                "authentication": {
                    "version": 1,
                    "audience": AUDIENCE,
                    "challenge": CHALLENGE
                },
                "nonce": "abcdefghijklmnopqrstuv",
                "state": "zyxwvutsrqponmlkjihgfea",
                "supportedDidMethods": ["did:example"],
                "responseKey": {
                    "kty": "OKP",
                    "crv": "X25519",
                    "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                },
                "reply": {"mode": "post_message"}
            })
        }

        struct StaticResolver {
            document: Option<Document>,
            deactivated: bool,
            advance: Option<(Arc<AtomicI64>, i64)>,
            resolutions: Arc<AtomicUsize>,
        }

        impl StaticResolver {
            fn for_document(document: &Document) -> Self {
                Self {
                    document: Some(document.clone()),
                    deactivated: false,
                    advance: None,
                    resolutions: Arc::new(AtomicUsize::new(0)),
                }
            }

            fn failing() -> Self {
                Self {
                    document: None,
                    deactivated: false,
                    advance: None,
                    resolutions: Arc::new(AtomicUsize::new(0)),
                }
            }

            fn deactivated(mut self) -> Self {
                self.deactivated = true;
                self
            }

            fn advancing(mut self, clock: Arc<AtomicI64>, to: i64) -> Self {
                self.advance = Some((clock, to));
                self
            }

            fn with_count(mut self, resolutions: Arc<AtomicUsize>) -> Self {
                self.resolutions = resolutions;
                self
            }
        }

        impl DidResolver for StaticResolver {
            fn resolve<'a>(
                &'a self,
                _did: &'a str,
            ) -> ResolverFuture<'a, Result<Resolution, ResolverError>> {
                Box::pin(async move {
                    self.resolutions.fetch_add(1, Ordering::SeqCst);
                    if let Some((clock, to)) = &self.advance {
                        clock.store(*to, Ordering::SeqCst);
                    }
                    let Some(document) = &self.document else {
                        return Err(ResolverError::NotFound);
                    };
                    let mut resolution = Resolution::new(document.clone());
                    if self.deactivated {
                        resolution.document_metadata.deactivated = Some(true);
                    }
                    Ok(resolution)
                })
            }
        }

        struct ReplayStore {
            expected: Option<ConnectAuthenticationReplayBinding>,
            state: Mutex<(Option<ConnectAuthenticationReplayBinding>, bool)>,
            advance: Option<(Arc<AtomicI64>, i64)>,
            consumptions: Arc<AtomicUsize>,
        }

        impl ReplayStore {
            fn accepting() -> Self {
                Self {
                    expected: None,
                    state: Mutex::new((None, false)),
                    advance: None,
                    consumptions: Arc::new(AtomicUsize::new(0)),
                }
            }

            fn expecting(binding: ConnectAuthenticationReplayBinding) -> Self {
                Self {
                    expected: Some(binding),
                    state: Mutex::new((None, false)),
                    advance: None,
                    consumptions: Arc::new(AtomicUsize::new(0)),
                }
            }

            fn advancing(mut self, clock: Arc<AtomicI64>, to: i64) -> Self {
                self.advance = Some((clock, to));
                self
            }

            fn with_count(mut self, consumptions: Arc<AtomicUsize>) -> Self {
                self.consumptions = consumptions;
                self
            }
        }

        impl ConnectAuthenticationReplayStore for ReplayStore {
            fn consume<'a>(
                &'a self,
                binding: ConnectAuthenticationReplayBinding,
            ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
                Box::pin(async move {
                    self.consumptions.fetch_add(1, Ordering::SeqCst);
                    if let Some((clock, to)) = &self.advance {
                        clock.store(*to, Ordering::SeqCst);
                    }
                    let mut state = self.state.lock().unwrap();
                    let matches = match &self.expected {
                        Some(expected) => binding == *expected,
                        None => match &state.0 {
                            Some(stored) => *stored == binding,
                            None => {
                                state.0 = Some(binding);
                                true
                            }
                        },
                    };
                    if !matches || state.1 {
                        return false;
                    }
                    state.1 = true;
                    true
                })
            }
        }

        fn mint_params<'a>(
            owner: &'a Owner,
            request: &'a Value,
        ) -> PrepareOwnerAuthenticationProofParams<'a> {
            PrepareOwnerAuthenticationProofParams {
                request_payload: request,
                subject: &owner.did,
                document: &owner.document,
                method_id: None,
                signer: owner.signer.clone(),
            }
        }

        async fn resign_with(
            proof: &str,
            signer: &TestSigner,
            header_changes: Option<Map<String, Value>>,
            payload_changes: Option<Map<String, Value>>,
        ) -> String {
            let parts: Vec<&str> = proof.split('.').collect();
            let mut header = decode_jwt_object(parts[0]).unwrap();
            let mut payload = decode_jwt_object(parts[1]).unwrap();
            for (key, value) in header_changes.unwrap_or_default() {
                header.insert(key, value);
            }
            for (key, value) in payload_changes.unwrap_or_default() {
                payload.insert(key, value);
            }
            let encoded_header =
                b64u_encode(canonical_json(&Value::Object(header)).unwrap().as_bytes());
            let encoded_payload =
                b64u_encode(canonical_json(&Value::Object(payload)).unwrap().as_bytes());
            let signing_input = format!("{encoded_header}.{encoded_payload}");
            let signature = signer.sign(signing_input.as_bytes()).await.unwrap();
            format!("{signing_input}.{}", b64u_encode(&signature))
        }

        fn expected_request<'a>() -> ExpectedAuthentication<'a> {
            ExpectedAuthentication {
                audience: AUDIENCE,
                challenge: CHALLENGE,
            }
        }

        async fn verify_with(
            proof: &str,
            request: &Value,
            owner_did: &str,
            resolver: &StaticResolver,
            store: &ReplayStore,
        ) -> Result<VerifiedConnectAuthentication, ConnectAuthenticationError> {
            let clock = || NOW;
            verify_owner_authentication_proof(
                proof,
                request,
                expected_request(),
                owner_did,
                resolver,
                &clock,
                store,
            )
            .await
        }

        #[tokio::test]
        async fn round_trips_all_three_algorithms() {
            // Covers: ENBOX-CONNECT-013
            for algorithm in ["EdDSA", "ES256K", "ES256"] {
                let owner = owner_for(algorithm);
                let request = request_for(&owner.did);
                let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                    .await
                    .unwrap();
                let header = decode_jwt_object(proof.split('.').next().unwrap()).unwrap();
                assert_eq!(header["alg"], json!(algorithm));
                assert_eq!(header["typ"], json!(CONNECT_OWNER_AUTHENTICATION_TYP));
                assert_eq!(header["kid"], json!(owner.method_id));

                let resolver = StaticResolver::for_document(&owner.document);
                let store = ReplayStore::accepting();
                let verified = verify_with(&proof, &request, &owner.did, &resolver, &store)
                    .await
                    .unwrap();
                assert_eq!(verified.proof, proof);
                assert_eq!(verified.subject, owner.did);
                assert_eq!(verified.audience, AUDIENCE);
                assert_eq!(verified.challenge, CHALLENGE);
                assert_eq!(verified.method_id, owner.method_id);
                assert_eq!(verified.issued_at, NOW);
                assert_eq!(verified.expires_at, NOW + 300);
                assert_eq!(
                    verified.request_digest,
                    connect_authentication_request_digest(&request).unwrap()
                );
            }
        }

        #[tokio::test]
        async fn prepare_snapshots_request_and_lifetime_starts_at_sign() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let prepared =
                prepare_owner_authentication_proof(mint_params(&owner, &request)).unwrap();
            let mut changed = request.clone();
            changed["appName"] = json!("Changed after preflight");
            let issued_at = NOW + 600;
            let proof = prepared.sign(issued_at).await.unwrap();
            let resolver = StaticResolver::for_document(&owner.document);
            let store = ReplayStore::accepting();
            let clock = || issued_at;
            let verified = verify_owner_authentication_proof(
                &proof,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &clock,
                &store,
            )
            .await
            .unwrap();
            assert_eq!(verified.issued_at, issued_at);
            assert_eq!(verified.expires_at, issued_at + 300);
            let error = verify_owner_authentication_proof(
                &proof,
                &changed,
                expected_request(),
                &owner.did,
                &resolver,
                &clock,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "context-mismatch");
        }

        #[tokio::test]
        async fn rejects_wrong_audience_or_challenge_before_side_effects() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            let resolutions = Arc::new(AtomicUsize::new(0));
            let consumptions = Arc::new(AtomicUsize::new(0));
            let resolver =
                StaticResolver::for_document(&owner.document).with_count(resolutions.clone());
            let store = ReplayStore::accepting().with_count(consumptions.clone());
            let clock = || NOW;
            for expected in [
                ExpectedAuthentication {
                    audience: "https://another-service.example",
                    challenge: CHALLENGE,
                },
                ExpectedAuthentication {
                    audience: "https://identity.example/",
                    challenge: CHALLENGE,
                },
                ExpectedAuthentication {
                    audience: AUDIENCE,
                    challenge: "ZYXWVUTSRQPONMLKJIHGFED",
                },
            ] {
                let error = verify_owner_authentication_proof(
                    &proof, &request, expected, &owner.did, &resolver, &clock, &store,
                )
                .await
                .unwrap_err();
                assert_eq!(error.code(), "context-mismatch");
            }
            assert_eq!(resolutions.load(Ordering::SeqCst), 0);
            assert_eq!(consumptions.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn replay_and_binding_matrix() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            let resolver = StaticResolver::for_document(&owner.document);
            let store = ReplayStore::accepting();
            verify_with(&proof, &request, &owner.did, &resolver, &store)
                .await
                .unwrap();
            let replay = verify_with(&proof, &request, &owner.did, &resolver, &store)
                .await
                .unwrap_err();
            assert_eq!(replay.code(), "replayed-proof");

            let digest = connect_authentication_request_digest(&request).unwrap();
            let wrong_binding = ConnectAuthenticationReplayBinding {
                audience: AUDIENCE.to_string(),
                challenge: CHALLENGE.to_string(),
                subject: "did:example:other".to_string(),
                request_digest: digest.clone(),
                expires_at: NOW + 300,
            };
            let expecting_wrong = ReplayStore::expecting(wrong_binding);
            let error = verify_with(&proof, &request, &owner.did, &resolver, &expecting_wrong)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "replayed-proof");

            let matching = ConnectAuthenticationReplayBinding {
                audience: AUDIENCE.to_string(),
                challenge: CHALLENGE.to_string(),
                subject: owner.did.clone(),
                request_digest: digest,
                expires_at: NOW + 300,
            };
            let expecting = ReplayStore::expecting(matching);
            verify_with(&proof, &request, &owner.did, &resolver, &expecting)
                .await
                .unwrap();
            let second = verify_with(&proof, &request, &owner.did, &resolver, &expecting)
                .await
                .unwrap_err();
            assert_eq!(second.code(), "replayed-proof");
        }

        #[tokio::test]
        async fn expiry_is_rechecked_after_resolution_and_replay_consumption() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            let clock = Arc::new(AtomicI64::new(NOW));
            let clock_fn = {
                let clock = clock.clone();
                move || clock.load(Ordering::SeqCst)
            };
            let consumptions = Arc::new(AtomicUsize::new(0));
            let resolver =
                StaticResolver::for_document(&owner.document).advancing(clock.clone(), NOW + 300);
            let store = ReplayStore::accepting().with_count(consumptions.clone());
            let error = verify_owner_authentication_proof(
                &proof,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &clock_fn,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "expired-proof");
            assert_eq!(consumptions.load(Ordering::SeqCst), 0);

            clock.store(NOW, Ordering::SeqCst);
            let resolver = StaticResolver::for_document(&owner.document);
            let consumptions = Arc::new(AtomicUsize::new(0));
            let store = ReplayStore::accepting()
                .advancing(clock.clone(), NOW + 300)
                .with_count(consumptions.clone());
            let error = verify_owner_authentication_proof(
                &proof,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &clock_fn,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "expired-proof");
            assert_eq!(consumptions.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn proof_time_window_matrix() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let resolver = StaticResolver::for_document(&owner.document);
            let store = ReplayStore::accepting();
            let clock = || NOW;
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            for expected_now in [NOW + 300, NOW + 600] {
                let error = verify_owner_authentication_proof(
                    &proof,
                    &request,
                    expected_request(),
                    &owner.did,
                    &resolver,
                    &|| expected_now,
                    &store,
                )
                .await
                .unwrap_err();
                assert_eq!(error.code(), "expired-proof");
            }
            // Future iat beyond 30 s skew.
            let future = resign_with(
                &proof,
                &owner.signer,
                None,
                Some({
                    let mut map = Map::new();
                    map.insert("iat".into(), json!(NOW + 31));
                    map.insert("exp".into(), json!(NOW + 331));
                    map
                }),
            )
            .await;
            let error = verify_owner_authentication_proof(
                &future,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &clock,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "expired-proof");
            // Overlong lifetime.
            let overlong = resign_with(
                &proof,
                &owner.signer,
                None,
                Some({
                    let mut map = Map::new();
                    map.insert("exp".into(), json!(NOW + 301));
                    map
                }),
            )
            .await;
            let error = verify_owner_authentication_proof(
                &overlong,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &clock,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "expired-proof");
            // exp == iat.
            let zero = resign_with(
                &proof,
                &owner.signer,
                None,
                Some({
                    let mut map = Map::new();
                    map.insert("exp".into(), json!(NOW));
                    map
                }),
            )
            .await;
            let error = verify_owner_authentication_proof(
                &zero,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &clock,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "expired-proof");
            // Already expired at verification time.
            let error = verify_owner_authentication_proof(
                &proof,
                &request,
                expected_request(),
                &owner.did,
                &resolver,
                &|| NOW + 300,
                &store,
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), "expired-proof");
        }

        #[tokio::test]
        async fn context_digest_forgery_and_header_matrix() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            let resolver = StaticResolver::for_document(&owner.document);
            let store = ReplayStore::accepting();

            // Changed request context or digest.
            let mut variants = Vec::new();
            for (key, value) in [
                ("appName", json!("Another application")),
                ("nonce", json!("ZYXWVUTSRQPONMLKJIHGFE")),
                ("state", json!("ZYXWVUTSRQPONMLKJIHGFE")),
            ] {
                let mut changed = request.clone();
                changed[key] = value;
                variants.push(changed);
            }
            let mut changed_auth = request.clone();
            changed_auth["authentication"]["audience"] = json!("https://another.example");
            variants.push(changed_auth);
            let mut changed_challenge = request.clone();
            changed_challenge["authentication"]["challenge"] = json!("ZYXWVUTSRQPONMLKJIHGFED");
            variants.push(changed_challenge);
            for changed in variants {
                let error = verify_with(&proof, &changed, &owner.did, &resolver, &store)
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), "context-mismatch");
            }

            // Wrong purpose.
            let wrong_purpose = resign_with(
                &proof,
                &owner.signer,
                None,
                Some({
                    let mut map = Map::new();
                    map.insert("purpose".into(), json!("permission-grant"));
                    map
                }),
            )
            .await;
            let error = verify_with(&wrong_purpose, &request, &owner.did, &resolver, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "context-mismatch");

            // Substituted owner and unsupported provider method selection.
            let error = verify_with(&proof, &request, "did:example:attacker", &resolver, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "context-mismatch");

            // Header rejections.
            for (label, header_changes, code) in [
                (
                    "extra key",
                    Some({
                        let mut map = Map::new();
                        map.insert("jwk".into(), json!({"kty": "OKP"}));
                        map
                    }),
                    "invalid-proof",
                ),
                (
                    "typ",
                    Some({
                        let mut map = Map::new();
                        map.insert("typ".into(), json!("JWT"));
                        map
                    }),
                    "invalid-proof",
                ),
                (
                    "alg",
                    Some({
                        let mut map = Map::new();
                        map.insert("alg".into(), json!("none"));
                        map
                    }),
                    "invalid-proof",
                ),
                (
                    "kid",
                    Some({
                        let mut map = Map::new();
                        map.insert("kid".into(), json!("did:example:owner#other"));
                        map
                    }),
                    "unsupported-key",
                ),
            ] {
                let altered = resign_with(&proof, &owner.signer, header_changes, None).await;
                let error = verify_with(&altered, &request, &owner.did, &resolver, &store)
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), code, "{label}");
            }

            // Forged signature and truncated signature.
            let attacker = TestSigner {
                algorithm: owner.signer.algorithm,
                key_id: owner.signer.key_id.clone(),
                jwk: JWK::generate_ed25519().unwrap(),
            };
            let forged = resign_with(&proof, &attacker, None, None).await;
            let error = verify_with(&forged, &request, &owner.did, &resolver, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "invalid-signature");
            let parts: Vec<&str> = proof.split('.').collect();
            let truncated = format!("{}.{}.{}", parts[0], parts[1], b64u_encode(&[0u8; 63]));
            let error = verify_with(&truncated, &request, &owner.did, &resolver, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "invalid-signature");

            // Malformed proof strings.
            for bad in [
                "not-a-proof".to_string(),
                format!("{}.{}", parts[0], parts[1]),
                format!("{}.{}.{}!", parts[0], parts[1], parts[2]),
                "a".repeat(MAX_PROOF_BYTES + 1),
            ] {
                let error = verify_with(&bad, &request, &owner.did, &resolver, &store)
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), "invalid-proof");
            }

            // Resolver failures and deactivated documents.
            let failing = StaticResolver::failing();
            let error = verify_with(&proof, &request, &owner.did, &failing, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "did-resolution");
            let deactivated = StaticResolver::for_document(&owner.document).deactivated();
            let error = verify_with(&proof, &request, &owner.did, &deactivated, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "did-resolution");
        }

        #[tokio::test]
        async fn embedded_authentication_method_is_verified_but_not_signed() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            let method_value =
                serde_json::to_value(&owner.document.verification_method[0]).unwrap();
            let embedded: Document = serde_json::from_value(json!({
                "id": owner.did,
                "authentication": [method_value]
            }))
            .unwrap();
            let resolver = StaticResolver::for_document(&embedded);
            let store = ReplayStore::accepting();
            verify_with(&proof, &request, &owner.did, &resolver, &store)
                .await
                .unwrap();
            let params = PrepareOwnerAuthenticationProofParams {
                request_payload: &request,
                subject: &owner.did,
                document: &embedded,
                method_id: None,
                signer: owner.signer.clone(),
            };
            let error = prepare_owner_authentication_proof(params).unwrap_err();
            assert_eq!(error.code(), "unsupported-key");
        }

        #[tokio::test]
        async fn prepare_rejects_key_selection_and_binding_failures() {
            // Covers: ENBOX-CONNECT-013
            let owner = owner_for("EdDSA");
            let request = request_for(&owner.did);
            // Explicit non-authentication method id.
            let params = PrepareOwnerAuthenticationProofParams {
                request_payload: &request,
                subject: &owner.did,
                document: &owner.document,
                method_id: Some(&format!("{}#claims", owner.did)),
                signer: owner.signer.clone(),
            };
            assert_eq!(
                prepare_owner_authentication_proof(params)
                    .unwrap_err()
                    .code(),
                "unsupported-key"
            );
            // Wrong signer key id.
            let wrong_signer = Arc::new(TestSigner {
                algorithm: owner.signer.algorithm,
                key_id: format!("{}#other", owner.did),
                jwk: JWK::generate_ed25519().unwrap(),
            });
            let params = PrepareOwnerAuthenticationProofParams {
                request_payload: &request,
                subject: &owner.did,
                document: &owner.document,
                method_id: None,
                signer: wrong_signer,
            };
            assert_eq!(
                prepare_owner_authentication_proof(params)
                    .unwrap_err()
                    .code(),
                "unsupported-key"
            );
            // Wrong signer algorithm.
            let wrong_alg = Arc::new(TestSigner {
                algorithm: SigningAlgorithm::Es256,
                key_id: owner.method_id.clone(),
                jwk: owner.signer.jwk.clone(),
            });
            let params = PrepareOwnerAuthenticationProofParams {
                request_payload: &request,
                subject: &owner.did,
                document: &owner.document,
                method_id: None,
                signer: wrong_alg,
            };
            assert_eq!(
                prepare_owner_authentication_proof(params)
                    .unwrap_err()
                    .code(),
                "unsupported-key"
            );
            // Controller mismatch in a copied document.
            let mut bad_document = owner.document.clone();
            let mut method: serde_json::Value =
                serde_json::to_value(&bad_document.verification_method[0]).unwrap();
            method["controller"] = json!("did:example:another-controller");
            bad_document.verification_method[0] = serde_json::from_value(method).unwrap();
            let params = PrepareOwnerAuthenticationProofParams {
                request_payload: &request,
                subject: &owner.did,
                document: &bad_document,
                method_id: None,
                signer: owner.signer.clone(),
            };
            assert_eq!(
                prepare_owner_authentication_proof(params)
                    .unwrap_err()
                    .code(),
                "unsupported-key"
            );
            // Removed authentication key on verification.
            let mut no_auth = owner.document.clone();
            no_auth.verification_relationships.authentication.clear();
            let resolver = StaticResolver::for_document(&no_auth);
            let store = ReplayStore::accepting();
            let proof = create_owner_authentication_proof(mint_params(&owner, &request), NOW)
                .await
                .unwrap();
            let error = verify_with(&proof, &request, &owner.did, &resolver, &store)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "unsupported-key");
        }

        #[tokio::test]
        async fn default_resolver_allows_only_dht_and_jwk() {
            // Covers: ENBOX-CONNECT-013
            let resolver = uncached_authentication_resolver();
            let forbidden = resolver.resolve("did:web:identity.example").await;
            assert!(matches!(
                forbidden,
                Err(ResolverError::MethodNotSupported(ref method)) if method == "web"
            ));
            let did = crate::connect::jwt::JwtSigner::from_seed([7u8; 32])
                .did()
                .to_string();
            let resolution = resolver.resolve(&did).await.unwrap();
            assert_eq!(resolution.document.id.as_str(), did.as_str());
        }
    }
}

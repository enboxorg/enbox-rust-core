//! Connect owner authentication kernel: canonical request digest and the
//! request-shape checks shared by the wallet and the verifying client.

use std::fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};
use ssi_dids_core::DIDBuf;

use super::jwe::b64u_encode;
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
        let mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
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
}

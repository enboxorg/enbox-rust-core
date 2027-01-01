//! Pure approval checks and session metadata construction.

use chrono::{DateTime, Duration, Utc};
use dwn_rs_core::interfaces::messages::modules::{Definition, RuleSet};
use dwn_rs_core::permissions::{
    ConnectSessionMetadata, ConnectSessionTransport, ModulesMethod, PermissionScope,
};

use crate::agent::PortableDid;
use crate::connect::error::ConnectError;
use crate::connect::jwe::b64u_encode;
use crate::connect::provider::assert_expected_provider_did;
use crate::connect::sas::VerifiedHandshake;
use crate::connect::types::{
    validate_connect_request, ConnectRequest, ConnectRequestType, ReplyDescriptor,
};

use super::{
    ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalPhase, ConnectApprovalResult,
};

/// Default lifetime for connect session grants.
pub const CONNECT_SESSION_DEFAULT_TTL_SECONDS: i64 = 60 * 60;

/// Maximum lifetime stamped onto connect session grants (90 days).
pub const CONNECT_SESSION_MAX_TTL_SECONDS: i64 = 90 * 24 * 60 * 60;

const CONNECT_SESSION_ID_MAX_LENGTH: usize = 128;
const CONNECT_SESSION_APPLICATION_ID_MAX_LENGTH: usize = 512;
const CONNECT_SESSION_APP_NAME_MAX_LENGTH: usize = 128;
const CONNECT_SESSION_APP_ICON_MAX_LENGTH: usize = 2048;
const CONNECT_SESSION_ORIGIN_MAX_LENGTH: usize = 512;
const CONNECT_SESSION_USER_AGENT_MAX_LENGTH: usize = 512;
const CONNECT_SESSION_PLATFORM_MAX_LENGTH: usize = 128;
const CONNECT_SESSION_LANGUAGE_MAX_LENGTH: usize = 64;
const CONNECT_SESSION_LANGUAGES_MAX_COUNT: usize = 16;
const CONNECT_SESSION_TIMEZONE_MAX_LENGTH: usize = 128;

/// Outcome of the side-effect-free approval checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedApproval {
    pub session_ttl_seconds: i64,
}

fn check_error(kind: ConnectApprovalErrorKind) -> ConnectApprovalError {
    ConnectApprovalError::new(ConnectApprovalPhase::Checks, kind)
}

/// Whether `origin` is a canonical `http(s)` origin: a serialized origin equal
/// to its own origin serialization.
pub fn is_canonical_http_origin(origin: &str) -> bool {
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https") && parsed.origin().ascii_serialization() == origin
}

/// Resolves the session lifetime from the owner-approved value, else the
/// requester's advisory value, else the default. Values are floored, rejected
/// below one second, and clamped to the maximum.
pub fn resolve_session_ttl_seconds(
    approved_session_ttl_seconds: Option<f64>,
    requested_session_ttl_seconds: Option<f64>,
) -> ConnectApprovalResult<i64> {
    let (value, source) = match approved_session_ttl_seconds {
        Some(value) => (value, "approved"),
        None => match requested_session_ttl_seconds {
            Some(value) => (value, "requested"),
            None => return Ok(CONNECT_SESSION_DEFAULT_TTL_SECONDS),
        },
    };
    if !value.is_finite() {
        return Err(check_error(ConnectApprovalErrorKind::InvalidSessionTtl {
            ttl_source: source,
        }));
    }
    let whole = value.floor();
    if whole <= 0.0 {
        return Err(check_error(ConnectApprovalErrorKind::InvalidSessionTtl {
            ttl_source: source,
        }));
    }
    Ok(whole.min(CONNECT_SESSION_MAX_TTL_SECONDS as f64) as i64)
}

fn bounded_session_string(value: Option<&str>, max_length: usize) -> Option<String> {
    let value = value?;
    if value.is_empty() {
        return None;
    }
    Some(value.chars().take(max_length).collect())
}

fn bounded_session_string_array(values: Option<&[String]>) -> Option<Vec<String>> {
    let values = values?;
    let bounded: Vec<String> = values
        .iter()
        .filter(|value| !value.is_empty())
        .take(CONNECT_SESSION_LANGUAGES_MAX_COUNT)
        .map(|value| {
            value
                .chars()
                .take(CONNECT_SESSION_LANGUAGE_MAX_LENGTH)
                .collect()
        })
        .collect();
    if bounded.is_empty() {
        None
    } else {
        Some(bounded)
    }
}

fn random_session_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random source available");
    b64u_encode(&bytes)
}

fn transport_for_reply(request: &ConnectRequest) -> ConnectSessionTransport {
    match request.reply {
        ReplyDescriptor::DirectPost { .. } | ReplyDescriptor::Redirect { .. } => {
            ConnectSessionTransport::Relay
        }
        ReplyDescriptor::PostMessage => ConnectSessionTransport::PostMessage,
    }
}

/// Builds the bounded session metadata stamped on every approval grant.
///
/// A verified requester origin replaces the self-reported one. Empty display
/// strings are omitted.
pub fn create_connect_session_metadata(
    request: &ConnectRequest,
    verified_requester_origin: Option<&str>,
    session_ttl_seconds: i64,
    now: DateTime<Utc>,
) -> ConnectSessionMetadata {
    let client_metadata = request.client_metadata.clone().unwrap_or_default();
    let origin = match verified_requester_origin {
        Some(verified) => Some(verified),
        None => client_metadata.origin.as_deref(),
    };
    ConnectSessionMetadata {
        id: bounded_session_string(Some(&random_session_id()), CONNECT_SESSION_ID_MAX_LENGTH)
            .unwrap_or_default(),
        application_id: bounded_session_string(
            request.application_id.as_deref(),
            CONNECT_SESSION_APPLICATION_ID_MAX_LENGTH,
        ),
        app_name: bounded_session_string(
            Some(&request.app_name),
            CONNECT_SESSION_APP_NAME_MAX_LENGTH,
        ),
        app_icon: bounded_session_string(
            request.app_icon.as_deref(),
            CONNECT_SESSION_APP_ICON_MAX_LENGTH,
        ),
        origin: bounded_session_string(origin, CONNECT_SESSION_ORIGIN_MAX_LENGTH),
        user_agent: bounded_session_string(
            client_metadata.user_agent.as_deref(),
            CONNECT_SESSION_USER_AGENT_MAX_LENGTH,
        ),
        platform: bounded_session_string(
            client_metadata.platform.as_deref(),
            CONNECT_SESSION_PLATFORM_MAX_LENGTH,
        ),
        language: bounded_session_string(
            client_metadata.language.as_deref(),
            CONNECT_SESSION_LANGUAGE_MAX_LENGTH,
        ),
        languages: bounded_session_string_array(client_metadata.languages.as_deref()),
        timezone: bounded_session_string(
            client_metadata.timezone.as_deref(),
            CONNECT_SESSION_TIMEZONE_MAX_LENGTH,
        ),
        transport: Some(transport_for_reply(request)),
        created_at: now,
        expires_at: now + Duration::seconds(session_ttl_seconds),
    }
}

pub(crate) fn definition_has_key_agreement(definition: &Definition) -> bool {
    definition.key_agreement.is_some()
        || definition
            .structure
            .values()
            .any(rule_set_has_key_agreement)
}

/// Whether a permission request needs grant-key delivery: the module requires
/// key agreement and one of its scopes is a `Records.Read`.
pub(crate) fn module_request_requires_grant_keys(
    request: &crate::connect::types::ConnectPermissionRequest,
) -> bool {
    request.module_definition.requires_key_agreement()
        && request.permission_scopes.iter().any(|scope| {
            matches!(
                scope,
                PermissionScope::Records(dwn_rs_core::permissions::RecordsScope {
                    method: dwn_rs_core::permissions::RecordsMethod::Read,
                    ..
                })
            )
        })
}

fn rule_set_has_key_agreement(rule_set: &RuleSet) -> bool {
    rule_set.key_agreement.is_some() || rule_set.rules.values().any(rule_set_has_key_agreement)
}

fn is_exact_did_uri(value: &str) -> bool {
    value
        .parse::<ssi_dids_core::DIDBuf>()
        .is_ok_and(|parsed| parsed.as_str() == value)
}

/// Runs every side-effect-free approval check: request shape, provider profile,
/// verified origin, SAS evidence, scope legality, delegate DID syntax and TTL.
pub fn validate_approval_request(
    request: &ConnectRequest,
    owner: &PortableDid,
    verified_requester_origin: Option<&str>,
    sas_evidence: Option<&VerifiedHandshake>,
    approved_session_ttl_seconds: Option<f64>,
) -> ConnectApprovalResult<CheckedApproval> {
    // The approval ceremony is delegate-only; authentication-bearing requests
    // are handled outside it.
    if request.request_type == Some(ConnectRequestType::Authenticate)
        || request.authentication.is_some()
    {
        return Err(check_error(ConnectApprovalErrorKind::InvalidRequest(
            ConnectError::UnsupportedAuthentication,
        )));
    }
    validate_connect_request(request)
        .map_err(|error| check_error(ConnectApprovalErrorKind::InvalidRequest(error)))?;

    let owner_document_id = owner.document.id.to_string();
    if owner_document_id != owner.uri {
        return Err(check_error(
            ConnectApprovalErrorKind::OwnerDocumentMismatch {
                expected: owner.uri.clone(),
                actual: owner_document_id,
            },
        ));
    }
    assert_expected_provider_did(request, &owner.uri)
        .map_err(|_| check_error(ConnectApprovalErrorKind::ProviderMismatch))?;

    if let Some(origin) = verified_requester_origin {
        if !is_canonical_http_origin(origin) {
            return Err(check_error(ConnectApprovalErrorKind::InvalidVerifiedOrigin));
        }
    }

    match (&request.reply, sas_evidence) {
        (ReplyDescriptor::DirectPost { .. }, None) => {
            return Err(check_error(ConnectApprovalErrorKind::SasEvidenceRequired));
        }
        (ReplyDescriptor::DirectPost { .. }, Some(evidence)) => {
            if !evidence.matches_request(request) {
                return Err(check_error(ConnectApprovalErrorKind::SasEvidenceMismatch));
            }
        }
        (ReplyDescriptor::Redirect { .. }, Some(_)) | (ReplyDescriptor::PostMessage, Some(_)) => {
            return Err(check_error(ConnectApprovalErrorKind::SasEvidenceNotAllowed));
        }
        (ReplyDescriptor::Redirect { .. }, None) | (ReplyDescriptor::PostMessage, None) => {}
    }

    if let Some(delegate_did) = &request.delegate_did {
        if !is_exact_did_uri(delegate_did) {
            return Err(check_error(ConnectApprovalErrorKind::InvalidDelegateDid));
        }
    }

    let mut seen_modules: Vec<&str> = Vec::new();
    for permission_request in &request.permission_requests {
        let module_definition = &permission_request.module_definition;
        if seen_modules.contains(&module_definition.module.as_str()) {
            return Err(check_error(ConnectApprovalErrorKind::DuplicateModuleUri(
                module_definition.module.clone(),
            )));
        }
        seen_modules.push(&module_definition.module);
        if definition_has_key_agreement(module_definition) {
            return Err(check_error(
                ConnectApprovalErrorKind::RequesterKeyAgreement(module_definition.module.clone()),
            ));
        }
        for scope in &permission_request.permission_scopes {
            if matches!(
                scope,
                PermissionScope::Modules(modules)
                    if modules.method == ModulesMethod::Configure
            ) {
                return Err(check_error(ConnectApprovalErrorKind::ModulesConfigureScope));
            }
            match scope.module() {
                None => {
                    return Err(check_error(ConnectApprovalErrorKind::ScopeMissingModule));
                }
                Some(module) if module != module_definition.module => {
                    return Err(check_error(ConnectApprovalErrorKind::ScopeModuleMismatch {
                        module: module.to_string(),
                        definition_module: module_definition.module.clone(),
                    }));
                }
                Some(_) => {}
            }
        }
    }

    let requested_ttl_seconds = match &request.requested_session_ttl_seconds {
        Some(number) => match number.as_f64() {
            Some(value) => Some(value),
            None => {
                return Err(check_error(ConnectApprovalErrorKind::InvalidSessionTtl {
                    ttl_source: "requested",
                }))
            }
        },
        None => None,
    };
    let session_ttl_seconds =
        resolve_session_ttl_seconds(approved_session_ttl_seconds, requested_ttl_seconds)?;

    Ok(CheckedApproval {
        session_ttl_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::types::{ConnectAuthenticationParams, X25519PrivateJwk};
    use dwn_rs_core::interfaces::messages::modules::{Action, ActionRole, Can, RuleSet, Type};
    use dwn_rs_core::permissions::{RecordsMethod, RecordsScope};
    use serde_json::{json, Number};
    use ssi_dids_core::Document;

    const OWNER_DID: &str = "did:example:owner";
    const MODULE: &str = "https://example.com/modules/notes";

    fn owner() -> PortableDid {
        let document: Document =
            serde_json::from_value(json!({"id": OWNER_DID})).expect("owner document");
        PortableDid {
            uri: OWNER_DID.to_string(),
            document,
            metadata: Default::default(),
            private_keys: None,
        }
    }

    fn definition() -> Definition {
        Definition {
            module: MODULE.to_string(),
            published: true,
            uses: None,
            key_agreement: None,
            types: [(
                "note".to_string(),
                Type {
                    schema: None,
                    data_formats: None,
                    encryption_required: None,
                },
            )]
            .into_iter()
            .collect(),
            structure: [("note".to_string(), RuleSet::default())]
                .into_iter()
                .collect(),
        }
    }

    fn read_scope(module: &str) -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            module: module.to_string(),
            method: RecordsMethod::Read,
            selector: None,
        })
    }

    fn request() -> ConnectRequest {
        let response_key = X25519PrivateJwk::from_bytes([0x22u8; 32]).to_public();
        serde_json::from_value(json!({
            "clientDid": "did:jwk:client",
            "appName": "Test App",
            "applicationId": "app-1",
            "appIcon": "https://app.example/icon.png",
            "clientMetadata": {
                "origin": "https://self-reported.example",
                "userAgent": "TestAgent/1.0",
                "platform": "macOS",
                "language": "en",
                "languages": ["en"],
                "timezone": "UTC"
            },
            "permissionRequests": [{
                "moduleDefinition": definition(),
                "permissionScopes": [read_scope(MODULE)]
            }],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1",
            "state": "state_1",
            "responseKey": response_key.to_value(),
            "reply": {"mode": "post_message"}
        }))
        .expect("fixture request parses")
    }

    fn check_kind(
        request: &ConnectRequest,
        owner: &PortableDid,
        origin: Option<&str>,
        sas: Option<&VerifiedHandshake>,
    ) -> Option<ConnectApprovalErrorKind> {
        validate_approval_request(request, owner, origin, sas, None)
            .err()
            .map(|error| error.kind)
    }

    #[test]
    fn valid_post_message_request_passes() {
        // Covers: ENBOX-CONNECT-001, ENBOX-CONNECT-004
        let checked = validate_approval_request(&request(), &owner(), None, None, None).unwrap();
        assert_eq!(
            checked.session_ttl_seconds,
            CONNECT_SESSION_DEFAULT_TTL_SECONDS
        );
    }

    #[test]
    fn b1_request_shape_and_authentication_are_rejected() {
        // Covers: ENBOX-CONNECT-001, ENBOX-CONNECT-013
        let mut authenticate = request();
        authenticate.request_type = Some(ConnectRequestType::Authenticate);
        let kind = check_kind(&authenticate, &owner(), None, None).expect("rejected");
        assert!(
            matches!(
                kind,
                ConnectApprovalErrorKind::InvalidRequest(ConnectError::UnsupportedAuthentication)
            ),
            "{kind:?}"
        );
        let mut hybrid = request();
        hybrid.authentication = Some(
            serde_json::from_value(json!({
                "version": 1,
                "audience": "https://identity.example",
                "challenge": "challenge"
            }))
            .unwrap(),
        );
        assert!(matches!(
            check_kind(&hybrid, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidRequest(_))
        ));

        // Valid authentication-only and hybrid requests are rejected at the
        // checks phase before any approval side effects.
        let mut valid_authenticate = request();
        valid_authenticate.permission_requests.clear();
        valid_authenticate.request_type = Some(ConnectRequestType::Authenticate);
        valid_authenticate.nonce = "abcdefghijklmnopqrstuv".to_string();
        valid_authenticate.state = "zyxwvutsrqponmlkjihgfea".to_string();
        valid_authenticate.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        assert!(matches!(
            check_kind(&valid_authenticate, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidRequest(
                ConnectError::UnsupportedAuthentication
            ))
        ));
        let mut valid_hybrid = request();
        valid_hybrid.nonce = "abcdefghijklmnopqrstuv".to_string();
        valid_hybrid.state = "zyxwvutsrqponmlkjihgfea".to_string();
        valid_hybrid.authentication = Some(ConnectAuthenticationParams {
            version: 1,
            audience: "https://identity.example".to_string(),
            challenge: "ABCDEFGHIJKLMNOPQRSTUV".to_string(),
        });
        assert!(matches!(
            check_kind(&valid_hybrid, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidRequest(
                ConnectError::UnsupportedAuthentication
            ))
        ));
        let mut invalid = request();
        invalid.nonce = String::new();
        assert!(matches!(
            check_kind(&invalid, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidRequest(_))
        ));
    }

    #[test]
    fn b1_provider_and_owner_document_mismatch_are_rejected() {
        // Covers: ENBOX-CONNECT-001
        let mut expected = request();
        expected.expected_provider_did = Some("did:example:other".to_string());
        assert!(matches!(
            check_kind(&expected, &owner(), None, None),
            Some(ConnectApprovalErrorKind::ProviderMismatch)
        ));
        let mut mismatched = owner();
        mismatched.document.id = "did:example:someone-else".parse().unwrap();
        assert!(matches!(
            check_kind(&request(), &mismatched, None, None),
            Some(ConnectApprovalErrorKind::OwnerDocumentMismatch { .. })
        ));
    }

    #[test]
    fn b1_verified_origin_must_be_canonical_http_origin() {
        // Covers: ENBOX-CONNECT-001
        for good in [
            "https://app.example",
            "http://localhost:3000",
            "https://app.example:8443",
        ] {
            assert!(is_canonical_http_origin(good), "{good}");
        }
        for bad in [
            "https://app.example/",
            "https://app.example/path",
            "https://APP.example",
            "https://app.example:443",
            "ftp://app.example",
            "app.example",
            "ws://app.example",
        ] {
            assert!(!is_canonical_http_origin(bad), "{bad}");
        }
        assert!(matches!(
            check_kind(&request(), &owner(), Some("https://app.example/"), None),
            Some(ConnectApprovalErrorKind::InvalidVerifiedOrigin)
        ));
    }

    #[test]
    fn b1_sas_evidence_rules_by_reply_mode() {
        // Covers: ENBOX-CONNECT-003
        let direct = {
            let mut request = request();
            request.reply = ReplyDescriptor::DirectPost {
                callback_url: "https://relay.example/callback".to_string(),
            };
            request
        };
        // No evidence on direct_post is refused.
        assert!(matches!(
            check_kind(&direct, &owner(), None, None),
            Some(ConnectApprovalErrorKind::SasEvidenceRequired)
        ));
        // Evidence from a different request is refused.
        let other = {
            let mut other = direct.clone();
            other.nonce = "other-nonce".to_string();
            other
        };
        let mut handshake =
            crate::connect::sas::create_verification_handshake(&other, "header..body.tag").unwrap();
        let symbols = *handshake.symbols();
        let ids: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
        let evidence = handshake.verify_selection(&ids).unwrap();
        assert!(matches!(
            check_kind(&direct, &owner(), None, Some(&evidence)),
            Some(ConnectApprovalErrorKind::SasEvidenceMismatch)
        ));
        let mut handshake =
            crate::connect::sas::create_verification_handshake(&direct, "header..body.tag")
                .unwrap();
        let symbols = *handshake.symbols();
        let ids: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
        let evidence = handshake.verify_selection(&ids).unwrap();
        assert!(check_kind(&direct, &owner(), None, Some(&evidence)).is_none());

        // Evidence is refused on redirect and post_message.
        let mut handshake =
            crate::connect::sas::create_verification_handshake(&direct, "header..body.tag")
                .unwrap();
        let symbols = *handshake.symbols();
        let ids: Vec<u8> = symbols.iter().map(|symbol| symbol.id).collect();
        let evidence = handshake.verify_selection(&ids).unwrap();
        assert!(matches!(
            check_kind(&request(), &owner(), None, Some(&evidence)),
            Some(ConnectApprovalErrorKind::SasEvidenceNotAllowed)
        ));
        let redirect = {
            let mut request = request();
            request.reply = ReplyDescriptor::Redirect {
                callback_url: "https://relay.example/callback".to_string(),
                redirect_uri: "https://app.example/return".to_string(),
            };
            request
        };
        assert!(matches!(
            check_kind(&redirect, &owner(), None, Some(&evidence)),
            Some(ConnectApprovalErrorKind::SasEvidenceNotAllowed)
        ));
    }

    #[test]
    fn b1_scope_legality_is_checked_without_side_effects() {
        // Covers: ENBOX-CONNECT-004
        let mut missing_module = request();
        missing_module.permission_requests[0].permission_scopes = vec![PermissionScope::Messages(
            dwn_rs_core::permissions::MessagesScope {
                module: None,
                selector: None,
            },
        )];
        assert!(matches!(
            check_kind(&missing_module, &owner(), None, None),
            Some(ConnectApprovalErrorKind::ScopeMissingModule)
        ));

        let mut wrong_module = request();
        wrong_module.permission_requests[0].permission_scopes =
            vec![read_scope("https://example.com/modules/other")];
        assert!(matches!(
            check_kind(&wrong_module, &owner(), None, None),
            Some(ConnectApprovalErrorKind::ScopeModuleMismatch { .. })
        ));

        let mut configure = request();
        configure.permission_requests[0].permission_scopes = vec![PermissionScope::Modules(
            dwn_rs_core::permissions::ModulesScope {
                method: ModulesMethod::Configure,
                module: Some(MODULE.to_string()),
            },
        )];
        assert!(matches!(
            check_kind(&configure, &owner(), None, None),
            Some(ConnectApprovalErrorKind::ModulesConfigureScope)
        ));
    }

    #[test]
    fn b1_delegate_duplicate_and_key_agreement_are_rejected() {
        // Covers: ENBOX-CONNECT-001
        let mut bad_delegate = request();
        bad_delegate.delegate_did = Some("did:example:delegate/path".to_string());
        assert!(matches!(
            check_kind(&bad_delegate, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidDelegateDid)
        ));
        let mut bad_delegate = request();
        bad_delegate.delegate_did = Some("did:example:delegate?query=1".to_string());
        assert!(matches!(
            check_kind(&bad_delegate, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidDelegateDid)
        ));
        let mut bad_delegate = request();
        bad_delegate.delegate_did = Some("did:example:delegate#frag".to_string());
        assert!(matches!(
            check_kind(&bad_delegate, &owner(), None, None),
            Some(ConnectApprovalErrorKind::InvalidDelegateDid)
        ));
        let mut good_delegate = request();
        good_delegate.delegate_did = Some("did:example:delegate".to_string());
        assert!(check_kind(&good_delegate, &owner(), None, None).is_none());

        let mut duplicate = request();
        let second = duplicate.permission_requests[0].clone();
        duplicate.permission_requests.push(second);
        assert!(matches!(
            check_kind(&duplicate, &owner(), None, None),
            Some(ConnectApprovalErrorKind::DuplicateModuleUri(_))
        ));

        let mut keyed = request();
        keyed.permission_requests[0]
            .module_definition
            .key_agreement = Some(
            serde_json::from_value(json!({
                "publicKeyJwk": {"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
            }))
            .unwrap(),
        );
        assert!(matches!(
            check_kind(&keyed, &owner(), None, None),
            Some(ConnectApprovalErrorKind::RequesterKeyAgreement(_))
        ));

        // A role rule set carrying a path key is also requester-managed.
        let mut path_keyed = request();
        path_keyed.permission_requests[0]
            .module_definition
            .structure
            .get_mut("note")
            .unwrap()
            .key_agreement = Some(
            serde_json::from_value(json!({
                "publicKeyJwk": {"kty": "OKP", "crv": "X25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
            }))
            .unwrap(),
        );
        assert!(matches!(
            check_kind(&path_keyed, &owner(), None, None),
            Some(ConnectApprovalErrorKind::RequesterKeyAgreement(_))
        ));
    }

    #[test]
    fn b4_session_ttl_table() {
        // Covers: ENBOX-CONNECT-005
        assert_eq!(resolve_session_ttl_seconds(None, None).unwrap(), 3_600);
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(0.0))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(0.5))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );
        assert_eq!(resolve_session_ttl_seconds(None, Some(1.9)).unwrap(), 1);
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(-1.0))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(1e300)).unwrap(),
            CONNECT_SESSION_MAX_TTL_SECONDS
        );
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(7_776_001.0)).unwrap(),
            7_776_000
        );
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(f64::NAN))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );
        assert_eq!(
            resolve_session_ttl_seconds(None, Some(f64::INFINITY))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );
        // Approved wins over requested.
        assert_eq!(
            resolve_session_ttl_seconds(Some(120.0), Some(9_000.0)).unwrap(),
            120
        );
        // An invalid approved value is an error, never a fallback.
        assert_eq!(
            resolve_session_ttl_seconds(Some(0.0), Some(3_600.0))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );

        // The request's JSON number goes through the same table.
        for (requested, expected) in [
            (None, Ok(3_600)),
            (Some(Number::from(0)), Err("invalid_session_ttl")),
            (
                Some(Number::from_f64(0.5).unwrap()),
                Err("invalid_session_ttl"),
            ),
            (Some(Number::from_f64(1.9).unwrap()), Ok(1)),
            (Some(Number::from(-1)), Err("invalid_session_ttl")),
            (Some(Number::from_f64(1e300).unwrap()), Ok(7_776_000)),
        ] {
            let mut request = request();
            request.requested_session_ttl_seconds = requested;
            let outcome = validate_approval_request(&request, &owner(), None, None, None)
                .map(|checked| checked.session_ttl_seconds)
                .map_err(|error| error.code().to_string());
            match (outcome, expected) {
                (Ok(actual), Ok(want)) => assert_eq!(actual, want),
                (Err(actual), Err(want)) => assert_eq!(actual, want),
                (actual, want) => panic!("{actual:?} != {want:?}"),
            }
        }
        // Invalid approved TTL never falls back to the request.
        let mut request = request();
        request.requested_session_ttl_seconds = Some(Number::from(3_600));
        assert_eq!(
            validate_approval_request(&request, &owner(), None, None, Some(0.5))
                .unwrap_err()
                .code(),
            "invalid_session_ttl"
        );
    }

    #[test]
    fn b5_session_metadata_truncates_limits_and_stores_verified_origin() {
        // Covers: ENBOX-CONNECT-004, ENBOX-CONNECT-005
        let mut modified = request();
        modified.application_id = Some("a".repeat(600));
        modified.app_name = "n".repeat(200);
        modified.app_icon = Some("i".repeat(3000));
        let client = modified.client_metadata.as_mut().unwrap();
        client.origin = Some("https://self-reported.example".to_string());
        client.user_agent = Some("u".repeat(600));
        client.platform = Some("p".repeat(200));
        client.language = Some("l".repeat(100));
        client.timezone = Some("t".repeat(200));
        client.languages = Some(
            (0..20)
                .map(|index| format!("{index}{}", "x".repeat(80)))
                .collect(),
        );

        let now: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        let metadata = create_connect_session_metadata(
            &modified,
            Some("https://verified.example"),
            3_600,
            now,
        );
        assert!(!metadata.id.is_empty());
        assert!(metadata.id.len() <= 128);
        assert_eq!(metadata.application_id.as_deref().map(str::len), Some(512));
        assert_eq!(metadata.app_name.as_deref().map(str::len), Some(128));
        assert_eq!(metadata.app_icon.as_deref().map(str::len), Some(2048));
        assert_eq!(metadata.origin.as_deref(), Some("https://verified.example"));
        assert_eq!(metadata.user_agent.as_deref().map(str::len), Some(512));
        assert_eq!(metadata.platform.as_deref().map(str::len), Some(128));
        assert_eq!(metadata.language.as_deref().map(str::len), Some(64));
        assert_eq!(metadata.timezone.as_deref().map(str::len), Some(128));
        let languages = metadata.languages.as_deref().expect("languages kept");
        assert_eq!(languages.len(), 16);
        assert!(languages
            .iter()
            .all(|language| language.chars().count() == 64));
        assert_eq!(metadata.created_at, now);
        assert_eq!(
            metadata.expires_at,
            now + Duration::seconds(CONNECT_SESSION_DEFAULT_TTL_SECONDS)
        );
        assert_eq!(
            metadata.transport,
            Some(ConnectSessionTransport::PostMessage)
        );

        // Empty strings are omitted; a non-verified request keeps the
        // self-reported origin.
        let mut empty = request();
        empty.application_id = Some(String::new());
        empty.app_icon = Some(String::new());
        empty.app_name = String::new();
        let client = empty.client_metadata.as_mut().unwrap();
        client.origin = Some("https://self-reported.example".to_string());
        client.languages = Some(vec!["".to_string()]);
        let metadata = create_connect_session_metadata(&empty, None, 60, now);
        assert_eq!(metadata.application_id, None);
        assert_eq!(metadata.app_icon, None);
        assert_eq!(metadata.app_name, None);
        assert_eq!(metadata.languages, None);
        assert_eq!(
            metadata.origin.as_deref(),
            Some("https://self-reported.example")
        );
    }

    #[test]
    fn b5_transport_follows_reply_mode() {
        // Covers: ENBOX-CONNECT-004
        let now = Utc::now();
        let mut direct = request();
        direct.reply = ReplyDescriptor::DirectPost {
            callback_url: "https://relay.example/callback".to_string(),
        };
        assert_eq!(
            create_connect_session_metadata(&direct, None, 60, now).transport,
            Some(ConnectSessionTransport::Relay)
        );
        let mut redirect = request();
        redirect.reply = ReplyDescriptor::Redirect {
            callback_url: "https://relay.example/callback".to_string(),
            redirect_uri: "https://app.example/return".to_string(),
        };
        assert_eq!(
            create_connect_session_metadata(&redirect, None, 60, now).transport,
            Some(ConnectSessionTransport::Relay)
        );
        assert_eq!(
            create_connect_session_metadata(&request(), None, 60, now).transport,
            Some(ConnectSessionTransport::PostMessage)
        );
    }

    #[test]
    fn role_definition_is_rejected_only_for_requester_keys() {
        // Covers: ENBOX-CONNECT-001
        let mut definition = definition();
        definition.structure.get_mut("note").unwrap().role = Some(true);
        definition.structure.get_mut("note").unwrap().actions = vec![Action::Role(ActionRole {
            role: "note".to_string(),
            can: vec![Can::Read],
        })];
        let mut request = request();
        request.permission_requests[0].module_definition = definition;
        assert!(check_kind(&request, &owner(), None, None).is_none());
    }
}

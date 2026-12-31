//! Validation of Connect grants returned by a wallet.

use chrono::{DateTime, Utc};
use dwn_rs_core::permissions::{
    message_signer, parse_permission_grant_record, PermissionGrant, PermissionScope, RecordsMethod,
    PERMISSIONS_MODULE_URI,
};
use dwn_rs_core::{Descriptor, Message};
use serde_json::Value;

use crate::permissions::DataEncodedRecord;

use super::types::{ConnectPermissionRequest, ConnectResponse};

/// A grant returned in a Connect response, parsed and scope-checked.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedGrant {
    pub grant: PermissionGrant,
    pub message: DataEncodedRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ValidateGrantsError {
    #[error("wallet returned an unparseable grant: {detail}. Revoke the approved session in your wallet.")]
    InvalidGrant { detail: String },
    #[error(
        "wallet returned a grant from '{grantor}', but the connected DID is '{provider}'. Revoke the approved session in your wallet."
    )]
    GrantorMismatch { grantor: String, provider: String },
    #[error(
        "wallet returned a grant for '{grantee}', but the delegate DID is '{delegate}'. Revoke the approved session in your wallet."
    )]
    GranteeMismatch { grantee: String, delegate: String },
    #[error(
        "wallet returned a grant outside the requested permission scope. Revoke the approved session in your wallet."
    )]
    ScopeNotRequested,
    #[error(
        "wallet returned no grants for the requested permission scope. Revoke the approved session in your wallet."
    )]
    NoGrant,
    #[error(
        "wallet returned grant '{grant_id}' that already expired at {expires_at}. Revoke the approved session in your wallet."
    )]
    ExpiredGrant {
        grant_id: String,
        expires_at: DateTime<Utc>,
    },
    #[error(
        "wallet returned an invalid revocation mapping: {detail}. Revoke the approved session in your wallet."
    )]
    InvalidRevocationMapping { detail: String },
}

impl ValidateGrantsError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidGrant { .. } => "ConnectGrantInvalid",
            Self::GrantorMismatch { .. } => "ConnectGrantGrantorMismatch",
            Self::GranteeMismatch { .. } => "ConnectGrantGranteeMismatch",
            Self::ScopeNotRequested => "ConnectGrantScopeNotRequested",
            Self::NoGrant => "ConnectGrantMissing",
            Self::ExpiredGrant { .. } => "ConnectGrantExpired",
            Self::InvalidRevocationMapping { .. } => "ConnectGrantRevocationMappingInvalid",
        }
    }
}

/// Parses and validates every returned grant and the response's revocation mappings.
///
/// `now` is the local clock used for the expiry refusal.
pub fn validate_connect_grants(
    response: &ConnectResponse,
    permission_requests: &[ConnectPermissionRequest],
    now: DateTime<Utc>,
) -> Result<Vec<ValidatedGrant>, ValidateGrantsError> {
    let mut parsed = Vec::new();
    for value in &response.delegate_grants {
        let record = parse_grant_record(value)?;
        let message: Message<Descriptor> =
            serde_json::from_value(record.message.clone()).map_err(|error| {
                ValidateGrantsError::InvalidGrant {
                    detail: error.to_string(),
                }
            })?;
        let signer = message_signer(&message).ok_or_else(|| ValidateGrantsError::InvalidGrant {
            detail: "grant message has no signer".to_string(),
        })?;
        let grant = parse_permission_grant_record(&message, &signer).map_err(|error| {
            ValidateGrantsError::InvalidGrant {
                detail: error.to_string(),
            }
        })?;
        if grant.grantor != response.provider_did {
            return Err(ValidateGrantsError::GrantorMismatch {
                grantor: grant.grantor,
                provider: response.provider_did.clone(),
            });
        }
        if grant.grantee != response.delegate_did {
            return Err(ValidateGrantsError::GranteeMismatch {
                grantee: grant.grantee,
                delegate: response.delegate_did.clone(),
            });
        }
        parsed.push(ValidatedGrant {
            grant,
            message: record,
        });
    }

    let mappings = validate_revocation_mappings(&response.session_revocations, &parsed)?;

    let mut has_non_revocation = false;
    for entry in &parsed {
        if let Some(revoked_grant_id) = revocation_mapping_grant(&entry.grant, &mappings) {
            let _ = revoked_grant_id;
            continue;
        }
        if entry.grant.date_expires <= now {
            return Err(ValidateGrantsError::ExpiredGrant {
                grant_id: entry.grant.id.clone(),
                expires_at: entry.grant.date_expires,
            });
        }
        if !is_requested_scope(&entry.grant.scope, permission_requests) {
            return Err(ValidateGrantsError::ScopeNotRequested);
        }
        has_non_revocation = true;
    }
    if !has_non_revocation {
        return Err(ValidateGrantsError::NoGrant);
    }
    Ok(parsed)
}

fn parse_grant_record(value: &Value) -> Result<DataEncodedRecord, ValidateGrantsError> {
    let record_id = value
        .get("recordId")
        .and_then(Value::as_str)
        .ok_or_else(|| ValidateGrantsError::InvalidGrant {
            detail: "grant message has no recordId".to_string(),
        })?
        .to_string();
    Ok(DataEncodedRecord {
        record_id,
        message: value.clone(),
    })
}

fn validate_revocation_mappings(
    mappings: &[super::types::SessionRevocation],
    parsed: &[ValidatedGrant],
) -> Result<Vec<(String, String)>, ValidateGrantsError> {
    let mut seen_grant_ids = std::collections::BTreeSet::new();
    let mut seen_revocation_ids = std::collections::BTreeSet::new();
    let mut validated = Vec::with_capacity(mappings.len());
    for mapping in mappings {
        if !parsed
            .iter()
            .any(|entry| entry.grant.id == mapping.grant_id)
        {
            return Err(ValidateGrantsError::InvalidRevocationMapping {
                detail: format!("mapping names unknown grant '{}'", mapping.grant_id),
            });
        }
        let Some(revocation_grant) = parsed
            .iter()
            .find(|entry| entry.grant.id == mapping.revocation_grant_id)
        else {
            return Err(ValidateGrantsError::InvalidRevocationMapping {
                detail: format!(
                    "mapping names unknown revocation grant '{}'",
                    mapping.revocation_grant_id
                ),
            });
        };
        if !is_revocation_grant_for(&revocation_grant.grant, &mapping.grant_id) {
            return Err(ValidateGrantsError::InvalidRevocationMapping {
                detail: format!(
                    "grant '{}' is not a revocation grant for '{}'",
                    mapping.revocation_grant_id, mapping.grant_id
                ),
            });
        }
        if !seen_grant_ids.insert(mapping.grant_id.clone()) {
            return Err(ValidateGrantsError::InvalidRevocationMapping {
                detail: format!("duplicate mapping for grant '{}'", mapping.grant_id),
            });
        }
        if !seen_revocation_ids.insert(mapping.revocation_grant_id.clone()) {
            return Err(ValidateGrantsError::InvalidRevocationMapping {
                detail: format!(
                    "duplicate mapping for revocation grant '{}'",
                    mapping.revocation_grant_id
                ),
            });
        }
        validated.push((
            mapping.grant_id.clone(),
            mapping.revocation_grant_id.clone(),
        ));
    }
    Ok(validated)
}

fn revocation_mapping_grant<'a>(
    grant: &PermissionGrant,
    mappings: &'a [(String, String)],
) -> Option<&'a str> {
    let mapping = mappings
        .iter()
        .find(|(_, revocation_grant_id)| revocation_grant_id == &grant.id)?;
    is_revocation_grant_for(grant, &mapping.0).then_some(mapping.0.as_str())
}

fn is_revocation_grant_for(grant: &PermissionGrant, grant_id: &str) -> bool {
    let PermissionScope::Records(scope) = &grant.scope else {
        return false;
    };
    scope.method == RecordsMethod::Write
        && scope.module == PERMISSIONS_MODULE_URI
        && matches!(
            scope.selector.as_ref(),
            Some(dwn_rs_core::permissions::RecordsSelector::ContextId(
                dwn_rs_core::permissions::ContextId(context_id),
            )) if context_id == grant_id
        )
}

fn is_requested_scope(
    grant_scope: &PermissionScope,
    permission_requests: &[ConnectPermissionRequest],
) -> bool {
    permission_requests.iter().any(|request| {
        request
            .permission_scopes
            .iter()
            .any(|requested| is_scope_subset(grant_scope, requested))
    })
}

fn is_scope_subset(grant_scope: &PermissionScope, requested_scope: &PermissionScope) -> bool {
    let Ok(grant) = serde_json::to_value(grant_scope) else {
        return false;
    };
    let Ok(requested) = serde_json::to_value(requested_scope) else {
        return false;
    };
    let (Some(grant), Some(requested)) = (grant.as_object(), requested.as_object()) else {
        return false;
    };
    for (key, requested_value) in requested {
        if grant.get(key) != Some(requested_value) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::types::{ConnectPermissionRequest, SessionRevocation};
    use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as base64url};
    use chrono::{Duration, TimeZone};
    use dwn_rs_core::descriptors::records::WriteDescriptor;
    use dwn_rs_core::permissions::{
        ContextId, ModulePath, PermissionGrantData, PermissionScope, RecordsScope, RecordsSelector,
        PERMISSIONS_GRANT_PATH, PERMISSIONS_MODULE_URI,
    };
    use serde_json::json;

    const PROVIDER: &str = "did:example:provider";
    const DELEGATE: &str = "did:example:delegate";
    const MODULE: &str = "https://example.com/notes";

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap()
    }

    fn grant_message(
        id: &str,
        grantor: &str,
        grantee: &str,
        scope: PermissionScope,
        expires: DateTime<Utc>,
    ) -> Value {
        let data = PermissionGrantData {
            date_expires: expires,
            scope,
            description: None,
            request_id: None,
            delegated: Some(true),
            conditions: None,
            connect_session: None,
        };
        let encoded = base64url.encode(serde_json::to_vec(&data).unwrap());
        let data_bytes = base64url.decode(encoded.as_bytes()).unwrap();
        let descriptor = WriteDescriptor {
            module: PERMISSIONS_MODULE_URI.to_string(),
            module_path: PERMISSIONS_GRANT_PATH.to_string(),
            recipient: Some(grantee.to_string()),
            schema: None,
            tags: None,
            parent_id: None,
            data_cid: dwn_rs_core::cid::generate_dag_pb_cid_from_bytes(&data_bytes).to_string(),
            data_size: data_bytes.len() as u64,
            date_created: now(),
            message_timestamp: now(),
            published: None,
            date_published: None,
            data_format: "application/json".to_string(),
            permission_grant_id: None,
            squash: None,
        };
        let protected = base64url
            .encode(json!({ "kid": format!("{grantor}#key1"), "alg": "EdDSA" }).to_string());
        json!({
            "recordId": id,
            "contextId": id,
            "descriptor": serde_json::to_value(&descriptor).unwrap(),
            "authorization": {
                "signature": {
                    "payload": base64url.encode("{}"),
                    "signatures": [{ "protected": protected, "signature": "AA" }]
                }
            },
            "encodedData": encoded,
        })
    }

    fn read_scope() -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Read,
            module: MODULE.to_string(),
            selector: None,
        })
    }

    fn write_scope(module_path: Option<&str>) -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: MODULE.to_string(),
            selector: module_path
                .map(|path| RecordsSelector::ModulePath(ModulePath(path.to_string()))),
        })
    }

    fn revocation_scope(grant_id: &str) -> PermissionScope {
        PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Write,
            module: PERMISSIONS_MODULE_URI.to_string(),
            selector: Some(RecordsSelector::ContextId(ContextId(grant_id.to_string()))),
        })
    }

    fn request(scopes: Vec<PermissionScope>) -> Vec<ConnectPermissionRequest> {
        vec![ConnectPermissionRequest {
            module_definition: serde_json::from_value(json!({
                "module": MODULE,
                "published": false,
                "types": {},
                "structure": {}
            }))
            .unwrap(),
            permission_scopes: scopes,
        }]
    }

    fn response(grants: Vec<Value>, revocations: Vec<SessionRevocation>) -> ConnectResponse {
        ConnectResponse {
            provider_did: PROVIDER.to_string(),
            delegate_did: DELEGATE.to_string(),
            aud: "did:example:app".to_string(),
            iat: 0,
            exp: 1,
            nonce: "n".to_string(),
            state: "s".to_string(),
            delegate_grants: grants,
            delegate_portable_did: None,
            session_revocations: revocations,
            authentication_proof: None,
            response_type: None,
        }
    }

    fn valid(scope: PermissionScope) -> Value {
        grant_message(
            "grant-1",
            PROVIDER,
            DELEGATE,
            scope,
            now() + Duration::hours(1),
        )
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn accepts_requested_scope_and_narrower_grants() {
        let grants = validate_connect_grants(
            &response(
                vec![valid(write_scope(Some("team"))), valid(read_scope())],
                vec![],
            ),
            &request(vec![write_scope(None), read_scope()]),
            now(),
        );
        assert!(grants.is_ok(), "{grants:?}");
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn accepts_narrower_scope_with_extra_selector() {
        let grants = validate_connect_grants(
            &response(vec![valid(write_scope(Some("team/doc")))], vec![]),
            &request(vec![write_scope(None)]),
            now(),
        );
        assert!(grants.is_ok(), "{grants:?}");
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn rejects_wider_scope() {
        assert_eq!(
            validate_connect_grants(
                &response(vec![valid(write_scope(None))], vec![]),
                &request(vec![write_scope(Some("team"))]),
                now(),
            ),
            Err(ValidateGrantsError::ScopeNotRequested)
        );
        let wider_module = PermissionScope::Records(RecordsScope {
            method: RecordsMethod::Read,
            module: "https://example.com/other".to_string(),
            selector: None,
        });
        assert_eq!(
            validate_connect_grants(
                &response(vec![valid(wider_module)], vec![]),
                &request(vec![read_scope()]),
                now(),
            ),
            Err(ValidateGrantsError::ScopeNotRequested)
        );
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn rejects_wrong_grantor_or_grantee_including_revocation_grants() {
        let revocation = grant_message(
            "rev-1",
            PROVIDER,
            DELEGATE,
            revocation_scope("grant-1"),
            now() + Duration::hours(1),
        );
        let wrong_grantor = grant_message(
            "rev-1",
            "did:example:other",
            DELEGATE,
            revocation_scope("grant-1"),
            now() + Duration::hours(1),
        );
        let mappings = vec![SessionRevocation {
            grant_id: "grant-1".to_string(),
            revocation_grant_id: "rev-1".to_string(),
        }];
        let base = valid(read_scope());
        assert!(validate_connect_grants(
            &response(vec![base.clone(), revocation.clone()], mappings.clone()),
            &request(vec![read_scope()]),
            now(),
        )
        .is_ok());
        assert!(matches!(
            validate_connect_grants(
                &response(vec![base, wrong_grantor], mappings.clone()),
                &request(vec![read_scope()]),
                now(),
            ),
            Err(ValidateGrantsError::GrantorMismatch { .. })
        ));
        let wrong_grantee = grant_message(
            "grant-1",
            PROVIDER,
            "did:example:other",
            read_scope(),
            now() + Duration::hours(1),
        );
        assert!(matches!(
            validate_connect_grants(
                &response(vec![wrong_grantee], vec![]),
                &request(vec![read_scope()]),
                now(),
            ),
            Err(ValidateGrantsError::GranteeMismatch { .. })
        ));
        let wrong_revocation_grantee = grant_message(
            "rev-1",
            PROVIDER,
            "did:example:other",
            revocation_scope("grant-1"),
            now() + Duration::hours(1),
        );
        let base = valid(read_scope());
        assert!(matches!(
            validate_connect_grants(
                &response(vec![base, wrong_revocation_grantee], mappings),
                &request(vec![read_scope()]),
                now(),
            ),
            Err(ValidateGrantsError::GranteeMismatch { .. })
        ));
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn rejects_mapping_whose_revocation_grant_is_ordinary() {
        let base = valid(read_scope());
        let ordinary = grant_message(
            "rev-1",
            PROVIDER,
            DELEGATE,
            read_scope(),
            now() + Duration::hours(1),
        );
        assert!(matches!(
            validate_connect_grants(
                &response(
                    vec![base, ordinary],
                    vec![SessionRevocation {
                        grant_id: "grant-1".to_string(),
                        revocation_grant_id: "rev-1".to_string(),
                    }],
                ),
                &request(vec![read_scope()]),
                now(),
            ),
            Err(ValidateGrantsError::InvalidRevocationMapping { .. })
        ));
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn requires_at_least_one_non_revocation_grant_even_for_an_empty_request() {
        assert_eq!(
            validate_connect_grants(&response(vec![], vec![]), &[], now()),
            Err(ValidateGrantsError::NoGrant)
        );
        let only_revocation = grant_message(
            "rev-1",
            PROVIDER,
            DELEGATE,
            revocation_scope("grant-1"),
            now() + Duration::hours(1),
        );
        assert!(matches!(
            validate_connect_grants(&response(vec![only_revocation], vec![]), &[], now(),),
            Err(ValidateGrantsError::ScopeNotRequested)
        ));
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn rejects_expired_grants() {
        let expired = grant_message(
            "grant-1",
            PROVIDER,
            DELEGATE,
            read_scope(),
            now() - Duration::seconds(1),
        );
        assert!(matches!(
            validate_connect_grants(
                &response(vec![expired], vec![]),
                &request(vec![read_scope()]),
                now()
            ),
            Err(ValidateGrantsError::ExpiredGrant { .. })
        ));
    }

    #[test]
    // Covers: ENBOX-CONNECT-008
    fn rejects_dangling_and_duplicate_mappings() {
        let base = valid(read_scope());
        let rev1 = grant_message(
            "rev-1",
            PROVIDER,
            DELEGATE,
            revocation_scope("grant-1"),
            now() + Duration::hours(1),
        );
        let dangling = vec![SessionRevocation {
            grant_id: "missing".to_string(),
            revocation_grant_id: "rev-1".to_string(),
        }];
        assert!(validate_connect_grants(
            &response(vec![base.clone(), rev1.clone()], dangling),
            &request(vec![read_scope()]),
            now(),
        )
        .is_err());
        let dangling_revocation = vec![SessionRevocation {
            grant_id: "grant-1".to_string(),
            revocation_grant_id: "missing".to_string(),
        }];
        assert!(validate_connect_grants(
            &response(vec![base.clone(), rev1.clone()], dangling_revocation),
            &request(vec![read_scope()]),
            now(),
        )
        .is_err());
        let duplicate = vec![
            SessionRevocation {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "rev-1".to_string(),
            },
            SessionRevocation {
                grant_id: "grant-1".to_string(),
                revocation_grant_id: "rev-1".to_string(),
            },
        ];
        assert!(matches!(
            validate_connect_grants(
                &response(vec![base, rev1], duplicate),
                &request(vec![read_scope()]),
                now(),
            ),
            Err(ValidateGrantsError::InvalidRevocationMapping { .. })
        ));
    }

    #[test]
    fn errors_direct_the_user_to_revoke_in_the_wallet() {
        for result in [
            validate_connect_grants(&response(vec![], vec![]), &[], now()),
            validate_connect_grants(
                &response(
                    vec![grant_message(
                        "g",
                        PROVIDER,
                        DELEGATE,
                        write_scope(None),
                        now() + Duration::hours(1),
                    )],
                    vec![],
                ),
                &request(vec![read_scope()]),
                now(),
            ),
        ] {
            let error = result.unwrap_err();
            assert!(error
                .to_string()
                .contains("Revoke the approved session in your wallet."));
        }
    }
}

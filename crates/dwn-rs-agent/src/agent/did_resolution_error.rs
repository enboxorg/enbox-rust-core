//! Structured DID-resolution outage detection and background deferral.
//!
//! A transient resolver/gateway outage is retryable unavailability, not
//! authoritative absence. These helpers inspect typed errors and structured
//! `errorCause` metadata only; human-readable detail is never matched.

use dwn_rs_core::replies::Status;

use super::{AgentIdentityError, AgentIdentityResult};

/// Whether `error` is a transient DID-resolution network outage.
pub fn is_did_resolution_unavailable(error: &AgentIdentityError) -> bool {
    match error {
        AgentIdentityError::NetworkUnavailable { .. } => true,
        AgentIdentityError::Backend { code, .. } => code == "networkUnavailable",
        _ => false,
    }
}

/// Whether a DWN reply status carries the structured `errorCause`
/// `networkUnavailable`.
pub fn is_dwn_status_did_resolution_unavailable(status: &Status) -> bool {
    status
        .info
        .as_ref()
        .and_then(|info| info.get("errorCause"))
        .and_then(serde_json::Value::as_str)
        == Some("networkUnavailable")
}

/// Keeps a background result eligible for retry when DID resolution is
/// unavailable.
///
/// `Ok(None)` means the work was deferred: no confirmed authorization, durable
/// state, or endpoint state may be mutated from that outcome. Other failures
/// surface unchanged so permanent errors are not retried forever.
pub fn defer_on_did_resolution_unavailable<T>(
    result: AgentIdentityResult<T>,
) -> AgentIdentityResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if is_did_resolution_unavailable(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    // Covers: DWN-SYNC-003
    // Covers: ENBOX-ERR-001
    #[test]
    fn detects_only_structured_outages() {
        assert!(is_did_resolution_unavailable(
            &AgentIdentityError::NetworkUnavailable {
                detail: "gateway timeout".to_string(),
            }
        ));
        assert!(is_did_resolution_unavailable(
            &AgentIdentityError::Backend {
                code: "networkUnavailable".to_string(),
                detail: "wrapped".to_string(),
            }
        ));
        assert!(!is_did_resolution_unavailable(&AgentIdentityError::did(
            "networkUnavailable: prose only"
        )));
        assert!(!is_did_resolution_unavailable(
            &AgentIdentityError::Backend {
                code: "notFound".to_string(),
                detail: "networkUnavailable".to_string(),
            }
        ));
    }

    // Covers: ENBOX-ERR-001
    #[test]
    fn detects_structured_status_causes_only() {
        let mut status = Status::new(500, "resolver offline");
        assert!(!is_dwn_status_did_resolution_unavailable(&status));

        status.info = Some(
            [("errorCause".to_string(), json!("networkUnavailable"))]
                .into_iter()
                .collect(),
        );
        assert!(is_dwn_status_did_resolution_unavailable(&status));

        status.info = Some(
            [("errorCause".to_string(), json!("notFound"))]
                .into_iter()
                .collect(),
        );
        assert!(!is_dwn_status_did_resolution_unavailable(&status));
    }

    // Covers: DWN-SYNC-003
    #[test]
    fn defers_outages_and_propagates_permanent_failures() {
        assert_eq!(
            defer_on_did_resolution_unavailable(Ok::<_, AgentIdentityError>(7)).unwrap(),
            Some(7)
        );
        assert_eq!(
            defer_on_did_resolution_unavailable::<()>(Err(
                AgentIdentityError::NetworkUnavailable {
                    detail: "offline".to_string(),
                }
            ))
            .unwrap(),
            None
        );
        assert!(
            defer_on_did_resolution_unavailable::<()>(Err(AgentIdentityError::did(
                "does not exist"
            )))
            .is_err()
        );
    }
}

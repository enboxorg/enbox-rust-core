//! Connect session status derivation.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use dwn_rs_core::permissions::ConnectSessionMetadata;

const MAX_DEFAULT_EXPIRING_SOON_THRESHOLD_SECONDS: i64 = 3_600;

/// Lifecycle state of the newest delegated Connect approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Active,
    ExpiringSoon,
    Expired,
    Revoked,
    None,
}

impl ConnectionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::ExpiringSoon => "expiring-soon",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::None => "none",
        }
    }
}

/// Status of the current delegated Connect approval.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectionStatus {
    pub state: ConnectionState,
    pub connect_session_id: Option<String>,
    pub connected_did: Option<String>,
    pub delegate_did: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub seconds_until_expiry: Option<f64>,
}

/// Minimal grant shape consumed by status derivation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionStatusGrant {
    pub id: String,
    pub grantor: String,
    pub grantee: String,
    pub date_expires: DateTime<Utc>,
    pub connect_session: Option<ConnectSessionMetadata>,
    pub revoked: bool,
}

/// Options for status derivation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionStatusOptions {
    pub expiring_soon_threshold_seconds: Option<i64>,
    pub now: DateTime<Utc>,
}

/// Options for [`crate::auth::AuthManager::check_connection`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionCheckOptions {
    pub expiring_soon_threshold_seconds: Option<i64>,
    pub check_remote_revoked: bool,
}

/// Outcome of one connection check.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectionCheckResult {
    pub status: ConnectionStatus,
    pub parked: bool,
    pub parking_pending: bool,
    pub reported: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectionStatusError {
    #[error("connection status expiry threshold must be a non-negative finite number")]
    InvalidThreshold,
}

/// Reconciles owner- and delegate-partition grants before status is derived.
///
/// An approval is admitted only when both partitions contain the same
/// non-empty set of user-facing grant IDs. Owner-active IDs mark locally
/// visible revocations.
pub fn reconcile_connection_status_grants(
    owner_grants: Vec<ConnectionStatusGrant>,
    delegate_grants: &[ConnectionStatusGrant],
    active_owner_grant_ids: Option<&BTreeSet<String>>,
) -> Vec<ConnectionStatusGrant> {
    let owner_ids = collect_session_grant_ids(&owner_grants);
    let delegate_ids = collect_session_grant_ids(delegate_grants);
    let mut complete_sessions = BTreeSet::new();
    for (session_id, ids) in &owner_ids {
        if delegate_ids
            .get(session_id)
            .is_some_and(|delegate| delegate == ids)
        {
            complete_sessions.insert(session_id.clone());
        }
    }
    owner_grants
        .into_iter()
        .filter(|grant| {
            grant
                .connect_session
                .as_ref()
                .is_some_and(|session| complete_sessions.contains(&session.id))
        })
        .map(|grant| {
            let revoked = active_owner_grant_ids.is_some_and(|active| !active.contains(&grant.id));
            ConnectionStatusGrant { revoked, ..grant }
        })
        .collect()
}

/// Derives the lifecycle state of the newest Connect approval.
pub fn compute_connection_status(
    grants: &[ConnectionStatusGrant],
    options: &ConnectionStatusOptions,
) -> Result<ConnectionStatus, ConnectionStatusError> {
    if options
        .expiring_soon_threshold_seconds
        .is_some_and(|threshold| threshold < 0)
    {
        return Err(ConnectionStatusError::InvalidThreshold);
    }
    let groups = group_grants_by_session(grants);
    let Some(newest) = find_newest_session_group(&groups) else {
        return Ok(ConnectionStatus {
            state: ConnectionState::None,
            connect_session_id: None,
            connected_did: None,
            delegate_did: None,
            expires_at: None,
            seconds_until_expiry: None,
        });
    };
    Ok(derive_status_from_group(
        newest,
        options.now,
        options.expiring_soon_threshold_seconds,
    ))
}

struct ConnectionSessionGroup<'a> {
    id: &'a str,
    created_at: DateTime<Utc>,
    grants: Vec<&'a ConnectionStatusGrant>,
}

fn group_grants_by_session(
    grants: &[ConnectionStatusGrant],
) -> BTreeMap<&str, ConnectionSessionGroup<'_>> {
    let mut groups: BTreeMap<&str, ConnectionSessionGroup<'_>> = BTreeMap::new();
    for grant in grants {
        let Some(session) = &grant.connect_session else {
            continue;
        };
        let group = groups
            .entry(session.id.as_str())
            .or_insert_with(|| ConnectionSessionGroup {
                id: session.id.as_str(),
                created_at: session.created_at,
                grants: Vec::new(),
            });
        group.grants.push(grant);
        if session.created_at > group.created_at {
            group.created_at = session.created_at;
        }
    }
    groups
}

fn find_newest_session_group<'a>(
    groups: &'a BTreeMap<&str, ConnectionSessionGroup<'_>>,
) -> Option<&'a ConnectionSessionGroup<'a>> {
    let mut newest: Option<&ConnectionSessionGroup<'_>> = None;
    for group in groups.values() {
        if newest.is_none_or(|current| {
            group.created_at > current.created_at
                || (group.created_at == current.created_at && group.id > current.id)
        }) {
            newest = Some(group);
        }
    }
    newest
}

fn derive_status_from_group(
    newest: &ConnectionSessionGroup<'_>,
    now: DateTime<Utc>,
    threshold_override: Option<i64>,
) -> ConnectionStatus {
    let first = newest.grants[0];
    let expires_at = newest
        .grants
        .iter()
        .map(|grant| grant.date_expires)
        .min()
        .unwrap_or(first.date_expires);
    let lifetime_ms = (expires_at - newest.created_at).num_milliseconds();
    let default_threshold_ms = ((lifetime_ms as f64 / 1000.0 * 0.1).max(0.0) * 1000.0)
        .min(MAX_DEFAULT_EXPIRING_SOON_THRESHOLD_SECONDS as f64 * 1000.0);
    let threshold_ms = threshold_override
        .map(|seconds| seconds as f64 * 1000.0)
        .unwrap_or(default_threshold_ms);
    let remaining_ms = (expires_at - now).num_milliseconds();
    let seconds_until_expiry = remaining_ms as f64 / 1000.0;
    let state = if newest.grants.iter().any(|grant| grant.revoked) {
        ConnectionState::Revoked
    } else if remaining_ms as f64 <= 0.0 {
        ConnectionState::Expired
    } else if remaining_ms as f64 <= threshold_ms {
        ConnectionState::ExpiringSoon
    } else {
        ConnectionState::Active
    };
    ConnectionStatus {
        state,
        connect_session_id: Some(newest.id.to_string()),
        connected_did: Some(first.grantor.clone()),
        delegate_did: Some(first.grantee.clone()),
        expires_at: Some(expires_at),
        seconds_until_expiry: Some(seconds_until_expiry),
    }
}

fn collect_session_grant_ids(
    grants: &[ConnectionStatusGrant],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut ids: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for grant in grants {
        let Some(session) = &grant.connect_session else {
            continue;
        };
        ids.entry(session.id.clone())
            .or_default()
            .insert(grant.id.clone());
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use dwn_rs_core::permissions::ConnectSessionTransport;

    fn at(value: &str) -> DateTime<Utc> {
        value.parse().unwrap()
    }

    fn session(
        id: &str,
        created_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> ConnectSessionMetadata {
        ConnectSessionMetadata {
            id: id.to_string(),
            application_id: None,
            app_name: None,
            app_icon: None,
            origin: None,
            user_agent: None,
            platform: None,
            language: None,
            languages: None,
            timezone: None,
            transport: Some(ConnectSessionTransport::PostMessage),
            created_at,
            expires_at,
        }
    }

    fn grant(
        id: &str,
        session: Option<ConnectSessionMetadata>,
        expires: DateTime<Utc>,
        revoked: bool,
    ) -> ConnectionStatusGrant {
        ConnectionStatusGrant {
            id: id.to_string(),
            grantor: "did:example:owner".to_string(),
            grantee: "did:example:delegate".to_string(),
            date_expires: expires,
            connect_session: session,
            revoked,
        }
    }

    fn options(now: DateTime<Utc>, threshold: Option<i64>) -> ConnectionStatusOptions {
        ConnectionStatusOptions {
            expiring_soon_threshold_seconds: threshold,
            now,
        }
    }

    #[test]
    #[allow(clippy::cloned_ref_to_slice_refs)]
    // Covers: ENBOX-CONNECT-009
    fn status_table_covers_boundaries_ties_and_precedence() {
        let created = at("2025-01-01T00:00:00Z");
        let expires = at("2025-01-01T01:00:00Z");
        let meta = session("s1", created, expires);
        let base_grant = grant("g1", Some(meta.clone()), expires, false);

        // Exactly at expiry is expired, one millisecond before is expiring-soon.
        assert_eq!(
            compute_connection_status(&[base_grant.clone()], &options(expires, None),)
                .unwrap()
                .state,
            ConnectionState::Expired
        );
        assert_eq!(
            compute_connection_status(
                &[base_grant.clone()],
                &options(expires - chrono::Duration::milliseconds(1), None),
            )
            .unwrap()
            .state,
            ConnectionState::ExpiringSoon
        );
        // Default threshold is min(3600, 10% of a 1h lifetime) = 360s.
        assert_eq!(
            compute_connection_status(
                &[base_grant.clone()],
                &options(expires - chrono::Duration::seconds(360), None),
            )
            .unwrap()
            .state,
            ConnectionState::ExpiringSoon
        );
        assert_eq!(
            compute_connection_status(
                &[base_grant.clone()],
                &options(
                    expires - chrono::Duration::seconds(360) - chrono::Duration::milliseconds(1),
                    None
                ),
            )
            .unwrap()
            .state,
            ConnectionState::Active
        );
        // Explicit threshold overrides default.
        assert_eq!(
            compute_connection_status(
                &[base_grant.clone()],
                &options(expires - chrono::Duration::seconds(10), Some(10)),
            )
            .unwrap()
            .state,
            ConnectionState::ExpiringSoon
        );
        assert_eq!(
            compute_connection_status(
                &[base_grant.clone()],
                &options(expires - chrono::Duration::seconds(10), Some(0)),
            )
            .unwrap()
            .state,
            ConnectionState::Active
        );

        // Precedence: revoked over expired.
        let mut revoked = base_grant.clone();
        revoked.revoked = true;
        assert_eq!(
            compute_connection_status(&[revoked], &options(expires, None))
                .unwrap()
                .state,
            ConnectionState::Revoked
        );

        // Newest approval by creation time; tie goes to higher session id.
        let older = grant("old", Some(session("s0", created, expires)), expires, false);
        assert_eq!(
            compute_connection_status(
                &[older.clone(), base_grant.clone()],
                &options(created, None)
            )
            .unwrap()
            .connect_session_id
            .as_deref(),
            Some("s1")
        );
        let tie = grant("tie", Some(session("s2", created, expires)), expires, false);
        assert_eq!(
            compute_connection_status(&[base_grant.clone(), tie], &options(created, None))
                .unwrap()
                .connect_session_id
                .as_deref(),
            Some("s2")
        );

        // A grant without connectSession is ignored, leaving none.
        assert_eq!(
            compute_connection_status(&[grant_without_session(&expires)], &options(created, None))
                .unwrap()
                .state,
            ConnectionState::None
        );
    }

    fn grant_without_session(expires: &DateTime<Utc>) -> ConnectionStatusGrant {
        grant("plain", None, *expires, false)
    }

    #[test]
    // Covers: ENBOX-CONNECT-009
    fn reconciliation_requires_identical_non_empty_sets_in_both_partitions() {
        let created = at("2025-01-01T00:00:00Z");
        let expires = at("2025-01-01T01:00:00Z");
        let meta = session("s1", created, expires);
        let owner_two = vec![
            grant("g1", Some(meta.clone()), expires, false),
            grant("g2", Some(meta.clone()), expires, false),
        ];
        let delegate_one = vec![grant("g1", Some(meta.clone()), expires, false)];

        // Partial owner/delegate sets admit nothing.
        let reconciled = reconcile_connection_status_grants(owner_two.clone(), &delegate_one, None);
        assert!(reconciled.is_empty());

        let delegate_two = vec![
            grant("g1", Some(meta.clone()), expires, false),
            grant("g2", Some(meta.clone()), expires, false),
        ];
        let active: BTreeSet<String> = ["g1".to_string()].into_iter().collect();
        let reconciled =
            reconcile_connection_status_grants(owner_two.clone(), &delegate_two, Some(&active));
        assert_eq!(reconciled.len(), 2);
        assert!(!reconciled.iter().find(|g| g.id == "g1").unwrap().revoked);
        assert!(reconciled.iter().find(|g| g.id == "g2").unwrap().revoked);

        // Incomplete approvals contribute no status.
        let incomplete = vec![grant(
            "g3",
            Some(session("s2", created, expires)),
            expires,
            false,
        )];
        let owner_both = [owner_two, incomplete].concat();
        let delegate_both = [
            delegate_two,
            vec![grant(
                "g4",
                Some(session("s2", created, expires)),
                expires,
                false,
            )],
        ]
        .concat();
        let reconciled = reconcile_connection_status_grants(owner_both, &delegate_both, None);
        assert!(reconciled
            .iter()
            .all(|g| g.connect_session.as_ref().unwrap().id == "s1"));
    }

    #[test]
    fn invalid_threshold_and_empty_input() {
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(
            compute_connection_status(&[], &options(now, Some(-1))),
            Err(ConnectionStatusError::InvalidThreshold)
        );
        assert_eq!(
            compute_connection_status(&[], &options(now, None))
                .unwrap()
                .state,
            ConnectionState::None
        );
    }
}

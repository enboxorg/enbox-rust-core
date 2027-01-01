//! App-side response authentication checks shared by completion paths.

use dwn_rs_core::auth::resolver::DidResolver;
use serde_json::Value;

use super::owner_authentication::{
    assert_connect_authentication_params, verify_owner_authentication_proof,
    ConnectAuthenticationError, ConnectAuthenticationFailure, ConnectAuthenticationReplayStore,
    ExpectedAuthentication, VerifiedConnectAuthentication,
};
use super::types::{ConnectAuthenticationResponse, ConnectResponse};

/// Proof-verification witness produced only by [`verify_response_authentication`].
///
/// The inner verified facts stay private so completion APIs cannot be handed
/// an unverified proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedResponseAuthentication {
    verified: VerifiedConnectAuthentication,
}

impl VerifiedResponseAuthentication {
    /// The verified proof facts.
    pub fn verified(&self) -> &VerifiedConnectAuthentication {
        &self.verified
    }
}

/// Shared internal response authentication proof check used by the Connect
/// client and redirect completion. Returns `None` when the request did not
/// ask for authentication and rejects a stray proof.
pub async fn verify_response_authentication(
    request_payload: &Value,
    authentication_proof: Option<&str>,
    provider_did: &str,
    resolver: &dyn DidResolver,
    clock: &(dyn Fn() -> i64 + Send + Sync),
    replay_store: &dyn ConnectAuthenticationReplayStore,
) -> Result<Option<VerifiedResponseAuthentication>, ConnectAuthenticationError> {
    let Some(authentication) = request_payload.get("authentication") else {
        if authentication_proof.is_some() {
            return Err(ConnectAuthenticationFailure::ContextMismatch.into());
        }
        return Ok(None);
    };
    let proof = authentication_proof.ok_or_else(|| {
        ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidProof)
    })?;
    assert_connect_authentication_params(authentication)?;
    let audience = authentication
        .get("audience")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidRequest)
        })?;
    let challenge = authentication
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidRequest)
        })?;
    let verified = verify_owner_authentication_proof(
        proof,
        request_payload,
        ExpectedAuthentication {
            audience,
            challenge,
        },
        provider_did,
        resolver,
        clock,
        replay_store,
    )
    .await?;
    Ok(Some(VerifiedResponseAuthentication { verified }))
}

/// Verifies the optional proof of a delegation (hybrid) response.
pub async fn verify_connect_response_authentication(
    request_payload: &Value,
    response: &ConnectResponse,
    resolver: &dyn DidResolver,
    clock: &(dyn Fn() -> i64 + Send + Sync),
    replay_store: &dyn ConnectAuthenticationReplayStore,
) -> Result<Option<VerifiedResponseAuthentication>, ConnectAuthenticationError> {
    verify_response_authentication(
        request_payload,
        response.authentication_proof.as_deref(),
        &response.provider_did,
        resolver,
        clock,
        replay_store,
    )
    .await
}

/// Verifies the mandatory proof of an authentication-only response.
pub async fn verify_authentication_response(
    request_payload: &Value,
    response: &ConnectAuthenticationResponse,
    resolver: &dyn DidResolver,
    clock: &(dyn Fn() -> i64 + Send + Sync),
    replay_store: &dyn ConnectAuthenticationReplayStore,
) -> Result<VerifiedResponseAuthentication, ConnectAuthenticationError> {
    verify_response_authentication(
        request_payload,
        Some(response.authentication_proof.as_str()),
        &response.provider_did,
        resolver,
        clock,
        replay_store,
    )
    .await?
    .ok_or_else(|| ConnectAuthenticationError::from(ConnectAuthenticationFailure::InvalidProof))
}

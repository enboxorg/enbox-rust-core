//! Connect v2 kernel: wire types, the signed `XC20P` envelope, EdDSA
//! `did:jwk` JWTs, pre-approval SAS, and wallet URIs.
//!
//! The kernel is transport-independent: callers own delivery (relay, popup,
//! redirect) and pass channel keys and an explicit `now_unix_seconds` where
//! time matters.

pub mod approval;
pub mod client;
pub mod envelope;
pub mod error;
pub mod jwe;
pub mod jwt;
pub mod owner_authentication;
pub mod provider;
pub mod sas;
pub mod status;
pub mod types;
pub mod uri;
pub mod validate_grants;

pub use approval::{
    create_connect_authentication_proof, execute_connect_authentication,
    prepare_connect_approval_authentication, prepare_connect_authentication_proof,
    ConnectApprovalApi, ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalOutput,
    ConnectApprovalPhase, ConnectApprovalResult, ConnectAuthenticationApprovalResult,
    ConnectWalletAuthenticationError, ExecuteConnectApprovalParams,
    ExecuteConnectAuthenticationParams, MintedConnectDelegate, OwnerAuthenticationApprovalParams,
    PrepareConnectAuthenticationProofParams, CONNECT_SESSION_DEFAULT_TTL_SECONDS,
    CONNECT_SESSION_MAX_TTL_SECONDS,
};
pub use error::{ConnectError, ConnectResult};

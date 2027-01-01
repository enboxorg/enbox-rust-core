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
pub mod redirect;
pub mod sas;
pub mod status;
pub mod transport;
pub mod types;
pub mod uri;
pub mod validate_grants;

pub use approval::{
    ConnectApprovalApi, ConnectApprovalError, ConnectApprovalErrorKind, ConnectApprovalOutput,
    ConnectApprovalPhase, ConnectApprovalResult, ExecuteConnectApprovalParams,
    MintedConnectDelegate, CONNECT_SESSION_DEFAULT_TTL_SECONDS, CONNECT_SESSION_MAX_TTL_SECONDS,
};
pub use error::{ConnectError, ConnectResult};
pub use types::ConnectAuthenticationResponse;

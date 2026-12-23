//! Enbox user-agent runtime: identity, vault, registration, and legacy connect helpers.
//!
//! "Agent" here means the Enbox user-agent runtime that owns a DID, a key
//! manager, and a secret store on behalf of one user. It does not mean a
//! delegated software/AI principal acting under a grant; that principal is
//! described by the module and permission types in `dwn-rs-core`.
//!
//! Owned surfaces:
//!
//! - [`agent`] owns agent identity and the vault key lifecycle (BIP-39
//!   derivation, portable DIDs, the password vault, key manager and
//!   secret-store traits).
//! - [`auth`] owns headless auth primitives (password providers, auth
//!   storage, persisted session/revocation state, local identity discovery),
//!   tenant registration/setup, and the legacy connect/delegate-grant helpers.
//! - [`stores`] owns the DWN-backed agent stores for identities, portable
//!   DIDs, private keys, and generic agent data. Records are governed by the
//!   built-in store modules and every mutation passes through DWN admission.
//! - [`session`] owns generic session data, lifetime cancellation, scoped
//!   credential cleanup, and injectable sync lifecycle control.
//! - [`permissions`] owns signed permission request/grant/revocation Records,
//!   grant selection, and the pair-scoped catalog cache.
//! - [`SqliteSecretStore`] (feature `sqlite`) owns the SQLite secret-store
//!   backend. Permission and headless-auth helpers land under [`auth`].
//!
//! Consumed seams:
//!
//! - DWN message, module, permission, and encryption types come from
//!   `dwn-rs-core`. The agent never redefines them.
//! - The SQLite backend shares one database file with `dwn-rs-stores`; the
//!   `agent_secrets` table schema stays owned by the `dwn-rs-stores`
//!   migration.
//! - Host applications inject storage and network capability through the
//!   traits in [`agent`] (`SecretStore`, `CredentialStore`, `AgentKeyManager`,
//!   `PortableDidStore`, `DidProvider`) and [`auth`] (`TenantRegistrationClient`,
//!   `ModuleEndpoint`). There is no composed runtime type.
//!
//! Host-application exclusions: keychain/Secure Enclave/TPM binding, UI for
//! registration approval, and background-task scheduling stay with the host.
//!
//! Legacy sync (`dwn_rs_core::sync`) and the mobile runtime skeleton
//! (`dwn_rs_core::runtime::mobile`) remain in `dwn-rs-core` and are not agent
//! extension points.
//!
//! Admission constraint: runtime seams for DWN-backed state, caches, sync
//! coordination, or remote access take DWN processing capability (the engine's
//! message processing entry point), not raw `MessageStore`/`DataStore` write
//! access for DWN state. Secret and key-material seams stay separate from DWN
//! store seams.
//!
//! [`SqliteSecretStore`] is an unencrypted key/value backend. On its own it
//! does not encrypt at rest; the host binds the database file to platform
//! storage. The password vault ([`agent::IdentityVault`]) persists wrapped and
//! encrypted vault values through [`agent::SecretStore::apply`]. The vault
//! stores only password-wrapped entries; the plaintext identity path was never
//! released, so no legacy material or cleanup step exists.
//! Auth credential helpers take [`agent::CredentialStore`]; use
//! [`agent::VaultBackedSecretStore`] with the same shared vault to encrypt
//! credential values before they reach the raw backend.
//!
//! Runtime conventions for agent work:
//!
//! - Per-operation cancellation is future drop: dropping the future returned
//!   by a backend or helper cancels that operation.
//! - Session and lifecycle cancellation uses
//!   `tokio_util::sync::CancellationToken` through [`session::SessionLifecycle`].
//!   Guarded entry points on [`session::AgentSession`] reject an ended lifetime
//!   and a locked shared vault before credential access, signing, or dispatch.
//! - Time-dependent behaviour takes an injectable clock. The seam arrives
//!   with the first TTL/expiry-bearing child instead of being retrofitted
//!   onto the calls that stamp timestamps today.
//! - Remote and cache outcomes keep transport failure, authoritative empty,
//!   integrity/authentication failure, and session-expired distinguishable.
//!   Remote material never counts as admitted state without normal DWN
//!   admission.
//! - Backend traits are dyn-compatible: hosts inject `Arc<dyn Trait>`
//!   backends at runtime; concrete backends stay `Clone`.
//! - Fallible operations return the typed [`agent::AgentIdentityError`];
//!   every failure carries a stable code through `code()`.
//! - Secret-bearing types never print secrets: `Debug` omits private keys,
//!   content-encryption keys, salts, derived private JWKs,
//!   and registration/refresh tokens, while serde shapes stay complete.
//! - No process-global state: independently constructed services in one
//!   process do not observe each other.

pub mod agent;
pub mod auth;
pub mod connect;
pub mod delegate_decryption;
pub mod dwn;
pub mod grant_keys;
pub mod permissions;
pub(crate) mod record_encryption;
#[cfg(feature = "sqlite")]
mod secrets_store;
pub mod session;
pub mod stores;
#[cfg(feature = "sqlite")]
pub use self::secrets_store::SqliteSecretStore;
pub use self::stores::*;

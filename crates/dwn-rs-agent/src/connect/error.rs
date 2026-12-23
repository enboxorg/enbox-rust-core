//! Typed failures for the Connect v2 kernel. Every variant carries a stable
//! `code()` so callers can branch without matching on message text.

use thiserror::Error;

/// Length of an X25519 coordinate, symmetric key, or response secret, in bytes.
pub const KEY_BYTE_LENGTH: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConnectError {
    #[error("malformed JWE: {0}")]
    MalformedJwe(&'static str),
    #[error("unsupported JWE alg: {0}")]
    UnsupportedAlg(String),
    #[error("unsupported JWE enc: {0}")]
    UnsupportedEnc(String),
    #[error("JWE encrypted_key must be empty for dir/ECDH-ES")]
    NonEmptyEncryptedKey,
    #[error("invalid base64url in JWE")]
    InvalidBase64Url,
    #[error("invalid key material: {0}")]
    InvalidKey(&'static str),
    #[error("all-zero X25519 shared secret")]
    AllZeroSharedSecret,
    #[error("invalid response secret")]
    InvalidResponseSecret,
    #[error("handshake key and response secret cannot be combined")]
    CombinedHandshakeAndSecret,
    #[error("JWE decryption failed")]
    DecryptionFailed,
    #[error("malformed JWT: {0}")]
    MalformedJwt(&'static str),
    #[error("unsupported JWT alg")]
    UnsupportedJwtAlg,
    #[error("JWT kid is not a did:jwk")]
    UnsupportedKidMethod,
    #[error("JWT kid does not match the resolved did:jwk verification method")]
    KidFragmentMismatch,
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("JWT payload must be a JSON object")]
    NonObjectPayload,
    #[error("invalid connect request: {0}")]
    InvalidRequest(&'static str),
    #[error("invalid connect response: {0}")]
    InvalidResponse(&'static str),
    #[error("owner authentication is not supported yet")]
    UnsupportedAuthentication,
    #[error("JWT signer does not match clientDid")]
    SignerMismatch,
    #[error("JWE header {0} does not match")]
    HeaderMismatch(&'static str),
    #[error("response aud does not match clientDid")]
    AudienceMismatch,
    #[error("response nonce does not echo the request nonce")]
    NonceMismatch,
    #[error("response state does not echo the request state")]
    StateMismatch,
    #[error("response providerDid does not match the expected provider")]
    ProviderMismatch,
    #[error("response exp must be later than iat")]
    InvalidTimeWindow,
    #[error("response iat is in the future")]
    IssuedInFuture,
    #[error("connect response has expired")]
    Expired,
    #[error("invalid module definition: {0}")]
    InvalidModuleDefinition(String),
    #[error("invalid permission scope: {0}")]
    InvalidPermissionScope(&'static str),
    #[error("channel binding violation")]
    ChannelBinding,
    #[error("delegate DID mismatch")]
    DelegateMismatch,
    #[error("SAS derivation failed: {0}")]
    Sas(&'static str),
    #[error("SAS verification selection did not match")]
    SasVerificationFailed,
}

impl ConnectError {
    /// Stable machine-readable code for this failure.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedJwe(_) => "malformed_jwe",
            Self::UnsupportedAlg(_) => "unsupported_alg",
            Self::UnsupportedEnc(_) => "unsupported_enc",
            Self::NonEmptyEncryptedKey => "non_empty_encrypted_key",
            Self::InvalidBase64Url => "invalid_base64url",
            Self::InvalidKey(_) => "invalid_key",
            Self::AllZeroSharedSecret => "all_zero_shared_secret",
            Self::InvalidResponseSecret => "invalid_response_secret",
            Self::CombinedHandshakeAndSecret => "combined_handshake_and_secret",
            Self::DecryptionFailed => "decryption_failed",
            Self::MalformedJwt(_) => "malformed_jwt",
            Self::UnsupportedJwtAlg => "unsupported_jwt_alg",
            Self::UnsupportedKidMethod => "unsupported_kid_method",
            Self::KidFragmentMismatch => "kid_fragment_mismatch",
            Self::InvalidSignature => "invalid_signature",
            Self::NonObjectPayload => "non_object_payload",
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidResponse(_) => "invalid_response",
            Self::UnsupportedAuthentication => "unsupported_authentication",
            Self::SignerMismatch => "signer_mismatch",
            Self::HeaderMismatch(_) => "header_mismatch",
            Self::AudienceMismatch => "audience_mismatch",
            Self::NonceMismatch => "nonce_mismatch",
            Self::StateMismatch => "state_mismatch",
            Self::ProviderMismatch => "provider_mismatch",
            Self::InvalidTimeWindow => "invalid_time_window",
            Self::IssuedInFuture => "issued_in_future",
            Self::Expired => "expired",
            Self::InvalidModuleDefinition(_) => "invalid_module_definition",
            Self::InvalidPermissionScope(_) => "invalid_permission_scope",
            Self::ChannelBinding => "channel_binding",
            Self::DelegateMismatch => "delegate_mismatch",
            Self::Sas(_) => "sas_failed",
            Self::SasVerificationFailed => "sas_verification_failed",
        }
    }
}

pub type ConnectResult<T> = Result<T, ConnectError>;

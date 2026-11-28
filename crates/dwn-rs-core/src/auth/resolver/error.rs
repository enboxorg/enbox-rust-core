#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolverError {
    #[error("invalid DID")]
    InvalidDid,

    #[error("invalid DID document: {0}")]
    InvalidDocument(String),

    #[error("DID method '{0}' is not supported")]
    MethodNotSupported(String),

    #[error("DID document not found")]
    NotFound,

    #[error("internal error: {0}")]
    Internal(String),

    #[error("DID resolution network unavailable: {0}")]
    NetworkUnavailable(String),

    #[error("invalid document length: expected {min}..={max}, found {found}")]
    InvalidDocumentLength {
        min: usize,
        max: usize,
        found: usize,
    },

    #[error("invalid gateway uri: {0}")]
    InvalidGatewayUri(String),

    #[error("invalid public key")]
    InvalidPublicKey,

    #[error("invalid public key length: expected {expected}, found {found}")]
    InvalidPublicKeyLength { found: usize, expected: usize },

    #[error("invalid public key type: found {found}")]
    InvalidPublicKeyType { found: String },

    #[error("invalid signature")]
    InvalidSignature,

    #[error("key agreement not found for {did}")]
    KeyAgreementNotFound { did: String },
}

impl ResolverError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidDid => "invalidDid",
            Self::InvalidDocument(_) => "invalidData",
            Self::MethodNotSupported(_) => "methodNotSupported",
            Self::NotFound => "notFound",

            Self::Internal(_) | Self::NetworkUnavailable(_) => "internalError",
            Self::InvalidDocumentLength { .. } => "invalidDidDocumentLength",
            Self::InvalidGatewayUri(_) => "invalidGatewayUri",
            Self::InvalidPublicKey => "invalidPublicKey",
            Self::InvalidPublicKeyLength { .. } => "invalidPublicKeyLength",
            Self::InvalidPublicKeyType { .. } => "invalidPublicKeyType",
            Self::InvalidSignature => "invalidSignature",
            Self::KeyAgreementNotFound { .. } => "keyAgreementNotFound",
        }
    }

    /// Whether the failure is a transient network/availability outage rather
    /// than an authoritative resolution result.
    pub fn is_network_unavailable(&self) -> bool {
        matches!(self, Self::NetworkUnavailable(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transient_failures_are_network_unavailable() {
        assert!(
            ResolverError::NetworkUnavailable("connection refused".into()).is_network_unavailable()
        );
        assert_eq!(
            ResolverError::NetworkUnavailable("timeout".into()).code(),
            "internalError"
        );

        for permanent in [
            ResolverError::NotFound,
            ResolverError::InvalidDid,
            ResolverError::MethodNotSupported("example".into()),
            ResolverError::InvalidGatewayUri("http://localhost".into()),
            ResolverError::InvalidSignature,
            ResolverError::InvalidDocument("mismatch".into()),
            ResolverError::Internal("failure".into()),
        ] {
            assert!(!permanent.is_network_unavailable(), "{permanent:?}");
        }
    }

    #[test]
    fn dht_errors_expose_enbox_codes() {
        let errors = [
            (ResolverError::Internal("failure".into()), "internalError"),
            (
                ResolverError::NetworkUnavailable("gateway timeout".into()),
                "internalError",
            ),
            (
                ResolverError::InvalidDocumentLength {
                    min: 72,
                    max: 1072,
                    found: 71,
                },
                "invalidDidDocumentLength",
            ),
            (
                ResolverError::InvalidGatewayUri("http://localhost".into()),
                "invalidGatewayUri",
            ),
            (ResolverError::InvalidPublicKey, "invalidPublicKey"),
            (
                ResolverError::InvalidPublicKeyLength {
                    expected: 32,
                    found: 31,
                },
                "invalidPublicKeyLength",
            ),
            (
                ResolverError::InvalidPublicKeyType {
                    found: "unsupported".into(),
                },
                "invalidPublicKeyType",
            ),
            (ResolverError::InvalidSignature, "invalidSignature"),
        ];

        for (error, expected) in errors {
            assert_eq!(error.code(), expected);
        }
    }

    #[test]
    fn network_unavailable_is_distinguished_from_other_internal_failures() {
        assert!(ResolverError::NetworkUnavailable("offline".into()).is_network_unavailable());
        for error in [
            ResolverError::Internal("offline".into()),
            ResolverError::NotFound,
            ResolverError::InvalidDid,
        ] {
            assert!(!error.is_network_unavailable(), "{error}");
        }
    }

    #[test]
    fn length_errors_report_their_complete_constraints() {
        assert_eq!(
            ResolverError::InvalidDocumentLength {
                min: 72,
                max: 1072,
                found: 71,
            }
            .to_string(),
            "invalid document length: expected 72..=1072, found 71"
        );
        assert_eq!(
            ResolverError::InvalidPublicKeyLength {
                expected: 32,
                found: 31,
            }
            .to_string(),
            "invalid public key length: expected 32, found 31"
        );
    }
}

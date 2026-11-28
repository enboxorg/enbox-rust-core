//! Built-in agent store module definitions.

use std::collections::BTreeMap;

use dwn_rs_core::modules::{Definition, RuleSet, Type};

/// Module URI governing agent identities and portable DIDs.
pub const IDENTITY_STORE_MODULE_URI: &str =
    "https://identity.foundation/modules/web5/identity-store";
/// Schema URI of a portable DID record payload.
pub const PORTABLE_DID_SCHEMA: &str = "https://identity.foundation/schemas/web5/portable-did";
/// Schema URI of an identity metadata record payload.
pub const IDENTITY_METADATA_SCHEMA: &str =
    "https://identity.foundation/schemas/web5/identity-metadata";
/// Module URI governing agent private keys.
pub const JWK_STORE_MODULE_URI: &str = "https://identity.foundation/modules/web5/jwk-store";
/// Schema URI of a private JWK record payload.
pub const PRIVATE_JWK_SCHEMA: &str = "https://identity.foundation/schemas/web5/private-jwk";

const JSON_DATA_FORMAT: &str = "application/json";

fn json_type(schema: &str) -> Type {
    Type {
        schema: Some(schema.to_string()),
        data_formats: Some(vec![JSON_DATA_FORMAT.to_string()]),
        encryption_required: None,
    }
}

/// Private module definition for agent identities and portable DIDs.
pub fn identity_module_definition() -> Definition {
    Definition {
        module: IDENTITY_STORE_MODULE_URI.to_string(),
        published: false,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([
            ("portableDid".to_string(), json_type(PORTABLE_DID_SCHEMA)),
            (
                "identityMetadata".to_string(),
                json_type(IDENTITY_METADATA_SCHEMA),
            ),
        ]),
        structure: BTreeMap::from([
            ("portableDid".to_string(), RuleSet::default()),
            ("identityMetadata".to_string(), RuleSet::default()),
        ]),
    }
}

/// Private module definition for agent private keys.
///
/// The single `privateJwk` path requires owner-only encryption.
pub fn jwk_module_definition() -> Definition {
    Definition {
        module: JWK_STORE_MODULE_URI.to_string(),
        published: false,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([(
            "privateJwk".to_string(),
            Type {
                encryption_required: Some(true),
                ..json_type(PRIVATE_JWK_SCHEMA)
            },
        )]),
        structure: BTreeMap::from([("privateJwk".to_string(), RuleSet::default())]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn identity_definition_matches_wire_shape() {
        assert_eq!(
            serde_json::to_value(identity_module_definition()).unwrap(),
            json!({
                "module": "https://identity.foundation/modules/web5/identity-store",
                "published": false,
                "types": {
                    "portableDid": {
                        "schema": "https://identity.foundation/schemas/web5/portable-did",
                        "dataFormats": ["application/json"]
                    },
                    "identityMetadata": {
                        "schema": "https://identity.foundation/schemas/web5/identity-metadata",
                        "dataFormats": ["application/json"]
                    }
                },
                "structure": {
                    "portableDid": {},
                    "identityMetadata": {}
                }
            })
        );
    }

    #[test]
    fn jwk_definition_matches_wire_shape() {
        assert_eq!(
            serde_json::to_value(jwk_module_definition()).unwrap(),
            json!({
                "module": "https://identity.foundation/modules/web5/jwk-store",
                "published": false,
                "types": {
                    "privateJwk": {
                        "schema": "https://identity.foundation/schemas/web5/private-jwk",
                        "dataFormats": ["application/json"],
                        "encryptionRequired": true
                    }
                },
                "structure": {
                    "privateJwk": {}
                }
            })
        );
        assert!(jwk_module_definition().requires_encryption());
    }
}

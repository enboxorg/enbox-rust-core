//! Encrypted private JWK store.

use dwn_rs_core::modules::Definition;
use serde_json::Value;
use ssi_jwk::JWK;

use super::{
    is_private_jwk, jwk_module_definition, DwnDataStore, InMemoryDataStore, StoreError,
    StoredObject, PRIVATE_JWK_SCHEMA,
};

/// Key URI prefix the store derives from a JWK thumbprint.
pub const KEY_URI_PREFIX_JWK: &str = "urn:jwk:";

impl StoredObject for JWK {
    const STORE_NAME: &'static str = "DwnKeyStore";
    const ENCRYPTED: bool = true;

    fn module_definition() -> Definition {
        jwk_module_definition()
    }

    fn module_path() -> &'static str {
        "privateJwk"
    }

    fn schema() -> &'static str {
        PRIVATE_JWK_SCHEMA
    }

    fn validate_for_write(&self) -> Result<(), StoreError> {
        if self.is_public() {
            return Err(StoreError::InvalidData {
                store: Self::STORE_NAME,
                detail: "DwnKeyStore requires private JWK material".to_string(),
            });
        }
        Ok(())
    }

    fn stored_object_id(&self) -> Result<String, StoreError> {
        let thumbprint = self.thumbprint().map_err(|error| StoreError::InvalidData {
            store: Self::STORE_NAME,
            detail: error.to_string(),
        })?;
        Ok(format!("{KEY_URI_PREFIX_JWK}{thumbprint}"))
    }

    fn is_stored_object(value: &Value) -> bool {
        is_private_jwk(value)
    }
}

/// DWN-backed private JWK store. Records are owner-encrypted at `privateJwk`.
pub type DwnKeyStore = DwnDataStore<JWK>;

/// In-memory private JWK store.
pub type InMemoryKeyStore = InMemoryDataStore<JWK>;

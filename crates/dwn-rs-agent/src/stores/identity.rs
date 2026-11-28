//! Identity metadata store.

use serde_json::Value;

use crate::agent::IdentityMetadata;

use super::{
    identity_module_definition, is_identity_metadata, DwnDataStore, InMemoryDataStore, StoreError,
    StoredObject, IDENTITY_METADATA_SCHEMA,
};
use dwn_rs_core::modules::Definition;

impl StoredObject for IdentityMetadata {
    const STORE_NAME: &'static str = "DwnIdentityStore";

    fn module_definition() -> Definition {
        identity_module_definition()
    }

    fn module_path() -> &'static str {
        "identityMetadata"
    }

    fn schema() -> &'static str {
        IDENTITY_METADATA_SCHEMA
    }

    fn stored_object_id(&self) -> Result<String, StoreError> {
        Ok(self.uri.clone())
    }

    fn is_stored_object(value: &Value) -> bool {
        is_identity_metadata(value)
    }
}

/// DWN-backed agent identity store.
pub type DwnIdentityStore = DwnDataStore<IdentityMetadata>;

/// In-memory agent identity store.
pub type InMemoryIdentityStore = InMemoryDataStore<IdentityMetadata>;

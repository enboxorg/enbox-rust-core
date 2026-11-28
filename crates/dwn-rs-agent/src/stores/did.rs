//! Portable DID store.

use serde_json::Value;

use crate::agent::PortableDid;

use super::{
    identity_module_definition, is_portable_did, DwnDataStore, InMemoryDataStore, StoreError,
    StoredObject, PORTABLE_DID_SCHEMA,
};
use dwn_rs_core::modules::Definition;

impl StoredObject for PortableDid {
    const STORE_NAME: &'static str = "DwnDidStore";

    fn module_definition() -> Definition {
        identity_module_definition()
    }

    fn module_path() -> &'static str {
        "portableDid"
    }

    fn schema() -> &'static str {
        PORTABLE_DID_SCHEMA
    }

    // Covers: ENBOX-AGENT-001
    fn validate_for_write(&self) -> Result<(), StoreError> {
        if self.private_keys.is_some() {
            return Err(StoreError::InvalidData {
                store: Self::STORE_NAME,
                detail: "PortableDid records must not contain privateKeys. Import private keys through the agent key manager instead.".to_string(),
            });
        }
        Ok(())
    }

    fn stored_object_id(&self) -> Result<String, StoreError> {
        Ok(self.uri.clone())
    }

    fn is_stored_object(value: &Value) -> bool {
        is_portable_did(value)
    }
}

/// DWN-backed portable DID store.
pub type DwnDidStore = DwnDataStore<PortableDid>;

/// In-memory portable DID store.
pub type InMemoryDidStore = InMemoryDataStore<PortableDid>;

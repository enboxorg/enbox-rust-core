//! Primitives for verifying DWN artifacts obtained outside normal local
//! admission, such as remote DWN replies.
//!
//! These are re-exports of the checks the DWN handlers already apply. Callers
//! that authenticate a message from an untrusted peer use the same entry
//! identity, immutable-property, index, and data-integrity rules rather than
//! re-deriving them.

pub use crate::descriptors::records::{entry_id, is_initial_write};
pub use crate::handlers::records::common::{
    encoded_data_bytes, records_delete_indexes, records_filter_to_filter_map,
    records_write_indexes, validate_data_integrity, verify_immutable_properties,
};

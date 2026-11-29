//! Primitives for verifying DWN artifacts obtained outside normal local
//! admission, such as remote DWN replies.
//!
//! These are re-exports of the checks the DWN handlers already apply. Callers
//! that authenticate a message from an untrusted peer use the same immutable
//! property, index, and filter rules rather than re-deriving them.

pub use crate::descriptors::records::is_initial_write;
pub use crate::handlers::records::common::{
    records_delete_indexes, records_filter_to_filter_map, records_write_indexes,
    verify_immutable_properties,
};

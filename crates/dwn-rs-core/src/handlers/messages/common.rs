use std::collections::BTreeMap;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::descriptors::{
    Descriptor, Messages, MessagesSubscribeDescriptor, MessagesSyncDescriptor, Records,
};
use crate::encryption::ENCRYPTION_MODULE_URI;
use crate::errors::EventLogError;
use crate::filters::message_filters::Messages as MessagesFilter;
use crate::filters::{Filter, FilterKey, Filters};
use crate::handlers::messages::subscribe::SubscribeReply;
use crate::interfaces::messages::descriptors::messages::SyncAction;
use crate::permissions::PERMISSIONS_MODULE_URI;
use crate::replies::{messages, HasProgressGapInfo};
use crate::stores::{EventSubscription, StateHash};
use crate::{Fields, Message, RangeFilter, Response, SubtreeFilter, Value};

const MAX_SYNC_DEPTH: usize = 256;

static DEFAULT_HASHES: OnceLock<Vec<StateHash>> = OnceLock::new();

pub(crate) fn messages_subscribe_descriptor(
    message: &Message<Descriptor>,
) -> Result<&MessagesSubscribeDescriptor, String> {
    match &message.descriptor {
        Descriptor::Messages(messages) => match messages.as_ref() {
            Messages::Subscribe(descriptor) => Ok(descriptor),
            _ => Err(
                "MessagesSubscribeParseFailed: expected MessagesSubscribe descriptor".to_string(),
            ),
        },
        _ => Err("MessagesSubscribeParseFailed: expected MessagesSubscribe descriptor".to_string()),
    }
}

pub(crate) fn messages_filters_to_filters(
    filters: &[MessagesFilter],
    include_shadow_filters: bool,
) -> Option<Filters> {
    if filters.is_empty() {
        return None;
    }
    Some(Filters::from(
        filters
            .iter()
            .flat_map(|f| messages_filter_to_filter_maps(f, include_shadow_filters))
            .collect::<Vec<_>>(),
    ))
}

pub(crate) fn messages_filter_to_filter_maps(
    filter: &MessagesFilter,
    include_shadow_filters: bool,
) -> Vec<BTreeMap<FilterKey, Filter<crate::Value>>> {
    let mut map = BTreeMap::new();
    insert_messages_string_filter(&mut map, "interface", filter.interface.as_ref());
    insert_messages_string_filter(&mut map, "method", filter.method.as_ref());
    insert_messages_string_filter(&mut map, "modulePath", filter.module_path.as_ref());
    insert_messages_string_filter(&mut map, "module", filter.module.as_ref());

    if let Some(prefix) = &filter.module_path_prefix {
        map.insert(
            FilterKey::Index("modulePath".to_string()),
            Filter::Subtree(SubtreeFilter {
                subtree: prefix.clone(),
            }),
        );
    }

    if let Some(prefix) = &filter.context_id_prefix {
        map.insert(
            FilterKey::Index("contextId".to_string()),
            Filter::Subtree(SubtreeFilter {
                subtree: prefix.clone(),
            }),
        );
    }

    insert_message_range_filter(
        &mut map,
        "messageTimestamp",
        filter.message_timestamp.clone().map(Into::into).clone(),
    );

    let mut result = vec![map];

    if include_shadow_filters {
        if let Some(module) = &filter.module {
            for core_module in [PERMISSIONS_MODULE_URI, ENCRYPTION_MODULE_URI] {
                let mut shadow = BTreeMap::new();
                insert_messages_string_filter(
                    &mut shadow,
                    "module",
                    Some(&core_module.to_string()),
                );
                shadow.insert(
                    FilterKey::Index("tag.module".to_string()),
                    Filter::Equal(Value::String(module.clone())),
                );
                insert_message_range_filter(
                    &mut shadow,
                    "messageTimestamp",
                    filter.message_timestamp.clone().map(Into::into),
                );
                result.push(shadow);
            }

            let has_path_scope = filter.module_path.is_some()
                || filter.module_path_prefix.is_some()
                || filter.context_id_prefix.is_some();

            if has_path_scope {
                let mut proto_shadow = BTreeMap::new();
                insert_messages_string_filter(
                    &mut proto_shadow,
                    "interface",
                    Some(&"Modules".to_string()),
                );
                insert_messages_string_filter(
                    &mut proto_shadow,
                    "method",
                    Some(&"Configure".to_string()),
                );
                insert_messages_string_filter(&mut proto_shadow, "module", Some(module));
                insert_message_range_filter(
                    &mut proto_shadow,
                    "messageTimestamp",
                    filter.message_timestamp.clone().map(Into::into),
                );
                result.push(proto_shadow);
            }
        }
    }

    result
}

pub(crate) fn insert_messages_string_filter(
    map: &mut BTreeMap<FilterKey, Filter<crate::Value>>,
    key: &str,
    value: Option<&String>,
) {
    if let Some(value) = value {
        map.insert(
            FilterKey::Index(key.to_string()),
            Filter::Equal(crate::Value::String(value.clone())),
        );
    }
}

pub(crate) fn insert_message_range_filter(
    map: &mut BTreeMap<FilterKey, Filter<crate::Value>>,
    key: &str,
    range_filter: Option<RangeFilter<Value>>,
) {
    if let Some(range) = range_filter {
        map.insert(FilterKey::Index(key.to_string()), Filter::Range(range));
    }
}

pub(crate) fn subscribe_reply(
    reply: Response<messages::Subscription>,
    subscription: Option<EventSubscription>,
) -> SubscribeReply {
    SubscribeReply {
        reply,
        subscription,
    }
}

pub(crate) fn event_log_error_reply<R>(error: EventLogError) -> Response<R>
where
    R: Default + HasProgressGapInfo,
{
    match error {
        EventLogError::ProgressGap(gap_info) => Response::gone(
            "Progress token gap".to_string(),
            R::with_progress_gap_info(*gap_info),
        ),
        error => store_error_reply(error.to_string()),
    }
}

pub(crate) fn validate_sync_descriptor(descriptor: &MessagesSyncDescriptor) -> Result<(), String> {
    match descriptor.action {
        SyncAction::Root => Ok(()),
        SyncAction::Subtree | SyncAction::Leaves => {
            let prefix = descriptor.prefix.as_deref().ok_or_else(|| {
                "MessagesSyncInvalidPrefix: prefix is required for subtree and leaves actions"
                    .to_string()
            })?;
            parse_bit_prefix(prefix).map(|_| ())
        }
        SyncAction::Diff => {
            let depth = descriptor.depth.ok_or_else(|| {
                "MessagesSyncInvalidDepth: depth is required for diff action".to_string()
            })?;
            let depth = usize::from(depth);
            if depth > MAX_SYNC_DEPTH {
                return Err(format!(
                    "MessagesSyncInvalidDepth: depth must be <= {MAX_SYNC_DEPTH}, got {depth}"
                ));
            }
            let hashes = descriptor.hashes.as_ref().ok_or_else(|| {
                "MessagesSyncInvalidHashes: hashes are required for diff action".to_string()
            })?;
            for prefix in hashes.keys() {
                parse_bit_prefix(prefix)?;
                if prefix.len() != depth {
                    return Err(format!(
                        "MessagesSyncInvalidPrefix: diff prefix length must equal depth {depth}, got {}",
                        prefix.len()
                    ));
                }
            }
            Ok(())
        }
    }
}

pub(crate) fn parse_bit_prefix(prefix: &str) -> Result<Vec<bool>, String> {
    if prefix.len() > MAX_SYNC_DEPTH {
        return Err(format!(
            "MessagesSyncInvalidPrefix: length must be <= {MAX_SYNC_DEPTH}, got {}",
            prefix.len()
        ));
    }
    let mut bits = Vec::with_capacity(prefix.len());
    for byte in prefix.bytes() {
        match byte {
            b'0' => bits.push(false),
            b'1' => bits.push(true),
            _ => {
                return Err(format!(
                    "MessagesSyncInvalidPrefix: must contain only '0' and '1' characters, got: {prefix}"
                ))
            }
        }
    }
    Ok(bits)
}

pub(crate) fn records_write_data_reference(
    message: &Message<Descriptor>,
) -> Option<(String, String, u64)> {
    let descriptor = match &message.descriptor {
        Descriptor::Records(records) => match records.as_ref() {
            Records::Write(descriptor) => descriptor,
            _ => return None,
        },
        _ => return None,
    };
    let record_id = match &message.fields {
        Fields::Write(fields) => fields.record_id.clone(),
        Fields::InitialWriteField(fields) => fields.write_fields.record_id.clone(),
        _ => None,
    }?;
    Some((record_id, descriptor.data_cid.clone(), descriptor.data_size))
}

pub(crate) fn default_hash_hex(depth: usize) -> Result<String, String> {
    default_hash(depth).map(|hash| state_hash_hex(&hash))
}

pub(crate) fn default_hash(depth: usize) -> Result<StateHash, String> {
    if depth > MAX_SYNC_DEPTH {
        return Err(format!(
            "MessagesSyncInvalidDepth: depth must be <= {MAX_SYNC_DEPTH}, got {depth}"
        ));
    }
    Ok(default_hashes()[depth])
}

pub(crate) fn default_hashes() -> &'static [StateHash] {
    DEFAULT_HASHES
        .get_or_init(|| {
            let mut hashes = vec![[0u8; 32]; MAX_SYNC_DEPTH + 1];
            for depth in (0..MAX_SYNC_DEPTH).rev() {
                hashes[depth] = hash_children(&hashes[depth + 1], &hashes[depth + 1]);
            }
            hashes
        })
        .as_slice()
}

pub(crate) fn hash_children(left: &StateHash, right: &StateHash) -> StateHash {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

pub(crate) fn state_hash_hex(hash: &StateHash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn store_error_reply<R: Default>(detail: String) -> Response<R> {
    Response::internal_error(detail)
}

#[cfg(test)]
mod tests {
    use std::collections::Bound;

    use super::*;
    use crate::filters::matches_filters;
    use crate::MapValue;

    fn module_filter(module: &str) -> MessagesFilter {
        MessagesFilter {
            module: Some(module.to_string()),
            ..Default::default()
        }
    }

    fn tagged_shadow<'a>(
        branches: &'a [BTreeMap<FilterKey, Filter<Value>>],
        core_module: &str,
    ) -> &'a BTreeMap<FilterKey, Filter<Value>> {
        branches
            .iter()
            .find(|branch| {
                branch.get(&FilterKey::Index("module".to_string()))
                    == Some(&Filter::Equal(Value::String(core_module.to_string())))
            })
            .expect("core-module shadow branch")
    }

    // Covers: DWN-AUTH-005
    #[test]
    fn full_access_module_filters_add_tagged_permissions_and_encryption_shadows() {
        let branches =
            messages_filter_to_filter_maps(&module_filter("https://example.com/app"), true);
        assert_eq!(branches.len(), 3, "main plus two core-module shadows");

        for core_module in [PERMISSIONS_MODULE_URI, ENCRYPTION_MODULE_URI] {
            let shadow = tagged_shadow(&branches, core_module);
            assert_eq!(
                shadow.get(&FilterKey::Index("tag.module".to_string())),
                Some(&Filter::Equal(Value::String(
                    "https://example.com/app".to_string()
                ))),
                "shadow must match the flattened tag index"
            );
            assert!(
                !shadow.contains_key(&FilterKey::Tag("module".to_string())),
                "shadow must not use the bare tag key"
            );
        }
    }

    #[test]
    fn metadata_only_module_filters_add_no_shadows() {
        let branches =
            messages_filter_to_filter_maps(&module_filter("https://example.com/app"), false);
        assert_eq!(branches.len(), 1);
    }

    // Covers: DWN-SYNC-004
    #[test]
    fn shadows_carry_the_message_timestamp_range_and_bound_their_rows() {
        let filter = MessagesFilter {
            module: Some("https://example.com/app".to_string()),
            message_timestamp: Some(RangeFilter::Criterion(
                Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
                Bound::Excluded("2025-01-01T00:00:05.000000Z".to_string()),
            )),
            ..Default::default()
        };
        let branches = messages_filter_to_filter_maps(&filter, true);
        let shadow = tagged_shadow(&branches, ENCRYPTION_MODULE_URI);
        assert_eq!(
            shadow.get(&FilterKey::Index("messageTimestamp".to_string())),
            Some(&Filter::Range(RangeFilter::<Value>::Criterion(
                Bound::Included(Value::String("2025-01-01T00:00:00.000000Z".to_string())),
                Bound::Excluded(Value::String("2025-01-01T00:00:05.000000Z".to_string())),
            )))
        );

        let filters = Filters::from(vec![shadow.clone()]);
        let row = |timestamp: &str| {
            MapValue::from([
                (
                    "module".to_string(),
                    Value::String(ENCRYPTION_MODULE_URI.to_string()),
                ),
                (
                    "tag.module".to_string(),
                    Value::String("https://example.com/app".to_string()),
                ),
                (
                    "messageTimestamp".to_string(),
                    Value::String(timestamp.to_string()),
                ),
            ])
        };

        assert!(matches_filters(
            &row("2025-01-01T00:00:03.000000Z"),
            Some(&filters)
        ));
        assert!(!matches_filters(
            &row("2025-01-01T00:00:05.000000Z"),
            Some(&filters)
        ));
        assert!(!matches_filters(
            &row("2025-01-01T00:00:06.000000Z"),
            Some(&filters)
        ));
        let mut other = row("2025-01-01T00:00:03.000000Z");
        other.insert(
            "tag.module".to_string(),
            Value::String("https://example.com/other".to_string()),
        );
        assert!(!matches_filters(&other, Some(&filters)));
    }
}

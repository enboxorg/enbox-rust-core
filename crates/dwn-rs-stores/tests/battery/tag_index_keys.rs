//! Index-key addressing for `tag.<name>` keys.
//!
//! A record indexed under `tag.module` is addressed by that literal key, not
//! by a bare `module` index.

use std::collections::BTreeMap;

use dwn_rs_core::filters::{Filter, FilterKey, Filters};
use dwn_rs_core::stores::MessageStore;
use dwn_rs_core::Value;
use dwn_rs_stores::SqliteStore;

use crate::common::fixtures::{indexes_for_message, message_cid, write_message};
use crate::common::TENANT;

fn tag_module_filter(module: &str) -> Filters {
    Filters::from(vec![BTreeMap::from([(
        FilterKey::Index("tag.module".to_string()),
        Filter::Equal(Value::String(module.to_string())),
    )])])
}

#[tokio::test]
async fn query_addresses_the_tag_prefixed_index_key() {
    let mut store = SqliteStore::in_memory(None);
    MessageStore::open(&mut store).await.unwrap();

    let tagged = write_message("2024-01-01T00:00:00.000000Z", "proto", None);
    let bare = write_message("2024-01-01T00:00:01.000000Z", "proto", None);

    let mut tagged_indexes = indexes_for_message(&tagged);
    tagged_indexes.insert("tag.module".to_string(), Value::String("proto".to_string()));

    store
        .put(TENANT, tagged.clone(), tagged_indexes)
        .await
        .unwrap();
    store
        .put(TENANT, bare.clone(), indexes_for_message(&bare))
        .await
        .unwrap();

    let found = store
        .query(TENANT, tag_module_filter("proto"), None, None, None)
        .await
        .expect("tag.module query must succeed");

    let cids = found.messages.iter().map(message_cid).collect::<Vec<_>>();
    assert_eq!(cids, vec![message_cid(&tagged)]);
}

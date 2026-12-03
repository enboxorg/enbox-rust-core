//! Wire-format round trips for `RangeFilter` and the message-filter structs
//! that embed it.

use std::ops::Bound;

use dwn_rs_core::message_filters::{Messages, Records};
use dwn_rs_core::RangeFilter;
use serde_json::{json, Value};

fn assert_string_round_trip(wire: Value, expected: RangeFilter<String>) {
    let parsed: RangeFilter<String> = serde_json::from_value(wire.clone())
        .unwrap_or_else(|err| panic!("{wire} must deserialize as RangeFilter<String>: {err}"));
    assert_eq!(parsed, expected, "wire {wire}");
    assert_eq!(serde_json::to_value(parsed).unwrap(), wire, "wire {wire}");
}

fn assert_u64_round_trip(wire: Value, expected: RangeFilter<u64>) {
    let parsed: RangeFilter<u64> = serde_json::from_value(wire.clone())
        .unwrap_or_else(|err| panic!("{wire} must deserialize as RangeFilter<u64>: {err}"));
    assert_eq!(parsed, expected, "wire {wire}");
    assert_eq!(serde_json::to_value(parsed).unwrap(), wire, "wire {wire}");
}

#[test]
fn criterion_ranges_round_trip_on_the_wire() {
    let cases = [
        (
            json!({ "from": "2025-01-01T00:00:00.000000Z" }),
            RangeFilter::Criterion(
                Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
                Bound::Unbounded,
            ),
        ),
        (
            json!({ "to": "2025-01-02T00:00:00.000000Z" }),
            RangeFilter::Criterion(
                Bound::Unbounded,
                Bound::Excluded("2025-01-02T00:00:00.000000Z".to_string()),
            ),
        ),
        (
            json!({
                "from": "2025-01-01T00:00:00.000000Z",
                "to": "2025-01-02T00:00:00.000000Z",
            }),
            RangeFilter::Criterion(
                Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
                Bound::Excluded("2025-01-02T00:00:00.000000Z".to_string()),
            ),
        ),
    ];

    for (wire, expected) in cases {
        assert_string_round_trip(wire, expected);
    }
}

#[test]
fn comparison_ranges_round_trip_on_the_wire() {
    let string_cases = [
        (
            json!({ "gt": "a" }),
            RangeFilter::Numeric(Bound::Excluded("a".to_string()), Bound::Unbounded),
        ),
        (
            json!({ "gte": "a" }),
            RangeFilter::Numeric(Bound::Included("a".to_string()), Bound::Unbounded),
        ),
        (
            json!({ "lt": "z" }),
            RangeFilter::Numeric(Bound::Unbounded, Bound::Excluded("z".to_string())),
        ),
        (
            json!({ "lte": "z" }),
            RangeFilter::Numeric(Bound::Unbounded, Bound::Included("z".to_string())),
        ),
        (
            json!({ "gt": "a", "lte": "z" }),
            RangeFilter::Numeric(
                Bound::Excluded("a".to_string()),
                Bound::Included("z".to_string()),
            ),
        ),
    ];
    for (wire, expected) in string_cases {
        assert_string_round_trip(wire, expected);
    }

    let u64_cases = [
        (
            json!({ "gte": 0 }),
            RangeFilter::Numeric(Bound::Included(0), Bound::Unbounded),
        ),
        (
            json!({ "lt": 10 }),
            RangeFilter::Numeric(Bound::Unbounded, Bound::Excluded(10)),
        ),
        (
            json!({ "gt": 0, "lte": 10 }),
            RangeFilter::Numeric(Bound::Excluded(0), Bound::Included(10)),
        ),
        (
            json!({ "gt": 0, "lt": 10 }),
            RangeFilter::Numeric(Bound::Excluded(0), Bound::Excluded(10)),
        ),
    ];
    for (wire, expected) in u64_cases {
        assert_u64_round_trip(wire, expected);
    }
}

#[test]
fn malformed_range_shapes_are_rejected() {
    let invalid = [
        json!({}),
        json!({ "eq": 1 }),
        json!({ "gt": 1, "gte": 2 }),
        json!({ "lt": 1, "lte": 2 }),
        json!({ "from": "a", "gt": "b" }),
        json!({ "from": "a", "lte": "b" }),
        json!(1),
        json!("from"),
        json!(["a"]),
        json!(null),
    ];
    for wire in invalid {
        assert!(
            serde_json::from_value::<RangeFilter<String>>(wire.clone()).is_err(),
            "{wire} must not deserialize as a range filter"
        );
    }
}

#[test]
fn messages_filter_accepts_wire_message_timestamp_ranges() {
    let wire = json!({
        "messageTimestamp": { "from": "2025-01-01T00:00:00.000000Z" },
    });
    let filter: Messages = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(
        filter.message_timestamp,
        Some(RangeFilter::Criterion(
            Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
            Bound::Unbounded,
        ))
    );
    assert_eq!(serde_json::to_value(&filter).unwrap(), wire);

    let wire = json!({
        "messageTimestamp": {
            "from": "2025-01-01T00:00:00.000000Z",
            "to": "2025-01-02T00:00:00.000000Z",
        },
    });
    let filter: Messages = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(
        filter.message_timestamp,
        Some(RangeFilter::Criterion(
            Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
            Bound::Excluded("2025-01-02T00:00:00.000000Z".to_string()),
        ))
    );
    assert_eq!(serde_json::to_value(&filter).unwrap(), wire);
}

#[test]
fn records_filter_accepts_wire_ranges_for_every_range_property() {
    let wire = json!({
        "dataSize": { "gte": 1, "lt": 1024 },
        "dateCreated": { "from": "2025-01-01T00:00:00.000000Z" },
        "datePublished": { "to": "2025-01-02T00:00:00.000000Z" },
        "dateUpdated": {
            "from": "2025-01-01T00:00:00.000000Z",
            "to": "2025-01-02T00:00:00.000000Z",
        },
    });
    let filter: Records = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(
        filter.data_size,
        Some(RangeFilter::Numeric(
            Bound::Included(1),
            Bound::Excluded(1024)
        ))
    );
    assert_eq!(
        filter.date_created,
        Some(RangeFilter::Criterion(
            Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
            Bound::Unbounded,
        ))
    );
    assert_eq!(
        filter.date_published,
        Some(RangeFilter::Criterion(
            Bound::Unbounded,
            Bound::Excluded("2025-01-02T00:00:00.000000Z".to_string()),
        ))
    );
    assert_eq!(
        filter.date_updated,
        Some(RangeFilter::Criterion(
            Bound::Included("2025-01-01T00:00:00.000000Z".to_string()),
            Bound::Excluded("2025-01-02T00:00:00.000000Z".to_string()),
        ))
    );
    assert_eq!(serde_json::to_value(&filter).unwrap(), wire);
}

#[test]
fn message_filter_structs_reject_malformed_ranges() {
    for wire in [
        json!({ "messageTimestamp": {} }),
        json!({ "messageTimestamp": { "gt": "a", "gte": "b" } }),
        json!({ "messageTimestamp": { "from": "a", "lt": "b" } }),
        json!({ "messageTimestamp": { "unknown": "a" } }),
    ] {
        let messages: Result<Messages, _> = serde_json::from_value(wire.clone());
        assert!(messages.is_err(), "{wire} must not deserialize as Messages");
    }

    for wire in [
        json!({ "dataSize": {} }),
        json!({ "dateCreated": { "to": "a", "lte": "b" } }),
        json!({ "datePublished": { "from": "a", "gt": "b" } }),
        json!({ "dateUpdated": { "unknown": "a" } }),
    ] {
        let records: Result<Records, _> = serde_json::from_value(wire.clone());
        assert!(records.is_err(), "{wire} must not deserialize as Records");
    }
}

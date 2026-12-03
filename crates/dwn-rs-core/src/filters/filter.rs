use std::ops::Bound;

use serde::{Deserialize, Serialize};

use crate::value::Value;

/// A DWN range filter.
///
/// `Numeric` is the `gt`/`gte`/`lt`/`lte` wire form. `Criterion` is the
/// `from`/`to` wire form: `from` is an inclusive lower bound and `to` is an
/// exclusive upper bound.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum RangeFilter<T> {
    Numeric(Bound<T>, Bound<T>),
    Criterion(Bound<T>, Bound<T>),
}

impl<T: Serialize> Serialize for RangeFilter<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(2))?;

        match self {
            RangeFilter::Numeric(beg, end) => {
                match beg {
                    Bound::Included(v) => map.serialize_entry("gte", v)?,
                    Bound::Excluded(v) => map.serialize_entry("gt", v)?,
                    Bound::Unbounded => {}
                }
                match end {
                    Bound::Included(v) => map.serialize_entry("lte", v)?,
                    Bound::Excluded(v) => map.serialize_entry("lt", v)?,
                    Bound::Unbounded => {}
                }
            }
            RangeFilter::Criterion(beg, end) => {
                // `from` is inclusive and `to` is exclusive. A bound outside
                // those forms cannot join `from`/`to` on the wire, so the whole
                // range switches to the comparison keys that express it.
                let canonical =
                    !matches!(beg, Bound::Excluded(_)) && !matches!(end, Bound::Included(_));
                if canonical {
                    if let Bound::Included(v) = beg {
                        map.serialize_entry("from", v)?;
                    }
                    if let Bound::Excluded(v) = end {
                        map.serialize_entry("to", v)?;
                    }
                } else {
                    match beg {
                        Bound::Included(v) => map.serialize_entry("gte", v)?,
                        Bound::Excluded(v) => map.serialize_entry("gt", v)?,
                        Bound::Unbounded => {}
                    }
                    match end {
                        Bound::Included(v) => map.serialize_entry("lte", v)?,
                        Bound::Excluded(v) => map.serialize_entry("lt", v)?,
                        Bound::Unbounded => {}
                    }
                }
            }
        }

        map.end()
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for RangeFilter<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RangeFilterVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for RangeFilterVisitor<T> {
            type Value = RangeFilter<T>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a range filter object with from/to or gt/gte/lt/lte bounds")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut lower: Option<Bound<T>> = None;
                let mut upper: Option<Bound<T>> = None;
                let mut saw_numeric = false;
                let mut saw_criterion = false;

                while let Some(key) = map.next_key::<String>()? {
                    let is_criterion = matches!(key.as_str(), "from" | "to");
                    let is_numeric = matches!(key.as_str(), "gt" | "gte" | "lt" | "lte");

                    if !is_criterion && !is_numeric {
                        return Err(serde::de::Error::custom(format!(
                            "invalid range key: {key}"
                        )));
                    }
                    if (is_criterion && saw_numeric) || (is_numeric && saw_criterion) {
                        return Err(serde::de::Error::custom(
                            "cannot mix from/to with gt/gte/lt/lte",
                        ));
                    }
                    if is_criterion {
                        saw_criterion = true;
                    } else {
                        saw_numeric = true;
                    }

                    match key.as_str() {
                        "from" | "gt" | "gte" => {
                            if lower.is_some() {
                                return Err(serde::de::Error::custom("multiple lower bounds"));
                            }
                            let value = map.next_value::<T>()?;
                            lower = Some(if key == "gt" {
                                Bound::Excluded(value)
                            } else {
                                Bound::Included(value)
                            });
                        }
                        "to" | "lt" | "lte" => {
                            if upper.is_some() {
                                return Err(serde::de::Error::custom("multiple upper bounds"));
                            }
                            let value = map.next_value::<T>()?;
                            upper = Some(if key == "lte" {
                                Bound::Included(value)
                            } else {
                                Bound::Excluded(value)
                            });
                        }
                        _ => unreachable!("range key already classified"),
                    }
                }

                if lower.is_none() && upper.is_none() {
                    return Err(serde::de::Error::custom("empty range filter"));
                }
                let lower = lower.unwrap_or(Bound::Unbounded);
                let upper = upper.unwrap_or(Bound::Unbounded);

                Ok(if saw_criterion {
                    RangeFilter::Criterion(lower, upper)
                } else {
                    RangeFilter::Numeric(lower, upper)
                })
            }
        }

        deserializer.deserialize_map(RangeFilterVisitor(std::marker::PhantomData))
    }
}

impl From<RangeFilter<String>> for RangeFilter<Value> {
    fn from(filter: RangeFilter<String>) -> Self {
        match filter {
            RangeFilter::Numeric(beg, end) => RangeFilter::Numeric(
                match beg {
                    Bound::Included(v) => Bound::Included(Value::String(v)),
                    Bound::Excluded(v) => Bound::Excluded(Value::String(v)),
                    Bound::Unbounded => Bound::Unbounded,
                },
                match end {
                    Bound::Included(v) => Bound::Included(Value::String(v)),
                    Bound::Excluded(v) => Bound::Excluded(Value::String(v)),
                    Bound::Unbounded => Bound::Unbounded,
                },
            ),
            RangeFilter::Criterion(beg, end) => RangeFilter::Criterion(
                match beg {
                    Bound::Included(v) => Bound::Included(Value::String(v)),
                    Bound::Excluded(v) => Bound::Excluded(Value::String(v)),
                    Bound::Unbounded => Bound::Unbounded,
                },
                match end {
                    Bound::Included(v) => Bound::Included(Value::String(v)),
                    Bound::Excluded(v) => Bound::Excluded(Value::String(v)),
                    Bound::Unbounded => Bound::Unbounded,
                },
            ),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SubtreeFilter {
    pub subtree: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum Filter<T> {
    Equal(T),
    Range(RangeFilter<T>),
    OneOf(Vec<T>),
    #[serde(with = "prefix_filter_serializer")]
    Prefix(T),
    Subtree(SubtreeFilter),
}

pub mod prefix_filter_serializer {
    use serde::ser::{Serialize, SerializeMap, Serializer};

    pub fn serialize<S, T>(prefix_filter: &T, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("prefix", prefix_filter)?;
        map.end()
    }

    #[cfg(test)]
    mod test {
        use super::super::Filter;

        struct Test {
            prefix_filter: Filter<String>,
            json: serde_json::Value,
        }

        #[test]
        fn test_serialize_prefix_filter() {
            let tests = vec![
                Test {
                    prefix_filter: Filter::Prefix("test".to_string()),
                    json: serde_json::json!({
                        "prefix": "test",
                    }),
                },
                Test {
                    prefix_filter: Filter::Prefix("".to_string()),
                    json: serde_json::json!({
                        "prefix": "",
                    }),
                },
            ];

            for test in tests {
                assert_eq!(serde_json::to_value(test.prefix_filter).unwrap(), test.json);
            }
        }
    }
}

pub mod range_filter_serializer {
    use super::*;
    use serde::ser::Serializer;

    pub fn serialize<S, T>(range_filter: &RangeFilter<T>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        range_filter.serialize(serializer)
    }

    pub fn serialize_optional<S, T>(
        range_filter: &Option<RangeFilter<T>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        match range_filter {
            Some(range) => serialize(range, serializer),
            None => serializer.serialize_none(),
        }
    }

    #[cfg(test)]
    mod test {
        use super::*;
        use serde_json::json;

        #[test]
        fn test_serialize_range_filter() {
            struct Test {
                range_filter: Filter<i32>,
                json: serde_json::Value,
            }

            let tests = vec![
                Test {
                    range_filter: Filter::Range(RangeFilter::Numeric(
                        Bound::Included(1),
                        Bound::Excluded(2),
                    )),
                    json: json!({
                        "gte": 1,
                        "lt": 2,
                    }),
                },
                Test {
                    range_filter: Filter::Range(RangeFilter::Numeric(
                        Bound::<i32>::Unbounded,
                        Bound::Excluded(2),
                    )),
                    json: json!({
                        "lt": 2,
                    }),
                },
                Test {
                    range_filter: Filter::Range(RangeFilter::Numeric(
                        Bound::Included(1),
                        Bound::<i32>::Unbounded,
                    )),
                    json: json!({
                        "gte": 1,
                    }),
                },
                Test {
                    range_filter: Filter::Range(RangeFilter::Criterion(
                        Bound::Included(1),
                        Bound::Excluded(2),
                    )),
                    json: json!({
                        "from": 1,
                        "to": 2,
                    }),
                },
                Test {
                    range_filter: Filter::Range(RangeFilter::Criterion(
                        Bound::<i32>::Unbounded,
                        Bound::Excluded(2),
                    )),
                    json: json!({
                        "to": 2,
                    }),
                },
                Test {
                    range_filter: Filter::Range(RangeFilter::Criterion(
                        Bound::Included(1),
                        Bound::<i32>::Unbounded,
                    )),
                    json: json!({
                        "from": 1,
                    }),
                },
            ];

            for test in tests {
                assert_eq!(serde_json::to_value(test.range_filter).unwrap(), test.json);
            }
        }

        #[test]
        fn test_serialize_optional_range_filter() {
            #[derive(Serialize)]
            #[serde(untagged)]
            enum SomeFilter {
                #[serde(serialize_with = "serialize_optional")]
                MaybeRange(Option<RangeFilter<i32>>),
            }

            struct Test {
                range_filter: SomeFilter,
                json: serde_json::Value,
            }

            let tests = vec![
                Test {
                    range_filter: SomeFilter::MaybeRange(Some(RangeFilter::Numeric(
                        Bound::Included(1),
                        Bound::Excluded(2),
                    ))),
                    json: json!({
                        "gte": 1,
                        "lt": 2,
                    }),
                },
                Test {
                    range_filter: SomeFilter::MaybeRange(Some(RangeFilter::Numeric(
                        Bound::<i32>::Unbounded,
                        Bound::Excluded(2),
                    ))),
                    json: json!({
                        "lt": 2,
                    }),
                },
                Test {
                    range_filter: SomeFilter::MaybeRange(Some(RangeFilter::Numeric(
                        Bound::Included(1),
                        Bound::<i32>::Unbounded,
                    ))),
                    json: json!({
                        "gte": 1,
                    }),
                },
                Test {
                    range_filter: SomeFilter::MaybeRange(None),
                    json: json!(null),
                },
                Test {
                    range_filter: SomeFilter::MaybeRange(Some(RangeFilter::Criterion(
                        Bound::Included(1),
                        Bound::Excluded(2),
                    ))),
                    json: json!({
                        "from": 1,
                        "to": 2,
                    }),
                },
                Test {
                    range_filter: SomeFilter::MaybeRange(Some(RangeFilter::Criterion(
                        Bound::<i32>::Unbounded,
                        Bound::Excluded(2),
                    ))),
                    json: json!({
                        "to": 2,
                    }),
                },
                Test {
                    range_filter: SomeFilter::MaybeRange(Some(RangeFilter::Criterion(
                        Bound::Included(1),
                        Bound::<i32>::Unbounded,
                    ))),
                    json: json!({
                        "from": 1,
                    }),
                },
            ];

            for test in tests {
                assert_eq!(serde_json::to_value(test.range_filter).unwrap(), test.json);
            }
        }
    }
}

struct FilterVisitor;

impl<'de> serde::de::Visitor<'de> for FilterVisitor {
    type Value = Filter<Value>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("expected a value, or a JSON object with eq, range, or oneOf")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Filter<Value>, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut range = (Bound::Unbounded, Bound::Unbounded);
        let mut prefix_value: Option<Value> = None;
        let mut subtree_value: Option<String> = None;
        let mut has_range_key = false;
        let mut has_criterion_key = false;

        while let Some((key, value)) = map.next_entry::<String, Value>()? {
            match key.as_str() {
                "lt" | "lte" | "gt" | "gte" => {
                    has_range_key = true;

                    match key.as_str() {
                        "lt" => match range.1 {
                            Bound::Unbounded => range.1 = Bound::Excluded(value),
                            _ => return Err(serde::de::Error::custom("multiple upper bounds")),
                        },
                        "lte" => match range.1 {
                            Bound::Unbounded => range.1 = Bound::Included(value),
                            _ => return Err(serde::de::Error::custom("multiple upper bounds")),
                        },
                        "gt" => match range.0 {
                            Bound::Unbounded => range.0 = Bound::Excluded(value),
                            _ => return Err(serde::de::Error::custom("multiple lower bounds")),
                        },
                        "gte" => match range.0 {
                            Bound::Unbounded => range.0 = Bound::Included(value),
                            _ => return Err(serde::de::Error::custom("multiple lower bounds")),
                        },
                        _ => {} // Already checked by outer match
                    }
                }
                "from" | "to" => {
                    has_criterion_key = true;

                    match key.as_str() {
                        "from" => match range.0 {
                            Bound::Unbounded => range.0 = Bound::Included(value),
                            _ => return Err(serde::de::Error::custom("multiple lower bounds")),
                        },
                        "to" => match range.1 {
                            Bound::Unbounded => range.1 = Bound::Excluded(value),
                            _ => return Err(serde::de::Error::custom("multiple upper bounds")),
                        },
                        _ => {} // Already checked by outer match
                    }
                }
                "prefix" => {
                    prefix_value = Some(value);
                }
                "subtree" => {
                    subtree_value = Some(match value {
                        Value::String(s) => s,
                        _ => {
                            return Err(serde::de::Error::custom("subtree value must be a string"))
                        }
                    });
                }
                _ => return Err(serde::de::Error::custom("invalid range key")),
            }
        }

        let has_prefix = prefix_value.is_some();
        let has_subtree = subtree_value.is_some();
        let exclusive_count =
            has_range_key as u8 + has_criterion_key as u8 + has_prefix as u8 + has_subtree as u8;

        if exclusive_count > 1 {
            return Err(serde::de::Error::custom(
                "cannot combine subtree, prefix, range, and criterion keys",
            ));
        }

        if let Some(subtree) = subtree_value {
            return Ok(Filter::Subtree(SubtreeFilter { subtree }));
        }

        if let Some(value) = prefix_value {
            return Ok(Filter::Prefix(value));
        }

        if has_range_key {
            return Ok(Filter::Range(RangeFilter::Numeric(range.0, range.1)));
        }

        if has_criterion_key {
            return Ok(Filter::Range(RangeFilter::Criterion(range.0, range.1)));
        }

        Err(serde::de::Error::custom(
            "no valid range or criterion keys found",
        ))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Filter<Value>, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element()? {
            values.push(value);
        }
        Ok(Filter::OneOf(values))
    }

    fn visit_str<E>(self, value: &str) -> Result<Filter<Value>, E>
    where
        E: serde::de::Error,
    {
        match chrono::DateTime::parse_from_rfc3339(value) {
            Ok(dt) => Ok(Filter::Equal(Value::String(
                dt.with_timezone(&chrono::Utc).to_rfc3339(),
            ))),
            Err(_) => {
                if value == "true" || value == "false" {
                    Ok(Filter::Equal(Value::Bool(
                        value.parse::<bool>().map_err(serde::de::Error::custom)?,
                    )))
                } else {
                    Ok(Filter::Equal(Value::String(value.to_string())))
                }
            }
        }
    }

    fn visit_i64<E>(self, value: i64) -> Result<Filter<Value>, E>
    where
        E: serde::de::Error,
    {
        Ok(Filter::Equal(Value::Number(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Filter<Value>, E>
    where
        E: serde::de::Error,
    {
        Ok(Filter::Equal(Value::Number(value as i64)))
    }

    fn visit_i32<E>(self, v: i32) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Filter::Equal(Value::Number(v as i64)))
    }

    fn visit_u32<E>(self, v: u32) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Filter::Equal(Value::Number(v as i64)))
    }

    fn visit_bool<E>(self, value: bool) -> Result<Filter<Value>, E>
    where
        E: serde::de::Error,
    {
        Ok(Filter::Equal(Value::Bool(value)))
    }
}

impl<'de> Deserialize<'de> for Filter<Value> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(FilterVisitor)
    }
}

impl<T: Default + TryFrom<Value>> From<Filter<Value>> for Filter<T> {
    fn from(f: Filter<Value>) -> Self {
        match f {
            Filter::Equal(v) => Filter::Equal(v.try_into().unwrap_or_default()),
            Filter::Range(range) => {
                let (beg, end) = match range.clone() {
                    RangeFilter::Numeric(beg, end) => (beg, end),
                    RangeFilter::Criterion(beg, end) => (beg, end),
                };

                let beg: Bound<T> = match beg {
                    Bound::Included(v) => Bound::Included(v.try_into().unwrap_or_default()),
                    Bound::Excluded(v) => Bound::Excluded(v.try_into().unwrap_or_default()),
                    _ => Bound::Unbounded,
                };
                let end: Bound<T> = match end {
                    Bound::Included(v) => Bound::Included(v.try_into().unwrap_or_default()),
                    Bound::Excluded(v) => Bound::Excluded(v.try_into().unwrap_or_default()),
                    _ => Bound::Unbounded,
                };

                match range {
                    RangeFilter::Numeric(_, _) => Filter::Range(RangeFilter::Numeric(beg, end)),
                    RangeFilter::Criterion(_, _) => Filter::Range(RangeFilter::Criterion(beg, end)),
                }
            }
            Filter::OneOf(v) => Filter::OneOf(
                v.into_iter()
                    .map(|v| v.try_into().unwrap_or_default())
                    .collect(),
            ),
            Filter::Prefix(v) => Filter::Prefix(v.try_into().unwrap_or_default()),
            Filter::Subtree(v) => Filter::Subtree(SubtreeFilter { subtree: v.subtree }),
        }
    }
}

impl<T: Into<String>> From<T> for Filter<String> {
    fn from(value: T) -> Self {
        Filter::Equal(value.into())
    }
}

impl From<i64> for Filter<i64> {
    fn from(i: i64) -> Self {
        Filter::Equal(i)
    }
}

impl From<bool> for Filter<bool> {
    fn from(b: bool) -> Self {
        Filter::Equal(b)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_serialize_filter() {
        struct Test {
            filter: Filter<Value>,
            json: serde_json::Value,
        }

        let tests = vec![
            Test {
                filter: Filter::Equal(Value::String("test".to_string())),
                json: json!("test"),
            },
            Test {
                filter: Filter::Equal(Value::Number(42)),
                json: json!(42),
            },
            Test {
                filter: Filter::Equal(Value::Bool(true)),
                json: json!(true),
            },
            Test {
                filter: Filter::Range(RangeFilter::Numeric(
                    Bound::Included(Value::Number(1)),
                    Bound::Excluded(Value::Number(2)),
                )),
                json: json!({
                    "gte": 1,
                    "lt": 2,
                }),
            },
            Test {
                filter: Filter::OneOf(vec![Value::String("test".to_string()), Value::Number(42)]),
                json: json!(["test", 42]),
            },
            Test {
                filter: Filter::Prefix(Value::String("test".to_string())),
                json: json!({
                    "prefix": "test",
                }),
            },
            Test {
                filter: Filter::Range(RangeFilter::Criterion(
                    Bound::Included(Value::Number(1)),
                    Bound::Excluded(Value::Number(2)),
                )),
                json: json!({
                    "from": 1,
                    "to": 2,
                }),
            },
            Test {
                filter: Filter::Range(RangeFilter::Criterion(
                    Bound::<Value>::Unbounded,
                    Bound::Excluded(Value::Number(2)),
                )),
                json: json!({
                    "to": 2,
                }),
            },
            Test {
                filter: Filter::Range(RangeFilter::Criterion(
                    Bound::Included(Value::Number(1)),
                    Bound::<Value>::Unbounded,
                )),
                json: json!({
                    "from": 1,
                }),
            },
            Test {
                filter: Filter::Subtree(SubtreeFilter {
                    subtree: "root/branch".to_string(),
                }),
                json: json!({
                    "subtree": "root/branch",
                }),
            },
        ];

        for test in tests {
            assert_eq!(serde_json::to_value(&test.filter).unwrap(), test.json);
        }
    }

    #[test]
    fn test_deserialize_filter() {
        struct Test {
            json: serde_json::Value,
            filter: Filter<Value>,
        }

        let tests = vec![
            Test {
                json: json!("test"),
                filter: Filter::Equal(Value::String("test".to_string())),
            },
            Test {
                json: json!(42),
                filter: Filter::Equal(Value::Number(42)),
            },
            Test {
                json: json!(true),
                filter: Filter::Equal(Value::Bool(true)),
            },
            Test {
                json: json!({
                    "gte": 1,
                    "lt": 2,
                }),
                filter: Filter::Range(RangeFilter::Numeric(
                    Bound::Included(Value::Number(1)),
                    Bound::Excluded(Value::Number(2)),
                )),
            },
            Test {
                json: json!(["test", "ing"]),
                filter: Filter::OneOf(vec![
                    Value::String("test".to_string()),
                    Value::String("ing".to_string()),
                ]),
            },
            Test {
                json: json!({
                    "prefix": "test",
                }),
                filter: Filter::Prefix(Value::String("test".to_string())),
            },
            Test {
                json: json!({
                    "from": 1,
                    "to": 2,
                }),
                filter: Filter::Range(RangeFilter::Criterion(
                    Bound::Included(Value::Number(1)),
                    Bound::Excluded(Value::Number(2)),
                )),
            },
            Test {
                json: json!({
                    "to": 2,
                }),
                filter: Filter::Range(RangeFilter::Criterion(
                    Bound::<Value>::Unbounded,
                    Bound::Excluded(Value::Number(2)),
                )),
            },
            Test {
                json: json!({
                    "from": 1,
                }),
                filter: Filter::Range(RangeFilter::Criterion(
                    Bound::Included(Value::Number(1)),
                    Bound::<Value>::Unbounded,
                )),
            },
            Test {
                json: json!({
                    "subtree": "root/branch",
                }),
                filter: Filter::Subtree(SubtreeFilter {
                    subtree: "root/branch".to_string(),
                }),
            },
        ];

        for test in tests {
            assert_eq!(
                serde_json::from_value::<Filter<Value>>(test.json.clone()).unwrap(),
                test.filter
            );
        }

        let invalid_tests = vec![json!(42.0), json!(null), json!({ "invalid": "test" })];

        for test in invalid_tests {
            assert!(serde_json::from_value::<Filter<Value>>(test).is_err());
        }

        let invalid_range_tests = vec![
            json!({ "lt": 2, "prefix": "test" }),
            json!({ "bad": false }),
            json!({ "subtree": 42 }),
            json!({ "subtree": "root", "prefix": "test" }),
            json!({ "prefix": "test", "subtree": "root" }),
            json!({ "subtree": "root", "gte": 1 }),
        ];

        for test in invalid_range_tests {
            assert!(serde_json::from_value::<Filter<Value>>(test).is_err());
        }
    }

    #[test]
    fn test_filter_into() {
        let filter = Filter::Equal(Value::String("test".to_string()));
        assert_eq!(
            Filter::<String>::from(filter),
            Filter::Equal("test".to_string())
        );

        let filter = Filter::Equal(Value::Number(42));
        assert_eq!(Filter::<i64>::from(filter), Filter::Equal(42));

        let filter = Filter::Equal(Value::Bool(true));
        assert_eq!(Filter::<bool>::from(filter), Filter::Equal(true));

        let filter = Filter::Range(RangeFilter::Numeric(
            Bound::Included(Value::Number(1)),
            Bound::Excluded(Value::Number(2)),
        ));
        assert_eq!(
            Filter::<i64>::from(filter),
            Filter::Range(RangeFilter::Numeric(Bound::Included(1), Bound::Excluded(2)))
        );

        let filter = Filter::OneOf(vec![
            Value::String("test".to_string()),
            Value::String(42.to_string()),
        ]);
        assert_eq!(
            Filter::<String>::from(filter),
            Filter::OneOf(vec!["test".to_string(), 42.to_string()])
        );

        let filter = Filter::Prefix(Value::String("test".to_string()));
        assert_eq!(
            Filter::<String>::from(filter),
            Filter::Prefix("test".to_string())
        );

        let filter: Filter<Value> = Filter::Subtree(SubtreeFilter {
            subtree: "root/branch".to_string(),
        });
        assert_eq!(
            Filter::<String>::from(filter),
            Filter::Subtree(SubtreeFilter {
                subtree: "root/branch".to_string(),
            })
        );
    }
}

pub mod descriptors;
pub mod fields;
pub mod modules;

use std::collections::TryReserveError;

use crate::auth::jws::PermissionGrantInvocation;
use crate::auth::{jws, Jws};
use crate::cid::generate_message_cid_from_json;
use crate::fields::MessageFields;
use crate::{auth::Authorization, interfaces::messages::descriptors::MessageParameters};
use cid::Cid;
pub use descriptors::Descriptor;
use descriptors::{
    HasMessageTimestamp, HasPermissionGrantInvocation, MessageDescriptor, MessageValidator,
    RecordsWriteDescriptor, ValidationError,
};
pub use fields::Fields;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_ipld_dagcbor::EncodeError;
use ssi_jws::JwsSigner;

#[derive(Debug, Clone, PartialEq)]
pub struct Message<D: MessageDescriptor + DeserializeOwned> {
    pub descriptor: D,
    pub fields: D::Fields,
}

impl<D: MessageDescriptor + MessageValidator> Message<D> {
    pub fn new(descriptor: D, fields: D::Fields) -> Result<Self, ValidationError> {
        descriptor.validate()?;

        Ok(Self { descriptor, fields })
    }
}

impl Message<RecordsWriteDescriptor> {
    // attest is used to add an attestation to a message. It can be called multiple
    // times to add multiple attestations. The message must be a RecordsWriteDescriptor.
    pub async fn attest<S: JwsSigner>(&mut self, signers: Vec<S>) -> Result<(), ValidationError> {
        let descriptor_cid = self.descriptor.cid();

        let payload =
            jws::AttestationPayload::new(descriptor_cid).map_err(|e| ValidationError {
                message: e.to_string(),
            })?;

        let signature =
            jws::Jws::create(&payload, &signers)
                .await
                .map_err(|e| ValidationError {
                    message: e.to_string(),
                })?;

        self.fields.attestation = Some(signature);

        Ok(())
    }

    pub fn unattest<S: JwsSigner>(&mut self) -> Result<(), ValidationError> {
        self.fields.attestation = None;

        Ok(())
    }
}

impl<D> Message<D>
where
    D: MessageDescriptor,
{
    /// Return the stable CID of this signed DWN operation.
    ///
    /// Transport-only inline `encodedData` is excluded so metadata-only and
    /// data-complete representations of the same operation have one identity.
    pub fn cid(&self) -> Result<Cid, EncodeError<TryReserveError>> {
        let value =
            serde_json::to_value(self).map_err(|error| EncodeError::Msg(error.to_string()))?;
        generate_message_cid_from_json(&value)
    }
}

impl<D> Message<D>
where
    D: MessageDescriptor + HasPermissionGrantInvocation,
{
    /// The permission-grant invocation carried by this message's descriptor.
    pub fn permission_grant_invocation(&self) -> PermissionGrantInvocation {
        self.descriptor.permission_grant_invocation()
    }
}

impl<D> Message<D>
where
    D: MessageDescriptor + HasMessageTimestamp,
{
    /// The `messageTimestamp` carried by this message's descriptor.
    pub fn message_timestamp(&self) -> chrono::DateTime<chrono::Utc> {
        self.descriptor.message_timestamp()
    }
}

impl<D> Message<D>
where
    D: MessageDescriptor + DeserializeOwned,
    D::Parameters: MessageParameters<Descriptor = D, Fields = D::Fields>,
{
    pub async fn create<S: JwsSigner>(
        parameters: D::Parameters,
        signer: Option<S>,
    ) -> Result<Self, ValidationError> {
        let (descriptor, fields) = parameters.build().await?;
        let mut fields = fields.unwrap_or_default();

        let auth = if let Some(signer) = signer {
            parameters
                .prepare(&descriptor, &mut fields, &signer)
                .await?;
            Self::create_authorization(
                &parameters,
                &descriptor,
                &fields,
                signer,
                parameters.delegated_grant().clone(),
                parameters.permission_grant_invocation()?,
                parameters.module_rule().clone(),
            )
            .await?
        } else {
            Authorization::default()
        };

        // If the fields are None, we create an empty Fields instance.
        fields.set_authorization(auth);

        Ok(Self { descriptor, fields })
    }

    async fn create_authorization<S: JwsSigner>(
        parameters: &D::Parameters,
        descriptor: &D,
        fields: &D::Fields,
        signer: S,
        delegated_grant: Option<Message<RecordsWriteDescriptor>>,
        permission_grant: jws::PermissionGrantInvocation,
        module_role: Option<String>,
    ) -> Result<Authorization, ValidationError> {
        let delegated_grant_id: Option<Cid> = if let Some(delegated_grant) = delegated_grant.clone()
        {
            Some(delegated_grant.cid().map_err(|err| ValidationError {
                message: err.to_string(),
            })?)
        } else {
            None
        };

        let signature = Self::create_signature(
            parameters,
            descriptor,
            fields,
            signer,
            delegated_grant_id,
            permission_grant,
            module_role,
        )
        .await?;

        let mut authorization = Authorization {
            signature,
            ..Default::default()
        };

        if let Some(grant) = delegated_grant {
            authorization.author_delegated_grant = Some(Box::new(grant));
        }

        Ok(authorization)
    }

    async fn create_signature<S: JwsSigner>(
        parameters: &D::Parameters,
        descriptor: &D,
        fields: &D::Fields,
        signer: S,
        delegated_grant_id: Option<Cid>,
        permission_grant: jws::PermissionGrantInvocation,
        module_role: Option<String>,
    ) -> Result<Jws, ValidationError> {
        let descriptor_cid = descriptor.cid();

        let payload = parameters
            .authorization_payload(
                descriptor_cid,
                fields,
                delegated_grant_id,
                permission_grant,
                module_role,
            )
            .map_err(|e| ValidationError {
                message: e.to_string(),
            })?;

        let signature = jws::Jws::create(&payload, std::slice::from_ref(&signer))
            .await
            .map_err(|e| ValidationError {
                message: e.to_string(),
            })?;

        Ok(signature)
    }
}

impl<D> Serialize for Message<D>
where
    D: MessageDescriptor + Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        #[derive(Serialize)]
        struct TempMessage<'a, D: MessageDescriptor> {
            descriptor: &'a D,
            #[serde(flatten)]
            other: &'a D::Fields,
        }

        let temp_message = TempMessage {
            descriptor: &self.descriptor,
            other: &self.fields,
        };

        temp_message.serialize(serializer)
    }
}

// Custom deserializer for the untyped `Message<Descriptor>`. The `Descriptor` union dispatches
// on the `interface`/`method` fields (via the generated `Records`/`Modules`/`Messages` enums)
// to pick the concrete descriptor when the type is not known at compile time. Concrete
// `Message<D>` deserializers are generated instead by the `#[descriptor]` macro (and, for the
// interface unions, by `#[interface]`), each validating `interface`/`method` against the
// descriptor's `ConcreteDescriptor` consts.
impl<'de> Deserialize<'de> for Message<Descriptor> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct TempMessage {
            descriptor: Descriptor,
            #[serde(flatten)]
            other: Fields,
        }

        let temp_message = TempMessage::deserialize(deserializer)?;

        Ok(Self {
            descriptor: temp_message.descriptor,
            fields: temp_message.other,
        })
    }
}

impl<D> Message<D>
where
    D: MessageDescriptor + DeserializeOwned,
    Message<D>: DeserializeOwned,
{
    /// Deserialize a typed `Message<D>` from a `serde_json::Value`.
    ///
    /// Wraps `serde_json::from_value` in a method on `Message`. Useful when
    /// the JSON value comes from an FFI boundary or a fixture file and the
    /// caller wants the strongly-typed descriptor variant rather than the
    /// untyped [`Descriptor`] union. Use [`Message::deserialize`] (via
    /// `serde_json::from_str`) when reading from a string slice.
    ///
    /// This is type-safe: the descriptor's `#[serde(try_from)]` impl rejects a
    /// value whose `interface`/`method` do not match `D`, so deserializing a
    /// message of the wrong kind into `Message<D>` returns an error rather than
    /// silently producing a mismatched value.
    pub fn from_value(value: serde_json::Value) -> Result<Self, serde_json::Error> {
        serde_json::from_value(value)
    }
}

#[cfg(test)]
mod test {

    use chrono::Utc;
    use descriptors::{ReadDescriptor, Records, RecordsWriteDescriptor};
    use dwn_rs_message_derive::descriptor;
    use fields::{MessageFields, WriteFields};
    use serde_json::json;

    use crate::{auth::Authorization, canonical_rfc3339};

    use super::*;

    #[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
    struct TestParameters {}

    impl MessageParameters for TestParameters {
        type Descriptor = TestDescriptor;
        type Fields = TestFields;
    }

    const INTERFACE: &str = "interface";
    const METHOD: &str = "method";

    fn parse_timestamp(value: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(value)
            .unwrap()
            .to_utc()
    }
    #[descriptor(interface = INTERFACE, method = METHOD, fields = TestFields, parameters = TestParameters, grant = none)]
    struct TestDescriptor {
        data: String,
        message_timestamp: chrono::DateTime<chrono::Utc>,
    }

    impl MessageValidator for TestDescriptor {
        fn validate(&self) -> Result<(), ValidationError> {
            if self.data.is_empty() {
                return Err(ValidationError {
                    message: "data".to_string(),
                });
            }
            Ok(())
        }
    }

    #[derive(Serialize, Default, Deserialize, Clone, PartialEq, Debug)]
    struct TestFields {
        field1: String,
        field2: i32,
    }
    impl MessageFields for TestFields {}

    #[test]
    fn test_message_serialize() {
        let desc = TestDescriptor {
            message_timestamp: parse_timestamp("2025-01-01T00:00:00.000000Z"),
            data: "test".to_string(),
        };
        let fields = TestFields {
            field1: "test".to_string(),
            field2: 42,
        };

        let message = Message::new(desc, fields).unwrap();

        let serialized = serde_json::to_value(&message).unwrap();
        let expected = json!({"descriptor":{"data":"test","message_timestamp":"2025-01-01T00:00:00Z","interface":"interface","method":"method"},"field1":"test","field2":42});

        assert_eq!(serialized, expected);

        let now = Utc::now();

        let desc = Descriptor::Records(Box::new(Records::Read(Box::new(ReadDescriptor {
            message_timestamp: now,
            filter: crate::filters::Records::default(),
            permission_grant_id: None,
            date_sort: None,
            include_replication_support: None,
        }))));
        let fields = Fields::Authorization(Authorization {
            ..Default::default()
        });

        let message = Message::new(desc, fields).unwrap();
        let serialized = json!(&message);
        let fmt_now = canonical_rfc3339(now);
        let expected = json!({
                "descriptor": {
                    "messageTimestamp": fmt_now,
                    "filter": crate::filters::Records::default(),
                    "interface":"Records","method":"Read"
                },
                "signature":{}
        });

        assert_eq!(serialized, expected);
    }

    #[test]
    fn test_message_deserialize() {
        let serialized = r#"{"descriptor":{"data":"test","message_timestamp":"2025-01-01T00:00:00Z","interface":"interface","method":"method"},"field1":"test","field2":42}"#;

        let message: Message<TestDescriptor> = serde_json::from_str(serialized).unwrap();

        let descriptor = TestDescriptor {
            message_timestamp: parse_timestamp("2025-01-01T00:00:00.000000Z"),
            data: "test".to_string(),
        };

        let fields = TestFields {
            field1: "test".to_string(),
            field2: 42,
        };

        let expected = Message::new(descriptor, fields).unwrap();

        assert_eq!(message, expected);
    }

    #[test]
    // Covers: DWN-REC-001
    fn cid_is_stable_across_inline_data_transport_representations() {
        let without_data = Message {
            descriptor: Descriptor::Records(Box::new(Records::Write(Default::default()))),
            fields: Fields::Write(WriteFields::default()),
        };
        let with_data = Message {
            descriptor: without_data.descriptor.clone(),
            fields: Fields::Write(WriteFields {
                encoded_data: Some("dGVzdA".to_string()),
                ..Default::default()
            }),
        };
        // An empty inline payload is still transport-only and must not change
        // the message identity.
        let with_empty_data = Message {
            descriptor: without_data.descriptor.clone(),
            fields: Fields::Write(WriteFields {
                encoded_data: Some(String::new()),
                ..Default::default()
            }),
        };

        assert_eq!(without_data.cid().unwrap(), with_data.cid().unwrap());
        assert_eq!(without_data.cid().unwrap(), with_empty_data.cid().unwrap());
    }

    #[test]
    fn typed_message_from_value_round_trips() {
        let descriptor = TestDescriptor {
            message_timestamp: chrono::Utc::now(),
            data: "round-trip".to_string(),
        };
        let fields = TestFields {
            field1: "value".to_string(),
            field2: 7,
        };
        let original = Message::new(descriptor, fields).unwrap();

        let value = serde_json::to_value(&original).unwrap();
        let recovered = Message::<TestDescriptor>::from_value(value).unwrap();

        assert_eq!(recovered, original);
    }

    #[test]
    fn typed_from_value_rejects_wrong_method() {
        // Structurally valid for `TestDescriptor`, but `method` does not match — the
        // descriptor's `try_from` (via `#[serde(try_from)]`) must reject it.
        let value = json!({
            "descriptor": {"data": "test", "interface": "interface", "method": "wrong"},
            "field1": "test",
            "field2": 42,
        });

        assert!(Message::<TestDescriptor>::from_value(value).is_err());
    }

    #[test]
    fn typed_from_value_rejects_wrong_interface() {
        let value = json!({
            "descriptor": {"data": "test", "interface": "wrong", "method": "method"},
            "field1": "test",
            "field2": 42,
        });

        assert!(Message::<TestDescriptor>::from_value(value).is_err());
    }

    #[test]
    fn typed_from_value_rejects_mismatched_descriptor_kind() {
        // A real RecordsRead message must not deserialize into a RecordsWrite-typed `Message`.
        let now = Utc::now();
        let read = Message::new(
            Descriptor::Records(Box::new(Records::Read(Box::new(ReadDescriptor {
                message_timestamp: now,
                filter: crate::filters::Records::default(),
                permission_grant_id: None,
                date_sort: None,
                include_replication_support: None,
            })))),
            Fields::Authorization(Authorization::default()),
        )
        .unwrap();
        let value = serde_json::to_value(&read).unwrap();

        assert!(Message::<RecordsWriteDescriptor>::from_value(value).is_err());
    }

    #[test]
    fn typed_messages_convert_to_the_generic_envelope() {
        let now = Utc::now();
        let typed = Message {
            descriptor: ReadDescriptor {
                message_timestamp: now,
                filter: crate::filters::Records::default(),
                permission_grant_id: None,
                date_sort: None,
                include_replication_support: None,
            },
            fields: Authorization::default(),
        };

        let generic: Message<Descriptor> = typed.into();

        assert!(matches!(
            generic.descriptor,
            Descriptor::Records(records) if matches!(records.as_ref(), Records::Read(_))
        ));
        assert!(matches!(generic.fields, Fields::Authorization(_)));
    }
}

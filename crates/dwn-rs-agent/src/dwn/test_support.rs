//! Shared fixtures for DWN read-through, verification, and cache tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dwn_rs_core::auth::{ed25519_jwk, Jws, PrivateJwkSigner, StaticPublicKeyResolver};
use dwn_rs_core::cid::{generate_cid_from_json, generate_dag_pb_cid_from_bytes};
use dwn_rs_core::descriptors::modules::{
    ConfigureParameters, ModulesConfigureDescriptor, ModulesQueryDescriptor, QueryFilterParameters,
    QueryParameters,
};
use dwn_rs_core::descriptors::records::{entry_id, DeleteDescriptor, WriteDescriptor};
use dwn_rs_core::modules::{Definition, RuleSet, Type};
use dwn_rs_core::Message;
use serde_json::{json, Value};
use ssi_jwk::Algorithm;

pub const ALICE: &str = "did:example:alice";
pub const BOB: &str = "did:example:bob";
pub const MALLORY: &str = "did:example:mallory";
pub const MODULE: &str = "https://modules.example/notes";

pub fn signer_for(did: &str) -> PrivateJwkSigner {
    let key_id = format!("{did}#key1");
    let jwk = ed25519_jwk(
        "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
        Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
        Some(&key_id),
    )
    .unwrap();
    PrivateJwkSigner::new(key_id, Algorithm::EdDSA, jwk)
}

pub fn resolver_for(dids: &[&str]) -> Arc<StaticPublicKeyResolver> {
    let keys = dids
        .iter()
        .map(|did| {
            let key_id = format!("{did}#key1");
            let jwk = ed25519_jwk(
                "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
                None,
                Some(&key_id),
            )
            .unwrap();
            (key_id, jwk)
        })
        .collect::<BTreeMap<_, _>>();
    Arc::new(StaticPublicKeyResolver::new(keys))
}

pub fn native_definition(module: &str, published: bool) -> Definition {
    Definition {
        module: module.to_string(),
        published,
        uses: None,
        key_agreement: None,
        types: BTreeMap::from([(
            "note".to_string(),
            Type {
                schema: None,
                data_formats: None,
                encryption_required: None,
            },
        )]),
        structure: BTreeMap::from([("note".to_string(), RuleSet::default())]),
    }
}

pub async fn signed_modules_configure(signer_did: &str, definition: Definition) -> Value {
    let message = Message::<ModulesConfigureDescriptor>::create(
        ConfigureParameters {
            message_timestamp: Some(Utc::now()),
            definition,
            permission_grant_id: None,
            delegated_grant: None,
        },
        Some(signer_for(signer_did)),
    )
    .await
    .unwrap();
    json!({
        "descriptor": serde_json::to_value(&message.descriptor).unwrap(),
        "authorization": serde_json::to_value(&message.fields).unwrap(),
    })
}

pub async fn modules_query_request(
    target_did: &str,
    module: &str,
    signer_did: Option<&str>,
) -> Value {
    let parameters = QueryParameters {
        filter: Some(QueryFilterParameters {
            module: module.to_string(),
        }),
        message_timestamp: Utc::now(),
        permission_grant_id: None,
    };
    let message = match signer_did {
        Some(did) => Message::<ModulesQueryDescriptor>::create(parameters, Some(signer_for(did)))
            .await
            .unwrap(),
        None => Message::<ModulesQueryDescriptor>::create(parameters, None::<PrivateJwkSigner>)
            .await
            .unwrap(),
    };
    let _ = target_did;
    json!({
        "descriptor": serde_json::to_value(&message.descriptor).unwrap(),
        "authorization": serde_json::to_value(&message.fields).unwrap(),
    })
}

pub struct WriteFixture {
    pub json: Value,
    pub record_id: String,
    pub date_created: DateTime<Utc>,
    pub data: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub async fn signed_write(
    author: &str,
    data: &[u8],
    module: &str,
    module_path: &str,
    published: bool,
    record_id: Option<&str>,
    date_created: Option<DateTime<Utc>>,
) -> WriteFixture {
    let date_created = date_created.unwrap_or_else(Utc::now);
    let descriptor = WriteDescriptor {
        module: module.to_string(),
        module_path: module_path.to_string(),
        recipient: None,
        schema: None,
        tags: None,
        parent_id: None,
        data_cid: generate_dag_pb_cid_from_bytes(data).to_string(),
        data_size: data.len() as u64,
        date_created,
        message_timestamp: Utc::now(),
        published: Some(published),
        date_published: published.then_some(Utc::now()),
        data_format: "application/octet-stream".to_string(),
        permission_grant_id: None,
        squash: None,
    };
    let record_id = record_id
        .map(str::to_string)
        .unwrap_or_else(|| entry_id(author, &descriptor).unwrap());
    let context_id = record_id.clone();
    let descriptor_json = serde_json::to_value(&descriptor).unwrap();
    let payload = json!({
        "descriptorCid": generate_cid_from_json(&descriptor_json).unwrap().to_string(),
        "recordId": record_id,
        "contextId": context_id,
    });
    let signature = Jws::create(
        serde_json::to_vec(&payload).unwrap().as_slice(),
        &[signer_for(author)],
    )
    .await
    .unwrap();
    let json = json!({
        "descriptor": descriptor_json,
        "recordId": record_id,
        "contextId": context_id,
        "authorization": { "signature": signature },
    });
    WriteFixture {
        json,
        record_id,
        date_created,
        data: data.to_vec(),
    }
}

pub async fn signed_delete(author: &str, record_id: &str) -> Value {
    let descriptor = DeleteDescriptor {
        message_timestamp: Utc::now(),
        permission_grant_id: None,
        record_id: record_id.to_string(),
        prune: false,
    };
    let descriptor_json = serde_json::to_value(&descriptor).unwrap();
    let payload = json!({
        "descriptorCid": generate_cid_from_json(&descriptor_json).unwrap().to_string(),
    });
    let signature = Jws::create(
        serde_json::to_vec(&payload).unwrap().as_slice(),
        &[signer_for(author)],
    )
    .await
    .unwrap();
    json!({
        "descriptor": descriptor_json,
        "authorization": { "signature": signature },
    })
}

pub async fn signed_records_query(author: &str, module: &str, module_path: &str) -> Value {
    signed_records_query_with(
        Some(author),
        dwn_rs_core::filters::Records {
            module: Some(module.to_string()),
            module_path: Some(module_path.to_string()),
            ..Default::default()
        },
        None,
    )
    .await
}

pub async fn signed_records_query_with(
    author: Option<&str>,
    filter: dwn_rs_core::filters::Records,
    date_sort: Option<dwn_rs_core::descriptors::records::DateSort>,
) -> Value {
    let parameters = dwn_rs_core::descriptors::records::QueryParameters {
        filter: Some(filter),
        date_sort,
        pagination: None,
        message_timestamp: Some(Utc::now()),
        module_role: None,
        delegated_grant: None,
        permission_grant_id: None,
    };
    let message = match author {
        Some(author) => Message::<dwn_rs_core::descriptors::records::QueryDescriptor>::create(
            parameters,
            Some(signer_for(author)),
        )
        .await
        .unwrap(),
        None => Message::<dwn_rs_core::descriptors::records::QueryDescriptor>::create(
            parameters,
            None::<PrivateJwkSigner>,
        )
        .await
        .unwrap(),
    };
    json!({
        "descriptor": serde_json::to_value(&message.descriptor).unwrap(),
        "authorization": serde_json::to_value(&message.fields).unwrap(),
    })
}

pub async fn signed_records_read(author: &str, record_id: &str) -> Value {
    signed_records_read_with(
        author,
        dwn_rs_core::filters::Records {
            record_id: Some(record_id.to_string()),
            ..Default::default()
        },
        None,
    )
    .await
}

pub async fn signed_records_read_with(
    author: &str,
    filter: dwn_rs_core::filters::Records,
    date_sort: Option<dwn_rs_core::descriptors::records::DateSort>,
) -> Value {
    let parameters = dwn_rs_core::descriptors::records::ReadParameters {
        filters: filter,
        date_sort,
        message_timestamp: Some(Utc::now()),
        permission_grant_id: None,
        include_replication_support: None,
        module_role: None,
        delegated_grant: None,
    };
    let message = Message::<dwn_rs_core::descriptors::records::ReadDescriptor>::create(
        parameters,
        Some(signer_for(author)),
    )
    .await
    .unwrap();
    json!({
        "descriptor": serde_json::to_value(&message.descriptor).unwrap(),
        "authorization": serde_json::to_value(&message.fields).unwrap(),
    })
}

pub async fn signed_records_subscribe(
    author: &str,
    filter: dwn_rs_core::filters::Records,
) -> Value {
    let parameters = dwn_rs_core::descriptors::records::SubscribeParameters {
        filters: filter,
        message_timestamp: Some(Utc::now()),
        module_role: None,
        date_sort: None,
        pagination: None,
        cursor: None,
        delegated_grant: None,
        permission_grant_id: None,
    };
    let message = Message::<dwn_rs_core::descriptors::records::SubscribeDescriptor>::create(
        parameters,
        Some(signer_for(author)),
    )
    .await
    .unwrap();
    json!({
        "descriptor": serde_json::to_value(&message.descriptor).unwrap(),
        "authorization": serde_json::to_value(&message.fields).unwrap(),
    })
}

pub fn read_body(write: &Value, initial_write: Option<&Value>) -> Value {
    let mut entry = json!({ "recordsWrite": write });
    if let Some(initial_write) = initial_write {
        entry["initialWrite"] = initial_write.clone();
    }
    json!({ "entry": entry })
}

pub fn query_body(entries: Vec<Value>) -> Value {
    json!({ "entries": entries })
}

pub fn modules_body(entries: Vec<Value>) -> Value {
    json!({ "entries": entries })
}

pub fn response(code: i32, body: Value) -> crate::dwn::DwnResponse {
    crate::dwn::DwnResponse::new(dwn_rs_core::replies::Status::new(code, "test"), body)
}

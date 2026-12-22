//! Live did:dht gateway checks against the real gateway.
//!
//! Ignored by default so unit runs stay offline; CI runs them in a
//! separate non-blocking job. Each run uses a fresh ephemeral identity.

use std::sync::Arc;

use dwn_rs_agent::agent::{
    AgentDidNetwork, DidDhtNetwork, DidDhtProvider, DidResolution, IdentityVault, MemorySecretStore,
};

#[tokio::test]
#[ignore = "requires the live did:dht gateway"]
async fn fresh_identity_publishes_and_resolves_through_live_gateway() {
    let network = Arc::new(DidDhtNetwork::native());
    let vault = IdentityVault::with_did_network(
        Arc::new(MemorySecretStore::default()),
        Arc::new(DidDhtProvider::default()),
        1,
        network.clone(),
    );

    let initialization = vault
        .initialize(
            "live-test-password",
            None,
            vec!["https://dwn.example".to_string()],
        )
        .await
        .expect("fresh initialize publishes through the gateway");
    let uri = initialization.portable_did.uri.clone();

    let resolved = network
        .resolve(&uri)
        .await
        .expect("fresh resolution through the gateway");
    let DidResolution::Found(found) = resolved else {
        panic!("expected a published document for {uri}, got {resolved:?}");
    };
    assert_eq!(found.document.id.to_string(), uri);
    assert!(
        !found.document.verification_method.is_empty(),
        "published document carries verification methods"
    );
}

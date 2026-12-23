//! Pre-approval Short Authentication String (SAS) derivation and the
//! wallet's single-use 3-of-9 verification handshake.

use super::error::{ConnectError, ConnectResult};
use super::types::{ConnectRequest, X25519PrivateJwk, X25519PublicJwk};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::jwe::is_all_zero;

/// Number of verification symbols shown and matched.
pub const CONNECT_VERIFICATION_SYMBOL_COUNT: usize = 3;
const GRID_SIZE: usize = 9;
const MAX_DERIVATION_ROUNDS: u32 = 16;
const SAS_KDF_INFO_PREFIX: &str = "enbox/connect/v2/sas";

/// A single verification symbol from the 64-entry palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationSymbol {
    pub id: u8,
    pub emoji: &'static str,
    pub label: &'static str,
}

const fn palette(entries: [(&'static str, &'static str); 64]) -> [VerificationSymbol; 64] {
    let mut symbols = [VerificationSymbol {
        id: 0,
        emoji: "",
        label: "",
    }; 64];
    let mut index = 0;
    while index < 64 {
        symbols[index] = VerificationSymbol {
            id: index as u8,
            emoji: entries[index].0,
            label: entries[index].1,
        };
        index += 1;
    }
    symbols
}

/// The curated 64-symbol palette, indexed by symbol id.
pub const CONNECT_VERIFICATION_SYMBOLS: [VerificationSymbol; 64] = palette([
    ("🐶", "Dog"),
    ("🐱", "Cat"),
    ("🦁", "Lion"),
    ("🐴", "Horse"),
    ("🦄", "Unicorn"),
    ("🦊", "Fox"),
    ("🐻", "Bear"),
    ("🐼", "Panda"),
    ("🐸", "Frog"),
    ("🐙", "Octopus"),
    ("🦋", "Butterfly"),
    ("🐢", "Turtle"),
    ("🐳", "Whale"),
    ("🦉", "Owl"),
    ("🐧", "Penguin"),
    ("🐝", "Bee"),
    ("🍎", "Apple"),
    ("🍌", "Banana"),
    ("🍉", "Melon"),
    ("🍓", "Berry"),
    ("🥑", "Avocado"),
    ("🍕", "Pizza"),
    ("🌮", "Taco"),
    ("🍩", "Donut"),
    ("☕", "Coffee"),
    ("🍄", "Mushroom"),
    ("🌵", "Cactus"),
    ("🌻", "Flower"),
    ("🌲", "Tree"),
    ("🌙", "Moon"),
    ("⭐", "Star"),
    ("⚡", "Bolt"),
    ("🔥", "Fire"),
    ("🌈", "Rainbow"),
    ("⛄", "Snowman"),
    ("🌊", "Wave"),
    ("🚀", "Rocket"),
    ("⛵", "Boat"),
    ("🚲", "Bike"),
    ("🚁", "Helicopter"),
    ("🚂", "Train"),
    ("⚓", "Anchor"),
    ("🧭", "Compass"),
    ("🎈", "Balloon"),
    ("🎁", "Gift"),
    ("🎸", "Guitar"),
    ("🎺", "Trumpet"),
    ("🔔", "Bell"),
    ("🔑", "Key"),
    ("🔒", "Lock"),
    ("💎", "Gem"),
    ("👑", "Crown"),
    ("🎩", "Hat"),
    ("👓", "Glasses"),
    ("☔", "Umbrella"),
    ("⏰", "Clock"),
    ("💡", "Bulb"),
    ("📚", "Books"),
    ("🎨", "Palette"),
    ("🧩", "Puzzle"),
    ("🔨", "Hammer"),
    ("🧲", "Magnet"),
    ("🏆", "Trophy"),
    ("🎯", "Target"),
]);

/// Inputs for [`derive_verification_symbols`].
pub struct DeriveSasParams<'a> {
    pub private_key: &'a X25519PrivateJwk,
    pub request_jwe: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub response_key: &'a X25519PublicJwk,
    pub wallet_epk: &'a X25519PublicJwk,
}

fn encode_transcript(fields: &[&str], counter: u32) -> Vec<u8> {
    let mut encoded = Vec::new();
    for field in fields {
        encoded.extend_from_slice(&(field.len() as u32).to_be_bytes());
        encoded.extend_from_slice(field.as_bytes());
    }
    encoded.extend_from_slice(&counter.to_be_bytes());
    encoded
}

/// Derives the 3 distinct verification symbols from the X25519 shared
/// secret between the local ephemeral key and its peer, bound via
/// HKDF-SHA256 to `SHA256(requestJwe)` and the transcript fields.
/// All-zero shared secrets are rejected.
pub fn derive_verification_symbols(
    params: &DeriveSasParams<'_>,
) -> ConnectResult<[VerificationSymbol; CONNECT_VERIFICATION_SYMBOL_COUNT]> {
    let peer_public_x: [u8; 32] = if params.private_key.x() == params.response_key.x() {
        params.wallet_epk.x_bytes()
    } else if params.private_key.x() == params.wallet_epk.x() {
        params.response_key.x_bytes()
    } else {
        return Err(ConnectError::Sas(
            "key pair does not match responseKey and walletEpk",
        ));
    };
    let secret = StaticSecret::from(*params.private_key.d_bytes());
    let shared = secret.diffie_hellman(&PublicKey::from(peer_public_x));
    if is_all_zero(shared.as_bytes()) {
        return Err(ConnectError::AllZeroSharedSecret);
    }
    let salt = Sha256::digest(params.request_jwe.as_bytes());
    let fields = [
        SAS_KDF_INFO_PREFIX,
        params.state,
        params.nonce,
        params.response_key.x(),
        params.wallet_epk.x(),
    ];
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut chosen: Vec<u8> = Vec::new();
    for counter in 0..MAX_DERIVATION_ROUNDS {
        if chosen.len() >= CONNECT_VERIFICATION_SYMBOL_COUNT {
            break;
        }
        let mut derived = [0u8; 32];
        hkdf.expand(&encode_transcript(&fields, counter), &mut derived)
            .map_err(|_| ConnectError::Sas("HKDF expansion failed"))?;
        for byte in derived {
            let index = byte & 0x3f;
            if !chosen.contains(&index) {
                chosen.push(index);
                if chosen.len() == CONNECT_VERIFICATION_SYMBOL_COUNT {
                    break;
                }
            }
        }
    }
    if chosen.len() < CONNECT_VERIFICATION_SYMBOL_COUNT {
        return Err(ConnectError::Sas(
            "failed to derive distinct SAS verification symbols",
        ));
    }
    Ok([
        CONNECT_VERIFICATION_SYMBOLS[chosen[0] as usize],
        CONNECT_VERIFICATION_SYMBOLS[chosen[1] as usize],
        CONNECT_VERIFICATION_SYMBOLS[chosen[2] as usize],
    ])
}

fn random_below(max: usize) -> usize {
    // Unbiased rejection sampling over single random bytes, as upstream.
    let limit = 256 - (256 % max);
    loop {
        let mut byte = [0u8; 1];
        getrandom::fill(&mut byte).expect("random source available");
        if (byte[0] as usize) < limit {
            return (byte[0] as usize) % max;
        }
    }
}

fn build_grid(
    targets: [VerificationSymbol; CONNECT_VERIFICATION_SYMBOL_COUNT],
) -> Vec<VerificationSymbol> {
    let mut decoys: Vec<VerificationSymbol> = CONNECT_VERIFICATION_SYMBOLS
        .iter()
        .copied()
        .filter(|symbol| !targets.iter().any(|target| target.id == symbol.id))
        .collect();
    let mut picked: Vec<VerificationSymbol> = targets.to_vec();
    for index in 0..(GRID_SIZE - CONNECT_VERIFICATION_SYMBOL_COUNT) {
        let swap = index + random_below(decoys.len() - index);
        decoys.swap(index, swap);
        picked.push(decoys[index]);
    }
    for index in (1..picked.len()).rev() {
        let other = random_below(index + 1);
        picked.swap(index, other);
    }
    picked
}

/// Evidence that a SAS selection matched the derived symbols for exactly one
/// request. Only [`VerificationHandshake::verify_selection`] constructs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHandshake {
    state: String,
    nonce: String,
    response_key: X25519PublicJwk,
    wallet_epk: X25519PublicJwk,
}

impl VerifiedHandshake {
    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn response_key(&self) -> &X25519PublicJwk {
        &self.response_key
    }

    /// The wallet ephemeral public key the app passes to sealing.
    pub fn wallet_epk(&self) -> &X25519PublicJwk {
        &self.wallet_epk
    }

    /// Whether this evidence was obtained for `request`'s state, nonce and
    /// response key.
    pub fn matches_request(&self, request: &ConnectRequest) -> bool {
        self.state == request.state
            && self.nonce == request.nonce
            && self.response_key == request.response_key
    }
}

/// Wallet-side pre-approval verification handshake state. The ephemeral
/// private key is discarded after deriving the symbols; verification is
/// strictly single-use.
pub struct VerificationHandshake {
    wallet_epk: X25519PublicJwk,
    state: String,
    nonce: String,
    response_key: X25519PublicJwk,
    symbols: [VerificationSymbol; CONNECT_VERIFICATION_SYMBOL_COUNT],
    grid: Vec<VerificationSymbol>,
    attempt_consumed: bool,
}

impl VerificationHandshake {
    pub fn wallet_epk(&self) -> &X25519PublicJwk {
        &self.wallet_epk
    }

    pub fn symbols(&self) -> &[VerificationSymbol; CONNECT_VERIFICATION_SYMBOL_COUNT] {
        &self.symbols
    }

    pub fn grid(&self) -> &[VerificationSymbol] {
        &self.grid
    }

    /// Returns bound evidence when the unordered selection of 3 tile IDs
    /// matches the targets exactly. Single-use: every later call fails, and a
    /// failed attempt also consumes the handshake.
    pub fn verify_selection(&mut self, selected_ids: &[u8]) -> ConnectResult<VerifiedHandshake> {
        if self.attempt_consumed {
            return Err(ConnectError::SasVerificationFailed);
        }
        self.attempt_consumed = true;
        if selected_ids.len() != CONNECT_VERIFICATION_SYMBOL_COUNT {
            return Err(ConnectError::SasVerificationFailed);
        }
        let mut selected: [u8; CONNECT_VERIFICATION_SYMBOL_COUNT] =
            selected_ids.try_into().expect("length checked above");
        selected.sort_unstable();
        if selected.windows(2).any(|pair| pair[0] == pair[1]) || selected.iter().any(|id| *id >= 64)
        {
            return Err(ConnectError::SasVerificationFailed);
        }
        let mut targets: Vec<u8> = self.symbols.iter().map(|symbol| symbol.id).collect();
        targets.sort_unstable();
        if selected != targets.as_slice() {
            return Err(ConnectError::SasVerificationFailed);
        }
        Ok(VerifiedHandshake {
            state: self.state.clone(),
            nonce: self.nonce.clone(),
            response_key: self.response_key.clone(),
            wallet_epk: self.wallet_epk.clone(),
        })
    }
}

/// Generates a fresh ephemeral wallet key pair, derives the verification
/// symbols for `request` + `request_jwe`, and builds the shuffled 3x3 grid.
pub fn create_verification_handshake(
    request: &ConnectRequest,
    request_jwe: &str,
) -> ConnectResult<VerificationHandshake> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed)
        .map_err(|_| ConnectError::InvalidKey("ephemeral key generation failed"))?;
    let wallet_private = X25519PrivateJwk::from_bytes(*seed);
    let wallet_epk = wallet_private.to_public();
    let symbols = derive_verification_symbols(&DeriveSasParams {
        private_key: &wallet_private,
        request_jwe,
        state: &request.state,
        nonce: &request.nonce,
        response_key: &request.response_key,
        wallet_epk: &wallet_epk,
    })?;
    let grid = build_grid(symbols);
    Ok(VerificationHandshake {
        wallet_epk,
        state: request.state.clone(),
        nonce: request.nonce.clone(),
        response_key: request.response_key.clone(),
        symbols,
        grid,
        attempt_consumed: false,
    })
}

/// Formats symbols as `"<emoji> <label>"` joined by `" · "`.
pub fn format_verification_symbols(symbols: &[VerificationSymbol]) -> String {
    symbols
        .iter()
        .map(|symbol| format!("{} {}", symbol.emoji, symbol.label))
        .collect::<Vec<_>>()
        .join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn keys() -> (X25519PrivateJwk, X25519PrivateJwk, X25519PrivateJwk) {
        (
            X25519PrivateJwk::from_bytes([0x11u8; 32]),
            X25519PrivateJwk::from_bytes([0x22u8; 32]),
            X25519PrivateJwk::from_bytes([0x33u8; 32]),
        )
    }

    fn base_params<'a>(
        private_key: &'a X25519PrivateJwk,
        response_key: &'a X25519PublicJwk,
        wallet_epk: &'a X25519PublicJwk,
    ) -> DeriveSasParams<'a> {
        DeriveSasParams {
            private_key,
            request_jwe: "header..iv.ciphertext.tag",
            state: "fixed-state-token-0001",
            nonce: "fixed-nonce-token-0001",
            response_key,
            wallet_epk,
        }
    }

    fn ids(symbols: [VerificationSymbol; 3]) -> Vec<u8> {
        symbols.iter().map(|symbol| symbol.id).collect()
    }

    #[test]
    fn golden_vector_both_sides() {
        // Covers: ENBOX-CONNECT-003
        let (app, wallet, _) = keys();
        let app_public = app.to_public();
        let wallet_public = wallet.to_public();
        let app_symbols =
            derive_verification_symbols(&base_params(&app, &app_public, &wallet_public)).unwrap();
        let wallet_symbols =
            derive_verification_symbols(&base_params(&wallet, &app_public, &wallet_public))
                .unwrap();
        assert_eq!(app_symbols, wallet_symbols);
        assert_eq!(ids(app_symbols), vec![31, 23, 30]);
        assert_eq!(CONNECT_VERIFICATION_SYMBOLS.len(), 64);
        assert_eq!(
            format_verification_symbols(&CONNECT_VERIFICATION_SYMBOLS[..3]),
            "🐶 Dog · 🐱 Cat · 🦁 Lion"
        );
    }

    #[test]
    fn transcript_sensitivity_and_low_order_reject() {
        // Covers: ENBOX-CONNECT-003
        let (app, wallet, other) = keys();
        let app_public = app.to_public();
        let wallet_public = wallet.to_public();
        let other_public = other.to_public();
        let base =
            derive_verification_symbols(&base_params(&app, &app_public, &wallet_public)).unwrap();

        let mut mutated = base_params(&app, &app_public, &wallet_public);
        mutated.state = "different-state-token";
        assert_ne!(derive_verification_symbols(&mutated).unwrap(), base);
        let mut mutated = base_params(&app, &app_public, &wallet_public);
        mutated.nonce = "different-nonce-token";
        assert_ne!(derive_verification_symbols(&mutated).unwrap(), base);
        let mutated = base_params(&app, &app_public, &other_public);
        assert_ne!(derive_verification_symbols(&mutated).unwrap(), base);

        // NUL-collision pair must not collide (length-prefixed transcript).
        let mut nul_a = base_params(&app, &app_public, &wallet_public);
        nul_a.state = "a\0b";
        nul_a.nonce = "c";
        let mut nul_b = base_params(&app, &app_public, &wallet_public);
        nul_b.state = "a";
        nul_b.nonce = "b\0c";
        assert_ne!(
            derive_verification_symbols(&nul_a).unwrap(),
            derive_verification_symbols(&nul_b).unwrap()
        );

        // All-zero peer public key drives an all-zero shared secret.
        let low_order = X25519PublicJwk::from_bytes([0u8; 32]);
        assert_eq!(
            derive_verification_symbols(&base_params(&app, &app_public, &low_order)),
            Err(ConnectError::AllZeroSharedSecret)
        );
        // Mismatched key pair.
        assert!(matches!(
            derive_verification_symbols(&base_params(&other, &app_public, &wallet_public)),
            Err(ConnectError::Sas(_))
        ));
    }

    #[test]
    fn handshake_grid_and_single_use_verifier() {
        // Covers: ENBOX-CONNECT-003
        let (app, _, _) = keys();
        let request: ConnectRequest = serde_json::from_value(json!({
            "clientDid": "did:jwk:abc",
            "appName": "SAS Test App",
            "permissionRequests": [],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1234567890123456789012",
            "state": "state-1234567890123456789012",
            "responseKey": app.to_public().to_value(),
            "reply": {"mode": "direct_post", "callbackUrl": "https://relay.example/connect/callback"}
        }))
        .unwrap();
        let mut handshake =
            create_verification_handshake(&request, "header..iv.ciphertext.tag").unwrap();
        assert_eq!(handshake.grid().len(), 9);
        let grid_ids: std::collections::BTreeSet<u8> =
            handshake.grid().iter().map(|symbol| symbol.id).collect();
        assert_eq!(grid_ids.len(), 9);
        for target in handshake.symbols() {
            assert!(grid_ids.contains(&target.id));
        }
        // The app side derives the same symbols from the published epk.
        let app_symbols = derive_verification_symbols(&DeriveSasParams {
            private_key: &app,
            request_jwe: "header..iv.ciphertext.tag",
            state: &request.state,
            nonce: &request.nonce,
            response_key: &request.response_key,
            wallet_epk: handshake.wallet_epk(),
        })
        .unwrap();
        assert_eq!(&app_symbols, handshake.symbols());
        // Unordered match passes once and yields evidence bound to this
        // request; any second call fails.
        let mut selection: Vec<u8> = ids(app_symbols);
        selection.reverse();
        let evidence = handshake
            .verify_selection(&selection)
            .expect("matching selection yields evidence");
        assert_eq!(evidence.state(), request.state);
        assert_eq!(evidence.nonce(), request.nonce);
        assert_eq!(evidence.response_key(), &request.response_key);
        assert_eq!(evidence.wallet_epk(), handshake.wallet_epk());
        assert!(evidence.matches_request(&request));
        assert_eq!(
            handshake.verify_selection(&ids(app_symbols)),
            Err(ConnectError::SasVerificationFailed)
        );
        // A failed attempt also consumes the single try.
        let mut second =
            create_verification_handshake(&request, "header..iv.ciphertext.tag").unwrap();
        let decoy = second
            .grid()
            .iter()
            .find(|item| !second.symbols().iter().any(|s| s.id == item.id))
            .unwrap()
            .id;
        let symbols = *second.symbols();
        assert_eq!(
            second.verify_selection(&[symbols[0].id, symbols[1].id, decoy]),
            Err(ConnectError::SasVerificationFailed)
        );
        assert_eq!(
            second.verify_selection(&ids(symbols)),
            Err(ConnectError::SasVerificationFailed)
        );
    }

    #[test]
    fn evidence_does_not_match_another_request() {
        // Covers: ENBOX-CONNECT-003
        let (app, _, _) = keys();
        let request: ConnectRequest = serde_json::from_value(json!({ "clientDid": "did:jwk:abc", "appName": "SAS Test App", "permissionRequests": [], "supportedDidMethods": ["did:jwk"], "nonce": "nonce-1234567890123456789012", "state": "state-1234567890123456789012", "responseKey": app.to_public().to_value(), "reply": {"mode": "post_message"} })).unwrap();
        let mut handshake =
            create_verification_handshake(&request, "header..iv.ciphertext.tag").unwrap();
        let symbols = *handshake.symbols();
        let evidence = handshake.verify_selection(&ids(symbols)).unwrap();
        let wallet_epk = handshake.wallet_epk().clone();
        assert_eq!(evidence.wallet_epk(), &wallet_epk);
        for mutate in [
            (|r: &mut ConnectRequest| r.state = "other-state".to_string())
                as fn(&mut ConnectRequest),
            |r: &mut ConnectRequest| r.nonce = "other-nonce".to_string(),
            |r: &mut ConnectRequest| r.response_key = keys().2.to_public(),
        ] {
            let mut other = request.clone();
            mutate(&mut other);
            assert!(!evidence.matches_request(&other));
        }
        assert!(evidence.matches_request(&request));
    }

    #[test]
    fn transcript_binds_request_jwe_and_response_key() {
        // Covers: ENBOX-CONNECT-003
        let (app, wallet, other) = keys();
        let app_public = app.to_public();
        let wallet_public = wallet.to_public();
        let base =
            derive_verification_symbols(&base_params(&app, &app_public, &wallet_public)).unwrap();
        let mut mutated = base_params(&app, &app_public, &wallet_public);
        mutated.request_jwe = "different..jwe.body.tag";
        assert_ne!(derive_verification_symbols(&mutated).unwrap(), base);
        let other_public = other.to_public();
        let other_pair = base_params(&other, &other_public, &wallet_public);
        assert_ne!(derive_verification_symbols(&other_pair).unwrap(), base);
    }

    #[test]
    fn verify_selection_rejects_bad_shapes() {
        // Covers: ENBOX-CONNECT-003
        let (app, _, _) = keys();
        let request: ConnectRequest = serde_json::from_value(json!({
            "clientDid": "did:jwk:abc",
            "appName": "SAS Test App",
            "permissionRequests": [],
            "supportedDidMethods": ["did:jwk"],
            "nonce": "nonce-1234567890123456789012",
            "state": "state-1234567890123456789012",
            "responseKey": app.to_public().to_value(),
            "reply": {"mode": "post_message"}
        }))
        .unwrap();
        for selection in [
            vec![1u8],
            vec![1, 2],
            vec![1, 2, 3, 4],
            vec![7, 7, 9],
            vec![7, 9, 64],
            vec![7, 9, 200],
        ] {
            let mut handshake =
                create_verification_handshake(&request, "header..iv.ciphertext.tag").unwrap();
            assert_eq!(
                handshake.verify_selection(&selection),
                Err(ConnectError::SasVerificationFailed),
                "{selection:?}"
            );
        }
    }
}

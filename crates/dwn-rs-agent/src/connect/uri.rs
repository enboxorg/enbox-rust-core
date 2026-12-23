//! Wallet connect URI building and parsing. Parameters travel in the URI
//! fragment only, never the query string.

use super::error::{ConnectError, ConnectResult, KEY_BYTE_LENGTH};
use super::jwe::{b64u_encode, decode_canonical_32};

/// Parameters recovered from a wallet connect URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConnectUriParams {
    pub request_uri: String,
    pub encryption_key: [u8; KEY_BYTE_LENGTH],
}

/// Builds the wallet URI carrying `request_uri` and `encryption_key` in the
/// fragment.
pub fn build_wallet_connect_uri(
    wallet_uri: &str,
    request_uri: &str,
    encryption_key: &[u8; KEY_BYTE_LENGTH],
) -> ConnectResult<String> {
    let mut uri = url::Url::parse(wallet_uri)
        .map_err(|_| ConnectError::InvalidRequest("walletUri must be a valid URL"))?;
    let mut fragment_params = url::form_urlencoded::Serializer::new(String::new());
    fragment_params.append_pair("request_uri", request_uri);
    fragment_params.append_pair("encryption_key", &b64u_encode(encryption_key));
    uri.set_fragment(Some(&fragment_params.finish()));
    Ok(uri.to_string())
}

/// Parses a wallet connect URI, consulting the fragment only. Returns
/// `None` when the URI is invalid, lacks either parameter, or the key is
/// not a canonical base64url encoding of exactly 32 bytes.
pub fn parse_wallet_connect_uri(uri: &str) -> Option<WalletConnectUriParams> {
    let parsed = url::Url::parse(uri).ok()?;
    let fragment = parsed.fragment()?;
    let mut request_uri = None;
    let mut encryption_key = None;
    for (name, value) in url::form_urlencoded::parse(fragment.as_bytes()) {
        match name.as_ref() {
            "request_uri" => request_uri = Some(value.into_owned()),
            "encryption_key" => encryption_key = Some(value.into_owned()),
            _ => {}
        }
    }
    let request_uri = request_uri.filter(|value| !value.is_empty())?;
    let key = decode_canonical_32(&encryption_key?).ok()?;
    Some(WalletConnectUriParams {
        request_uri,
        encryption_key: key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_fragment_only_rules() {
        // Covers: ENBOX-CONNECT-001
        let key = [42u8; 32];
        let built = build_wallet_connect_uri(
            "https://wallet.example/connect/app",
            "https://relay.example/requests/abc",
            &key,
        )
        .unwrap();
        let parsed = parse_wallet_connect_uri(&built).expect("built URI parses");
        assert_eq!(parsed.request_uri, "https://relay.example/requests/abc");
        assert_eq!(parsed.encryption_key, key);

        // Parameters in the query string are ignored.
        let query_only = format!(
            "https://wallet.example/connect/app?request_uri=https%3A%2F%2Frelay.example%2Fabc&encryption_key={}",
            b64u_encode(&key)
        );
        assert!(parse_wallet_connect_uri(&query_only).is_none());
        // Non-32-byte and non-canonical keys are rejected.
        assert!(parse_wallet_connect_uri(&format!(
            "https://wallet.example/connect/app#request_uri=x&encryption_key={}",
            b64u_encode(&[1u8; 16])
        ))
        .is_none());
        assert!(parse_wallet_connect_uri(
            "https://wallet.example/connect/app#request_uri=x&encryption_key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"
        )
        .is_none());
        // Garbage input.
        assert!(parse_wallet_connect_uri("not a uri").is_none());
        assert!(build_wallet_connect_uri("not a uri", "https://relay.example/x", &key).is_err());
    }
}

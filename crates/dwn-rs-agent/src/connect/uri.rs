//! Wallet connect URI building and parsing. Parameters travel in the URI
//! fragment only, never the query string.

use super::error::{ConnectError, ConnectResult, KEY_BYTE_LENGTH};
use super::jwe::{b64u_encode, decode_canonical_32};
use std::fmt;
use zeroize::Zeroizing;

/// Parameters recovered from a wallet connect URI. The encryption key is
/// zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct WalletConnectUriParams {
    pub request_uri: String,
    pub encryption_key: Zeroizing<[u8; KEY_BYTE_LENGTH]>,
}

impl fmt::Debug for WalletConnectUriParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WalletConnectUriParams")
            .field("request_uri", &self.request_uri)
            .field("encryption_key", &"<redacted>")
            .finish()
    }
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
        // First occurrence wins, matching URLSearchParams.get().
        match name.as_ref() {
            "request_uri" => {
                if request_uri.is_none() {
                    request_uri = Some(value.into_owned());
                }
            }
            "encryption_key" => {
                if encryption_key.is_none() {
                    encryption_key = Some(Zeroizing::new(value.into_owned()));
                }
            }
            _ => {}
        }
    }
    let request_uri = request_uri.filter(|value| !value.is_empty())?;
    let key = decode_canonical_32(encryption_key.as_deref()?).ok()?;
    Some(WalletConnectUriParams {
        request_uri,
        encryption_key: Zeroizing::new(key),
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
        assert_eq!(*parsed.encryption_key, key);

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

    #[test]
    fn parse_edge_cases_and_redaction() {
        // Covers: ENBOX-CONNECT-001
        let key = [42u8; 32];
        let encoded_key = b64u_encode(&key);
        // Custom schemes parse the same way.
        let custom = parse_wallet_connect_uri(&format!(
            "enbox://connect#request_uri=https%3A%2F%2Frelay.example%2Fabc&encryption_key={encoded_key}"
        ))
        .expect("custom scheme parses");
        assert_eq!(custom.request_uri, "https://relay.example/abc");
        assert_eq!(*custom.encryption_key, key);
        assert!(!format!("{custom:?}").contains(&encoded_key));
        // Missing fragment, missing key, empty request_uri, invalid base64url.
        assert!(parse_wallet_connect_uri("https://wallet.example/connect/app").is_none());
        assert!(
            parse_wallet_connect_uri("https://wallet.example/connect/app#request_uri=x").is_none()
        );
        assert!(parse_wallet_connect_uri(&format!(
            "https://wallet.example/connect/app#request_uri=&encryption_key={encoded_key}"
        ))
        .is_none());
        assert!(parse_wallet_connect_uri(
            "https://wallet.example/connect/app#request_uri=x&encryption_key=$$$$"
        )
        .is_none());
        // Duplicate parameters: first occurrence wins.
        let duplicated = parse_wallet_connect_uri(&format!(
            "https://wallet.example/connect/app#request_uri=first&request_uri=second&encryption_key={encoded_key}&encryption_key=$$$$"
        ))
        .expect("first values win");
        assert_eq!(duplicated.request_uri, "first");
        assert_eq!(*duplicated.encryption_key, key);
    }
}

//! Compact JWE codec for `XC20P` content encryption with `dir` and
//! `ECDH-ES` key management. AAD is the ASCII bytes of the base64url
//! protected-header segment, per RFC 7516 compact serialization.

use super::error::{ConnectError, ConnectResult, KEY_BYTE_LENGTH};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const ENC_XC20P: &str = "XC20P";
pub const ALG_DIR: &str = "dir";
pub const ALG_ECDH_ES: &str = "ECDH-ES";
const NONCE_BYTE_LENGTH: usize = 24;
const TAG_BYTE_LENGTH: usize = 16;
const REDIRECT_SECRET_INFO: &[u8] = b"enbox/connect/v2/redirect-secret";

/// Key agreement party header value (`apu` / `apv`) as carried in the header.
pub fn b64u_encode(bytes: &[u8]) -> String {
    B64U.encode(bytes)
}

pub fn b64u_decode(value: &str) -> ConnectResult<Vec<u8>> {
    B64U.decode(value)
        .map_err(|_| ConnectError::InvalidBase64Url)
}

/// Decodes a canonical base64url encoding of exactly 32 bytes (43 chars,
/// zeroed trailing bits): re-encoding must reproduce the input.
pub fn decode_canonical_32(value: &str) -> ConnectResult<[u8; KEY_BYTE_LENGTH]> {
    let bytes = b64u_decode(value)?;
    if bytes.len() != KEY_BYTE_LENGTH || B64U.encode(&bytes) != value {
        return Err(ConnectError::InvalidKey(
            "not a canonical 32-byte base64url value",
        ));
    }
    Ok(bytes.try_into().expect("length checked"))
}

pub fn is_canonical_32(value: &str) -> bool {
    decode_canonical_32(value).is_ok()
}

/// Validates an X25519 OKP public JWK object and returns its `x` bytes.
pub fn x25519_public_x(value: &Value) -> ConnectResult<[u8; KEY_BYTE_LENGTH]> {
    let object = value
        .as_object()
        .ok_or(ConnectError::InvalidKey("JWK must be an object"))?;
    if object.contains_key("d") {
        return Err(ConnectError::InvalidKey(
            "public JWK must not carry private key material",
        ));
    }
    if object.get("kty").and_then(Value::as_str) != Some("OKP")
        || object.get("crv").and_then(Value::as_str) != Some("X25519")
    {
        return Err(ConnectError::InvalidKey("JWK must be OKP X25519"));
    }
    let x = object
        .get("x")
        .and_then(Value::as_str)
        .ok_or(ConnectError::InvalidKey("JWK x must be a string"))?;
    decode_canonical_32(x)
}

/// Validates a `responseSecret`: exactly 32 non-zero bytes.
pub fn validate_response_secret(secret: &[u8]) -> ConnectResult<[u8; KEY_BYTE_LENGTH]> {
    if secret.len() != KEY_BYTE_LENGTH || secret.iter().all(|byte| *byte == 0) {
        return Err(ConnectError::InvalidResponseSecret);
    }
    Ok(secret.try_into().expect("length checked"))
}

fn concat_kdf_cek(shared_secret: &[u8], apu: &[u8], apv: &[u8]) -> [u8; KEY_BYTE_LENGTH] {
    let mut fixed_info = Vec::new();
    for field in [ENC_XC20P.as_bytes(), apu, apv] {
        fixed_info.extend_from_slice(&(field.len() as u32).to_be_bytes());
        fixed_info.extend_from_slice(field);
    }
    fixed_info.extend_from_slice(&256u32.to_be_bytes());
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(shared_secret);
    hasher.update(&fixed_info);
    hasher.finalize().into()
}

fn mix_response_secret(
    cek: &[u8; KEY_BYTE_LENGTH],
    secret: &[u8; KEY_BYTE_LENGTH],
) -> [u8; KEY_BYTE_LENGTH] {
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(secret), cek);
    let mut out = [0u8; KEY_BYTE_LENGTH];
    hkdf.expand(REDIRECT_SECRET_INFO, &mut out)
        .expect("32-byte expand");
    out
}

fn derive_cek(
    shared_secret: &[u8],
    header: &Map<String, Value>,
    response_secret: Option<&[u8; KEY_BYTE_LENGTH]>,
) -> ConnectResult<[u8; KEY_BYTE_LENGTH]> {
    if shared_secret.iter().all(|byte| *byte == 0) {
        return Err(ConnectError::AllZeroSharedSecret);
    }
    let party = |name: &str| -> ConnectResult<Vec<u8>> {
        match header.get(name) {
            None => Ok(Vec::new()),
            Some(Value::String(text)) => b64u_decode(text),
            Some(_) => Err(ConnectError::MalformedJwe("apu/apv must be strings")),
        }
    };
    let cek = concat_kdf_cek(shared_secret, &party("apu")?, &party("apv")?);
    Ok(match response_secret {
        Some(secret) => mix_response_secret(&cek, secret),
        None => cek,
    })
}

/// Symmetric key input for `dir` or `ECDH-ES` encryption.
pub enum JweEncryptKey<'a> {
    Dir(&'a [u8; KEY_BYTE_LENGTH]),
    EcdhEs {
        peer_public_x: &'a [u8; KEY_BYTE_LENGTH],
        response_secret: Option<&'a [u8; KEY_BYTE_LENGTH]>,
    },
}

/// Symmetric key input for `dir` or `ECDH-ES` decryption.
pub enum JweDecryptKey<'a> {
    Dir(&'a [u8; KEY_BYTE_LENGTH]),
    EcdhEs {
        private_key: &'a [u8; KEY_BYTE_LENGTH],
        response_secret: Option<&'a [u8; KEY_BYTE_LENGTH]>,
    },
}

fn encrypt_with(
    plaintext: &[u8],
    header: &Map<String, Value>,
    cek: &[u8; KEY_BYTE_LENGTH],
    nonce: &[u8; NONCE_BYTE_LENGTH],
) -> ConnectResult<String> {
    let protected = b64u_encode(
        &serde_json::to_vec(header)
            .map_err(|_| ConnectError::MalformedJwe("header must serialize"))?,
    );
    let cipher = XChaCha20Poly1305::new(Key::from_slice(cek));
    let combined = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: protected.as_bytes(),
            },
        )
        .map_err(|_| ConnectError::DecryptionFailed)?;
    let (ciphertext, tag) = combined.split_at(combined.len() - TAG_BYTE_LENGTH);
    Ok(format!(
        "{protected}..{}.{}.{}",
        b64u_encode(nonce),
        b64u_encode(ciphertext),
        b64u_encode(tag)
    ))
}

/// Seals `plaintext` as a Compact JWE. For `ECDH-ES` a fresh ephemeral key
/// pair is generated and its public half inserted as `epk` into `header`
/// before encoding, so the key is integrity-protected by the AAD.
pub fn encrypt_compact(
    plaintext: &[u8],
    header: &mut Map<String, Value>,
    key: &JweEncryptKey<'_>,
) -> ConnectResult<String> {
    let mut nonce = [0u8; NONCE_BYTE_LENGTH];
    getrandom::fill(&mut nonce).map_err(|_| ConnectError::InvalidKey("nonce generation failed"))?;
    encrypt_with_key(plaintext, header, key, Some(nonce))
}

fn encrypt_with_key(
    plaintext: &[u8],
    header: &mut Map<String, Value>,
    key: &JweEncryptKey<'_>,
    nonce: Option<[u8; NONCE_BYTE_LENGTH]>,
) -> ConnectResult<String> {
    let (cek, nonce) = match key {
        JweEncryptKey::Dir(direct) => (**direct, nonce.expect("nonce supplied by caller path")),
        JweEncryptKey::EcdhEs {
            peer_public_x,
            response_secret,
        } => {
            let ephemeral = StaticSecret::random();
            header.insert(
                "epk".to_string(),
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "X25519",
                    "x": b64u_encode(PublicKey::from(&ephemeral).as_bytes()),
                }),
            );
            let shared = ephemeral.diffie_hellman(&PublicKey::from(**peer_public_x));
            let validated_secret = response_secret
                .map(|secret| validate_response_secret(secret))
                .transpose()?;
            let cek = derive_cek(shared.as_bytes(), header, validated_secret.as_ref())?;
            let nonce = match nonce {
                Some(nonce) => nonce,
                None => {
                    let mut generated = [0u8; NONCE_BYTE_LENGTH];
                    getrandom::fill(&mut generated)
                        .map_err(|_| ConnectError::InvalidKey("nonce generation failed"))?;
                    generated
                }
            };
            (cek, nonce)
        }
    };
    encrypt_with(plaintext, header, &cek, &nonce)
}

/// Opens a Compact JWE, enforcing the `alg` allow-list, `enc == XC20P`,
/// empty `encrypted_key`, and exact IV/tag lengths before decrypting.
/// Returns the plaintext and the decoded protected header.
pub fn decrypt_compact(
    jwe: &str,
    key: &JweDecryptKey<'_>,
    allowed_algs: &[&str],
) -> ConnectResult<(Vec<u8>, Map<String, Value>)> {
    let parts: Vec<&str> = jwe.split('.').collect();
    if parts.len() != 5 {
        return Err(ConnectError::MalformedJwe("JWE must have 5 parts"));
    }
    let [protected_segment, encrypted_key, iv_segment, ciphertext_segment, tag_segment] = parts[..]
    else {
        unreachable!("length checked above");
    };
    if !encrypted_key.is_empty() {
        return Err(ConnectError::NonEmptyEncryptedKey);
    }
    let header_bytes = b64u_decode(protected_segment)?;
    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| ConnectError::MalformedJwe("protected header must be JSON"))?;
    let header = header
        .as_object()
        .ok_or(ConnectError::MalformedJwe(
            "protected header must be an object",
        ))?
        .clone();
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(ConnectError::MalformedJwe("alg header missing"))?;
    if !allowed_algs.contains(&alg) {
        return Err(ConnectError::UnsupportedAlg(alg.to_string()));
    }
    if header.get("enc").and_then(Value::as_str) != Some(ENC_XC20P) {
        return Err(ConnectError::UnsupportedEnc(
            header
                .get("enc")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        ));
    }
    let iv = b64u_decode(iv_segment)?;
    if iv.len() != NONCE_BYTE_LENGTH {
        return Err(ConnectError::MalformedJwe("IV must be 24 bytes"));
    }
    let tag = b64u_decode(tag_segment)?;
    if tag.len() != TAG_BYTE_LENGTH {
        return Err(ConnectError::MalformedJwe("tag must be 16 bytes"));
    }
    let ciphertext = b64u_decode(ciphertext_segment)?;
    let cek = match key {
        JweDecryptKey::Dir(direct) => {
            if alg != ALG_DIR {
                return Err(ConnectError::UnsupportedAlg(alg.to_string()));
            }
            **direct
        }
        JweDecryptKey::EcdhEs {
            private_key,
            response_secret,
        } => {
            if alg != ALG_ECDH_ES {
                return Err(ConnectError::UnsupportedAlg(alg.to_string()));
            }
            let epk = header
                .get("epk")
                .ok_or(ConnectError::MalformedJwe("epk header missing"))?;
            let epk_x = x25519_public_x(epk)?;
            let secret = StaticSecret::from(**private_key);
            let shared = secret.diffie_hellman(&PublicKey::from(epk_x));
            let validated_secret = response_secret
                .map(|s| validate_response_secret(s))
                .transpose()?;
            derive_cek(shared.as_bytes(), &header, validated_secret.as_ref())?
        }
    };
    let mut combined = ciphertext;
    combined.extend_from_slice(&tag);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&cek));
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&iv),
            Payload {
                msg: &combined,
                aad: protected_segment.as_bytes(),
            },
        )
        .map_err(|_| ConnectError::DecryptionFailed)?;
    Ok((plaintext, header))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(alg: &str) -> Map<String, Value> {
        serde_json::json!({"alg": alg, "enc": "XC20P", "typ": "enbox-connect-req", "cty": "JWT"})
            .as_object()
            .unwrap()
            .clone()
    }

    fn flip_first(segment: &str) -> String {
        let first = segment.chars().next().unwrap();
        let replacement = if first == 'A' { 'B' } else { 'A' };
        format!("{replacement}{}", &segment[first.len_utf8()..])
    }

    fn splice(jwe: &str, index: usize, segment: &str) -> String {
        let mut parts: Vec<String> = jwe.split('.').map(str::to_string).collect();
        parts[index] = segment.to_string();
        parts.join(".")
    }

    #[test]
    fn dir_round_trip_and_tamper_rejections() {
        let key = [7u8; 32];
        let jwe = encrypt_compact(b"hello", &mut header("dir"), &JweEncryptKey::Dir(&key)).unwrap();
        let (plaintext, decoded) =
            decrypt_compact(&jwe, &JweDecryptKey::Dir(&key), &["dir"]).unwrap();
        assert_eq!(plaintext, b"hello");
        assert_eq!(decoded["alg"], "dir");
        // Tampered IV, ciphertext, and tag all fail authentication.
        for index in [2, 3, 4] {
            let tampered = splice(&jwe, index, &flip_first(jwe.split('.').nth(index).unwrap()));
            assert!(
                decrypt_compact(&tampered, &JweDecryptKey::Dir(&key), &["dir"]).is_err(),
                "index {index}"
            );
        }
        // Tampered protected header fails the AAD check.
        let mut forged_header = header("dir");
        forged_header.insert("typ".into(), Value::String("other".into()));
        let tampered = splice(
            &jwe,
            0,
            &b64u_encode(&serde_json::to_vec(&forged_header).unwrap()),
        );
        assert!(decrypt_compact(&tampered, &JweDecryptKey::Dir(&key), &["dir"]).is_err());
        // Non-empty encrypted_key and wrong part count are rejected.
        let tampered = splice(&jwe, 1, "AA");
        assert_eq!(
            decrypt_compact(&tampered, &JweDecryptKey::Dir(&key), &["dir"]),
            Err(ConnectError::NonEmptyEncryptedKey)
        );
        assert!(decrypt_compact("a.b.c", &JweDecryptKey::Dir(&key), &["dir"]).is_err());
        // Channel-pinned allow-list: dir key cannot open when only ECDH-ES allowed.
        assert!(decrypt_compact(&jwe, &JweDecryptKey::Dir(&key), &["ECDH-ES"]).is_err());
    }

    #[test]
    fn ecdh_es_round_trip_with_apu_apv_and_response_secret() {
        let peer = StaticSecret::from([0x11u8; 32]);
        let peer_x: [u8; 32] = *PublicKey::from(&peer).as_bytes();
        let mut protected = header("ECDH-ES");
        protected.insert("apu".into(), Value::String(b64u_encode(b"fixed-state")));
        protected.insert(
            "apv".into(),
            Value::String(b64u_encode(b"https://wallet.example")),
        );
        let secret = [9u8; 32];
        let jwe = encrypt_compact(
            b"sealed",
            &mut protected,
            &JweEncryptKey::EcdhEs {
                peer_public_x: &peer_x,
                response_secret: Some(&secret),
            },
        )
        .unwrap();
        let (plaintext, decoded) = decrypt_compact(
            &jwe,
            &JweDecryptKey::EcdhEs {
                private_key: &[0x11u8; 32],
                response_secret: Some(&secret),
            },
            &["ECDH-ES"],
        )
        .unwrap();
        assert_eq!(plaintext, b"sealed");
        assert!(decoded.get("epk").is_some());
        // Wrong or missing response secret cannot open.
        assert!(decrypt_compact(
            &jwe,
            &JweDecryptKey::EcdhEs {
                private_key: &[0x11u8; 32],
                response_secret: Some(&[3u8; 32])
            },
            &["ECDH-ES"],
        )
        .is_err());
        assert!(decrypt_compact(
            &jwe,
            &JweDecryptKey::EcdhEs {
                private_key: &[0x11u8; 32],
                response_secret: None
            },
            &["ECDH-ES"],
        )
        .is_err());
        // All-zero and wrong-length secrets are rejected outright.
        assert_eq!(
            validate_response_secret(&[0u8; 32]),
            Err(ConnectError::InvalidResponseSecret)
        );
        assert!(validate_response_secret(&[1u8; 31]).is_err());
    }

    #[test]
    fn ecdh_es_rejects_all_zero_shared_secret_and_low_order_epk() {
        let peer = StaticSecret::from([0x11u8; 32]);
        let peer_x: [u8; 32] = *PublicKey::from(&peer).as_bytes();
        let mut protected = header("ECDH-ES");
        // Encrypting to the all-zero public key drives the shared secret to zero.
        assert_eq!(
            encrypt_compact(
                b"x",
                &mut protected,
                &JweEncryptKey::EcdhEs {
                    peer_public_x: &[0u8; 32],
                    response_secret: None
                }
            ),
            Err(ConnectError::AllZeroSharedSecret)
        );
        // A JWE whose epk is the low-order all-zero point is rejected on open.
        let jwe = encrypt_compact(
            b"x",
            &mut header("ECDH-ES"),
            &JweEncryptKey::EcdhEs {
                peer_public_x: &peer_x,
                response_secret: None,
            },
        )
        .unwrap();
        let (_, mut decoded) = decrypt_compact(
            &jwe,
            &JweDecryptKey::EcdhEs {
                private_key: &[0x11u8; 32],
                response_secret: None,
            },
            &["ECDH-ES"],
        )
        .unwrap();
        decoded.insert(
            "epk".into(),
            serde_json::json!({"kty": "OKP", "crv": "X25519", "x": b64u_encode(&[0u8; 32])}),
        );
        let forged = splice(
            &jwe,
            0,
            &b64u_encode(&serde_json::to_vec(&decoded).unwrap()),
        );
        assert_eq!(
            decrypt_compact(
                &forged,
                &JweDecryptKey::EcdhEs {
                    private_key: &[0x11u8; 32],
                    response_secret: None
                },
                &["ECDH-ES"],
            ),
            Err(ConnectError::AllZeroSharedSecret)
        );
    }
}

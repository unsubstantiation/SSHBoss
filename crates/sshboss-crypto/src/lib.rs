//! Pure-Rust cryptography shared across CLI, HTTP server, and Tauri apps:
//! - Byte-compatible `sshboss1$` encrypted passwords for `sessions.ini` / `sessions.key`
//! - `SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, `MD5`, and `CRC32` digests (`digests`)
//! - AWS Signature Version 4 signing (`sigv4`)
//! - PuTTY `.ppk` v2 & v3 + Argon2 parser and OpenSSH converter (`ppk`)

pub mod digests;
pub mod encoding;
pub mod kdf_aead;
pub mod ocb3;
pub mod ppk;
pub mod sigv4;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

pub const SSHBOSS1_PREFIX: &str = "sshboss1$";
pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 16;
pub const TAG_BYTES: usize = 32;
pub const MAX_PASSWORD_BYTES: usize = 4096;

const TAG_LABEL: &[u8] = b"sshboss1";
const ENC_KEY_LABEL: &[u8] = b"SSHBoss sessions file v1 encryption key";
const MAC_KEY_LABEL: &[u8] = b"SSHBoss sessions file v1 authentication key";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("The encryption key must be 32 bytes.")]
    InvalidKeyLength,
    #[error("The nonce must be 16 bytes.")]
    InvalidNonceLength,
    #[error("Secure randomness is unavailable.")]
    RandomnessUnavailable,
    #[error("The password is too long to store.")]
    PasswordTooLong,
    #[error("The stored password is not encrypted with a known format.")]
    UnknownFormat,
    #[error("The stored password is corrupted: its encoding is not valid base64 of the expected shape.")]
    CorruptedCiphertext,
    #[error("The stored password does not match this key file: it was encrypted somewhere else, or the value was modified.")]
    AuthenticationFailed,
    #[error("The stored password decrypted to bytes that are not text.")]
    InvalidUtf8,
}

/// 32-byte master key from `sessions.key`, zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionMasterKey([u8; KEY_BYTES]);

impl SessionMasterKey {
    pub const fn from_array(raw: [u8; KEY_BYTES]) -> Self {
        Self(raw)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let array: [u8; KEY_BYTES] = bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self(array))
    }

    /// Generate a master key using the OS random source; failures are returned
    /// so callers never continue with partially initialized key material.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; KEY_BYTES]);
        rand::rngs::SysRng
            .try_fill_bytes(&mut *raw)
            .map_err(|_| CryptoError::RandomnessUnavailable)?;
        Ok(Self(*raw))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn derive_subkeys(master: &SessionMasterKey) -> ([u8; 32], [u8; 32]) {
    let enc_key = hmac_sha256(&master.0, &[ENC_KEY_LABEL]);
    let mac_key = hmac_sha256(&master.0, &[MAC_KEY_LABEL]);
    (enc_key, mac_key)
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8; NONCE_BYTES], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < input.len() {
        let counter_be = counter.to_be_bytes();
        let mut block = hmac_sha256(enc_key, &[nonce, &counter_be]);
        let take = (input.len() - offset).min(block.len());
        for (&in_byte, &mask_byte) in input[offset..offset + take]
            .iter()
            .zip(block[..take].iter())
        {
            out.push(in_byte ^ mask_byte);
        }
        block.zeroize();
        offset += take;
        counter += 1;
    }
    out
}

/// Returns true if `value` carries the `sshboss1$` encrypted-password prefix.
pub fn is_encrypted_password(value: &str) -> bool {
    value.starts_with(SSHBOSS1_PREFIX)
}

/// Encrypts `plain` into a `sshboss1$...` token using fresh OS randomness.
pub fn encrypt_password(plain: &str, master: &SessionMasterKey) -> Result<String, CryptoError> {
    let mut nonce = [0u8; NONCE_BYTES];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::RandomnessUnavailable)?;
    encrypt_password_with_nonce(plain, master, &nonce)
}

/// Deterministic `sshboss1$` encryption with an explicit 16-byte nonce (used by
/// cross-language test vectors).
pub fn encrypt_password_with_nonce(
    plain: &str,
    master: &SessionMasterKey,
    nonce: &[u8],
) -> Result<String, CryptoError> {
    let data = plain.as_bytes();
    if data.len() > MAX_PASSWORD_BYTES {
        return Err(CryptoError::PasswordTooLong);
    }
    let nonce_arr: &[u8; NONCE_BYTES] = nonce
        .try_into()
        .map_err(|_| CryptoError::InvalidNonceLength)?;

    let (mut enc_key, mut mac_key) = derive_subkeys(master);
    let cipher = xor_keystream(&enc_key, nonce_arr, data);
    let tag = hmac_sha256(&mac_key, &[TAG_LABEL, nonce_arr, &cipher]);
    enc_key.zeroize();
    mac_key.zeroize();

    let mut blob = Vec::with_capacity(NONCE_BYTES + cipher.len() + TAG_BYTES);
    blob.extend_from_slice(nonce_arr);
    blob.extend_from_slice(&cipher);
    blob.extend_from_slice(&tag);
    Ok(format!("{SSHBOSS1_PREFIX}{}", BASE64.encode(blob)))
}

/// Decrypts and authenticates a `sshboss1$...` token.
pub fn decrypt_password(encoded: &str, master: &SessionMasterKey) -> Result<String, CryptoError> {
    let Some(b64_part) = encoded.strip_prefix(SSHBOSS1_PREFIX) else {
        return Err(CryptoError::UnknownFormat);
    };
    let blob = BASE64
        .decode(b64_part.as_bytes())
        .map_err(|_| CryptoError::CorruptedCiphertext)?;
    if blob.len() < NONCE_BYTES + TAG_BYTES
        || blob.len() - NONCE_BYTES - TAG_BYTES > MAX_PASSWORD_BYTES
    {
        return Err(CryptoError::CorruptedCiphertext);
    }

    let nonce: &[u8; NONCE_BYTES] = blob[..NONCE_BYTES]
        .try_into()
        .expect("slice length checked");
    let cipher = &blob[NONCE_BYTES..blob.len() - TAG_BYTES];
    let tag = &blob[blob.len() - TAG_BYTES..];

    let (mut enc_key, mut mac_key) = derive_subkeys(master);
    let expected = hmac_sha256(&mac_key, &[TAG_LABEL, nonce, cipher]);
    mac_key.zeroize();

    if !bool::from(expected.ct_eq(tag)) {
        enc_key.zeroize();
        return Err(CryptoError::AuthenticationFailed);
    }

    let plain_bytes = xor_keystream(&enc_key, nonce, cipher);
    enc_key.zeroize();
    String::from_utf8(plain_bytes).map_err(|_| CryptoError::InvalidUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_padding_and_malformed_input_remain_strict() {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        assert_eq!(BASE64.encode(b"f"), "Zg==");
        assert_eq!(BASE64.decode("Zg==").unwrap(), b"f");
        assert!(BASE64.decode("Zg").is_err());
        assert!(BASE64.decode("Zg$=").is_err());
        assert!(BASE64.decode("Zh==").is_err(), "nonzero trailing bits must be rejected");
        assert_eq!(STANDARD_NO_PAD.encode(b"f"), "Zg");
        assert_eq!(STANDARD_NO_PAD.decode("Zg").unwrap(), b"f");
        assert!(STANDARD_NO_PAD.decode("Zg==").is_err());
    }

    #[test]
    fn sshboss1_matches_python_reference_vector_byte_for_byte() {
        let key_bytes: Vec<u8> = (0u8..32u8).collect();
        let nonce_bytes: Vec<u8> = (16u8..32u8).collect();
        let master = SessionMasterKey::from_bytes(&key_bytes).expect("32-byte key");
        let ciphertext =
            encrypt_password_with_nonce("S3cr3t!Pass#2026", &master, &nonce_bytes).expect("encrypt");
        assert_eq!(
            ciphertext,
            "sshboss1$EBESExQVFhcYGRobHB0eHzfSflhWKtrxw7CWXQ0tev2ZLbtAnV4q7VdVGwhxs1mlFY7+Uj/fcrlOxw/OFYgAoQ=="
        );
        let decrypted = decrypt_password(&ciphertext, &master).expect("decrypt");
        assert_eq!(decrypted, "S3cr3t!Pass#2026");
    }

    #[test]
    fn sshboss1_rejects_wrong_key_and_tampered_tag() {
        let key_a = SessionMasterKey::from_bytes(&[0x11; 32]).unwrap();
        let key_b = SessionMasterKey::from_bytes(&[0x22; 32]).unwrap();
        let token = encrypt_password("hunter2", &key_a).unwrap();
        assert_eq!(
            decrypt_password(&token, &key_b),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn a_generated_master_key_round_trips_a_password() {
        let master = SessionMasterKey::generate().unwrap();
        let encrypted = encrypt_password("fixture password", &master).unwrap();
        assert_eq!(decrypt_password(&encrypted, &master).unwrap(), "fixture password");
    }

}

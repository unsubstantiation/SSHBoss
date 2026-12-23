//! Shared Argon2id and AES-256-GCM mechanics for SSHBoss's distinct envelope
//! formats.
//!
//! Envelopes keep ownership of their magic bytes, header/AAD layout, size
//! limits, nonce generation, password policy and error wording. This module
//! owns only the cryptographic primitives and the key-derivation parameters.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const LANES: u32 = 1;

/// Derive the key of the application container or of a portable backup.
/// `secret` is Argon2's own secret input: a device-bound container passes the
/// secret its keystore holds, and every other caller passes nothing.
pub fn argon2id_key_32(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let params = Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(32))
        .map_err(|_| "invalid Argon2id parameters")?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| "invalid Argon2id secret")?
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| "Argon2id key derivation failed")?;
    Ok(key)
}

pub fn aes256gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid AES-256-GCM key")?;
    cipher
        .encrypt(
            nonce.as_slice().try_into().expect("nonce length"),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed")
}

pub fn aes256gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid AES-256-GCM key")?;
    let plaintext = cipher
        .decrypt(
            nonce.as_slice().try_into().expect("nonce length"),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "AES-256-GCM authentication failed")?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_round_trip_authenticates_aad_and_nonce() {
        let key = argon2id_key_32(b"password", b"0123456789abcdef", b"").unwrap();
        let nonce = [7u8; 12];
        let sealed = aes256gcm_seal(&key, &nonce, b"payload", b"header").unwrap();
        assert_eq!(
            aes256gcm_open(&key, &nonce, &sealed, b"header")
                .unwrap()
                .as_slice(),
            b"payload"
        );
        assert!(aes256gcm_open(&key, &nonce, &sealed, b"other header").is_err());
        assert!(aes256gcm_open(&key, &[8u8; 12], &sealed, b"header").is_err());
    }
}

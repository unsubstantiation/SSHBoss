//! Authenticated encryption primitive for the active single-file application vault.
//!
//! This module only encodes bytes; file access, locking, and storage
//! transactions are managed by `container_file`. Callers must not persist
//! plaintext. The format is SSHBoss-specific, not an OfflineOTP container.

use rand::TryRng;
use sshboss_crypto::kdf_aead::{
    aes256gcm_open, aes256gcm_seal, argon2id_key_32, Argon2idParams,
};
use zeroize::Zeroizing;

use crate::PlatformError;

const MAGIC: &[u8; 8] = b"SSHBDAT1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = MAGIC.len() + SALT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;
/// Maximum unencrypted payload size. Check before allocation and KDF work.
pub const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;

fn error(message: &str) -> PlatformError {
    PlatformError::SecretVault(message.to_string())
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
    if !(6..=1024).contains(&password.encode_utf16().count()) {
        return Err(error("Application vault password must be 6 to 1024 UTF-16 units"));
    }
    argon2id_key_32(password.as_bytes(), salt, Argon2idParams::SSHBOSS_V1)
        .map_err(|_| error("Could not derive application vault key"))
}

/// Encrypt a payload with a fresh salt and nonce. The entire header is authenticated.
pub fn seal(plaintext: &[u8], password: &str) -> Result<Vec<u8>, PlatformError> {
    crate::password_policy::validate_new_password(password).map_err(error)?;
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(error("Application vault exceeds size limit"));
    }
    let mut header = [0u8; HEADER_LEN];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    rand::rngs::SysRng
        .try_fill_bytes(&mut header[MAGIC.len()..])
        .map_err(|e| error(&format!("Secure randomness unavailable: {e}")))?;
    let key = derive_key(password, &header[MAGIC.len()..MAGIC.len() + SALT_LEN])?;
    let nonce: &[u8; NONCE_LEN] = (&header[HEADER_LEN - NONCE_LEN..])
        .try_into()
        .expect("AES-GCM nonce length");
    let ciphertext = aes256gcm_seal(&key, nonce, plaintext, &header)
        .map_err(|_| error("Could not encrypt application vault"))?;
    let mut output = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    output.extend_from_slice(&header);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn check_envelope(bytes: &[u8]) -> Result<(), PlatformError> {
    if bytes.len() < HEADER_LEN + TAG_LEN || bytes.len() > HEADER_LEN + MAX_PLAINTEXT + TAG_LEN || !bytes.starts_with(MAGIC) {
        return Err(error("Invalid application vault format or size"));
    }
    Ok(())
}

/// Key material retained only while the container is unlocked. The password is
/// never stored. Each save uses a new random nonce under this derived key.
pub(crate) struct UnlockedKey {
    salt: [u8; SALT_LEN],
    key: Zeroizing<[u8; 32]>,
}

impl UnlockedKey {
    pub(crate) fn open(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        check_envelope(bytes)?;
        let header = &bytes[..HEADER_LEN];
        if header[MAGIC.len()..MAGIC.len() + SALT_LEN] != self.salt {
            return Err(error("Application vault changed while unlocked"));
        }
        let nonce: &[u8; NONCE_LEN] = (&header[HEADER_LEN - NONCE_LEN..])
            .try_into()
            .expect("AES-GCM nonce length");
        aes256gcm_open(&self.key, nonce, &bytes[HEADER_LEN..], header)
            .map_err(|_| error("Incorrect application vault password or damaged vault"))
    }

    pub(crate) fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        if plaintext.len() > MAX_PLAINTEXT { return Err(error("Application vault exceeds size limit")); }
        let mut header = [0u8; HEADER_LEN];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()..MAGIC.len() + SALT_LEN].copy_from_slice(&self.salt);
        rand::rngs::SysRng
            .try_fill_bytes(&mut header[HEADER_LEN - NONCE_LEN..])
            .map_err(|e| error(&format!("Secure randomness unavailable: {e}")))?;
        let nonce: &[u8; NONCE_LEN] = (&header[HEADER_LEN - NONCE_LEN..])
            .try_into()
            .expect("AES-GCM nonce length");
        let ciphertext = aes256gcm_seal(&self.key, nonce, plaintext, &header)
            .map_err(|_| error("Could not encrypt application vault"))?;
        let mut output = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        output.extend_from_slice(&header);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }
}

pub(crate) fn unlock(bytes: &[u8], password: &str) -> Result<(UnlockedKey, Zeroizing<Vec<u8>>), PlatformError> {
    check_envelope(bytes)?;
    let salt: [u8; SALT_LEN] = bytes[MAGIC.len()..MAGIC.len() + SALT_LEN].try_into().expect("checked header length");
    let key = UnlockedKey { key: derive_key(password, &salt)?, salt };
    let plaintext = key.open(bytes)?;
    Ok((key, plaintext))
}

/// Open an authenticated envelope. Corrupt or unsupported data is never treated as empty.
pub fn open(bytes: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    unlock(bytes, password).map(|(_, plaintext)| plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::Aes256Gcm;

    #[test]
    fn round_trip_randomizes_and_rejects_wrong_password_or_damage() {
        let message = b"private application data";
        let first = seal(message, "a strong test password").unwrap();
        let second = seal(message, "a strong test password").unwrap();
        assert_ne!(first, second);
        assert_eq!(&*open(&first, "a strong test password").unwrap(), message);
        assert!(open(&first, "wrong password").is_err());
        for index in [0, 8, HEADER_LEN - 1, HEADER_LEN, first.len() - 1] {
            let mut damaged = first.clone();
            damaged[index] ^= 1;
            assert!(open(&damaged, "a strong test password").is_err());
        }
        assert!(open(&first[..HEADER_LEN], "a strong test password").is_err());
    }

    #[test]
    fn new_password_floor_does_not_block_legacy_unlock() {
        assert!(seal(b"secret", "1234567").is_err());
        assert!(seal(b"secret", "😀😀😀😀").is_err());
        let mut header = [0u8; HEADER_LEN];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        let key = derive_key("123456", &header[MAGIC.len()..MAGIC.len() + SALT_LEN]).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key[..]).unwrap();
        let encrypted = cipher.encrypt((&header[HEADER_LEN - NONCE_LEN..]).try_into().unwrap(), Payload { msg: b"legacy", aad: &header }).unwrap();
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&encrypted);
        assert_eq!(open(&bytes, "123456").unwrap().as_slice(), b"legacy");
    }

    #[test]
    fn opens_independent_argon2id_aes_gcm_vector() {
        // Generated with argon2-cffi and cryptography, not the Rust implementation.
        let vector: &[u8] = &[
            0x53, 0x53, 0x48, 0x42, 0x44, 0x41, 0x54, 0x31, 0x00, 0x01, 0x02, 0x03,
            0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1a, 0xa4, 0xcc, 0x75, 0x3c, 0xec, 0xed, 0xa9, 0xf7, 0x24, 0x3f, 0x72,
            0x64, 0xb1, 0x67, 0x97, 0x0e, 0x53, 0x35, 0xc0, 0x8e, 0x13, 0x6d, 0xf7,
            0xe8, 0xb5, 0xe9, 0x00, 0x72, 0x50,
        ];
        assert_eq!(open(vector, "vector password").unwrap().as_slice(), b"vector payload");
    }

    #[test]
    fn rejects_empty_password_and_oversized_data() {
        assert!(seal(b"", "").is_err());
        assert!(seal(&vec![0; MAX_PLAINTEXT + 1], "test").is_err());
        assert!(open(&vec![0; HEADER_LEN + MAX_PLAINTEXT + TAG_LEN + 1], "test").is_err());
    }
}

//! Authenticated encryption primitive for the single-file application vault.
//!
//! This module only encodes bytes; file access, locking, and storage
//! transactions are managed by `container_file`. Callers must not persist
//! plaintext.
//!
//! A container is `magic | salt | nonce | ciphertext`. The vault is
//! intentionally portable: every build writes and opens the same `SSHBDAT1`
//! format, keyed only by the password and a random salt, so a copy of
//! `sshboss.dat` opens on any build with the same password. There is no
//! device-bound variant: portability is a property of the vault itself, not a
//! fallback for platforms without a hardware keystore.

use sshboss_crypto::kdf_aead::{aes256gcm_open, aes256gcm_seal, argon2id_key_32};
use zeroize::Zeroizing;

use crate::PlatformError;

const MAGIC: &[u8; 8] = b"SSHBDAT1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Magic and salt, which every container starts with.
const PLAIN_PREFIX_LEN: usize = MAGIC.len() + SALT_LEN;
/// Maximum unencrypted payload size. Check before allocation and KDF work.
pub const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
/// The largest encoded container, for bounded reads.
pub(crate) const MAX_ENVELOPE: usize = PLAIN_PREFIX_LEN + NONCE_LEN + MAX_PLAINTEXT + TAG_LEN;

fn error(message: &str) -> PlatformError {
    PlatformError::SecretVault(message.to_string())
}

fn fill_random(bytes: &mut [u8]) -> Result<(), PlatformError> {
    sshboss_crypto::random::fill_secure(bytes).map_err(|e| error(&e.to_string()))
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
    if !(6..=1024).contains(&password.encode_utf16().count()) {
        return Err(error("Application vault password must be 6 to 1024 UTF-16 units"));
    }
    argon2id_key_32(password.as_bytes(), salt, b"").map_err(|_| error("Could not derive application vault key"))
}

/// Encrypt a payload with a fresh salt and nonce. Everything before the
/// ciphertext is authenticated.
pub(crate) fn seal(plaintext: &[u8], password: &str) -> Result<Vec<u8>, PlatformError> {
    crate::password_policy::validate_new_password(password).map_err(error)?;
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    let key = derive_key(password, &salt)?;
    UnlockedKey { key, prefix: prefix_of(&salt) }.seal(plaintext)
}

/// Length of everything before the nonce, after checking format and size.
fn prefix_len(bytes: &[u8]) -> Result<usize, PlatformError> {
    let invalid = || error("Invalid application vault format or size");
    if !bytes.starts_with(MAGIC) {
        return Err(invalid());
    }
    let overhead = PLAIN_PREFIX_LEN + NONCE_LEN + TAG_LEN;
    if bytes.len() < overhead || bytes.len() > overhead + MAX_PLAINTEXT {
        return Err(invalid());
    }
    Ok(PLAIN_PREFIX_LEN)
}

fn prefix_of(salt: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(PLAIN_PREFIX_LEN);
    prefix.extend_from_slice(MAGIC);
    prefix.extend_from_slice(salt);
    prefix
}

/// Key material retained only while the container is unlocked. The password is
/// never stored. Each save uses a new random nonce under this derived key.
pub(crate) struct UnlockedKey {
    /// Everything before the nonce. It identifies the derivation, so a file
    /// with another one was not written by this session.
    prefix: Vec<u8>,
    key: Zeroizing<[u8; 32]>,
}

impl UnlockedKey {
    pub(crate) fn open(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let nonce_start = prefix_len(bytes)?;
        if bytes[..nonce_start] != self.prefix[..] {
            return Err(error("Application vault changed while unlocked"));
        }
        let (header, ciphertext) = bytes.split_at(nonce_start + NONCE_LEN);
        let nonce: &[u8; NONCE_LEN] = (&header[nonce_start..])
            .try_into()
            .expect("AES-GCM nonce length");
        aes256gcm_open(&self.key, nonce, ciphertext, header)
            .map_err(|_| error("Incorrect application vault password or damaged vault"))
    }

    pub(crate) fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        if plaintext.len() > MAX_PLAINTEXT { return Err(error("Application vault exceeds size limit")); }
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let mut output = self.prefix.clone();
        output.extend_from_slice(&nonce);
        let ciphertext = aes256gcm_seal(&self.key, &nonce, plaintext, &output)
            .map_err(|_| error("Could not encrypt application vault"))?;
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }
}

pub(crate) fn unlock(bytes: &[u8], password: &str) -> Result<(UnlockedKey, Zeroizing<Vec<u8>>), PlatformError> {
    let prefix = &bytes[..prefix_len(bytes)?];
    let key = UnlockedKey { key: derive_key(password, &prefix[MAGIC.len()..PLAIN_PREFIX_LEN])?, prefix: prefix.to_vec() };
    let plaintext = key.open(bytes)?;
    Ok((key, plaintext))
}

/// Open an authenticated envelope. Corrupt or unsupported data is never treated as empty.
pub(crate) fn open(bytes: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    unlock(bytes, password).map(|(_, plaintext)| plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN_HEADER_LEN: usize = PLAIN_PREFIX_LEN + NONCE_LEN;

    #[test]
    fn round_trip_randomizes_and_rejects_wrong_password_or_damage() {
        let message = b"private application data";
        let first = seal(message, "a strong test password").unwrap();
        let second = seal(message, "a strong test password").unwrap();
        assert_ne!(first, second);
        assert_eq!(&*open(&first, "a strong test password").unwrap(), message);
        assert!(open(&first, "wrong password").is_err());
        for index in [0, 8, PLAIN_HEADER_LEN - 1, PLAIN_HEADER_LEN, first.len() - 1] {
            let mut damaged = first.clone();
            damaged[index] ^= 1;
            assert!(open(&damaged, "a strong test password").is_err());
        }
        assert!(open(&first[..PLAIN_HEADER_LEN], "a strong test password").is_err());
    }

    #[test]
    fn a_password_below_the_floor_cannot_seal() {
        assert!(seal(b"secret", "1234567").is_err());
        assert!(seal(b"secret", "😀😀😀😀").is_err());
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
        assert!(open(&vec![0; PLAIN_HEADER_LEN + MAX_PLAINTEXT + TAG_LEN + 1], "test").is_err());
    }

    /// The vault is portable: a container sealed here opens with the same
    /// password from any build, because there is no device-bound secret to
    /// supply. This is the property that lets a copy of `sshboss.dat` move
    /// between builds and platforms.
    #[test]
    fn a_vault_is_portable_and_opens_with_only_its_password() {
        let sealed = seal(b"private", "a strong test password").unwrap();
        assert!(sealed.starts_with(MAGIC));
        // No keystore, no device, no second factor: the password alone opens it.
        assert_eq!(&*open(&sealed, "a strong test password").unwrap(), b"private");
        assert!(open(&sealed, "wrong password").is_err());
        // Magic, salt, nonce, ciphertext. Every byte of the header is
        // authenticated, and the salt is fresh each time.
        for index in [0, 8, PLAIN_HEADER_LEN - 1, PLAIN_HEADER_LEN, sealed.len() - 1] {
            let mut damaged = sealed.clone();
            damaged[index] ^= 1;
            assert!(open(&damaged, "a strong test password").is_err(), "byte {index}");
        }
        for length in [8, PLAIN_HEADER_LEN] {
            assert!(open(&sealed[..length], "a strong test password").is_err());
        }
    }
}

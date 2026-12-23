//! Authenticated encryption primitive for the single-file application vault.
//!
//! This module only encodes bytes; file access, locking, and storage
//! transactions are managed by `container_file`. Callers must not persist
//! plaintext.
//!
//! A container is `magic | salt | nonce | ciphertext`. On a device with a
//! hardware keystore it is also bound to that device: a random secret, wrapped
//! by the keystore, sits between the salt and the nonce and is an input of the
//! key derivation. A copy of a bound container cannot be attacked by guessing
//! its password anywhere else.

use rand::TryRng;
use sshboss_crypto::kdf_aead::{aes256gcm_open, aes256gcm_seal, argon2id_key_32};
use zeroize::Zeroizing;

use crate::android::KeystoreBridge;
use crate::PlatformError;

const MAGIC: &[u8; 8] = b"SSHBDAT1";
const BOUND_MAGIC: &[u8; 8] = b"SSHBDEV1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const DEVICE_SECRET_LEN: usize = 32;
/// Magic and salt, which every container starts with.
const PLAIN_PREFIX_LEN: usize = MAGIC.len() + SALT_LEN;
/// A bound container continues with the wrapped secret's length.
const BOUND_PREFIX_LEN: usize = PLAIN_PREFIX_LEN + 2;
const MAX_WRAPPED_SECRET: usize = 1024;
/// Maximum unencrypted payload size. Check before allocation and KDF work.
pub const MAX_PLAINTEXT: usize = 16 * 1024 * 1024;
/// The largest encoded container, for bounded reads.
pub(crate) const MAX_ENVELOPE: usize =
    BOUND_PREFIX_LEN + MAX_WRAPPED_SECRET + NONCE_LEN + MAX_PLAINTEXT + TAG_LEN;

/// The keystore a container is bound to, on platforms that have one.
pub(crate) type Device<'a> = Option<&'a dyn KeystoreBridge>;

fn error(message: &str) -> PlatformError {
    PlatformError::SecretVault(message.to_string())
}

fn fill_random(bytes: &mut [u8]) -> Result<(), PlatformError> {
    rand::rngs::SysRng
        .try_fill_bytes(bytes)
        .map_err(|e| error(&format!("Secure randomness unavailable: {e}")))
}

fn derive_key(password: &str, salt: &[u8], device_secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
    if !(6..=1024).contains(&password.encode_utf16().count()) {
        return Err(error("Application vault password must be 6 to 1024 UTF-16 units"));
    }
    argon2id_key_32(password.as_bytes(), salt, device_secret)
        .map_err(|_| error("Could not derive application vault key"))
}

/// Encrypt a payload with a fresh salt, nonce and, when bound, device secret.
/// Everything before the ciphertext is authenticated.
pub(crate) fn seal(plaintext: &[u8], password: &str, device: Device<'_>) -> Result<Vec<u8>, PlatformError> {
    crate::password_policy::validate_new_password(password).map_err(error)?;
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    let mut secret = Zeroizing::new(Vec::new());
    let mut prefix = Vec::new();
    match device {
        None => {
            prefix.extend_from_slice(MAGIC);
            prefix.extend_from_slice(&salt);
        }
        Some(keystore) => {
            secret.resize(DEVICE_SECRET_LEN, 0);
            fill_random(&mut secret)?;
            let wrapped = keystore.wrap_key(&secret)?;
            let length = u16::try_from(wrapped.len()).ok()
                .filter(|length| (1..=MAX_WRAPPED_SECRET).contains(&usize::from(*length)))
                .ok_or_else(|| error("The device keystore returned an invalid key"))?;
            prefix.extend_from_slice(BOUND_MAGIC);
            prefix.extend_from_slice(&salt);
            prefix.extend_from_slice(&length.to_be_bytes());
            prefix.extend_from_slice(&wrapped);
        }
    }
    UnlockedKey { key: derive_key(password, &salt, &secret)?, prefix }.seal(plaintext)
}

/// Length of everything before the nonce, after checking format and size.
fn prefix_len(bytes: &[u8]) -> Result<usize, PlatformError> {
    let invalid = || error("Invalid application vault format or size");
    let length = if bytes.starts_with(MAGIC) {
        PLAIN_PREFIX_LEN
    } else if bytes.starts_with(BOUND_MAGIC) {
        let size: [u8; 2] = bytes.get(PLAIN_PREFIX_LEN..BOUND_PREFIX_LEN).and_then(|size| size.try_into().ok()).ok_or_else(invalid)?;
        let wrapped = usize::from(u16::from_be_bytes(size));
        if !(1..=MAX_WRAPPED_SECRET).contains(&wrapped) { return Err(invalid()); }
        BOUND_PREFIX_LEN + wrapped
    } else {
        return Err(invalid());
    };
    let overhead = length + NONCE_LEN + TAG_LEN;
    if bytes.len() < overhead || bytes.len() > overhead + MAX_PLAINTEXT { return Err(invalid()); }
    Ok(length)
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

pub(crate) fn unlock(bytes: &[u8], password: &str, device: Device<'_>) -> Result<(UnlockedKey, Zeroizing<Vec<u8>>), PlatformError> {
    let prefix = &bytes[..prefix_len(bytes)?];
    let secret = match (prefix.starts_with(BOUND_MAGIC), device) {
        (false, None) => Zeroizing::new(Vec::new()),
        (true, Some(keystore)) => keystore.unwrap_key(&prefix[BOUND_PREFIX_LEN..])?,
        (true, None) => return Err(error("This vault is bound to the device that created it. Restore a backup here instead.")),
        (false, Some(_)) => return Err(error("This vault is not bound to this device. Restore a backup here instead.")),
    };
    let key = UnlockedKey { key: derive_key(password, &prefix[MAGIC.len()..PLAIN_PREFIX_LEN], &secret)?, prefix: prefix.to_vec() };
    let plaintext = key.open(bytes)?;
    Ok((key, plaintext))
}

/// Open an authenticated envelope. Corrupt or unsupported data is never treated as empty.
pub(crate) fn open(bytes: &[u8], password: &str, device: Device<'_>) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    unlock(bytes, password, device).map(|(_, plaintext)| plaintext)
}

/// A keystore whose key never leaves "the device": `0` in tests is one phone,
/// `1` another.
#[cfg(test)]
pub(crate) struct TestKeystore(pub u8);

#[cfg(test)]
impl KeystoreBridge for TestKeystore {
    fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let sealed = aes256gcm_seal(&[self.0; 32], &[7; NONCE_LEN], plaintext, b"device");
        sealed.map_err(error)
    }
    fn unwrap_key(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        aes256gcm_open(&[self.0; 32], &[7; NONCE_LEN], wrapped, b"device").map_err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN_HEADER_LEN: usize = PLAIN_PREFIX_LEN + NONCE_LEN;

    #[test]
    fn round_trip_randomizes_and_rejects_wrong_password_or_damage() {
        let message = b"private application data";
        let first = seal(message, "a strong test password", None).unwrap();
        let second = seal(message, "a strong test password", None).unwrap();
        assert_ne!(first, second);
        assert_eq!(&*open(&first, "a strong test password", None).unwrap(), message);
        assert!(open(&first, "wrong password", None).is_err());
        for index in [0, 8, PLAIN_HEADER_LEN - 1, PLAIN_HEADER_LEN, first.len() - 1] {
            let mut damaged = first.clone();
            damaged[index] ^= 1;
            assert!(open(&damaged, "a strong test password", None).is_err());
        }
        assert!(open(&first[..PLAIN_HEADER_LEN], "a strong test password", None).is_err());
    }

    #[test]
    fn a_password_below_the_floor_cannot_seal() {
        assert!(seal(b"secret", "1234567", None).is_err());
        assert!(seal(b"secret", "😀😀😀😀", None).is_err());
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
        assert_eq!(open(vector, "vector password", None).unwrap().as_slice(), b"vector payload");
    }

    #[test]
    fn rejects_empty_password_and_oversized_data() {
        assert!(seal(b"", "", None).is_err());
        assert!(seal(&vec![0; MAX_PLAINTEXT + 1], "test", None).is_err());
        assert!(open(&vec![0; PLAIN_HEADER_LEN + MAX_PLAINTEXT + TAG_LEN + 1], "test", None).is_err());
    }

    #[test]
    fn a_bound_container_opens_only_with_its_own_keystore_and_password() {
        let (here, elsewhere) = (TestKeystore(0), TestKeystore(1));
        let sealed = seal(b"private", "a strong test password", Some(&here)).unwrap();
        assert!(sealed.starts_with(BOUND_MAGIC));
        assert_eq!(&*open(&sealed, "a strong test password", Some(&here)).unwrap(), b"private");
        assert!(open(&sealed, "wrong password", Some(&here)).is_err());
        assert!(open(&sealed, "a strong test password", Some(&elsewhere)).is_err());
        assert!(open(&sealed, "a strong test password", None).is_err());
        // A device never accepts a vault that a copy could be attacked through.
        let plain = seal(b"private", "a strong test password", None).unwrap();
        assert!(open(&plain, "a strong test password", Some(&here)).is_err());
        // Magic, salt, wrapped length, wrapped secret, nonce, ciphertext.
        let wrapped = usize::from(u16::from_be_bytes([sealed[24], sealed[25]]));
        for index in [0, 8, 24, 25, 26, 25 + wrapped, 26 + wrapped, sealed.len() - 1] {
            let mut damaged = sealed.clone();
            damaged[index] ^= 1;
            assert!(open(&damaged, "a strong test password", Some(&here)).is_err(), "byte {index}");
        }
        for length in [8, 24, 26, 26 + wrapped] {
            assert!(open(&sealed[..length], "a strong test password", Some(&here)).is_err());
        }
    }

    #[test]
    fn a_bound_container_keeps_its_secret_across_saves() {
        let keystore = TestKeystore(0);
        let first = seal(b"first", "a strong test password", Some(&keystore)).unwrap();
        let (key, _) = unlock(&first, "a strong test password", Some(&keystore)).unwrap();
        let second = key.seal(b"second").unwrap();
        let prefix = prefix_len(&first).unwrap();
        assert_eq!(first[..prefix], second[..prefix]);
        assert_eq!(&*open(&second, "a strong test password", Some(&keystore)).unwrap(), b"second");
    }

    #[test]
    fn opens_an_independent_bound_vector() {
        // Generated with argon2-cffi and cryptography, not the Rust implementation.
        struct Fixed;
        impl KeystoreBridge for Fixed {
            fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
                Ok(plaintext.iter().map(|byte| byte ^ 0x5a).collect())
            }
            fn unwrap_key(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
                self.wrap_key(wrapped).map(Zeroizing::new)
            }
        }
        let mut vector = b"SSHBDEV1".to_vec();
        vector.extend(0u8..16);
        vector.extend([0, 32]);
        vector.extend([0x42 ^ 0x5a; 32]);
        vector.extend(16u8..28);
        vector.extend([
            0x01, 0x29, 0x78, 0xd6, 0x33, 0x78, 0x26, 0xb6, 0x03, 0x0f, 0x21, 0xc2,
            0x4b, 0x44, 0xe8, 0xd6, 0x47, 0x92, 0xd3, 0x65, 0x25, 0xb0, 0xbf, 0x81,
            0xe0, 0x60, 0xd4, 0x90, 0xf8, 0x82,
        ]);
        assert_eq!(open(&vector, "vector password", Some(&Fixed)).unwrap().as_slice(), b"vector payload");
    }
}

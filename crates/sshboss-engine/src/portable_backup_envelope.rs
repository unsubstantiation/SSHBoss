//! Common encrypted backup envelope, independent of the backup contents or
//! platform. The encrypted payload is validated by the relevant reader.
//!
//! Header: the exporting build's 19-byte ASCII name (`sshboss-YY-MM-DD-HH`),
//! a 16-byte salt and a 12-byte nonce. The complete header is authenticated.
//! The build name is informational: readers do not compare it with their own.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use argon2::{Algorithm, Argon2, Params, Version};
use rand::TryRng;
use zeroize::Zeroizing;

pub const BUILD_NAME_LEN: usize = 19;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const HEADER_LEN: usize = BUILD_NAME_LEN + SALT_LEN + NONCE_LEN;
pub const TAG_LEN: usize = 16;

fn valid_build_name(name: &[u8]) -> bool {
    name.len() == BUILD_NAME_LEN && name.starts_with(b"sshboss-")
        && name[8..].iter().enumerate().all(|(index, byte)| {
            if matches!(index, 2 | 5 | 8) { *byte == b'-' } else { byte.is_ascii_digit() }
        })
}

/// Recognize a syntactically valid encrypted-envelope header without decrypting.
pub fn has_header(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_LEN + TAG_LEN && valid_build_name(&bytes[..BUILD_NAME_LEN])
}

fn key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    sshboss_platform::password_policy::validate_new_password(password).map_err(str::to_string)?;
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon.hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| "Cannot derive backup key".to_string())?;
    Ok(key)
}

/// Encrypt a payload with fresh randomness and the exporting build name.
pub fn seal(plaintext: &[u8], password: &str, max_plaintext: usize) -> Result<Vec<u8>, String> {
    seal_with_build_name(plaintext, password, max_plaintext, env!("SSHBOSS_BUILD_NAME"))
}

fn seal_with_build_name(plaintext: &[u8], password: &str, max_plaintext: usize, build_name: &str) -> Result<Vec<u8>, String> {
    sshboss_platform::password_policy::validate_new_password(password).map_err(str::to_string)?;
    if plaintext.len() > max_plaintext { return Err("Backup exceeds size limit".into()); }
    if !valid_build_name(build_name.as_bytes()) { return Err("Invalid exporting build name".into()); }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::SysRng.try_fill_bytes(&mut salt).map_err(|e| format!("Secure randomness unavailable: {e}"))?;
    rand::rngs::SysRng.try_fill_bytes(&mut nonce).map_err(|e| format!("Secure randomness unavailable: {e}"))?;
    let key = key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| "Invalid backup key")?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(build_name.as_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let ciphertext = cipher.encrypt(nonce.as_slice().try_into().expect("nonce length"),
        Payload { msg: plaintext, aad: &header }).map_err(|_| "Could not encrypt backup".to_string())?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Decrypt and authenticate a backup. The build name is validated for syntax,
/// not equality with this build; compatible backups work across app versions.
pub fn open(bytes: &[u8], password: &str, max_plaintext: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let max_total = max_plaintext.checked_add(HEADER_LEN + TAG_LEN).ok_or("Invalid backup size limit")?;
    if bytes.len() < HEADER_LEN + TAG_LEN || bytes.len() > max_total || !valid_build_name(&bytes[..BUILD_NAME_LEN]) {
        return Err("Not a valid encrypted SSHBoss backup.".into());
    }
    let salt = &bytes[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN];
    let nonce = &bytes[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN];
    let key = key(password, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| "Invalid backup key")?;
    let decrypted = cipher.decrypt(nonce.try_into().expect("nonce length"),
        Payload { msg: &bytes[HEADER_LEN..], aad: &bytes[..HEADER_LEN] })
        .map_err(|_| "Wrong backup password or corrupted backup".to_string())?;
    Ok(Zeroizing::new(decrypted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_informational_and_header_is_authenticated() {
        let bytes = seal_with_build_name(b"secret payload", "test password", 1024, "sshboss-20-01-02-03").unwrap();
        assert_eq!(open(&bytes, "test password", 1024).unwrap().as_slice(), b"secret payload");
        let other = seal_with_build_name(b"secret payload", "test password", 1024, "sshboss-99-12-31-23").unwrap();
        assert_eq!(open(&other, "test password", 1024).unwrap().as_slice(), b"secret payload");
        assert_ne!(&bytes[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN], &other[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN]);
        assert_ne!(&bytes[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN], &other[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN]);
        for index in [8, BUILD_NAME_LEN, BUILD_NAME_LEN + SALT_LEN, HEADER_LEN, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            assert!(open(&changed, "test password", 1024).is_err(), "byte {index}");
        }
        assert!(open(&bytes, "wrong password", 1024).is_err());
        assert!(open(&bytes, "short", 1024).is_err());
        assert!(open(&bytes, "test password", 1).is_err());
        assert!(open(b"[{\"type\":\"PASSWORD\"}]", "test password", 1024).is_err());
    }
}

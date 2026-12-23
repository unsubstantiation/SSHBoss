//! Small device-local files sealed with the vault's own key, such as upload
//! recovery records. They hold nothing once the vault that owns the key is gone.

use rand::TryRng;
use sshboss_crypto::kdf_aead::{aes256gcm_open, aes256gcm_seal};
use zeroize::Zeroizing;

use crate::PlatformError;

const MAGIC: &[u8; 8] = b"SSHBBLB1";
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = MAGIC.len() + NONCE_LEN;
const TAG_LEN: usize = 16;

fn error(message: &str) -> PlatformError { PlatformError::SecretVault(message.to_string()) }

pub fn seal(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, PlatformError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| error(&format!("Secure randomness unavailable: {e}")))?;
    let ciphertext = aes256gcm_seal(key, &nonce, plaintext, MAGIC)
        .map_err(|_| error("Could not encrypt local vault data"))?;
    let mut output = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

pub fn open(encrypted: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    if encrypted.len() < HEADER_LEN + TAG_LEN || !encrypted.starts_with(MAGIC) {
        return Err(error("Invalid encrypted local vault data"));
    }
    let nonce: &[u8; NONCE_LEN] = (&encrypted[MAGIC.len()..HEADER_LEN])
        .try_into()
        .expect("AES-GCM nonce length");
    aes256gcm_open(key, nonce, &encrypted[HEADER_LEN..], MAGIC)
        .map_err(|_| error("Could not decrypt local vault data"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_hides_the_text_and_refuses_damage_or_another_key() {
        let sealed = seal(b"private key material", &[1; 32]).unwrap();
        assert!(!sealed.windows(11).any(|window| window == b"private key"));
        assert_eq!(open(&sealed, &[1; 32]).unwrap().as_slice(), b"private key material");
        assert!(open(&sealed, &[2; 32]).is_err());
        assert!(open(&sealed[..HEADER_LEN], &[1; 32]).is_err());
        for index in [0, MAGIC.len(), HEADER_LEN, sealed.len() - 1] {
            let mut damaged = sealed.clone();
            damaged[index] ^= 1;
            assert!(open(&damaged, &[1; 32]).is_err());
        }
    }
}

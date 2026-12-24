//! Random bytes and the lowercase-hex names built from them.

use rand::{Rng, TryRng};
use thiserror::Error;

use crate::digests::hex_encode;

/// The operating system could not supply random bytes. Callers must stop
/// rather than continue with partially initialized key material.
#[derive(Debug, Error)]
#[error("Secure randomness unavailable: {0}")]
pub struct RandomnessUnavailable(String);

/// Fills `bytes` from the operating system's random source.
pub fn fill_secure(bytes: &mut [u8]) -> Result<(), RandomnessUnavailable> {
    rand::rngs::SysRng
        .try_fill_bytes(bytes)
        .map_err(|error| RandomnessUnavailable(error.to_string()))
}

/// `byte_count` random bytes from the operating system as lowercase hex, for
/// identifiers and passwords that must not be guessable.
pub fn secure_hex(byte_count: usize) -> Result<String, RandomnessUnavailable> {
    let mut bytes = vec![0u8; byte_count];
    fill_secure(&mut bytes)?;
    Ok(hex_encode(&bytes))
}

/// `byte_count` random bytes as lowercase hex, for temporary names that only
/// have to be unique.
pub fn unique_hex(byte_count: usize) -> String {
    let mut bytes = vec![0u8; byte_count];
    rand::rng().fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_have_the_requested_length_and_do_not_repeat() {
        let secure = secure_hex(16).unwrap();
        let unique = unique_hex(4);
        assert!(crate::digests::is_lower_hex(&secure, 32), "{secure}");
        assert!(crate::digests::is_lower_hex(&unique, 8), "{unique}");
        assert_ne!(secure, secure_hex(16).unwrap());
        assert_ne!(unique_hex(16), unique_hex(16));
    }
}

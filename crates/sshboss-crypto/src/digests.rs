//! Portable digest and checksum helpers (`SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, `MD5`, `CRC32`)
//! plus the lowercase hex codec.

use crc32fast::Hasher as Crc32Hasher;
use md5::{Digest as _, Md5};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

/// HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HMAC-SHA256 for keyed fingerprints. Callers must use a distinct domain
/// prefix in `data` when the same key is used for other purposes.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, &[data]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha1,
    Md5,
    Crc32,
}

impl DigestAlgorithm {
    /// Parses SSHBoss / SFTP `check-file-name` algorithm identifiers.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha-256" | "sha256" => Some(Self::Sha256),
            "sha-384" | "sha384" => Some(Self::Sha384),
            "sha-512" | "sha512" => Some(Self::Sha512),
            "sha-1" | "sha1" => Some(Self::Sha1),
            "md5" => Some(Self::Md5),
            "crc32" => Some(Self::Crc32),
            _ => None,
        }
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
            Self::Sha1 => "sha-1",
            Self::Md5 => "md5",
            Self::Crc32 => "crc32",
        }
    }
}

pub enum StreamingHasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha1(Sha1),
    Md5(Md5),
    Crc32(Crc32Hasher),
}

impl StreamingHasher {
    pub fn new(algorithm: DigestAlgorithm) -> Self {
        match algorithm {
            DigestAlgorithm::Sha256 => Self::Sha256(Sha256::new()),
            DigestAlgorithm::Sha384 => Self::Sha384(Sha384::new()),
            DigestAlgorithm::Sha512 => Self::Sha512(Sha512::new()),
            DigestAlgorithm::Sha1 => Self::Sha1(Sha1::new()),
            DigestAlgorithm::Md5 => Self::Md5(Md5::new()),
            DigestAlgorithm::Crc32 => Self::Crc32(Crc32Hasher::new()),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(chunk),
            Self::Sha384(h) => h.update(chunk),
            Self::Sha512(h) => h.update(chunk),
            Self::Sha1(h) => h.update(chunk),
            Self::Md5(h) => h.update(chunk),
            Self::Crc32(h) => h.update(chunk),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Md5(h) => h.finalize().to_vec(),
            Self::Crc32(h) => h.finalize().to_be_bytes().to_vec(),
        }
    }

    pub fn finalize_hex(self) -> String {
        hex_encode(&self.finalize())
    }
}

pub fn compute_digest(algorithm: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    let mut hasher = StreamingHasher::new(algorithm);
    hasher.update(data);
    hasher.finalize()
}

/// The lowercase hex digest of everything `source` holds.
pub fn digest_reader_hex(
    algorithm: DigestAlgorithm,
    mut source: impl std::io::Read,
) -> std::io::Result<String> {
    let mut hasher = StreamingHasher::new(algorithm);
    let mut buf = [0u8; 64 * 1024];
    loop {
        match source.read(&mut buf)? {
            0 => return Ok(hasher.finalize_hex()),
            n => hasher.update(&buf[..n]),
        }
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Whether `text` is exactly `len` lowercase hex digits, as `hex_encode` writes them.
pub fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        assert_eq!(hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }

    #[test]
    fn standard_abc_vectors_match_published_digests() {
        let hex = |algorithm, data: &[u8]| hex_encode(&compute_digest(algorithm, data));
        let msg = b"abc";
        assert_eq!(
            sha256_hex(msg),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(DigestAlgorithm::Sha384, msg),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(DigestAlgorithm::Sha512, msg),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(hex(DigestAlgorithm::Sha256, msg), sha256_hex(msg));
        assert_eq!(hex(DigestAlgorithm::Sha1, msg), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(DigestAlgorithm::Md5, msg), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(DigestAlgorithm::Crc32, b"123456789"), "cbf43926");
    }

    #[test]
    fn streaming_hasher_matches_oneshot() {
        for alg in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Md5,
            DigestAlgorithm::Crc32,
        ] {
            let mut stream = StreamingHasher::new(alg);
            stream.update(b"hello ");
            stream.update(b"world");
            let streamed = stream.finalize_hex();
            let parsed = DigestAlgorithm::parse(alg.canonical_name()).unwrap();
            assert_eq!(streamed, hex_encode(&compute_digest(parsed, b"hello world")));
            assert_eq!(streamed, digest_reader_hex(alg, &b"hello world"[..]).unwrap());
        }
    }
}

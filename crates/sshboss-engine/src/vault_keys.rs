/// Vault key and TLS material identifiers are exactly 16 bytes encoded as hex.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    #[test]
    fn valid_ids_are_exactly_hex() {
        assert!(super::valid_id("abcdef0123456789ABCDEF0123456789"));
        for id in ["", "123", "0123456789abcdef0123456789abcdeg", "0123456789abcdef0123456789abcd/0"] {
            assert!(!super::valid_id(id));
        }
    }
}

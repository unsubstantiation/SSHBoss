//! Small byte-oriented encoders shared by URL, userinfo, and SigV4 code.
//!
//! The unreserved set and uppercase hexadecimal escapes are RFC 3986 rules.
//! Callers that need a different web contract (for example ECMAScript
//! `encodeURIComponent`) deliberately keep their own encoder.

/// Percent-encodes UTF-8 bytes using RFC 3986 unreserved bytes. When
/// `keep_slash` is true, `/` is preserved for path-style signatures.
pub fn rfc3986_encode(value: &str, keep_slash: bool) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && byte == b'/')
        {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(DIGITS[(byte >> 4) as usize] as char);
            out.push(DIGITS[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_rfc3986_unreserved_bytes_and_optional_slashes() {
        assert_eq!(rfc3986_encode("a b/é?", false), "a%20b%2F%C3%A9%3F");
        assert_eq!(rfc3986_encode("a b/é?", true), "a%20b/%C3%A9%3F");
        assert_eq!(rfc3986_encode("AZaz09-._~", false), "AZaz09-._~");
    }
}

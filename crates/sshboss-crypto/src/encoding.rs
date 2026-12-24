//! The workspace's percent-encoder and its two percent-decoders, shared by URL,
//! userinfo, WebDAV, SAF and SigV4 code.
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

fn escaped_byte(rest: &[u8]) -> Option<u8> {
    let &[b'%', high, low, ..] = rest else { return None };
    let digit = |byte: u8| (byte as char).to_digit(16);
    Some(((digit(high)? << 4) | digit(low)?) as u8)
}

/// Decodes `%XX` escapes in place, leaving bytes that are not a complete escape
/// untouched, so a malformed escape cannot behave differently per caller.
pub fn percent_decode(input: &str) -> String {
    let mut rest = input.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some(&first) = rest.first() {
        let (byte, taken) = escaped_byte(rest).map_or((first, 1), |byte| (byte, 3));
        out.push(byte);
        rest = &rest[taken..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes `%XX` escapes, or returns `None` when one is truncated or not
/// hexadecimal.
pub fn percent_decode_strict(input: &str) -> Option<Vec<u8>> {
    let mut rest = input.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some(&first) = rest.first() {
        let (byte, taken) = if first == b'%' { (escaped_byte(rest)?, 3) } else { (first, 1) };
        out.push(byte);
        rest = &rest[taken..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoders_agree_on_valid_escapes_and_differ_on_malformed_ones() {
        assert_eq!(percent_decode("a%20b%2f%C3%A9"), "a b/é");
        assert_eq!(percent_decode_strict("a%20b%2f%C3%A9").unwrap(), "a b/é".as_bytes());
        for malformed in ["100%", "%4", "%zz", "%+1", "é%"] {
            assert_eq!(percent_decode(malformed), malformed);
            assert_eq!(percent_decode_strict(malformed), None, "{malformed}");
        }
    }

    #[test]
    fn encodes_rfc3986_unreserved_bytes_and_optional_slashes() {
        assert_eq!(rfc3986_encode("a b/é?", false), "a%20b%2F%C3%A9%3F");
        assert_eq!(rfc3986_encode("a b/é?", true), "a%20b/%C3%A9%3F");
        assert_eq!(rfc3986_encode("AZaz09-._~", false), "AZaz09-._~");
    }
}

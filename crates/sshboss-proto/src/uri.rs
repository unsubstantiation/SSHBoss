//! Byte-wise URI encoding shared by protocols that sign or construct paths.

/// Percent-encodes a single UTF-8 URI component using RFC 3986 unreserved bytes.
pub(crate) fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Encodes a slash-delimited URI path, preserving separators and one root slash.
pub(crate) fn encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    out.push('/');
    for (index, segment) in path.trim_start_matches('/').split('/').enumerate() {
        if index > 0 {
            out.push('/');
        }
        out.push_str(&encode_component(segment));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_utf8_bytewise_and_preserves_only_path_separators() {
        assert_eq!(encode_component("a b/é?"), "a%20b%2F%C3%A9%3F");
        assert_eq!(encode_path("/bucket/a b/é?"), "/bucket/a%20b/%C3%A9%3F");
        assert_eq!(encode_path("///"), "/");
        assert_eq!(encode_path(""), "/");
    }
}

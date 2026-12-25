//! Byte-wise URI encoding shared by protocols that sign or construct paths.

/// The last path segment of a remote path: everything after the final `/`,
/// ignoring trailing slashes; `"/"` for the root or an empty path. Every
/// protocol that rewrites a server-supplied entry name to the requested
/// path uses this.
pub(crate) fn remote_leaf(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
}

/// Percent-encodes a single UTF-8 URI component using RFC 3986 unreserved bytes.
pub(crate) fn encode_component(value: &str) -> String {
    sshboss_crypto::encoding::rfc3986_encode(value, false)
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

    #[test]
    fn remote_leaf_is_the_last_segment_ignoring_trailing_slashes() {
        assert_eq!(remote_leaf("/a/b/c"), "c");
        assert_eq!(remote_leaf("/a/b/c/"), "c");
        assert_eq!(remote_leaf("c"), "c");
        assert_eq!(remote_leaf("/"), "/");
        assert_eq!(remote_leaf(""), "/");
    }
}

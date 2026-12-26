//! RFC 4462 GSSAPI-authenticated key exchange (client side) naming.
//!
//! Algorithm names are `gss-<base>-<mech>` where `<mech>` is the Base64
//! encoding of the MD5 hash of the DER encoding of the GSSAPI mechanism
//! OID (RFC 4462 Sections 2.3-2.5). The exchange itself is the generic
//! exchange of RFC 4462 Section 2.1 run over one of the ordinary
//! Diffie-Hellman/ECDH algorithms; the GSSAPI context authenticates the
//! exchange hash with a MIC instead of a host-key signature.

/// Supported GSSAPI bases: `(name prefix, inner algorithm name)`.
/// The inner algorithm is looked up in [`super::KEXES`] like any other
/// negotiated algorithm, so feature gates apply exactly as they do for
/// the plain names. Group-exchange (`gss-gex-*`) is intentionally absent:
/// SSHBoss does not advertise it.
pub(crate) const GSSAPI_BASES: &[(&str, &str)] = &[
    ("gss-curve25519-sha256-", "curve25519-sha256"),
    ("gss-nistp256-sha256-", "ecdh-sha2-nistp256"),
    ("gss-nistp384-sha384-", "ecdh-sha2-nistp384"),
    ("gss-nistp521-sha512-", "ecdh-sha2-nistp521"),
    ("gss-group16-sha512-", "diffie-hellman-group16-sha512"),
    ("gss-group14-sha256-", "diffie-hellman-group14-sha256"),
    ("gss-group14-sha1-", "diffie-hellman-group14-sha1"),
    ("gss-group1-sha1-", "diffie-hellman-group1-sha1"),
];

/// Splits a full GSSAPI kex algorithm name into `(inner algorithm name,
/// mechanism suffix)` if the base is supported and the suffix has the
/// Base64(MD5) shape. The suffix is *not* matched against a mechanism
/// OID here; the configured provider decides which mechanisms it offers
/// via `mechanism_for_suffix` (see [`crate::auth::GssapiKexProvider`]).
pub(crate) fn parse_gssapi_kex_name(name: &str) -> Option<(&'static str, &str)> {
    for &(prefix, inner) in GSSAPI_BASES {
        if let Some(suffix) = name.strip_prefix(prefix) {
            return is_mech_suffix(suffix).then_some((inner, suffix));
        }
    }
    None
}

/// Whether `suffix` has the shape `Base64(MD5(...))`: 24 standard-Base64
/// characters ending in `==` padding (16 bytes of MD5).
fn is_mech_suffix(suffix: &str) -> bool {
    suffix.len() == 24
        && suffix.ends_with("==")
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kerberos_curve25519_name() {
        // KRB5 OID DER 06 09 2a 86 48 86 f7 12 01 02 02 -> MD5 -> Base64.
        let parsed = parse_gssapi_kex_name("gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==");
        assert_eq!(parsed, Some(("curve25519-sha256", "toWM5Slw5Ew8Mqkay+al2g==")));
    }

    #[test]
    fn rejects_unknown_bases_and_bad_suffixes() {
        assert_eq!(parse_gssapi_kex_name("gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g=="), None);
        assert_eq!(parse_gssapi_kex_name("curve25519-sha256"), None);
        assert_eq!(parse_gssapi_kex_name("gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g"), None);
        assert_eq!(parse_gssapi_kex_name("gss-group1-sha1-t"), None);
    }

    #[test]
    fn group1_prefix_does_not_shadow_group14() {
        let parsed = parse_gssapi_kex_name("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==");
        assert_eq!(
            parsed.map(|(inner, _)| inner),
            Some("diffie-hellman-group14-sha256")
        );
    }
}

//! Strict session URL parser, `-rawsettings` validator, SSH host-key stdout/cache
//! policy (`HOSTKEY`, `TUNNELHOSTKEY`, `HOSTKEYSTATE` backed by `<config_dir>/sshhostkeys`),
//! TLS certificate/SPKI-pin loader, Kerberos V5 `dlopen` GSSAPI adapter, and
//! protocol session dialer (`connect_site_spec`, `connect_ssh_for_shell`).

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sshboss_proto::ssh::ObservedServerHostKey;
use sshboss_types::{ProtocolScheme, SessionConfig};

use crate::session_store::StoredSite;

mod connect;
mod raw_settings;

pub use connect::*;
pub use raw_settings::*;

#[cfg(test)]
use std::path::Path;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use connect::{build_proxy_config, build_tls_settings, make_ssh_host_key_callback};
#[cfg(test)]
use raw_settings::host_bypassed_by_proxy;
#[cfg(test)]
use sshboss_proto::RemoteSession;
#[cfg(test)]
use sshboss_proto::proxy::{ProxyConfig, ProxyKind};
#[cfg(test)]
use sshboss_types::TunnelConfig;
#[cfg(test)]
use zeroize::Zeroizing;
#[cfg(test)]
use crate::hostkeys::HostKeyCache;

static EMITTED_WILDCARD_HOSTKEYS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn should_emit_wildcard_hostkey(tag: &str, host: &str, port: u16, fp: &str) -> bool {
    let set = EMITTED_WILDCARD_HOSTKEYS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(format!("{tag}|{host}:{port}|{fp}"))
}

fn cache_pinned_hostkeys_enabled() -> bool {
    match std::env::var("SSHBOSS_CACHE_PINNED_HOSTKEYS") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Checks whether `observed` matches a semicolon-separated list of SSH host key pins,
/// supporting `SHA256:<b64>`, `MD5:<colon-hex>`, 64-char SHA-256 hex, `sha256//<b64>`,
/// `*` wildcard, or `<alg> [bits] <fp|pubkey_base64>`.
pub fn matches_extended_ssh_pin(pin_list: &str, observed: &ObservedServerHostKey) -> bool {
    for raw_item in pin_list.split(';') {
        let pin = raw_item.trim();
        if pin.is_empty() {
            continue;
        }
        if pin == "*" {
            return true;
        }
        let tokens: Vec<&str> = pin.split_whitespace().collect();
        let fp_tok = match tokens.as_slice() {
            [single] => *single,
            [alg, fp] => {
                if !observed.key_type.is_empty() && !alg.eq_ignore_ascii_case(&observed.key_type) {
                    continue;
                }
                *fp
            }
            [alg, _bits, fp, ..] => {
                if !observed.key_type.is_empty() && !alg.eq_ignore_ascii_case(&observed.key_type) {
                    continue;
                }
                *fp
            }
            [] => continue,
        };

        if fp_tok == observed.sha256_fingerprint || fp_tok == observed.pubkey_base64 {
            return true;
        }
        if let Some(rest) = fp_tok
            .strip_prefix("SHA256:")
            .or_else(|| fp_tok.strip_prefix("sha256:"))
            .or_else(|| fp_tok.strip_prefix("SHA256//"))
            .or_else(|| fp_tok.strip_prefix("sha256//"))
        {
            let norm = rest.trim().trim_end_matches('=');
            if observed.sha256_fingerprint == format!("SHA256:{norm}") {
                return true;
            }
        }
        if !observed.md5_fingerprint.is_empty() {
            let norm_md5: String = fp_tok
                .strip_prefix("MD5:")
                .or_else(|| fp_tok.strip_prefix("md5:"))
                .unwrap_or(fp_tok)
                .chars()
                .filter(|&c| c != ':' && c != '-')
                .collect();
            let obs_md5: String = observed
                .md5_fingerprint
                .strip_prefix("MD5:")
                .unwrap_or(&observed.md5_fingerprint)
                .chars()
                .filter(|&c| c != ':' && c != '-')
                .collect();
            if norm_md5.len() == 32
                && norm_md5.bytes().all(|b| b.is_ascii_hexdigit())
                && obs_md5.eq_ignore_ascii_case(&norm_md5)
            {
                return true;
            }
        }
        let hex_candidate: String = fp_tok
            .strip_prefix("SHA256:")
            .or_else(|| fp_tok.strip_prefix("sha256:"))
            .unwrap_or(fp_tok)
            .chars()
            .filter(|&c| c != ':' && c != '-')
            .collect();
        if hex_candidate.len() == 64 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(raw_bytes) = hex_decode(&hex_candidate) {
                let b64_unpadded = BASE64
                    .encode(&raw_bytes)
                    .trim_end_matches('=')
                    .to_string();
                if observed.sha256_fingerprint == format!("SHA256:{b64_unpadded}") {
                    return true;
                }
            }
        }
    }
    false
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).ok_or(())?;
        let lo = (pair[1] as char).to_digit(16).ok_or(())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn looks_like_legacy_cert_fingerprint(pin: &str) -> bool {
    let stripped: String = pin.chars().filter(|&c| c != ':' && c != '-').collect();
    matches!(stripped.len(), 32 | 40 | 64) && stripped.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_spki_pin_list(spec: &str) -> bool {
    let mut any = false;
    for raw in spec.split(';') {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        if item == "*" {
            return false;
        }
        any = true;
        if let Some(rest) = item
            .strip_prefix("sha256//")
            .or_else(|| item.strip_prefix("SHA256//"))
        {
            let rest = rest.trim();
            if rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let mut padded = rest.to_string();
            while !padded.len().is_multiple_of(4) {
                padded.push('=');
            }
            if BASE64.decode(padded.as_bytes()).map(|b| b.len()).ok() == Some(32) {
                continue;
            }
            return false;
        }
        let expanded = sshboss_platform::terminal::expand_tilde(item);
        if std::path::Path::new(&expanded).is_file() {
            continue;
        }
        return false;
    }
    any
}

#[derive(Debug, Clone)]
pub struct ParsedSiteSpec {
    pub session: SessionConfig,
    pub raw_fields: BTreeMap<String, String>,
    pub explicit_port: bool,
    pub preset_name: String,
    pub session_label: String,
    pub explicit_session_name: Option<String>,
    pub passphrase: Option<String>,
    pub timeout_secs: u64,
}

impl Default for ParsedSiteSpec {
    fn default() -> Self {
        Self {
            session: SessionConfig {
                name: String::new(),
                protocol: ProtocolScheme::Sftp,
                host: String::new(),
                port: 22,
                username: String::new(),
                password: None,
                keyfile: None,
                hostkey: String::new(),
                initial_dir: String::new(),
                local_dir: String::new(),
                tunnel: None,
            },
            raw_fields: BTreeMap::new(),
            explicit_port: false,
            preset_name: String::new(),
            session_label: String::new(),
            explicit_session_name: None,
            passphrase: None,
            timeout_secs: 30,
        }
    }
}

fn percent_decode_strict(input: &str, context: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!(
                    "Invalid percent-encoding in URL {context}."
                ));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| format!("Invalid percent-encoding in URL {context}."))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| format!("Invalid percent-encoding in URL {context}."))?;
            let byte = ((hi << 4) | lo) as u8;
            if byte == 0 {
                return Err(format!("NUL byte (%00) is not allowed in URL {context}."));
            }
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| format!("Invalid UTF-8 in URL {context}: {e}"))
}

/// Strictly parses a session URL (`sftp://`, `ssh://`, `scp://`, `ftp://`, `ftps://`, `ftpes://`,
/// `dav://`, `davs://`, `http://`, `https://`, `webdav://`, `webdavs://`, `s3://`).
pub fn parse_site_url(url: &str) -> Result<ParsedSiteSpec, String> {
    if url.contains('?') || url.contains('#') {
        return Err(
            "Session URLs must not contain query ('?') or fragment ('#') components.".to_string(),
        );
    }
    let Some((raw_scheme, after_scheme)) = url.split_once("://") else {
        return Err("Not a session URL (missing '://').".to_string());
    };
    let scheme_lc = raw_scheme.to_ascii_lowercase();
    let mut raw_fields = BTreeMap::new();
    let (protocol, default_port) = match scheme_lc.as_str() {
        "sftp" => (ProtocolScheme::Sftp, 22u16),
        "ssh" => (ProtocolScheme::Ssh, 22u16),
        "scp" => (ProtocolScheme::Scp, 22u16),
        "ftp" => (ProtocolScheme::Ftp, 21u16),
        "ftps" => {
            raw_fields.insert("ftps".to_string(), "1".to_string());
            (ProtocolScheme::Ftps, 990u16)
        }
        "ftpes" => {
            raw_fields.insert("ftps".to_string(), "3".to_string());
            (ProtocolScheme::Ftpes, 21u16)
        }
        "dav" | "http" => (ProtocolScheme::Dav, 80u16),
        "webdav" | "https" => (ProtocolScheme::Webdav, 443u16),
        "davs" => (ProtocolScheme::Davs, 443u16),
        "webdavs" => (ProtocolScheme::Webdavs, 443u16),
        "s3" => {
            raw_fields.insert("s3_protocol".to_string(), "1".to_string());
            (ProtocolScheme::S3, 443u16)
        }
        "rdp" | "rdps" | "msrdp" => (ProtocolScheme::Rdp, 3389u16),
        "x2go" => (ProtocolScheme::X2Go, 22u16),
        _ => {
            return Err("Unsupported URL protocol scheme (expected sftp, scp, ftp, ftps, ftpes, http, https, dav, davs, webdav, webdavs, s3, rdp or x2go).".to_string());
        }
    };

    let (authority, raw_path) = match after_scheme.find('/') {
        Some(slash) => (&after_scheme[..slash], &after_scheme[slash..]),
        None => (after_scheme, ""),
    };
    if authority.is_empty() {
        return Err("Session URL is missing a host name.".to_string());
    }

    let (userinfo_opt, hostport) = match authority.rfind('@') {
        Some(at_pos) => {
            let ui = &authority[..at_pos];
            if ui.contains('@') {
                return Err(
                    "Session URL userinfo contains an unencoded '@'; encode literal '@' as '%40'."
                        .to_string(),
                );
            }
            (Some(ui), &authority[at_pos + 1..])
        }
        None => (None, authority),
    };

    let (username, password) = if let Some(ui) = userinfo_opt {
        match ui.split_once(':') {
            Some((u, p)) => (
                percent_decode_strict(u, "username")?,
                Some(percent_decode_strict(p, "password")?),
            ),
            None => (percent_decode_strict(ui, "username")?, None),
        }
    } else {
        (String::new(), None)
    };

    let (host, port, explicit_port) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err("Session URL has an unclosed '[' in IPv6 host.".to_string());
        };
        let ipv6_host = &rest[..close];
        if ipv6_host.is_empty() {
            return Err("Session URL has an empty IPv6 host.".to_string());
        }
        let tail = &rest[close + 1..];
        if tail.is_empty() {
            (ipv6_host.to_string(), default_port, false)
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let p = parse_strict_port(port_str)?;
            (ipv6_host.to_string(), p, true)
        } else {
            return Err("Unexpected characters after IPv6 literal in session URL.".to_string());
        }
    } else {
        let colon_count = hostport.matches(':').count();
        if colon_count > 1 {
            return Err("IPv6 host literal in session URL must be enclosed in '[' and ']'.".to_string());
        }
        if let Some((h, port_str)) = hostport.split_once(':') {
            let p = parse_strict_port(port_str)?;
            (percent_decode_strict(h, "host")?, p, true)
        } else {
            (percent_decode_strict(hostport, "host")?, default_port, false)
        }
    };

    if host.is_empty()
        || host
            .chars()
            .any(|c| (c as u32) <= 0x20 || c == '\x7f' || c == '/')
    {
        return Err("Invalid host name in session URL.".to_string());
    }

    let initial_dir = if raw_path.is_empty() {
        String::new()
    } else if raw_path == "/" {
        "/".to_string()
    } else {
        let decoded = percent_decode_strict(raw_path, "path")?;
        if decoded.len() > 1 {
            decoded.trim_end_matches('/').to_string()
        } else {
            decoded
        }
    };

    let mut spec = ParsedSiteSpec::default();
    spec.session.protocol = protocol;
    spec.session.host = host.clone();
    spec.session.port = port;
    spec.session.username = username.clone();
    spec.session.password = password;
    spec.session.initial_dir = initial_dir;
    spec.raw_fields = raw_fields;
    spec.explicit_port = explicit_port;
    spec.session_label = host;
    spec.session.name = spec.session_label.clone();
    Ok(spec)
}

fn parse_strict_port(port_str: &str) -> Result<u16, String> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid port in session URL.".to_string());
    }
    let p: u16 = port_str.parse().map_err(|_| "Port in session URL is out of range (1..65535).".to_string())?;
    if p == 0 {
        return Err("Port in session URL must be between 1 and 65535.".to_string());
    }
    Ok(p)
}

/// Converts a `StoredSite` loaded from `sessions.ini` into a `ParsedSiteSpec`,
/// failing immediately if any stored secret or toggle was corrupt/unreadable.
pub fn site_spec_from_stored(site: &StoredSite) -> Result<ParsedSiteSpec, String> {
    if let Some(ref err) = site.setting_error {
        return Err(err.clone());
    }
    if let Some(ref err) = site.password_error {
        return Err(format!(
            "The stored password for '{}' cannot be used: {err}",
            site.name
        ));
    }
    if let Some(ref err) = site.key_passphrase_error {
        return Err(format!(
            "The stored key password for '{}' cannot be used: {err}",
            site.name
        ));
    }
    if let Some(ref err) = site.proxy_error {
        return Err(err.clone());
    }
    if site.tunnel.enabled {
        if let Some(ref err) = site.tunnel_error {
            return Err(err.clone());
        }
    }

    let mut spec = ParsedSiteSpec {
        session: site.to_session_config(),
        raw_fields: site.extra_fields.clone(),
        explicit_port: site.port != 0,
        preset_name: site.preset.clone(),
        session_label: site.name.clone(),
        explicit_session_name: None,
        passphrase: site.key_passphrase.clone(),
        timeout_secs: 30,
    };

    if !site.proxy_method.is_empty() {
        spec.raw_fields
            .insert("proxy_method".to_string(), site.proxy_method.clone());
    }
    if !site.proxy_host.is_empty() {
        spec.raw_fields
            .insert("proxy_host".to_string(), site.proxy_host.clone());
    }
    if site.proxy_port != 0 {
        spec.raw_fields
            .insert("proxy_port".to_string(), site.proxy_port.to_string());
    }
    if !site.proxy_username.is_empty() {
        spec.raw_fields
            .insert("proxy_username".to_string(), site.proxy_username.clone());
    }
    if let Some(ref ppw) = site.proxy_password {
        spec.raw_fields
            .insert("proxy_password".to_string(), ppw.clone());
    }
    if !site.proxy_command.is_empty() {
        spec.raw_fields
            .insert("proxy_command".to_string(), site.proxy_command.clone());
    }
    if !site.proxy_exclude.is_empty() {
        spec.raw_fields
            .insert("proxy_exclude".to_string(), site.proxy_exclude.clone());
    }
    if !site.proxy_dns.is_empty() {
        spec.raw_fields
            .insert("proxy_dns".to_string(), site.proxy_dns.clone());
    }
    if site.proxy_localhost {
        spec.raw_fields
            .insert("proxy_localhost".to_string(), "1".to_string());
    }
    if let Some(ref tp) = site.tunnel_passphrase {
        spec.raw_fields
            .insert("tunnel_passphrase".to_string(), tp.clone());
    }

    validate_stored_extra_fields(&spec.raw_fields)?;
    Ok(spec)
}

/// Converts an existing `StoredSite` into a baseline `ParsedSiteSpec` for `savesession`
/// updates without failing on unreadable encrypted secrets (`sessions.key` missing),
/// so unrelated `savesession` edits preserve opaque ciphertexts via `SessionStore::upsert`.
pub fn site_spec_from_stored_for_resave(site: &StoredSite) -> ParsedSiteSpec {
    let mut spec = ParsedSiteSpec {
        session: site.to_session_config(),
        raw_fields: site.extra_fields.clone(),
        explicit_port: site.port != 0,
        preset_name: site.preset.clone(),
        session_label: site.name.clone(),
        explicit_session_name: None,
        passphrase: None,
        timeout_secs: 30,
    };
    if !site.proxy_method.is_empty() {
        spec.raw_fields
            .insert("proxy_method".to_string(), site.proxy_method.clone());
    }
    if !site.proxy_host.is_empty() {
        spec.raw_fields
            .insert("proxy_host".to_string(), site.proxy_host.clone());
    }
    if site.proxy_port != 0 {
        spec.raw_fields
            .insert("proxy_port".to_string(), site.proxy_port.to_string());
    }
    if !site.proxy_username.is_empty() {
        spec.raw_fields
            .insert("proxy_username".to_string(), site.proxy_username.clone());
    }
    if let Some(ref ppw) = site.proxy_password {
        spec.raw_fields
            .insert("proxy_password".to_string(), ppw.clone());
    }
    if !site.proxy_command.is_empty() {
        spec.raw_fields
            .insert("proxy_command".to_string(), site.proxy_command.clone());
    }
    if !site.proxy_exclude.is_empty() {
        spec.raw_fields
            .insert("proxy_exclude".to_string(), site.proxy_exclude.clone());
    }
    if !site.proxy_dns.is_empty() {
        spec.raw_fields
            .insert("proxy_dns".to_string(), site.proxy_dns.clone());
    }
    if site.proxy_localhost {
        spec.raw_fields
            .insert("proxy_localhost".to_string(), "1".to_string());
    }
    if let Some(ref tp) = site.tunnel_passphrase {
        spec.raw_fields
            .insert("tunnel_passphrase".to_string(), tp.clone());
    }
    spec
}

fn validate_stored_extra_fields(fields: &BTreeMap<String, String>) -> Result<(), String> {
    for (k, v) in fields {
        match k.as_str() {
            "auth_gssapi" | "auth_gssapi_kex" | "gssapi_fwd_tgt" | "tunnel_auth_gssapi"
            | "tunnel_gssapi_fwd_tgt" | "ftp_pasv_mode"
            | "s3_request_payer" | "s3_protocol" | "mosh" => {
                if parse_zero_one(v).is_none() {
                    return Err(format!("Invalid stored setting '{k}' value '{v}'."));
                }
            }
            "mosh_port" => {
                sshboss_proto::mosh::MoshPortSpec::parse_optional(v)?;
            }
            "ftp_force_pasv_ip" | "ftp_use_mlsd" if !matches!(v.trim(), "0" | "1" | "2") => {
                return Err(format!("Invalid stored setting '{k}' value '{v}'."));
            }
            "ftps" if !matches!(v.trim(), "0" | "1" | "2" | "3") => {
                return Err(format!("Invalid stored setting 'ftps' value '{v}'."));
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_zero_one(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "no" | "false" => Some(false),
        "1" | "on" | "yes" | "true" => Some(true),
        _ => None,
    }
}

pub fn is_ssh_scheme(p: ProtocolScheme) -> bool {
    matches!(
        p,
        ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh
    )
}

pub fn is_ftp_scheme(p: ProtocolScheme) -> bool {
    matches!(
        p,
        ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes
    )
}

pub fn is_webdav_scheme(p: ProtocolScheme) -> bool {
    matches!(
        p,
        ProtocolScheme::Dav
            | ProtocolScheme::Davs
            | ProtocolScheme::Webdav
            | ProtocolScheme::Webdavs
    )
}

pub fn is_desktop_scheme(p: ProtocolScheme) -> bool {
    matches!(
        p,
        ProtocolScheme::Rdp
            | ProtocolScheme::X2Go
    )
}


#[cfg(test)]
mod tests {
    #[test]
    fn cli_host_key_callback_uses_virtual_vault_and_fails_closed() {
        use crate::container_credentials::{ContainerSessionVault, CredentialContainer};
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let file = CredentialContainer::acquire(&dir.path().join("vault.dat")).unwrap();
        file.create("test password").unwrap();
        let vault = Arc::new(ContainerSessionVault::new(dir.path(), file.unlock("test password").ok().unwrap()).unwrap());
        let mut cache = super::HostKeyCache::new();
        cache.upsert("example.test", 22, "ssh-ed25519", "SHA256:cached").unwrap();
        cache.save_protected(&dir.path().join("sshhostkeys"), vault.as_ref()).unwrap();
        let callback = super::make_ssh_host_key_callback(false, String::new(), dir.path().to_path_buf(), false, "en".into(), Some(vault.clone()));
        let mut observed = sshboss_proto::ssh::ObservedServerHostKey { role: "destination".into(), host: "example.test".into(), port: 22, key_type: "ssh-ed25519".into(), sha256_fingerprint: "SHA256:cached".into(), md5_fingerprint: String::new(), pubkey_base64: String::new() };
        assert!(callback(&observed).is_ok());
        observed.sha256_fingerprint = "SHA256:changed".into();
        assert!(callback(&observed).is_err());
        assert!(!dir.path().join("sshhostkeys").exists());
        vault.lock().unwrap();
        assert!(callback(&observed).is_err());
    }
    use super::*;

    #[test]
    fn ssh_desktop_host_keys_are_not_treated_as_tls_pins() {
        for protocol in [ProtocolScheme::X2Go] {
            let mut spec = ParsedSiteSpec::default();
            spec.session.protocol = protocol;
            spec.session.hostkey = "ssh-ed25519 SHA256:example".into();
            assert!(build_tls_settings(&spec).is_ok());
        }
    }

    #[test]
    fn removed_forwarding_schemes_are_rejected() {
        for scheme in ["x11", "x", "waypipe"] {
            assert!(ProtocolScheme::parse(scheme).is_none());
            assert!(parse_site_url(&format!("{scheme}://example.test")).is_err());
            assert!(crate::canonical_install_script_target(scheme).is_none());
        }
        for option in ["X11Display=:0", "Waypipe=1"] {
            let mut spec = ParsedSiteSpec::default();
            assert!(apply_raw_settings(&mut spec, &[option.to_string()]).is_err());
        }
    }

    #[test]
    fn invalid_session_urls_never_echo_input_or_credentials() {
        // Malformed inputs can put credentials in any component, not just a
        // well-formed userinfo section. Diagnostics report the category only.
        let cases = [
            "alice:distinct-secret@example.com",
            "distinct-secret://host/",
            "sftp://alice:distinct-secret@/",
            "sftp://alice:distinct-secret@[broken/",
            "sftp://alice:distinct-secret@[]/",
            "sftp://alice:distinct-secret@[::1]bad/",
            "sftp://alice:distinct-secret@example.com:bad/",
            "sftp://alice:distinct-secret@example.com:999999/",
            "sftp://alice:distinct-secret@example.com:0/",
            "sftp://alice:distinct-secret@::1/",
            "sftp://alice:distinct-secret@bad%20host/",
            "sftp://alice:distinct-secret%@example.com/",
            "sftp://distinct-secret%@example.com/",
            "sftp://example.com/distinct-secret%",
        ];
        for url in cases {
            let error = parse_site_url(url).expect_err("invalid URL must fail");
            assert!(!error.contains("distinct-secret"), "unsafe error for {url}: {error}");
            assert!(!error.contains(url), "raw URL leaked: {error}");
        }
        let parsed = parse_site_url("ftpes://alice:valid%20secret@example.com:2121/folder%20one").unwrap();
        assert_eq!(parsed.session.password.as_deref(), Some("valid secret"));
        assert_eq!(parsed.session.initial_dir, "/folder one");
    }

    #[test]
    fn url_parser_enforces_schemes_ipv6_brackets_and_percent_encoding() {
        let s = parse_site_url("ftps://alice:pw@example.com/pub").unwrap();
        assert_eq!(s.session.protocol, ProtocolScheme::Ftps);
        assert_eq!(s.session.port, 990);

        let e = parse_site_url("ftpes://alice@example.com/").unwrap();
        assert_eq!(e.session.port, 21);
        assert_eq!(e.raw_fields.get("ftps").map(String::as_str), Some("3"));

        assert!(parse_site_url("sftp://u@1:pw@example.com/").is_err());
        assert!(parse_site_url("sftp://::1/").is_err());
        assert!(parse_site_url("sftp://[::1]:2222/dir").is_ok());
        assert!(parse_site_url("https://example.com/path?x=1").is_err());
        assert_eq!(parse_site_url("x2go://alice@example.com/").unwrap().session.protocol, ProtocolScheme::X2Go);
        assert!(parse_site_url("nx://alice@example.com/").is_err());
        assert!(parse_site_url("nx3://alice@example.com/").is_err());
    }

    #[test]
    fn proxy_bypass_uses_real_loopback_and_actual_jump_endpoint() {
        assert!(host_bypassed_by_proxy("127.22.3.4", false, ""));
        assert!(host_bypassed_by_proxy("[::1]", false, ""));
        assert!(!host_bypassed_by_proxy("127.evil.example", false, ""));
        assert!(!host_bypassed_by_proxy("127.0.0.1", true, ""));
        let mut spec = parse_site_url("sftp://alice@127.0.0.1/").unwrap();
        spec.raw_fields.insert("proxy_method".into(), "http".into());
        spec.raw_fields.insert("proxy_host".into(), "proxy.example".into());
        assert!(build_proxy_config(&spec).unwrap().is_none());
        spec.session.tunnel = Some(TunnelConfig { enabled: true, host: "bastion.example".into(), ..Default::default() });
        assert!(build_proxy_config(&spec).unwrap().is_some());
        spec.raw_fields.insert("proxy_exclude".into(), "bastion.example".into());
        assert!(build_proxy_config(&spec).unwrap().is_none());
        spec.raw_fields.insert("proxy_exclude".into(), "127.0.0.1".into());
        assert!(build_proxy_config(&spec).unwrap().is_some());
    }

    /// `security.proxy-isolation` said what remains is isolation observed end
    /// to end - traffic through a real SOCKS relay and a real HTTP CONNECT
    /// proxy with the bypass list honoured. The upstream suite's proxy
    /// fixture is both relays and reports what it was asked, and the mock
    /// SSH server is the target: a site whose policy names the relay gets an
    /// SFTP session through it and the relay's report holds the authenticated
    /// request for the target; a site whose exclude list names the host under
    /// one spelling gets a direct session while the relay hears nothing; and
    /// that spelling when not excluded goes through the relay by the name it
    /// was given. The bypass is the policy's decision - `build_proxy_config`,
    /// the function every SSH-family dialer is fed by - and the relay's
    /// report is the witness. A third-party server stays out of reach.
    #[tokio::test]
    async fn a_proxied_sites_traffic_is_seen_by_the_relay_and_a_bypassed_spelling_is_not() {
        use sshboss_proto::sftp::SftpClientSession;
        use sshboss_proto::ssh::SshConnectConfig;
        use sshboss_test_support::{
            generate_ed25519_ssh_key, start_mock_ssh_server_with, ProxyKind as TestProxyKind,
            ProxyServerConfig, ProxyTestServer,
        };

        let user_key = generate_ed25519_ssh_key(0x81, "tester@sshboss");
        let (ssh_port, host_sha256, _md5, _fs) = start_mock_ssh_server_with(
            0x82,
            user_key.private_key.public_key().clone(),
            false,
            /* check_file_name */ true,
            /* copy_data */ true,
        )
        .await;
        let ssh_cfg = |host: &str, proxy: Option<ProxyConfig>| SshConnectConfig {
            tab_id: 1,
            role: "destination".to_string(),
            host: host.to_string(),
            port: ssh_port,
            username: "tester".to_string(),
            password: Some(Zeroizing::new("correct-horse-battery".to_string())),
            pinned_host_key: Some(host_sha256.clone()),
            proxy,
            ..Default::default()
        };

        for (kind, test_kind, method) in [
            ("socks5", TestProxyKind::Socks5, ProxyKind::Socks5),
            ("http", TestProxyKind::Http, ProxyKind::HttpConnect),
        ] {
            let relay = ProxyTestServer::start(ProxyServerConfig {
                port: 0,
                kind: test_kind,
                credentials: "proxyuser:proxypass".to_string(),
                echo_stdout: false,
            })
            .await;
            let proxy_port = relay.port();
            let port_text = proxy_port.to_string();
            let policy = |host: &str| {
                let mut spec = parse_site_url(&format!("sftp://tester@{host}:{ssh_port}/")).expect("an sftp site");
                for (key, value) in [
                    ("proxy_method", kind),
                    ("proxy_host", "127.0.0.1"),
                    ("proxy_port", port_text.as_str()),
                    ("proxy_username", "proxyuser"),
                    ("proxy_password", "proxypass"),
                    ("proxy_dns", "1"),
                    ("proxy_localhost", "1"),
                ] {
                    spec.raw_fields.insert(key.into(), value.into());
                }
                spec
            };
            // Through the relay: the policy names it, the session comes up
            // and lists through it, and the relay's report holds the
            // authenticated request for the target.
            let through = build_proxy_config(&policy("127.0.0.1")).expect("a valid policy").expect("the policy names the relay");
            assert_eq!(through.kind, method, "{kind}");
            let session = SftpClientSession::connect(ProtocolScheme::Sftp, &ssh_cfg("127.0.0.1", Some(through)), None, 0)
                .await
                .unwrap_or_else(|error| panic!("the session through the {kind} relay: {error}"));
            session.list_dir("/home/tester").await.unwrap_or_else(|error| panic!("list through the {kind} relay: {error}"));
            session.close().await.expect("the session closes");
            let seen = relay.wait_for_report("CONNECT ", std::time::Duration::from_secs(15)).await;
            let line = seen.last().cloned().unwrap_or_default();
            assert_eq!(line, format!("CONNECT 127.0.0.1:{ssh_port}"), "{kind}: {seen:?}");
            assert!(seen.iter().any(|s| s == "AUTH proxyuser"), "{kind}: the credentials reached the relay first: {seen:?}");

            // The same server under its other spelling, excluded by name: the
            // session comes up directly and the relay hears nothing.
            let mut excluded = policy("localhost");
            excluded.raw_fields.insert("proxy_exclude".into(), "localhost".into());
            let bypassed = build_proxy_config(&excluded).expect("a valid policy");
            assert!(bypassed.is_none(), "{kind}: the exclude list names this spelling");
            let session = SftpClientSession::connect(ProtocolScheme::Sftp, &ssh_cfg("localhost", bypassed), None, 0)
                .await
                .unwrap_or_else(|error| panic!("the direct session ({kind}): {error}"));
            session.list_dir("/home/tester").await.expect("list directly");
            session.close().await.expect("the session closes");
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            let stray = relay.drain_reports();
            assert!(stray.is_empty(), "{kind}: nothing reached the relay for the bypassed spelling: {stray:?}");

            // Not excluded: that spelling goes through the relay, by the
            // name it was given.
            let session = SftpClientSession::connect(
                ProtocolScheme::Sftp,
                &ssh_cfg("localhost", build_proxy_config(&policy("localhost")).expect("a valid policy")),
                None,
                0,
            )
            .await
            .unwrap_or_else(|error| panic!("the session through the {kind} relay by name: {error}"));
            session.list_dir("/home/tester").await.expect("list through the relay by name");
            session.close().await.expect("the session closes");
            let seen = relay.wait_for_report("CONNECT ", std::time::Duration::from_secs(15)).await;
            let line = seen.last().cloned().unwrap_or_default();
            assert_eq!(line, format!("CONNECT localhost:{ssh_port}"), "{kind}");
        }
    }

    #[test]
    fn invalid_proxy_policy_does_not_silently_choose_bypass_or_default_port() {
        let mut spec = parse_site_url("sftp://alice@127.0.0.1/").unwrap();
        spec.raw_fields.insert("proxy_method".into(), "http".into());
        spec.raw_fields.insert("proxy_host".into(), "proxy.example".into());
        spec.raw_fields.insert("proxy_localhost".into(), "typo".into());
        assert!(build_proxy_config(&spec).is_err());
        spec.raw_fields.insert("proxy_localhost".into(), "1".into());
        for port in ["0", "65536", "not-a-port", ""] {
            spec.raw_fields.insert("proxy_port".into(), port.into());
            assert!(build_proxy_config(&spec).is_err(), "accepted {port:?}");
        }
        spec.raw_fields.remove("proxy_port");
        assert_eq!(build_proxy_config(&spec).unwrap().unwrap().port, 1080);
    }

    #[test]
    fn mosh_raw_settings_and_direct_udp_constraints_validate_cleanly() {
        let mut spec = parse_site_url("sftp://alice@example.com/").unwrap();
        let pairs = vec![
            "Mosh=1".to_string(),
            "MoshPort=60000:60010".to_string(),
        ];
        apply_raw_settings(&mut spec, &pairs).unwrap();
        assert_eq!(spec.raw_fields.get("mosh").map(String::as_str), Some("1"));
        assert_eq!(
            spec.raw_fields.get("mosh_port").map(String::as_str),
            Some("60000:60010")
        );
        assert!(validate_session_settings(&spec).is_ok());
        assert!(mosh_direct_udp_incompatibility(&spec).is_none());

        // Jump tunnels and proxies block direct Mosh UDP.
        let mut tunneled = spec.clone();
        tunneled.session.tunnel = Some(TunnelConfig {
            enabled: true,
            host: "bastion.example.com".into(),
            ..TunnelConfig::default()
        });
        assert!(mosh_direct_udp_incompatibility(&tunneled).is_some());

        // Non-SSH protocols reject Mosh raw setting.
        let mut ftp = parse_site_url("ftp://alice@example.com/").unwrap();
        assert!(apply_raw_settings(&mut ftp, &["Mosh=1".to_string()]).is_err());
        assert!(apply_raw_settings(&mut spec, &["MoshPort=61000:60000".to_string()]).is_err());
    }
    /// One PROPFIND answer over TLS: the file the listing will show, in the
    /// shape the editor's WebDAV fixture uses and the parser already reads.
    const DAVS_MULTISTATUS: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/dav/notes.txt</D:href><D:propstat><D:prop><D:getcontentlength>3</D:getcontentlength><D:getlastmodified>Sun, 15 Mar 2026 12:00:00 GMT</D:getlastmodified><D:getetag>\"abc\"</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>";

    /// A TLS loopback WebDAV server with the test PKI. PROPFIND is answered
    /// with one file; any other method is a 405; a connection whose handshake
    /// the client refuses simply ends. The client can only get through with
    /// the CA that signed the server's certificate.
    async fn webdavs_with_pki(server_config: std::sync::Arc<rustls::ServerConfig>) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener");
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    loop {
                        let mut head: Vec<u8> = Vec::new();
                        let mut byte = [0u8; 1];
                        loop {
                            if tls.read(&mut byte).await.unwrap_or(0) == 0 {
                                return;
                            }
                            head.push(byte[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                            if head.len() > 64 * 1024 {
                                return;
                            }
                        }
                        let head_text = String::from_utf8_lossy(&head).into_owned();
                        let length = head_text
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        let mut body = vec![0u8; length];
                        if tls.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let propfind = head_text.starts_with("PROPFIND ");
                        let (status, text) = if propfind {
                            ("207 Multi-Status", DAVS_MULTISTATUS)
                        } else {
                            ("405 Method Not Allowed", "")
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/xml; charset=utf-8\r\nContent-Length: {}\r\n\r\n{text}",
                            text.len()
                        );
                        if tls.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    /// `CaCertificateDir` and `CaCertificateFile` are read at connect time and
    /// the handshake decides: a signer the directory or file holds carries a
    /// `davs` session to a listing - the bundle skips a file beside the
    /// certificate that is not one - and the system roots alone, or a
    /// directory holding another CA, are refused by the verifier with its own
    /// words, not by a connection error. No case had driven a connection with
    /// these settings in force (audit 6908e41, M3).
    #[tokio::test]
    async fn a_davs_site_connects_through_the_ca_directory_and_file_raw_settings() {
        let pki = sshboss_test_support::generate_test_tls_pki(9);
        let other = sshboss_test_support::generate_test_tls_pki(10);
        let port = webdavs_with_pki(pki.server_config.clone()).await;
        let root = tempfile::tempdir().unwrap();
        let ca_dir = root.path().join("ca");
        std::fs::create_dir(&ca_dir).unwrap();
        std::fs::write(ca_dir.join("ca.pem"), &pki.ca_cert_pem).unwrap();
        std::fs::write(ca_dir.join("notes.txt"), b"not a certificate").unwrap();
        let empty_dir = root.path().join("empty");
        std::fs::create_dir(&empty_dir).unwrap();
        let other_dir = root.path().join("other");
        std::fs::create_dir(&other_dir).unwrap();
        std::fs::write(other_dir.join("ca.pem"), &other.ca_cert_pem).unwrap();
        let config_dir = root.path().join("config");
        std::fs::create_dir(&config_dir).unwrap();
        let vault: Arc<dyn sshboss_platform::SecretVault> = Arc::new(DefaultOsVault);

        async fn open(
            raw: Option<&str>,
            port: u16,
            config_dir: &Path,
            vault: Arc<dyn sshboss_platform::SecretVault>,
        ) -> Result<Box<dyn RemoteSession>, GuiConnectError> {
            let mut spec = parse_site_url(&format!("davs://127.0.0.1:{port}/dav")).expect("a davs URL parses");
            if let Some(raw) = raw {
                apply_raw_settings(&mut spec, &[raw.to_string()]).expect("the raw setting applies");
            }
            connect_gui_site_spec(&spec, config_dir, false, "en", None, vault).await
        }

        for (label, raw) in [
            ("CaCertificateDir", format!("CaCertificateDir={}", ca_dir.display())),
            ("CaCertificateFile", format!("CaCertificateFile={}", ca_dir.join("ca.pem").display())),
        ] {
            let session = open(Some(&raw), port, &config_dir, vault.clone())
                .await
                .unwrap_or_else(|error| panic!("{label} carries the handshake: {error:?}"))
                .list_dir("/")
                .await
                .unwrap_or_else(|error| panic!("{label}: the listing over the trusted connection: {error}"));
            let names: Vec<&str> = session.iter().map(|entry| entry.name.as_str()).collect();
            assert_eq!(names, ["notes.txt"], "{label}: the listing the fixture served");
        }

        for (label, raw) in [
            ("an empty directory", Some(format!("CaCertificateDir={}", empty_dir.display()))),
            ("a directory holding another CA", Some(format!("CaCertificateDir={}", other_dir.display()))),
            ("no CA setting", None),
        ] {
            let refused = match open(raw.as_deref(), port, &config_dir, vault.clone()).await {
                Ok(session) => session
                    .list_dir("/")
                    .await
                    .expect_err(label)
                    .to_string(),
                Err(error) => format!("{error:?}"),
            };
            assert!(refused.contains("certificate"), "{label}: {refused}");
            assert!(!refused.contains("Connection refused"), "{label}: {refused}");
            assert!(!refused.contains("refused by the server"), "{label}: {refused}");
        }
    }
}

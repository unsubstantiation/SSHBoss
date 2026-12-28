//! Session records as INI text, and the `SessionStore` kept in the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sshboss_crypto::{decrypt_password, encrypt_password, is_encrypted_password, SessionMasterKey};
use sshboss_platform::SecretVault;
use sshboss_types::{ProtocolScheme, SessionConfig, StoredSessionSummary, TunnelConfig};
use zeroize::Zeroizing;

/// Escapes `\\`, `\n`, `\r`, and `\t`, so a value stays on its own line.
pub fn escape_ini_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Writes one `key=value` line, escaping the value so it stays on its own
/// line. Keys are written verbatim.
fn push_ini_field(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    out.push_str(&escape_ini_value(value));
    out.push('\n');
}

/// Replaces each backslash pair `decode` knows; any other backslash stays.
pub(crate) fn unescape_backslashes(text: &str, decode: impl Fn(char) -> Option<char>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(escaped) = chars.next() else {
            out.push('\\');
            break;
        };
        if let Some(plain) = decode(escaped) {
            out.push(plain);
        } else {
            out.extend(['\\', escaped]);
        }
    }
    out
}

/// Undoes [`escape_ini_value`].
pub fn unescape_ini_value(escaped: &str) -> String {
    unescape_backslashes(escaped, |ch| match ch {
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        '\\' => Some('\\'),
        _ => None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSite {
    pub name: String,
    pub protocol: ProtocolScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    /// Preserved raw `sshboss1$` ciphertext when the data key was unavailable or
    /// mismatched, preventing unrelated edits from wiping another site's secret.
    pub password_raw: Option<String>,
    pub password_error: Option<String>,
    /// Passphrase for the encrypted OpenSSH private key, stored encrypted
    /// under the same data key as the password.
    pub key_passphrase: Option<String>,
    /// Preserved raw `sshboss1$` ciphertext when the data key was unavailable or
    /// mismatched, preventing unrelated edits from wiping the key password.
    pub key_passphrase_raw: Option<String>,
    pub key_passphrase_error: Option<String>,
    pub private_key: Option<String>,
    pub hostkey: Option<String>,
    pub remote_directory: String,
    pub local_directory: String,
    pub preset: String,
    pub last_used: Option<u64>,

    // Proxy fields
    pub proxy_method: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub proxy_username: String,
    pub proxy_password: Option<String>,
    pub proxy_password_raw: Option<String>,
    pub proxy_command: String,
    pub proxy_exclude: String,
    pub proxy_dns: String,
    pub proxy_localhost: bool,
    pub proxy_error: Option<String>,

    // SSH jump / tunnel fields
    pub tunnel: TunnelConfig,
    pub tunnel_password_raw: Option<String>,
    pub tunnel_passphrase: Option<String>,
    pub tunnel_passphrase_raw: Option<String>,
    pub tunnel_error: Option<String>,

    /// First invalid stored raw setting encountered while parsing the store.
    pub setting_error: Option<String>,

    // Preserved protocol-specific & future INI keys (`s3_*`, `ftp_*`, `tls_*`, etc.)
    pub extra_fields: BTreeMap<String, String>,
}

impl StoredSite {
    pub fn new(name: impl Into<String>, protocol: ProtocolScheme, host: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            username: String::new(),
            password: None,
            password_raw: None,
            password_error: None,
            key_passphrase: None,
            key_passphrase_raw: None,
            key_passphrase_error: None,
            private_key: None,
            hostkey: None,
            remote_directory: String::new(),
            local_directory: String::new(),
            preset: String::new(),
            last_used: None,
            proxy_method: String::new(),
            proxy_host: String::new(),
            proxy_port: 0,
            proxy_username: String::new(),
            proxy_password: None,
            proxy_password_raw: None,
            proxy_command: String::new(),
            proxy_exclude: String::new(),
            proxy_dns: String::new(),
            proxy_localhost: false,
            proxy_error: None,
            tunnel: TunnelConfig::default(),
            tunnel_password_raw: None,
            tunnel_passphrase: None,
            tunnel_passphrase_raw: None,
            tunnel_error: None,
            setting_error: None,
            extra_fields: BTreeMap::new(),
        }
    }

    pub fn to_session_config(&self) -> SessionConfig {
        SessionConfig {
            name: self.name.clone(),
            protocol: self.protocol,
            host: self.host.clone(),
            port: if self.port == 0 {
                self.protocol.default_port()
            } else {
                self.port
            },
            username: self.username.clone(),
            password: self.password.clone(),
            keyfile: self.private_key.clone(),
            hostkey: self.hostkey.clone().unwrap_or_default(),
            initial_dir: self.remote_directory.clone(),
            local_dir: self.local_directory.clone(),
            tunnel: if self.tunnel.enabled || !self.tunnel.host.is_empty() {
                Some(self.tunnel.clone())
            } else {
                None
            },
        }
    }

    pub fn folder_and_leaf(&self) -> (&str, &str) {
        match self.name.rsplit_once('/') {
            Some((folder, leaf)) if !folder.is_empty() && !leaf.is_empty() => (folder, leaf),
            _ => ("", self.name.as_str()),
        }
    }

    pub fn summary(&self) -> StoredSessionSummary {
        let (folder, leaf) = self.folder_and_leaf();
        StoredSessionSummary {
            name: self.name.clone(),
            folder: folder.to_string(),
            leaf_name: leaf.to_string(),
            protocol: self.protocol,
            host: self.host.clone(),
            port: if self.port == 0 {
                self.protocol.default_port()
            } else {
                self.port
            },
            username: self.username.clone(),
            has_password: self.password.as_deref().is_some_and(|p| !p.is_empty())
                || self.password_raw.is_some(),
            has_key_passphrase: self.key_passphrase.as_deref().is_some_and(|p| !p.is_empty())
                || self.key_passphrase_raw.is_some(),
            has_unreadable_secret: self.password_raw.is_some()
                || self.key_passphrase_raw.is_some()
                || self.proxy_password_raw.is_some()
                || self.tunnel_password_raw.is_some()
                || self.tunnel_passphrase_raw.is_some(),
            initial_dir: self.remote_directory.clone(),
            local_dir: self.local_directory.clone(),
        }
    }
}

fn decode_secret_field(
    raw_value: &str,
    master_key: Option<&SessionMasterKey>,
) -> (Option<String>, Option<String>, Option<String>) {
    if raw_value.is_empty() {
        return (None, None, None);
    }
    if is_encrypted_password(raw_value) {
        let Some(key) = master_key else {
            return (
                None,
                Some(raw_value.to_string()),
                Some("The vault key is needed to decrypt the saved password".to_string()),
            );
        };
        match decrypt_password(raw_value, key) {
            Ok(plain) => (Some(plain), None, None),
            Err(err) => (None, Some(raw_value.to_string()), Some(err.to_string())),
        }
    } else {
        (Some(raw_value.to_string()), None, None)
    }
}

/// Extra-field keys whose values are credentials (the S3 session token and
/// minted STS pair, per-hop jump passwords/passphrases, and their transient
/// keep markers). `serialize_ini` encrypts these like the typed secret
/// fields; a `<key>_raw` sibling holds ciphertext that could not be decoded
/// with the available key, mirroring the typed `*_raw` fields.
pub(crate) fn is_secret_extra_field(key: &str) -> bool {
    let base = key.strip_suffix("_raw").unwrap_or(key);
    matches!(
        base,
        "s3_session_token" | "s3_sts_access_key_id" | "s3_sts_secret_access_key"
    ) || base.starts_with("tunnel_hop_password_")
        || base.starts_with("tunnel_hop_passphrase_")
        || base.starts_with("tunnel_hop_keep_")
}

fn encode_secret_field(
    plaintext: Option<&str>,
    preserved_raw: Option<&str>,
    master_key: Option<&SessionMasterKey>,
) -> Result<Option<String>, String> {
    if let Some(plain) = plaintext.filter(|s| !s.is_empty()) {
        let key = master_key
            .ok_or_else(|| "Master key is required to encrypt saved passwords".to_string())?;
        let encrypted = encrypt_password(plain, key).map_err(|e| e.to_string())?;
        return Ok(Some(encrypted));
    }
    if let Some(raw) = preserved_raw.filter(|s| !s.is_empty()) {
        return Ok(Some(raw.to_string()));
    }
    Ok(None)
}

fn parse_strict_toggle_ini(val: &str) -> Option<bool> {
    sshboss_types::parse_auto_bool_token(val)
}

#[derive(Debug, Clone, Default)]
pub struct SessionStore {
    sites: Vec<StoredSite>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sites(&self) -> &[StoredSite] {
        &self.sites
    }

    /// Scrub temporary session objects used while preparing a backup restore.
    pub(crate) fn scrub_backup_data(&mut self) {
        for site in &mut self.sites {
            crate::portable_session_validation::scrub_stored_site(site);
        }
        self.sites.clear();
    }

    pub fn parse_ini(
        ini_text: &str,
        master_key: Option<&SessionMasterKey>,
    ) -> Result<Self, String> {
        let mut store = Self::new();
        let mut current_name: Option<String> = None;
        let mut current_fields: Vec<(String, String)> = Vec::new();

        let flush_section = |name_opt: Option<String>,
                             fields: &mut Vec<(String, String)>,
                             out: &mut Vec<StoredSite>| {
            let Some(section_name) = name_opt.filter(|s| !s.trim().is_empty()) else {
                fields.clear();
                return;
            };
            let mut map = BTreeMap::new();
            for (k, v) in fields.drain(..) {
                map.insert(k, v);
            }
            let protocol = map
                .remove("protocol")
                .and_then(|p| ProtocolScheme::parse(&p))
                .unwrap_or(ProtocolScheme::Sftp);
            let host = map.remove("host").unwrap_or_default();
            let mut site = StoredSite::new(section_name, protocol, host);
            site.port = map
                .remove("port")
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or_else(|| protocol.default_port());
            site.username = map.remove("username").unwrap_or_default();

            if let Some(pw) = map.remove("password") {
                let (plain, raw, err) = decode_secret_field(&pw, master_key);
                site.password = plain;
                site.password_raw = raw;
                site.password_error = err;
            }
            if let Some(kp) = map.remove("key_passphrase") {
                let (plain, raw, err) = decode_secret_field(&kp, master_key);
                site.key_passphrase = plain;
                site.key_passphrase_raw = raw;
                site.key_passphrase_error = err;
            }
            site.private_key = map.remove("private_key").filter(|s| !s.is_empty());
            site.hostkey = map.remove("hostkey").filter(|s| !s.is_empty());
            site.remote_directory = map.remove("remote_directory").unwrap_or_default();
            site.local_directory = map.remove("local_directory").unwrap_or_default();
            site.preset = map.remove("preset").unwrap_or_default();
            site.last_used = map
                .remove("last_used")
                .and_then(|v| v.parse::<u64>().ok());

            site.proxy_method = map.remove("proxy_method").unwrap_or_default();
            if !site.proxy_method.trim().is_empty() {
                let pm = site.proxy_method.trim().to_ascii_lowercase();
                if !matches!(
                    pm.as_str(),
                    "none"
                        | "socks4"
                        | "socks5"
                        | "socks"
                        | "http"
                        | "telnet"
                        | "cmd"
                        | "local"
                        | "command"
                        | "0"
                        | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                ) {
                    site.proxy_error = Some(format!(
                        "Unknown stored proxy_method '{}'.",
                        site.proxy_method
                    ));
                }
            }
            site.proxy_host = map.remove("proxy_host").unwrap_or_default();
            if let Some(pp) = map.remove("proxy_port") {
                if !pp.trim().is_empty() {
                    match pp.trim().parse::<u16>() {
                        Ok(p) if p > 0 => site.proxy_port = p,
                        _ if site.proxy_error.is_none() => {
                            site.proxy_error =
                                Some(format!("Invalid stored proxy_port '{pp}'."));
                        }
                        _ => {}
                    }
                }
            }
            site.proxy_username = map.remove("proxy_username").unwrap_or_default();
            if let Some(ppw) = map.remove("proxy_password") {
                let (plain, raw, err) = decode_secret_field(&ppw, master_key);
                site.proxy_password = plain;
                site.proxy_password_raw = raw;
                if let Some(e) = err {
                    if site.proxy_error.is_none()
                        && !site.proxy_method.trim().is_empty()
                        && !site.proxy_method.trim().eq_ignore_ascii_case("none")
                        && site.proxy_method.trim() != "0"
                    {
                        site.proxy_error =
                            Some(format!("The stored proxy password cannot be used: {e}"));
                    }
                }
            }
            site.proxy_command = map.remove("proxy_command").unwrap_or_default();
            site.proxy_exclude = map.remove("proxy_exclude").unwrap_or_default();
            site.proxy_dns = map.remove("proxy_dns").unwrap_or_default();
            if !site.proxy_dns.trim().is_empty() {
                if sshboss_types::parse_auto_bool_token(&site.proxy_dns).is_none()
                    && site.proxy_error.is_none()
                {
                    site.proxy_error = Some(format!(
                        "Invalid stored setting 'proxy_dns' value '{}'.",
                        site.proxy_dns
                    ));
                }
            }
            if let Some(pl) = map.remove("proxy_localhost") {
                if !pl.trim().is_empty() {
                    match parse_strict_toggle_ini(&pl) {
                        Some(v) => site.proxy_localhost = v,
                        None if site.proxy_error.is_none() => {
                            site.proxy_error = Some(format!(
                                "Invalid stored setting 'proxy_localhost' value '{pl}'."
                            ));
                        }
                        None => {}
                    }
                }
            }

            if let Some(tv) = map.remove("tunnel") {
                if !tv.trim().is_empty() {
                    match parse_strict_toggle_ini(&tv) {
                        Some(v) => site.tunnel.enabled = v,
                        None => {
                            site.setting_error = Some(format!(
                                "Invalid stored setting 'tunnel' value '{tv}' (expected 0 or 1)."
                            ));
                        }
                    }
                }
            }
            site.tunnel.host = map.remove("tunnel_host").unwrap_or_default();
            if let Some(tp) = map.remove("tunnel_port") {
                if !tp.trim().is_empty() {
                    match tp.trim().parse::<u16>() {
                        Ok(p) if p > 0 => site.tunnel.port = p,
                        _ if site.setting_error.is_none() => {
                            site.setting_error = Some(format!(
                                "Invalid stored setting 'tunnel_port' value '{tp}'."
                            ));
                        }
                        _ => {}
                    }
                }
            }
            site.tunnel.username = map.remove("tunnel_username").unwrap_or_default();
            if let Some(tpw) = map.remove("tunnel_password") {
                let (plain, raw, err) = decode_secret_field(&tpw, master_key);
                site.tunnel.password = plain;
                site.tunnel_password_raw = raw;
                if let Some(e) = err {
                    site.tunnel_error =
                        Some(format!("The stored tunnel password cannot be used: {e}"));
                }
            }
            site.tunnel.keyfile = map.remove("tunnel_private_key").filter(|s| !s.is_empty());
            if let Some(tpass) = map.remove("tunnel_passphrase") {
                let (plain, raw, err) = decode_secret_field(&tpass, master_key);
                site.tunnel_passphrase = plain;
                site.tunnel_passphrase_raw = raw;
                if let Some(e) = err {
                    if site.tunnel_error.is_none() {
                        site.tunnel_error =
                            Some(format!("The stored tunnel passphrase cannot be used: {e}"));
                    }
                }
            }
            site.tunnel.hostkey = map.remove("tunnel_hostkey").unwrap_or_default();
            if let Some(tlp) = map.remove("tunnel_local_port") {
                if !tlp.trim().is_empty() {
                    match tlp.trim().parse::<u16>() {
                        Ok(p) => site.tunnel.local_port = p,
                        Err(_) if site.setting_error.is_none() => {
                            site.setting_error = Some(format!(
                                "Invalid stored setting 'tunnel_local_port' value '{tlp}'."
                            ));
                        }
                        Err(_) => {}
                    }
                }
            }

            // Secret extra fields are stored encrypted; decode those that
            // are, preserve undecodable ciphertext under a `_raw` sibling
            // key (never as a usable plaintext secret), and leave legacy
            // plaintext values untouched (re-encryption happens on save).
            let secret_keys: Vec<String> = map
                .keys()
                .filter(|k| is_secret_extra_field(k))
                .cloned()
                .collect();
            for key in secret_keys {
                let Some(value) = map.remove(&key) else { continue };
                if !is_encrypted_password(&value) {
                    map.insert(key, value);
                    continue;
                }
                match decode_secret_field(&value, master_key) {
                    (Some(plain), _, _) => {
                        // Decoded secrets live under the base key even when
                        // the file held them under a `_raw` sibling.
                        let base_key = key.strip_suffix("_raw").unwrap_or(&key).to_string();
                        map.insert(base_key, plain);
                    }
                    (_, raw, _) => {
                        let raw_key = if key.ends_with("_raw") {
                            key
                        } else {
                            format!("{key}_raw")
                        };
                        map.insert(raw_key, raw.unwrap_or(value));
                        if site.setting_error.is_none() {
                            site.setting_error = Some(
                                "A saved credential field could not be decrypted with the vault key and was preserved unreadable; re-enter it in the site settings"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
            site.extra_fields = map;
            if let Some(existing) = out.iter_mut().find(|s| s.name == site.name) {
                *existing = site;
            } else {
                out.push(site);
            }
        };

        for (index, raw_line) in ini_text.lines().enumerate() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                if trimmed[1..trimmed.len() - 1].trim().is_empty() {
                    return Err("Empty session section name".to_string());
                }
                flush_section(current_name.take(), &mut current_fields, &mut store.sites);
                current_name = Some(unescape_ini_value(&trimmed[1..trimmed.len() - 1]));
                continue;
            }
            if trimmed.starts_with('[') {
                return Err(format!("Malformed session section header: {trimmed}"));
            }
            if current_name.is_none() || !line.contains('=') {
                // The line may hold a credential in a form the parser did
                // not recognise; its number locates it without repeating it.
                return Err(format!(
                    "Malformed session store line {}: a setting outside a section, or without '='",
                    index + 1
                ));
            }
            if let Some((key, value)) = line.split_once('=') {
                let clean_key = key.trim().to_ascii_lowercase();
                let value_check = value.trim();
                if clean_key.is_empty() { return Err("Empty session setting name".to_string()); }
                if clean_key == "protocol" && ProtocolScheme::parse(value_check).is_none() {
                    return Err(format!("Invalid stored protocol '{value_check}'"));
                }
                if clean_key == "port" && !value_check.parse::<u16>().is_ok_and(|port| port > 0) {
                    return Err(format!("Invalid stored port '{value_check}'"));
                }
                // Leading blanks go before unescaping, so an escaped one is kept.
                let raw_val = value.trim_start_matches([' ', '\t']);
                current_fields.push((clean_key, unescape_ini_value(raw_val)));
            }
        }
        flush_section(current_name, &mut current_fields, &mut store.sites);
        Ok(store)
    }

    pub fn serialize_ini(&self, master_key: Option<&SessionMasterKey>) -> Result<String, String> {
        let mut out = String::from("# SSHBoss saved sessions\n\n");
        for site in &self.sites {
            out.push('[');
            out.push_str(&escape_ini_value(&site.name));
            out.push_str("]\n");
            push_ini_field(&mut out, "protocol", site.protocol.as_str());
            if !site.host.is_empty() {
                push_ini_field(&mut out, "host", &site.host);
            }
            if site.port != 0 {
                push_ini_field(&mut out, "port", &site.port.to_string());
            }
            if !site.username.is_empty() {
                push_ini_field(&mut out, "username", &site.username);
            }
            if let Some(enc_pw) = encode_secret_field(
                site.password.as_deref(),
                site.password_raw.as_deref(),
                master_key,
            )? {
                push_ini_field(&mut out, "password", &enc_pw);
            }
            if let Some(enc_kp) = encode_secret_field(
                site.key_passphrase.as_deref(),
                site.key_passphrase_raw.as_deref(),
                master_key,
            )? {
                push_ini_field(&mut out, "key_passphrase", &enc_kp);
            }
            if let Some(pk) = site.private_key.as_deref().filter(|s| !s.is_empty()) {
                push_ini_field(&mut out, "private_key", pk);
            }
            if let Some(hk) = site.hostkey.as_deref().filter(|s| !s.is_empty()) {
                push_ini_field(&mut out, "hostkey", hk);
            }
            if !site.remote_directory.is_empty() {
                push_ini_field(&mut out, "remote_directory", &site.remote_directory);
            }
            if !site.local_directory.is_empty() {
                push_ini_field(&mut out, "local_directory", &site.local_directory);
            }
            if !site.preset.is_empty() {
                push_ini_field(&mut out, "preset", &site.preset);
            }
            if let Some(ts) = site.last_used {
                push_ini_field(&mut out, "last_used", &ts.to_string());
            }

            if !site.proxy_method.is_empty() {
                push_ini_field(&mut out, "proxy_method", &site.proxy_method);
            }
            if !site.proxy_host.is_empty() {
                push_ini_field(&mut out, "proxy_host", &site.proxy_host);
            }
            if site.proxy_port != 0 {
                push_ini_field(&mut out, "proxy_port", &site.proxy_port.to_string());
            }
            if !site.proxy_username.is_empty() {
                push_ini_field(&mut out, "proxy_username", &site.proxy_username);
            }
            if let Some(enc_ppw) = encode_secret_field(
                site.proxy_password.as_deref(),
                site.proxy_password_raw.as_deref(),
                master_key,
            )? {
                push_ini_field(&mut out, "proxy_password", &enc_ppw);
            }
            if !site.proxy_command.is_empty() {
                push_ini_field(&mut out, "proxy_command", &site.proxy_command);
            }
            if !site.proxy_exclude.is_empty() {
                push_ini_field(&mut out, "proxy_exclude", &site.proxy_exclude);
            }
            if !site.proxy_dns.is_empty() {
                push_ini_field(&mut out, "proxy_dns", &site.proxy_dns);
            }
            if site.proxy_localhost {
                push_ini_field(&mut out, "proxy_localhost", "1");
            }

            if site.tunnel.enabled {
                push_ini_field(&mut out, "tunnel", "1");
                if !site.tunnel.host.is_empty() {
                    push_ini_field(&mut out, "tunnel_host", &site.tunnel.host);
                }
                if site.tunnel.port != 0 {
                    push_ini_field(&mut out, "tunnel_port", &site.tunnel.port.to_string());
                }
                if !site.tunnel.username.is_empty() {
                    push_ini_field(&mut out, "tunnel_username", &site.tunnel.username);
                }
                if let Some(enc_tpw) = encode_secret_field(
                    site.tunnel.password.as_deref(),
                    site.tunnel_password_raw.as_deref(),
                    master_key,
                )? {
                    push_ini_field(&mut out, "tunnel_password", &enc_tpw);
                }
                if let Some(tpk) = site.tunnel.keyfile.as_deref().filter(|s| !s.is_empty()) {
                    push_ini_field(&mut out, "tunnel_private_key", tpk);
                }
                if let Some(enc_tpass) = encode_secret_field(
                    site.tunnel_passphrase.as_deref(),
                    site.tunnel_passphrase_raw.as_deref(),
                    master_key,
                )? {
                    push_ini_field(&mut out, "tunnel_passphrase", &enc_tpass);
                }
                if !site.tunnel.hostkey.is_empty() {
                    push_ini_field(&mut out, "tunnel_hostkey", &site.tunnel.hostkey);
                }
                if site.tunnel.local_port != 0 {
                    push_ini_field(&mut out, "tunnel_local_port", &site.tunnel.local_port.to_string());
                }
            }

            for (extra_k, extra_v) in &site.extra_fields {
                // Credential-bearing extra fields are encrypted at rest
                // exactly like the typed secret fields. Ciphertext being
                // preserved verbatim (undecodable `_raw` siblings) passes
                // through; serializing a plaintext secret without a master
                // key is refused rather than written to disk in the clear.
                let rendered = if is_secret_extra_field(extra_k)
                    && !extra_v.is_empty()
                    && !is_encrypted_password(extra_v)
                {
                    let key = master_key.ok_or_else(|| {
                        format!(
                            "Refusing to serialize secret field `{extra_k}` without the vault master key"
                        )
                    })?;
                    encrypt_password(extra_v, key).map_err(|e| e.to_string())?
                } else {
                    extra_v.clone()
                };
                push_ini_field(&mut out, extra_k, &rendered);
            }
            out.push('\n');
        }
        Ok(out)
    }

    pub fn load_from_dir(config_dir: &Path, vault: &dyn SecretVault) -> Result<Self, String> {
        let text = vault.read_session_ini(config_dir).map_err(|e| e.to_string())?;
        Self::parse_ini(&text, Some(&Self::vault_key(config_dir, vault)?))
    }

    pub(crate) fn vault_key(config_dir: &Path, vault: &dyn SecretVault) -> Result<SessionMasterKey, String> {
        vault.master_key(config_dir).map(|key| SessionMasterKey::from_array(*key)).map_err(|e| e.to_string())
    }

    /// Commit sessions and new material together. Callers must not retry
    /// piecemeal on an error.
    pub fn save_with_materials(&self, config_dir: &Path, vault: &dyn SecretVault, materials: &[sshboss_platform::VaultMaterialImport<'_>]) -> Result<(), String> {
        self.save_with_materials_and_protected(config_dir, vault, materials, &[])
    }

    pub fn save_with_materials_and_protected(&self, config_dir: &Path, vault: &dyn SecretVault, materials: &[sshboss_platform::VaultMaterialImport<'_>], protected: &[sshboss_platform::VaultProtectedChange<'_>]) -> Result<(), String> {
        let rendered = Zeroizing::new(self.serialize_ini(Some(&Self::vault_key(config_dir, vault)?))?);
        vault.write_session_ini_with_materials(config_dir, &rendered, materials, protected).map_err(|e| e.to_string())
    }

    pub fn save_to_dir(&self, config_dir: &Path, vault: &dyn SecretVault) -> Result<(), String> {
        let rendered = Zeroizing::new(self.serialize_ini(Some(&Self::vault_key(config_dir, vault)?))?);
        vault.write_session_ini(config_dir, &rendered).map_err(|e| e.to_string())
    }

    pub fn find(&self, name: &str) -> Option<&StoredSite> {
        crate::find_by_name(&self.sites, name, |site| &site.name)
    }

    pub fn upsert(&mut self, mut site: StoredSite) {
        if let Some(existing) = self.sites.iter_mut().find(|s| s.name == site.name) {
            // Preserve unreadable raw secrets when caller leaves password unset
            if site.password.is_none() && site.password_raw.is_none() {
                site.password_raw = existing.password_raw.take();
                site.password_error = existing.password_error.take();
            }
            if site.key_passphrase.is_none() && site.key_passphrase_raw.is_none() {
                site.key_passphrase_raw = existing.key_passphrase_raw.take();
                site.key_passphrase_error = existing.key_passphrase_error.take();
            }
            let proxy_disabled = site.proxy_method.trim().is_empty()
                || site.proxy_method.trim().eq_ignore_ascii_case("none")
                || site.proxy_method.trim() == "0";
            if !proxy_disabled && site.proxy_password.is_none() && site.proxy_password_raw.is_none()
            {
                site.proxy_password_raw = existing.proxy_password_raw.take();
            }
            if site.tunnel.enabled {
                if site.tunnel.password.is_none() && site.tunnel_password_raw.is_none() {
                    site.tunnel_password_raw = existing.tunnel_password_raw.take();
                }
                if site.tunnel_passphrase.is_none() && site.tunnel_passphrase_raw.is_none() {
                    site.tunnel_passphrase_raw = existing.tunnel_passphrase_raw.take();
                }
            }
            *existing = site;
        } else {
            self.sites.push(site);
        }
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.sites.len();
        self.sites.retain(|s| s.name != name);
        self.sites.len() != before
    }

    pub fn rename(&mut self, old_name: &str, new_name: &str) -> bool {
        if new_name.trim().is_empty() || self.sites.iter().any(|s| s.name == new_name) {
            return false;
        }
        if let Some(site) = self.sites.iter_mut().find(|s| s.name == old_name) {
            site.name = new_name.to_string();
            return true;
        }
        false
    }

    pub fn folders(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for site in &self.sites {
            let (folder, _) = site.folder_and_leaf();
            if !folder.is_empty() {
                let mut cur = String::new();
                for seg in folder.split('/').filter(|s| !s.is_empty()) {
                    if !cur.is_empty() {
                        cur.push('/');
                    }
                    cur.push_str(seg);
                    set.insert(cur.clone());
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn remove_folder(&mut self, folder: &str) -> usize {
        if folder.is_empty() {
            return 0;
        }
        let prefix = format!("{folder}/");
        let before = self.sites.len();
        self.sites.retain(|s| !s.name.starts_with(&prefix));
        before - self.sites.len()
    }

    pub fn rename_folder(&mut self, old_folder: &str, new_folder: &str) -> usize {
        let valid_folder = |f: &str| {
            !f.is_empty()
                && !f.starts_with('/')
                && !f.ends_with('/')
                && !f.chars().any(char::is_control)
                && f.split('/')
                    .all(|seg| !seg.trim().is_empty() && seg != "." && seg != "..")
        };
        if !valid_folder(old_folder) || !valid_folder(new_folder) || old_folder == new_folder {
            return 0;
        }
        let old_prefix = format!("{old_folder}/");
        let new_prefix = format!("{new_folder}/");
        if new_folder.starts_with(&old_prefix) {
            return 0;
        }
        let has_collision = self.sites.iter().any(|s| {
            if let Some(rest) = s.name.strip_prefix(&old_prefix) {
                let target = format!("{new_prefix}{rest}");
                self.sites
                    .iter()
                    .any(|other| !other.name.starts_with(&old_prefix) && other.name == target)
            } else {
                false
            }
        });
        if has_collision {
            return 0;
        }
        let mut count = 0usize;
        for site in &mut self.sites {
            if let Some(rest) = site.name.strip_prefix(&old_prefix) {
                site.name = format!("{new_prefix}{rest}");
                count += 1;
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn malformed_store_is_not_treated_as_empty() {
        assert!(super::SessionStore::parse_ini("[broken\nhost=example\n", None).is_err());
        assert!(super::SessionStore::parse_ini("[site]\nport=abc\n", None).is_err());
        let malformed = super::SessionStore::parse_ini("[site]\nHost=example.test\nPassword hunter2\n", None)
            .err()
            .expect("a line without '=' is malformed");
        assert_eq!(malformed, "Malformed session store line 3: a setting outside a section, or without '='");
        assert!(!malformed.contains("hunter2"), "{malformed}");
        assert!(super::SessionStore::parse_ini("[site]\nprotocol=unknown\n", None).is_err());
    }

    use super::*;

    #[test]
    fn secret_extra_fields_encrypt_at_rest_and_preserve_ciphertext_under_wrong_key() {
        let key_a = SessionMasterKey::from_array([0x44; 32]);
        let key_b = SessionMasterKey::from_array([0x55; 32]);

        let mut store = SessionStore::new();
        let mut site = StoredSite::new("bucket/main", ProtocolScheme::S3, "s3.example.com");
        site.username = "AKIDEXAMPLE".to_string();
        site.extra_fields.insert("s3_session_token".to_string(), "sts-token-value".to_string());
        site.extra_fields.insert(
            "tunnel_hop_password_0123456789abcdef0123456789abcdef".to_string(),
            "hop-secret".to_string(),
        );
        site.extra_fields.insert("s3_region".to_string(), "eu-west-1".to_string());
        store.upsert(site);

        // Plaintext secrets never reach the serialized text; the
        // non-secret extra field stays readable.
        let ini_text = store.serialize_ini(Some(&key_a)).unwrap();
        assert!(!ini_text.contains("sts-token-value"), "{ini_text}");
        assert!(!ini_text.contains("hop-secret"), "{ini_text}");
        assert!(ini_text.contains("s3_region=eu-west-1"), "{ini_text}");
        // Serializing without a master key refuses instead of leaking.
        assert!(store.serialize_ini(None).is_err());

        // Under the wrong key the ciphertext is preserved under `_raw`
        // siblings, never surfaced as a usable plaintext secret.
        let loaded_wrong = SessionStore::parse_ini(&ini_text, Some(&key_b)).unwrap();
        let wrong = loaded_wrong.find("bucket/main").unwrap();
        assert!(!wrong.extra_fields.contains_key("s3_session_token"));
        assert!(wrong.extra_fields.contains_key("s3_session_token_raw"));
        assert!(!wrong.extra_fields.contains_key("tunnel_hop_password_0123456789abcdef0123456789abcdef"));
        assert!(wrong.setting_error.is_some());

        // Re-saving under the wrong key keeps the original ciphertext
        // decryptable under the right key.
        let resaved = loaded_wrong.serialize_ini(Some(&key_b)).unwrap();
        let recovered = SessionStore::parse_ini(&resaved, Some(&key_a)).unwrap();
        let site = recovered.find("bucket/main").unwrap();
        assert_eq!(site.extra_fields.get("s3_session_token").map(String::as_str), Some("sts-token-value"));
        assert_eq!(
            site.extra_fields.get("tunnel_hop_password_0123456789abcdef0123456789abcdef").map(String::as_str),
            Some("hop-secret")
        );
        assert!(!site.extra_fields.contains_key("s3_session_token_raw"));

        // Legacy plaintext files still load and are encrypted on save.
        let legacy = "[bucket]\nprotocol=s3\nhost=s3.example.com\nusername=AKIDEXAMPLE\ns3_session_token=plain-token\n";
        let loaded = SessionStore::parse_ini(legacy, Some(&key_a)).unwrap();
        let mut legacy_store = SessionStore::new();
        legacy_store.upsert(loaded.find("bucket").unwrap().clone());
        let rewritten = legacy_store.serialize_ini(Some(&key_a)).unwrap();
        assert!(!rewritten.contains("plain-token"), "{rewritten}");
    }

    #[test]
    fn ini_escaping_and_unreadable_secret_preservation_match_cpp_store() {
        let key_a = SessionMasterKey::from_array([0x11; 32]);
        let key_b = SessionMasterKey::from_array([0x22; 32]);

        let mut store = SessionStore::new();
        let mut prod = StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.5");
        prod.username = "deploy".to_string();
        prod.password = Some("s3cr3t\twith\ttabs".to_string());
        prod.remote_directory = "/srv\twith\ttab\nand\nline".to_string();
        store.upsert(prod);

        let ini_text = store.serialize_ini(Some(&key_a)).unwrap();
        assert!(ini_text.contains("remote_directory=/srv\\twith\\ttab\\nand\\nline\n"));

        // Load under a DIFFERENT master key (`key_b`): `prod/app` keeps `password_raw`
        let mut loaded_wrong_key = SessionStore::parse_ini(&ini_text, Some(&key_b)).unwrap();
        let site_wrong = loaded_wrong_key.find("prod/app").unwrap();
        assert!(site_wrong.password.is_none());
        assert!(site_wrong.password_raw.is_some());
        assert_eq!(site_wrong.remote_directory, "/srv\twith\ttab\nand\nline");

        // Add an unrelated site and re-save under `key_b`: `prod/app`'s original
        // ciphertext MUST survive intact and still decrypt under `key_a`!
        let staging = StoredSite::new("staging/web", ProtocolScheme::Webdavs, "example.org");
        loaded_wrong_key.upsert(staging);
        let resaved_ini = loaded_wrong_key.serialize_ini(Some(&key_b)).unwrap();

        let recovered = SessionStore::parse_ini(&resaved_ini, Some(&key_a)).unwrap();
        assert_eq!(
            recovered.find("prod/app").unwrap().password.as_deref(),
            Some("s3cr3t\twith\ttabs")
        );
        assert_eq!(recovered.folders(), vec!["prod", "staging"]);
    }

    #[test]
    fn key_passphrase_round_trip_and_unreadable_secret_preservation() {
        let key_a = SessionMasterKey::from_array([0x33; 32]);
        let key_b = SessionMasterKey::from_array([0x44; 32]);

        let mut store = SessionStore::new();
        let mut prod = StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.5");
        prod.username = "deploy".to_string();
        prod.password = Some("user-secret".to_string());
        prod.key_passphrase = Some("key-secret".to_string());
        store.upsert(prod);

        let ini_text = store.serialize_ini(Some(&key_a)).unwrap();
        assert!(ini_text.contains("key_passphrase="), "{ini_text}");
        assert!(!ini_text.contains("key-secret"), "key password must be encrypted at rest");
        assert!(!ini_text.contains("user-secret"), "password must be encrypted at rest");

        // Round trip under the right key: both secrets come back.
        let loaded = SessionStore::parse_ini(&ini_text, Some(&key_a)).unwrap();
        let site = loaded.find("prod/app").unwrap();
        assert_eq!(site.password.as_deref(), Some("user-secret"));
        assert_eq!(site.key_passphrase.as_deref(), Some("key-secret"));
        assert!(site.key_passphrase_raw.is_none());
        assert!(site.summary().has_key_passphrase);
        assert!(site.summary().has_password);
        assert!(!site.summary().has_unreadable_secret);

        // Under a different key the ciphertext is preserved verbatim through
        // unrelated edits and still decrypts under the right key afterwards.
        let mut loaded_wrong_key = SessionStore::parse_ini(&ini_text, Some(&key_b)).unwrap();
        let site_wrong = loaded_wrong_key.find("prod/app").unwrap();
        assert!(site_wrong.key_passphrase.is_none());
        assert!(site_wrong.key_passphrase_raw.is_some());
        assert!(site_wrong.password_raw.is_some());
        assert!(site_wrong.summary().has_unreadable_secret);

        let staging = StoredSite::new("staging/web", ProtocolScheme::Sftp, "example.org");
        loaded_wrong_key.upsert(staging);
        let resaved_ini = loaded_wrong_key.serialize_ini(Some(&key_b)).unwrap();
        assert!(resaved_ini.contains("key_passphrase=sshboss1$"));

        let recovered = SessionStore::parse_ini(&resaved_ini, Some(&key_a)).unwrap();
        let site = recovered.find("prod/app").unwrap();
        assert_eq!(site.key_passphrase.as_deref(), Some("key-secret"));
        assert_eq!(site.password.as_deref(), Some("user-secret"));

        // An unrelated re-save that leaves the key password unset keeps the
        // unreadable ciphertext instead of wiping it.
        let recovered_wrong = SessionStore::parse_ini(&resaved_ini, Some(&key_b)).unwrap();
        let mut rebuilt = StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.5");
        rebuilt.username = "deploy".to_string();
        let mut combined = recovered_wrong;
        combined.upsert(rebuilt);
        let combined_ini = combined.serialize_ini(Some(&key_b)).unwrap();
        let final_load = SessionStore::parse_ini(&combined_ini, Some(&key_a)).unwrap();
        assert_eq!(
            final_load.find("prod/app").unwrap().key_passphrase.as_deref(),
            Some("key-secret")
        );
    }

    #[test]
    fn session_and_nested_folder_rename_preserve_secrets_and_reject_collisions() {
        let mut store = SessionStore::new();
        let mut s1 = StoredSite::new("Prod/Web/node1", ProtocolScheme::Sftp, "10.0.0.1");
        s1.password = Some("pw1".to_string());
        store.upsert(s1);
        store.upsert(StoredSite::new("Prod/Web/node2", ProtocolScheme::Sftp, "10.0.0.2"));
        store.upsert(StoredSite::new("Prod/Api/node1", ProtocolScheme::Sftp, "10.0.0.3"));

        // Collision (`Prod/Api/node1` already exists) is refused cleanly.
        assert_eq!(store.rename_folder("Prod/Web", "Prod/Api"), 0);
        // Self-descendant move (`Prod` -> `Prod/Sub`) is refused cleanly.
        assert_eq!(store.rename_folder("Prod", "Prod/Sub"), 0);

        // Nested folder rename (`Prod/Web` -> `Prod/Edge`) updates matching sites and preserves secrets.
        assert_eq!(store.rename_folder("Prod/Web", "Prod/Edge"), 2);
        assert!(store.find("Prod/Web/node1").is_none());
        assert_eq!(
            store.find("Prod/Edge/node1").unwrap().password.as_deref(),
            Some("pw1")
        );
        assert!(store.find("Prod/Edge/node2").is_some());

        // Single-site rename rejects existing destination and renames cleanly otherwise.
        assert!(!store.rename("Prod/Edge/node1", "Prod/Api/node1"));
        assert!(store.rename("Prod/Edge/node1", "Prod/Edge/primary"));
        assert_eq!(
            store.find("Prod/Edge/primary").unwrap().password.as_deref(),
            Some("pw1")
        );
    }
}

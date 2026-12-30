//! Connection-pooled Commander tabs (`TabRuntime`), local-to-local tabs,
//! session JSON <-> `ParsedSiteSpec` conversion, and SSH host-key challenges.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use sshboss_engine::byte_size::parse_byte_size;
use sshboss_engine::session_store::{SessionStore, StoredSite};
use sshboss_engine::url_and_raw::{
    apply_env_credential_fallbacks, connect_site_spec, site_spec_from_stored,
    stored_site_from_spec, validate_session_settings, validate_ssh_connection_policy, GuiConnectError,
    GuiHostKeyChallenge, ParsedSiteSpec,
};
use sshboss_platform::gui_os::default_os_username;
use sshboss_platform::SecretVault;
use sshboss_proto::RemoteSession;
use sshboss_types::{ProtocolScheme, SessionConfig, TabSummary, TunnelConfig};
use serde_json::{json, Value};

use crate::text_field;

#[derive(Clone)]
pub struct TabRuntime {
    pub id: u64,
    pub name: String,
    pub site_name: Option<String>,
    pub is_local: bool,
    pub connected: bool,
    pub local_dir: String,
    pub remote_dir: String,
    pub other_local_dir: String,
    pub observed_hostkey: String,
    pub hostkey_role: String,
    pub hostkey_changed: bool,
    pub error: String,
    pub spec: Option<ParsedSiteSpec>,
    pub session_json: Value,
    pub remote: Option<Arc<dyn RemoteSession>>,
}

impl TabRuntime {
    pub fn hostkey_challenge_json(&self) -> Value {
        let (host, port) = if self.hostkey_role == "tunnel" {
            let h = self
                .spec
                .as_ref()
                .and_then(|s| s.session.tunnel.as_ref().map(|t| t.host.clone()))
                .unwrap_or_default();
            let p = self
                .spec
                .as_ref()
                .and_then(|s| s.session.tunnel.as_ref().map(|t| if t.port == 0 { 22 } else { t.port }))
                .unwrap_or(22);
            (h, p)
        } else {
            let h = self
                .spec
                .as_ref()
                .map(|s| s.session.host.clone())
                .unwrap_or_default();
            let p = self
                .spec
                .as_ref()
                .map(|s| {
                    if s.session.port == 0 {
                        s.session.protocol.default_port()
                    } else {
                        s.session.port
                    }
                })
                .unwrap_or(22);
            (h, p)
        };
        json!({
            "tab": self.id,
            "host": host,
            "port": port,
            "fingerprint": self.observed_hostkey,
            "role": self.hostkey_role,
            "changed": self.hostkey_changed,
        })
    }

    pub fn describe(&self) -> TabSummary {
        let mut redacted = self.session_json.clone();
        if let Some(obj) = redacted.as_object_mut() {
            strip_secret_fields(obj);
        }
        let is_desktop = self.spec.as_ref().map(|s| s.session.protocol.is_remote_desktop()).unwrap_or(false);
        let protocol = self.spec.as_ref().map(|s| s.session.protocol.as_str().to_string()).unwrap_or_else(|| {
            redacted.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string()
        });
        let can_install_ssh_key = crate::commander_logic::can_install_ssh_key_for_protocol(
            self.connected,
            self.is_local,
            &protocol,
        );
        TabSummary {
            id: self.id,
            name: self.name.clone(),
            connected: self.connected,
            is_local: self.is_local,
            is_desktop,
            can_install_ssh_key,
            protocol,
            local_dir: self.local_dir.clone(),
            remote_dir: if self.is_local { self.other_local_dir.clone() } else { self.remote_dir.clone() },
            other_local_dir: self.other_local_dir.clone(),
            session: redacted,
            site: self.site_name.clone(),
            observed_hostkey: self.observed_hostkey.clone(),
            error: self.error.clone(),
        }
    }
}

/// Session fields that carry a secret, and the switches that say what to do
/// with a stored one. Neither may reach the page.
const SECRET_SESSION_FIELDS: &[&str] = &[
    "password",
    "key_passphrase",
    "proxy_password",
    "tunnel_password",
    "tunnel_passphrase",
    "s3_session_token",
    "s3_sts_access_key_id",
    "s3_sts_secret_access_key",
    "clear_password",
    "clear_key_passphrase",
    "clear_proxy_password",
    "keep_password",
    "keep_key_passphrase",
    "keep_proxy_password",
    "keep_tunnel_password",
    "keep_tunnel_passphrase",
];

pub fn strip_secret_fields(session: &mut serde_json::Map<String, Value>) {
    for key in SECRET_SESSION_FIELDS {
        session.remove(*key);
    }
    // Per-hop credentials are keyed by hop identity, so they cannot be
    // listed above; neither may an unresolved keep marker reach the page.
    let internal: Vec<String> = session
        .keys()
        .filter(|key| {
            sshboss_engine::jump_keys::is_hop_secret_field(key)
                || sshboss_engine::jump_keys::is_hop_keep_marker(key)
        })
        .cloned()
        .collect();
    for key in internal {
        session.remove(&key);
    }
}

pub fn parse_tab_id_value(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => parse_tab_id_str(Some(s.as_str())),
        _ => None,
    }
}

pub fn parse_tab_id_str(raw: Option<&str>) -> Option<u64> {
    raw?.trim().parse().ok()
}

pub fn session_is_local(session: &Value) -> bool {
    let proto = session
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    proto == "local"
        || proto == "file"
        || session
            .get("is_local")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

pub fn stored_site_to_gui_json(site: &StoredSite) -> Value {
    let proto = site.protocol.as_str();
    let has_password = site.password.as_ref().is_some_and(|p| !p.is_empty())
        || site.password_raw.as_ref().is_some_and(|p| !p.is_empty());
    let has_key_passphrase = site.key_passphrase.as_ref().is_some_and(|p| !p.is_empty())
        || site.key_passphrase_raw.as_ref().is_some_and(|p| !p.is_empty());
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), json!(site.name));
    if let Some((folder, _)) = site.name.rsplit_once('/') {
        obj.insert("folder".into(), json!(folder));
    } else {
        obj.insert("folder".into(), json!(""));
    }
    obj.insert("protocol".into(), json!(proto));
    obj.insert("is_local".into(), json!(site.protocol == ProtocolScheme::Local));
    obj.insert("host".into(), json!(site.host));
    obj.insert("port".into(), json!(site.port));
    obj.insert("username".into(), json!(site.username));
    obj.insert("has_password".into(), json!(has_password));
    obj.insert("sudo_password_auto".into(), json!(site.extra_fields.get("sudo_password_auto").is_some_and(|v| v == "1")));
    obj.insert("mosh".into(), json!(site.extra_fields.get("mosh").is_some_and(|v| v == "1")));
    obj.insert("mosh_port".into(), json!(site.extra_fields.get("mosh_port").cloned().unwrap_or_default()));
    obj.insert("auto_reconnect".into(), json!(crate::auto_reconnect::enabled(site)));
    obj.insert("auto_reconnect_seconds".into(), json!(crate::auto_reconnect::interval(site)));
    obj.insert("alt_hostname".into(), json!(site.extra_fields.get("alt_hostname").cloned().unwrap_or_default()));
    obj.insert("alt_port".into(), json!(effective_site_alt_port(site)));
    obj.insert("alt_fallback".into(), json!(site.extra_fields.get("alt_fallback").is_some_and(|v| v == "1")));
    obj.insert("has_key_passphrase".into(), json!(has_key_passphrase));
    obj.insert("has_unreadable_credential".into(), json!(site.summary().has_unreadable_secret));
    obj.insert(
        "keyfile".into(),
        json!(site.private_key.clone().unwrap_or_default()),
    );
    obj.insert(
        "hostkey".into(),
        json!(site.hostkey.clone().unwrap_or_default()),
    );
    obj.insert("initial_dir".into(), json!(site.remote_directory));
    obj.insert("local_dir".into(), json!(if site.protocol == ProtocolScheme::Local { site.local_directory.as_str() } else { "" }));
    obj.insert(
        "other_local_dir".into(),
        json!(site.extra_fields.get("other_local_dir").cloned().unwrap_or_default()),
    );
    obj.insert("preset".into(), json!(site.preset));
    obj.insert("last_used".into(), json!(site.last_used));
    obj.insert("proxy_method".into(), json!(site.proxy_method));
    obj.insert("proxy_host".into(), json!(site.proxy_host));
    obj.insert("proxy_port".into(), json!(site.proxy_port));
    obj.insert("proxy_username".into(), json!(site.proxy_username));
    obj.insert("has_proxy_password".into(), json!(site.proxy_password.as_ref().is_some_and(|p| !p.is_empty()) || site.proxy_password_raw.as_ref().is_some_and(|p| !p.is_empty())));
    obj.insert("proxy_command".into(), json!(site.proxy_command));
    obj.insert("proxy_dns".into(), json!(site.proxy_dns));
    obj.insert("proxy_localhost".into(), json!(site.proxy_localhost));
    obj.insert("proxy_exclude".into(), json!(site.proxy_exclude));
    obj.insert("tunnel".into(), json!(site.tunnel.enabled));
    obj.insert("tunnel_host".into(), json!(site.tunnel.host));
    obj.insert("tunnel_port".into(), json!(site.tunnel.port));
    obj.insert("tunnel_username".into(), json!(site.tunnel.username));
    obj.insert("tunnel_private_key".into(), json!(site.tunnel.keyfile));
    obj.insert("tunnel_local_port".into(), json!(site.tunnel.local_port));
    obj.insert("tunnel_error".into(), json!(site.tunnel_error.clone().unwrap_or_default()));
    obj.insert(
        "has_tunnel_password".into(),
        json!(site.tunnel.password.as_ref().is_some_and(|p| !p.is_empty())
            || site.tunnel_password_raw.as_ref().is_some_and(|p| !p.is_empty())),
    );
    obj.insert(
        "has_tunnel_passphrase".into(),
        json!(site.tunnel_passphrase.as_ref().is_some_and(|p| !p.is_empty())
            || site.tunnel_passphrase_raw.as_ref().is_some_and(|p| !p.is_empty())),
    );
    obj.insert(
        "tunnel_hostkey".into(),
        json!(site.tunnel.hostkey.clone()),
    );
    obj.insert(
        "has_s3_session_token".into(),
        json!(site.extra_fields.get("s3_session_token").is_some_and(|t| !t.is_empty())),
    );
    // The STS-minted pair that signs beside the token is likewise never
    // sent to the page; the marker only says a previous refresh is stored.
    obj.insert(
        "has_s3_sts_credentials".into(),
        json!(site.extra_fields.get("s3_sts_access_key_id").is_some_and(|t| !t.is_empty())
            && site.extra_fields.get("s3_sts_secret_access_key").is_some_and(|t| !t.is_empty())),
    );
    // Expiry is not a secret: the page needs it as a number to warn before
    // the provider starts rejecting the token (the generic extra_fields
    // copy below would otherwise surface it as a string).
    obj.insert(
        "s3_session_token_expires_at".into(),
        json!(site
            .extra_fields
            .get("s3_session_token_expires_at")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|v| *v > 0)),
    );
    for (k, v) in &site.extra_fields {
        if SECRET_SESSION_FIELDS.contains(&k.as_str())
            || sshboss_engine::jump_keys::is_hop_secret_field(k)
            || sshboss_engine::jump_keys::is_hop_keep_marker(k)
            || k.strip_suffix("_raw").is_some_and(|base| SECRET_SESSION_FIELDS.contains(&base))
        { continue; }
        obj.entry(k.clone()).or_insert_with(|| json!(v));
    }
    crate::commander_logic::enrich_gui_session_export_summary(Value::Object(obj))
}

fn u16_field(obj: &Value, key: &str, default: u16) -> Result<u16, String> {
    let number = match obj.get(key) {
        None | Some(Value::Null) => return Ok(default),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("Invalid numeric port in '{key}'."))?,
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(default);
            }
            t.parse::<u64>()
                .map_err(|_| format!("Port '{t}' must be an integer."))?
        }
        Some(_) => return Err(format!("Field '{key}' must be a port number.")),
    };
    u16::try_from(number).map_err(|_| format!("Port {number} is out of range (1..65535)."))
}

/// Trims a raw field already present in `spec`, rejecting control
/// characters with `control_msg` and dropping the field when empty.
fn normalize_raw_field(spec: &mut ParsedSiteSpec, key: &str, control_msg: &str) -> Result<(), String> {
    let Some(val) = spec.raw_fields.get(key).cloned() else {
        return Ok(());
    };
    let trimmed = val.trim();
    if trimmed.chars().any(char::is_control) {
        return Err(control_msg.to_string());
    }
    if trimmed.is_empty() {
        spec.raw_fields.remove(key);
    } else {
        spec.raw_fields.insert(key.to_string(), trimmed.to_string());
    }
    Ok(())
}

/// Parses a GUI session JSON object (optionally inheriting stored credentials
/// from `site_name` when `password` is omitted) into a validated `ParsedSiteSpec`.
pub fn parse_gui_session_spec(
    session: &Value,
    site_name: Option<&str>,
    config_root: &Path,
    vault: &dyn SecretVault,
) -> Result<(ParsedSiteSpec, Value), String> {
    if !session.is_object() {
        return Err("The session must be a JSON object.".to_string());
    }

    let stored_base = if let Some(sname) = site_name.map(str::trim).filter(|s| !s.is_empty()) {
        let store = SessionStore::load_from_dir(config_root, vault)?;
        Some(store.find(sname).cloned().ok_or_else(|| format!("Saved site {sname:?} no longer exists."))?)
    } else {
        None
    };

    let proto_str = {
        let s = text_field(session, "protocol").to_string();
        if !s.trim().is_empty() {
            s.trim().to_ascii_lowercase()
        } else if let Some(ref b) = stored_base {
            b.protocol.as_str().to_string()
        } else {
            "sftp".to_string()
        }
    };

    let protocol = ProtocolScheme::parse(&proto_str)
        .ok_or_else(|| format!("Unsupported protocol '{proto_str}'."))?;

    let host = {
        let h = text_field(session, "host").to_string();
        if !h.trim().is_empty() {
            h.trim().to_string()
        } else if let Some(ref b) = stored_base {
            b.host.clone()
        } else {
            String::new()
        }
    };
    if protocol != ProtocolScheme::Local && host.is_empty() {
        return Err("A host name is required.".to_string());
    }
    if host.chars().any(char::is_control) {
        return Err("Host name contains invalid control characters.".to_string());
    }

    let default_port = stored_base
        .as_ref()
        .map(|b| b.port)
        .filter(|p| *p > 0)
        .unwrap_or_else(|| protocol.default_port());
    let port = {
        let p = u16_field(session, "port", default_port)?;
        if p == 0 {
            protocol.default_port()
        } else {
            p
        }
    };

    let stored_alt_port = stored_base.as_ref().and_then(site_alt_port);
    let default_alt_port = stored_alt_port.unwrap_or(port);
    let explicit_zero_alt_port = matches!(session.get("alt_port"), Some(Value::Number(n)) if n.as_u64() == Some(0))
        || matches!(session.get("alt_port"), Some(Value::String(text)) if text.trim() == "0");
    if protocol != ProtocolScheme::Local && explicit_zero_alt_port {
        return Err("Alt Port 0 is out of range (1..65535).".to_string());
    }
    let alt_port = {
        let p = u16_field(session, "alt_port", default_alt_port)?;
        if p == 0 { port } else { p }
    };

    let username = {
        let u = text_field(session, "username").to_string();
        if !u.is_empty() {
            u
        } else if let Some(ref b) = stored_base {
            b.username.clone()
        } else if matches!(
            protocol,
            ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh | ProtocolScheme::Telnet
        ) {
            // A Telnet login name is the OS account the server hosts, so it
            // starts from the same default an SSH site does.
            default_os_username()
        } else {
            String::new()
        }
    };

    let password = match session.get("password").and_then(Value::as_str) {
        Some(pw) if !pw.is_empty() => Some(pw.to_string()),
        Some(_) => {
            if session
                .get("clear_password")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                None
            } else {
                stored_base.as_ref().and_then(|b| b.password.clone())
            }
        }
        None => stored_base.as_ref().and_then(|b| b.password.clone()),
    };

    let keyfile = {
        let k = text_field(session, "keyfile").to_string();
        if !k.trim().is_empty() {
            Some(k.trim().to_string())
        } else if session.get("keyfile").is_some() {
            None
        } else {
            stored_base.as_ref().and_then(|b| b.private_key.clone())
        }
    };

    let hostkey = {
        let hk = text_field(session, "hostkey").to_string();
        if !hk.trim().is_empty() {
            Some(hk.trim().to_string())
        } else if session.get("hostkey").is_some() {
            None
        } else {
            stored_base.as_ref().and_then(|b| b.hostkey.clone())
        }
    };

    let initial_dir = {
        let r = text_field(session, "initial_dir").to_string();
        if !r.is_empty() {
            r
        } else if let Some(ref b) = stored_base {
            b.remote_directory.clone()
        } else {
            String::new()
        }
    };

    let local_dir = if protocol == ProtocolScheme::Local {
        let l = text_field(session, "local_dir").to_string();
        if !l.is_empty() { l } else { stored_base.as_ref().map(|b| b.local_directory.clone()).unwrap_or_default() }
    } else {
        // Remote connections always use the device's local default. Neither
        // imported settings nor fields sent with the connection select a folder.
        String::new()
    };

    // A session that says whether it uses a tunnel states the whole tunnel, so
    // an empty field in it is a cleared one. Without that switch the stored
    // tunnel fills in what is missing. A stored password is always kept: the
    // page never receives one and so cannot send it back.
    let tunnel_switch = session.get("tunnel").and_then(Value::as_bool);
    let stored_tunnel = stored_base.as_ref().map(|b| &b.tunnel);
    let inherited_tunnel = stored_tunnel.filter(|_| tunnel_switch.is_none());
    let tunnel_text = |key: &str, stored: Option<&str>| {
        let typed = text_field(session, key).to_string();
        if typed.is_empty() { stored.unwrap_or_default().to_string() } else { typed }
    };
    let tunnel_host = tunnel_text("tunnel_host", inherited_tunnel.map(|t| t.host.as_str()));
    let tunnel_keyfile = tunnel_text("tunnel_private_key", inherited_tunnel.and_then(|t| t.keyfile.as_deref()));
    let tunnel_password = tunnel_text("tunnel_password", stored_tunnel.and_then(|t| t.password.as_deref()));
    let tunnel_enabled = tunnel_switch.unwrap_or_else(|| {
        !text_field(session, "tunnel_host").trim().is_empty() || inherited_tunnel.is_some_and(|t| t.enabled)
    });
    let tunnel = TunnelConfig {
        enabled: tunnel_enabled,
        host: tunnel_host,
        port: u16_field(session, "tunnel_port", inherited_tunnel.map(|t| t.port).filter(|p| *p > 0).unwrap_or(22))?,
        username: tunnel_text("tunnel_username", inherited_tunnel.map(|t| t.username.as_str())),
        password: (!tunnel_password.is_empty()).then_some(tunnel_password),
        keyfile: (!tunnel_keyfile.is_empty()).then_some(tunnel_keyfile),
        hostkey: tunnel_text("tunnel_hostkey", inherited_tunnel.map(|t| t.hostkey.as_str())),
        local_port: u16_field(session, "tunnel_local_port", inherited_tunnel.map(|t| t.local_port).unwrap_or(0))?,
    };

    let mut spec = if let Some(ref b) = stored_base {
        site_spec_from_stored(b)?
    } else {
        ParsedSiteSpec::default()
    };
    // A typed tunnel key passphrase wins over the stored one; an empty field
    // falls back to it (same rule as the passwords). It only applies to an
    // enabled tunnel - a typed passphrase for a disabled tunnel is dropped,
    // exactly like the tunnel password.
    if tunnel_enabled {
        if let Some(tp) = session
            .get("tunnel_passphrase")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            spec.raw_fields.insert("tunnel_passphrase".to_string(), tp.to_string());
        }
    }

    spec.session = SessionConfig {
        name: text_field(session, "name").to_string(),
        protocol,
        host: host.clone(),
        port,
        username: username.clone(),
        password,
        keyfile: keyfile.clone(),
        hostkey: hostkey.clone().unwrap_or_default(),
        initial_dir: initial_dir.clone(),
        local_dir: local_dir.clone(),
        tunnel: tunnel.enabled.then(|| tunnel.clone()),
    };
    spec.session.keyfile = keyfile.clone();
    spec.passphrase = match session
        .get("key_passphrase")
        .and_then(Value::as_str)
    {
        Some(pp) if !pp.is_empty() => Some(pp.to_string()),
        Some(_) => {
            if session
                .get("clear_key_passphrase")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                None
            } else {
                stored_base.as_ref().and_then(|b| b.key_passphrase.clone())
            }
        }
        None => stored_base.as_ref().and_then(|b| b.key_passphrase.clone()),
    };
    if let Some(preset) = session.get("preset").and_then(Value::as_str) {
        if preset.chars().any(char::is_control) {
            return Err("Preset name contains invalid control characters.".to_string());
        }
        spec.preset_name = preset.trim().to_string();
    } else if let Some(ref base) = stored_base {
        spec.preset_name = base.preset.clone();
    }

    // Never ignore a malformed chain: doing so could connect without the
    // routing the caller intended.
    if session.get("tunnel_prior_hops").is_some_and(|value| !value.is_string()) {
        return Err("Additional SSH jumps must be a JSON array encoded as text.".to_string());
    }
    // Extra protocol fields (`s3_*`, `ftp_*`, `tls_*`, `proxy_*`)
    let extra_keys = [
        "other_local_dir",
        "color",
        "note",
        "sudo_password_auto",
        "mosh",
        "mosh_port",
        "alt_hostname",
        "alt_fallback",
        "s3_session_token",
        "s3_session_token_expires_at",
        "s3_region",
        "s3_protocol",
        "s3_url_style",
        "s3_sse_algorithm",
        "s3_sse_kms_key_id",
        "s3_acl",
        "s3_storage_class",
        "s3_metadata",
        "s3_request_payer",
        "s3_multipart_threshold",
        "s3_min_part_size",
        "s3_token_refresh",
        "s3_token_refresh_duration_secs",
        "s3_sts_endpoint",
        "ftp_pasv_mode",
        "ftp_account",
        "ftp_use_mlsd",
        "ftp_force_pasv_ip",
        "ftps",
        "min_tls_version",
        "max_tls_version",
        "tls_certificate_file",
        "tls_certificate_key_file",
        "ca_certificate_file",
        "ca_certificate_dir",
        "pinned_public_key",
        "certificate",
        "proxy_method",
        "proxy_host",
        "proxy_port",
        "proxy_username",
        "proxy_password",
        "proxy_command",
        "proxy_exclude",
        "proxy_dns",
        "proxy_localhost",
        "tunnel_prior_hops",
        "rdp_domain",
        "rdp_security",
        "rdp_app",
        "rdp_color_depth",
        "rdp_width",
        "rdp_height",
        "rdp_fullscreen",
        "rdp_drive_redirection",
        "rdp_audio_mode",
        "rdp_clipboard",
        "rdp_audio_capture",
        "rdp_drives",
        "rdp_compression",
        "x2go_session_type",
        "x2go_command",
        "x2go_link",
        "x2go_pack",
    ];
    for k in extra_keys {
        if let Some(v) = session.get(k) {
            match v {
                Value::String(s) => {
                    spec.raw_fields.insert(k.to_string(), s.clone());
                }
                Value::Bool(b) => {
                    spec.raw_fields
                        .insert(k.to_string(), if *b { "1" } else { "0" }.to_string());
                }
                Value::Number(n) => {
                    spec.raw_fields.insert(k.to_string(), n.to_string());
                }
                _ => {}
            }
        }
    }
    // Write-only per-hop credentials in the typed jump list are extracted
    // into their own session fields before anything is stored or dialed;
    // the list itself only keeps the `has_*` markers. A hop that declares a
    // stored credential keeps the stored site's value (the page never
    // receives it); when this parse has no stored base (a fresh save), a
    // keep marker is left for the save handler to resolve from the store.
    if session.get("tunnel_prior_hops").is_some() {
        let typed = spec.raw_fields.get("tunnel_prior_hops").cloned().unwrap_or_default();
        let (sanitized, extracted) = sshboss_engine::jump_keys::extract_prior_hop_secrets(&typed)?;
        let stored_fields = stored_base.as_ref().map(|base| &base.extra_fields);
        sshboss_engine::jump_keys::apply_extracted_hop_secrets(
            &mut spec.raw_fields,
            &extracted,
            &|field| stored_fields.and_then(|fields| fields.get(field)).cloned(),
        );
        if sanitized.trim().is_empty() {
            spec.raw_fields.remove("tunnel_prior_hops");
        } else {
            spec.raw_fields.insert("tunnel_prior_hops".to_string(), sanitized);
        }
    }
    if protocol != ProtocolScheme::Local {
        spec.raw_fields.remove("other_local_dir");
    } else {
        normalize_raw_field(
            &mut spec,
            "other_local_dir",
            "The other_local_dir must not contain control characters.",
        )?;
    }
    if session.get("alt_hostname").is_some_and(|v| !v.is_string()) ||
        session.get("alt_fallback").is_some_and(|v| !v.is_boolean()) {
        return Err("Invalid alternate hostname settings.".to_string());
    }
    if protocol != ProtocolScheme::Local && (session.get("alt_port").is_some() || stored_alt_port.is_some()) {
        spec.raw_fields.insert("alt_port".to_string(), alt_port.to_string());
    }
    if let Some(host) = spec.raw_fields.get("alt_hostname") {
        if !host.is_empty() && !valid_alternate_hostname(host) {
            return Err("Enter a valid alternate hostname without a port or URL.".to_string());
        }
    }
    if protocol != ProtocolScheme::Local && spec.raw_fields.get("alt_fallback").is_some_and(|v| v == "1") &&
        spec.raw_fields.get("alt_hostname").is_none_or(|v| v.is_empty()) {
        return Err("An alternate hostname is required when fallback is enabled.".to_string());
    }
    // Empty password inputs do not disclose saved secrets to the GUI.
    if session.get("proxy_password").and_then(Value::as_str) == Some("")
        && stored_base.is_some() && !session.get("clear_proxy_password").and_then(Value::as_bool).unwrap_or(false) {
        if let Some(password) = stored_base.as_ref().and_then(|site| site.proxy_password.as_ref()) {
            spec.raw_fields.insert("proxy_password".into(), password.clone());
        }
    }
    // The site form uses descriptive values, whereas the engine stores a
    // numeric mode. Never let an unknown value silently
    // downgrade an FTP connection to plaintext.
    if let Some(mode) = session.get("ftps").and_then(Value::as_str) {
        match mode.trim().to_ascii_lowercase().as_str() {
            "" => { spec.raw_fields.remove("ftps"); }
            "implicit" | "1" => { spec.raw_fields.insert("ftps".into(), "1".into()); }
            "explicit" | "3" => { spec.raw_fields.insert("ftps".into(), "3".into()); }
            "0" | "2" => { spec.raw_fields.insert("ftps".into(), mode.trim().into()); }
            _ => return Err(format!("Invalid FTPS mode '{mode}'.")),
        }
    }
    for s3_opt in [
        "s3_storage_class",
        "s3_acl",
        "s3_sse_algorithm",
        "s3_sse_kms_key_id",
        "s3_metadata",
    ] {
        normalize_raw_field(
            &mut spec,
            s3_opt,
            &format!("S3 option '{s3_opt}' contains invalid control characters."),
        )?;
    }
    if let Some(proto_val) = spec.raw_fields.get("s3_protocol").cloned() {
        let trimmed = proto_val.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("s3_protocol");
        } else {
            let normalized = match trimmed.to_ascii_lowercase().as_str() {
                "1" | "https" => "1",
                "0" | "http" => "0",
                _ => {
                    return Err(format!(
                        "Invalid S3 protocol '{trimmed}' (expected https/1 or http/0)."
                    ));
                }
            };
            spec.raw_fields
                .insert("s3_protocol".to_string(), normalized.to_string());
            let has_explicit_port = session.get("port").is_some_and(|v| match v {
                Value::Number(n) => n.as_u64().unwrap_or(0) > 0,
                Value::String(s) => !s.trim().is_empty() && s.trim() != "0",
                _ => false,
            }) || stored_base.as_ref().is_some_and(|b| b.port > 0);
            if protocol == ProtocolScheme::S3 && !has_explicit_port {
                spec.session.port = if normalized == "1" { 443 } else { 80 };
            }
        }
    }
    if let Some(payer_val) = spec.raw_fields.get("s3_request_payer").cloned() {
        let trimmed = payer_val.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("s3_request_payer");
        } else {
            let enabled = match trimmed.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" | "requester" => true,
                "0" | "false" | "no" | "off" => false,
                _ => {
                    return Err(format!(
                        "Invalid S3 request payer setting '{trimmed}'."
                    ));
                }
            };
            if enabled {
                spec.raw_fields
                    .insert("s3_request_payer".to_string(), "1".to_string());
            } else {
                spec.raw_fields.remove("s3_request_payer");
            }
        }
    }
    if let Some(raw_thresh) = spec.raw_fields.get("s3_multipart_threshold").cloned() {
        let trimmed = raw_thresh.trim();
        if trimmed.is_empty() || trimmed == "0" {
            spec.raw_fields.remove("s3_multipart_threshold");
        } else {
            let bytes = parse_byte_size(trimmed, "S3 multipart threshold")?;
            if bytes == 0 {
                spec.raw_fields.remove("s3_multipart_threshold");
            } else {
                spec.raw_fields
                    .insert("s3_multipart_threshold".to_string(), bytes.to_string());
            }
        }
    }
    if let Some(raw_part) = spec.raw_fields.get("s3_min_part_size").cloned() {
        let trimmed = raw_part.trim();
        if trimmed.is_empty() || trimmed == "0" {
            spec.raw_fields.remove("s3_min_part_size");
        } else {
            let bytes = parse_byte_size(trimmed, "S3 minimum part size")?;
            if bytes < 5 * 1024 * 1024 {
                return Err(
                    "S3 minimum part size must be at least 5 MiB (5242880 bytes or 5M)."
                        .to_string(),
                );
            }
            spec.raw_fields
                .insert("s3_min_part_size".to_string(), bytes.to_string());
        }
    }
    if let Some(mlsd_val) = spec.raw_fields.get("ftp_use_mlsd").cloned() {
        let trimmed = mlsd_val.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("ftp_use_mlsd");
        } else {
            let normalized = match trimmed.to_ascii_lowercase().as_str() {
                "0" | "false" | "off" => "0",
                "1" | "true" | "auto" => "1",
                "2" | "on" | "require" => "2",
                _ => {
                    return Err(format!(
                        "Invalid FTP MLSD setting '{trimmed}' (expected 0, 1, or 2)."
                    ));
                }
            };
            spec.raw_fields
                .insert("ftp_use_mlsd".to_string(), normalized.to_string());
        }
    }
    if let Some(pasv_ip_val) = spec.raw_fields.get("ftp_force_pasv_ip").cloned() {
        let trimmed = pasv_ip_val.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("ftp_force_pasv_ip");
        } else {
            let normalized = match trimmed.to_ascii_lowercase().as_str() {
                "0" | "auto" => "0",
                "1" | "true" | "on" => "1",
                "2" | "false" | "off" => "2",
                _ => {
                    return Err(format!(
                        "Invalid FTP PASV IP substitution setting '{trimmed}' (expected 0, 1, or 2)."
                    ));
                }
            };
            spec.raw_fields
                .insert("ftp_force_pasv_ip".to_string(), normalized.to_string());
        }
    }
    normalize_raw_field(
        &mut spec,
        "ftp_account",
        "FTP account must not contain control characters.",
    )?;
    if let Some(color_val) = spec.raw_fields.get("color").cloned() {
        let trimmed = color_val.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("color");
        } else if trimmed.len() == 7
            && trimmed.starts_with('#')
            && trimmed[1..].chars().all(|c| c.is_ascii_hexdigit())
        {
            spec.raw_fields
                .insert("color".to_string(), trimmed.to_ascii_lowercase());
        } else {
            return Err("Session color must be empty or a 6-digit hex color (#rrggbb).".to_string());
        }
    }
    normalize_raw_field(
        &mut spec,
        "note",
        "Session note must not contain control characters.",
    )?;
    for desktop_opt in [
        "rdp_domain",
        "rdp_security",
        "rdp_app",
        "x2go_session_type",
        "x2go_command",
        "x2go_link",
        "x2go_pack",
    ] {
        normalize_raw_field(
            &mut spec,
            desktop_opt,
            &format!("Desktop option '{desktop_opt}' contains invalid control characters."),
        )?;
    }
    if let Some(depth) = spec.raw_fields.get("rdp_color_depth").cloned() {
        let trimmed = depth.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("rdp_color_depth");
        } else if matches!(trimmed, "8" | "15" | "16" | "24" | "32") {
            spec.raw_fields.insert("rdp_color_depth".to_string(), trimmed.to_string());
        } else {
            return Err("RDP color depth must be 8, 15, 16, 24, or 32.".to_string());
        }
    }
    if let Some(security) = spec.raw_fields.get("rdp_security").cloned() {
        let normalized = security.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            spec.raw_fields.remove("rdp_security");
        } else if matches!(normalized.as_str(), "auto" | "nla" | "tls" | "rdp" | "ext") {
            spec.raw_fields.insert("rdp_security".to_string(), normalized);
        } else {
            return Err("RDP security must be auto, nla, tls, rdp, or ext.".to_string());
        }
    }
    if let Some(audio_mode) = spec.raw_fields.get("rdp_audio_mode").cloned() {
        let trimmed = audio_mode.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("rdp_audio_mode");
        } else if let Ok(mode) = trimmed.parse::<u8>() {
            if mode > 3 {
                return Err("RDP audio mode must be between 0 and 3.".to_string());
            }
            spec.raw_fields.insert("rdp_audio_mode".to_string(), mode.to_string());
        } else {
            return Err("RDP audio mode must be an integer between 0 and 3.".to_string());
        }
    }
    if let Some(link) = spec.raw_fields.get("x2go_link").cloned() {
        let trimmed = link.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("x2go_link");
        } else if let Some(link) = sshboss_proto::x2go_control::X2GoLink::from_saved_name(trimmed) {
            spec.raw_fields.insert("x2go_link".to_string(), link.name().to_string());
        } else {
            return Err("X2Go link type must be lan, wan, adsl, isdn, or modem.".to_string());
        }
    }
    if let Some(pack) = spec.raw_fields.get("x2go_pack").cloned() {
        let trimmed = pack.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("x2go_pack");
        } else if let Some(pack) = sshboss_proto::x2go_control::X2GoPack::from_saved_name(trimmed) {
            spec.raw_fields.insert("x2go_pack".to_string(), pack.name().to_string());
        } else {
            return Err("X2Go pack method must be a documented token such as 16m-jpeg-9 or 16m-png.".to_string());
        }
    }
    for dim_key in ["rdp_width", "rdp_height"] {
        if let Some(raw_dim) = spec.raw_fields.get(dim_key).cloned() {
            let trimmed = raw_dim.trim();
            if trimmed.is_empty() || trimmed == "0" {
                spec.raw_fields.remove(dim_key);
            } else if let Ok(px) = trimmed.parse::<u32>() {
                if (1..=16384).contains(&px) {
                    spec.raw_fields.insert(dim_key.to_string(), px.to_string());
                } else {
                    return Err(format!("Desktop dimension '{dim_key}' must be between 1 and 16384."));
                }
            } else {
                return Err(format!("Desktop dimension '{dim_key}' must be an integer."));
            }
        }
    }
    for tls_key in [
        "ca_certificate_file",
        "ca_certificate_dir",
        "tls_certificate_file",
        "tls_certificate_key_file",
        "min_tls_version",
        "max_tls_version",
        "pinned_public_key",
    ] {
        normalize_raw_field(
            &mut spec,
            tls_key,
            &format!("TLS option '{tls_key}' contains invalid control characters."),
        )?;
    }

    if let Some(mosh_port) = spec.raw_fields.get("mosh_port").cloned() {
        let trimmed = mosh_port.trim();
        if trimmed.is_empty() {
            spec.raw_fields.remove("mosh_port");
        } else {
            let parsed = sshboss_proto::mosh::MoshPortSpec::parse_optional(trimmed)?;
            if let Some(p) = parsed {
                spec.raw_fields.insert("mosh_port".into(), p.as_cli_arg());
            }
        }
    }
    if let Some(mosh_val) = spec.raw_fields.get("mosh").cloned() {
        match mosh_val.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" | "off" => {
                spec.raw_fields.insert("mosh".into(), "0".into());
            }
            "1" | "true" | "yes" | "on" => {
                spec.raw_fields.insert("mosh".into(), "1".into());
            }
            other => return Err(format!("Invalid Mosh setting '{other}'.")),
        }
    }

    apply_env_credential_fallbacks(&mut spec);
    if protocol != ProtocolScheme::Local {
        validate_session_settings(&spec)?;
        // Keep tunnel and saved jump-chain validation aligned with dialing.
        // A declared hop credential that could not be resolved from a
        // stored base is left as a keep marker for the save handler, which
        // resolves it from the site being replaced and validates then;
        // dialing a marker-bearing spec still fails the strict check.
        let hop_credentials_pending = spec
            .raw_fields
            .keys()
            .any(|k| sshboss_engine::jump_keys::is_hop_keep_marker(k));
        if !hop_credentials_pending {
            validate_ssh_connection_policy(&spec)?;
        }
    }

    let mut clean_view = session.clone();
    if let Some(obj) = clean_view.as_object_mut() {
        obj.insert("protocol".into(), json!(protocol.as_str()));
        obj.insert("host".into(), json!(host));
        obj.insert("port".into(), json!(spec.session.port));
        obj.insert("alt_port".into(), json!(alt_port));
        obj.insert("username".into(), json!(spec.session.username));
        if protocol == ProtocolScheme::Rdp {
            obj.insert("tunnel".into(), json!(spec.session.tunnel.as_ref().is_some_and(|t| t.enabled && !t.host.trim().is_empty())));
            // The GUI may open a stored site with an otherwise empty session
            // object. Surface only the non-secret RDP defaults it can apply.
            for key in [
                "rdp_domain", "rdp_security", "rdp_app", "rdp_color_depth", "rdp_width", "rdp_height",
                "rdp_fullscreen", "rdp_drive_redirection", "rdp_audio_mode", "rdp_clipboard",
                "rdp_audio_capture", "rdp_drives", "rdp_compression",
            ] {
                if let Some(value) = spec.raw_fields.get(key) {
                    obj.insert(key.to_string(), json!(value));
                } else {
                    obj.remove(key);
                }
            }
        } else if protocol == ProtocolScheme::X2Go {
            // Same reasoning as the RDP branch: surface the non-secret X2Go
            // defaults the viewer applies when a session is opened.
            for key in ["x2go_session_type", "x2go_command", "x2go_link", "x2go_pack"] {
                if let Some(value) = spec.raw_fields.get(key) {
                    obj.insert(key.to_string(), json!(value));
                } else {
                    obj.remove(key);
                }
            }
        }
        obj.insert(
            "has_password".into(),
            json!(spec.session.password.as_ref().is_some_and(|p| !p.is_empty())),
        );
        // The sanitized jump list: write-only hop secrets were extracted
        // into session fields during parsing and must not echo back here
        // inside the typed JSON string.
        match spec.raw_fields.get("tunnel_prior_hops") {
            Some(list) => {
                obj.insert("tunnel_prior_hops".into(), json!(list));
            }
            None => {
                obj.remove("tunnel_prior_hops");
            }
        }
        obj.insert(
            "mosh".into(),
            json!(spec.raw_fields.get("mosh").is_some_and(|v| v == "1")),
        );
        obj.insert(
            "mosh_port".into(),
            json!(spec.raw_fields.get("mosh_port").cloned().unwrap_or_default()),
        );
        obj.insert("initial_dir".into(), json!(initial_dir));
        obj.insert("local_dir".into(), json!(local_dir));
        strip_secret_fields(obj);
    }

    Ok((spec, clean_view))
}

/// An alternate is a hostname/IP only, never a URL, credential or port.
pub fn valid_alternate_hostname(host: &str) -> bool {
    !host.is_empty() && host == host.trim() && host != "*" && host.len() <= 253
        && !host.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#' | '%'))
        && (!host.contains(':') || host.parse::<std::net::Ipv6Addr>().is_ok()
            || (host.starts_with('[') && host.ends_with(']') && host[1..host.len()-1].parse::<std::net::Ipv6Addr>().is_ok()))
}

pub fn site_alt_port(site: &StoredSite) -> Option<u16> {
    site.extra_fields
        .get("alt_port")
        .and_then(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port > 0)
}

pub fn effective_site_alt_port(site: &StoredSite) -> u16 {
    site_alt_port(site).unwrap_or_else(|| {
        if site.port == 0 {
            site.protocol.default_port()
        } else {
            site.port
        }
    })
}

pub fn site_matches_endpoint(site: &StoredSite, host: &str, port: u16) -> bool {
    let primary_port = if site.port == 0 {
        site.protocol.default_port()
    } else {
        site.port
    };
    let primary_match = site.host == host && primary_port == port;
    let alt_match = site
        .extra_fields
        .get("alt_hostname")
        .is_some_and(|alt| alt == host && valid_alternate_hostname(alt))
        && effective_site_alt_port(site) == port;
    primary_match || alt_match
}

pub fn alternate_endpoint(spec: &ParsedSiteSpec) -> Result<(String, u16), String> {
    let alt_host = spec.raw_fields.get("alt_hostname").cloned().unwrap_or_default();
    if !valid_alternate_hostname(&alt_host) {
        return Err("A valid alternate hostname is required.".to_string());
    }
    let fallback_port = if spec.session.port == 0 {
        spec.session.protocol.default_port()
    } else {
        spec.session.port
    };
    let alt_port = match spec.raw_fields.get("alt_port").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(raw) => raw
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| "Enter a valid alternate port from 1 to 65535.".to_string())?,
        None => fallback_port,
    };
    Ok((alt_host, alt_port))
}

/// The alternate gets its own port, SSH host-key cache entry and TLS hostname.
pub fn select_alternate(spec: &mut ParsedSiteSpec) -> Result<(), String> {
    let (alt_host, alt_port) = alternate_endpoint(spec)?;
    if alt_host != spec.session.host || alt_port != spec.session.port {
        spec.raw_fields
            .entry("sshboss_primary_host".into())
            .or_insert_with(|| spec.session.host.clone());
        spec.raw_fields
            .entry("sshboss_primary_port".into())
            .or_insert_with(|| spec.session.port.to_string());
        spec.raw_fields
            .entry("sshboss_primary_hostkey".into())
            .or_insert_with(|| spec.session.hostkey.clone());
        spec.session.host = alt_host;
        spec.session.port = alt_port;
        spec.session.hostkey.clear();
    }
    Ok(())
}

/// Converts a `ParsedSiteSpec` into a `StoredSite` ready to store.
pub fn build_stored_site_for_save(name: &str, spec: &ParsedSiteSpec) -> StoredSite {
    stored_site_from_spec(name, spec)
}

/// Formats a session URL, optionally including the stored password when explicitly requested.
pub fn format_session_url(
    spec: &ParsedSiteSpec,
    remote_dir_override: Option<&str>,
    include_password: bool,
) -> String {
    let proto = spec.session.protocol.as_str();
    let default_port = spec.session.protocol.default_port();
    let port = if spec.session.port == 0 {
        default_port
    } else {
        spec.session.port
    };
    let host_part = if spec.session.host.contains(':') && !spec.session.host.starts_with('[') {
        format!("[{}]", spec.session.host)
    } else {
        spec.session.host.clone()
    };
    let port_part = if port != default_port && port != 0 {
        format!(":{port}")
    } else {
        String::new()
    };
    let pw_opt = if include_password {
        spec.session
            .password
            .as_deref()
            .filter(|pw| !pw.is_empty())
    } else {
        None
    };
    let user_part = match (!spec.session.username.is_empty(), pw_opt) {
        (true, Some(pw)) => format!(
            "{}:{}@",
            sshboss_crypto::encoding::rfc3986_encode(&spec.session.username, false),
            sshboss_crypto::encoding::rfc3986_encode(pw, false)
        ),
        (true, None) => format!("{}@", sshboss_crypto::encoding::rfc3986_encode(&spec.session.username, false)),
        (false, Some(pw)) => format!(":{}@", sshboss_crypto::encoding::rfc3986_encode(pw, false)),
        (false, None) => String::new(),
    };
    let raw_dir = remote_dir_override
        .unwrap_or(&spec.session.initial_dir)
        .trim();
    let path_part = if raw_dir.is_empty() || raw_dir == "~" {
        "/".to_string()
    } else if raw_dir.starts_with('/') {
        raw_dir.to_string()
    } else {
        format!("/{raw_dir}")
    };
    format!("{proto}://{user_part}{host_part}{port_part}{path_part}")
}

/// Converts a `ParsedSiteSpec` parsed from a session URL into the GUI session JSON shape.
pub fn parsed_spec_to_gui_json(spec: &ParsedSiteSpec) -> Value {
    let ftps = match spec.raw_fields.get("ftps").map(String::as_str) {
        Some("1") => "implicit",
        Some("3") => "explicit",
        _ => "",
    };
    let has_password = spec
        .session
        .password
        .as_deref()
        .is_some_and(|pw| !pw.is_empty());
    json!({
        "name": if spec.session_label.is_empty() { spec.session.host.clone() } else { spec.session_label.clone() },
        "protocol": spec.session.protocol.as_str(),
        "host": spec.session.host,
        "port": spec.session.port,
        "username": spec.session.username,
        "password": spec.session.password.clone().unwrap_or_default(),
        "has_password": has_password,
        "initial_dir": spec.session.initial_dir,
        "ftps": ftps,
        "s3_protocol": spec.raw_fields.get("s3_protocol").cloned().unwrap_or_default(),
    })
}

pub async fn dial_gui_tab_session(
    spec: &ParsedSiteSpec,
    config_root: &Path,
    cache_pinned_hostkeys: bool,
    locale: &str,
    log_sink: Option<sshboss_proto::ssh::SshEventLogger>,
    vault: Arc<dyn SecretVault>,
) -> Result<(Arc<dyn RemoteSession>, String, String), GuiConnectError> {
    let session = connect_site_spec(spec, config_root, cache_pinned_hostkeys, locale, log_sink.clone(), vault).await?;
    if let Some(log) = &log_sink { log("Connected; determining the initial remote directory."); }
    let resolved_dir = if spec.session.initial_dir.trim().is_empty()
        || spec.session.initial_dir.trim() == "~"
    {
        session.pwd().await.unwrap_or_else(|_| "/".to_string())
    } else {
        spec.session.initial_dir.clone()
    };
    let observed = session
        .observed_host_key()
        .unwrap_or_default()
        .to_string();
    let arc_session: Arc<dyn RemoteSession> = Arc::from(session);
    Ok((arc_session, resolved_dir, observed))
}

pub fn apply_challenge_to_tab(tab: &mut TabRuntime, ch: &GuiHostKeyChallenge) {
    tab.connected = false;
    tab.observed_hostkey = ch.display_fingerprint.clone();
    tab.hostkey_role = ch.role.clone();
    tab.hostkey_changed = ch.changed;
    tab.error = ch.error.clone();
}

pub fn collect_session_folders(sessions: &[Value]) -> Vec<String> {
    let mut folders = BTreeMap::<String, ()>::new();
    for s in sessions {
        if let Some(f) = s.get("folder").and_then(Value::as_str).filter(|f| !f.is_empty()) {
            let mut acc = String::new();
            for part in f.split('/') {
                if part.is_empty() {
                    continue;
                }
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(part);
                folders.insert(acc.clone(), ());
            }
        }
    }
    folders.into_keys().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternate_host_settings_round_trip_and_never_reuse_primary_host_key() {
        let dir = tempfile::tempdir().unwrap();
        let vault = sshboss_test_support::UnlockedVault;
        let (mut spec, _) = parse_gui_session_spec(&json!({
            "protocol": "sftp", "host": "primary.example", "port": 22, "username": "user",
            "hostkey": "ssh-ed25519 SHA256:primary", "alt_hostname": "backup.example", "alt_port": 2222, "alt_fallback": true
        }), None, dir.path(), &vault).unwrap();
        let saved = build_stored_site_for_save("site", &spec);
        let view = stored_site_to_gui_json(&saved);
        assert_eq!(view["alt_hostname"], "backup.example");
        assert_eq!(view["alt_port"], 2222);
        assert_eq!(view["alt_fallback"], true);
        select_alternate(&mut spec).unwrap();
        assert_eq!(spec.session.host, "backup.example");
        assert_eq!(spec.session.port, 2222);
        assert!(spec.session.hostkey.is_empty());
        assert_eq!(spec.raw_fields["sshboss_primary_port"], "22");
        assert_eq!(spec.raw_fields["sshboss_primary_hostkey"], "ssh-ed25519 SHA256:primary");
        assert!(site_matches_endpoint(&saved, "backup.example", 2222));
        assert!(!site_matches_endpoint(&saved, "backup.example", 22));
        assert!(site_matches_endpoint(&saved, "primary.example", 22));
        assert!(!site_matches_endpoint(&saved, "other.example", 22));
        assert!(!valid_alternate_hostname("https://host/"));
        assert!(!valid_alternate_hostname("host:22"));
        assert!(!valid_alternate_hostname("user@host"));
        assert!(valid_alternate_hostname("[::1]"));
        assert!(parse_gui_session_spec(&json!({"host": "primary", "alt_fallback": true}), None, dir.path(), &vault).is_err());
        assert!(parse_gui_session_spec(&json!({"host": "primary", "alt_port": 0}), None, dir.path(), &vault).is_err());
        assert!(parse_gui_session_spec(&json!({"host": "primary", "alt_port": 70000}), None, dir.path(), &vault).is_err());
    }

    fn test_config_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-tabs-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn gui_ftps_and_tls_fields_are_kept_and_fail_closed() {
        let dir = test_config_dir("tls-options");
        let vault = sshboss_test_support::UnlockedVault;
        let session = json!({"protocol":"ftp", "host":"example.test", "ftps":"explicit",
            "min_tls_version":"1.2", "max_tls_version":"1.3", "tls_certificate_file":"client.pem",
            "ca_certificate_file":"ca.pem", "pinned_public_key":"sha256//pin"});
        let (spec, _) = parse_gui_session_spec(&session, None, &dir, &vault).unwrap();
        for (key, expected) in [("ftps", "3"), ("min_tls_version", "1.2"), ("max_tls_version", "1.3"),
            ("tls_certificate_file", "client.pem"), ("ca_certificate_file", "ca.pem"), ("pinned_public_key", "sha256//pin")] {
            assert_eq!(spec.raw_fields.get(key).map(String::as_str), Some(expected));
        }
        let mut invalid = session.clone(); invalid["ftps"] = json!("unexpected");
        assert!(parse_gui_session_spec(&invalid, None, &dir, &vault).is_err());
        invalid["ftps"] = json!("implicit");
        assert_eq!(parse_gui_session_spec(&invalid, None, &dir, &vault).unwrap().0.raw_fields["ftps"], "1");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gui_s3_ftp_and_tls_extended_fields_round_trip_and_validate() {
        let dir = test_config_dir("s3-ftp-tls-extended");
        let vault = sshboss_test_support::UnlockedVault;
        let s3_session = json!({
            "protocol": "s3",
            "host": "s3.example.test",
            "username": "AKIAEXAMPLE",
            "s3_protocol": "http",
            "s3_request_payer": true,
            "s3_multipart_threshold": "32M",
            "s3_min_part_size": "8M",
        });
        let (s3_spec, _) = parse_gui_session_spec(&s3_session, None, &dir, &vault).unwrap();
        assert_eq!(s3_spec.raw_fields.get("s3_protocol").map(String::as_str), Some("0"));
        assert_eq!(s3_spec.session.port, 80);
        assert_eq!(s3_spec.raw_fields.get("s3_request_payer").map(String::as_str), Some("1"));
        assert_eq!(
            s3_spec.raw_fields.get("s3_multipart_threshold").map(String::as_str),
            Some("33554432")
        );
        assert_eq!(
            s3_spec.raw_fields.get("s3_min_part_size").map(String::as_str),
            Some("8388608")
        );
        let stored_s3 = build_stored_site_for_save("s3-site", &s3_spec);
        let gui_s3 = stored_site_to_gui_json(&stored_s3);
        assert_eq!(gui_s3["s3_protocol"], json!("0"));
        assert_eq!(gui_s3["s3_request_payer"], json!("1"));
        assert_eq!(gui_s3["s3_multipart_threshold"], json!("33554432"));
        assert_eq!(gui_s3["s3_min_part_size"], json!("8388608"));

        let mut too_small = s3_session.clone();
        too_small["s3_min_part_size"] = json!("4M");
        assert!(parse_gui_session_spec(&too_small, None, &dir, &vault).is_err());

        let ftp_session = json!({
            "protocol": "ftp",
            "host": "ftp.example.test",
            "ftps": "explicit",
            "ftp_use_mlsd": "2",
            "ftp_force_pasv_ip": "1",
            "ftp_account": "billing-acct",
            "tls_certificate_file": "/etc/ssl/client.pem",
            "tls_certificate_key_file": "/etc/ssl/client.key",
            "ca_certificate_dir": "/etc/ssl/certs",
        });
        let (ftp_spec, _) = parse_gui_session_spec(&ftp_session, None, &dir, &vault).unwrap();
        assert_eq!(ftp_spec.raw_fields.get("ftp_use_mlsd").map(String::as_str), Some("2"));
        assert_eq!(ftp_spec.raw_fields.get("ftp_force_pasv_ip").map(String::as_str), Some("1"));
        assert_eq!(ftp_spec.raw_fields.get("ftp_account").map(String::as_str), Some("billing-acct"));
        assert_eq!(
            ftp_spec.raw_fields.get("tls_certificate_key_file").map(String::as_str),
            Some("/etc/ssl/client.key")
        );
        assert_eq!(
            ftp_spec.raw_fields.get("ca_certificate_dir").map(String::as_str),
            Some("/etc/ssl/certs")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_saved_site_does_not_connect_with_stale_settings() {
        let dir = test_config_dir("missing-site");
        let vault = sshboss_test_support::UnlockedVault;
        assert!(parse_gui_session_spec(&json!({"host":"old.example"}), Some("deleted"), &dir, &vault).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unsupported_protocol_is_rejected() {
        let dir = test_config_dir("unsupported-protocol");
        let vault = sshboss_test_support::UnlockedVault;
        let session = json!({"protocol": "unsupported", "host": "host.example"});
        assert!(parse_gui_session_spec(&session, None, &dir, &vault).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gui_sudo_opt_in_round_trips_without_exposing_password() {
        let dir = test_config_dir("sudo-option");
        let vault = sshboss_test_support::UnlockedVault;
        let session = json!({"protocol": "sftp", "host": "host.example", "username": "alice",
            "password": "secret", "sudo_password_auto": true});
        let (spec, clean) = parse_gui_session_spec(&session, None, &dir, &vault).unwrap();
        assert_eq!(spec.raw_fields.get("sudo_password_auto").map(String::as_str), Some("1"));
        assert!(clean.get("password").is_none());
        let mut site = build_stored_site_for_save("example", &spec);
        // Exercise the INI codec without writing an unencrypted password.
        site.password = None;
        let mut store = SessionStore::new();
        store.upsert(site);
        let ini = store.serialize_ini(None).unwrap();
        let restored = SessionStore::parse_ini(&ini, None).unwrap();
        let view = stored_site_to_gui_json(restored.find("example").unwrap());
        assert_eq!(view["sudo_password_auto"], json!(true));
        assert!(view.get("password").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gui_jump_chain_persists_and_requires_explicit_hostkey_pins() {
        let dir = test_config_dir("jump-chain");
        let vault = sshboss_test_support::UnlockedVault;
        let hops = r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]"#;
        let mut session = json!({"protocol":"sftp", "host":"target.example", "tunnel":true,
            "tunnel_host":"last.example", "tunnel_prior_hops":hops});
        let (spec, _) = parse_gui_session_spec(&session, None, &dir, &vault).unwrap();
        let stored = stored_site_from_spec("jump test", &spec);
        // Secret extraction re-serializes the list, so compare values, not key order.
        let gui_hops = stored_site_to_gui_json(&stored)["tunnel_prior_hops"].as_str().unwrap().to_string();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&gui_hops).unwrap(),
            serde_json::from_str::<serde_json::Value>(hops).unwrap()
        );
        session["tunnel_prior_hops"] = json!([]);
        assert!(parse_gui_session_spec(&session, None, &dir, &vault).is_err(), "a non-string chain must not be ignored");
        session["tunnel_prior_hops"] = json!(hops);
        session["tunnel"] = json!(false);
        assert!(parse_gui_session_spec(&session, None, &dir, &vault).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gui_jump_hop_password_is_extracted_never_echoed_and_kept_by_marker() {
        let dir = test_config_dir("jump-hop-secret");
        let vault = sshboss_test_support::UnlockedVault;
        let hops = r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","password":"hop-secret-value"}]"#;
        let session = json!({"protocol":"sftp", "host":"target.example", "tunnel":true,
            "tunnel_host":"last.example", "tunnel_prior_hops":hops});
        let (spec, clean) = parse_gui_session_spec(&session, None, &dir, &vault).unwrap();
        // The write-only password is extracted into its own session field;
        // the stored list only declares `has_password`, and neither the
        // sanitized list nor the page-facing JSON carries the secret.
        let stored_list = spec.raw_fields.get("tunnel_prior_hops").cloned().expect("sanitized hop list");
        assert!(!stored_list.contains("hop-secret-value"), "{stored_list}");
        assert!(stored_list.contains("\"has_password\":true"), "{stored_list}");
        assert!(!clean.to_string().contains("hop-secret-value"));
        let field = sshboss_engine::jump_keys::hop_password_field("first.example", 22, "alice");
        assert_eq!(spec.raw_fields.get(&field).map(String::as_str), Some("hop-secret-value"));
        let stored = stored_site_from_spec("jump secret", &spec);
        assert_eq!(stored.extra_fields.get(&field).map(String::as_str), Some("hop-secret-value"));
        let gui = stored_site_to_gui_json(&stored);
        assert!(gui.get(&field).is_none(), "the page must never receive the hop password");
        assert!(!gui["tunnel_prior_hops"].as_str().unwrap_or_default().contains("hop-secret-value"));

        // Re-parsing the stored form without a stored base (a fresh save)
        // leaves a keep marker for the save handler; resolution fails
        // closed when no stored credential exists.
        let again = json!({"protocol":"sftp", "host":"target.example", "tunnel":true,
            "tunnel_host":"last.example", "tunnel_prior_hops": stored_list});
        let (spec2, _) = parse_gui_session_spec(&again, None, &dir, &vault).unwrap();
        let marker = format!(
            "{}{}",
            sshboss_engine::jump_keys::HOP_KEEP_PASSWORD_PREFIX,
            sshboss_engine::jump_keys::hop_secret_id("first.example", 22, "alice")
        );
        assert_eq!(spec2.raw_fields.get(&marker).map(String::as_str), Some("1"));
        let mut fields = spec2.raw_fields.clone();
        assert!(sshboss_engine::jump_keys::resolve_hop_keep_markers(&mut fields, &|_| None).is_err());
        // The failed resolution consumed the marker from that clone; retry fresh.
        let mut fields = spec2.raw_fields.clone();
        sshboss_engine::jump_keys::resolve_hop_keep_markers(
            &mut fields,
            &|f| (f == field).then(|| "hop-secret-value".to_string()),
        )
        .unwrap();
        assert_eq!(fields.get(&field).map(String::as_str), Some("hop-secret-value"));
        assert!(!fields.keys().any(|k| sshboss_engine::jump_keys::is_hop_keep_marker(k)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gui_s3_advanced_options_and_preset_round_trip() {
        let dir = test_config_dir("s3-options");
        let vault = sshboss_test_support::UnlockedVault;
        let session = json!({
            "protocol": "s3",
            "host": "s3.amazonaws.com",
            "username": "AKIAEXAMPLE",
            "password": "secret",
            "s3_storage_class": "STANDARD_IA",
            "s3_acl": "bucket-owner-full-control",
            "s3_sse_algorithm": "aws:kms",
            "s3_sse_kms_key_id": "alias/my-key",
            "s3_metadata": "env=prod,team=storage",
            "preset": "TextLogs",
        });
        let (spec, _) = parse_gui_session_spec(&session, None, &dir, &vault).unwrap();
        assert_eq!(spec.preset_name, "TextLogs");
        let hdrs = sshboss_engine::url_and_raw::collect_s3_object_write_headers(&spec.raw_fields);
        assert_eq!(
            hdrs.get("x-amz-storage-class").map(String::as_str),
            Some("STANDARD_IA")
        );
        assert_eq!(
            hdrs.get("x-amz-acl").map(String::as_str),
            Some("bucket-owner-full-control")
        );
        assert_eq!(
            hdrs.get("x-amz-server-side-encryption").map(String::as_str),
            Some("aws:kms")
        );
        assert_eq!(
            hdrs.get("x-amz-server-side-encryption-aws-kms-key-id")
                .map(String::as_str),
            Some("alias/my-key")
        );
        assert_eq!(
            hdrs.get("x-amz-meta-env").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            hdrs.get("x-amz-meta-team").map(String::as_str),
            Some("storage")
        );
        let mut site = build_stored_site_for_save("prod-s3", &spec);
        site.password = None;
        let gui_json = stored_site_to_gui_json(&site);
        assert_eq!(gui_json["s3_sse_algorithm"], "aws:kms");
        assert_eq!(gui_json["s3_sse_kms_key_id"], "alias/my-key");
        assert_eq!(gui_json["s3_metadata"], "env=prod,team=storage");
        assert_eq!(gui_json["preset"], "TextLogs");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_desktop_options_and_metadata_round_trip() {
        let dir = test_config_dir("desktop-options");
        let vault = sshboss_test_support::UnlockedVault;
        let session = json!({
            "protocol": "rdp",
            "host": "winbox.example.test",
            "port": 3389,
            "username": "alice",
            "color": "#3B82F6",
            "note": "Primary jump workstation",
            "rdp_domain": "CORP",
            "rdp_security": "nla",
            "rdp_app": "C:\\Apps\\Example.exe",
            "rdp_color_depth": "32",
            "rdp_width": 1920,
            "rdp_height": 1080,
            "rdp_fullscreen": true,
            "rdp_drive_redirection": false,
            "rdp_compression": true,
            "x2go_session_type": "XFCE",
        });
        let (spec, clean) = parse_gui_session_spec(&session, None, &dir, &vault).unwrap();
        assert_eq!(clean["rdp_domain"], "CORP");
        assert_eq!(clean["rdp_security"], "nla");
        assert_eq!(clean["rdp_app"], "C:\\Apps\\Example.exe");
        assert_eq!(clean["rdp_width"], "1920");
        assert_eq!(clean["rdp_height"], "1080");
        assert!(clean.get("password").is_none());
        let opts = sshboss_proto::remote_desktop::DesktopOptions::from_raw_fields(&spec.raw_fields);
        assert_eq!(opts.domain.as_deref(), Some("CORP"));
        assert_eq!(opts.security.as_deref(), Some("nla"));
        assert_eq!(opts.remote_app.as_deref(), Some("C:\\Apps\\Example.exe"));
        assert_eq!(opts.color_depth, Some(32));
        assert_eq!(opts.width, Some(1920));
        assert_eq!(opts.height, Some(1080));
        assert!(opts.fullscreen);
        assert!(!opts.drive_redirection);
        assert!(opts.compression);
        assert_eq!(opts.x2go_session_type.as_deref(), Some("XFCE"));

        let site = build_stored_site_for_save("corp-rdp", &spec);
        let gui_json = stored_site_to_gui_json(&site);
        assert_eq!(gui_json["color"], "#3b82f6");
        assert_eq!(gui_json["note"], "Primary jump workstation");
        assert_eq!(gui_json["rdp_domain"], "CORP");
        assert_eq!(gui_json["rdp_width"], "1920");
        assert_eq!(gui_json["has_unreadable_credential"], false);
        assert!(!gui_json.to_string().contains("secret"));
        // A saved-site open normally supplies only the site name, not the
        // settings object, so the redacted tab must still carry these defaults.
        let mut store = SessionStore::new();
        store.upsert(site);
        store.save_to_dir(&dir, &vault).unwrap();
        let (_, saved_view) = parse_gui_session_spec(&json!({}), Some("corp-rdp"), &dir, &vault).unwrap();
        assert_eq!(saved_view["rdp_domain"], "CORP");
        assert_eq!(saved_view["rdp_security"], "nla");
        assert_eq!(saved_view["rdp_app"], "C:\\Apps\\Example.exe");
        assert_eq!(saved_view["rdp_width"], "1920");
        assert_eq!(saved_view["rdp_height"], "1080");
        assert!(saved_view.get("password").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_url_options_and_url_parse_round_trip() {
        let parsed = sshboss_engine::url_and_raw::parse_site_url(
            "sftp://deploy:secret%20word@prod.example.test:2222/var/www/app",
        )
        .unwrap();
        assert_eq!(
            format_session_url(&parsed, Some("/srv/releases"), false),
            "sftp://deploy@prod.example.test:2222/srv/releases"
        );
        assert_eq!(
            format_session_url(&parsed, Some("/srv/releases"), true),
            "sftp://deploy:secret%20word@prod.example.test:2222/srv/releases"
        );
        let gui = parsed_spec_to_gui_json(&parsed);
        assert_eq!(gui["protocol"], "sftp");
        assert_eq!(gui["host"], "prod.example.test");
        assert_eq!(gui["port"], 2222);
        assert_eq!(gui["username"], "deploy");
        assert_eq!(gui["password"], "secret word");
        assert_eq!(gui["has_password"], true);
        assert_eq!(gui["initial_dir"], "/var/www/app");
    }
}

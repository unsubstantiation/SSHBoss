//! Protocol session dialer, proxy/TLS/SSH config builders, GSSAPI adapter, and
//! host-key verification callbacks.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sshboss_i18n::{CatalogDomain, translate_with};
use sshboss_platform::SecretVault;
use sshboss_platform::gssapi_sys::{
    PlatformGssStep, SystemGssapiContext, is_system_gssapi_available,
    try_create_system_gssapi_context,
};
use sshboss_proto::ftp::{FtpConnectConfig, FtpSession};
use sshboss_proto::gssapi::{GssapiExchangeStep, GssapiTokenProvider};
use sshboss_proto::proxy::{ProxyConfig, ProxyKind};
use sshboss_proto::remote_desktop::{
    DesktopOptions, RemoteDesktopConnectConfig, RemoteDesktopKind, RemoteDesktopSession,
};
use sshboss_proto::s3::{MultipartResumeStore, S3ConnectConfig, S3Session};
use sshboss_proto::scp::ScpSession;
use sshboss_proto::sftp::SftpClientSession;
use sshboss_proto::ssh::{
    HostKeyDecisionCallback, KeyboardInteractiveResponder, SshConnectConfig, SshConnection,
    SshEventLogger,
};
use sshboss_proto::tls::TlsSettings;
use sshboss_proto::tunnel::SshJumpTunnel;
use sshboss_proto::webdav::{WebDavConnectConfig, WebDavSession};
use sshboss_proto::{ProtoError, RemoteSession};
use zeroize::Zeroizing;

use crate::hostkeys::HostKeyCache;

use super::*;

struct LazyDlopenKrb5Provider {
    service_host: String,
    delegate_creds: bool,
    ctx: Option<Box<dyn SystemGssapiContext>>,
}

#[async_trait::async_trait]
impl GssapiTokenProvider for LazyDlopenKrb5Provider {
    async fn step(
        &mut self,
        _selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> Result<GssapiExchangeStep, ProtoError> {
        if self.ctx.is_none() {
            self.ctx = try_create_system_gssapi_context(&self.service_host, self.delegate_creds);
            if self.ctx.is_none() {
                return Err(ProtoError::Transport(
                    "GSSAPI Kerberos V5 security context could not be initialized.".to_string(),
                ));
            }
        }
        let ctx = self.ctx.as_mut().unwrap();
        match ctx
            .step(input_token.as_deref(), &mic_data)
            .map_err(ProtoError::Transport)?
        {
            PlatformGssStep::Continue(tok) => Ok(GssapiExchangeStep::Continue(tok)),
            PlatformGssStep::Complete { token, mic } => Ok(GssapiExchangeStep::Complete {
                token,
                mic: Some(mic),
            }),
        }
    }
}

struct TtyKeyboardInteractiveResponder;

#[async_trait::async_trait]
impl KeyboardInteractiveResponder for TtyKeyboardInteractiveResponder {
    async fn respond(
        &self,
        name: &str,
        instructions: &str,
        prompts: &[(String, bool)],
    ) -> Result<Vec<String>, ProtoError> {
        if !name.trim().is_empty() {
            let _ = writeln!(std::io::stderr(), "{}", name.trim());
        }
        if !instructions.trim().is_empty() {
            let _ = writeln!(std::io::stderr(), "{}", instructions.trim());
        }
        let mut answers = Vec::with_capacity(prompts.len());
        for (prompt, echo) in prompts {
            if *echo {
                eprint!("{prompt}");
                let _ = std::io::stderr().flush();
                let mut line = String::new();
                std::io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| ProtoError::Transport(format!("Reading prompt failed: {e}")))?;
                answers.push(line.trim_end_matches(['\r', '\n']).to_string());
            } else {
                let ans = sshboss_platform::terminal::read_password_no_echo(prompt)
                    .map_err(|e| ProtoError::Transport(format!("Reading secret prompt failed: {e}")))?
                    .ok_or_else(|| {
                        ProtoError::Transport("Authentication cancelled.".to_string())
                    })?;
                answers.push(ans);
            }
        }
        Ok(answers)
    }
}

/// Additional hops use an SSH agent and/or optional GSSAPI, with explicit
/// SHA-256 host-key pins. The JSON contains no passwords or private material.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PriorJump {
    host: String,
    port: u16,
    username: String,
    hostkey: String,
    #[serde(default)]
    keyfile: Option<String>,
    #[serde(default)]
    use_tunnel_passphrase: bool,
    #[serde(default)]
    auth_gssapi: bool,
    #[serde(default)]
    gssapi_fwd_tgt: bool,
    #[serde(default)]
    logical_host: String,
}

fn prior_jumps(spec: &ParsedSiteSpec) -> Result<Vec<PriorJump>, String> {
    let Some(raw) = spec.raw_fields.get("tunnel_prior_hops").filter(|v| !v.trim().is_empty()) else { return Ok(Vec::new()); };
    if raw.len() > 8192 { return Err("SSH jump list is too large.".to_string()); }
    let hops: Vec<PriorJump> = serde_json::from_str(raw).map_err(|_| "Invalid SSH jump list; expected a JSON array of host, port, username and hostkey objects.".to_string())?;
    if hops.len() > 7 { return Err("At most seven preceding SSH jumps are supported.".to_string()); }
    if !hops.is_empty() && !spec.session.tunnel.as_ref().is_some_and(|t| t.enabled && !t.host.trim().is_empty()) {
        return Err("Additional SSH jumps require an enabled tunnel.".to_string());
    }
    for (index, hop) in hops.iter().enumerate() {
        let valid_name = |s: &str| !s.trim().is_empty() && s.len() <= 253 && !s.chars().any(|c| c.is_whitespace() || c.is_control());
        // Treat these as host names, not URLs, user-qualified addresses,
        // glob expressions or paths. IPv6 literals (including brackets) remain
        // valid and their port is carried by the separate integer field.
        let valid_host = |s: &str| valid_name(s)
            && s != "*"
            && !s.chars().any(|c| matches!(c, '/' | '\\' | '@' | '?' | '#' | '*'));
        let fingerprint = hop.hostkey.strip_prefix("SHA256:").unwrap_or("");
        use base64::Engine as _;
        let valid_pin = base64::engine::general_purpose::STANDARD_NO_PAD.decode(fingerprint.trim_end_matches('=')).is_ok_and(|bytes| bytes.len() == 32);
        if !valid_host(&hop.host) || !valid_name(&hop.username) || hop.port == 0 {
            return Err(format!("Additional SSH jump {} needs a valid host, username and nonzero port.", index + 1));
        }
        if !valid_pin {
            return Err(format!("Additional SSH jump {} ({}) needs an independently verified SHA256 host-key fingerprint in Site Manager before connecting.", index + 1, hop.host));
        }
        if hop.keyfile.as_ref().is_some_and(|path| path.trim().is_empty() || path.len() > 4096 || path.chars().any(char::is_control)) {
            return Err(format!("Invalid keyfile for additional SSH jump {}.", index + 1));
        }
        if hop.use_tunnel_passphrase && (hop.keyfile.is_none() || spec.raw_fields.get("tunnel_passphrase").is_none_or(|value| value.is_empty())) {
            return Err(format!("Additional SSH jump {} requested the tunnel key passphrase, but its keyfile or passphrase is missing.", index + 1));
        }
        if !hop.logical_host.is_empty() && !valid_host(&hop.logical_host) {
            return Err("Additional jump Kerberos service names must not contain whitespace or control characters.".to_string());
        }
        if (hop.gssapi_fwd_tgt || !hop.logical_host.is_empty()) && !hop.auth_gssapi {
            return Err("Enable GSSAPI on an additional jump before configuring its delegation or logical host.".to_string());
        }
        if hop.auth_gssapi && !is_system_gssapi_available() {
            return Err("Additional jump GSSAPI needs a Linux Kerberos runtime or Windows SSPI.".to_string());
        }
    }
    Ok(hops)
}

pub(super) fn build_proxy_config(spec: &ParsedSiteSpec) -> Result<Option<ProxyConfig>, String> {
    let proxy_method = spec
        .raw_fields
        .get("proxy_method")
        .map(String::as_str)
        .unwrap_or("none");
    let kind = match proxy_method.to_ascii_lowercase().as_str() {
        "" | "none" | "0" => return Ok(None),
        "socks4" | "1" => ProxyKind::Socks4,
        "socks5" | "socks" | "2" => ProxyKind::Socks5,
        "http" | "3" => ProxyKind::HttpConnect,
        "telnet" | "4" => ProxyKind::Telnet,
        "cmd" | "local" | "command" | "5" => ProxyKind::LocalCommand,
        other => return Err(format!("Unknown proxy method '{other}'.")),
    };
    let proxy_localhost = match spec.raw_fields.get("proxy_localhost") {
        Some(value) => parse_zero_one(value).ok_or("Invalid ProxyLocalhost; expected a boolean.")?,
        None => false,
    };
    let exclude = spec
        .raw_fields
        .get("proxy_exclude")
        .map(String::as_str)
        .unwrap_or("");
    // The proxy connects to the jump host, not the ultimate destination.
    // Bypassing because the latter is local could otherwise expose the bastion
    // connection directly even when no rule excludes it.
    let jumps = prior_jumps(spec)?;
    let network_host = jumps.first().map(|hop| hop.host.as_str()).unwrap_or_else(|| spec.session.tunnel.as_ref()
        .filter(|t| t.enabled && !t.host.is_empty())
        .map_or(spec.session.host.as_str(), |t| t.host.as_str()));
    if host_bypassed_by_proxy(network_host, proxy_localhost, exclude) {
        return Ok(None);
    }

    let p_host = spec
        .raw_fields
        .get("proxy_host")
        .cloned()
        .unwrap_or_default();
    let p_port: u16 = match spec.raw_fields.get("proxy_port") {
        Some(value) => value.parse::<u16>().ok().filter(|port| *port != 0)
            .ok_or("Invalid ProxyPort; expected a port from 1 to 65535.")?,
        None => 1080,
    };
    let p_cmd = spec
        .raw_fields
        .get("proxy_command")
        .cloned()
        .unwrap_or_default();

    if kind == ProxyKind::LocalCommand && p_cmd.trim().is_empty() {
        return Err("ProxyMethod=Cmd requires ProxyLocalCommand.".to_string());
    }
    if kind != ProxyKind::LocalCommand && p_host.trim().is_empty() {
        return Err("ProxyMethod requires a non-empty ProxyHost.".to_string());
    }
    let remote_dns = !matches!(
        spec.raw_fields
            .get("proxy_dns")
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("0" | "off" | "no" | "false")
    );
    Ok(Some(ProxyConfig {
        kind,
        host: p_host,
        port: p_port,
        username: spec
            .raw_fields
            .get("proxy_username")
            .cloned()
            .filter(|s| !s.is_empty()),
        password: spec
            .raw_fields
            .get("proxy_password")
            .cloned()
            .filter(|s| !s.is_empty()),
        remote_dns,
        command: (!p_cmd.is_empty()).then_some(p_cmd),
    }))
}

pub(super) fn build_tls_settings(spec: &ParsedSiteSpec) -> Result<TlsSettings, String> {
    let mut tls = TlsSettings::default();
    if is_ssh_scheme(spec.session.protocol)
        || matches!(spec.session.protocol, ProtocolScheme::X2Go | ProtocolScheme::X11) {
        return Ok(tls);
    }
    let hk = spec.session.hostkey.trim();
    if hk == "*" {
        tls.accept_invalid_certs = true;
    } else if !hk.is_empty() {
        if looks_like_legacy_cert_fingerprint(hk) {
            return Err(format!(
                "Certificate fingerprint '{hk}' is not supported by this build; use SPKI pinning via PinnedPublicKey=sha256//<base64> or -hostkey=sha256//<base64>."
            ));
        }
        if is_valid_spki_pin_list(hk) {
            tls.pinned_public_key = Some(hk.to_string());
        } else {
            return Err(format!(
                "Invalid TLS certificate fingerprint or host key pin '{hk}'; use PinnedPublicKey=sha256//<base64> or -hostkey=*."
            ));
        }
    }
    if let Some(pin) = spec
        .raw_fields
        .get("pinned_public_key")
        .filter(|s| !s.is_empty())
    {
        tls.pinned_public_key = Some(pin.clone());
    }
    if let Some(min_s) = spec.raw_fields.get("min_tls_version") {
        tls.min_version = Some(parse_tls_version_bound(min_s)?);
    }
    if let Some(max_s) = spec.raw_fields.get("max_tls_version") {
        tls.max_version = Some(parse_tls_version_bound(max_s)?);
    }
    if let Some(ca_file) = spec
        .raw_fields
        .get("ca_certificate_file")
        .filter(|s| !s.is_empty())
    {
        let pem = std::fs::read(ca_file)
            .map_err(|e| format!("Cannot read CaCertificateFile '{ca_file}': {e}"))?;
        tls.ca_cert_pem = Some(pem);
    }
    if let Some(ca_dir) = spec
        .raw_fields
        .get("ca_certificate_dir")
        .filter(|s| !s.is_empty())
    {
        let rd = std::fs::read_dir(ca_dir)
            .map_err(|e| format!("Cannot read CaCertificateDir '{ca_dir}': {e}"))?;
        let mut bundle = tls.ca_cert_pem.take().unwrap_or_default();
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Ok(bytes) = std::fs::read(&p) {
                    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
                        bundle.extend_from_slice(&bytes);
                        bundle.push(b'\n');
                    }
                }
            }
        }
        if !bundle.is_empty() {
            tls.ca_cert_pem = Some(bundle);
        }
    }
    if let Some(cert_file) = spec
        .raw_fields
        .get("tls_certificate_file")
        .filter(|s| !s.is_empty())
    {
        let pem = std::fs::read(cert_file)
            .map_err(|e| format!("Cannot read TlsCertificateFile '{cert_file}': {e}"))?;
        let key_pem = if let Some(key_file) = spec
            .raw_fields
            .get("tls_certificate_key_file")
            .filter(|s| !s.is_empty())
        {
            std::fs::read(key_file)
                .map_err(|e| format!("Cannot read TlsCertificateKeyFile '{key_file}': {e}"))?
        } else {
            pem.clone()
        };
        tls.client_cert_pem = Some(pem);
        tls.client_key_pem = Some(key_pem);
    }
    Ok(tls)
}

/// Fails closed when a spec asks for Kerberos the build cannot honor: GSSAPI key
/// exchange is refused everywhere, and explicit Kerberos settings need a Linux
/// build with a Kerberos runtime. Non-SSH specs pass through untouched. The
/// connect paths call this at session build; the GUI parser calls it too, so
/// the site dialog refuses a Kerberos site it could never open.
pub fn validate_ssh_gssapi_policy(spec: &ParsedSiteSpec) -> Result<(), String> {
    // An explicitly enabled but incomplete tunnel must never turn into a
    // direct connection when the transport configuration is constructed.
    if spec.session.tunnel.as_ref().is_some_and(|t| t.enabled && (t.host.trim().is_empty() || t.host.chars().any(|c| c.is_whitespace() || c.is_control()))) {
        return Err("An enabled SSH tunnel requires a valid jump host.".to_string());
    }
    prior_jumps(spec)?;
    for key in ["tunnel_auth_gssapi", "tunnel_gssapi_fwd_tgt"] {
        if spec.raw_fields.get(key).is_some_and(|v| parse_zero_one(v).is_none()) {
            return Err(format!("Invalid jump-host Kerberos setting '{key}' (expected 0 or 1)."));
        }
    }
    if spec.raw_fields.get("tunnel_logical_host").is_some_and(|v|
        v.chars().any(|c| c.is_control() || c.is_whitespace()) || v.len() > 253) {
        return Err("Jump-host Kerberos service name must be a host name without whitespace or control characters.".to_string());
    }
    let tunnel_auth = spec.raw_fields.get("tunnel_auth_gssapi")
        .and_then(|v| parse_zero_one(v)).unwrap_or(false);
    let tunnel_delegate = spec.raw_fields.get("tunnel_gssapi_fwd_tgt")
        .and_then(|v| parse_zero_one(v)).unwrap_or(false);
    let tunnel_logical = spec.raw_fields.get("tunnel_logical_host")
        .is_some_and(|v| !v.trim().is_empty());
    if (tunnel_auth || tunnel_delegate || tunnel_logical)
        && !spec.session.tunnel.as_ref().is_some_and(|t| t.enabled && !t.host.trim().is_empty()) {
        return Err("Jump-host Kerberos settings require an enabled SSH tunnel.".to_string());
    }
    if (tunnel_delegate || tunnel_logical) && !tunnel_auth {
        return Err("Enable jump-host GSSAPI authentication before configuring its delegation or logical host.".to_string());
    }
    if tunnel_auth && !is_system_gssapi_available() {
        return Err("Jump-host GSSAPI needs a Linux Kerberos runtime or Windows SSPI.".to_string());
    }
    if !is_ssh_scheme(spec.session.protocol)
        && !matches!(spec.session.protocol, ProtocolScheme::X2Go | ProtocolScheme::X11) {
        return Ok(());
    }
    let auth_kex = spec
        .raw_fields
        .get("auth_gssapi_kex")
        .and_then(|v| parse_zero_one(v))
        .unwrap_or(false);
    let gss_delegate = spec
        .raw_fields
        .get("gssapi_fwd_tgt")
        .and_then(|v| parse_zero_one(v))
        .unwrap_or(false);
    let has_logical_host = spec
        .raw_fields
        .get("logical_host")
        .or_else(|| spec.raw_fields.get("logical_hostname"))
        .is_some_and(|s| !s.trim().is_empty());
    let hk = spec.session.hostkey.trim();
    if auth_kex && !hk.is_empty() && hk != "*" {
        return Err(
            "AuthGSSAPIKEX cannot be used with a pinned host key because GSSAPI key exchange does not present a host key."
                .to_string(),
        );
    }
    if !is_system_gssapi_available() && (auth_kex || gss_delegate || has_logical_host) {
        return Err(
            "Kerberos (GSSAPI) authentication needs a Linux Kerberos runtime or Windows SSPI, so this build cannot honor the session's Kerberos settings (AuthGSSAPIKEX, GSSAPIFwdTGT, LogicalHostName)."
                .to_string(),
        );
    }
    if auth_kex {
        return Err(
            "GSSAPI key exchange is not supported, so AuthGSSAPIKEX cannot be honored."
                .to_string(),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_ssh_configs(
    spec: &ParsedSiteSpec,
    config_dir: &Path,
    interactive_confirm: bool,
    interactive_auth: bool,
    locale: &str,
    log_level: i32,
    ssh_log_sink: Option<SshEventLogger>,
    proxy: Option<ProxyConfig>,
    vault: Option<Arc<dyn sshboss_platform::SecretVault>>,
) -> (SshConnectConfig, Option<SshConnectConfig>, u16) {
    let verbose_stderr = log_level >= 1;
    let event_logger: Option<SshEventLogger> = if verbose_stderr || ssh_log_sink.is_some() {
        Some(Arc::new(move |msg: &str| {
            if verbose_stderr {
                let _ = writeln!(std::io::stderr(), "{msg}");
            }
            if let Some(ref sink) = ssh_log_sink {
                sink(msg);
            }
        }))
    } else {
        None
    };

    let kbd: Option<Arc<dyn KeyboardInteractiveResponder>> = if interactive_auth {
        Some(Arc::new(TtyKeyboardInteractiveResponder))
    } else {
        None
    };

    let try_gssapi = spec
        .raw_fields
        .get("auth_gssapi")
        .and_then(|v| parse_zero_one(v))
        .unwrap_or(true);
    let request_gssapi_kex = spec
        .raw_fields
        .get("auth_gssapi_kex")
        .and_then(|v| parse_zero_one(v))
        .unwrap_or(false);
    let gss_delegate = spec
        .raw_fields
        .get("gssapi_fwd_tgt")
        .and_then(|v| parse_zero_one(v))
        .unwrap_or(false);
    let service_host = spec
        .raw_fields
        .get("logical_host")
        .or_else(|| spec.raw_fields.get("logical_hostname"))
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| spec.session.host.clone());

    let gssapi_provider: Option<Arc<tokio::sync::Mutex<Box<dyn GssapiTokenProvider>>>> =
        if try_gssapi && is_system_gssapi_available() {
            if gss_delegate {
                if let Some(ref log) = event_logger {
                    log("Kerberos credentials will be delegated to the server (GSSAPIFwdTGT)");
                }
            }
            Some(Arc::new(tokio::sync::Mutex::new(Box::new(
                LazyDlopenKrb5Provider {
                    service_host,
                    delegate_creds: gss_delegate,
                    ctx: None,
                },
            ))))
        } else {
            None
        };

    let port = if spec.session.port == 0 {
        spec.session.protocol.default_port()
    } else {
        spec.session.port
    };
    let ssh_user = if spec.session.username.is_empty() {
        sshboss_platform::terminal::current_username()
    } else {
        spec.session.username.clone()
    };

    let dest_cfg = SshConnectConfig {
        tab_id: 1,
        role: "destination".to_string(),
        host: spec.session.host.clone(),
        port,
        username: ssh_user,
        password: spec.session.password.clone().map(Zeroizing::new),
        private_key_pem: None,
        private_key_path: spec.session.keyfile.clone(),
        key_passphrase: spec.passphrase.clone().map(Zeroizing::new),
        pinned_host_key: None,
        known_host_key: None,
        danger_accept_any_host_key: spec.session.hostkey.trim() == "*",
        host_key_decision: Some(make_ssh_host_key_callback(
            false,
            spec.session.hostkey.clone(),
            config_dir.to_path_buf(),
            interactive_confirm,
            locale.to_string(),
            vault.clone(),
        )),
        try_agent: spec.session.keyfile.is_none() && spec.session.password.is_none(),
        allow_unbound_ssh_agent: false,
        agent_connector: None,
        keyboard_interactive: kbd.clone(),
        try_gssapi,
        request_gssapi: false,
        request_gssapi_kex,
        gssapi_provider,
        event_logger: event_logger.clone(),
        proxy: proxy.clone(),
        prior_hops: Vec::new(),
        connect_timeout: Duration::from_secs(spec.timeout_secs.max(1)),
    };

    let (tunnel_cfg, tunnel_local_port) = match spec
        .session
        .tunnel
        .as_ref()
        .filter(|t| t.enabled && !t.host.is_empty())
    {
        Some(t) => {
            let tport = if t.port == 0 { 22 } else { t.port };
            let tuser = if t.username.is_empty() {
                sshboss_platform::terminal::current_username()
            } else {
                t.username.clone()
            };
            let tpass = spec
                .raw_fields
                .get("tunnel_passphrase")
                .cloned()
                .or_else(|| {
                    std::env::var("SSHBOSS_TUNNEL_PASSPHRASE")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
            let tunnel_gssapi = spec.raw_fields.get("tunnel_auth_gssapi")
                .and_then(|v| parse_zero_one(v)).unwrap_or(false);
            let tunnel_delegate = spec.raw_fields.get("tunnel_gssapi_fwd_tgt")
                .and_then(|v| parse_zero_one(v)).unwrap_or(false);
            let tunnel_provider: Option<Arc<tokio::sync::Mutex<Box<dyn GssapiTokenProvider>>>> =
                if tunnel_gssapi && is_system_gssapi_available() {
                    if tunnel_delegate {
                        if let Some(ref log) = event_logger {
                            log("Kerberos credentials will be delegated to the SSH jump host (TunnelGSSAPIFwdTGT)");
                        }
                    }
                    let host = spec.raw_fields.get("tunnel_logical_host")
                        .map(|v| v.trim()).filter(|v| !v.is_empty())
                        .unwrap_or(&t.host).to_string();
                    Some(Arc::new(tokio::sync::Mutex::new(Box::new(LazyDlopenKrb5Provider {
                        service_host: host,
                        delegate_creds: tunnel_delegate,
                        ctx: None,
                    }))))
                } else { None };
            let cfg = SshConnectConfig {
                tab_id: 1,
                role: "tunnel".to_string(),
                host: t.host.clone(),
                port: tport,
                username: tuser,
                password: t.password.clone().map(Zeroizing::new),
                private_key_pem: None,
                private_key_path: t.keyfile.clone(),
                key_passphrase: tpass.map(Zeroizing::new),
                pinned_host_key: None,
                known_host_key: None,
                danger_accept_any_host_key: t.hostkey.trim() == "*",
                host_key_decision: Some(make_ssh_host_key_callback(
                    true,
                    t.hostkey.clone(),
                    config_dir.to_path_buf(),
                    interactive_confirm,
                    locale.to_string(),
                    vault.clone(),
                )),
                try_agent: t.keyfile.is_none() && t.password.is_none(),
                allow_unbound_ssh_agent: false,
                agent_connector: None,
                keyboard_interactive: kbd,
                try_gssapi: tunnel_gssapi,
                request_gssapi: false,
                request_gssapi_kex: false,
                gssapi_provider: tunnel_provider,
                event_logger: event_logger.clone(),
                proxy,
                prior_hops: prior_jumps(spec).expect("validated before constructing SSH configs").into_iter().map(|hop| {
                    let provider: Option<Arc<tokio::sync::Mutex<Box<dyn GssapiTokenProvider>>>> = if hop.auth_gssapi {
                        if hop.gssapi_fwd_tgt {
                            if let Some(ref log) = event_logger {
                                log("Kerberos credentials will be delegated to an additional SSH jump host");
                            }
                        }
                        let service_host = if hop.logical_host.is_empty() { hop.host.clone() } else { hop.logical_host.clone() };
                        Some(Arc::new(tokio::sync::Mutex::new(Box::new(LazyDlopenKrb5Provider {
                            service_host, delegate_creds: hop.gssapi_fwd_tgt, ctx: None,
                        }))))
                    } else { None };
                    let use_agent = hop.keyfile.is_none();
                    let keyfile = hop.keyfile.map(|path| sshboss_platform::terminal::expand_tilde(&path));
                    let key_passphrase = if hop.use_tunnel_passphrase {
                        spec.raw_fields.get("tunnel_passphrase").cloned().map(Zeroizing::new)
                    } else { None };
                    SshConnectConfig {
                        role: "tunnel".to_string(), host: hop.host, port: hop.port, username: hop.username,
                        pinned_host_key: Some(hop.hostkey), private_key_path: keyfile, key_passphrase, try_agent: use_agent,
                        try_gssapi: hop.auth_gssapi, gssapi_provider: provider,
                        event_logger: event_logger.clone(), connect_timeout: Duration::from_secs(spec.timeout_secs.max(1)),
                        ..Default::default()
                    }
                }).collect(),
                connect_timeout: Duration::from_secs(spec.timeout_secs.max(1)),
            };
            (Some(cfg), t.local_port)
        }
        None => (None, 0),
    };

    (dest_cfg, tunnel_cfg, tunnel_local_port)
}

/// Connects a `ParsedSiteSpec` and verifies endpoint reachability (`probe_endpoint`).
#[allow(clippy::too_many_arguments)]
pub async fn connect_site_spec(
    spec: &ParsedSiteSpec,
    config_dir: &Path,
    interactive_confirm: bool,
    interactive_auth: bool,
    locale: &str,
    log_level: i32,
    ssh_log_sink: Option<SshEventLogger>,
) -> Result<Box<dyn RemoteSession>, String> {
    connect_site_spec_with_vault(spec, config_dir, interactive_confirm, interactive_auth, locale, log_level, ssh_log_sink, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_site_spec_with_vault(
    spec: &ParsedSiteSpec, config_dir: &Path, interactive_confirm: bool, interactive_auth: bool,
    locale: &str, log_level: i32, ssh_log_sink: Option<SshEventLogger>,
    vault: Option<Arc<dyn sshboss_platform::SecretVault>>,
) -> Result<Box<dyn RemoteSession>, String> {
    validate_ssh_gssapi_policy(spec)?;
    let proxy = build_proxy_config(spec)?;
    let tls = build_tls_settings(spec)?;
    let (dest_ssh_cfg, tunnel_ssh_cfg, tunnel_local_port) = build_ssh_configs(
        spec,
        config_dir,
        interactive_confirm,
        interactive_auth,
        locale,
        log_level,
        ssh_log_sink,
        proxy.clone(),
        vault.clone(),
    );
    connect_site_spec_inner(
        spec,
        proxy,
        tls,
        config_dir,
        dest_ssh_cfg,
        tunnel_ssh_cfg,
        tunnel_local_port,
        vault,
    )
    .await
}

async fn connect_site_spec_inner(
    spec: &ParsedSiteSpec,
    proxy: Option<ProxyConfig>,
    tls: TlsSettings,
    config_dir: &Path,
    dest_ssh_cfg: SshConnectConfig,
    tunnel_ssh_cfg: Option<SshConnectConfig>,
    tunnel_local_port: u16,
    vault: Option<Arc<dyn sshboss_platform::SecretVault>>,
) -> Result<Box<dyn RemoteSession>, String> {
    let timeout = Duration::from_secs(spec.timeout_secs.max(1));
    let port = if spec.session.port == 0 {
        spec.session.protocol.default_port()
    } else {
        spec.session.port
    };

    let session: Box<dyn RemoteSession> = match spec.session.protocol {
        ProtocolScheme::Sftp => {
            let sftp = SftpClientSession::connect(
                spec.session.protocol,
                &dest_ssh_cfg,
                tunnel_ssh_cfg.as_ref(),
                tunnel_local_port,
            )
            .await
            .map_err(|e| e.to_string())?;
            Box::new(sftp)
        }
        ProtocolScheme::Scp | ProtocolScheme::Ssh => {
            let scp = ScpSession::connect(
                &dest_ssh_cfg,
                tunnel_ssh_cfg.as_ref(),
                tunnel_local_port,
            )
            .await
            .map_err(|e| e.to_string())?;
            Box::new(scp)
        }
        ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes => {
            let ftp_scheme = match spec.raw_fields.get("ftps").map(String::as_str) {
                Some("1") => ProtocolScheme::Ftps,
                Some("2" | "3") => ProtocolScheme::Ftpes,
                Some("0") => ProtocolScheme::Ftp,
                None => spec.session.protocol,
                Some(mode) => return Err(format!("Invalid FTPS mode '{mode}'.")),
            };
            let ftp_cfg = FtpConnectConfig {
                scheme: ftp_scheme,
                host: spec.session.host.clone(),
                port,
                username: if spec.session.username.is_empty() {
                    "anonymous".to_string()
                } else {
                    spec.session.username.clone()
                },
                password: spec.session.password.clone().map(Zeroizing::new),
                account: spec
                    .raw_fields
                    .get("ftp_account")
                    .cloned()
                    .filter(|s| !s.is_empty()),
                pasv_mode: spec
                    .raw_fields
                    .get("ftp_pasv_mode")
                    .and_then(|v| parse_zero_one(v))
                    .unwrap_or(true),
                force_pasv_ip: spec.raw_fields.get("ftp_force_pasv_ip").map(String::as_str)
                    != Some("0"),
                use_mlsd: spec.raw_fields.get("ftp_use_mlsd").map(String::as_str) != Some("0"),
                mlsd_required: spec.raw_fields.get("ftp_use_mlsd").map(String::as_str)
                    == Some("2"),
                tls: tls.clone(),
                proxy: proxy.clone(),
                timeout,
            };
            let ftp = FtpSession::connect(ftp_cfg, tunnel_ssh_cfg.as_ref(), tunnel_local_port)
                .await
                .map_err(|e| e.to_string())?;
            Box::new(ftp)
        }
        ProtocolScheme::Dav
        | ProtocolScheme::Davs
        | ProtocolScheme::Webdav
        | ProtocolScheme::Webdavs => {
            let dav_cfg = WebDavConnectConfig {
                scheme: spec.session.protocol,
                host: spec.session.host.clone(),
                port,
                base_path: if spec.session.initial_dir.is_empty() {
                    "/".to_string()
                } else {
                    spec.session.initial_dir.clone()
                },
                username: if spec.session.username.is_empty() {
                    None
                } else {
                    Some(spec.session.username.clone())
                },
                password: spec.session.password.clone().map(Zeroizing::new),
                tls: tls.clone(),
                proxy: proxy.clone(),
                timeout,
            };
            let dav = WebDavSession::connect(dav_cfg, tunnel_ssh_cfg.as_ref(), tunnel_local_port)
                .await
                .map_err(|e| e.to_string())?;
            Box::new(dav)
        }
        ProtocolScheme::S3 => {
            let use_https = spec.raw_fields.get("s3_protocol").map(String::as_str) != Some("0");
            let path_style = match spec.raw_fields.get("s3_url_style").map(String::as_str) {
                Some("0") => false,
                Some("1") => true,
                _ => !spec.session.host.ends_with(".amazonaws.com"),
            };
            let region = spec
                .raw_fields
                .get("s3_region")
                .cloned()
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var("AWS_REGION").ok().filter(|s| !s.is_empty()))
                .or_else(|| {
                    std::env::var("AWS_DEFAULT_REGION")
                        .ok()
                        .filter(|s| !s.is_empty())
                });
            let session_token = spec
                .raw_fields
                .get("s3_session_token")
                .cloned()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var("AWS_SESSION_TOKEN")
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .map(Zeroizing::new);
            let mut extra_signed_headers = BTreeMap::new();
            if spec
                .raw_fields
                .get("s3_request_payer")
                .and_then(|v| parse_zero_one(v))
                .unwrap_or(false)
            {
                extra_signed_headers
                    .insert("x-amz-request-payer".to_string(), "requester".to_string());
            }
            let object_write_headers = collect_s3_object_write_headers(&spec.raw_fields);
            let resume_store = match vault.as_ref().filter(|v| v.supports_session_material_transactions()) {
                Some(vault) => MultipartResumeStore::with_vault(config_dir.to_path_buf(), vault.clone()),
                None => MultipartResumeStore::with_sidecar_file(config_dir.join("s3_multipart_resume.json")),
            };

            let mut s3_cfg = S3ConnectConfig {
                use_https,
                host: spec.session.host.clone(),
                port,
                region,
                access_key_id: spec.session.username.clone(),
                secret_access_key: Zeroizing::new(
                    spec.session.password.clone().unwrap_or_default(),
                ),
                session_token,
                default_bucket: spec
                    .session
                    .initial_dir
                    .trim_matches('/')
                    .split('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                path_style,
                abort_multipart_on_error: false,
                resume_store,
                conditional_cleanup_dir: Some(config_dir.join("s3-conditional-cleanup")),
                conditional_cleanup_vault: vault.as_ref().filter(|v| v.supports_session_material_transactions()).cloned(),
                extra_signed_headers,
                object_write_headers,
                tls,
                proxy,
                timeout,
                ..S3ConnectConfig::default()
            };
            if let Some(mp) = spec
                .raw_fields
                .get("s3_min_part_size")
                .and_then(|v| v.parse().ok())
            {
                s3_cfg.min_part_size = mp;
            }
            if let Some(mt) = spec
                .raw_fields
                .get("s3_multipart_threshold")
                .and_then(|v| v.parse().ok())
            {
                s3_cfg.multipart_threshold = mt;
            }

            let s3 = S3Session::connect(s3_cfg, tunnel_ssh_cfg.as_ref(), tunnel_local_port)
                .await
                .map_err(|e| e.to_string())?;
            Box::new(s3)
        }
        ProtocolScheme::Rdp
        | ProtocolScheme::Vnc
        | ProtocolScheme::Spice
        | ProtocolScheme::X2Go
        | ProtocolScheme::X11 => {
            let kind = RemoteDesktopKind::from_scheme(spec.session.protocol)
                .unwrap_or(RemoteDesktopKind::Rdp);
            let desktop_opts = DesktopOptions::from_raw_fields(&spec.raw_fields);
            let rd_cfg = RemoteDesktopConnectConfig {
                scheme: spec.session.protocol,
                kind,
                host: spec.session.host.clone(),
                port,
                username: if spec.session.username.is_empty() {
                    None
                } else {
                    Some(spec.session.username.clone())
                },
                password: spec.session.password.clone().map(Zeroizing::new),
                domain: desktop_opts.domain.clone(),
                desktop_opts,
                tls: tls.clone(),
                proxy: proxy.clone(),
                timeout,
            };
            let sess = RemoteDesktopSession::connect_with_ssh_config(
                rd_cfg,
                Some(&dest_ssh_cfg),
                tunnel_ssh_cfg.as_ref(),
                tunnel_local_port,
            )
            .await
            .map_err(|e| e.to_string())?;
            Box::new(sess)
        }
        ProtocolScheme::Local => {
            return Err("Local sessions cannot be opened as remote network sessions.".to_string());
        }
    };

    if let Err(err) = session.probe_endpoint(&spec.session.initial_dir).await {
        let _ = session.close().await;
        return Err(err.to_string());
    }

    Ok(session)
}

/// Structured SSH host-key verification challenge returned to `CommanderService`
/// when a destination or jump-tunnel host key is uncached or mismatched.
#[derive(Debug, Clone)]
pub struct GuiHostKeyChallenge {
    pub role: String,
    pub changed: bool,
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub sha256_fingerprint: String,
    /// Combined `"<key_type> <SHA256:...>"` string matching the GUI challenge contract.
    pub display_fingerprint: String,
    pub error: String,
}

#[derive(Debug)]
pub enum GuiConnectError {
    HostKeyChallenge(GuiHostKeyChallenge),
    Failed(String),
}

fn make_gui_ssh_host_key_callback(
    is_tunnel: bool,
    pinned_hostkey: String,
    config_dir: std::path::PathBuf,
    cache_pinned: bool,
    locale: String,
    vault: Arc<dyn sshboss_platform::SecretVault>,
    capture: Arc<std::sync::Mutex<Option<GuiHostKeyChallenge>>>,
) -> HostKeyDecisionCallback {
    Arc::new(move |obs: &ObservedServerHostKey| -> Result<(), ProtoError> {
        let role = if is_tunnel { "tunnel" } else { "destination" };
        let cache_path = config_dir.join("sshhostkeys");
        let mut cache = HostKeyCache::load_protected(&cache_path, vault.as_ref()).map_err(ProtoError::Transport)?;
        let cached_fp = cache
            .lookup(&obs.host, obs.port, &obs.key_type)
            .map(str::to_string);

        let pin = pinned_hostkey.trim();
        if pin == "*" {
            return Ok(());
        }

        let display_fp = format!("{} {}", obs.key_type, obs.sha256_fingerprint);
        if !pin.is_empty() {
            if matches_extended_ssh_pin(pin, obs) {
                if cache_pinned {
                    let _ = cache.upsert(
                        &obs.host,
                        obs.port,
                        &obs.key_type,
                        &obs.sha256_fingerprint,
                    );
                    cache.save_protected(&cache_path, vault.as_ref()).map_err(ProtoError::Transport)?;
                }
                return Ok(());
            }
            let port_s = obs.port.to_string();
            let msg = translate_with(
                CatalogDomain::Cli,
                &locale,
                "The host key of {host} (port {port}) is not the expected one.\n  {type} key fingerprint: {fingerprint}\n  expected fingerprint:           {expected}\nThe connection may be intercepted; refusing to continue.",
                &[
                    ("host", &obs.host),
                    ("port", &port_s),
                    ("type", &obs.key_type),
                    ("fingerprint", &obs.sha256_fingerprint),
                    ("expected", pin),
                ],
            );
            if let Ok(mut guard) = capture.lock() {
                *guard = Some(GuiHostKeyChallenge {
                    role: role.to_string(),
                    changed: true,
                    host: obs.host.clone(),
                    port: obs.port,
                    key_type: obs.key_type.clone(),
                    sha256_fingerprint: obs.sha256_fingerprint.clone(),
                    display_fingerprint: display_fp,
                    error: msg.clone(),
                });
            }
            return Err(ProtoError::Transport(msg));
        }

        match cached_fp {
            Some(ref c) if c == &obs.sha256_fingerprint => Ok(()),
            Some(_) => {
                let port_s = obs.port.to_string();
                let msg = translate_with(
                    CatalogDomain::Cli,
                    &locale,
                    "The host key of {host} (port {port}) does not match the cached key.\n  {type} key fingerprint: {fingerprint}\nThe connection may be intercepted; refusing to continue.",
                    &[
                        ("host", &obs.host),
                        ("port", &port_s),
                        ("type", &obs.key_type),
                        ("fingerprint", &obs.sha256_fingerprint),
                    ],
                );
                if let Ok(mut guard) = capture.lock() {
                    *guard = Some(GuiHostKeyChallenge {
                        role: role.to_string(),
                        changed: true,
                        host: obs.host.clone(),
                        port: obs.port,
                        key_type: obs.key_type.clone(),
                        sha256_fingerprint: obs.sha256_fingerprint.clone(),
                        display_fingerprint: display_fp,
                        error: msg.clone(),
                    });
                }
                Err(ProtoError::Transport(msg))
            }
            None => {
                let msg = if is_tunnel {
                    format!(
                        "Unknown tunnel SSH host key for {}:{} ({}); verify and continue.",
                        obs.host, obs.port, obs.sha256_fingerprint
                    )
                } else {
                    format!(
                        "The server's host key is not cached ({display_fp}). Verify the fingerprint before connecting."
                    )
                };
                if let Ok(mut guard) = capture.lock() {
                    *guard = Some(GuiHostKeyChallenge {
                        role: role.to_string(),
                        changed: false,
                        host: obs.host.clone(),
                        port: obs.port,
                        key_type: obs.key_type.clone(),
                        sha256_fingerprint: obs.sha256_fingerprint.clone(),
                        display_fingerprint: display_fp,
                        error: msg.clone(),
                    });
                }
                Err(ProtoError::Transport(msg))
            }
        }
    })
}

/// Connects a `ParsedSiteSpec` silently for `CommanderService` tabs, returning a
/// structured `GuiConnectError::HostKeyChallenge` instead of writing `HOSTKEY` lines to stdout.
#[allow(clippy::result_large_err)]
pub async fn connect_gui_site_spec(
    spec: &ParsedSiteSpec,
    config_dir: &Path,
    cache_pinned_hostkeys: bool,
    locale: &str,
    ssh_log_sink: Option<SshEventLogger>,
    vault: Arc<dyn sshboss_platform::SecretVault>,
) -> Result<Box<dyn RemoteSession>, GuiConnectError> {
    validate_ssh_gssapi_policy(spec).map_err(GuiConnectError::Failed)?;
    let proxy = build_proxy_config(spec).map_err(GuiConnectError::Failed)?;
    let tls = build_tls_settings(spec).map_err(GuiConnectError::Failed)?;
    let (mut dest_ssh_cfg, mut tunnel_ssh_cfg, tunnel_local_port) = build_ssh_configs(
        spec,
        config_dir,
        false,
        false,
        locale,
        0,
        ssh_log_sink,
        proxy.clone(),
        None,
    );

    let capture: Arc<std::sync::Mutex<Option<GuiHostKeyChallenge>>> =
        Arc::new(std::sync::Mutex::new(None));
    dest_ssh_cfg.host_key_decision = Some(make_gui_ssh_host_key_callback(
        false,
        spec.session.hostkey.clone(),
        config_dir.to_path_buf(),
        cache_pinned_hostkeys,
        locale.to_string(),
        Arc::clone(&vault),
        Arc::clone(&capture),
    ));
    if let Some(ref mut tun_cfg) = tunnel_ssh_cfg {
        tun_cfg.host_key_decision = Some(make_gui_ssh_host_key_callback(
            true,
            spec.session
                .tunnel
                .as_ref()
                .map(|t| t.hostkey.clone())
                .unwrap_or_default(),
            config_dir.to_path_buf(),
            cache_pinned_hostkeys,
            locale.to_string(),
            Arc::clone(&vault),
            Arc::clone(&capture),
        ));
    }

    match connect_site_spec_inner(
        spec,
        proxy,
        tls,
        config_dir,
        dest_ssh_cfg,
        tunnel_ssh_cfg,
        tunnel_local_port,
        Some(vault.clone()),
    )
    .await
    {
        Ok(session) => Ok(session),
        Err(err) => {
            if let Ok(mut guard) = capture.lock() {
                if let Some(challenge) = guard.take() {
                    return Err(GuiConnectError::HostKeyChallenge(challenge));
                }
            }
            Err(GuiConnectError::Failed(err))
        }
    }
}

/// Connects to the configured SSH jump host (`spec.session.tunnel`) for a
/// remote desktop session (RDP/VNC/SPICE) so a loopback `direct-tcpip` relay
/// (`127.0.0.1:<port>`) can forward desktop viewer traffic over the bastion.
#[allow(clippy::result_large_err)]
pub async fn connect_desktop_jump_tunnel(
    spec: &ParsedSiteSpec,
    config_dir: &Path,
    cache_pinned_hostkeys: bool,
    locale: &str,
    vault: Arc<dyn sshboss_platform::SecretVault>,
) -> Result<Arc<SshConnection>, GuiConnectError> {
    validate_ssh_gssapi_policy(spec).map_err(GuiConnectError::Failed)?;
    let proxy = build_proxy_config(spec).map_err(GuiConnectError::Failed)?;
    let (_, tunnel_ssh_cfg, _) = build_ssh_configs(
        spec,
        config_dir,
        false,
        false,
        locale,
        0,
        None,
        proxy,
        None,
    );
    let Some(mut tun_cfg) = tunnel_ssh_cfg else {
        return Err(GuiConnectError::Failed(
            "No SSH jump tunnel is configured for this desktop session.".to_string(),
        ));
    };
    let capture: Arc<std::sync::Mutex<Option<GuiHostKeyChallenge>>> =
        Arc::new(std::sync::Mutex::new(None));
    tun_cfg.role = "tunnel".to_string();
    tun_cfg.host_key_decision = Some(make_gui_ssh_host_key_callback(
        true,
        spec.session
            .tunnel
            .as_ref()
            .map(|t| t.hostkey.clone())
            .unwrap_or_default(),
        config_dir.to_path_buf(),
        cache_pinned_hostkeys,
        locale.to_string(),
        vault,
        Arc::clone(&capture),
    ));
    match SshJumpTunnel::connect(tun_cfg).await {
        Ok(jump) => Ok(jump.connection()),
        Err(err) => {
            if let Ok(mut guard) = capture.lock() {
                if let Some(challenge) = guard.take() {
                    return Err(GuiConnectError::HostKeyChallenge(challenge));
                }
            }
            Err(GuiConnectError::Failed(format!("SSH tunnel: {err}")))
        }
    }
}

/// Opens a direct (or jump-tunneled) SSH connection for `-shell` or `terminal`.
#[allow(clippy::too_many_arguments)]
pub async fn connect_ssh_for_shell(
    spec: &ParsedSiteSpec,
    config_dir: &Path,
    interactive_confirm: bool,
    interactive_auth: bool,
    locale: &str,
    log_level: i32,
    ssh_log_sink: Option<SshEventLogger>,
) -> Result<(SshConnection, Option<SshJumpTunnel>), String> {
    connect_ssh_for_shell_with_vault(spec, config_dir, interactive_confirm, interactive_auth, locale, log_level, ssh_log_sink, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_ssh_for_shell_with_vault(
    spec: &ParsedSiteSpec, config_dir: &Path, interactive_confirm: bool, interactive_auth: bool,
    locale: &str, log_level: i32, ssh_log_sink: Option<SshEventLogger>,
    vault: Option<Arc<dyn sshboss_platform::SecretVault>>,
) -> Result<(SshConnection, Option<SshJumpTunnel>), String> {
    if !is_ssh_scheme(spec.session.protocol) {
        return Err(format!(
            "Interactive SSH shell is not supported for {} protocol.",
            spec.session.protocol.as_str().to_uppercase()
        ));
    }
    validate_ssh_gssapi_policy(spec)?;
    let proxy = build_proxy_config(spec)?;
    let (mut dest_ssh_cfg, tunnel_ssh_cfg, tunnel_local_port) = build_ssh_configs(
        spec,
        config_dir,
        interactive_confirm,
        interactive_auth,
        locale,
        log_level,
        ssh_log_sink,
        proxy,
        vault,
    );

    if let Some(tun_cfg) = tunnel_ssh_cfg {
        let jump = SshJumpTunnel::connect(tun_cfg)
            .await
            .map_err(|e| e.to_string())?;
        dest_ssh_cfg.proxy = None;
        let stream = match jump
            .open_destination_stream(&dest_ssh_cfg.host, dest_ssh_cfg.port, tunnel_local_port)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let _ = jump.close().await;
                return Err(e.to_string());
            }
        };
        let conn = match SshConnection::connect_over_stream(&dest_ssh_cfg, stream).await {
            Ok(c) => c,
            Err(e) => {
                let _ = jump.close().await;
                return Err(e.to_string());
            }
        };
        Ok((conn, Some(jump)))
    } else {
        let conn = SshConnection::connect(&dest_ssh_cfg)
            .await
            .map_err(|e| e.to_string())?;
        Ok((conn, None))
    }
}

pub fn collect_s3_object_write_headers(
    raw_fields: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut hdrs = BTreeMap::new();
    if let Some(sc) = raw_fields.get("s3_storage_class").filter(|s| !s.is_empty()) {
        hdrs.insert("x-amz-storage-class".to_string(), sc.clone());
    }
    if let Some(acl) = raw_fields.get("s3_acl").filter(|s| !s.is_empty()) {
        hdrs.insert("x-amz-acl".to_string(), acl.clone());
    }
    if let Some(sse) = raw_fields.get("s3_sse_algorithm").filter(|s| !s.is_empty()) {
        hdrs.insert("x-amz-server-side-encryption".to_string(), sse.clone());
    }
    if let Some(kms) = raw_fields
        .get("s3_sse_kms_key_id")
        .filter(|s| !s.is_empty())
    {
        hdrs.insert(
            "x-amz-server-side-encryption-aws-kms-key-id".to_string(),
            kms.clone(),
        );
    }
    if let Some(meta) = raw_fields.get("s3_metadata").filter(|s| !s.is_empty()) {
        for item in meta.split([';', ',']) {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some((mk, mv)) = item.split_once('=') {
                let clean_k = mk.trim().to_ascii_lowercase();
                if !clean_k.is_empty() {
                    let full_k = if clean_k.starts_with("x-amz-meta-") {
                        clean_k
                    } else {
                        format!("x-amz-meta-{clean_k}")
                    };
                    hdrs.insert(full_k, mv.trim().to_string());
                }
            }
        }
    }
    hdrs
}

pub(super) fn make_ssh_host_key_callback(
    is_tunnel: bool,
    pinned_hostkey: String,
    config_dir: std::path::PathBuf,
    interactive_confirm: bool,
    locale: String,
    vault: Option<Arc<dyn sshboss_platform::SecretVault>>,
) -> HostKeyDecisionCallback {
    Arc::new(move |obs: &ObservedServerHostKey| -> Result<(), ProtoError> {
        let prefix = if is_tunnel { "TUNNELHOSTKEY" } else { "HOSTKEY" };
        let role = if is_tunnel { "tunnel" } else { "destination" };
        let cache_path = config_dir.join("sshhostkeys");
        let mut cache = match vault.as_ref() {
            Some(vault) => HostKeyCache::load_protected(&cache_path, vault.as_ref()),
            None => HostKeyCache::load_from_path(&cache_path),
        }.map_err(ProtoError::Transport)?;
        let cached_fp = cache
            .lookup(&obs.host, obs.port, &obs.key_type)
            .map(str::to_string);

        let pin = pinned_hostkey.trim();
        if pin == "*" {
            if should_emit_wildcard_hostkey(prefix, &obs.host, obs.port, &obs.sha256_fingerprint) {
                println!("{prefix} {} {}", obs.key_type, obs.sha256_fingerprint);
                let _ = std::io::stdout().flush();
                if cached_fp.is_none() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "WARNING! Giving up security and accepting any host key as configured!"
                    );
                }
            }
            return Ok(());
        }

        if !pin.is_empty() {
            if matches_extended_ssh_pin(pin, obs) {
                if cache_pinned_hostkeys_enabled() {
                    let _ = cache.upsert(
                        &obs.host,
                        obs.port,
                        &obs.key_type,
                        &obs.sha256_fingerprint,
                    );
                    match vault.as_ref() {
                            Some(vault) => cache.save_protected(&cache_path, vault.as_ref()),
                            None => cache.save_to_path(&cache_path),
                        }.map_err(ProtoError::Transport)?;
                }
                return Ok(());
            }
            println!("{prefix} {} {}", obs.key_type, obs.sha256_fingerprint);
            println!("HOSTKEYSTATE {role} changed");
            let _ = std::io::stdout().flush();
            let port_s = obs.port.to_string();
            let msg = translate_with(
                CatalogDomain::Cli,
                &locale,
                "The host key of {host} (port {port}) is not the expected one.\n  {type} key fingerprint: {fingerprint}\n  expected fingerprint:           {expected}\nThe connection may be intercepted; refusing to continue.",
                &[
                    ("host", &obs.host),
                    ("port", &port_s),
                    ("type", &obs.key_type),
                    ("fingerprint", &obs.sha256_fingerprint),
                    ("expected", pin),
                ],
            );
            return Err(ProtoError::Transport(msg));
        }

        match cached_fp {
            Some(ref c) if c == &obs.sha256_fingerprint => Ok(()),
            Some(expected_fp) => {
                println!("{prefix} {} {}", obs.key_type, obs.sha256_fingerprint);
                println!("HOSTKEYSTATE {role} changed");
                let _ = std::io::stdout().flush();
                if interactive_confirm {
                    let prompt = format!(
                        "WARNING - POTENTIAL SECURITY BREACH! The {} server's host key ({} {}) does not match cached key ({expected_fp}). Update cached key? (y/n): ",
                        obs.host, obs.key_type, obs.sha256_fingerprint
                    );
                    if prompt_yes_no_tty(&prompt, &locale) {
                        let _ = cache.upsert(
                            &obs.host,
                            obs.port,
                            &obs.key_type,
                            &obs.sha256_fingerprint,
                        );
                        match vault.as_ref() {
                            Some(vault) => cache.save_protected(&cache_path, vault.as_ref()),
                            None => cache.save_to_path(&cache_path),
                        }.map_err(ProtoError::Transport)?;
                        return Ok(());
                    }
                }
                let port_s = obs.port.to_string();
                let msg = translate_with(
                    CatalogDomain::Cli,
                    &locale,
                    "The host key of {host} (port {port}) does not match the cached key.\n  {type} key fingerprint: {fingerprint}\nThe connection may be intercepted; refusing to continue.",
                    &[
                        ("host", &obs.host),
                        ("port", &port_s),
                        ("type", &obs.key_type),
                        ("fingerprint", &obs.sha256_fingerprint),
                    ],
                );
                Err(ProtoError::Transport(msg))
            }
            None => {
                println!("{prefix} {} {}", obs.key_type, obs.sha256_fingerprint);
                let _ = std::io::stdout().flush();
                if interactive_confirm {
                    let prompt = format!(
                        "The server's host key is not cached ({} {}). Continue connecting and add host key to the cache? (y/n): ",
                        obs.key_type, obs.sha256_fingerprint
                    );
                    if prompt_yes_no_tty(&prompt, &locale) {
                        let _ = cache.upsert(
                            &obs.host,
                            obs.port,
                            &obs.key_type,
                            &obs.sha256_fingerprint,
                        );
                        match vault.as_ref() {
                            Some(vault) => cache.save_protected(&cache_path, vault.as_ref()),
                            None => cache.save_to_path(&cache_path),
                        }.map_err(ProtoError::Transport)?;
                        return Ok(());
                    }
                }
                if is_tunnel {
                    Err(ProtoError::Transport(format!(
                        "Unknown tunnel SSH host key for {}:{} ({}); verify and pass -rawsettings TunnelHostKey=\"{}\".",
                        obs.host, obs.port, obs.sha256_fingerprint, obs.sha256_fingerprint
                    )))
                } else {
                    Err(ProtoError::Transport(format!(
                        "The server's host key is not cached ({} {}). Verify the fingerprint and pass -hostkey=\"{}\".",
                        obs.key_type, obs.sha256_fingerprint, obs.sha256_fingerprint
                    )))
                }
            }
        }
    })
}

pub fn prompt_yes_no_tty(prompt: &str, locale: &str) -> bool {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(
        sshboss_i18n::parse_confirmation_answer(locale, false, &line),
        Some(true)
    )
}

/// Resolves credentials from `SSHBOSS_PASSWORD` / `SSHBOSS_TUNNEL_PASSWORD` / `AWS_SECRET_ACCESS_KEY`
/// when not already supplied on the command line or stored site.
pub fn apply_env_credential_fallbacks(spec: &mut ParsedSiteSpec) {
    if spec.session.password.is_none() {
        if let Ok(pw) = std::env::var("SSHBOSS_PASSWORD") {
            if !pw.is_empty() {
                spec.session.password = Some(pw);
            }
        }
    }
    if spec.session.protocol == ProtocolScheme::S3 {
        if spec.session.username.is_empty() {
            if let Ok(ak) = std::env::var("AWS_ACCESS_KEY_ID") {
                spec.session.username = ak;
            }
        }
        if spec.session.password.is_none() {
            if let Ok(sk) = std::env::var("AWS_SECRET_ACCESS_KEY") {
                spec.session.password = Some(sk);
            }
        }
    }
    if let Some(ref mut tun) = spec.session.tunnel {
        if tun.password.is_none() {
            if let Ok(tpw) = std::env::var("SSHBOSS_TUNNEL_PASSWORD") {
                if !tpw.is_empty() {
                    tun.password = Some(tpw);
                }
            }
        }
    }
}

pub struct DefaultOsVault;

impl SecretVault for DefaultOsVault {
    fn load_master_key(
        &self,
        config_dir: &Path,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, sshboss_platform::PlatformError> {
        sshboss_platform::NativeSecretVault::new().load_master_key(config_dir)
    }

    fn load_or_create_master_key(
        &self,
        config_dir: &Path,
    ) -> Result<Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> {
        sshboss_platform::NativeSecretVault::new().load_or_create_master_key(config_dir)
    }
}


#[cfg(test)]
mod jump_chain_tests {
    use super::*;
    use sshboss_types::TunnelConfig;

    #[test]
    fn enabled_tunnel_with_no_valid_host_never_becomes_direct() {
        let mut spec = ParsedSiteSpec::default();
        for host in ["", " ", "invalid host", "host\nname"] {
            spec.session.tunnel = Some(TunnelConfig { enabled: true, host: host.into(), ..Default::default() });
            assert!(validate_ssh_gssapi_policy(&spec).is_err(), "{host:?}");
        }
        spec.session.tunnel = Some(TunnelConfig { enabled: false, host: String::new(), ..Default::default() });
        assert!(validate_ssh_gssapi_policy(&spec).is_ok());
    }

    #[test]
    fn raw_jump_chain_is_parsed_and_kept_when_saved() {
        let mut spec = ParsedSiteSpec::default();
        spec.session.host = "target.example".into();
        let hops = r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]"#;
        apply_raw_settings(&mut spec, &[
            "Tunnel=1".into(), "TunnelHostName=last.example".into(), format!("TunnelPriorHops={hops}"),
        ]).unwrap();
        validate_ssh_gssapi_policy(&spec).unwrap();
        let site = stored_site_from_spec("chain", &spec);
        let restored = site_spec_from_stored(&site).unwrap();
        assert_eq!(restored.raw_fields.get("tunnel_prior_hops").map(String::as_str), Some(hops));
        assert_eq!(prior_jumps(&restored).unwrap().len(), 1);
    }

    #[test]
    fn preceding_jumps_are_bounded_pinned_and_never_silently_direct() {
        let mut spec = ParsedSiteSpec::default();
        spec.session.host = "destination.example".into();
        spec.raw_fields.insert("tunnel_prior_hops".into(),
            r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]"#.into());
        assert!(prior_jumps(&spec).is_err(), "a chain without a tunnel must fail");
        spec.session.tunnel = Some(TunnelConfig { enabled: true, host: "last.example".into(), port: 22, ..Default::default() });
        assert_eq!(prior_jumps(&spec).unwrap().len(), 1);
        spec.raw_fields.insert("proxy_method".into(), "SOCKS5".into());
        spec.raw_fields.insert("proxy_host".into(), "proxy.example".into());
        spec.raw_fields.insert("proxy_exclude".into(), "last.example".into());
        assert!(build_proxy_config(&spec).unwrap().is_some(), "exclude must match the first hop, not the last");
        spec.raw_fields.insert("proxy_exclude".into(), "first.example".into());
        assert!(build_proxy_config(&spec).unwrap().is_none());
        spec.raw_fields.insert("tunnel_prior_hops".into(),
            r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"*"}]"#.into());
        assert!(prior_jumps(&spec).is_err());
        spec.raw_fields.insert("tunnel_prior_hops".into(),
            r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","password":"secret"}]"#.into());
        assert!(prior_jumps(&spec).is_err(), "plaintext passwords are never accepted in the saved jump list");
        for host in ["*", "alice@host", "host/path", "host?query"] {
            let input = serde_json::json!([{"host":host,"port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]);
            spec.raw_fields.insert("tunnel_prior_hops".into(), input.to_string());
            assert!(prior_jumps(&spec).is_err(), "invalid jump host {host}");
        }
        spec.raw_fields.insert("tunnel_prior_hops".into(),
            r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","gssapi_fwd_tgt":true}]"#.into());
        assert!(prior_jumps(&spec).unwrap_err().contains("Enable GSSAPI"));
        spec.raw_fields.insert("tunnel_prior_hops".into(),
            r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","keyfile":"/tmp/jump-key","use_tunnel_passphrase":true}]"#.into());
        assert!(prior_jumps(&spec).unwrap_err().contains("passphrase"));
        spec.raw_fields.insert("tunnel_passphrase".into(), "example-secret".into());
        assert!(prior_jumps(&spec).is_ok());
        spec.raw_fields.insert("tunnel_prior_hops".into(),
            r#"[{"host":"first.example","port":22,"username":"alice","hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","auth_gssapi":true,"logical_host":"bad host"}]"#.into());
        assert!(prior_jumps(&spec).is_err());
    }
}

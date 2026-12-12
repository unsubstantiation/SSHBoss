//! `-rawsettings` key-value parser, session setting validators, and `StoredSite`
//! serialization helpers.

use sshboss_proto::tls::TlsVersion;
use sshboss_types::TunnelConfig;

use crate::filemask::matches_wildcard_icase;

use super::*;

/// Applies `-rawsettings Key=Value ...` pairs onto `spec`, strictly rejecting
/// unknown keys, invalid values, or settings belonging to another protocol.
pub fn apply_raw_settings(spec: &mut ParsedSiteSpec, pairs: &[String]) -> Result<(), String> {
    let proto = spec.session.protocol;
    let is_ssh = is_ssh_scheme(proto);
    let is_ftp = is_ftp_scheme(proto);
    let is_s3 = proto == ProtocolScheme::S3;

    for pair in pairs {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            return Err(format!(
                "Invalid '-rawsettings' item '{pair}' (expected NAME=VALUE)."
            ));
        };
        let key_trimmed = raw_k.trim();
        let key_lc = key_trimmed.to_ascii_lowercase();
        let val = raw_v.trim();

        match key_lc.as_str() {
            "proxymethod" => {
                let norm = match val.to_ascii_lowercase().as_str() {
                    "none" | "0" => "",
                    "socks4" | "1" => "SOCKS4",
                    "socks5" | "socks" | "2" => "SOCKS5",
                    "http" | "3" => "HTTP",
                    "telnet" | "4" => {
                        if !is_ssh {
                            return Err(
                                "This protocol connects through curl, which cannot run a telnet proxy; use SOCKS4, SOCKS5 or HTTP, or a protocol this build serves with its own transport."
                                    .to_string(),
                            );
                        }
                        "Telnet"
                    }
                    "cmd" | "local" | "command" | "5" => {
                        if !is_ssh {
                            return Err(
                                "This protocol connects through curl, which cannot run a local command proxy; use SOCKS4, SOCKS5 or HTTP, or a protocol this build serves with its own transport."
                                    .to_string(),
                            );
                        }
                        "Local"
                    }
                    _ => {
                        return Err(format!(
                            "Unknown proxy method '{val}' in ProxyMethod (expected None, SOCKS4, SOCKS5, HTTP, Telnet or Cmd)."
                        ));
                    }
                };
                if norm.is_empty() {
                    spec.raw_fields.remove("proxy_method");
                    spec.raw_fields.remove("proxy_password");
                } else {
                    spec.raw_fields
                        .insert("proxy_method".to_string(), norm.to_string());
                }
            }
            "proxyhost" => {
                spec.raw_fields
                    .insert("proxy_host".to_string(), val.to_string());
            }
            "proxyport" => {
                let p: u16 = val
                    .parse()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        format!("Invalid proxy port '{val}' in ProxyPort (expected 1..65535).")
                    })?;
                spec.raw_fields
                    .insert("proxy_port".to_string(), p.to_string());
            }
            "proxyusername" => {
                spec.raw_fields
                    .insert("proxy_username".to_string(), val.to_string());
            }
            "proxypassword" => {
                spec.raw_fields
                    .insert("proxy_password".to_string(), raw_v.to_string());
            }
            "proxytelnetcommand" | "proxylocalcommand" | "proxycommand" => {
                spec.raw_fields
                    .insert("proxy_command".to_string(), raw_v.to_string());
            }
            "proxydns" => {
                if !matches!(
                    val.to_ascii_lowercase().as_str(),
                    "0" | "1" | "2" | "off" | "auto" | "on"
                ) {
                    return Err(format!("Invalid ProxyDNS '{val}' (expected 0, 1 or 2)."));
                }
                spec.raw_fields
                    .insert("proxy_dns".to_string(), val.to_string());
            }
            "proxylocalhost" => {
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid ProxyLocalhost '{val}' (expected 0 or 1)."))?;
                spec.raw_fields.insert(
                    "proxy_localhost".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "proxyexcludelist" => {
                spec.raw_fields
                    .insert("proxy_exclude".to_string(), val.to_string());
            }

            // SSH jump tunnel settings
            "tunnel" => {
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid Tunnel '{val}' (expected 0 or 1)."))?;
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.enabled = b;
            }
            "tunnelhostname" | "tunnelhost" => {
                if val.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(
                        "TunnelHostName must be a nonempty host name without whitespace or control characters."
                            .to_string(),
                    );
                }
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.host = val.to_string();
                tun.enabled = !val.is_empty() || tun.enabled;
            }
            "tunnelportnumber" | "tunnelport" => {
                let p: u16 = val
                    .parse()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| format!("Invalid TunnelPortNumber '{val}'."))?;
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.port = p;
            }
            "tunnelusername" | "tunneluser" => {
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.username = val.to_string();
            }
            "tunnelpassword" | "tunnelpasswordplain" => {
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.password = Some(raw_v.to_string());
            }
            "tunnelpublickeyfile" | "tunnelprivatekey" => {
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.keyfile = if val.is_empty() {
                    None
                } else {
                    Some(sshboss_platform::terminal::expand_tilde(val))
                };
            }
            "tunnelkeypassphrase" | "tunnelpassphrase" | "tunnelpassphraseplain" => {
                spec.raw_fields
                    .insert("tunnel_passphrase".to_string(), raw_v.to_string());
            }

            // Mosh (Mobile Shell) terminal transport over SSH + UDP
            "mosh" => {
                if !is_ssh && !matches!(proto, ProtocolScheme::X2Go | ProtocolScheme::X11) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SSH-backed sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid Mosh '{val}' (expected 0 or 1)."))?;
                spec.raw_fields
                    .insert("mosh".to_string(), if b { "1" } else { "0" }.to_string());
            }
            "moshport" | "mosh_port" => {
                if !is_ssh && !matches!(proto, ProtocolScheme::X2Go | ProtocolScheme::X11) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SSH-backed sessions."
                    ));
                }
                match sshboss_proto::mosh::MoshPortSpec::parse_optional(val)? {
                    Some(parsed) => {
                        spec.raw_fields
                            .insert("mosh_port".to_string(), parsed.as_cli_arg());
                    }
                    None => {
                        spec.raw_fields.remove("mosh_port");
                    }
                }
            }
            "tunnelhostkey" => {
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.hostkey = val.to_string();
            }
            "tunnellocalportnumber" | "tunnellocalport" => {
                let p: u16 = val
                    .parse()
                    .map_err(|_| format!("Invalid TunnelLocalPortNumber '{val}'."))?;
                let tun = spec.session.tunnel.get_or_insert_with(TunnelConfig::default);
                tun.local_port = p;
            }

            // Jump-host authentication is independent of the destination and
            // works for any protocol that can use an SSH tunnel.
            "tunnelpriorhops" => {
                spec.raw_fields.insert("tunnel_prior_hops".to_string(), val.to_string());
            }
            "tunnelauthgssapi" | "tunnelgssapifwdtgt" => {
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid {key_trimmed} '{val}' (expected 0 or 1)."))?;
                let field = if key_lc == "tunnelauthgssapi" { "tunnel_auth_gssapi" } else { "tunnel_gssapi_fwd_tgt" };
                spec.raw_fields.insert(field.to_string(), if b { "1" } else { "0" }.to_string());
            }
            "tunnellogicalhostname" => {
                spec.raw_fields.insert("tunnel_logical_host".to_string(), val.to_string());
            }

            // SSH / GSSAPI settings
            "authgssapi" => {
                if !is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SSH/SFTP/SCP sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid AuthGSSAPI '{val}' (expected 0 or 1)."))?;
                spec.raw_fields.insert(
                    "auth_gssapi".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "authgssapikex" => {
                if !is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SSH/SFTP/SCP sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid AuthGSSAPIKEX '{val}' (expected 0 or 1)."))?;
                spec.raw_fields.insert(
                    "auth_gssapi_kex".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "gssapifwdtgt" => {
                if !is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SSH/SFTP/SCP sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid GSSAPIFwdTGT '{val}' (expected 0 or 1)."))?;
                spec.raw_fields.insert(
                    "gssapi_fwd_tgt".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "logicalhostname" => {
                if !is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SSH/SFTP/SCP sessions."
                    ));
                }
                spec.raw_fields
                    .insert("logical_host".to_string(), val.to_string());
            }

            // FTP settings
            "ftppasvmode" => {
                if !is_ftp {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for FTP/FTPS sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid FtpPasvMode '{val}' (expected 0 or 1)."))?;
                spec.raw_fields.insert(
                    "ftp_pasv_mode".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "ftpforcepasvip" => {
                if !is_ftp {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for FTP/FTPS sessions."
                    ));
                }
                if !matches!(val, "0" | "1" | "2") {
                    return Err(format!(
                        "Invalid FtpForcePasvIp '{val}' (expected 0, 1 or 2)."
                    ));
                }
                spec.raw_fields
                    .insert("ftp_force_pasv_ip".to_string(), val.to_string());
            }
            "ftpusemlsd" => {
                if !is_ftp {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for FTP/FTPS sessions."
                    ));
                }
                if !matches!(val, "0" | "1" | "2") {
                    return Err(format!("Invalid FtpUseMlsd '{val}' (expected 0, 1 or 2)."));
                }
                spec.raw_fields
                    .insert("ftp_use_mlsd".to_string(), val.to_string());
            }
            "ftpaccount" => {
                if !is_ftp {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for FTP/FTPS sessions."
                    ));
                }
                spec.raw_fields
                    .insert("ftp_account".to_string(), val.to_string());
            }
            "ftps" => {
                if !is_ftp {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for FTP/FTPS sessions."
                    ));
                }
                if !matches!(val, "0" | "1" | "2" | "3") {
                    return Err(format!("Invalid Ftps '{val}' (expected 0, 1, 2 or 3)."));
                }
                spec.raw_fields.insert("ftps".to_string(), val.to_string());
                match val {
                    "1" => {
                        spec.session.protocol = ProtocolScheme::Ftps;
                        if !spec.explicit_port {
                            spec.session.port = 990;
                        }
                    }
                    "2" | "3" => {
                        spec.session.protocol = ProtocolScheme::Ftpes;
                        if !spec.explicit_port && spec.session.port == 990 {
                            spec.session.port = 21;
                        }
                    }
                    _ => {
                        spec.session.protocol = ProtocolScheme::Ftp;
                        if !spec.explicit_port && spec.session.port == 990 {
                            spec.session.port = 21;
                        }
                    }
                }
            }

            // TLS settings
            "mintlsversion" | "maxtlsversion" => {
                if is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is not applicable to SSH sessions."
                    ));
                }
                parse_tls_version_bound(val)?;
                let store_k = if key_lc == "mintlsversion" {
                    "min_tls_version"
                } else {
                    "max_tls_version"
                };
                spec.raw_fields.insert(store_k.to_string(), val.to_string());
                if let (Some(min_s), Some(max_s)) = (
                    spec.raw_fields.get("min_tls_version"),
                    spec.raw_fields.get("max_tls_version"),
                ) {
                    let min_b = parse_tls_version_bound(min_s)?;
                    let max_b = parse_tls_version_bound(max_s)?;
                    if min_b > max_b {
                        return Err(
                            "MinTlsVersion (TLS 1.3) cannot exceed MaxTlsVersion (TLS 1.2)."
                                .to_string(),
                        );
                    }
                }
            }
            "tlscertificatefile" => {
                if is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is not applicable to SSH sessions."
                    ));
                }
                spec.raw_fields.insert(
                    "tls_certificate_file".to_string(),
                    sshboss_platform::terminal::expand_tilde(val),
                );
            }
            "tlscertificatekeyfile" => {
                if is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is not applicable to SSH sessions."
                    ));
                }
                spec.raw_fields.insert(
                    "tls_certificate_key_file".to_string(),
                    sshboss_platform::terminal::expand_tilde(val),
                );
            }
            "cacertificatefile" => {
                if is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is not applicable to SSH sessions."
                    ));
                }
                spec.raw_fields.insert(
                    "ca_certificate_file".to_string(),
                    sshboss_platform::terminal::expand_tilde(val),
                );
            }
            "cacertificatedir" => {
                if is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is not applicable to SSH sessions."
                    ));
                }
                spec.raw_fields.insert(
                    "ca_certificate_dir".to_string(),
                    sshboss_platform::terminal::expand_tilde(val),
                );
            }
            "pinnedpublickey" => {
                if is_ssh {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is not applicable to SSH sessions (use -hostkey)."
                    ));
                }
                if !val.is_empty() && !is_valid_spki_pin_list(val) {
                    return Err(format!(
                        "Invalid PinnedPublicKey '{val}' (expected 'sha256//<base64>' or a public-key/certificate file)."
                    ));
                }
                let normalized_pin = val
                    .split(';')
                    .map(|p| {
                        let t = p.trim();
                        if t.starts_with("sha256//") || t.starts_with("SHA256//") || t.is_empty() {
                            t.to_string()
                        } else {
                            sshboss_platform::terminal::expand_tilde(t)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(";");
                spec.raw_fields
                    .insert("pinned_public_key".to_string(), normalized_pin);
            }

            // S3 settings
            "s3protocol" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                let use_https = match val.to_ascii_lowercase().as_str() {
                    "0" | "http" => false,
                    "1" | "https" => true,
                    _ => {
                        return Err(format!(
                            "Invalid S3Protocol '{val}' (expected 0/http or 1/https)."
                        ));
                    }
                };
                spec.raw_fields.insert(
                    "s3_protocol".to_string(),
                    if use_https { "1" } else { "0" }.to_string(),
                );
                if !spec.explicit_port {
                    spec.session.port = if use_https { 443 } else { 80 };
                }
            }
            "s3urlstyle" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                let style = match val.to_ascii_lowercase().as_str() {
                    "0" | "vhost" | "virtual" => "0",
                    "1" | "path" => "1",
                    _ => {
                        return Err(format!(
                            "Invalid S3UrlStyle '{val}' (expected 0/vhost or 1/path)."
                        ));
                    }
                };
                spec.raw_fields
                    .insert("s3_url_style".to_string(), style.to_string());
            }
            "s3defaultregion" | "s3region" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_region".to_string(), val.to_string());
            }
            "s3sessiontoken" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_session_token".to_string(), raw_v.to_string());
            }
            "s3storageclass" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_storage_class".to_string(), val.to_string());
            }
            "s3acl" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_acl".to_string(), val.to_string());
            }
            "s3ssealgorithm" | "s3serversideencryption" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_sse_algorithm".to_string(), val.to_string());
            }
            "s3ssekmskeyid" | "s3kmskeyid" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_sse_kms_key_id".to_string(), val.to_string());
            }
            "s3metadata" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                spec.raw_fields
                    .insert("s3_metadata".to_string(), val.to_string());
            }
            "s3minpartsize" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                let n = parse_byte_size_setting(val, "S3MinPartSize")?;
                spec.raw_fields
                    .insert("s3_min_part_size".to_string(), n.to_string());
            }
            "s3multipartthreshold" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                let n = parse_byte_size_setting(val, "S3MultipartThreshold")?;
                spec.raw_fields
                    .insert("s3_multipart_threshold".to_string(), n.to_string());
            }
            "s3requestpayer" => {
                if !is_s3 {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for S3 sessions."
                    ));
                }
                let b = if val.eq_ignore_ascii_case("requester") {
                    true
                } else {
                    parse_zero_one(val).ok_or_else(|| {
                        format!("Invalid S3RequestPayer '{val}' (expected 0, 1 or requester).")
                    })?
                };
                spec.raw_fields.insert(
                    "s3_request_payer".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }

            // Remote desktop — RDP / VNC / SPICE / X2Go / X11 (only for desktop schemes)
            "rdpdomain" | "domain" | "rdp_domain" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP/X2Go/desktop sessions."
                    ));
                }
                if val.contains(';') {
                    return Err(format!("Invalid RdpDomain '{val}'."));
                }
                spec.raw_fields.insert("rdp_domain".to_string(), val.to_string());
            }
            "rdpsecurity" | "rdp_security" | "security" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let sec = val.to_ascii_lowercase();
                if !matches!(sec.as_str(), "nla" | "tls" | "rdp" | "ext" | "auto" | "negotiate") {
                    return Err(format!(
                        "Invalid RdpSecurity '{val}' (expected nla, tls, rdp, ext or auto)."
                    ));
                }
                spec.raw_fields.insert("rdp_security".to_string(), sec);
            }
            "rdpcolortdepth" | "rdp_color_depth" | "colortdepth" | "color_depth" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let depth: u8 = val.parse().ok().filter(|&n| matches!(n, 8 | 15 | 16 | 24 | 32)).ok_or_else(|| {
                    format!("Invalid RdpColorDepth '{val}' (expected 8, 15, 16, 24 or 32).")
                })?;
                spec.raw_fields.insert("rdp_color_depth".to_string(), depth.to_string());
            }
            "rdpwidth" | "rdp_width" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let w: u32 = val.parse().ok().filter(|&n| n >= 100 && n <= 8192).ok_or_else(|| {
                    format!("Invalid RdpWidth '{val}' (expected 100..8192).")
                })?;
                spec.raw_fields.insert("rdp_width".to_string(), w.to_string());
            }
            "rdpheight" | "rdp_height" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let h: u32 = val.parse().ok().filter(|&n| n >= 100 && n <= 8192).ok_or_else(|| {
                    format!("Invalid RdpHeight '{val}' (expected 100..8192).")
                })?;
                spec.raw_fields.insert("rdp_height".to_string(), h.to_string());
            }
            "rdpfullscreen" | "rdp_fullscreen" | "fullscreen" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid RdpFullscreen '{val}' (expected 0 or 1)."))?;
                spec.raw_fields.insert(
                    "rdp_fullscreen".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "rdpdriveredirection" | "rdp_drive_redirection" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid RdpDriveRedirection '{val}'."))?;
                spec.raw_fields.insert(
                    "rdp_drive_redirection".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "rdpaudiomode" | "rdp_audio_mode" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let mode: u8 = val.parse().ok().filter(|&n| n <= 3).ok_or_else(|| {
                    format!("Invalid RdpAudioMode '{val}' (expected 0..3).")
                })?;
                spec.raw_fields.insert("rdp_audio_mode".to_string(), mode.to_string());
            }
            "rdpcompression" | "rdp_compression" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for RDP sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid RdpCompression '{val}'."))?;
                spec.raw_fields.insert(
                    "rdp_compression".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "vncviewonly" | "vnc_view_only" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for VNC sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid VncViewOnly '{val}'."))?;
                spec.raw_fields.insert(
                    "vnc_view_only".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "vncquality" | "vnc_quality" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for VNC sessions."
                    ));
                }
                let q: u8 = val.parse().ok().filter(|&n| n <= 9).ok_or_else(|| {
                    format!("Invalid VncQuality '{val}' (expected 0..9).")
                })?;
                spec.raw_fields.insert("vnc_quality".to_string(), q.to_string());
            }
            "spicetlsport" | "spice_tls_port" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SPICE sessions."
                    ));
                }
                let p: u16 = val.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
                    format!("Invalid SpiceTlsPort '{val}'.")
                })?;
                spec.raw_fields.insert("spice_tls_port".to_string(), p.to_string());
            }
            "spicetlsinsecure" | "spice_tls_insecure" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for SPICE sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid SpiceTlsInsecure '{val}'."))?;
                spec.raw_fields.insert(
                    "spice_tls_insecure".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }
            "x2gosessiontype" | "x2go_session_type" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for X2Go sessions."
                    ));
                }
                spec.raw_fields.insert("x2go_session_type".to_string(), val.to_string());
            }
            "x2gocommand" | "x2go_command" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for X2Go sessions."
                    ));
                }
                spec.raw_fields.insert("x2go_command".to_string(), val.to_string());
            }
            "x2golink" | "x2go_link" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for X2Go sessions."
                    ));
                }
                spec.raw_fields.insert("x2go_link".to_string(), val.to_ascii_lowercase());
            }
            "x2gopack" | "x2go_pack" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for X2Go sessions."
                    ));
                }
                spec.raw_fields.insert("x2go_pack".to_string(), val.to_ascii_lowercase());
            }
            "x11display" | "x11_display" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for X11/Waypipe sessions."
                    ));
                }
                spec.raw_fields.insert("x11_display".to_string(), val.to_string());
            }
            "waypipe" => {
                if !is_desktop_scheme(proto) {
                    return Err(format!(
                        "Raw setting '{key_trimmed}' is supported only for X11/Waypipe sessions."
                    ));
                }
                let b = parse_zero_one(val)
                    .ok_or_else(|| format!("Invalid Waypipe '{val}'."))?;
                spec.raw_fields.insert(
                    "waypipe".to_string(),
                    if b { "1" } else { "0" }.to_string(),
                );
            }

            _ => {
                return Err(format!(
                    "Unsupported raw session setting '{key_trimmed}'; supported settings include ProxyMethod, ProxyHost, ProxyPort, Tunnel, Ftps, S3UrlStyle, AuthGSSAPI, RdpDomain, RdpSecurity, VncViewOnly and X2GoSessionType."
                ));
            }
        }
    }
    Ok(())
}

/// Validates cross-field session constraints (such as `ProxyMethod` requiring `ProxyHost`
/// and `Tunnel=1` requiring `TunnelHostName`) before saving or opening a session.
pub fn validate_session_settings(spec: &ParsedSiteSpec) -> Result<(), String> {
    if let Some(pm) = spec
        .raw_fields
        .get("proxy_method")
        .map(|s| s.trim().to_ascii_lowercase())
    {
        if !pm.is_empty() && pm != "none" && pm != "0" {
            if matches!(pm.as_str(), "cmd" | "local" | "command" | "5") {
                if spec
                    .raw_fields
                    .get("proxy_command")
                    .is_none_or(|c| c.trim().is_empty())
                {
                    return Err("ProxyMethod=Cmd requires ProxyLocalCommand.".to_string());
                }
            } else if spec
                .raw_fields
                .get("proxy_host")
                .is_none_or(|h| h.trim().is_empty())
            {
                return Err(
                    "ProxyMethod requires a non-empty ProxyHost.".to_string(),
                );
            }
        }
    }
    if let Some(ref tun) = spec.session.tunnel {
        if tun.enabled
            && (tun.host.trim().is_empty()
                || tun.host.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(
                "TunnelHostName must be a nonempty host name without whitespace or control characters."
                    .to_string(),
            );
        }
    }
    if let Some(mosh_val) = spec.raw_fields.get("mosh") {
        if !mosh_val.trim().is_empty() && parse_zero_one(mosh_val).is_none() {
            return Err(format!("Invalid Mosh setting '{mosh_val}' (expected 0 or 1)."));
        }
    }
    if let Some(mosh_port) = spec.raw_fields.get("mosh_port") {
        sshboss_proto::mosh::MoshPortSpec::parse_optional(mosh_port)?;
    }
    Ok(())
}

/// Returns a human-readable incompatibility reason when `spec` cannot carry
/// direct Mosh UDP traffic (non-SSH protocol, SSH jump tunnel, or TCP proxy).
pub fn mosh_direct_udp_incompatibility(spec: &ParsedSiteSpec) -> Option<String> {
    let proto = spec.session.protocol;
    if !is_ssh_scheme(proto) && !matches!(proto, ProtocolScheme::X2Go | ProtocolScheme::X11) {
        return Some(format!(
            "Mosh requires an SSH-backed session (SFTP or SCP), not '{}'.",
            proto.as_str()
        ));
    }
    if spec
        .session
        .tunnel
        .as_ref()
        .is_some_and(|t| t.enabled && !t.host.trim().is_empty())
    {
        return Some(
            "Mosh requires direct UDP connectivity to the server and cannot traverse SSH jump tunnels. Open a standard SSH terminal instead."
                .to_string(),
        );
    }
    if let Some(pm) = spec
        .raw_fields
        .get("proxy_method")
        .map(|s| s.trim().to_ascii_lowercase())
    {
        if !pm.is_empty() && pm != "none" && pm != "0" {
            return Some(
                "Mosh requires direct UDP connectivity to the server and cannot traverse TCP proxies. Open a standard SSH terminal instead."
                    .to_string(),
            );
        }
    }
    None
}

fn parse_byte_size_setting(val: &str, name: &str) -> Result<u64, String> {
    let t = val.trim();
    let digits = t.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return Err(format!("Invalid {name} '{val}'."));
    }
    let base: u64 = t[..digits]
        .parse()
        .map_err(|_| format!("{name} '{val}' is out of range."))?;
    let shift = match t[digits..].to_ascii_uppercase().as_str() {
        "" | "B" => 0u32,
        "K" | "KB" => 10u32,
        "M" | "MB" => 20u32,
        "G" | "GB" => 30u32,
        _ => return Err(format!("Invalid unit suffix in {name} '{val}'.")),
    };
    base.checked_shl(shift)
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("{name} '{val}' must be positive."))
}

pub(super) fn parse_tls_version_bound(val: &str) -> Result<TlsVersion, String> {
    if let Some(v) = TlsVersion::parse(val) {
        return Ok(v);
    }
    let low = val.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "10" | "1.0" | "11" | "1.1" | "tls1.0" | "tls1.1" | "tlsv1.0" | "tlsv1.1"
    ) {
        return Err(format!(
            "TLS version '{val}' is obsolete and not supported (use 12/1.2 or 13/1.3)."
        ));
    }
    Err(format!(
        "Invalid TLS version '{val}' (expected 12, 13, 1.2 or 1.3)."
    ))
}

pub(super) fn host_bypassed_by_proxy(host: &str, proxy_localhost: bool, exclude_list: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let bare = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(&h);
    let is_loopback = bare == "localhost"
        || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if is_loopback && !proxy_localhost {
        return true;
    }
    for raw in exclude_list.split([';', ',']) {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if matches_wildcard_icase(pat, &h) {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix('.') {
            if h.eq_ignore_ascii_case(suffix) || h.ends_with(&pat.to_ascii_lowercase()) {
                return true;
            }
        }
    }
    false
}

/// Converts a `ParsedSiteSpec` back into a `StoredSite` for `savesession`.
pub fn stored_site_from_spec(name: &str, spec: &ParsedSiteSpec) -> StoredSite {
    let mut rem = spec.raw_fields.clone();
    // Normalize `ftpes` into `protocol = ftp` + `ftps = 3` in `sessions.ini`, matching C++ store
    let proto_for_store = if spec.session.protocol == ProtocolScheme::Ftpes {
        rem.entry("ftps".to_string())
            .or_insert_with(|| "3".to_string());
        ProtocolScheme::Ftp
    } else {
        spec.session.protocol
    };

    let mut site = StoredSite::new(name.to_string(), proto_for_store, spec.session.host.clone());
    site.port = spec.session.port;
    site.username = spec.session.username.clone();
    site.password = spec.session.password.clone();
    site.key_passphrase = spec.passphrase.clone();
    site.private_key = spec.session.keyfile.clone();
    site.hostkey = if spec.session.hostkey.is_empty() {
        None
    } else {
        Some(spec.session.hostkey.clone())
    };
    site.remote_directory = spec.session.initial_dir.clone();
    site.local_directory = spec.session.local_dir.clone();
    site.preset = spec.preset_name.clone();

    site.proxy_method = rem.remove("proxy_method").unwrap_or_default();
    site.proxy_host = rem.remove("proxy_host").unwrap_or_default();
    site.proxy_port = rem
        .remove("proxy_port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    site.proxy_username = rem.remove("proxy_username").unwrap_or_default();
    site.proxy_password = rem.remove("proxy_password");
    site.proxy_command = rem.remove("proxy_command").unwrap_or_default();
    site.proxy_exclude = rem.remove("proxy_exclude").unwrap_or_default();
    site.proxy_dns = rem.remove("proxy_dns").unwrap_or_default();
    site.proxy_localhost = rem
        .remove("proxy_localhost")
        .and_then(|v| parse_zero_one(&v))
        .unwrap_or(false);

    if let Some(ref tun) = spec.session.tunnel {
        site.tunnel = tun.clone();
    }
    site.tunnel_passphrase = rem.remove("tunnel_passphrase");
    site.extra_fields = rem;
    site
}


//! `-rawsettings` key-value parser, session setting validators, and `StoredSite`
//! serialization helpers.

use sshboss_proto::tls::TlsVersion;
use sshboss_types::TunnelConfig;

use crate::filemask::matches_wildcard_icase;

use super::*;

/// Protocol guard for a raw setting: `requirement` completes the sentence
/// `Raw setting '<key>' <requirement>.` every scoped arm opened with.
fn require_setting(cond: bool, key_trimmed: &str, requirement: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(format!("Raw setting '{key_trimmed}' {requirement}."))
    }
}

fn store_field(spec: &mut ParsedSiteSpec, field: &str, value: String) {
    spec.raw_fields.insert(field.to_string(), value);
}

/// An STS endpoint must be HTTPS; plain HTTP is accepted only for
/// localhost endpoints (local STS test doubles). The service layer
/// repeats this check for GUI saves and the protocol enforces it again
/// at refresh time.
pub(crate) fn sts_endpoint_acceptable(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    if let Some(rest) = v.strip_prefix("https://") {
        return !rest.is_empty();
    }
    if let Some(rest) = v.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let host = if authority.starts_with('[') {
            match authority.find(']') {
                Some(end) => &authority[..=end],
                None => authority,
            }
        } else {
            authority.split(':').next().unwrap_or(authority)
        };
        return matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    }
    false
}

/// A `0`/`1` setting stored as `"0"`/`"1"`; `expected` selects whether the
/// rejection names the accepted tokens (`(expected 0 or 1)`).
fn store_zero_one(
    spec: &mut ParsedSiteSpec,
    field: &str,
    val: &str,
    name: &str,
    expected: bool,
) -> Result<(), String> {
    let b = parse_zero_one(val).ok_or_else(|| {
        if expected {
            format!("Invalid {name} '{val}' (expected 0 or 1).")
        } else {
            format!("Invalid {name} '{val}'.")
        }
    })?;
    store_field(spec, field, if b { "1" } else { "0" }.to_string());
    Ok(())
}

/// A setting accepted only when `val` is one of `allowed` tokens.
fn store_choice(
    spec: &mut ParsedSiteSpec,
    field: &str,
    val: &str,
    allowed: &[&str],
    name: &str,
    expected: &str,
) -> Result<(), String> {
    if !allowed.contains(&val) {
        return Err(format!("Invalid {name} '{val}' (expected {expected})."));
    }
    store_field(spec, field, val.to_string());
    Ok(())
}

/// A numeric setting stored back in canonical form when `ok` accepts the
/// parsed value; the rejection names `expected`.
fn store_checked<T>(
    spec: &mut ParsedSiteSpec,
    field: &str,
    val: &str,
    name: &str,
    expected: &str,
    ok: impl Fn(&T) -> bool,
) -> Result<(), String>
where
    T: std::str::FromStr + std::fmt::Display,
{
    let n: T = val
        .parse()
        .ok()
        .filter(|n| ok(n))
        .ok_or_else(|| format!("Invalid {name} '{val}' (expected {expected})."))?;
    store_field(spec, field, n.to_string());
    Ok(())
}

fn store_byte_size(
    spec: &mut ParsedSiteSpec,
    field: &str,
    val: &str,
    name: &str,
) -> Result<(), String> {
    let n = crate::byte_size::parse_byte_size(val, name)?;
    if n == 0 {
        return Err(format!("{name} '{val}' must be positive."));
    }
    store_field(spec, field, n.to_string());
    Ok(())
}

/// Applies `-rawsettings Key=Value ...` pairs onto `spec`, strictly rejecting
/// unknown keys, invalid values, or settings belonging to another protocol.
pub fn apply_raw_settings(spec: &mut ParsedSiteSpec, pairs: &[String]) -> Result<(), String> {
    let proto = spec.session.protocol;
    let is_ssh = is_ssh_scheme(proto);
    let is_ftp = is_ftp_scheme(proto);
    let is_s3 = proto == ProtocolScheme::S3;
    // ProxyKind::Telnet / LocalCommand are driven by this build's own transport
    // for the SSH family, the FTP family, the WebDAV family and Telnet; only S3
    // goes through curl, which cannot run either of those two proxy methods.
    let runs_own_tcp_transport = is_ssh || is_ftp || is_webdav_scheme(proto) || proto == ProtocolScheme::Telnet;
    // A Telnet session speaks no TLS at all, so a TLS-only setting is refused
    // for it just as it is for an SSH session.
    let refuses_tls_settings = is_ssh || proto == ProtocolScheme::Telnet;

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
                        if !runs_own_tcp_transport {
                            return Err(
                                "This protocol connects through curl, which cannot run a telnet proxy; use SOCKS4, SOCKS5 or HTTP, or a protocol this build serves with its own transport."
                                    .to_string(),
                            );
                        }
                        "Telnet"
                    }
                    "cmd" | "local" | "command" | "5" => {
                        if !runs_own_tcp_transport {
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
                store_field(spec, "proxy_host", val.to_string());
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
                store_field(spec, "proxy_username", val.to_string());
            }
            "proxypassword" => {
                store_field(spec, "proxy_password", raw_v.to_string());
            }
            "proxytelnetcommand" | "proxylocalcommand" | "proxycommand" => {
                store_field(spec, "proxy_command", raw_v.to_string());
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
                store_zero_one(spec, "proxy_localhost", val, "ProxyLocalhost", true)?;
            }
            "proxyexcludelist" => {
                store_field(spec, "proxy_exclude", val.to_string());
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
                require_setting(
                    is_ssh || matches!(proto, ProtocolScheme::X2Go),
                    key_trimmed,
                    "is supported only for SSH-backed sessions",
                )?;
                store_zero_one(spec, "mosh", val, "Mosh", true)?;
            }
            "moshport" | "mosh_port" => {
                require_setting(
                    is_ssh || matches!(proto, ProtocolScheme::X2Go),
                    key_trimmed,
                    "is supported only for SSH-backed sessions",
                )?;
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
            // works for any protocol that can use an SSH tunnel. Write-only
            // per-hop `password` / `key_passphrase` fields in the JSON are
            // extracted into their own session fields; the stored list only
            // ever carries the `has_*` markers.
            "tunnelpriorhops" => {
                if val.is_empty() {
                    spec.raw_fields.remove("tunnel_prior_hops");
                    crate::jump_keys::apply_extracted_hop_secrets(&mut spec.raw_fields, &[], &|_| None);
                } else {
                    let (sanitized, extracted) = crate::jump_keys::extract_prior_hop_secrets(val)?;
                    crate::jump_keys::apply_extracted_hop_secrets(&mut spec.raw_fields, &extracted, &|_| None);
                    store_field(spec, "tunnel_prior_hops", sanitized);
                }
            }
            // FTP settings
            "ftppasvmode" => {
                require_setting(is_ftp, key_trimmed, "is supported only for FTP/FTPS sessions")?;
                store_zero_one(spec, "ftp_pasv_mode", val, "FtpPasvMode", true)?;
            }
            "ftpforcepasvip" => {
                require_setting(is_ftp, key_trimmed, "is supported only for FTP/FTPS sessions")?;
                store_choice(spec, "ftp_force_pasv_ip", val, &["0", "1", "2"], "FtpForcePasvIp", "0, 1 or 2")?;
            }
            "ftpusemlsd" => {
                require_setting(is_ftp, key_trimmed, "is supported only for FTP/FTPS sessions")?;
                store_choice(spec, "ftp_use_mlsd", val, &["0", "1", "2"], "FtpUseMlsd", "0, 1 or 2")?;
            }
            "ftpaccount" => {
                require_setting(is_ftp, key_trimmed, "is supported only for FTP/FTPS sessions")?;
                store_field(spec, "ftp_account", val.to_string());
            }
            "ftps" => {
                require_setting(is_ftp, key_trimmed, "is supported only for FTP/FTPS sessions")?;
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
                require_setting(!refuses_tls_settings, key_trimmed, "is not applicable to SSH or Telnet sessions")?;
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
                require_setting(!refuses_tls_settings, key_trimmed, "is not applicable to SSH or Telnet sessions")?;
                store_field(spec, "tls_certificate_file", sshboss_platform::terminal::expand_tilde(val));
            }
            "tlscertificatekeyfile" => {
                require_setting(!refuses_tls_settings, key_trimmed, "is not applicable to SSH or Telnet sessions")?;
                store_field(spec, "tls_certificate_key_file", sshboss_platform::terminal::expand_tilde(val));
            }
            "cacertificatefile" => {
                require_setting(!refuses_tls_settings, key_trimmed, "is not applicable to SSH or Telnet sessions")?;
                store_field(spec, "ca_certificate_file", sshboss_platform::terminal::expand_tilde(val));
            }
            "cacertificatedir" => {
                require_setting(!refuses_tls_settings, key_trimmed, "is not applicable to SSH or Telnet sessions")?;
                store_field(spec, "ca_certificate_dir", sshboss_platform::terminal::expand_tilde(val));
            }
            "pinnedpublickey" => {
                require_setting(
                    !refuses_tls_settings,
                    key_trimmed,
                    "is not applicable to SSH or Telnet sessions (use -hostkey)",
                )?;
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
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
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
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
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
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_region", val.to_string());
            }
            "s3sessiontoken" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_session_token", raw_v.to_string());
            }
            "s3tokenrefresh" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                let mode = match val.to_ascii_lowercase().as_str() {
                    "sts" => "sts",
                    "" | "off" | "none" | "0" => "off",
                    _ => {
                        return Err(format!(
                            "Invalid S3TokenRefresh '{val}' (expected sts or off)."
                        ));
                    }
                };
                store_field(spec, "s3_token_refresh", mode.to_string());
            }
            "s3tokenrefreshdurationsecs" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                let secs: u32 = val
                    .parse()
                    .map_err(|_| format!("Invalid S3TokenRefreshDurationSecs '{val}'."))?;
                if !(900..=129_600).contains(&secs) {
                    return Err(format!(
                        "Invalid S3TokenRefreshDurationSecs '{val}' (expected 900 to 129600)."
                    ));
                }
                store_field(spec, "s3_token_refresh_duration_secs", secs.to_string());
            }
            "s3stsendpoint" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                if !sts_endpoint_acceptable(val) {
                    return Err(format!(
                        "Invalid S3StsEndpoint '{val}' (HTTPS required; plain HTTP only for localhost)."
                    ));
                }
                store_field(spec, "s3_sts_endpoint", val.to_string());
            }
            "s3stsaccesskeyid" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_sts_access_key_id", raw_v.to_string());
            }
            "s3stssecretaccesskey" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_sts_secret_access_key", raw_v.to_string());
            }
            "s3storageclass" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_storage_class", val.to_string());
            }
            "s3acl" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_acl", val.to_string());
            }
            "s3ssealgorithm" | "s3serversideencryption" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_sse_algorithm", val.to_string());
            }
            "s3ssekmskeyid" | "s3kmskeyid" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_sse_kms_key_id", val.to_string());
            }
            "s3metadata" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_field(spec, "s3_metadata", val.to_string());
            }
            "s3minpartsize" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_byte_size(spec, "s3_min_part_size", val, "S3MinPartSize")?;
            }
            "s3multipartthreshold" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
                store_byte_size(spec, "s3_multipart_threshold", val, "S3MultipartThreshold")?;
            }
            "s3requestpayer" => {
                require_setting(is_s3, key_trimmed, "is supported only for S3 sessions")?;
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

            // Remote desktop — RDP / X2Go (only for desktop schemes)
            "rdpdomain" | "domain" | "rdp_domain" => {
                require_setting(
                    is_desktop_scheme(proto),
                    key_trimmed,
                    "is supported only for RDP/X2Go/desktop sessions",
                )?;
                if val.contains(';') {
                    return Err(format!("Invalid RdpDomain '{val}'."));
                }
                spec.raw_fields.insert("rdp_domain".to_string(), val.to_string());
            }
            "rdpsecurity" | "rdp_security" | "security" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                let sec = val.to_ascii_lowercase();
                if !matches!(sec.as_str(), "nla" | "tls" | "rdp" | "ext" | "auto") {
                    return Err(format!(
                        "Invalid RdpSecurity '{val}' (expected nla, tls, rdp, ext or auto)."
                    ));
                }
                spec.raw_fields.insert("rdp_security".to_string(), sec);
            }
            "rdpapp" | "rdp_app" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                match sshboss_proto::remote_desktop::valid_remote_app_program(val) {
                    Some(program) => {
                        spec.raw_fields.insert("rdp_app".to_string(), program);
                    }
                    None => return Err(format!("Invalid RdpApp '{val}'.")),
                }
            }
            "rdpcolortdepth" | "rdp_color_depth" | "colortdepth" | "color_depth" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_checked::<u8>(spec, "rdp_color_depth", val, "RdpColorDepth", "8, 15, 16, 24 or 32", |&n| matches!(n, 8 | 15 | 16 | 24 | 32))?;
            }
            "rdpwidth" | "rdp_width" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_checked::<u32>(spec, "rdp_width", val, "RdpWidth", "100..8192", |&n| (100..=8192).contains(&n))?;
            }
            "rdpheight" | "rdp_height" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_checked::<u32>(spec, "rdp_height", val, "RdpHeight", "100..8192", |&n| (100..=8192).contains(&n))?;
            }
            "rdpfullscreen" | "rdp_fullscreen" | "fullscreen" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_zero_one(spec, "rdp_fullscreen", val, "RdpFullscreen", true)?;
            }
            "rdpdriveredirection" | "rdp_drive_redirection" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_zero_one(spec, "rdp_drive_redirection", val, "RdpDriveRedirection", false)?;
            }
            "rdpaudiomode" | "rdp_audio_mode" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_checked::<u8>(spec, "rdp_audio_mode", val, "RdpAudioMode", "0..3", |&n| n <= 3)?;
            }
            "rdpclipboard" | "rdp_clipboard" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_zero_one(spec, "rdp_clipboard", val, "RdpClipboard", true)?;
            }
            "rdpaudiocapture" | "rdp_audio_capture" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_zero_one(spec, "rdp_audio_capture", val, "RdpAudioCapture", false)?;
            }
            "drives" | "rdpdrives" | "rdp_drives" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_field(spec, "rdp_drives", val.to_string());
            }
            "rdpcompression" | "rdp_compression" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for RDP sessions")?;
                store_zero_one(spec, "rdp_compression", val, "RdpCompression", false)?;
            }
            "x2gosessiontype" | "x2go_session_type" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for X2Go sessions")?;
                store_field(spec, "x2go_session_type", val.to_string());
            }
            "x2gocommand" | "x2go_command" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for X2Go sessions")?;
                store_field(spec, "x2go_command", val.to_string());
            }
            "x2golink" | "x2go_link" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for X2Go sessions")?;
                match sshboss_proto::x2go_control::X2GoLink::from_saved_name(val) {
                    Some(link) => store_field(spec, "x2go_link", link.name().to_string()),
                    None => {
                        return Err(format!(
                            "Invalid X2GoLink '{val}' (expected lan, wan, adsl, isdn, or modem)."
                        ))
                    }
                }
            }
            "x2gopack" | "x2go_pack" => {
                require_setting(is_desktop_scheme(proto), key_trimmed, "is supported only for X2Go sessions")?;
                match sshboss_proto::x2go_control::X2GoPack::from_saved_name(val) {
                    Some(pack) => store_field(spec, "x2go_pack", pack.name().to_string()),
                    None => {
                        return Err(format!(
                            "Invalid X2GoPack '{val}' (expected a documented token such as 16m-jpeg-9 or 16m-png)."
                        ))
                    }
                }
            }
            _ => {
                return Err(format!(
                    "Unsupported raw session setting '{key_trimmed}'; supported settings include ProxyMethod, ProxyHost, ProxyPort, Tunnel, Ftps, S3UrlStyle, RdpDomain, RdpSecurity and X2GoSessionType."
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
    if !is_ssh_scheme(proto) && !matches!(proto, ProtocolScheme::X2Go) {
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
    // The store writes `ftpes` as `protocol = ftp` with `ftps = 3`.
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


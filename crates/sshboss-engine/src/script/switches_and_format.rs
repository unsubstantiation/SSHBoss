//! Command-line splitting, PTY/Mosh shell sessions, switch parsing, and listing formatters.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use sshboss_i18n::{CatalogDomain, translate_with};
use sshboss_platform::terminal::{RawTerminalGuard, expand_tilde, read_stdin_chunk, take_window_resized, terminal_size};
use sshboss_proto::ssh::{ChannelMsg, SshConnection};
use sshboss_types::{FileEntry, TransferMode};
use crate::filemask::{format_permissions_10, mode_from_permissions_str, parse_permissions_expr};
use crate::presets::{PresetPermissions, ResumeSupportMode};
use crate::script_params::{PrefixMatch, resolve_prefixed_name};
use crate::transfer::TransferFlags;
use crate::url_and_raw::{ParsedSiteSpec, apply_raw_settings};

/// Splits a `-command=...` string on unquoted `;` delimiters while preserving
/// `;` inside single or double quotes (`\"` and `\\` escaped inside double quotes).
pub fn split_semicolon_commands(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        if in_single {
            cur.push(c);
            if c == '\'' {
                in_single = false;
            }
        } else if in_double {
            cur.push(c);
            if c == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                cur.push(chars.next().unwrap());
            } else if c == '"' {
                in_double = false;
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    cur.push(c);
                }
                '"' => {
                    in_double = true;
                    cur.push(c);
                }
                '\\' => {
                    cur.push('\\');
                    if let Some(nc) = chars.next() {
                        cur.push(nc);
                    }
                }
                ';' => {
                    out.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Runs an interactive SSH PTY shell (`sshboss -shell <site>` or `terminal`),
/// enforcing `xterm-256color`, `SIGWINCH` window-change forwarding, full stdout/stderr
/// draining, and strict verification that `ChannelMsg::Eof` arrived alongside `exit-status`.
pub async fn run_pty_shell_session(conn: &SshConnection) -> Result<i32, String> {
    let (cols, rows) = terminal_size();
    let mut channel = conn
        .open_pty_shell("xterm-256color", cols, rows)
        .await
        .map_err(|e| e.to_string())?;

    let (_raw_guard, raw_problems) = RawTerminalGuard::enter();
    // A shell that could not take over the terminal still runs; it just runs with
    // the local line discipline in the way, which is worth one line on stderr
    // before the remote prompt appears rather than a mystery to the user.
    for problem in raw_problems {
        eprintln!("Warning: {problem}.");
    }

    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Option<Vec<u8>>>(16);
    let stop_stdin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop_stdin.clone();

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            match read_stdin_chunk(&mut buf) {
                Ok(0) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if stdin_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
            }
        }
    });

    let mut saw_eof = false;
    let mut exit_code: Option<u32> = None;
    let mut sent_stdin_eof = false;
    let mut resize_tick = tokio::time::interval(Duration::from_millis(100));

    loop {
        tokio::select! {
            msg_opt = channel.wait() => {
                match msg_opt {
                    Some(ChannelMsg::Data { data }) => {
                        let _ = std::io::stdout().write_all(&data);
                        let _ = std::io::stdout().flush();
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let _ = std::io::stdout().write_all(&data);
                        let _ = std::io::stdout().flush();
                    }
                    Some(ChannelMsg::Eof) => {
                        saw_eof = true;
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                    }
                    Some(ChannelMsg::ExitSignal { .. }) => {
                        if exit_code.is_none() {
                            exit_code = Some(128);
                        }
                    }
                    Some(ChannelMsg::Close) | None => {
                        break;
                    }
                    _ => {}
                }
            }
            in_item = stdin_rx.recv(), if !sent_stdin_eof => {
                match in_item {
                    Some(Some(bytes)) => {
                        if channel.data(&bytes[..]).await.is_err() {
                            break;
                        }
                    }
                    Some(None) | None => {
                        sent_stdin_eof = true;
                        let _ = channel.eof().await;
                    }
                }
            }
            _ = resize_tick.tick() => {
                if take_window_resized() {
                    let (nc, nr) = terminal_size();
                    let _ = channel.window_change(nc, nr, 0, 0).await;
                }
            }
        }
    }

    stop_stdin.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(_raw_guard);

    match (exit_code, saw_eof) {
        (Some(code), true) => Ok(code as i32),
        (Some(_), false) => Err(
            "Remote SSH shell closed with an exit-status before sending channel EOF (output may have been truncated)."
                .to_string(),
        ),
        (None, _) => Err("Remote SSH shell closed without reporting an exit status.".to_string()),
    }
}

pub async fn run_mosh_shell_session(
    conn: &SshConnection,
    host: &str,
    port_spec: Option<sshboss_proto::mosh::MoshPortSpec>,
) -> Result<(), String> {
    use sshboss_proto::mosh::{start_mosh_session, HostOp, MoshSessionEvent};

    let (cols, rows) = terminal_size();
    let (handle, mut events) = start_mosh_session(
        conn,
        host,
        port_spec,
        cols.clamp(1, u32::from(u16::MAX)) as u16,
        rows.clamp(1, u32::from(u16::MAX)) as u16,
        Duration::from_secs(4),
    )
    .await
    .map_err(|e| e.to_string())?;

    // Once mosh-server has forked and UDP association is live, SSH TCP is no longer needed.
    let _ = conn.disconnect().await;

    let (_raw_guard, raw_problems) = RawTerminalGuard::enter();
    // A shell that could not take over the terminal still runs; it just runs with
    // the local line discipline in the way, which is worth one line on stderr
    // before the remote prompt appears rather than a mystery to the user.
    for problem in raw_problems {
        eprintln!("Warning: {problem}.");
    }

    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Option<Vec<u8>>>(16);
    let stop_stdin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = stop_stdin.clone();

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            match read_stdin_chunk(&mut buf) {
                Ok(0) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
                Ok(n) => {
                    if stdin_tx.blocking_send(Some(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = stdin_tx.blocking_send(None);
                    break;
                }
            }
        }
    });

    let mut resize_tick = tokio::time::interval(Duration::from_millis(100));
    let mut stdin_closed = false;

    loop {
        tokio::select! {
            evt_opt = events.recv() => {
                match evt_opt {
                    Some(MoshSessionEvent::AdvanceAnchor(_)) => {}
                    Some(MoshSessionEvent::Incremental(ops) | MoshSessionEvent::RebranchFromAnchor(ops)) => {
                        for op in ops {
                            if let HostOp::HostBytes(bytes) = op {
                                let _ = std::io::stdout().write_all(&bytes);
                            }
                        }
                        let _ = std::io::stdout().flush();
                    }
                    Some(MoshSessionEvent::Closed) | None => {
                        break;
                    }
                }
            }
            in_item = stdin_rx.recv(), if !stdin_closed => {
                match in_item {
                    Some(Some(bytes)) => {
                        if handle.write_bytes(bytes).is_err() {
                            break;
                        }
                    }
                    Some(None) | None => {
                        stdin_closed = true;
                        let _ = handle.write_bytes(vec![4]); // Ctrl-D EOF to remote shell
                    }
                }
            }
            _ = resize_tick.tick() => {
                if take_window_resized() {
                    let (nc, nr) = terminal_size();
                    let _ = handle.resize(nc, nr);
                }
            }
        }
    }

    handle.close();
    stop_stdin.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(_raw_guard);
    Ok(())
}

pub fn parse_open_switch_bool(val: Option<&str>) -> Option<bool> {
    let Some(s) = val else {
        return Some(true);
    };
    if s.is_empty() || s.eq_ignore_ascii_case("on") {
        return Some(true);
    }
    if s.eq_ignore_ascii_case("off") {
        return Some(false);
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(n != 0);
    }
    None
}

pub fn apply_open_switches(
    spec: &mut ParsedSiteSpec,
    switches: &[String],
    allow_preset_switch: bool,
    locale: &str,
) -> Result<(), String> {
    let mut i = 0usize;
    while i < switches.len() {
        let raw = &switches[i];
        let norm = normalize_switch_prefix(raw);
        let low = norm.to_ascii_lowercase();

        if low == "-rawsettings" || low.starts_with("-rawsettings=") {
            if let Some(cs) = low.strip_prefix("-rawsettings=") {
                let cnt: usize = cs.parse().ok().filter(|&c| c > 0).ok_or_else(|| {
                    format!("'{raw}' requires a positive setting count.")
                })?;
                if i + cnt >= switches.len() {
                    return Err(format!(
                        "'{raw}' requires {cnt} NAME=VALUE setting(s), but fewer were given."
                    ));
                }
                let raw_pairs: Vec<String> = switches[i + 1..=i + cnt].to_vec();
                apply_raw_settings(spec, &raw_pairs)?;
                i += cnt + 1;
                continue;
            }
            let raw_pairs: Vec<String> = switches[i + 1..].to_vec();
            if raw_pairs.is_empty() {
                return Err("'-rawsettings' requires at least one NAME=VALUE setting.".to_string());
            }
            apply_raw_settings(spec, &raw_pairs)?;
            break;
        } else if low.starts_with("-hostkey=") {
            spec.session.hostkey = norm["-hostkey=".len()..].to_string();
        } else if low.starts_with("-password=") {
            spec.session.password = Some(norm["-password=".len()..].to_string());
        } else if low.starts_with("-username=") {
            spec.session.username = norm["-username=".len()..].to_string();
        } else if low.starts_with("-privatekey=") || low.starts_with("-keyfile=") {
            let eq = norm.find('=').unwrap() + 1;
            let val = &norm[eq..];
            spec.session.keyfile = if val.is_empty() {
                None
            } else {
                Some(expand_tilde(val))
            };
        } else if low.starts_with("-passphrase=") {
            spec.passphrase = Some(norm["-passphrase=".len()..].to_string());
        } else if low.starts_with("-clientcert=") {
            let val = expand_tilde(&norm["-clientcert=".len()..]);
            spec.raw_fields
                .insert("tls_certificate_file".to_string(), val);
        } else if low.starts_with("-certificate=") {
            let val = &norm["-certificate=".len()..];
            if val == "*" {
                spec.session.hostkey = "*".to_string();
            } else {
                apply_raw_settings(spec, &[format!("PinnedPublicKey={val}")])?;
            }
        } else if low.starts_with("-timeout=") {
            let secs: u64 = norm["-timeout=".len()..]
                .parse()
                .ok()
                .filter(|&s| s > 0)
                .ok_or_else(|| "'-timeout=' must be a positive number of seconds.".to_string())?;
            spec.timeout_secs = secs;
        } else if low == "-implicit" || low.starts_with("-implicit=") {
            let val = norm.split_once('=').map(|(_, v)| v);
            let Some(on) = parse_open_switch_bool(val) else {
                let sw_err = format!("Invalid value for '{raw}' (expected on, off, 1 or 0).");
                return Err(translate_with(
                    CatalogDomain::Cli,
                    locale,
                    "Wrong arguments of '{command}' command. {hint}",
                    &[("command", "open"), ("hint", &sw_err)],
                ));
            };
            spec.raw_fields
                .insert("ftps".to_string(), (if on { "1" } else { "0" }).to_string());
        } else if low == "-explicit"
            || low.starts_with("-explicit=")
            || low == "-explicittls"
            || low.starts_with("-explicittls=")
            || low == "-explicitssl"
            || low.starts_with("-explicitssl=")
        {
            let val = norm.split_once('=').map(|(_, v)| v);
            let Some(on) = parse_open_switch_bool(val) else {
                let sw_err = format!("Invalid value for '{raw}' (expected on, off, 1 or 0).");
                return Err(translate_with(
                    CatalogDomain::Cli,
                    locale,
                    "Wrong arguments of '{command}' command. {hint}",
                    &[("command", "open"), ("hint", &sw_err)],
                ));
            };
            spec.raw_fields
                .insert("ftps".to_string(), (if on { "3" } else { "0" }).to_string());
        } else if low == "-passive" || low.starts_with("-passive=") {
            let val = norm.split_once('=').map(|(_, v)| v);
            let Some(on) = parse_open_switch_bool(val) else {
                let sw_err = format!("Invalid value for '{raw}' (expected on, off, 1 or 0).");
                return Err(translate_with(
                    CatalogDomain::Cli,
                    locale,
                    "Wrong arguments of '{command}' command. {hint}",
                    &[("command", "open"), ("hint", &sw_err)],
                ));
            };
            spec.raw_fields.insert(
                "ftp_pasv_mode".to_string(),
                (if on { "1" } else { "0" }).to_string(),
            );
        } else if low.starts_with("-sessionname=") {
            let sn = norm["-sessionname=".len()..].to_string();
            spec.session_label = sn.clone();
            spec.explicit_session_name = Some(sn);
        } else if allow_preset_switch && low.starts_with("-preset=") {
            spec.preset_name = norm["-preset=".len()..].to_string();
        } else {
            let sw_err = translate_with(
                CatalogDomain::Cli,
                locale,
                "Unknown switch '{switch}'.",
                &[("switch", raw)],
            );
            return Err(translate_with(
                CatalogDomain::Cli,
                locale,
                "Wrong arguments of '{command}' command. {hint}",
                &[("command", "open"), ("hint", &sw_err)],
            ));
        }
        i += 1;
    }
    Ok(())
}

pub(super) fn apply_raw_transfer_pair(flags: &mut TransferFlags, pair: &str) -> Result<(), String> {
    let Some((raw_k, raw_v)) = pair.split_once('=') else {
        return Err(format!("'{pair}' is not a 'key=value' raw transfer setting."));
    };
    let raw_key = raw_k.trim();
    let v = raw_v.trim();
    let key = raw_key.to_ascii_lowercase();
    let parse_raw_bool = |val: &str| -> Option<bool> {
        match val.to_ascii_lowercase().as_str() {
            "1" | "on" | "true" => Some(true),
            "0" | "off" | "false" => Some(false),
            _ => None,
        }
    };
    match key.as_str() {
        "transfermode" => {
            flags.transfer_mode = match v {
                "0" | "binary" => TransferMode::Binary,
                "1" | "ascii" => TransferMode::Ascii,
                "2" | "automatic" => TransferMode::Automatic,
                _ => {
                    return Err(
                        "The raw transfer setting 'TransferMode' must be 0 (binary), 1 (ascii) or 2 (automatic)."
                            .to_string(),
                    );
                }
            };
        }
        "preservetime" | "preservetimedirs" | "neweronly" => {
            let Some(on) = parse_raw_bool(v) else {
                return Err(format!(
                    "The raw transfer setting '{raw_key}' must be 1 or 0."
                ));
            };
            match key.as_str() {
                "preservetime" => flags.preserve_time = on,
                "preservetimedirs" => flags.preserve_time_dirs = on,
                _ => flags.newer_only = on,
            }
        }
        "resumesupport" => {
            let cur_thresh = match flags.resume_support {
                ResumeSupportMode::Smart(t) => t,
                _ => 100 * 1024,
            };
            flags.explicit_resume_support = true;
            flags.resume_support = match v {
                "0" => {
                    flags.resume = true;
                    ResumeSupportMode::On
                }
                "1" => ResumeSupportMode::Smart(cur_thresh),
                "2" => {
                    flags.resume = false;
                    ResumeSupportMode::Off
                }
                _ => {
                    return Err(
                        "The raw transfer setting 'ResumeSupport' must be 0 (on), 1 (smart) or 2 (off)."
                            .to_string(),
                    );
                }
            };
        }
        "resumethreshold" => {
            let bytes: u64 = v.parse().map_err(|_| {
                "The raw transfer setting 'ResumeThreshold' must be a number of bytes.".to_string()
            })?;
            flags.explicit_resume_support = true;
            flags.resume_support = ResumeSupportMode::Smart(bytes);
        }
        "cpslimit" | "speedlimit" => {
            let cps: u64 = v.parse().map_err(|_| {
                "The raw transfer setting 'CPSLimit' must be a number of bytes per second."
                    .to_string()
            })?;
            let kb = if key == "cpslimit" {
                cps.div_ceil(1024)
            } else {
                cps
            };
            flags.speed_kbytes_per_sec = if kb == 0 { None } else { Some(kb) };
        }
        "preserverights" => {
            let Some(on) = parse_raw_bool(v) else {
                return Err("The raw transfer setting 'PreserveRights' must be 1 or 0.".to_string());
            };
            if !on {
                flags.permissions = PresetPermissions::Off;
            }
        }
        "text" => {
            let mode = parse_permissions_expr(v, 0o644, false).map_err(|e| {
                format!("The raw transfer setting 'Text' is not a permission mode: {e}")
            })?;
            flags.permissions = PresetPermissions::Mode(mode & 0o7777);
        }
        "masks"
        | "includefilemask"
        | "excludefilemask"
        | "negativeexclude"
        | "filenamecase"
        | "preservereadonly"
        | "ignorepermerrors"
        | "addxtodirectories"
        | "cleararchive"
        | "removectrlz"
        | "removebom"
        | "replaceinvalidchars"
        | "localinvalidchars"
        | "calculatesize"
        | "encryptnewfiles"
        | "excludehiddenfiles"
        | "excludeemptydirectories" => {
            return Err(format!(
                "The raw transfer setting '{raw_key}' has no equivalent in this build and will not be ignored."
            ));
        }
        _ => {
            return Err(format!(
                "The raw transfer setting '{raw_key}' is not known to this build; the settings it accepts are TransferMode, PreserveTime, PreserveTimeDirs, ResumeSupport, ResumeThreshold, CPSLimit, NewerOnly, PreserveRights and Text."
            ));
        }
    }
    Ok(())
}

pub(super) fn canonical_alias(name: &str) -> &str {
    match name {
        "!" => "call",
        "?" | "man" => "help",
        "del" => "rm",
        "delsession" => "rmsession",
        "dir" => "ls",
        "end" | "quit" | "bye" => "exit",
        "md" => "mkdir",
        "mget" | "recv" => "get",
        "mput" | "send" => "put",
        "rename" => "mv",
        "symlink" => "ln",
        "sync" => "synchronize",
        other => other,
    }
}

pub(super) fn parse_option_on_off(val: &str, opt_name: &str) -> Result<bool, String> {
    const VALS: &[&str] = &["on", "off"];
    match resolve_prefixed_name(VALS, val) {
        PrefixMatch::ExactOrUnique("on") => Ok(true),
        PrefixMatch::ExactOrUnique("off") => Ok(false),
        _ => Err(format!("The value of '{opt_name}' must be 'on' or 'off'.")),
    }
}

pub(super) fn is_slash_switch(tok: &str) -> bool {
    if !tok.starts_with('/') || tok.len() < 2 {
        return false;
    }
    let body = &tok[1..];
    if let Some((name, _)) = body.split_once(['=', ':']) {
        return !name.is_empty() && !name.contains('/');
    }
    false
}

pub fn normalize_switch_prefix(raw: &str) -> String {
    let body = if let Some(b) = raw.strip_prefix("--") {
        b
    } else if let Some(b) = raw.strip_prefix('-') {
        b
    } else if is_slash_switch(raw) {
        &raw[1..]
    } else {
        return raw.to_string();
    };
    if let Some(idx) = body.find(['=', ':']) {
        format!("-{}={}", &body[..idx], &body[idx + 1..])
    } else {
        format!("-{body}")
    }
}

pub(super) fn resolve_local_against(cwd: &Path, input: &str) -> PathBuf {
    let p = Path::new(input);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

pub(super) fn format_ls_3col_date(mtime: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, hh, mm, _, _) = sshboss_platform::terminal::local_ymdhms_wday(mtime.max(0));
    let mon = MONTHS
        .get(m.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    // Standard POSIX `ls -l`: recent files within ~6 months show `HH:MM`, older/future show `YYYY`
    let diff = (now_secs - mtime).abs();
    if mtime > 0 && diff < 180 * 86_400 {
        format!("{mon} {d:>2} {hh:02}:{mm:02}")
    } else {
        format!("{mon} {d:>2}  {y:04}")
    }
}

pub(super) fn format_listing_line(entry: &FileEntry, link_target: Option<&str>) -> String {
    let perms = if entry.permissions.len() == 10 {
        entry.permissions.clone()
    } else {
        let m = mode_from_permissions_str(&entry.permissions);
        let default_m = if m != 0 {
            m
        } else if entry.is_dir {
            0o755
        } else {
            0o644
        };
        format_permissions_10(default_m, entry.is_dir, entry.is_symlink)
    };
    let owner = entry.owner.as_deref().filter(|s| !s.is_empty()).unwrap_or("0");
    let group = entry.group.as_deref().filter(|s| !s.is_empty()).unwrap_or("0");
    let ts = format_ls_3col_date(entry.mtime);
    let display_name = match link_target {
        Some(tgt) if entry.is_symlink && !tgt.is_empty() && !entry.name.contains(" -> ") => {
            format!("{} -> {tgt}", entry.name)
        }
        _ => entry.name.clone(),
    };
    format!(
        "{perms} 1 {owner:<8} {group:<8} {:>10} {ts} {display_name}",
        entry.size
    )
}

pub(super) fn slot_display_name_from_spec(spec: &ParsedSiteSpec) -> String {
    if !spec.session_label.is_empty() {
        spec.session_label.clone()
    } else if !spec.session.host.is_empty() {
        spec.session.host.clone()
    } else {
        "session".to_string()
    }
}

pub(super) fn xml_session_name(spec: &ParsedSiteSpec) -> String {
    if let Some(ref explicit) = spec.explicit_session_name {
        if !explicit.is_empty() {
            return explicit.clone();
        }
    }
    if spec.session.username.is_empty() {
        spec.session.host.clone()
    } else {
        format!("{}@{}", spec.session.username, spec.session.host)
    }
}

pub(super) fn ssh_key_identity(line: &str) -> String {
    let mut parts = line.split_whitespace();
    let Some(alg) = parts.next() else {
        return String::new();
    };
    let Some(blob) = parts.next() else {
        return String::new();
    };
    format!("{alg} {blob}")
}

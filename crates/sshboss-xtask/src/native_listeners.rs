//! Verify the Linux GUI owns only its private loopback activation listener and
//! refuses unauthenticated IPC (`check-native-listeners`).

use std::collections::{BTreeSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sshboss_platform::{LocalFs, NativeLocalFs};

use crate::android_listeners::{decode_address, IpFamily};

pub const LISTEN_STATE: &str = "0A";

pub fn is_loopback(address: &str) -> bool {
    let normalized = address
        .strip_prefix("::ffff:")
        .unwrap_or(address);
    normalized == "::1" || normalized.starts_with("127.")
}

pub fn listening_tcp_sockets(
    pid: u32,
    proc_root: &Path,
) -> Result<BTreeSet<(String, u16, String)>, String> {
    let mut inodes = BTreeSet::new();
    let fd_dir = proc_root.join(pid.to_string()).join("fd");
    let entries = std::fs::read_dir(&fd_dir)
        .map_err(|e| format!("failed to read {}: {e}", fd_dir.display()))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target_str = target.to_string_lossy();
        if let Some(inode) = target_str
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            inodes.insert(inode.to_string());
        }
    }

    let mut listeners = BTreeSet::new();
    for (filename, family) in [("tcp", IpFamily::V4), ("tcp6", IpFamily::V6)] {
        let net_path = proc_root.join(pid.to_string()).join("net").join(filename);
        let Ok(table) = std::fs::read_to_string(&net_path) else {
            continue;
        };
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            if fields[3] != LISTEN_STATE || !inodes.contains(fields[9]) {
                continue;
            }
            let Some((address_hex, port_hex)) = fields[1].split_once(':') else {
                continue;
            };
            let address = decode_address(address_hex, family)?;
            let port = u16::from_str_radix(port_hex, 16)
                .map_err(|_| format!("invalid port hex in {}: {port_hex:?}", net_path.display()))?;
            listeners.insert((address, port, fields[9].to_string()));
        }
    }
    Ok(listeners)
}

pub fn children_of(pid: u32, proc_root: &Path) -> BTreeSet<u32> {
    let mut found = BTreeSet::new();
    let task_dir = proc_root.join(pid.to_string()).join("task");
    let Ok(tasks) = std::fs::read_dir(&task_dir) else {
        return found;
    };
    for task in tasks.flatten() {
        let children_file = task.path().join("children");
        let Ok(raw) = std::fs::read_to_string(&children_file) else {
            continue;
        };
        for word in raw.split_whitespace() {
            if let Ok(child) = word.parse::<u32>() {
                found.insert(child);
            }
        }
    }
    found
}

pub fn process_tree(pid: u32, proc_root: &Path) -> BTreeSet<u32> {
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<u32> = children_of(pid, proc_root).into_iter().collect();
    while let Some(current) = queue.pop_front() {
        if seen.contains(&current) || current == pid {
            continue;
        }
        seen.insert(current);
        for child in children_of(current, proc_root) {
            if !seen.contains(&child) {
                queue.push_back(child);
            }
        }
    }
    seen
}

pub fn tree_listeners(pid: u32, proc_root: &Path) -> Vec<(u32, String, u16)> {
    let mut owned = Vec::new();
    for child in process_tree(pid, proc_root) {
        let Ok(sockets) = listening_tcp_sockets(child, proc_root) else {
            continue;
        };
        for (address, port, _inode) in sockets {
            owned.push((child, address, port));
        }
    }
    owned.sort();
    owned
}

pub fn audit_tree(
    pid: u32,
    proc_root: &Path,
) -> Result<(Vec<u32>, Vec<(u32, String, u16)>), String> {
    let descendants: Vec<u32> = process_tree(pid, proc_root).into_iter().collect();
    let listeners = tree_listeners(pid, proc_root);
    let non_loopback: Vec<&(u32, String, u16)> = listeners
        .iter()
        .filter(|(_, addr, _)| !is_loopback(addr))
        .collect();
    if let Some((child, addr, number)) = non_loopback.first() {
        return Err(format!(
            "a descendant of the GUI (pid {child}) listens on {addr}:{number}, which is reachable from another host"
        ));
    }
    Ok((descendants, listeners))
}

pub fn assert_no_reply(port: u16, request: &[u8]) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("failed to connect to {addr}: {e}"))?;
    let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    sock.write_all(request)
        .map_err(|e| format!("failed to write probe to {addr}: {e}"))?;
    let _ = sock.shutdown(Shutdown::Write);
    let mut buf = [0u8; 1024];
    match sock.read(&mut buf) {
        Ok(0) => Ok(()),
        Ok(_) => Err("unexpected response to unauthenticated request".to_string()),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset | ErrorKind::TimedOut | ErrorKind::WouldBlock
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(format!("unexpected socket read error on {addr}: {e}")),
    }
}

pub fn check_with<S, W>(
    pid: u32,
    config_dir: &Path,
    proc_root: &Path,
    watch_seconds: f64,
    mut sleep_fn: S,
    out: &mut W,
) -> Result<(), String>
where
    S: FnMut(Duration),
    W: Write,
{
    let endpoint = config_dir.join(".instance-ipc");
    let entry = NativeLocalFs::new()
        .stat(&endpoint.to_string_lossy())
        .map_err(|e| format!("missing or unreadable activation record {}: {e}", endpoint.display()))?;
    if !entry.permissions.is_empty() {
        let mode = u32::from_str_radix(&entry.permissions, 8)
            .map_err(|_| format!("invalid octal permissions {:?} on {}", entry.permissions, endpoint.display()))?;
        if mode & 0o077 != 0 {
            return Err(format!(
                "activation record has non-private permissions: {mode:o}"
            ));
        }
    }

    let raw = std::fs::read_to_string(&endpoint)
        .map_err(|e| format!("failed to read {}: {e}", endpoint.display()))?;
    let parts: Vec<&str> = raw.trim().split_whitespace().collect();
    if parts.len() != 2 {
        return Err(format!(
            "unexpected activation record framing in {}",
            endpoint.display()
        ));
    }
    let (address, token) = (parts[0], parts[1]);
    if !address.starts_with("127.0.0.1:") || token.len() != 64 {
        return Err(format!("unexpected activation record endpoint: {address}"));
    }
    let (_, port_str) = address.rsplit_once(':').unwrap();
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid activation port in {address}"))?;

    let listeners = listening_tcp_sockets(pid, proc_root)?;
    let addresses: BTreeSet<(String, u16)> = listeners
        .iter()
        .map(|(host, number, _)| (host.clone(), *number))
        .collect();
    let expected: BTreeSet<(String, u16)> = BTreeSet::from([("127.0.0.1".to_string(), port)]);
    if listeners.len() != 1 || addresses != expected {
        return Err(format!("unexpected GUI TCP listeners: {listeners:?}"));
    }

    assert_no_reply(port, b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    let wrong_char = if token.starts_with('1') { '0' } else { '1' };
    let wrong_token = format!("{wrong_char}{}", &token[1..]);
    assert_no_reply(port, format!("ACTIVATE {wrong_token}\n").as_bytes())?;

    let extra = (watch_seconds * 2.0).round() as isize;
    let samples = 1usize + extra.max(0) as usize;
    let mut descendants_seen = BTreeSet::new();
    let mut loopback_seen = BTreeSet::new();
    for sample in 0..samples {
        let (descendants, owned) = audit_tree(pid, proc_root)?;
        descendants_seen.extend(descendants);
        loopback_seen.extend(owned);
        if sample + 1 < samples {
            sleep_fn(Duration::from_millis(500));
        }
    }

    let _ = writeln!(
        out,
        "GUI has only the private loopback activation listener; unauthenticated HTTP and activation were refused"
    );
    if !loopback_seen.is_empty() {
        let detail = loopback_seen
            .iter()
            .map(|(c, w, n)| format!("pid {c} on {w}:{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "audited {} descendant(s) over {samples} sample(s); loopback-only descendant listener(s): {detail}",
            descendants_seen.len()
        );
    } else {
        let _ = writeln!(
            out,
            "audited {} descendant(s) over {samples} sample(s); none owned a listening socket",
            descendants_seen.len()
        );
    }
    Ok(())
}

pub fn check(pid: u32, config_dir: &Path, proc_root: &Path, watch_seconds: f64) -> Result<String, String> {
    let mut out = Vec::new();
    check_with(
        pid,
        config_dir,
        proc_root,
        watch_seconds,
        std::thread::sleep,
        &mut out,
    )?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut positional = Vec::new();
    let mut watch_seconds = 0.0f64;
    let mut proc_root = PathBuf::from("/proc");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--watch" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--watch requires seconds".to_string());
                };
                watch_seconds = val
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --watch value: {val}"))?;
            }
            "--proc-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--proc-root requires a directory".to_string());
                };
                proc_root = PathBuf::from(val);
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown check-native-listeners flag: {other}"));
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }
    if positional.len() != 2 {
        return Err(
            "Usage: sshboss-xtask check-native-listeners <PID> <CONFIG_DIR> [--watch <SECONDS>]"
                .to_string(),
        );
    }
    let pid: u32 = positional[0]
        .parse()
        .map_err(|_| format!("invalid PID: {}", positional[0]))?;
    let config_dir = PathBuf::from(&positional[1]);
    let mut stdout = std::io::stdout();
    check_with(
        pid,
        &config_dir,
        &proc_root,
        watch_seconds,
        std::thread::sleep,
        &mut stdout,
    )
}

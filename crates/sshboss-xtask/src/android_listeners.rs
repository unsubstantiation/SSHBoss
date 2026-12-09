//! Check the packaged Android app owns no listening TCP socket while idle
//! (`check-android-listeners`).

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;

pub const LISTEN_STATE: &str = "0A";
pub const LOOPBACK: &[&str] = &["127.0.0.1", "::1"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// `/proc/net/tcp*` writes each address as little-endian 32-bit words.
pub fn decode_address(hex_address: &str, family: IpFamily) -> Result<String, String> {
    let expected_hex = match family {
        IpFamily::V4 => 8,
        IpFamily::V6 => 32,
    };
    if hex_address.len() != expected_hex {
        return Err(format!(
            "unexpected /proc/net address length {} for {hex_address:?}",
            hex_address.len()
        ));
    }
    let mut raw = Vec::with_capacity(expected_hex / 2);
    for i in (0..expected_hex).step_by(2) {
        let byte = u8::from_str_radix(&hex_address[i..i + 2], 16)
            .map_err(|_| format!("invalid hex in /proc/net address: {hex_address:?}"))?;
        raw.push(byte);
    }
    for chunk in raw.chunks_exact_mut(4) {
        chunk.reverse();
    }
    match family {
        IpFamily::V4 => {
            let octets: [u8; 4] = raw.try_into().unwrap();
            Ok(Ipv4Addr::from(octets).to_string())
        }
        IpFamily::V6 => {
            let octets: [u8; 16] = raw.try_into().unwrap();
            Ok(Ipv6Addr::from(octets).to_string())
        }
    }
}

/// Every listening socket in one table, as `(address, port, uid)`.
pub fn parse_listening_rows(
    table_text: &str,
    family: IpFamily,
) -> Result<Vec<(String, u16, u32)>, String> {
    let mut rows = Vec::new();
    for line in table_text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || !fields[0].ends_with(':') {
            continue;
        }
        if fields[3] != LISTEN_STATE {
            continue;
        }
        let Some((address_hex, port_hex)) = fields[1].split_once(':') else {
            return Err(format!("malformed local_address column: {:?}", fields[1]));
        };
        let address = decode_address(address_hex, family)?;
        let port = u16::from_str_radix(port_hex, 16)
            .map_err(|_| format!("invalid port hex in /proc/net row: {port_hex:?}"))?;
        let uid = fields[7]
            .parse::<u32>()
            .map_err(|_| format!("invalid uid in /proc/net row: {:?}", fields[7]))?;
        rows.push((address, port, uid));
    }
    Ok(rows)
}

pub fn application_uid<F>(package: &str, mut run: F) -> Result<u32, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    let listing = run(&["shell", "cmd", "package", "list", "packages", "-U"])?;
    let prefix = format!("package:{package} ");
    for raw_line in listing.lines() {
        let line = raw_line.trim().replace('\r', "");
        if line.starts_with(&prefix) {
            if let Some((_, uid_part)) = line.rsplit_once("uid:") {
                if let Ok(uid) = uid_part.trim().parse::<u32>() {
                    return Ok(uid);
                }
            }
        }
    }
    let trimmed = listing.trim();
    let snippet: String = trimmed.chars().take(200).collect();
    Err(format!(
        "the device reports no UID for {package}: {snippet}"
    ))
}

pub fn processes_with_uid<F>(uid: u32, mut run: F) -> Result<Vec<(u32, String)>, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    let listing = run(&["shell", "ps", "-A", "-o", "PID,UID,NAME"])?;
    let mut processes = Vec::new();
    for line in listing.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[0] == "PID" {
            continue;
        }
        let (Ok(pid), Ok(owner)) = (fields[0].parse::<u32>(), fields[1].parse::<u32>()) else {
            continue;
        };
        if owner == uid {
            processes.push((pid, fields[2].to_string()));
        }
    }
    if processes.is_empty() {
        let trimmed = listing.trim();
        let snippet: String = trimmed.chars().take(200).collect();
        return Err(format!(
            "no process on the device holds uid {uid}; the application is running, so the table this read proves nothing: {snippet}"
        ));
    }
    Ok(processes)
}

pub fn check_with<F, W>(
    package: &str,
    mut run: F,
    foreign_listener: Option<u16>,
    out: &mut W,
) -> Result<(), String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
    W: Write,
{
    let uid = application_uid(package, &mut run)?;
    let mut tree = processes_with_uid(uid, &mut run)?;
    let mut rows: Vec<(&str, String, u16, u32)> = Vec::new();
    for (filename, family) in [("tcp", IpFamily::V4), ("tcp6", IpFamily::V6)] {
        let path = format!("/proc/net/{filename}");
        let table = run(&["shell", "cat", &path])?;
        for (address, port, owner) in parse_listening_rows(&table, family)? {
            rows.push((filename, address, port, owner));
        }
    }

    let ours: Vec<&(&str, String, u16, u32)> =
        rows.iter().filter(|r| r.3 == uid).collect();
    let describe = |entries: &[&(&str, String, u16, u32)]| -> String {
        entries
            .iter()
            .map(|(table, address, port, _)| format!("{address}:{port} [{table}]"))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let routable: Vec<&(&str, String, u16, u32)> = ours
        .iter()
        .copied()
        .filter(|r| !LOOPBACK.contains(&r.1.as_str()))
        .collect();
    if !routable.is_empty() {
        return Err(format!(
            "{package} (uid {uid}) listens on a routable address: {}",
            describe(&routable)
        ));
    }
    if !ours.is_empty() {
        return Err(format!(
            "an idle {package} (uid {uid}) owns TCP listeners: {}",
            describe(&ours)
        ));
    }

    let control = if let Some(expected_port) = foreign_listener {
        let foreign: Vec<&(&str, String, u16, u32)> =
            rows.iter().filter(|r| r.2 == expected_port).collect();
        if foreign.is_empty() {
            return Err(format!(
                "the port {expected_port} this harness reversed through adb is not among the {} listening sockets read from the device, so an empty result here would prove nothing",
                rows.len()
            ));
        }
        format!(
            "; the reversed fixture port {expected_port} belongs to uid {}",
            foreign[0].3
        )
    } else {
        String::new()
    };

    tree.sort();
    let tree_len = tree.len();
    let named = tree
        .iter()
        .map(|(pid, name)| format!("{name}[{pid}]"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        out,
        "Packaged Android app (uid {uid}, held by {tree_len} process(es): {named}) owns no TCP listener, loopback or routable{control}"
    );
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut package: Option<String> = None;
    let mut foreign_listener: Option<u16> = None;
    let mut adb_prefix: Vec<String> = vec!["adb".to_string()];
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--foreign-listener" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--foreign-listener requires a port".to_string());
                };
                foreign_listener = Some(
                    val.parse::<u16>()
                        .map_err(|_| format!("invalid --foreign-listener port: {val}"))?,
                );
            }
            "--adb" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--adb requires an argument".to_string());
                };
                adb_prefix.push(val.clone());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown check-android-listeners flag: {other}"));
            }
            pos => {
                if package.is_some() {
                    return Err(format!(
                        "unexpected positional argument to check-android-listeners: {pos}"
                    ));
                }
                package = Some(pos.to_string());
            }
        }
        i += 1;
    }
    let Some(package) = package else {
        return Err(
            "Usage: sshboss-xtask check-android-listeners <PACKAGE> [--foreign-listener <PORT>] [--adb <ARG> ...]"
                .to_string(),
        );
    };
    let mut stdout = std::io::stdout();
    check_with(
        &package,
        |sub_args| {
            let out = Command::new(&adb_prefix[0])
                .args(&adb_prefix[1..])
                .args(sub_args)
                .output()
                .map_err(|e| format!("adb failed: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let msg = stderr.trim();
                return Err(format!(
                    "adb failed: {}",
                    if msg.is_empty() {
                        format!("{}", out.status)
                    } else {
                        msg.to_string()
                    }
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        },
        foreign_listener,
        &mut stdout,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKAGE: &str = "com.fairuniversal.sshboss";
    const UID: u32 = 10123;
    const PID: u32 = 4242;
    const ADB_UID: u32 = 0;
    const FIXTURE_PORT: u16 = 9000;
    const HEADER: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    fn row(index: usize, local: &str, state: &str, uid: u32, remote: &str) -> String {
        format!(
            "{index:>4}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {} 1 0000000000000000 100 0 0 10 0",
            40000 + index
        )
    }

    fn live_tcp() -> String {
        [
            HEADER.to_string(),
            row(0, "0100007F:2328", "0A", ADB_UID, "00000000:0000"),
            row(1, "0100007F:C000", "01", UID, "0100007F:2328"),
        ]
        .join("\n")
    }

    fn default_ps() -> String {
        format!(
            "  PID  UID NAME\n   42     0 /system/bin/xyz\n{PID:>5} {UID:>5} {PACKAGE}\n{:>5} {UID:>5} sshboss-helper\n",
            PID + 7
        )
    }

    struct MockRunner {
        tcp: String,
        tcp6: String,
        listing: String,
        processes: String,
        calls: Vec<Vec<String>>,
    }

    impl MockRunner {
        fn new(tcp: &str, tcp6: &str) -> Self {
            Self {
                tcp: tcp.to_string(),
                tcp6: tcp6.to_string(),
                listing: format!("package:{PACKAGE} uid:{UID}\n"),
                processes: default_ps(),
                calls: Vec::new(),
            }
        }

        fn call(&mut self, args: &[&str]) -> Result<String, String> {
            self.calls
                .push(args.iter().map(|s| (*s).to_string()).collect());
            if args.len() >= 3 && args[0] == "shell" && args[1] == "cat" {
                return match args[2] {
                    "/proc/net/tcp" => Ok(self.tcp.clone()),
                    "/proc/net/tcp6" => Ok(self.tcp6.clone()),
                    other => Err(format!("unexpected cat path: {other}")),
                };
            }
            if args.len() >= 2 && args[0] == "shell" && args[1] == "ps" {
                return Ok(self.processes.clone());
            }
            if args.len() >= 2 && args[1] == "cmd" {
                return Ok(self.listing.clone());
            }
            Err(format!("unexpected adb call: {args:?}"))
        }
    }

    #[test]
    fn test_addresses_are_decoded_from_little_endian_words() {
        assert_eq!(decode_address("0100007F", IpFamily::V4).unwrap(), "127.0.0.1");
        assert_eq!(decode_address("00000000", IpFamily::V4).unwrap(), "0.0.0.0");
        assert_eq!(
            decode_address("00000000000000000000000001000000", IpFamily::V6).unwrap(),
            "::1"
        );
        assert_eq!(
            decode_address("00000000000000000000000000000000", IpFamily::V6).unwrap(),
            "::"
        );
    }

    #[test]
    fn test_an_idle_app_with_only_outbound_sockets_passes() {
        let mut runner = MockRunner::new(&live_tcp(), HEADER);
        let mut out = Vec::new();
        check_with(PACKAGE, |a| runner.call(a), Some(FIXTURE_PORT), &mut out).unwrap();
        assert!(runner
            .calls
            .contains(&vec!["shell".into(), "cat".into(), "/proc/net/tcp".into()]));
        assert!(runner
            .calls
            .contains(&vec!["shell".into(), "cat".into(), "/proc/net/tcp6".into()]));
    }

    #[test]
    fn test_the_reversed_fixture_port_proves_the_tables_were_read() {
        let mut empty = MockRunner::new(HEADER, HEADER);
        let mut out = Vec::new();
        let err = check_with(PACKAGE, |a| empty.call(a), Some(FIXTURE_PORT), &mut out).unwrap_err();
        assert!(err.contains("would prove nothing"), "{err}");

        let tcp_ours = [
            HEADER.to_string(),
            row(0, "0100007F:2328", "0A", UID, "00000000:0000"),
        ]
        .join("\n");
        let mut ours = MockRunner::new(&tcp_ours, HEADER);
        let err2 = check_with(PACKAGE, |a| ours.call(a), Some(FIXTURE_PORT), &mut out).unwrap_err();
        assert!(
            err2.contains("idle ") && err2.contains(" owns TCP listeners"),
            "{err2}"
        );
    }

    #[test]
    fn test_a_loopback_listener_still_fails_an_idle_app() {
        let tcp = [
            HEADER.to_string(),
            row(0, "0100007F:2328", "0A", ADB_UID, "00000000:0000"),
            row(1, "0100007F:13B5", "0A", UID, "00000000:0000"),
        ]
        .join("\n");
        let mut runner = MockRunner::new(&tcp, HEADER);
        let mut out = Vec::new();
        let err =
            check_with(PACKAGE, |a| runner.call(a), Some(FIXTURE_PORT), &mut out).unwrap_err();
        assert!(
            err.contains("owns TCP listeners") && err.contains("127.0.0.1:5045"),
            "{err}"
        );
    }

    #[test]
    fn test_a_routable_listener_is_named_as_routable() {
        let tcp = [
            HEADER.to_string(),
            row(0, "0100007F:2328", "0A", ADB_UID, "00000000:0000"),
            row(1, "00000000:13B5", "0A", UID, "00000000:0000"),
        ]
        .join("\n");
        let mut runner = MockRunner::new(&tcp, HEADER);
        let mut out = Vec::new();
        let err =
            check_with(PACKAGE, |a| runner.call(a), Some(FIXTURE_PORT), &mut out).unwrap_err();
        assert!(
            err.contains("routable address") && err.contains("0.0.0.0:5045"),
            "{err}"
        );
    }

    #[test]
    fn test_ipv6_listeners_are_attributed_the_same_way() {
        let tcp6_loop = [
            HEADER.to_string(),
            row(
                0,
                "00000000000000000000000001000000:13B5",
                "0A",
                UID,
                "00000000:0000",
            ),
        ]
        .join("\n");
        let mut loopback = MockRunner::new(HEADER, &tcp6_loop);
        let mut out = Vec::new();
        let err = check_with(PACKAGE, |a| loopback.call(a), None, &mut out).unwrap_err();
        assert!(
            err.contains("owns TCP listeners") && err.contains("::1:5045"),
            "{err}"
        );

        let tcp6_any = [
            HEADER.to_string(),
            row(
                0,
                "00000000000000000000000000000000:13B5",
                "0A",
                UID,
                "00000000:0000",
            ),
        ]
        .join("\n");
        let mut any_addr = MockRunner::new(HEADER, &tcp6_any);
        let err2 = check_with(PACKAGE, |a| any_addr.call(a), None, &mut out).unwrap_err();
        assert!(
            err2.contains("routable address") && err2.contains(":::5045"),
            "{err2}"
        );
    }

    #[test]
    fn test_the_uid_comes_from_the_package_manager() {
        let mut runner = MockRunner::new("", "");
        assert_eq!(application_uid(PACKAGE, |a| runner.call(a)).unwrap(), UID);

        let mut other = MockRunner::new("", "");
        other.listing = "package:com.example.other uid:10999\n".to_string();
        let err = application_uid("com.example.missing", |a| other.call(a)).unwrap_err();
        assert!(err.contains("reports no UID"), "{err}");
    }

    #[test]
    fn test_a_similar_package_name_is_not_the_installed_app() {
        let tcp = [
            HEADER.to_string(),
            row(0, "00000000:13B5", "0A", 10999, "00000000:0000"),
        ]
        .join("\n");
        let mut runner = MockRunner::new(&tcp, HEADER);
        runner.listing = format!("package:{PACKAGE}.debug uid:10999\n");
        let mut out = Vec::new();
        let err = check_with(PACKAGE, |a| runner.call(a), None, &mut out).unwrap_err();
        assert!(err.contains("reports no UID"), "{err}");
    }

    #[test]
    fn test_the_processes_holding_the_uid_are_named_in_the_line() {
        let mut runner = MockRunner::new(&live_tcp(), HEADER);
        let mut out = Vec::new();
        check_with(PACKAGE, |a| runner.call(a), Some(FIXTURE_PORT), &mut out).unwrap();
        let line = String::from_utf8(out).unwrap();
        assert!(runner.calls.contains(&vec![
            "shell".into(),
            "ps".into(),
            "-A".into(),
            "-o".into(),
            "PID,UID,NAME".into()
        ]));
        assert!(line.contains("held by 2 process(es)"), "{line}");
        assert!(line.contains(&format!("{PACKAGE}[{PID}]")), "{line}");
        assert!(
            line.contains(&format!("sshboss-helper[{}]", PID + 7)),
            "{line}"
        );
        assert!(!line.contains("/system/bin/xyz"), "{line}");
    }

    #[test]
    fn test_a_table_showing_no_process_for_the_uid_is_refused() {
        let mut empty = MockRunner::new(&live_tcp(), HEADER);
        empty.processes = "  PID  UID NAME\n   42     0 /system/bin/xyz\n".to_string();
        let mut out = Vec::new();
        let err = check_with(PACKAGE, |a| empty.call(a), Some(FIXTURE_PORT), &mut out).unwrap_err();
        assert!(err.contains("no process on the device holds uid"), "{err}");
    }
}

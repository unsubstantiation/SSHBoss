//! Verify the packaged Windows GUI exposes only its authenticated loopback
//! activation socket, carries a protected owner-only DACL on `.instance-ipc`,
//! has no routable listener anywhere in its process tree, and refuses
//! unauthenticated HTTP and wrong-token `ACTIVATE` probes
//! (`check-windows-native-listeners`).

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use sshboss_platform::harness_os::{
    windows_file_dacl_report, windows_process_tree, windows_tcp_listeners_for_pid,
    WindowsDaclReport, WindowsTcpListener,
};

pub trait WindowsAuditEnv {
    fn read_record_dacl(&self, record: &Path) -> Result<WindowsDaclReport, String>;
    fn read_record_text(&self, record: &Path) -> Result<String, String>;
    fn process_tree(&self, root_pid: u32) -> Result<Vec<u32>, String>;
    fn listeners_for_pid(&self, pid: u32) -> Result<Vec<WindowsTcpListener>, String>;
    fn sleep(&mut self, duration: Duration);
}

struct LiveWindowsAuditEnv;

impl WindowsAuditEnv for LiveWindowsAuditEnv {
    fn read_record_dacl(&self, record: &Path) -> Result<WindowsDaclReport, String> {
        windows_file_dacl_report(record)
    }

    fn read_record_text(&self, record: &Path) -> Result<String, String> {
        fs::read_to_string(record).map_err(|e| format!("read {}: {e}", record.display()))
    }

    fn process_tree(&self, root_pid: u32) -> Result<Vec<u32>, String> {
        windows_process_tree(root_pid)
    }

    fn listeners_for_pid(&self, pid: u32) -> Result<Vec<WindowsTcpListener>, String> {
        windows_tcp_listeners_for_pid(pid)
    }

    fn sleep(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
}

pub fn send_unauthenticated_probe(port: u16, request: &[u8]) -> Result<(), String> {
    crate::smoke_support::check_unauthenticated_loopback_probe(
        port,
        request,
        crate::smoke_support::LoopbackProbeErrorPolicy::NoResponseOnReadError,
    )
}

fn is_valid_64_hex(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn audit_gui_listeners_with<E: WindowsAuditEnv>(
    pid: u32,
    config_dir: &Path,
    watch_seconds: f64,
    env: &mut E,
) -> Result<String, String> {
    let record = config_dir.join(".instance-ipc");
    if !record.is_file() {
        return Err(format!("No activation record at {}", record.display()));
    }
    let acl = env.read_record_dacl(&record)?;
    if !acl.protected {
        return Err("Activation record inherits its DACL".to_string());
    }
    if acl.ace_count != 1 || acl.first_is_inherited || !acl.first_is_allow {
        return Err(format!("Unexpected activation record DACL: {}", acl.sddl));
    }
    if acl.first_principal_sid != "S-1-3-4" {
        return Err(format!(
            "Activation record DACL principal is {}",
            acl.first_principal_sid
        ));
    }

    let raw_content = env.read_record_text(&record)?;
    let content = raw_content.trim();
    let fields: Vec<&str> = content.split_whitespace().collect();
    if fields.len() != 2
        || !fields[0].starts_with("127.0.0.1:")
        || !is_valid_64_hex(fields[1])
    {
        return Err(format!("Unexpected activation record contents: {content}"));
    }
    let port_str = fields[0].rsplit_once(':').map(|(_, p)| p).unwrap_or("");
    let Ok(port) = port_str.parse::<u16>() else {
        return Err(format!("Unexpected activation record contents: {content}"));
    };
    let token = fields[1];

    let own = env.listeners_for_pid(pid)?;
    if own.len() != 1 || own[0].local_port != port || own[0].local_address != "127.0.0.1" {
        let formatted: String = own
            .iter()
            .map(|l| format!("{}:{}", l.local_address, l.local_port))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!("Unexpected GUI listeners: {formatted}"));
    }

    send_unauthenticated_probe(port, b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    let wrong_first = if token.starts_with('0') { '1' } else { '0' };
    let wrong_token = format!("{wrong_first}{}", &token[1..]);
    let activate_probe = format!("ACTIVATE {wrong_token} c2Z0cDovL2V4YW1wbGUudGVzdA==\n");
    send_unauthenticated_probe(port, activate_probe.as_bytes())?;

    let mut samples = 0usize;
    let watch_dur = Duration::from_secs_f64(watch_seconds.max(0.0));
    let deadline = Instant::now() + watch_dur;
    let tree_len;
    loop {
        let tree = env.process_tree(pid)?;
        samples += 1;
        for &tree_pid in &tree {
            for listener in env.listeners_for_pid(tree_pid)? {
                if listener.local_address != "127.0.0.1" && listener.local_address != "::1" {
                    return Err(format!(
                        "GUI process {tree_pid} listens on a routable address: {}:{}",
                        listener.local_address, listener.local_port
                    ));
                }
            }
        }
        if Instant::now() >= deadline {
            tree_len = tree.len();
            break;
        }
        env.sleep(Duration::from_millis(250));
    }

    Ok(format!(
        "GUI process {pid} (tree of {tree_len}) listens only on 127.0.0.1:{port} over {samples} sample(s); unauthenticated HTTP and activation were refused"
    ))
}

pub fn assert_gui_listeners(
    pid: u32,
    config_dir: &Path,
    watch_seconds: f64,
) -> Result<String, String> {
    let mut env = LiveWindowsAuditEnv;
    audit_gui_listeners_with(pid, config_dir, watch_seconds, &mut env)
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut pid: Option<u32> = None;
    let mut config_dir: Option<PathBuf> = None;
    let mut watch: f64 = 0.0;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--pid requires a process ID".to_string());
                };
                pid = Some(val.parse().map_err(|_| format!("invalid --pid: {val}"))?);
            }
            "--config-dir" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--config-dir requires a path".to_string());
                };
                config_dir = Some(PathBuf::from(val));
            }
            "--watch" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--watch requires seconds".to_string());
                };
                watch = val
                    .parse()
                    .map_err(|_| format!("invalid --watch seconds: {val}"))?;
            }
            other => {
                return Err(format!(
                    "unknown check-windows-native-listeners flag: {other}"
                ))
            }
        }
        i += 1;
    }

    let (Some(pid), Some(config_dir)) = (pid, config_dir) else {
        return Err(
            "Pass --pid <PID> and --config-dir <DIR> for the audit."
                .to_string(),
        );
    };
    let verdict = assert_gui_listeners(pid, &config_dir, watch)?;
    println!("{verdict}");
    Ok(())
}

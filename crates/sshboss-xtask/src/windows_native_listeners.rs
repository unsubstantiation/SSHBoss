//! Verify the packaged Windows GUI exposes only its authenticated loopback
//! activation socket, carries a protected owner-only DACL on `.instance-ipc`,
//! has no routable listener anywhere in its process tree, and refuses
//! unauthenticated HTTP and wrong-token `ACTIVATE` probes
//! (`check-windows-native-listeners`).

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sshboss_platform::harness_os::{
    windows_file_dacl_report, windows_process_tree, windows_tcp_listeners_for_pid,
    windows_terminate_process_tree, write_windows_owner_only_test_record, WindowsDaclReport,
    WindowsTcpListener,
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
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(request)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write probe to {addr}: {e}"))?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut buffer = [0u8; 1024];
    let read = match stream.read(&mut buffer) {
        Ok(n) => n,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::TimedOut
                    | ErrorKind::WouldBlock
            ) =>
        {
            0
        }
        Err(_) => 0,
    };
    if read > 0 {
        let reply = String::from_utf8_lossy(&buffer[..read]);
        return Err(format!("Unauthenticated request received a reply: {reply}"));
    }
    Ok(())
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

// ---------------------------------------------------------------------------
// Stand-in listener & live Windows --self-test
// ---------------------------------------------------------------------------

fn run_stand_in(args: &[String]) -> Result<(), String> {
    let mut port_file: Option<PathBuf> = None;
    let mut child_on_every_address = false;
    let mut late_child = false;
    let mut every_address = false;
    let mut replies = false;
    let mut late_start = false;
    let mut go_file: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--port-file" => {
                i += 1;
                port_file = args.get(i).map(PathBuf::from);
            }
            "--child-on-every-address" => child_on_every_address = true,
            "--late-child" => late_child = true,
            "--every-address" => every_address = true,
            "--replies" => replies = true,
            "--late-start" => late_start = true,
            "--go-file" => {
                i += 1;
                go_file = args.get(i).map(PathBuf::from);
            }
            other => return Err(format!("unknown stand-in flag: {other}")),
        }
        i += 1;
    }

    let port_file = port_file.ok_or_else(|| "--port-file is required".to_string())?;
    if late_start {
        let go = go_file.ok_or_else(|| "--go-file is required with --late-start".to_string())?;
        while !go.is_file() {
            thread::sleep(Duration::from_millis(100));
        }
    }

    let bind_addr = if every_address {
        "0.0.0.0:0"
    } else {
        "127.0.0.1:0"
    };
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    let _ = listener.set_nonblocking(true);

    let mut spawned_child: Option<Child> = None;
    if child_on_every_address || late_child {
        let parent_dir = port_file
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let child_port = parent_dir.join(format!(
            "{}.child.port",
            port_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("child")
        ));
        let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut cmd = Command::new(&self_exe);
        cmd.arg("check-windows-native-listeners")
            .arg("--stand-in")
            .arg("--port-file")
            .arg(&child_port)
            .arg("--every-address")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if late_child {
            let go = PathBuf::from(format!("{}.go", port_file.display()));
            cmd.arg("--late-start").arg("--go-file").arg(go);
        }
        let child = cmd.spawn().map_err(|e| format!("spawn stand-in child: {e}"))?;
        if child_on_every_address {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !child_port.is_file() {
                if Instant::now() > deadline {
                    return Err("the stand-in child never reported its port".to_string());
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        spawned_child = Some(child);
    }

    let local_port = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    fs::write(&port_file, local_port.to_string())
        .map_err(|e| format!("write {}: {e}", port_file.display()))?;

    while port_file.is_file() {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if replies {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
                    let _ = stream.flush();
                }
                let _ = stream.shutdown(Shutdown::Both);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    if let Some(mut child) = spawned_child {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(())
}

fn matches_wildcard_pattern(text: &str, pattern: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return text == pattern;
    }
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else {
            let Some(pos) = rest.find(part) else {
                return false;
            };
            rest = &rest[pos + part.len()..];
        }
    }
    true
}

fn wait_for_outcome(
    pid: u32,
    config_dir: &Path,
    pattern: &str,
    watch_seconds: f64,
) -> Result<(), String> {
    let mut last = "nothing yet".to_string();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        last = match assert_gui_listeners(pid, config_dir, watch_seconds) {
            Ok(verdict) => verdict,
            Err(err) => err,
        };
        if matches_wildcard_pattern(&last, pattern) {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("Self-test: expected '{pattern}' and got '{last}'"));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

struct SelfTestGuard {
    root: PathBuf,
    started_pids: Vec<u32>,
    children: Vec<Child>,
}

impl Drop for SelfTestGuard {
    fn drop(&mut self) {
        for &pid in &self.started_pids {
            windows_terminate_process_tree(pid);
        }
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn start_test_listener(
    root: &Path,
    name: &str,
    extra_flags: &[&str],
    guard: &mut SelfTestGuard,
) -> Result<(u32, u16), String> {
    let port_file = root.join(format!("{name}.port"));
    let self_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(&self_exe);
    cmd.arg("check-windows-native-listeners")
        .arg("--stand-in")
        .arg("--port-file")
        .arg(&port_file)
        .args(extra_flags)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {name} stand-in: {e}"))?;
    let pid = child.id();
    guard.started_pids.push(pid);

    let deadline = Instant::now() + Duration::from_secs(30);
    while !port_file.is_file() {
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!(
                "the {name} stand-in exited before it listened (exit {})",
                st.code().unwrap_or(1)
            ));
        }
        if Instant::now() > deadline {
            return Err(format!("the {name} stand-in never reported its port"));
        }
        thread::sleep(Duration::from_millis(50));
    }
    guard.children.push(child);
    let raw = fs::read_to_string(&port_file)
        .map_err(|e| format!("read {}: {e}", port_file.display()))?;
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid port in {}: {raw}", port_file.display()))?;
    Ok((pid, port))
}

pub fn invoke_self_test() -> Result<(), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "sshboss-listener-selftest-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).map_err(|e| format!("create {}: {e}", root.display()))?;
    let mut guard = SelfTestGuard {
        root: root.clone(),
        started_pids: Vec::new(),
        children: Vec::new(),
    };

    let token = "0123456789abcdef".repeat(4);

    let (clean_pid, clean_port) = start_test_listener(&root, "clean", &[], &mut guard)?;
    let clean_dir = root.join("clean");
    fs::create_dir_all(&clean_dir).map_err(|e| e.to_string())?;
    write_windows_owner_only_test_record(
        &clean_dir.join(".instance-ipc"),
        format!("127.0.0.1:{clean_port} {token}").as_bytes(),
        false,
    )?;
    wait_for_outcome(
        clean_pid,
        &clean_dir,
        &format!("GUI process * listens only on 127.0.0.1:{clean_port}*"),
        0.0,
    )?;

    let inherited_dir = root.join("inherited");
    fs::create_dir_all(&inherited_dir).map_err(|e| e.to_string())?;
    write_windows_owner_only_test_record(
        &inherited_dir.join(".instance-ipc"),
        format!("127.0.0.1:{clean_port} {token}").as_bytes(),
        true,
    )?;
    wait_for_outcome(
        clean_pid,
        &inherited_dir,
        "Activation record inherits its DACL",
        0.0,
    )?;

    let wrong_port_dir = root.join("wrong-port");
    fs::create_dir_all(&wrong_port_dir).map_err(|e| e.to_string())?;
    let alt_port = clean_port.wrapping_add(1).max(1);
    write_windows_owner_only_test_record(
        &wrong_port_dir.join(".instance-ipc"),
        format!("127.0.0.1:{alt_port} {token}").as_bytes(),
        false,
    )?;
    wait_for_outcome(
        clean_pid,
        &wrong_port_dir,
        &format!("Unexpected GUI listeners: 127.0.0.1:{clean_port}"),
        0.0,
    )?;

    let missing_dir = root.join("missing");
    fs::create_dir_all(&missing_dir).map_err(|e| e.to_string())?;
    wait_for_outcome(clean_pid, &missing_dir, "No activation record at *", 0.0)?;

    let (routable_pid, routable_port) = start_test_listener(
        &root,
        "routable",
        &["--child-on-every-address"],
        &mut guard,
    )?;
    let routable_dir = root.join("routable");
    fs::create_dir_all(&routable_dir).map_err(|e| e.to_string())?;
    write_windows_owner_only_test_record(
        &routable_dir.join(".instance-ipc"),
        format!("127.0.0.1:{routable_port} {token}").as_bytes(),
        false,
    )?;
    wait_for_outcome(
        routable_pid,
        &routable_dir,
        "GUI process * listens on a routable address: 0.0.0.0:*",
        0.0,
    )?;

    let (late_pid, late_port) =
        start_test_listener(&root, "late", &["--late-child"], &mut guard)?;
    let late_dir = root.join("late");
    fs::create_dir_all(&late_dir).map_err(|e| e.to_string())?;
    write_windows_owner_only_test_record(
        &late_dir.join(".instance-ipc"),
        format!("127.0.0.1:{late_port} {token}").as_bytes(),
        false,
    )?;
    let idle = assert_gui_listeners(late_pid, &late_dir, 0.0).map_err(|e| {
        format!(
            "Self-test: the idle call refused a stand-in whose child had not started listening: {e}"
        )
    })?;
    if !matches_wildcard_pattern(
        &idle,
        &format!("GUI process * listens only on 127.0.0.1:{late_port}*"),
    ) {
        return Err(format!("Self-test: unexpected idle verdict: {idle}"));
    }
    fs::write(root.join("late.port.go"), "go").map_err(|e| e.to_string())?;
    wait_for_outcome(
        late_pid,
        &late_dir,
        "GUI process * listens on a routable address: 0.0.0.0:*",
        8.0,
    )?;

    let (reply_pid, reply_port) =
        start_test_listener(&root, "replying", &["--replies"], &mut guard)?;
    let reply_dir = root.join("replying");
    fs::create_dir_all(&reply_dir).map_err(|e| e.to_string())?;
    write_windows_owner_only_test_record(
        &reply_dir.join(".instance-ipc"),
        format!("127.0.0.1:{reply_port} {token}").as_bytes(),
        false,
    )?;
    wait_for_outcome(
        reply_pid,
        &reply_dir,
        "Unauthenticated request received a reply: HTTP/1.1 200 OK*",
        0.0,
    )?;

    println!(
        "Self-test: the audit passed a clean loopback stand-in, passed at one sample and refused within --watch a child that starts on 0.0.0.0 late, and refused, each for its own reason, a child on 0.0.0.0, a stand-in that answers, an inherited record, a wrong port and a missing record."
    );
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("--stand-in") {
        return run_stand_in(&args[1..]);
    }
    if args.len() == 1 && args[0] == "--self-test" {
        return invoke_self_test();
    }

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
            "Pass --pid <PID> and --config-dir <DIR> for the audit, or --self-test to run the audit against its own stand-ins."
                .to_string(),
        );
    };
    let verdict = assert_gui_listeners(pid, &config_dir, watch)?;
    println!("{verdict}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct FakeWindowsEnv {
        dacl: WindowsDaclReport,
        tree_samples: Vec<Vec<u32>>,
        listeners_by_sample: Vec<BTreeMap<u32, Vec<WindowsTcpListener>>>,
        sample_idx: usize,
    }

    impl FakeWindowsEnv {
        fn clean(root_pid: u32, port: u16) -> Self {
            let mut map = BTreeMap::new();
            map.insert(
                root_pid,
                vec![WindowsTcpListener {
                    local_address: "127.0.0.1".to_string(),
                    local_port: port,
                    owning_pid: root_pid,
                }],
            );
            Self {
                dacl: WindowsDaclReport {
                    protected: true,
                    ace_count: 1,
                    first_is_inherited: false,
                    first_is_allow: true,
                    first_principal_sid: "S-1-3-4".to_string(),
                    first_has_full_control: true,
                    sddl: "D:P(A;;FA;;;OW)".to_string(),
                },
                tree_samples: vec![vec![root_pid]],
                listeners_by_sample: vec![map],
                sample_idx: 0,
            }
        }
    }

    impl WindowsAuditEnv for FakeWindowsEnv {
        fn read_record_dacl(&self, _record: &Path) -> Result<WindowsDaclReport, String> {
            Ok(self.dacl.clone())
        }

        fn read_record_text(&self, record: &Path) -> Result<String, String> {
            fs::read_to_string(record).map_err(|e| e.to_string())
        }

        fn process_tree(&self, _root_pid: u32) -> Result<Vec<u32>, String> {
            let idx = self.sample_idx.min(self.tree_samples.len() - 1);
            Ok(self.tree_samples[idx].clone())
        }

        fn listeners_for_pid(&self, pid: u32) -> Result<Vec<WindowsTcpListener>, String> {
            let idx = self.sample_idx.min(self.listeners_by_sample.len() - 1);
            Ok(self.listeners_by_sample[idx]
                .get(&pid)
                .cloned()
                .unwrap_or_default())
        }

        fn sleep(&mut self, _duration: Duration) {
            self.sample_idx += 1;
        }
    }

    fn spawn_silent_or_replying_listener(replies: bool) -> (u16, thread::JoinHandle<()>, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let flag = tmp.keep().join("keep");
        fs::write(&flag, "1").unwrap();
        let flag_clone = flag.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            while flag_clone.is_file() {
                if let Ok((mut s, _)) = listener.accept() {
                    if replies {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
                    }
                    let _ = s.shutdown(Shutdown::Both);
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });
        (port, handle, flag)
    }

    fn stop_listener(handle: thread::JoinHandle<()>, flag: PathBuf) {
        let _ = fs::remove_file(&flag);
        let _ = handle.join();
        if let Some(parent) = flag.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn test_clean_loopback_owner_only_record_and_silent_probes_pass() {
        let (port, handle, flag) = spawn_silent_or_replying_listener(false);
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:{port} {token}"),
        )
        .unwrap();
        let mut env = FakeWindowsEnv::clean(4242, port);
        let verdict = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap();
        assert!(verdict.contains(&format!("127.0.0.1:{port}")), "{verdict}");
        stop_listener(handle, flag);
    }

    #[test]
    fn test_missing_activation_record_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = FakeWindowsEnv::clean(4242, 9999);
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert!(err.starts_with("No activation record at "), "{err}");
    }

    #[test]
    fn test_inherited_record_dacl_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:9999 {token}"),
        )
        .unwrap();
        let mut env = FakeWindowsEnv::clean(4242, 9999);
        env.dacl.protected = false;
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert_eq!(err, "Activation record inherits its DACL");
    }

    #[test]
    fn test_unexpected_record_dacl_ace_count_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:9999 {token}"),
        )
        .unwrap();
        let mut env = FakeWindowsEnv::clean(4242, 9999);
        env.dacl.ace_count = 2;
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert!(err.starts_with("Unexpected activation record DACL:"), "{err}");
    }

    #[test]
    fn test_wrong_record_dacl_principal_sid_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:9999 {token}"),
        )
        .unwrap();
        let mut env = FakeWindowsEnv::clean(4242, 9999);
        env.dacl.first_principal_sid = "S-1-1-0".to_string();
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert_eq!(err, "Activation record DACL principal is S-1-1-0");
    }

    #[test]
    fn test_malformed_activation_record_contents_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join(".instance-ipc"), "0.0.0.0:9999 short").unwrap();
        let mut env = FakeWindowsEnv::clean(4242, 9999);
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert!(
            err.starts_with("Unexpected activation record contents:"),
            "{err}"
        );
    }

    #[test]
    fn test_mismatched_gui_listener_port_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:9998 {token}"),
        )
        .unwrap();
        let mut env = FakeWindowsEnv::clean(4242, 9999);
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert_eq!(err, "Unexpected GUI listeners: 127.0.0.1:9999");
    }

    #[test]
    fn test_descendant_on_routable_address_is_refused_immediately_or_within_watch_window() {
        let (port, handle, flag) = spawn_silent_or_replying_listener(false);
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:{port} {token}"),
        )
        .unwrap();

        let mut env = FakeWindowsEnv::clean(4242, port);
        let mut sample2 = env.listeners_by_sample[0].clone();
        sample2.insert(
            7777,
            vec![WindowsTcpListener {
                local_address: "0.0.0.0".to_string(),
                local_port: 8080,
                owning_pid: 7777,
            }],
        );
        env.tree_samples = vec![vec![4242, 7777], vec![4242, 7777]];
        env.listeners_by_sample.push(sample2);

        let err = audit_gui_listeners_with(4242, tmp.path(), 0.5, &mut env).unwrap_err();
        assert_eq!(
            err,
            "GUI process 7777 listens on a routable address: 0.0.0.0:8080"
        );
        stop_listener(handle, flag);
    }

    #[test]
    fn test_listener_replying_to_unauthenticated_probe_is_refused() {
        let (port, handle, flag) = spawn_silent_or_replying_listener(true);
        let tmp = tempfile::tempdir().unwrap();
        let token = "0123456789abcdef".repeat(4);
        fs::write(
            tmp.path().join(".instance-ipc"),
            format!("127.0.0.1:{port} {token}"),
        )
        .unwrap();
        let mut env = FakeWindowsEnv::clean(4242, port);
        let err = audit_gui_listeners_with(4242, tmp.path(), 0.0, &mut env).unwrap_err();
        assert!(
            err.starts_with("Unauthenticated request received a reply: HTTP/1.1 200 OK"),
            "{err}"
        );
        stop_listener(handle, flag);
    }
}

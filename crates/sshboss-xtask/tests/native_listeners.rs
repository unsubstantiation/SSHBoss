use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;

use sshboss_xtask::native_listeners::{assert_no_reply, audit_tree, process_tree};
#[cfg(unix)]
use sshboss_xtask::native_listeners::check;

#[allow(dead_code)]
const HEADER: &str = "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

#[allow(dead_code)]
fn row(index: usize, local: &str, state: &str, inode: usize) -> String {
    format!(
        "{index:>4}: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  1000 0 {inode} 1 0000000000000000 100 0 0 10 0\n"
    )
}

fn write_children(proc_root: &Path, pid: u32, children: &[u32]) {
    let task = proc_root
        .join(pid.to_string())
        .join("task")
        .join(pid.to_string());
    std::fs::create_dir_all(&task).unwrap();
    let text = if children.is_empty() {
        String::new()
    } else {
        format!(
            "{} ",
            children
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        )
    };
    std::fs::write(task.join("children"), text).unwrap();
}

#[cfg(unix)]
fn write_proc_pid(
    proc_root: &Path,
    pid: u32,
    inodes: &[usize],
    tcp_rows: &[String],
    tcp6_rows: &[String],
    children: &[u32],
) {
    let base = proc_root.join(pid.to_string());
    std::fs::create_dir_all(base.join("fd")).unwrap();
    std::fs::create_dir_all(base.join("net")).unwrap();
    for (idx, inode) in inodes.iter().enumerate() {
        std::os::unix::fs::symlink(
            format!("socket:[{inode}]"),
            base.join("fd").join((idx + 3).to_string()),
        )
        .unwrap();
    }
    let mut tcp = String::from(HEADER);
    for r in tcp_rows {
        tcp.push_str(r);
    }
    std::fs::write(base.join("net/tcp"), tcp).unwrap();

    let mut tcp6 = String::from(HEADER);
    for r in tcp6_rows {
        tcp6.push_str(r);
    }
    std::fs::write(base.join("net/tcp6"), tcp6).unwrap();

    write_children(proc_root, pid, children);
}

#[cfg(unix)]
#[test]
fn test_only_private_listener_and_no_unauthenticated_replies() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((conn, _)) = listener.accept() {
                drop(conn);
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let token = "1".repeat(64);
    let ipc = root.join(".instance-ipc");
    std::fs::write(&ipc, format!("127.0.0.1:{port} {token}\n")).unwrap();
    sshboss_platform::terminal::set_local_permissions(&ipc, 0o600).unwrap();

    let proc_root = root.join("proc");
    let hex_local = format!("0100007F:{port:04X}");
    write_proc_pid(
        &proc_root,
        42,
        &[100],
        &[
            row(0, &hex_local, "0A", 100),
            row(1, "00000000:1F90", "0A", 999),
        ],
        &[],
        &[],
    );

    check(42, root, &proc_root, 0.0).unwrap();
    handle.join().unwrap();

    sshboss_platform::terminal::set_local_permissions(&ipc, 0o644).unwrap();
    let err = check(42, root, &proc_root, 0.0).unwrap_err();
    assert!(err.contains("non-private permissions"), "{err}");

    sshboss_platform::terminal::set_local_permissions(&ipc, 0o600).unwrap();
    std::os::unix::fs::symlink("socket:[999]", proc_root.join("42/fd/9")).unwrap();
    let err2 = check(42, root, &proc_root, 0.0).unwrap_err();
    assert!(err2.contains("unexpected GUI TCP listeners"), "{err2}");
}

#[test]
fn test_a_peer_that_answers_is_not_mistaken_for_silence() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut buf = [0u8; 256];
        let _ = conn.read(&mut buf);
        conn.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
    });

    let err = assert_no_reply(port, b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert!(err.contains("unexpected response"), "{err}");
    handle.join().unwrap();
}

#[cfg(unix)]
#[test]
fn test_a_descendant_listening_on_a_routable_address_fails_the_audit() {
    let tmp = tempfile::tempdir().unwrap();
    let proc_root = tmp.path();
    write_proc_pid(
        proc_root,
        42,
        &[100],
        &[row(0, "0100007F:1F90", "0A", 100)],
        &[],
        &[77],
    );
    write_proc_pid(
        proc_root,
        77,
        &[200],
        &[row(0, "00000000:2328", "0A", 200)],
        &[],
        &[],
    );
    let err = audit_tree(42, proc_root).unwrap_err();
    assert!(
        err.contains("pid 77") && err.contains("0.0.0.0:9000"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn test_a_descendant_on_loopback_is_reported_rather_than_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let proc_root = tmp.path();
    write_proc_pid(
        proc_root,
        42,
        &[100],
        &[row(0, "0100007F:1F90", "0A", 100)],
        &[],
        &[77],
    );
    write_proc_pid(
        proc_root,
        77,
        &[200, 201],
        &[row(0, "0100007F:2328", "0A", 200)],
        &[row(
            0,
            "00000000000000000000000001000000:2329",
            "0A",
            201,
        )],
        &[],
    );
    let (descendants, listeners) = audit_tree(42, proc_root).unwrap();
    assert_eq!(descendants, vec![77]);
    assert_eq!(
        listeners,
        vec![
            (77, "127.0.0.1".to_string(), 9000),
            (77, "::1".to_string(), 9001),
        ]
    );
}

#[test]
fn test_the_walk_reaches_grandchildren_and_survives_a_cycle() {
    let tmp = tempfile::tempdir().unwrap();
    let proc_root = tmp.path();
    write_children(proc_root, 1, &[2]);
    write_children(proc_root, 2, &[3]);
    write_children(proc_root, 3, &[1, 2]);
    let seen: Vec<u32> = process_tree(1, proc_root).into_iter().collect();
    assert_eq!(seen, vec![2, 3]);
}

#[test]
fn test_a_descendant_that_exited_mid_walk_is_not_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let proc_root = tmp.path();
    write_children(proc_root, 1, &[999]);
    let (descendants, listeners) = audit_tree(1, proc_root).unwrap();
    assert_eq!(descendants, vec![999]);
    assert!(listeners.is_empty());
}

#[allow(dead_code)]
fn read_prefixed_line<R: BufRead>(reader: &mut R, prefix: &str) -> String {
    let mut seen = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            panic!("EOF waiting for {prefix:?}; saw {seen:?}");
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.to_string();
        }
        seen.push(line.clone());
    }
}

#[allow(dead_code)]
fn run_standin_mode(role: &str) {
    match role {
        "descendant" => {
            let host = std::env::var("SSHBOSS_STANDIN_HOST").unwrap();
            let sock = TcpListener::bind((host.as_str(), 0)).unwrap();
            println!("listening {}", sock.local_addr().unwrap().port());
            std::io::stdout().flush().unwrap();
            let mut b = [0u8; 1];
            let _ = std::io::stdin().read(&mut b);
            drop(sock);
        }
        "gui" => {
            let primary = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = primary.local_addr().unwrap().port();
            thread::spawn(move || {
                let mut held = Vec::new();
                for conn in primary.incoming().flatten() {
                    held.push(conn);
                }
            });
            let _extra = if std::env::var("SSHBOSS_STANDIN_EXTRA").as_deref() == Ok("1") {
                Some(TcpListener::bind("127.0.0.1:0").unwrap())
            } else {
                None
            };
            let mut child: Option<(Child, BufReader<std::process::ChildStdout>)> =
                if let Ok(child_host) = std::env::var("SSHBOSS_STANDIN_CHILD_HOST") {
                    let mut c = Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--quiet",
                            "--exact",
                            "test_a_real_child_on_a_routable_address_fails_the_run",
                            "--nocapture",
                        ])
                        .env("SSHBOSS_NATIVE_LISTENER_STANDIN", "descendant")
                        .env("SSHBOSS_STANDIN_HOST", child_host)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                        .unwrap();
                    let mut reader = BufReader::new(c.stdout.take().unwrap());
                    let _ = read_prefixed_line(&mut reader, "listening ");
                    Some((c, reader))
                } else {
                    None
                };

            println!("ready {port}");
            std::io::stdout().flush().unwrap();
            let mut b = [0u8; 1];
            let _ = std::io::stdin().read(&mut b);
            if let Some((mut c, _reader)) = child.take() {
                drop(c.stdin.take());
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        other => panic!("unknown standin role: {other}"),
    }
}

#[cfg(target_os = "linux")]
struct RunningStandin {
    child: Child,
    _stdout: BufReader<std::process::ChildStdout>,
    config: tempfile::TempDir,
}

#[cfg(target_os = "linux")]
impl RunningStandin {
    fn start(child_listen: Option<&str>, extra_listener: bool) -> Self {
        let config = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--quiet",
            "--exact",
            "test_a_real_child_on_a_routable_address_fails_the_run",
            "--nocapture",
        ])
        .env("SSHBOSS_NATIVE_LISTENER_STANDIN", "gui")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        if let Some(host) = child_listen {
            cmd.env("SSHBOSS_STANDIN_CHILD_HOST", host);
        }
        if extra_listener {
            cmd.env("SSHBOSS_STANDIN_EXTRA", "1");
        }
        let mut child = cmd.spawn().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let port: u16 = read_prefixed_line(&mut reader, "ready ")
            .parse()
            .unwrap();
        let ipc = config.path().join(".instance-ipc");
        std::fs::write(&ipc, format!("127.0.0.1:{port} {}\n", "1".repeat(64))).unwrap();
        sshboss_platform::terminal::set_local_permissions(&ipc, 0o600).unwrap();
        Self {
            child,
            _stdout: reader,
            config,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

#[cfg(target_os = "linux")]
impl Drop for RunningStandin {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_real_child_on_a_routable_address_fails_the_run() {
    if let Ok(role) = std::env::var("SSHBOSS_NATIVE_LISTENER_STANDIN") {
        run_standin_mode(&role);
        return;
    }
    let gui = RunningStandin::start(Some("0.0.0.0"), false);
    let err = check(gui.pid(), gui.config.path(), Path::new("/proc"), 0.5).unwrap_err();
    assert!(
        err.contains("a descendant of the GUI") && err.contains("0.0.0.0:"),
        "{err}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_real_child_on_loopback_is_reported_and_the_window_passes() {
    let gui = RunningStandin::start(Some("127.0.0.1"), false);
    let out = check(gui.pid(), gui.config.path(), Path::new("/proc"), 0.5).unwrap();
    assert!(
        out.contains("loopback-only descendant listener(s)") && out.contains("127.0.0.1:"),
        "{out}"
    );
    assert!(out.contains("over 2 sample(s)"), "{out}");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_real_window_with_a_second_listener_fails_the_run() {
    let gui = RunningStandin::start(None, true);
    let err = check(gui.pid(), gui.config.path(), Path::new("/proc"), 0.0).unwrap_err();
    assert!(err.contains("unexpected GUI TCP listeners"), "{err}");
}

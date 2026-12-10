//! Drives both Rust automation entry points (`sshboss_platform::automation_send_raw`
//! and the shipped `sshboss-gui.exe --automation-request` / `--automation-run` CLI)
//! against a running `sshboss-gui.exe` window and a live `sshboss-test-server dav`
//! fixture (`windows-automation-smoke`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::{json, Value};
use sshboss_platform::harness_os::{
    windows_close_main_window, windows_find_main_window, windows_terminate_process_tree,
};

use crate::repo_root;

struct AutomationGuard {
    root: PathBuf,
    app: Option<Child>,
    fixture: Option<Child>,
}

impl Drop for AutomationGuard {
    fn drop(&mut self) {
        if let Some(mut app) = self.app.take() {
            if app.try_wait().ok().flatten().is_none() {
                if let Some(hwnd) = windows_find_main_window(app.id(), "SSHBoss") {
                    windows_close_main_window(hwnd);
                    let deadline = Instant::now() + Duration::from_secs(15);
                    while Instant::now() < deadline {
                        if app.try_wait().ok().flatten().is_some() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                }
                if app.try_wait().ok().flatten().is_none() {
                    windows_terminate_process_tree(app.id());
                    let _ = app.kill();
                }
            }
            let _ = app.wait();
        }
        if let Some(mut fix) = self.fixture.take() {
            let _ = fix.kill();
            let _ = fix.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn format_seed_webdav_put(port: u16, path: &str, body: &[u8]) -> Vec<u8> {
    let basic = BASE64.encode(b"testuser:testpass");
    let header = format!(
        "PUT {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {basic}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(body);
    out
}

fn seed_webdav_file(port: u16, path: &str, body: &[u8]) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect WebDAV {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format_seed_webdav_put(port, path, body);
    stream
        .write_all(&req)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write PUT {path}: {e}"))?;
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status_line = resp.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 2") && !status_line.starts_with("HTTP/1.0 2") {
        return Err(format!("WebDAV PUT {path} failed: {status_line}"));
    }
    Ok(())
}

fn escape_github_workflow_error(msg: &str) -> String {
    msg.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

pub fn format_reply(status: u16, payload_text: &str) -> String {
    format!("status {status}: {}", payload_text.trim())
}

pub fn unwrap_service_payload(envelope_text: &str) -> Result<Value, String> {
    let parsed: Value = serde_json::from_str(envelope_text)
        .map_err(|e| format!("unreadable automation envelope ({e}): {envelope_text}"))?;
    parsed
        .get("payload")
        .cloned()
        .ok_or_else(|| format!("envelope has no payload member: {envelope_text}"))
}

fn is_transient_busy(status: u16, payload: &Value) -> bool {
    if status != 503 && status != 409 && status != 400 {
        return false;
    }
    let err = payload
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    err.contains("busy") || err.contains("try again")
}

fn invoke_library_when_ready(
    config_dir: &Path,
    method: &str,
    path: &str,
    body_json: Option<&str>,
    seconds: u64,
) -> Result<(u16, String, Value), String> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let (status, raw) =
            sshboss_platform::automation_send_raw(config_dir, method, path, body_json)
                .map_err(|e| format!("automation_send_raw {method} {path}: {e}"))?;
        let payload = unwrap_service_payload(&raw)?;
        if !is_transient_busy(status, &payload) || Instant::now() > deadline {
            return Ok((status, raw, payload));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn invoke_cli(
    exe: &Path,
    config_dir: &Path,
    args: &[&str],
) -> Result<(i32, String, String), String> {
    let out = Command::new(exe)
        .args(args)
        .env("SSHBOSS_CONFIG_DIR", config_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("spawn {} {args:?}: {e}", exe.display()))?;
    Ok((
        out.status.code().unwrap_or(1),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
    ))
}

fn invoke_cli_when_ready(
    exe: &Path,
    config_dir: &Path,
    method: &str,
    path: &str,
    body_json: Option<&str>,
    seconds: u64,
) -> Result<(u16, String, Value), String> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let mut cli_args = vec!["--automation-request", method, path];
        if let Some(b) = body_json {
            cli_args.push(b);
        }
        let (code, stdout, stderr) = invoke_cli(exe, config_dir, &cli_args)?;
        if stdout.is_empty() {
            return Err(format!(
                "CLI --automation-request {method} {path} exited {code} with no JSON stdout; stderr={stderr}"
            ));
        }
        let parsed: Value = serde_json::from_str(&stdout)
            .map_err(|e| format!("CLI envelope parse error ({e}): {stdout}"))?;
        let status = parsed
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u16;
        let payload = unwrap_service_payload(&stdout)?;
        if !is_transient_busy(status, &payload) || Instant::now() > deadline {
            return Ok((status, stdout, payload));
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn verify_webdav_session_round_trip(
    label: &str,
    fixture_port: u16,
    working_dir: &Path,
    mut call: impl FnMut(&str, &str, Option<&str>) -> Result<(u16, String, Value), String>,
) -> Result<(), String> {
    let session_body = json!({
        "session": {
            "protocol": "dav",
            "host": "127.0.0.1",
            "port": fixture_port,
            "username": "testuser",
            "password": "testpass",
            "local_dir": working_dir.to_string_lossy(),
            "initial_dir": "/",
        }
    })
    .to_string();

    let (open_status, open_raw, open_payload) =
        call("POST", "/api/tabs/open", Some(&session_body))?;
    println!("{label} open={}", format_reply(open_status, &open_raw));
    if open_status != 200 || open_payload.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "{label} failed to open WebDAV tab: {}",
            format_reply(open_status, &open_raw)
        ));
    }
    let tab_id = open_payload
        .get("tab")
        .and_then(|t| t.get("id").or(Some(t)))
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{label} /api/tabs/open returned no tab id: {open_raw}"))?;

    let list_path = format!("/api/remote/list?tab={tab_id}&path=%2F");
    let (list_status, list_raw, list_payload) = call("GET", &list_path, None)?;
    println!("{label} list={}", format_reply(list_status, &list_raw));
    let names: Vec<&str> = list_payload
        .get("entries")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    println!("{label} entries={names:?}");
    if list_status != 200 || !names.contains(&"automation-smoke.txt") {
        return Err(format!(
            "{label} did not list seeded automation-smoke.txt: {}",
            format_reply(list_status, &list_raw)
        ));
    }

    let close_body = json!({ "tab": tab_id }).to_string();
    let (close_status, close_raw, close_payload) =
        call("POST", "/api/tabs/close", Some(&close_body))?;
    println!("{label} close={}", format_reply(close_status, &close_raw));
    if close_status != 200 || close_payload.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "{label} failed to close WebDAV tab {tab_id}: {}",
            format_reply(close_status, &close_raw)
        ));
    }
    Ok(())
}

fn run_automation_inner(binary: &Path, timeout_seconds: u64) -> Result<(), String> {
    if !binary.is_file() {
        return Err(format!("GUI binary not found: {}", binary.display()));
    }

    let base = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = base.join(format!(
        "sshboss-automation-{}-{nanos}",
        std::process::id()
    ));
    let app_dir = root.join("application directory");
    let config_dir = root.join("configuration");
    let working_dir = root.join("unrelated working directory");
    let appdata_dir = root.join("appdata");
    for d in [&app_dir, &config_dir, &working_dir, &appdata_dir] {
        fs::create_dir_all(d).map_err(|e| format!("create {}: {e}", d.display()))?;
    }

    let mut guard = AutomationGuard {
        root: root.clone(),
        app: None,
        fixture: None,
    };

    let exe = app_dir.join("sshboss-gui.exe");
    fs::copy(binary, &exe).map_err(|e| format!("copy {}: {e}", exe.display()))?;

    let mut app_child = Command::new(&exe)
        .current_dir(&working_dir)
        .env("SSHBOSS_CONFIG_DIR", &config_dir)
        .env("USERPROFILE", &working_dir)
        .env("APPDATA", &appdata_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", exe.display()))?;

    let endpoint_file = config_dir.join(".instance-ipc");
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
    while !endpoint_file.is_file() {
        if let Ok(Some(st)) = app_child.try_wait() {
            return Err(format!(
                "The window exited before it published an endpoint (exit {}).",
                st.code().unwrap_or(1)
            ));
        }
        if Instant::now() > deadline {
            return Err(format!(
                "The window did not publish '{}' within {timeout_seconds} seconds.",
                endpoint_file.display()
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }
    guard.app = Some(app_child);
    thread::sleep(Duration::from_millis(500));

    // Build and start the portable Rust WebDAV fixture (`sshboss-test-server dav`).
    let build_st = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-q",
            "-p",
            "sshboss-test-support",
            "--bin",
            "sshboss-test-server",
        ])
        .status()
        .map_err(|e| format!("cargo build sshboss-test-server: {e}"))?;
    if !build_st.success() {
        return Err(format!(
            "cargo build --locked -p sshboss-test-support --bin sshboss-test-server exited {}",
            build_st.code().unwrap_or(1)
        ));
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"));
    let fixture_bin = if target_dir.join("debug/sshboss-test-server.exe").is_file() {
        target_dir.join("debug/sshboss-test-server.exe")
    } else {
        target_dir.join("debug/sshboss-test-server")
    };
    let fixture_out = root.join("webdav fixture stdout.txt");
    let out_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&fixture_out)
        .map_err(|e| format!("open {}: {e}", fixture_out.display()))?;
    let err_file = out_file
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", fixture_out.display()))?;

    let mut fixture_child = Command::new(&fixture_bin)
        .arg("dav")
        .env("SSHBOSS_TEST_PORT", "0")
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", fixture_bin.display()))?;

    let mut fixture_port: Option<u16> = None;
    for _ in 0..120 {
        if let Ok(text) = fs::read_to_string(&fixture_out) {
            if let Some(p_str) = text.lines().find_map(|l| l.strip_prefix("READY ")) {
                if let Ok(port) = p_str.trim().parse::<u16>() {
                    fixture_port = Some(port);
                    break;
                }
            }
        }
        if fixture_child.try_wait().ok().flatten().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    let exited = fixture_child.try_wait().ok().flatten().is_some();
    guard.fixture = Some(fixture_child);

    let Some(fixture_port) = fixture_port else {
        let fixture_text = fs::read_to_string(&fixture_out).unwrap_or_default();
        return Err(format!(
            "The WebDAV fixture did not report READY (exited: {exited}): {fixture_text}"
        ));
    };

    seed_webdav_file(
        fixture_port,
        "/automation-smoke.txt",
        b"written by the Windows automation smoke",
    )?;
    println!(
        "::notice::the WebDAV fixture listens on {fixture_port} and holds automation-smoke.txt"
    );

    // 1. Drive native Rust automation client library (`sshboss_platform::automation_send_raw`).
    let (st_code, st_raw, _st_payload) =
        invoke_library_when_ready(&config_dir, "GET", "/api/status", None, 30)?;
    if st_code != 200 {
        return Err(format!(
            "Rust library GET /api/status refused: {}",
            format_reply(st_code, &st_raw)
        ));
    }
    if sshboss_platform::automation_send_raw(&config_dir, "GET", "/etc/passwd", None).is_ok() {
        return Err("Rust library client accepted /etc/passwd instead of refusing non-API path".into());
    }

    let unlock_body = json!({ "password": "automation smoke vault password" }).to_string();
    let (setup_code, setup_raw, setup_payload) = invoke_library_when_ready(
        &config_dir,
        "POST",
        "/api/vault/unlock",
        Some(&unlock_body),
        30,
    )?;
    if setup_code != 200 || setup_payload.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "Rust library POST /api/vault/unlock refused: {}",
            format_reply(setup_code, &setup_raw)
        ));
    }

    verify_webdav_session_round_trip("rust-lib", fixture_port, &working_dir, |m, p, b| {
        invoke_library_when_ready(&config_dir, m, p, b, 30)
    })?;

    // 2. Drive shipped Rust CLI (`sshboss-gui.exe --automation-request` and `--automation-run`).
    let (bad_code, bad_out, bad_err) = invoke_cli(
        &exe,
        &config_dir,
        &["--automation-request", "GET", "/etc/passwd"],
    )?;
    if bad_code == 0 {
        return Err("CLI --automation-request accepted /etc/passwd".into());
    }
    if !bad_out.is_empty() {
        return Err(format!(
            "CLI /etc/passwd refusal wrote unexpected stdout={bad_out} (stderr={bad_err})"
        ));
    }
    if !bad_err.contains("/api/") {
        return Err(format!(
            "CLI /etc/passwd refusal did not mention /api/: stderr={bad_err} stdout={bad_out}"
        ));
    }

    let (vault_code, vault_raw, vault_payload) =
        invoke_cli_when_ready(&exe, &config_dir, "GET", "/api/vault/status", None, 30)?;
    println!("envelope={vault_raw}");
    if vault_code != 200 || vault_payload.get("vault").and_then(Value::as_str) != Some("unlocked")
    {
        return Err(format!(
            "CLI GET /api/vault/status did not observe unlocked vault: {}",
            format_reply(vault_code, &vault_raw)
        ));
    }

    verify_webdav_session_round_trip("rust-cli", fixture_port, &working_dir, |m, p, b| {
        invoke_cli_when_ready(&exe, &config_dir, m, p, b, 30)
    })?;

    let (run_code, run_stdout, run_stderr) = invoke_cli(
        &exe,
        &config_dir,
        &["--automation-run", "status\nvault-status"],
    )?;
    if run_code != 0 {
        return Err(format!(
            "CLI --automation-run exited {run_code}: stdout={run_stdout} stderr={run_stderr}"
        ));
    }
    let run_payload = unwrap_service_payload(&run_stdout)?;
    if run_payload.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "CLI --automation-run did not report success: {run_stdout}"
        ));
    }

    let open_script = format!(
        "open-tab session='{{\"protocol\":\"dav\",\"host\":\"127.0.0.1\",\"port\":{fixture_port},\"username\":\"testuser\",\"password\":\"testpass\",\"initial_dir\":\"/\"}}'"
    );
    let (open_run_code, open_run_out, open_run_err) = invoke_cli(
        &exe,
        &config_dir,
        &["--automation-run", &open_script],
    )?;
    if open_run_code != 0 {
        return Err(format!(
            "CLI --automation-run open-tab exited {open_run_code}: stdout={open_run_out} stderr={open_run_err}"
        ));
    }
    let open_run_payload = unwrap_service_payload(&open_run_out)?;
    let scripted_tab_id = open_run_payload
        .get("results")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|step| step.get("payload"))
        .and_then(|p| p.get("tab"))
        .and_then(|t| t.get("id"))
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("--automation-run open-tab returned no tab id: {open_run_out}"))?;

    let list_close_script =
        format!("list-remote tab={scripted_tab_id} path=/\nclose-tab tab={scripted_tab_id}");
    let (lc_code, lc_out, lc_err) = invoke_cli(
        &exe,
        &config_dir,
        &["--automation-run", &list_close_script],
    )?;
    if lc_code != 0 {
        return Err(format!(
            "CLI --automation-run list-remote/close-tab exited {lc_code}: stdout={lc_out} stderr={lc_err}"
        ));
    }
    let lc_payload = unwrap_service_payload(&lc_out)?;
    let lc_results = lc_payload
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("--automation-run missing results array: {lc_out}"))?;
    let scripted_names: Vec<&str> = lc_results
        .first()
        .and_then(|step| step.get("payload"))
        .and_then(|p| p.get("entries"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if !scripted_names.contains(&"automation-smoke.txt") {
        return Err(format!(
            "--automation-run list-remote did not return automation-smoke.txt: {lc_out}"
        ));
    }
    if lc_results
        .get(1)
        .and_then(|step| step.get("payload"))
        .and_then(|p| p.get("success"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err(format!(
            "--automation-run close-tab did not report success: {lc_out}"
        ));
    }

    println!(
        "::notice::both Rust automation entry points reached /api/status, unlocked the vault, ran /api/automation/run, and opened, listed and closed a WebDAV session through the channel"
    );
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut binary: Option<PathBuf> = None;
    let mut timeout_seconds: u64 = 180;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--binary requires an executable path".to_string());
                };
                binary = Some(PathBuf::from(val));
            }
            "--timeout-seconds" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--timeout-seconds requires a positive integer".to_string());
                };
                timeout_seconds = val
                    .parse()
                    .map_err(|_| format!("invalid --timeout-seconds: {val}"))?;
            }
            other if !other.starts_with('-') && binary.is_none() => {
                binary = Some(PathBuf::from(other));
            }
            other => return Err(format!("unknown windows-automation-smoke flag: {other}")),
        }
        i += 1;
    }

    let Some(binary_arg) = binary else {
        return Err("windows-automation-smoke requires --binary <EXE>".to_string());
    };
    let binary = if binary_arg.is_relative() {
        std::env::current_dir()
            .map_err(|e| format!("resolve cwd: {e}"))?
            .join(binary_arg)
    } else {
        binary_arg
    };
    if let Err(err) = run_automation_inner(&binary, timeout_seconds) {
        println!(
            "::error title=Windows automation smoke::{}",
            escape_github_workflow_error(&err)
        );
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_authenticated_webdav_seed_put_and_workflow_error_escaping() {
        let req = String::from_utf8(format_seed_webdav_put(
            18080,
            "/automation-smoke.txt",
            b"hello",
        ))
        .unwrap();
        assert!(req.starts_with("PUT /automation-smoke.txt HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Basic dGVzdHVzZXI6dGVzdHBhc3M=\r\n"));
        assert!(req.ends_with("\r\n\r\nhello"));
        assert_eq!(
            escape_github_workflow_error("100%\r\nbad"),
            "100%25%0D%0Abad"
        );
    }

    #[test]
    fn unwraps_documented_envelope_and_detects_busy_replies() {
        let payload =
            unwrap_service_payload(r#"{"status":200,"payload":{"success":true,"vault":"unlocked"}}"#)
                .unwrap();
        assert_eq!(payload["vault"], "unlocked");
        assert!(unwrap_service_payload(r#"{"success":true}"#).is_err());
        assert!(is_transient_busy(
            503,
            &json!({"error": "Configuration is busy; try again."})
        ));
        assert!(!is_transient_busy(400, &json!({"error": "Invalid path"})));
    }
}

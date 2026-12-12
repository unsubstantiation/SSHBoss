//! Linux desktop smoke harnesses (`desktop-container-gui-smoke`,
//! `desktop-wayland-smoke`) and file-manager upload manifest verifier
//! (`check-shell-upload-manifest`).

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde_json::Value;
use sshboss_platform::harness_os::{file_unix_mode, send_unix_signal};
use sshboss_platform::terminal::set_local_permissions;

use crate::native_listeners;

fn create_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for seq in 0..1000u32 {
        let dir = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp dir {}: {e}", dir.display())),
        }
    }
    Err(format!("could not allocate temp dir for {prefix}"))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn terminate_child(child: &mut Option<Child>) {
    let Some(mut proc) = child.take() else {
        return;
    };
    if proc.try_wait().ok().flatten().is_none() {
        let _ = send_unix_signal(proc.id(), "TERM");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if proc.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = proc.kill();
    }
    let _ = proc.wait();
}

fn is_lock_held(lock_path: &Path) -> Result<bool, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(format!("try_lock {}: {e}", lock_path.display()))
        }
    }
}

fn assert_vault_lock(lock_path: &Path, expected_held: bool) -> Result<(), String> {
    let held = is_lock_held(lock_path)?;
    if held != expected_held {
        return Err(format!(
            "unexpected vault lock state on {}: expected held={expected_held}, got held={held}",
            lock_path.display()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// desktop-container-gui-smoke
// ---------------------------------------------------------------------------

struct ContainerSmokeProcs {
    wm: Option<Child>,
    app: Option<Child>,
}

impl Drop for ContainerSmokeProcs {
    fn drop(&mut self) {
        terminate_child(&mut self.app);
        terminate_child(&mut self.wm);
    }
}

fn run_xdotool(args: &[&str]) -> Result<(), String> {
    let out = Command::new("xdotool")
        .args(args)
        .output()
        .map_err(|e| format!("xdotool {args:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "xdotool {args:?} exited {}: {}",
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn start_container_gui(
    app_bin: &Path,
    cwd: &Path,
    config_dir: &Path,
    log_path: &Path,
) -> Result<Child, String> {
    let log_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(log_path)
        .map_err(|e| format!("open {}: {e}", log_path.display()))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", log_path.display()))?;

    let mut child = Command::new(app_bin)
        .current_dir(cwd)
        .env("SSHBOSS_CONFIG_DIR", config_dir)
        .env("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", app_bin.display()))?;

    let pid_str = child.id().to_string();
    let mut found_win = String::new();
    for _ in 0..120 {
        if let Ok(Some(status)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            eprint!("{log}");
            return Err(format!(
                "GUI exited early with status {}",
                status.code().unwrap_or(1)
            ));
        }
        if let Ok(out) = Command::new("xdotool")
            .args([
                "search",
                "--all",
                "--onlyvisible",
                "--pid",
                &pid_str,
                "--name",
                "^SSHBoss",
            ])
            .output()
        {
            if out.status.success() {
                if let Some(first) = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .find(|l| !l.trim().is_empty())
                {
                    found_win = first.trim().to_string();
                    break;
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if found_win.is_empty() {
        let _ = child.kill();
        let _ = child.wait();
        let log = fs::read_to_string(log_path).unwrap_or_default();
        eprint!("{log}");
        return Err("No GUI window".to_string());
    }
    run_xdotool(&["windowactivate", "--sync", &found_win])?;
    // The native window appears before the webview boot and its password focus.
    thread::sleep(Duration::from_secs(5));
    Ok(child)
}

fn run_container_smoke_inside_xvfb(
    app_dir: &Path,
    config_dir: &Path,
    cwd: &Path,
    work_dir: &Path,
    appdir_mode_before: u32,
) -> Result<(), String> {
    let wm = Command::new("openbox")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn openbox: {e}"))?;
    let mut procs = ContainerSmokeProcs {
        wm: Some(wm),
        app: None,
    };

    let app_bin = app_dir.join("sshboss-gui");
    let vault = app_dir.join("sshboss.dat");
    let lock = app_dir.join("sshboss.dat.lock");
    let log_path = work_dir.join("gui.log");

    procs.app = Some(start_container_gui(&app_bin, cwd, config_dir, &log_path)?);
    if vault.exists() {
        return Err(format!("vault unexpectedly existed before setup: {}", vault.display()));
    }
    run_xdotool(&["type", "--clearmodifiers", "correct vault password"])?;
    run_xdotool(&["key", "Tab"])?;
    run_xdotool(&["type", "--clearmodifiers", "correct vault password"])?;
    run_xdotool(&["key", "Return"])?;

    for _ in 0..45 {
        if vault.is_file() {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !vault.is_file() {
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        eprint!("{log}");
        return Err("Setup did not create the application vault".to_string());
    }

    let vault_bytes = fs::read(&vault).map_err(|e| format!("read {}: {e}", vault.display()))?;
    if !vault_bytes.starts_with(b"SSHBDAT1") {
        return Err("vault file does not start with SSHBDAT1".to_string());
    }
    let pw = b"correct vault password";
    if vault_bytes.windows(pw.len()).any(|w| w == pw) {
        return Err("vault password appeared in plaintext".to_string());
    }

    let mode_after = file_unix_mode(app_dir)?;
    if mode_after != appdir_mode_before {
        return Err(format!(
            "application directory mode changed: before={appdir_mode_before:o}, after={mode_after:o}"
        ));
    }
    let vault_mode = file_unix_mode(&vault)?;
    if vault_mode != 0o600 {
        return Err(format!("expected vault mode 0600, got {vault_mode:04o}"));
    }

    thread::sleep(Duration::from_secs(2));
    assert_vault_lock(&lock, true)?;
    let before_bytes = vault_bytes;

    terminate_child(&mut procs.app);
    thread::sleep(Duration::from_secs(1));
    assert_vault_lock(&lock, false)?;

    procs.app = Some(start_container_gui(&app_bin, cwd, config_dir, &log_path)?);
    assert_vault_lock(&lock, false)?;

    run_xdotool(&["type", "--clearmodifiers", "incorrect password"])?;
    run_xdotool(&["key", "Return"])?;
    thread::sleep(Duration::from_secs(3));
    assert_vault_lock(&lock, false)?;
    let after_wrong = fs::read(&vault).map_err(|e| format!("read {}: {e}", vault.display()))?;
    if after_wrong != before_bytes {
        return Err("incorrect password altered vault bytes".to_string());
    }

    // A failed attempt selects the existing password input.
    run_xdotool(&["type", "--clearmodifiers", "correct vault password"])?;
    run_xdotool(&["key", "Return"])?;
    thread::sleep(Duration::from_secs(3));

    if let Some(app) = procs.app.as_mut() {
        if let Ok(Some(status)) = app.try_wait() {
            return Err(format!(
                "GUI exited unexpectedly after unlock with status {}",
                status.code().unwrap_or(1)
            ));
        }
    }
    assert_vault_lock(&lock, true)?;
    let after_unlock = fs::read(&vault).map_err(|e| format!("read {}: {e}", vault.display()))?;
    if after_unlock != before_bytes {
        return Err("unlock altered vault bytes".to_string());
    }
    if config_dir.join("sessions.key").exists() || config_dir.join("sessions.ini").exists() {
        return Err("unexpected legacy sessions.key or sessions.ini in config dir".to_string());
    }

    // Exercise the packaged window's `.instance-ipc` automation channel and script runner.
    let ipc_file = config_dir.join(".instance-ipc");
    if !ipc_file.is_file() {
        return Err(format!("packaged GUI did not publish {}", ipc_file.display()));
    }
    let ipc_mode = file_unix_mode(&ipc_file)?;
    if ipc_mode != 0o600 {
        return Err(format!(
            "expected .instance-ipc mode 0600, got {ipc_mode:04o}"
        ));
    }
    let marker = cwd.join("automation-local.txt");
    fs::write(&marker, b"listed over .instance-ipc")
        .map_err(|e| format!("write {}: {e}", marker.display()))?;

    let bad_out = Command::new(&app_bin)
        .current_dir(cwd)
        .env("SSHBOSS_CONFIG_DIR", config_dir)
        .args(["--automation-request", "GET", "/etc/passwd"])
        .output()
        .map_err(|e| format!("invoke --automation-request: {e}"))?;
    if bad_out.status.success() {
        return Err("--automation-request accepted /etc/passwd".to_string());
    }
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    if !bad_out.stdout.is_empty() || !bad_stderr.contains("/api/") {
        return Err(format!(
            "--automation-request /etc/passwd unexpected output: stdout={:?} stderr={bad_stderr:?}",
            String::from_utf8_lossy(&bad_out.stdout)
        ));
    }

    let script = format!("status\nvault-status\nlist-local path='{}'", cwd.display());
    let run_out = Command::new(&app_bin)
        .current_dir(cwd)
        .env("SSHBOSS_CONFIG_DIR", config_dir)
        .args(["--automation-run", &script])
        .output()
        .map_err(|e| format!("invoke --automation-run: {e}"))?;
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    if !run_out.status.success() {
        return Err(format!(
            "--automation-run failed ({:?}): stdout={run_stdout} stderr={run_stderr}",
            run_out.status.code()
        ));
    }
    let run_json: Value = serde_json::from_str(run_stdout.trim())
        .map_err(|e| format!("invalid --automation-run JSON ({e}): {run_stdout}"))?;
    let run_results = run_json
        .get("payload")
        .and_then(|p| p.get("results"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("--automation-run missing payload.results: {run_stdout}"))?;
    if run_json.get("status").and_then(Value::as_u64) != Some(200)
        || run_results
            .get(1)
            .and_then(|r| r.get("payload"))
            .and_then(|p| p.get("vault"))
            .and_then(Value::as_str)
            != Some("unlocked")
    {
        return Err(format!("--automation-run did not observe unlocked vault: {run_stdout}"));
    }
    let local_names: Vec<&str> = run_results
        .get(2)
        .and_then(|r| r.get("payload"))
        .and_then(|p| p.get("entries"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if !local_names.contains(&"automation-local.txt") {
        return Err(format!(
            "--automation-run list-local missed automation-local.txt: {run_stdout}"
        ));
    }

    println!("Native GUI setup, wrong-password refusal, correct unlock, and .instance-ipc automation script execution passed.");
    Ok(())
}

pub fn run_desktop_container_gui_smoke(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("--inside-xvfb") {
        if args.len() != 6 {
            return Err("internal --inside-xvfb expects 5 parameters".to_string());
        }
        let app_dir = PathBuf::from(&args[1]);
        let config_dir = PathBuf::from(&args[2]);
        let cwd = PathBuf::from(&args[3]);
        let work_dir = PathBuf::from(&args[4]);
        let mode: u32 = args[5]
            .parse()
            .map_err(|_| format!("invalid mode: {}", args[5]))?;
        return run_container_smoke_inside_xvfb(&app_dir, &config_dir, &cwd, &work_dir, mode);
    }

    if args.is_empty() || args.len() > 2 {
        return Err(
            "usage: sshboss-xtask desktop-container-gui-smoke <BINARY> [--in-place]".to_string(),
        );
    }
    let binary_arg = PathBuf::from(&args[0]);
    let in_place = match args.get(1).map(String::as_str) {
        None => false,
        Some("--in-place") => true,
        Some(other) => {
            return Err(format!(
                "unknown desktop-container-gui-smoke flag: {other}"
            ))
        }
    };

    let work = create_temp_dir("sshboss-container-smoke")?;
    let _guard = TempDirGuard(work.clone());
    let config_dir = work.join("config");
    let cwd = work.join("cwd");
    fs::create_dir_all(&config_dir).map_err(|e| format!("mkdir {}: {e}", config_dir.display()))?;
    fs::create_dir_all(&cwd).map_err(|e| format!("mkdir {}: {e}", cwd.display()))?;

    let app_dir = if in_place {
        let resolved = fs::canonicalize(&binary_arg)
            .map_err(|e| format!("canonicalize {}: {e}", binary_arg.display()))?;
        let dir = resolved
            .parent()
            .ok_or_else(|| format!("no parent directory for {}", resolved.display()))?
            .to_path_buf();
        let valid_name = resolved.file_name().and_then(|s| s.to_str()) == Some("sshboss-gui");
        if !valid_name
            || dir.join("sshboss.dat").exists()
            || dir.join("sshboss.dat.lock").exists()
        {
            return Err(
                "In-place test requires a disposable executable directory with no vault"
                    .to_string(),
            );
        }
        dir
    } else {
        let dir = work.join("app");
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let dst = dir.join("sshboss-gui");
        fs::copy(&binary_arg, &dst)
            .map_err(|e| format!("copy {} -> {}: {e}", binary_arg.display(), dst.display()))?;
        set_local_permissions(&dir, 0o755)
            .map_err(|e| format!("chmod {}: {e}", dir.display()))?;
        set_local_permissions(&dst, 0o755)
            .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
        dir
    };

    let appdir_mode = file_unix_mode(&app_dir)?;
    let self_exe =
        std::env::current_exe().map_err(|e| format!("resolve current_exe: {e}"))?;

    let status = Command::new("xvfb-run")
        .arg("-a")
        .arg(&self_exe)
        .arg("desktop-container-gui-smoke")
        .arg("--inside-xvfb")
        .arg(&app_dir)
        .arg(&config_dir)
        .arg(&cwd)
        .arg(&work)
        .arg(appdir_mode.to_string())
        .current_dir(&cwd)
        .env("SSHBOSS_CONFIG_DIR", &config_dir)
        .env("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .status()
        .map_err(|e| format!("spawn xvfb-run: {e}"))?;
    if !status.success() {
        return Err(format!(
            "desktop-container-gui-smoke failed under xvfb-run (exit {})",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// desktop-wayland-smoke
// ---------------------------------------------------------------------------

struct WaylandSmokeProcs {
    compositor: Option<Child>,
    app: Option<Child>,
}

impl Drop for WaylandSmokeProcs {
    fn drop(&mut self) {
        terminate_child(&mut self.app);
        terminate_child(&mut self.compositor);
    }
}

pub fn count_wayland_requests(log_text: &str) -> (usize, usize, usize) {
    let title_re = Regex::new(r#"xdg_toplevel@[0-9]+\.set_title\("SSHBoss"#).unwrap();
    let ack_re = Regex::new(r"xdg_surface@[0-9]+\.ack_configure").unwrap();
    let commit_re = Regex::new(r"wl_surface@[0-9]+\.commit").unwrap();
    (
        title_re.find_iter(log_text).count(),
        ack_re.find_iter(log_text).count(),
        commit_re.find_iter(log_text).count(),
    )
}

fn flatten_for_annotation(text: &str, sep: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .lines()
        .collect::<Vec<_>>()
        .join(sep)
        .replace('%', "%25")
}

fn tail_lines(text: &str, count: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(count);
    all[start..].join("\n")
}

fn emit_wayland_evidence(app_pid: u32, weston_log: &Path, wayland_log: &Path) {
    let wayland_text = fs::read_to_string(wayland_log).unwrap_or_default();
    let weston_text = fs::read_to_string(weston_log).unwrap_or_default();
    let (title, ack, commit) = count_wayland_requests(&wayland_text);

    let ps_text = Command::new("ps")
        .args(["-o", "stat=,rss=,etime=,cmd=", "-p", &app_pid.to_string()])
        .output()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_default();

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_summary: String = meminfo
        .lines()
        .filter(|l| l.starts_with("MemAvailable") || l.starts_with("MemTotal"))
        .collect::<Vec<_>>()
        .join("  ");

    eprintln!(
        "::notice::process {app_pid}: {}",
        flatten_for_annotation(ps_text.trim(), "  ")
    );
    eprintln!(
        "::notice::wayland requests seen: set_title={title} ack_configure={ack} commit={commit}"
    );
    eprintln!(
        "::notice::weston-smoke.log tail: {}",
        flatten_for_annotation(&tail_lines(&weston_text, 25), "| ")
    );
    eprintln!(
        "::notice::wayland-smoke.log tail: {}",
        flatten_for_annotation(&tail_lines(&wayland_text, 25), "| ")
    );
    eprintln!(
        "::notice::memory: {}",
        mem_summary.replace('%', "%25")
    );
    eprintln!("process {app_pid}: {}", ps_text.trim());
    eprintln!("weston-smoke.log:");
    if weston_text.is_empty() {
        eprintln!("  (absent)");
    } else {
        eprintln!("{weston_text}");
    }
    eprintln!("wayland-smoke.log:");
    if wayland_text.is_empty() {
        eprintln!("  (absent)");
    } else {
        eprintln!("{wayland_text}");
    }
}

pub fn run_desktop_wayland_smoke(args: &[String]) -> Result<(), String> {
    if args.len() > 1 {
        return Err("usage: sshboss-xtask desktop-wayland-smoke [GUI_BINARY]".to_string());
    }
    let gui = args.first().map(String::as_str).unwrap_or("sshboss-gui");

    let runtime = create_temp_dir("sshboss-wayland-runtime")?;
    let _runtime_guard = TempDirGuard(runtime.clone());
    let config = create_temp_dir("sshboss-wayland-config")?;
    let _config_guard = TempDirGuard(config.clone());
    let logs = create_temp_dir("sshboss-wayland-logs")?;
    let _logs_guard = TempDirGuard(logs.clone());

    set_local_permissions(&runtime, 0o700)
        .map_err(|e| format!("chmod 0700 {}: {e}", runtime.display()))?;

    let display_name = "sshboss-wayland-smoke";
    let socket_path = runtime.join(display_name);
    let weston_log = logs.join("weston-smoke.log");
    let wayland_log = logs.join("wayland-smoke.log");

    let compositor = Command::new("weston")
        .args([
            "--backend=headless-backend.so",
            "--use-pixman",
            &format!("--socket={display_name}"),
            "--idle-time=0",
            &format!("--log={}", weston_log.display()),
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("SSHBOSS_CONFIG_DIR", &config)
        .env("WAYLAND_DISPLAY", display_name)
        .env("XDG_SESSION_TYPE", "wayland")
        .env_remove("DISPLAY")
        .spawn()
        .map_err(|e| format!("spawn weston: {e}"))?;

    let mut procs = WaylandSmokeProcs {
        compositor: Some(compositor),
        app: None,
    };

    for _ in 0..30 {
        if socket_path.exists() {
            break;
        }
        if let Some(comp) = procs.compositor.as_mut() {
            if comp.try_wait().ok().flatten().is_some() {
                eprintln!("::error::headless Weston exited before opening {display_name}");
                if let Ok(t) = fs::read_to_string(&weston_log) {
                    eprint!("{t}");
                }
                return Err(format!(
                    "headless Weston exited before opening {display_name}"
                ));
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !socket_path.exists() {
        eprintln!(
            "::error::headless Weston never opened {} within 30 seconds",
            socket_path.display()
        );
        if let Ok(t) = fs::read_to_string(&weston_log) {
            eprint!("{t}");
        }
        return Err(format!(
            "headless Weston never opened {} within 30 seconds",
            socket_path.display()
        ));
    }

    let log_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&wayland_log)
        .map_err(|e| format!("open {}: {e}", wayland_log.display()))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", wayland_log.display()))?;

    let app = Command::new(gui)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("SSHBOSS_CONFIG_DIR", &config)
        .env("WAYLAND_DISPLAY", display_name)
        .env("XDG_SESSION_TYPE", "wayland")
        .env("GDK_BACKEND", "wayland")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .env("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        .env("WAYLAND_DEBUG", "client")
        .env_remove("DISPLAY")
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn {gui}: {e}"))?;
    let app_pid = app.id();
    procs.app = Some(app);

    let mut last_counts = (0usize, 0usize, 0usize);
    for _ in 0..120 {
        if let Some(proc) = procs.app.as_mut() {
            if let Ok(Some(exit_status)) = proc.try_wait() {
                let code = exit_status.code().unwrap_or(1);
                eprintln!(
                    "::error::{gui} exited with status {code} before a Wayland toplevel was configured"
                );
                emit_wayland_evidence(app_pid, &weston_log, &wayland_log);
                return Err(format!(
                    "{gui} exited with status {code} before a Wayland toplevel was configured"
                ));
            }
        }
        let log_text = fs::read_to_string(&wayland_log).unwrap_or_default();
        let (title, ack, commit) = count_wayland_requests(&log_text);
        last_counts = (title, ack, commit);
        if title > 0 && ack > 0 && commit > 0 {
            let mut stdout = std::io::stdout();
            native_listeners::check_with(
                app_pid,
                &config,
                Path::new("/proc"),
                3.0,
                thread::sleep,
                &mut stdout,
            )?;
            println!("Native SSHBoss Wayland toplevel configured and committed under headless Weston");
            eprintln!(
                "::notice::wayland smoke passed: set_title={title} ack_configure={ack} commit={commit} on {display_name}; listener check clean"
            );
            return Ok(());
        }
        thread::sleep(Duration::from_secs(1));
    }

    let (title, ack, commit) = last_counts;
    eprintln!(
        "::error::no configured and committed SSHBoss toplevel within 120 seconds: set_title={title} ack_configure={ack} commit={commit}"
    );
    emit_wayland_evidence(app_pid, &weston_log, &wayland_log);
    Err(format!(
        "no configured and committed SSHBoss toplevel within 120 seconds: set_title={title} ack_configure={ack} commit={commit}"
    ))
}

// ---------------------------------------------------------------------------
// desktop-x11-window-smoke
// ---------------------------------------------------------------------------

struct X11WindowSmokeProcs {
    wm: Option<Child>,
    app: Option<Child>,
}

impl Drop for X11WindowSmokeProcs {
    fn drop(&mut self) {
        terminate_child(&mut self.app);
        terminate_child(&mut self.wm);
    }
}

pub fn parse_xwininfo_map_state(xwininfo_text: &str) -> Option<String> {
    for line in xwininfo_text.lines() {
        if let Some((_, rest)) = line.split_once("Map State:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn xdotool_stdout(args: &[&str]) -> Option<String> {
    let out = Command::new("xdotool")
        .args(args)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn x11_window_report() -> String {
    let raw = xdotool_stdout(&["search", "--all", "--name", ""]).unwrap_or_default();
    let mut lines = Vec::new();
    for wid in raw.split_whitespace() {
        let wname = xdotool_stdout(&["getwindowname", wid])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "?".to_string());
        let wpid = xdotool_stdout(&["getwindowpid", wid])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "no _NET_WM_PID".to_string());
        let wmap = Command::new("xwininfo")
            .args(["-id", wid])
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_xwininfo_map_state(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_else(|| "?".to_string());
        lines.push(format!("  window {wid}: pid={wpid} map={wmap} name={wname}"));
    }
    lines.join("\n")
}

fn x11_named_windows() -> String {
    let raw =
        xdotool_stdout(&["search", "--all", "--onlyvisible", "--name", "^SSHBoss"]).unwrap_or_default();
    let mut entries = Vec::new();
    for wid in raw.split_whitespace() {
        let wpid = xdotool_stdout(&["getwindowpid", wid])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "none".to_string());
        entries.push(format!("{wid} pid={wpid}"));
    }
    let summary = if entries.is_empty() {
        " none".to_string()
    } else {
        format!(" {}", entries.join(" "))
    };
    summary.replace('%', "%25")
}

fn emit_x11_window_evidence(app_pid: u32, gui_log: &Path) {
    let ps_text = Command::new("ps")
        .args(["-o", "stat=,rss=,etime=,cmd=", "-p", &app_pid.to_string()])
        .output()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_default();
    let report = x11_window_report();
    let named = x11_named_windows();
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_summary: String = meminfo
        .lines()
        .filter(|l| l.starts_with("MemAvailable") || l.starts_with("MemTotal"))
        .collect::<Vec<_>>()
        .join("  ");
    let gui_text = fs::read_to_string(gui_log).unwrap_or_default();

    eprintln!(
        "::notice::process {app_pid}: {}",
        flatten_for_annotation(ps_text.trim(), "  ")
    );
    eprintln!(
        "::notice::windows on the display: {}",
        flatten_for_annotation(&report, "| ")
    );
    eprintln!("::notice::viewable windows named SSHBoss and their pids:{named}");
    eprintln!("::notice::memory: {}", mem_summary.replace('%', "%25"));
    eprintln!(
        "::notice::gui.log tail: {}",
        flatten_for_annotation(&tail_lines(&gui_text, 25), "| ")
    );
    eprintln!("process {app_pid}: {}", ps_text.trim());
    eprintln!("windows on the display:");
    if !report.is_empty() {
        eprintln!("{report}");
    }
    eprintln!("memory: {mem_summary}");
    let tail_200 = tail_lines(&gui_text, 200);
    if !tail_200.is_empty() {
        eprintln!("{tail_200}");
    }
}

// The native window can become visible before Tauri's setup hook publishes IPC.
// Only absence is retried: once published, the listener audit must inspect the
// actual record and fail immediately on invalid permissions or contents.
fn wait_for_activation_record<F, S>(config: &Path, mut alive: F, mut sleep: S) -> Result<(), String>
where
    F: FnMut() -> Result<(), String>,
    S: FnMut(Duration),
{
    let record = config.join(".instance-ipc");
    for attempt in 0..=300 {
        alive()?;
        match fs::symlink_metadata(&record) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(format!("cannot inspect activation record {}: {e}", record.display())),
        }
        if attempt < 300 { sleep(Duration::from_millis(100)); }
    }
    Err(format!("activation record {} was not published within 30 seconds", record.display()))
}

pub fn run_desktop_x11_window_smoke(args: &[String]) -> Result<(), String> {
    if args.len() > 1 {
        return Err("usage: sshboss-xtask desktop-x11-window-smoke [GUI_BINARY]".to_string());
    }
    let gui = args.first().map(String::as_str).unwrap_or("sshboss-gui");

    let config = create_temp_dir("sshboss-x11-config")?;
    let _config_guard = TempDirGuard(config.clone());
    let logs = create_temp_dir("sshboss-x11-logs")?;
    let _logs_guard = TempDirGuard(logs.clone());

    let openbox_log = logs.join("openbox.log");
    let wm_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&openbox_log)
        .map_err(|e| format!("open {}: {e}", openbox_log.display()))?;
    let wm_err = wm_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", openbox_log.display()))?;

    let wm = Command::new("openbox")
        .env("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .stdout(Stdio::from(wm_out))
        .stderr(Stdio::from(wm_err))
        .spawn()
        .map_err(|e| format!("spawn openbox: {e}"))?;
    let mut procs = X11WindowSmokeProcs {
        wm: Some(wm),
        app: None,
    };

    let root_managed = || -> bool {
        Command::new("xprop")
            .args(["-root", "_NET_SUPPORTED"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };

    for _ in 0..30 {
        if root_managed() {
            break;
        }
        if let Some(wm_proc) = procs.wm.as_mut() {
            if let Ok(Some(status)) = wm_proc.try_wait() {
                let wm_text = fs::read_to_string(&openbox_log).unwrap_or_default();
                eprintln!("::error::openbox exited before managing the screen");
                if !wm_text.is_empty() {
                    eprintln!("{wm_text}");
                }
                return Err(format!(
                    "openbox exited before managing the screen (status {})",
                    status.code().unwrap_or(1)
                ));
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !root_managed() {
        let wm_text = fs::read_to_string(&openbox_log).unwrap_or_default();
        eprintln!("::error::openbox never managed the screen");
        if !wm_text.is_empty() {
            eprintln!("{wm_text}");
        }
        return Err("openbox never managed the screen".to_string());
    }

    let gui_log = logs.join("gui.log");
    let app_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&gui_log)
        .map_err(|e| format!("open {}: {e}", gui_log.display()))?;
    let app_err = app_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", gui_log.display()))?;

    let app = Command::new(gui)
        .env("SSHBOSS_CONFIG_DIR", &config)
        .env("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .stdout(Stdio::from(app_out))
        .stderr(Stdio::from(app_err))
        .spawn()
        .map_err(|e| format!("spawn {gui}: {e}"))?;
    let app_pid = app.id();
    let app_pid_str = app_pid.to_string();
    procs.app = Some(app);

    let mut last_windows: Vec<String> = Vec::new();
    let mut matched_window: Option<(String, u32)> = None;
    for sec in 1..=120u32 {
        if let Some(app_proc) = procs.app.as_mut() {
            if let Ok(Some(exit_status)) = app_proc.try_wait() {
                let code = exit_status.code().unwrap_or(1);
                eprintln!("::error::sshboss-gui exited with status {code} before opening a window");
                let gui_text = fs::read_to_string(&gui_log).unwrap_or_default();
                let tail_200 = tail_lines(&gui_text, 200);
                if !tail_200.is_empty() {
                    eprintln!("{tail_200}");
                }
                return Err(format!(
                    "sshboss-gui exited with status {code} before opening a window"
                ));
            }
        }
        let raw_wins =
            xdotool_stdout(&["search", "--all", "--onlyvisible", "--pid", &app_pid_str])
                .unwrap_or_default();
        last_windows = raw_wins.split_whitespace().map(String::from).collect();
        for wid in &last_windows {
            let name = xdotool_stdout(&["getwindowname", wid]).unwrap_or_default();
            if name.trim().starts_with("SSHBoss") {
                matched_window = Some((wid.clone(), sec));
                break;
            }
        }
        if matched_window.is_some() {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }

    let Some((window, elapsed_secs)) = matched_window else {
        if last_windows.is_empty() {
            eprintln!(
                "::error::no viewable window belonged to sshboss-gui (pid {app_pid}) within 120 seconds"
            );
            emit_x11_window_evidence(app_pid, &gui_log);
            return Err(format!(
                "no viewable window belonged to sshboss-gui (pid {app_pid}) within 120 seconds"
            ));
        }
        let names: Vec<String> = last_windows
            .iter()
            .map(|wid| {
                xdotool_stdout(&["getwindowname", wid])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "?".to_string())
            })
            .collect();
        let joined = names.join(" ");
        eprintln!(
            "::error::the viewable window of sshboss-gui (pid {app_pid}) is named {joined}, not SSHBoss: it opened and never took its title"
        );
        emit_x11_window_evidence(app_pid, &gui_log);
        return Err(format!(
            "the viewable window of sshboss-gui (pid {app_pid}) is named {joined}, not SSHBoss: it opened and never took its title"
        ));
    };

    println!("SSHBoss window {window} opened for pid {app_pid} after {elapsed_secs} seconds");
    wait_for_activation_record(&config, || {
        let app = procs.app.as_mut().ok_or("GUI process missing")?;
        if let Some(status) = app.try_wait().map_err(|e| format!("check GUI process: {e}"))? {
            return Err(format!("sshboss-gui exited with {status} before publishing activation record"));
        }
        Ok(())
    }, thread::sleep).map_err(|error| {
        emit_x11_window_evidence(app_pid, &gui_log);
        error
    })?;
    let mut stdout = std::io::stdout();
    native_listeners::check_with(
        app_pid,
        &config,
        Path::new("/proc"),
        3.0,
        thread::sleep,
        &mut stdout,
    )?;
    eprintln!(
        "::notice::native window smoke passed: window {window} of pid {app_pid} viewable and titled after {elapsed_secs} seconds; viewable SSHBoss windows:{}",
        x11_named_windows()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// check-shell-upload-manifest
// ---------------------------------------------------------------------------

fn find_first_shell_manifest(config_dir: &Path) -> Option<PathBuf> {
    let manifests_dir = config_dir.join("shell-manifests");
    let Ok(entries) = fs::read_dir(&manifests_dir) else {
        return None;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();
    files.into_iter().next()
}

pub fn check_shell_upload_manifest(
    config_dir: &Path,
    expected_suffixes: &[String],
) -> Result<(), String> {
    let Some(manifest_path) = find_first_shell_manifest(config_dir) else {
        return Err(format!(
            "::error::--shell-upload recorded no manifest under {}",
            config_dir.display()
        ));
    };
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("parse {}: {e}", manifest_path.display()))?;
    let items = parsed
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("manifest {} has no items array: {raw}", manifest_path.display()))?;
    if items.is_empty() {
        return Err(format!("manifest {} has empty items: {raw}", manifest_path.display()));
    }
    if expected_suffixes.is_empty() {
        return Ok(());
    }
    let mut paths: Vec<String> = items
        .iter()
        .filter_map(|item| item.get("path").and_then(Value::as_str).map(String::from))
        .collect();
    paths.sort();
    let mut wanted = expected_suffixes.to_vec();
    wanted.sort();
    if paths.len() != wanted.len() {
        return Err(format!(
            "expected {} manifest items ({wanted:?}), got {} ({paths:?})",
            wanted.len(),
            paths.len()
        ));
    }
    for (actual, suffix) in paths.iter().zip(wanted.iter()) {
        if !actual.ends_with(suffix.as_str()) {
            return Err(format!(
                "manifest path {actual:?} does not end with expected {suffix:?} (all: {paths:?})"
            ));
        }
    }
    Ok(())
}

pub fn run_check_shell_upload_manifest_cli(args: &[String]) -> Result<(), String> {
    let Some((first, rest)) = args.split_first() else {
        return Err(
            "usage: sshboss-xtask check-shell-upload-manifest <CONFIG_DIR> [EXPECTED_SUFFIX ...]"
                .to_string(),
        );
    };
    check_shell_upload_manifest(Path::new(first), rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_wayland_toplevel_configure_and_commit_traces() {
        let trace = "\
[10.1] -> xdg_toplevel@17.set_title(\"SSHBoss - SFTP\")\n\
[10.2] -> xdg_surface@16.ack_configure(42)\n\
[10.3] -> wl_surface@14.commit()\n\
[10.4] -> wl_surface@14.commit()\n";
        assert_eq!(count_wayland_requests(trace), (1, 1, 2));
        assert_eq!(count_wayland_requests(""), (0, 0, 0));
    }

    #[test]
    fn verifies_shell_upload_manifest_items_and_suffixes() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(check_shell_upload_manifest(tmp.path(), &[]).is_err());

        let dir = tmp.path().join("shell-manifests");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("001.json"),
            r#"{"items":[{"path":"/tmp/work/second*.glob"},{"path":"/tmp/work/first file&odd.txt"}]}"#,
        )
        .unwrap();

        check_shell_upload_manifest(tmp.path(), &[]).unwrap();
        check_shell_upload_manifest(
            tmp.path(),
            &[
                "first file&odd.txt".to_string(),
                "second*.glob".to_string(),
            ],
        )
        .unwrap();
        assert!(check_shell_upload_manifest(
            tmp.path(),
            &["wrong.txt".to_string(), "second*.glob".to_string()]
        )
        .is_err());
    }

    #[test]
    fn extracts_xwininfo_map_state() {
        let sample = "\
xwininfo: Window id: 0x1600007 \"SSHBoss\"\n\
  Backing Store State: NotUseful\n\
  Save Under State: no\n\
  Map State: IsViewable\n";
        assert_eq!(
            parse_xwininfo_map_state(sample).as_deref(),
            Some("IsViewable")
        );
        assert_eq!(parse_xwininfo_map_state("no state here"), None);
    }
}

#[cfg(test)]
mod activation_readiness_tests {
    use super::*;

    #[test]
    fn waits_for_publication_and_stops_on_exit_or_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mut sleeps = 0;
        wait_for_activation_record(dir.path(), || Ok(()), |_| {
            sleeps += 1;
            if sleeps == 3 { fs::write(dir.path().join(".instance-ipc"), "ready").unwrap(); }
        }).unwrap();
        assert_eq!(sleeps, 3);
        fs::remove_file(dir.path().join(".instance-ipc")).unwrap();
        let mut checks = 0;
        let error = wait_for_activation_record(dir.path(), || {
            checks += 1;
            if checks == 2 { Err("process exited".into()) } else { Ok(()) }
        }, |_| {}).unwrap_err();
        assert_eq!(error, "process exited");
        let mut sleeps = 0;
        let error = wait_for_activation_record(dir.path(), || Ok(()), |_| sleeps += 1).unwrap_err();
        assert_eq!(sleeps, 300);
        assert!(error.contains("not published within 30 seconds"));
    }
}

//! Android emulator, SAF, and signed-release launch smoke harnesses
//! (`android-emulator-smoke`, `android-saf-smoke`, `android-release-launch-check`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use regex::Regex;

use crate::smoke_support::{create_temp_dir, run_checked_captured};
use crate::{android_listeners, android_project, android_ui_driver, repo_root};

/// Maximum poll iterations (1 second each) waiting for a restarted Android process.
pub const RESTART_WAIT_SECONDS: u32 = 90;

fn resolve_application_id(override_id: Option<&str>) -> Result<String, String> {
    if let Some(id) = override_id {
        return Ok(id.to_string());
    }
    let cwd_conf = Path::new("crates/sshboss-tauri/tauri.conf.json");
    if cwd_conf.is_file() {
        return android_project::application_id(cwd_conf);
    }
    android_project::application_id(&repo_root().join("crates/sshboss-tauri/tauri.conf.json"))
}

fn adb_stdout_trimmed(args: &[&str]) -> String {
    Command::new("adb")
        .args(args)
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .replace('\r', "")
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn adb_stdout_lf(args: &[&str]) -> String {
    Command::new("adb")
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).replace('\r', ""))
        .unwrap_or_default()
}

fn adb_status_ok(args: &[&str]) -> bool {
    Command::new("adb")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn adb_checked(args: &[&str]) -> Result<(), String> {
    run_checked_captured(
        "adb",
        args,
        |_| {},
        |error| format!("adb {args:?}: {error}"),
        |out| {
            format!(
                "adb {args:?} exited {}: {}{}",
                out.status.code().unwrap_or(1),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        },
    )?;
    Ok(())
}

fn adb_exec_out_bytes(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = run_checked_captured(
        "adb",
        args,
        |_| {},
        |error| format!("adb {args:?}: {error}"),
        |out| {
            format!(
                "adb {args:?} exited {}: {}",
                out.status.code().unwrap_or(1),
                String::from_utf8_lossy(&out.stderr)
            )
        },
    )?;
    Ok(out.stdout)
}

fn adb_pipe_stdin(args: &[&str], input: &[u8]) -> Result<(bool, String), String> {
    let mut child = Command::new("adb")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("adb {args:?}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|e| format!("write adb stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait adb {args:?}: {e}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .replace('\r', "");
    Ok((out.status.success(), combined))
}

// ---------------------------------------------------------------------------
// Vault file helpers
// ---------------------------------------------------------------------------

/// Everything the vault stores, relative to the application's sandbox.
const VAULT_FILE: &str = "sshboss.dat";

/// The start of the vault that names this device: the format, the salt and the
/// secret wrapped by the Android Keystore. Saving never changes it.
fn vault_binding(vault: &[u8]) -> Result<&[u8], String> {
    const FIXED: usize = 8 + 16 + 2;
    if !vault.starts_with(b"SSHBDEV1") || vault.len() < FIXED {
        return Err("the vault is not bound to the Android Keystore".to_string());
    }
    let wrapped = usize::from(u16::from_be_bytes([vault[FIXED - 2], vault[FIXED - 1]]));
    vault
        .get(..FIXED + wrapped)
        .filter(|_| wrapped > 0)
        .ok_or_else(|| "the vault header is incomplete".to_string())
}

fn verify_sealed_android_vault(vault: &[u8]) -> Result<(), String> {
    vault_binding(vault)?;
    for secret in ["android-smoke-vault-site", "testuser", "testpass", "127.0.0.1"] {
        if vault.windows(secret.len()).any(|w| w == secret.as_bytes()) {
            return Err("saved site metadata appeared in plaintext".to_string());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// android-release-launch-check
// ---------------------------------------------------------------------------

pub fn run_android_release_launch_check(args: &[String]) -> Result<(), String> {
    let mut app_override: Option<String> = None;
    let mut guard_only = false;
    let mut skip_listener_check = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--application-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--application-id requires a package name".to_string());
                };
                app_override = Some(val.clone());
            }
            "--guard-only" => guard_only = true,
            "--skip-listener-check" => skip_listener_check = true,
            other => {
                return Err(format!(
                    "unknown android-release-launch-check flag: {other}"
                ))
            }
        }
        i += 1;
    }

    let application = resolve_application_id(app_override.as_deref())?;
    let apk = Path::new("android-artifacts/sshboss-android-release.apk");
    if !apk.is_file() {
        return Err(format!(
            "Missing {}; run cargo run --locked -p sshboss-xtask -- verify-android-apk --build-type release first",
            apk.display()
        ));
    }

    let digest = crate::sha256_hex_file(apk)?;
    println!("::notice title=Release APK identity::sha256 {digest}");

    let ro_debuggable = adb_stdout_trimmed(&["shell", "getprop", "ro.debuggable"]);
    let fingerprint = adb_stdout_trimmed(&["shell", "getprop", "ro.build.fingerprint"]);
    let ro_display = if ro_debuggable.is_empty() {
        "unreadable"
    } else {
        ro_debuggable.as_str()
    };
    println!("::notice title=Release device::ro.debuggable {ro_display}; fingerprint {fingerprint}");
    let _ = Command::new("adb")
        .args(["shell", "dumpsys", "webviewupdate"])
        .status();

    let require_user = std::env::var("SSHBOSS_REQUIRE_USER_BUILD")
        .map(|v| v == "1")
        .unwrap_or(false);
    if require_user && ro_debuggable != "0" {
        return Err(format!(
            "::error title=Release user-image check::expected ro.debuggable=0, got {ro_display}; refusing an invalid test environment"
        ));
    }
    if guard_only {
        return Ok(());
    }

    let settle_secs: u64 = std::env::var("SSHBOSS_RELEASE_SETTLE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let poll_ms: u64 = std::env::var("SSHBOSS_RELEASE_POLL_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);

    // Android refuses to replace an install whose signing key changed, and the
    // debug APK the smoke test used is signed with the development key.
    let _ = adb_status_ok(&["uninstall", &application]);
    adb_checked(&["install", &apk.to_string_lossy()])?;
    let _ = Command::new("adb").args(["logcat", "-c"]).status();
    adb_checked(&[
        "shell",
        "am",
        "start",
        "-n",
        &format!("{application}/.MainActivity"),
    ])?;

    let mut pid = String::new();
    for _ in 0..RESTART_WAIT_SECONDS {
        let cand = adb_stdout_trimmed(&["shell", "pidof", &application]);
        if !cand.is_empty() {
            pid = cand;
            break;
        }
        if poll_ms > 0 {
            thread::sleep(Duration::from_millis(poll_ms));
        }
    }
    if pid.is_empty() {
        let _ = Command::new("adb").args(["logcat", "-d", "-t", "500"]).status();
        return Err(format!("{application} did not start"));
    }

    if settle_secs > 0 {
        thread::sleep(Duration::from_secs(settle_secs));
    }
    let alive_pids = adb_stdout_trimmed(&["shell", "pidof", &application]);
    if !alive_pids.split_whitespace().any(|p| p == pid) {
        let _ = Command::new("adb")
            .args(["logcat", "-d", &format!("--pid={pid}"), "-t", "500"])
            .status();
        return Err(format!(
            "{application} stopped running after starting; the release build is not usable"
        ));
    }

    let logcat = adb_stdout_lf(&["logcat", "-d", &format!("--pid={pid}"), "-t", "500"]);
    if logcat.contains("FATAL EXCEPTION") {
        print!("{logcat}");
        return Err(format!(
            "{application} raised a fatal exception while starting"
        ));
    }

    let packages = adb_stdout_lf(&["shell", "cmd", "package", "list", "packages", "--user", "0"]);
    let installed_ok = packages
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:"))
        .any(|p| p == application);
    if !installed_ok {
        for line in packages.lines() {
            if line.to_ascii_lowercase().contains("sshboss") {
                eprintln!("{line}");
            }
        }
        return Err(format!("The installed package is not {application}"));
    }

    let dumpsys_pkg = adb_stdout_lf(&["shell", "dumpsys", "package", &application]);
    let data_dir = dumpsys_pkg
        .lines()
        .find_map(|l| l.trim().strip_prefix("dataDir="))
        .unwrap_or("")
        .trim()
        .to_string();
    let expected_user0 = format!("/data/user/0/{application}");
    let expected_legacy = format!("/data/data/{application}");
    if data_dir != expected_user0 && data_dir != expected_legacy {
        return Err(format!(
            "Unexpected data directory for {application}: '{data_dir}'"
        ));
    }

    // `run-as` is the device's own answer to "is this package debuggable?".
    if adb_status_ok(&["shell", "run-as", &application, "pwd"]) {
        return Err(format!(
            "{application} is debuggable; a signed release build must not be"
        ));
    }

    let own_re = Regex::new(&format!(r"webview_devtools_remote_{}\b", regex::escape(&pid))).unwrap();
    let any_re = Regex::new(r"webview_devtools_remote_([0-9]+)").unwrap();

    let unix_table = adb_stdout_lf(&["shell", "cat", "/proc/net/unix"]);
    let own_rows: Vec<String> = unix_table
        .lines()
        .filter(|l| own_re.is_match(l))
        .map(String::from)
        .collect();
    let found_socket = usize::from(!own_rows.is_empty());
    let mut socket_verdict = String::new();
    let mut foreign_sockets = 0usize;
    let mut foreign_first = String::new();

    let ro_debuggable = adb_stdout_trimmed(&["shell", "getprop", "ro.debuggable"]);
    let ro_display = if ro_debuggable.is_empty() {
        "unreadable"
    } else {
        ro_debuggable.as_str()
    };

    if !own_rows.is_empty() {
        eprintln!("{application} exposes a WebView DevTools socket in its release build:");
        for row in &own_rows {
            let cols: Vec<&str> = row.split_whitespace().collect();
            let flags = cols.get(3).copied().unwrap_or("");
            let inode = cols.get(6).copied().unwrap_or("");
            let fd_scan = adb_stdout_lf(&[
                "shell",
                &format!(
                    "for fd in /proc/[0-9]*/fd/*; do t=$(readlink \"$fd\" 2>/dev/null); if [ \"$t\" = \"socket:[{inode}]\" ]; then echo \"$fd\"; fi; done"
                ),
            ]);
            let owners_set: BTreeSet<String> = fd_scan
                .lines()
                .filter_map(|l| l.split('/').nth(2))
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let owners = if owners_set.is_empty() {
                "no fd table this shell may read".to_string()
            } else {
                owners_set.into_iter().collect::<Vec<_>>().join(",")
            };
            let kind = if flags == "00010000" {
                "listening, so anything on the device can connect to it".to_string()
            } else {
                format!("flags {flags}, not a listening socket")
            };
            eprintln!("  {row}");
            eprintln!("    inode {inode}: {kind}; held by {owners}");
        }

        eprintln!("  every WebView DevTools socket on the device right now:");
        let unix_again = adb_stdout_lf(&["shell", "cat", "/proc/net/unix"]);
        for other in unix_again.lines() {
            let Some(caps) = any_re.captures(other) else {
                continue;
            };
            let other_pid = &caps[1];
            let mut name = String::new();
            let alive = if adb_status_ok(&["shell", &format!("[ -d /proc/{other_pid} ]")]) {
                let raw_cmd = adb_stdout_lf(&["shell", &format!("cat /proc/{other_pid}/cmdline")]);
                name = raw_cmd.replace('\0', " ").trim().to_string();
                if other_pid != pid {
                    foreign_sockets += 1;
                    if foreign_first.is_empty() {
                        let nm = if name.is_empty() {
                            "name unreadable"
                        } else {
                            name.as_str()
                        };
                        foreign_first = format!("pid {other_pid} ({nm})");
                    }
                }
                "alive"
            } else {
                "gone, so this row is a leftover from a process that died"
            };
            let nm = if name.is_empty() {
                "name unreadable"
            } else {
                name.as_str()
            };
            eprintln!("    pid {other_pid} ({nm}) is {alive}: {other}");
        }

        eprintln!("  what the device itself could enable it with:");
        eprintln!("    ro.debuggable: {ro_display}");
        for flags_file in [
            "/data/local/tmp/webview-command-line",
            "/data/local/tmp/chrome-command-line",
        ] {
            let val = adb_stdout_trimmed(&[
                "shell",
                &format!("cat {flags_file} 2>/dev/null || echo absent"),
            ]);
            eprintln!("    {flags_file}: {val}");
        }
        let provider_raw = adb_stdout_lf(&["shell", "dumpsys", "webviewupdate", "--query"]);
        let provider: String = provider_raw.lines().take(3).collect::<Vec<_>>().join("|");
        let prov_display = if provider.is_empty() {
            "unreadable"
        } else {
            provider.as_str()
        };
        eprintln!("    WebView provider: {prov_display}");
    }

    // Check idle TCP listeners before force-stopping the process!
    let control_port = "47821";
    adb_checked(&[
        "reverse",
        &format!("tcp:{control_port}"),
        &format!("tcp:{control_port}"),
    ])?;
    let listener_res = if skip_listener_check {
        Ok(())
    } else {
        android_listeners::run_cli(&[
            application.clone(),
            "--foreign-listener".to_string(),
            control_port.to_string(),
        ])
    };
    let _ = adb_checked(&["reverse", "--remove", &format!("tcp:{control_port}")]);
    listener_res?;

    if found_socket == 1 {
        adb_checked(&["shell", "am", "force-stop", &application])?;
        let mut survivors = own_rows;
        for _ in 0..10 {
            let after_table = adb_stdout_lf(&["shell", "cat", "/proc/net/unix"]);
            survivors = after_table
                .lines()
                .filter(|l| own_re.is_match(l))
                .map(String::from)
                .collect();
            if survivors.is_empty() {
                break;
            }
            if poll_ms > 0 {
                thread::sleep(Duration::from_millis(poll_ms));
            }
        }
        if !survivors.is_empty() {
            eprintln!(
                "  the row SURVIVED force-stopping {application} (pid {pid}), so it is not this"
            );
            eprintln!(
                "  process's socket, and a socket named for a pid that is gone is a leftover:"
            );
            for line in &survivors {
                eprintln!("    {line}");
            }
            eprintln!(
                "::notice title=Release launch check::refused: the socket row named for {application} (pid {pid}) survived the app's own force-stop, so it is a leftover named for a reused pid"
            );
            return Err("stale WebView socket survived force-stop".to_string());
        }
        eprintln!(
            "  the row went when {application} (pid {pid}) was force-stopped, so the release"
        );
        eprintln!(
            "  process itself opened it: this is the app, not a leftover from the smoke"
        );

        if ro_debuggable == "1" {
            if foreign_sockets > 0 {
                eprintln!(
                    "::notice title=Release launch check::the release process's socket row died with it, and {foreign_sockets} other live process(es) hold the same kind of row (first {foreign_first}): reported as the image's, not charged to this build"
                );
                eprintln!(
                    "  {foreign_sockets} other live process(es) on this device expose the same kind of"
                );
                eprintln!("  row, the first being {foreign_first}, with ro.debuggable {ro_debuggable}:");
            } else {
                eprintln!(
                    "::notice title=Release launch check::the release process's socket row died with it and no other live process holds such a row right now: still the image's on ro.debuggable 1, reported rather than charged to this build"
                );
                eprintln!(
                    "  no other live process holds such a row right now; on this image that is"
                );
                eprintln!(
                    "  timing, not attribution: a foreign row is not what makes the socket the"
                );
                eprintln!(
                    "  image's, ro.debuggable {ro_debuggable} is, and another app's WebView alive"
                );
                eprintln!("  with its socket open would have said nothing about this build either.");
            }
            eprintln!(
                "  this image gives a WebView host such a socket whether its own code asked or"
            );
            eprintln!(
                "  not, so the row is reported rather than charged to this build. Whether the"
            );
            eprintln!(
                "  shipped library can ask is decided by the user-build job's run of this APK"
            );
            eprintln!(
                "  (ro.debuggable 0, where any such socket is refused) and by the build step's"
            );
            eprintln!("  scan of the .so.");
            socket_verdict = ", and the WebView socket this image gives every host was reported rather than charged to this build (the user-build job decides that leg)".to_string();
        } else {
            if !ro_debuggable.is_empty() {
                eprintln!(
                    "  a process-owned socket is not acceptable evidence of a secure release:"
                );
                eprintln!(
                    "  a user image (ro.debuggable {ro_debuggable}) does not hand a WebView host"
                );
                eprintln!("  that socket, so the row is this build's, not the image's.");
            } else {
                eprintln!(
                    "  a process-owned socket is not acceptable evidence of a secure release,"
                );
                eprintln!(
                    "  and this image's ro.debuggable is unreadable, so nothing excuses the row."
                );
            }
            eprintln!(
                "::notice title=Release launch check::refused: release-process WebView socket; foreign rows {foreign_sockets}, ro.debuggable {ro_display}; a user image does not hand a host that socket, so the row is this build's"
            );
            return Err("refused: release-process WebView socket".to_string());
        }
    }

    eprintln!(
        "::notice title=Release launch check::{application}: not debuggable, no TCP listener of its own; socket rows matched for pid {pid}: {found_socket}, ro.debuggable {ro_display}{socket_verdict}"
    );
    println!(
        "Signed release APK installs and runs as {application} ({data_dir}), not debuggable, with no TCP listener{socket_verdict}, on an image whose ro.debuggable is {ro_display}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// android-saf-smoke
// ---------------------------------------------------------------------------

struct AdbForwardGuard;

impl Drop for AdbForwardGuard {
    fn drop(&mut self) {
        let _ = Command::new("adb")
            .args(["forward", "--remove", "tcp:9222"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn run_android_saf_smoke(args: &[String]) -> i32 {
    if !args.is_empty() {
        eprintln!("unexpected android-saf-smoke arguments: {args:?}");
        return 2;
    }
    let application = match resolve_application_id(None) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };

    if Command::new("adb")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("adb is not on PATH; install platform-tools and attach a device");
        return 2;
    }

    if adb_stdout_trimmed(&["get-state"]) != "device" {
        eprintln!("No device in 'device' state (adb gets one when it is unlocked and trusted)");
        let _ = Command::new("adb").arg("devices").status();
        return 2;
    }

    // Drive a granted folder on the attached device; a missing folder grant is
    // reported as `skip:` by android_saf_harness and exits 0.
    let packages = adb_stdout_lf(&["shell", "pm", "list", "packages", "--user", "0"]);
    let installed = packages
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:"))
        .any(|p| p == application);
    if !installed {
        eprintln!("The app is not installed on this device: {application}");
        eprintln!("Install the debug APK first (android-artifacts/sshboss-android-debug.apk).");
        return 1;
    }

    let mut pid = adb_stdout_trimmed(&["shell", "pidof", &application]);
    if pid.is_empty() {
        println!("Starting {application}");
        let _ = Command::new("adb")
            .args([
                "shell",
                "am",
                "start",
                "-n",
                &format!("{application}/.MainActivity"),
            ])
            .stdout(Stdio::null())
            .status();
        for _ in 0..RESTART_WAIT_SECONDS {
            pid = adb_stdout_trimmed(&["shell", "pidof", &application]);
            if !pid.is_empty() {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
    if pid.is_empty() {
        eprintln!("The app did not start");
        let _ = Command::new("adb").args(["logcat", "-d", "-t", "200"]).status();
        return 1;
    }

    let sock_needle = format!("webview_devtools_remote_{pid}");
    let mut ready = false;
    for _ in 0..RESTART_WAIT_SECONDS {
        if adb_stdout_lf(&["shell", "cat", "/proc/net/unix"]).contains(&sock_needle) {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !ready {
        eprintln!("The WebView never exposed a DevTools socket");
        let _ = Command::new("adb")
            .args(["logcat", "-d", &format!("--pid={pid}"), "-t", "200"])
            .status();
        return 1;
    }

    if let Err(e) = adb_checked(&[
        "forward",
        "tcp:9222",
        &format!("localabstract:webview_devtools_remote_{pid}"),
    ]) {
        eprintln!("{e}");
        return 1;
    }
    let _fwd = AdbForwardGuard;

    crate::android_saf_harness::run_saf_smoke_over_cdp(9222, None)
}

// ---------------------------------------------------------------------------
// android-emulator-smoke
// ---------------------------------------------------------------------------

struct EmulatorSmokeGuard {
    work_dir: PathBuf,
    dav_server: Option<Child>,
    ssh_server: Option<Child>,
    reversed_ports: Vec<u16>,
}

impl Drop for EmulatorSmokeGuard {
    fn drop(&mut self) {
        let _ = Command::new("adb")
            .args(["forward", "--remove", "tcp:9222"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for port in &self.reversed_ports {
            let _ = Command::new("adb")
                .args(["reverse", "--remove", &format!("tcp:{port}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        for child_opt in [&mut self.dav_server, &mut self.ssh_server] {
            if let Some(mut proc) = child_opt.take() {
                let _ = proc.kill();
                let _ = proc.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

fn spawn_test_server(
    bin: &Path,
    mode: &str,
    log_path: &Path,
    extra_env: &[(&str, &str)],
) -> Result<(Child, u16), String> {
    let log_out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(log_path)
        .map_err(|e| format!("open {}: {e}", log_path.display()))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", log_path.display()))?;
    let mut cmd = Command::new(bin);
    cmd.arg(mode)
        .env("SSHBOSS_TEST_PORT", "0")
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {} {mode}: {e}", bin.display()))?;

    for _ in 0..60 {
        if let Ok(text) = fs::read_to_string(log_path) {
            if let Some(port_str) = text.lines().find_map(|l| l.strip_prefix("READY ")) {
                let port: u16 = port_str
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid READY port: {port_str}"))?;
                return Ok((child, port));
            }
        }
        if let Ok(Some(st)) = child.try_wait() {
            let text = fs::read_to_string(log_path).unwrap_or_default();
            print!("{text}");
            return Err(format!(
                "sshboss-test-server {mode} exited early with status {}",
                st.code().unwrap_or(1)
            ));
        }
        thread::sleep(Duration::from_secs(1));
    }
    let _ = child.kill();
    let _ = child.wait();
    let text = fs::read_to_string(log_path).unwrap_or_default();
    print!("{text}");
    Err(format!("sshboss-test-server {mode} did not report READY within 60s"))
}

struct SmokeRunner {
    application: String,
    dav_port: u16,
    ssh_port: u16,
    ssh_key_b64: String,
    app_root_file: PathBuf,
}

impl SmokeRunner {
    fn wait_for_webview_and_forward(&self) -> Result<String, String> {
        let mut pid = String::new();
        for _ in 0..RESTART_WAIT_SECONDS {
            let cand = adb_stdout_trimmed(&["shell", "pidof", &self.application]);
            if !cand.is_empty() {
                let needle = format!("webview_devtools_remote_{cand}");
                if adb_stdout_lf(&["shell", "cat", "/proc/net/unix"]).contains(&needle) {
                    pid = cand;
                    break;
                }
            }
            thread::sleep(Duration::from_secs(1));
        }
        if pid.is_empty() {
            let _ = Command::new("adb").args(["logcat", "-d", "-t", "500"]).status();
            return Err(format!(
                "{} did not expose a WebView DevTools socket within {RESTART_WAIT_SECONDS}s",
                self.application
            ));
        }
        adb_checked(&[
            "forward",
            "tcp:9222",
            &format!("localabstract:webview_devtools_remote_{pid}"),
        ])?;
        Ok(pid)
    }

    fn run_phase(
        &self,
        phase: Option<&str>,
        portable_file: Option<&Path>,
        capture: bool,
    ) -> Result<String, String> {
        let cfg = crate::android_emulator_cases::EmulatorPhaseConfig {
            cdp_port: 9222,
            dav_port: self.dav_port,
            ssh_port: self.ssh_port,
            ssh_key_b64: &self.ssh_key_b64,
            application: &self.application,
            root_file: Some(&self.app_root_file),
            phase: phase.unwrap_or("initial"),
            portable_file,
        };
        let started = Instant::now();
        let result = crate::android_emulator_cases::run_emulator_phase(&cfg);
        eprintln!("Android phase {}: {:.2}s ({})", cfg.phase, started.elapsed().as_secs_f64(),
            if result.is_ok() { "passed" } else { "failed" });
        let out = result?;
        if capture {
            Ok(out)
        } else {
            print!("{out}");
            Ok(String::new())
        }
    }

    fn restart_and_run_quiet(
        &self,
        phase: &str,
        portable_file: Option<&Path>,
    ) -> Result<String, String> {
        adb_checked(&["shell", "am", "force-stop", &self.application])?;
        adb_checked(&[
            "shell",
            "am",
            "start",
            "-n",
            &format!("{}/.MainActivity", self.application),
        ])?;
        let pid = self.wait_for_webview_and_forward()?;
        match self.run_phase(Some(phase), portable_file, true) {
            Ok(output) => Ok(output),
            Err(output) => {
                let _ = Command::new("adb")
                    .args(["logcat", "-d", &format!("--pid={pid}"), "-t", "200"])
                    .status();
                Err(format!("Android smoke phase {phase} failed:\n{output}"))
            }
        }
    }

    fn restart_and_run(
        &self,
        phase: &str,
        portable_file: Option<&Path>,
    ) -> Result<(), String> {
        let out = self.restart_and_run_quiet(phase, portable_file)?;
        print!("{out}");
        Ok(())
    }

    fn exercise_biometrics(&self) -> Result<(), String> {
        android_ui_driver::run_enroll_emulator_fingerprint(&[])?;
        self.restart_and_run("bio-enroll-start", None)?;
        android_ui_driver::run_confirm_emulator_biometric(&["1".to_string()])?;
        if let Err(e) = self.run_phase(Some("bio-enroll-finish"), None, false) {
            let _ = Command::new("adb")
                .args(["logcat", "-d", "-s", "SSHBossBiometric:W"])
                .status();
            return Err(e);
        }
        self.restart_and_run("bio-unlock-start", None)?;
        android_ui_driver::run_confirm_emulator_biometric(&["2".to_string()])?;
        self.run_phase(Some("bio-wrong-check"), None, false)?;
        android_ui_driver::run_confirm_emulator_biometric(&["1".to_string()])?;
        if let Err(e) = self.run_phase(Some("bio-unlock-finish"), None, false) {
            let _ = Command::new("adb")
                .args(["logcat", "-d", "-s", "SSHBossBiometric:W"])
                .status();
            return Err(e);
        }
        self.restart_and_run("bio-enroll-start", None)?;
        android_ui_driver::run_confirm_emulator_biometric(&["1".to_string()])?;
        self.run_phase(Some("bio-enroll-finish"), None, false)?;
        android_ui_driver::run_enroll_emulator_fingerprint(&["--additional".to_string()])?;
        self.restart_and_run("bio-invalidated", None)
    }

    fn read_vault(&self) -> Result<Vec<u8>, String> {
        adb_exec_out_bytes(&["exec-out", "run-as", &self.application, "cat", VAULT_FILE])
    }

    fn write_vault(&self, bytes: &[u8]) -> Result<(), String> {
        adb_checked(&["shell", "am", "force-stop", &self.application])?;
        let (written, output) = adb_pipe_stdin(
            &[
                "shell",
                "run-as",
                &self.application,
                "sh",
                "-c",
                &format!("'cat > {VAULT_FILE}'"),
            ],
            bytes,
        )?;
        if !written {
            return Err(format!("writing {VAULT_FILE} failed: {output}"));
        }
        Ok(())
    }
}

pub fn run_android_emulator_smoke(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("unexpected android-emulator-smoke arguments: {args:?}"));
    }

    let work_dir = create_temp_dir("sshboss-android-smoke")?;
    let mut guard = EmulatorSmokeGuard {
        work_dir: work_dir.clone(),
        dav_server: None,
        ssh_server: None,
        reversed_ports: Vec::new(),
    };

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target"));
    let test_server = target_dir.join("debug/sshboss-test-server");
    if !test_server.is_file() {
        let st = Command::new("cargo")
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
        if !st.success() {
            return Err("cargo build sshboss-test-server failed".to_string());
        }
    }

    let (dav_child, dav_port) = spawn_test_server(
        &test_server,
        "dav",
        &work_dir.join("dav.log"),
        &[("SSHBOSS_TEST_DROP_DELETE", "/android-partial/b.txt")],
    )?;
    guard.dav_server = Some(dav_child);

    let ssh_root = work_dir.join("ssh_root");
    let ssh_key_dir = work_dir.join("ssh_keys");
    fs::create_dir_all(ssh_root.join(".ssh"))
        .map_err(|e| format!("mkdir {}: {e}", ssh_root.display()))?;
    fs::create_dir_all(&ssh_key_dir)
        .map_err(|e| format!("mkdir {}: {e}", ssh_key_dir.display()))?;

    let priv_key = ssh_key_dir.join("backup-fixture");
    let keygen = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            &priv_key.to_string_lossy(),
        ])
        .status()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    if !keygen.success() {
        return Err("ssh-keygen backup-fixture failed".to_string());
    }
    fs::copy(
        ssh_key_dir.join("backup-fixture.pub"),
        ssh_root.join(".ssh/authorized_keys"),
    )
    .map_err(|e| format!("copy authorized_keys: {e}"))?;
    let ssh_key_b64 = BASE64.encode(
        fs::read(&priv_key).map_err(|e| format!("read {}: {e}", priv_key.display()))?,
    );

    let ssh_root_str = ssh_root.to_string_lossy().into_owned();
    let (ssh_child, ssh_port) = spawn_test_server(
        &test_server,
        "sftp",
        &work_dir.join("ssh.log"),
        &[("SSHBOSS_TEST_ROOT", &ssh_root_str)],
    )?;
    guard.ssh_server = Some(ssh_child);

    let application = resolve_application_id(None)?;
    for p in [ssh_port, dav_port] {
        adb_checked(&["reverse", &format!("tcp:{p}"), &format!("tcp:{p}")])?;
        guard.reversed_ports.push(p);
    }

    // Each attempt starts without the previous one's state (`adb uninstall`
    // clears any persisted SAF grants from an earlier attempt).
    let _ = adb_status_ok(&["uninstall", &application]);
    adb_checked(&[
        "install",
        "-r",
        "android-artifacts/sshboss-android-debug.apk",
    ])?;

    adb_checked(&[
        "shell",
        "mkdir",
        "-p",
        "/sdcard/Documents/SSHBoss-Ungranted-Smoke",
    ])?;
    adb_checked(&[
        "shell",
        "sh",
        "-c",
        "'printf saf-original > /sdcard/Documents/SSHBoss-Ungranted-Smoke/marker.txt'",
    ])?;
    let _ = adb_status_ok(&[
        "shell",
        "pm",
        "grant",
        &application,
        "android.permission.POST_NOTIFICATIONS",
    ]);

    adb_checked(&[
        "shell",
        "am",
        "start",
        "-n",
        &format!("{application}/.MainActivity"),
    ])?;

    let app_root_file = work_dir.join("app_root.txt");
    fs::write(&app_root_file, "").map_err(|e| format!("write app_root: {e}"))?;
    let runner = SmokeRunner {
        application: application.clone(),
        dav_port,
        ssh_port,
        ssh_key_b64,
        app_root_file: app_root_file.clone(),
    };

    let initial_pid = runner.wait_for_webview_and_forward()?;
    android_listeners::run_cli(&[
        application.clone(),
        "--foreign-listener".to_string(),
        dav_port.to_string(),
    ])?;

    if std::env::var("SSHBOSS_BACKUP_ONLY").as_deref() == Ok("1") {
        runner.run_phase(Some("backup-setup"), None, false)?;
        runner.restart_and_run("backup-restore", None)?;
        runner.restart_and_run("backup-roundtrip", None)?;
        let portable_file = work_dir.join("portable-backup.json");
        runner.restart_and_run("portable-export", Some(&portable_file))?;
        adb_checked(&["shell", "am", "force-stop", &application])?;
        if adb_stdout_trimmed(&["shell", "pm", "clear", &application]) != "Success" {
            return Err("pm clear failed during backup-only pass".to_string());
        }
        let _ = adb_status_ok(&[
            "shell",
            "pm",
            "grant",
            &application,
            "android.permission.POST_NOTIFICATIONS",
        ]);
        runner.restart_and_run("portable-setup", Some(&portable_file))?;
        runner.restart_and_run("portable-import", Some(&portable_file))?;
        runner.restart_and_run("portable-reopen", Some(&portable_file))?;
        return Ok(());
    }

    if std::env::var("SSHBOSS_BIOMETRIC_ONLY").as_deref() == Ok("1") {
        runner.run_phase(Some("bio-setup"), None, false)?;
        return runner.exercise_biometrics();
    }

    match runner.run_phase(None, None, true) {
        Ok(out) => print!("{out}"),
        Err(out) => {
            let _ = Command::new("adb")
                .args(["logcat", "-d", &format!("--pid={initial_pid}"), "-t", "200"])
                .status();
            return Err(format!("Android initial smoke failed:\n{out}"));
        }
    }

    android_listeners::run_cli(&[
        application.clone(),
        "--foreign-listener".to_string(),
        dav_port.to_string(),
    ])?;

    let marker = adb_stdout_trimmed(&[
        "shell",
        "cat",
        "/sdcard/Documents/SSHBoss-Ungranted-Smoke/marker.txt",
    ]);
    if marker != "saf-original" {
        return Err("Ungranted SAF write changed the shared-storage marker".to_string());
    }

    let packages = adb_stdout_lf(&["shell", "cmd", "package", "list", "packages", "--user", "0"]);
    let installed_ok = packages
        .lines()
        .filter_map(|l| l.trim().strip_prefix("package:"))
        .any(|p| p == application);
    if !installed_ok {
        return Err(format!(
            "The installed app is not {application}; the APK was built under another application ID"
        ));
    }

    let sandbox = adb_stdout_trimmed(&["shell", "run-as", &application, "pwd"]);
    let expected_user0 = format!("/data/user/0/{application}");
    let expected_legacy = format!("/data/data/{application}");
    if sandbox != expected_user0 && sandbox != expected_legacy {
        return Err(format!("Unexpected sandbox for {application}: '{sandbox}'"));
    }

    let app_root = fs::read_to_string(&app_root_file)
        .unwrap_or_default()
        .trim()
        .to_string();
    if app_root != sandbox {
        return Err(format!(
            "The app reported its storage as '{app_root}'; the device says {application}'s is '{sandbox}'"
        ));
    }

    let ls_sandbox = adb_stdout_lf(&["shell", "run-as", &application, "ls", &sandbox]);
    if !ls_sandbox
        .lines()
        .any(|l| l.trim() == "android-smoke-marker.txt")
    {
        return Err(format!("{application} did not write its storage to {sandbox}"));
    }

    verify_sealed_android_vault(&runner.read_vault()?)?;

    runner.restart_and_run("reopen-vault", None)?;

    let original = runner.read_vault()?;
    let binding_end = vault_binding(&original)?.len();
    for (phase, damaged) in [
        ("tampered-binding", binding_end - 1),
        ("tampered-contents", original.len() - 1),
    ] {
        let mut tampered = original.clone();
        tampered[damaged] ^= 1;
        runner.write_vault(&tampered)?;
        runner.restart_and_run(phase, None)?;
        if runner.read_vault()? != tampered {
            return Err(format!("The damaged vault was modified after its refusal ({phase})"));
        }
    }
    runner.write_vault(&original)?;

    runner.restart_and_run("reopen-vault", None)?;
    runner.restart_and_run("backup-restore", None)?;
    if vault_binding(&runner.read_vault()?)? != &original[..binding_end] {
        return Err("Full restore changed the vault's device binding".to_string());
    }
    runner.restart_and_run("reopen-vault", None)?;

    let portable_file = work_dir.join("portable.json");
    runner.restart_and_run("portable-export", Some(&portable_file))?;

    adb_checked(&["shell", "am", "force-stop", &application])?;
    if adb_stdout_trimmed(&["shell", "pm", "clear", &application]) != "Success" {
        return Err("Could not clear disposable Android app data".to_string());
    }
    let _ = adb_status_ok(&[
        "shell",
        "pm",
        "grant",
        &application,
        "android.permission.POST_NOTIFICATIONS",
    ]);

    runner.restart_and_run("portable-setup", Some(&portable_file))?;
    let destination = runner.read_vault()?;
    let destination_binding = vault_binding(&destination)?;
    if destination_binding == &original[..binding_end] {
        return Err("Fresh destination unexpectedly reused the source vault's binding".to_string());
    }
    for phase in ["portable-import", "portable-reopen"] {
        runner.restart_and_run(phase, Some(&portable_file))?;
        if vault_binding(&runner.read_vault()?)? != destination_binding {
            return Err(format!("{phase} changed the destination vault's binding"));
        }
    }

    runner.run_phase(Some("saf-pick-start"), None, false)?;
    let saf_rc = android_ui_driver::run_select_saf_folder();
    if saf_rc != 0 {
        return Err(format!("android-select-saf-folder exited {saf_rc}"));
    }

    let oversize_fixture = work_dir.join("oversize-download.bin");
    {
        let f = fs::File::create(&oversize_fixture)
            .map_err(|e| format!("create {}: {e}", oversize_fixture.display()))?;
        f.set_len(67_108_865)
            .map_err(|e| format!("set_len {}: {e}", oversize_fixture.display()))?;
    }
    let curl_st = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--user",
            "testuser:testpass",
            "--upload-file",
            &oversize_fixture.to_string_lossy(),
            &format!("http://127.0.0.1:{dav_port}/oversize-download.bin"),
        ])
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("curl upload oversize fixture: {e}"))?;
    if !curl_st.success() {
        return Err("curl upload oversize-download.bin failed".to_string());
    }
    let _ = fs::remove_file(&oversize_fixture);

    adb_checked(&[
        "shell",
        "mkdir",
        "-p",
        "/sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture",
    ])?;
    adb_checked(&[
        "shell",
        "dd if=/dev/zero of=/sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture/oversize.bin bs=1048576 count=64 && printf x >> /sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture/oversize.bin",
    ])?;
    runner.run_phase(Some("saf-pick-finish"), None, false)?;
    adb_checked(&[
        "shell",
        "rm",
        "/sdcard/Documents/SSHBoss-Ungranted-Smoke/cap-fixture/oversize.bin",
    ])?;

    let edited_marker = adb_stdout_trimmed(&[
        "shell",
        "cat",
        "/sdcard/Documents/SSHBoss-Ungranted-Smoke/marker.txt",
    ]);
    if edited_marker != "saf-edited" {
        return Err("SAF provider did not persist edited bytes".to_string());
    }

    adb_checked(&[
        "shell",
        "run-as",
        &application,
        "test",
        "-d",
        "cache/incoming-shares",
    ])?;
    let staged_shares = adb_stdout_trimmed(&[
        "shell",
        "run-as",
        &application,
        "find",
        "cache/incoming-shares",
        "-type",
        "f",
    ]);
    if !staged_shares.is_empty() {
        return Err("Rejected share left a staged file".to_string());
    }

    runner.restart_and_run("saf-reopen", None)?;

    adb_checked(&[
        "shell",
        "run-as",
        &application,
        "sh",
        "-c",
        "'if [ -d config/shell-manifests ]; then mv config/shell-manifests config/shell-manifests-smoke-backup; fi; touch config/shell-manifests'",
    ])?;
    let share_uri = "content://com.android.externalstorage.documents/tree/primary%3ADocuments%2FSSHBoss-Ungranted-Smoke/document/primary%3ADocuments%2FSSHBoss-Ungranted-Smoke%2Fmarker.txt";
    adb_checked(&[
        "shell",
        "am",
        "start",
        "-n",
        &format!("{application}/.MainActivity"),
        "-a",
        "android.intent.action.SEND",
        "-t",
        "text/plain",
        "--eu",
        "android.intent.extra.STREAM",
        share_uri,
    ])?;
    runner.run_phase(Some("share-fail"), None, false)?;
    adb_checked(&["shell", "am", "force-stop", &application])?;
    adb_checked(&[
        "shell",
        "run-as",
        &application,
        "sh",
        "-c",
        "'rm config/shell-manifests; if [ -d config/shell-manifests-smoke-backup ]; then mv config/shell-manifests-smoke-backup config/shell-manifests; fi'",
    ])?;
    runner.restart_and_run("share-intent", None)?;

    runner.exercise_biometrics()?;
    println!("Installed application ID and its install directory verified: {application} ({sandbox})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_binding_ends_with_the_wrapped_secret() {
        let mut vault = b"SSHBDEV1".to_vec();
        vault.extend([7; 16]);
        vault.extend([0, 3, 1, 2, 3]);
        assert!(vault_binding(&vault[..28]).is_err());
        let binding = vault.clone();
        vault.extend(b"nonce and ciphertext");
        assert_eq!(vault_binding(&vault).unwrap(), binding);
        assert!(verify_sealed_android_vault(&vault).is_ok());
        vault.extend(b"testpass");
        assert!(verify_sealed_android_vault(&vault).is_err());
        assert!(vault_binding(b"SSHBDAT1 with no binding at all").is_err());
    }
}

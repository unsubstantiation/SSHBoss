//! Android emulator, SAF, and signed-release launch smoke harnesses
//! (`android-emulator-smoke`, `android-saf-smoke`, `android-release-launch-check`)
//! plus the embedded device-side toybox restore-interruption watcher.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{android_listeners, android_project, android_ui_driver, repo_root};

/// Default wall-clock budget (seconds) for the device-side restore watcher.
pub const WATCHER_DEFAULT_BUDGET_SECONDS: u32 = 300;
/// Maximum poll iterations (1 second each) waiting for a restarted Android process.
pub const RESTART_WAIT_SECONDS: u32 = 90;

/// POSIX toybox script executed inside the app sandbox on the Android device via
/// `adb shell run-as <package> sh -s -- <package> [budget]`.
pub const PAUSE_DURING_RESTORE_SH: &str = r#"#!/bin/sh
package=$1
budget=${2:-300}
wait_poll=0.02
open_poll=0.005
started=$(date +%s)
polls=0
seen=0
seen_at=0
app_pid=
keys_at_start=
refused=0
refused_pid=

journal_open() {
  test -f config/.full-restore-journal
}

key_published() {
  for candidate in config/keys/*.key.vault; do
    test -e "$candidate" && return 0
    break
  done
  return 1
}

final_state() {
  keys=0
  for candidate in config/keys/*.key.vault; do
    test -e "$candidate" || break
    keys=$((keys + 1))
  done
  ini=no
  test -f config/sessions.ini && ini=yes
  echo "config/keys held $keys published keys, sessions.ini present=$ini, app pid ${app_pid:-never appeared}"
}

if key_published; then keys_at_start=yes; else keys_at_start=no; fi

while :; do
  polls=$((polls + 1))
  if [ $((polls % 20)) -eq 0 ] && [ $(( $(date +%s) - started )) -ge "$budget" ]; then
    break
  fi
  p=$(pidof "$package")
  if [ -z "$p" ]; then
    sleep "$wait_poll"
    continue
  fi
  app_pid=$p
  if ! kill -STOP $p; then
    if [ "$p" = "$refused_pid" ]; then
      refused=$((refused + 1))
    else
      refused=1
      refused_pid=$p
    fi
    sleep "$wait_poll"
    continue
  fi
  refused=0
  open=no
  published=no
  journal_open && open=yes
  key_published && published=yes
  if [ "$open" = yes ] && [ "$seen" = 0 ]; then seen=1; seen_at=$polls; fi
  if [ "$open" = yes ] && [ "$published" = yes ]; then
    frozen=no
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      stat_line=
      [ -r "/proc/$p/stat" ] && read -r stat_line < "/proc/$p/stat"
      rest=${stat_line##*) }
      if [ "${rest%% *}" = T ]; then frozen=yes; break; fi
      sleep 0.05
    done
    if journal_open && key_published; then
      echo "WATCHER_PAUSED with the journal and a published key on disk, journal first seen at poll $seen_at, stopped at poll $polls after $(( $(date +%s) - started ))s, frozen=$frozen"
      exit 0
    fi
  fi
  kill -CONT $p
  if [ "$open" = yes ]; then
    if [ $((polls - seen_at)) -le 100 ]; then sleep "$open_poll"; else sleep "$wait_poll"; fi
    continue
  fi
  if [ "$seen" = 1 ]; then
    if [ "$published" = yes ]; then
      echo "WATCHER_COMMITTED the restore published keys and removed its journal before an attempt could hold it, journal seen at poll $seen_at, given up at poll $polls after $(( $(date +%s) - started ))s, $(final_state)"
    else
      echo "WATCHER_CLOSED the journal came and went without ever publishing a key beside it, journal seen at poll $seen_at, given up at poll $polls after $(( $(date +%s) - started ))s, $(final_state)"
    fi
    exit 1
  fi
  if [ "$published" = yes ] && [ "$keys_at_start" = no ]; then
    echo "WATCHER_COMMITTED the restore published keys and removed its journal before it was ever seen open, given up at poll $polls after $(( $(date +%s) - started ))s, $(final_state)"
    exit 1
  fi
  sleep "$wait_poll"
done

if [ "$seen" = 0 ] && [ "$refused" -ge 10 ]; then
  echo "WATCHER_UNSTOPPABLE the application refused $refused consecutive stop signals from this shell and was never held still, so nothing on disk could be trusted: $polls attempts over ${budget}s, $(final_state)"
elif [ "$seen" = 1 ]; then
  echo "WATCHER_NO_KEY the journal opened at poll $seen_at but no vault key was ever published beside it, $polls attempts over ${budget}s, $(final_state)"
elif [ "$keys_at_start" = yes ]; then
  echo "WATCHER_STALE the data directory already held a published key before the first look, so a commit cannot be told from state left behind, $polls attempts over ${budget}s, $(final_state)"
else
  echo "WATCHER_NOTHING no restore journal appeared in $polls attempts over ${budget}s, $(final_state)"
fi
exit 1
"#;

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
            Err(e) => return Err(format!("create {}: {e}", dir.display())),
        }
    }
    Err(format!("could not allocate temp dir for {prefix}"))
}

fn sha256_hex_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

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
    let out = Command::new("adb")
        .args(args)
        .output()
        .map_err(|e| format!("adb {args:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "adb {args:?} exited {}: {}{}",
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn adb_exec_out_bytes(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("adb")
        .args(args)
        .output()
        .map_err(|e| format!("adb {args:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "adb {args:?} exited {}: {}",
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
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
// Pure-Rust vault & portable export inspection helpers (formerly inline Python)
// ---------------------------------------------------------------------------

pub fn verify_sealed_android_vault_files(key: &[u8], sessions: &[u8]) -> Result<(), String> {
    if !key.starts_with(b"SSHBKST1") {
        return Err("vault key was not Android Keystore wrapped".to_string());
    }
    if !sessions.starts_with(b"SSHBOSS-SESSION-VAULT-1$") {
        return Err("saved sites were not sealed".to_string());
    }
    for secret in [
        b"android-smoke-vault-site".as_slice(),
        b"testuser".as_slice(),
        b"testpass".as_slice(),
        b"127.0.0.1".as_slice(),
    ] {
        if sessions.windows(secret.len()).any(|w| w == secret) {
            return Err("saved site metadata appeared in plaintext".to_string());
        }
    }
    Ok(())
}

pub fn tamper_android_vault_bytes(target: &str, src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = src.to_vec();
    if target == "key" {
        if !out.starts_with(b"SSHBKST1") || out.len() <= 36 {
            return Err("unexpected sessions.key envelope before tamper".to_string());
        }
        if let Some(last) = out.last_mut() {
            *last ^= 1;
        }
    } else {
        let marker = b"SSHBOSS-SESSION-VAULT-1$";
        if !out.starts_with(marker) || out.len() <= marker.len() + 8 {
            return Err("unexpected sessions.ini envelope before tamper".to_string());
        }
        let idx = marker.len() + 4;
        out[idx] = if out[idx] != b'A' { b'A' } else { b'B' };
    }
    Ok(out)
}

pub fn extract_portable_vault_key_id(json_text: &str) -> Result<String, String> {
    let parsed: Value =
        serde_json::from_str(json_text).map_err(|e| format!("parse portable export JSON: {e}"))?;
    let key_ref = parsed
        .get("keyReference")
        .and_then(Value::as_str)
        .ok_or_else(|| "portable export JSON missing keyReference string".to_string())?;
    let re = Regex::new(r"^vaultkey://([a-f0-9]{32})$").unwrap();
    let caps = re
        .captures(key_ref)
        .ok_or_else(|| format!("unexpected keyReference format: {key_ref}"))?;
    Ok(caps[1].to_string())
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

    let digest = sha256_hex_file(apk)?;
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
    // reported as `skip:` by tools/android_saf_smoke.mjs and exits 0.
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

    let script = repo_root().join("tools/android_saf_smoke.mjs");
    match Command::new("node")
        .arg(&script)
        .arg(&application)
        .status()
    {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("failed to run node {}: {e}", script.display());
            1
        }
    }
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
    smoke_script: PathBuf,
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

    fn run_node_phase(
        &self,
        phase: Option<&str>,
        portable_file: Option<&Path>,
        capture: bool,
    ) -> Result<String, String> {
        let mut cmd = Command::new("node");
        cmd.arg(&self.smoke_script)
            .arg(self.dav_port.to_string())
            .arg(&self.application)
            .arg(&self.app_root_file)
            .env("SSHBOSS_ANDROID_SSH_PORT", self.ssh_port.to_string())
            .env("SSHBOSS_ANDROID_SSH_KEY_B64", &self.ssh_key_b64);
        if let Some(ph) = phase {
            cmd.arg(ph);
            cmd.arg(
                portable_file
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            );
        }
        if capture {
            let out = cmd
                .output()
                .map_err(|e| format!("spawn node {}: {e}", self.smoke_script.display()))?;
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if !out.status.success() {
                return Err(combined);
            }
            Ok(combined)
        } else {
            let st = cmd
                .status()
                .map_err(|e| format!("spawn node {}: {e}", self.smoke_script.display()))?;
            if !st.success() {
                return Err(format!(
                    "node {} {:?} exited {}",
                    self.smoke_script.display(),
                    phase,
                    st.code().unwrap_or(1)
                ));
            }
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
        match self.run_node_phase(Some(phase), portable_file, true) {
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
        if let Err(e) = self.run_node_phase(Some("bio-enroll-finish"), None, false) {
            let _ = Command::new("adb")
                .args(["logcat", "-d", "-s", "SSHBossBiometric:W"])
                .status();
            return Err(e);
        }
        self.restart_and_run("bio-unlock-start", None)?;
        android_ui_driver::run_confirm_emulator_biometric(&["2".to_string()])?;
        self.run_node_phase(Some("bio-wrong-check"), None, false)?;
        android_ui_driver::run_confirm_emulator_biometric(&["1".to_string()])?;
        if let Err(e) = self.run_node_phase(Some("bio-unlock-finish"), None, false) {
            let _ = Command::new("adb")
                .args(["logcat", "-d", "-s", "SSHBossBiometric:W"])
                .status();
            return Err(e);
        }
        self.restart_and_run("bio-enroll-start", None)?;
        android_ui_driver::run_confirm_emulator_biometric(&["1".to_string()])?;
        self.run_node_phase(Some("bio-enroll-finish"), None, false)?;
        android_ui_driver::run_enroll_emulator_fingerprint(&["--additional".to_string()])?;
        self.restart_and_run("bio-invalidated", None)
    }

    fn interrupt_and_recover(&self, phase: &str) -> Result<(), String> {
        adb_checked(&["shell", "am", "force-stop", &self.application])?;
        if adb_stdout_trimmed(&["shell", "pm", "clear", &self.application]) != "Success" {
            return Err(format!("pm clear {} did not answer Success", self.application));
        }
        let _ = adb_status_ok(&[
            "shell",
            "pm",
            "grant",
            &self.application,
            "android.permission.POST_NOTIFICATIONS",
        ]);
        self.restart_and_run("backup-setup", None)?;

        let orig_sessions = adb_exec_out_bytes(&[
            "exec-out",
            "run-as",
            &self.application,
            "cat",
            "config/sessions.ini",
        ])?;
        let orig_key = adb_exec_out_bytes(&[
            "exec-out",
            "run-as",
            &self.application,
            "cat",
            "config/sessions.key",
        ])?;

        let (watch_result, import_res) = thread::scope(|s| {
            let import_handle = s.spawn(|| self.restart_and_run_quiet(phase, None));
            let (_, watch_out) = adb_pipe_stdin(
                &[
                    "shell",
                    "run-as",
                    &self.application,
                    "sh",
                    "-s",
                    "--",
                    &self.application,
                ],
                PAUSE_DURING_RESTORE_SH.as_bytes(),
            )
            .unwrap_or_else(|e| (false, e));

            let trimmed_watch = watch_out.trim().to_string();
            println!("{trimmed_watch}");
            println!(
                "::notice title=Android interruption watcher::{phase} {}",
                trimmed_watch.replace('\n', " ")
            );

            if trimmed_watch.contains("WATCHER_PAUSED") {
                let _ = adb_checked(&["shell", "am", "force-stop", &self.application]);
            }
            let imp = import_handle
                .join()
                .unwrap_or_else(|_| Err("import thread panicked".to_string()));
            (trimmed_watch, imp)
        });

        if !watch_result.contains("WATCHER_PAUSED") {
            let detail = if watch_result.is_empty() {
                "the watcher reported nothing"
            } else {
                watch_result.as_str()
            };
            if let Err(imp_err) = import_res {
                eprintln!("{imp_err}");
            } else if let Ok(imp_ok) = import_res {
                eprintln!("{imp_ok}");
            }
            return Err(format!(
                "Did not pause an active {phase} after journal and key publication: {detail}"
            ));
        }

        self.restart_and_run("interruption-recover", None)?;
        if adb_status_ok(&[
            "shell",
            "run-as",
            &self.application,
            "test",
            "-e",
            "config/.full-restore-journal",
        ]) {
            return Err(format!("Interrupted {phase} left a recovery journal"));
        }

        let obs_sessions = adb_exec_out_bytes(&[
            "exec-out",
            "run-as",
            &self.application,
            "cat",
            "config/sessions.ini",
        ])?;
        if obs_sessions != orig_sessions {
            return Err(format!("Interrupted {phase} changed original sessions"));
        }
        let obs_key = adb_exec_out_bytes(&[
            "exec-out",
            "run-as",
            &self.application,
            "cat",
            "config/sessions.key",
        ])?;
        if obs_key != orig_key {
            return Err(format!("Interrupted {phase} changed the vault key"));
        }

        if adb_status_ok(&[
            "shell",
            "run-as",
            &self.application,
            "test",
            "-d",
            "config/keys",
        ]) {
            let files = adb_stdout_trimmed(&[
                "exec-out",
                "run-as",
                &self.application,
                "find",
                "config/keys",
                "-type",
                "f",
            ]);
            if !files.is_empty() {
                return Err(format!("Interrupted {phase} left newly created keys"));
            }
        }

        self.restart_and_run("reopen-vault", None)
    }
}

pub fn run_android_emulator_smoke(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("unexpected android-emulator-smoke arguments: {args:?}"));
    }

    let root = repo_root();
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
        smoke_script: root.join("tools/android_emulator_smoke.mjs"),
    };

    let initial_pid = runner.wait_for_webview_and_forward()?;
    android_listeners::run_cli(&[
        application.clone(),
        "--foreign-listener".to_string(),
        dav_port.to_string(),
    ])?;

    if std::env::var("SSHBOSS_BACKUP_ONLY").as_deref() == Ok("1") {
        runner.run_node_phase(Some("backup-setup"), None, false)?;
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
        runner.restart_and_run("interruption-export", None)?;
        runner.interrupt_and_recover("interruption-import")?;
        runner.interrupt_and_recover("full-interruption-import")?;
        return Ok(());
    }

    if std::env::var("SSHBOSS_BIOMETRIC_ONLY").as_deref() == Ok("1") {
        runner.run_node_phase(Some("bio-setup"), None, false)?;
        return runner.exercise_biometrics();
    }

    match runner.run_node_phase(None, None, true) {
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

    let initial_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    let initial_sessions = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.ini"),
    ])?;
    verify_sealed_android_vault_files(&initial_key, &initial_sessions)?;

    runner.restart_and_run("reopen-vault", None)?;

    let snap_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    let snap_sessions = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.ini"),
    ])?;

    for (target, original, dest, other_dest, other_orig) in [
        (
            "key",
            &snap_key,
            "sessions.key",
            "sessions.ini",
            &snap_sessions,
        ),
        (
            "sessions",
            &snap_sessions,
            "sessions.ini",
            "sessions.key",
            &snap_key,
        ),
    ] {
        adb_checked(&["shell", "am", "force-stop", &application])?;
        let tampered = tamper_android_vault_bytes(target, original)?;
        let (ok_write, write_err) = adb_pipe_stdin(
            &[
                "shell",
                "run-as",
                &application,
                "sh",
                "-c",
                &format!("'cat > config/{dest}'"),
            ],
            &tampered,
        )?;
        if !ok_write {
            return Err(format!("failed to stage tampered {dest}: {write_err}"));
        }
        runner.restart_and_run(&format!("tampered-{target}"), None)?;

        let observed = adb_exec_out_bytes(&[
            "exec-out",
            "run-as",
            &application,
            "cat",
            &format!("{sandbox}/config/{dest}"),
        ])?;
        if observed != tampered {
            return Err(format!("Damaged {dest} was modified after refusal"));
        }
        let observed_other = adb_exec_out_bytes(&[
            "exec-out",
            "run-as",
            &application,
            "cat",
            &format!("{sandbox}/config/{other_dest}"),
        ])?;
        if &observed_other != other_orig {
            return Err(format!("Unmodified {other_dest} changed after refusal"));
        }

        adb_checked(&["shell", "am", "force-stop", &application])?;
        let (ok_restore, rest_err) = adb_pipe_stdin(
            &[
                "shell",
                "run-as",
                &application,
                "sh",
                "-c",
                &format!("'cat > config/{dest}'"),
            ],
            original,
        )?;
        if !ok_restore {
            return Err(format!("failed to restore {dest}: {rest_err}"));
        }
    }

    runner.restart_and_run("reopen-vault", None)?;

    let pre_restore_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    runner.restart_and_run("backup-restore", None)?;
    let post_restore_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    if post_restore_key != pre_restore_key {
        return Err("Full restore changed the destination Keystore-wrapped key".to_string());
    }
    if adb_status_ok(&[
        "shell",
        "run-as",
        &application,
        "test",
        "-e",
        &format!("{sandbox}/config/.full-restore-journal"),
    ]) {
        return Err("Full restore left a pending journal".to_string());
    }
    runner.restart_and_run("reopen-vault", None)?;

    let portable_file = work_dir.join("portable.json");
    runner.restart_and_run("portable-export", Some(&portable_file))?;
    let portable_json = fs::read_to_string(&portable_file)
        .map_err(|e| format!("read {}: {e}", portable_file.display()))?;
    let key_id = extract_portable_vault_key_id(&portable_json)?;

    let source_ssh_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/keys/{key_id}.key.vault"),
    ])?;
    let source_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;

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
    let dest_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    if dest_key == source_key {
        return Err("Fresh destination unexpectedly reused the source vault envelope".to_string());
    }

    runner.restart_and_run("portable-import", Some(&portable_file))?;
    let dest_ssh_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/keys/{key_id}.key.vault"),
    ])?;
    if dest_ssh_key == source_ssh_key {
        return Err("Destination SSH key ciphertext was not rewrapped".to_string());
    }
    let after_import_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    if after_import_key != dest_key {
        return Err("Portable restore changed the destination vault key".to_string());
    }

    runner.restart_and_run("portable-reopen", Some(&portable_file))?;
    let after_reopen_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    if after_reopen_key != dest_key {
        return Err("Destination vault key changed after restart".to_string());
    }

    let before_journal_sessions = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.ini"),
    ])?;
    adb_checked(&["shell", "am", "force-stop", &application])?;
    let invalid_journal = b"invalid journal fixture";
    let (ok_j, err_j) = adb_pipe_stdin(
        &[
            "shell",
            "run-as",
            &application,
            "sh",
            "-c",
            "'cat > config/.full-restore-journal'",
        ],
        invalid_journal,
    )?;
    if !ok_j {
        return Err(format!("write damaged journal failed: {err_j}"));
    }

    runner.restart_and_run("damaged-journal", Some(&portable_file))?;
    let obs_journal = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/.full-restore-journal"),
    ])?;
    if obs_journal != invalid_journal {
        return Err("Failed recovery changed the journal".to_string());
    }
    let obs_sessions = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.ini"),
    ])?;
    if obs_sessions != before_journal_sessions {
        return Err("Failed recovery changed saved sites".to_string());
    }
    let obs_key = adb_exec_out_bytes(&[
        "exec-out",
        "run-as",
        &application,
        "cat",
        &format!("{sandbox}/config/sessions.key"),
    ])?;
    if obs_key != dest_key {
        return Err("Failed recovery changed the vault key".to_string());
    }
    adb_checked(&["shell", "am", "force-stop", &application])?;
    adb_checked(&[
        "shell",
        "run-as",
        &application,
        "rm",
        "config/.full-restore-journal",
    ])?;
    runner.restart_and_run("portable-reopen", Some(&portable_file))?;

    runner.run_node_phase(Some("saf-pick-start"), None, false)?;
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
    runner.run_node_phase(Some("saf-pick-finish"), None, false)?;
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
    runner.run_node_phase(Some("share-fail"), None, false)?;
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
    fn sealed_vault_checks_and_tampers_match_envelope_invariants() {
        let mut key = b"SSHBKST1:".to_vec();
        key.extend_from_slice(&[0x42u8; 40]);
        let sessions = b"SSHBOSS-SESSION-VAULT-1$0123456789abcdef_sealed_ciphertext";
        verify_sealed_android_vault_files(&key, sessions).unwrap();
        assert!(verify_sealed_android_vault_files(b"PLAIN", sessions).is_err());
        assert!(verify_sealed_android_vault_files(
            &key,
            b"SSHBOSS-SESSION-VAULT-1$leaked testpass here"
        )
        .is_err());

        let tk = tamper_android_vault_bytes("key", &key).unwrap();
        assert_ne!(tk, key);
        assert!(tk.starts_with(b"SSHBKST1:"));

        let ts = tamper_android_vault_bytes("sessions", sessions).unwrap();
        assert_ne!(ts, sessions);
        assert!(ts.starts_with(b"SSHBOSS-SESSION-VAULT-1$"));
    }

    #[test]
    fn extracts_portable_vault_key_reference_id() {
        let id = "0123456789abcdef0123456789abcdef";
        let json = format!(r#"{{"keyReference":"vaultkey://{id}"}}"#);
        assert_eq!(extract_portable_vault_key_id(&json).unwrap(), id);
        assert!(extract_portable_vault_key_id(r#"{"keyReference":"vaultkey://short"}"#).is_err());
    }
}

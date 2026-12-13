//! Packaged Windows native WebView2 + UI Automation + portable-vault smoke
//! harness (`windows-container-gui-smoke`).

use std::fs::{self, OpenOptions, TryLockError};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use sshboss_platform::harness_os::{
    windows_activate_window, windows_file_dacl_report, windows_find_main_window,
    windows_send_escape, windows_terminate_process_tree, windows_uia_click_control,
    windows_uia_click_edit_and_type, windows_uia_has_control, windows_uia_has_name_containing,
    windows_uia_read_edit_value, windows_uia_select_open_dialog_file,
    windows_uia_visible_controls,
};

use crate::windows_native_listeners;

fn create_smoke_root() -> Result<PathBuf, String> {
    let base = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("sshboss-vault-smoke-{pid}-{nanos}"));
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    Ok(dir)
}

fn sha256_upper_hex(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02X}");
    }
    Ok(out)
}

fn test_lock_held(lock_path: &Path) -> bool {
    if !lock_path.is_file() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        return true;
    };
    matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

fn wait_lock_released(lock_path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !test_lock_held(lock_path) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn escape_github_workflow_error(message: &str) -> String {
    message
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn is_only_mask_chars(value: &str) -> bool {
    value
        .chars()
        .all(|c| matches!(c, '\u{2022}' | '\u{25CF}' | '\u{25AA}' | '*'))
}

fn assert_private_acl(path: &Path) -> Result<(), String> {
    let acl = windows_file_dacl_report(path)?;
    if !acl.protected {
        return Err(format!("File inherits its DACL: {}", path.display()));
    }
    if acl.ace_count != 1 || acl.first_is_inherited || !acl.first_is_allow {
        return Err(format!(
            "Unexpected DACL on {} : {}",
            path.display(),
            acl.sddl
        ));
    }
    if acl.first_principal_sid != "S-1-3-4" {
        return Err(format!(
            "Unexpected DACL principal on {} : {}",
            path.display(),
            acl.first_principal_sid
        ));
    }
    if !acl.first_has_full_control {
        return Err(format!("Owner lacks full file access: {}", path.display()));
    }
    Ok(())
}

fn assert_directory_unchanged(dir: &Path, expected_sddl: &str) -> Result<(), String> {
    let after = windows_file_dacl_report(dir)?.sddl;
    if after != expected_sddl {
        return Err(format!(
            "Application directory DACL changed: before={expected_sddl} after={after}"
        ));
    }
    Ok(())
}

struct RunningGui {
    child: Child,
    hwnd: isize,
}

struct SmokeSession {
    root: PathBuf,
    app: Option<RunningGui>,
}

impl Drop for SmokeSession {
    fn drop(&mut self) {
        self.stop_app();
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl SmokeSession {
    fn stop_app(&mut self) {
        if let Some(mut gui) = self.app.take() {
            windows_terminate_process_tree(gui.child.id());
            let _ = gui.child.kill();
            let _ = gui.child.wait();
        }
    }

    fn visible_controls_summary(&self) -> String {
        let Some(gui) = &self.app else {
            return "no running process".to_string();
        };
        if gui.hwnd == 0 {
            return "no main window".to_string();
        }
        match windows_uia_visible_controls(gui.hwnd, 30) {
            Ok(list) if !list.is_empty() => list.join("; "),
            Ok(_) => "no visible controls".to_string(),
            Err(_) => String::new(),
        }
    }

    fn wait_condition<F>(&mut self, message: &str, seconds: u64, mut cond: F) -> Result<(), String>
    where
        F: FnMut(&mut Self) -> bool,
    {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < deadline {
            if let Some(gui) = &mut self.app {
                if let Ok(Some(st)) = gui.child.try_wait() {
                    return Err(format!(
                        "GUI exited while waiting for {message} (exit {})",
                        st.code().unwrap_or(1)
                    ));
                }
            }
            if cond(self) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(300));
        }
        let summary = self.visible_controls_summary();
        let detail = if summary.is_empty() {
            String::new()
        } else {
            format!(". Visible controls: {summary}")
        };
        Err(format!("Timed out waiting for {message}{detail}"))
    }

    fn start_app(
        &mut self,
        exe: &Path,
        working_dir: &Path,
        config_dir: &Path,
        appdata_dir: &Path,
    ) -> Result<(), String> {
        let mut child = Command::new(exe)
            .current_dir(working_dir)
            .env("SSHBOSS_CONFIG_DIR", config_dir)
            .env("USERPROFILE", working_dir)
            .env("APPDATA", appdata_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
        let pid = child.id();

        let deadline = Instant::now() + Duration::from_secs(120);
        let mut found_hwnd = 0isize;
        while Instant::now() < deadline {
            if let Ok(Some(st)) = child.try_wait() {
                return Err(format!(
                    "GUI exited while waiting for native window (exit {})",
                    st.code().unwrap_or(1)
                ));
            }
            if let Some(h) = windows_find_main_window(pid, "SSHBoss") {
                found_hwnd = h;
                break;
            }
            thread::sleep(Duration::from_millis(300));
        }
        if found_hwnd == 0 {
            windows_terminate_process_tree(pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err("Timed out waiting for native window".to_string());
        }

        windows_activate_window(found_hwnd);
        self.app = Some(RunningGui {
            child,
            hwnd: found_hwnd,
        });
        // Native window creation precedes WebView2 boot and vault input focus.
        thread::sleep(Duration::from_secs(10));
        Ok(())
    }

    fn current_pid(&self) -> Result<u32, String> {
        self.app
            .as_ref()
            .map(|g| g.child.id())
            .ok_or_else(|| "GUI is not running".to_string())
    }

    fn current_hwnd(&self) -> Result<isize, String> {
        self.app
            .as_ref()
            .map(|g| g.hwnd)
            .ok_or_else(|| "GUI window is not open".to_string())
    }

    fn wait_control(&mut self, name: &str, kind: &str) -> Result<(), String> {
        let desc = format!("control {name} ({kind})");
        self.wait_condition(&desc, 60, |s| {
            let Ok(hwnd) = s.current_hwnd() else {
                return false;
            };
            windows_uia_has_control(hwnd, name, kind).unwrap_or(false)
        })
    }

    fn click_control(&mut self, name: &str, kind: &str) -> Result<(), String> {
        self.wait_control(name, kind)?;
        let hwnd = self.current_hwnd()?;
        windows_uia_click_control(hwnd, name, kind)
    }

    // Search for the live menu action rather than relying on its position in a
    // potentially scrollable dropdown on smaller Windows CI desktops.
    fn open_full_backup(&mut self) -> Result<(), String> {
        self.click_control("Browse all actions", "Button")?;
        self.set_control_text("Search actions", "Full application backup")?;
        self.click_control("Full application backup\u{2026}", "Button")
    }

    fn set_control_text(&mut self, name: &str, value: &str) -> Result<(), String> {
        let mut observed = String::new();
        for attempt in 1..=3 {
            self.wait_control(name, "Edit")?;
            let hwnd = self.current_hwnd()?;
            windows_uia_click_edit_and_type(hwnd, name, value)?;
            thread::sleep(Duration::from_millis(400));
            let read_back = windows_uia_read_edit_value(hwnd, name)?;
            let Some(obs) = read_back else {
                return Ok(());
            };
            if obs == value || obs.is_empty() || is_only_mask_chars(&obs) {
                return Ok(());
            }
            println!("Input {name} reads '{obs}' after attempt {attempt}; expected '{value}'");
            observed = obs;
        }
        Err(format!(
            "Input {name} never accepted '{value}'; it still reads '{observed}'"
        ))
    }
}

fn find_first_backup(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .and_then(|s| s.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("sshbossbak"))
            .unwrap_or(false)
        {
            return Some(path);
        }
    }
    None
}

fn run_smoke_inner(binary: &Path) -> Result<(), String> {
    if !binary.is_file() {
        return Err(format!("Windows GUI binary not found: {}", binary.display()));
    }

    let root = create_smoke_root()?;
    let mut session = SmokeSession {
        root: root.clone(),
        app: None,
    };

    let mut app_dir = root.join("application directory");
    let mut config_dir = root.join("configuration");
    let working_dir = root.join("unrelated working directory");
    let appdata_dir = root.join("appdata");
    for d in [
        &app_dir,
        &config_dir,
        &working_dir,
        &appdata_dir,
        &working_dir.join("Desktop"),
        &working_dir.join("Documents"),
        &working_dir.join("Downloads"),
    ] {
        fs::create_dir_all(d).map_err(|e| format!("create {}: {e}", d.display()))?;
    }

    let mut exe = app_dir.join("sshboss-gui.exe");
    fs::copy(binary, &exe).map_err(|e| format!("copy {}: {e}", exe.display()))?;
    let mut vault = app_dir.join("sshboss.dat");
    let mut lock = PathBuf::from(format!("{}.lock", vault.display()));
    let mut dir_before = windows_file_dacl_report(&app_dir)?.sddl;

    session.start_app(&exe, &working_dir, &config_dir, &appdata_dir)?;

    // Audit 1 of 3: watch the process tree for 3 seconds at idle before setup.
    let v1 = windows_native_listeners::assert_gui_listeners(
        session.current_pid()?,
        &config_dir,
        3.0,
    )?;
    println!("{v1}");

    if vault.exists() {
        return Err("A fresh install unexpectedly created a vault before setup".to_string());
    }

    session.set_control_text("Vault password", "correctVaultPass9")?;
    session.set_control_text("Confirm vault password", "correctVaultPass9")?;
    session.click_control("Create vault", "Button")?;

    let vault_ref = vault.clone();
    session.wait_condition("encrypted vault creation", 120, |_| vault_ref.is_file())?;
    let lock_ref = lock.clone();
    session.wait_condition("unlocked vault ownership lock", 120, |_| {
        test_lock_held(&lock_ref)
    })?;

    let bytes = fs::read(&vault).map_err(|e| format!("read {}: {e}", vault.display()))?;
    if !bytes.starts_with(b"SSHBDAT1") {
        return Err("Unexpected vault format".to_string());
    }
    if String::from_utf8_lossy(&bytes).contains("correctVaultPass9") {
        return Err("Vault password appeared in plaintext".to_string());
    }
    assert_private_acl(&vault)?;
    assert_private_acl(&lock)?;
    assert_directory_unchanged(&app_dir, &dir_before)?;
    let before_hash = sha256_upper_hex(&vault)?;

    session.stop_app();
    if !wait_lock_released(&lock, Duration::from_secs(10)) {
        return Err("Vault lock was not released after exit".to_string());
    }

    let record = config_dir.join(".instance-ipc");
    let stale_fields: Option<Vec<String>> = if record.is_file() {
        let raw = fs::read_to_string(&record).unwrap_or_default();
        let parts: Vec<String> = raw.split_whitespace().map(String::from).collect();
        if parts.len() >= 2 {
            if let Some((_, p_str)) = parts[0].rsplit_once(':') {
                if let Ok(stale_port) = p_str.parse::<u16>() {
                    let addr = SocketAddr::from(([127, 0, 0, 1], stale_port));
                    let port_deadline = Instant::now() + Duration::from_secs(5);
                    let mut closed = false;
                    while Instant::now() < port_deadline {
                        if TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err() {
                            closed = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(150));
                    }
                    if !closed {
                        return Err(format!(
                            "The exited instance still accepts activation on port {stale_port}"
                        ));
                    }
                }
            }
            Some(parts)
        } else {
            None
        }
    } else {
        None
    };

    session.start_app(&exe, &working_dir, &config_dir, &appdata_dir)?;

    if let Some(stale) = &stale_fields {
        let stale_token = stale[1].clone();
        let record_ref = record.clone();
        session.wait_condition("restarted activation token publication", 30, |_| {
            let fresh_raw = fs::read_to_string(&record_ref).unwrap_or_default();
            let fresh: Vec<&str> = fresh_raw.split_whitespace().collect();
            fresh.len() >= 2 && fresh[1] != stale_token
        })?;
    }

    // Audit 2 of 3: restarted instance listener must still be private across a 3s window.
    let v2 = windows_native_listeners::assert_gui_listeners(
        session.current_pid()?,
        &config_dir,
        3.0,
    )?;
    println!("{v2}");

    if let Some(stale) = &stale_fields {
        let fresh_raw = fs::read_to_string(&record).unwrap_or_default();
        let fresh: Vec<&str> = fresh_raw.split_whitespace().collect();
        if fresh.get(1).copied() == Some(stale[1].as_str()) {
            return Err(
                "A restarted instance reused the previous activation token".to_string(),
            );
        }
    }

    let mut second = Command::new(&exe)
        .current_dir(&working_dir)
        .env("SSHBOSS_CONFIG_DIR", &config_dir)
        .env("USERPROFILE", &working_dir)
        .env("APPDATA", &appdata_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn second instance: {e}"))?;
    let second_deadline = Instant::now() + Duration::from_secs(90);
    let mut second_code: Option<i32> = None;
    while Instant::now() < second_deadline {
        if let Ok(Some(st)) = second.try_wait() {
            second_code = Some(st.code().unwrap_or(1));
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    let Some(code) = second_code else {
        windows_terminate_process_tree(second.id());
        let _ = second.kill();
        let _ = second.wait();
        return Err("The second instance did not hand off to the primary and exit".to_string());
    };
    if code != 0 {
        return Err(format!(
            "The second instance exited {code} instead of activating the primary"
        ));
    }
    if let Some(gui) = &mut session.app {
        if gui.child.try_wait().ok().flatten().is_some() {
            return Err(
                "The primary instance exited when a second instance activated it".to_string(),
            );
        }
    }

    // Audit 3 of 3: primary instance listener tree after second-instance handoff.
    let v3 = windows_native_listeners::assert_gui_listeners(
        session.current_pid()?,
        &config_dir,
        3.0,
    )?;
    println!("{v3}");

    if test_lock_held(&lock) {
        return Err("Vault unlocked before a password was supplied".to_string());
    }
    session.set_control_text("Vault password", "wrongVaultPass9")?;
    session.click_control("Unlock vault", "Button")?;
    thread::sleep(Duration::from_secs(5));
    if test_lock_held(&lock) {
        return Err("An incorrect password unlocked the vault".to_string());
    }
    if sha256_upper_hex(&vault)? != before_hash {
        return Err("Incorrect password changed vault bytes".to_string());
    }

    session.set_control_text("Vault password", "correctVaultPass9")?;
    session.click_control("Unlock vault", "Button")?;
    let lock_ref2 = lock.clone();
    session.wait_condition("correct password unlock", 120, |_| {
        test_lock_held(&lock_ref2)
    })?;
    if sha256_upper_hex(&vault)? != before_hash {
        return Err("Unlock changed vault bytes".to_string());
    }

    for unexpected in [
        working_dir.join("sshboss.dat"),
        config_dir.join("sshboss.dat"),
        config_dir.join("sessions.key"),
        config_dir.join("sessions.ini"),
    ] {
        if unexpected.exists() {
            return Err(format!(
                "Unexpected legacy or working-directory vault: {}",
                unexpected.display()
            ));
        }
    }
    assert_private_acl(&vault)?;
    assert_private_acl(&lock)?;
    assert_directory_unchanged(&app_dir, &dir_before)?;

    session.click_control("Site Manager", "Button")?;
    session.set_control_text("Site name:", "smoke-site")?;
    session.set_control_text("Host name:", "smoke.example.test")?;
    session.set_control_text("User Password:", "siteSecretSmoke9")?;
    let site_before = sha256_upper_hex(&vault)?;
    session.click_control("Save", "Button")?;
    let v_save1 = vault.clone();
    session.wait_condition("saved site", 90, |_| {
        sha256_upper_hex(&v_save1).ok().as_deref() != Some(site_before.as_str())
    })?;

    session.set_control_text("Host name:", "edited.example.test")?;
    let site_before2 = sha256_upper_hex(&vault)?;
    session.click_control("Save", "Button")?;
    let v_save2 = vault.clone();
    session.wait_condition("edited site", 90, |_| {
        sha256_upper_hex(&v_save2).ok().as_deref() != Some(site_before2.as_str())
    })?;

    windows_send_escape()?;
    thread::sleep(Duration::from_secs(1));

    session.open_full_backup()?;
    session.set_control_text("Backup password:", "backupPassword123")?;
    session.set_control_text("Confirm password (export):", "backupPassword123")?;
    session.click_control("Export encrypted backup", "Button")?;

    let wd_clone = working_dir.clone();
    let mut backup_path: Option<PathBuf> = None;
    session.wait_condition("encrypted backup", 90, |_| {
        backup_path = find_first_backup(&wd_clone);
        backup_path.is_some()
    })?;
    let backup = backup_path.ok_or_else(|| "backup file missing".to_string())?;
    let backup_bytes =
        fs::read(&backup).map_err(|e| format!("read {}: {e}", backup.display()))?;
    if !backup_bytes.starts_with(b"SSHBBKC1")
        || String::from_utf8_lossy(&backup_bytes).contains("siteSecretSmoke9")
    {
        return Err("Invalid or plaintext backup".to_string());
    }

    windows_send_escape()?;
    thread::sleep(Duration::from_secs(1));

    session.click_control("Site Manager", "Button")?;
    session.set_control_text("Site name:", "after-backup-site")?;
    session.set_control_text("Host name:", "after.example.test")?;
    let site_before3 = sha256_upper_hex(&vault)?;
    session.click_control("Save", "Button")?;
    let v_save3 = vault.clone();
    session.wait_condition("second saved site", 90, |_| {
        sha256_upper_hex(&v_save3).ok().as_deref() != Some(site_before3.as_str())
    })?;
    let after_backup_hash = sha256_upper_hex(&vault)?;

    windows_send_escape()?;
    thread::sleep(Duration::from_secs(1));

    session.open_full_backup()?;
    session.click_control("Backup file (restore):", "")?;
    thread::sleep(Duration::from_secs(3));

    windows_uia_select_open_dialog_file(
        session.current_hwnd()?,
        &backup.to_string_lossy(),
    )?;
    let backup_name = backup
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    session.wait_condition("backup file selection", 60, |s| {
        let Ok(h) = s.current_hwnd() else {
            return false;
        };
        windows_uia_has_name_containing(h, &backup_name).unwrap_or(false)
            && !windows_uia_has_name_containing(h, "No file chosen").unwrap_or(true)
    })?;

    session.click_control(
        "Replace saved sessions, vault SSH keys and settings on this device",
        "",
    )?;
    session.set_control_text("Backup password:", "incorrectPassword123")?;
    session.click_control("Restore backup", "Button")?;
    thread::sleep(Duration::from_secs(6));
    if sha256_upper_hex(&vault)? != after_backup_hash {
        return Err("Wrong backup password changed vault".to_string());
    }
    session.wait_control("Wrong backup password or corrupted backup", "")?;

    session.set_control_text("Backup password:", "backupPassword123")?;
    session.click_control("Restore backup", "Button")?;
    let v_rest = vault.clone();
    session.wait_condition("restored backup", 90, |_| {
        sha256_upper_hex(&v_rest).ok().as_deref() != Some(after_backup_hash.as_str())
    })?;
    session.wait_control("Full backup restored.", "")?;

    windows_send_escape()?;
    thread::sleep(Duration::from_secs(2));

    session.wait_control("smoke-site SFTP user@edited.example.test", "Button")?;
    if windows_uia_has_control(
        session.current_hwnd()?,
        "after-backup-site SFTP user@after.example.test",
        "Button",
    )
    .unwrap_or(false)
    {
        return Err("Restore retained the later site".to_string());
    }

    session.click_control("Preferences", "Button")?;
    session.click_control("Confirmations & Logging", "")?;
    session.click_control("Change vault password\u{2026}", "Button")?;

    let old_vault_hash = sha256_upper_hex(&vault)?;
    session.set_control_text("Current vault password:", "wrongVaultPass9")?;
    session.set_control_text("New vault password:", "newVaultPass9")?;
    session.set_control_text("Confirm new vault password:", "newVaultPass9")?;
    session.click_control("Change vault password", "Button")?;
    thread::sleep(Duration::from_secs(5));
    if sha256_upper_hex(&vault)? != old_vault_hash {
        return Err("Wrong current password changed vault".to_string());
    }

    session.set_control_text("Current vault password:", "correctVaultPass9")?;
    session.set_control_text("New vault password:", "newVaultPass9")?;
    session.set_control_text("Confirm new vault password:", "newVaultPass9")?;
    session.click_control("Change vault password", "Button")?;
    let v_chg = vault.clone();
    session.wait_condition("password change", 90, |_| {
        sha256_upper_hex(&v_chg).ok().as_deref() != Some(old_vault_hash.as_str())
    })?;

    session.stop_app();
    if !wait_lock_released(&lock, Duration::from_secs(10)) {
        return Err("Vault lock was not released after password change exit".to_string());
    }
    session.start_app(&exe, &working_dir, &config_dir, &appdata_dir)?;

    session.set_control_text("Vault password", "correctVaultPass9")?;
    session.click_control("Unlock vault", "Button")?;
    thread::sleep(Duration::from_secs(5));
    if test_lock_held(&lock) {
        return Err("Old password unlocked rekeyed vault".to_string());
    }

    session.set_control_text("Vault password", "newVaultPass9")?;
    session.click_control("Unlock vault", "Button")?;
    let lock_new = lock.clone();
    session.wait_condition("new password unlock after restart", 90, |_| {
        test_lock_held(&lock_new)
    })?;
    println!("Native Windows GUI: saved sites, backup restore and password change passed.");

    session.stop_app();
    if !wait_lock_released(&lock, Duration::from_secs(10)) {
        return Err("Vault lock was not released before portable move".to_string());
    }
    let original_vault = vault.clone();
    let original_hash = sha256_upper_hex(&original_vault)?;

    app_dir = root.join("moved application");
    config_dir = root.join("moved configuration");
    fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&config_dir).map_err(|e| e.to_string())?;
    exe = app_dir.join("sshboss-gui.exe");
    fs::copy(binary, &exe).map_err(|e| e.to_string())?;
    vault = app_dir.join("sshboss.dat");
    fs::rename(&original_vault, &vault).map_err(|e| e.to_string())?;
    lock = PathBuf::from(format!("{}.lock", vault.display()));
    dir_before = windows_file_dacl_report(&app_dir)?.sddl;

    session.start_app(&exe, &working_dir, &config_dir, &appdata_dir)?;
    session.set_control_text("Vault password", "newVaultPass9")?;
    session.click_control("Unlock vault", "Button")?;
    let lock_moved = lock.clone();
    session.wait_condition("moved vault unlock", 120, |_| {
        test_lock_held(&lock_moved)
    })?;

    if original_vault.exists() {
        return Err("Vault remained at the original location".to_string());
    }
    if sha256_upper_hex(&vault)? != original_hash {
        return Err("Unlock changed the moved vault".to_string());
    }
    assert_private_acl(&vault)?;
    assert_private_acl(&lock)?;
    assert_directory_unchanged(&app_dir, &dir_before)?;
    if config_dir.join("sshboss.dat").exists() {
        return Err("Moved vault created in config directory".to_string());
    }

    println!(
        "Native Windows GUI: executable-relative vault, DACLs, setup, restart, password checks and portable move passed."
    );
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut binary: Option<PathBuf> = None;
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
            other if !other.starts_with('-') && binary.is_none() => {
                binary = Some(PathBuf::from(other));
            }
            other => {
                return Err(format!(
                    "unknown windows-container-gui-smoke argument: {other}"
                ))
            }
        }
        i += 1;
    }

    let Some(binary_arg) = binary else {
        return Err("windows-container-gui-smoke requires --binary <EXE>".to_string());
    };
    let binary = if binary_arg.is_relative() {
        std::env::current_dir()
            .map_err(|e| format!("resolve cwd: {e}"))?
            .join(binary_arg)
    } else {
        binary_arg
    };
    if let Err(err) = run_smoke_inner(&binary) {
        use std::io::Write as _;
        let escaped = escape_github_workflow_error(&err);
        println!("::error title=Windows portable vault smoke::{escaped}");
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_detection_and_lock_probe_behave_deterministically() {
        assert!(is_only_mask_chars("\u{2022}\u{2022}\u{2022}"));
        assert!(is_only_mask_chars("****"));
        assert!(!is_only_mask_chars("secret"));
        assert_eq!(
            escape_github_workflow_error("pct%and\r\nline"),
            "pct%25and%0D%0Aline"
        );

        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join("sshboss.dat.lock");
        assert!(!test_lock_held(&lock_path));
        assert!(wait_lock_released(&lock_path, Duration::from_millis(50)));
        let holder = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        assert!(!test_lock_held(&lock_path));
        holder.lock().unwrap();
        assert!(test_lock_held(&lock_path));
        assert!(!wait_lock_released(&lock_path, Duration::from_millis(120)));
        drop(holder);
        assert!(!test_lock_held(&lock_path));
        assert!(wait_lock_released(&lock_path, Duration::from_millis(50)));
    }
}

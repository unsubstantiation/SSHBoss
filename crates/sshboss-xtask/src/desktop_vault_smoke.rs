//! Native Linux X11 vault lifecycle and GTK file-chooser smoke harness using
//! pure-Rust AT-SPI2 over D-Bus and `xdotool` keyboard input.
//!
//! Replaces the retired `tools/desktop_vault_lifecycle_smoke.py` script. Run
//! under `dbus-run-session` and `xvfb-run` with WebKitGTK, `at-spi2-core`,
//! `xdotool`, and `openbox`.

use std::path::Path;

mod smoke_impl {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::atspi::{AtspiClient, AtspiRef, STATE_FOCUSED, STATE_SENSITIVE};
    use crate::native_chooser::{
        enter_verified_path, focused_location_entry, location_diagnostics, select_existing_file,
        wait_for_location, ChooserNode,
    };
    use crate::smoke_support::{create_temp_dir, run_checked_captured};

    fn prefix_chars(s: &str, max_chars: usize) -> &str {
        match s.char_indices().nth(max_chars) {
            Some((idx, _)) => &s[..idx],
            None => s,
        }
    }

    fn suffix_chars(s: &str, max_chars: usize) -> &str {
        let total = s.chars().count();
        if total <= max_chars {
            return s;
        }
        let skip = total - max_chars;
        match s.char_indices().nth(skip) {
            Some((idx, _)) => &s[idx..],
            None => "",
        }
    }

    fn create_temp_root() -> Result<PathBuf, String> {
        let candidate = create_temp_dir("sshboss-atspi")?;
        fs::canonicalize(&candidate)
            .map_err(|e| format!("canonicalize {}: {e}", candidate.display()))
    }

    fn terminate_process(child: &mut Child, timeout: Duration) {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        let pid = child.id().to_string();
        let _ = Command::new("kill")
            .args(["-s", "TERM", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    struct SmokeProcesses {
        root: PathBuf,
        wm: Option<Child>,
        app: Option<Child>,
        second: Option<Child>,
    }

    impl Drop for SmokeProcesses {
        fn drop(&mut self) {
            if let Some(mut second) = self.second.take() {
                terminate_process(&mut second, Duration::from_secs(20));
            }
            if let Some(mut app) = self.app.take() {
                terminate_process(&mut app, Duration::from_secs(20));
            }
            if let Some(mut wm) = self.wm.take() {
                terminate_process(&mut wm, Duration::from_secs(5));
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn copy_preserving_mode(src: &Path, dst: &Path) -> Result<(), String> {
        let perms = fs::metadata(src)
            .map_err(|e| format!("stat {}: {e}", src.display()))?
            .permissions();
        fs::copy(src, dst)
            .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
        fs::set_permissions(dst, perms)
            .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
        Ok(())
    }

    fn run_checked(program: &str, args: &[&str]) -> Result<(), String> {
        run_checked_captured(
            program,
            args,
            |_| {},
            |error| format!("failed to spawn {program} {args:?}: {error}"),
            |out| {
                let stderr = String::from_utf8_lossy(&out.stderr);
                format!(
                    "{program} {args:?} exited with {}: {}",
                    out.status,
                    stderr.trim()
                )
            },
        )?;
        Ok(())
    }

    fn spawn_gui(
        exe: &Path,
        env_map: &BTreeMap<String, String>,
        cwd: &Path,
        log_path: &Path,
    ) -> Result<Child, String> {
        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .map_err(|e| format!("open {}: {e}", log_path.display()))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| format!("clone log fd: {e}"))?;
        let mut cmd = Command::new(exe);
        cmd.env_clear()
            .envs(env_map)
            .current_dir(cwd)
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err));
        cmd.spawn()
            .map_err(|e| format!("spawn {}: {e}", exe.display()))
    }

    fn read_log_tail(log_path: &Path) -> String {
        match fs::read_to_string(log_path) {
            Ok(s) => suffix_chars(&s, 2000).to_string(),
            Err(_) => String::new(),
        }
    }

    fn wait_for_gui_window(
        app: &mut Child,
        log_path: Option<&Path>,
        exited_prefix: &str,
        missing_prefix: &str,
    ) -> Result<String, String> {
        let pid_str = app.id().to_string();
        for _ in 0..90 {
            let out = Command::new("xdotool")
                .args(["search", "--onlyvisible", "--pid", &pid_str, "--name", "^SSHBoss"])
                .output()
                .map_err(|e| format!("xdotool search failed: {e}"))?;
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Some(first) = stdout.lines().find(|l| !l.trim().is_empty()) {
                    return Ok(first.trim().to_string());
                }
            }
            if let Ok(Some(_)) = app.try_wait() {
                return Err(match log_path {
                    Some(lp) => format!("{exited_prefix}{}", read_log_tail(lp)),
                    None => exited_prefix.to_string(),
                });
            }
            thread::sleep(Duration::from_secs(1));
        }
        Err(match log_path {
            Some(lp) => format!("{missing_prefix}{}", read_log_tail(lp)),
            None => missing_prefix.to_string(),
        })
    }

    fn is_container_locked(lock_path: &Path) -> Result<bool, String> {
        sshboss_platform::config_lock_held(lock_path)
            .map_err(|e| format!("{}: {e}", lock_path.display()))
    }

    struct LiveAtspiNode<'a> {
        client: &'a RefCell<AtspiClient>,
        obj: AtspiRef,
    }

    impl ChooserNode for LiveAtspiNode<'_> {
        fn role_name(&mut self) -> Result<String, String> {
            self.client.borrow_mut().role_name(&self.obj)
        }

        fn name(&mut self) -> Result<String, String> {
            self.client.borrow_mut().name(&self.obj)
        }

        fn has_state(&mut self, state: u32) -> Result<bool, String> {
            self.client.borrow_mut().has_state(&self.obj, state)
        }

        fn query_editable_text(&mut self) -> Result<(), String> {
            match self.client.borrow_mut().has_editable_text(&self.obj) {
                Ok(true) => Ok(()),
                Ok(false) => Err("EditableText not implemented".into()),
                Err(e) => Err(e),
            }
        }
    }

    fn dump_desktop(client: &mut AtspiClient, desktop: &AtspiRef, label: &str) {
        let mut values = Vec::new();
        for obj in client.showing_nodes(desktop) {
            let Ok(name) = client.name(&obj) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let Ok(role) = client.role_name(&obj) else {
                continue;
            };
            if matches!(
                role.as_str(),
                "push button"
                    | "entry"
                    | "text"
                    | "password text"
                    | "check box"
                    | "combo box"
                    | "menu item"
                    | "label"
                    | "dialog"
                    | "file chooser"
            ) {
                values.push(format!("{role}:{name}"));
            }
        }
        let joined = values.join(" | ");
        println!("::notice title={label}::{}", suffix_chars(&joined, 10000));
    }

    /// What the node names alone cannot say after a failure: which processes are
    /// alive and visible to AT-SPI, which window has the keyboard, and whether
    /// the vault prompt received the typed password.
    fn report_smoke_state(procs: &mut SmokeProcesses, appdir: &Path, log_path: &Path) {
        let mut facts = Vec::new();
        for (label, child) in [("first", &mut procs.app), ("second", &mut procs.second)] {
            if let Some(child) = child {
                let state = match child.try_wait() {
                    Ok(None) => "running".to_string(),
                    Ok(Some(status)) => format!("exited with {status}"),
                    Err(error) => format!("unknown: {error}"),
                };
                facts.push(format!("{label} pid {} {state}", child.id()));
            }
        }
        facts.push(format!(
            "vault locked: {:?}",
            is_container_locked(&appdir.join("sshboss.dat.lock"))
        ));
        for query in ["getwindowpid", "getwindowname"] {
            let answer = Command::new("xdotool")
                .args(["getwindowfocus", query])
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
                .unwrap_or_default();
            facts.push(format!("focus {query}: {answer}"));
        }
        if let Ok(mut client) = AtspiClient::connect() {
            let desktop = client.desktop();
            for app in client.children(&desktop).unwrap_or_default() {
                let name = client.name(&app).unwrap_or_else(|error| error);
                let nodes = client.showing_nodes(&app);
                facts.push(format!("AT-SPI {} {name}: {} nodes", app.bus_name, nodes.len()));
                for node in nodes {
                    let label = client.name(&node).unwrap_or_default();
                    if label == "Vault password" || label == "Unlock vault" {
                        // Only the length: this is a password field.
                        let typed = client
                            .get_text(&node, 0, -1)
                            .map_or(0, |text| text.chars().count());
                        facts.push(format!(
                            "{label}: {typed} characters, focused {:?}, sensitive {:?}",
                            client.has_state(&node, STATE_FOCUSED),
                            client.has_state(&node, STATE_SENSITIVE)
                        ));
                    }
                }
            }
        }
        facts.push(format!("log: {}", read_log_tail(log_path)));
        println!(
            "::notice title=Native smoke state::{}",
            facts.join(" | ").replace('\n', "%0A")
        );
    }

    fn wait_for<T>(
        client: &mut AtspiClient,
        desktop: &AtspiRef,
        label: &str,
        seconds: u64,
        mut predicate: impl FnMut(&mut AtspiClient) -> Option<T>,
    ) -> Result<T, String> {
        for _ in 0..(seconds * 5) {
            if let Some(val) = predicate(client) {
                return Ok(val);
            }
            thread::sleep(Duration::from_millis(200));
        }
        dump_desktop(client, desktop, &format!("Timed out {label}"));
        Err(format!("timeout: {label}"))
    }

    fn find_node(
        client: &mut AtspiClient,
        root: &AtspiRef,
        name: &str,
        role: Option<&str>,
    ) -> Option<AtspiRef> {
        for obj in client.showing_nodes(root) {
            if client.name(&obj).ok().as_deref() != Some(name) {
                continue;
            }
            if let Some(expected_role) = role {
                if client.role_name(&obj).ok().as_deref() != Some(expected_role) {
                    continue;
                }
            }
            return Some(obj);
        }
        None
    }

    fn act_node(client: &mut AtspiClient, obj: &AtspiRef, fallback_label: &str) -> Result<(), String> {
        if client.do_action(obj, 0) == Ok(true) {
            Ok(())
        } else {
            let name = client.name(obj).unwrap_or_else(|_| fallback_label.to_string());
            Err(format!("action failed: {name}"))
        }
    }

    fn click(
        client: &mut AtspiClient,
        desktop: &AtspiRef,
        name: &str,
        role: Option<&str>,
    ) -> Result<(), String> {
        let obj = wait_for(client, desktop, name, 45, |c| find_node(c, desktop, name, role))?;
        act_node(client, &obj, name)
    }

    fn settext(
        client: &mut AtspiClient,
        desktop: &AtspiRef,
        name: &str,
        value: &str,
    ) -> Result<(), String> {
        let label = format!("{name} input");
        let obj = wait_for(client, desktop, &label, 45, |c| {
            find_node(c, desktop, name, Some("entry"))
                .or_else(|| find_node(c, desktop, name, Some("password text")))
        })?;
        if client.grab_focus(&obj) != Ok(true) {
            return Err(format!("cannot focus {name}"));
        }
        run_checked("xdotool", &["key", "ctrl+a"])?;
        run_checked("xdotool", &["type", "--clearmodifiers", value])?;
        Ok(())
    }

    /// Lets a new window finish loading and joining the accessibility bus. This
    /// is a plain wait on purpose: AT-SPI queries made while WebKit builds its
    /// tree can leave the vault prompt's error text out of it for good.
    fn settle_new_window() {
        thread::sleep(Duration::from_secs(8));
    }

    // Find review controls even when they are below the scrollable viewport.
    // Focusing an AT-SPI combo scrolls it into view before keyboard selection.
    fn backup_category_controls(client: &mut AtspiClient, root: &AtspiRef) -> Vec<(String, AtspiRef)> {
        fn visit(client: &mut AtspiClient, node: &AtspiRef, depth: usize, out: &mut Vec<(String, AtspiRef)>) {
            if depth > 24 { return; }
            if client.role_name(node).ok().as_deref() == Some("combo box") {
                if let Ok(name) = client.name(node) {
                    if name.starts_with("Category action: ") { out.push((name, node.clone())); }
                }
            }
            if let Ok(children) = client.children(node) {
                for child in children { visit(client, &child, depth + 1, out); }
            }
        }
        let mut result = Vec::new();
        visit(client, root, 0, &mut result);
        result
    }

    fn replace_backup_categories(client: &mut AtspiClient, desktop: &AtspiRef) -> Result<(), String> {
        let controls = wait_for(client, desktop, "backup category review", 90, |c| {
            let items = backup_category_controls(c, desktop);
            items.iter().any(|(name, _)| name == "Category action: sessions").then_some(items)
        })?;
        for (name, obj) in &controls {
            if client.grab_focus(obj) != Ok(true) { return Err(format!("cannot focus {name}")); }
            // Choose, Skip, Merge, Replace; optional order follows Replace.
            run_checked("xdotool", &["key", "--clearmodifiers", "Home", "Down", "Down", "Down"])?;
        }
        println!("Selected replacement for {} backup categories", controls.len());
        Ok(())
    }

    fn first_backup_in(dir: &Path) -> Option<PathBuf> {
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("sshboss") && p.is_file() {
                return Some(p);
            }
        }
        None
    }

    pub fn run(gui_binary: &Path) -> Result<(), String> {
        let resolved_bin = fs::canonicalize(gui_binary)
            .map_err(|e| format!("cannot resolve GUI binary {}: {e}", gui_binary.display()))?;
        let root = create_temp_root()?;
        let home = root.join("home");
        let appdir = root.join("app");
        let config = root.join("config");
        fs::create_dir_all(&home).map_err(|e| format!("mkdir home: {e}"))?;
        fs::create_dir_all(&appdir).map_err(|e| format!("mkdir app: {e}"))?;
        fs::create_dir_all(&config).map_err(|e| format!("mkdir config: {e}"))?;

        let mut procs = SmokeProcesses {
            root: root.clone(),
            wm: None,
            app: None,
            second: None,
        };
        let mut observed_backup: Option<PathBuf> = None;

        let outcome = run_inner(
            &resolved_bin,
            &root,
            &home,
            &appdir,
            &config,
            &mut procs,
            &mut observed_backup,
        );

        if let Err(ref err) = outcome {
            report_smoke_state(&mut procs, &appdir, &root.join("gui.log"));
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            println!(
                "::notice title=Native paths::root={} exists={}; home={} exists={}; cwd={}",
                root.display(),
                root.is_dir(),
                home.display(),
                home.is_dir(),
                cwd.display()
            );
            if let Some(ref b) = observed_backup {
                println!(
                    "::notice title=Native backup path::path={} exists={}",
                    b.display(),
                    b.is_file()
                );
            }
            println!(
                "::error title=Native automation::{}",
                err.replace('\n', "%0A")
            );
        }

        drop(procs);
        outcome
    }

    fn run_inner(
        resolved_bin: &Path,
        root: &Path,
        home: &Path,
        appdir: &Path,
        config: &Path,
        procs: &mut SmokeProcesses,
        observed_backup: &mut Option<PathBuf>,
    ) -> Result<(), String> {
        let app_exe = appdir.join("sshboss-gui");
        copy_preserving_mode(resolved_bin, &app_exe)?;

        let mut env_map: BTreeMap<String, String> = std::env::vars().collect();
        env_map.insert("SSHBOSS_CONFIG_DIR".into(), config.display().to_string());
        env_map.insert("WEBKIT_DISABLE_COMPOSITING_MODE".into(), "1".into());
        env_map.insert("WEBKIT_DISABLE_DMABUF_RENDERER".into(), "1".into());
        env_map.insert("LIBGL_ALWAYS_SOFTWARE".into(), "1".into());
        env_map.insert("NO_AT_BRIDGE".into(), "0".into());
        env_map.insert("HOME".into(), home.display().to_string());

        let wm = Command::new("openbox")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn openbox: {e}"))?;
        procs.wm = Some(wm);

        let log_path = root.join("gui.log");
        File::create(&log_path).map_err(|e| format!("create gui.log: {e}"))?;

        procs.app = Some(spawn_gui(&app_exe, &env_map, home, &log_path)?);
        let win = wait_for_gui_window(
            procs.app.as_mut().unwrap(),
            Some(&log_path),
            "application exited: ",
            "window not found: ",
        )?;
        run_checked("xdotool", &["windowactivate", "--sync", &win])?;
        settle_new_window();
        run_checked("xdotool", &["type", "correct vault password"])?;
        run_checked("xdotool", &["key", "Tab"])?;
        run_checked("xdotool", &["type", "correct vault password"])?;
        run_checked("xdotool", &["key", "Return"])?;
        thread::sleep(Duration::from_secs(10));

        let mut client = AtspiClient::connect()?;
        let desktop = client.desktop();

        // A second process with a different config root bypasses single-instance
        // activation but still must not acquire the same executable-relative vault.
        let second_config = root.join("second-config");
        fs::create_dir_all(&second_config).map_err(|e| format!("mkdir second-config: {e}"))?;
        let mut second_env = env_map.clone();
        second_env.insert(
            "SSHBOSS_CONFIG_DIR".into(),
            second_config.display().to_string(),
        );
        let vault_path = appdir.join("sshboss.dat");
        let stable = fs::read(&vault_path).map_err(|e| format!("read {}: {e}", vault_path.display()))?;
        procs.second = Some(spawn_gui(&app_exe, &second_env, home, &log_path)?);
        let win2 = wait_for_gui_window(
            procs.second.as_mut().unwrap(),
            None,
            "second process exited unexpectedly",
            "second process window not found",
        )?;
        run_checked("xdotool", &["windowactivate", "--sync", &win2])?;
        settle_new_window();
        run_checked("xdotool", &["type", "correct vault password"])?;
        run_checked("xdotool", &["key", "Return"])?;

        let mut polls = 0;
        wait_for(
            &mut client,
            &desktop,
            "second instance vault lock refusal",
            90,
            |c| {
                // Submitting again is harmless: only the visible refusal counts,
                // and the prompt still holds the same password.
                polls += 1;
                if polls % 25 == 0 {
                    println!("::notice title=Concurrent native vault::No refusal yet; submitting again");
                    let _ = run_checked("xdotool", &["key", "Return"]);
                }
                for obj in c.showing_nodes(&desktop) {
                    if let Ok(name) = c.name(&obj) {
                        if name.contains("The application vault is in use by another window or process") {
                            return Some(());
                        }
                    }
                    if let Ok(txt) = c.get_text(&obj, 0, -1) {
                        if txt.contains("The application vault is in use by another window or process") {
                            return Some(());
                        }
                    }
                }
                None
            },
        )?;
        let current_vault = fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        if current_vault != stable {
            return Err("second process changed locked vault".into());
        }
        if let Some(mut second) = procs.second.take() {
            terminate_process(&mut second, Duration::from_secs(20));
        }
        run_checked("xdotool", &["windowactivate", "--sync", &win])?;
        println!(
            "::notice title=Concurrent native vault::Different configuration roots cannot unlock the same active vault"
        );

        click(&mut client, &desktop, "Site Manager", None)?;
        thread::sleep(Duration::from_secs(2));
        settext(&mut client, &desktop, "Site name:", "smoke-site")?;
        settext(&mut client, &desktop, "Host name:", "smoke.example.test")?;
        settext(&mut client, &desktop, "User Password:", "site-secret-smoke")?;
        let before = fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        click(&mut client, &desktop, "Save", None)?;
        wait_for(&mut client, &desktop, "saved site", 45, |_| {
            fs::read(&vault_path).ok().filter(|b| b != &before).map(|_| ())
        })?;
        run_checked("xdotool", &["key", "Escape"])?;
        thread::sleep(Duration::from_secs(1));

        click(&mut client, &desktop, "Options", None)?;
        click(&mut client, &desktop, "Backup and restore…", None)?;
        thread::sleep(Duration::from_secs(1));
        settext(
            &mut client,
            &desktop,
            "Backup password (export or restore):",
            "independent backup password",
        )?;
        settext(
            &mut client,
            &desktop,
            "Confirm password (export):",
            "independent backup password",
        )?;
        click(&mut client, &desktop, "Export encrypted backup", None)?;
        let backup = wait_for(&mut client, &desktop, "backup export", 90, |_| {
            first_backup_in(home)
        })?;
        *observed_backup = Some(backup.clone());
        let data = fs::read(&backup).map_err(|e| format!("read backup {}: {e}", backup.display()))?;
        if !data.starts_with(b"sshboss-")
            || data
                .windows(b"site-secret-smoke".len())
                .any(|w| w == b"site-secret-smoke")
        {
            return Err("invalid or plaintext backup".into());
        }
        println!("::notice title=Native backup::Saved encrypted backup through native GUI");

        run_checked("xdotool", &["key", "Escape"])?;
        thread::sleep(Duration::from_secs(1));
        click(&mut client, &desktop, "Site Manager", None)?;
        thread::sleep(Duration::from_secs(1));
        settext(&mut client, &desktop, "Site name:", "after-backup-site")?;
        settext(&mut client, &desktop, "Host name:", "after.example.test")?;
        let before = fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        click(&mut client, &desktop, "Save", None)?;
        wait_for(&mut client, &desktop, "second site saved", 45, |_| {
            fs::read(&vault_path).ok().filter(|b| b != &before).map(|_| ())
        })?;
        let after = fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        run_checked("xdotool", &["key", "Escape"])?;
        thread::sleep(Duration::from_secs(1));
        click(&mut client, &desktop, "Options", None)?;
        click(&mut client, &desktop, "Backup and restore…", None)?;
        thread::sleep(Duration::from_secs(1));

        let client_cell = RefCell::new(client);
        select_existing_file(
            &backup,
            2,
            || {
                let mut c = client_cell.borrow_mut();
                click(&mut c, &desktop, "Backup file (restore):", None)?;
                wait_for(&mut c, &desktop, "file chooser open", 45, |cl| {
                    find_node(cl, &desktop, "Select File", Some("file chooser"))
                })
                .map(|_| ())
            },
            |value| {
                let chooser = {
                    let mut c = client_cell.borrow_mut();
                    wait_for(&mut c, &desktop, "restore chooser", 45, |cl| {
                        find_node(cl, &desktop, "Select File", Some("file chooser"))
                    })?
                };
                let start = Instant::now();
                enter_verified_path(
                    value,
                    || {
                        let out = Command::new("xdotool")
                            .args(["search", "--onlyvisible", "--name", "^Select File$"])
                            .output()
                            .map_err(|e| format!("xdotool search chooser: {e}"))?;
                        if !out.status.success() {
                            return Err("restore chooser window is missing or ambiguous".into());
                        }
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let windows: Vec<&str> =
                            stdout.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
                        if windows.len() != 1 {
                            return Err("restore chooser window is missing or ambiguous".into());
                        }
                        run_checked("xdotool", &["windowactivate", "--sync", windows[0]])
                    },
                    || run_checked("xdotool", &["key", "--clearmodifiers", "ctrl+l"]),
                    || {
                        wait_for_location(
                            || {
                                let refs = client_cell.borrow_mut().showing_nodes(&chooser);
                                let candidates = refs.into_iter().map(|obj| LiveAtspiNode {
                                    client: &client_cell,
                                    obj,
                                });
                                focused_location_entry(candidates, STATE_FOCUSED)
                                    .map(|n| n.obj)
                            },
                            || {
                                let refs = client_cell.borrow_mut().showing_nodes(&chooser);
                                let candidates = refs.into_iter().map(|obj| LiveAtspiNode {
                                    client: &client_cell,
                                    obj,
                                });
                                location_diagnostics(candidates, STATE_FOCUSED, 24)
                            },
                            |details| {
                                let msg = if details.is_empty() {
                                    "no input nodes observed".to_string()
                                } else {
                                    details.join(" | ")
                                };
                                println!("::notice title=Chooser input metadata::{msg}");
                            },
                            45.0,
                            0.2,
                            || start.elapsed().as_secs_f64(),
                            |secs| thread::sleep(Duration::from_secs_f64(secs)),
                        )
                        .map(Some)
                        .map_err(|e| e.to_string())
                    },
                    |entry, text| client_cell.borrow_mut().set_text_contents(entry, text),
                    |entry| client_cell.borrow_mut().get_text(entry, 0, -1),
                    || {
                        let mut c = client_cell.borrow_mut();
                        let button = wait_for(&mut c, &desktop, "chooser Open button", 45, |cl| {
                            cl.showing_nodes(&chooser).into_iter().find(|obj| {
                                cl.name(obj).ok().as_deref() == Some("Open")
                                    && cl.role_name(obj).ok().as_deref() == Some("push button")
                                    && cl.has_state(obj, STATE_SENSITIVE) == Ok(true)
                            })
                        })?;
                        act_node(&mut c, &button, "Open")
                    },
                )
            },
            || {
                let mut c = client_cell.borrow_mut();
                wait_for(&mut c, &desktop, "file chooser close", 45, |cl| {
                    find_node(cl, &desktop, "Select File", Some("file chooser"))
                        .is_none()
                        .then_some(())
                })
            },
            || {
                for _ in 0..3 {
                    let still_open = {
                        let mut c = client_cell.borrow_mut();
                        find_node(&mut c, &desktop, "Select File", Some("file chooser")).is_some()
                    };
                    if !still_open {
                        break;
                    }
                    run_checked("xdotool", &["key", "Escape"])?;
                    thread::sleep(Duration::from_secs(1));
                }
                let mut c = client_cell.borrow_mut();
                wait_for(&mut c, &desktop, "chooser dismissal", 45, |cl| {
                    find_node(cl, &desktop, "Select File", Some("file chooser"))
                        .is_none()
                        .then_some(())
                })
            },
            |message| {
                println!("::notice title=Native chooser retry::{message}");
            },
        )
        .map_err(|e| e.to_string())?;
        let mut client = client_cell.into_inner();

        settext(
            &mut client,
            &desktop,
            "Backup password (export or restore):",
            "incorrect backup password",
        )?;
        click(&mut client, &desktop, "Read and review backup", None)?;
        thread::sleep(Duration::from_secs(8));

        let mut texts = Vec::new();
        for obj in client.showing_nodes(&desktop) {
            if let Ok(content) = client.get_text(&obj, 0, -1) {
                if !content.is_empty() {
                    let lower = content.to_ascii_lowercase();
                    if [
                        "wrong backup",
                        "choose a full backup",
                        "confirm replacing",
                        "restore failed",
                        "corrupted backup",
                    ]
                    .iter()
                    .any(|k| lower.contains(k))
                    {
                        texts.push(prefix_chars(&content, 300).to_string());
                    }
                }
            }
        }
        if !texts
            .iter()
            .any(|t| t.contains("Wrong backup password or corrupted backup"))
        {
            return Err(format!(
                "Wrong backup password was not rejected: {}",
                texts.join(" | ")
            ));
        }
        if fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))? != after {
            return Err("Wrong backup password changed the vault".into());
        }

        settext(
            &mut client,
            &desktop,
            "Backup password (export or restore):",
            "independent backup password",
        )?;
        click(&mut client, &desktop, "Read and review backup", None)?;
        replace_backup_categories(&mut client, &desktop)?;
        click(&mut client, &desktop, "Restore backup", None)?;
        wait_for(&mut client, &desktop, "successful restore", 90, |_| {
            fs::read(&vault_path).ok().filter(|b| b != &after).map(|_| ())
        })?;
        if fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))? == after {
            return Err("Restore did not replace vault".into());
        }
        run_checked("xdotool", &["key", "Escape"])?;
        thread::sleep(Duration::from_secs(1));
        wait_for(&mut client, &desktop, "restored original site", 45, |c| {
            c.showing_nodes(&desktop)
                .into_iter()
                .any(|o| c.name(&o).is_ok_and(|n| n.starts_with("smoke-site SFTP")))
                .then_some(())
        })?;
        let retained_later = client
            .showing_nodes(&desktop)
            .into_iter()
            .any(|o| client.name(&o).is_ok_and(|n| n.starts_with("after-backup-site SFTP")));
        if retained_later {
            return Err("Restore retained later session".into());
        }
        println!(
            "::notice title=Native restore::Wrong password preserved vault and correct password restored the original site"
        );

        click(&mut client, &desktop, "Preferences", None)?;
        thread::sleep(Duration::from_secs(1));
        click(&mut client, &desktop, "Confirmations & Logging", None)?;
        thread::sleep(Duration::from_secs(1));
        click(&mut client, &desktop, "Change vault password…", None)?;
        thread::sleep(Duration::from_secs(1));

        let old = fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        settext(
            &mut client,
            &desktop,
            "Current vault password:",
            "incorrect vault password",
        )?;
        settext(&mut client, &desktop, "New vault password:", "new vault password")?;
        settext(
            &mut client,
            &desktop,
            "Confirm new vault password:",
            "new vault password",
        )?;
        click(
            &mut client,
            &desktop,
            "Change vault password",
            Some("push button"),
        )?;
        thread::sleep(Duration::from_secs(5));
        if fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))? != old {
            return Err("Wrong vault password changed the vault".into());
        }

        settext(
            &mut client,
            &desktop,
            "Current vault password:",
            "correct vault password",
        )?;
        settext(&mut client, &desktop, "New vault password:", "new vault password")?;
        settext(
            &mut client,
            &desktop,
            "Confirm new vault password:",
            "new vault password",
        )?;
        click(
            &mut client,
            &desktop,
            "Change vault password",
            Some("push button"),
        )?;
        wait_for(&mut client, &desktop, "native password change", 90, |_| {
            fs::read(&vault_path).ok().filter(|b| b != &old).map(|_| ())
        })?;
        thread::sleep(Duration::from_secs(3));

        if let Some(mut app) = procs.app.take() {
            terminate_process(&mut app, Duration::from_secs(20));
        }
        procs.app = Some(spawn_gui(&app_exe, &env_map, home, &log_path)?);
        let win_restart = wait_for_gui_window(
            procs.app.as_mut().unwrap(),
            None,
            "application exited on restart",
            "window did not restart",
        )?;
        run_checked("xdotool", &["windowactivate", "--sync", &win_restart])?;
        settle_new_window();
        run_checked("xdotool", &["type", "correct vault password"])?;
        run_checked("xdotool", &["key", "Return"])?;
        thread::sleep(Duration::from_secs(5));

        let lock_path = appdir.join("sshboss.dat.lock");
        if is_container_locked(&lock_path)? {
            return Err("Old password unlocked rekeyed vault".into());
        }
        run_checked("xdotool", &["type", "new vault password"])?;
        run_checked("xdotool", &["key", "Return"])?;
        wait_for(&mut client, &desktop, "new password unlock", 90, |_| {
            is_container_locked(&lock_path).ok().filter(|&b| b).map(|_| ())
        })?;
        println!(
            "::notice title=Native password change::New password unlocks after restart; old password is rejected"
        );

        // Move the executable and vault together only after the first process exits.
        // Use a different config root to prove the saved site came from the vault.
        if let Some(mut app) = procs.app.take() {
            terminate_process(&mut app, Duration::from_secs(20));
        }
        let original = fs::read(&vault_path).map_err(|e| format!("read vault: {e}"))?;
        let moved = root.join("moved app");
        fs::create_dir_all(&moved).map_err(|e| format!("mkdir moved app: {e}"))?;
        let moved_exe = moved.join("sshboss-gui");
        let moved_vault = moved.join("sshboss.dat");
        copy_preserving_mode(&app_exe, &moved_exe)?;
        copy_preserving_mode(&vault_path, &moved_vault)?;

        let moved_config = root.join("moved config");
        fs::create_dir_all(&moved_config).map_err(|e| format!("mkdir moved config: {e}"))?;
        let mut moved_env = env_map;
        moved_env.insert(
            "SSHBOSS_CONFIG_DIR".into(),
            moved_config.display().to_string(),
        );
        procs.app = Some(spawn_gui(&moved_exe, &moved_env, home, &log_path)?);
        let win_moved = wait_for_gui_window(
            procs.app.as_mut().unwrap(),
            None,
            "moved application exited",
            "moved application window not found",
        )?;
        run_checked("xdotool", &["windowactivate", "--sync", &win_moved])?;
        settle_new_window();
        run_checked("xdotool", &["type", "new vault password"])?;
        run_checked("xdotool", &["key", "Return"])?;
        wait_for(
            &mut client,
            &desktop,
            "saved site after moving executable and vault",
            90,
            |c| {
                c.showing_nodes(&desktop)
                    .into_iter()
                    .any(|o| c.name(&o).is_ok_and(|n| n.starts_with("smoke-site SFTP")))
                    .then_some(())
            },
        )?;
        if fs::read(&vault_path).map_err(|e| format!("read original vault: {e}"))? != original {
            return Err("Moving the app changed the original vault".into());
        }
        let moved_meta = fs::metadata(&moved_vault)
            .map_err(|e| format!("stat moved vault: {e}"))?;
        let (_, _, raw_mode) =
            sshboss_platform::gui_os::metadata_posix_ids_and_mode(&moved_meta);
        if (raw_mode & 0o777) != 0o600 {
            return Err("Moved vault permissions are not private".into());
        }
        if moved_config.join("sshboss.dat").exists() || home.join("sshboss.dat").exists() {
            return Err("Vault created in wrong directory".into());
        }
        println!(
            "::notice title=Portable move::Moved executable and vault reopened with saved site using a new configuration directory"
        );
        Ok(())
    }
}

pub fn run_desktop_vault_lifecycle_smoke(gui_binary: &Path) -> Result<(), String> {
    smoke_impl::run(gui_binary)
}

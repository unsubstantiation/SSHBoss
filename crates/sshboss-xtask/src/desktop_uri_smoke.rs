//! Desktop discovery, scheme selection, and URI delivery smoke harness for a
//! custom-prefix Linux install (`desktop-uri-smoke`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use sshboss_platform::harness_os::{file_unix_mode, send_unix_signal};

pub const REQUIRED_TOOLS: &[&str] = &[
    "update-desktop-database",
    "xdg-mime",
    "gio",
    "xvfb-run",
];

fn find_on_path(tool: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(tool);
        if cand.is_file() {
            if let Ok(mode) = file_unix_mode(&cand) {
                if (mode & 0o111) != 0 {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn fail(label: &str, msg: &str) -> Result<(), String> {
    Err(format!("::error::[{label}] {msg}"))
}

fn require_tool(label: &str, tool: &str) -> Result<(), String> {
    if find_on_path(tool).is_none() {
        fail(
            label,
            &format!("{tool} is not installed, so this claim cannot be made here"),
        )
    } else {
        Ok(())
    }
}

fn notice(label: &str, msg: &str) {
    let escaped = msg.replace('%', "%25").replace('\r', "%0D").replace('\n', " ");
    println!("::notice::[{label}] {escaped}");
}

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

fn parse_gio_mime_default(output: &str) -> String {
    // Matches `Default application for “...”: <entry>` or `Default application for "...": <entry>`
    let prefix = "Default application for ";
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            if let Some((_, rhs)) = rest.rsplit_once(": ") {
                return rhs.trim().to_string();
            }
        }
    }
    String::new()
}

fn selection_evidence(
    label: &str,
    scheme: &str,
    xdg_config_home: &Path,
    xdg_data_home: &Path,
    xdg_data_dirs: &str,
    cache: &Path,
    selected: &str,
) {
    notice(
        label,
        &format!("XDG_CONFIG_HOME={}", xdg_config_home.display()),
    );
    notice(label, &format!("XDG_DATA_DIRS={xdg_data_dirs}"));
    let needle = format!("{scheme}=");
    for list in [
        xdg_config_home.join("mimeapps.list"),
        xdg_data_home.join("applications/mimeapps.list"),
        PathBuf::from("/usr/share/applications/mimeapps.list"),
    ] {
        if list.is_file() {
            let content = fs::read_to_string(&list).unwrap_or_default();
            let row = content
                .lines()
                .find(|l| l.contains(&needle))
                .unwrap_or("no row for scheme");
            let summary = if row == "no row for scheme" {
                format!("no row for {scheme}")
            } else {
                row.to_string()
            };
            notice(label, &format!("{}: {summary}", list.display()));
        } else {
            notice(label, &format!("{}: absent", list.display()));
        }
    }
    notice(
        label,
        &format!("xdg-mime query default {scheme} -> '{selected}'"),
    );
    if find_on_path("gio").is_some() {
        if let Ok(out) = Command::new("gio")
            .args(["mime", scheme])
            .env("XDG_CONFIG_HOME", xdg_config_home)
            .env("XDG_DATA_HOME", xdg_data_home)
            .env("XDG_DATA_DIRS", xdg_data_dirs)
            .output()
        {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let top3: String = combined.lines().take(3).collect::<Vec<_>>().join("|");
            notice(label, &format!("gio mime {scheme} -> {top3}"));
        }
    }
    let cache_text = fs::read_to_string(cache).unwrap_or_default();
    let cache_row = cache_text
        .lines()
        .find(|l| l.contains(&needle))
        .unwrap_or("no row");
    notice(label, &format!("{}: {cache_row}", cache.display()));
}

fn find_procs_for_exe(wanted: &Path, raw_exe: &Path) -> Vec<(u32, String)> {
    let mut matches = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return matches;
    };
    let raw_str = raw_exe.to_string_lossy();
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let proc_dir = entry.path();
        let exe_matches = fs::canonicalize(proc_dir.join("exe"))
            .map(|p| p == wanted)
            .unwrap_or(false);
        let cmdline_raw = fs::read(proc_dir.join("cmdline")).unwrap_or_default();
        let cmdline_str = cmdline_raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        if exe_matches || (!raw_str.is_empty() && cmdline_str.starts_with(raw_str.as_ref())) {
            matches.push((pid, cmdline_str));
        }
    }
    matches
}

struct LaunchProcs {
    wm: Option<Child>,
    app_pids: Vec<u32>,
    wanted: PathBuf,
    executable: PathBuf,
}

impl Drop for LaunchProcs {
    fn drop(&mut self) {
        for &pid in &self.app_pids {
            let _ = send_unix_signal(pid, "TERM");
        }
        for (pid, _) in find_procs_for_exe(&self.wanted, &self.executable) {
            let _ = send_unix_signal(pid, "TERM");
        }
        if let Some(mut wm) = self.wm.take() {
            let _ = send_unix_signal(wm.id(), "TERM");
            let _ = wm.kill();
            let _ = wm.wait();
        }
    }
}

fn diagnose_missing_window(
    label: &str,
    how: &str,
    budget: u32,
    wanted: &Path,
    executable: &Path,
) {
    eprintln!("[{label}] {how}: no SSHBoss window within {budget} seconds");
    match Command::new("xdotool")
        .args(["search", "--name", "", "getwindowname", "%@"])
        .output()
    {
        Ok(out) if out.status.success() && !out.stdout.is_empty() => {
            eprint!("{}", String::from_utf8_lossy(&out.stdout));
        }
        _ => eprintln!("  (no windows at all)"),
    }
    let procs = find_procs_for_exe(wanted, executable);
    if procs.is_empty() {
        eprintln!("  (no process from {})", executable.display());
    } else {
        for (pid, cmd) in procs {
            eprintln!("  {pid} {cmd}");
        }
    }
    if find_on_path("gio").is_some() {
        if let Ok(out) = Command::new("gio").arg("version").output() {
            eprint!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

fn attribute_delivery(
    label: &str,
    how: &str,
    uri: &str,
    budget: u32,
    wanted: &Path,
    executable: &Path,
    app_pids: &mut Vec<u32>,
) -> Result<(), String> {
    let mut window = String::new();
    for _ in 0..budget {
        if let Ok(out) = Command::new("xdotool")
            .args(["search", "--onlyvisible", "--name", "^SSHBoss"])
            .output()
        {
            if out.status.success() {
                if let Some(first) = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .find(|l| !l.trim().is_empty())
                {
                    window = first.trim().to_string();
                    break;
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if window.is_empty() {
        diagnose_missing_window(label, how, budget, wanted, executable);
        return Err(format!("{how}: no SSHBoss window within {budget} seconds"));
    }

    let pid_str = Command::new("xdotool")
        .args(["getwindowpid", &window])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if pid_str.is_empty() {
        return fail(label, &format!("{how}: window {window} reports no owning process"));
    }
    let Ok(pid) = pid_str.parse::<u32>() else {
        return fail(label, &format!("{how}: window {window} reported invalid pid {pid_str}"));
    };
    let Ok(exe) = fs::canonicalize(format!("/proc/{pid}/exe")) else {
        return fail(
            label,
            &format!("{how}: /proc/{pid}/exe could not be read, so the window is not attributable"),
        );
    };
    if exe != wanted {
        return fail(
            label,
            &format!(
                "{how}: the window belongs to {}, not the prefix executable {}",
                exe.display(),
                wanted.display()
            ),
        );
    }
    app_pids.push(pid);
    println!(
        "[{label}] {how} delivered {uri} to window {window}, pid {pid}, {}",
        exe.display()
    );
    Ok(())
}

fn run_inside_xvfb(
    prefix: &Path,
    label: &str,
    uri: &str,
    budget: u32,
    wm_budget: u32,
) -> Result<(), String> {
    let executable = prefix.join("bin/sshboss-gui");
    let wanted = fs::canonicalize(&executable)
        .map_err(|e| format!("::error::[{label}] canonicalize {}: {e}", executable.display()))?;

    let wm = Command::new("openbox")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("::error::[{label}] spawn openbox: {e}"))?;

    let mut procs = LaunchProcs {
        wm: Some(wm),
        app_pids: Vec::new(),
        wanted: wanted.clone(),
        executable: executable.clone(),
    };

    let mut managed = false;
    for _ in 0..wm_budget {
        if Command::new("xprop")
            .args(["-root", "_NET_SUPPORTED"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            managed = true;
            break;
        }
        if let Some(wm_proc) = procs.wm.as_mut() {
            if wm_proc.try_wait().ok().flatten().is_some() {
                return fail(label, "the window manager exited before managing the screen");
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !managed
        && !Command::new("xprop")
            .args(["-root", "_NET_SUPPORTED"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    {
        return fail(label, "the window manager never managed the screen");
    }

    let entry_path = prefix.join("share/applications/sshboss.desktop");
    let launch_out = Command::new("gio")
        .arg("launch")
        .arg(&entry_path)
        .arg(uri)
        .output()
        .map_err(|e| format!("::error::[{label}] gio launch: {e}"))?;
    if !launch_out.status.success() {
        eprint!(
            "{}{}",
            String::from_utf8_lossy(&launch_out.stdout),
            String::from_utf8_lossy(&launch_out.stderr)
        );
        return fail(label, "gio launch of the prefix's entry failed");
    }
    attribute_delivery(
        label,
        "the named entry",
        uri,
        budget,
        &wanted,
        &executable,
        &mut procs.app_pids,
    )?;

    for &pid in &procs.app_pids {
        let _ = send_unix_signal(pid, "TERM");
    }
    for (pid, _) in find_procs_for_exe(&wanted, &executable) {
        let _ = send_unix_signal(pid, "TERM");
    }
    for _ in 0..30 {
        let visible = Command::new("xdotool")
            .args(["search", "--onlyvisible", "--name", "^SSHBoss"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !visible {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }

    let open_out = Command::new("gio")
        .arg("open")
        .arg(uri)
        .output()
        .map_err(|e| format!("::error::[{label}] gio open: {e}"))?;
    if !open_out.status.success() {
        eprint!(
            "{}{}",
            String::from_utf8_lossy(&open_out.stdout),
            String::from_utf8_lossy(&open_out.stderr)
        );
        return fail(
            label,
            &format!("gio open of {uri} failed, so the selected handler did not run"),
        );
    }
    attribute_delivery(
        label,
        "the database's selection",
        uri,
        budget,
        &wanted,
        &executable,
        &mut procs.app_pids,
    )?;
    Ok(())
}

pub fn run_desktop_uri_smoke(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("--inside-xvfb") {
        if args.len() != 6 {
            return Err("internal --inside-xvfb expects 5 parameters".to_string());
        }
        let prefix = PathBuf::from(&args[1]);
        let label = &args[2];
        let uri = &args[3];
        let budget: u32 = args[4]
            .parse()
            .map_err(|_| format!("invalid budget: {}", args[4]))?;
        let wm_budget: u32 = args[5]
            .parse()
            .map_err(|_| format!("invalid wm_budget: {}", args[5]))?;
        return run_inside_xvfb(&prefix, label, uri, budget, wm_budget);
    }

    if args.len() != 2 {
        return Err("usage: sshboss-xtask desktop-uri-smoke <PREFIX> <LABEL>".to_string());
    }
    let prefix = PathBuf::from(&args[0]);
    let label = args[1].as_str();
    let uri = std::env::var("SSHBOSS_URI_SMOKE_URI")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "sftp://example.invalid/".to_string());
    let scheme = std::env::var("SSHBOSS_URI_SMOKE_SCHEME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "x-scheme-handler/sftp".to_string());
    let budget: u32 = std::env::var("SSHBOSS_URI_SMOKE_BUDGET")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    let wm_budget: u32 = std::env::var("SSHBOSS_URI_SMOKE_WM_BUDGET")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);

    let entry = prefix.join("share/applications/sshboss.desktop");
    let executable = prefix.join("bin/sshboss-gui");
    let executable_str = executable.to_string_lossy();

    if !entry.is_file() {
        return fail(label, &format!("no desktop entry at {}", entry.display()));
    }
    let is_exec = executable.is_file()
        && file_unix_mode(&executable)
            .map(|m| (m & 0o111) != 0)
            .unwrap_or(false);
    if !is_exec {
        return fail(
            label,
            &format!("the entry's executable {} is not executable", executable.display()),
        );
    }

    let entry_text = crate::read_text_lf(&entry)
        .map_err(|e| format!("::error::[{label}] read {}: {e}", entry.display()))?;

    let exec_line = entry_text
        .lines()
        .find_map(|l| l.strip_prefix("Exec="))
        .unwrap_or("");
    if exec_line.is_empty() {
        return fail(label, "the entry has no Exec line");
    }
    if exec_line.contains("debian/")
        || exec_line.contains("/DEBIAN/")
        || (exec_line.contains("tmp") && exec_line.contains("/debian"))
    {
        return fail(
            label,
            &format!("Exec leaked a packaging or staging path: {exec_line}"),
        );
    }
    if !exec_line.contains(executable_str.as_ref()) {
        return fail(
            label,
            &format!("Exec does not name the prefix executable: {exec_line}"),
        );
    }
    if !exec_line.contains("%u") {
        return fail(
            label,
            &format!(
                "Exec takes no URL argument, so a scheme delivery has nowhere to go: {exec_line}"
            ),
        );
    }

    let try_line = entry_text
        .lines()
        .find_map(|l| l.strip_prefix("TryExec="))
        .unwrap_or("");
    if try_line.is_empty() {
        return fail(label, "the entry has no TryExec line");
    }
    if !try_line.starts_with('/') {
        return fail(
            label,
            &format!("TryExec is a PATH lookup rather than the prefix executable: {try_line}"),
        );
    }

    let mime_re = Regex::new(&format!(r"(?m)^MimeType=.*{};", regex::escape(&scheme))).unwrap();
    if !mime_re.is_match(&entry_text) {
        return fail(
            label,
            &format!(
                "the entry does not advertise {scheme}, so the database cannot select it"
            ),
        );
    }
    if !entry_text.lines().any(|l| l.starts_with("Icon=")) {
        return fail(label, "the entry has no Icon line");
    }

    if find_on_path("desktop-file-validate").is_some() {
        let val_out = Command::new("desktop-file-validate")
            .arg(&entry)
            .output()
            .map_err(|e| format!("::error::[{label}] desktop-file-validate: {e}"))?;
        if !val_out.status.success() {
            eprint!(
                "{}{}",
                String::from_utf8_lossy(&val_out.stdout),
                String::from_utf8_lossy(&val_out.stderr)
            );
            return fail(
                label,
                &format!("desktop-file-validate refused {}", entry.display()),
            );
        }
    }

    let xdg_data_home = create_temp_dir("sshboss-uri-data")?;
    let _data_guard = TempDirGuard(xdg_data_home.clone());
    let xdg_config_home = create_temp_dir("sshboss-uri-config")?;
    let _cfg_guard = TempDirGuard(xdg_config_home.clone());

    let existing_data_dirs = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    let xdg_data_dirs = format!("{}:{existing_data_dirs}", prefix.join("share").display());

    require_tool(label, "update-desktop-database")?;
    require_tool(label, "xdg-mime")?;
    require_tool(label, "gio")?;

    let apps_dir = prefix.join("share/applications");
    let udb_status = Command::new("update-desktop-database")
        .arg(&apps_dir)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_DIRS", &xdg_data_dirs)
        .status()
        .map_err(|e| format!("::error::[{label}] update-desktop-database: {e}"))?;
    if !udb_status.success() {
        return fail(
            label,
            &format!("update-desktop-database refused {}", apps_dir.display()),
        );
    }

    let cache = apps_dir.join("mimeinfo.cache");
    if !cache.is_file() {
        return fail(
            label,
            "no mimeinfo.cache was written for the prefix's applications directory",
        );
    }
    let cache_text = crate::read_text_lf(&cache).unwrap_or_default();
    let cache_re =
        Regex::new(&format!(r"(?m)^{}=.*sshboss\.desktop", regex::escape(&scheme))).unwrap();
    if !cache_re.is_match(&cache_text) {
        return fail(
            label,
            &format!(
                "the prefix's mimeinfo.cache does not list sshboss.desktop for {scheme}: {}",
                cache_text.trim()
            ),
        );
    }

    let mime_default = Command::new("xdg-mime")
        .args(["default", "sshboss.desktop", &scheme])
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_DIRS", &xdg_data_dirs)
        .status()
        .map_err(|e| format!("::error::[{label}] xdg-mime default: {e}"))?;
    if !mime_default.success() {
        return fail(
            label,
            &format!("the desktop refused to make sshboss.desktop the default for {scheme}"),
        );
    }

    let registered = xdg_config_home.join("mimeapps.list");
    if !registered.is_file() {
        selection_evidence(
            label,
            &scheme,
            &xdg_config_home,
            &xdg_data_home,
            &xdg_data_dirs,
            &cache,
            "",
        );
        return fail(
            label,
            &format!(
                "the desktop accepted the registration but wrote no {}",
                registered.display()
            ),
        );
    }
    let reg_text = crate::read_text_lf(&registered).unwrap_or_default();
    let reg_re =
        Regex::new(&format!(r"(?m)^{}=sshboss\.desktop", regex::escape(&scheme))).unwrap();
    if !reg_re.is_match(&reg_text) {
        selection_evidence(
            label,
            &scheme,
            &xdg_config_home,
            &xdg_data_home,
            &xdg_data_dirs,
            &cache,
            "",
        );
        return fail(
            label,
            &format!(
                "the registration in {} does not name sshboss.desktop for {scheme}: {}",
                registered.display(),
                reg_text.trim()
            ),
        );
    }

    let selected = Command::new("xdg-mime")
        .args(["query", "default", &scheme])
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_DIRS", &xdg_data_dirs)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    let gio_mime_out = Command::new("gio")
        .args(["mime", &scheme])
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_DIRS", &xdg_data_dirs)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let resolved = parse_gio_mime_default(&gio_mime_out);
    if resolved != "sshboss.desktop" {
        selection_evidence(
            label,
            &scheme,
            &xdg_config_home,
            &xdg_data_home,
            &xdg_data_dirs,
            &cache,
            &selected,
        );
        return fail(
            label,
            &format!("the desktop resolved '{resolved}' for {scheme}, not sshboss.desktop"),
        );
    }
    if selected != "sshboss.desktop" {
        notice(
            label,
            &format!(
                "xdg-mime query default answered '{selected}' for {scheme} while {} names sshboss.desktop and gio resolves it, so the query is reported rather than asserted: the delivery below goes through gio",
                registered.display()
            ),
        );
    }
    println!("[{label}] the prefix's entry is discovered and selected for {scheme}");

    require_tool(label, "xvfb-run")?;
    let self_exe =
        std::env::current_exe().map_err(|e| format!("::error::[{label}] current_exe: {e}"))?;
    let out = Command::new("xvfb-run")
        .arg("-a")
        .arg(&self_exe)
        .arg("desktop-uri-smoke")
        .arg("--inside-xvfb")
        .arg(&prefix)
        .arg(label)
        .arg(&uri)
        .arg(budget.to_string())
        .arg(wm_budget.to_string())
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_DIRS", &xdg_data_dirs)
        .output()
        .map_err(|e| format!("::error::[{label}] xvfb-run: {e}"))?;

    print!("{}", String::from_utf8_lossy(&out.stdout));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        return Err(String::new());
    }

    println!("[{label}] the prefix install is discovered, selected and delivered: {uri}");
    Ok(())
}

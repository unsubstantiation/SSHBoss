//! Packaged integration smokes for Linux file-manager actions, Debian `dpkg`
//! upgrade/remove/purge lifecycle, Windows Explorer `Send To`, and Windows URL
//! handler registration.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::desktop_smokes::check_shell_upload_manifest;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let base = std::env::var_os("RUNNER_TEMP")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = base.join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bounded(
    mut cmd: Command,
    label: &str,
    timeout: Duration,
) -> Result<(i32, String, String), String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn {label}: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        if child
            .try_wait()
            .map_err(|e| format!("wait {label}: {e}"))?
            .is_some()
        {
            let out = child
                .wait_with_output()
                .map_err(|e| format!("collect {label}: {e}"))?;
            return Ok((
                out.status.code().unwrap_or(1),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{label} did not exit within {}s", timeout.as_secs()));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn rewrite_debian_control_version(control_text: &str, new_version: &str) -> Result<String, String> {
    let mut replaced = false;
    let mut out = String::with_capacity(control_text.len() + 32);
    for line in control_text.split_inclusive('\n') {
        if !replaced && line.starts_with("Version:") {
            out.push_str("Version: ");
            out.push_str(new_version);
            if line.ends_with('\n') {
                out.push('\n');
            }
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    if !replaced {
        return Err("DEBIAN/control has no Version: field".into());
    }
    Ok(out)
}

pub fn find_built_deb_in_dir(parent_dir: &Path) -> Result<PathBuf, String> {
    let entries = fs::read_dir(parent_dir)
        .map_err(|e| format!("read {}: {e}", parent_dir.display()))?;
    let mut candidates: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("sshboss_") && n.ends_with(".deb"))
        })
        .collect();
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .ok_or_else(|| format!("no sshboss_*.deb found under {}", parent_dir.display()))
}

fn parse_binary_arg(subcmd: &str, args: &[String]) -> Result<PathBuf, String> {
    let mut binary: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(format!("{subcmd}: --binary requires an executable path"));
                };
                binary = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && binary.is_none() => {
                binary = Some(PathBuf::from(other));
            }
            other => return Err(format!("unknown {subcmd} flag: {other}")),
        }
        i += 1;
    }
    binary.ok_or_else(|| format!("usage: cargo xtask {subcmd} --binary <EXE>"))
}

pub fn run_desktop_file_manager_smoke(args: &[String]) -> Result<(), String> {
    let bin = if args.is_empty() {
        PathBuf::from("sshboss-gui")
    } else {
        parse_binary_arg("desktop-file-manager-smoke", args)?
    };

    let scratch = TempDirGuard::new("sshboss-fm-smoke")?;
    let config_dir = scratch.path().join("config");
    let xdg_data_home = scratch.path().join("xdg-data");
    let files_dir = scratch.path().join("files");
    for d in [&config_dir, &xdg_data_home, &files_dir] {
        fs::create_dir_all(d).map_err(|e| format!("create {}: {e}", d.display()))?;
    }

    let run_gui = |gui_args: &[&str]| -> Result<(i32, String, String), String> {
        let mut cmd = Command::new(&bin);
        cmd.args(gui_args)
            .env("SSHBOSS_CONFIG_DIR", &config_dir)
            .env("XDG_DATA_HOME", &xdg_data_home);
        run_bounded(cmd, &format!("sshboss-gui {gui_args:?}"), Duration::from_secs(60))
    };

    let (code, _, stderr) = run_gui(&["--install-shell-integration"])?;
    if code != 0 {
        return Err(format!("--install-shell-integration exited {code}: {stderr}"));
    }

    for rel in [
        "kio/servicemenus/sshboss-upload.desktop",
        "nautilus/scripts/Upload with SSHBoss",
        "nemo/actions/sshboss-upload.nemo_action",
    ] {
        let p = xdg_data_home.join(rel);
        if !p.is_file() {
            return Err(format!("::error::{rel} was not written"));
        }
    }
    let dolphin = fs::read_to_string(xdg_data_home.join("kio/servicemenus/sshboss-upload.desktop"))
        .map_err(|e| format!("read Dolphin desktop entry: {e}"))?;
    if !dolphin.contains("--shell-upload") {
        return Err("::error::the Dolphin action does not call --shell-upload".into());
    }

    let selection = files_dir.join("single-selection.txt");
    fs::write(&selection, b"payload").map_err(|e| format!("write selection: {e}"))?;
    let sel_str = selection.to_string_lossy().into_owned();
    let (up_code, _, up_err) = run_gui(&["--shell-upload", &sel_str])?;
    if up_code != 0 {
        return Err(format!("--shell-upload exited {up_code}: {up_err}"));
    }
    check_shell_upload_manifest(&config_dir, &[])?;

    let first = files_dir.join("first file&odd.txt");
    let second = files_dir.join("second*.glob");
    fs::write(&first, b"").map_err(|e| format!("write first: {e}"))?;
    fs::write(&second, b"").map_err(|e| format!("write second: {e}"))?;
    let _ = fs::remove_dir_all(config_dir.join("shell-manifests"));

    let selected = format!("{}\n{}", first.display(), second.display());
    let nautilus_script = xdg_data_home.join("nautilus/scripts/Upload with SSHBoss");
    let mut nautilus_cmd = Command::new(&nautilus_script);
    nautilus_cmd
        .env("SSHBOSS_CONFIG_DIR", &config_dir)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .env("NAUTILUS_SCRIPT_SELECTED_FILE_PATHS", &selected);
    let (n_code, _, n_err) = run_bounded(
        nautilus_cmd,
        "Nautilus Upload with SSHBoss script",
        Duration::from_secs(60),
    )?;
    if n_code != 0 {
        return Err(format!("Nautilus script exited {n_code}: {n_err}"));
    }
    check_shell_upload_manifest(
        &config_dir,
        &[
            "first file&odd.txt".to_string(),
            "second*.glob".to_string(),
        ],
    )?;

    let (un_code, _, un_err) = run_gui(&["--uninstall-shell-integration"])?;
    if un_code != 0 {
        return Err(format!("--uninstall-shell-integration exited {un_code}: {un_err}"));
    }
    if xdg_data_home
        .join("kio/servicemenus/sshboss-upload.desktop")
        .exists()
    {
        return Err("::error::uninstall left the Dolphin action behind".into());
    }

    let (help_code, help_out, help_err) = run_gui(&["--help"])?;
    if help_code != 0 || !help_out.contains("--shell-upload") {
        return Err(format!(
            "::error::--help did not document --shell-upload (exit {help_code}): {help_out} {help_err}"
        ));
    }
    Ok(())
}

pub fn run_debian_lifecycle_smoke(args: &[String]) -> Result<(), String> {
    let deb = match args.first() {
        Some(p) => PathBuf::from(p),
        None => find_built_deb_in_dir(Path::new(".."))?,
    };
    if !deb.is_file() {
        return Err(format!("Debian package not found: {}", deb.display()));
    }

    let work = TempDirGuard::new("sshboss-deb-lifecycle")?;
    let old_dir = work.path().join("old");
    let old_deb = work.path().join("old.deb");

    let run_checked = |prog: &str, cmd_args: &[&str]| -> Result<String, String> {
        let mut cmd = Command::new(prog);
        cmd.args(cmd_args);
        let (code, stdout, stderr) =
            run_bounded(cmd, &format!("{prog} {cmd_args:?}"), Duration::from_secs(120))?;
        if code != 0 {
            return Err(format!("{prog} {cmd_args:?} exited {code}: {stdout} {stderr}"));
        }
        Ok(stdout)
    };

    let deb_s = deb.to_string_lossy().into_owned();
    let old_dir_s = old_dir.to_string_lossy().into_owned();
    let old_deb_s = old_deb.to_string_lossy().into_owned();

    run_checked("dpkg-deb", &["-R", &deb_s, &old_dir_s])?;
    let control_path = old_dir.join("DEBIAN/control");
    let control = fs::read_to_string(&control_path)
        .map_err(|e| format!("read {}: {e}", control_path.display()))?;
    let downgraded = rewrite_debian_control_version(&control, "0.0.0~chunk8")?;
    fs::write(&control_path, downgraded)
        .map_err(|e| format!("write {}: {e}", control_path.display()))?;
    run_checked("dpkg-deb", &["-b", &old_dir_s, &old_deb_s])?;

    run_checked("sudo", &["dpkg", "-i", "--force-downgrade", &old_deb_s])?;
    let ver = run_checked("dpkg-query", &["-W", "-f=${Version}", "sshboss"])?;
    if ver.trim() != "0.0.0~chunk8" {
        return Err(format!("expected downgraded version 0.0.0~chunk8, got {ver:?}"));
    }

    let config_dir = work.path().join("config");
    let data_dir = work.path().join("data");
    fs::create_dir_all(&config_dir).map_err(|e| format!("create config: {e}"))?;
    let sentinel = config_dir.join("sentinel");
    fs::write(&sentinel, "preserve-user-data\n").map_err(|e| format!("write sentinel: {e}"))?;

    let mut install_cmd = Command::new("sshboss-gui");
    install_cmd
        .arg("--install-shell-integration")
        .env("SSHBOSS_CONFIG_DIR", &config_dir)
        .env("XDG_DATA_HOME", &data_dir);
    let (ic, _, ie) = run_bounded(
        install_cmd,
        "sshboss-gui --install-shell-integration",
        Duration::from_secs(60),
    )?;
    if ic != 0 {
        return Err(format!("--install-shell-integration exited {ic}: {ie}"));
    }

    let verify_sentinel = || -> Result<(), String> {
        let s = fs::read_to_string(&sentinel).map_err(|e| format!("read sentinel: {e}"))?;
        if s.trim() != "preserve-user-data" {
            return Err(format!("sentinel mutated: {s:?}"));
        }
        Ok(())
    };

    run_checked("sudo", &["dpkg", "-i", &deb_s])?;
    verify_sentinel()?;
    if !Path::new("/usr/bin/sshboss-gui").is_file() {
        return Err("/usr/bin/sshboss-gui missing after upgrade".into());
    }

    run_checked("sudo", &["dpkg", "--remove", "sshboss"])?;
    if Path::new("/usr/bin/sshboss-gui").exists() {
        return Err("/usr/bin/sshboss-gui remained after dpkg --remove".into());
    }
    verify_sentinel()?;
    if !data_dir
        .join("kio/servicemenus/sshboss-upload.desktop")
        .is_file()
    {
        return Err("per-user Dolphin desktop entry removed by dpkg --remove".into());
    }

    run_checked("sudo", &["dpkg", "--purge", "sshboss"])?;
    verify_sentinel()?;
    Ok(())
}

pub fn run_windows_explorer_smoke(args: &[String]) -> Result<(), String> {
    let exe = parse_binary_arg("windows-explorer-smoke", args)?;
    if !exe.is_file() {
        return Err(format!("GUI binary not found: {}", exe.display()));
    }

    let scratch = TempDirGuard::new("sshboss-a3")?;
    let appdata = scratch.path().join("appdata");
    let config = scratch.path().join("config");
    fs::create_dir_all(&appdata).map_err(|e| format!("create appdata: {e}"))?;
    fs::create_dir_all(&config).map_err(|e| format!("create config: {e}"))?;

    let sendto = appdata
        .join("Microsoft")
        .join("Windows")
        .join("SendTo")
        .join("Upload with SSHBoss.cmd");

    let run_exe = |flag: &str| -> Result<(), String> {
        let mut cmd = Command::new(&exe);
        cmd.arg(flag)
            .env("APPDATA", &appdata)
            .env("SSHBOSS_CONFIG_DIR", &config);
        let (code, stdout, stderr) =
            run_bounded(cmd, &format!("sshboss-gui.exe {flag}"), Duration::from_secs(60))?;
        if code != 0 {
            return Err(format!("{flag} exited {code}: {stdout} {stderr}"));
        }
        Ok(())
    };

    run_exe("--install-shell-integration")?;
    if !sendto.is_file() {
        return Err("the Send To shortcut was not written".into());
    }
    let sendto_text =
        fs::read_to_string(&sendto).map_err(|e| format!("read {}: {e}", sendto.display()))?;
    if !sendto_text.contains("--shell-upload") {
        return Err("the Send To shortcut does not call --shell-upload".into());
    }

    let selection = scratch.path().join("report.pdf");
    fs::write(&selection, b"payload").map_err(|e| format!("write report.pdf: {e}"))?;

    let mut batch = Command::new(&sendto);
    batch
        .arg(&selection)
        .env("APPDATA", &appdata)
        .env("SSHBOSS_CONFIG_DIR", &config);
    let (b_code, b_out, b_err) =
        run_bounded(batch, "Send To Upload with SSHBoss.cmd", Duration::from_secs(60))?;
    if b_code != 0 {
        return Err(format!("the Send To action exited {b_code}: {b_out} {b_err}"));
    }

    check_shell_upload_manifest(&config, &["report.pdf".to_string()])?;

    run_exe("--uninstall-shell-integration")?;
    if sendto.exists() {
        return Err("uninstall left the Send To shortcut behind".into());
    }
    Ok(())
}

pub fn run_windows_url_smoke(args: &[String]) -> Result<(), String> {
    let exe_arg = parse_binary_arg("windows-url-smoke", args)?;
    let exe = fs::canonicalize(&exe_arg).unwrap_or(exe_arg);
    if !exe.is_file() {
        return Err(format!("GUI binary not found: {}", exe.display()));
    }

    let run_exe = |flag: &str| -> Result<(), String> {
        let mut cmd = Command::new(&exe);
        cmd.arg(flag);
        let (code, stdout, stderr) =
            run_bounded(cmd, &format!("sshboss-gui.exe {flag}"), Duration::from_secs(60))?;
        if code != 0 {
            return Err(format!("{flag} failed ({code}): {stdout} {stderr}"));
        }
        Ok(())
    };

    let reg_query = |reg_args: &[&str]| -> Result<i32, String> {
        let mut cmd = Command::new("reg.exe");
        cmd.args(reg_args);
        let (code, _, _) = run_bounded(cmd, &format!("reg.exe {reg_args:?}"), Duration::from_secs(30))?;
        Ok(code)
    };

    let check_result = (|| -> Result<(), String> {
        run_exe("--install-url-handlers")?;
        if reg_query(&["query", r"HKCU\Software\Classes\SSHBoss.Url\shell\open\command"])? != 0 {
            return Err("URL command missing in HKCU\\Software\\Classes\\SSHBoss.Url".into());
        }
        if reg_query(&[
            "query",
            r"HKCU\Software\SSHBoss\UrlHandlers\Capabilities\URLAssociations",
            "/v",
            "sftp",
        ])? != 0
        {
            return Err("SFTP association missing in URLAssociations".into());
        }
        Ok(())
    })();

    let uninstall_result = run_exe("--uninstall-url-handlers");
    check_result?;
    uninstall_result?;

    if reg_query(&["query", r"HKCU\Software\Classes\SSHBoss.Url"])? == 0 {
        return Err("URL registration was not removed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_debian_control_version_field_and_locates_deb() {
        let sample = "Package: sshboss\nVersion: 1.2.3-1\nArchitecture: amd64\n";
        let out = rewrite_debian_control_version(sample, "0.0.0~chunk8").unwrap();
        assert_eq!(
            out,
            "Package: sshboss\nVersion: 0.0.0~chunk8\nArchitecture: amd64\n"
        );
        assert!(rewrite_debian_control_version("Package: sshboss\n", "0.0.0").is_err());

        let tmp = TempDirGuard::new("sshboss-deb-find").unwrap();
        assert!(find_built_deb_in_dir(tmp.path()).is_err());
        let deb = tmp.path().join("sshboss_1.0.0_amd64.deb");
        fs::write(&deb, b"deb").unwrap();
        assert_eq!(find_built_deb_in_dir(tmp.path()).unwrap(), deb);
    }

    #[test]
    fn parses_binary_flag_and_positional_path() {
        assert_eq!(
            parse_binary_arg(
                "windows-url-smoke",
                &["--binary".into(), "target/release/sshboss-gui.exe".into()]
            )
            .unwrap(),
            PathBuf::from("target/release/sshboss-gui.exe")
        );
        assert!(parse_binary_arg("windows-url-smoke", &[]).is_err());
    }
}

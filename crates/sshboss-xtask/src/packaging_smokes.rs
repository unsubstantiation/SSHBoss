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

pub fn find_exactly_one_deb_in_dir(parent_dir: &Path) -> Result<PathBuf, String> {
    let entries = fs::read_dir(parent_dir)
        .map_err(|e| format!("read {}: {e}", parent_dir.display()))?;
    let mut candidates: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with("sshboss_")
                        && n.ends_with(".deb")
                        && n["sshboss_".len()..n.len() - ".deb".len()].contains('_')
                })
        })
        .collect();
    candidates.sort();
    if candidates.len() != 1 {
        let msg = format!("Expected exactly one .deb, found {}", candidates.len());
        eprintln!("::error::{msg}");
        return Err(msg);
    }
    Ok(candidates.remove(0))
}

pub fn verify_deb_contents_listing(dpkg_contents: &str) -> Result<(), String> {
    let mut paths = std::collections::BTreeSet::new();
    for line in dpkg_contents.lines() {
        if let Some(last) = line.split_whitespace().last() {
            let normalized = last.strip_prefix("./").unwrap_or(last);
            paths.insert(normalized.to_string());
        }
    }
    for required in [
        "usr/bin/sshboss-gui",
        "usr/share/applications/sshboss.desktop",
        "usr/share/pixmaps/sshboss.png",
        "usr/share/icons/hicolor/scalable/apps/sshboss.svg",
    ] {
        if !paths.contains(required) {
            let msg = format!("{required} is missing from the package");
            eprintln!("::error::{msg}");
            return Err(msg);
        }
    }
    if paths.contains("usr/bin/sshboss") {
        let msg = "The retired console executable must not be packaged".to_string();
        eprintln!("::error::{msg}");
        return Err(msg);
    }
    Ok(())
}

pub fn run_check_deb_contents(args: &[String]) -> Result<(), String> {
    let mut parent_dir = PathBuf::from("..");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("check-deb-contents: --dir requires a path".into());
                };
                parent_dir = PathBuf::from(val);
            }
            other => return Err(format!("unknown check-deb-contents flag: {other}")),
        }
        i += 1;
    }
    let deb = find_exactly_one_deb_in_dir(&parent_dir)?;
    println!("Built {}", deb.display());
    let deb_s = deb.to_string_lossy().into_owned();
    let mut cmd = Command::new("dpkg-deb");
    cmd.args(["--contents", &deb_s]);
    let (code, stdout, stderr) =
        run_bounded(cmd, "dpkg-deb --contents", Duration::from_secs(60))?;
    if code != 0 {
        return Err(format!("dpkg-deb --contents exited {code}: {stdout} {stderr}"));
    }
    print!("{stdout}");
    verify_deb_contents_listing(&stdout)?;

    let workspace = std::env::var_os("GITHUB_WORKSPACE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dest = workspace.join(
        deb.file_name()
            .ok_or_else(|| format!("invalid .deb filename: {}", deb.display()))?,
    );
    fs::copy(&deb, &dest)
        .map_err(|e| format!("copy {} -> {}: {e}", deb.display(), dest.display()))?;
    Ok(())
}

fn run_inherited(mut cmd: Command, label: &str) -> Result<(), String> {
    let status = cmd.status().map_err(|e| format!("spawn {label}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "{label} exited with status {}",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

fn file_is_executable(path: &Path) -> bool {
    path.is_file()
        && sshboss_platform::harness_os::file_unix_mode(path).is_ok_and(|m| (m & 0o111) != 0)
}

pub fn run_desktop_make_cmake_vault_smoke(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!(
            "unexpected desktop-make-cmake-vault-smoke arguments: {args:?}"
        ));
    }
    let test_home = TempDirGuard::new("sshboss-user-home")?;
    let build_dir = TempDirGuard::new("sshboss-cmake-user-build")?;
    let orig_home = std::env::var("HOME").unwrap_or_default();
    let cargo_home = std::env::var("CARGO_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{orig_home}/.cargo"));
    let rustup_home = std::env::var("RUSTUP_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{orig_home}/.rustup"));
    let xtask_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;

    let make_home = test_home.path().join("make home");
    fs::create_dir_all(&make_home).map_err(|e| format!("create {}: {e}", make_home.display()))?;
    let mut make_cmd = Command::new("make");
    make_cmd
        .args(["-C", "source/linux", "-o", "all", "install"])
        .env("HOME", &make_home)
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTUP_HOME", &rustup_home);
    run_inherited(make_cmd, "make -C source/linux -o all install")?;

    let make_gui = make_home.join(".local/bin/sshboss-gui");
    let mut make_smoke = Command::new(&xtask_exe);
    make_smoke
        .args([
            "desktop-container-gui-smoke",
            &make_gui.to_string_lossy(),
            "--in-place",
        ])
        .env("HOME", &make_home)
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTUP_HOME", &rustup_home);
    run_inherited(make_smoke, "desktop-container-gui-smoke (make user install)")?;

    let cmake_home = test_home.path().join("cmake home");
    fs::create_dir_all(&cmake_home).map_err(|e| format!("create {}: {e}", cmake_home.display()))?;
    let build_s = build_dir.path().to_string_lossy().into_owned();
    let mut cmake_cfg = Command::new("cmake");
    cmake_cfg
        .args(["-S", ".", "-B", &build_s])
        .env("HOME", &cmake_home)
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTUP_HOME", &rustup_home);
    run_inherited(cmake_cfg, "cmake -S . -B <build>")?;

    let mut cmake_inst = Command::new("cmake");
    cmake_inst
        .args(["--install", &build_s])
        .env("HOME", &cmake_home)
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTUP_HOME", &rustup_home);
    run_inherited(cmake_inst, "cmake --install <build>")?;

    let cmake_gui = cmake_home.join(".local/bin/sshboss-gui");
    let mut cmake_smoke = Command::new(&xtask_exe);
    cmake_smoke
        .args([
            "desktop-container-gui-smoke",
            &cmake_gui.to_string_lossy(),
            "--in-place",
        ])
        .env("HOME", &cmake_home)
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTUP_HOME", &rustup_home);
    run_inherited(cmake_smoke, "desktop-container-gui-smoke (cmake user install)")?;
    Ok(())
}

pub fn run_check_cmake_ctest(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("unexpected check-cmake-ctest arguments: {args:?}"));
    }
    let build = TempDirGuard::new("sshboss-ctest-build")?;
    let stubs = TempDirGuard::new("sshboss-ctest-stubs")?;
    let invocations = stubs.path().join("invocations");
    let shim_body = format!(
        "#!/bin/sh\nprintf \"%s\\n\" \"$*\" >> \"{}\"\n",
        invocations.display()
    );
    let cargo_stub = stubs.path().join("cargo");
    let npm_stub = stubs.path().join("npm");
    for stub in [&cargo_stub, &npm_stub] {
        fs::write(stub, &shim_body).map_err(|e| format!("write {}: {e}", stub.display()))?;
        sshboss_platform::terminal::set_local_permissions(stub, 0o755)
            .map_err(|e| format!("chmod 0755 {}: {e}", stub.display()))?;
    }
    let build_s = build.path().to_string_lossy().into_owned();
    let mut cfg = Command::new("cmake");
    cfg.args([
        "-S",
        ".",
        "-B",
        &build_s,
        &format!("-DCARGO={}", cargo_stub.display()),
        &format!("-DNPM={}", npm_stub.display()),
    ]);
    run_inherited(cfg, "cmake -S . -B <build> (ctest stubs)")?;

    let mut ctest = Command::new("ctest");
    ctest.args(["--test-dir", &build_s, "--output-on-failure"]);
    run_inherited(ctest, "ctest --test-dir <build> --output-on-failure")?;

    let recorded = fs::read_to_string(&invocations)
        .map_err(|e| format!("read {}: {e}", invocations.display()))?;
    for expected in ["test --locked --workspace --all-targets", "--prefix ui test"] {
        if !recorded.lines().any(|line| line == expected) {
            return Err(format!(
                "CTest did not invoke expected command {expected:?}; recorded:\n{recorded}"
            ));
        }
    }
    Ok(())
}

pub fn run_desktop_prefix_smoke(args: &[String]) -> Result<(), String> {
    let [mode] = args else {
        return Err("usage: cargo xtask desktop-prefix-smoke <make|cmake>".into());
    };
    if mode != "make" && mode != "cmake" {
        return Err(format!(
            "desktop-prefix-smoke expects 'make' or 'cmake', got {mode:?}"
        ));
    }

    let stage = TempDirGuard::new("sshboss-prefix-stage")?;
    let prefix_dir = stage.path().join("custom prefix");
    let prefix_s = prefix_dir.to_string_lossy().into_owned();
    let prebuilt_ready = file_is_executable(Path::new("target/release/sshboss-gui"))
        && file_is_executable(Path::new("target/release/sshboss-xtask"))
        && Path::new("source/gui/web/index.html").is_file();

    if mode == "make" {
        let mut make_cmd = Command::new("make");
        make_cmd.args(["-C", "source/linux"]);
        if prebuilt_ready {
            make_cmd.args(["-o", "all"]);
        }
        make_cmd.args(["install", &format!("PREFIX={prefix_s}")]);
        run_inherited(make_cmd, "make install PREFIX=<custom prefix>")?;
    } else {
        let build = TempDirGuard::new("sshboss-prefix-cmake-build")?;
        let build_s = build.path().to_string_lossy().into_owned();
        let mut cfg = Command::new("cmake");
        cfg.args(["-S", ".", "-B", &build_s, "-DCMAKE_INSTALL_PREFIX=/opt/sshboss"]);
        run_inherited(cfg, "cmake -S . -B <build> -DCMAKE_INSTALL_PREFIX=/opt/sshboss")?;
        if !prebuilt_ready {
            let mut bld = Command::new("cmake");
            bld.args(["--build", &build_s]);
            run_inherited(bld, "cmake --build <build>")?;
        }
        let mut inst = Command::new("cmake");
        inst.args(["--install", &build_s, "--prefix", &prefix_s]);
        run_inherited(inst, "cmake --install <build> --prefix <custom prefix>")?;
    }

    let gui_bin = prefix_dir.join("bin/sshboss-gui");
    if !file_is_executable(&gui_bin) {
        return Err(format!(
            "installed GUI binary is missing or not executable: {}",
            gui_bin.display()
        ));
    }
    let desktop_file = prefix_dir.join("share/applications/sshboss.desktop");
    if !desktop_file.is_file() {
        return Err(format!(
            "installed desktop entry is missing: {}",
            desktop_file.display()
        ));
    }

    let xtask_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut container_smoke = Command::new(&xtask_exe);
    container_smoke.args([
        "desktop-container-gui-smoke",
        &gui_bin.to_string_lossy(),
        "--in-place",
    ]);
    run_inherited(container_smoke, "desktop-container-gui-smoke (custom prefix)")?;

    let mut uri_smoke = Command::new(&xtask_exe);
    uri_smoke
        .args(["desktop-uri-smoke", &prefix_s, mode.as_str()])
        .env("PREFIX_DIR", &prefix_dir)
        .env("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1");
    run_inherited(uri_smoke, "desktop-uri-smoke")?;
    Ok(())
}

pub fn format_windows_symlink_probe_notice(probe_result: &Result<PathBuf, String>) -> String {
    match probe_result {
        Ok(reads) => format!(
            "::notice::this Windows runner created a directory symbolic link in a plain directory, and it reads back as {}",
            reads.display()
        ),
        Err(err) => format!(
            "::notice::this Windows runner refused a directory symbolic link in a plain directory: {err}"
        ),
    }
}

pub fn run_windows_symlink_probe(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("unexpected windows-symlink-probe arguments: {args:?}"));
    }
    let scratch = TempDirGuard::new("sshboss-symlink-probe")?;
    let target = scratch.path().join("sshboss-symlink-probe-target");
    let link = scratch.path().join("sshboss-symlink-probe-link");
    fs::create_dir_all(&target).map_err(|e| format!("create {}: {e}", target.display()))?;
    let outcome = sshboss_platform::harness_os::windows_probe_directory_symlink(&target, &link);
    println!("{}", format_windows_symlink_probe_notice(&outcome));
    Ok(())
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
    let exe_arg = parse_binary_arg("windows-explorer-smoke", args)?;
    let exe = if exe_arg.is_relative() {
        std::env::current_dir()
            .map_err(|e| format!("resolve cwd: {e}"))?
            .join(exe_arg)
    } else {
        exe_arg
    };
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

    #[test]
    fn enforces_single_deb_and_expected_package_paths() {
        let tmp = TempDirGuard::new("sshboss-deb-contents").unwrap();
        assert!(find_exactly_one_deb_in_dir(tmp.path()).is_err());

        let deb1 = tmp.path().join("sshboss_1.0.0_amd64.deb");
        fs::write(&deb1, b"deb").unwrap();
        assert_eq!(find_exactly_one_deb_in_dir(tmp.path()).unwrap(), deb1);

        let deb2 = tmp.path().join("sshboss_1.0.1_amd64.deb");
        fs::write(&deb2, b"deb2").unwrap();
        assert!(find_exactly_one_deb_in_dir(tmp.path()).is_err());

        let valid_listing = "\
drwxr-xr-x root/root         0 2026-01-01 00:00 ./\n\
-rwxr-xr-x root/root   1234567 2026-01-01 00:00 ./usr/bin/sshboss-gui\n\
-rw-r--r-- root/root       512 2026-01-01 00:00 ./usr/share/applications/sshboss.desktop\n\
-rw-r--r-- root/root      4096 2026-01-01 00:00 ./usr/share/pixmaps/sshboss.png\n\
-rw-r--r-- root/root      2048 2026-01-01 00:00 ./usr/share/icons/hicolor/scalable/apps/sshboss.svg\n";
        verify_deb_contents_listing(valid_listing).unwrap();

        let missing_icon = valid_listing.replace("./usr/share/pixmaps/sshboss.png", "./usr/share/doc/readme");
        assert!(verify_deb_contents_listing(&missing_icon).is_err());

        let retired_cli = format!("{valid_listing}-rwxr-xr-x root/root 10 2026-01-01 00:00 ./usr/bin/sshboss\n");
        assert!(verify_deb_contents_listing(&retired_cli).is_err());
    }

    #[test]
    fn formats_windows_symlink_probe_notices_for_both_outcomes() {
        let ok_msg = format_windows_symlink_probe_notice(&Ok(PathBuf::from(r"C:\tmp\target")));
        assert!(ok_msg.starts_with(
            "::notice::this Windows runner created a directory symbolic link in a plain directory"
        ));
        let err_msg = format_windows_symlink_probe_notice(&Err("os error 1314".into()));
        assert!(err_msg.starts_with(
            "::notice::this Windows runner refused a directory symbolic link in a plain directory"
        ));
    }
}

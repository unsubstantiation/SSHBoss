//! Packaging and `.desktop` launcher tests (`gui-distribution` in `CASE_SOURCES`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use sshboss_xtask::desktop_entry::render_desktop_entry;
use sshboss_xtask::repo_root;

fn xtask_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sshboss-xtask"))
}

fn find_exe(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
        let pe = dir.join(format!("{name}.exe"));
        if pe.is_file() {
            return Some(pe);
        }
    }
    None
}

fn stage_fake_tree(tmp: &Path) -> PathBuf {
    let root = repo_root();
    let tree = tmp.join("source");
    std::fs::create_dir_all(tree.join("target/release")).unwrap();
    std::fs::create_dir_all(tree.join("debian")).unwrap();
    std::fs::create_dir_all(tree.join("crates/sshboss-tauri/icons")).unwrap();

    for asset in ["sshboss.desktop", "sshboss.png", "sshboss.svg"] {
        std::fs::copy(root.join("debian").join(asset), tree.join("debian").join(asset)).unwrap();
    }
    for icon in [
        "16x16.png",
        "24x24.png",
        "32x32.png",
        "48x48.png",
        "128x128.png",
        "icon.png",
    ] {
        std::fs::copy(
            root.join("crates/sshboss-tauri/icons").join(icon),
            tree.join("crates/sshboss-tauri/icons").join(icon),
        )
        .unwrap();
    }

    let fake_gui = tree.join("target/release/sshboss-gui");
    std::fs::write(&fake_gui, "stub executable").unwrap();
    sshboss_platform::terminal::set_local_permissions(&fake_gui, 0o755).unwrap();

    tree
}

#[test]
fn test_the_native_application_is_the_only_thing_built_and_installed() {
    let root = repo_root();
    let workspace = sshboss_xtask::read_text_lf(root.join("Cargo.toml")).unwrap();
    assert!(!workspace.contains("crates/sshboss-http"));
    assert!(!workspace.contains("sshboss-http"));
    assert!(!root.join("crates/sshboss-http").exists());
    assert!(!root.join("debian/sshboss-web.desktop").exists());

    let tauri_toml = sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/Cargo.toml")).unwrap();
    assert!(tauri_toml.contains("name = \"sshboss-gui\""));
    assert!(tauri_toml.contains("native-shell"));
    assert!(tauri_toml.contains("tauri/custom-protocol"));
    let tauri_main = sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/src/main.rs")).unwrap();
    assert!(tauri_main.contains("run_native_app(tauri::generate_context!())"));

    let tauri_conf: serde_json::Value = serde_json::from_str(
        &sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/tauri.conf.json")).unwrap(),
    )
    .unwrap();
    // The packaged CSP allows no inline script and no inline event-handler
    // attributes (style-src keeps 'unsafe-inline' for runtime style
    // elements); Tauri hashes its init script instead of a blanket pass.
    let csp = tauri_conf["app"]["security"]["csp"].as_str().unwrap();
    assert!(
        !csp.contains("script-src 'self' 'unsafe-inline'")
            && !csp.contains("script-src-attr 'unsafe-inline'"),
        "packaged CSP must not allow inline script or handler attributes: {csp}"
    );
    assert_eq!(
        tauri_conf["app"]["security"]["dangerousDisableAssetCspModification"]
            .as_bool(),
        Some(false)
    );
    for icon in tauri_conf["bundle"]["icon"].as_array().unwrap() {
        assert!(root
            .join("crates/sshboss-tauri")
            .join(icon.as_str().unwrap())
            .is_file());
    }

    assert!(!root.join("CMakeLists.txt").exists());
    assert!(!root.join("source").exists());

    let rules = sshboss_xtask::read_text_lf(root.join("debian/rules")).unwrap();
    assert!(rules.contains("sshboss-tauri"));
    assert!(rules.contains("target/release/sshboss-gui"));
    assert!(!rules.contains("sshboss-http"));
    assert!(!rules.contains("sshboss-web"));
    for wf in [
        ".github/workflows/windows-build.yml",
        ".github/workflows/debian-build.yml",
        ".github/workflows/android-build.yml",
    ] {
        let text = sshboss_xtask::read_text_lf(root.join(wf)).unwrap();
        assert!(!text.contains("sshboss-http"), "{wf}");
        assert!(!text.contains("sshboss-web"), "{wf}");
    }

    let desktop = sshboss_xtask::read_text_lf(root.join("debian/sshboss.desktop")).unwrap();
    assert_eq!(desktop.matches("[Desktop Entry]").count(), 1);
    assert!(desktop.contains("\nExec=sshboss-gui %u\n"));
    assert!(desktop.contains("\nStartupWMClass=sshboss\n"));
    assert!(!desktop.contains("--open-browser"));
    let handlers = desktop
        .lines()
        .find(|l| l.starts_with("MimeType="))
        .expect("MimeType= line");
    for scheme in [
        "sftp", "scp", "ftp", "ftps", "ftpes", "dav", "davs", "webdav", "webdavs", "s3",
    ] {
        assert!(handlers.contains(&format!("x-scheme-handler/{scheme};")));
    }
    assert!(!handlers.contains("x-scheme-handler/https;"));

    let windows =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/windows-build.yml")).unwrap();
    let package = windows.split("      - name: Package the portable application").nth(1).unwrap()
        .split("\n      - name:").next().unwrap();
    assert!(package.contains("name=\"sshboss-windows-$version.zip\""));
    assert_eq!(package.matches("cp target/release/sshboss-gui.exe target/windows-portable/sshboss/").count(), 1);
    assert!(package.contains("7z a -tzip \"../release/$name\" sshboss"));
    assert!(package.contains("path=target/release/$name"));
    let upload = windows.split("      - name: Upload the portable application").nth(1).unwrap()
        .split("\n      - name:").next().unwrap();
    assert!(upload.contains("path: target/release/${{ needs.build.outputs.archive-name }}"));
    assert!(upload.contains("archive: false"));
    assert!(!upload.contains(".exe"));

    // Also guard against duplicate top-level function declarations in ui/src/app.ts.
    let app_ts = sshboss_xtask::read_text_lf(root.join("ui/src/app.ts")).unwrap();
    let fn_re = Regex::new(r"(?m)^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(").unwrap();
    let mut declared: BTreeMap<String, usize> = BTreeMap::new();
    for caps in fn_re.captures_iter(&app_ts) {
        *declared.entry(caps[1].to_string()).or_default() += 1;
    }
    let dups: Vec<(&String, &usize)> = declared.iter().filter(|(_, &c)| c > 1).collect();
    assert!(dups.is_empty(), "duplicate page functions: {dups:?}");
    for required in ["sendTerminalBytes", "openTerminalInPage", "bootTerminalWindow"] {
        assert!(declared.contains_key(required), "missing {required}");
    }
}

#[test]
fn test_install_linux_honors_prefix_and_destdir() {
    if !cfg!(unix) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tree = stage_fake_tree(tmp.path());
    let stage = tmp.path().join("stage with spaces");
    let out = Command::new(xtask_bin())
        .args([
            "install-linux",
            "--root",
            &tree.to_string_lossy(),
            "--prefix",
            "/opt/sshboss custom",
            "--destdir",
            &stage.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "install-linux failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let prefix = stage.join("opt/sshboss custom");
    let binary = prefix.join("bin/sshboss-gui");
    assert_eq!(sshboss_xtask::read_text_lf(&binary).unwrap(), "stub executable");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
    for rel in [
        "share/applications/sshboss.desktop",
        "share/pixmaps/sshboss.png",
        "share/icons/hicolor/16x16/apps/sshboss.png",
        "share/icons/hicolor/24x24/apps/sshboss.png",
        "share/icons/hicolor/32x32/apps/sshboss.png",
        "share/icons/hicolor/48x48/apps/sshboss.png",
        "share/icons/hicolor/64x64/apps/sshboss.png",
        "share/icons/hicolor/128x128/apps/sshboss.png",
        "share/icons/hicolor/256x256/apps/sshboss.png",
        "share/icons/hicolor/scalable/apps/sshboss.svg",
    ] {
        assert!(prefix.join(rel).is_file(), "missing {rel}");
    }
    let desktop = sshboss_xtask::read_text_lf(prefix.join("share/applications/sshboss.desktop")).unwrap();
    assert!(desktop.contains("\nExec=\"/opt/sshboss custom/bin/sshboss-gui\" %u\n"));
    assert!(desktop.contains("\nTryExec=/opt/sshboss custom/bin/sshboss-gui\n"));
    assert!(!desktop.contains(&stage.to_string_lossy().into_owned()));
    assert!(!stage.join("usr").exists());

    if let Ok(home) = std::env::var("HOME") {
        let default_stage = tmp.path().join("default stage");
        let out2 = Command::new(xtask_bin())
            .args([
                "install-linux",
                "--root",
                &tree.to_string_lossy(),
                "--destdir",
                &default_stage.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(out2.status.success());
        assert!(default_stage
            .join(home.trim_start_matches('/'))
            .join(".local/bin/sshboss-gui")
            .is_file());
    }
}

#[test]
fn test_custom_prefix_desktop_entry_launches_uri_without_path_lookup() {
    let root = repo_root();
    let template = sshboss_xtask::read_text_lf(root.join("debian/sshboss.desktop")).unwrap();

    let rendered = render_desktop_entry(&template, "/opt/custom \"quoted\" %prefix").unwrap();
    assert!(rendered.contains("Exec=/usr/bin/env "));
    assert!(rendered.contains("%%prefix/bin/sshboss-gui"));

    if !cfg!(unix) || find_exe("cc").is_none() || find_exe("pkg-config").is_none() {
        return;
    }
    let pkg_check = Command::new("pkg-config")
        .args(["--cflags", "--libs", "gio-2.0", "gio-unix-2.0"])
        .output()
        .unwrap();
    if !pkg_check.status.success() {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let c_src = tmp.path().join("gio_launch.c");
    let c_bin = tmp.path().join("gio_launch");
    std::fs::write(
        &c_src,
        r#"#include <gio/gio.h>
#include <gio/gdesktopappinfo.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    const char *desktop_path = argv[1];
    const char *scheme = argv[2];
    const char *uri = argv[3];

    GDesktopAppInfo *direct = g_desktop_app_info_new_from_filename(desktop_path);
    if (!direct) {
        fprintf(stderr, "g_desktop_app_info_new_from_filename returned NULL\n");
        return 3;
    }
    GAppInfo *handler = g_app_info_get_default_for_uri_scheme(scheme);
    if (!handler) {
        fprintf(stderr, "g_app_info_get_default_for_uri_scheme(%s) returned NULL\n", scheme);
        return 4;
    }
    GList *uris = g_list_append(NULL, (gpointer)uri);
    GError *err = NULL;
    gboolean ok = g_app_info_launch_uris(handler, uris, NULL, &err);
    g_list_free(uris);
    g_object_unref(handler);
    g_object_unref(direct);
    if (!ok) {
        fprintf(stderr, "g_app_info_launch_uris failed: %s\n", err ? err->message : "unknown");
        return 5;
    }
    return 0;
}
"#,
    )
    .unwrap();

    let flags = String::from_utf8_lossy(&pkg_check.stdout);
    let mut cc = Command::new("cc");
    cc.arg(&c_src).arg("-o").arg(&c_bin);
    for tok in flags.split_whitespace() {
        cc.arg(tok);
    }
    let compiled = cc.output().unwrap();
    assert!(
        compiled.status.success(),
        "failed to compile GIO probe: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );

    let tricky_prefix = tmp.path().join("prefix with spaces %20 $HOME `id` \"q\" \\b");
    let bin_dir = tricky_prefix.join("bin");
    let apps_dir = tricky_prefix.join("share/applications");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&apps_dir).unwrap();

    let out_log = tmp.path().join("launched_args.txt");
    let fake_gui = bin_dir.join("sshboss-gui");
    std::fs::write(
        &fake_gui,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n",
            out_log.display()
        ),
    )
    .unwrap();
    sshboss_platform::terminal::set_local_permissions(&fake_gui, 0o755).unwrap();

    let status = Command::new(xtask_bin())
        .args([
            "install-desktop-entry",
            "--prefix",
            &tricky_prefix.to_string_lossy(),
            "--template",
            &root.join("debian/sshboss.desktop").to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "install-desktop-entry failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let desktop_file = apps_dir.join("sshboss.desktop");
    if let Some(validate) = find_exe("desktop-file-validate") {
        let v = Command::new(validate).arg(&desktop_file).output().unwrap();
        assert!(
            v.status.success(),
            "desktop-file-validate failed: {}",
            String::from_utf8_lossy(&v.stderr)
        );
    }

    std::fs::write(
        apps_dir.join("mimeapps.list"),
        "[Default Applications]\nx-scheme-handler/sftp=sshboss.desktop\n",
    )
    .unwrap();

    let uri = "sftp://alice@example.test:2222/var/log";
    let launch = Command::new(&c_bin)
        .args([desktop_file.to_str().unwrap(), "sftp", uri])
        .env("PATH", "/usr/bin:/bin")
        .env("XDG_DATA_HOME", tricky_prefix.join("share"))
        .env("XDG_DATA_DIRS", "/nonexistent")
        .env("XDG_CONFIG_HOME", &apps_dir)
        .env("XDG_CONFIG_DIRS", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        launch.status.success(),
        "GIO launch failed: {}",
        String::from_utf8_lossy(&launch.stderr)
    );

    for _ in 0..50 {
        if out_log.is_file()
            && !sshboss_xtask::read_text_lf(&out_log)
                .unwrap_or_default()
                .is_empty()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(sshboss_xtask::read_text_lf(&out_log).unwrap().trim(), uri);
}

#[test]
fn test_the_windows_job_reports_whether_it_can_create_a_symlink() {
    let root = repo_root();
    let workflow =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/windows-build.yml")).unwrap();
    let step = workflow
        .split("- name: Record whether this runner can create a symbolic link")
        .nth(1)
        .expect("Windows symlink probe step")
        .split("- name:")
        .next()
        .unwrap();
    assert!(step.contains("windows-symlink-probe"));
    assert!(!step.contains("exit 1"));
    assert!(step.contains("create_local_symlink, which stays unproven"));

    let packaging =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-xtask/src/packaging_smokes.rs"))
            .unwrap();
    assert!(packaging.contains("windows_probe_directory_symlink"));
    assert!(packaging.contains(
        "::notice::this Windows runner created a directory symbolic link in a plain directory"
    ));
    assert!(packaging.contains(
        "::notice::this Windows runner refused a directory symbolic link in a plain directory"
    ));
    let harness_os =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-platform/src/harness_os.rs"))
            .unwrap();
    assert!(harness_os.contains("std::os::windows::fs::symlink_dir"));
}

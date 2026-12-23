//! Builds, checks and launches the portable Linux bundle
//! (`debian-portable-build`). Runs inside Debian 12, so the released executable
//! is linked against Debian's runtime rather than a newer Ubuntu runner's.

use std::path::Path;
use std::process::{Command, Output};
use std::sync::OnceLock;

use regex::Regex;
use sshboss_platform::gui_os::resolve_command_program;
use sshboss_platform::terminal::set_local_permissions;

use crate::desktop_smokes::run_desktop_container_gui_smoke;
use crate::repo_hygiene::rel_posix;
use crate::smoke_support::{run_checked_captured, walk_files_where, TempDirGuard};
use crate::ui_build::resolve_build_stamp;

/// The glibc release of Debian 12, the declared baseline.
const GLIBC_BASELINE: [u32; 2] = [2, 36];
const GUI_BINARY: &str = "target/release/sshboss-gui";
const STAGING_DIR: &str = "target/portable-linux";
const BUNDLE_FILES: [&str; 4] = [
    "sshboss/sshboss-gui",
    "sshboss/sshboss-gui.bin",
    "sshboss/sshboss.desktop",
    "sshboss/sshboss.png",
];
/// Launchable from the extracted folder: `%k` is the desktop file's own path, so
/// the entry runs the `sshboss-gui` beside it.
const PORTABLE_EXEC: &str = r#"Exec=sh -c "d=\\$(dirname \\"\\$1\\"); shift; exec \\"\\$d/sshboss-gui\\" \\"\\$@\\"" sshboss %k %u"#;

fn capture(root: &Path, program: &str, args: &[&str]) -> Result<Output, String> {
    run_checked_captured(
        program,
        args,
        |command| {
            command.current_dir(root).env("LC_ALL", "C");
        },
        |e| format!("spawn {program}: {e}"),
        |out| {
            format!(
                "{program} {} failed: {}\n{}",
                args.join(" "),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
        },
    )
}

/// Runs a build step in `dir` with the commit-derived epoch pinned.
fn run(dir: &Path, epoch: &str, program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(resolve_command_program(program))
        .args(args)
        .current_dir(dir)
        .env("SOURCE_DATE_EPOCH", epoch)
        .status()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} {} failed: {status}", args.join(" ")))
    }
}

fn commit_epoch(root: &Path) -> Result<String, String> {
    // The job container's user does not own the checkout.
    let safe_directory = format!("safe.directory={}", root.display());
    let out = capture(root, "git", &["-c", &safe_directory, "show", "-s", "--format=%ct"])?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The numerically highest `GLIBC_x.y` symbol version `readelf` lists.
fn highest_glibc(version_info: &str) -> Option<Vec<u32>> {
    static SYMBOL_RE: OnceLock<Regex> = OnceLock::new();
    SYMBOL_RE
        .get_or_init(|| Regex::new(r"GLIBC_([0-9]+(?:\.[0-9]+)+)").unwrap())
        .captures_iter(version_info)
        .filter_map(|found| found[1].split('.').map(|part| part.parse().ok()).collect())
        .max()
}

/// Refuses a binary that cannot start on the declared baseline.
fn check_runtime_requirements(version_info: &str, ldd: &str) -> Result<(), String> {
    let required = highest_glibc(version_info)
        .ok_or("readelf listed no versioned glibc symbol, so the baseline cannot be checked")?;
    let label = required
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".");
    println!("Highest required glibc symbol: GLIBC_{label}");
    if required.as_slice() > GLIBC_BASELINE.as_slice() {
        return Err(format!(
            "{GUI_BINARY} needs GLIBC_{label}, newer than Debian 12's {}.{}",
            GLIBC_BASELINE[0], GLIBC_BASELINE[1]
        ));
    }
    let missing: Vec<&str> = ldd
        .lines()
        .filter(|line| line.contains("not found"))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "A required runtime library is missing.\n{}",
            missing.join("\n")
        ))
    }
}

/// The `.deb` entry's metadata with its launch command replaced.
fn portable_desktop_entry(template: &str) -> String {
    let mut entry: String = template
        .lines()
        .filter(|line| !line.starts_with("Exec=") && !line.starts_with("TryExec="))
        .map(|line| format!("{line}\n"))
        .collect();
    entry.push_str(PORTABLE_EXEC);
    entry.push('\n');
    entry
}

fn install(source: &Path, target: &Path, mode: u32) -> Result<(), String> {
    std::fs::copy(source, target)
        .map_err(|e| format!("copy {} -> {}: {e}", source.display(), target.display()))?;
    set_local_permissions(target, mode).map_err(|e| format!("chmod {}: {e}", target.display()))
}

fn assemble_bundle(root: &Path) -> Result<(), String> {
    let staging = root.join(STAGING_DIR);
    if staging.exists() {
        std::fs::remove_dir_all(&staging)
            .map_err(|e| format!("remove {}: {e}", staging.display()))?;
    }
    let bundle = staging.join("sshboss");
    std::fs::create_dir_all(&bundle).map_err(|e| format!("create {}: {e}", bundle.display()))?;
    install(
        &root.join("packaging/linux/sshboss-gui"),
        &bundle.join("sshboss-gui"),
        0o755,
    )?;
    install(&root.join(GUI_BINARY), &bundle.join("sshboss-gui.bin"), 0o755)?;
    install(
        &root.join("crates/sshboss-tauri/icons/icon.png"),
        &bundle.join("sshboss.png"),
        0o644,
    )?;
    let template = root.join("debian/sshboss.desktop");
    let template = crate::read_text_lf(&template)
        .map_err(|e| format!("read {}: {e}", template.display()))?;
    let entry = bundle.join("sshboss.desktop");
    std::fs::write(&entry, portable_desktop_entry(&template))
        .map_err(|e| format!("write {}: {e}", entry.display()))
}

fn build_and_test(root: &Path) -> Result<(), String> {
    let epoch = commit_epoch(root)?;
    // The archive and the app use the same commit-derived AKST build stamp. This
    // also refuses an epoch git did not name before anything is built with it.
    let version = resolve_build_stamp(Some(&epoch))?;

    run(root, &epoch, "npm", &["--prefix", "ui", "ci", "--no-audit", "--no-fund"])?;
    run(root, &epoch, "npm", &["--prefix", "ui", "run", "build"])?;
    run(
        root,
        &epoch,
        "cargo",
        &["build", "--locked", "--release", "-p", "sshboss-tauri", "--features", "native-shell"],
    )?;

    let version_info = capture(root, "readelf", &["--version-info", GUI_BINARY])?;
    let ldd = capture(root, "ldd", &[GUI_BINARY])?;
    check_runtime_requirements(
        &String::from_utf8_lossy(&version_info.stdout),
        &String::from_utf8_lossy(&ldd.stdout),
    )?;

    assemble_bundle(root)?;
    let archive = root.join(format!("target/release/sshboss-debian-{version}.zip"));
    if archive.exists() {
        std::fs::remove_file(&archive).map_err(|e| format!("remove {}: {e}", archive.display()))?;
    }
    let archive = archive.display().to_string();
    run(&root.join(STAGING_DIR), &epoch, "zip", &["-X", "-q", "-r", &archive, "sshboss"])?;

    // Extract the actual deliverable and run its launcher as an unprivileged user.
    let xtask = root.join("target/debug/sshboss-xtask").display().to_string();
    run(
        root,
        &epoch,
        "runuser",
        &[
            "-u", "nobody", "--", "env", "HOME=/tmp", "TMPDIR=/tmp", "RUNNER_TEMP=/tmp",
            "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1",
            &xtask, "debian-portable-build", "--smoke-bundle", &archive,
        ],
    )
}

/// The archive must hold exactly the four bundle files.
fn check_extracted_bundle(dir: &Path) -> Result<(), String> {
    let found: Vec<String> = walk_files_where(dir, |_| true, |_| true)
        .iter()
        .map(|path| rel_posix(path, dir))
        .collect();
    if found != BUNDLE_FILES {
        return Err(format!("the bundle holds {found:?}, expected {BUNDLE_FILES:?}"));
    }
    if dir.join("sshboss/sshboss").exists() {
        return Err("the bundle must not contain a nested sshboss/sshboss".to_string());
    }
    Ok(())
}

fn smoke_bundle(archive: &str) -> Result<(), String> {
    let work = TempDirGuard::new("sshboss-bundle-smoke")?;
    set_local_permissions(work.path(), 0o700)
        .map_err(|e| format!("chmod {}: {e}", work.path().display()))?;
    capture(work.path(), "unzip", &["-q", archive])?;
    check_extracted_bundle(work.path())?;
    // In-place mode checks that the vault is created alongside the paired files.
    let launcher = work.path().join("sshboss/sshboss-gui").display().to_string();
    run_desktop_container_gui_smoke(&[launcher, "--in-place".to_string()])
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    match args {
        [] => build_and_test(&crate::repo_root()),
        // How the build re-enters itself as an unprivileged user.
        [flag, archive] if flag == "--smoke-bundle" => smoke_bundle(archive),
        _ => Err("usage: sshboss-xtask debian-portable-build".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glibc_versions_compare_as_numbers_against_the_baseline() {
        assert_eq!(
            highest_glibc("GLIBC_2.4 GLIBC_2.34 GLIBC_2.9 GLIBC_2.2.5 GLIBC_PRIVATE GCC_12.0"),
            Some(vec![2, 34])
        );
        assert_eq!(highest_glibc("GLIBC_PRIVATE GCC_3.0"), None);

        let linked = "libc.so.6 => /lib/libc.so.6 (0x1)";
        assert!(check_runtime_requirements("GLIBC_2.9 GLIBC_2.36", linked).is_ok());
        assert!(check_runtime_requirements("GLIBC_2.4 GLIBC_2.37", linked).is_err());
        assert!(check_runtime_requirements("GLIBC_2.36.1", linked).is_err());
        assert!(check_runtime_requirements("no symbols", linked).is_err());
        let error = check_runtime_requirements("GLIBC_2.36", "libwebkit2gtk-4.1.so.0 => not found")
            .unwrap_err();
        assert!(error.contains("libwebkit2gtk-4.1.so.0"), "{error}");
    }

    #[test]
    fn the_portable_entry_replaces_only_the_launch_command() {
        let template = crate::read_text_lf(crate::repo_root().join("debian/sshboss.desktop")).unwrap();
        let entry = portable_desktop_entry(&template);
        assert!(entry.starts_with("[Desktop Entry]\n"));
        assert_eq!(entry.matches("Exec=").count(), 1, "{entry}");
        assert!(entry.ends_with(
            "\nExec=sh -c \"d=\\\\$(dirname \\\\\"\\\\$1\\\\\"); shift; exec \\\\\"\\\\$d/sshboss-gui\\\\\" \\\\\"\\\\$@\\\\\"\" sshboss %k %u\n"
        ));
        for line in template.lines().filter(|line| !line.contains("Exec=")) {
            assert!(entry.lines().any(|kept| kept == line), "lost {line:?}");
        }
    }

    #[test]
    fn an_extracted_bundle_holds_exactly_the_paired_files() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("sshboss")).unwrap();
        for name in BUNDLE_FILES {
            assert!(check_extracted_bundle(tmp.path()).is_err());
            std::fs::write(tmp.path().join(name), b"x").unwrap();
        }
        check_extracted_bundle(tmp.path()).unwrap();

        let nested = tmp.path().join("sshboss/sshboss");
        std::fs::create_dir(&nested).unwrap();
        assert!(check_extracted_bundle(tmp.path()).is_err());
        std::fs::remove_dir(&nested).unwrap();

        std::fs::write(tmp.path().join("sshboss/sshboss.dat"), b"x").unwrap();
        assert!(check_extracted_bundle(tmp.path()).is_err());
    }
}

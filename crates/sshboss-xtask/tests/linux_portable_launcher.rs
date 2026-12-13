#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn executable(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn launcher_reports_missing_libraries_and_forwards_arguments_on_success() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("application with spaces");
    let tools = tmp.path().join("tools");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&tools).unwrap();
    let launcher = app.join("sshboss-gui");
    fs::copy(sshboss_xtask::repo_root().join("packaging/linux/sshboss-gui"), &launcher).unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
    executable(&app.join("sshboss-gui.bin"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CALLS\"\n");
    executable(&tools.join("ldd"), "#!/bin/sh\ncase \"$CASE\" in missing) echo 'libwebkit2gtk-4.1.so.0 => not found';; incompatible) echo 'GLIBC_2.36 not found' >&2; exit 1;; *) echo 'all libraries present';; esac\n");
    executable(&tools.join("zenity"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$DIALOG\"\n");
    let calls = tmp.path().join("calls");
    let dialog = tmp.path().join("dialog");
    let path = format!("{}:/usr/bin:/bin", tools.display());
    let run = |case: &str| Command::new(&launcher)
        .args(["--shell-upload", "a file.txt"])
        .env("PATH", &path).env("DISPLAY", ":test")
        .env("CASE", case).env("CALLS", &calls).env("DIALOG", &dialog)
        .output().unwrap();

    for case in ["missing", "incompatible"] {
        let output = run(case);
        assert!(!output.status.success());
        assert!(!calls.exists(), "the binary must not run on a loader error");
        let notice = fs::read_to_string(&dialog).unwrap();
        assert!(notice.contains("SSHBoss could not start"));
        assert!(notice.contains("libwebkit2gtk-4.1-0"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Details:"));
    }
    assert!(run("ok").status.success());
    assert_eq!(fs::read_to_string(&calls).unwrap(), "--shell-upload\na file.txt\n");
    fs::remove_file(app.join("sshboss-gui.bin")).unwrap();
    assert!(!run("ok").status.success());
    assert!(fs::read_to_string(&dialog).unwrap().contains("missing or is not executable"));
}

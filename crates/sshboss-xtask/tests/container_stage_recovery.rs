//! The recovery utility must not read a password from a pipe or change data
//! before it has an interactive terminal and an authenticated container.
use std::process::{Command, Stdio};

#[test]
fn noninteractive_cleanup_and_invalid_arguments_refuse_without_modifying_files() {
    let root = tempfile::tempdir().unwrap();
    let container = root.path().join("sshboss.dat");
    let stage_name = ".sshboss-container-0123456789abcdef0123456789abcdef.tmp";
    let stage = root.path().join(stage_name);
    std::fs::write(&container, b"untouched container").unwrap();
    std::fs::write(&stage, b"untouched stage").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
        .arg("cleanup-container-stage")
        .arg(&container)
        .arg(stage_name)
        .stdin(Stdio::null())
        .output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("interactive terminal"));
    assert_eq!(std::fs::read(&container).unwrap(), b"untouched container");
    assert_eq!(std::fs::read(&stage).unwrap(), b"untouched stage");
    let output = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
        .arg("cleanup-container-stage")
        .stdin(Stdio::null())
        .output().unwrap();
    assert_eq!(output.status.code(), Some(2));
}

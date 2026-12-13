use sshboss_xtask::repo_root;

#[test]
fn test_the_clients_keep_the_guards_the_ledger_claims() {
    let root = repo_root();
    let platform =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-platform/src/lib.rs")).unwrap();
    assert!(platform.contains("path.starts_with(\"/api/\")"));
    assert!(platform.contains("method_upper != \"GET\" && method_upper != \"POST\""));
    assert!(platform.contains("AUTOMATION_MAX_REQUEST: usize = 1 << 20"));
    assert!(platform.contains("addr.ip().is_loopback()"));

    let cli_actions =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-service/src/cli_actions.rs"))
            .unwrap();
    assert!(cli_actions.contains("sshboss_platform::automation_send_raw"));
    assert!(cli_actions.contains("\"/api/automation/run\""));

    let tauri_main =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/src/main.rs")).unwrap();
    assert!(
        tauri_main.contains("self.write_stderr("),
        "sshboss-gui CLI must route ActionOutcome.stderr to stderr rather than stdout"
    );
}

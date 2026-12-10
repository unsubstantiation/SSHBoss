use sshboss_xtask::repo_root;

#[test]
fn test_the_windows_workflow_launches_the_window_and_both_clients() {
    let root = repo_root();
    let workflow =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/windows-build.yml")).unwrap();
    assert!(workflow.contains("cargo xtask windows-automation-smoke --binary"));
    assert!(workflow.contains("target/release/sshboss-gui.exe"));
    assert!(
        !root.join("automation").exists(),
        "PowerShell (.psm1) and C# (.cs) wrappers under automation/ must remain retired in favor of Rust"
    );

    let smoke = sshboss_xtask::read_text_lf(
        root.join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("sshboss_platform::automation_send_raw"));
    assert!(smoke.contains("\"--automation-request\""));
    assert!(smoke.contains("\"--automation-run\""));
    assert!(smoke.contains("\"--binary\""));
    assert!(smoke.contains(".instance-ipc"));
    assert!(smoke.contains("\"/api/vault/unlock\""));
    assert!(smoke.contains("/api/vault/status"));
}

#[test]
fn test_the_harness_stays_inside_the_api() {
    let smoke = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("\"/api/status\""));
    assert!(smoke.contains("\"/etc/passwd\""));
    assert!(smoke.contains("refused"));
}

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

#[test]
fn test_the_harness_says_why_it_failed_and_retries_only_the_service_invitation() {
    let smoke = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("pub fn format_reply"));
    assert!(smoke.contains("format!(\"status {status}: {}\""));
    assert!(smoke.contains("fn is_transient_busy"));
    assert!(smoke.contains("err.contains(\"busy\") || err.contains(\"try again\")"));
    assert!(smoke.contains("let deadline = Instant::now() + Duration::from_secs(seconds);"));
    assert!(smoke.contains("!is_transient_busy(status, &payload) || Instant::now() > deadline"));
    assert!(smoke.contains("invoke_library_when_ready"));
    assert!(smoke.contains("invoke_cli_when_ready"));
}

#[test]
fn test_the_harness_reads_the_documented_envelope() {
    let smoke = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("pub fn unwrap_service_payload"));
    assert!(smoke.contains("parsed\n        .get(\"payload\")"));
    assert!(smoke.contains("setup_payload.get(\"success\")"));
    assert!(!smoke.contains("setup.Payload.success"));
    assert!(smoke.contains("println!(\"envelope={vault_raw}\")"));
}

#[test]
fn test_the_harness_drives_a_session_backed_route_through_both_clients() {
    let root = repo_root();
    let smoke = sshboss_xtask::read_text_lf(
        root.join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    for needle in [
        "sshboss-test-server",
        "\"SSHBOSS_TEST_PORT\", \"0\"",
        "strip_prefix(\"READY \")",
        "\"/automation-smoke.txt\"",
        "\"POST\", \"/api/tabs/open\"",
        "\"protocol\": \"dav\"",
        "\"host\": \"127.0.0.1\"",
        "\"port\": fixture_port",
        "\"initial_dir\": \"/\"",
        "\"/api/remote/list?tab={tab_id}&path=%2F\"",
        "!names.contains(&\"automation-smoke.txt\")",
        "\"POST\", \"/api/tabs/close\"",
        "verify_webdav_session_round_trip(\"rust-lib\"",
        "verify_webdav_session_round_trip(\"rust-cli\"",
        "fix.kill()",
    ] {
        assert!(smoke.contains(needle), "missing needle: {needle}");
    }
    let service =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-service/src/service_tests.rs"))
            .unwrap();
    assert!(service.contains(
        "\"protocol\": \"dav\", \"host\": \"127.0.0.1\", \"port\": port, \"username\": \"testuser\", \"password\": \"testpass\", \"local_dir\": tmp, \"initial_dir\": \"/\""
    ));
}

#[test]
fn test_the_harness_is_not_hidden_behind_a_pull_request() {
    let workflow =
        sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/windows-build.yml"))
            .unwrap();
    assert!(!workflow.contains("pull_request"));
}

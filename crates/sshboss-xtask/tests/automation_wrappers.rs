use regex::Regex;
use sshboss_xtask::repo_root;

#[test]
fn test_the_windows_workflow_launches_the_window_and_both_clients() {
    let root = repo_root();
    let workflow =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/windows-build.yml")).unwrap();
    assert!(workflow.contains("cargo xtask windows-automation-smoke --binary"));
    assert!(workflow.contains("target/release/sshboss-gui.exe"));

    let smoke = sshboss_xtask::read_text_lf(
        root.join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("automation/SSHBoss.Automation.psm1"));
    assert!(smoke.contains("automation/SshbossAutomationClient.cs"));
    assert!(smoke.contains("\"--binary\""));
    assert!(smoke.contains(".instance-ipc"));
    assert!(smoke.contains("'/api/vault/unlock'"));
    assert!(smoke.contains("api/vault/status"));
}

#[test]
fn test_the_harness_stays_inside_the_api() {
    let smoke = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("'/api/status'"));
    assert!(smoke.contains("'/etc/passwd'"));
    assert!(smoke.contains("refused"));
}

#[test]
fn test_the_clients_keep_the_guards_the_ledger_claims() {
    let root = repo_root();
    let module =
        sshboss_xtask::read_text_lf(root.join("automation/SSHBoss.Automation.psm1")).unwrap();
    assert!(module.contains("$Path.StartsWith('/api/')"));
    assert!(Regex::new(r"ValidateSet\('GET', 'POST'\)")
        .unwrap()
        .is_match(&module));
    assert!(module.contains("127.0.0.1"));

    let client =
        sshboss_xtask::read_text_lf(root.join("automation/SshbossAutomationClient.cs")).unwrap();
    assert!(client.contains("MaxEnvelopeBytes = 1 << 20"));
    assert!(client.contains("methodUpper != \"GET\" && methodUpper != \"POST\""));
    assert!(client.contains("\"::1\""));
}

#[test]
fn test_the_harness_says_why_it_failed_and_retries_only_the_service_invitation() {
    let smoke = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("function Format-Reply"));
    assert!(smoke.contains("return \"status $($Reply.Status): $text\""));
    assert!(smoke.contains("function Invoke-WhenReady"));
    assert!(smoke.contains("'(?i)busy|try again'"));
    assert!(smoke.contains("$deadline = [DateTime]::UtcNow.AddSeconds($Seconds)"));
    assert!(smoke.contains("if ([DateTime]::UtcNow -gt $deadline) { return $reply }"));
    assert_eq!(smoke.matches("= Invoke-WhenReady {").count(), 4);
    assert!(smoke.contains("$(Format-Reply $setup)"));
    assert!(smoke.contains("$(Format-Reply $reply)"));
}

#[test]
fn test_the_harness_reads_the_documented_envelope() {
    let smoke = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/windows_automation_smoke.rs"),
    )
    .unwrap();
    assert!(smoke.contains("function Get-ServicePayload"));
    assert!(smoke.contains("$Reply.Payload.PSObject.Properties['payload']"));
    assert!(smoke.contains("(Get-ServicePayload $setup).success"));
    assert!(!smoke.contains("$setup.Payload.success"));
    assert!(smoke.contains("TryGetProperty(\"payload\", out var payload)"));
    assert!(smoke.contains("Console.WriteLine(\"envelope=\" + vault.PayloadJson)"));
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
        "-Path '/api/tabs/open' -Body $sessionBody",
        "protocol = 'dav'; host = '127.0.0.1'; port = $fixturePort",
        "local_dir = $workingDir; initial_dir = '/'",
        "-Path \"/api/remote/list?tab=$moduleTab&path=%2F\"",
        "$names -notcontains 'automation-smoke.txt'",
        "-Path '/api/tabs/close' -Body @{ tab = $moduleTab }",
        "JsonSerializer.Serialize(session)",
        "\"/api/remote/list?tab=\" + tabId + \"&path=%2F\"",
        "names.Contains(\"automation-smoke.txt\")",
        "{\\\"tab\\\":\" + tabId + \"}\"",
        "fix.kill()",
    ] {
        assert!(smoke.contains(needle), "missing needle: {needle}");
    }
    let service =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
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

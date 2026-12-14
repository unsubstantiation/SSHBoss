use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use sshboss_xtask::ci_test_execution::walk_rs_files;
use sshboss_xtask::repo_root;
use sshboss_xtask::run_cargo_ci::build_emulator_ci_plan;

const PULL_REQUEST_WORKFLOW: &str = "pull-request-checks.yml";

fn workflow_files(root: &Path) -> Vec<PathBuf> {
    let dir = root.join(".github/workflows");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("yml"))
        .collect();
    files.sort();
    files
}

fn trigger_names(text: &str) -> Result<Vec<String>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut start: Option<usize> = None;
    for (idx, &line) in lines.iter().enumerate() {
        let rstripped = line.trim_end();
        if rstripped == "on:" {
            start = Some(idx);
            break;
        }
        if line.starts_with("on:") && rstripped != "on:" {
            return Err(format!(
                "`on:` is a scalar ({:?}); triggers have to be a mapping so workflow_dispatch can sit beside push",
                line.trim()
            ));
        }
    }
    let Some(start_idx) = start else {
        return Err("the workflow has no `on:` section".into());
    };
    let mut names = Vec::new();
    for &line in &lines[start_idx + 1..] {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            break;
        }
        if line.starts_with("  ") && !line.starts_with("   ") {
            if let Some(key) = line.trim().split(':').next() {
                names.push(key.to_string());
            }
        }
    }
    Ok(names)
}

fn push_branches(text: &str) -> Option<Vec<String>> {
    let mut in_on = false;
    let mut in_push = false;
    let mut in_branches_list = false;
    let mut branches = Vec::new();
    for line in text.lines() {
        if line.trim_end() == "on:" {
            in_on = true;
            continue;
        }
        if !in_on {
            continue;
        }
        if !line.trim().is_empty()
            && !line.trim_start().starts_with('#')
            && !line.starts_with(' ')
        {
            break;
        }
        if line.starts_with("  ") && !line.starts_with("   ") {
            let key = line.trim().split(':').next().unwrap_or("");
            in_push = key == "push";
            in_branches_list = false;
            continue;
        }
        if !in_push {
            continue;
        }
        if line.starts_with("    ") && !line.starts_with("     ") {
            let stripped = line.trim();
            if let Some(rest_raw) = stripped.strip_prefix("branches:") {
                let rest = rest_raw.trim();
                if rest.starts_with('[') && rest.ends_with(']') {
                    let items: Vec<String> = rest[1..rest.len() - 1]
                        .split(',')
                        .map(|s| s.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    return if items.is_empty() { None } else { Some(items) };
                }
                in_branches_list = rest.is_empty();
            } else {
                in_branches_list = false;
            }
            continue;
        }
        if in_branches_list && line.trim_start().starts_with("- ") {
            let val = line
                .trim_start()
                .strip_prefix("- ")
                .unwrap()
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_string();
            branches.push(val);
        }
    }
    if branches.is_empty() {
        None
    } else {
        Some(branches)
    }
}

fn job_blocks(text: &str) -> BTreeMap<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|&l| l == "jobs:")
        .expect("the workflow has no jobs section");
    let mut blocks: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for &line in &lines[start + 1..] {
        if !line.is_empty() && !line.starts_with(' ') {
            break;
        }
        if line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') {
            let name = line.trim().trim_end_matches(':').to_string();
            blocks.entry(name.clone()).or_default();
            current = Some(name);
        } else if let Some(ref cur) = current {
            blocks.entry(cur.clone()).or_default().push(line);
        }
    }
    blocks
        .into_iter()
        .map(|(k, v)| (k, v.join("\n")))
        .collect()
}

fn job_runs_on_master_push(block: &str) -> bool {
    let gates: Vec<&str> = block
        .lines()
        .filter(|l| l.starts_with("    if:"))
        .map(|l| l.trim()[3..].trim())
        .collect();
    if gates.is_empty() {
        return true;
    }
    gates.iter().all(|&g| {
        matches!(
            g,
            "github.ref == 'refs/heads/master'"
                | "github.event_name == 'push'"
                | "github.event_name != 'pull_request'"
        )
    })
}

// --- WorkflowTriggerTests ---------------------------------------------------

#[test]
fn test_the_repository_has_workflows() {
    assert!(!workflow_files(&repo_root()).is_empty());
}

#[test]
fn test_every_workflow_can_be_started_by_hand() {
    for path in workflow_files(&repo_root()) {
        let text = sshboss_xtask::read_text_lf(&path).unwrap();
        let triggers = trigger_names(&text).unwrap();
        assert!(
            triggers.iter().any(|t| t == "workflow_dispatch"),
            "{:?} missing workflow_dispatch",
            path.file_name()
        );
    }
}

#[test]
fn test_every_workflow_runs_only_on_master_commits_not_pull_requests() {
    for path in workflow_files(&repo_root()) {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == PULL_REQUEST_WORKFLOW {
            continue;
        }
        let text = sshboss_xtask::read_text_lf(&path).unwrap();
        let triggers = trigger_names(&text).unwrap();
        let set: BTreeSet<String> = triggers.into_iter().collect();
        let expected: BTreeSet<String> = ["push", "workflow_dispatch"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(set, expected, "{name}");
        assert_eq!(
            push_branches(&text),
            Some(vec!["master".to_string()]),
            "{name} must restrict `push:` to `branches: [master]`"
        );
    }
}

#[test]
fn test_each_workflow_has_a_job_that_runs_on_master_commits() {
    for path in workflow_files(&repo_root()) {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == PULL_REQUEST_WORKFLOW {
            continue;
        }
        let text = sshboss_xtask::read_text_lf(&path).unwrap();
        let jobs = job_blocks(&text);
        assert!(
            jobs.values().any(|b| job_runs_on_master_push(b)),
            "{name} has no job enabled for pushes to master"
        );
        for (jname, block) in jobs {
            if block.lines().any(|l| l.starts_with("    environment:")) {
                assert!(
                    block.contains("if: github.ref == 'refs/heads/master'"),
                    "{name} job {jname} exposes a protected environment outside master"
                );
            }
        }
    }
}

#[test]
fn windows_packaging_and_test_jobs_run_in_parallel_but_publication_requires_both() {
    let text = sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/windows-build.yml")).unwrap();
    let jobs = job_blocks(&text);
    let build = &jobs["build"];
    let tests = &jobs["tests"];
    let publish = &jobs["publish-portable"];
    assert!(!build.lines().any(|line| line.starts_with("    needs:")));
    assert!(!tests.lines().any(|line| line.starts_with("    needs:")));
    assert!(build.contains("cargo build --release -p sshboss-tauri --features native-shell"));
    assert!(build.contains("windows-container-gui-smoke"));
    assert!(build.contains("name: windows-portable-staging"));
    assert!(build.contains("npm --prefix ui test"));
    assert!(tests.contains("npm --prefix ui run build"));
    assert!(tests.contains("cargo test --workspace"));
    assert!(tests.contains("selective_material_process_death_after_partial_write_recovers_on_reopen"));
    assert!(tests.contains("captured_upload_queue_reports_publication_and_refuses_unknown_retry"));
    assert!(publish.contains("needs: [build, tests]"));
    assert!(publish.contains("name: windows-portable-staging"));
    assert!(publish.contains("path: target/release/${{ needs.build.outputs.archive-name }}"));
    assert!(publish.contains("archive: false"));
}

#[test]
fn test_build_artifacts_are_uploaded_as_single_files() {
    let root = repo_root();
    let expected = [
        ("windows-build.yml", "target/release/${{ needs.build.outputs.archive-name }}"),
        ("debian-build.yml", "target/release/${{ needs.debian-portable.outputs.archive-name }}"),
        ("android-build.yml", "${{ steps.package.outputs.path }}"),
    ];
    for (filename, artifact) in expected {
        let text =
            sshboss_xtask::read_text_lf(root.join(".github/workflows").join(filename)).unwrap();
        let all_uploads: Vec<&str> = text.split("uses: actions/upload-artifact@v7").collect();
        let resolution: Vec<&str> = all_uploads[1..]
            .iter()
            .map(|part| part.split("\n      - ").next().unwrap())
            .filter(|b| b.contains("name: cargo-resolution-"))
            .collect();
        assert_eq!(
            resolution.len(),
            if filename == "debian-build.yml" { 2 } else { 1 },
            "{filename}"
        );
        for block in &resolution {
            assert!(block.contains("path: target/dependency-resolution/"));
            assert!(block.contains("archive: true"));
            assert!(block.contains("if-no-files-found: error"));
        }
        let mut uploads = vec![all_uploads[0]];
        for part in &all_uploads[1..] {
            let head = part.split("\n      - ").next().unwrap();
            if !head.contains("name: cargo-resolution-") && !head.contains("name: debian-portable-staging") && !head.contains("name: windows-portable-staging") && !head.contains("name: android-debug-emulator") {
                uploads.push(part);
            }
        }
        assert_eq!(
            uploads.len(),
            if filename == "android-build.yml" { 3 } else { 2 },
            "{filename}"
        );
        if filename == "android-build.yml" {
            let envelope = uploads[2].split("\n      - ").next().unwrap();
            assert!(envelope.contains("id: user-image-apk"));
            assert!(envelope.contains("name: signed-apk-user-image"));
            assert!(envelope.contains("archive: true"));
            assert!(envelope.contains("if-no-files-found: error"));
            assert!(envelope.contains(
                "path: |\n            android-artifacts/sshboss-android-release.apk\n            android-artifacts/sshboss-android-release.apk.sha256"
            ));
        }
        let block = uploads[1].split("\n      - ").next().unwrap();
        assert!(block.contains(&format!("path: {artifact}")));
        assert!(block.contains("archive: false"));
        assert!(block.contains("if-no-files-found: error"));
        assert!(!block.contains("compression-level:"));
        assert!(!block.contains("name:"));
    }
    for (file, prefix) in [
        ("windows-build.yml", "sshboss-windows-"),
        ("android-build.yml", "sshboss-android-"),
        ("debian-build.yml", "sshboss-debian-"),
    ] {
        let workflow = sshboss_xtask::read_text_lf(root.join(".github/workflows").join(file)).unwrap();
        assert!(workflow.contains(prefix));
        assert!(workflow.contains("cargo xtask artifact-version"));
    }
    let script = sshboss_xtask::read_text_lf(root.join(".github/scripts/debian-portable-build.sh")).unwrap();
    assert!(script.contains("bundle=\"target/portable-linux/sshboss\""));
    assert!(script.contains("unzip -q"));
    assert!(script.contains("$dir/sshboss/sshboss-gui\" --in-place"));
    assert!(script.contains("test ! -e \"$dir/sshboss/sshboss\""));
    let windows = sshboss_xtask::read_text_lf(root.join(".github/workflows/windows-build.yml")).unwrap();
    assert!(windows.contains("cp target/release/sshboss-gui.exe target/windows-portable/sshboss/"));
    assert!(windows.contains("test -f target/windows-portable-check/sshboss/sshboss-gui.exe"));
    assert!(windows.contains("test ! -e target/windows-portable-check/sshboss/sshboss"));
    let debian =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    assert!(debian.contains("cargo xtask check-deb-contents"));
    let jobs = job_blocks(&debian);
    let portable = &jobs["debian-portable"];
    let publish = &jobs["publish-portable"];
    assert!(!portable.lines().any(|line| line.trim_start().starts_with("needs:")));
    assert!(portable.contains("key: debian-bookworm-portable"));
    assert!(portable.contains("name: debian-portable-staging"));
    assert!(portable.contains("archive: true"));
    assert!(publish.contains("needs: [build, debian-portable]"));
    assert!(publish.contains("name: debian-portable-staging"));
    assert!(publish.contains("archive: false"));
    let packaging =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-xtask/src/packaging_smokes.rs"))
            .unwrap();
    assert!(packaging.contains("Expected exactly one .deb, found"));
}

#[test]
fn test_android_signed_release_runs_on_master_commits_and_dispatch() {
    let text =
        sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/android-build.yml")).unwrap();
    let jobs = job_blocks(&text);
    assert!(jobs["build"].contains("if: github.ref == 'refs/heads/master'"));
    assert!(jobs["build"].contains("environment: android-release"));
    assert!(job_runs_on_master_push(&jobs["build"]));
    assert!(jobs["check"].contains("if: github.ref != 'refs/heads/master'"));
    assert!(!job_runs_on_master_push(&jobs["check"]));
}

#[test]
fn test_every_tools_test_is_named_by_some_workflow() {
    let root = repo_root();
    let bodies: Vec<String> = workflow_files(&root)
        .into_iter()
        .map(|p| sshboss_xtask::read_text_lf(p).unwrap())
        .collect();
    let tools_tests_dir = root.join("tools/tests");
    if !tools_tests_dir.is_dir() {
        return;
    }
    let mut py_tests: Vec<PathBuf> = std::fs::read_dir(&tools_tests_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("test_") && n.ends_with(".py"))
        })
        .collect();
    py_tests.sort();
    for test_file in py_tests {
        let stem = test_file.file_stem().unwrap().to_string_lossy().into_owned();
        assert!(
            bodies.iter().any(|b| b.contains(&stem)),
            "{:?} runs in no CI job; wire it into a workflow step",
            test_file.file_name()
        );
    }
}

#[test]
fn test_the_pull_request_workflow_carries_nothing_a_fork_could_take() {
    let path = repo_root()
        .join(".github/workflows")
        .join(PULL_REQUEST_WORKFLOW);
    assert!(path.is_file());
    let text = sshboss_xtask::read_text_lf(&path).unwrap();
    let triggers: BTreeSet<String> = trigger_names(&text).unwrap().into_iter().collect();
    let expected: BTreeSet<String> = ["pull_request", "workflow_dispatch"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(triggers, expected);
    assert!(!text.contains("pull_request_target"));
    assert!(!text.contains("secrets."));
    let write_perm_re = Regex::new(r"(?m)^\s*permissions:\s*\n(?:\s+[a-z-]+:\s*write)").unwrap();
    assert!(!write_perm_re.is_match(&text));
    assert!(text.contains("contents: read"));
    assert!(!text.contains("upload-artifact"));
    assert!(!text.contains("environment:"));
    assert!(!text.to_lowercase().replace("signing", "").contains("sign"));
    assert!(text.contains("pull_request:\n    branches: [master]"));
}

#[test]
fn test_the_pull_request_lane_parses_every_workflow_with_actionlint() {
    let root = repo_root();
    let text = sshboss_xtask::read_text_lf(
        root.join(".github/workflows").join(PULL_REQUEST_WORKFLOW),
    )
    .unwrap();
    assert!(text.contains("cargo xtask check-workflow-load\n"));
    assert!(
        text.find("cargo xtask check-workflow-load").unwrap()
            < text.find("- name: Install build dependencies").unwrap()
    );
    assert!(
        !root.join("tools").exists(),
        "tools/check_workflow_load.js and tools/workflow-lint must remain retired in favor of Rust workflow_load"
    );

    let out = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
        .arg("check-workflow-load")
        .current_dir(&root)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("none has a finding that keeps it from loading"));

    let tmp = tempfile::tempdir().unwrap();
    let wf_dir = tmp.path().join(".github/workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        wf_dir.join("broken.yml"),
        "name: Broken\non:\n  push:\njobs:\n  b:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          # a ${{ }} in a comment\n          echo hi\n",
    )
    .unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
        .arg("check-workflow-load")
        .arg(tmp.path())
        .current_dir(&root)
        .output()
        .unwrap();
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad_out.contains("FAIL broken.yml:9:"), "{bad_out}");
    assert!(bad_out.contains("[expression]"), "{bad_out}");
    assert!(bad_out.contains("expecting \"IDENT\""), "{bad_out}");
}

#[test]
fn test_the_pull_request_lane_checks_the_gui_crate_for_the_android_target() {
    let root = repo_root();
    let text = sshboss_xtask::read_text_lf(
        root.join(".github/workflows").join(PULL_REQUEST_WORKFLOW),
    )
    .unwrap();
    let job = &text[text.find("  android-target:").unwrap()..];
    assert!(job.contains("targets: aarch64-linux-android"));
    assert!(job.contains(
        "cargo check --locked --target aarch64-linux-android -p sshboss-tauri --features native-shell"
    ));
    assert!(job.contains("CC_aarch64_linux_android="));
    assert!(job.contains("cargo xtask run-cargo-ci cargo check"));
    assert!(job.find("npm --prefix ui test").unwrap() < job.find("cargo check").unwrap());
    assert!(!job.contains("cargo build"));
    let android =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/android-build.yml")).unwrap();
    assert!(android.contains("--features native-shell"));
    let tauri = sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/src/android.rs")).unwrap();
    assert!(tauri.contains("#[cfg(all(target_os = \"android\", feature = \"native-shell\"))]"));
}

#[test]
fn test_the_pull_request_lane_runs_the_live_sftp_cases() {
    let root = repo_root();
    let text = sshboss_xtask::read_text_lf(
        root.join(".github/workflows").join(PULL_REQUEST_WORKFLOW),
    )
    .unwrap();
    assert!(!text.contains("python3-paramiko"));
    assert!(!text.contains("python3-pyftpdlib"));
    let after = &text[text.find("- name: Exercise the offline workspace unit tests").unwrap()..];
    let step = match after.find("\n      - name:") {
        Some(end) => &after[..end],
        None => after,
    };
    for gate in [
        "SSHBOSS_LIVE_SFTP",
        "SSHBOSS_LIVE_SFTP_BACKUP",
        "SSHBOSS_LIVE_PROXY",
        "SSHBOSS_LIVE_WEBDAV",
        "SSHBOSS_LIVE_FTP",
        "SSHBOSS_LIVE_FTPES",
        "SSHBOSS_LIVE_FTPS_IMPLICIT",
        "SSHBOSS_LIVE_S3",
    ] {
        assert!(step.contains(&format!("{gate}: \"1\"")), "{gate}");
    }
    assert!(step.contains("RUST_MIN_STACK: \"16777216\""));
    assert!(!step.contains("--skip"));
    assert!(step.contains("-p sshboss-service"));

    let debian =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    assert!(debian.contains("SSHBOSS_LIVE_SFTP_BACKUP: \"1\""));
    assert!(debian.contains("SSHBOSS_LIVE_PROXY: \"1\""));

    let gate_re = Regex::new(r#"env::var(?:_os)?\(\s*"(SSHBOSS_LIVE_[A-Z0-9_]+)""#).unwrap();
    let mut gates = BTreeSet::new();
    for src in walk_rs_files(&root.join("crates")) {
        if let Ok(t) = sshboss_xtask::read_text_lf(&src) {
            for caps in gate_re.captures_iter(&t) {
                gates.insert(caps[1].to_string());
            }
        }
    }
    for req in ["SSHBOSS_LIVE_SFTP", "SSHBOSS_LIVE_SFTP_BACKUP", "SSHBOSS_LIVE_PROXY"] {
        assert!(gates.contains(req), "{req}");
    }
}

#[test]
fn test_only_one_workflow_runs_on_pull_requests() {
    let mut allowed = Vec::new();
    for path in workflow_files(&repo_root()) {
        let text = sshboss_xtask::read_text_lf(&path).unwrap();
        if trigger_names(&text)
            .unwrap()
            .iter()
            .any(|t| t == "pull_request")
        {
            allowed.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert_eq!(allowed, vec![PULL_REQUEST_WORKFLOW]);
}

#[test]
fn test_pull_request_triggers_are_detected_even_with_filters() {
    assert_eq!(
        trigger_names(
            "on:\n  push:\n    branches: [master]\n  pull_request:\n    paths-ignore:\n      - 'docs/**'\n  pull_request_target:\n  workflow_dispatch:\n\njobs:\n"
        )
        .unwrap(),
        vec!["push", "pull_request", "pull_request_target", "workflow_dispatch"]
    );
}

#[test]
fn test_push_branch_filters_are_parsed_or_reported_missing() {
    assert_eq!(
        push_branches("on:\n  push:\n    branches: [master]\n  workflow_dispatch:\n"),
        Some(vec!["master".to_string()])
    );
    assert_eq!(
        push_branches("on:\n  push:\n    branches:\n      - master\n  workflow_dispatch:\n"),
        Some(vec!["master".to_string()])
    );
    assert_eq!(push_branches("on:\n  push:\n  workflow_dispatch:\n"), None);
}

#[test]
fn test_recovery_gates_keep_exact_nonempty_tests_on_both_desktop_platforms() {
    let root = repo_root();
    let fixtures = [
        ("sshboss-proto", "s3::cleanup_sampling_tests::vault_checkpoint_roundtrip_and_lock_failure"),
        ("sshboss-engine", "restore_journal::tests::selective_material_process_death_after_partial_write_recovers_on_reopen"),
        ("sshboss-engine", "restore_journal::tests::selective_material_recovery_refuses_unsafe_target_then_retries_idempotently"),
        ("sshboss-service", "tests::legacy_import_process_death_recovers_service_publication_boundaries"),
        ("sshboss-service", "tests::legacy_staged_existing_key_metadata_is_tracked_for_rollback"),
    ];
    let marker = "      - name: Exercise selective recovery process-death boundaries\n";
    let integration_marker = "      - name: Exercise S3 checkpoint HTTPS regression\n";
    for filename in ["debian-build.yml", "windows-build.yml"] {
        let text =
            sshboss_xtask::read_text_lf(root.join(".github/workflows").join(filename)).unwrap();
        assert_eq!(text.matches(marker).count(), 1, "{filename}");
        let block = text
            .split_once(marker)
            .unwrap()
            .1
            .split("\n      - ")
            .next()
            .unwrap();
        assert!(block.contains("timeout-minutes: 20"));
        assert!(block.contains("shell: bash"));
        assert!(block.contains("set -euo pipefail"));
        assert!(!block.contains("continue-on-error"));

        assert_eq!(text.matches(integration_marker).count(), 1, "{filename}");
        let integration = text
            .split_once(integration_marker)
            .unwrap()
            .1
            .split("\n      - ")
            .next()
            .unwrap();
        assert!(integration.contains("timeout-minutes: 15"));
        assert!(!integration.contains("continue-on-error"));
        assert!(integration.contains(
            "cargo xtask run-cargo-ci --require-one-test cargo test -p sshboss-proto --test webdav_and_s3 s3_multipart_resumes_from_its_sidecar_and_refuses_a_hidden_completion_failure -- --exact --nocapture"
        ));
        for (crate_name, fixture) in fixtures {
            assert!(block.contains(&format!(
                "cargo xtask run-cargo-ci --require-one-test cargo test -p {crate_name} --lib {fixture} -- --exact --nocapture"
            )));
        }
    }
}

#[test]
fn test_captured_upload_acceptance_gates_are_exact_nonempty_and_fail_closed() {
    let root = repo_root();
    let fixtures = [
        ("sshboss-engine", "upload_operation::tests::process_death_preserves_capture_and_publication_boundaries"),
        ("sshboss-engine", "upload_operation::tests::failed_directory_barrier_prevents_network_publication_and_recovers_unknown"),
        ("sshboss-engine", "upload_operation::tests::wrong_or_missing_live_scope_refuses_before_network_or_state_mutation"),
        ("sshboss-engine", "upload_operation::tests::indexed_recovery_binds_reopened_record_to_live_session_without_network"),
        ("sshboss-service", "tests::retained_upload_routes_filter_scope_require_confirmation_and_preserve_unknown"),
        ("sshboss-service", "tests::retained_upload_retirement_keeps_tombstone_but_frees_capture_and_index"),
        ("sshboss-service", "tests::captured_upload_queue_reports_publication_and_refuses_unknown_retry"),
    ];
    let marker = "      - name: Exercise captured upload recovery acceptance\n";
    for name in ["debian-build.yml", "windows-build.yml"] {
        let text = sshboss_xtask::read_text_lf(root.join(".github/workflows").join(name)).unwrap();
        assert_eq!(text.matches(marker).count(), 1, "{name}");
        let block = text
            .split_once(marker)
            .unwrap()
            .1
            .split("\n      - ")
            .next()
            .unwrap();
        assert!(block.contains("timeout-minutes: 20"));
        assert!(block.contains("shell: bash"));
        assert!(block.contains("set -euo pipefail"));
        assert!(!block.contains("continue-on-error"));
        assert!(!block.contains("if:"));
        for (crate_name, fixture) in fixtures {
            assert!(block.contains(&format!(
                "cargo xtask run-cargo-ci --require-one-test cargo test -p {crate_name} --lib {fixture} -- --exact --nocapture"
            )));
            let source = if crate_name == "sshboss-engine" {
                "upload_operation.rs"
            } else {
                "service_tests/mod.rs"
            };
            let rust = sshboss_xtask::read_text_lf(
                root.join("crates").join(crate_name).join("src").join(source),
            )
            .unwrap();
            let fn_name = fixture.rsplit("::").next().unwrap();
            assert!(rust.contains(&format!("fn {fn_name}(")));
        }
    }
}

#[test]
fn test_a_scalar_trigger_is_reported() {
    assert!(trigger_names("on: push\n\njobs: {}\n").is_err());
}

#[test]
fn test_a_missing_trigger_section_is_reported() {
    assert!(trigger_names("name: No triggers\n\njobs: {}\n").is_err());
}

#[test]
fn test_the_parser_reads_the_mapping_form() {
    assert_eq!(
        trigger_names(
            "on:\n  push:\n    branches: [master]\n  # a comment\n  workflow_dispatch:\n\njobs:\n"
        )
        .unwrap(),
        vec!["push", "workflow_dispatch"]
    );
}

// --- AttributionTests -------------------------------------------------------

#[test]
fn test_independent_job_uses_uploaded_artifact_even_after_producer_failure() {
    let workflow =
        sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/android-build.yml")).unwrap();
    let job = workflow.split_once("  user-build:\n").unwrap().1;
    let jobs = job_blocks(&workflow);
    assert!(jobs["release-smoke"].contains("needs: build"));
    assert!(jobs["release-smoke"].contains("part: [main, backup]"));
    assert!(jobs["release-smoke"].contains("android-emulator-ci smoke-main"));
    assert!(jobs["release-smoke"].contains("android-emulator-ci smoke-backup"));
    assert!(jobs["release-smoke"].contains("sha256sum --check"));
    assert!(jobs["build"].contains("name: android-debug-emulator"));
    assert!(!jobs["build"].contains("android-emulator-ci smoke"));
    assert!(job.contains("always() && !cancelled()"));
    assert!(job.contains("needs.build.outputs.user-image-artifact-id != ''"));
    assert!(job.contains("artifact-ids: ${{ needs.build.outputs.user-image-artifact-id }}"));
    assert!(job.contains("cargo xtask android-emulator-ci user-release"));
    assert!(job.contains("target: google_apis_playstore"));
    assert!(workflow.contains("release-artifact-id: ${{ steps.release-apk.outputs.artifact-id }}"));
    assert!(
        workflow.contains("user-image-artifact-id: ${{ steps.user-image-apk.outputs.artifact-id }}")
    );
    let envelope = workflow
        .split_once("      - name: Upload signed APK envelope for the user-image job")
        .unwrap()
        .1
        .split_once("      - name:")
        .unwrap()
        .0;
    assert!(envelope.contains("archive: true"));
    assert!(envelope.contains("android-artifacts/sshboss-android-release.apk\n"));
    assert!(envelope.contains("android-artifacts/sshboss-android-release.apk.sha256"));
    assert!(envelope.contains("if-no-files-found: error"));
    let public = workflow
        .split_once("        id: release-apk")
        .unwrap()
        .1
        .split_once("      - name:")
        .unwrap()
        .0;
    assert!(public.contains("archive: false"));
    assert!(!job.contains("needs.build.outputs.release-artifact-id"));
    assert!(
        job.find("sha256sum --check").unwrap()
            < job.find("cargo xtask android-emulator-ci user-release").unwrap()
    );
    assert!(workflow.contains("id: release-apk"));
    assert!(!job.contains("tauri -- android build"));
}

#[cfg(unix)]
#[test]
fn test_user_image_guard_executes_and_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    if !Path::new("/bin/sh").is_file() {
        return;
    }
    for (value, expected) in [("0", 0), ("1", 1), ("", 1)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("android-artifacts")).unwrap();
        std::fs::write(
            root.join("android-artifacts/sshboss-android-release.apk"),
            b"fixture",
        )
        .unwrap();
        let adb = root.join("adb");
        std::fs::write(
            &adb,
            "#!/bin/sh\ncase \"$*\" in\n\"shell getprop ro.debuggable\") printf \"%s\" \"$TEST_PROP\";;\n*) echo fixture-environment;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_env = format!(
            "{}:{}",
            root.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
            .args([
                "android-release-launch-check",
                "--application-id",
                "com.example.fixture",
                "--guard-only",
            ])
            .current_dir(root)
            .env("PATH", path_env)
            .env("TEST_PROP", value)
            .env("SSHBOSS_REQUIRE_USER_BUILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(expected), "{stderr}");
        assert!(stdout.contains("sha256 "));
        assert!(stdout.contains("fingerprint fixture-environment"));
        if expected != 0 {
            assert!(stderr.contains("refusing an invalid test environment"));
        }
    }
}

#[cfg(unix)]
#[test]
fn test_release_socket_verdicts_execute_against_device_fixtures() {
    use std::os::unix::fs::PermissionsExt;
    if !Path::new("/bin/sh").is_file() {
        return;
    }
    let cases = [
        ("user-no-socket", "0", false, false, false, 0),
        ("user-own-socket", "0", true, false, false, 1),
        ("user-own-and-foreign", "0", true, true, false, 1),
        ("debug-no-socket", "1", false, false, false, 0),
        ("debug-own-only", "1", true, false, false, 0),
        ("debug-confounded", "1", true, true, false, 0),
        ("debug-stale-row", "1", true, false, true, 1),
        ("unreadable-own-socket", "", true, false, false, 1),
        ("stale-row", "0", true, false, true, 1),
    ];
    for (name, prop, own, foreign, survives, expected) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("android-artifacts")).unwrap();
        std::fs::write(
            root.join("android-artifacts/sshboss-android-release.apk"),
            b"fixture",
        )
        .unwrap();
        let adb = root.join("adb");
        std::fs::write(
            &adb,
            "#!/bin/sh\ncase \"$*\" in\n  \"shell getprop ro.debuggable\") printf '%s' \"$TEST_PROP\";;\n  \"shell getprop ro.build.fingerprint\") echo fixture;;\n  \"shell pidof com.example.fixture\") echo 1234;;\n  \"shell cmd package list packages --user 0\") echo package:com.example.fixture;;\n  \"shell dumpsys package com.example.fixture\") echo ' dataDir=/data/user/0/com.example.fixture';;\n  \"shell run-as com.example.fixture pwd\") exit 1;;\n  \"shell am force-stop com.example.fixture\") touch stopped;;\n  \"shell cat /proc/net/unix\")\n    if [ \"$TEST_OWN\" = 1 ] && { [ ! -f stopped ] || [ \"$TEST_SURVIVES\" = 1 ]; }; then\n      echo '0: 00000002 00000000 00010000 0001 01 111 @webview_devtools_remote_1234'\n    fi\n    if [ \"$TEST_FOREIGN\" = 1 ]; then\n      echo '0: 00000002 00000000 00010000 0001 01 222 @webview_devtools_remote_5678'\n    fi;;\nesac\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_env = format!(
            "{}:{}",
            root.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
            .args([
                "android-release-launch-check",
                "--application-id",
                "com.example.fixture",
                "--skip-listener-check",
            ])
            .current_dir(root)
            .env("PATH", path_env)
            .env("TEST_PROP", prop)
            .env("TEST_OWN", if own { "1" } else { "0" })
            .env("TEST_FOREIGN", if foreign { "1" } else { "0" })
            .env("TEST_SURVIVES", if survives { "1" } else { "0" })
            .env("SSHBOSS_REQUIRE_USER_BUILD", "0")
            .env("SSHBOSS_RELEASE_SETTLE_SECS", "0")
            .env("SSHBOSS_RELEASE_POLL_SLEEP_MS", "0")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(expected), "{name}: {stdout}{stderr}");
        if own {
            assert!(root.join("stopped").exists(), "{name}");
        }
        if matches!(name, "debug-own-only" | "debug-confounded") {
            assert!(stdout.contains("reported rather than charged to this build"));
            assert!(stdout.contains("the user-build job decides that leg"));
        }
        if name == "debug-own-only" {
            assert!(stderr.contains("no other live process holds such a row right now"));
        }
        if name == "debug-confounded" {
            assert!(stderr.contains("other live process(es) on this device expose the same kind of"));
        }
        if matches!(
            name,
            "user-own-socket" | "user-own-and-foreign" | "unreadable-own-socket"
        ) {
            assert!(stderr.contains("refused: release-process WebView socket"));
            assert!(!format!("{stdout}{stderr}").contains("reported rather than charged"));
        }
        if name == "unreadable-own-socket" {
            assert!(stderr.contains("ro.debuggable is unreadable"));
        }
        if matches!(name, "stale-row" | "debug-stale-row") {
            assert!(stderr.contains("SURVIVED force-stopping"));
        }
    }
}

#[cfg(unix)]
#[test]
fn test_action_inputs_execute_as_independent_sh_commands() {
    use std::os::unix::fs::PermissionsExt;
    if !Path::new("/bin/sh").is_file() {
        return;
    }
    let workflow =
        sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/android-build.yml")).unwrap();
    let re = Regex::new(r"          script: \|\n((?:            .*\n|\n)*)").unwrap();
    let blocks: Vec<String> = re.captures_iter(&workflow).map(|c| c[1].to_string()).collect();
    assert_eq!(blocks.len(), 4);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cargo_stub = root.join("cargo");
    std::fs::write(&cargo_stub, "#!/bin/sh\nprintf \"%s\\n\" \"$*\" >> \"$COMMAND_LOG\"\n")
        .unwrap();
    std::fs::set_permissions(&cargo_stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let log = root.join("commands");
    let path_env = format!(
        "{}:{}",
        root.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    for block in blocks {
        for line in block.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let out = Command::new("/bin/sh")
                .args(["-c", line.trim()])
                .env("PATH", &path_env)
                .env("COMMAND_LOG", &log)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let logged: Vec<String> = sshboss_xtask::read_text_lf(&log)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        logged,
        vec![
            "xtask android-emulator-ci smoke",
            "xtask android-emulator-ci smoke-main",
            "xtask android-emulator-ci release",
            "xtask android-emulator-ci smoke-backup",
            "xtask android-emulator-ci user-release",
        ]
    );
}

#[cfg(unix)]
#[test]
fn test_signed_apk_envelope_preserves_bytes_and_rejects_corruption() {
    let workflow =
        sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/android-build.yml")).unwrap();
    let digest_command = workflow
        .split_once("      - name: Record signed APK digest for user-image handoff")
        .unwrap()
        .1
        .split_once("        run: ")
        .unwrap()
        .1
        .lines()
        .next()
        .unwrap();
    let report_raw = workflow
        .split_once("      - name: Report which artifact this run drives")
        .unwrap()
        .1
        .split_once("        run: |\n")
        .unwrap()
        .1
        .split_once("      - name:")
        .unwrap()
        .0;
    let report: String = report_raw
        .lines()
        .map(|l| if l.len() >= 10 { &l[10..] } else { "" })
        .collect::<Vec<_>>()
        .join("\n");

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let producer = root.join("producer");
    std::fs::create_dir_all(&producer).unwrap();
    let apk = producer.join("sshboss-android-release.apk");
    {
        let name = b"AndroidManifest.xml";
        let payload = b"fixture, not an installable APK";
        let mut crc: u32 = 0xffff_ffff;
        for &b in payload {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        crc = !crc;
        let len = payload.len() as u32;
        let nlen = name.len() as u16;
        let mut archive = Vec::new();
        archive.extend_from_slice(b"PK\x03\x04");
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&len.to_le_bytes());
        archive.extend_from_slice(&len.to_le_bytes());
        archive.extend_from_slice(&nlen.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(name);
        archive.extend_from_slice(payload);
        let cd_offset = archive.len() as u32;
        archive.extend_from_slice(b"PK\x01\x02");
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&len.to_le_bytes());
        archive.extend_from_slice(&len.to_le_bytes());
        archive.extend_from_slice(&nlen.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(&0u32.to_le_bytes());
        archive.extend_from_slice(name);
        let cd_size = (archive.len() as u32) - cd_offset;
        archive.extend_from_slice(b"PK\x05\x06");
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&1u16.to_le_bytes());
        archive.extend_from_slice(&1u16.to_le_bytes());
        archive.extend_from_slice(&cd_size.to_le_bytes());
        archive.extend_from_slice(&cd_offset.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        std::fs::write(&apk, archive).unwrap();
    }
    let original = std::fs::read(&apk).unwrap();
    let st = Command::new("bash")
        .args(["-ec", digest_command])
        .current_dir(&producer)
        .status()
        .unwrap();
    assert!(st.success());

    let consumer = root.join("consumer");
    let destination = consumer.join("android-artifacts");
    std::fs::create_dir_all(&destination).unwrap();
    for entry in std::fs::read_dir(&producer).unwrap() {
        let p = entry.unwrap().path();
        std::fs::copy(&p, destination.join(p.file_name().unwrap())).unwrap();
    }
    assert_eq!(std::fs::read(destination.join("sshboss-android-release.apk")).unwrap(), original);

    let ok = Command::new("bash")
        .args(["-ec", &report])
        .current_dir(&consumer)
        .output()
        .unwrap();
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("driving the signed job"));

    let mut corrupted = original.clone();
    corrupted.extend_from_slice(b"changed");
    std::fs::write(destination.join("sshboss-android-release.apk"), &corrupted).unwrap();
    let bad1 = Command::new("bash")
        .args(["-ec", &report])
        .current_dir(&consumer)
        .output()
        .unwrap();
    assert!(!bad1.status.success());

    std::fs::remove_file(destination.join("sshboss-android-release.apk.sha256")).unwrap();
    let bad2 = Command::new("bash")
        .args(["-ec", &report])
        .current_dir(&consumer)
        .output()
        .unwrap();
    assert!(!bad2.status.success());
}

// --- AndroidEmulatorConflictTests -------------------------------------------

#[test]
fn test_an_existing_granted_destination_is_a_pending_decision() {
    let harness = sshboss_xtask::read_text_lf(
        repo_root().join("crates/sshboss-xtask/src/android_emulator_cases/saf_cases.rs"),
    )
    .unwrap();
    let start = harness
        .find("pub fn verifyAndroidGrantedSafTransfers(")
        .unwrap();
    let end = start + harness[start..].find("\npub fn ").unwrap();
    let body = &harness[start..end];
    assert!(body.contains("pending_conflict_operation"));
    assert!(body.contains("pending\n        .get(\"conflicts\")") || body.contains("\"conflicts\""));
    assert!(!body.contains("conflict = error.status === 409"));
    assert!(body.contains("Pending SAF conflict published provider bytes"));
    assert!(body.contains("Existing SAF destination was not protected"));
}

#[test]
fn test_the_decision_it_sends_is_one_the_service_accepts() {
    let root = repo_root();
    let harness = sshboss_xtask::read_text_lf(
        root.join("crates/sshboss-xtask/src/android_emulator_cases/saf_cases.rs"),
    )
    .unwrap();
    let service = sshboss_xtask::shared_frontend::collect_service_sources(&root).unwrap();
    assert!(harness.contains("\"/api/transfer/conflict-decision\""));
    assert!(harness.contains("\"operation_id\": op_id"));
    assert!(harness.contains("\"decision\": \"cancel\""));
    assert!(service.contains("(\"POST\", \"/api/transfer/conflict-decision\")"));
    assert!(service.contains("ConflictDecisionRequest"));
    assert!(Regex::new(r#""overwrite" \| "skip" \| "rename" \| "cancel""#)
        .unwrap()
        .is_match(&service));
    assert!(service.contains("if decision == \"cancel\""));
}

#[test]
fn test_a_destination_that_exists_is_answered_202_not_409() {
    let service = sshboss_xtask::shared_frontend::collect_service_sources(&repo_root()).unwrap();
    assert!(service.contains("\"pending_conflict_operation\": op_id"));
    assert!(Regex::new(
        r#"ApiReply \{ status: 202, payload: json!\(\{"success": true, "pending_conflict_operation""#
    )
    .unwrap()
    .is_match(&service));
}

#[test]
fn test_each_attempt_starts_without_the_previous_grant() {
    let driver =
        sshboss_xtask::read_text_lf(repo_root().join("crates/sshboss-xtask/src/android_smoke.rs"))
            .unwrap();
    let fn_tail = &driver[driver.find("pub fn run_android_emulator_smoke").unwrap()..];
    let install = fn_tail
        .find("android-artifacts/sshboss-android-debug.apk")
        .unwrap();
    let uninstall = fn_tail[..install]
        .rfind("adb_status_ok(&[\"uninstall\", &application])")
        .unwrap();
    assert!(uninstall < install);
}

#[test]
fn test_the_retry_still_resets_the_app_between_the_two_passes() {
    let tmp = tempfile::tempdir().unwrap();
    let tauri_dir = tmp.path().join("crates/sshboss-tauri");
    std::fs::create_dir_all(&tauri_dir).unwrap();
    std::fs::write(
        tauri_dir.join("tauri.conf.json"),
        "{\"identifier\": \"com.example.fixture\"}\n",
    )
    .unwrap();
    let (_, commands, _) =
        build_emulator_ci_plan(tmp.path(), "smoke", &BTreeMap::new()).unwrap();
    assert_eq!(
        commands[1],
        vec!["adb", "shell", "pm", "clear", "com.example.fixture"]
    );
    let ci_src =
        sshboss_xtask::read_text_lf(repo_root().join("crates/sshboss-xtask/src/run_cargo_ci.rs"))
            .unwrap();
    assert!(ci_src.contains("for attempt in [1, 2]"));
    let driver =
        sshboss_xtask::read_text_lf(repo_root().join("crates/sshboss-xtask/src/android_smoke.rs"))
            .unwrap();
    assert!(driver.contains("\"uninstall\", &application"));
}

#[test]
fn test_no_python_files_or_pyatspi_remain_in_the_repository() {
    fn walk_ext(dir: &Path, exts: &[&str], found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if matches!(
                name,
                ".git" | "target" | "node_modules" | "dist" | ".cargo" | "__pycache__"
            ) {
                continue;
            }
            if path.is_dir() {
                walk_ext(&path, exts, found);
            } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                if exts.contains(&ext) {
                    found.push(path);
                }
            }
        }
    }

    let root = repo_root();
    let mut forbidden_files = Vec::new();
    walk_ext(&root, &["py", "psm1", "cs"], &mut forbidden_files);
    assert!(
        forbidden_files.is_empty(),
        "Python (.py), PowerShell module (.psm1), and C# (.cs) files must not remain in the repository: {forbidden_files:?}"
    );
    assert!(
        !root.join("tools").exists(),
        "tools/ must remain retired in favor of Rust xtask subcommands"
    );
    assert!(
        !root.join("automation").exists(),
        "automation/ must remain retired in favor of Rust automation CLI and client"
    );
    assert!(
        !root.join("ui/scripts").exists(),
        "ui/scripts must remain retired in favor of `cargo xtask ui-build` and `cargo xtask check-font-policy`"
    );

    let script_ext_re = Regex::new(r"\.(?:sh|ps1|py)\b").unwrap();
    let python_re = Regex::new(r"\bpython3?\b").unwrap();
    let pwsh_shell_re = Regex::new(r"(?m)^\s*shell:\s*(?:pwsh|powershell)\b").unwrap();
    for wf_entry in std::fs::read_dir(root.join(".github/workflows"))
        .unwrap()
        .flatten()
    {
        let wf_path = wf_entry.path();
        if wf_path.extension().and_then(|s| s.to_str()) != Some("yml") {
            continue;
        }
        let wf = sshboss_xtask::read_text_lf(&wf_path).unwrap();
        assert!(
            !python_re.is_match(&wf),
            "{} must not invoke inline python/python3",
            wf_path.display()
        );
        // These shared fixture scripts are used by Android, KDrive, RDP and Debian lanes;
        // other workflow scripts remain forbidden by this guard.
        let mut checked_wf = wf.clone();
        for script in [
            ".github/scripts/check-android-toolchain.sh",
            ".github/scripts/debian-portable-build.sh",
            ".github/scripts/kdrive/update-apt.sh",
            ".github/scripts/kdrive/install-server.sh",
            ".github/scripts/kdrive/install-desktop.sh",
            ".github/scripts/kdrive/provision.sh",
            ".github/scripts/rdp/provision.sh",
        ] {
            checked_wf = checked_wf.replace(script, "audited-fixture");
        }
        assert!(
            !script_ext_re.is_match(&checked_wf),
            "{} must not invoke unapproved .sh, .ps1, or .py scripts",
            wf_path.display()
        );
        assert!(
            !pwsh_shell_re.is_match(&wf),
            "{} must use bash + sshboss-xtask rather than shell: pwsh/powershell",
            wf_path.display()
        );
        assert!(
            !wf.contains("npm run tauri"),
            "{} must invoke Tauri CLI via `cargo xtask tauri` rather than `npm run tauri`",
            wf_path.display()
        );
    }

    let debian_wf =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    assert!(!debian_wf.contains("python3-pyatspi"));
    assert!(debian_wf.contains("desktop-vault-lifecycle-smoke"));
}


#[test]
fn kdrive_workflows_use_the_same_fixture_scripts() {
    let root = repo_root();
    for script in ["update-apt", "install-server", "install-desktop", "provision"] {
        let path = format!(".github/scripts/kdrive/{script}.sh");
        assert!(root.join(&path).is_file(), "missing {path}");
        for workflow in ["pull-request-checks.yml", "x2go-integration.yml"] {
            let text = std::fs::read_to_string(root.join(".github/workflows").join(workflow)).unwrap();
            assert!(text.contains(&format!("run: bash {path}")), "{workflow} must use {path}");
        }
    }
}

#[test]
fn artifact_version_matches_the_frontend_stamp() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
        .arg("artifact-version")
        .env("SOURCE_DATE_EPOCH", "1794768300")
        .output().expect("run artifact-version");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "26-11-15-09");
    assert_eq!(sshboss_xtask::ui_build::resolve_build_stamp(Some("1794768300")).unwrap(), "26-11-15-09");
}

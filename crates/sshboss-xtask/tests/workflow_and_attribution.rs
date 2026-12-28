use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use sshboss_xtask::repo_root;

const PULL_REQUEST_WORKFLOW: &str = "pull-request-checks.yml";
const RELEASE_WORKFLOW: &str = "release.yml";
const ANDROID_EMULATOR_WORKFLOW: &str = "android-emulator.yml";
// The Windows RDP lane is schedule-driven: a weekly fixture verification
// evaluated on master HEAD (plus manual dispatch). It never runs on pull
// requests, which is the property the trigger tests below exist to protect.
const WINDOWS_RDP_WORKFLOW: &str = "windows-rdp-integration.yml";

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
        if name == PULL_REQUEST_WORKFLOW || name == RELEASE_WORKFLOW || name == ANDROID_EMULATOR_WORKFLOW || name == WINDOWS_RDP_WORKFLOW {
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
        if name == PULL_REQUEST_WORKFLOW || name == RELEASE_WORKFLOW || name == ANDROID_EMULATOR_WORKFLOW {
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
fn windows_publication_requires_the_build_and_test_jobs() {
    let text = sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/windows-build.yml")).unwrap();
    let jobs = job_blocks(&text);
    let build = &jobs["build"];
    let tests = &jobs["tests"];
    let publish = &jobs["publish-portable"];
    assert!(!build.lines().any(|line| line.starts_with("    needs:")));
    assert!(!tests.lines().any(|line| line.starts_with("    needs:")));
    assert!(build.contains("cargo build --release -p sshboss-tauri --features native-shell"));
    assert!(build.contains("windows-container-gui-smoke"));
    // The vault smoke gets one announced retry (see the workflow): its
    // single-shot form is what run 51949921461 died on.
    assert!(build.contains(
        "::notice::retried after Smoke test native vault placement, permissions and unlock refused on attempt $attempt"
    ));
    assert!(build.contains("name: windows-portable-staging"));
    assert!(build.contains("npm --prefix ui test"));
    assert!(publish.contains("needs: [build, tests]"));
    assert!(publish.contains("name: windows-portable-staging"));
    assert!(publish.contains("path: target/release/${{ needs.build.outputs.archive-name }}"));
    assert!(publish.contains("archive: false"));
}

#[test]
fn windows_cache_reuse_avoids_duplicate_writers() {
    let root = repo_root();
    let windows = sshboss_xtask::read_text_lf(root.join(".github/workflows/windows-build.yml")).unwrap();
    let windows_jobs = job_blocks(&windows);
    let build = &windows_jobs["build"];
    let tests = &windows_jobs["tests"];
    assert!(build.contains("key: windows-portable-v2"));
    assert!(build.contains("cache-on-failure: true"));
    assert!(tests.contains("cache-on-failure: true"));
    assert!(tests.contains("cargo test --quiet --no-fail-fast --workspace"));

    let backup = sshboss_xtask::read_text_lf(root.join(".github/workflows/backup-portability.yml")).unwrap();
    let backup_jobs = job_blocks(&backup);
    let export = &backup_jobs["export"];
    assert!(export.contains("shared-key: workspace-tests"));
    assert!(export.contains("save-if: false"));
    assert!(!export.contains("shared-key: service-tests"));

    let pull_requests = sshboss_xtask::read_text_lf(root.join(".github/workflows/pull-request-checks.yml")).unwrap();
    let jobs = job_blocks(&pull_requests);
    for name in ["workspace", "windows-engine", "windows-gui"] {
        let block = &jobs[name];
        assert!(block.contains("shared-key: workspace-tests"), "{name} must use the shared cache");
        assert!(block.contains("save-if: false"), "{name} must not write a PR cache");
    }
    assert!(!jobs["windows-gui"].contains("key: pr-windows-gui"));
    let android = &jobs["android-target"];
    assert!(android.contains("key: pr-android-target"));
    assert!(android.contains("save-if: false"));
    assert!(!android.contains("cache-on-failure: true"));
}

#[test]
fn linux_host_build_jobs_install_the_alsa_development_package() {
    // sshboss-proto enables sshboss-platform's rdp-backends feature, which
    // pulls CPAL and alsa-sys; on Linux that build script probes pkg-config
    // for the ALSA headers. Every Linux job that compiles the proto, service
    // or GUI crates on the host must install libasound2-dev first. The pull
    // request lane did, so branches stayed green while every master run went
    // red in alsa-sys's build script; pin each job here so the next one
    // cannot repeat that split.
    let root = repo_root();
    for (workflow, jobs) in [
        (
            "debian-build.yml",
            &["test", "build", "debian-portable"][..],
        ),
        ("backup-portability.yml", &["export"][..]),
        ("xrdp-integration.yml", &["xrdp"][..]),
        ("pull-request-checks.yml", &["workspace"][..]),
        ("android-build.yml", &["check"][..]),
    ] {
        let text = sshboss_xtask::read_text_lf(root.join(".github/workflows").join(workflow))
            .unwrap();
        let blocks = job_blocks(&text);
        for job in jobs {
            let block = &blocks[*job];
            assert!(
                block.contains("libasound2-dev"),
                "{workflow}:{job} compiles Linux-host Rust without libasound2-dev, so alsa-sys fails its pkg-config probe"
            );
            assert!(
                block.contains("pkg-config"),
                "{workflow}:{job} does not install pkg-config beside libasound2-dev"
            );
        }
    }

    // The KDrive lane installs its packages through xtask rather than inline,
    // so its ALSA development package is pinned at the package list.
    let fixtures =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-xtask/src/live_fixtures.rs"))
            .unwrap();
    assert!(
        fixtures.contains("\"libasound2-dev\""),
        "the KDrive fixture install must carry libasound2-dev for the live_x2go test build"
    );
    assert!(fixtures.contains("\"pkg-config\""));

    // A local dpkg-buildpackage reads the same requirement from Build-Depends.
    let control = sshboss_xtask::read_text_lf(root.join("debian/control")).unwrap();
    assert!(
        control
            .lines()
            .any(|l| l.starts_with("Build-Depends:") && l.contains("libasound2-dev")),
        "debian/control Build-Depends must carry libasound2-dev"
    );
}

#[test]
fn debian_portable_job_installs_cmake_for_libopus() {
    // libopus_sys (via opus2, pulled in by the RDP audio backends) builds its
    // bundled Opus with CMake. Hosted Ubuntu runners preinstall cmake, so
    // every Ubuntu job passed while the bare debian:bookworm container job
    // failed with "is `cmake` not installed?" (run 51985718292). A clean
    // Debian dpkg-buildpackage needs the same declaration in Build-Depends.
    let root = repo_root();
    let debian =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    let portable = &job_blocks(&debian)["debian-portable"];
    assert!(
        portable.contains("cmake"),
        "debian-portable must install cmake for libopus_sys's build script"
    );
    let control = sshboss_xtask::read_text_lf(root.join("debian/control")).unwrap();
    assert!(
        control
            .lines()
            .any(|l| l.starts_with("Build-Depends:") && l.split(", ").any(|d| d == "cmake")),
        "debian/control Build-Depends must carry cmake"
    );
}

#[test]
fn xrdp_fixture_retries_focus_and_reports_its_logs() {
    // The live xrdp test timed out wholesale at run 51985718373: one shot at
    // focusing the fixture window, no retry, and a panic that said neither
    // whether a frame arrived nor what the fixture logged. The session now
    // retries the focus, the test names frame/ready separately with the
    // fixture logs attached, and the workflow repeats those logs as
    // annotations so the summary (not only the raw log) shows them.
    let root = repo_root();
    let fixtures =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-xtask/src/live_fixtures.rs"))
            .unwrap();
    assert!(
        fixtures.contains("focus.log"),
        "the RDP xsession must log its focus attempts for the failure report"
    );
    assert!(
        fixtures.contains("KillDisconnected=true"),
        "sesman must kill disconnected fixture sessions so each phase starts fresh"
    );
    assert!(
        fixtures.contains("rm -f /tmp/sshboss-live-rdp/ready"),
        "the RDP xsession must clear stale readiness at session start"
    );
    let test = sshboss_xtask::read_text_lf(
        root.join("crates/sshboss-proto/tests/live_rdp.rs"),
    )
    .unwrap();
    assert!(
        test.contains("fixture_diagnostics"),
        "live_rdp must attach fixture diagnostics to its timeouts"
    );
    assert!(
        test.contains("frame={saw_frame}, ready={ready}"),
        "live_rdp must report the frame and ready conditions separately"
    );
    let workflow =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/xrdp-integration.yml"))
            .unwrap();
    assert!(
        workflow.contains("::error title=xrdp fixture log"),
        "the xrdp failure step must emit fixture logs as annotations"
    );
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
            if !head.contains("name: cargo-resolution-")
                && !head.contains("name: debian-portable-staging")
                && !head.contains("name: debian-package-staging")
                && !head.contains("name: windows-portable-staging")
            {
                uploads.push(part);
            }
        }
        assert_eq!(uploads.len(), 2, "{filename}");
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
    assert!(portable.contains("run: cargo xtask run-cargo-ci cargo xtask debian-portable-build\n"));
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
fn test_android_workflow_does_not_repeat_the_master_linux_workspace_suite() {
    let android = sshboss_xtask::read_text_lf(
        repo_root().join(".github/workflows/android-build.yml"),
    )
    .unwrap();
    assert!(!job_blocks(&android).contains_key("host-tests"));

    let debian = sshboss_xtask::read_text_lf(
        repo_root().join(".github/workflows/debian-build.yml"),
    )
    .unwrap();
    let jobs = job_blocks(&debian);
    assert!(job_runs_on_master_push(&jobs["test"]));
    assert!(jobs["test"].contains("cargo test --quiet --no-fail-fast --workspace"));
    assert!(jobs["test"].contains("SSHBOSS_LIVE_SCP: \"1\""));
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
fn test_single_test_guards_have_exact_filters() {
    for path in workflow_files(&repo_root()) {
        let text = sshboss_xtask::read_text_lf(&path).unwrap();
        for (index, line) in text.lines().enumerate() {
            if line.contains("run-cargo-ci --require-one-test") {
                assert!(
                    line.contains("--exact"),
                    "{}:{} uses the single-test guard without an exact filter",
                    path.display(),
                    index + 1
                );
            }
        }
    }
}

#[test]
fn release_workflow_publishes_master_artifacts_for_a_tag() {
    let root = repo_root();
    let release =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/release.yml")).unwrap();
    assert!(release.contains("tags: [\"v*\"]"), "releases start from version tags");
    assert!(release.contains("workflow_dispatch:"), "a release can also be started by hand");
    assert!(
        release.contains("gh release create") && release.contains("--verify-tag"),
        "the release is created only for an existing tag"
    );
    for needle in [
        "await_run debian-build.yml",
        "await_run windows-build.yml",
        "--name debian-package-staging",
        "gh run download",
    ] {
        assert!(release.contains(needle), "release workflow is missing: {needle}");
    }
    // The binary package it attaches is staged by the Debian workflow's
    // smoke-tested package job, under the same artifact name.
    let debian =
        sshboss_xtask::read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    assert!(
        debian.contains("name: debian-package-staging")
            && debian.contains("cp ../sshboss_*_*.deb target/release/"),
        "the Debian workflow must stage the built .deb for releases"
    );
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

#[test]
fn test_android_ci_builds_arm64_without_emulator_jobs() {
    let root = repo_root();
    let workflow = sshboss_xtask::read_text_lf(root.join(".github/workflows/android-build.yml")).unwrap();
    assert!(workflow.contains("--target aarch64 --features native-shell"));
    assert!(!workflow.contains("x86_64-linux-android"));
    assert!(!workflow.contains("android-emulator-runner"));
    assert!(!workflow.contains("android-debug-emulator"));
    let pr = sshboss_xtask::read_text_lf(root.join(".github/workflows/pull-request-checks.yml")).unwrap();
    assert!(!pr.contains("  android-emulator:"));
    assert!(!pr.contains("android-emulator-runner"));
}

// --- AttributionTests -------------------------------------------------------

#[test]
fn test_android_workflow_publishes_only_verified_arm64_release() {
    let workflow = sshboss_xtask::read_text_lf(repo_root().join(".github/workflows/android-build.yml")).unwrap();
    assert!(workflow.contains("--target aarch64 --features native-shell"));
    assert!(workflow.contains("verify-android-apk --build-type release"));
    assert!(workflow.contains("id: release-apk"));
    assert!(!workflow.contains("android-debug-emulator"));
    assert!(!workflow.contains("user-image-artifact-id"));
    assert!(!workflow.contains("android-emulator-ci"));
    assert!(!workflow.contains("android-emulator-runner"));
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

// --- AndroidEmulatorConflictTests -------------------------------------------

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
    walk_ext(&root, &["py", "psm1", "cs", "sh"], &mut forbidden_files);
    assert!(
        forbidden_files.is_empty(),
        "Python (.py), PowerShell module (.psm1), C# (.cs), and shell script (.sh) files must not remain in the repository: {forbidden_files:?}"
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
        assert!(
            !script_ext_re.is_match(&wf),
            "{} must not invoke .sh, .ps1, or .py scripts",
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
fn live_fixture_lanes_build_xtask_before_using_it() {
    let root = repo_root();
    let kdrive = [
        "live-fixture-update-apt",
        "live-kdrive-install-server",
        "live-kdrive-install-desktop",
        "live-kdrive-provision",
    ];
    let rdp = ["live-fixture-update-apt", "live-rdp-provision"];
    for (workflow, job, subcommands) in [
        ("x2go-integration.yml", "kdrive", &kdrive[..]),
        ("xrdp-integration.yml", "xrdp", &rdp[..]),
    ] {
        let text =
            sshboss_xtask::read_text_lf(root.join(".github/workflows").join(workflow)).unwrap();
        let block = &job_blocks(&text)[job];
        let mut previous = block
            .find("run: cargo build -q --locked -p sshboss-xtask\n")
            .unwrap_or_else(|| panic!("{workflow}:{job} must build xtask in its own step"));
        for subcommand in subcommands {
            let position = block
                .find(&format!("run: ./target/debug/sshboss-xtask {subcommand}\n"))
                .unwrap_or_else(|| panic!("{workflow}:{job} must run {subcommand}"));
            assert!(previous < position, "{workflow}:{job} runs {subcommand} out of order");
            previous = position;
        }
    }
}

#[test]
fn artifact_version_matches_the_frontend_stamp() {
    let output = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"))
        .arg("artifact-version")
        .env("SOURCE_DATE_EPOCH", "1794768300")
        .output().expect("run artifact-version");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "26-11-15-09");
    assert_eq!(sshboss_xtask::ui_build::resolve_build_stamp(Some("1794768300")).unwrap(), "26-11-15-09");
}

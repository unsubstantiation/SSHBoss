use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::time::Instant;

use regex::Regex;
use serde_json::Value;
use sshboss_xtask::{read_text_lf, repo_root};

#[cfg(target_os = "linux")]
const PACKAGE: &str = "com.example.app";
#[cfg(target_os = "linux")]
const JOURNAL: &str = "config/.full-restore-journal";
#[cfg(target_os = "linux")]
const KEY: &str = "config/keys/0123456789abcdef0123456789abcdef.key.vault";

#[cfg(target_os = "linux")]
fn process_state(pid: u32) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rparen = stat.rfind(')').unwrap();
    stat[rparen + 2..]
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[cfg(target_os = "linux")]
struct WatcherFixture {
    _data_tmp: tempfile::TempDir,
    _bin_tmp: tempfile::TempDir,
    data: PathBuf,
    bindir: PathBuf,
    app: Child,
}

#[cfg(target_os = "linux")]
impl WatcherFixture {
    fn new() -> Self {
        let data_tmp = tempfile::tempdir().unwrap();
        let bin_tmp = tempfile::tempdir().unwrap();
        let data = data_tmp.path().to_path_buf();
        let bindir = bin_tmp.path().to_path_buf();
        let app = Command::new("sleep")
            .arg("120")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let fx = Self {
            _data_tmp: data_tmp,
            _bin_tmp: bin_tmp,
            data,
            bindir,
            app,
        };
        fx.stub_pidof("", None);
        fx
    }

    fn stub_pidof(&self, before_echo: &str, pid: Option<u32>) {
        let stub = self.bindir.join("pidof");
        let target = pid.unwrap_or_else(|| self.app.id());
        std::fs::write(&stub, format!("#!/bin/sh\n{before_echo}echo {target}\n")).unwrap();
        sshboss_platform::terminal::set_local_permissions(&stub, 0o755).unwrap();
    }

    fn stage(&self, relative: &str, contents: &[u8]) {
        let path = self.data.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, contents).unwrap();
    }

    fn stub_pidof_steps(&self, steps: &[(usize, String)]) {
        let counter = self.bindir.join("lookups");
        let mut lines = vec![
            "#!/bin/sh".to_string(),
            "n=0".to_string(),
            format!("[ -f \"{}\" ] && n=$(cat \"{}\")", counter.display(), counter.display()),
            "n=$((n + 1))".to_string(),
            format!("echo $n > \"{}\"", counter.display()),
        ];
        let mut sorted: BTreeMap<usize, &str> = BTreeMap::new();
        for (call, body) in steps {
            sorted.insert(*call, body.as_str());
        }
        for (call, body) in sorted {
            lines.push(format!("if [ \"$n\" = {call} ]; then"));
            lines.push(body.to_string());
            lines.push("fi".to_string());
        }
        lines.push(format!("echo {}", self.app.id()));
        let stub = self.bindir.join("pidof");
        std::fs::write(&stub, format!("{}\n", lines.join("\n"))).unwrap();
        sshboss_platform::terminal::set_local_permissions(&stub, 0o755).unwrap();
    }

    fn unused_pid(&self) -> u32 {
        let mut probe = Command::new("sleep").arg("0").spawn().unwrap();
        let mut pid = probe.id();
        let _ = probe.wait();
        while Path::new(&format!("/proc/{pid}")).exists() {
            pid += 1;
        }
        pid
    }

    fn watch(&self, seconds: u32) -> (i32, String, String, f64) {
        use std::io::Write as _;
        use std::process::Stdio;

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let started = Instant::now();
        let mut child = Command::new("sh")
            .args(["-s", "--", PACKAGE, &seconds.to_string()])
            .current_dir(&self.data)
            .env("PATH", format!("{}:{orig_path}", self.bindir.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(sshboss_xtask::android_smoke::PAUSE_DURING_RESTORE_SH.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            elapsed,
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for WatcherFixture {
    fn drop(&mut self) {
        let pid = self.app.id().to_string();
        let _ = Command::new("kill").args(["-CONT", &pid]).status();
        let _ = self.app.kill();
        let _ = self.app.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_pauses_the_app_once_the_journal_and_a_published_key_exist() {
    let fx = WatcherFixture::new();
    let key_parent = Path::new(KEY).parent().unwrap().display().to_string();
    fx.stub_pidof_steps(&[
        (
            1,
            "mkdir -p config; printf sealed > config/.full-restore-journal".to_string(),
        ),
        (
            2,
            format!("mkdir -p {key_parent}; printf sealed > {KEY}"),
        ),
    ]);
    let (rc, out, err, elapsed) = fx.watch(60);
    assert_eq!(rc, 0, "{out}{err}");
    assert!(out.contains("WATCHER_PAUSED"), "{out}");
    assert_eq!(process_state(fx.app.id()), "T");
    assert!(out.contains("frozen=yes"), "{out}");
    assert!(elapsed < 60.0, "the pause should not need the whole budget");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_journal_alone_is_not_an_interruption_window() {
    let fx = WatcherFixture::new();
    fx.stub_pidof_steps(&[(
        2,
        "mkdir -p config; printf sealed > config/.full-restore-journal".to_string(),
    )]);
    let (rc, out, _, _) = fx.watch(8);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_NO_KEY"), "{out}");
    assert!(!out.contains("WATCHER_PAUSED"), "{out}");
    assert_ne!(process_state(fx.app.id()), "T");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_restore_that_committed_unobserved_is_named_without_spending_the_budget() {
    let fx = WatcherFixture::new();
    let key_parent = Path::new(KEY).parent().unwrap().display().to_string();
    fx.stub_pidof_steps(&[(1, format!("mkdir -p {key_parent}; printf sealed > {KEY}"))]);
    let (rc, out, _, elapsed) = fx.watch(300);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_COMMITTED"), "{out}");
    assert!(out.contains("config/keys held 1 published keys"), "{out}");
    assert_ne!(process_state(fx.app.id()), "T");
    assert!(elapsed < 30.0, "a committed restore must not be polled for");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_commit_that_races_the_pause_is_not_reported_as_a_pause() {
    let fx = WatcherFixture::new();
    fx.stage(JOURNAL, b"sealed");
    let key_parent = Path::new(KEY).parent().unwrap().display().to_string();
    fx.stub_pidof_steps(&[(
        1,
        format!(
            "mkdir -p {key_parent}; printf sealed > {KEY}; rm -f config/.full-restore-journal"
        ),
    )]);
    let (rc, out, _, elapsed) = fx.watch(60);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_COMMITTED"), "{out}");
    assert!(!out.contains("WATCHER_PAUSED"), "{out}");
    assert_ne!(process_state(fx.app.id()), "T");
    assert!(elapsed < 30.0, "{out}");
}

#[test]
fn test_the_stop_precedes_the_look_that_decides() {
    let script = sshboss_xtask::android_smoke::PAUSE_DURING_RESTORE_SH;
    let loop_idx = script.find("while :; do").unwrap();
    let attempt = &script[loop_idx..];
    let stop = attempt.find("kill -STOP").unwrap();
    assert!(stop < attempt.find("journal_open && open=yes").unwrap());
    let baseline = script.find("keys_at_start=yes").unwrap();
    assert!(
        baseline < loop_idx,
        "the key baseline must be read before the first lookup"
    );
    assert!(
        !attempt.contains("keys_at_start=yes"),
        "the baseline must not be re-read from inside an attempt"
    );
    assert!(stop < attempt.find("key_published && published=yes").unwrap());
    assert_eq!(
        attempt.matches("kill -CONT $p").count(),
        1,
        "a declined pause must resume the application"
    );
    assert!(attempt.find("kill -CONT $p").unwrap() < attempt.find("exit 1").unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_transaction_that_finished_says_so_without_spending_the_budget() {
    let fx = WatcherFixture::new();
    fx.stage(JOURNAL, b"sealed");
    fx.stub_pidof_steps(&[(2, "rm -f config/.full-restore-journal".to_string())]);
    let (rc, out, _, elapsed) = fx.watch(300);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_CLOSED"), "{out}");
    assert!(elapsed < 30.0, "{out}");
    assert_ne!(process_state(fx.app.id()), "T");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_directory_that_already_held_a_key_is_named_as_stale() {
    let fx = WatcherFixture::new();
    fx.stage(KEY, b"sealed");
    let (rc, out, _, elapsed) = fx.watch(3);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_STALE"), "{out}");
    assert!(out.contains("already held a published key"), "{out}");
    assert!(!out.contains("WATCHER_NOTHING"), "{out}");
    assert!(elapsed < 30.0, "{out}");
    assert_ne!(process_state(fx.app.id()), "T");
}

#[cfg(target_os = "linux")]
#[test]
fn test_nothing_to_interrupt_is_reported_as_such() {
    let fx = WatcherFixture::new();
    let (rc, out, _, _) = fx.watch(2);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_NOTHING"), "{out}");
    assert!(out.contains("config/keys held 0 published keys"), "{out}");
    assert!(out.contains("sessions.ini present=no"), "{out}");
    assert!(out.contains(&format!("app pid {}", fx.app.id())), "{out}");
    assert_ne!(process_state(fx.app.id()), "T");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_shell_that_may_not_stop_the_app_says_so_instead_of_reporting_nothing() {
    let fx = WatcherFixture::new();
    let dead = fx.unused_pid();
    fx.stub_pidof("", Some(dead));
    let (rc, out, _, _) = fx.watch(2);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_UNSTOPPABLE"), "{out}");
    let re = Regex::new(r"refused (\d+) consecutive stop signals").unwrap();
    let count: u32 = re.captures(&out).expect(&out)[1].parse().unwrap();
    assert!(count >= 10, "{out}");
    assert!(!out.contains("WATCHER_NOTHING"), "{out}");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_refusal_that_ends_is_not_reported_as_a_shell_that_may_not_stop() {
    let fx = WatcherFixture::new();
    let stub = fx.bindir.join("pidof");
    std::fs::write(
        &stub,
        "#!/bin/sh\nsleep 0 &\nchild=$!\nwait \"$child\"\necho \"$child\"\n",
    )
    .unwrap();
    sshboss_platform::terminal::set_local_permissions(&stub, 0o755).unwrap();
    let (rc, out, _, _) = fx.watch(2);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("WATCHER_NOTHING"), "{out}");
    assert!(!out.contains("WATCHER_UNSTOPPABLE"), "{out}");
}

#[test]
fn test_the_wall_clock_budget_outlasts_the_app_restart_it_starts_before() {
    let watcher = sshboss_xtask::android_smoke::PAUSE_DURING_RESTORE_SH;
    let budget_re = Regex::new(r"budget=\$\{2:-(\d+)\}").unwrap();
    let budget: u32 = budget_re.captures(watcher).unwrap()[1].parse().unwrap();
    assert_eq!(
        budget,
        sshboss_xtask::android_smoke::WATCHER_DEFAULT_BUDGET_SECONDS
    );
    let waits = sshboss_xtask::android_smoke::RESTART_WAIT_SECONDS;
    let harness =
        read_text_lf(repo_root().join("crates/sshboss-xtask/src/android_smoke.rs")).unwrap();
    assert!(harness.contains("for _ in 0..RESTART_WAIT_SECONDS"));
    assert!(harness.contains("Duration::from_secs(1)"));
    assert!(
        budget >= waits * 3,
        "the watcher budget {budget} must outlast the app restart ({waits} * 3)"
    );
}

#[test]
fn test_the_harness_feeds_the_watcher_and_reports_its_reason() {
    let harness =
        read_text_lf(repo_root().join("crates/sshboss-xtask/src/android_smoke.rs")).unwrap();
    assert!(harness.contains("PAUSE_DURING_RESTORE_SH.as_bytes()"));
    assert!(harness.contains("\"run-as\""));
    assert!(harness.contains("\"sh\""));
    assert!(harness.contains("\"-s\""));
    assert!(harness.contains(
        "Did not pause an active {phase} after journal and key publication: {detail}"
    ));
    assert!(harness.contains("WATCHER_PAUSED"));
}

// --- Android on-device SAF suite tests (ported from test_android_saf_smoke.py) ---

const DEVICE_ROWS: &[&str] = &[
    "platform.android-saf-editing",
    "platform.android-saf-local-copy-move",
];

#[test]
fn test_the_suite_ships_both_a_driver_and_a_harness() {
    let root = repo_root();
    for rel in [
        "crates/sshboss-xtask/src/android_smoke.rs",
        "crates/sshboss-xtask/src/android_saf_harness.rs",
    ] {
        let path = root.join(rel);
        assert!(path.is_file(), "{rel}");
        assert!(
            read_text_lf(&path).unwrap().lines().count() > 20,
            "{rel} is too small to be the suite"
        );
    }
}

#[test]
fn test_every_route_the_harness_calls_exists_in_the_service() {
    let root = repo_root();
    let full = read_text_lf(root.join("crates/sshboss-xtask/src/android_saf_harness.rs")).unwrap();
    let text = full.split("#[cfg(test)]").next().unwrap();
    let service = read_text_lf(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
    let route_re = Regex::new(r#""(/api/[a-z0-9/?=&-]+)""#).unwrap();
    let routes: BTreeSet<String> = route_re
        .captures_iter(text)
        .map(|c| c[1].split('?').next().unwrap().to_string())
        .collect();
    assert!(!routes.is_empty(), "the harness calls no API route at all");
    for route in routes {
        assert!(
            service.contains(&format!("\"{route}\"")),
            "{route} is called by the SAF suite but is not a service route"
        );
    }
}

#[test]
fn test_the_suite_skips_instead_of_failing_without_a_grant() {
    let root = repo_root();
    let text = read_text_lf(root.join("crates/sshboss-xtask/src/android_saf_harness.rs")).unwrap();
    assert!(text.contains("SafSmokeOutcome::Skipped"));
    assert!(text.contains("no granted folder"));
    let driver = read_text_lf(root.join("crates/sshboss-xtask/src/android_smoke.rs")).unwrap();
    assert!(driver.contains("run_android_saf_smoke"));
    assert!(driver.to_ascii_lowercase().contains("granted"));
}

#[test]
fn test_every_write_it_makes_is_namespaced_by_the_run_id() {
    let full =
        read_text_lf(repo_root().join("crates/sshboss-xtask/src/android_saf_harness.rs")).unwrap();
    let text = full.split("#[cfg(test)]").next().unwrap();
    assert!(text.contains("sshboss-saf-"));

    let decl_re = Regex::new(r"let (\w+) = format!\(([^;]*)\);").unwrap();
    let mut derived: BTreeSet<String> = BTreeSet::new();
    for caps in decl_re.captures_iter(text) {
        let name = &caps[1];
        let expr = &caps[2];
        if expr.contains("run") && name != "run" {
            derived.insert(name.to_string());
        }
    }
    assert!(
        !derived.is_empty(),
        "no name in the harness is derived from the run id"
    );
    derived.insert("run".to_string());

    let attempt_re =
        Regex::new(r#"(?s)attempt_route\(\s*cdp,\s*"[A-Z]+",\s*"[^"]+",\s*[^,]+,\s*json!\(\{([^}]*)\}\)"#)
            .unwrap();
    let field_re =
        Regex::new(r#""(?:path|names?)"\s*:\s*(\[[^\]]*\]|&?[A-Za-z_]\w*)"#).unwrap();
    let mut writes = Vec::new();
    for caps in attempt_re.captures_iter(text) {
        for fcaps in field_re.captures_iter(&caps[1]) {
            let raw = fcaps[1].trim_matches(['[', ']']);
            for part in raw.split(',') {
                let p = part.trim().trim_start_matches('&');
                if !p.is_empty() {
                    writes.push(p.to_string());
                }
            }
        }
    }
    assert!(
        !writes.is_empty(),
        "the harness performs no write to a granted folder"
    );
    for val in writes {
        assert!(
            derived.contains(&val),
            "a write uses {val:?}, which is not derived from the run id"
        );
    }
    assert!(text.contains("\"names\": [&run]"));
}

#[test]
fn test_the_suite_addresses_a_content_uri_root() {
    let full =
        read_text_lf(repo_root().join("crates/sshboss-xtask/src/android_saf_harness.rs")).unwrap();
    let text = full.split("#[cfg(test)]").next().unwrap();
    assert!(text.contains("saf_tree"));
    assert!(text.contains("content://"));
}

#[test]
fn test_the_name_to_id_resolution_matches_what_each_provider_returns() {
    fn resolve<'a>(
        segments: &[&'a str],
        listing: &BTreeMap<&'a str, Vec<(&'a str, &'a str)>>,
    ) -> Result<&'a str, String> {
        let Some(tree_pos) = segments.iter().position(|&s| s == "tree") else {
            return Ok("tree-root");
        };
        if !segments.contains(&"document") {
            return Ok("tree-root");
        }
        let mut current = segments[tree_pos + 1];
        let mut i = tree_pos + 3;
        while i < segments.len() {
            let wanted = segments[i];
            let mut found = None;
            if let Some(entries) = listing.get(current) {
                for &(child_id, name) in entries {
                    if child_id == wanted {
                        found = Some(child_id);
                        break;
                    }
                    if name == wanted && found.is_none() {
                        found = Some(child_id);
                    }
                }
            }
            let Some(resolved) = found else {
                return Err(format!(
                    "expected {wanted:?} to resolve through its parent listing"
                ));
            };
            current = resolved;
            i += 1;
            if i < segments.len() {
                if segments[i] != "document" {
                    return Err(format!("expected 'document', got {:?}", segments[i]));
                }
                i += 1;
            }
        }
        Ok(current)
    }

    let shared = BTreeMap::from([(
        "primary:Download",
        vec![("primary:Download/report.pdf", "report.pdf")],
    )]);
    assert_eq!(
        resolve(
            &["tree", "primary:Download", "document", "report.pdf"],
            &shared
        )
        .unwrap(),
        "primary:Download/report.pdf"
    );

    let drive = BTreeMap::from([
        (
            "treeId",
            vec![("1a2B3c", "report.pdf"), ("9zY8x", "Photos")],
        ),
        ("9zY8x", vec![("4kL5m", "beach.jpg")]),
    ]);
    assert_eq!(
        resolve(&["tree", "treeId", "document", "report.pdf"], &drive).unwrap(),
        "1a2B3c"
    );
    assert_eq!(
        resolve(
            &["tree", "treeId", "document", "Photos", "document", "beach.jpg"],
            &drive
        )
        .unwrap(),
        "4kL5m"
    );
    assert_eq!(
        resolve(&["tree", "treeId", "document", "9zY8x"], &drive).unwrap(),
        "9zY8x"
    );
    assert!(resolve(&["tree", "treeId", "document", "4kL5m"], &drive).is_err());
    assert_eq!(
        resolve(
            &["tree", "treeId", "document", "9zY8x", "document", "4kL5m"],
            &drive
        )
        .unwrap(),
        "4kL5m"
    );

    let literal = BTreeMap::from([
        ("document", vec![("folder-id", "document")]),
        ("folder-id", vec![("file-id", "document")]),
    ]);
    assert_eq!(
        resolve(
            &["tree", "document", "document", "document", "document", "document"],
            &literal
        )
        .unwrap(),
        "file-id"
    );
}

#[test]
fn test_the_plugin_resolves_before_it_builds_a_document_uri() {
    let plugin = read_text_lf(
        repo_root().join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt"),
    )
    .unwrap();
    assert!(plugin.contains("buildChildDocumentsUriUsingTree"));

    let rust_host = read_text_lf(
        repo_root().join("crates/sshboss-platform/src/android_host.rs"),
    )
    .unwrap();
    let res_start = rust_host.find("pub fn resolve_saf_document_id(").unwrap();
    let res_end = rust_host.find("pub struct SafProviderAdapter").unwrap();
    let resolver = &rust_host[res_start..res_end];
    assert!(!resolver.contains("existsDirectly"));
    assert!(resolver.contains("provider.list_children(&tree_uri, &current)"));

    let impl_start = rust_host
        .find("impl<P: RawSafProvider> SafBridge for SafProviderAdapter<P>")
        .unwrap();
    let adapter = &rust_host[impl_start..];
    for method in [
        "fn list_tree(",
        "fn stat_uri(",
        "fn read_uri_bytes(",
        "fn read_uri_chunk(",
        "fn begin_write_uri(",
        "fn append_uri_chunk(",
        "fn write_uri_bytes(",
        "fn mkdir_uri(",
        "fn delete_uri(",
        "fn rename_uri(",
    ] {
        let start = adapter.find(method).unwrap_or_else(|| panic!("missing {method}"));
        let rest = &adapter[start + method.len()..];
        let end = rest.find("\n    fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("resolve_saf_document_id("),
            "{method} operates on a SAF URI without resolving through parent listings"
        );
    }
}

#[test]
fn test_the_rows_it_evidences_are_still_the_ones_missing_device_proof() {
    let raw = read_text_lf(repo_root().join("docs/upstream-parity.json")).unwrap();
    let ledger: Value = serde_json::from_str(&raw).unwrap();
    let mut rows: BTreeMap<String, &Value> = BTreeMap::new();
    for row in ledger["capabilities"].as_array().unwrap() {
        rows.insert(row["id"].as_str().unwrap().to_string(), row);
    }
    for &row_id in DEVICE_ROWS {
        let row = rows.get(row_id).unwrap_or_else(|| panic!("{row_id} is gone"));
        let gap = row.get("gap").and_then(Value::as_str).unwrap_or("");
        assert!(
            gap.contains("DocumentsProvider") || gap.contains("in-memory mock"),
            "{row_id} no longer has the provider gap this suite answers: {gap:?}"
        );
    }
}

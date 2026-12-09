use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde_json::{json, Value};
use sshboss_xtask::repo_root;
use sshboss_xtask::upstream_parity::{
    case_sources, check_capabilities, check_command_coverage, check_feature_rollups,
    check_verification, citable_crate_files, command_table, crate_of, matrix_report, plan_report,
    run_parity_cli_with_paths, survey, survey_by_file, upstream_commands,
};

fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel))
        .unwrap_or_else(|e| panic!("failed reading {rel}: {e}"))
}

fn load_inventory() -> Value {
    serde_json::from_str(&read_repo("docs/upstream-parity.json")).unwrap()
}

fn default_platforms() -> Value {
    json!({
        "linux": {
            "how": "make check",
            "date": "2026-10-14",
            "suites": {
                "unit": "the C++ checks",
                "manual": "by hand, with the commands"
            }
        },
        "bsd": {
            "how": "ctest",
            "date": "2026-10-14",
            "suites": {
                "unit": "the C++ checks"
            }
        }
    })
}

fn ledger_errors(entries: &[Value], platforms: Option<Value>, policy: &str) -> Vec<String> {
    let plats = platforms.unwrap_or_else(default_platforms);
    let mut errors = Vec::new();
    check_verification(
        &json!({ "verification": { "policy": policy, "platforms": plats } }),
        entries,
        &mut errors,
    );
    errors
}

fn tail_chars(s: &str, max_chars: usize) -> &str {
    let total = s.chars().count();
    if total <= max_chars {
        return s;
    }
    let skip = total - max_chars;
    let idx = s.char_indices().nth(skip).map(|(i, _)| i).unwrap_or(0);
    &s[idx..]
}

fn head_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

// --- InventoryTests ---------------------------------------------------------

#[test]
fn test_development_triage_covers_each_gap_once_without_promoting_it() {
    let inventory = load_inventory();
    let gap_ids: BTreeSet<String> = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["status"] != "verified")
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    let triage = read_repo("docs/feature-development-triage.md");
    let re = Regex::new(r"(?m)^\| \[`([^`]+)`\]").unwrap();
    let documented: Vec<String> = re.captures_iter(&triage).map(|c| c[1].to_string()).collect();
    let doc_set: BTreeSet<String> = documented.iter().cloned().collect();
    assert_eq!(doc_set, gap_ids);
    assert_eq!(documented.len(), gap_ids.len());
    let missing_count = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["status"] == "missing")
        .count();
    assert_eq!(missing_count, 3);
    for row in inventory["capabilities"].as_array().unwrap() {
        if row["status"] == "missing" {
            let needle = format!("`{}`", row["id"].as_str().unwrap());
            assert!(triage.contains(&needle));
            let line = triage.lines().find(|l| l.contains(&needle)).unwrap();
            assert!(line.contains("Out of scope"));
        }
    }
}

#[test]
fn test_audited_plan_distinguishes_existing_code_and_missing_evidence() {
    let inventory = load_inventory();
    let rows: BTreeMap<&str, &Value> = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["id"].as_str().unwrap(), r))
        .collect();
    let gss = rows["security.gssapi-and-tunnels"];
    assert_eq!(gss["status"], "partial");
    assert!(gss["notes"].as_str().unwrap().contains("SSPI"));
    assert!(gss["notes"].as_str().unwrap().contains("retired"));
    let gss_acc = gss["acceptance"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(gss_acc.contains("existing Windows SSPI provider"));
    assert!(!gss_acc.contains("GSSAPI-enabled libssh"));

    let desktop = rows["desktop.remote"];
    assert_eq!(desktop["status"], "partial");
    let desktop_acc = desktop["acceptance"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(desktop_acc.contains("existing experimental X2Go"));
    assert!(desktop["gap"]
        .as_str()
        .unwrap()
        .contains("no longer advertises an unimplemented embedded RDP fallback"));

    let drop = rows["gui.native-path-drop"];
    assert!(drop["source"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str() == Some("crates/sshboss-xtask/src/android_project.rs")));
    let drop_acc = drop["acceptance"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(drop_acc.contains("existing generated Android"));
    assert!(read_repo("crates/sshboss-xtask/src/android_project.rs")
        .contains("android.intent.action.SEND_MULTIPLE"));
}

#[test]
fn test_literal_and_constant_registrations() {
    let script = r#"FCommands->Register(L"get", x); FCommands->Register(EXIT_COMMAND, x);"#;
    let header = r#"#define EXIT_COMMAND L"exit""#;
    let expected: BTreeSet<String> = ["get", "exit"].into_iter().map(String::from).collect();
    assert_eq!(upstream_commands(script, header).unwrap(), expected);
}

#[test]
fn test_fail_if_source_not_recognized() {
    assert!(upstream_commands("not a script source file", "").is_err());
    assert!(upstream_commands("FCommands->Register(NEW_COMMAND, x);", "").is_err());
}

#[test]
fn test_full_gate_fails_for_current_gaps() {
    let root = repo_root();
    let (code, _, stderr) = run_parity_cli_with_paths(
        &root,
        &["--require-full".to_string()],
        &root.join("docs/linux-feature-inventory.md"),
        &root.join("docs/remaining-parity-plan.md"),
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("Full parity gate failed"));
}

#[test]
fn test_command_drift_detection() {
    let root = repo_root();
    let inventory = load_inventory();
    let names: Vec<String> = inventory["commands"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let script: String = names
        .iter()
        .map(|n| format!("FCommands->Register(L\"{n}\", x);"))
        .collect::<Vec<_>>()
        .join("\n");
    let tmp = tempfile::tempdir().unwrap();
    let sp = tmp.path().join("Script.cpp");
    let hp = tmp.path().join("Script.h");
    std::fs::write(&hp, "").unwrap();
    let args = vec![
        "--upstream-script".to_string(),
        sp.to_string_lossy().into_owned(),
        "--upstream-header".to_string(),
        hp.to_string_lossy().into_owned(),
    ];
    let inv_md = root.join("docs/linux-feature-inventory.md");
    let plan_md = root.join("docs/remaining-parity-plan.md");

    std::fs::write(&sp, &script).unwrap();
    let (code, _, stderr) = run_parity_cli_with_paths(&root, &args, &inv_md, &plan_md);
    assert_eq!(code, 0, "{stderr}");

    std::fs::write(&sp, format!("{script}\nFCommands->Register(L\"newcommand\", x);")).unwrap();
    let (code, _, stderr) = run_parity_cli_with_paths(&root, &args, &inv_md, &plan_md);
    assert_eq!(code, 1);
    assert!(stderr.contains("Untracked upstream command: newcommand"));

    std::fs::write(&sp, script.replace("FCommands->Register(L\"get\", x);", "")).unwrap();
    let (code, _, stderr) = run_parity_cli_with_paths(&root, &args, &inv_md, &plan_md);
    assert_eq!(code, 1);
    assert!(stderr.contains("Command no longer registered upstream: get"));
}

#[test]
fn test_requires_both_files() {
    let root = repo_root();
    let (code, _, stderr) = run_parity_cli_with_paths(
        &root,
        &["--upstream-script".to_string(), "unused.cpp".to_string()],
        &root.join("docs/linux-feature-inventory.md"),
        &root.join("docs/remaining-parity-plan.md"),
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("Supply both"));
}

#[test]
fn test_verified_needs_evidence_from_every_platform() {
    let mut entry = json!({ "name": "get", "status": "verified", "notes": "works" });
    assert!(ledger_errors(&[entry.clone()], None, "cite evidence")
        .iter()
        .any(|e| e.contains("cites no evidence")));
    entry["verified_on"] = json!({ "linux": ["unit"] });
    assert!(ledger_errors(&[entry.clone()], None, "cite evidence")
        .iter()
        .any(|e| e.contains("without evidence from: bsd")));
    entry["verified_on"]["bsd"] = json!(["unit"]);
    assert!(ledger_errors(&[entry], None, "cite evidence").is_empty());
}

#[test]
fn test_cited_suites_have_to_exist() {
    let mut entry = json!({
        "name": "put",
        "status": "partial",
        "notes": "works",
        "verified_on": { "linux": ["unit"], "bsd": ["manual"] }
    });
    assert!(ledger_errors(&[entry.clone()], None, "cite evidence")
        .iter()
        .any(|e| e.contains("'bsd' has no suite 'manual'")));
    entry["verified_on"] = json!({ "linux": ["unit"], "bsd": [] });
    assert!(ledger_errors(&[entry.clone()], None, "cite evidence")
        .iter()
        .any(|e| e.contains("names no suite")));
    entry["verified_on"] = json!({ "linux": ["unit"], "beos": ["unit"] });
    assert!(ledger_errors(&[entry], None, "cite evidence")
        .iter()
        .any(|e| e.contains("unknown platform")));
}

#[test]
fn test_an_evidence_ledger_has_to_be_readable() {
    let errs = ledger_errors(
        &[],
        Some(json!({ "linux": { "how": "", "date": "14/10/2026", "suites": {} } })),
        "cite evidence",
    );
    assert!(errs.iter().any(|e| e.contains("'linux' has no 'how'")));
    assert!(errs.iter().any(|e| e.contains("is not YYYY-MM-DD")));
    assert!(errs.iter().any(|e| e.contains("lists no test suites")));

    let errs2 = ledger_errors(
        &[],
        Some(json!({ "linux": { "how": "make check", "date": "2026-10-14", "suites": { "unit": "" } } })),
        "cite evidence",
    );
    assert!(errs2.iter().any(|e| e.contains("is not described")));

    assert!(ledger_errors(&[], None, "")
        .iter()
        .any(|e| e.contains("'verification.policy' is empty")));

    let mut no_block_errs = Vec::new();
    check_verification(
        &json!({}),
        &[json!({ "name": "get", "status": "verified", "notes": "works" })],
        &mut no_block_errs,
    );
    assert!(no_block_errs
        .iter()
        .any(|e| e.contains("no 'verification' block")));
}

#[test]
fn test_verified_cannot_cite_a_suite_that_does_not_run_there() {
    let platforms = json!({
        "linux": {
            "how": "make check",
            "date": "2026-10-14",
            "suites": { "unit": "the C++ checks" },
            "not_runnable": { "unit": "no build target" }
        },
        "bsd": {
            "how": "ctest",
            "date": "2026-10-14",
            "suites": { "unit": "the C++ checks" }
        }
    });
    let verified = json!({
        "name": "get",
        "status": "verified",
        "notes": "works",
        "verified_on": { "linux": ["unit"], "bsd": ["unit"] }
    });
    let errs = ledger_errors(&[verified.clone()], Some(platforms.clone()), "cite evidence");
    assert!(errs
        .iter()
        .any(|e| e.contains("'linux' suite 'unit'") && e.contains("does not run")));
    let mut partial = verified;
    partial["status"] = json!("partial");
    assert!(ledger_errors(&[partial], Some(platforms), "cite evidence").is_empty());
}

#[test]
fn test_not_runnable_flags_have_to_point_at_listed_suites() {
    let errs = ledger_errors(
        &[],
        Some(json!({
            "linux": {
                "how": "make check",
                "date": "2026-10-14",
                "suites": { "unit": "the C++ checks" },
                "not_runnable": { "ghost": "no such suite", "unit": "" }
            }
        })),
        "cite evidence",
    );
    assert!(errs.iter().any(|e| e.contains("flags an unlisted suite")));
    assert!(errs.iter().any(|e| e.contains("without a reason")));
}

#[test]
fn test_every_platform_citation_names_a_checked_suite() {
    let root = repo_root();
    let base = json!({
        "id": "sftp.example",
        "area": "SFTP",
        "status": "verified",
        "notes": "A narrowly checked behavior",
        "source": ["crates/sshboss-proto/src/sftp.rs"],
        "checks": { "engine-sftp": ["test_chmod_symbolic_mode_recurses_over_directories_and_files"] },
        "verified_on": { "linux": ["engine-sftp"] }
    });
    let mut errs = Vec::new();
    check_capabilities(
        &json!({ "features": [{ "name": "SFTP" }], "capabilities": [base.clone()] }),
        &mut errs,
        &root,
    );
    assert!(errs.is_empty(), "{errs:?}");

    let mut row = base.clone();
    row["verified_on"] = json!({
        "linux": ["engine-sftp"],
        "windows": ["engine-sftp", "engine-script"]
    });
    errs.clear();
    check_capabilities(
        &json!({ "features": [{ "name": "SFTP" }], "capabilities": [row] }),
        &mut errs,
        &root,
    );
    assert!(errs
        .iter()
        .any(|e| e.contains("verified_on.windows names suites without named cases")));

    let mut row2 = base;
    row2["checks"] = json!({
        "engine-sftp": ["test_chmod_symbolic_mode_recurses_over_directories_and_files"],
        "engine-script": ["test_script_parameters"]
    });
    row2["verified_on"] = json!({
        "linux": ["engine-sftp", "engine-script"],
        "windows": ["engine-sftp"]
    });
    errs.clear();
    check_capabilities(
        &json!({ "features": [{ "name": "SFTP" }], "capabilities": [row2.clone()] }),
        &mut errs,
        &root,
    );
    assert!(errs.is_empty(), "{errs:?}");

    row2["verified_on"] = json!({ "linux": ["engine-sftp"], "windows": ["engine-sftp"] });
    errs.clear();
    check_capabilities(
        &json!({ "features": [{ "name": "SFTP" }], "capabilities": [row2] }),
        &mut errs,
        &root,
    );
    assert!(errs.iter().any(|e| e.contains("cited by no platform")));
}

#[test]
fn test_capability_matrix_cannot_lose_areas_or_invent_evidence() {
    let root = repo_root();
    let valid = json!({
        "id": "sftp.example",
        "area": "SFTP",
        "status": "verified",
        "notes": "A narrowly checked behavior",
        "source": ["crates/sshboss-proto/src/sftp.rs"],
        "checks": { "engine-sftp": ["test_chmod_symbolic_mode_recurses_over_directories_and_files"] },
        "verified_on": { "linux": ["engine-sftp"] }
    });
    let mut errs = Vec::new();
    let caps = check_capabilities(
        &json!({ "features": [{ "name": "SFTP" }], "capabilities": [valid.clone()] }),
        &mut errs,
        &root,
    );
    assert_eq!(caps, vec![valid.clone()]);
    assert!(errs.is_empty());

    let cases = [
        (json!({ "id": "oops" }), "Invalid capability id"),
        (json!({ "area": "made-up" }), "unknown feature area"),
        (
            json!({ "source": ["../../etc/passwd"] }),
            "implementation source does not exist",
        ),
        (
            json!({ "checks": { "engine-sftp": ["test_a_made_up_test"] } }),
            "has no test case",
        ),
        (
            json!({ "checks": { "engine-script": ["test_script_parameters"] } }),
            "names suites without named cases",
        ),
        (json!({ "checks": {} }), "verified without a test case"),
        (
            json!({ "status": "partial", "checks": {}, "verified_on": {} }),
            "needs a concrete gap",
        ),
        (
            json!({ "status": "missing", "gap": "implement this" }),
            "missing yet names an implementation",
        ),
    ];
    for (patch, expected) in cases {
        let mut row = valid.clone();
        for (k, v) in patch.as_object().unwrap() {
            row[k] = v.clone();
        }
        errs.clear();
        check_capabilities(
            &json!({ "features": [{ "name": "SFTP" }], "capabilities": [row] }),
            &mut errs,
            &root,
        );
        let joined = errs.join(" | ");
        assert!(joined.contains(expected), "expected {expected:?} in {joined:?}");
    }

    errs.clear();
    check_capabilities(
        &json!({
            "features": [{ "name": "SFTP" }, { "name": "SCP" }],
            "capabilities": [valid.clone(), valid]
        }),
        &mut errs,
        &root,
    );
    assert!(errs.iter().any(|e| e.contains("Duplicate capability id")));
    assert!(errs
        .iter()
        .any(|e| e.contains("Feature area has no capability rows: SCP")));

    errs.clear();
    check_capabilities(&json!({ "features": [{ "name": "SFTP" }] }), &mut errs, &root);
    assert!(errs
        .iter()
        .any(|e| e == "Inventory has no capability matrix"));
}

#[test]
fn test_pinned_gaps_cannot_be_deleted_to_fake_full_parity() {
    let root = repo_root();
    let inventory = load_inventory();
    for cap in ["dav.locks", "gui.local-to-local", "sessions.workspaces"] {
        let mut candidate = inventory.clone();
        candidate["capabilities"]
            .as_array_mut()
            .unwrap()
            .retain(|r| r["id"].as_str() != Some(cap));
        let mut errs = Vec::new();
        check_capabilities(&candidate, &mut errs, &root);
        assert!(errs.contains(&format!(
            "Pinned upstream gap was dropped from the inventory: {cap}"
        )));
    }
}

#[test]
fn test_baseline_review_is_recorded_with_evidence() {
    let inventory = load_inventory();
    let upstream = &inventory["upstream"];
    assert_eq!(upstream["commit"], upstream["latest_command_review"]["commit"]);
    let review = &upstream["behavioral_drift_review"];
    assert!(review["compared_commits"].as_u64().unwrap() > 0);
    let changes = review["relevant_changes"].as_array().unwrap();
    assert!(!changes.is_empty());
    let mut evidence = BTreeSet::new();
    for row in inventory["capabilities"].as_array().unwrap() {
        if let Some(checks) = row.get("checks").and_then(Value::as_object) {
            for (suite, cases) in checks {
                for case in cases.as_array().unwrap() {
                    evidence.insert(format!("{suite}: {}", case.as_str().unwrap()));
                }
            }
        }
    }
    let sha_re = Regex::new(r"^[0-9a-f]{40}$").unwrap();
    for change in changes {
        assert!(sha_re.is_match(change["commit"].as_str().unwrap()));
        let ev_arr = change["evidence"].as_array().unwrap();
        assert!(!ev_arr.is_empty());
        assert!(!change["sshboss"].as_str().unwrap().is_empty());
        for item in ev_arr {
            assert!(evidence.contains(item.as_str().unwrap()));
        }
    }
}

#[test]
fn test_pinned_gap_guard_survives_a_baseline_update() {
    let root = repo_root();
    let mut candidate = load_inventory();
    candidate["upstream"]["commit"] = json!("f".repeat(40));
    candidate["capabilities"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["id"].as_str() != Some("dav.locks"));
    let mut errs = Vec::new();
    check_capabilities(&candidate, &mut errs, &root);
    assert!(errs.contains(&"Pinned upstream gap was dropped from the inventory: dav.locks".into()));
}

#[test]
fn test_every_dispatcher_name_is_in_exactly_one_group() {
    let inventory = load_inventory();
    let dispatched = command_table(&read_repo("crates/sshboss-engine/src/script.rs"));
    let mut errs = Vec::new();
    check_command_coverage(&inventory, &dispatched, &mut errs);
    assert!(errs.is_empty(), "{errs:?}");

    {
        let mut c = inventory.clone();
        c["sshboss_additions"][0]["commands"]
            .as_array_mut()
            .unwrap()
            .push(json!("open"));
        errs.clear();
        check_command_coverage(&c, &dispatched, &mut errs);
        assert!(errs.join(" | ").contains("multiple ledger groups"));
    }
    {
        let mut c = inventory.clone();
        c["sshboss_additions"][0]["commands"]
            .as_array_mut()
            .unwrap()
            .push(json!("imaginary"));
        errs.clear();
        check_command_coverage(&c, &dispatched, &mut errs);
        assert!(errs.join(" | ").contains("no dispatcher"));
    }
    {
        let mut c = inventory.clone();
        c["sshboss_additions"].as_array_mut().unwrap().pop();
        errs.clear();
        check_command_coverage(&c, &dispatched, &mut errs);
        assert!(errs.join(" | ").contains("absent from inventory"));
    }
    {
        let mut c = inventory;
        c["sshboss_additions"][0]
            .as_object_mut()
            .unwrap()
            .remove("commands");
        errs.clear();
        check_command_coverage(&c, &dispatched, &mut errs);
        assert!(errs.join(" | ").contains("explicit command names"));
    }
}

#[test]
fn test_area_status_cannot_hide_known_gaps() {
    let mut inventory = load_inventory();
    let mut errs = Vec::new();
    check_feature_rollups(&inventory, &mut errs);
    assert!(errs.is_empty(), "{errs:?}");
    for f in inventory["features"].as_array_mut().unwrap() {
        if f["name"] == "Security/authentication" {
            f["status"] = json!("verified");
        }
    }
    check_feature_rollups(&inventory, &mut errs);
    assert!(errs.join(" | ").contains("verified area has tracked gaps"));
}

#[test]
fn test_every_gap_has_acceptance_criteria_and_appears_in_plan() {
    let root = repo_root();
    let inventory = load_inventory();
    let plan = plan_report(&inventory, &root);
    assert_eq!(read_repo("docs/remaining-parity-plan.md"), plan);
    for row in inventory["capabilities"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let heading = format!("## {id}\n");
        if row["status"] == "verified" {
            assert!(!plan.contains(&heading));
        } else {
            assert!(plan.contains(&heading));
            assert!(!row["acceptance"].as_array().unwrap().is_empty());
            for bad in [Value::Null, json!([]), json!([" "])] {
                let mut candidate = inventory.clone();
                for r in candidate["capabilities"].as_array_mut().unwrap() {
                    if r["id"].as_str() == Some(id) {
                        r["acceptance"] = bad.clone();
                    }
                }
                let mut errs = Vec::new();
                check_capabilities(&candidate, &mut errs, &root);
                assert!(errs.join(" | ").contains("needs acceptance criteria"));
            }
        }
    }
}

#[test]
fn test_complete_report_contains_all_ledger_sections_and_source_links() {
    let root = repo_root();
    let inventory = load_inventory();
    let report = matrix_report(&inventory, &root);
    for name in inventory["commands"].as_object().unwrap().keys() {
        assert!(report.contains(&format!("| `{name}` |")));
    }
    for addition in inventory["sshboss_additions"].as_array().unwrap() {
        assert!(report.contains(addition["name"].as_str().unwrap()));
    }
    for row in inventory["capabilities"].as_array().unwrap() {
        assert!(report.contains(&format!("| `{}` |", row["id"].as_str().unwrap())));
        if let Some(srcs) = row.get("source").and_then(Value::as_array) {
            for p in srcs {
                assert!(report.contains(&format!("(../{})", p.as_str().unwrap())));
            }
        }
    }
    assert!(report.contains("sftp_live_cases.rs#L"));
    assert!(report.contains("cross_language_sessions.rs#L"));
    assert!(report.contains("Evidence suite registry"));
}

#[test]
fn test_gap_plan_drift_fails_the_default_check() {
    let root = repo_root();
    let tmp = tempfile::tempdir().unwrap();
    let stale = tmp.path().join("plan.md");
    std::fs::write(&stale, "stale plan").unwrap();
    let (code, _, stderr) = run_parity_cli_with_paths(
        &root,
        &[],
        &root.join("docs/linux-feature-inventory.md"),
        &stale,
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("out of date"));
}

#[test]
fn test_verified_rows_cite_only_suites_that_run_where_they_are_cited() {
    let inventory = load_inventory();
    let platforms = inventory["verification"]["platforms"].as_object().unwrap();
    let mut entries: Vec<&Value> = inventory["commands"]
        .as_object()
        .unwrap()
        .values()
        .collect();
    entries.extend(inventory["features"].as_array().unwrap());
    entries.extend(inventory["sshboss_additions"].as_array().unwrap());
    entries.extend(inventory["capabilities"].as_array().unwrap());
    for entry in entries {
        if entry["status"] != "verified" {
            continue;
        }
        let label = entry
            .get("name")
            .or_else(|| entry.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        for (plat, cited) in entry["verified_on"].as_object().unwrap() {
            let flagged = platforms[plat]
                .get("not_runnable")
                .and_then(Value::as_object);
            for s in cited.as_array().unwrap() {
                let s_str = s.as_str().unwrap();
                assert!(
                    !flagged.is_some_and(|m| m.contains_key(s_str)),
                    "{label}: verified on {plat} via {s_str}, which does not run there"
                );
            }
        }
        if let Some(checks) = entry.get("checks").and_then(Value::as_object) {
            let checked: BTreeSet<&str> = checks.keys().map(String::as_str).collect();
            for (plat, cited) in entry["verified_on"].as_object().unwrap() {
                let cited_set: BTreeSet<&str> = cited
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                assert!(cited_set.is_subset(&checked), "{label}: {plat}");
            }
        }
    }
}

#[test]
fn test_a_cited_case_must_be_a_test_and_not_merely_a_function() {
    let source = "#[cfg(target_os = \"linux\")]\n#[tokio::test]\nasync fn real_case() { }\n\nasync fn helper_taking_arguments(svc: &u8, id: u64) { }\n";
    let cited = |name: &str| {
        let re = Regex::new(&format!(
            r"#\[(?:tokio::)?test[^\]]*\](?:\s*(?://[^\n]*|#\[[^\]]*\]))*\s*(?:async\s+)?fn\s+{}\s*\(",
            regex::escape(name)
        ))
        .unwrap();
        re.is_match(source)
    };
    assert!(cited("real_case"));
    assert!(!cited("helper_taking_arguments"));
}

#[test]
fn test_the_suite_registry_marks_what_does_not_run() {
    let root = repo_root();
    let inventory = load_inventory();
    let report = matrix_report(&inventory, &root);
    let platforms = inventory["verification"]["platforms"].as_object().unwrap();
    let flagged: usize = platforms
        .values()
        .map(|r| {
            r.get("not_runnable")
                .and_then(Value::as_object)
                .map_or(0, |m| m.len())
        })
        .sum();
    assert!(flagged > 0);
    assert_eq!(report.matches("Not runnable on").count(), flagged);
    let sources = case_sources();
    for suite in [
        "unit",
        "script",
        "live-sftp",
        "live-scp",
        "live-s3",
        "live-dav",
        "live-curl",
        "live-tunnel",
    ] {
        assert!(!sources.contains_key(suite));
        for (plat, record) in platforms {
            assert!(
                !record["suites"].as_object().unwrap().contains_key(suite),
                "{suite} still registered on {plat}"
            );
            assert!(
                !record
                    .get("not_runnable")
                    .and_then(Value::as_object)
                    .is_some_and(|m| m.contains_key(suite)),
                "{suite} still flagged on {plat}"
            );
        }
    }
}

#[test]
fn test_no_registered_suite_runs_nowhere() {
    let root = repo_root();
    let inventory = load_inventory();
    let platforms = inventory["verification"]["platforms"].as_object().unwrap();
    let mut registered = BTreeSet::new();
    for rec in platforms.values() {
        for k in rec["suites"].as_object().unwrap().keys() {
            registered.insert(k.clone());
        }
    }
    let dead: Vec<String> = registered
        .into_iter()
        .filter(|suite| {
            platforms.values().all(|rec| {
                !rec["suites"].as_object().unwrap().contains_key(suite)
                    || rec
                        .get("not_runnable")
                        .and_then(Value::as_object)
                        .is_some_and(|m| m.contains_key(suite))
            })
        })
        .collect();
    assert!(dead.is_empty(), "{dead:?}");
    for rel in [
        "source/linux/tests/UnitTest.cpp",
        "source/linux/tests/ScriptTest.py",
        "source/linux/tests/LiveSftpTest.py",
        "source/linux/tests/LiveScpTest.py",
        "source/linux/tests/LiveDavTest.py",
        "source/linux/tests/LiveS3Test.py",
        "source/linux/tests/LiveCurlTest.py",
        "source/linux/tests/LiveTunnelTest.py",
        "source/linux/tests/TestDavServer.py",
        "source/linux/tests/TestS3Server.py",
        "source/linux/tests/TestFtpServer.py",
        "source/linux/tests/TestSftpServer.py",
        "source/linux/tests/TestProxyServer.py",
    ] {
        assert!(!root.join(rel).exists(), "{rel} should be retired");
    }
}

#[test]
fn test_the_kerberos_citation_points_at_a_step_the_job_really_runs() {
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "security.gssapi-and-tunnels")
        .unwrap();
    assert_eq!(
        row["checks"]["engine-kerberos"],
        json!([
            "live_kerberos_authentication_and_delegation",
            "live_kerberos_expired_ticket_and_cross_realm_trust"
        ])
    );
    assert!(row["verified_on"]["linux"]
        .as_array()
        .unwrap()
        .contains(&json!("engine-kerberos")));
    let platforms = &inventory["verification"]["platforms"];
    for plat in ["windows", "android"] {
        assert!(!row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-kerberos")));
        assert!(platforms[plat]["not_runnable"]
            .as_object()
            .unwrap()
            .contains_key("engine-kerberos"));
    }
    assert!(platforms["linux"]["how"]
        .as_str()
        .unwrap()
        .contains("live_kerberos_ci.sh"));
    assert!(read_repo(".github/workflows/debian-build.yml").contains("tools/live_kerberos_ci.sh"));
    let script = read_repo("tools/live_kerberos_ci.sh");
    assert!(script.contains("--ignored"));
    assert!(script.contains("--test live_kerberos"));
}

#[test]
fn test_the_server_monitor_row_separates_the_fixture_from_the_server() {
    let inventory = load_inventory();
    let monitor = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "gui.server-monitor")
        .unwrap();
    assert_eq!(monitor["status"], "partial");
    assert_eq!(monitor["area"], "GUI");
    let srcs = monitor["source"].as_array().unwrap();
    assert!(srcs.contains(&json!("ui/src/components/monitor.ts")));
    assert!(srcs.contains(&json!("crates/sshboss-service/src/monitor.rs")));
    assert!(monitor["checks"].as_object().unwrap().contains_key("ui-server-monitor"));
    assert!(monitor["checks"].as_object().unwrap().contains_key("service"));
    for plat in ["linux", "windows"] {
        assert!(monitor["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("service")));
    }
    assert!(!monitor["verified_on"]["android"]
        .as_array()
        .unwrap()
        .contains(&json!("service")));
    assert!(monitor["gap"].as_str().unwrap().contains("fixture"));
    let acc = monitor["acceptance"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(acc.contains("real SSH server"));
}

#[test]
fn test_the_monitor_module_own_cases_are_registered_and_every_one_is_cited() {
    let module = read_repo("crates/sshboss-service/src/monitor.rs");
    let tail = &module[module.find("#[cfg(test)]").unwrap()..];
    let re = Regex::new(r"#\[test\]\s+fn (\w+)\(").unwrap();
    let mut declared: Vec<String> = re.captures_iter(tail).map(|c| c[1].to_string()).collect();
    assert_eq!(declared.len(), 10);
    declared.sort();

    let inventory = load_inventory();
    let monitor = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "gui.server-monitor")
        .unwrap();
    let mut cited: Vec<String> = monitor["checks"]["service-monitor"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    cited.sort();
    assert_eq!(cited, declared);
    for plat in ["linux", "windows", "android"] {
        assert!(monitor["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("service-monitor")));
        let ver = &inventory["verification"]["platforms"][plat];
        assert!(ver["suites"].as_object().unwrap().contains_key("service-monitor"));
        assert!(ver["how"].as_str().unwrap().contains("service-monitor"));
        assert!(!ver["not_runnable"]
            .as_object()
            .unwrap()
            .contains_key("service-monitor"));
    }
    assert!(monitor["gap"].as_str().unwrap().contains("fixture"));
    assert_eq!(monitor["status"], "partial");
}

#[test]
fn test_the_queue_module_own_cases_are_cited_or_deliberately_left_out() {
    let module = read_repo("crates/sshboss-service/src/queue.rs");
    let lines: Vec<&str> = module.split('\n').collect();
    let test_re = Regex::new(r"^\s*#\[(?:tokio::)?test\b").unwrap();
    let fn_re = Regex::new(r"\bfn\s+(\w+)\s*\(").unwrap();
    let mut declared = Vec::new();
    for (idx, &line) in lines.iter().enumerate() {
        if test_re.is_match(line) {
            let end = (idx + 4).min(lines.len());
            for &foll in &lines[idx..end] {
                if let Some(caps) = fn_re.captures(foll) {
                    declared.push(caps[1].to_string());
                    break;
                }
            }
        }
    }
    assert_eq!(declared.len(), 25);
    let names: BTreeSet<String> = declared.into_iter().collect();
    assert_eq!(names.len(), 23);

    let inventory = load_inventory();
    let mut entries: Vec<&Value> = inventory["capabilities"].as_array().unwrap().iter().collect();
    entries.extend(inventory["sshboss_additions"].as_array().unwrap().iter());
    let mut cited = BTreeSet::new();
    for entry in &entries {
        if let Some(arr) = entry
            .get("checks")
            .and_then(|c| c.get("service-queue"))
            .and_then(Value::as_array)
        {
            for c in arr {
                cited.insert(c.as_str().unwrap().to_string());
            }
        }
    }
    let left_out: BTreeSet<String> = [
        "sync_failure_reports_partial_work_and_baseline_save_errors",
        "filter_excluded_sync_items_preserves_baseline_and_kept_parent_dirs",
        "cancellation_preserves_error_and_warns_about_partial_local_work",
        "unfinished_work_includes_queued_tasks_and_worker_cleanup",
        "retry_requires_failed_or_cancelled_status_and_untouched_cleanup",
        "owned_staging_must_still_exist_and_cleanup_cannot_be_reversed",
        "queue_snapshot_reports_the_same_lifecycle_eligibility",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert!(left_out.is_disjoint(&cited));
    let union: BTreeSet<String> = cited.union(&left_out).cloned().collect();
    assert_eq!(names, union);

    for plat in ["linux", "windows", "android"] {
        let ver = &inventory["verification"]["platforms"][plat];
        assert!(ver["suites"].as_object().unwrap().contains_key("service-queue"));
        assert!(ver["how"].as_str().unwrap().contains("service-queue"));
        assert!(!ver["not_runnable"]
            .as_object()
            .unwrap()
            .contains_key("service-queue"));
    }
    let citing: Vec<&&Value> = entries
        .iter()
        .filter(|e| {
            e.get("checks")
                .and_then(Value::as_object)
                .is_some_and(|m| m.contains_key("service-queue"))
        })
        .collect();
    assert_eq!(citing.len(), 5);
    for entry in citing {
        for suites in entry["verified_on"].as_object().unwrap().values() {
            assert!(suites.as_array().unwrap().contains(&json!("service-queue")));
        }
    }
}

#[test]
fn test_the_android_share_phases_are_cases_the_ledger_can_cite() {
    let smoke = read_repo("tools/android_emulator_smoke.mjs");
    for case in ["verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"] {
        assert!(smoke.contains(&format!("async function {case}(")));
    }
    assert!(smoke.contains("'share-fail') return await verifyAndroidFailedShareRetained();"));
    assert!(smoke.contains("'share-intent') return await verifyAndroidIncomingShareIntent();"));
    let inventory = load_inventory();
    let share = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "platform.android-share")
        .unwrap();
    assert_eq!(
        share["checks"]["android-emulator"],
        json!(["verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"])
    );
    assert!(share["verified_on"]["android"]
        .as_array()
        .unwrap()
        .contains(&json!("android-emulator")));
    for plat in ["linux", "windows"] {
        assert!(!share["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("android-emulator")));
    }
    let gap = share["gap"].as_str().unwrap();
    assert!(!gap.contains("inline blocks rather than named verify cases"));
    assert!(gap.contains("ACTION_SEND_MULTIPLE"));
    let acc0 = share["acceptance"][0].as_str().unwrap();
    assert!(acc0.contains("ACTION_SEND_MULTIPLE"));
    assert!(!acc0.contains("named verify cases"));
}

#[test]
fn test_the_interrupted_restore_recovery_the_emulator_runs_is_cited() {
    let smoke = read_repo("tools/android_emulator_smoke.mjs");
    assert!(smoke.contains("async function verifyAndroidInterruptedImportRecovered("));
    assert!(smoke.contains(
        "'interruption-recover') return await verifyAndroidInterruptedImportRecovered();"
    ));
    let inventory = load_inventory();
    let backup = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "backup.full-export-import")
        .unwrap();
    assert!(backup["checks"]["android-emulator"]
        .as_array()
        .unwrap()
        .contains(&json!("verifyAndroidInterruptedImportRecovered")));
    assert!(backup["verified_on"]["android"]
        .as_array()
        .unwrap()
        .contains(&json!("android-emulator")));
    let gap = backup["gap"].as_str().unwrap();
    assert!(!gap.contains("recovery from a valid interrupted transaction"));
    assert!(gap.contains("46373659761"));
    assert!(gap.contains("47552612091"));
    let acc1 = backup["acceptance"][1].as_str().unwrap();
    assert!(acc1.contains("green run of the Android job"));
    assert!(acc1.contains("47552612091"));
    assert!(inventory["verification"]["platforms"]["android"]["suites"]["android-emulator"]
        .as_str()
        .unwrap()
        .contains("mid-restore"));
}

#[test]
fn test_the_site_manager_phase_drives_filter_sort_and_openssh_import() {
    let smoke = read_repo("tools/android_emulator_smoke.mjs");
    let phase = &smoke[smoke.find("async function verifyAndroidSiteManager()").unwrap()
        ..smoke.find("await verifyAndroidSiteManager();").unwrap()];
    for needle in [
        "await loadSessions();",
        "renderSites();",
        "getElementById('siteSearchInput')",
        "getElementById('siteSortSelect')",
        "sortBox.value = 'recent'",
        "filterBox.value = 'teamwork'",
        "'No matching sessions.'",
        "scan_only: true",
        "fingerprint: record.fingerprint",
        "names: ['imported-alpha', 'imported-beta']",
        "error.status === 409",
    ] {
        assert!(phase.contains(needle), "{needle}");
    }
    assert!(!phase.contains("'/api/vault/import'"));
    assert!(!phase.contains("'/api/vault/export'"));
    assert!(smoke.contains("siteFilterSort: true, siteImport: true"));
    let rt_start = smoke
        .find("async function verifyAndroidKeySessionRoundTrip()")
        .unwrap();
    let roundtrip = &smoke[rt_start..rt_start + smoke[rt_start..].find("\n  }\n").unwrap()];
    for needle in [
        "vault !== 'locked'",
        "'/api/vault/export'",
        "'/api/vault/import'",
        "plain_text: false",
        "error.status === 400",
        "'/api/tabs/open'",
        "error.status === 409",
        "'/api/tabs/close'",
        "restored.imported !== 2",
        "restoredAlpha.port) !== 2222",
        "restoredBeta.port) !== 22",
        "importRefusedWhileConnected: true",
    ] {
        assert!(roundtrip.contains(needle), "{needle}");
    }
    assert!(!roundtrip.contains("JSON.stringify(exported)"));
    assert!(smoke.contains("=== 'backup-roundtrip') return await verifyAndroidKeySessionRoundTrip();"));
    assert!(smoke.contains("['backup-restore', 'backup-roundtrip', 'portable-export'"));
    assert!(smoke.lines().nth(16).unwrap().contains("'backup-roundtrip'"));
    assert!(read_repo("tools/android_emulator_smoke.sh")
        .contains("restart_and_run backup-roundtrip"));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "sessions.site-manager")
        .unwrap();
    let emu = row["checks"]["android-emulator"].as_array().unwrap();
    assert!(emu.contains(&json!("verifyAndroidSiteManager")));
    assert!(emu.contains(&json!("verifyAndroidKeySessionRoundTrip")));
    assert!(row["gap"].as_str().unwrap().contains("filter and sort"));
    assert!(row["gap"].as_str().unwrap().contains("47619120453"));
    assert!(row["acceptance"][0].as_str().unwrap().contains("F4"));
}

#[test]
fn test_the_windows_and_android_tree_audits_the_gui_api_token_row_names_exist() {
    let windows = read_repo("tools/check_windows_native_listeners.ps1");
    for needle in [
        "Win32_Process -Filter",
        "Get-NetTCPConnection -State Listen -OwningProcess",
        "Listen -OwningProcess $treePid",
        "-notin @('127.0.0.1', '::1')",
        "listens on a routable address",
        "Send-UnauthenticatedProbe",
        "ACTIVATE $wrong",
        "[switch]$SelfTest",
        "function Assert-GuiListeners",
        "function Invoke-SelfTest",
        "[System.Net.IPAddress]::Any",
        "S-1-3-4",
        "Activation record inherits its DACL",
        "Unauthenticated request received a reply: HTTP/1.1 200 OK*",
    ] {
        assert!(windows.contains(needle), "{needle}");
    }
    assert_eq!(
        windows
            .matches("Get-NetTCPConnection -State Listen -OwningProcess")
            .count(),
        2
    );
    let smoke = read_repo("tools/windows_container_gui_smoke.ps1");
    assert!(smoke.matches("check_windows_native_listeners.ps1").count() >= 3);
    let android = read_repo("tools/check_android_listeners.py");
    for needle in [
        "def processes_with_uid",
        "'ps', '-A', '-o', 'PID,UID,NAME'",
        "held by {len(tree)} process(es)",
        "no process on the device holds uid",
    ] {
        assert!(android.contains(needle), "{needle}");
    }
    let workflow = read_repo(".github/workflows/windows-build.yml");
    assert!(workflow.contains("windows_container_gui_smoke.ps1"));
    assert!(workflow.contains("check_windows_native_listeners.ps1 -SelfTest"));
    assert!(
        workflow
            .find("check_windows_native_listeners.ps1 -SelfTest")
            .unwrap()
            < workflow
                .find("run: ./tools/windows_container_gui_smoke.ps1")
                .unwrap()
    );
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "security.gui-api-token")
        .unwrap();
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("check_windows_native_listeners.ps1"));
    assert!(gap.contains("47619120481"));
    assert!(gap.contains("by construction"));
    assert!(!gap.contains("still unaudited"));
    assert!(!gap.contains("nothing audits Windows"));
    assert!(row["checks"]
        .as_object()
        .unwrap()
        .contains_key("windows-native-listeners"));
    assert!(row["verified_on"]["windows"]
        .as_array()
        .unwrap()
        .contains(&json!("windows-native-listeners")));
    assert!(row["checks"]
        .as_object()
        .unwrap()
        .contains_key("android-listeners"));
    assert!(row["verified_on"]["android"]
        .as_array()
        .unwrap()
        .contains(&json!("android-listeners")));

    let audit = &windows[windows.find("function Send-UnauthenticatedProbe").unwrap()
        ..windows.find("$StandInScript = @'").unwrap()];
    let throw_re = Regex::new(r#"throw ["']([^"']+)"#).unwrap();
    let throws: Vec<String> = throw_re
        .captures_iter(audit)
        .map(|c| c[1].to_string())
        .collect();
    let all_win_cases: Vec<&str> = row["checks"]["windows-native-listeners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(all_win_cases.contains(&"Self-test: expected"));
    let cases: Vec<&str> = all_win_cases
        .into_iter()
        .filter(|&c| c != "Self-test: expected")
        .collect();
    assert_eq!(cases.len(), throws.len());
    for case in cases {
        assert!(throws.iter().any(|m| m.contains(case)), "{case}");
    }
    assert!(windows.contains("throw \"Self-test: expected"));

    let py_cases_re = Regex::new(r"def (test_[a-z_]+)\(").unwrap();
    let py_text = read_repo("tools/tests/test_android_listeners.py");
    let expected_android: BTreeSet<String> = py_cases_re
        .captures_iter(&py_text)
        .map(|c| c[1].to_string())
        .collect();
    let cited_android: BTreeSet<String> = row["checks"]["android-listeners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(cited_android, expected_android);
}

#[test]
fn test_live_webdav_on_windows_the_watch_window_and_the_s3_drop_case_are_pinned() {
    let lib = read_repo("crates/sshboss-service/src/lib.rs");
    let tests_tail = &lib[lib.find("\nmod tests {").unwrap()..];
    let def_re = Regex::new(r"(?m)^((?:    #\[[^\n]*\]\n)*)    (?:async )?fn ([a-z_0-9]+)\(").unwrap();
    let mut definitions = BTreeMap::new();
    for caps in def_re.captures_iter(tests_tail) {
        definitions.insert(caps[2].to_string(), caps[1].to_string());
    }
    assert!(!definitions.contains_key("python3"));
    let call_re = Regex::new(r"\b([a-z_0-9]+)\(").unwrap();
    let mut reached = BTreeSet::new();
    let mut pending = vec![
        "live_webdav_cross_server_trees".to_string(),
        "live_webdav_sync_encoding_and_interrupted_delete".to_string(),
        "live_webdav_queued_delete_retries_on_the_same_session".to_string(),
    ];
    while let Some(name) = pending.pop() {
        if reached.contains(&name) || !definitions.contains_key(&name) {
            continue;
        }
        reached.insert(name.clone());
        assert!(!definitions[&name].contains("cfg("), "{name}");
        let start = lib.find(&format!("fn {name}(")).unwrap();
        let end = start + lib[start..].find("\n    }\n").unwrap();
        let body = &lib[start..end];
        assert!(!body.contains("Command::new(\"/usr/bin/python3\")"), "{name}");
        for caps in call_re.captures_iter(body) {
            pending.push(caps[1].to_string());
        }
    }
    assert!(reached.contains("exercise_cross_move_destination"));
    assert_eq!(lib.matches("Command::new(python3())").count(), 0);

    let attr_re = Regex::new(r"((?:#\[[^\n]*\]\s*)+)async fn ").unwrap();
    for (name, gate) in [
        ("live_webdav_gui_upload_download", None),
        (
            "live_s3_queued_delete_retries_on_the_same_session",
            Some("std::env::var_os(\"SSHBOSS_LIVE_S3\").is_none()"),
        ),
    ] {
        let pos = lib.find(&format!("async fn {name}(")).unwrap();
        let snippet = format!("{}async fn ", tail_chars(&lib[..pos], 400));
        let head = attr_re.captures(&snippet).expect(name);
        assert!(head[1].contains("cfg(target_os = \"linux\")"), "{name}");
        if let Some(g) = gate {
            assert!(head_chars(&lib[pos..], 400).contains(g), "{name}");
        }
    }

    let workflow = read_repo(".github/workflows/windows-build.yml");
    let rust_start = workflow.find("name: Run the Rust workspace unit tests").unwrap();
    let rust_end = workflow[rust_start..]
        .find("\n      - name:")
        .map(|i| rust_start + i)
        .unwrap_or(workflow.len());
    let rust_step = &workflow[rust_start..rust_end];
    assert!(rust_step.contains("SSHBOSS_LIVE_WEBDAV: \"1\""));

    let audit = read_repo("tools/check_windows_native_listeners.ps1");
    for needle in [
        "[double]$Watch = 0",
        "function Get-ProcessTree",
        "Start-Sleep -Milliseconds 250",
        "over $samples sample(s)",
        "[switch]$LateChild",
        "[switch]$LateStart",
        "-Watch 8",
        "late.port.go",
        "Assert-GuiListeners -ProcessId $ProcessId -ConfigDir $ConfigDir -Watch $Watch",
    ] {
        assert!(audit.contains(needle), "{needle}");
    }
    assert_eq!(
        audit
            .matches("Get-NetTCPConnection -State Listen -OwningProcess")
            .count(),
        2
    );
    assert_eq!(
        read_repo("tools/windows_container_gui_smoke.ps1")
            .matches("-ConfigDir $configDir -Watch 3")
            .count(),
        3
    );
    assert!(read_repo("crates/sshboss-test-support/src/s3_server.rs")
        .contains("SSHBOSS_TEST_DROP_DELETE"));

    let inventory = load_inventory();
    let rows: BTreeMap<&str, &Value> = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["id"].as_str().unwrap(), r))
        .collect();
    for row_id in ["sync.one-way", "editing.non-utf8-encodings"] {
        let gap = rows[row_id]["gap"].as_str().unwrap();
        assert!(gap.contains("SSHBOSS_LIVE_WEBDAV=1"), "{row_id}");
        assert!(gap.contains("23b3acc"), "{row_id}");
        assert!(rows[row_id]["checks"]["service"]
            .as_array()
            .unwrap()
            .contains(&json!("live_webdav_sync_encoding_and_interrupted_delete")));
        assert!(rows[row_id]["verified_on"]["windows"]
            .as_array()
            .unwrap()
            .contains(&json!("service")));
    }
    let tok_gap = rows["security.gui-api-token"]["gap"].as_str().unwrap();
    for needle in ["-Watch", "go-file", "23b3acc", "47619120481"] {
        assert!(tok_gap.contains(needle), "{needle}");
    }
    assert!(rows["gui.remote-delete"]["checks"]["service"]
        .as_array()
        .unwrap()
        .contains(&json!("live_s3_queued_delete_retries_on_the_same_session")));
    assert!(rows["gui.remote-delete"]["gap"]
        .as_str()
        .unwrap()
        .contains("23b3acc"));
}

#[test]
fn test_an_emulator_phase_no_row_can_cite_is_declared_a_fixture() {
    let text = read_repo("tools/android_emulator_smoke.mjs");
    let decl_re = Regex::new(r"(?s)assert\.ok\(\[(.*?)\]\.includes\(phase\)").unwrap();
    let declared = &decl_re.captures(&text).unwrap()[1];
    let phase_re = Regex::new(r"'([a-z0-9-]+)'").unwrap();
    let phases: Vec<String> = phase_re
        .captures_iter(declared)
        .map(|c| c[1].to_string())
        .collect();
    assert!(phases.len() > 20);
    let fixtures: BTreeSet<&str> = [
        "initial",
        "backup-setup",
        "interruption-export",
        "interruption-import",
        "full-interruption-import",
    ]
    .into_iter()
    .collect();
    let dispatch: String = text
        .lines()
        .filter(|l| l.contains("return await verify"))
        .collect::<Vec<_>>()
        .join("\n");
    for phase in phases {
        if fixtures.contains(phase.as_str()) {
            assert!(!dispatch.contains(&format!("'{phase}'")), "{phase}");
            continue;
        }
        if phase.starts_with("bio-") {
            assert!(dispatch.contains(".startsWith('bio-')"));
            continue;
        }
        assert!(dispatch.contains(&format!("'{phase}'")), "{phase}");
    }
}

#[test]
fn test_the_rows_chunk_9_left_open_name_the_surface_they_ran_on() {
    let inventory = load_inventory();
    let rows: BTreeMap<&str, &Value> = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["id"].as_str().unwrap(), r))
        .collect();
    let surfaces: &[(&str, &[&str])] = &[
        (
            "desktop.wayland-session",
            &[
                "Chunk 9 names the two Linux surfaces",
                "headless-backend.so",
                "openbox",
                "device-only",
            ],
        ),
        (
            "desktop.scheme-handlers",
            &["xvfb-run -a", "openbox", "_NET_SUPPORTED", "device-only"],
        ),
        (
            "gui.native-path-drop",
            &[
                "Chunk 9 added no drop on any desktop surface",
                "/proc/<pid>/exe",
                "device-only",
            ],
        ),
        (
            "platform.terminal-and-console",
            &[
                "None of this ran inside a desktop session",
                "synthetic frames",
                "device-only",
            ],
        ),
        (
            "platform.linux-file-events",
            &["What ran, and where:", "inotify", "watch budget", "device-only"],
        ),
        (
            "platform.posix-runtime-services",
            &["what ran is the Rust side", "no compositor involved", "device-only"],
        ),
    ];
    for (row_id, fragments) in surfaces {
        let notes = rows[row_id]["notes"].as_str().unwrap();
        for &frag in *fragments {
            assert!(notes.contains(frag), "{row_id} missing {frag}");
        }
    }
}

#[test]
fn test_the_real_ledger_is_consistent() {
    let root = repo_root();
    let inventory = load_inventory();
    let mut errors = Vec::new();
    let capabilities = check_capabilities(&inventory, &mut errors, &root);
    let mut entries: Vec<Value> = inventory["commands"]
        .as_object()
        .unwrap()
        .values()
        .cloned()
        .collect();
    entries.extend(inventory["features"].as_array().unwrap().iter().cloned());
    entries.extend(
        inventory["sshboss_additions"]
            .as_array()
            .unwrap()
            .iter()
            .cloned(),
    );
    entries.extend(capabilities.iter().cloned());
    check_verification(&inventory, &entries, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    assert!(capabilities.len() >= 80);
    assert_eq!(
        read_repo("docs/linux-feature-inventory.md"),
        matrix_report(&inventory, &root)
    );

    let platforms = inventory["verification"]["platforms"].as_object().unwrap();
    let plat_keys: BTreeSet<String> = platforms.keys().cloned().collect();
    let expected_plats: BTreeSet<String> = ["android", "linux", "windows"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(plat_keys, expected_plats);

    let cited: Vec<&Value> = entries
        .iter()
        .filter(|e| {
            e.get("verified_on")
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
        })
        .collect();
    assert!(!cited.is_empty());
    for entry in &cited {
        let keys: BTreeSet<String> = entry["verified_on"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert!(keys.is_subset(&plat_keys));
    }

    let covered_re = Regex::new(r"(?i)covered by|covered on").unwrap();
    for entry in entries.iter().filter(|e| e["status"] == "verified") {
        let label = entry
            .get("name")
            .or_else(|| entry.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        let vo = entry["verified_on"].as_object().unwrap();
        let keys: BTreeSet<String> = vo.keys().cloned().collect();
        assert_eq!(keys, plat_keys, "{label}");
        for suites in vo.values() {
            assert!(!suites.as_array().unwrap().is_empty(), "{label}");
        }
        if capabilities.contains(entry) {
            assert!(!entry["checks"].as_object().unwrap().is_empty(), "{label}");
            assert!(entry.get("gap").is_none(), "{label}");
        } else {
            let notes = entry["notes"].as_str().unwrap();
            assert!(covered_re.is_match(notes), "{label}");
            assert!(!notes.contains("Missing:"), "{label}");
        }
    }
}

// --- SuiteRegistryTest ------------------------------------------------------

#[test]
fn test_every_suite_key_names_a_file_in_the_tree() {
    let root = repo_root();
    for (suite, relative) in case_sources() {
        assert!(
            root.join(&relative).is_file(),
            "{suite} points at {relative}, which is not in the tree"
        );
    }
}

#[test]
fn test_the_generated_plan_counts_uncitable_cases_per_crate() {
    let root = repo_root();
    let citable_files = citable_crate_files();
    let mut expected: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (relative, names) in survey_by_file(&root) {
        let entry = expected.entry(crate_of(&relative)).or_insert((0, 0));
        if citable_files.contains(&relative) {
            entry.0 += names.len();
        } else {
            entry.1 += names.len();
        }
    }
    let inventory = load_inventory();
    let plan = plan_report(&inventory, &root);
    assert!(plan.contains("## Rust case citation by crate"));
    for (crate_name, (cit, uncit)) in &expected {
        assert!(
            plan.contains(&format!("| `{crate_name}` | {} | {cit} | {uncit} (", cit + uncit)),
            "{crate_name}"
        );
    }
    let tot_cit: usize = expected.values().map(|v| v.0).sum();
    let tot_uncit: usize = expected.values().map(|v| v.1).sum();
    assert!(plan.contains(&format!(
        "| **Total** | {} | {tot_cit} | {tot_uncit} (",
        tot_cit + tot_uncit
    )));
    assert!(read_repo("docs/remaining-parity-plan.md").contains("## Rust case citation by crate"));
}

#[test]
fn test_survey_by_file_and_survey_agree_on_every_case() {
    let root = repo_root();
    let citable_files = citable_crate_files();
    let by_file = survey_by_file(&root);
    let (mut citable, uncitable) = survey(&root, &citable_files);
    citable.sort();
    let mut expected_citable: Vec<String> = by_file
        .iter()
        .filter(|(rel, _)| citable_files.contains(*rel))
        .flat_map(|(_, names)| names.iter().cloned())
        .collect();
    expected_citable.sort();
    assert_eq!(citable, expected_citable);
    let expected_uncitable: BTreeMap<String, Vec<String>> = by_file
        .into_iter()
        .filter(|(rel, _)| !citable_files.contains(rel))
        .collect();
    assert_eq!(uncitable, expected_uncitable);
}

#[test]
fn test_the_staged_sftp_publish_resume_is_verified_against_the_local_source() {
    let engine = read_repo("crates/sshboss-engine/src/transfer.rs");
    let support = read_repo("crates/sshboss-test-support/src/lib.rs");
    let sftp_cases = read_repo("crates/sshboss-engine/tests/sftp_live_cases.rs");
    let ftp_cases = read_repo("crates/sshboss-engine/tests/ftp_staged_ascii.rs");
    let helper = &engine[engine.find("async fn verify_partial_prefix(").unwrap()
        ..engine
            .find("/// Resume a supported conditional download")
            .unwrap()];
    assert!(helper.contains(
        "let protocol = if session.scheme() == ProtocolScheme::Sftp { \"sftp\" } else { \"ftp\" };"
    ));
    assert!(helper.contains("let tag = format!("));
    assert!(helper.contains("{protocol}:{}:{}\\\"\", partial.size, partial.mtime);"));
    assert!(helper.contains(
        ".verify_prefix_if_match(partial_path, &tag, partial.size, partial.size, &mut source, None,"
    ));
    let upload = &engine[engine.find("pub async fn upload_single_file(").unwrap()
        ..engine
            .find("pub async fn download_directory_recursive(")
            .unwrap()];
    let publish_start = upload.find("if flags.sftp_risky_publish {").unwrap();
    let first_refusal = publish_start
        + upload[publish_start..]
            .find("if flags.no_clobber || flags.overwrite_etag.is_some() {")
            .unwrap();
    let second_refusal = first_refusal
        + 1
        + upload[first_refusal + 1..]
            .find("if flags.no_clobber || flags.overwrite_etag.is_some() {")
            .unwrap();
    let publish = &upload[publish_start..second_refusal];
    assert!(publish.contains(
        "if flags.resume && session.scheme() != ProtocolScheme::Sftp {\n            return Err(\"Only an SFTP staged upload can resume; this session's cannot.\".to_string());"
    ));
    assert_eq!(publish.matches("remote_stage_path(remote_dest, None)").count(), 1);
    assert_eq!(publish.matches("if !flags.allow_best_effort_resume {").count(), 1);
    assert!(publish.contains(
        "FTP/SFTP upload resume cannot pin the remote partial; explicit best-effort resume approval is required."
    ));
    assert_eq!(
        publish
            .matches("verify_partial_prefix(session, &named, &found, local_src, flags)")
            .count(),
        1
    );
    assert_eq!(
        publish
            .matches("it is discarded and the upload starts over")
            .count(),
        2
    );
    assert!(publish.contains("session.upload(&stage, req, &mut reader, Some(expected), progress).await"));
    assert!(publish
        .contains("session.upload_exclusive(&stage, req, &mut reader, Some(expected), progress).await"));
    assert!(publish.contains("if resume_offset + bytes != upload_size {"));
    let plain = &upload
        [upload
            .find("let (upload_path, resume_offset) = if let Some(ref sp) = stage_opt {")
            .unwrap()..];
    assert!(plain.contains(
        "if session.stat(sp).await.map_or(false, |found| found.is_some()) {\n            let _ = session.remove_file(sp).await;\n        }\n        (sp.clone(), 0u64)"
    ));
    assert!(!engine.contains("can_resume_proto"));
    assert!(support.contains("guard.write_bytes += chunk.len() as u64;"));
    assert!(sftp_cases.contains("write_bytes - written_before, 5"));
    assert!(sftp_cases.contains("write_bytes - written_before, 10"));
    assert!(sftp_cases.contains("write_bytes - written_before, 0"));
    assert!(sftp_cases.contains("refused.contains(\"explicit best-effort resume approval is required\")"));
    assert!(ftp_cases.contains("refused.contains(\"FTP staged upload requires a fresh copy\")"));
    assert!(!ftp_cases.contains("ftp_fixture_counted"));
    let ledger = load_inventory();
    let row = ledger["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "transfer.filepart-resume")
        .unwrap();
    for name in [
        "test_staged_sftp_publish_resume_continues_a_stage_that_is_the_source_prefix",
        "test_staged_sftp_publish_resume_discards_a_stage_that_is_not_the_source_prefix",
        "test_staged_sftp_publish_resume_needs_the_explicit_approval",
    ] {
        assert!(row["checks"]["engine-sftp"]
            .as_array()
            .unwrap()
            .contains(&json!(name)));
    }
    assert!(row["checks"]["engine-ftp-ascii"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "staged_ftp_publish_resume_is_refused_because_the_server_names_the_stage"
        )));
    assert!(row["gap"].as_str().unwrap().contains("since audit 49700ea, L4"));
}

#[test]
fn test_the_ftp_console_acknowledgement_is_pinned() {
    let script = read_repo("crates/sshboss-engine/src/script.rs");
    let editor = read_repo("crates/sshboss-engine/src/editor.rs");
    let keep = read_repo("crates/sshboss-engine/src/keepuptodate.rs");
    let transfer = read_repo("crates/sshboss-engine/src/transfer.rs");
    let ftp_cases = read_repo("crates/sshboss-engine/tests/ftp_staged_ascii.rs");
    let sync = read_repo("crates/sshboss-engine/src/sync_planner.rs");

    assert_eq!(script.matches("\"ftpriskypublish\",").count(), 1);
    assert!(script.contains(
        "\"ftpriskypublish\" => {\n                self.ftp_risky_publish = parse_option_on_off(val, \"ftpriskypublish\")"
    ));
    assert!(script.contains(
        "\"ftpriskypublish\" => (if self.ftp_risky_publish { \"on\" } else { \"off\" }).to_string(),"
    ));
    assert_eq!(script.matches("ftp_risky_publish: self.ftp_risky_publish,").count(), 4);
    assert_eq!(
        script
            .matches("sftpriskypublish, ftpriskypublish, reconnecttime")
            .count(),
        3
    );
    assert!(script.contains(
        "'option sftpriskypublish on' and over FTP 'option\\n  ftpriskypublish on', as a 'put' does."
    ));
    assert!(script.contains("fn option_ftpriskypublish_takes_on_and_off_and_reads_back()"));
    assert!(script.contains("refused.contains(\"must be 'on' or 'off'\")"));

    assert!(editor.contains("    pub ftp_risky_publish: bool,\n}"));
    assert_eq!(editor.matches("opts.ftp_risky_publish,").count(), 2);
    assert!(editor.contains(
        "        sftp_risky_publish,\n        ftp_risky_publish,\n        ..TransferFlags::default()"
    ));
    assert!(format!("{ftp_cases}{editor}").contains(
        "let refused = edit_remote_file(&ftp, \"/notes.txt\", &opts, &mut logger(), |message| messages.push(message.to_string())).await;"
    ));
    assert!(editor.contains(
        "assert!(error.contains(\"The acknowledged staged publish is for SFTP/SCP sessions\"), \"{error}\");"
    ));
    assert!(editor.contains(
        "let opts = EditOptions { sftp_risky_publish: false, ftp_risky_publish: true, ..opts };"
    ));
    assert!(keep.contains("    pub ftp_risky_publish: bool,"));
    assert!(sync.contains("    pub ftp_risky_publish: bool,"));
    assert!(sync.contains(
        "        sftp_risky_publish: opts.sftp_risky_publish,\n        ftp_risky_publish: opts.ftp_risky_publish,\n        cancel_flag: opts.cancel_flag.clone(),\n        ..TransferFlags::default()"
    ));
    assert!(keep.contains("        ftp_risky_publish: opts.ftp_risky_publish,\n"));
    assert!(transfer.contains("FTP: 'option ftpriskypublish on')."));
    assert!(!transfer.contains("accept the FTP rename risk"));

    let pos = ftp_cases
        .find("async fn console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish(")
        .unwrap();
    let case = &ftp_cases[pos..];
    assert!(case.contains(
        "interp.adopt_session(ParsedSiteSpec::default(), Arc::new(ftp) as Arc<dyn RemoteSession>, "
    ));
    assert!(case.contains(
        "assert!(out.contains(\"option ftpriskypublish on\"), \"the refusal names the FTP switch: {out}\");"
    ));
    assert!(case.contains(
        "assert!(out.contains(\"ftpriskypublish = on\"), \"the option reads back: {out:?}\");"
    ));
    assert!(case.contains(
        "assert!(out.contains(\"The acknowledged staged publish is for SFTP/SCP sessions\"), \"{out}\");"
    ));
    assert_eq!(
        case.matches("console(&mut interp, \"put console.bin /dest.txt\")")
            .count(),
        3
    );
    let head = tail_chars(&ftp_cases[..pos], 120);
    assert!(head.contains("#[tokio::test]\n"));
    assert!(!head.contains("cfg("));

    for loc in ["en", "es", "de", "fr"] {
        let catalog: Value =
            serde_json::from_str(&read_repo(&format!("source/linux/locales/{loc}.json"))).unwrap();
        let obj = catalog.as_object().unwrap();
        let keys: Vec<&String> = obj
            .keys()
            .filter(|k| k.starts_with("edit <file>") && k.contains("uploads it back when it changed."))
            .collect();
        assert_eq!(keys.len(), 1, "{loc}");
        assert!(keys[0].contains("and over FTP 'option\n  ftpriskypublish on', as a 'put' does."));
        assert_eq!(keys[0].matches("'option\n  ftpriskypublish on'").count(), 1);
        let listed: Vec<&String> = obj
            .keys()
            .filter(|k| k.starts_with("supported: echo, batch"))
            .collect();
        assert_eq!(listed.len(), 1, "{loc}");
        assert!(listed[0].contains("sftpriskypublish, ftpriskypublish, reconnecttime"));
        assert!(obj[listed[0]]
            .as_str()
            .unwrap()
            .contains("sftpriskypublish, ftpriskypublish, reconnecttime"));
        if loc != "en" {
            let v = obj[keys[0]].as_str().unwrap();
            assert_ne!(v, keys[0]);
            assert!(v.contains("ftpriskypublish on"));
        }
    }

    let sources = case_sources();
    assert_eq!(sources["engine-script-unit"], "crates/sshboss-engine/src/script.rs");
    assert_eq!(
        sources["engine-ftp-ascii"],
        "crates/sshboss-engine/tests/ftp_staged_ascii.rs"
    );
    let ledger = load_inventory();
    let row = ledger["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "editing.encoding-policy")
        .unwrap();
    assert!(row["checks"]["engine-ftp-ascii"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish"
        )));
    assert!(row["checks"]["engine-script-unit"]
        .as_array()
        .unwrap()
        .contains(&json!("option_ftpriskypublish_takes_on_and_off_and_reads_back")));
    assert!(row["checks"]["engine-editor"]
        .as_array()
        .unwrap()
        .contains(&json!("live_edit_round_trips_a_windows_1252_file_through_ftp")));
    for plat in ["linux", "windows", "android"] {
        let suites = &ledger["verification"]["platforms"][plat]["suites"];
        assert!(suites["engine-ftp-ascii"]
            .as_str()
            .unwrap()
            .contains("console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish"));
        assert!(suites["engine-script-unit"]
            .as_str()
            .unwrap()
            .contains("option_ftpriskypublish_takes_on_and_off_and_reads_back"));
        assert!(!ledger["verification"]["platforms"][plat]
            .get("not_runnable")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key("engine-script-unit")));
    }
    let option = &ledger["commands"]["option"];
    assert!(option["notes"].as_str().unwrap().contains("ftpriskypublish"));
    assert!(!option["notes"]
        .as_str()
        .unwrap()
        .contains("no platform has runnable evidence"));
    for plat in ["linux", "windows", "android"] {
        assert_eq!(
            option["verified_on"][plat],
            json!(["engine-script", "engine-script-unit", "engine-ftp-ascii"])
        );
    }
    let audit = read_repo("docs/incomplete-feature-audit-376d5f5.md");
    assert!(audit.contains("console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish"));
    assert!(audit.contains("option_ftpriskypublish_takes_on_and_off_and_reads_back"));
}

#[test]
fn test_the_rust_cli_coverage_check_is_pinned() {
    let translations_rs = read_repo("crates/sshboss-xtask/src/translations.rs");
    let start = translations_rs.find("pub fn check_cli_coverage(").unwrap();
    let end = start + translations_rs[start..].find("\n// ---").unwrap();
    let check = &translations_rs[start..end];
    assert!(!check.contains("skip CLI coverage"));
    assert!(check.contains("if !root.join(\"crates\").is_dir() {"));
    assert!(check.contains("for message in rust_cli_messages(root)? {"));
    assert!(check.contains("let rust_paths = rust_cli_paths(root)?;"));
    assert!(check.contains("if cpp_paths.is_empty() && rust_paths.is_empty() {"));
    assert!(translations_rs.contains(r"\bself\.trp?\("));
    assert!(translations_rs.contains(r"CatalogDomain::Cli\s*,\s*[^,]+"));
    assert!(translations_rs.contains(r#"Regex::new(r"\n#\[cfg\(test\)\]\s*\n(?:pub )?mod ")"#));
    assert!(translations_rs.contains(
        "check_cli_coverage(root, &load_catalogs(&root.join(\"source/linux/locales\"))?)?;"
    ));
    let ledger = load_inventory();
    let row = ledger["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "locale.translations")
        .unwrap();
    for name in [
        "test_rust_cli_messages_are_read_the_way_rustc_reads_them",
        "test_the_rust_console_sources_are_found_and_all_their_messages_catalogued",
    ] {
        assert!(row["checks"]["translation-tests"]
            .as_array()
            .unwrap()
            .contains(&json!(name)));
    }
    assert!(row["notes"].as_str().unwrap().contains("O13"));
    assert!(read_repo("docs/incomplete-feature-audit-376d5f5.md")
        .contains("### O13 - the CLI coverage check reads the Rust console"));
    for locale in ["en", "es", "de", "fr"] {
        let catalog: Value =
            serde_json::from_str(&read_repo(&format!("source/linux/locales/{locale}.json")))
                .unwrap();
        let obj = catalog.as_object().unwrap();
        assert!(obj
            .keys()
            .any(|k| k.starts_with("backup export <file> | import <file>\n  Encrypts portable backups")));
        assert!(obj.contains_key("The panel's session is closed by closing its tab."));
    }
}

#[test]
fn test_the_plural_api_is_pinned() {
    let lib = read_repo("crates/sshboss-i18n/src/lib.rs");
    for needle in [
        "pub enum PluralCategory {",
        "    Zero,\n    One,\n    Two,\n    Few,\n    Many,\n    Other,\n}",
        "pub struct PluralOperands {\n    pub n: f64,\n    pub i: u64,\n    pub v: u32,\n    pub w: u32,\n    pub f: u64,\n    pub t: u64,\n}",
        "pub fn parse(decimal: &str) -> Option<Self> {",
        "pub fn plural_category(locale: &str, operands: &PluralOperands) -> PluralCategory {",
        "pub fn translate_plural_forms(",
        "pub fn is_singular(locale: &str, count: u64) -> bool {\n    plural_category(locale, &PluralOperands::integer(count)) == PluralCategory::One\n}",
        "fn is_million(o: &PluralOperands) -> bool {\n    o.i != 0 && o.i % 1_000_000 == 0 && o.v == 0\n}",
        "fn east_slavic(o: &PluralOperands) -> PluralCategory {",
        "\"ru\" | \"uk\" => east_slavic(operands),",
        "\"pl\" => polish(operands),",
        "\"cs\" | \"sk\" => czech(operands),",
        "\"ar\" => arabic(operands),",
        "\"he\" | \"iw\" => hebrew(operands),",
        "\"ro\" => romanian(operands),",
        "\"sl\" => slovenian(operands),",
        "\"cy\" => welsh(operands),",
        "\"lt\" => lithuanian(operands),",
        "\"ga\" => irish(operands),",
        "\"fr\" | \"pt\" => if operands.i <= 1 { PluralCategory::One } else if million { PluralCategory::Many } else { PluralCategory::Other },",
        ".or_else(|| forms.iter().find(|(named, _)| *named == PluralCategory::Other))",
        ".or_else(|| forms.iter().find(|(named, _)| *named == PluralCategory::One))",
        ".or_else(|| forms.first())",
        "assert_eq!(category(\"cy\", 0), PluralCategory::Zero);",
        "assert_eq!(category(\"cy\", 6), PluralCategory::Many);",
        "assert_eq!(category(\"ar\", 2), PluralCategory::Two);",
        "assert_eq!(category(\"sl\", 102), PluralCategory::Two);",
        "for n in [1u64, 21, 31, 101, 1001] {",
        "assert_eq!(category(locale, n), PluralCategory::One, \"{locale} {n}\");",
        "assert_eq!(forms(111), \"111 файлов\");",
        "assert_eq!(decimal(\"es\", \"1.0\"), PluralCategory::One, \"es counts 1.0 as one\");",
        "assert_eq!(decimal(locale, \"1.0\"), PluralCategory::Other, \"{locale}: 1.0 has v = 1\");",
        "assert_eq!(category(locale, 1_000_000), PluralCategory::Many, \"{locale}\");",
        "assert_eq!(category(\"es\", 1_000_000), PluralCategory::Many);",
        "(\"en\", 0u64, false),",
        "(\"en\", 1, true),",
        "(\"de\", 1, true),",
        "(\"es\", 0, false),",
        "(\"fr\", 0, true),",
        "(\"fr\", 1, true),",
        "(\"fr\", 2, false),",
        "(\"ja\", 1, false),",
        "(\"ru\", 21, true),",
        "(\"ar\", 0, false),",
    ] {
        assert!(lib.contains(needle), "{needle}");
    }
    assert_eq!(case_sources()["i18n-plurals"], "crates/sshboss-i18n/src/lib.rs");
    let ledger = load_inventory();
    let row = ledger["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "locale.translations")
        .unwrap();
    assert!(!row["gap"]
        .as_str()
        .unwrap()
        .contains("cannot express every CLDR plural category"));
    for name in [
        "shipped_languages_follow_their_cldr_rules",
        "every_category_is_reachable_in_the_languages_that_use_it",
        "slavic_forms_differ_on_the_same_numbers",
        "operands_are_read_from_a_decimal_the_way_a_program_prints_it",
        "category_names_round_trip_through_their_cldr_spelling",
        "forms_are_chosen_by_category_with_other_then_one_as_the_fallback",
        "is_singular_is_the_two_form_shorthand_of_the_category",
    ] {
        assert!(row["checks"]["i18n-plurals"]
            .as_array()
            .unwrap()
            .contains(&json!(name)));
        assert!(lib.contains(&format!("fn {name}()")));
    }
    for plat in ["linux", "windows", "android"] {
        assert!(ledger["verification"]["platforms"][plat]["suites"]
            .as_object()
            .unwrap()
            .contains_key("i18n-plurals"));
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("i18n-plurals")));
    }
    assert_eq!(
        read_repo(".github/workflows/android-build.yml")
            .matches("cargo test -p sshboss-i18n -- --nocapture")
            .count(),
        2
    );
    let audit = read_repo("docs/incomplete-feature-audit-376d5f5.md");
    assert!(audit.contains("### O8 - the plural API"));
    assert!(audit.contains("unicode-org/cldr-json"));
}

#[test]
fn test_the_container_lock_release_measurement_is_pinned() {
    let source = read_repo("crates/sshboss-engine/src/container_credentials.rs");
    let attr_re = Regex::new(r"((?:#\[[^\n]*\]\s*)+)(?:async )?fn ").unwrap();
    let pos = source
        .find("fn container_lock_release_never_lags_across_many_parallel_cycles(")
        .unwrap();
    let snippet = format!("{}fn ", tail_chars(&source[..pos], 400));
    let head = attr_re.captures(&snippet).unwrap();
    assert!(head[1].contains("#[test"));
    assert!(!head[1].contains("cfg("));
    let case = &source[pos..];
    for needle in [
        "const THREADS: usize = 8;",
        "const CYCLES: usize = 2_000;",
        "Err(error) if attempts < 500 =>",
        "panic!(\"the lock was still held after {attempts} attempts: {error}\")",
        "eprintln!(\"thread {thread}: the lock was released only after {attempts} attempts ({delay:?})\");",
        "assert_eq!(lagging, 0, \"{lagging} of {} releases lagged behind their guard's drop\"",
        "assert!(CredentialContainer::acquire(&path).unwrap().unlock(\"wrong password\").is_err());",
    ] {
        assert!(case.contains(needle), "{needle}");
    }
    assert!(read_repo("docs/incomplete-feature-audit-49700ea.md")
        .contains("container_lock_release_never_lags_across_many_parallel_cycles"));
}

#[test]
fn test_the_recursive_scp_stream_is_pinned() {
    let scp = read_repo("crates/sshboss-proto/src/scp.rs");
    let proto = read_repo("crates/sshboss-proto/src/lib.rs");
    let queue = read_repo("crates/sshboss-service/src/queue.rs");
    let engine = read_repo("crates/sshboss-engine/src/transfer.rs");
    let service = read_repo("crates/sshboss-service/src/lib.rs");
    let attr_re = Regex::new(r"((?:#\[[^\n]*\]\s*)+)(?:async )?fn ").unwrap();
    let test_re = Regex::new(r"#\[(?:tokio::)?test").unwrap();
    for name in [
        "tree_download_plan_holds_the_untrusted_record_rules",
        "tree_source_and_sink_round_trip_a_nested_tree_with_times",
        "tree_source_skips_what_the_sink_refuses",
        "tree_sink_stops_at_an_unsafe_record_and_leaves_nothing_outside",
        "tree_upload_preflight_refuses_a_past_bounds_tree_before_anything_is_sent",
    ] {
        let pos = scp.find(&format!("fn {name}(")).unwrap();
        let snippet = format!("{}fn ", tail_chars(&scp[..pos], 400));
        let head = attr_re.captures(&snippet).expect(name);
        assert!(test_re.is_match(&head[1]), "{name}");
        assert!(!head[1].contains("cfg("), "{name}");
    }
    assert!(scp.contains("sshboss_platform::terminal::apply_local_file_mtime(path, mtime);"));
    let dir_time_pos = scp.find("fn apply_directory_time").unwrap();
    assert!(!head_chars(&scp[dir_time_pos..], 500).contains("File::open(path)"));
    let platform = read_repo("crates/sshboss-platform/src/terminal.rs");
    assert!(platform.contains("pub fn set_local_file_mtime("));
    assert!(platform.contains("pub fn apply_local_file_mtime("));
    assert!(platform[platform.find("pub fn set_local_file_mtime(").unwrap()..]
        .contains("let file = open_path_for_set_times(&target)?;"));
    assert!(platform.contains("fn a_modification_time_lands_on_a_file_and_on_a_directory()"));
    for name in ["download_tree_stream", "upload_tree_stream"] {
        assert!(proto.contains(&format!("async fn {name}")));
        assert!(scp.contains(&format!("async fn {name}")));
        assert!(engine.contains(&format!("pub async fn {name}")));
    }
    assert!(scp.contains("pub async fn download_tree("));
    assert!(scp.contains("pub async fn upload_tree("));
    assert!(scp.contains("self.dest_cfg.is_none() && self.ssh.is_closed()"));
    assert!(scp.contains(
        "preflight_local_tree(local_dir, &options.bounds)?;\n        RemoteSession::mkdir(self, remote_dir).await?;"
    ));
    assert!(scp.contains("find {} -type l"));
    let record = &scp[scp.find("pub fn record(&mut self, record: &ScpRecord)").unwrap()
        ..scp.find("fn count_entry(&mut self)").unwrap()];
    assert_eq!(record.matches("validate_scp_received_name(name)?;").count(), 2);
    for (walker, call) in [
        ("download_staged_remote_tree", "download_tree_stream("),
        ("upload_new_remote_tree", "upload_tree_stream("),
    ] {
        let start = queue.find(&format!("async fn {walker}(")).unwrap();
        let end = start + queue[start..].find("\n}\n").unwrap();
        let body = &queue[start..end];
        assert!(body.contains(call));
        assert!(body.contains("depth == 0 && flags.transfer_mode == TransferMode::Binary"));
    }
    assert_eq!(queue.matches("download_tree_stream(").count(), 1);
    assert_eq!(queue.matches("upload_tree_stream(").count(), 1);
    for wf in ["pull-request-checks.yml", "debian-build.yml"] {
        assert!(read_repo(&format!(".github/workflows/{wf}")).contains("SSHBOSS_LIVE_SCP: \"1\""));
    }
    let name = "live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp";
    let pos = service.find(&format!("async fn {name}(")).unwrap();
    let snippet = format!("{}async fn ", tail_chars(&service[..pos], 400));
    let head = attr_re.captures(&snippet).unwrap();
    assert!(head[1].contains("cfg(target_os = \"linux\")"));
    assert!(head_chars(&service[pos..], 400).contains("std::env::var_os(\"SSHBOSS_LIVE_SCP\").is_none()"));
    assert!(read_repo("crates/sshboss-test-support/src/sftp_server.rs")
        .contains("SSHBOSS_TEST_EXEC_LOG"));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "scp.curl-file-transfer")
        .unwrap();
    assert!(row["checks"]["service"]
        .as_array()
        .unwrap()
        .contains(&json!(name)));
    assert!(row["gap"].as_str().unwrap().contains("49700ea"));
    assert!(row["verified_on"]["linux"]
        .as_array()
        .unwrap()
        .contains(&json!("service")));
    assert!(!row["verified_on"]["windows"]
        .as_array()
        .unwrap()
        .contains(&json!("service")));
}

#[test]
fn test_the_socks4_proxy_server_is_pinned() {
    let fixture = read_repo("crates/sshboss-test-support/src/proxy_server.rs");
    for needle in [
        "ProxyFixtureKind::Socks4 => handle_socks4",
        "async fn handle_socks4(",
        "async fn read_until_nul(",
        "[0, 0, 0, 1]",
        "\\x5a",
        "\\x5b",
        "\"REJECT wrong-userid\"",
        "\"REJECT unsupported-command\"",
    ] {
        assert!(fixture.contains(needle), "{needle}");
    }
    assert_eq!(fixture.matches("async fn handle_socks4(").count(), 1);
    let service = read_repo("crates/sshboss-service/src/lib.rs");
    let name = "live_proxy_sessions_are_carried_through_socks4_and_socks4a";
    let attr_re = Regex::new(r"((?:#\[[^\n]*\]\s*)+)(?:async )?fn ").unwrap();
    let pos = service.find(&format!("async fn {name}(")).unwrap();
    let snippet = format!("{}async fn ", tail_chars(&service[..pos], 400));
    let head = attr_re.captures(&snippet).unwrap();
    assert!(!head[1].contains("cfg("));
    let windows = read_repo(".github/workflows/windows-build.yml");
    assert!(windows.contains("SSHBOSS_LIVE_PROXY: \"1\""));
    assert!(!windows.contains("paramiko"));
    let end = pos + service[pos..].find("\n    }\n").unwrap();
    let body = &service[pos..end];
    assert!(head_chars(body, 400).contains("std::env::var_os(\"SSHBOSS_LIVE_PROXY\").is_none()"));
    for needle in [
        "ProxyKind::Socks4",
        "\"proxy_method\": \"socks4\"",
        "\"REJECT wrong-userid\"",
        "[(\"localhost\", \"localhost\"), (\"127.0.0.1\", \"127.0.0.1\")]",
    ] {
        assert!(body.contains(needle), "{needle}");
    }
    for wf in ["pull-request-checks.yml", "debian-build.yml"] {
        assert!(read_repo(&format!(".github/workflows/{wf}")).contains("SSHBOSS_LIVE_PROXY: \"1\""));
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "sessions.proxy-settings")
        .unwrap();
    assert!(row["checks"]["service"]
        .as_array()
        .unwrap()
        .contains(&json!(name)));
    assert!(row["gap"].as_str().unwrap().contains("49700ea"));
    assert!(row["verified_on"]["linux"]
        .as_array()
        .unwrap()
        .contains(&json!("service")));
}

#[test]
fn test_the_action_log_redaction_is_pinned() {
    let params = read_repo("crates/sshboss-engine/src/script_params.rs");
    let xml_log = read_repo("crates/sshboss-engine/src/xml_log.rs");
    let store = read_repo("crates/sshboss-engine/src/session_store.rs");
    let service = read_repo("crates/sshboss-service/src/lib.rs");
    assert!(!params.contains("SECRET_SWITCH_PREFIXES"));
    let rule = &params[params.find("fn secret_key_words(").unwrap()
        ..params.find("struct SecretSetting").unwrap()];
    for marker in [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "api_key",
    ] {
        assert!(rule.contains(marker), "{marker}");
    }
    let vault = &service[service.find("fn is_sensitive_vault_field(").unwrap()
        ..service.find("fn is_local_path_vault_field(").unwrap()];
    for marker in ["password", "passphrase", "secret", "token"] {
        assert!(rule.contains(marker));
        assert!(vault.contains(marker));
    }
    assert!(rule.contains("return Some(2);"));
    assert!(params.contains("const BARE_SECRET_SWITCHES"));
    assert!(params.contains("censor_next = secret_words_after(&tok);"));
    let record_call = &xml_log[xml_log.find("pub fn record_call(").unwrap()
        ..xml_log.find("pub fn record_ls(").unwrap()];
    assert_eq!(record_call.matches("&redact_diagnostic_secrets(").count(), 2);
    assert!(!store.contains("Malformed session store line: {trimmed}"));
    assert!(store.contains(
        "Malformed session store line {}: a setting outside a section, or without '='"
    ));
    let loop_pos = store.find("for (index, raw_line) in").unwrap();
    assert!(head_chars(&store[loop_pos..], 3000).contains("index + 1"));
    let store_case_pos = store
        .find("fn malformed_store_is_not_treated_as_empty_and_old_ftps_modes_migrate()")
        .unwrap();
    let store_cases = head_chars(&store[store_case_pos..], 4000);
    assert!(store_cases.contains("Password hunter2"));
    assert!(store_cases.contains("!malformed.contains(\"hunter2\")"));
    for name in [
        "secret_settings_are_redacted_by_their_key_name_in_every_spelling",
        "a_bare_secret_switch_censors_the_next_word",
        "xml_log_call_output_is_recorded_with_secret_settings_redacted",
    ] {
        assert!(xml_log.contains(&format!("fn {name}()")));
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "automation.xml-action-log")
        .unwrap();
    for name in [
        "xml_log_call_output_is_recorded_with_secret_settings_redacted",
        "secret_settings_are_redacted_by_their_key_name_in_every_spelling",
        "a_bare_secret_switch_censors_the_next_word",
    ] {
        assert!(row["checks"]["engine-xml"]
            .as_array()
            .unwrap()
            .contains(&json!(name)));
    }
    assert!(row["gap"].as_str().unwrap().contains("49700ea (L3)"));
    for plat in ["linux", "windows"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-xml")));
    }
    for src in [
        "crates/sshboss-engine/src/script_params.rs",
        "crates/sshboss-engine/src/session_store.rs",
    ] {
        assert!(row["source"].as_array().unwrap().contains(&json!(src)));
    }
}

#[test]
fn test_the_utf16_edit_encoding_case_is_pinned() {
    let editor = read_repo("crates/sshboss-engine/src/editor.rs");
    let text_mode = read_repo("crates/sshboss-engine/src/text_mode.rs");
    let pos = text_mode.find("pub fn is_utf16_label(").unwrap();
    for label in ["\"utf-16\"", "\"utf-16le\"", "\"utf-16be\""] {
        assert!(text_mode[pos..].contains(label));
    }
    assert!(editor.contains("let utf16_explicit = is_utf16_label(explicit_encoding);"));
    assert!(editor.contains(
        "if !opts.allow_binary && !utf16_explicit && !looks_like_text(&original_wire_bytes) {"
    ));
    assert!(editor.contains("Some((text, _)) => uses_pure_crlf(text.as_bytes()),"));
    let fn_pos = editor
        .find("fn edit_reads_a_utf16_file_through_its_explicit_encoding(")
        .unwrap();
    let head = tail_chars(&editor[..fn_pos], 300);
    assert!(Regex::new(r"#\[cfg\(any\(unix, windows\)\)\]\s*#\[tokio::test\]")
        .unwrap()
        .is_match(head));
    assert!(editor.contains(r#"b"c\x00a\x00f\x00\xe9\x00\r\x00\n\x00x\x00""#));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "editing.non-utf8-encodings")
        .unwrap();
    assert!(row["checks"]["engine-editor"]
        .as_array()
        .unwrap()
        .contains(&json!("edit_reads_a_utf16_file_through_its_explicit_encoding")));
    for plat in ["windows", "linux"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-editor")));
    }
    let gap = row["gap"].as_str().unwrap();
    for needle in ["6908e41", "utf-16le", "read from the decoded text"] {
        assert!(gap.contains(needle));
    }
}

#[test]
fn test_the_ca_directory_at_connect_time_is_pinned() {
    let engine = read_repo("crates/sshboss-engine/src/url_and_raw.rs");
    let pos = engine
        .find("async fn a_davs_site_connects_through_the_ca_directory_and_file_raw_settings()")
        .unwrap();
    assert!(engine.contains(
        "async fn webdavs_with_pki(server_config: std::sync::Arc<rustls::ServerConfig>) -> u16 {"
    ));
    assert!(engine.contains("let Ok(mut tls) = acceptor.accept(stream).await else {"));
    assert!(engine
        .contains("connect_gui_site_spec(&spec, config_dir, false, \"en\", None, vault).await"));
    for needle in ["CaCertificateDir=", "CaCertificateFile=", "\"certificate\""] {
        assert!(engine[pos..].contains(needle));
    }
    let manifest = read_repo("crates/sshboss-engine/Cargo.toml");
    assert!(manifest.contains("tokio-rustls.workspace = true"));
    assert!(manifest.contains("rustls.workspace = true"));
    let lock = read_repo("Cargo.lock");
    let lstart = lock.find("name = \"sshboss-engine\"").unwrap();
    let lend = lstart + lock[lstart..].find("\n[[package]]").unwrap();
    assert!(lock[lstart..lend].contains("\"tokio-rustls\","));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "sessions.rawsettings")
        .unwrap();
    assert!(row["checks"]["engine-url-raw"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "a_davs_site_connects_through_the_ca_directory_and_file_raw_settings"
        )));
    for plat in ["linux", "windows", "android"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-url-raw")));
    }
    let gap = row["gap"].as_str().unwrap();
    for needle in ["6908e41", "TLS, not SSH", "another CA"] {
        assert!(gap.contains(needle));
    }
}

#[test]
fn test_the_terminal_resize_repaint_is_pinned() {
    let test = read_repo("ui/tests/TerminalRenderer.test.mjs");
    assert!(test.contains(
        "test('a resize repaints the last frame at the new size before any new frame arrives'"
    ));
    let body = &test[test.find("test('a resize repaints the last frame").unwrap()
        ..test
            .find("test('ResizeObserver on the terminal container")
            .unwrap()];
    for needle in [
        "dom.dom.window.dispatchEvent(new dom.dom.window.Event('resize'));",
        "const after = dom.calls.slice(drawn);",
        "assert.ok(widths.includes(180)",
        "assert.ok(!widths.includes(90)",
        "[[10, 2], [20, 4]]",
        "assert.equal(session.element.width, 180);",
    ] {
        assert!(body.contains(needle));
    }
    let session = read_repo("ui/src/platform/terminal-session.ts");
    let handler = &session[session.find("private readonly handleViewportChange").unwrap()..];
    assert!(head_chars(handler, 600).contains("this.renderer.resizeBackingStore();"));
    assert!(
        handler.find("void this.resize(").unwrap()
            < handler.find("this.renderer.repaint();").unwrap()
    );
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "platform.terminal-and-console")
        .unwrap();
    assert!(row["checks"]["ui-terminal-renderer"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "a resize repaints the last frame at the new size before any new frame arrives"
        )));
    for plat in ["linux", "windows", "android"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("ui-terminal-renderer")));
    }
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("6908e41"));
    assert!(!gap.contains("remains the page's half"));
}

#[test]
fn test_the_telnet_and_command_proxy_kinds_are_pinned() {
    let proxy = read_repo("crates/sshboss-proto/src/proxy.rs");
    let telnet = &proxy[proxy
        .find("async fn a_telnet_proxy_is_sent_the_connect_line_and_relays_both_ways")
        .unwrap()..proxy.find("const COMMAND_RELAY").unwrap()];
    for needle in [
        "None => format!(\"connect 127.0.0.1 {target_port}\\r\\n\")",
        ".replace(\"%host\", \"127.0.0.1\").replace(\"%port\", &target_port.to_string())",
        "assert_eq!(line, expected);",
        "assert_eq!(&heard, b\"through the line\");",
    ] {
        assert!(telnet.contains(needle));
    }
    let command = &proxy[proxy
        .find("async fn a_local_command_proxy_carries_the_stream_through_the_command_it_spawns")
        .unwrap()
        ..proxy
            .find("fn socks5_packet_round_trips_ipv4_domain_ipv6_and_rejects_wildcard")
            .unwrap()];
    for needle in [
        "kind: ProxyKind::LocalCommand",
        "connect_stream_maybe_proxied(\"127.0.0.1\", target_port, Some(&config)",
        "stream.write_all(b\"through the command\").await.unwrap();",
        "assert_eq!(&heard, b\"through the command\");",
        "\"127.0.0.1;id\"",
        "Ok(_stream) => panic!(\"a destination with shell syntax in it is refused before anything is spawned\"),",
        "assert!(refused.to_string().contains(\"unsafe\"",
    ] {
        assert!(command.contains(needle));
    }
    let engine = read_repo("crates/sshboss-engine/tests/sftp_live_cases.rs");
    let case =
        &engine[engine.find("async fn test_an_sftp_session_runs_through_a_local_command_proxy").unwrap()..];
    for needle in [
        "kind: ProxyKind::LocalCommand",
        "SftpClientSession::connect(ProtocolScheme::Sftp, &cfg, None, 0)",
        "run_line_captured(&mut interp, \"ls /home/tester/by-command\")",
        "assert!(out.contains(\"through-the-command.txt\")",
    ] {
        assert!(case.contains(needle));
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "sessions.proxy-settings")
        .unwrap();
    for name in [
        "a_telnet_proxy_is_sent_the_connect_line_and_relays_both_ways",
        "a_local_command_proxy_carries_the_stream_through_the_command_it_spawns",
    ] {
        assert!(row["checks"]["proto-proxy"]
            .as_array()
            .unwrap()
            .contains(&json!(name)));
    }
    assert!(row["checks"]["engine-sftp"]
        .as_array()
        .unwrap()
        .contains(&json!("test_an_sftp_session_runs_through_a_local_command_proxy")));
    for plat in ["linux", "windows", "android"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("proto-proxy")));
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-sftp")));
    }
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("32e1974"));
    assert!(!gap.contains("have no live server here"));
}

#[test]
fn test_the_sftp_edit_round_trip_is_pinned() {
    let editor = read_repo("crates/sshboss-engine/src/editor.rs");
    let case = &editor
        [editor
            .find("async fn edit_round_trips_a_windows_1252_file_through_sftp")
            .unwrap()..];
    for needle in [
        "SftpClientSession::connect(ProtocolScheme::Sftp, &connect(), None, 0)",
        r#"sshboss_proto::upload_bytes(&session, "/home/tester/notes.txt", b"caf\xe9\r\n""#,
        "encoding: \"windows-1252\".to_string()",
        "eol: \"preserve\".to_string()",
        "let refused = edit_remote_file(&session, \"/home/tester/notes.txt\", &opts",
        "expect_err(\"without the acknowledgement the save is refused by the upload guard\")",
        "assert!(error.contains(\"Unguarded SFTP/FTP uploads are disabled\"), \"{error}\");",
        "assert!(error.contains(\"option sftpriskypublish on\"), \"the refusal says what to do: {error}\");",
        "let opts = EditOptions { sftp_risky_publish: true, ..opts };",
        r#"assert_eq!(untouched, b"caf\xe9\r\n".to_vec(), "the refusal left the file as it was");"#,
        "expect(\"second SFTP session\")",
        r#"assert_eq!(read_back, b"caf\xe9\r\nn\xe9w\r\n".to_vec());"#,
    ] {
        assert!(case.contains(needle), "{needle}");
    }
    assert!(editor.contains(
        "    force: bool,\n    sftp_risky_publish: bool,\n    ftp_risky_publish: bool,\n    encode_edited: &E,"
    ));
    assert_eq!(editor.matches("opts.sftp_risky_publish,\n").count(), 2);
    assert!(editor.contains(
        "        sftp_risky_publish,\n        ftp_risky_publish,\n        ..TransferFlags::default()"
    ));
    assert!(editor.contains(
        ".map_err(|e| format!(\"{e}; the edited copy is kept at '{}'.\", temp_path.display()))?;"
    ));
    let script = read_repo("crates/sshboss-engine/src/script.rs");
    let cmd_edit = &script[script.find("async fn cmd_edit(&mut self").unwrap()
        ..script.find("async fn cmd_etag(&mut self").unwrap()];
    assert!(cmd_edit.contains("sftp_risky_publish: self.sftp_risky_publish,"));
    assert!(script.contains(
        "Saving an existing file over\\n  SFTP needs 'option sftpriskypublish on' and over FTP 'option\\n  ftpriskypublish on', as a 'put' does."
    ));
    let webdav = &editor[editor
        .find("async fn edit_round_trips_a_windows_1252_file_through_webdav")
        .unwrap()
        ..editor
            .find("async fn edit_round_trips_a_windows_1252_file_through_sftp")
            .unwrap()];
    assert!(webdav.contains(r#"assert_eq!(read_back, b"caf\xe9\r\nn\xe9w\r\n".to_vec());"#));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "editing.encoding-policy")
        .unwrap();
    assert!(row["checks"]["engine-editor"]
        .as_array()
        .unwrap()
        .contains(&json!("edit_round_trips_a_windows_1252_file_through_sftp")));
    for plat in ["linux", "windows", "android"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-editor")));
    }
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("32e1974"));
    assert!(!gap.contains("SFTP/FTP/SCP edit round trips use the local session double"));
}

#[test]
fn test_the_console_command_wiring_is_pinned() {
    let script = read_repo("crates/sshboss-engine/tests/script_engine_cases.rs");
    let aliases = &script[script
        .find("async fn test_the_help_exit_and_delsession_aliases_and_the_show_answer")
        .unwrap()
        ..script
            .find("async fn test_lock_unlock_property_and_etag_run_against_a_webdav_server")
            .unwrap()];
    for needle in [
        "for alias in [\"?\", \"man\"] {",
        "assert_eq!(out, help, \"'{alias}' is 'help'\");",
        "for alias in [\"quit\", \"end\", \"bye\"] {",
        "assert!(interp.should_exit(), \"'{alias}' is 'exit'\");",
        "-password=hush-hush",
        "assert!(!text.contains(\"hush-hush\")",
        "Some(\"hush-hush\"), \"the password comes back under sessions.key\"",
        "assert!(store.find(\"demo\").is_none()",
        "run_line(&mut interp, \"show\").await",
        "assert!(out.contains(\"SFTP subsystem\")",
    ] {
        assert!(aliases.contains(needle), "{needle}");
    }
    let locks = &script[script
        .find("async fn test_lock_unlock_property_and_etag_run_against_a_webdav_server")
        .unwrap()..];
    for needle in [
        "DavTestServer::start(",
        "open dav://testuser:testpass@127.0.0.1:{port}/",
        "lock /notes.txt -timeout=60",
        "assert!(out.contains(\"Locked /notes.txt with token\")",
        ".expect_err(\"a tokenless write meets the lock\");",
        "assert!(refused.to_string().contains(\"423\")",
        "assert!(ok, \"the upload under the lock carries the token: {out}\");",
        "assert!(!ok, \"a second lock is refused: {out}\");",
        "property /notes.txt -set=Colour=blue",
        "assert!(out.contains(\"Colour=blue\")",
        "etag /notes.txt -get",
        "assert!(out.contains(\"No ETag\")",
        "assert!(out.contains(\"Unlocked /notes.txt.\")",
        ".expect(\"the unlocked path takes the stranger's write\");",
    ] {
        assert!(locks.contains(needle), "{needle}");
    }
    let sftp = read_repo("crates/sshboss-engine/tests/sftp_live_cases.rs");
    let case = &sftp[sftp
        .find("async fn test_the_md_del_and_sync_aliases_and_attr_run_against_a_server")
        .unwrap()
        ..sftp
            .find("async fn test_open_by_name_resolves_a_stored_site_to_the_mock_server")
            .unwrap()];
    for needle in [
        "\"md /home/tester/made-by-alias\"",
        "\"attr /home/tester/gone.txt\"",
        "\"SizeBytes:   10\"",
        "\"del /home/tester/gone.txt\"",
        "assert!(sftp.stat(\"/home/tester/gone.txt\").await.unwrap().is_none()",
        "assert_eq!(alias, canonical, \"'sync' is 'synchronize'\");",
    ] {
        assert!(case.contains(needle), "{needle}");
    }
    let by_name = &sftp[sftp
        .find("async fn test_open_by_name_resolves_a_stored_site_to_the_mock_server")
        .unwrap()..];
    for needle in [
        "savesession mock sftp://tester@127.0.0.1:{port}/ -password=correct-horse-battery",
        "assert!(!text.contains(\"correct-horse-battery\")",
        "open mock -hostkey={host_sha256}",
        "\"ls /home/tester\"",
        "\"open nowhere\"",
    ] {
        assert!(by_name.contains(needle), "{needle}");
    }
    let editor = read_repo("crates/sshboss-engine/src/editor.rs");
    let limit = &editor
        [editor
            .find("async fn edit_refuses_a_file_over_editmaxsize_unless_forced")
            .unwrap()..];
    for needle in [
        "max_size: 4",
        "which exceeds 'editmaxsize' (4 bytes); pass '-force' to edit anyway.",
        "the editor never ran: the file is as it was",
        "opts.force = true;",
        r#"b"caf\xc3\xa9\nn\xc3\xa9w\n""#,
    ] {
        assert!(limit.contains(needle), "{needle}");
    }
    let inventory = load_inventory();
    let additions: BTreeMap<&str, &Value> = inventory["sshboss_additions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["name"].as_str().unwrap(), e))
        .collect();
    for name in [
        "edit",
        "show",
        "del, md, sync, quit, end, ?, delsession",
        "attr",
        "backup",
        "savesession / rmsession",
        "sessions",
        "presets / savepreset / rmspreset",
    ] {
        assert_eq!(additions[name]["status"], "verified", "{name}");
        assert!(!additions[name]["checks"].as_object().unwrap().is_empty());
        for plat in ["linux", "windows", "android"] {
            assert!(!additions[name]["verified_on"][plat]
                .as_array()
                .unwrap()
                .is_empty());
        }
    }
    for name in ["lock / unlock / property", "etag"] {
        assert_eq!(additions[name]["status"], "verified", "{name}");
        for c in [
            "test_lock_unlock_property_and_etag_run_against_a_webdav_server",
            "test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405",
        ] {
            assert!(additions[name]["checks"]["engine-script"]
                .as_array()
                .unwrap()
                .contains(&json!(c)));
        }
        let notes = additions[name]["notes"].as_str().unwrap();
        assert!(!notes.contains("What no runnable suite drives"));
        assert!(!notes.contains("no platform has runnable evidence"));
    }
    assert!(additions["edit"]["checks"]["engine-editor"]
        .as_array()
        .unwrap()
        .contains(&json!("edit_round_trips_a_windows_1252_file_through_sftp")));

    let transfer = read_repo("crates/sshboss-engine/src/transfer.rs");
    let resume = &transfer[transfer.find("async fn download_ordinary_resume(").unwrap()
        ..transfer.find("pub async fn download_single_file(").unwrap()];
    assert!(resume.contains("if partial_path.as_os_str() != local_dest.as_os_str() {"));
    assert!(resume.contains(
        "consumed_checkpoint = sshboss_platform::file_identity(&input).map(|id| (partial_path, id));"
    ));
    assert!(resume.contains("sshboss_platform::remove_private_file_if_same(partial_path, id);"));
    assert!(
        resume.find("Cannot publish resumed file").unwrap()
            < resume
                .find("remove_private_file_if_same(partial_path, id)")
                .unwrap()
    );
    assert!(sftp.contains("the consumed checkpoint goes once the destination holds the whole file"));

    let conditions = &script[script
        .find("async fn test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405")
        .unwrap()..];
    for needle in [
        "no_lock: true",
        "etag /cond.txt -match=",
        "a stale If-Match earns the server",
        "\"and on a delete: {out}\"",
        "Cleared ETag precondition on /cond.txt.",
        "-nomatch={tag}",
        "\"a stale If-None-Match allows it: {out}\"",
        "\"mv /move.txt /moved.txt\"",
        "expect_err(\"a stranger's move under the lock\")",
        "\"rm /theirs.txt\"",
        "\"and a move: {out}\"",
        "[\"lock /plain.txt\", \"unlock /plain.txt -token=opaquelocktoken:probe\", \"property /plain.txt -set=Colour=blue\"]",
        "\"'{line}' meets the server's 405: {out}\"",
    ] {
        assert!(conditions.contains(needle), "{needle}");
    }

    let modes = &script[script
        .find("async fn test_option_resume_modes_decide_staging_through_the_interpreter")
        .unwrap()..];
    for needle in [
        "drop_every_get: \"/photos/every.bin\".to_string()",
        "\"option resume off\"",
        "\"option resume 1024\"",
        "\"option resume on\"",
        "\"off transfers without a staging file: {:?}\", stages()",
        "\"a threshold above the size stages nothing: {:?}\", stages()",
        "\"on stages under the checkpoint name: {kept:?}\"",
        "a resumed attempt cut again keeps the checkpoint: {kept:?}",
    ] {
        assert!(modes.contains(needle), "{needle}");
    }
    let s3 = read_repo("crates/sshboss-test-support/src/s3_server.rs");
    assert!(s3.contains("std::env::var(\"SSHBOSS_TEST_DROP_EVERY\")"));
    assert!(s3.contains("drop_every_get"));
    let dav = read_repo("crates/sshboss-test-support/src/dav_server.rs");
    assert!(dav.contains("std::env::var(\"SSHBOSS_TEST_NO_LOCK\").as_deref() == Ok(\"1\")"));
    assert!(dav.matches("no_lock").count() >= 3);
    let resume_modes = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "transfer.resume-modes")
        .unwrap();
    assert!(resume_modes["checks"]["engine-script"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "test_option_resume_modes_decide_staging_through_the_interpreter"
        )));

    let backup = &script[script
        .find("async fn backup_export_then_import_restores_the_stored_sites_under_the_backup_password")
        .unwrap()
        ..script
            .find("async fn versions_lists_an_s3_objects_versions_through_the_interpreter")
            .unwrap()];
    for needle in [
        "out.contains(\"Syntax: backup export <file> | import <file>.\")",
        "assert!(!ok, \"without the independent password the export is refused: {out}\");",
        "interp.set_backup_password(Zeroizing::new(\"independent-backup-passphrase\".to_string()));",
        "Full backup exported to",
        "bytes.windows(9).any(|window| window == b\"hush-hush\")",
        "out.contains(\"Cannot restore backup from\")",
        "Full backup restored from",
        "Some(\"hush-hush\"), \"with its password\"",
    ] {
        assert!(backup.contains(needle), "{needle}");
    }
    assert!(!tail_chars(&script, 6000).contains("set_var("));
    let versions = &script[script
        .find("async fn versions_lists_an_s3_objects_versions_through_the_interpreter")
        .unwrap()..];
    for needle in [
        "S3TestServer::start(S3ServerConfig {",
        "seed_photos: true",
        "\"open s3://AKIDTEST:testsecret42@127.0.0.1:{port}/photos -hostkey=*\"",
        "\"Syntax: versions [<object-or-prefix>]\"",
        "No S3 object versions found for '/photos/absent.bin'.",
        "rows[0].starts_with(\"latest\") && rows[0].contains(\"  14  \")",
        "rows[1].starts_with(\"version\") && rows[1].contains(\"  5  \")",
        "assert_ne!(ids[0], ids[1]",
    ] {
        assert!(versions.contains(needle), "{needle}");
    }
    assert!(additions["backup"]["checks"]["engine-script"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "backup_export_then_import_restores_the_stored_sites_under_the_backup_password"
        )));
    let full_backup = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "backup.full-export-import")
        .unwrap();
    assert!(full_backup["checks"]["engine-script"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "backup_export_then_import_restores_the_stored_sites_under_the_backup_password"
        )));

    let staged = &script[script
        .find("async fn get_and_rm_honour_versionid_and_two_versions_keep_separate_resume_stages")
        .unwrap()..];
    for needle in [
        "drop_next_get: \"/photos/big.bin\".to_string()",
        "\"get /photos/notes.txt -versionid={older} {tmp_text}/old.txt\"",
        "assert_eq!(std::fs::read(tmp.path().join(\"old.txt\")).unwrap(), b\"first\", \"as it was\")",
        "assert_eq!(std::fs::read(tmp.path().join(\"new.txt\")).unwrap(), b\"second, longer\"",
        "assert!(!ok && out.contains(\"does not exist\"), \"{out}\")",
        ".filter(|name| name.starts_with(\"big.bin.filepart.v\"))",
        "assert!(kept_len > 0 && kept_len < 100 * 1024",
        "assert_eq!(newest_bytes, vec![b'b'; 100 * 1024]",
        "assert_eq!(stages(), kept,",
        "assert_eq!(std::fs::read(tmp.path().join(\"big.bin\")).unwrap(), vec![b'a'; 100 * 1024]",
        "a completed resume leaves no checkpoint",
        "assert!(ok, \"the older version downloads again from nothing: {out}\");",
        "\"rm /photos/notes.txt -versionid={newest}\"",
        "assert_eq!(left, vec![older.clone()]",
        "rows[0].starts_with(\"delete marker\") && rows[0].contains(\"  -  \")",
    ] {
        assert!(staged.contains(needle), "{needle}");
    }
    assert_eq!(additions["S3 object versions"]["status"], "verified");
    assert_eq!(
        additions["S3 object versions"]["checks"]["engine-script"],
        json!([
            "versions_lists_an_s3_objects_versions_through_the_interpreter",
            "get_and_rm_honour_versionid_and_two_versions_keep_separate_resume_stages"
        ])
    );
    for plat in ["linux", "windows", "android"] {
        assert_eq!(
            additions["S3 object versions"]["verified_on"][plat],
            json!(["engine-script", "proto-dav-s3"])
        );
    }
    assert!(!additions["S3 object versions"]["notes"]
        .as_str()
        .unwrap()
        .contains("What no runnable suite drives"));
    assert_eq!(
        inventory["sshboss_additions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["status"] == "verified")
            .count(),
        13
    );
    assert_eq!(
        inventory["sshboss_additions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["status"] == "partial")
            .count(),
        0
    );
}

#[test]
fn test_the_live_scp_case_on_the_android_host_is_pinned() {
    let workflow = read_repo(".github/workflows/android-build.yml");
    let start = workflow
        .find("Run the live SCP tree case against the real scp on this host")
        .unwrap();
    let end = start
        + workflow[start..]
            .find("- name: Enable emulator acceleration")
            .unwrap();
    let step = &workflow[start..end];
    assert!(step.contains("SSHBOSS_LIVE_SCP: \"1\""));
    assert!(step.contains(
        "--require-one-test cargo test -p sshboss-service --lib tests::live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp -- --exact"
    ));
    let signed = &workflow[workflow.find("name: Signed Android release APK").unwrap()..];
    assert!(!signed.contains("python3-paramiko"));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "scp.curl-file-transfer")
        .unwrap();
    assert!(row["verified_on"]["android"]
        .as_array()
        .unwrap()
        .contains(&json!("service")));
    for s in ["engine-scp", "proto-scp", "proto-ssh"] {
        assert!(row["verified_on"]["android"]
            .as_array()
            .unwrap()
            .contains(&json!(s)));
    }
    assert!(!row["verified_on"]["windows"]
        .as_array()
        .unwrap()
        .contains(&json!("service")));
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("32e1974"));
    assert!(!gap.contains("Windows and Android cite the unit cases only"));
}

#[test]
fn test_the_refused_drop_hand_off_is_pinned() {
    let lib = read_repo("crates/sshboss-tauri/src/lib.rs");
    let deliver = &lib[lib.find("pub fn deliver_drop_paths(").unwrap()
        ..lib.find("#[cfg(test)]\nmod tests {").unwrap()];
    for needle in [
        "emit: impl FnOnce(&str, serde_json::Value) -> Result<(), String>",
        "emit(\"native:file-drop\", payload)",
        "\"Warning: a drop of {} path(s) could not be handed to the page ({error}); nothing will be queued for it.\",",
        "paths.len()",
    ] {
        assert!(deliver.contains(needle));
    }
    assert!(!deliver[deliver.find("Err(error)").unwrap()..].contains("to_string_lossy()"));
    let handler = &lib[lib
        .find("tauri::DragDropEvent::Drop { paths, position }")
        .unwrap()..lib.find(".invoke_handler(").unwrap()];
    assert!(handler.contains(
        "deliver_drop_paths(|name, payload| window.emit(name, payload).map_err(|e| e.to_string()), &paths, (position.x, position.y))"
    ));
    assert!(handler.contains("eprintln!(\"{warning}\");"));
    let case_pos = lib
        .find("fn a_refused_drop_hand_off_is_reported_with_the_count_and_the_reason_and_never_a_path")
        .unwrap();
    let case = head_chars(&lib[case_pos..], 2500);
    for needle in [
        "deliver_drop_paths(|_, _| Err(\"webview gone\".to_string()), &paths, (10.0, 20.0))",
        "assert!(!warning.contains(\"secret-plan\")",
        "assert_eq!(payload[\"paths\"], json!([",
        "assert!(delivered.is_none()",
    ] {
        assert!(case.contains(needle));
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "gui.native-path-drop")
        .unwrap();
    assert!(row["checks"]["shell-bridge"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "a_refused_drop_hand_off_is_reported_with_the_count_and_the_reason_and_never_a_path"
        )));
    for plat in ["linux", "windows"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("shell-bridge")));
    }
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("32e1974"));
    assert!(!gap.contains("has never been produced"));
}

#[test]
fn test_the_proxy_isolation_end_to_end_is_pinned() {
    let source = read_repo("crates/sshboss-engine/src/url_and_raw.rs");
    let case = &source[source
        .find("async fn a_proxied_sites_traffic_is_seen_by_the_relay_and_a_bypassed_spelling_is_not")
        .unwrap()
        ..source
            .find("fn invalid_proxy_policy_does_not_silently_choose_bypass_or_default_port")
            .unwrap()];
    for needle in [
        "start_mock_ssh_server_with(\n            0x82,",
        "credentials: \"proxyuser:proxypass\".to_string()",
        "(\"socks5\", TestProxyKind::Socks5, ProxyKind::Socks5)",
        "(\"http\", TestProxyKind::Http, ProxyKind::HttpConnect)",
        "build_proxy_config(&policy(\"127.0.0.1\")).expect(\"a valid policy\").expect(\"the policy names the relay\")",
        "SftpClientSession::connect(ProtocolScheme::Sftp, &ssh_cfg(\"127.0.0.1\", Some(through)), None, 0)",
        "assert_eq!(line, format!(\"CONNECT 127.0.0.1:{ssh_port}\"), \"{kind}: {seen:?}\");",
        "assert!(seen.iter().any(|s| s == \"AUTH proxyuser\")",
        "excluded.raw_fields.insert(\"proxy_exclude\".into(), \"localhost\".into());",
        "assert!(bypassed.is_none(), \"{kind}: the exclude list names this spelling\");",
        "assert!(stray.is_empty(), \"{kind}: nothing reached the relay for the bypassed spelling: {stray:?}\");",
        "assert_eq!(line, format!(\"CONNECT localhost:{ssh_port}\"), \"{kind}\");",
    ] {
        assert!(case.contains(needle), "{needle}");
    }
    assert!(!case.contains("DavTestServer"));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "security.proxy-isolation")
        .unwrap();
    assert!(row["checks"]["engine-url-raw"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "a_proxied_sites_traffic_is_seen_by_the_relay_and_a_bypassed_spelling_is_not"
        )));
    for plat in ["linux", "windows", "android"] {
        assert!(row["verified_on"][plat]
            .as_array()
            .unwrap()
            .contains(&json!("engine-url-raw")));
    }
    let gap = row["gap"].as_str().unwrap();
    assert!(gap.contains("32e1974"));
    assert!(!gap.contains("What remains is isolation observed end to end"));
}

#[test]
fn test_the_synchronize_acknowledgement_is_pinned() {
    let engine = read_repo("crates/sshboss-engine/src/transfer.rs");
    let service = read_repo("crates/sshboss-service/src/lib.rs");
    let gui = read_repo("source/gui/web/index.html");
    assert!(engine.contains("pub enum StagedPublish {\n    Sftp,\n    Ftp,\n}"));
    assert!(engine.contains("pub fn staged_publish_for(scheme: ProtocolScheme) -> Option<StagedPublish> {"));
    assert!(engine.contains(
        "ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh => Some(StagedPublish::Sftp),"
    ));
    assert!(engine.contains(
        "ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes => Some(StagedPublish::Ftp),"
    ));
    let guard = &engine[engine.find("pub async fn upload_single_file(").unwrap()
        ..engine
            .find("pub async fn download_directory_recursive(")
            .unwrap()];
    assert!(guard.contains(
        "    if staged_publish_for(session.scheme()).is_some()\n        && !flags.no_clobber && !flags.ftp_risky_publish && !flags.sftp_risky_publish {"
    ));
    assert_eq!(guard.matches("staged_publish_for(").count(), 1);
    assert!(service.contains(
        "if opts.mode != sshboss_engine::sync_planner::SyncMode::Local {\n            match Self::staged_publish_acknowledgement(&body, session.scheme()) {"
    ));
    assert_eq!(service.matches("fn staged_publish_acknowledgement(").count(), 1);
    assert!(service.contains(
        "let Some(publish) = sshboss_engine::transfer::staged_publish_for(scheme) else {"
    ));
    assert!(service.contains(
        "if !body.get(\"accept_staged_publish_risk\").and_then(Value::as_bool).unwrap_or(false) {"
    ));
    assert!(service.contains("\"staged_publish_risk\": true,"));
    assert!(service.contains("fn a_synchronize_acknowledgement_follows_the_guards_scheme_list()"));
    assert!(service.contains(
        "fn a_gui_synchronize_over_sftp_is_acknowledged_once_then_publishes_through_the_guard()"
    ));
    assert!(service.contains(
        "let download = svc.dispatch_async(run(json!({\"tab\": id, \"local_dir\": local, \"remote_dir\": \"/sync\", \"mode\": \"local\"}))).await;"
    ));
    assert!(gui.contains("if (result && result.staged_publish_risk) {"));
    assert!(gui.contains("settings.accept_staged_publish_risk = true;"));
    let run_start = gui.find("async function runSynchronization() {").unwrap();
    let run = &gui[run_start..run_start + gui[run_start..].find("\n  }\n").unwrap()];
    assert_eq!(run.matches("apiPost('/api/sync/run', settings)").count(), 3);
    for loc in ["en", "es", "fr", "de"] {
        let catalog: Value =
            serde_json::from_str(&read_repo(&format!("source/gui/locales/{loc}.json"))).unwrap();
        assert!(catalog.as_object().unwrap().contains_key(
            "Publishing over SFTP, SCP, SSH or FTP replaces existing files through the server's staged mode; another file may be overwritten. Continue?"
        ));
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "sync.one-way")
        .unwrap();
    for name in [
        "a_synchronize_acknowledgement_follows_the_guards_scheme_list",
        "a_gui_synchronize_over_sftp_is_acknowledged_once_then_publishes_through_the_guard",
    ] {
        assert!(row["checks"]["service"]
            .as_array()
            .unwrap()
            .contains(&json!(name)));
    }
    let audit = read_repo("docs/incomplete-feature-audit-376d5f5.md");
    assert!(audit.contains("| O14 |"));
    assert!(audit.contains("### O14 -"));
}

#[test]
fn test_the_kerberos_expired_ticket_and_cross_realm_case_is_pinned() {
    let script = read_repo("tools/live_kerberos_ci.sh");
    for needle in [
        "partner_realm=PARTNER.TEST",
        "untrusted_realm=UNTRUSTED.TEST",
        "kadmin.local -r \"$partner_realm\" -q \"addprinc -pw $xrealm_pw krbtgt/$realm@$partner_realm\"",
        "kadmin.local -r \"$realm\" -q \"addprinc -pw $xrealm_pw krbtgt/$realm@$partner_realm\"",
        "krb5kdc -n -r \"$realm\" -r \"$partner_realm\" -r \"$untrusted_realm\"",
        "KRB5CCNAME=\"FILE:$root/expired.ccache\" kinit -l 1s -k -t \"$root/user.keytab\"",
        "export SSHBOSS_KRB_EXPIRED_CACHE=\"FILE:$root/expired.ccache\"",
        "export SSHBOSS_KRB_PARTNER_CACHE=\"FILE:$root/partner.ccache\"",
        "export SSHBOSS_KRB_PARTNER_UNMAPPED_CACHE=\"FILE:$root/partner-other.ccache\"",
        "export SSHBOSS_KRB_UNTRUSTED_CACHE=\"FILE:$root/untrusted.ccache\"",
        "--test-threads=1",
    ] {
        assert!(script.contains(needle), "{needle}");
    }
    assert!(!script.contains("krbtgt/$realm@$untrusted_realm"));
    let rust = read_repo("crates/sshboss-engine/tests/live_kerberos.rs");
    for needle in [
        "async fn live_kerberos_expired_ticket_and_cross_realm_trust()",
        "\"expired credentials must not authenticate\"",
        "\"foreign realm without a shared krbtgt trust key must not authenticate\"",
        "\"unmapped principal of a trusted realm must not authenticate\"",
        "krbtgt/PARTNER.TEST@PARTNER.TEST",
        "krbtgt/SSHBOSS.TEST@PARTNER.TEST",
        "host/sshboss-fixture.invalid@SSHBOSS.TEST",
    ] {
        assert!(rust.contains(needle), "{needle}");
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "security.gssapi-and-tunnels")
        .unwrap();
    assert!(row["checks"]["engine-kerberos"]
        .as_array()
        .unwrap()
        .contains(&json!("live_kerberos_expired_ticket_and_cross_realm_trust")));
    assert!(!row["gap"]
        .as_str()
        .unwrap()
        .contains("Expired tickets, cross-realm trust"));
    assert!(!row["notes"]
        .as_str()
        .unwrap()
        .contains("no cross-realm trust and no expired ticket ran anywhere"));
    let audit = read_repo("docs/incomplete-feature-audit-376d5f5.md");
    assert!(audit.contains("| O9 |"));
    assert!(audit.contains("### O9 -"));
}

#[test]
fn test_o12_webdav_preset_round_trip_and_option_verified_are_pinned() {
    let script_rs = read_repo("crates/sshboss-engine/src/script.rs");
    for needle in [
        "if spec.preset_name.eq_ignore_ascii_case(\"off\")",
        "store.match_transfer(",
        "fn parse_transfer_command_args_for_item(",
    ] {
        assert!(script_rs.contains(needle));
    }
    assert!(read_repo("crates/sshboss-engine/tests/script_engine_cases.rs").contains(
        "async fn test_transfer_preset_drives_ascii_and_loads_with_the_site_over_webdav()"
    ));
    let inventory = load_inventory();
    assert_eq!(inventory["commands"]["option"]["status"], "verified");
    for cid in ["transfer.ascii-automatic", "transfer.presets"] {
        let row = inventory["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == cid)
            .unwrap();
        assert!(!row["checks"].as_object().unwrap().contains_key("live-dav"));
        assert!(row["checks"]["engine-script"]
            .as_array()
            .unwrap()
            .contains(&json!(
                "test_transfer_preset_drives_ascii_and_loads_with_the_site_over_webdav"
            )));
        for plat in ["linux", "windows", "android"] {
            assert!(!row["verified_on"][plat]
                .as_array()
                .unwrap()
                .contains(&json!("live-dav")));
        }
    }
    assert!(read_repo("docs/incomplete-feature-audit-376d5f5.md").contains("### O12 -"));
}

#[test]
fn test_o11_every_named_automation_action_case_is_pinned() {
    let service_rs = read_repo("crates/sshboss-service/src/lib.rs");
    for needle in [
        "async fn every_named_automation_action_runs_against_its_fixture_and_answers_its_route()",
        "svc.dispatch_automation_async(&wire)",
        "crate::automation_script::ACTIONS",
        "seen_actions, expected",
    ] {
        assert!(service_rs.contains(needle));
    }
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "automation.literal-gui-command")
        .unwrap();
    assert!(row["checks"]["service"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "every_named_automation_action_runs_against_its_fixture_and_answers_its_route"
        )));
    assert!(!row["gap"]
        .as_str()
        .unwrap()
        .contains("what is left is the per-command evidence"));
    assert!(read_repo("docs/incomplete-feature-audit-376d5f5.md").contains("### O11 -"));
}

#[test]
fn test_o10_saf_chunked_append_and_resume_refusal_are_pinned() {
    let platform_rs = read_repo("crates/sshboss-platform/src/lib.rs");
    for needle in [
        "fn supports_saf_append(&self) -> bool",
        "fn append_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError>",
        "fn saf_chunked_append_streams_onto_existing_and_creates_missing_without_whole_reads()",
    ] {
        assert!(platform_rs.contains(needle));
    }
    assert!(read_repo("crates/sshboss-engine/src/transfer.rs")
        .contains("pub fn append_staged_file_to_saf("));
    let service_rs = read_repo("crates/sshboss-service/src/lib.rs");
    assert!(service_rs.contains(
        "async fn saf_session_append_downloads_in_binary_and_ascii_uploads_from_saf_and_enforces_risk_and_caps()"
    ));
    assert!(!service_rs.contains("VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS"));
    let inventory = load_inventory();
    let row = inventory["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "platform.android-saf-session-transfers")
        .unwrap();
    assert!(row["checks"]["platform-saf"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "saf_chunked_append_streams_onto_existing_and_creates_missing_without_whole_reads"
        )));
    assert!(row["checks"]["service"]
        .as_array()
        .unwrap()
        .contains(&json!(
            "saf_session_append_downloads_in_binary_and_ascii_uploads_from_saf_and_enforces_risk_and_caps"
        )));
    assert!(read_repo("docs/incomplete-feature-audit-376d5f5.md").contains("### O10 -"));
}

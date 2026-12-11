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
    sshboss_xtask::read_text_lf(repo_root().join(rel))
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
        .contains("live-kerberos-ci"));
    assert!(read_repo(".github/workflows/debian-build.yml").contains("cargo xtask live-kerberos-ci"));
    let script = read_repo("crates/sshboss-xtask/src/live_kerberos_ci.rs");
    assert!(script.contains("\"--ignored\""));
    assert!(script.contains("\"live_kerberos\""));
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
    assert_eq!(declared.len(), 12);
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
    let smoke = read_repo("crates/sshboss-xtask/src/android_emulator_cases.rs");
    for case in ["verifyAndroidFailedShareRetained", "verifyAndroidIncomingShareIntent"] {
        assert!(smoke.contains(&format!("pub fn {case}(")));
    }
    assert!(smoke.contains("\"share-fail\" => verifyAndroidFailedShareRetained(cdp),"));
    assert!(smoke.contains("\"share-intent\" => verifyAndroidIncomingShareIntent(cdp),"));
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
    let smoke = read_repo("crates/sshboss-xtask/src/android_emulator_cases.rs");
    assert!(smoke.contains("pub fn verifyAndroidInterruptedImportRecovered("));
    assert!(smoke.contains(
        "\"interruption-recover\" => verifyAndroidInterruptedImportRecovered(cdp),"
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
    let smoke = read_repo("crates/sshboss-xtask/src/android_emulator_cases.rs");
    let sm_start = smoke.find("pub fn verifyAndroidSiteManager(").unwrap();
    let sm_end = sm_start + smoke[sm_start..].find("\nfn verifyNavigationGuard(").unwrap();
    let phase = &smoke[sm_start..sm_end];
    for needle in [
        "await loadSessions();",
        "renderSites();",
        "getElementById('siteSearchInput')",
        "getElementById('siteSortSelect')",
        "sortBox.value = 'recent'",
        "filterBox.value = 'teamwork'",
        "'No matching sessions.'",
        "\"scan_only\": true",
        "\"fingerprint\": fingerprint",
        "\"names\": [\"imported-alpha\", \"imported-beta\"]",
        "stale_err.status != Some(409)",
    ] {
        assert!(phase.contains(needle), "{needle}");
    }
    assert!(!phase.contains("\"/api/vault/import\""));
    assert!(!phase.contains("\"/api/vault/export\""));
    assert!(smoke.contains("\"siteFilterSort\": true"));
    assert!(smoke.contains("\"siteImport\": true"));
    let rt_start = smoke
        .find("pub fn verifyAndroidKeySessionRoundTrip(")
        .unwrap();
    let rt_end = rt_start
        + smoke[rt_start..]
            .find("\npub fn verifyAndroidBackupAcrossVaults(")
            .unwrap();
    let roundtrip = &smoke[rt_start..rt_end];
    for needle in [
        "vault_state(cdp)? != \"locked\"",
        "\"/api/vault/export\"",
        "\"/api/vault/import\"",
        "\"plain_text\": false",
        "wrong_pw.status != Some(400)",
        "\"/api/tabs/open\"",
        "active_refusal.status != Some(409)",
        "\"/api/tabs/close\"",
        "Some(2)",
        "port_of(alpha) != Some(2222)",
        "port_of(beta) != Some(22)",
        "\"importRefusedWhileConnected\": true",
    ] {
        assert!(roundtrip.contains(needle), "{needle}");
    }
    assert!(!roundtrip.contains("{exported}"));
    assert!(smoke.contains("\"backup-roundtrip\" => verifyAndroidKeySessionRoundTrip(cdp),"));
    assert!(smoke.contains("\"backup-restore\",\n    \"backup-roundtrip\",\n    \"portable-export\""));
    assert!(sshboss_xtask::android_emulator_cases::DECLARED_PHASES.contains(&"backup-roundtrip"));
    assert!(read_repo("crates/sshboss-xtask/src/android_smoke.rs")
        .contains("runner.restart_and_run(\"backup-roundtrip\", None)"));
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
    let windows = read_repo("crates/sshboss-xtask/src/windows_native_listeners.rs");
    for needle in [
        "windows_process_tree",
        "windows_tcp_listeners_for_pid",
        "listens on a routable address",
        "send_unauthenticated_probe",
        "ACTIVATE {wrong_token}",
        "--self-test",
        "pub fn audit_gui_listeners_with",
        "pub fn invoke_self_test",
        "0.0.0.0:0",
        "S-1-3-4",
        "Activation record inherits its DACL",
        "Unauthenticated request received a reply: HTTP/1.1 200 OK*",
    ] {
        assert!(windows.contains(needle), "{needle}");
    }
    let smoke = read_repo("crates/sshboss-xtask/src/windows_container_gui_smoke.rs");
    assert!(
        smoke
            .matches("windows_native_listeners::assert_gui_listeners")
            .count()
            >= 3
    );
    let android = read_repo("crates/sshboss-xtask/src/android_listeners.rs");
    for needle in [
        "pub fn processes_with_uid",
        "\"ps\", \"-A\", \"-o\", \"PID,UID,NAME\"",
        "held by {tree_len} process(es)",
        "no process on the device holds uid",
    ] {
        assert!(android.contains(needle), "{needle}");
    }
    let workflow = read_repo(".github/workflows/windows-build.yml");
    assert!(workflow.contains("windows-container-gui-smoke"));
    assert!(workflow.contains("check-windows-native-listeners --self-test"));
    assert!(
        workflow
            .find("check-windows-native-listeners --self-test")
            .unwrap()
            < workflow
                .find("run: cargo xtask windows-container-gui-smoke")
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
    assert!(gap.contains("check-windows-native-listeners"));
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

    let expected_windows: BTreeSet<String> =
        sshboss_xtask::upstream_parity::cases_in(&windows)
            .into_iter()
            .collect();
    let cited_windows: BTreeSet<String> = row["checks"]["windows-native-listeners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(cited_windows, expected_windows);

    let expected_android: BTreeSet<String> =
        sshboss_xtask::upstream_parity::cases_in(&android)
            .into_iter()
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
fn test_an_emulator_phase_no_row_can_cite_is_declared_a_fixture() {
    let text = read_repo("crates/sshboss-xtask/src/android_emulator_cases.rs");
    let phases = sshboss_xtask::android_emulator_cases::DECLARED_PHASES;
    assert!(phases.len() > 20);
    let fixtures: BTreeSet<&str> = sshboss_xtask::android_emulator_cases::FIXTURE_PHASES
        .iter()
        .copied()
        .collect();
    let disp_start = text.find("fn dispatch_emulator_phase(").unwrap();
    let disp_end = disp_start + text[disp_start..].find("\npub fn run_emulator_phase(").unwrap();
    let dispatch = &text[disp_start..disp_end];
    let verify_arms: String = dispatch
        .split("=>")
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|pair| pair[1].contains("verifyAndroid"))
        .map(|pair| pair[0])
        .collect::<Vec<_>>()
        .join("\n");
    for &phase in phases {
        if fixtures.contains(phase) {
            assert!(!verify_arms.contains(&format!("\"{phase}\"")), "{phase}");
            continue;
        }
        if phase.starts_with("bio-") {
            assert!(verify_arms.contains("starts_with(\"bio-\")"));
            continue;
        }
        assert!(verify_arms.contains(&format!("\"{phase}\"")), "{phase}");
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

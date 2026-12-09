use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;
use sshboss_xtask::repo_root;

#[derive(Debug, Clone)]
struct ActionRow {
    action: String,
    method: String,
    path: String,
    what: String,
}

fn parse_table(text: &str) -> Vec<ActionRow> {
    let re =
        Regex::new(r"^\| `([a-z0-9-]+)` \| `(GET|POST)` \| `(/api/[a-z0-9/.-]+)` \| (.+) \|$")
            .unwrap();
    let mut rows = Vec::new();
    for line in text.lines() {
        if let Some(caps) = re.captures(line) {
            rows.push(ActionRow {
                action: caps[1].to_string(),
                method: caps[2].to_string(),
                path: caps[3].to_string(),
                what: caps[4].to_string(),
            });
        }
    }
    rows
}

fn verify(rows: &[ActionRow], service_text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if rows.is_empty() {
        errors.push("the named-action table is empty or its rows no longer parse".into());
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for row in rows {
        *counts.entry(row.action.as_str()).or_insert(0) += 1;
    }
    let duplicates: Vec<&str> = counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(n, _)| n)
        .collect();
    if !duplicates.is_empty() {
        errors.push(format!(
            "an action name is listed twice: {}",
            duplicates.join(", ")
        ));
    }
    let names: BTreeSet<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    for row in rows {
        let arm = format!("(\"{}\", \"{}\")", row.method, row.path);
        if !service_text.contains(&arm) {
            errors.push(format!(
                "{} names {} {}, which the service does not dispatch",
                row.action, row.method, row.path
            ));
        }
        if row.what.trim().is_empty() {
            errors.push(format!("{} has no description", row.action));
        }
    }
    for required in ["status", "open-tab", "close-tab"] {
        if !names.contains(required) {
            errors.push(format!(
                "the table no longer names {required}, which a script needs first"
            ));
        }
    }
    errors
}

fn parse_vocabulary(path: &Path) -> Vec<(String, String, String)> {
    let text = sshboss_xtask::read_text_lf(path).unwrap();
    let start = text.find("pub const ACTIONS").unwrap();
    let end = start + text[start..].find("];").unwrap();
    let re =
        Regex::new(r#"Action::new\("([a-z0-9-]+)", "(GET|POST)", "(/api/[a-z0-9/.-]+)"\)"#)
            .unwrap();
    re.captures_iter(&text[start..end])
        .map(|c| (c[1].to_string(), c[2].to_string(), c[3].to_string()))
        .collect()
}

#[test]
fn test_the_document_and_the_resolver_name_the_same_actions() {
    let root = repo_root();
    let doc = sshboss_xtask::read_text_lf(root.join("docs/automation-channel.md")).unwrap();
    let documented: BTreeMap<String, (String, String)> = parse_table(&doc)
        .into_iter()
        .map(|r| (r.action, (r.method, r.path)))
        .collect();
    let resolved: BTreeMap<String, (String, String)> =
        parse_vocabulary(&root.join("crates/sshboss-service/src/automation_script.rs"))
            .into_iter()
            .map(|(a, m, p)| (a, (m, p)))
            .collect();
    assert_eq!(documented, resolved);
}

#[test]
fn test_every_resolved_action_is_a_route_the_service_dispatches() {
    let root = repo_root();
    let service =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
    for (action, method, path) in
        parse_vocabulary(&root.join("crates/sshboss-service/src/automation_script.rs"))
    {
        assert!(
            service.contains(&format!("(\"{method}\", \"{path}\")")),
            "{action} resolves to a route the service does not dispatch"
        );
    }
}

#[test]
fn test_the_runner_route_exists_and_runs_the_vocabulary() {
    let service =
        sshboss_xtask::read_text_lf(repo_root().join("crates/sshboss-service/src/lib.rs")).unwrap();
    assert!(service.contains("(\"POST\", \"/api/automation/run\")"));
    assert!(service.contains("automation_script::parse_line"));
    assert!(service.contains("automation_script::MAX_SCRIPT_LINES"));
}

#[test]
fn test_every_named_action_is_a_route_the_service_serves() {
    let root = repo_root();
    let doc = sshboss_xtask::read_text_lf(root.join("docs/automation-channel.md")).unwrap();
    let service =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
    let rows = parse_table(&doc);
    assert_eq!(verify(&rows, &service), Vec::<String>::new());
}

#[test]
fn test_a_route_that_was_withdrawn_fails_the_check() {
    let root = repo_root();
    let doc = sshboss_xtask::read_text_lf(root.join("docs/automation-channel.md")).unwrap();
    let service =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
    let withdrawn = service.replacen(
        "(\"POST\", \"/api/tabs/close\") =>",
        "(\"POST\", \"/api/tabs/close-v2\") =>",
        1,
    );
    assert_ne!(withdrawn, service);
    let rows = parse_table(&doc);
    let errors = verify(&rows, &withdrawn);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("close-tab names POST /api/tabs/close")),
        "{errors:?}"
    );
}

#[test]
fn test_a_table_that_stopped_parsing_is_a_failure_not_an_empty_pass() {
    assert!(parse_table("| Action | Method | Route |\n| --- | --- | --- |\n").is_empty());
    assert!(!verify(&[], "irrelevant").is_empty());
}

#[test]
fn test_a_duplicate_or_descriptionless_row_is_refused() {
    let service =
        sshboss_xtask::read_text_lf(repo_root().join("crates/sshboss-service/src/lib.rs")).unwrap();
    let rows = vec![
        ActionRow {
            action: "status".into(),
            method: "GET".into(),
            path: "/api/status".into(),
            what: "the health answer".into(),
        },
        ActionRow {
            action: "status".into(),
            method: "GET".into(),
            path: "/api/status".into(),
            what: " ".into(),
        },
        ActionRow {
            action: "open-tab".into(),
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            what: "Open".into(),
        },
        ActionRow {
            action: "close-tab".into(),
            method: "POST".into(),
            path: "/api/tabs/close".into(),
            what: "Close".into(),
        },
    ];
    let errors = verify(&rows, &service);
    assert!(errors.iter().any(|e| e.contains("listed twice")));
    assert!(errors.iter().any(|e| e.contains("no description")));
}

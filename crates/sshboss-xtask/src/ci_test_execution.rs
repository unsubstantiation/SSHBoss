//! Check that every crate with tests has a Debian step that names it (`check-ci-test-execution`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use regex::Regex;

const REQUIRED_WORKFLOW: &str = "debian-build.yml";
const RULES: &str = "debian/rules";
const FLAGS_WITH_A_VALUE: &[&str] = &[
    "-p",
    "--package",
    "--test",
    "--lib",
    "--bin",
    "--features",
    "--test-threads",
    "--exclude",
    "--manifest-path",
    "--target",
    "--skip",
];

pub fn walk_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn visit(d: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(d) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for p in paths {
            if p.is_dir() {
                visit(&p, out);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
    visit(dir, &mut out);
    out.sort();
    out
}

pub fn rust_test_regex() -> Regex {
    Regex::new(r"#\[(?:tokio::)?test\b").expect("valid rust test regex")
}

pub fn workspace_crates(root: &Path) -> Vec<String> {
    let Ok(manifest) = crate::read_text_lf(root.join("Cargo.toml")) else {
        return Vec::new();
    };
    let re = Regex::new(r#""crates/([A-Za-z0-9_-]+)""#).unwrap();
    let set: BTreeSet<String> = re.captures_iter(&manifest).map(|c| c[1].to_string()).collect();
    set.into_iter().collect()
}

pub fn crates_with_tests(root: &Path) -> BTreeMap<String, usize> {
    let test_re = rust_test_regex();
    let mut found = BTreeMap::new();
    for crate_name in workspace_crates(root) {
        let dir = root.join("crates").join(&crate_name);
        if !dir.is_dir() {
            continue;
        }
        let mut count = 0usize;
        for src in walk_rs_files(&dir) {
            if let Ok(text) = crate::read_text_lf(&src) {
                count += test_re.find_iter(&text).count();
            }
        }
        if count > 0 {
            found.insert(crate_name, count);
        }
    }
    found
}

fn strip_yaml_comments(text: &str) -> String {
    let re = Regex::new(r"(?m)#[^\n]*$").unwrap();
    let line_cont = Regex::new(r"\\\r?\n\s*").unwrap();
    let stripped = re.replace_all(text, "");
    line_cont.replace_all(&stripped, " ").into_owned()
}

pub fn executed_crates(root: &Path) -> BTreeSet<String> {
    let mut executed = BTreeSet::new();
    let wf = root.join(".github").join("workflows").join(REQUIRED_WORKFLOW);
    let Ok(raw) = crate::read_text_lf(&wf) else {
        return executed;
    };
    let text = strip_yaml_comments(&raw);
    let cargo_test_re = Regex::new(r"cargo\s+test\b([^\n]*)").unwrap();
    let crate_sel_re = Regex::new(r"-p\s+([A-Za-z0-9_-]+)").unwrap();
    let all_crates = workspace_crates(root);
    for caps in cargo_test_re.captures_iter(&text) {
        let arguments = &caps[1];
        if arguments.contains("--no-run") {
            continue;
        }
        let selected: Vec<String> = crate_sel_re
            .captures_iter(arguments)
            .map(|c| c[1].to_string())
            .filter(|n| !n.starts_with('<'))
            .collect();
        if !selected.is_empty() {
            executed.extend(selected);
        } else {
            executed.extend(all_crates.iter().cloned());
        }
    }
    executed
}

pub fn package_build_runs_workspace_tests(root: &Path) -> bool {
    let rules = root.join(RULES);
    let Ok(text) = crate::read_text_lf(&rules) else {
        return false;
    };
    let cargo_test_re = Regex::new(r"cargo\s+test\b").unwrap();
    for line in text.lines() {
        let stripped = line.trim();
        if stripped.starts_with('#') {
            continue;
        }
        if !cargo_test_re.is_match(stripped) {
            continue;
        }
        if stripped.contains("--workspace") || !stripped.contains("-p ") {
            return true;
        }
    }
    false
}

pub fn test_names(crate_name: &str, root: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let dir = root.join("crates").join(crate_name);
    if !dir.is_dir() {
        return names;
    }
    let fn_re = Regex::new(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    for src in walk_rs_files(&dir) {
        if let Ok(text) = crate::read_text_lf(&src) {
            for caps in fn_re.captures_iter(&text) {
                names.insert(caps[1].to_string());
            }
        }
    }
    names
}

fn workflow_yml_files(root: &Path) -> Vec<PathBuf> {
    let dir = root.join(".github").join("workflows");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yml"))
        .collect();
    paths.sort();
    paths
}

pub fn focused_filters(root: &Path) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    let cargo_test_re = Regex::new(r"cargo\s+test\b([^\n]*)").unwrap();
    let shell_tail_re = Regex::new(r";|&&|\|\||\|").unwrap();
    let crate_sel_re = Regex::new(r"-p\s+([A-Za-z0-9_-]+)").unwrap();
    let filter_token_re = Regex::new(r"^[A-Za-z_][A-Za-z0-9_:]*$").unwrap();

    for wf in workflow_yml_files(root) {
        let Ok(raw) = crate::read_text_lf(&wf) else {
            continue;
        };
        let wf_name = wf.file_name().unwrap().to_string_lossy().into_owned();
        let text = strip_yaml_comments(&raw);
        for caps in cargo_test_re.captures_iter(&text) {
            let head = shell_tail_re.split(&caps[1]).next().unwrap_or("");
            let arguments: Vec<&str> = head.split_whitespace().collect();
            let joined = arguments.join(" ");
            let crates: Vec<String> = crate_sel_re
                .captures_iter(&joined)
                .map(|c| c[1].to_string())
                .collect();
            if crates.len() != 1 {
                continue;
            }
            let crate_name = &crates[0];
            let mut skip_next = false;
            for token in arguments {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if FLAGS_WITH_A_VALUE.contains(&token) {
                    skip_next = true;
                    continue;
                }
                if token.starts_with('-') || !filter_token_re.is_match(token) {
                    continue;
                }
                if token == "cargo" || token == "test" {
                    continue;
                }
                found.push((wf_name.clone(), crate_name.clone(), token.to_string()));
            }
        }
    }
    found
}

pub fn missing_test_filters(root: &Path) -> Vec<(String, String, String)> {
    let mut missing = Vec::new();
    for (wf, crate_name, filter_text) in focused_filters(root) {
        let names = test_names(&crate_name, root);
        if !names.iter().any(|n| n.contains(&filter_text)) {
            missing.push((wf, crate_name, filter_text));
        }
    }
    missing
}

pub fn env_gates(root: &Path) -> BTreeSet<String> {
    let mut gates = BTreeSet::new();
    let re = Regex::new(r#"env::var(?:_os)?\(\s*"SSHBOSS_LIVE_([A-Z0-9_]+)""#).unwrap();
    for src in walk_rs_files(&root.join("crates")) {
        if let Ok(text) = crate::read_text_lf(&src) {
            for caps in re.captures_iter(&text) {
                gates.insert(caps[1].to_string());
            }
        }
    }
    gates
}

pub fn workflow_gates(root: &Path) -> BTreeSet<String> {
    let mut set_names = BTreeSet::new();
    let re = Regex::new(r#"SSHBOSS_LIVE_([A-Z0-9_]+)\s*[:=]\s*["']?[A-Za-z0-9_]"#).unwrap();
    for wf in workflow_yml_files(root) {
        if let Ok(raw) = crate::read_text_lf(&wf) {
            let text = strip_yaml_comments(&raw);
            for caps in re.captures_iter(&text) {
                set_names.insert(caps[1].to_string());
            }
        }
    }
    set_names
}

pub fn unreachable_gates(root: &Path) -> Vec<String> {
    let eg = env_gates(root);
    let wg = workflow_gates(root);
    eg.difference(&wg).cloned().collect()
}

pub fn collect(root: &Path) -> Vec<(String, usize)> {
    let executed = executed_crates(root);
    crates_with_tests(root)
        .into_iter()
        .filter(|(c, _)| !executed.contains(c))
        .collect()
}

pub fn check_all(root: &Path) -> Result<(), String> {
    if !package_build_runs_workspace_tests(root) {
        return Err(format!(
            "{RULES} no longer runs `cargo test --workspace --all-targets`, so the \
             package build is not executing the workspace suite any more. The named \
             steps below cover only the crates they list; restore the workspace run \
             or add a step for every crate."
        ));
    }
    let missing = collect(root);
    if !missing.is_empty() {
        let lines: Vec<String> = missing
            .into_iter()
            .map(|(crate_name, count)| {
                format!(
                    "crates/{crate_name} has {count} tests and no Debian step names it, so a \
                     failure in it would report no crate: add a step that runs \
                     `cargo test -p {crate_name}`"
                )
            })
            .collect();
        return Err(lines.join("\n"));
    }
    let stale = missing_test_filters(root);
    if !stale.is_empty() {
        let lines: Vec<String> = stale
            .into_iter()
            .map(|(wf, crate_name, filter_text)| {
                format!(
                    "{wf} runs `cargo test -p {crate_name}` filtered on \"{filter_text}\", \
                     which matches no test in that crate: Cargo reports zero tests and \
                     exits successfully, so name the test that exists or drop the filter"
                )
            })
            .collect();
        return Err(lines.join("\n"));
    }
    let silent = unreachable_gates(root);
    if !silent.is_empty() {
        let lines: Vec<String> = silent
            .into_iter()
            .map(|gate| {
                format!(
                    "SSHBOSS_LIVE_{gate} gates a Rust case that no workflow sets, so the case \
                     returns at once and reports success everywhere: set it where its fixture \
                     exists or drop the gate"
                )
            })
            .collect();
        return Err(lines.join("\n"));
    }
    let with_tests = crates_with_tests(root);
    let total: usize = with_tests.values().sum();
    println!(
        "All {} crates with tests have a Debian step of their own \
         ({total} test attributes). The workspace-wide `--all-targets` run in \
         debian/rules still executes them all; these steps are what names them.",
        with_tests.len()
    );
    Ok(())
}

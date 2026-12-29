//! Shared WebView frontend route and inline-handler checks (`check-shared-frontend`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex::Regex;

const KEYWORDS: &[&str] = &[
    "if", "for", "while", "switch", "return", "typeof", "function", "catch", "new", "do", "else",
    "try", "void", "delete", "await",
];

pub fn page_endpoints(page_text: &str) -> Vec<String> {
    let re = Regex::new(r#"['"`](/api/[a-zA-Z0-9/_.-]+)"#).expect("valid endpoint regex");
    let set: BTreeSet<String> = re
        .captures_iter(page_text)
        .map(|c| c[1].to_string())
        .collect();
    set.into_iter().collect()
}

pub fn routed_endpoints(service_text: &str) -> BTreeSet<String> {
    let re = Regex::new(r#"\("(?:GET|POST)",\s*"(/api/[^"]+)"\)"#).expect("valid route regex");
    re.captures_iter(service_text)
        .map(|c| c[1].to_string())
        .collect()
}

pub fn unrouted(page_text: &str, service_text: &str) -> Vec<String> {
    let routes = routed_endpoints(service_text);
    page_endpoints(page_text)
        .into_iter()
        .filter(|ep| !routes.contains(ep))
        .collect()
}

pub fn unrouted_methods(page_text: &str, service_text: &str) -> Vec<(String, String)> {
    let call_re = Regex::new(
        r#"\b(?:api(Get|Post)|transport\.(get|post))(?:<[^>]+>)?\s*\(\s*['"`](/api/[a-zA-Z0-9/_.-]+)"#,
    )
    .expect("valid apiGet/apiPost/transport regex");
    let route_re =
        Regex::new(r#"\("(GET|POST)",\s*"(/api/[^"]+)"\)"#).expect("valid route regex");
    let calls: BTreeSet<(String, String)> = call_re
        .captures_iter(page_text)
        .map(|c| {
            let method = c
                .get(1)
                .or_else(|| c.get(2))
                .map(|m| m.as_str().to_ascii_uppercase())
                .unwrap_or_default();
            (method, c[3].to_string())
        })
        .collect();
    let routes: BTreeSet<(String, String)> = route_re
        .captures_iter(service_text)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect();
    calls.difference(&routes).cloned().collect()
}

pub fn handler_names(text: &str) -> Vec<String> {
    let handler_re =
        Regex::new(r#"on(?:click|change|submit|input|keydown|blur|focus)="([^"]+)""#)
            .expect("valid handler regex");
    let call_re = Regex::new(r"([A-Za-z_$][\w$]*)\s*\(").expect("valid call regex");
    let mut names: Vec<String> = Vec::new();
    for caps in handler_re.captures_iter(text) {
        let attr = &caps[1];
        let bytes = attr.as_bytes();
        for call in call_re.captures_iter(attr) {
            let m = call.get(0).unwrap();
            if m.start() > 0 {
                let prev = bytes[m.start() - 1];
                if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.' | b'$') {
                    continue;
                }
            }
            let name = &call[1];
            if !KEYWORDS.contains(&name) && !names.iter().any(|existing| existing == name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

pub fn defined_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for pat in [
        r"function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]+>)?\s*\(",
        r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=",
        r"window\.([A-Za-z_$][\w$]*)\s*=",
        r"(?m)^\s*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function|\()",
    ] {
        let re = Regex::new(pat).expect("valid definition regex");
        for caps in re.captures_iter(text) {
            names.insert(caps[1].to_string());
        }
    }
    names
}

pub fn collect_ui_ts_sources(root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut paths = Vec::new();
    collect_sources(&root.join("ui/src"), "ts", &mut paths)?;
    paths.sort();
    let mut sources = Vec::with_capacity(paths.len());
    for path in paths {
        let rel = crate::repo_hygiene::rel_posix(&path, root);
        let text = crate::read_text_lf(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        sources.push((rel, text));
    }
    Ok(sources)
}

/// Concatenate all production `.rs` files in `crates/sshboss-service/src/` so route
/// and helper checks remain agnostic to internal module splits inside `sshboss-service`.
pub fn collect_service_sources(root: &Path) -> Result<String, String> {
    let dir = root.join("crates/sshboss-service/src");
    let mut paths = Vec::new();
    collect_sources(&dir, "rs", &mut paths)?;
    paths.sort();
    let mut combined = String::new();
    for path in paths {
        if path.file_name().and_then(|n| n.to_str()) == Some("service_tests.rs")
            || path.components().any(|c| c.as_os_str() == "service_tests")
        {
            continue;
        }
        let text = crate::read_text_lf(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        combined.push_str(&text);
        combined.push('\n');
    }
    Ok(combined)
}

/// Recursively collects every file with `extension` below `dir` (missing
/// directories are empty).
pub(crate) fn collect_sources(
    dir: &Path,
    extension: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_sources(&path, extension, out)?;
        } else if path.extension().is_some_and(|found| found == extension) {
            out.push(path);
        }
    }
    Ok(())
}

pub fn undefined_handlers(page_text: &str, script_texts: &[&str]) -> Vec<String> {
    let mut defined = BTreeSet::new();
    for s in script_texts {
        defined.extend(defined_names(s));
    }
    handler_names(page_text)
        .into_iter()
        .filter(|n| !defined.contains(n))
        .collect()
}

pub fn check_all(root: &Path) -> Result<(), String> {
    let page_rel = "ui/web/index.html";
    let page_path = root.join(page_rel);

    let index_text = crate::read_text_lf(&page_path)
        .map_err(|e| format!("{}: {e}", page_path.display()))?;
    let ui_sources = collect_ui_ts_sources(root)?;
    let mut service = collect_service_sources(root)?;
    // Tauri intercepts host requests before dispatch to the shared service.
    let host = crate::read_text_lf(root.join("crates/sshboss-tauri/src/lib.rs"))
        .map_err(|e| format!("reading Tauri host routes: {e}"))?;
    service.push_str(host.split("#[cfg(test)]\nmod tests").next().unwrap_or_default());

    let mut combined_page = index_text.clone();
    for (_, ts_text) in &ui_sources {
        combined_page.push('\n');
        combined_page.push_str(ts_text);
    }
    let problems = unrouted(&combined_page, &service);
    let method_problems = unrouted_methods(&combined_page, &service);
    if !problems.is_empty() || !method_problems.is_empty() {
        let mut lines = Vec::new();
        for (method, path) in &method_problems {
            lines.push(format!("{page_rel}: no route for {method} {path}"));
        }
        for path in &problems {
            lines.push(format!("{page_rel}: no route for {path}"));
        }
        lines.push(format!(
            "{} endpoint(s) and {} method/path pair(s) are not served.",
            problems.len(),
            method_problems.len()
        ));
        return Err(lines.join("\n"));
    }

    let mut script_refs: Vec<&str> = Vec::with_capacity(1 + ui_sources.len());
    script_refs.push(&index_text);
    for (_, ts_text) in &ui_sources {
        script_refs.push(ts_text.as_str());
    }
    let missing_handlers = undefined_handlers(&index_text, &script_refs);
    if !missing_handlers.is_empty() {
        return Err(format!(
            "{page_rel}: inline handlers name nothing: {}",
            missing_handlers.join(", ")
        ));
    }

    println!(
        "All literal page and ui/src TypeScript endpoints, apiGet/apiPost/transport method pairs, and inline handlers are served; dynamic calls and behavior require integration tests."
    );
    Ok(())
}

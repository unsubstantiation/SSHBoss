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
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
        if !dir.is_dir() {
            return Ok(());
        }
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out)?;
            } else if path.extension().and_then(|s| s.to_str()) == Some("ts") {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut paths = Vec::new();
    walk(&root.join("ui/src"), &mut paths)?;
    paths.sort();
    let mut sources = Vec::with_capacity(paths.len());
    for path in paths {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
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
    collect_rs_files(&dir, &mut paths)?;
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

/// Concatenate all `.rs` files in `crates/sshboss-service/src/service_tests/` so test
/// presence checks remain agnostic to domain test-module splits inside `sshboss-service`.
pub fn collect_service_test_sources(root: &Path) -> Result<String, String> {
    let dir = root.join("crates/sshboss-service/src/service_tests");
    let mut paths = Vec::new();
    collect_rs_files(&dir, &mut paths)?;
    paths.sort();
    let mut combined = String::new();
    for path in paths {
        let text = crate::read_text_lf(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        combined.push_str(&text);
        combined.push('\n');
    }
    Ok(combined)
}

/// Recursively collects every `.rs` file below `dir` (missing directories are empty).
pub(crate) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    #[test]
    fn test_real_page_is_fully_served() {
        check_all(&repo_root()).unwrap();
    }

    #[test]
    fn test_extracted_script_is_included_in_real_page_checks() {
        let root = repo_root();
        let script =
            crate::read_text_lf(root.join("ui/src/components/key-session.ts")).unwrap();
        let portable =
            crate::read_text_lf(root.join("ui/src/components/portable-backup-import.ts")).unwrap();
        let s3_dav =
            crate::read_text_lf(root.join("ui/src/components/s3-dav-tools.ts")).unwrap();
        let checksum =
            crate::read_text_lf(root.join("ui/src/components/checksum-tools.ts")).unwrap();
        let service = collect_service_sources(&root).unwrap();
        assert!(page_endpoints(&script).iter().any(|s| s == "/api/backup/portable-export"));
        assert!(page_endpoints(&portable).iter().any(|s| s == "/api/backup/review"));
        assert!(page_endpoints(&s3_dav).iter().any(|s| s == "/api/s3/versions"));
        assert!(page_endpoints(&checksum).iter().any(|s| s == "/api/checksum/verify"));
        for ts_mod in [&script, &portable, &s3_dav, &checksum] {
            assert!(unrouted(ts_mod, &service).is_empty());
            assert!(unrouted_methods(ts_mod, &service).is_empty());
        }
    }

    #[test]
    fn test_a_page_endpoint_without_a_route_is_reported() {
        let page = "const a = '/api/status'; const b = `/api/not/real`;";
        let service = "(\"GET\", \"/api/status\") => self.handle_status(),";
        assert_eq!(unrouted(page, service), vec!["/api/not/real"]);
    }

    #[test]
    fn test_a_route_with_a_query_string_still_matches() {
        let page = "apiGet('/api/terminal/output?terminal=' + id)";
        let service = "(\"GET\", \"/api/terminal/output\") => self.read(),";
        assert!(unrouted(page, service).is_empty());
    }

    #[test]
    fn test_method_mismatch_is_reported_even_when_path_exists() {
        let page = "apiGet('/api/import?source=x'); apiPost('/api/import', {});";
        let service = "(\"GET\", \"/api/import\") => self.scan(),";
        assert!(unrouted(page, service).is_empty());
        assert_eq!(
            unrouted_methods(page, service),
            vec![("POST".to_string(), "/api/import".to_string())]
        );
    }

    #[test]
    fn test_an_endpoint_built_from_a_prefix_is_not_reported() {
        let page = "const p = '/api/local/' + action;";
        let service = "(\"POST\", \"/api/local/list\") => self.list(),";
        assert_eq!(unrouted(page, service), vec!["/api/local/"]);
    }

    #[test]
    fn test_commander_workflow_contracts() {
        let root = repo_root();
        let lib_rs = collect_service_sources(&root).unwrap();
        let queue_rs =
            crate::read_text_lf(root.join("crates/sshboss-service/src/queue.rs")).unwrap();
        let tabs_rs =
            crate::read_text_lf(root.join("crates/sshboss-service/src/tabs.rs")).unwrap();
        let hostkeys_rs =
            crate::read_text_lf(root.join("crates/sshboss-engine/src/hostkeys.rs")).unwrap();
        let engine_byte_size =
            crate::read_text_lf(root.join("crates/sshboss-engine/src/byte_size.rs")).unwrap();
        let index_html = crate::read_text_lf(root.join("ui/web/index.html")).unwrap();
        let ui_ts: String = collect_ui_ts_sources(&root)
            .unwrap()
            .into_iter()
            .map(|(_, t)| t)
            .collect::<Vec<_>>()
            .join("\n");
        let all_gui = format!("{index_html}\n{ui_ts}");

        assert!(lib_rs.contains("(\"POST\", \"/api/local/properties\") => self.handle_local_properties(req.body)"));
        assert!(lib_rs.contains("(\"GET\", \"/api/hostkeys\") => self.handle_hostkeys_get()"));
        assert!(lib_rs.contains("(\"POST\", \"/api/hostkeys\") => self.handle_hostkeys_post(req.body)"));
        assert!(lib_rs.contains("(\"POST\", \"/api/session/url\") => self.handle_session_url_post(req.body)"));
        assert!(lib_rs.contains("(\"POST\", \"/api/remote/save\") => self.handle_remote_save(req.body)"));
        assert!(lib_rs.contains("fn scan_remote_dir_size("));
        assert!(lib_rs.contains("fn scan_local_dir_size("));
        assert!(lib_rs.contains("fn apply_local_chmod_in_dir("));
        assert!(queue_rs.contains("pub fn filter_excluded_sync_items("));
        assert!(lib_rs.contains("fn parse_sync_transfer_options("));
        assert!(tabs_rs.contains("fn parse_s3_byte_size_field("));
        assert!(engine_byte_size.contains("pub fn parse_byte_size("));
        assert!(tabs_rs.contains("pub fn format_session_url_with_options("));
        assert!(tabs_rs.contains("pub fn parsed_spec_to_gui_json("));
        assert!(tabs_rs.contains(
            "obj.insert(\"has_unreadable_credential\".into(), json!(site.summary().has_unreadable_secret));"
        ));
        assert!(!tabs_rs.contains("\"has_unreadable_secret\""));
        assert!(hostkeys_rs.contains("pub fn remove(&mut self, host_port: &str, key_type: &str) -> bool"));
        assert!(hostkeys_rs.contains("pub fn clear(&mut self)"));
        assert!(all_gui.contains("newFilePrompt('remote')"));
        assert!(all_gui.contains("openHostKeysManager"));
        assert!(all_gui.contains("openPasteSessionUrl"));
        for elem_id in [
            "paneCtxCustomCmdBtn",
            "paneCtxNewFileBtn",
            "editorSaveAsBtn",
            "editorReloadBtn",
            "siteS3Protocol",
            "siteS3MultipartThreshold",
            "siteS3MinPartSize",
            "siteS3RequestPayer",
            "siteFtpPasvIp",
            "siteFtpMlsd",
            "siteFtpAccount",
            "siteTlsKey",
            "siteCaCertDir",
            "syncTransferMode",
            "syncSpeed",
            "syncPreserveTime",
            "kudTransferMode",
            "kudSpeed",
            "kudPreserveTime",
            "kudDelete",
            "kudContinueOnError",
            "customCmdDescription",
            "customCmdDirs",
            "hostKeysModal",
            "hostKeyAddHost",
            "hostKeyAddPort",
            "hostKeyAddType",
            "hostKeyAddFingerprint",
            "hostKeysList",
            "pasteSessionUrlInput",
            "loadUrlIntoSiteBtn",
            "connectPastedUrlBtn",
            "bookmarkScopeSelect",
            "prefResumeSupport",
            "prefResumeSize",
            "paneCtxDuplicateBtn",
            "siteRenameBtn",
            "workspaceCloseExisting",
            "syncPermissions",
            "syncPermissionsOctal",
        ] {
            assert!(index_html.contains(&format!("id=\"{elem_id}\"")), "{elem_id}");
        }
        for fn_name in [
            "promptDuplicate",
            "renameSite",
            "renameSiteFolder",
            "renameWorkspace",
            "appendMtimeEditor",
            "applyPropertiesMtime",
        ] {
            assert!(all_gui.contains(&format!("function {fn_name}(")), "{fn_name}");
        }
        for route in [
            "\"/api/local/touch\"",
            "\"/api/remote/touch\"",
            "\"/api/local/copy\"",
            "\"/api/sessions/rename\"",
            "\"/api/workspaces/rename\"",
        ] {
            assert!(lib_rs.contains(route), "{route}");
        }
        let ops_rs =
            crate::read_text_lf(root.join("crates/sshboss-service/src/ops.rs")).unwrap();
        for cleanup_id in ["\"presets\"", "\"sync_state\"", "\"monitor\"", "\"auto_reconnect\""]
        {
            assert!(ops_rs.contains(cleanup_id), "{cleanup_id}");
        }
    }

    #[test]
    fn test_terminal_window_focus_and_key_isolation_contracts() {
        let root = repo_root();
        let tauri_lib =
            crate::read_text_lf(root.join("crates/sshboss-tauri/src/lib.rs")).unwrap();
        let term_input =
            crate::read_text_lf(root.join("ui/src/platform/terminal-input.ts")).unwrap();
        let term_session =
            crate::read_text_lf(root.join("ui/src/platform/terminal-session.ts")).unwrap();
        let term_canvas =
            crate::read_text_lf(root.join("ui/src/platform/terminal.ts")).unwrap();
        let app_ts = crate::read_text_lf(root.join("ui/src/app.ts")).unwrap();

        let open_fn = tauri_lib
            .split("pub async fn sshboss_open_terminal_window")
            .nth(1)
            .unwrap()
            .split("pub async fn ")
            .next()
            .unwrap();
        assert!(open_fn.contains(".focused(true)"));
        assert!(open_fn.contains("builder.show()"));
        assert!(open_fn.contains("builder.set_focus()"));
        assert!(open_fn.contains("existing.show()"));
        assert!(open_fn.contains("existing.set_focus()"));

        assert!(term_input.contains("element.className = 'terminal-input';"));
        assert!(term_canvas.contains("this.canvas.tabIndex = -1;"));
        assert!(term_session.contains("export function isAltGraphKey("));
        assert!(term_session.contains("export function normalizeKeyName("));
        assert!(app_ts.contains("function isTerminalCapturingKeys()"));
        assert!(app_ts.contains("function focusCliInput()"));
    }

    #[test]
    fn test_page_actions_have_handlers() {
        let root = repo_root();
        let index_html = crate::read_text_lf(root.join("ui/web/index.html")).unwrap();
        let ui_sources = collect_ui_ts_sources(&root).unwrap();
        let mut refs: Vec<&str> = vec![&index_html];
        for (_, ts_text) in &ui_sources {
            refs.push(ts_text.as_str());
        }
        let missing = undefined_handlers(&index_html, &refs);
        assert!(
            missing.is_empty(),
            "inline handlers name nothing: {}",
            missing.join(", ")
        );
        // The page now delegates events through named action maps in ui/src/app.ts.
        let actions = Regex::new(r#"data-(?:click|change|input)-action="([^"]+)""#).unwrap();
        let keys = Regex::new(r"'([^'\n]+)'\s*:").unwrap();
        let mut registered = BTreeSet::new();
        for text in &refs {
            for m in keys.captures_iter(text) {
                registered.insert(m[1].to_owned());
            }
        }
        let used: BTreeSet<_> = actions.captures_iter(&index_html)
            .map(|m| m[1].to_owned()).collect();
        assert!(used.len() > 100, "delegated actions are no longer being found");
        for action in used {
            assert!(registered.contains(&action), "unregistered action: {action}");
        }
    }

    #[test]
    fn test_the_page_loads_only_the_scripts_it_is_checked_against() {
        let root = repo_root();
        let page = crate::read_text_lf(root.join("ui/web/index.html")).unwrap();
        let src_re = Regex::new(r#"<script[^>]*\bsrc="([^"]+)""#).unwrap();
        let loaded: Vec<String> = src_re
            .captures_iter(&page)
            .map(|c| c[1].to_string())
            .collect();
        assert!(
            loaded.is_empty(),
            "ui/web/index.html must not load standalone external JS files (found {loaded:?}); shared modules belong in ui/src/"
        );
    }

    #[test]
    fn test_a_handler_that_names_nothing_fails_the_check() {
        let page = "<button onclick=\"ghostAction()\">Ghost</button>";
        assert!(undefined_handlers(page, &["function ghostAction() {}"]).is_empty());
        assert_eq!(
            undefined_handlers(page, &["function other() {}"]),
            vec!["ghostAction"]
        );
    }
}

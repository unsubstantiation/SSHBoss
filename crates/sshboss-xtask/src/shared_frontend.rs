//! Shared WebView frontend route and inline-handler checks (`check-shared-frontend`).

use std::collections::BTreeSet;
use std::path::Path;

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
    let call_re = Regex::new(r#"\bapi(Get|Post)\s*\(\s*['"`](/api/[a-zA-Z0-9/_.-]+)"#)
        .expect("valid apiGet/apiPost regex");
    let route_re =
        Regex::new(r#"\("(GET|POST)",\s*"(/api/[^"]+)"\)"#).expect("valid route regex");
    let calls: BTreeSet<(String, String)> = call_re
        .captures_iter(page_text)
        .map(|c| (c[1].to_ascii_uppercase(), c[2].to_string()))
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
        r"function\s+([A-Za-z_$][\w$]*)\s*\(",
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
    let page_rel = "source/gui/web/index.html";
    let page_path = root.join(page_rel);
    let key_script_path = root.join("source/gui/web/key-session.js");
    let service_path = root.join("crates/sshboss-service/src/lib.rs");

    let index_text = std::fs::read_to_string(&page_path)
        .map_err(|e| format!("{}: {e}", page_path.display()))?;
    let key_script = std::fs::read_to_string(&key_script_path)
        .map_err(|e| format!("{}: {e}", key_script_path.display()))?;
    let service = std::fs::read_to_string(&service_path)
        .map_err(|e| format!("{}: {e}", service_path.display()))?;

    let combined_page = format!("{index_text}\n{key_script}");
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

    let missing_handlers = undefined_handlers(&index_text, &[&index_text, &key_script]);
    if !missing_handlers.is_empty() {
        return Err(format!(
            "{page_rel}: inline handlers name nothing: {}",
            missing_handlers.join(", ")
        ));
    }

    println!(
        "All literal page endpoints, apiGet/apiPost method pairs, and inline handlers are served; dynamic calls and behavior require integration tests."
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
            std::fs::read_to_string(root.join("source/gui/web/key-session.js")).unwrap();
        let service =
            std::fs::read_to_string(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
        assert!(page_endpoints(&script).iter().any(|s| s == "/api/vault/scan"));
        assert!(unrouted(&script, &service).is_empty());
        assert!(unrouted_methods(&script, &service).is_empty());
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
        let lib_rs =
            std::fs::read_to_string(root.join("crates/sshboss-service/src/lib.rs")).unwrap();
        let queue_rs =
            std::fs::read_to_string(root.join("crates/sshboss-service/src/queue.rs")).unwrap();
        let tabs_rs =
            std::fs::read_to_string(root.join("crates/sshboss-service/src/tabs.rs")).unwrap();
        let hostkeys_rs =
            std::fs::read_to_string(root.join("crates/sshboss-engine/src/hostkeys.rs")).unwrap();
        let index_html =
            std::fs::read_to_string(root.join("source/gui/web/index.html")).unwrap();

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
        assert!(tabs_rs.contains("pub fn format_session_url_with_options("));
        assert!(tabs_rs.contains("pub fn parsed_spec_to_gui_json("));
        assert!(tabs_rs.contains(
            "obj.insert(\"has_unreadable_credential\".into(), json!(site.summary().has_unreadable_secret));"
        ));
        assert!(!tabs_rs.contains("\"has_unreadable_secret\""));
        assert!(hostkeys_rs.contains("pub fn remove(&mut self, host_port: &str, key_type: &str) -> bool"));
        assert!(hostkeys_rs.contains("pub fn clear(&mut self)"));
        assert!(index_html.contains("newFilePrompt('remote')"));
        assert!(index_html.contains("openHostKeysManager"));
        assert!(index_html.contains("openPasteSessionUrl"));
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
            assert!(index_html.contains(&format!("function {fn_name}(")), "{fn_name}");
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
            std::fs::read_to_string(root.join("crates/sshboss-service/src/ops.rs")).unwrap();
        for cleanup_id in ["\"presets\"", "\"sync_state\"", "\"monitor\"", "\"auto_reconnect\""]
        {
            assert!(ops_rs.contains(cleanup_id), "{cleanup_id}");
        }
    }

    #[test]
    fn test_terminal_window_focus_and_key_isolation_contracts() {
        let root = repo_root();
        let tauri_lib =
            std::fs::read_to_string(root.join("crates/sshboss-tauri/src/lib.rs")).unwrap();
        let term_input =
            std::fs::read_to_string(root.join("ui/src/platform/terminal-input.ts")).unwrap();
        let term_session =
            std::fs::read_to_string(root.join("ui/src/platform/terminal-session.ts")).unwrap();
        let term_canvas =
            std::fs::read_to_string(root.join("ui/src/platform/terminal.ts")).unwrap();
        let index_html =
            std::fs::read_to_string(root.join("source/gui/web/index.html")).unwrap();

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
        assert!(index_html.contains("function isTerminalCapturingKeys()"));
        assert!(index_html.contains("function focusCliInput()"));
    }

    #[test]
    fn test_every_inline_handler_names_a_function_the_page_defines() {
        let root = repo_root();
        let index_html =
            std::fs::read_to_string(root.join("source/gui/web/index.html")).unwrap();
        let key_session =
            std::fs::read_to_string(root.join("source/gui/web/key-session.js")).unwrap();
        let missing = undefined_handlers(&index_html, &[&index_html, &key_session]);
        assert!(
            missing.is_empty(),
            "inline handlers name nothing: {}",
            missing.join(", ")
        );
        assert!(
            handler_names(&index_html).len() > 100,
            "the page's inline handlers are no longer being found"
        );
    }

    #[test]
    fn test_the_page_loads_only_the_scripts_it_is_checked_against() {
        let root = repo_root();
        let page = std::fs::read_to_string(root.join("source/gui/web/index.html")).unwrap();
        let src_re = Regex::new(r#"<script[^>]*\bsrc="([^"]+)""#).unwrap();
        let loaded: Vec<String> = src_re
            .captures_iter(&page)
            .map(|c| c[1].to_string())
            .collect();
        assert_eq!(loaded, vec!["key-session.js"]);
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

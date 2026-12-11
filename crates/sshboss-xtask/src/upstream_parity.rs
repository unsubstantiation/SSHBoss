//! Upstream parity ledger validation, uncitable Rust case survey, and test citation report
//! (`check-upstream-parity`, `uncitable-rust-cases`, `report-test-evidence`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use regex::Regex;
use serde_json::{json, Value};

use crate::ci_test_execution::{rust_test_regex, walk_rs_files};
use crate::platform_conversion::rel_posix;

pub fn required_gap_ids() -> BTreeSet<&'static str> {
    [
        "scp.shell-directory-engine",
        "scp.command-and-metadata",
        "ftp.active-passive",
        "ftp.listings-and-mlsd",
        "ftp.tls-policy",
        "dav.locks",
        "dav.dead-properties-and-preconditions",
        "s3.multipart-restart-and-copy",
        "s3.object-options",
        "transfer.curl-progress",
        "sync.conflict-ui",
        "sessions.folder-tree",
        "security.curl-pins-and-tls",
        "security.gssapi-and-tunnels",
        "security.gui-account",
        "gui.desktop-drop-compatibility",
        "gui.desktop-local-drop",
        "gui.explorer-custom-commands",
        "editing.monitor-local-changes",
        "editing.encoding-policy",
        "automation.dotnet",
        "automation.powershell",
        "desktop.shell-and-extensions",
        "locale.translations",
        "locale.accessibility",
        "platform.debian-package",
        "ftp.non-unix-listings",
        "dav.etag-preconditions",
        "s3.versioned-objects",
        "editing.non-utf8-encodings",
        "automation.upstream-xml-compatibility",
        "gui.local-to-local",
        "sessions.workspaces",
        "gui.bookmarks",
        "gui.generate-url",
        "sessions.import",
        "sessions.tls-schemes",
        "gui.preferences",
        "gui.cleanup",
        "gui.remote-transfer",
        "gui.properties-and-rights",
    ]
    .into_iter()
    .collect()
}

pub fn case_sources() -> BTreeMap<String, String> {
    [
        ("gui", "ui/tests/ClientTest.cjs"),
        ("gui-localization", "ui/tests/LocalizationTest.cjs"),
        ("translation-tests", "crates/sshboss-xtask/src/translations.rs"),
        ("platform-conversion", "crates/sshboss-xtask/src/platform_conversion.rs"),
        ("gui-distribution", "crates/sshboss-xtask/tests/gui_distribution.rs"),
        ("desktop-uri-smoke", "crates/sshboss-xtask/tests/desktop_uri_smoke.rs"),
        ("android-manifest", "crates/sshboss-xtask/tests/android_manifest.rs"),
        ("wayland-compatibility", "crates/sshboss-xtask/src/wayland_compatibility.rs"),
        ("native-listeners", "crates/sshboss-xtask/tests/native_listeners.rs"),
        ("android-listeners", "crates/sshboss-xtask/src/android_listeners.rs"),
        (
            "windows-native-listeners",
            "crates/sshboss-xtask/src/windows_native_listeners.rs",
        ),
        ("automation-actions", "crates/sshboss-xtask/tests/automation_actions.rs"),
        ("automation-wrappers", "crates/sshboss-xtask/tests/automation_wrappers.rs"),
        ("backup", "crates/sshboss-engine/src/backup.rs"),
        ("ui-transport", "ui/tests/TransportAndPlatform.test.mjs"),
        ("ui-desktop-frame", "ui/tests/DesktopFrameRenderer.test.mjs"),
        ("ui-desktop-input", "ui/tests/DesktopInput.test.mjs"),
        ("ui-editor", "ui/tests/Editor.test.mjs"),
        ("ui-kdrive-frames", "ui/tests/KDriveFramePipeline.test.mjs"),
        ("proto-kdrive-image", "crates/sshboss-proto/src/kdrive_image.rs"),
        ("ui-kdrive-session", "ui/tests/KDriveViewerSession.test.mjs"),
        ("proto-kdrive-input", "crates/sshboss-proto/src/kdrive_input.rs"),
        ("service-kdrive-queue", "crates/sshboss-service/src/x2go_bridge.rs"),
        ("ui-key-session", "ui/tests/KeySessionBuild.test.mjs"),
        ("ui-server-monitor", "ui/tests/ServerMonitor.test.mjs"),
        ("ui-terminal-input", "ui/tests/TerminalInput.test.mjs"),
        ("ui-terminal-renderer", "ui/tests/TerminalRenderer.test.mjs"),
        ("ui-transfer-status", "ui/tests/TransferStatus.test.mjs"),
        (
            "android-emulator",
            "crates/sshboss-xtask/src/android_emulator_cases.rs",
        ),
        ("service", "crates/sshboss-service/src/service_tests/mod.rs"),
        (
            "service-sessions",
            "crates/sshboss-service/src/service_tests/sessions_vault_tests.rs",
        ),
        (
            "service-live",
            "crates/sshboss-service/src/service_tests/live_protocol_tests.rs",
        ),
        (
            "service-saf-local",
            "crates/sshboss-service/src/service_tests/saf_and_local_tests.rs",
        ),
        (
            "service-remote-desktop",
            "crates/sshboss-service/src/service_tests/remote_and_desktop_tests.rs",
        ),
        ("service-monitor", "crates/sshboss-service/src/monitor.rs"),
        ("service-queue", "crates/sshboss-service/src/queue.rs"),
        ("gui-cli", "crates/sshboss-platform/src/cli_args.rs"),
        ("gui-shell-definitions", "crates/sshboss-platform/src/gui_os.rs"),
        ("gui-shell-actions", "crates/sshboss-service/src/cli_actions.rs"),
        ("service-commands", "crates/sshboss-service/src/ops.rs"),
        ("platform-windows-acl", "crates/sshboss-platform/src/windows.rs"),
        ("platform-linux", "crates/sshboss-platform/src/linux.rs"),
        ("platform-saf", "crates/sshboss-platform/src/saf_tests.rs"),
        ("engine-sync", "crates/sshboss-engine/src/sync_planner.rs"),
        ("platform-signals", "crates/sshboss-platform/tests/signal_handling.rs"),
        ("i18n-plurals", "crates/sshboss-i18n/src/lib.rs"),
        ("platform-console", "crates/sshboss-platform/tests/console_handling.rs"),
        ("proto-ssh", "crates/sshboss-proto/tests/ssh_sftp_scp_tunnel.rs"),
        ("proto-proxy", "crates/sshboss-proto/src/proxy.rs"),
        ("proto-tunnel", "crates/sshboss-proto/src/tunnel.rs"),
        ("engine-url-raw", "crates/sshboss-engine/src/url_and_raw.rs"),
        ("terminal", "crates/sshboss-terminal/src/lib.rs"),
        ("service-terminal", "crates/sshboss-service/src/terminal_bridge.rs"),
        ("proto-ftp", "crates/sshboss-proto/tests/ftp_and_ftps.rs"),
        ("proto-dav-s3", "crates/sshboss-proto/tests/webdav_and_s3.rs"),
        ("proto-webdav", "crates/sshboss-proto/src/webdav.rs"),
        ("proto-hostkey", "crates/sshboss-proto/src/lib.rs"),
        ("proto-scp", "crates/sshboss-proto/src/scp.rs"),
        ("engine-sftp", "crates/sshboss-engine/tests/sftp_live_cases.rs"),
        ("engine-watcher", "crates/sshboss-engine/src/keepuptodate.rs"),
        ("engine-vault-staging", "crates/sshboss-engine/src/vault_staging.rs"),
        ("engine-vault-material", "crates/sshboss-engine/src/vault_material.rs"),
        ("engine-cross-language", "crates/sshboss-engine/tests/cross_language_sessions.rs"),
        ("engine-xml", "crates/sshboss-engine/src/xml_log.rs"),
        ("engine-dav-ascii", "crates/sshboss-engine/tests/conditional_ascii_upload.rs"),
        ("engine-ftp-ascii", "crates/sshboss-engine/tests/ftp_staged_ascii.rs"),
        ("engine-conditional-resume", "crates/sshboss-engine/tests/ordinary_conditional_resume.rs"),
        ("engine-scp", "crates/sshboss-engine/tests/scp_engine_cases.rs"),
        ("engine-script", "crates/sshboss-engine/tests/script_engine_cases.rs"),
        ("engine-script-unit", "crates/sshboss-engine/src/script.rs"),
        ("engine-kerberos", "crates/sshboss-engine/tests/live_kerberos.rs"),
        ("engine-editor", "crates/sshboss-engine/src/editor.rs"),
        ("vault-password", "crates/sshboss-platform/src/password_vault.rs"),
        ("service-tabs", "crates/sshboss-service/src/tabs.rs"),
        ("service-share", "crates/sshboss-service/src/share_export.rs"),
        ("shell-bridge", "crates/sshboss-tauri/src/lib.rs"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

pub fn upstream_commands(script: &str, header: &str) -> Result<BTreeSet<String>, String> {
    let def_re = Regex::new(r#"#define\s+(\w+_COMMAND)\s+L"([^"]+)""#).unwrap();
    let reg_re = Regex::new(r#"FCommands->Register\(\s*(L"[^"]+"|\w+)"#).unwrap();
    let mut constants = BTreeMap::new();
    for caps in def_re.captures_iter(header) {
        constants.insert(caps[1].to_string(), caps[2].to_string());
    }
    let tokens: Vec<String> = reg_re
        .captures_iter(script)
        .map(|c| c[1].to_string())
        .collect();
    if tokens.is_empty() {
        return Err("No upstream command registrations found".into());
    }
    let mut out = BTreeSet::new();
    for token in tokens {
        if token.starts_with("L\"") && token.ends_with('"') {
            out.insert(token[2..token.len() - 1].to_string());
        } else if let Some(val) = constants.get(&token) {
            out.insert(val.clone());
        } else {
            return Err(format!("Unknown upstream command constant: {token}"));
        }
    }
    Ok(out)
}

pub fn command_table(source: &str) -> BTreeSet<String> {
    let quote_re = Regex::new(r#""([^"]+)""#).unwrap();
    let rust_re =
        Regex::new(r"(?s)(?:kCommandNames|COMMAND_NAMES)\s*[^=]*=\s*[^\[]*\[([^\]]+)\]").unwrap();
    let cmd_re = Regex::new(r"\A[a-z?\-]+\z").unwrap();
    if let Some(caps) = rust_re.captures(source) {
        let filtered: BTreeSet<String> = quote_re
            .captures_iter(&caps[1])
            .map(|c| c[1].to_string())
            .filter(|c| cmd_re.is_match(c))
            .collect();
        if !filtered.is_empty() {
            return filtered;
        }
    }
    BTreeSet::new()
}

#[derive(Debug, Clone)]
pub struct VerificationSummary {
    pub covered: BTreeMap<String, usize>,
    pub verified: usize,
    pub entries: usize,
}

fn val_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

pub fn check_verification(
    inventory: &Value,
    entries: &[Value],
    errors: &mut Vec<String>,
) -> Option<VerificationSummary> {
    let Some(verification) = inventory.get("verification").and_then(Value::as_object) else {
        errors.push(
            "Inventory has no 'verification' block, so no entry can claim to be verified: add how each platform produces its evidence".into(),
        );
        return None;
    };
    if val_str(verification.get("policy")).trim().is_empty() {
        errors.push(
            "'verification.policy' is empty: say what an entry has to show before it may be called verified".into(),
        );
    }
    let Some(platforms) = verification.get("platforms").and_then(Value::as_object) else {
        errors.push(
            "'verification.platforms' is empty: there is no evidence to cite, so nothing may be verified".into(),
        );
        return None;
    };
    if platforms.is_empty() {
        errors.push(
            "'verification.platforms' is empty: there is no evidence to cite, so nothing may be verified".into(),
        );
        return None;
    }

    let date_re = Regex::new(r"\A\d{4}-\d{2}-\d{2}\z").unwrap();
    let mut suites: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut blocked: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    let mut sorted_platforms: Vec<(&String, &Value)> = platforms.iter().collect();
    sorted_platforms.sort_by_key(|(k, _)| *k);

    for (name, record_val) in sorted_platforms {
        let record = record_val.as_object();
        for field in ["how", "date"] {
            let s = record.and_then(|r| r.get(field)).map(|v| val_str(Some(v))).unwrap_or_default();
            if s.trim().is_empty() {
                errors.push(format!("Verification record for '{name}' has no '{field}'"));
            }
        }
        let date = record
            .and_then(|r| r.get("date"))
            .map(|v| val_str(Some(v)))
            .unwrap_or_default();
        if !date.is_empty() && !date_re.is_match(&date) {
            errors.push(format!(
                "Verification date for '{name}' is not YYYY-MM-DD: {date}"
            ));
        }

        let listed_map = match record.and_then(|r| r.get("suites")).and_then(Value::as_object) {
            Some(m) if !m.is_empty() => m.clone(),
            _ => {
                errors.push(format!(
                    "Verification record for '{name}' lists no test suites, so no entry can cite evidence from it"
                ));
                serde_json::Map::new()
            }
        };
        let mut sorted_listed: Vec<(&String, &Value)> = listed_map.iter().collect();
        sorted_listed.sort_by_key(|(k, _)| *k);
        for (suite, description) in sorted_listed {
            if val_str(Some(description)).trim().is_empty() {
                errors.push(format!(
                    "'{name}' suite '{suite}' is not described: say what it proves"
                ));
            }
        }

        let flagged_map = match record.and_then(|r| r.get("not_runnable")) {
            None => serde_json::Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => {
                errors.push(format!(
                    "Verification record for '{name}' has a 'not_runnable' that is not a map of suite to reason"
                ));
                serde_json::Map::new()
            }
        };
        let mut sorted_flagged: Vec<(&String, &Value)> = flagged_map.iter().collect();
        sorted_flagged.sort_by_key(|(k, _)| *k);
        let mut plat_blocked = BTreeMap::new();
        for (suite, reason_val) in sorted_flagged {
            let reason = val_str(Some(reason_val));
            if !listed_map.contains_key(suite) {
                errors.push(format!(
                    "Verification record for '{name}' flags an unlisted suite as not runnable: {suite}"
                ));
            } else {
                plat_blocked.insert(suite.clone(), reason.clone());
            }
            if reason.trim().is_empty() {
                errors.push(format!(
                    "'{name}' suite '{suite}' is flagged not runnable without a reason: say why it cannot run there"
                ));
            }
        }
        suites.insert(name.clone(), listed_map.keys().cloned().collect());
        blocked.insert(name.clone(), plat_blocked);
    }

    let mut covered: BTreeMap<String, usize> = suites.keys().map(|k| (k.clone(), 0)).collect();
    let all_platforms: BTreeSet<String> = suites.keys().cloned().collect();

    for entry in entries {
        let label = entry
            .get("name")
            .or_else(|| entry.get("id"))
            .or_else(|| entry.get("command"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        let status = entry.get("status").and_then(Value::as_str).unwrap_or("");
        let claimed_opt = entry.get("verified_on");
        let is_empty_claim = match claimed_opt {
            None | Some(Value::Null) => true,
            Some(Value::Object(m)) => m.is_empty(),
            Some(_) => false,
        };
        if status == "verified" && is_empty_claim {
            errors.push(format!(
                "{label} is verified but cites no evidence: name the platform and the suites that checked it"
            ));
        }
        let Some(claimed_val) = claimed_opt else {
            continue;
        };
        if claimed_val.is_null() {
            continue;
        }
        let Some(claimed) = claimed_val.as_object() else {
            errors.push(format!(
                "{label} has an empty 'verified_on': cite the platform and the suites, or record nothing"
            ));
            continue;
        };
        if claimed.is_empty() {
            errors.push(format!(
                "{label} has an empty 'verified_on': cite the platform and the suites, or record nothing"
            ));
            continue;
        }
        let mut sorted_claimed: Vec<(&String, &Value)> = claimed.iter().collect();
        sorted_claimed.sort_by_key(|(k, _)| *k);
        for (platform, cited_val) in sorted_claimed {
            let Some(plat_suites) = suites.get(platform) else {
                errors.push(format!("'verified_on' names an unknown platform: {platform}"));
                continue;
            };
            let Some(cited_arr) = cited_val.as_array() else {
                errors.push(format!(
                    "'verified_on.{platform}' names no suite: evidence has to point at a test"
                ));
                continue;
            };
            if cited_arr.is_empty() {
                errors.push(format!(
                    "'verified_on.{platform}' names no suite: evidence has to point at a test"
                ));
                continue;
            }
            let cited_set: BTreeSet<String> = cited_arr
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            for suite in cited_set.difference(plat_suites) {
                errors.push(format!(
                    "'{platform}' has no suite '{suite}' to cite for {label}"
                ));
            }
            if status == "verified" {
                if let Some(plat_blocked) = blocked.get(platform) {
                    for suite in &cited_set {
                        if let Some(reason) = plat_blocked.get(suite) {
                            errors.push(format!(
                                "'{platform}' suite '{suite}' cited for {label} does not run there ({reason}), so it is not evidence"
                            ));
                        }
                    }
                }
            }
            if let Some(c) = covered.get_mut(platform) {
                *c += 1;
            }
        }
        if status == "verified" {
            let claimed_keys: BTreeSet<String> = claimed.keys().cloned().collect();
            if claimed_keys != all_platforms {
                let missing: Vec<String> = all_platforms.difference(&claimed_keys).cloned().collect();
                errors.push(format!(
                    "{label} is verified without evidence from: {}",
                    missing.join(", ")
                ));
            }
        }
    }

    let verified_count = entries
        .iter()
        .filter(|e| e.get("status").and_then(Value::as_str) == Some("verified"))
        .count();
    Some(VerificationSummary {
        covered,
        verified: verified_count,
        entries: entries.len(),
    })
}

fn is_valid_rel_source(path_str: &str) -> bool {
    if path_str.is_empty() || path_str.starts_with('/') {
        return false;
    }
    !path_str.split('/').any(|p| p == "..")
}

struct SuiteLineIndex {
    text: String,
    newlines: Vec<usize>,
    first_line: BTreeMap<String, usize>,
}

impl SuiteLineIndex {
    fn build(suite: &str, text: String) -> Self {
        static GUI_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static UI_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static ANDROID_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static FN_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();

        let newlines: Vec<usize> = text
            .bytes()
            .enumerate()
            .filter_map(|(i, b)| (b == b'\n').then_some(i))
            .collect();
        let line_of = |pos: usize| newlines.partition_point(|&nl| nl < pos) + 1;
        let mut first_line = BTreeMap::new();

        if suite == "gui" || suite == "gui-localization" {
            let re = GUI_RE.get_or_init(|| {
                Regex::new(r#"check\(\s*(?:'([^'\\]*)'|"([^"\\]*)")"#).unwrap()
            });
            for caps in re.captures_iter(&text) {
                let pos = caps.get(0).unwrap().start();
                if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                    first_line
                        .entry(m.as_str().to_string())
                        .or_insert_with(|| line_of(pos));
                }
            }
        } else if suite.starts_with("ui-") {
            let re = UI_RE.get_or_init(|| {
                Regex::new(r#"\btest\(\s*(?:'([^'\\]*)'|"([^"\\]*)")"#).unwrap()
            });
            for caps in re.captures_iter(&text) {
                let pos = caps.get(0).unwrap().start();
                if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                    first_line
                        .entry(m.as_str().to_string())
                        .or_insert_with(|| line_of(pos));
                }
            }
        } else if suite == "android-emulator" {
            let re = ANDROID_RE
                .get_or_init(|| Regex::new(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
            for caps in re.captures_iter(&text) {
                let pos = caps.get(0).unwrap().start();
                first_line
                    .entry(caps[1].to_string())
                    .or_insert_with(|| line_of(pos));
            }
        } else {
            let re = FN_RE
                .get_or_init(|| Regex::new(r"\b(?:def|void|fn)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
            for caps in re.captures_iter(&text) {
                let pos = caps.get(0).unwrap().start();
                first_line
                    .entry(caps[1].to_string())
                    .or_insert_with(|| line_of(pos));
            }
        }

        Self {
            text,
            newlines,
            first_line,
        }
    }

    fn line_for_offset(&self, pos: usize) -> usize {
        self.newlines.partition_point(|&nl| nl < pos) + 1
    }
}

fn index_suite_cases_for_check(suite: &str, file_rel: &str, text: &str) -> BTreeSet<String> {
    static GUI_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static UI_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static ANDROID_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static RUST_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static OTHER_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();

    let mut set = BTreeSet::new();
    if suite == "gui" || suite == "gui-localization" {
        let re = GUI_RE
            .get_or_init(|| Regex::new(r#"check\(\s*(?:'([^'\\]*)'|"([^"\\]*)")"#).unwrap());
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                set.insert(m.as_str().to_string());
            }
        }
    } else if suite.starts_with("ui-") {
        let re = UI_RE
            .get_or_init(|| Regex::new(r#"\btest\(\s*(?:'([^'\\]*)'|"([^"\\]*)")"#).unwrap());
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                set.insert(m.as_str().to_string());
            }
        }
    } else if suite == "android-emulator" {
        let re = ANDROID_RE
            .get_or_init(|| Regex::new(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
        for caps in re.captures_iter(text) {
            set.insert(caps[1].to_string());
        }
    } else if file_rel.starts_with("crates/") {
        let re = RUST_RE.get_or_init(|| {
            Regex::new(
                r"#\[(?:tokio::)?test[^\]]*\](?:\s*(?://[^\n]*|#\[[^\]]*\]))*\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
            )
            .unwrap()
        });
        for caps in re.captures_iter(text) {
            set.insert(caps[1].to_string());
        }
    } else {
        let re = OTHER_RE
            .get_or_init(|| Regex::new(r"\b(?:def|void|fn)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap());
        for caps in re.captures_iter(text) {
            set.insert(caps[1].to_string());
        }
    }
    set
}

pub fn check_capabilities(inventory: &Value, errors: &mut Vec<String>, root: &Path) -> Vec<Value> {
    let Some(rows) = inventory.get("capabilities").and_then(Value::as_array) else {
        errors.push("Inventory has no capability matrix".into());
        return Vec::new();
    };
    if rows.is_empty() {
        errors.push("Inventory has no capability matrix".into());
        return Vec::new();
    }

    let areas: BTreeSet<String> = inventory
        .get("features")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let id_re = Regex::new(r"\A[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*\z").unwrap();
    let sources_map = case_sources();
    let mut suite_check_cache: BTreeMap<String, Option<(String, BTreeSet<String>)>> =
        BTreeMap::new();
    let mut found_areas: BTreeSet<String> = BTreeSet::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for row in rows {
        let label = row.get("id").and_then(Value::as_str).unwrap_or("?").to_string();
        if !id_re.is_match(&label) {
            errors.push(format!("Invalid capability id: {label}"));
        }
        if !seen.insert(label.clone()) {
            errors.push(format!("Duplicate capability id: {label}"));
        }
        let area = row.get("area").and_then(Value::as_str).unwrap_or("");
        if !areas.contains(area) {
            errors.push(format!("{label}: unknown feature area: {area}"));
        } else {
            found_areas.insert(area.to_string());
        }
        let status = row.get("status").and_then(Value::as_str).unwrap_or("");
        if !matches!(status, "verified" | "partial" | "missing") {
            errors.push(format!("{label}: invalid capability status: {status}"));
        }
        if val_str(row.get("notes")).trim().is_empty() {
            errors.push(format!("{label}: explain the Linux implementation or absence"));
        }
        let gap = val_str(row.get("gap"));
        if matches!(status, "partial" | "missing") && gap.trim().is_empty() {
            errors.push(format!("{label}: a {status} capability needs a concrete gap"));
        }
        if status == "verified" && !gap.is_empty() {
            errors.push(format!("{label}: verified while still listing a gap"));
        }

        let acceptance_opt = row.get("acceptance");
        let valid_acceptance = match acceptance_opt {
            Some(Value::Array(arr)) if !arr.is_empty() => arr
                .iter()
                .all(|item| item.as_str().is_some_and(|s| !s.trim().is_empty())),
            _ => false,
        };
        if matches!(status, "partial" | "missing") && !valid_acceptance {
            errors.push(format!(
                "{label}: a {status} capability needs acceptance criteria"
            ));
        }
        let has_acceptance = match acceptance_opt {
            Some(Value::Array(arr)) => !arr.is_empty(),
            Some(Value::Null) | None => false,
            Some(_) => true,
        };
        if status == "verified" && has_acceptance {
            errors.push(format!(
                "{label}: verified while still listing acceptance work"
            ));
        }

        let source_arr: Vec<Value> = match row.get("source") {
            None => Vec::new(),
            Some(Value::Array(a)) => a.clone(),
            Some(_) => {
                errors.push(format!("{label}: source must be a list of repository files"));
                Vec::new()
            }
        };
        if status == "missing" && !source_arr.is_empty() {
            errors.push(format!("{label}: missing yet names an implementation"));
        }
        if matches!(status, "verified" | "partial") && source_arr.is_empty() {
            errors.push(format!("{label}: no implementation location"));
        }
        for path_val in &source_arr {
            match path_val.as_str() {
                Some(p) if is_valid_rel_source(p) && root.join(p).is_file() => {}
                Some(p) => errors.push(format!(
                    "{label}: implementation source does not exist: {p}"
                )),
                None => errors.push(format!(
                    "{label}: implementation source does not exist: {path_val}"
                )),
            }
        }

        let checks_map = match row.get("checks") {
            None => serde_json::Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(_) => {
                errors.push(format!("{label}: checks must name suites and test cases"));
                serde_json::Map::new()
            }
        };
        if status == "missing" && !checks_map.is_empty() {
            errors.push(format!("{label}: missing yet cites test cases"));
        }
        if status == "verified" && checks_map.is_empty() {
            errors.push(format!("{label}: verified without a test case"));
        }

        let claimed_map = row
            .get("verified_on")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        if !checks_map.is_empty() {
            let checks_keys: BTreeSet<String> = checks_map.keys().cloned().collect();
            let mut cited_union = BTreeSet::new();
            let mut sorted_claimed: Vec<(&String, &Value)> = claimed_map.iter().collect();
            sorted_claimed.sort_by_key(|(k, _)| *k);
            for (platform, cited_val) in sorted_claimed {
                let Some(cited_arr) = cited_val.as_array() else {
                    continue;
                };
                let cited_set: BTreeSet<String> = cited_arr
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                cited_union.extend(cited_set.iter().cloned());
                let extra: Vec<String> = cited_set.difference(&checks_keys).cloned().collect();
                if !extra.is_empty() {
                    errors.push(format!(
                        "{label}: verified_on.{platform} names suites without named cases: {}",
                        extra.join(", ")
                    ));
                }
            }
            let uncited: Vec<String> = checks_keys.difference(&cited_union).cloned().collect();
            if !uncited.is_empty() {
                errors.push(format!(
                    "{label}: checked suites are cited by no platform: {}",
                    uncited.join(", ")
                ));
            }
        } else if row
            .get("verified_on")
            .is_some_and(|v| !v.is_null() && v.as_object().is_none_or(|m| !m.is_empty()))
        {
            errors.push(format!("{label}: cites evidence without test cases"));
        }

        for (suite, cases_val) in &checks_map {
            let Some(file_rel) = sources_map.get(suite) else {
                errors.push(format!("{label}: unknown test suite {suite}"));
                continue;
            };
            let file_path = root.join(file_rel);
            if !file_path.is_file() {
                errors.push(format!("{label}: unknown test suite {suite}"));
                continue;
            }
            let Some(cases_arr) = cases_val.as_array() else {
                errors.push(format!("{label}: {suite} names no test case"));
                continue;
            };
            if cases_arr.is_empty() {
                errors.push(format!("{label}: {suite} names no test case"));
                continue;
            }
            let cached = suite_check_cache.entry(suite.clone()).or_insert_with(|| {
                crate::read_text_lf(&file_path).ok().map(|text| {
                    let cases = index_suite_cases_for_check(suite, file_rel, &text);
                    (text, cases)
                })
            });
            let Some((text, indexed_cases)) = cached.as_ref() else {
                errors.push(format!("{label}: unknown test suite {suite}"));
                continue;
            };
            for case_val in cases_arr {
                let Some(case) = case_val.as_str() else {
                    errors.push(format!("{label}: empty test case in {suite}"));
                    continue;
                };
                if case.trim().is_empty() {
                    errors.push(format!("{label}: empty test case in {suite}"));
                    continue;
                }
                if indexed_cases.contains(case) {
                    continue;
                }
                let esc = regex::escape(case);
                let pat = if suite == "gui" || suite == "gui-localization" {
                    format!(r#"check\(\s*['"]{esc}['"]"#)
                } else if suite.starts_with("ui-") {
                    format!(r#"\btest\(\s*['"]{esc}['"]"#)
                } else if suite == "android-emulator" {
                    format!(r"\bfn\s+{esc}\s*\(")
                } else if file_rel.starts_with("crates/") {
                    format!(
                        r"#\[(?:tokio::)?test[^\]]*\](?:\s*(?://[^\n]*|#\[[^\]]*\]))*\s*(?:async\s+)?fn\s+{esc}\s*\("
                    )
                } else {
                    format!(r"\b(?:def|void|fn)\s+{esc}\s*\(")
                };
                let re = Regex::new(&pat).unwrap();
                if !re.is_match(text) {
                    errors.push(format!("{label}: {suite} has no test case {case}"));
                }
            }
        }
    }

    for area in areas.difference(&found_areas) {
        errors.push(format!("Feature area has no capability rows: {area}"));
    }
    if inventory
        .get("upstream")
        .and_then(|u| u.get("commit"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        for id in required_gap_ids() {
            if !seen.contains(id) {
                errors.push(format!(
                    "Pinned upstream gap was dropped from the inventory: {id}"
                ));
            }
        }
    }
    rows.clone()
}

pub fn check_command_coverage(
    inventory: &Value,
    dispatched: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let known: BTreeSet<String> = inventory
        .get("commands")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let mut additions = BTreeSet::new();
    if let Some(arr) = inventory.get("sshboss_additions").and_then(Value::as_array) {
        for entry in arr {
            let entry_name = entry.get("name").and_then(Value::as_str).unwrap_or("None");
            let valid_names: Option<Vec<String>> =
                entry.get("commands").and_then(Value::as_array).and_then(|a| {
                    if a.is_empty() {
                        return None;
                    }
                    let mut v = Vec::new();
                    for item in a {
                        let s = item.as_str()?;
                        if s.is_empty() {
                            return None;
                        }
                        v.push(s.to_string());
                    }
                    Some(v)
                });
            let Some(names) = valid_names else {
                errors.push(format!("{entry_name}: addition needs explicit command names"));
                continue;
            };
            for name in names {
                if known.contains(&name) || additions.contains(&name) {
                    errors.push(format!("Command appears in multiple ledger groups: {name}"));
                }
                additions.insert(name);
            }
        }
    }
    for name in dispatched {
        if !known.contains(name) && !additions.contains(name) {
            errors.push(format!("Dispatched command is absent from inventory: {name}"));
        }
    }
    for name in &additions {
        if !dispatched.contains(name) {
            errors.push(format!("Inventoried addition has no dispatcher: {name}"));
        }
    }
}

pub fn check_feature_rollups(inventory: &Value, errors: &mut Vec<String>) {
    let Some(features) = inventory.get("features").and_then(Value::as_array) else {
        return;
    };
    let caps = inventory
        .get("capabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for feature in features {
        let fname = feature.get("name").and_then(Value::as_str).unwrap_or("");
        let fstatus = feature.get("status").and_then(Value::as_str).unwrap_or("");
        let gaps: Vec<String> = caps
            .iter()
            .filter(|r| {
                r.get("area").and_then(Value::as_str) == Some(fname)
                    && r.get("status").and_then(Value::as_str) != Some("verified")
            })
            .filter_map(|r| r.get("id").and_then(Value::as_str).map(String::from))
            .collect();
        if !gaps.is_empty() && fstatus == "verified" {
            errors.push(format!(
                "{fname}: verified area has tracked gaps: {}",
                gaps.join(", ")
            ));
        }
        if fstatus != "verified" && val_str(feature.get("gap")).trim().is_empty() {
            errors.push(format!("{fname}: non-verified area needs an explicit gap"));
        }
    }
}

fn markdown_cell(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', r"\|")
}

fn source_links(paths: &[String]) -> String {
    if paths.is_empty() {
        "—".to_string()
    } else {
        paths
            .iter()
            .map(|p| format!("[{p}](../{p})"))
            .collect::<Vec<_>>()
            .join("<br>")
    }
}

fn suite_links(entry: &Value, sources: &BTreeMap<String, String>) -> String {
    let mut suites = BTreeSet::new();
    if let Some(vo) = entry.get("verified_on").and_then(Value::as_object) {
        for vals in vo.values() {
            if let Some(arr) = vals.as_array() {
                for s in arr {
                    if let Some(st) = s.as_str() {
                        suites.insert(st.to_string());
                    }
                }
            }
        }
    }
    if suites.is_empty() {
        "—".to_string()
    } else {
        suites
            .into_iter()
            .map(|s| format!("[{s}](../{})", &sources[&s]))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn case_links(
    row: &Value,
    root: &Path,
    sources: &BTreeMap<String, String>,
    line_cache: &mut BTreeMap<String, SuiteLineIndex>,
) -> String {
    let Some(checks) = row.get("checks").and_then(Value::as_object) else {
        return "—".to_string();
    };
    let mut sorted_checks: Vec<(&String, &Value)> = checks.iter().collect();
    sorted_checks.sort_by_key(|(k, _)| *k);
    let mut links = Vec::new();
    for (suite, cases_val) in sorted_checks {
        let path = &sources[suite];
        let index = line_cache.entry(suite.clone()).or_insert_with(|| {
            let text = crate::read_text_lf(root.join(path)).unwrap_or_default();
            SuiteLineIndex::build(suite, text)
        });
        if let Some(arr) = cases_val.as_array() {
            for case_val in arr {
                let Some(case) = case_val.as_str() else {
                    continue;
                };
                let line = if let Some(&cached_line) = index.first_line.get(case) {
                    cached_line
                } else {
                    let esc = regex::escape(case);
                    let pat = if suite == "gui" || suite == "gui-localization" {
                        format!(r#"check\(\s*['"]{esc}['"]"#)
                    } else if suite.starts_with("ui-") {
                        format!(r#"\btest\(\s*['"]{esc}['"]"#)
                    } else if suite == "android-emulator" {
                        format!(r"\bfn\s+{esc}\s*\(")
                    } else {
                        format!(r"\b(?:def|void|fn)\s+{esc}\s*\(")
                    };
                    let re = Regex::new(&pat).unwrap();
                    re.find(&index.text)
                        .map(|m| index.line_for_offset(m.start()))
                        .unwrap_or(1)
                };
                let label = markdown_cell(&format!("{suite}: {case}"));
                links.push(format!("[{label}](../{path}#L{line})"));
            }
        }
    }
    if links.is_empty() {
        "—".to_string()
    } else {
        links.join("<br>")
    }
}

fn count_statuses(entries: &[Value]) -> (usize, usize, usize) {
    let mut verified = 0usize;
    let mut partial = 0usize;
    let mut missing = 0usize;
    for e in entries {
        match e.get("status").and_then(Value::as_str).unwrap_or("") {
            "verified" => verified += 1,
            "partial" => partial += 1,
            "missing" => missing += 1,
            _ => {}
        }
    }
    (verified, partial, missing)
}

pub fn matrix_report(inventory: &Value, root: &Path) -> String {
    let sources = case_sources();
    let mut line_cache: BTreeMap<String, SuiteLineIndex> = BTreeMap::new();
    let rows = inventory
        .get("capabilities")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (cap_ver, cap_part, cap_miss) = count_statuses(&rows);
    let commands_map = inventory
        .get("commands")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let cmd_vals: Vec<Value> = commands_map.values().cloned().collect();
    let additions = inventory
        .get("sshboss_additions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let features = inventory
        .get("features")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let repo_name = inventory["upstream"]["repository"].as_str().unwrap_or("");
    let commit = inventory["upstream"]["commit"].as_str().unwrap_or("");
    let scope_def = inventory
        .get("scope")
        .and_then(|s| s.get("definition"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut lines: Vec<String> = vec![
        "# Linux feature inventory".into(),
        String::new(),
        "> **Historical:** This ledger predates the native GUI-only conversion. Its older verification claims and CLI-based test evidence do not establish current GUI behavior.".into(),
        String::new(),
        format!("Generated from [upstream-parity.json](upstream-parity.json). Baseline: {repo_name} `{commit}`."),
        String::new(),
        "**Inventory completeness is not implementation completeness. Full upstream parity is not achieved.**".into(),
        String::new(),
        scope_def.into(),
        String::new(),
        format!(
            "{} capabilities: {cap_ver} verified for the stated behavior, {cap_part} partial, {cap_miss} missing.",
            rows.len()
        ),
        String::new(),
        "`verified` applies only to the stated behavior and cited tests; `partial` has a working subset; `missing` has no implementation of the stated capability. A dependency-skipped test is not a pass. Consult test-run evidence for what actually ran, not only this source ledger.".into(),
        String::new(),
        "Regenerate both this inventory and the [remaining plan](remaining-parity-plan.md): `cargo xtask check-upstream-parity --write-report`. The default check rejects drift.".into(),
        String::new(),
        "## Coverage summary".into(),
        String::new(),
        "| Ledger section | Total | Verified | Partial | Missing |".into(),
        "| --- | --- | --- | --- | --- |".into(),
    ];

    for (name, section_entries) in [
        ("Upstream command registrations", &cmd_vals),
        ("SSHBoss addition groups", &additions),
        ("Feature areas", &features),
        ("Granular capabilities", &rows),
    ] {
        let (v, p, m) = count_statuses(section_entries);
        lines.push(format!(
            "| {name} | {} | {v} | {p} | {m} |",
            section_entries.len()
        ));
    }

    lines.extend([
        String::new(),
        "Area statuses include the known gaps below; verified capability rows do not imply that their whole protocol or area has full upstream coverage.".into(),
        String::new(),
        "## Scope and evidence limitations".into(),
        String::new(),
    ]);
    if let Some(lims) = inventory
        .get("scope")
        .and_then(|s| s.get("limitations"))
        .and_then(Value::as_array)
    {
        for item in lims {
            if let Some(s) = item.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }

    lines.extend([
        String::new(),
        "## Upstream script command registrations".into(),
        String::new(),
        "Aliases are counted as separate registrations exactly as in the pinned upstream interpreter. Command-level suite citations describe scoped command behavior; the capability tables provide named test cases.".into(),
        String::new(),
        "| Command | Status | Implementation | Evidence suites | Behavior / boundary |".into(),
        "| --- | --- | --- | --- | --- |".into(),
    ]);

    let mut sorted_cmds: Vec<(&String, &Value)> = commands_map.iter().collect();
    sorted_cmds.sort_by_key(|(k, _)| *k);
    for (name, entry) in sorted_cmds {
        let srcs: Vec<String> = entry
            .get("source")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_else(|| vec!["source/linux/Script.cpp".to_string()]);
        let st = entry.get("status").and_then(Value::as_str).unwrap_or("");
        let notes = entry.get("notes").and_then(Value::as_str).unwrap_or("");
        lines.push(format!(
            "| `{name}` | {st} | {} | {} | {} |",
            source_links(&srcs),
            suite_links(entry, &sources),
            markdown_cell(notes)
        ));
    }

    lines.extend([
        String::new(),
        "## SSHBoss-specific additions".into(),
        String::new(),
        "These additions are not counted as upstream command coverage.".into(),
        String::new(),
        "| Addition group | Status | Implementation | Evidence suites | Behavior / boundary |".into(),
        "| --- | --- | --- | --- | --- |".into(),
    ]);
    for entry in &additions {
        let srcs: Vec<String> = entry
            .get("source")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_else(|| vec!["source/linux/Script.cpp".to_string()]);
        let ename = entry.get("name").and_then(Value::as_str).unwrap_or("");
        let st = entry.get("status").and_then(Value::as_str).unwrap_or("");
        let notes = entry.get("notes").and_then(Value::as_str).unwrap_or("");
        lines.push(format!(
            "| {} | {st} | {} | {} | {} |",
            markdown_cell(ename),
            source_links(&srcs),
            suite_links(entry, &sources),
            markdown_cell(notes)
        ));
    }

    lines.extend([
        String::new(),
        "## Feature area overview".into(),
        String::new(),
        "| Area | Status | Evidence suites | Current scope / boundary |".into(),
        "| --- | --- | --- | --- |".into(),
    ]);
    for feature in &features {
        let fname = feature.get("name").and_then(Value::as_str).unwrap_or("");
        let st = feature.get("status").and_then(Value::as_str).unwrap_or("");
        let notes = feature.get("notes").and_then(Value::as_str).unwrap_or("");
        lines.push(format!(
            "| {fname} | {st} | {} | {} |",
            suite_links(feature, &sources),
            markdown_cell(notes)
        ));
    }

    lines.push(String::new());
    lines.push("## Granular capabilities".into());
    for feature in &features {
        let fname = feature.get("name").and_then(Value::as_str).unwrap_or("");
        lines.extend([
            String::new(),
            format!("### {fname}"),
            String::new(),
            "| Capability | Linux status | Implementation | Named automated evidence | Scope / remaining gap |".into(),
            "| --- | --- | --- | --- | --- |".into(),
        ]);
        for row in &rows {
            if row.get("area").and_then(Value::as_str) != Some(fname) {
                continue;
            }
            let id = row.get("id").and_then(Value::as_str).unwrap_or("");
            let st = row.get("status").and_then(Value::as_str).unwrap_or("");
            let srcs: Vec<String> = row
                .get("source")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let mut note = row.get("notes").and_then(Value::as_str).unwrap_or("").to_string();
            if let Some(g) = row.get("gap").and_then(Value::as_str) {
                if !g.is_empty() {
                    note.push_str(" **Next:** ");
                    note.push_str(g);
                }
            }
            lines.push(format!(
                "| `{id}` | {st} | {} | {} | {} |",
                source_links(&srcs),
                case_links(row, root, &sources, &mut line_cache),
                markdown_cell(&note)
            ));
        }
    }

    lines.extend([
        String::new(),
        "## Evidence suite registry".into(),
        String::new(),
        "Suite descriptions are not claims that they ran here. Reproduction commands and dependency limits are recorded per platform in the ledger.".into(),
        String::new(),
    ]);
    if let Some(platforms) = inventory
        .get("verification")
        .and_then(|v| v.get("platforms"))
        .and_then(Value::as_object)
    {
        let mut sorted_plats: Vec<(&String, &Value)> = platforms.iter().collect();
        sorted_plats.sort_by_key(|(k, _)| *k);
        for (platform, record) in sorted_plats {
            let how = record.get("how").and_then(Value::as_str).unwrap_or("");
            lines.extend([
                format!("### {platform}"),
                String::new(),
                format!("**Reproduce:** {how}"),
                String::new(),
            ]);
            let flagged = record
                .get("not_runnable")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if let Some(suites_obj) = record.get("suites").and_then(Value::as_object) {
                let mut sorted_s: Vec<(&String, &Value)> = suites_obj.iter().collect();
                sorted_s.sort_by_key(|(k, _)| *k);
                for (suite, desc_val) in sorted_s {
                    let desc = desc_val.as_str().unwrap_or("");
                    let mut line = format!(
                        "- [{suite}](../{}): {}",
                        &sources[suite],
                        markdown_cell(desc)
                    );
                    if let Some(reason) = flagged.get(suite).and_then(Value::as_str) {
                        line.push_str(&format!(
                            " **(Not runnable on {platform}: {}.)**",
                            markdown_cell(reason)
                        ));
                    }
                    lines.push(line);
                }
            }
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

// --- uncitable_rust_cases ---------------------------------------------------

pub fn cases_in(text: &str) -> Vec<String> {
    let code: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let attr_re = rust_test_regex();
    let fn_re = Regex::new(r"(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(").unwrap();
    let mut names = Vec::new();
    for m in attr_re.find_iter(&code) {
        let tail: String = code[m.end()..].chars().take(400).collect();
        if let Some(caps) = fn_re.captures(&tail) {
            names.push(caps[1].to_string());
        }
    }
    names
}

pub fn crate_of(relative: &str) -> String {
    let parts: Vec<&str> = relative.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() > 1 && parts[0] == "crates" {
        parts[1].to_string()
    } else {
        parts.first().copied().unwrap_or("?").to_string()
    }
}

pub fn citable_crate_files() -> BTreeSet<String> {
    case_sources()
        .into_values()
        .map(|p| p.replace('\\', "/"))
        .filter(|p| p.starts_with("crates/"))
        .collect()
}

pub fn survey_by_file(root: &Path) -> BTreeMap<String, Vec<String>> {
    let mut by_file = BTreeMap::new();
    for path in walk_rs_files(&root.join("crates")) {
        let relative = rel_posix(&path, root);
        let bytes = std::fs::read(&path).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let names = cases_in(&text);
        if !names.is_empty() {
            by_file.insert(relative, names);
        }
    }
    by_file
}

pub fn survey(
    root: &Path,
    citable_files: &BTreeSet<String>,
) -> (Vec<String>, BTreeMap<String, Vec<String>>) {
    let by_file = survey_by_file(root);
    let mut citable = Vec::new();
    let mut uncitable: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (relative, names) in by_file {
        if citable_files.contains(&relative) {
            citable.extend(names);
        } else {
            uncitable.entry(relative).or_default().extend(names);
        }
    }
    (citable, uncitable)
}

fn crate_citation_lines(root: &Path) -> Vec<String> {
    let citable_files = citable_crate_files();
    let mut per_crate: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for (relative, names) in survey_by_file(root) {
        let entry = per_crate.entry(crate_of(&relative)).or_insert((0, 0, 0));
        if citable_files.contains(&relative) {
            entry.0 += names.len();
        } else {
            entry.1 += names.len();
            entry.2 += 1;
        }
    }
    let mut lines = vec![
        "## Rust case citation by crate".into(),
        String::new(),
        "A row cites a case through a suite key that names its file. A case in a file no key names is uncitable: it may run in every job and still never appear in a row, which makes an uncited row and an uncitable one look the same. This table says how many cases each crate holds and how many of those no key can name; `cargo xtask uncitable-rust-cases` lists the files and the cases. Counting a case is not running it, and citing one is not passing it.".into(),
        String::new(),
        "| Crate | Cases | Citable | Uncitable (files) |".into(),
        "| --- | --- | --- | --- |".into(),
    ];
    let (mut tot_cit, mut tot_uncit, mut tot_files) = (0usize, 0usize, 0usize);
    for (crate_name, (cit, uncit, files)) in per_crate {
        lines.push(format!(
            "| `{crate_name}` | {} | {cit} | {uncit} ({files}) |",
            cit + uncit
        ));
        tot_cit += cit;
        tot_uncit += uncit;
        tot_files += files;
    }
    lines.push(format!(
        "| **Total** | {} | {tot_cit} | {tot_uncit} ({tot_files}) |",
        tot_cit + tot_uncit
    ));
    lines.push(String::new());
    lines
}

pub fn plan_report(inventory: &Value, root: &Path) -> String {
    let rows: Vec<Value> = inventory
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|r| r.get("status").and_then(Value::as_str) != Some("verified"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let mut lines: Vec<String> = vec![
        "# Remaining parity implementation plan".into(),
        String::new(),
        "> **Scope:** Historical upstream and CLI references are retained for comparison; removed CLI interfaces are not planned for restoration.".into(),
        String::new(),
        "Generated from [upstream-parity.json](upstream-parity.json); do not edit separately. It is a comparison with upstream, **not a completed parity claim**; the current product is GUI-only.".into(),
        String::new(),
        format!(
            "{} tracked capability gaps. Some require development, others require evidence or a scope decision; recording a plan does not satisfy its tests. See [feature development triage](feature-development-triage.md).",
            rows.len()
        ),
        String::new(),
        "Regenerate with `cargo xtask check-upstream-parity --write-report`.".into(),
        String::new(),
    ];

    for row in &rows {
        let id = row.get("id").and_then(Value::as_str).unwrap_or("");
        let area = row.get("area").and_then(Value::as_str).unwrap_or("");
        let st = row.get("status").and_then(Value::as_str).unwrap_or("");
        let notes = row.get("notes").and_then(Value::as_str).unwrap_or("");
        let gap = row.get("gap").and_then(Value::as_str).unwrap_or("");
        lines.extend([
            format!("## {id}"),
            String::new(),
            format!("**Area:** {area} · **Status:** {st}"),
            String::new(),
            notes.into(),
            String::new(),
            format!("**Next:** {gap}"),
            String::new(),
            "**Acceptance criteria:**".into(),
            String::new(),
        ]);
        if let Some(acc) = row.get("acceptance").and_then(Value::as_array) {
            for crit in acc {
                if let Some(s) = crit.as_str() {
                    lines.push(format!("- [ ] {s}"));
                }
            }
        }
        lines.push(String::new());
    }

    lines.extend(crate_citation_lines(root));
    lines.extend([
        "## Cross-cutting release gate".into(),
        String::new(),
        "Preserve Linux packaging workflows, add positive and negative tests, report dependency skips, and update the ledger and generated reports. `cargo xtask check-upstream-parity --require-full` fails while any tracked gap remains. The normal checker validates consistency, not behavioral parity.".into(),
        String::new(),
    ]);
    lines.join("\n")
}

pub fn run_parity_cli_with_paths(
    root: &Path,
    args: &[String],
    report_path: &Path,
    plan_path: &Path,
) -> (i32, String, String) {
    let mut upstream_script: Option<PathBuf> = None;
    let mut upstream_header: Option<PathBuf> = None;
    let mut require_full = false;
    let mut write_report = false;
    let mut list_gaps = false;

    let mut stdout_lines = Vec::new();
    let mut stderr_lines = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--upstream-script" => {
                let Some(val) = args.get(i + 1) else {
                    return (2, String::new(), "missing --upstream-script value\n".into());
                };
                upstream_script = Some(PathBuf::from(val));
                i += 2;
            }
            "--upstream-header" => {
                let Some(val) = args.get(i + 1) else {
                    return (2, String::new(), "missing --upstream-header value\n".into());
                };
                upstream_header = Some(PathBuf::from(val));
                i += 2;
            }
            "--require-full" => {
                require_full = true;
                i += 1;
            }
            "--write-report" => {
                write_report = true;
                i += 1;
            }
            "--list-gaps" => {
                list_gaps = true;
                i += 1;
            }
            "-h" | "--help" => {
                return (
                    0,
                    "Usage: cargo xtask check-upstream-parity [--write-report] [--require-full] [--list-gaps] [--upstream-script PATH --upstream-header PATH]\n".into(),
                    String::new(),
                );
            }
            other => {
                return (
                    2,
                    String::new(),
                    format!("unknown check-upstream-parity option: {other}\n"),
                );
            }
        }
    }

    let parity_path = root.join("docs/upstream-parity.json");
    let raw_json = match crate::read_text_lf(&parity_path) {
        Ok(s) => s,
        Err(e) => {
            return (
                1,
                String::new(),
                format!("Parity inventory check failed: {e}\n"),
            )
        }
    };
    let inventory: Value = match serde_json::from_str(&raw_json) {
        Ok(v) => v,
        Err(e) => {
            return (
                1,
                String::new(),
                format!("Parity inventory check failed: {e}\n"),
            )
        }
    };

    let commands_obj = inventory["commands"].as_object().cloned().unwrap_or_default();
    let features_arr = inventory["features"].as_array().cloned().unwrap_or_default();
    let additions_arr = inventory
        .get("sshboss_additions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut entries: Vec<Value> = commands_obj.values().cloned().collect();
    entries.extend(features_arr.iter().cloned());
    entries.extend(additions_arr.iter().cloned());

    let mut errors = Vec::new();
    for entry in &entries {
        let st = entry.get("status").and_then(Value::as_str).unwrap_or("");
        let notes = entry.get("notes").and_then(Value::as_str).unwrap_or("");
        if !matches!(st, "partial" | "missing" | "verified") || notes.is_empty() {
            errors.push(format!("Invalid or unexplained status: {entry}"));
        }
    }

    let script_rs = root.join("crates/sshboss-engine/src/script.rs");
    if !script_rs.is_file() {
        return (
            1,
            String::new(),
            "Parity inventory check failed: No script source found\n".into(),
        );
    }

    if upstream_script.is_some() != upstream_header.is_some() {
        errors.push("Supply both --upstream-script and --upstream-header".into());
    } else if let (Some(sp), Some(hp)) = (&upstream_script, &upstream_header) {
        match (crate::read_text_lf(sp), crate::read_text_lf(hp)) {
            (Ok(s_txt), Ok(h_txt)) => match upstream_commands(&s_txt, &h_txt) {
                Ok(actual) => {
                    let known: BTreeSet<String> = commands_obj.keys().cloned().collect();
                    for cmd in actual.difference(&known) {
                        errors.push(format!("Untracked upstream command: {cmd}"));
                    }
                    for cmd in known.difference(&actual) {
                        errors.push(format!("Command no longer registered upstream: {cmd}"));
                    }
                }
                Err(e) => {
                    return (
                        1,
                        String::new(),
                        format!("Parity inventory check failed: {e}\n"),
                    )
                }
            },
            (Err(e), _) | (_, Err(e)) => {
                return (
                    1,
                    String::new(),
                    format!("Parity inventory check failed: {e}\n"),
                )
            }
        }
    }

    let capabilities = check_capabilities(&inventory, &mut errors, root);
    check_feature_rollups(&inventory, &mut errors);
    let mut all_entries = entries.clone();
    all_entries.extend(capabilities.iter().cloned());
    let evidence = check_verification(&inventory, &all_entries, &mut errors);

    let gaps = entries
        .iter()
        .filter(|e| e.get("status").and_then(Value::as_str) != Some("verified"))
        .count();
    let capability_gaps = capabilities
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) != Some("verified"))
        .count();

    if let Some(ev) = evidence {
        let summary = ev
            .covered
            .iter()
            .map(|(n, c)| format!("{n}: {c}"))
            .collect::<Vec<_>>()
            .join(", ");
        stdout_lines.push(format!(
            "Evidence recorded per platform ({summary}); {} of {} entries verified.",
            ev.verified, ev.entries
        ));
    }
    let commit = inventory["upstream"]["commit"].as_str().unwrap_or("");
    stdout_lines.push(format!(
        "Upstream {commit}: {} commands, {} SSHBoss-specific entries, {} feature areas, {gaps} broad gaps; {} granular capabilities, {capability_gaps} capability gaps. Inventory validation is not a parity certification.",
        commands_obj.len(),
        additions_arr.len(),
        features_arr.len(),
        capabilities.len()
    ));

    if require_full && (gaps > 0 || capability_gaps > 0) {
        errors.push("Full parity gate failed: tracked gaps remain".into());
    }
    if list_gaps {
        for row in &capabilities {
            if row.get("status").and_then(Value::as_str) != Some("verified") {
                let id = row.get("id").and_then(Value::as_str).unwrap_or("?");
                let st = row.get("status").and_then(Value::as_str).unwrap_or("?");
                let gp = row.get("gap").and_then(Value::as_str).unwrap_or("?");
                stdout_lines.push(format!("{id} ({st}): {gp}"));
            }
        }
    }

    let sources = case_sources();
    if let Some(platforms) = inventory
        .get("verification")
        .and_then(|v| v.get("platforms"))
        .and_then(Value::as_object)
    {
        for plat in platforms.values() {
            if let Some(suites_obj) = plat.get("suites").and_then(Value::as_object) {
                for suite in suites_obj.keys() {
                    if !sources
                        .get(suite)
                        .is_some_and(|rel| root.join(rel).is_file())
                    {
                        errors.push(format!(
                            "Evidence suite has no existing source mapping: {suite}"
                        ));
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        let expected_matrix = matrix_report(&inventory, root);
        let expected_plan = plan_report(&inventory, root);
        for (path, text) in [(report_path, expected_matrix), (plan_path, expected_plan)] {
            let rel = rel_posix(path, root);
            if write_report {
                if let Err(e) = std::fs::write(path, &text) {
                    errors.push(format!("{rel}: {e}"));
                } else {
                    stdout_lines.push(format!("Updated {rel}"));
                }
            } else {
                let current = crate::read_text_lf(path).ok();
                if current.as_deref() != Some(text.as_str()) {
                    errors.push(format!(
                        "{rel} is missing or out of date: run cargo xtask check-upstream-parity --write-report"
                    ));
                }
            }
        }
    }

    for err in &errors {
        stderr_lines.push(err.clone());
    }
    let out_str = if stdout_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", stdout_lines.join("\n"))
    };
    let err_str = if stderr_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", stderr_lines.join("\n"))
    };
    (if errors.is_empty() { 0 } else { 1 }, out_str, err_str)
}

pub fn run_parity_cli(root: &Path, args: &[String]) -> i32 {
    let report = root.join("docs/linux-feature-inventory.md");
    let plan = root.join("docs/remaining-parity-plan.md");
    let (code, out, err) = run_parity_cli_with_paths(root, args, &report, &plan);
    if !out.is_empty() {
        print!("{out}");
    }
    if !err.is_empty() {
        eprint!("{err}");
    }
    code
}

pub fn run_uncitable_cli(root: &Path, args: &[String]) -> i32 {
    let mut show_all = false;
    let mut limit = 10usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => {
                show_all = true;
                i += 1;
            }
            "--limit" => {
                let Some(val) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("invalid --limit value");
                    return 2;
                };
                limit = val;
                i += 2;
            }
            "-h" | "--help" => {
                println!("Usage: cargo xtask uncitable-rust-cases [--all] [--limit N]");
                return 0;
            }
            other => {
                eprintln!("unknown uncitable-rust-cases option: {other}");
                return 2;
            }
        }
    }

    let citable_files = citable_crate_files();
    let (citable, uncitable) = survey(root, &citable_files);
    let uncitable_total: usize = uncitable.values().map(Vec::len).sum();
    let total = citable.len() + uncitable_total;
    println!(
        "{total} Rust test cases in crates/: {} in a file a row can cite, {uncitable_total} in {} files with no suite key",
        citable.len(),
        uncitable.len()
    );

    let mut by_crate: BTreeMap<String, usize> = BTreeMap::new();
    for (relative, names) in &uncitable {
        *by_crate.entry(crate_of(relative)).or_insert(0) += names.len();
    }
    if !by_crate.is_empty() {
        let mut crate_counts: Vec<(String, usize)> = by_crate.into_iter().collect();
        crate_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let summary = crate_counts
            .into_iter()
            .map(|(n, c)| format!("{n} {c}"))
            .collect::<Vec<_>>()
            .join(", ");
        println!("uncitable by crate: {summary}");
    }

    let mut ranked: Vec<(&String, &Vec<String>)> = uncitable.iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
    let shown = if show_all {
        &ranked[..]
    } else {
        &ranked[..ranked.len().min(limit)]
    };
    if !shown.is_empty() {
        println!();
        println!("files that would need a key to be citable:");
        for (relative, names) in shown {
            println!("  {:3}  {relative}", names.len());
        }
    }

    let mut empty = Vec::new();
    for path in &citable_files {
        let full = root.join(path);
        if full.is_file() {
            let text = String::from_utf8_lossy(&std::fs::read(&full).unwrap_or_default()).into_owned();
            if cases_in(&text).is_empty() {
                empty.push(path.clone());
            }
        }
    }
    if !empty.is_empty() {
        println!();
        println!("suite keys whose file holds no test case:");
        for p in empty {
            println!("  {p}");
        }
    }
    0
}

// --- report_test_evidence ---------------------------------------------------

pub fn collect_evidence(root: &Path, sources: &BTreeMap<String, String>) -> Result<Value, String> {
    let raw = crate::read_text_lf(root.join("docs/upstream-parity.json"))
        .map_err(|e| e.to_string())?;
    let inventory: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;

    let mut citations: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(caps) = inventory.get("capabilities").and_then(Value::as_array) {
        for row in caps {
            if let Some(checks) = row.get("checks").and_then(Value::as_object) {
                for (suite, cases_val) in checks {
                    if let Some(src_path) = sources.get(suite) {
                        if let Some(arr) = cases_val.as_array() {
                            let entry = citations.entry(src_path.clone()).or_default();
                            for c in arr {
                                if let Some(s) = c.as_str() {
                                    entry.insert(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let attr_re = rust_test_regex();
    let named_re = Regex::new(
        r"#\[(?:tokio::)?test[^\]]*\](?:\s*(?://[^\n]*|#\[[^\]]*\]))*\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    )
    .unwrap();

    let mut files = Vec::new();
    let mut total_attributes = 0usize;
    let mut unmapped_attributes = 0usize;

    for path in walk_rs_files(&root.join("crates")) {
        let text = crate::read_text_lf(&path).map_err(|e| e.to_string())?;
        let count = attr_re.find_iter(&text).count();
        if count > 0 {
            let relative = rel_posix(&path, root);
            let names: BTreeSet<String> = named_re
                .captures_iter(&text)
                .map(|c| c[1].to_string())
                .collect();
            let cited = citations.get(&relative).cloned().unwrap_or_default();
            let cited_names: Vec<String> = names.intersection(&cited).cloned().collect();
            let uncited_names: Vec<String> = names.difference(&cited).cloned().collect();
            let suites: Vec<String> = sources
                .iter()
                .filter(|(_, p)| *p == &relative)
                .map(|(s, _)| s.clone())
                .collect();
            total_attributes += count;
            if suites.is_empty() {
                unmapped_attributes += count;
            }
            files.push(json!({
                "attributes": count,
                "cited_names": cited_names,
                "named_tests": names.into_iter().collect::<Vec<_>>(),
                "path": relative,
                "suites": suites,
                "uncited_names": uncited_names,
            }));
        }
    }

    let mut blocked = Vec::new();
    if let Some(platforms) = inventory
        .get("verification")
        .and_then(|v| v.get("platforms"))
        .and_then(Value::as_object)
    {
        let mut sorted_plats: Vec<(&String, &Value)> = platforms.iter().collect();
        sorted_plats.sort_by_key(|(k, _)| *k);
        for (platform, record) in sorted_plats {
            if let Some(nr) = record.get("not_runnable").and_then(Value::as_object) {
                let mut sorted_nr: Vec<(&String, &Value)> = nr.iter().collect();
                sorted_nr.sort_by_key(|(k, _)| *k);
                for (suite, reason) in sorted_nr {
                    blocked.push(json!({
                        "platform": platform,
                        "reason": val_str(Some(reason)),
                        "suite": suite,
                    }));
                }
            }
        }
    }

    Ok(json!({
        "files": files,
        "not_runnable": blocked,
        "total_attributes": total_attributes,
        "unmapped_attributes": unmapped_attributes,
    }))
}

fn evidence_cell(value: &str) -> String {
    value.replace('|', r"\|").replace('\n', " ")
}

pub fn render_evidence(report: &Value) -> String {
    let total = report["total_attributes"].as_u64().unwrap_or(0);
    let unmapped = report["unmapped_attributes"].as_u64().unwrap_or(0);
    let mut lines: Vec<String> = vec![
        "# Rust test citation inventory".into(),
        String::new(),
        "Source inventory only: no tests were executed by this report.".into(),
        "Mapped means a file is addressable by the parity validator, not that".into(),
        "every case is cited, runnable on every platform, or behaviorally verified.".into(),
        "Counts are lexical test attributes, including platform-gated cases.".into(),
        String::new(),
        format!("Total attributes: {total}; in unmapped files: {unmapped}."),
        String::new(),
        "| Source | Attributes | Citation suites |".into(),
        "| --- | ---: | --- |".into(),
    ];

    if let Some(files) = report.get("files").and_then(Value::as_array) {
        for file in files {
            let p = file["path"].as_str().unwrap_or("");
            let a = file["attributes"].as_u64().unwrap_or(0);
            let suites: Vec<&str> = file["suites"]
                .as_array()
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let s_cell = if suites.is_empty() {
                "UNMAPPED".to_string()
            } else {
                suites.join(", ")
            };
            lines.push(format!(
                "| {} | {a} | {} |",
                evidence_cell(p),
                evidence_cell(&s_cell)
            ));
        }
    }

    lines.extend([
        String::new(),
        "## Named Rust case citations".into(),
        String::new(),
        "Lexical names, not execution coverage. Duplicate names within a file".into(),
        "are collapsed; suite aliases share that file. Only capability checks".into(),
        "supply names. cfg/ignore gates and actual test results are not inferred.".into(),
        String::new(),
        "| Source | Cited names | Names without a capability citation |".into(),
        "| --- | ---: | --- |".into(),
    ]);

    if let Some(files) = report.get("files").and_then(Value::as_array) {
        for file in files {
            let p = file["path"].as_str().unwrap_or("");
            let cited_len = file["cited_names"].as_array().map_or(0, Vec::len);
            let uncited: Vec<&str> = file["uncited_names"]
                .as_array()
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let u_cell = if uncited.is_empty() {
                "—".to_string()
            } else {
                uncited.join(", ")
            };
            lines.push(format!(
                "| {} | {cited_len} | {} |",
                evidence_cell(p),
                evidence_cell(&u_cell)
            ));
        }
    }

    lines.extend([
        String::new(),
        "## Suites explicitly marked not runnable".into(),
        String::new(),
        "These are ledger declarations, not fresh execution results.".into(),
        String::new(),
        "| Platform | Suite | Reason |".into(),
        "| --- | --- | --- |".into(),
    ]);

    if let Some(nr) = report.get("not_runnable").and_then(Value::as_array) {
        for entry in nr {
            let pl = entry["platform"].as_str().unwrap_or("");
            let su = entry["suite"].as_str().unwrap_or("");
            let re = entry["reason"].as_str().unwrap_or("");
            lines.push(format!(
                "| {} | {} | {} |",
                evidence_cell(pl),
                evidence_cell(su),
                evidence_cell(re)
            ));
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

pub fn run_evidence_cli(default_root: &Path, args: &[String]) -> i32 {
    let mut root = default_root.to_path_buf();
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("missing --root value");
                    return 2;
                };
                root = PathBuf::from(val);
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!("Usage: cargo xtask report-test-evidence [--root PATH] [--json]");
                return 0;
            }
            other => {
                eprintln!("unknown report-test-evidence option: {other}");
                return 2;
            }
        }
    }

    let report = match collect_evidence(&root, &case_sources()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print!("{}", render_evidence(&report));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    #[test]
    fn test_it_counts_an_attribute_not_a_mention() {
        let text = "\n        // a #[test] in a comment is not a case\n        #[test]\n        fn real_case() {}\n        #[tokio::test]\n        async fn async_case() {}\n        fn helper() {}\n        ";
        assert_eq!(cases_in(text), vec!["real_case", "async_case"]);
    }

    #[test]
    fn test_every_suite_key_names_a_file_with_a_case_in_it() {
        let root = repo_root();
        for (suite, relative) in case_sources() {
            let path = root.join(&relative);
            assert!(path.is_file(), "{suite} names a file that is not in the tree: {relative}");
            if !relative.starts_with("crates/") {
                continue;
            }
            let text = crate::read_text_lf(&path).unwrap();
            assert!(
                !cases_in(&text).is_empty(),
                "{suite} names {relative}, which holds no Rust test case"
            );
        }
    }

    #[test]
    fn test_the_survey_partitions_the_tree_exactly() {
        let root = repo_root();
        let citable_files = citable_crate_files();
        let (citable, uncitable) = survey(&root, &citable_files);
        let mut on_disk = 0usize;
        for path in walk_rs_files(&root.join("crates")) {
            let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
            on_disk += cases_in(&text).len();
        }
        let uncitable_count: usize = uncitable.values().map(Vec::len).sum();
        assert_eq!(
            citable.len() + uncitable_count,
            on_disk,
            "the survey lost or double-counted a case"
        );
        let uncitable_keys: BTreeSet<String> = uncitable.keys().cloned().collect();
        assert!(
            citable_files.is_disjoint(&uncitable_keys),
            "a citable file was also reported as uncitable"
        );
    }

    #[test]
    fn test_counts_mapped_and_unmapped_attributes_and_retains_blocked_suites() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("crates/example/src")).unwrap();
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(
            root.join("crates/example/src/lib.rs"),
            "#[test]\nfn one() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/example/src/other.rs"),
            "#[cfg(windows)]\n#[tokio::test]\nasync fn two() {}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("docs/upstream-parity.json"),
            serde_json::to_string(&json!({
                "verification": {
                    "platforms": {
                        "linux": {
                            "not_runnable": {
                                "old": "historical | pointer\nonly"
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let sources: BTreeMap<String, String> = [
            ("alias-b".to_string(), "crates/example/src/lib.rs".to_string()),
            ("alias-a".to_string(), "crates/example/src/lib.rs".to_string()),
        ]
        .into_iter()
        .collect();
        let report = collect_evidence(root, &sources).unwrap();
        assert_eq!(report["total_attributes"], 2);
        assert_eq!(report["unmapped_attributes"], 1);
        assert_eq!(report["files"][0]["suites"], json!(["alias-a", "alias-b"]));
        assert_eq!(report["not_runnable"][0]["suite"], "old");
        let text = render_evidence(&report);
        assert!(text.contains("no tests were executed"));
        assert!(text.contains("UNMAPPED"));
        assert!(text.contains(r"historical \| pointer only"));
        assert_eq!(
            collect_evidence(root, &BTreeMap::new()).unwrap()["unmapped_attributes"],
            2
        );
    }

    #[test]
    fn test_named_citations_union_aliases_without_counting_helpers_or_execution() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("crates/example/src")).unwrap();
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(
            root.join("crates/example/src/lib.rs"),
            "#[test]\nfn cited() {}\n#[tokio::test]\n#[ignore]\nasync fn ignored_case() {}\nfn helper() {}\n#[cfg(windows)]\n#[test]\nfn uncited() {}\nmod duplicate { #[test] fn cited() {} }\n",
        )
        .unwrap();
        let inventory = json!({
            "capabilities": [
                {"checks": {"first": ["cited", "helper"], "alias": ["cited", "ignored_case"]}},
                {"checks": {"first": ["cited"], "unknown": ["uncited"]}}
            ],
            "verification": {"platforms": {"linux": {"not_runnable": {"alias": "fixture only"}}}}
        });
        std::fs::write(
            root.join("docs/upstream-parity.json"),
            serde_json::to_string(&inventory).unwrap(),
        )
        .unwrap();
        let sources: BTreeMap<String, String> = [
            ("first".to_string(), "crates/example/src/lib.rs".to_string()),
            ("alias".to_string(), "crates/example/src/lib.rs".to_string()),
        ]
        .into_iter()
        .collect();
        let report = collect_evidence(root, &sources).unwrap();
        let file = &report["files"][0];
        assert_eq!(file["attributes"], 4);
        assert_eq!(
            file["named_tests"],
            json!(["cited", "ignored_case", "uncited"])
        );
        assert_eq!(file["cited_names"], json!(["cited", "ignored_case"]));
        assert_eq!(file["uncited_names"], json!(["uncited"]));
        assert_eq!(report["not_runnable"][0]["suite"], "alias");
        assert!(render_evidence(&report).contains("not execution coverage"));
        assert_eq!(report, collect_evidence(root, &sources).unwrap());
    }

    #[test]
    fn test_empty_inventory() {
        let report = json!({
            "files": [],
            "not_runnable": [],
            "total_attributes": 0,
            "unmapped_attributes": 0
        });
        assert!(render_evidence(&report).contains("Total attributes: 0"));
    }
}

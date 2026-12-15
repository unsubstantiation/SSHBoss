//! Pure-Rust Commander UI business logic moved out of browser JavaScript:
//! - Checksum manifest formatting (GNU coreutils), filename derivation, and
//!   BSD/GNU/bare-digest verification (`POST /api/checksum/manifest`, `POST /api/checksum/verify`).
//! - Bidirectional directory comparison across `time_or_size`, `time`, `size`,
//!   `missing`, and `newer_or_size` modes (`POST /api/compare-directories`).
//! - Custom-command template analysis (`!?label?default!`, `!*`, `!.`, `{file}`,
//!   `{files}`, `{stem}`), directory-exclusion filtering, and confirmation preview
//!   rendering (`POST /api/custom-commands` `inspect` / `prepare`).
//! - Key/session export subline & credential-flag summarization and SSH key-install
//!   eligibility / secret-free ad-hoc session construction.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// 1. Checksum manifest formatting & verification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksumVerifyItem {
    pub name: String,
    /// `"matched"`, `"mismatched"`, or `"skipped"`.
    pub status: String,
}

fn is_hex_digest(token: &str) -> bool {
    (8..=128).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn leaf_of_manifest_path(raw: &str) -> Option<&str> {
    raw.trim()
        .rsplit(['/', '\\'])
        .next()
        .filter(|leaf| !leaf.is_empty())
}

/// Formats computed checksum results as GNU coreutils lines (`<hex>  <name>\n`).
pub fn format_checksum_manifest(results: &[Value]) -> String {
    let mut out = String::new();
    for item in results {
        let Some(name) = item.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(checksum) = item
            .get("checksum")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        out.push_str(&checksum.to_ascii_lowercase());
        out.push_str("  ");
        out.push_str(name);
        out.push('\n');
    }
    out
}

/// Computes the default manifest filename (`<file>.<alg>` for one file or `<ALG>SUMS` for multiple).
pub fn default_checksum_filename(algorithm: &str, names: &[String]) -> String {
    let cleaned: String = algorithm
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let alg = if cleaned.is_empty() {
        "sha256".to_string()
    } else {
        cleaned
    };
    if names.len() == 1 && !names[0].is_empty() {
        format!("{}.{alg}", names[0])
    } else {
        format!("{}SUMS", alg.to_ascii_uppercase())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedExpectedChecksums {
    pub bare: Option<String>,
    pub by_leaf: BTreeMap<String, String>,
}

/// Parses user-pasted checksum text:
/// - Single bare hex digest (`8..=128` hex digits) when verifying a single file.
/// - BSD tag format: `SHA256 (path/to/file.tar.gz) = <hex>`.
/// - GNU coreutils format: `<hex>  path/to/file.tar.gz` or `<hex> *path/to/file.tar.gz`.
pub fn parse_expected_checksums(raw_input: &str, item_count: usize) -> ParsedExpectedChecksums {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return ParsedExpectedChecksums::default();
    }
    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() == 1 && item_count == 1 && is_hex_digest(lines[0]) {
        return ParsedExpectedChecksums {
            bare: Some(lines[0].to_ascii_lowercase()),
            by_leaf: BTreeMap::new(),
        };
    }

    let mut by_leaf = BTreeMap::new();
    for line in lines {
        // BSD tag format: `ALG (filename) = HEX`
        if let Some((left, right)) = line.rsplit_once('=') {
            let hex = right.trim();
            if is_hex_digest(hex) {
                let left_trimmed = left.trim();
                if let (Some(open_idx), Some( raw_inside )) = (
                    left_trimmed.find('('),
                    left_trimmed.strip_suffix(')'),
                ) {
                    let prefix = left_trimmed[..open_idx].trim();
                    if !prefix.is_empty()
                        && prefix
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        let inner = &raw_inside[open_idx + 1..];
                        if let Some(leaf) = leaf_of_manifest_path(inner) {
                            by_leaf.insert(leaf.to_string(), hex.to_ascii_lowercase());
                            continue;
                        }
                    }
                }
            }
        }

        // GNU coreutils format: `HEX  filename` or `HEX *filename`
        let first_ws = line.find(char::is_whitespace);
        if let Some(ws_idx) = first_ws {
            let hex = &line[..ws_idx];
            if is_hex_digest(hex) {
                let mut rest = line[ws_idx..].trim_start();
                if let Some(stripped) = rest.strip_prefix('*') {
                    rest = stripped;
                }
                if let Some(leaf) = leaf_of_manifest_path(rest) {
                    by_leaf.insert(leaf.to_string(), hex.to_ascii_lowercase());
                }
            }
        }
    }

    ParsedExpectedChecksums {
        bare: None,
        by_leaf,
    }
}

pub fn verify_checksum_results(raw_input: &str, results: &[Value]) -> Value {
    let parsed = parse_expected_checksums(raw_input, results.len());
    let valid_input = parsed.bare.is_some() || !parsed.by_leaf.is_empty();
    if !valid_input {
        return json!({
            "success": true,
            "valid_input": false,
            "compared": 0,
            "matched": 0,
            "mismatched": 0,
            "items": [],
        });
    }

    let mut compared = 0usize;
    let mut matched = 0usize;
    let mut mismatched = 0usize;
    let mut items = Vec::with_capacity(results.len());

    for entry in results {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let actual = entry
            .get("checksum")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let expected = parsed
            .bare
            .as_deref()
            .or_else(|| parsed.by_leaf.get(&name).map(String::as_str));

        let status = match expected {
            Some(exp) if !actual.is_empty() => {
                compared += 1;
                if actual == exp {
                    matched += 1;
                    "matched"
                } else {
                    mismatched += 1;
                    "mismatched"
                }
            }
            _ => "skipped",
        };
        items.push(ChecksumVerifyItem {
            name,
            status: status.to_string(),
        });
    }

    json!({
        "success": true,
        "valid_input": true,
        "compared": compared,
        "matched": matched,
        "mismatched": mismatched,
        "items": items,
    })
}

/// Builds the common response for locally- and remotely-computed checksums.
pub fn build_checksum_results_reply(algorithm: &str, results: Vec<Value>) -> Value {
    let names: Vec<String> = results
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();
    let manifest = format_checksum_manifest(&results);
    let default_filename = default_checksum_filename(algorithm, &names);
    json!({
        "success": true,
        "algorithm": algorithm,
        "results": results,
        "manifest": manifest,
        "default_filename": default_filename,
    })
}

pub fn build_checksum_manifest_reply(body: &Value) -> Value {
    let algorithm = body
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or("sha-256");
    let results = body
        .get("results")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let names: Vec<String> = body
        .get("names")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_else(|| {
            results
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        });
    let manifest = format_checksum_manifest(results);
    let default_filename = default_checksum_filename(algorithm, &names);
    json!({
        "success": true,
        "manifest": manifest,
        "default_filename": default_filename,
    })
}

// ---------------------------------------------------------------------------
// 2. Directory comparison diffing (`POST /api/compare-directories`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NormalizedCompareEntry {
    name: String,
    size: u64,
    mtime: i64,
    is_plain_dir: bool,
}

fn normalize_compare_entry(val: &Value) -> Option<NormalizedCompareEntry> {
    let name = val.get("name")?.as_str()?.to_string();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let is_dir = val.get("is_dir").and_then(Value::as_bool).unwrap_or(false);
    let is_symlink = val
        .get("is_symlink")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || val
            .get("permissions")
            .and_then(Value::as_str)
            .is_some_and(|p| p.starts_with('l'));
    let size = val.get("size").and_then(Value::as_u64).unwrap_or(0);
    let mtime = val
        .get("mtime")
        .and_then(Value::as_i64)
        .or_else(|| val.get("mtime").and_then(Value::as_f64).map(|f| f as i64))
        .unwrap_or(0);
    Some(NormalizedCompareEntry {
        name,
        size,
        mtime,
        is_plain_dir: is_dir && !is_symlink,
    })
}

fn entry_differs_for_compare(
    entry: &NormalizedCompareEntry,
    other: Option<&NormalizedCompareEntry>,
    mode: &str,
    include_dirs: bool,
) -> bool {
    let Some(peer) = other else {
        if entry.is_plain_dir && !include_dirs {
            return false;
        }
        return true;
    };
    if entry.is_plain_dir || peer.is_plain_dir {
        return false;
    }
    let em = entry.mtime;
    let om = peer.mtime;
    match mode {
        "missing" => false,
        "size" => entry.size != peer.size,
        "time" => em > 0 && om > 0 && em > om,
        "both" | "newer_or_size" => (em > 0 && om > 0 && em > om) || entry.size != peer.size,
        _ => {
            (em > 0 && om > 0 && em > om)
                || ((em == 0 || om == 0 || em == om) && entry.size != peer.size)
        }
    }
}

pub fn compare_directory_entries(
    local_raw: &[Value],
    remote_raw: &[Value],
    criteria: &str,
    include_dirs: bool,
) -> Value {
    let mode = match criteria {
        "missing" | "size" | "time" | "both" | "newer_or_size" | "time_or_size" => criteria,
        _ => "time_or_size",
    };
    let local: Vec<NormalizedCompareEntry> = local_raw
        .iter()
        .filter_map(normalize_compare_entry)
        .collect();
    let remote: Vec<NormalizedCompareEntry> = remote_raw
        .iter()
        .filter_map(normalize_compare_entry)
        .collect();

    let local_map: HashMap<&str, &NormalizedCompareEntry> =
        local.iter().map(|e| (e.name.as_str(), e)).collect();
    let remote_map: HashMap<&str, &NormalizedCompareEntry> =
        remote.iter().map(|e| (e.name.as_str(), e)).collect();

    let local_selected: Vec<String> = local
        .iter()
        .filter(|entry| {
            entry_differs_for_compare(
                entry,
                remote_map.get(entry.name.as_str()).copied(),
                mode,
                include_dirs,
            )
        })
        .map(|entry| entry.name.clone())
        .collect();

    let remote_selected: Vec<String> = remote
        .iter()
        .filter(|entry| {
            entry_differs_for_compare(
                entry,
                local_map.get(entry.name.as_str()).copied(),
                mode,
                include_dirs,
            )
        })
        .map(|entry| entry.name.clone())
        .collect();

    json!({
        "success": true,
        "criteria": mode,
        "include_dirs": include_dirs,
        "local_selected": local_selected,
        "remote_selected": remote_selected,
    })
}

// ---------------------------------------------------------------------------
// 3. Custom command template inspection, prompt extraction & preview
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCommandPrompt {
    pub label: String,
    #[serde(rename = "defaultValue")]
    pub default_value: String,
}

/// Extracts interactive `!?label?default!` prompt definitions in left-to-right order.
pub fn extract_custom_command_prompts(cmd: &str) -> Vec<CustomCommandPrompt> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut prompts = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '!' {
            if let Some(&next) = chars.get(i + 1) {
                if next == '?' {
                    if let Some(rel_end) = chars[i + 2..].iter().position(|&c| c == '!') {
                        let inner: String = chars[i + 2..i + 2 + rel_end].iter().collect();
                        if let Some((label, def)) = inner.split_once('?') {
                            prompts.push(CustomCommandPrompt {
                                label: label.to_string(),
                                default_value: def.to_string(),
                            });
                        } else {
                            prompts.push(CustomCommandPrompt {
                                label: inner,
                                default_value: String::new(),
                            });
                        }
                        i += 3 + rel_end;
                        continue;
                    }
                } else if matches!(next, '!' | '/' | '@' | '#' | 'U' | 'S' | '*' | '.') {
                    i += 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    prompts
}

/// Returns `true` when `cmd` references selected pane entries as a single
/// placeholder (`{file}`, `{stem}`, `!.`, or bare `!`), so a template runs once
/// per selected item. `!?prompt?default!` and session/path tokens (`!!`, `!/`,
/// `!@`, `!#`, `!U`, `!S`) are skipped; `!*` names the whole selection instead.
pub fn custom_template_names_single_entry(cmd: &str) -> bool {
    if cmd.contains("{file}") || cmd.contains("{stem}") {
        return true;
    }
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '!' {
            match chars.get(i + 1).copied() {
                Some('!') | Some('/') | Some('@') | Some('#') | Some('U') | Some('S')
                | Some('*') => {
                    i += 2;
                    continue;
                }
                Some('?') => {
                    if let Some(rel) = chars[i + 2..].iter().position(|c| *c == '!') {
                        i += 2 + rel + 1;
                        continue;
                    }
                    return true;
                }
                Some('.') => return true,
                _ => return true,
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` when `cmd` references the whole selection (`{files}` or `!*`).
pub fn custom_template_names_group_entry(cmd: &str) -> bool {
    if cmd.contains("{files}") {
        return true;
    }
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '!' {
            match chars.get(i + 1).copied() {
                Some('*') => return true,
                Some('?') => {
                    if let Some(rel) = chars[i + 2..].iter().position(|c| *c == '!') {
                        i += 2 + rel + 1;
                        continue;
                    }
                }
                Some('!') | Some('/') | Some('@') | Some('#') | Some('U') | Some('S')
                | Some('.') => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` when `cmd` references selected pane entries (`{file}`, `{files}`,
/// `{stem}`, `!*`, `!.`, or bare `!`), distinguishing them from `!?prompt?default!`
/// and session/path tokens (`!!`, `!/`, `!@`, `!#`, `!U`, `!S`).
pub fn custom_template_names_file(cmd: &str) -> bool {
    custom_template_names_single_entry(cmd) || custom_template_names_group_entry(cmd)
}

/// Renders the human-readable confirmation preview for a custom command before execution.
pub fn preview_custom_command_text(
    cmd: &str,
    chosen_names: &[String],
    prompt_values: &[String],
) -> String {
    let chars: Vec<char> = cmd.chars().collect();
    let mut out = String::with_capacity(cmd.len() + 16);
    let mut prompt_idx = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '!' && chars.get(i + 1) == Some(&'?') {
            if let Some(rel_end) = chars[i + 2..].iter().position(|&c| c == '!') {
                let val = prompt_values
                    .get(prompt_idx)
                    .map(String::as_str)
                    .unwrap_or("");
                prompt_idx += 1;
                let quoted = serde_json::to_string(val).unwrap_or_else(|_| format!("\"{val}\""));
                out.push_str(&quoted);
                i += 3 + rel_end;
                continue;
            }
        }
        if chars[i] == '!' && chars.get(i + 1) == Some(&'!') {
            out.push_str("!!");
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    if !chosen_names.is_empty() {
        let replacement = if chosen_names.len() == 1 {
            chosen_names[0].as_str()
        } else {
            "\u{2026}"
        };
        out = out.replace("{file}", replacement);
    }
    out
}

/// Attaches `needs_selection` and `prompts` metadata onto a stored custom-command JSON object.
pub fn enrich_custom_command_json(mut value: Value) -> Value {
    let cmd = value
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let needs_selection = custom_template_names_file(&cmd);
    let prompts = extract_custom_command_prompts(&cmd);
    if let Some(obj) = value.as_object_mut() {
        obj.insert("needs_selection".to_string(), Value::Bool(needs_selection));
        obj.insert(
            "prompts".to_string(),
            serde_json::to_value(prompts).unwrap_or_else(|_| json!([])),
        );
    }
    value
}

pub fn enrich_custom_commands_list(cmds: Vec<Value>) -> Vec<Value> {
    cmds.into_iter().map(enrich_custom_command_json).collect()
}

pub fn prepare_custom_command_execution(body: &Value) -> Value {
    let command = body.get("command").and_then(Value::as_str).unwrap_or("");
    let apply_to_directories = body
        .get("apply_to_directories")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let needs_selection = custom_template_names_file(command);
    let prompts = extract_custom_command_prompts(command);

    let selected: Vec<String> = body
        .get("selected_names")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let entries = body
        .get("entries")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut files_only_empty = false;
    let chosen_names: Vec<String> = if !needs_selection {
        Vec::new()
    } else if !apply_to_directories && !selected.is_empty() {
        let filtered: Vec<String> = selected
            .into_iter()
            .filter(|name| {
                let ent = entries
                    .iter()
                    .find(|e| e.get("name").and_then(Value::as_str) == Some(name.as_str()));
                let is_plain_dir = ent.is_some_and(|e| {
                    let is_dir = e.get("is_dir").and_then(Value::as_bool).unwrap_or(false);
                    let is_symlink = e
                        .get("is_symlink")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || e.get("permissions")
                            .and_then(Value::as_str)
                            .is_some_and(|p| p.starts_with('l'));
                    is_dir && !is_symlink
                });
                !is_plain_dir
            })
            .collect();
        if filtered.is_empty() {
            files_only_empty = true;
        }
        filtered
    } else {
        selected
    };

    let prompt_values: Vec<String> = body
        .get("prompt_values")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let preview = preview_custom_command_text(command, &chosen_names, &prompt_values);

    json!({
        "success": true,
        "needs_selection": needs_selection,
        "prompts": prompts,
        "chosen_names": chosen_names,
        "files_only_empty": files_only_empty,
        "preview": preview,
    })
}

// ---------------------------------------------------------------------------
// 4. Key/session subline & credential summary + SSH key-install helpers
// ---------------------------------------------------------------------------

pub fn format_site_subline(
    protocol: &str,
    host: &str,
    port: u16,
    username: &str,
    local_dir: &str,
    other_local_dir: &str,
) -> String {
    let proto = if protocol.trim().is_empty() {
        "sftp"
    } else {
        protocol.trim()
    };
    if proto.eq_ignore_ascii_case("local") {
        if !local_dir.is_empty() && !other_local_dir.is_empty() {
            return format!("local \u{00b7} {local_dir} \u{2194} {other_local_dir}");
        }
        if !local_dir.is_empty() {
            return format!("local \u{00b7} {local_dir}");
        }
        return "local".to_string();
    }
    if host.is_empty() {
        return proto.to_string();
    }
    let user_prefix = if username.is_empty() {
        String::new()
    } else {
        format!("{username}@")
    };
    let port_suffix = if port > 0 {
        format!(":{port}")
    } else {
        String::new()
    };
    format!("{proto}://{user_prefix}{host}{port_suffix}")
}

/// Enriches a GUI session JSON object with canonical export metadata (`subline`,
/// `export_has_password`, `export_has_key_passphrase`, `export_has_ssh_key`).
pub fn enrich_gui_session_export_summary(mut site: Value) -> Value {
    let protocol = site
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("sftp")
        .to_string();
    let host = site
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let port = site
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(0);
    let username = site
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let local_dir = site
        .get("local_dir")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let other_local_dir = site
        .get("other_local_dir")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let subline = format_site_subline(
        &protocol,
        &host,
        port,
        &username,
        &local_dir,
        &other_local_dir,
    );
    let has_any_password = site
        .get("has_password")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || site
            .get("has_proxy_password")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || site
            .get("has_tunnel_password")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let has_any_key_passphrase = site
        .get("has_key_passphrase")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || site
            .get("has_tunnel_passphrase")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let non_empty_str = |key: &str| {
        site.get(key)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    };
    let tunnel_key = site
        .get("tunnel")
        .and_then(Value::as_object)
        .and_then(|t| t.get("keyfile"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let has_any_ssh_key = non_empty_str("private_key")
        || non_empty_str("keyfile")
        || non_empty_str("tunnel_private_key")
        || non_empty_str("sshboss_public_key_file")
        || non_empty_str("sshboss_tunnel_public_key_file")
        || tunnel_key;

    if let Some(obj) = site.as_object_mut() {
        obj.insert("subline".to_string(), Value::String(subline));
        obj.insert(
            "export_has_password".to_string(),
            Value::Bool(has_any_password),
        );
        obj.insert(
            "export_has_key_passphrase".to_string(),
            Value::Bool(has_any_key_passphrase),
        );
        obj.insert(
            "export_has_ssh_key".to_string(),
            Value::Bool(has_any_ssh_key),
        );
    }
    site
}

pub fn can_install_ssh_key_for_protocol(connected: bool, is_local: bool, protocol: &str) -> bool {
    connected
        && !is_local
        && matches!(
            protocol.trim().to_ascii_lowercase().as_str(),
            "sftp" | "scp" | "ssh"
        )
}

/// Builds a secret-scrubbed session payload from a connected tab's redacted
/// session object, pointing `keyfile` at the newly installed vault reference.
pub fn build_adhoc_key_session(tab_session: &Value, reference: &str) -> Value {
    let mut map = tab_session.as_object().cloned().unwrap_or_default();
    for secret_key in [
        "password",
        "key_passphrase",
        "proxy_password",
        "tunnel_password",
        "tunnel_passphrase",
    ] {
        map.remove(secret_key);
    }
    map.insert("keyfile".to_string(), Value::String(reference.to_string()));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_manifest_formats_gnu_lines_and_default_names() {
        let results = vec![
            json!({ "name": "release.tar.gz", "checksum": "AABBCCDD00112233" }),
            json!({ "name": "broken.bin", "error": "permission denied" }),
        ];
        assert_eq!(
            format_checksum_manifest(&results),
            "aabbccdd00112233  release.tar.gz\n"
        );
        assert_eq!(
            default_checksum_filename("sha-256", &["release.tar.gz".to_string()]),
            "release.tar.gz.sha256"
        );
        assert_eq!(
            default_checksum_filename("sha-256", &["a.bin".to_string(), "b.bin".to_string()]),
            "SHA256SUMS"
        );
        assert_eq!(
            build_checksum_results_reply("sha-256", results),
            json!({
                "success": true,
                "algorithm": "sha-256",
                "results": [
                    { "name": "release.tar.gz", "checksum": "AABBCCDD00112233" },
                    { "name": "broken.bin", "error": "permission denied" },
                ],
                "manifest": "aabbccdd00112233  release.tar.gz\n",
                "default_filename": "SHA256SUMS",
            })
        );
    }

    #[test]
    fn checksum_verification_supports_bare_gnu_and_bsd_formats() {
        let single = vec![json!({
            "name": "release.tar.gz",
            "checksum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        })];
        let ok_bare = verify_checksum_results(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &single,
        );
        assert_eq!(ok_bare["valid_input"], true);
        assert_eq!(ok_bare["matched"], 1);
        assert_eq!(ok_bare["mismatched"], 0);

        let multi = vec![
            json!({ "name": "alpha.tar.gz", "checksum": "1111111122222222" }),
            json!({ "name": "beta.zip", "checksum": "3333333344444444" }),
        ];
        let pasted = "\
            SHA256 (dist/alpha.tar.gz) = 1111111122222222\n\
            9999999988888888 *C:\\builds\\beta.zip\n";
        let report = verify_checksum_results(pasted, &multi);
        assert_eq!(report["valid_input"], true);
        assert_eq!(report["compared"], 2);
        assert_eq!(report["matched"], 1);
        assert_eq!(report["mismatched"], 1);
        assert_eq!(report["items"][0]["status"], "matched");
        assert_eq!(report["items"][1]["status"], "mismatched");

        let invalid = verify_checksum_results("not-a-digest", &single);
        assert_eq!(invalid["valid_input"], false);
    }

    #[test]
    fn directory_comparison_honors_all_modes_and_symlink_vs_dir_rules() {
        let local = vec![
            json!({ "name": "newer_same_size.txt", "size": 100, "mtime": 500, "is_dir": false, "permissions": "-rw-r--r--" }),
            json!({ "name": "older_diff_size.txt", "size": 250, "mtime": 100, "is_dir": false, "permissions": "-rw-r--r--" }),
            json!({ "name": "only_local_dir", "size": 0, "mtime": 300, "is_dir": true, "permissions": "drwxr-xr-x" }),
            json!({ "name": "dir_symlink", "size": 12, "mtime": 300, "is_dir": true, "permissions": "lrwxrwxrwx" }),
        ];
        let remote = vec![
            json!({ "name": "newer_same_size.txt", "size": 100, "mtime": 200, "is_dir": false, "permissions": "-rw-r--r--" }),
            json!({ "name": "older_diff_size.txt", "size": 100, "mtime": 400, "is_dir": false, "permissions": "-rw-r--r--" }),
        ];

        let size_no_dirs = compare_directory_entries(&local, &remote, "size", false);
        assert_eq!(
            size_no_dirs["local_selected"],
            json!(["older_diff_size.txt", "dir_symlink"])
        );
        assert_eq!(
            size_no_dirs["remote_selected"],
            json!(["older_diff_size.txt"])
        );

        let default_with_dirs = compare_directory_entries(&local, &remote, "time_or_size", true);
        assert_eq!(
            default_with_dirs["local_selected"],
            json!(["newer_same_size.txt", "only_local_dir", "dir_symlink"])
        );
        assert_eq!(
            default_with_dirs["remote_selected"],
            json!(["older_diff_size.txt"])
        );
    }

    #[test]
    fn custom_command_templates_parse_prompts_selection_and_previews() {
        assert!(!custom_template_names_file("mkdir !?Folder name?work!"));
        assert!(!custom_template_names_file("echo !! !/ !@ !# !U !S"));
        assert!(custom_template_names_file("chmod 600 !*"));
        assert!(custom_template_names_file("call mv ! !."));
        assert!(custom_template_names_file("checksum sha-256 {file}"));

        let prompts = extract_custom_command_prompts("cp !?Source?a.txt! !?Dest!");
        assert_eq!(
            prompts,
            vec![
                CustomCommandPrompt {
                    label: "Source".to_string(),
                    default_value: "a.txt".to_string(),
                },
                CustomCommandPrompt {
                    label: "Dest".to_string(),
                    default_value: String::new(),
                },
            ]
        );

        let prepared = prepare_custom_command_execution(&json!({
            "command": "chmod !?Mode?0600! {file}",
            "apply_to_directories": false,
            "selected_names": ["folder", "notes.txt"],
            "entries": [
                { "name": "folder", "is_dir": true, "permissions": "drwxr-xr-x" },
                { "name": "notes.txt", "is_dir": false, "permissions": "-rw-r--r--" }
            ],
            "prompt_values": ["0640"]
        }));
        assert_eq!(prepared["needs_selection"], true);
        assert_eq!(prepared["chosen_names"], json!(["notes.txt"]));
        assert_eq!(prepared["files_only_empty"], false);
        assert_eq!(prepared["preview"], "chmod \"0640\" notes.txt");
    }

    #[test]
    fn session_sublines_and_adhoc_key_sessions_strip_secrets() {
        let dual = enrich_gui_session_export_summary(json!({
            "name": "Dual",
            "protocol": "local",
            "local_dir": "/srv/left",
            "other_local_dir": "/srv/right",
            "has_tunnel_password": true,
            "tunnel_private_key": "vaultkey://0123"
        }));
        assert_eq!(dual["subline"], "local \u{00b7} /srv/left \u{2194} /srv/right");
        assert_eq!(dual["export_has_password"], true);
        assert_eq!(dual["export_has_ssh_key"], true);

        assert!(can_install_ssh_key_for_protocol(true, false, "SFTP"));
        assert!(!can_install_ssh_key_for_protocol(true, false, "ftp"));
        assert!(!can_install_ssh_key_for_protocol(false, false, "ssh"));
        assert!(!can_install_ssh_key_for_protocol(true, true, "sftp"));

        let scrubbed = build_adhoc_key_session(
            &json!({
                "protocol": "sftp",
                "host": "127.0.0.1",
                "port": 2222,
                "username": "alice",
                "password": "transient-secret",
                "key_passphrase": "pass",
                "proxy_password": "p2"
            }),
            "vaultkey://abcdef",
        );
        assert_eq!(scrubbed["keyfile"], "vaultkey://abcdef");
        assert!(scrubbed.get("password").is_none());
        assert!(scrubbed.get("key_passphrase").is_none());
        assert!(scrubbed.get("proxy_password").is_none());
    }
}

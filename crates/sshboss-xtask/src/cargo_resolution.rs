//! Cargo dependency resolution recording (`record-cargo-resolution`) and
//! cross-platform resolution graph review (`review-cargo-resolutions`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

pub const MAX_LOCK_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Preserve an existing `Cargo.lock` without resolving or mutating it.
pub fn record(
    root: &Path,
    output: &Path,
    commit: &str,
    run_id: &str,
    tools: &BTreeMap<String, String>,
) -> Result<Value, String> {
    let lock_path = root.join("Cargo.lock");
    let data = std::fs::read(&lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    if data.is_empty() {
        return Err("Cargo.lock is empty".to_string());
    }
    std::fs::create_dir_all(output)
        .map_err(|e| format!("{}: {e}", output.display()))?;
    std::fs::write(output.join("Cargo.lock"), &data)
        .map_err(|e| format!("{}: {e}", output.join("Cargo.lock").display()))?;
    let manifest = json!({
        "cargo_lock_sha256": sha256_hex(&data),
        "commit": commit,
        "run_id": run_id,
        "schema": 1,
        "scope": "Observed dependency resolution, not reproducible-build certification",
        "tools": tools,
    });
    let serialized = serde_json::to_string_pretty(&manifest)
        .map_err(|e| e.to_string())?
        + "\n";
    std::fs::write(output.join("resolution.json"), serialized)
        .map_err(|e| format!("{}: {e}", output.join("resolution.json").display()))?;
    Ok(manifest)
}

pub fn run_record_from_env(root: &Path, output: Option<&Path>) -> Result<(), String> {
    let commit = std::env::var("GITHUB_SHA")
        .map_err(|_| "GITHUB_SHA environment variable is required".to_string())?;
    let run_id = std::env::var("GITHUB_RUN_ID")
        .map_err(|_| "GITHUB_RUN_ID environment variable is required".to_string())?;
    let mut tools = BTreeMap::new();
    for tool in ["cargo", "rustc"] {
        let out = Command::new(tool)
            .arg("--version")
            .output()
            .map_err(|e| format!("failed to run `{tool} --version`: {e}"))?;
        if !out.status.success() {
            return Err(format!("`{tool} --version` exited with {}", out.status));
        }
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        tools.insert(tool.to_string(), ver);
    }
    let default_out = root.join("target/dependency-resolution");
    let target_out = output.unwrap_or(&default_out);
    record(root, target_out, &commit, &run_id, &tools).map(|_| ())
}

fn bounded_read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| "resolution review requires ordinary non-symlink inputs".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("resolution review requires ordinary non-symlink inputs".to_string());
    }
    let file = std::fs::File::open(path)
        .map_err(|_| "resolution review input could not be opened".to_string())?;
    let mut buf = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "resolution review input could not be read".to_string())?;
    if buf.len() > limit {
        return Err("resolution review input exceeds its size bound".to_string());
    }
    Ok(buf)
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_source(source: &str, checksum: &str) -> Result<(), String> {
    if source.is_empty() {
        if !checksum.is_empty() {
            return Err("source-less package must not claim a registry checksum".to_string());
        }
        return Ok(());
    }
    let Some((kind, url_str)) = source.split_once('+') else {
        return Err("unrecognized package source; review with Cargo".to_string());
    };
    if !matches!(kind, "registry" | "sparse" | "git") {
        return Err("unrecognized package source; review with Cargo".to_string());
    }
    let parsed = Url::parse(url_str)
        .map_err(|_| "unsupported package source URL".to_string())?;
    if parsed.password().is_some()
        || (!parsed.username().is_empty() && parsed.scheme() != "ssh")
        || parsed
            .query_pairs()
            .any(|(k, _)| !matches!(k.as_ref(), "branch" | "tag" | "rev"))
    {
        return Err(
            "credential-bearing or unsupported source URL; do not persist review output"
                .to_string(),
        );
    }
    if !matches!(parsed.scheme(), "https" | "ssh" | "file" | "http")
        || (parsed.scheme() != "file" && parsed.host_str().is_none_or(str::is_empty))
    {
        return Err("unsupported package source URL".to_string());
    }
    if matches!(kind, "registry" | "sparse") {
        if !is_lower_hex(checksum, 64) {
            return Err(
                "registry package requires a canonical SHA-256 checksum".to_string(),
            );
        }
    } else {
        let frag = parsed.fragment().unwrap_or("");
        if !(is_lower_hex(frag, 40) || is_lower_hex(frag, 64)) {
            return Err("Git source must pin a complete commit hash".to_string());
        }
        if !checksum.is_empty() {
            return Err("Git package must not claim a registry checksum".to_string());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageNode {
    pub checksum: String,
    pub dependencies: Vec<String>,
}

pub type PackageKey = (String, String, String);
pub type PackageGraph = BTreeMap<PackageKey, PackageNode>;

#[derive(Debug, Default)]
struct RawPackage {
    name: Option<String>,
    version: Option<String>,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Option<Vec<String>>,
}

fn parse_toml_basic_string(input: &str) -> Result<(&str, String), String> {
    let rest = input
        .strip_prefix('"')
        .ok_or_else(|| "expected basic TOML string".to_string())?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((&rest[idx + 1..], out)),
            '\\' => {
                let (_, esc) = chars
                    .next()
                    .ok_or_else(|| "unterminated escape in TOML string".to_string())?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    _ => return Err("unsupported escape in Cargo.lock string".to_string()),
                }
            }
            '\r' | '\n' => return Err("newline inside basic TOML string".to_string()),
            other => out.push(other),
        }
    }
    Err("unterminated TOML string".to_string())
}

fn strip_toml_line_comment(s: &str) -> Result<&str, String> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return Ok(&s[..i]);
        }
    }
    if in_quotes {
        return Err("unterminated quote in Cargo.lock".to_string());
    }
    Ok(s)
}

fn parse_cargo_lock(raw: &str) -> Result<(i64, Vec<RawPackage>), String> {
    let mut lock_version: Option<i64> = None;
    let mut packages: Vec<RawPackage> = Vec::new();
    let mut current: Option<RawPackage> = None;
    let mut in_other_section = false;
    let mut lines = raw.lines().peekable();

    while let Some(raw_line) = lines.next() {
        let uncommented = strip_toml_line_comment(raw_line)?.trim();
        if uncommented.is_empty() {
            continue;
        }
        if uncommented == "[[package]]" {
            if let Some(pkg) = current.take() {
                packages.push(pkg);
            }
            current = Some(RawPackage::default());
            in_other_section = false;
            continue;
        }
        if uncommented.starts_with('[') && uncommented.ends_with(']') {
            if let Some(pkg) = current.take() {
                packages.push(pkg);
            }
            in_other_section = true;
            continue;
        }
        let Some((key_raw, val_raw)) = uncommented.split_once('=') else {
            return Err("invalid TOML line in Cargo.lock".to_string());
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        if current.is_none() && !in_other_section {
            if key == "version" {
                if lock_version.is_some() {
                    return Err("duplicate version in Cargo.lock".to_string());
                }
                let v: i64 = val
                    .parse()
                    .map_err(|_| "invalid lock version".to_string())?;
                lock_version = Some(v);
            }
            continue;
        }
        if in_other_section {
            if val.starts_with('[') && !val.ends_with(']') {
                for next_line in lines.by_ref() {
                    let nc = strip_toml_line_comment(next_line)?.trim();
                    if nc.ends_with(']') {
                        break;
                    }
                }
            }
            continue;
        }
        let pkg = current.as_mut().expect("active package table");
        match key {
            "name" | "version" | "source" | "checksum" => {
                let (trailing, parsed) = parse_toml_basic_string(val)?;
                if !trailing.trim().is_empty() {
                    return Err("unexpected trailing tokens in Cargo.lock".to_string());
                }
                let slot = match key {
                    "name" => &mut pkg.name,
                    "version" => &mut pkg.version,
                    "source" => &mut pkg.source,
                    "checksum" => &mut pkg.checksum,
                    _ => unreachable!(),
                };
                if slot.is_some() {
                    return Err(format!("duplicate key {key} in package"));
                }
                *slot = Some(parsed);
            }
            "dependencies" | "replace" => {
                if key == "replace" {
                    let (trailing, _) = parse_toml_basic_string(val)?;
                    if !trailing.trim().is_empty() {
                        return Err("unexpected trailing tokens in replace".to_string());
                    }
                    continue;
                }
                if pkg.dependencies.is_some() {
                    return Err("duplicate dependencies key".to_string());
                }
                let mut array_buf = val.to_string();
                while !array_buf.trim_end().ends_with(']') {
                    let next = lines
                        .next()
                        .ok_or_else(|| "unterminated dependencies array".to_string())?;
                    let nc = strip_toml_line_comment(next)?;
                    array_buf.push('\n');
                    array_buf.push_str(nc);
                }
                let inner = array_buf
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(|| "malformed dependencies array".to_string())?;
                let mut items = Vec::new();
                let mut rest = inner.trim();
                while !rest.is_empty() {
                    let (after, item) = parse_toml_basic_string(rest)?;
                    items.push(item);
                    rest = after.trim_start();
                    if let Some(after_comma) = rest.strip_prefix(',') {
                        rest = after_comma.trim_start();
                    } else if !rest.is_empty() {
                        return Err("expected comma in dependencies array".to_string());
                    }
                }
                pkg.dependencies = Some(items);
            }
            _ => return Err(format!("unsupported package key {key}")),
        }
    }
    if let Some(pkg) = current.take() {
        packages.push(pkg);
    }
    let version = lock_version.ok_or_else(|| "missing lockfile version".to_string())?;
    Ok((version, packages))
}

fn validate_edges(graph: &PackageGraph) -> Result<(), String> {
    let mut by_name: BTreeMap<&str, Vec<&PackageKey>> = BTreeMap::new();
    for key in graph.keys() {
        by_name.entry(key.0.as_str()).or_default().push(key);
    }
    let dep_re = Regex::new(r"^([^ ()]+)(?: ([^ ()]+))?(?: \(([^()]+)\))?\z")
        .expect("valid dep regex");
    for pkg in graph.values() {
        for dep in &pkg.dependencies {
            let caps = dep_re
                .captures(dep)
                .ok_or_else(|| "malformed dependency reference".to_string())?;
            let name = caps.get(1).unwrap().as_str();
            let ver = caps.get(2).map(|m| m.as_str());
            let src = caps.get(3).map(|m| m.as_str());
            let candidates = by_name
                .get(name)
                .map(|list| {
                    list.iter()
                        .filter(|k| {
                            ver.is_none_or(|v| k.1 == v) && src.is_none_or(|s| k.2 == s)
                        })
                        .count()
                })
                .unwrap_or(0);
            if candidates != 1 {
                return Err("dangling or ambiguous dependency reference".to_string());
            }
        }
    }
    Ok(())
}

fn source_review(graph: &PackageGraph) -> Vec<Value> {
    let mut findings = Vec::new();
    for ((name, version, source), pkg) in graph {
        let (kind, review) = if source.is_empty() {
            (
                "workspace_or_path",
                "Review local source and workspace membership",
            )
        } else if source.starts_with("git+") {
            (
                "git",
                "Review pinned revision, source ownership, license and security",
            )
        } else {
            let official = matches!(
                source.as_str(),
                "registry+https://github.com/rust-lang/crates.io-index"
                    | "sparse+https://index.crates.io/"
            );
            let rev = if official {
                "Review license and security; checksum is not an audit"
            } else {
                "Review alternate registry trust, license and security"
            };
            ("registry", rev)
        };
        let insecure = source
            .split_once('+')
            .and_then(|(_, u)| Url::parse(u).ok())
            .is_some_and(|u| matches!(u.scheme(), "http" | "file"));
        findings.push(json!({
            "checksum": pkg.checksum,
            "insecure_or_local_transport": insecure,
            "kind": kind,
            "package": [name, version, source],
            "required_review": review,
        }));
    }
    findings
}

#[derive(Debug, Clone)]
pub struct ResolutionRecord {
    pub sha256: String,
    pub commit: String,
    pub run_id: String,
    pub tools: BTreeMap<String, String>,
}

pub fn inspect_with_limits(
    directory: &Path,
    commit: &str,
    run_id: &str,
    max_lock_bytes: usize,
    max_manifest_bytes: usize,
) -> Result<(ResolutionRecord, PackageGraph), String> {
    let raw = bounded_read(&directory.join("Cargo.lock"), max_lock_bytes)?;
    let manifest_bytes = bounded_read(&directory.join("resolution.json"), max_manifest_bytes)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| format!("{}: malformed resolution.json", directory.display()))?;
    let digest = sha256_hex(&raw);
    if manifest.get("schema").and_then(Value::as_i64) != Some(1)
        || manifest.get("commit").and_then(Value::as_str) != Some(commit)
        || manifest.get("run_id").and_then(Value::as_str) != Some(run_id)
        || manifest.get("cargo_lock_sha256").and_then(Value::as_str) != Some(digest.as_str())
    {
        return Err(format!(
            "{}: resolution identity or digest mismatch",
            directory.display()
        ));
    }
    let tools_obj = manifest
        .get("tools")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{}: missing tool identities", directory.display()))?;
    let mut tools = BTreeMap::new();
    for (k, v) in tools_obj {
        let Some(s) = v.as_str() else {
            return Err(format!("{}: missing tool identities", directory.display()));
        };
        tools.insert(k.clone(), s.to_string());
    }
    for req in ["cargo", "rustc"] {
        if tools.get(req).is_none_or(|s| s.trim().is_empty()) {
            return Err(format!("{}: missing tool identities", directory.display()));
        }
    }

    let raw_str = std::str::from_utf8(&raw)
        .map_err(|_| format!("{}: Cargo.lock is not valid UTF-8", directory.display()))?;
    let (lock_ver, packages) = parse_cargo_lock(raw_str)
        .map_err(|e| format!("{}: {e}", directory.display()))?;
    if !matches!(lock_ver, 3 | 4) || packages.is_empty() {
        return Err(format!(
            "{}: unsupported or empty lock",
            directory.display()
        ));
    }
    let mut graph = PackageGraph::new();
    for pkg in packages {
        let name = pkg.name.unwrap_or_default();
        let version = pkg.version.unwrap_or_default();
        if name.is_empty() || version.is_empty() {
            return Err(format!("{}: malformed package", directory.display()));
        }
        let source = pkg.source.unwrap_or_default();
        let checksum = pkg.checksum.unwrap_or_default();
        let mut deps = pkg.dependencies.unwrap_or_default();
        let unique_deps: BTreeSet<&str> = deps.iter().map(String::as_str).collect();
        if unique_deps.len() != deps.len() {
            return Err("duplicate dependency reference".to_string());
        }
        validate_source(&source, &checksum)?;
        deps.sort();
        let key = (name, version, source);
        if graph.contains_key(&key) {
            return Err(format!(
                "{}: duplicate package identity",
                directory.display()
            ));
        }
        graph.insert(
            key,
            PackageNode {
                checksum,
                dependencies: deps,
            },
        );
    }
    validate_edges(&graph)?;
    Ok((
        ResolutionRecord {
            sha256: digest,
            commit: commit.to_string(),
            run_id: run_id.to_string(),
            tools,
        },
        graph,
    ))
}

pub fn inspect(
    directory: &Path,
    commit: &str,
    run_id: &str,
) -> Result<(ResolutionRecord, PackageGraph), String> {
    inspect_with_limits(directory, commit, run_id, MAX_LOCK_BYTES, MAX_MANIFEST_BYTES)
}

pub fn compare(inputs: &[(String, PathBuf, String)], commit: &str) -> Result<Value, String> {
    let mut records: Vec<(String, ResolutionRecord)> = Vec::new();
    let mut graphs: BTreeMap<String, PackageGraph> = BTreeMap::new();
    let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_labels: BTreeSet<String> = BTreeSet::new();

    for (label, directory, run_id) in inputs {
        let canonical = std::fs::canonicalize(directory)
            .map_err(|_| "resolution input directory does not exist".to_string())?;
        if !seen_dirs.insert(canonical) {
            return Err(
                "same artifact directory cannot stand for multiple platform inputs".to_string(),
            );
        }
        if !seen_labels.insert(label.clone()) {
            return Err("duplicate platform label".to_string());
        }
        let (rec, graph) = inspect(directory, commit, run_id)?;
        records.push((label.clone(), rec));
        graphs.insert(label.clone(), graph);
    }
    if records.len() < 2 {
        return Err("at least two independent platform inputs required".to_string());
    }
    let ref_label = records[0].0.clone();
    let ref_tools = records[0].1.tools.clone();
    let reference = &graphs[&ref_label];

    let mut differences = Vec::new();
    for (label, _) in &records[1..] {
        let graph = &graphs[label];
        let all_keys: BTreeSet<&PackageKey> = reference.keys().chain(graph.keys()).collect();
        for key in all_keys {
            let left = reference.get(key);
            let right = graph.get(key);
            if left != right {
                let to_val = |opt: Option<&PackageNode>| match opt {
                    Some(n) => json!({
                        "checksum": n.checksum,
                        "dependencies": n.dependencies,
                    }),
                    None => Value::Null,
                };
                differences.push(json!({
                    "observed": to_val(right),
                    "package": [key.0, key.1, key.2],
                    "platform": label,
                    "reference": to_val(left),
                }));
            }
        }
    }

    let digests: BTreeSet<&str> = records.iter().map(|(_, r)| r.sha256.as_str()).collect();
    let identical_lock_bytes = digests.len() == 1;
    let identical_tool_versions = records.iter().all(|(_, r)| r.tools == ref_tools);

    let mut inputs_json = serde_json::Map::new();
    for (label, rec) in &records {
        inputs_json.insert(
            label.clone(),
            json!({
                "commit": rec.commit,
                "run_id": rec.run_id,
                "sha256": rec.sha256,
                "tools": rec.tools,
            }),
        );
    }
    let mut sr_json = serde_json::Map::new();
    for (label, graph) in &graphs {
        sr_json.insert(label.clone(), Value::Array(source_review(graph)));
    }

    Ok(json!({
        "adoption_approved": false,
        "differences": differences,
        "identical_lock_bytes": identical_lock_bytes,
        "identical_package_graphs": differences.is_empty(),
        "identical_tool_versions": identical_tool_versions,
        "inputs": Value::Object(inputs_json),
        "reference": ref_label,
        "schema": 1,
        "scope": "Review aid only; no Cargo validation, source audit or reproducibility certification",
        "source_review": Value::Object(sr_json),
    }))
}

pub fn run_review_cli(args: &[String]) -> i32 {
    let mut commit: Option<String> = None;
    let mut inputs: Vec<(String, PathBuf, String)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--commit" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Resolution review refused: --commit requires a value");
                    return 2;
                };
                commit = Some(val.clone());
            }
            "--input" => {
                if i + 3 >= args.len() {
                    eprintln!(
                        "Resolution review refused: --input requires PLATFORM DIRECTORY RUN_ID"
                    );
                    return 2;
                }
                inputs.push((
                    args[i + 1].clone(),
                    PathBuf::from(&args[i + 2]),
                    args[i + 3].clone(),
                ));
                i += 3;
            }
            other => {
                eprintln!("Resolution review refused: unknown flag {other}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(commit) = commit else {
        eprintln!("Resolution review refused: --commit is required");
        return 2;
    };
    if inputs.is_empty() {
        eprintln!("Resolution review refused: at least one --input is required");
        return 2;
    }
    match compare(&inputs, &commit) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["identical_package_graphs"].as_bool() == Some(true) {
                0
            } else {
                1
            }
        }
        Err(err) => {
            eprintln!("Resolution review refused: {err}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &[u8] = b"version = 4\n[[package]]\nname = \"fixture\"\nversion = \"1.0.0\"\n";

    fn default_tools() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("cargo".to_string(), "cargo fixture".to_string()),
            ("rustc".to_string(), "rustc fixture".to_string()),
        ])
    }

    fn make_artifact(root: &Path, label: &str, data: &[u8]) -> (String, PathBuf, String) {
        let source = root.join(format!("{label}-source"));
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("Cargo.lock"), data).unwrap();
        let output = root.join(label);
        record(&source, &output, "expected", label, &default_tools()).unwrap();
        (label.to_string(), output, label.to_string())
    }

    #[test]
    fn preserves_exact_bytes_and_records_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let data = b"# fixture, not a resolved workspace lock\r\nversion = 4\r\n";
        std::fs::write(root.join("Cargo.lock"), data).unwrap();
        let output = root.join("output");
        let tools = BTreeMap::from([("cargo".to_string(), "fixture".to_string())]);
        let manifest = record(root, &output, "fixture-commit", "42", &tools).unwrap();
        assert_eq!(std::fs::read(output.join("Cargo.lock")).unwrap(), data);
        assert_eq!(std::fs::read(root.join("Cargo.lock")).unwrap(), data);
        assert_eq!(manifest["cargo_lock_sha256"], sha256_hex(data));
        let disk: Value =
            serde_json::from_str(&std::fs::read_to_string(output.join("resolution.json")).unwrap())
                .unwrap();
        assert_eq!(disk, manifest);
        assert_eq!(manifest["commit"], "fixture-commit");
    }

    #[test]
    fn missing_or_empty_lock_fails_without_producing_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert!(record(root, &root.join("output"), "fixture", "1", &BTreeMap::new()).is_err());
        assert!(!root.join("output/resolution.json").exists());
        std::fs::write(root.join("Cargo.lock"), b"").unwrap();
        assert!(record(root, &root.join("output"), "fixture", "1", &BTreeMap::new()).is_err());
        assert!(!root.join("output/resolution.json").exists());
    }

    #[test]
    fn equal_graphs_preserve_input_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let inputs: Vec<_> = ["linux", "windows", "android"]
            .into_iter()
            .map(|l| make_artifact(tmp.path(), l, LOCK))
            .collect();
        let result = compare(&inputs, "expected").unwrap();
        assert_eq!(result["identical_package_graphs"], true);
        for (_, out, _) in &inputs {
            assert_eq!(std::fs::read(out.join("Cargo.lock")).unwrap(), LOCK);
        }
    }

    #[test]
    fn source_checksum_and_dependency_drift_are_reported() {
        let mut git = LOCK.to_vec();
        git.extend_from_slice(
            format!("source = \"git+https://example.invalid/fixture#{}\"\n", "a".repeat(40))
                .as_bytes(),
        );
        let mut left = LOCK.to_vec();
        left.extend_from_slice(
            format!(
                "source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                "a".repeat(64)
            )
            .as_bytes(),
        );
        let mut right = LOCK.to_vec();
        right.extend_from_slice(
            format!(
                "source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                "b".repeat(64)
            )
            .as_bytes(),
        );
        let mut dep = LOCK.to_vec();
        dep.extend_from_slice(
            b"dependencies = [\"other 2.0.0\"]\n[[package]]\nname = \"other\"\nversion = \"2.0.0\"\n",
        );

        for (first, second) in [
            (LOCK.to_vec(), git),
            (left, right),
            (LOCK.to_vec(), dep),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let inputs = vec![
                make_artifact(tmp.path(), "linux", &first),
                make_artifact(tmp.path(), "windows", &second),
            ];
            let report = compare(&inputs, "expected").unwrap();
            assert_eq!(report["identical_package_graphs"], false);
        }
    }

    #[test]
    fn registry_checksums_and_git_pins_fail_closed() {
        let cases = [
            ("registry+https://github.com/rust-lang/crates.io-index".to_string(), "".to_string()),
            ("registry+https://github.com/rust-lang/crates.io-index".to_string(), "invalid".to_string()),
            ("git+https://example.invalid/project".to_string(), "".to_string()),
            ("git+https://example.invalid/project#short".to_string(), "".to_string()),
            (format!("git+https://example.invalid/project#{}", "a".repeat(40)), "a".repeat(64)),
            ("".to_string(), "a".repeat(64)),
            ("unknown+https://example.invalid/project".to_string(), "".to_string()),
        ];
        for (source, checksum) in cases {
            let mut data = LOCK.to_vec();
            data.extend_from_slice(
                format!(
                    "source = {}\nchecksum = {}\n",
                    serde_json::to_string(&source).unwrap(),
                    serde_json::to_string(&checksum).unwrap()
                )
                .as_bytes(),
            );
            let tmp = tempfile::tempdir().unwrap();
            let (_, output, run) = make_artifact(tmp.path(), "linux", &data);
            assert!(inspect(&output, "expected", &run).is_err(), "source={source}");
        }
    }

    #[test]
    fn dangling_duplicate_and_ambiguous_edges_are_refused() {
        let other = "[[package]]\nname = \"other\"\nversion = \"1.0.0\"\n";
        let other2 = "[[package]]\nname = \"other\"\nversion = \"2.0.0\"\n";
        let base = std::str::from_utf8(LOCK).unwrap();
        for body in [
            format!("{base}dependencies = [\"absent\"]\n"),
            format!("{base}dependencies = [\"other\", \"other\"]\n{other}"),
            format!("{base}dependencies = [\"other\"]\n{other}{other2}"),
            format!("{base}dependencies = [\"invalid dependency with spaces\"]\n"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let (_, output, run) = make_artifact(tmp.path(), "linux", body.as_bytes());
            assert!(inspect(&output, "expected", &run).is_err());
        }
    }

    #[test]
    fn qualified_edges_are_unambiguous_and_sources_still_require_review() {
        let source = format!("git+https://example.invalid/project#{}", "a".repeat(40));
        let data = format!(
            "{}dependencies = [\"other 2.0.0\"]\n[[package]]\nname = \"other\"\nversion = \"1.0.0\"\n[[package]]\nname = \"other\"\nversion = \"2.0.0\"\nsource = {}\n",
            std::str::from_utf8(LOCK).unwrap(),
            serde_json::to_string(&source).unwrap()
        );
        let tmp = tempfile::tempdir().unwrap();
        let inputs = vec![
            make_artifact(tmp.path(), "linux", data.as_bytes()),
            make_artifact(tmp.path(), "windows", data.as_bytes()),
        ];
        let result = compare(&inputs, "expected").unwrap();
        assert_eq!(result["identical_package_graphs"], true);
        assert_eq!(result["identical_lock_bytes"], true);
        assert_eq!(result["adoption_approved"], false);
        let kinds: Vec<&str> = result["source_review"]["linux"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["kind"].as_str())
            .collect();
        assert!(kinds.contains(&"git"));
    }

    #[test]
    fn source_credentials_are_refused_before_report_generation() {
        for source in [
            format!("git+https://user:secret@example.invalid/project#{}", "a".repeat(40)),
            format!("git+https://example.invalid/project?token=secret#{}", "a".repeat(40)),
        ] {
            let data = format!(
                "{}source = {}\n",
                std::str::from_utf8(LOCK).unwrap(),
                serde_json::to_string(&source).unwrap()
            );
            let tmp = tempfile::tempdir().unwrap();
            let (_, output, run) = make_artifact(tmp.path(), "linux", data.as_bytes());
            let err = inspect(&output, "expected", &run).unwrap_err();
            assert!(!err.contains("secret"), "error leaked secret: {err}");
        }
    }

    #[test]
    fn relabelled_same_directory_is_not_cross_platform_evidence() {
        let tmp = tempfile::tempdir().unwrap();
        let (label, dir, run) = make_artifact(tmp.path(), "linux", LOCK);
        assert!(compare(
            &[
                (label, dir.clone(), run.clone()),
                ("windows".to_string(), dir.join("."), run),
            ],
            "expected"
        )
        .is_err());
    }

    #[test]
    fn lock_byte_and_tool_identity_differences_are_not_graph_differences() {
        let tmp = tempfile::tempdir().unwrap();
        let mut commented = LOCK.to_vec();
        commented.extend_from_slice(b"# comment\n");
        let first = make_artifact(tmp.path(), "linux", LOCK);
        let second = make_artifact(tmp.path(), "windows", &commented);
        let res_path = second.1.join("resolution.json");
        let mut manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(&res_path).unwrap()).unwrap();
        manifest["tools"]["rustc"] = json!("different fixture compiler");
        std::fs::write(&res_path, serde_json::to_string(&manifest).unwrap()).unwrap();
        let report = compare(&[first, second], "expected").unwrap();
        assert_eq!(report["identical_package_graphs"], true);
        assert_eq!(report["identical_lock_bytes"], false);
        assert_eq!(report["identical_tool_versions"], false);
    }

    #[test]
    fn size_and_symlink_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, output, run) = make_artifact(tmp.path(), "linux", LOCK);
        assert!(inspect_with_limits(&output, "expected", &run, 1, MAX_MANIFEST_BYTES).is_err());
        #[cfg(unix)]
        {
            let lock_path = output.join("Cargo.lock");
            let saved = output.join("saved.lock");
            std::fs::rename(&lock_path, &saved).unwrap();
            std::os::unix::fs::symlink(&saved, &lock_path).unwrap();
            assert!(inspect(&output, "expected", &run).is_err());
        }
    }

    #[test]
    fn wrong_identity_and_tampering_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, output, run) = make_artifact(tmp.path(), "linux", LOCK);
        assert!(inspect(&output, "wrong", &run).is_err());
        assert!(inspect(&output, "expected", "wrong").is_err());
        let mut tampered = LOCK.to_vec();
        tampered.extend_from_slice(b"# changed\n");
        std::fs::write(output.join("Cargo.lock"), tampered).unwrap();
        assert!(inspect(&output, "expected", &run).is_err());
    }

    #[test]
    fn invalid_locks_and_missing_tools_refused() {
        let dup = format!(
            "{}{}",
            std::str::from_utf8(LOCK).unwrap(),
            "[[package]]\nname = \"fixture\"\nversion = \"1.0.0\"\n"
        );
        for data in [&b"version = 4\n"[..], &b"not TOML"[..], dup.as_bytes()] {
            let tmp = tempfile::tempdir().unwrap();
            let (_, output, run) = make_artifact(tmp.path(), "linux", data);
            assert!(inspect(&output, "expected", &run).is_err());
        }
        let tmp = tempfile::tempdir().unwrap();
        let (_, output, run) = make_artifact(tmp.path(), "linux", LOCK);
        let res_path = output.join("resolution.json");
        let mut manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(&res_path).unwrap()).unwrap();
        manifest["tools"] = json!({});
        std::fs::write(&res_path, serde_json::to_string(&manifest).unwrap()).unwrap();
        assert!(inspect(&output, "expected", &run).is_err());
    }

    #[test]
    fn missing_and_duplicate_platforms_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let item = make_artifact(tmp.path(), "linux", LOCK);
        assert!(compare(std::slice::from_ref(&item), "expected").is_err());
        assert!(compare(&[item.clone(), item], "expected").is_err());
    }
}

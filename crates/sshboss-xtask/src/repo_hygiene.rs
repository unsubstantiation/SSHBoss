//! Cross-platform repository hygiene and architectural boundary checks (`check-repo-hygiene`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use regex::Regex;

pub type Finding = (PathBuf, usize, String, String, String);

const PLATFORM_ALLOWED_CRATES: &[&str] = &["sshboss-platform", "sshboss-tauri"];
const SKIP_DIRS: &[&str] = &[
    "build",
    "node_modules",
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    "vendor",
    "target",
    "dist",
];

const REMOVED_ARTEFACTS: &[(&str, &str)] = &[
    (
        "source/linux/libsshboss.h",
        "the C ABI header of the Windows automation API; it declared a library that no build produces",
    ),
    (
        "debian/sshboss-nautilus.py",
        "the half-translated Nautilus extension; it ran no session, so it uploaded nothing",
    ),
];

fn upstream_product() -> String {
    ["win", "scp"].concat()
}

fn former_product() -> String {
    ["lin", "scp"].concat()
}

fn former_short() -> String {
    ["ls", "cp"].concat()
}

fn former_short_fragment() -> String {
    ["TF", "ND"].concat()
}

pub fn rel_posix(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn should_skip_rel(path: &Path, root: &Path) -> bool {
    crate::smoke_support::relative_path_has_component(path, root, SKIP_DIRS)
}

pub fn walk_all_files(base: &Path, root: &Path) -> Vec<PathBuf> {
    // The old per-entry skip also refused to descend when the starting
    // directory itself was below an excluded component.
    if should_skip_rel(base, root) {
        return Vec::new();
    }
    let included = |path: &Path| !should_skip_rel(path, root);
    crate::smoke_support::walk_files_where(base, included, included)
}

pub fn check_brand_references(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let up = upstream_product();
    let brand_re = Regex::new(&format!("(?i){}", regex::escape(&up))).unwrap();
    let allow_1 = Regex::new(&format!(
        "(?i){}",
        regex::escape(&format!("SSHBoss began as a fork of {up}."))
    ))
    .unwrap();
    let allow_2 = Regex::new(&format!(
        "(?i){}",
        regex::escape(&format!("https://github.com/{up}/{up}/tree/"))
    ))
    .unwrap();

    for path in walk_all_files(root, root) {
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        if !brand_re.is_match(&text) {
            continue;
        }
        let mut allowed = Vec::new();
        for span in allow_1.find_iter(&text) {
            allowed.push((span.start(), span.end()));
        }
        for span in allow_2.find_iter(&text) {
            allowed.push((span.start(), span.end()));
        }
        for m in brand_re.find_iter(&text) {
            if allowed
                .iter()
                .any(|&(start, end)| start <= m.start() && m.end() <= end)
            {
                continue;
            }
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "brand-reference".to_string(),
                "an upstream name outside the allowlist".to_string(),
                m.as_str().to_string(),
            ));
        }
    }
    findings
}

pub fn check_former_name_absent(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let long_re = Regex::new(&format!("(?i){}", regex::escape(&former_product()))).unwrap();
    let short_re = Regex::new(&format!("(?i){}", regex::escape(&former_short()))).unwrap();
    let frag_re = Regex::new(&regex::escape(&former_short_fragment())).unwrap();

    for path in walk_all_files(root, root) {
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        for m in long_re.find_iter(&text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "former-name".to_string(),
                "the retired program name".to_string(),
                m.as_str().to_string(),
            ));
        }
        let bytes = text.as_bytes();
        for m in short_re.find_iter(&text) {
            if matches!(bytes.get(m.end()), Some(b'u' | b'U')) {
                continue;
            }
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "former-name".to_string(),
                "the retired short form".to_string(),
                m.as_str().to_string(),
            ));
        }
        for m in frag_re.find_iter(&text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "former-name".to_string(),
                "base64 of the retired header".to_string(),
                m.as_str().to_string(),
            ));
        }
    }
    findings
}

pub fn check_removed_artefacts(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(name, reason) in REMOVED_ARTEFACTS {
        let path = root.join(name);
        if path.exists() {
            findings.push((
                path,
                0,
                "windows-artefact".to_string(),
                format!("a leftover of the Windows port: {reason}"),
                name.to_string(),
            ));
        }
    }
    findings
}
const LOCKED_SITES: &[&str] = &["debian/rules"];
const LOCKED_FLAGS: &[&str] = &["--locked", "--frozen", "--offline"];
const EXPRESSION_HEADS: &[&str] = &[
    "github",
    "env",
    "job",
    "jobs",
    "needs",
    "runner",
    "secrets",
    "strategy",
    "matrix",
    "steps",
    "vars",
    "inputs",
    "contains",
    "startsWith",
    "endsWith",
    "format",
    "join",
    "toJSON",
    "fromJson",
    "hashFiles",
    "success",
    "failure",
    "cancelled",
    "always",
];
const BASH_SHELLS: &[&str] = &["bash", "sh"];
const EXPRESSION_OPEN: &str = "${{";
const EXPRESSION_CLOSE: &str = "}}";

fn strip_code_comments(text: &str) -> String {
    static BLOCK_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static LINE_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let block_re = BLOCK_RE.get_or_init(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
    let line_re = LINE_RE.get_or_init(|| Regex::new(r"//[^\n]*").unwrap());
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in block_re.find_iter(text) {
        out.push_str(&text[last..m.start()]);
        let newlines = m.as_str().bytes().filter(|&b| b == b'\n').count();
        for _ in 0..newlines {
            out.push('\n');
        }
        last = m.end();
    }
    out.push_str(&text[last..]);
    line_re.replace_all(&out, "").into_owned()
}

fn match_raw_string_prefix(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    let after_prefix = if bytes.get(i) == Some(&b'r') {
        i + 1
    } else if matches!(bytes.get(i..i + 2), Some(b"br" | b"cr")) {
        i + 2
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while hashes < 255 && bytes.get(after_prefix + hashes) == Some(&b'#') {
        hashes += 1;
    }
    if bytes.get(after_prefix + hashes) == Some(&b'"') {
        Some((after_prefix + hashes + 1, hashes))
    } else {
        None
    }
}

fn match_char_literal_end(text: &str, i: usize) -> Option<usize> {
    let rest = &text[i + 1..];
    let mut iter = rest.char_indices();
    let (_, first) = iter.next()?;
    if first == '\'' || first == '\n' {
        return None;
    }
    if first == '\\' {
        let (_, esc) = iter.next()?;
        if esc == 'u' {
            let (_, open) = iter.next()?;
            if open != '{' {
                return None;
            }
            let mut count = 0usize;
            loop {
                let (_, c) = iter.next()?;
                if c == '}' {
                    break;
                }
                if !(c.is_ascii_hexdigit() || c == '_') {
                    return None;
                }
                count += 1;
            }
            if count == 0 {
                return None;
            }
        } else if esc == 'x' {
            let (_, h1) = iter.next()?;
            let (_, h2) = iter.next()?;
            if !(h1.is_ascii_hexdigit() && h2.is_ascii_hexdigit()) {
                return None;
            }
        }
    }
    let (quote_rel, quote_ch) = iter.next()?;
    if quote_ch == '\'' {
        Some(i + 1 + quote_rel + 1)
    } else {
        None
    }
}

pub fn mask_rust_non_code(text: &str) -> String {
    let src = text.as_bytes();
    let mut out = src.to_vec();
    let len = src.len();
    let mut i = 0usize;

    let blank = |out: &mut [u8], start: usize, end: usize| {
        for b in &mut out[start..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    };

    while i < len {
        let start = i;
        if src.get(i..i + 2) == Some(b"//") {
            while i < len && src[i] != b'\n' {
                i += 1;
            }
            blank(&mut out, start, i);
        } else if src.get(i..i + 2) == Some(b"/*") {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if src.get(i..i + 2) == Some(b"/*") {
                    depth += 1;
                    i += 2;
                } else if src.get(i..i + 2) == Some(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            blank(&mut out, start, i);
        } else if let Some((body_start, hashes)) = match_raw_string_prefix(src, i) {
            let mut term = Vec::with_capacity(1 + hashes);
            term.push(b'"');
            term.resize(1 + hashes, b'#');
            let mut pos = body_start;
            let mut found_end = None;
            while pos + term.len() <= len {
                if &src[pos..pos + term.len()] == term.as_slice() {
                    found_end = Some(pos + term.len());
                    break;
                }
                pos += 1;
            }
            i = found_end.unwrap_or(len);
            blank(&mut out, start, i);
        } else if src[i] == b'"' {
            i += 1;
            while i < len {
                if src[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if src[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            blank(&mut out, start, i);
        } else if src[i] == b'\'' {
            if let Some(end) = match_char_literal_end(text, i) {
                i = end;
                blank(&mut out, start, i);
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    String::from_utf8(out).expect("masked rust text preserves valid UTF-8")
}

fn newline_offsets(text: &str) -> Vec<usize> {
    text.bytes()
        .enumerate()
        .filter_map(|(i, b)| (b == b'\n').then_some(i))
        .collect()
}

fn line_at(newlines: &[usize], offset: usize) -> usize {
    newlines.partition_point(|&nl| nl < offset) + 1
}

fn is_test_only_source_file(path: &Path) -> bool {
    if path.components().any(|c| c.as_os_str() == "service_tests") {
        return true;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    stem == "tests" || stem.ends_with("_tests")
}

fn test_module_line_ranges(text: &str) -> Vec<(usize, usize)> {
    static CFG_TEST_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static MOD_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let stripped = mask_rust_non_code(text);
    let newlines = newline_offsets(&stripped);
    let cfg_test_re =
        CFG_TEST_RE.get_or_init(|| Regex::new(r"#\s*\[\s*cfg\(\s*test\s*\)\s*\]").unwrap());
    let mod_re = MOD_RE.get_or_init(|| {
        Regex::new(r"\A\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
            .unwrap()
    });
    let mut ranges = Vec::new();
    let bytes = stripped.as_bytes();
    for m in cfg_test_re.find_iter(&stripped) {
        let start = line_at(&newlines, m.start());
        let Some(mod_m) = mod_re.find(&stripped[m.end()..]) else {
            continue;
        };
        let brace_idx = m.end() + mod_m.end() - 1;
        let mut depth = 0isize;
        for (idx, &b) in bytes[brace_idx..].iter().enumerate() {
            let abs_idx = brace_idx + idx;
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    let end = line_at(&newlines, abs_idx);
                    ranges.push((start, end));
                    break;
                }
            }
        }
    }
    ranges
}

pub fn check_crate_boundaries(root: &Path) -> Vec<Finding> {
    static TOML_COMMENT_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static CARGO_OS_DEP_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static RUST_OS_CFG_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static RUST_OS_USE_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();

    let mut findings = Vec::new();
    let crates_dir = root.join("crates");
    let Ok(entries) = std::fs::read_dir(&crates_dir) else {
        return findings;
    };
    let mut crate_dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    crate_dirs.sort();

    let toml_comment_re = TOML_COMMENT_RE.get_or_init(|| Regex::new(r"(?m)#[^\n]*$").unwrap());
    let cargo_os_dep_re = CARGO_OS_DEP_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*(?:windows-sys|windows|jni|ndk|ndk-context|libc|nix)\s*=|^\s*\[target\.[^\]]+\.dependencies\]",
        )
        .unwrap()
    });
    let rust_os_cfg_re = RUST_OS_CFG_RE.get_or_init(|| {
        Regex::new(
            r"#\s*!\s*\[\s*cfg|#\s*\[\s*cfg(?:_attr)?\s*\([^\]]*\b(?:windows|unix|target_os|target_family)\b[^\]]*\)\s*\]",
        )
        .unwrap()
    });
    let rust_os_use_re = RUST_OS_USE_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:use|extern\s+crate)\s+(?:windows_sys|windows|jni|ndk|ndk_context|libc|nix)\b",
        )
        .unwrap()
    });

    for crate_dir in crate_dirs {
        let crate_name = crate_dir.file_name().unwrap().to_string_lossy().into_owned();
        if PLATFORM_ALLOWED_CRATES.contains(&crate_name.as_str()) {
            continue;
        }
        let manifest = crate_dir.join("Cargo.toml");
        if let Ok(raw) = crate::read_text_lf(&manifest) {
            let cleaned = toml_comment_re.replace_all(&raw, "");
            let newlines = newline_offsets(&cleaned);
            for m in cargo_os_dep_re.find_iter(&cleaned) {
                let line = line_at(&newlines, m.start());
                findings.push((
                    manifest.clone(),
                    line,
                    "crate-os-dependency".to_string(),
                    format!(
                        "OS-specific dependency in {crate_name}; move OS bindings to sshboss-platform"
                    ),
                    m.as_str().trim().to_string(),
                ));
            }
        }

        let src_dir = crate_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for rs_path in walk_all_files(&src_dir, root) {
            if rs_path.extension().and_then(|s| s.to_str()) != Some("rs")
                || is_test_only_source_file(&rs_path)
            {
                continue;
            }
            if rs_path.components().any(|c| {
                let s = c.as_os_str().to_string_lossy();
                SKIP_DIRS.contains(&s.as_ref())
            }) {
                continue;
            }
            let Ok(original) = crate::read_text_lf(&rs_path) else {
                continue;
            };
            let cleaned = mask_rust_non_code(&original);
            let newlines = newline_offsets(&cleaned);
            let test_ranges = test_module_line_ranges(&original);
            for (rule_name, re, desc) in [
                (
                    "crate-os-cfg",
                    rust_os_cfg_re,
                    format!(
                        "OS-specific #[cfg] in {crate_name}; isolate OS branches in sshboss-platform"
                    ),
                ),
                (
                    "crate-os-import",
                    rust_os_use_re,
                    format!(
                        "OS-specific crate import in {crate_name}; isolate OS bindings in sshboss-platform"
                    ),
                ),
            ] {
                for m in re.find_iter(&cleaned) {
                    let line = line_at(&newlines, m.start());
                    if test_ranges
                        .iter()
                        .any(|&(start, end)| start <= line && line <= end)
                    {
                        continue;
                    }
                    let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
                    findings.push((
                        rs_path.clone(),
                        line,
                        rule_name.to_string(),
                        desc.clone(),
                        collapsed,
                    ));
                }
            }
        }
    }
    findings
}

pub fn check_ui_transport_boundary(root: &Path) -> Vec<Finding> {
    static RAW_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let mut findings = Vec::new();
    let ui_src = root.join("ui").join("src");
    let raw_re = RAW_RE.get_or_init(|| {
        Regex::new(
            r"(?:\bwindow\s*\.\s*fetch\s*\(|\bglobalThis\s*\.\s*fetch\s*\(|\bfetch\s*\(|\b__TAURI_INTERNALS__\b)",
        )
        .unwrap()
    });
    for ts_path in walk_all_files(&ui_src, root) {
        if ts_path.extension().and_then(|s| s.to_str()) != Some("ts") {
            continue;
        }
        if let Ok(rel) = ts_path.strip_prefix(&ui_src) {
            if let Some(first) = rel.components().next() {
                if first.as_os_str() == "transport" {
                    continue;
                }
            }
        }
        let Ok(raw) = crate::read_text_lf(&ts_path) else {
            continue;
        };
        let cleaned = strip_code_comments(&raw);
        let newlines = newline_offsets(&cleaned);
        let bytes = cleaned.as_bytes();
        for m in raw_re.find_iter(&cleaned) {
            if m.as_str().starts_with("fetch")
                && m.start() > 0
                && bytes[m.start() - 1] == b'.'
            {
                continue;
            }
            let line = line_at(&newlines, m.start());
            findings.push((
                ts_path.clone(),
                line,
                "ui-raw-transport".to_string(),
                "direct fetch() or __TAURI_INTERNALS__ outside ui/src/transport/; route requests through TransportClient".to_string(),
                m.as_str().trim().to_string(),
            ));
        }
    }

    // `ui/web/index.html` ships the source page's inline script and event
    // handlers. Scan it as well as the extracted TypeScript so a native
    // transport escape hatch cannot hide outside the bundle's checked tree.
    let page_path = root.join("ui/web/index.html");
    if let Ok(raw) = crate::read_text_lf(&page_path) {
        let newlines = newline_offsets(&raw);
        for m in raw_re.find_iter(&raw) {
            if m.as_str().starts_with("fetch")
                && m.start() > 0
                && raw.as_bytes()[m.start() - 1] == b'.'
            {
                continue;
            }
            let line = line_at(&newlines, m.start());
            findings.push((
                page_path.clone(),
                line,
                "ui-raw-transport".to_string(),
                "direct fetch() or __TAURI_INTERNALS__ in shipped page markup or inline code; route requests through TransportClient".to_string(),
                m.as_str().trim().to_string(),
            ));
        }
    }
    findings
}

fn normalized_refusal(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('.');
    trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub fn check_refusal_wording(root: &Path) -> Vec<Finding> {
    static RUST_TOKEN_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static RUST_STR_CONST_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static REFUSAL_WORDING_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static REFUSAL_CMP_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();

    let mut findings = Vec::new();
    let sources = root.join("crates").join("sshboss-service").join("src");
    let Ok(entries) = std::fs::read_dir(&sources) else {
        return findings;
    };
    let mut rust_files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|s| s.to_str()) == Some("rs")
                && !is_test_only_source_file(p)
        })
        .collect();
    rust_files.sort();

    let rust_token_re = RUST_TOKEN_RE.get_or_init(|| {
        Regex::new(r#"(?s)//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|'(?:\\.|[^'\\])*'"#).unwrap()
    });
    let rust_str_const_re = RUST_STR_CONST_RE.get_or_init(|| {
        Regex::new(
            r#"(?:pub(?:\([^)]*\))?\s+)?const\s+(\w+)\s*:\s*&str\s*=\s*"((?:[^"\\]|\\.)*)""#,
        )
        .unwrap()
    });
    let refusal_wording_re = REFUSAL_WORDING_RE.get_or_init(|| {
        Regex::new(
            r"(?i)not supported|unsupported|cannot|not applicable|is not available|not allowed|refus",
        )
        .unwrap()
    });
    let refusal_cmp_re = REFUSAL_CMP_RE.get_or_init(|| {
        Regex::new(r"assert|\.contains\(|\.starts_with\(|\.ends_with\(|==").unwrap()
    });

    let mut spellings: BTreeMap<String, BTreeMap<String, Vec<(PathBuf, usize)>>> = BTreeMap::new();
    let mut constants: BTreeMap<String, (String, PathBuf, usize)> = BTreeMap::new();

    for rust in rust_files {
        let Ok(text) = crate::read_text_lf(&rust) else {
            continue;
        };
        let newlines = newline_offsets(&text);
        let lines: Vec<&str> = text.split('\n').collect();
        let test_ranges = test_module_line_ranges(&text);
        let mut defined = Vec::new();
        for caps in rust_str_const_re.captures_iter(&text) {
            let m = caps.get(0).unwrap();
            let line = line_at(&newlines, m.start());
            if test_ranges
                .iter()
                .any(|&(start, end)| start <= line && line <= end)
            {
                continue;
            }
            if lines[line - 1]
                .split("const")
                .next()
                .unwrap_or("")
                .contains("//")
            {
                continue;
            }
            let val_m = caps.get(2).unwrap();
            let value = val_m.as_str();
            if !refusal_wording_re.is_match(value) {
                continue;
            }
            defined.push((val_m.start(), val_m.end()));
            constants
                .entry(normalized_refusal(value))
                .or_insert_with(|| (caps[1].to_string(), rust.clone(), line));
        }

        for m in rust_token_re.find_iter(&text) {
            let token = m.as_str();
            if !token.starts_with('"') {
                continue;
            }
            let (start, end) = (m.start() + 1, m.end() - 1);
            if defined
                .iter()
                .any(|&(first, last)| start >= first && end <= last)
            {
                continue;
            }
            let line = line_at(&newlines, m.start());
            if test_ranges
                .iter()
                .any(|&(first, last)| first <= line && line <= last)
            {
                continue;
            }
            let value = &token[1..token.len() - 1];
            if value.len() < 12 || value.contains('{') || !refusal_wording_re.is_match(value) {
                continue;
            }
            if refusal_cmp_re.is_match(lines[line - 1]) {
                continue;
            }
            spellings
                .entry(normalized_refusal(value))
                .or_default()
                .entry(value.to_string())
                .or_default()
                .push((rust.clone(), line));
        }
    }

    for (sentence, by_spelling) in spellings {
        if by_spelling.len() > 1 {
            for (value, sites) in by_spelling {
                for (path, line) in sites {
                    findings.push((
                        path,
                        line,
                        "refusal-two-spellings".to_string(),
                        "this refusal is worded more than one way; one constant has to hold it, or a case and a translation that match one spelling miss the other".to_string(),
                        value.clone(),
                    ));
                }
            }
            continue;
        }
        let Some((name, _, const_line)) = constants.get(&sentence) else {
            continue;
        };
        for (value, sites) in by_spelling {
            for (path, line) in sites {
                findings.push((
                    path,
                    line,
                    "refusal-written-beside-its-constant".to_string(),
                    format!("{name} at line {const_line} is this refusal's only home; use the constant"),
                    value.clone(),
                ));
            }
        }
    }
    findings
}

pub fn check_cargo_lockfile(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lock = root.join("Cargo.lock");
    if !lock.is_file() {
        findings.push((
            lock,
            0,
            "cargo-lockfile".to_string(),
            "Cargo.lock is not in the tree, so the workspace graph is unpinned".to_string(),
            "missing".to_string(),
        ));
    } else {
        let text = crate::read_text_lf(&lock).unwrap_or_default();
        let ver_re = Regex::new(r"(?m)^version = \d+$").unwrap();
        if !ver_re.is_match(&text) || !text.contains("[[package]]") {
            let preview: String = text
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(100)
                .collect();
            findings.push((
                lock,
                1,
                "cargo-lockfile".to_string(),
                "Cargo.lock does not look cargo-generated (no version line or no [[package]] records)".to_string(),
                preview,
            ));
        }
    }

    let cargo_direct_re = Regex::new(r"\bcargo\s+(build|test)\b([^\n]*)").unwrap();
    for &relative in LOCKED_SITES {
        let path = root.join(relative);
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            let number = idx + 1;
            let stripped = line.trim();
            if stripped.starts_with('#') {
                continue;
            }
            let normalized = stripped
                .replace("${CARGO}", "cargo")
                .replace("$(CARGO)", "cargo");
            let norm_bytes = normalized.as_bytes();
            for caps in cargo_direct_re.captures_iter(&normalized) {
                let m = caps.get(0).unwrap();
                if m.start() > 0 && norm_bytes[m.start() - 1] == b'-' {
                    continue;
                }
                let args = &caps[2];
                if !LOCKED_FLAGS.iter().any(|flag| args.contains(flag)) {
                    let snippet: String = stripped.chars().take(100).collect();
                    findings.push((
                        path.clone(),
                        number,
                        "unlocked-cargo-command".to_string(),
                        format!(
                            "`cargo {}` without --locked re-resolves the committed graph",
                            &caps[1]
                        ),
                        snippet,
                    ));
                }
            }
        }
    }
    findings
}

pub fn expression_problems(text: &str) -> Vec<(usize, String)> {
    static SYNTAX_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static CHAR_SYNTAX_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let mut problems = Vec::new();
    let mut cursor = 0usize;
    let newlines = newline_offsets(text);
    let syntax_re = SYNTAX_RE
        .get_or_init(|| Regex::new(r"\A[A-Za-z0-9_.+*/%()\[\]!<>=&|,' \t\n-]*\z").unwrap());
    let char_syntax_re = CHAR_SYNTAX_RE
        .get_or_init(|| Regex::new(r"\A[A-Za-z0-9_.+*/%()\[\]!<>=&|,' \t\n-]\z").unwrap());

    while let Some(rel_start) = text[cursor..].find(EXPRESSION_OPEN) {
        let start = cursor + rel_start;
        let line = line_at(&newlines, start);
        let mut index = start + EXPRESSION_OPEN.len();
        let mut close = None;
        let mut outside = String::new();

        while index < text.len() {
            let ch = text[index..].chars().next().unwrap();
            if ch == '\'' {
                let Some(rel_end) = text[index + 1..].find('\'') else {
                    break;
                };
                outside.push_str("''");
                index = index + 1 + rel_end + 1;
                continue;
            }
            if text[index..].starts_with(EXPRESSION_CLOSE) {
                close = Some(index);
                break;
            }
            outside.push(ch);
            index += ch.len_utf8();
        }

        let Some(close_pos) = close else {
            problems.push((
                line,
                "a `${{` with no `}}` after it: the loader reads the rest of the file as the expression and refuses it".to_string(),
            ));
            return problems;
        };

        if outside.trim().is_empty() {
            problems.push((
                line,
                "an empty `${{ }}`: the loader reads a syntax error (\"expecting IDENT\") and the workflow does not load".to_string(),
            ));
        } else if !syntax_re.is_match(&outside) {
            let mut buf = [0u8; 4];
            let odd = outside
                .chars()
                .find(|c| !char_syntax_re.is_match(c.encode_utf8(&mut buf)))
                .unwrap_or('?');
            problems.push((
                line,
                format!(
                    "an expression written with {odd:?}, which the syntax has no use for, so the workflow does not load"
                ),
            ));
        }
        cursor = close_pos + EXPRESSION_CLOSE.len();
    }
    problems
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn quoted_first_word(value: &str) -> String {
    let trimmed = value.trim().trim_matches(|c| c == '"' || c == '\'');
    trimmed.split_whitespace().next().unwrap_or("").to_string()
}

fn extract_run_block(
    lines: &[&str],
    index: usize,
    compact: bool,
    rest_raw: &str,
    job: Option<&str>,
    job_shells: &BTreeMap<String, Option<String>>,
    workflow_shell: &Option<String>,
    job_windows: &BTreeMap<String, bool>,
) -> Option<(usize, String, String)> {
    let key_indent = indent_of(lines[index]) + if compact { 2 } else { 0 };
    let rest = rest_raw.trim();
    let mut shell: Option<String> = None;

    let mut start = index;
    while !compact && start > 0 {
        let candidate = lines[start - 1];
        if !candidate.trim().is_empty()
            && !candidate.trim_start().starts_with('#')
            && indent_of(candidate) < key_indent
        {
            break;
        }
        start -= 1;
    }
    let mut end = index + 1;
    while end < lines.len() {
        let candidate = lines[end];
        if !candidate.trim().is_empty()
            && !candidate.trim_start().starts_with('#')
            && indent_of(candidate) < key_indent
        {
            break;
        }
        end += 1;
    }
    for candidate in &lines[start..end] {
        if indent_of(candidate) == key_indent && candidate.trim().starts_with("shell:") {
            if let Some((_, rhs)) = candidate.split_once(':') {
                shell = Some(quoted_first_word(rhs));
            }
        }
    }
    if shell.is_none() {
        shell = job
            .and_then(|j| job_shells.get(j).cloned())
            .unwrap_or_else(|| workflow_shell.clone());
    }
    let resolved_shell = shell.unwrap_or_else(|| {
        if job.and_then(|j| job_windows.get(j).copied()).unwrap_or(false) {
            "pwsh".to_string()
        } else {
            "bash".to_string()
        }
    });

    if !rest.is_empty() && !rest.starts_with('|') && !rest.starts_with('>') {
        return Some((index + 1, resolved_shell, rest.to_string()));
    }

    let mut body: Vec<&str> = Vec::new();
    let mut cursor = index + 1;
    while cursor < lines.len() {
        let candidate = lines[cursor];
        if !candidate.trim().is_empty() && indent_of(candidate) <= key_indent {
            break;
        }
        body.push(candidate);
        cursor += 1;
    }
    let mut leading = 0usize;
    while !body.is_empty() && body[0].trim().is_empty() {
        body.remove(0);
        leading += 1;
    }
    while !body.is_empty() && body.last().unwrap().trim().is_empty() {
        body.pop();
    }
    if body.is_empty() {
        return None;
    }
    let base = indent_of(body[0]);
    let dedented: Vec<String> = body
        .into_iter()
        .map(|line| {
            if line.trim().is_empty() {
                String::new()
            } else {
                line[base..].to_string()
            }
        })
        .collect();
    Some((index + 2 + leading, resolved_shell, dedented.join("\n")))
}

pub fn workflow_run_blocks(text: &str) -> Vec<(usize, String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut workflow_shell: Option<String> = None;
    let mut job_shells: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut job_windows: BTreeMap<String, bool> = BTreeMap::new();
    let mut current_job: Option<String> = None;
    let mut under_jobs = false;
    let mut defaults: Option<(usize, Option<String>, Option<String>)> = None;

    let job_key_re = Regex::new(r"^ {2}([A-Za-z0-9_-]+):\s*$").unwrap();
    let run_key_re = Regex::new(r"^\s*(-\s+)?run:\s*(.*)$").unwrap();
    let mut blocks = Vec::new();

    for (index, &line) in lines.iter().enumerate() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let indent = indent_of(line);
        if indent == 0 {
            under_jobs = stripped == "jobs:";
            current_job = None;
        }
        if let Some((def_indent, ref mut def_shell, ref def_job)) = defaults {
            if indent > def_indent {
                if stripped.starts_with("shell:") {
                    if let Some((_, rhs)) = stripped.split_once(':') {
                        *def_shell = Some(quoted_first_word(rhs));
                    }
                }
                continue;
            }
            if let Some(j) = def_job.clone() {
                job_shells.insert(j, def_shell.clone());
            } else {
                workflow_shell = def_shell.clone();
            }
            defaults = None;
        }
        if stripped == "defaults:" {
            defaults = Some((indent, None, current_job.clone()));
            continue;
        }
        if under_jobs {
            if let Some(caps) = job_key_re.captures(line) {
                current_job = Some(caps[1].to_string());
            } else if let Some(ref j) = current_job {
                if indent == 4 && stripped.starts_with("runs-on:") {
                    job_windows.insert(j.clone(), stripped.contains("windows"));
                }
            }
        }
        if let Some(caps) = run_key_re.captures(line) {
            let compact = caps.get(1).is_some();
            let rest = &caps[2];
            if let Some(block) = extract_run_block(
                &lines,
                index,
                compact,
                rest,
                current_job.as_deref(),
                &job_shells,
                &workflow_shell,
                &job_windows,
            ) {
                blocks.push(block);
            }
        }
    }
    blocks
}

fn has_brace_open_word(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while pos + 2 <= bytes.len() {
        if &bytes[pos..pos + 2] == b"{{" {
            let prev_ok = if pos == 0 {
                true
            } else {
                let p = bytes[pos - 1];
                !(p.is_ascii_alphanumeric() || matches!(p, b'_' | b'$' | b'\'' | b'"'))
            };
            let next_ok = if pos + 2 >= bytes.len() {
                true
            } else {
                let n = bytes[pos + 2];
                !(n.is_ascii_alphanumeric() || matches!(n, b'_' | b'\'' | b'"'))
            };
            if prev_ok && next_ok {
                return true;
            }
            pos += 2;
        } else {
            pos += 1;
        }
    }
    false
}

fn find_working_bash() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in ["bash", "bash.exe"] {
            let candidate = dir.join(name);
            if !candidate.is_file() {
                continue;
            }
            if let Ok(status) = Command::new(&candidate)
                .args(["-c", "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                if status.success() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

pub fn check_workflow_expressions(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let dir = root.join(".github").join("workflows");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return findings;
    };
    let mut ymls: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("yml"))
        .collect();
    ymls.sort();

    let bash = find_working_bash();
    let head_re = Regex::new(r"\$\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)").unwrap();
    let heads: BTreeSet<&str> = EXPRESSION_HEADS.iter().copied().collect();

    for path in ymls {
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        for (number, description) in expression_problems(&text) {
            let snippet: String = lines
                .get(number - 1)
                .map(|l| l.trim().chars().take(100).collect())
                .unwrap_or_default();
            findings.push((
                path.clone(),
                number,
                "workflow-expression-syntax".to_string(),
                description,
                snippet,
            ));
        }
        for (idx, &line) in lines.iter().enumerate() {
            let number = idx + 1;
            for caps in head_re.captures_iter(line) {
                let head = &caps[1];
                if !heads.contains(head) {
                    let snippet: String = line.trim().chars().take(100).collect();
                    findings.push((
                        path.clone(),
                        number,
                        "workflow-expression".to_string(),
                        format!(
                            "'${{{{ {head} }}}}' names no context or function the workflow syntax defines, so the file does not load and no job starts"
                        ),
                        snippet,
                    ));
                }
            }
        }
        for (first, shell, body) in workflow_run_blocks(&text) {
            for (offset, line) in body.lines().enumerate() {
                let stripped = line.trim();
                if stripped.starts_with('#') && line.contains(EXPRESSION_OPEN) {
                    let snippet: String = stripped.chars().take(100).collect();
                    findings.push((
                        path.clone(),
                        first + offset,
                        "workflow-expression-in-comment".to_string(),
                        "a shell comment in a `run:` block spells out a workflow expression: the loader substitutes it there before the shell runs, a comment line included, and an empty or unknown one keeps the workflow from loading; name the delimiter in words".to_string(),
                        snippet,
                    ));
                }
            }
            let shell_name = {
                let q = quoted_first_word(&shell);
                if q.is_empty() {
                    "bash".to_string()
                } else {
                    q
                }
            };
            if !BASH_SHELLS.contains(&shell_name.as_str()) {
                continue;
            }
            for (offset, line) in body.lines().enumerate() {
                let stripped = line.trim();
                if stripped == "}}" || has_brace_open_word(line) {
                    let snippet: String = stripped.chars().take(100).collect();
                    findings.push((
                        path.clone(),
                        first + offset,
                        "workflow-brace-word".to_string(),
                        "a bash `run:` block has a brace word bash reads as a command name, not as a group; the lines after it run unconditionally".to_string(),
                        snippet,
                    ));
                }
            }
            let Some(ref bash_bin) = bash else {
                continue;
            };
            if let Ok(mut child) = Command::new(bash_bin)
                .arg("-n")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(body.as_bytes());
                }
                if let Ok(out) = child.wait_with_output() {
                    if !out.status.success() {
                        let stderr_str = String::from_utf8_lossy(&out.stderr);
                        let reason: String = stderr_str
                            .trim()
                            .lines()
                            .next()
                            .unwrap_or("bash -n failed")
                            .chars()
                            .take(80)
                            .collect();
                        let first_line: String = body
                            .lines()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .take(100)
                            .collect();
                        findings.push((
                            path.clone(),
                            first,
                            "workflow-run-syntax".to_string(),
                            format!("bash -n rejects this `run:` block: {reason}"),
                            first_line,
                        ));
                    }
                }
            }
        }
    }
    findings
}

pub fn collect(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(check_brand_references(root));
    findings.extend(check_former_name_absent(root));
    findings.extend(check_removed_artefacts(root));
    findings.extend(check_crate_boundaries(root));
    findings.extend(check_ui_transport_boundary(root));
    findings.extend(check_refusal_wording(root));
    findings.extend(check_cargo_lockfile(root));
    findings.extend(check_workflow_expressions(root));
    findings
}

pub fn run_cli(root: &Path, args: &[String]) -> i32 {
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("Usage: cargo xtask check-repo-hygiene");
                return 0;
            }
            other => {
                eprintln!("unknown check-repo-hygiene option: {other}");
                return 2;
            }
        }
    }
    let findings = collect(root);
    if findings.is_empty() {
        println!(
            "Repository hygiene check passed: brand allowlist, crate platform boundaries, UI transport boundaries, one wording per refusal in the service crate, a committed lockfile every direct cargo build/test is locked to, and workflows whose expressions parse, name known contexts and stay out of shell comments, and whose bash run blocks are bash are intact."
        );
        return 0;
    }
    for (path, line, name, description, text) in &findings {
        let rel = rel_posix(path, root);
        let where_str = if *line > 0 {
            format!("{rel}:{line}")
        } else {
            rel
        };
        println!("{where_str}: {name}: {description} ({text})");
    }
    println!("{} problem(s) found.", findings.len());
    1
}

/// Writes `text` to `root/rel` for a test fixture, creating parent directories.
#[cfg(test)]
pub(crate) fn write_fixture_file(root: &Path, rel: &str, text: &str) -> PathBuf {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    const WORKFLOW_TEMPLATE: &str = "name: Build\non:\n  push:\n    branches: [master]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Stamp\n        shell: bash\n        run: |\n          export SOURCE_DATE_EPOCH=\"$(git show -s --format=%ct)\"\n<<STEP>>\n";

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().to_path_buf();
            Self { _tmp: tmp, root }
        }

        fn write(&self, rel: &str, text: &str) -> PathBuf {
            write_fixture_file(&self.root, rel, text)
        }

        fn workflow_findings(&self, step_body: &str, custom: Option<&str>) -> Vec<Finding> {
            let base = custom.unwrap_or(WORKFLOW_TEMPLATE);
            self.write(".github/workflows/build.yml", &base.replace("<<STEP>>", step_body));
            check_workflow_expressions(&self.root)
        }
    }

    fn names(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| f.2.clone()).collect()
    }

    #[test]
    fn test_real_repository_passes_hygiene() {
        assert_eq!(collect(&repo_root()), Vec::new());
    }

    #[test]
    fn test_only_the_acknowledgement_names_the_upstream_project() {
        let root = repo_root();
        let name = ["win", "scp"].concat();
        let mut offenders = Vec::new();
        for path in walk_all_files(&root, &root) {
            let Ok(text) = crate::read_text_lf(&path) else {
                continue;
            };
            if text.to_lowercase().contains(&name) {
                offenders.push(rel_posix(&path, &root));
            }
        }
        assert_eq!(offenders, vec!["NOTICE"]);
    }

    #[test]
    fn test_the_retired_product_name_is_gone_from_the_tree() {
        assert_eq!(check_former_name_absent(&repo_root()), Vec::new());
    }

    #[test]
    fn test_os_cfg_in_portable_crate_is_rejected() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-proto/src/lib.rs",
            "#[cfg(target_os = \"windows\")]\npub fn bad() {}\n",
        );
        assert!(names(&check_crate_boundaries(&fx.root))
            .iter()
            .any(|n| n == "crate-os-cfg"));
    }

    #[test]
    fn test_os_dependency_in_portable_crate_manifest_is_rejected() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-engine/Cargo.toml",
            "[package]\nname = \"sshboss-engine\"\n[dependencies]\nwindows-sys = \"0.59\"\n",
        );
        assert!(names(&check_crate_boundaries(&fx.root))
            .iter()
            .any(|n| n == "crate-os-dependency"));
    }

    #[test]
    fn test_os_cfg_and_deps_in_platform_and_tauri_crates_are_allowed() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-platform/Cargo.toml",
            "[package]\nname = \"sshboss-platform\"\n[target.'cfg(windows)'.dependencies]\nwindows-sys = \"0.59\"\n",
        );
        fx.write(
            "crates/sshboss-platform/src/lib.rs",
            "#[cfg(windows)]\npub mod windows;\n#[cfg(target_os = \"android\")]\npub mod android;\n",
        );
        fx.write(
            "crates/sshboss-tauri/src/lib.rs",
            "#[cfg_attr(mobile, tauri::mobile_entry_point)]\npub fn run() {}\n",
        );
        assert!(check_crate_boundaries(&fx.root).is_empty());
    }

    #[test]
    fn test_os_fixture_inside_crate_unit_tests_is_allowed() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-proto/src/s3.rs",
            "pub fn guarded() {}\n#[cfg(test)]\nmod tests {\n    #[cfg(unix)]\n    #[test]\n    fn rejects_fifo() {}\n}\n",
        );
        assert!(check_crate_boundaries(&fx.root).is_empty());
    }

    #[test]
    fn test_os_cfg_after_the_unit_test_module_is_still_rejected() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-proto/src/s3.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n#[cfg(target_os = \"windows\")]\npub fn shipped() {}\n",
        );
        assert!(names(&check_crate_boundaries(&fx.root))
            .iter()
            .any(|n| n == "crate-os-cfg"));
    }

    #[test]
    fn test_rust_literals_and_nested_comments_do_not_break_test_ranges() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-proto/src/test.rs",
            "#[cfg(test)]\nmod tests {\n    const URL: &str = \"https://example.test/{item}\";\n    const RAW: &str = r##\"raw \\\" } // still a string\"##;\n    const BRACE: char = '}';\n    /* { /* nested } */ { */\n    #[cfg(unix)] fn fixture() {}\n}\n#[cfg(windows)] fn production() {}\n",
        );
        let findings = check_crate_boundaries(&fx.root);
        assert_eq!(names(&findings), vec!["crate-os-cfg"]);
        assert!(findings[0].4.contains("windows"));
    }

    #[test]
    fn test_test_function_does_not_exempt_following_production_module() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-proto/src/test.rs",
            "#[cfg(test)] fn helper() {}\nmod production { #[cfg(unix)] fn shipped() {} }\n",
        );
        assert!(names(&check_crate_boundaries(&fx.root))
            .iter()
            .any(|n| n == "crate-os-cfg"));
    }

    #[test]
    fn test_raw_fetch_or_tauri_outside_ui_transport_is_rejected() {
        let fx = Fixture::new();
        fx.write(
            "ui/src/components/pane.ts",
            "export async function load() { return fetch(\"/api/status\"); }\n",
        );
        fx.write(
            "ui/src/state/store.ts",
            "export const isNative = Boolean((window as any).__TAURI_INTERNALS__);\n",
        );
        assert_eq!(
            names(&check_ui_transport_boundary(&fx.root)),
            vec!["ui-raw-transport", "ui-raw-transport"]
        );
    }

    #[test]
    fn test_raw_transport_in_shipped_page_markup_is_rejected() {
        let fx = Fixture::new();
        fx.write(
            "ui/web/index.html",
            "<button onclick=\"fetch('/api/status')\">Load</button>\n<script>window.__TAURI_INTERNALS__.invoke('command')</script>\n",
        );
        let findings = check_ui_transport_boundary(&fx.root);
        assert_eq!(names(&findings), vec!["ui-raw-transport", "ui-raw-transport"]);
        assert_eq!(findings.iter().map(|finding| finding.1).collect::<Vec<_>>(), vec![1, 2]);
    }

    #[test]
    fn test_fetch_and_tauri_inside_ui_transport_are_allowed() {
        let fx = Fixture::new();
        fx.write(
            "ui/src/transport/client.ts",
            "export function hasTauri() { return Boolean((window as any).__TAURI_INTERNALS__); }\nexport function httpCall(u: string) { return fetch(u); }\n",
        );
        assert!(check_ui_transport_boundary(&fx.root).is_empty());
    }

    #[test]
    fn test_unlisted_brand_in_rust_or_ui_is_rejected() {
        let fx = Fixture::new();
        let bad = ["Win", "SCP"].concat();
        fx.write("crates/sshboss-types/src/lib.rs", &format!("// {bad} helper\n"));
        assert!(names(&collect(&fx.root))
            .iter()
            .any(|n| n == "brand-reference"));
    }

    #[test]
    fn test_a_missing_or_hand_written_lockfile_is_reported() {
        let fx = Fixture::new();
        fx.write("debian/rules", "\tcargo test --locked --workspace --all-targets\n");
        assert_eq!(names(&check_cargo_lockfile(&fx.root)), vec!["cargo-lockfile"]);
        fx.write("Cargo.lock", "version = 4\n\n[[package]]\nname = \"x\"\n");
        assert!(check_cargo_lockfile(&fx.root).is_empty());
        fx.write("Cargo.lock", "# a hand-written stub\nname = \"x\"\n");
        assert_eq!(names(&check_cargo_lockfile(&fx.root)), vec!["cargo-lockfile"]);
    }

    #[test]
    fn test_an_unlocked_direct_cargo_command_is_reported_in_every_spelling() {
        let fx = Fixture::new();
        fx.write("Cargo.lock", "version = 4\n\n[[package]]\nname = \"x\"\n");
        fx.write(
            "debian/rules",
            "\tcargo test --workspace --all-targets\n\tcargo build --release -p sshboss-tauri\n# cargo build in a comment is not a site\n\tcargo clean\n",
        );
        let findings = check_cargo_lockfile(&fx.root);
        assert_eq!(
            names(&findings),
            vec!["unlocked-cargo-command", "unlocked-cargo-command"]
        );
        let lines: Vec<usize> = findings.iter().map(|f| f.1).collect();
        assert_eq!(lines, vec![1, 2]);
    }

    #[test]
    fn test_a_locked_tree_passes_the_lockfile_rule() {
        let fx = Fixture::new();
        fx.write("Cargo.lock", "version = 4\n\n[[package]]\nname = \"x\"\n");
        fx.write(
            "debian/rules",
            "\tcargo test --locked --workspace --all-targets\n\tcargo build --frozen --release\n",
        );
        assert!(check_cargo_lockfile(&fx.root).is_empty());
        fx.write(
            "Cargo.lock",
            "version = 4\r\n\r\n[[package]]\r\nname = \"x\"\r\n",
        );
        assert!(check_cargo_lockfile(&fx.root).is_empty());
    }

    #[test]
    fn test_a_workflow_expression_naming_an_undefined_value_is_reported() {
        let fx = Fixture::new();
        let findings = fx.workflow_findings(
            "          echo \"got '${{SOURCE_DATE_EPOCH}}'\"\n          echo \"${SOURCE_DATE_EPOCH}\"\n",
            None,
        );
        assert_eq!(names(&findings), vec!["workflow-expression"]);
        assert_eq!(findings[0].1, 13);
        assert!(findings[0].3.contains("SOURCE_DATE_EPOCH"));
        assert_eq!(findings[0].4, "echo \"got '${{SOURCE_DATE_EPOCH}}'\"");
        for head in [
            "github.sha",
            "runner.os",
            "hashFiles('**/Cargo.lock')",
            "format('{0}', matrix.os)",
            "!contains(github.ref, 'x')",
            "steps.check.outputs.ok == 'yes'",
            "env.FOO || ''",
        ] {
            fx.write(
                ".github/workflows/build.yml",
                &format!(
                    "name: Build\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"${{{{ {head} }}}}\"\n"
                ),
            );
            assert!(check_workflow_expressions(&fx.root).is_empty(), "{head}");
        }
    }

    #[test]
    fn test_a_bash_run_block_with_a_brace_word_is_reported_and_a_real_group_is_not() {
        let fx = Fixture::new();
        let brace = "          [[ \"${SOURCE_DATE_EPOCH}\" =~ ^[1-9][0-9]*$ ]] || {{\n            echo \"bad\"\n            exit 1\n          }}";
        let findings = fx.workflow_findings(brace, None);
        assert_eq!(
            names(&findings),
            vec!["workflow-brace-word", "workflow-brace-word"]
        );
        let lines: Vec<usize> = findings.iter().map(|f| f.1).collect();
        assert_eq!(lines, vec![13, 16]);
        let group = "          [[ \"${SOURCE_DATE_EPOCH}\" =~ ^[1-9][0-9]*$ ]] || {\n            echo \"bad\"\n            exit 1\n          }";
        assert!(fx.workflow_findings(group, None).is_empty());
        assert!(fx
            .workflow_findings(
                "          echo \"{{ not_a_group }}\"\n          echo '${{ github.sha }}'\n",
                None,
            )
            .is_empty());
    }

    #[test]
    fn test_an_expression_the_loader_cannot_parse_is_reported_wherever_it_sits() {
        let fx = Fixture::new();
        let e1 = "          # quotes the value with shell expansion and the group is a real brace\n          # group: a ${{ }} expression is GitHub's, not bash's, and the workflow\n          # loader refuses an unknown named-value in one, so the build never\n          # starts (audit f4bf01d, E1).\n          [[ \"${SOURCE_DATE_EPOCH}\" =~ ^[1-9][0-9]*$ ]] || {\n            echo \"::error::git show did not name the commit epoch (got '${SOURCE_DATE_EPOCH}')\"\n            exit 1\n          }\n";
        let findings = fx.workflow_findings(e1, None);
        assert_eq!(
            names(&findings),
            vec!["workflow-expression-syntax", "workflow-expression-in-comment"]
        );
        let lines: Vec<usize> = findings.iter().map(|f| f.1).collect();
        assert_eq!(lines, vec![14, 14]);
        assert!(findings[0].3.contains("empty"));
        assert!(findings[1].3.contains("substitutes"));
        let words = e1.replace("a ${{ }} expression is GitHub's", "a workflow expression is GitHub's");
        assert!(fx.workflow_findings(&words, None).is_empty());

        let prose = "name: Build\n# see ${{ }}\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo one\n";
        let f_prose = fx.workflow_findings("", Some(prose));
        assert_eq!(f_prose.len(), 1);
        assert_eq!((f_prose[0].2.as_str(), f_prose[0].1), ("workflow-expression-syntax", 2));

        let spanning = fx.workflow_findings(
            "",
            Some("name: Build\n# see ${{ github.sha\n# and ${{ }}\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo one\n"),
        );
        assert_eq!(spanning.len(), 1);
        assert_eq!((spanning[0].2.as_str(), spanning[0].1), ("workflow-expression-syntax", 2));
        assert!(spanning[0].3.contains("'#'"));

        let unterm = fx.workflow_findings(
            "",
            Some("name: Build\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo one\n# trailing ${{ github.sha\n"),
        );
        assert_eq!(unterm.len(), 1);
        assert_eq!((unterm[0].2.as_str(), unterm[0].1), ("workflow-expression-syntax", 9));
        assert!(unterm[0].3.contains("no `}}`"));

        let odd = fx.workflow_findings(
            "          echo \"${{ github.sha; }} ${{ github.event.commits[0].message }}\"\n",
            None,
        );
        assert_eq!(odd.len(), 1);
        assert_eq!((odd[0].2.as_str(), odd[0].1), ("workflow-expression-syntax", 13));
        assert!(odd[0].3.contains("';'"));

        for good in [
            "${{ github.sha }}",
            "${{env.FOO}}",
            "${{ format('}}') }}",
            "${{ !contains(github.ref, 'x') && github.sha || '' }}",
            "${{ fromJson(needs.build.outputs.matrix).job }}",
            "${{\n            github.sha\n          }}",
        ] {
            assert!(
                fx.workflow_findings(&format!("          echo \"{good}\"\n"), None)
                    .is_empty(),
                "{good}"
            );
        }
    }

    #[test]
    fn test_a_shell_comment_spelling_out_an_expression_is_reported_even_when_it_parses() {
        let fx = Fixture::new();
        let findings = fx.workflow_findings(
            "          # The stamp is pinned to ${{ github.sha }} above.\n          # A plain comment names nothing.\n          echo \"${{ github.sha }}\"\n",
            None,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(
            (findings[0].2.as_str(), findings[0].1),
            ("workflow-expression-in-comment", 13)
        );
        let pwsh = "name: Build\non:\n  push:\njobs:\n  build:\n    runs-on: windows-2022\n    steps:\n      - name: Probe\n        shell: pwsh\n        run: |\n<<STEP>>\n";
        let f_pwsh = fx.workflow_findings(
            "          # runner: ${{ runner.os }}\n          Write-Output ok\n",
            Some(pwsh),
        );
        assert_eq!(names(&f_pwsh), vec!["workflow-expression-in-comment"]);
    }

    #[test]
    fn test_a_bash_run_block_bash_rejects_is_reported() {
        if find_working_bash().is_none() {
            return;
        }
        let fx = Fixture::new();
        let findings = fx.workflow_findings(
            "          if [ -f x ]; then\n            echo unclosed\n",
            None,
        );
        assert_eq!(names(&findings), vec!["workflow-run-syntax"]);
        assert_eq!(findings[0].1, 12);
        assert!(fx
            .workflow_findings("          if [ -f x ]; then echo ok; fi\n", None)
            .is_empty());
    }

    #[test]
    fn test_a_step_under_another_shell_is_not_read_as_bash() {
        let fx = Fixture::new();
        let ps = "          if (-not (Test-Path $x)) {{\n            Write-Output 'a hashtable literal is not a bash group'\n          }}";
        let windows = "name: Build\non:\n  push:\n    branches: [master]\njobs:\n  build:\n    runs-on: windows-2022\n    steps:\n      - name: Probe\n        run: |\n<<STEP>>\n      - name: Explicit\n        shell: bash\n        run: |\n          if [ -f x ]; then\n            echo unclosed\n      - name: Defaults\n        shell: pwsh\n        run: |\n          if (-not (Test-Path $x)) {\n";
        let findings = fx.workflow_findings(ps, Some(windows));
        if find_working_bash().is_some() {
            assert_eq!(names(&findings), vec!["workflow-run-syntax"]);
            assert_eq!(findings[0].1, 17);
        } else {
            assert!(findings.is_empty());
        }
        let linux_default = windows
            .replace("windows-2022", "ubuntu-24.04")
            .replace("shell: bash", "shell: sh");
        let f_linux = fx.workflow_findings(ps, Some(&linux_default));
        if find_working_bash().is_some() {
            assert_eq!(
                names(&f_linux),
                vec![
                    "workflow-brace-word",
                    "workflow-brace-word",
                    "workflow-run-syntax",
                    "workflow-run-syntax"
                ]
            );
        } else {
            assert_eq!(
                names(&f_linux),
                vec!["workflow-brace-word", "workflow-brace-word"]
            );
        }
    }

    #[test]
    fn test_the_shell_of_a_run_block_is_resolved_from_step_then_defaults_then_runner() {
        let text = "name: Build\non:\n  push:\ndefaults:\n  run:\n    shell: bash\njobs:\n  windows:\n    runs-on: windows-2022\n    steps:\n      - run: echo one\n      - shell: bash\n        run: |\n          echo two\n      - run: |\n          echo three\n  linux:\n    runs-on: ubuntu-24.04\n    defaults:\n      run:\n        shell: sh\n    steps:\n      - run: echo four\n      - name: Five\n        run: ./tools/smoke.ps1\n        shell: pwsh\n";
        let blocks = workflow_run_blocks(text);
        let shells: Vec<(usize, &str)> = blocks.iter().map(|(l, s, _)| (*l, s.as_str())).collect();
        assert_eq!(
            shells,
            vec![(11, "bash"), (14, "bash"), (16, "bash"), (23, "sh"), (25, "pwsh")]
        );
        let bodies: Vec<&str> = blocks.iter().map(|(_, _, b)| b.as_str()).collect();
        assert_eq!(
            bodies,
            vec!["echo one", "echo two", "echo three", "echo four", "./tools/smoke.ps1"]
        );
    }

    #[test]
    fn test_a_refusal_worded_two_ways_is_rejected() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-service/src/lib.rs",
            "pub fn open() -> Result<(), String> {\n    Err(\"Wildcard SSH host keys are not supported\".to_string())\n}\npub fn validate() -> Result<(), String> {\n    Err(\"Wildcard SSH host keys are not supported.\".to_string())\n}\n",
        );
        assert_eq!(
            names(&check_refusal_wording(&fx.root)),
            vec!["refusal-two-spellings", "refusal-two-spellings"]
        );
    }

    #[test]
    fn test_a_refusal_written_beside_its_constant_is_rejected() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-service/src/lib.rs",
            "pub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =\n    \"Wildcard SSH host keys are not supported.\";\npub fn open() -> Result<(), String> {\n    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n}\npub fn validate() -> Result<(), String> {\n    Err(\"Wildcard SSH host keys are not supported.\".to_string())\n}\n",
        );
        let findings = check_refusal_wording(&fx.root);
        assert_eq!(names(&findings), vec!["refusal-written-beside-its-constant"]);
        assert_eq!(findings[0].1, 7);
    }

    #[test]
    fn test_a_refusal_only_its_constant_words_passes() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-service/src/lib.rs",
            "/// Refuses a wildcard host key with\n/// \"Wildcard SSH host keys are not supported.\" so the answer is one sentence.\npub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =\n    \"Wildcard SSH host keys are not supported.\";\npub fn open() -> Result<(), String> {\n    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n}\npub fn validate() -> Result<(), String> {\n    Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string())\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn one_spelling() {\n        assert!(\"Wildcard SSH host keys are not supported.\".len() > 0);\n    }\n}\n",
        );
        assert!(check_refusal_wording(&fx.root).is_empty());
    }

    #[test]
    fn test_a_server_reply_and_an_assertion_are_not_refusal_sites() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-service/src/monitor.rs",
            "pub fn parses(reply: &str) -> bool {\n    reply.to_ascii_lowercase().starts_with(\"not supported\")\n}\npub fn reports(reply: &str) -> bool {\n    reply.contains(\"the server cannot accept that command\")\n}\n",
        );
        assert!(check_refusal_wording(&fx.root).is_empty());
    }

    #[test]
    fn test_two_refusals_that_differ_by_more_than_punctuation_are_left_alone() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-service/src/lib.rs",
            "pub(crate) const VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =\n    \"Verified resume is not supported for granted folders.\";\npub(crate) const VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =\n    \"Verified resume is not supported for granted folders; append is also unsupported.\";\npub fn download() -> Result<(), String> {\n    Err(VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string())\n}\npub fn queue() -> Result<(), String> {\n    Err(VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string())\n}\n",
        );
        assert!(check_refusal_wording(&fx.root).is_empty());
    }

    #[test]
    fn test_the_refusal_wording_rule_covers_the_whole_service_crate() {
        let fx = Fixture::new();
        fx.write(
            "crates/sshboss-service/src/queue.rs",
            "pub fn worker() -> Result<(), String> {\n    Err(\"Refusing to transfer a remote symlink.\".to_string())\n}\n",
        );
        fx.write(
            "crates/sshboss-service/src/tabs.rs",
            "pub fn tab() -> Result<(), String> {\n    Err(\"Refusing to transfer a remote symlink\".to_string())\n}\n",
        );
        let findings = check_refusal_wording(&fx.root);
        assert_eq!(
            names(&findings),
            vec!["refusal-two-spellings", "refusal-two-spellings"]
        );
    }
}

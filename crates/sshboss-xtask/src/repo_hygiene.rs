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

//! Translation catalog loader, validator, CLI/GUI source coverage scanner,
//! unified `locales/*.json` builder, and `source/gui/web/index.html` synchronizer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::de::{MapAccess, Visitor};
use serde::Deserialize;

pub const DOMAINS: &[(&str, &str)] = &[("cli", "source/linux/locales"), ("gui", "source/gui/locales")];

const EXCLUDED_HTML_TAGS: &[&str] = &["script", "style", "code", "kbd"];
const TRANSLATABLE_HTML_ATTRS: &[&str] = &["title", "aria-label", "placeholder"];

struct UniqueStringMap(BTreeMap<String, String>);

impl<'de> Deserialize<'de> for UniqueStringMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MapVisitor;
        impl<'de> Visitor<'de> for MapVisitor {
            type Value = UniqueStringMap;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object mapping non-empty strings to non-empty strings")
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut map = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, serde_json::Value>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "Duplicate message: {key}"
                        )));
                    }
                    let Some(val_str) = value.as_str() else {
                        return Err(serde::de::Error::custom(format!(
                            "Invalid message entry for {key:?}: value is not a string"
                        )));
                    };
                    if key.is_empty() || val_str.is_empty() {
                        return Err(serde::de::Error::custom(format!(
                            "Invalid message entry: {key:?}"
                        )));
                    }
                    if key.contains('\0') || val_str.contains('\0') {
                        return Err(serde::de::Error::custom(format!(
                            "Embedded NUL in message: {key:?}"
                        )));
                    }
                    map.insert(key, val_str.to_string());
                }
                Ok(UniqueStringMap(map))
            }
        }
        deserializer.deserialize_map(MapVisitor)
    }
}

pub fn placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    let valid_re = Regex::new(r"\{([a-z]+)\}").unwrap();
    let stripped = valid_re.replace_all(text, "");
    if stripped.contains('{') || stripped.contains('}') {
        return Err(format!("Malformed placeholder in {text:?}"));
    }
    Ok(valid_re
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .collect())
}

pub fn load_catalogs(
    directory: &Path,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|e| format!("failed to read {}: {e}", directory.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();

    let lang_re = Regex::new(r"^[a-z]{2,3}(?:_[A-Z]{2})?$").unwrap();
    let mut catalogs = BTreeMap::new();
    for path in paths {
        let language = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        if !lang_re.is_match(&language) {
            return Err(format!("Invalid catalog name: {}", path.display()));
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let UniqueStringMap(data) =
            serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        for (source, translated) in &data {
            let src_ph = placeholders(source)?;
            let dst_ph = placeholders(translated)?;
            if src_ph != dst_ph {
                return Err(format!(
                    "{}: placeholder mismatch for {source:?}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
        catalogs.insert(language, data);
    }
    let Some(english) = catalogs.get("en") else {
        return Err("Missing en.json catalog".to_string());
    };
    for (source, translated) in english {
        if source != translated {
            return Err(format!("en.json must map {source:?} to itself"));
        }
    }
    let expected: BTreeSet<&String> = english.keys().collect();
    for (language, data) in &catalogs {
        let keys: BTreeSet<&String> = data.keys().collect();
        if keys != expected {
            let missing: Vec<&&String> = expected.difference(&keys).take(5).collect();
            let extra: Vec<&&String> = keys.difference(&expected).take(5).collect();
            return Err(format!(
                "{language}.json keys do not match en.json; missing={missing:?} extra={extra:?}"
            ));
        }
    }
    Ok(catalogs)
}

fn c_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 32 || (c as u32) == 127 => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub fn generate_c_table(directory: &Path) -> Result<String, String> {
    let catalogs = load_catalogs(directory)?;
    let mut lines = vec![
        "// Generated by sshboss-xtask compile-translations; do not edit.".to_string(),
        "struct EmbeddedCatalogEntry { const char *Source; const char *Translation; };".to_string(),
        "struct EmbeddedCatalog { const char *Language; const EmbeddedCatalogEntry *Entries; size_t Count; };"
            .to_string(),
        String::new(),
    ];
    for (language, entries) in &catalogs {
        lines.push(format!(
            "static const EmbeddedCatalogEntry kCatalog_{language}[] = {{"
        ));
        for (source, translation) in entries {
            lines.push(format!(
                "  {{ {}, {} }},",
                c_string(source),
                c_string(translation)
            ));
        }
        lines.push("};".to_string());
        lines.push(String::new());
    }
    lines.push("static const EmbeddedCatalog kEmbeddedCatalogs[] = {".to_string());
    for (language, entries) in &catalogs {
        lines.push(format!(
            "  {{ {}, kCatalog_{language}, {}u }},",
            c_string(language),
            entries.len()
        ));
    }
    lines.push("};".to_string());
    lines.push(String::new());
    Ok(lines.join("\n"))
}

/// Format a string identically to Python's `json.dumps(s, ensure_ascii=True)` with
/// `<`, `>`, `&` additionally escaped as `\u003c`, `\u003e`, `\u0026`.
fn encode_html_safe_ascii_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for unit in text.encode_utf16() {
        match unit {
            0x0022 => out.push_str("\\\""),
            0x005c => out.push_str("\\\\"),
            0x0008 => out.push_str("\\b"),
            0x000c => out.push_str("\\f"),
            0x000a => out.push_str("\\n"),
            0x000d => out.push_str("\\r"),
            0x0009 => out.push_str("\\t"),
            0x003c => out.push_str("\\u003c"),
            0x003e => out.push_str("\\u003e"),
            0x0026 => out.push_str("\\u0026"),
            0x0020..=0x007e => out.push(char::from_u32(unit as u32).unwrap()),
            other => out.push_str(&format!("\\u{other:04x}")),
        }
    }
    out.push('"');
    out
}

fn encode_gui_catalogs_json(catalogs: &BTreeMap<String, BTreeMap<String, String>>) -> String {
    let mut outer = Vec::with_capacity(catalogs.len());
    for (lang, entries) in catalogs {
        let mut inner = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            inner.push(format!(
                "{}: {}",
                encode_html_safe_ascii_json_string(k),
                encode_html_safe_ascii_json_string(v)
            ));
        }
        outer.push(format!(
            "{}: {{{}}}",
            encode_html_safe_ascii_json_string(lang),
            inner.join(", ")
        ));
    }
    format!("{{{}}}", outer.join(", "))
}

pub fn gui_page(
    catalogs: &BTreeMap<String, BTreeMap<String, String>>,
    source: &str,
) -> Result<String, String> {
    let data = encode_gui_catalogs_json(catalogs);
    let line_re = Regex::new(r"(?m)^  const GUI_CATALOGS = .*;$").unwrap();
    if line_re.find_iter(source).count() != 1 {
        return Err("Expected one GUI_CATALOGS declaration in index.html".to_string());
    }
    let m = line_re.find(source).unwrap();
    Ok(format!(
        "{}  const GUI_CATALOGS = {data};{}",
        &source[..m.start()],
        &source[m.end()..]
    ))
}

fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = input[i + 1..].find(';') {
                let semi = i + 1 + rel_semi;
                let entity = &input[i + 1..semi];
                let decoded = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                } else {
                    match entity {
                        "amp" => Some("&".to_string()),
                        "lt" => Some("<".to_string()),
                        "gt" => Some(">".to_string()),
                        "quot" => Some("\"".to_string()),
                        "apos" => Some("'".to_string()),
                        "nbsp" => Some("\u{00a0}".to_string()),
                        "rarr" => Some("\u{2192}".to_string()),
                        "larr" => Some("\u{2190}".to_string()),
                        "mdash" => Some("\u{2014}".to_string()),
                        "ndash" => Some("\u{2013}".to_string()),
                        "hellip" => Some("\u{2026}".to_string()),
                        "times" => Some("\u{00d7}".to_string()),
                        "bull" => Some("\u{2022}".to_string()),
                        "copy" => Some("\u{00a9}".to_string()),
                        _ => None,
                    }
                };
                if let Some(rep) = decoded {
                    out.push_str(&rep);
                    i = semi + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_tag_attrs(attr_str: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = attr_str.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = attr_str[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                val = decode_html_entities(&attr_str[v_start..i]);
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                val = decode_html_entities(&attr_str[v_start..i]);
            }
        }
        if !name.is_empty() {
            out.push((name, val));
        }
    }
    out
}

fn find_tag_end(html: &str, start_after_lt: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut i = start_after_lt;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Extract static translatable GUI strings from HTML (`StaticMessages` equivalent).
pub fn extract_html_static_messages(source: &str) -> BTreeSet<String> {
    let mut messages = BTreeSet::new();
    let mut excluded_stack: Vec<String> = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Raw text inside <script> or <style>: scan directly to matching closing tag.
        if let Some(raw_tag) = excluded_stack
            .last()
            .filter(|t| *t == "script" || *t == "style")
            .cloned()
        {
            let needle = format!("</{raw_tag}");
            let lower = source[i..].to_ascii_lowercase();
            if let Some(rel) = lower.find(&needle) {
                let close_lt = i + rel;
                if let Some(close_gt) = find_tag_end(source, close_lt + 2) {
                    excluded_stack.pop();
                    i = close_gt + 1;
                    continue;
                }
            }
            break;
        }

        if bytes[i] == b'<' {
            if source[i..].starts_with("<!--") {
                if let Some(rel) = source[i + 4..].find("-->") {
                    i = i + 4 + rel + 3;
                    continue;
                }
                break;
            }
            if source[i..].starts_with("<!") || source[i..].starts_with("<?") {
                if let Some(gt) = find_tag_end(source, i + 2) {
                    i = gt + 1;
                    continue;
                }
                break;
            }
            if source[i..].starts_with("</") {
                if let Some(gt) = find_tag_end(source, i + 2) {
                    let close_name = source[i + 2..gt]
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if excluded_stack.last().is_some_and(|t| t == &close_name) {
                        excluded_stack.pop();
                    }
                    i = gt + 1;
                    continue;
                }
                break;
            }
            if i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
                if let Some(gt) = find_tag_end(source, i + 1) {
                    let inside = &source[i + 1..gt];
                    let self_closing = inside.trim_end().ends_with('/');
                    let name_end = inside
                        .find(|c: char| c.is_ascii_whitespace() || c == '/')
                        .unwrap_or(inside.len());
                    let tag = inside[..name_end].to_ascii_lowercase();
                    let attr_slice = &inside[name_end..];
                    if excluded_stack.is_empty() && !EXCLUDED_HTML_TAGS.contains(&tag.as_str()) {
                        for (attr_name, attr_val) in parse_tag_attrs(attr_slice) {
                            if TRANSLATABLE_HTML_ATTRS.contains(&attr_name.as_str())
                                && !attr_val.is_empty()
                            {
                                messages.insert(attr_val);
                            }
                        }
                    }
                    if !self_closing && EXCLUDED_HTML_TAGS.contains(&tag.as_str()) {
                        excluded_stack.push(tag);
                    }
                    i = gt + 1;
                    continue;
                }
            }
        }

        let next_lt = source[i + 1..]
            .find('<')
            .map(|rel| i + 1 + rel)
            .unwrap_or(bytes.len());
        if excluded_stack.is_empty() {
            let decoded = decode_html_entities(&source[i..next_lt]);
            let trimmed = decoded.trim();
            if !trimmed.is_empty() && trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
                messages.insert(trimmed.to_string());
            }
        }
        i = next_lt;
    }
    messages
}

fn collect_js_ts_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_js_ts_files(&p, out);
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("ts" | "js")
        ) && !p.to_string_lossy().ends_with(".d.ts")
        {
            out.push(p);
        }
    }
}

pub fn check_gui_coverage(
    root: &Path,
    catalogs: &BTreeMap<String, BTreeMap<String, String>>,
    source: &str,
) -> Result<(), String> {
    let mut messages = extract_html_static_messages(source);
    let mut script_sources = vec![source.to_string()];
    let mut ui_files = Vec::new();
    collect_js_ts_files(&root.join("ui/src"), &mut ui_files);
    ui_files.sort();
    for path in ui_files {
        script_sources.push(
            std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?,
        );
    }

    let tr_dq = Regex::new(r#"(?:^|[^A-Za-z0-9_$.])(?:tr|trp)\(\s*"((?:[^"\\]|\\.)+)""#).unwrap();
    let tr_sq = Regex::new(r"(?:^|[^A-Za-z0-9_$.])(?:tr|trp)\(\s*'((?:[^'\\]|\\.)+)'").unwrap();
    let second_dq = Regex::new(
        r#"(?:^|[^A-Za-z0-9_$.])trp\(\s*(?:"(?:[^"\\]|\\.)+"|'(?:[^'\\]|\\.)+')\s*,\s*"((?:[^"\\]|\\.)+)""#,
    )
    .unwrap();
    let second_sq = Regex::new(
        r"(?:^|[^A-Za-z0-9_$.])trp\(\s*(?:\x22(?:[^\x22\\]|\\.)+\x22|'(?:[^'\\]|\\.)+')\s*,\s*'((?:[^'\\]|\\.)+)'",
    )
    .unwrap();

    for script_source in &script_sources {
        for re in [&tr_dq, &tr_sq, &second_dq, &second_sq] {
            for caps in re.captures_iter(script_source) {
                let unescaped: String =
                    serde_json::from_str(&format!("\"{}\"", caps[1].replace('"', "\\\"")))
                        .map_err(|e| format!("invalid JS string literal {:?}: {e}", &caps[1]))?;
                messages.insert(unescaped);
            }
        }
    }
    let english = &catalogs["en"];
    let missing: Vec<&String> = messages
        .iter()
        .filter(|m| !english.contains_key(*m))
        .collect();
    if !missing.is_empty() {
        let preview: Vec<&&String> = missing.iter().take(10).collect();
        return Err(format!("Uncatalogued GUI messages: {preview:?}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rust Console CLI Message Extraction (`O13`)
// ---------------------------------------------------------------------------

pub fn rust_unescape(body: &str) -> Result<String, String> {
    let mut out = String::new();
    let chars: Vec<char> = body.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        let ch = chars[idx];
        if ch != '\\' {
            out.push(ch);
            idx += 1;
            continue;
        }
        idx += 1;
        if idx >= chars.len() {
            return Err(format!("Trailing backslash in Rust string {body:?}"));
        }
        let esc = chars[idx];
        match esc {
            '\\' | '"' | '\'' => {
                out.push(esc);
                idx += 1;
            }
            'n' => {
                out.push('\n');
                idx += 1;
            }
            'r' => {
                out.push('\r');
                idx += 1;
            }
            't' => {
                out.push('\t');
                idx += 1;
            }
            '0' => {
                out.push('\0');
                idx += 1;
            }
            '\n' => {
                idx += 1;
                while idx < chars.len() && matches!(chars[idx], ' ' | '\t' | '\n' | '\r') {
                    idx += 1;
                }
            }
            'x' => {
                if idx + 2 >= chars.len() {
                    return Err("Truncated \\x escape".to_string());
                }
                let hex: String = chars[idx + 1..=idx + 2].iter().collect();
                let val = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("Invalid \\x escape: {hex}"))?;
                out.push(char::from_u32(val).ok_or("Invalid char")?);
                idx += 3;
            }
            'u' => {
                if idx + 1 >= chars.len() || chars[idx + 1] != '{' {
                    return Err(format!("Malformed \\u escape in Rust string {body:?}"));
                }
                let end = (idx + 2..chars.len())
                    .find(|&j| chars[j] == '}')
                    .ok_or_else(|| format!("Unterminated \\u escape in Rust string {body:?}"))?;
                let hex: String = chars[idx + 2..end]
                    .iter()
                    .filter(|&&c| c != '_')
                    .collect();
                let val = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("Invalid \\u escape: {hex}"))?;
                out.push(char::from_u32(val).ok_or("Invalid Unicode scalar")?);
                idx = end + 1;
            }
            other => {
                return Err(format!(
                    "Unsupported escape \\{other} in Rust string {body:?}"
                ))
            }
        }
    }
    Ok(out)
}

pub fn rust_first_literal(source: &str, mut index: usize) -> Result<Option<(String, usize)>, String> {
    let bytes = source.as_bytes();
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    if index >= bytes.len() {
        return Ok(None);
    }
    if bytes[index] == b'r' && index + 1 < bytes.len() && matches!(bytes[index + 1], b'#' | b'"') {
        let mut hashes = 0usize;
        let mut cursor = index + 1;
        while cursor < bytes.len() && bytes[cursor] == b'#' {
            hashes += 1;
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'"' {
            let mut closing = String::with_capacity(1 + hashes);
            closing.push('"');
            for _ in 0..hashes {
                closing.push('#');
            }
            let rel_end = source[cursor + 1..]
                .find(&closing)
                .ok_or("Unterminated raw string in Rust source")?;
            let end = cursor + 1 + rel_end;
            return Ok(Some((
                source[cursor + 1..end].to_string(),
                end + closing.len(),
            )));
        }
    }
    if bytes[index] != b'"' {
        return Ok(None);
    }
    let mut cursor = index + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => cursor += 2,
            b'"' => {
                let text = rust_unescape(&source[index + 1..cursor])?;
                return Ok(Some((text, cursor + 1)));
            }
            _ => {
                let ch = source[cursor..].chars().next().unwrap();
                cursor += ch.len_utf8();
            }
        }
    }
    Err("Unterminated string in Rust source".to_string())
}

pub fn rust_cli_messages_in(source: &str) -> Result<BTreeSet<String>, String> {
    let tests_re = Regex::new(r"\n#\[cfg\(test\)\]\s*\n(?:pub )?mod ").unwrap();
    let prod = tests_re.split(source).next().unwrap_or(source);
    let mut messages = BTreeSet::new();

    let tr_re = Regex::new(r"\bself\.trp?\(").unwrap();
    let cat_re = Regex::new(r"translate(?:_with)?\(\s*CatalogDomain::Cli\s*,\s*[^,]+\s*,").unwrap();
    for re in [&tr_re, &cat_re] {
        for m in re.find_iter(prod) {
            if let Some((text, _)) = rust_first_literal(prod, m.end())? {
                messages.insert(text);
            }
        }
    }

    let help_re = Regex::new(r"fn\s+command_help_text\s*\([^)]*\)\s*->[^{]*\{").unwrap();
    if let Some(m) = help_re.find(prod) {
        let mut depth = 1i32;
        let mut idx = m.end();
        let bytes = prod.as_bytes();
        while idx < bytes.len() && depth > 0 {
            if let Some((text, end)) = rust_first_literal(prod, idx)? {
                if prod[..idx].trim_end().ends_with("=>") && !text.is_empty() {
                    messages.insert(text);
                }
                idx = end;
                continue;
            }
            match bytes[idx] {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            let ch = prod[idx..].chars().next().unwrap();
            idx += ch.len_utf8();
        }
    }
    Ok(messages)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

pub fn rust_cli_paths(root: &Path) -> Result<Vec<PathBuf>, String> {
    let crates_dir = root.join("crates");
    if !crates_dir.is_dir() {
        return Ok(Vec::new());
    }
    let tr_re = Regex::new(r"\bself\.trp?\(").unwrap();
    let cat_re = Regex::new(r"translate(?:_with)?\(\s*CatalogDomain::Cli\s*,\s*[^,]+\s*,").unwrap();
    let mut candidates = Vec::new();
    let mut crate_dirs: Vec<PathBuf> = std::fs::read_dir(&crates_dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    crate_dirs.sort();
    for crate_dir in crate_dirs {
        collect_rs_files(&crate_dir.join("src"), &mut candidates);
    }
    candidates.sort();
    let mut paths = Vec::new();
    for path in candidates {
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if tr_re.is_match(&text) || cat_re.is_match(&text) {
            paths.push(path);
        }
    }
    Ok(paths)
}

pub fn rust_cli_messages(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut messages = BTreeSet::new();
    for path in rust_cli_paths(root)? {
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        messages.extend(rust_cli_messages_in(&text)?);
    }
    Ok(messages)
}

pub fn check_cli_coverage(
    root: &Path,
    catalogs: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<(), String> {
    let mut messages = BTreeSet::new();
    let cpp_paths: Vec<PathBuf> = ["source/linux/LinuxScript.cpp", "source/linux/main.cpp"]
        .into_iter()
        .map(|rel| root.join(rel))
        .filter(|p| p.is_file())
        .collect();
    let rust_paths = rust_cli_paths(root)?;
    if cpp_paths.is_empty() && rust_paths.is_empty() {
        if !root.join("crates").is_dir() {
            // A checkout of the tools and catalogs alone (the round-trip test's
            // isolated clone) has no console to read; nothing to check here.
            return Ok(());
        }
        return Err("No CLI translation call sites found under crates/*/src".to_string());
    }
    let cpp_re =
        Regex::new(r#"\b(?:Tr|TrFmt|TranslateCli|TranslateCliFmt)\(\s*"((?:[^"\\]|\\.)+)""#)
            .unwrap();
    for path in cpp_paths {
        let source = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        for caps in cpp_re.captures_iter(&source) {
            let unescaped: String =
                serde_json::from_str(&format!("\"{}\"", &caps[1])).map_err(|e| e.to_string())?;
            messages.insert(unescaped);
        }
    }
    for message in rust_cli_messages(root)? {
        messages.insert(message);
    }
    let english = &catalogs["en"];
    let missing: Vec<&String> = messages
        .iter()
        .filter(|m| !english.contains_key(*m))
        .collect();
    if !missing.is_empty() {
        let preview: Vec<&&String> = missing.iter().take(10).collect();
        return Err(format!("Uncatalogued CLI messages: {preview:?}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Unified Locales (`locales/*.json`) and Subcommands
// ---------------------------------------------------------------------------

pub fn build_unified_catalogs(
    root: &Path,
) -> Result<BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>, String> {
    let mut domain_catalogs = BTreeMap::new();
    let mut languages: Option<BTreeSet<String>> = None;
    for &(domain, rel_dir) in DOMAINS {
        let loaded = load_catalogs(&root.join(rel_dir))?;
        let current: BTreeSet<String> = loaded.keys().cloned().collect();
        if let Some(ref exp) = languages {
            if &current != exp {
                return Err(format!("Language set mismatch in {domain}: {current:?} != {exp:?}"));
            }
        } else {
            languages = Some(current);
        }
        domain_catalogs.insert(domain.to_string(), loaded);
    }
    let mut unified = BTreeMap::new();
    for language in languages.unwrap_or_default() {
        let mut by_domain = BTreeMap::new();
        for &(domain, _) in DOMAINS {
            by_domain.insert(
                domain.to_string(),
                domain_catalogs[domain][&language].clone(),
            );
        }
        unified.insert(language, by_domain);
    }
    Ok(unified)
}

pub fn format_unified_catalog(
    payload: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<String, String> {
    let mut s = serde_json::to_string_pretty(payload).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}

pub fn run_compile_translations(root: &Path, check: bool) -> Result<(), String> {
    let cli_dir = root.join("source/linux/locales");
    let gui_dir = root.join("source/gui/locales");
    let gui_html_path = root.join("source/gui/web/index.html");
    let cli_out = root.join("source/linux/Translations.inc");

    check_cli_coverage(root, &load_catalogs(&cli_dir)?)?;
    let gui_catalogs = load_catalogs(&gui_dir)?;
    let gui_source = std::fs::read_to_string(&gui_html_path)
        .map_err(|e| format!("failed to read {}: {e}", gui_html_path.display()))?;
    check_gui_coverage(root, &gui_catalogs, &gui_source)?;
    let gui_generated = gui_page(&gui_catalogs, &gui_source)?;

    if check {
        if cli_out.is_file() {
            let generated = generate_c_table(&cli_dir)?;
            let existing = std::fs::read_to_string(&cli_out).map_err(|e| e.to_string())?;
            if existing != generated {
                return Err(format!(
                    "{} is out of date; run sshboss-xtask compile-translations",
                    cli_out.display()
                ));
            }
        }
        if gui_source != gui_generated {
            return Err(format!(
                "{} is out of date; run sshboss-xtask compile-translations",
                gui_html_path.display()
            ));
        }
        return Ok(());
    }

    if cli_out.parent().is_some_and(|p| p.is_dir()) && cli_out.is_file() {
        std::fs::write(&cli_out, generate_c_table(&cli_dir)?).map_err(|e| e.to_string())?;
    }
    std::fs::write(&gui_html_path, gui_generated).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn run_build_unified_locales(root: &Path, check: bool) -> Result<(), String> {
    let out_dir = root.join("locales");
    let unified = build_unified_catalogs(root)?;
    if !check {
        std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    }
    let mut expected_files = BTreeSet::new();
    for (language, payload) in &unified {
        let filename = format!("{language}.json");
        expected_files.insert(filename.clone());
        let target = out_dir.join(&filename);
        let formatted = format_unified_catalog(payload)?;
        if check {
            if !target.is_file() {
                return Err(format!("Missing unified catalog: {}", target.display()));
            }
            let existing = std::fs::read_to_string(&target).map_err(|e| e.to_string())?;
            if existing != formatted {
                return Err(format!(
                    "{} is out of date; run sshboss-xtask build-unified-locales",
                    target.display()
                ));
            }
        } else {
            std::fs::write(&target, formatted).map_err(|e| e.to_string())?;
        }
    }
    if out_dir.is_dir() {
        let actual: BTreeSet<String> = std::fs::read_dir(&out_dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(String::from))
            .collect();
        let unexpected: Vec<&String> = actual.difference(&expected_files).collect();
        if !unexpected.is_empty() {
            return Err(format!("Unexpected unified locale files: {unexpected:?}"));
        }
    }
    if !check {
        let sample = unified.values().next().unwrap();
        println!(
            "Wrote {} unified catalogs ({} cli + {} gui keys each) to {}",
            unified.len(),
            sample["cli"].len(),
            sample["gui"].len(),
            out_dir.display()
        );
    }
    Ok(())
}

fn render_rust_i18n(
    unified: &BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
) -> String {
    let mut lines = vec![
        "//! Generated by sshboss-xtask update-translations from locales/*.json; do not edit."
            .to_string(),
        String::new(),
        "pub struct CatalogEntry {".to_string(),
        "    pub source: &'static str,".to_string(),
        "    pub translation: &'static str,".to_string(),
        "}".to_string(),
        String::new(),
        "pub struct LanguageCatalog {".to_string(),
        "    pub language: &'static str,".to_string(),
        "    pub cli: &'static [CatalogEntry],".to_string(),
        "    pub gui: &'static [CatalogEntry],".to_string(),
        "}".to_string(),
        String::new(),
    ];
    for (lang, doms) in unified {
        let ident = lang.to_ascii_uppercase().replace('-', "_");
        for &(domain, _) in DOMAINS {
            lines.push(format!(
                "static {}_{ident}: &[CatalogEntry] = &[",
                domain.to_ascii_uppercase()
            ));
            for (src, trn) in &doms[domain] {
                lines.push(format!(
                    "    CatalogEntry {{ source: {}, translation: {} }},",
                    serde_json::to_string(src).unwrap(),
                    serde_json::to_string(trn).unwrap()
                ));
            }
            lines.push("];".to_string());
            lines.push(String::new());
        }
    }
    lines.push("pub static CATALOGS: &[LanguageCatalog] = &[".to_string());
    for lang in unified.keys() {
        let ident = lang.to_ascii_uppercase().replace('-', "_");
        lines.push(format!(
            "    LanguageCatalog {{ language: {}, cli: CLI_{ident}, gui: GUI_{ident} }},",
            serde_json::to_string(lang).unwrap()
        ));
    }
    lines.push("];".to_string());
    lines.push(String::new());
    lines.join("\n")
}

fn render_js_locales(
    unified: &BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
) -> String {
    let mut gui_only = BTreeMap::new();
    for (lang, doms) in unified {
        gui_only.insert(lang.clone(), doms["gui"].clone());
    }
    let payload = encode_gui_catalogs_json(&gui_only);
    format!(
        "// Generated by sshboss-xtask update-translations from locales/*.json; do not edit.\n(function (root) {{\n  root.SSHBOSS_GUI_CATALOGS = {payload};\n}})(typeof globalThis !== \"undefined\" ? globalThis : window);\n"
    )
}

pub fn render_all(root: &Path) -> Result<BTreeMap<PathBuf, String>, String> {
    let unified = build_unified_catalogs(root)?;
    check_cli_coverage(root, &load_catalogs(&root.join("source/linux/locales"))?)?;
    let gui_catalogs = load_catalogs(&root.join("source/gui/locales"))?;
    let gui_html_path = root.join("source/gui/web/index.html");
    let gui_source = std::fs::read_to_string(&gui_html_path).map_err(|e| e.to_string())?;
    check_gui_coverage(root, &gui_catalogs, &gui_source)?;

    let mut outputs = BTreeMap::new();
    let out_dir = root.join("locales");
    for (lang, payload) in &unified {
        outputs.insert(
            out_dir.join(format!("{lang}.json")),
            format_unified_catalog(payload)?,
        );
    }

    let c_inc = root.join("source/linux/Translations.inc");
    if c_inc.is_file() {
        outputs.insert(c_inc, generate_c_table(&root.join("source/linux/locales"))?);
    }
    outputs.insert(gui_html_path, gui_page(&gui_catalogs, &gui_source)?);

    let rust_gen = root.join("crates/sshboss-i18n/src/generated.rs");
    if rust_gen.is_file() {
        outputs.insert(rust_gen, render_rust_i18n(&unified));
    }
    let js_rendered = render_js_locales(&unified);
    for cand in [
        root.join("source/gui/web/locales.js"),
        root.join("ui/public/locales.js"),
    ] {
        if cand.is_file() {
            outputs.insert(cand, js_rendered.clone());
        }
    }
    Ok(outputs)
}

pub fn run_update_translations(root: &Path, check: bool) -> Result<(), String> {
    let outputs = render_all(root)?;
    let out_dir = root.join("locales");
    let expected_locales: BTreeSet<PathBuf> = outputs
        .keys()
        .filter(|p| p.parent() == Some(out_dir.as_path()))
        .cloned()
        .collect();

    let mut stale = Vec::new();
    if out_dir.is_dir() {
        let mut actual: Vec<PathBuf> = std::fs::read_dir(&out_dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        actual.sort();
        for existing in actual {
            if !expected_locales.contains(&existing) {
                stale.push(existing);
            }
        }
    }
    for (path, content) in &outputs {
        if !path.is_file() || std::fs::read_to_string(path).ok().as_ref() != Some(content) {
            stale.push(path.clone());
        }
    }
    if check {
        if !stale.is_empty() {
            let names: Vec<String> = stale
                .iter()
                .map(|p| {
                    p.strip_prefix(root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            return Err(format!(
                "Out-of-date localization artifacts: {}; run `cargo run --locked -p sshboss-xtask -- update-translations`",
                names.join(", ")
            ));
        }
        return Ok(());
    }
    for (path, content) in &outputs {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, content).map_err(|e| e.to_string())?;
    }
    for extra in &stale {
        if !outputs.contains_key(extra) && extra.is_file() {
            std::fs::remove_file(extra).map_err(|e| e.to_string())?;
        }
    }
    println!("Updated {} localization artifact(s).", outputs.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// Unit & Parity-Ledger Tests (`translation-tests` in CASE_SOURCES)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    fn extract_cli_switches(text: &str) -> BTreeSet<String> {
        let bytes = text.as_bytes();
        let mut set = BTreeSet::new();
        let mut i = 0;
        while i + 1 < bytes.len() {
            if bytes[i] == b'-' && bytes[i + 1].is_ascii_lowercase() {
                let prev_ok = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'<'
                        || bytes[i - 1] == b'_');
                let mut end = i + 2;
                while end < bytes.len()
                    && (bytes[end].is_ascii_lowercase() || bytes[end].is_ascii_digit())
                {
                    end += 1;
                }
                let next_ok = end == bytes.len() || !bytes[end].is_ascii_alphabetic();
                if prev_ok && next_ok {
                    set.insert(text[i..end].to_string());
                }
                i = end;
            } else {
                i += 1;
            }
        }
        set
    }

    fn extract_cli_pipe_values(text: &str) -> BTreeSet<String> {
        let bytes = text.as_bytes();
        let mut set = BTreeSet::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit() {
                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphabetic();
                let start = i;
                let mut cursor = i;
                let mut pipes = 0usize;
                loop {
                    let seg_start = cursor;
                    while cursor < bytes.len()
                        && (bytes[cursor].is_ascii_lowercase() || bytes[cursor].is_ascii_digit())
                    {
                        cursor += 1;
                    }
                    if cursor == seg_start {
                        break;
                    }
                    if cursor + 1 < bytes.len()
                        && bytes[cursor] == b'|'
                        && (bytes[cursor + 1].is_ascii_lowercase()
                            || bytes[cursor + 1].is_ascii_digit())
                    {
                        pipes += 1;
                        cursor += 1;
                    } else {
                        break;
                    }
                }
                let next_ok = cursor == bytes.len() || !bytes[cursor].is_ascii_alphabetic();
                if prev_ok && next_ok && pipes >= 1 {
                    set.insert(text[start..cursor].to_string());
                }
                i = cursor.max(start + 1);
            } else {
                i += 1;
            }
        }
        set
    }

    #[test]
    fn test_rust_cli_messages_are_read_the_way_rustc_reads_them() {
        let sample = "\
            fn run(&mut self) {
                let _ = self.tr(\"plain \\\"quoted\\\" line\\nnext\");
                let _ = self.trp(\"line \\\n                    continued\", &[(\"n\", \"1\")]);
                let _ = self.tr(r#\"raw \"quoted\" {name}\"#);
                let _ = translate(CatalogDomain::Cli, &loc, \"direct \\u{2014} dash\");
                let _ = translate_with(
                    CatalogDomain::Cli,
                    &self.locale,
                    \"multiline\\nwith args\",
                    &[],
                );
                let _ = translate(CatalogDomain::Gui, &loc, \"gui domain is not cli\");
                let dynamic = \"not a literal at the call site\";
                let _ = self.tr(dynamic);
            }
            fn command_help_text(name: &str) -> Option<&'static str> {
                match name {
                    \"alpha\" | \"a\" => Some(\"alpha\\n  First command.\"),
                    \"beta\" => Some(
                        \"beta <x>\\\n                         \\n  Second command.\",
                    ),
                    _ => None,
                }
            }

            #[cfg(test)]
            mod tests {
                fn fixture(&mut self) {
                    let _ = self.tr(\"test-only fixture key\");
                }
            }
        ";
        let got = rust_cli_messages_in(sample).unwrap();
        let expected = BTreeSet::from([
            "plain \"quoted\" line\nnext".to_string(),
            "line continued".to_string(),
            "raw \"quoted\" {name}".to_string(),
            "direct \u{2014} dash".to_string(),
            "multiline\nwith args".to_string(),
            "alpha\n  First command.".to_string(),
            "beta <x>\n  Second command.".to_string(),
        ]);
        assert_eq!(got, expected);
    }

    #[test]
    fn test_the_rust_console_sources_are_found_and_all_their_messages_catalogued() {
        let root = repo_root();
        let paths: BTreeSet<String> = rust_cli_paths(&root)
            .unwrap()
            .into_iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(paths.contains("crates/sshboss-engine/src/script.rs"));
        assert!(paths.contains("crates/sshboss-engine/src/session_store.rs"));

        let messages = rust_cli_messages(&root).unwrap();
        assert!(messages.len() >= 250);
        assert!(messages.contains("The panel's session is closed by closing its tab."));
        assert!(messages.iter().any(|m| m.starts_with("backup export <file>")));

        let catalogs = load_catalogs(&root.join("source/linux/locales")).unwrap();
        check_cli_coverage(&root, &catalogs).unwrap();
        for (lang, entries) in &catalogs {
            assert!(
                messages.is_subset(&entries.keys().cloned().collect()),
                "{lang} missing CLI messages"
            );
        }

        let mut trimmed = catalogs.clone();
        let probe = "The panel's session is closed by closing its tab.";
        for entries in trimmed.values_mut() {
            entries.remove(probe);
        }
        let err = check_cli_coverage(&root, &trimmed).unwrap_err();
        assert!(err.contains(probe), "{err}");
    }

    #[test]
    fn test_checked_in_table_is_current() {
        let root = repo_root();
        let generated = generate_c_table(&root.join("source/linux/locales")).unwrap();
        assert!(generated.contains("static const EmbeddedCatalog kEmbeddedCatalogs[]"));
        let inc = root.join("source/linux/Translations.inc");
        if inc.is_file() {
            assert_eq!(generated, std::fs::read_to_string(inc).unwrap());
        }
    }

    #[test]
    fn test_gui_is_current_and_all_source_messages_have_catalogs() {
        let root = repo_root();
        run_compile_translations(&root, true).unwrap();
    }

    #[test]
    fn test_non_english_catalogs_are_not_left_in_english() {
        let root = repo_root();
        let cli_technical = BTreeSet::from([
            "Error: {message}",
            "Fatal: {message}",
            "Fingerprint: {fingerprint}",
            "SHA-256: {hash}",
            "{current}/{total} B",
            "{name}  (plugin:{id})",
            "{name} -> {target}",
            "{size} B",
        ]);
        let gui_technical = BTreeSet::from([
            "&", "0%", "1080", "14", "15", "20", "21", "22", "256", "30", "3389", "4096",
            "443", "50", "60", "8080", "990", "/", "/bucket/prefix", "/path", "/remote/path",
            "/var/www", "10.0.0.1:8000", "255.255.255.0", "@", "AES-256-GCM", "AWS S3",
            "Agent", "AppImage", "Auto", "B", "BSD", "Backspace", "Bitwarden", "Bonjour",
            "Ctrl+Alt+Shift+M", "Ctrl+Shift+C", "DSA", "Debian / Ubuntu", "Docker", "ECDSA",
            "Ed25519", "Esc", "F10", "FTP", "FTPES", "FTPS", "Fedora / RHEL", "FUSE",
            "Flatpak", "GB", "GUI", "Git", "Global", "Google Cloud", "HKCU", "HTTP",
            "HTTP CONNECT", "HTTPS", "Host", "ID", "INI", "IPv4", "IPv6", "JSON", "KB",
            "Kbps", "KeePass", "KiB/s", "LAN", "Linux", "Local", "MB", "MD5", "MSYS2",
            "Mbps", "MinIO", "Mosh", "N/A", "NFS", "NTLM", "OK", "OpenSSH", "Pageant",
            "Podman", "Port", "PowerShell", "PuTTY", "RDP", "RSA", "S3", "SCP", "SFTP",
            "SHA-1", "SHA-256", "SHA-512", "SMB", "SOCKS4", "SOCKS5", "SSH", "SSH-1",
            "SSH-2", "SSHBoss", "SSPI", "Shell", "Snap", "Starred", "System", "TB", "TLS",
            "TTY", "Tab", "Terminal", "Tunnels", "UFW", "URL", "UTF-8", "Ubuntu", "VNC",
            "WebDAV", "WebDAVS", "Windows", "WSL", "X11", "X2Go", "XML", "YAML",
            "ZModem", "access.example.com", "admin", "amazonaws.com", "application/octet-stream",
            "audit.json", "backup.sshboss", "bash", "bucket", "chmod", "cloudflare", "cmd.exe",
            "code", "csv", "curl", "davs://", "docker", "ed25519", "example.com",
            "ftp.example.com", "ftps://", "git", "host", "host.example.com",
            "host.example.com:22", "https://", "https://s3.example.com", "id_ed25519",
            "index.html", "journalctl", "json", "known_hosts", "localhost", "localhost:8080",
            "ls -la", "mosh-server", "nano", "openssh", "op", "p11-kit", "pkcs11:", "podman",
            "powershell.exe", "proxy.example.com", "putty", "root", "root@example.com",
            "rsync", "s3.amazonaws.com", "s3://", "scp", "sftp", "sftp://", "sh", "ssh",
            "ssh-add", "ssh-agent", "ssh-keygen", "ssh://", "sshboss", "sshd", "sudo",
            "systemctl", "systemd", "tailscale", "tar", "tmux", "ubuntu", "us-east-1",
            "user", "user@example.com", "user@host", "utf-8", "vim", "webdavs://", "winget",
            "wsl.exe", "x2go", "xdg-open", "xterm-256color", "zsh",
            "{count}", "{current}/{total}", "{host}:{port}", "{name}", "{percent}%", "{value}",
            "\u{00d7}", "\u{2022}", "\u{2026}", "\u{2190}", "\u{2192}", "\u{22ee}",
        ]);
        let cognate_ceilings: BTreeMap<(&str, &str), usize> = BTreeMap::from([
            (("cli", "es"), 6),
            (("cli", "de"), 6),
            (("cli", "fr"), 10),
            (("gui", "es"), 60),
            (("gui", "de"), 90),
            (("gui", "fr"), 120),
        ]);

        for (domain, rel_dir, allow) in [
            ("cli", "source/linux/locales", &cli_technical),
            ("gui", "source/gui/locales", &gui_technical),
        ] {
            let catalogs = load_catalogs(&root.join(rel_dir)).unwrap();
            let english = &catalogs["en"];
            for (lang, data) in &catalogs {
                if lang == "en" {
                    continue;
                }
                let unchanged: Vec<&String> = english
                    .iter()
                    .filter(|(src, en_val)| {
                        data.get(*src) == Some(*en_val)
                            && !allow.contains(src.as_str())
                            && src.chars().any(|c| c.is_ascii_alphabetic())
                    })
                    .map(|(src, _)| src)
                    .collect();
                let long_unchanged: Vec<&&String> = unchanged
                    .iter()
                    .filter(|s| s.len() > 32 || s.split_whitespace().count() >= 4)
                    .collect();
                assert!(
                    long_unchanged.is_empty(),
                    "{domain}/{lang}.json leaves multi-word messages in English: {:?}",
                    &long_unchanged[..long_unchanged.len().min(5)]
                );
                let limit = cognate_ceilings[&(domain, lang.as_str())];
                assert!(
                    unchanged.len() <= limit,
                    "{domain}/{lang}.json has {} identical entries (limit {limit})",
                    unchanged.len()
                );
            }
        }
    }

    #[test]
    fn test_cli_literals_survive_translation() {
        let root = repo_root();
        let catalogs = load_catalogs(&root.join("source/linux/locales")).unwrap();
        let english = &catalogs["en"];
        for (lang, data) in &catalogs {
            if lang == "en" {
                continue;
            }
            for (src, trn) in data {
                if !english.contains_key(src) {
                    continue;
                }
                assert_eq!(
                    extract_cli_switches(src),
                    extract_cli_switches(trn),
                    "{lang}.json altered CLI switches in {src:?}: {trn:?}"
                );
                assert_eq!(
                    extract_cli_pipe_values(src),
                    extract_cli_pipe_values(trn),
                    "{lang}.json translated literal option values in {src:?}: {trn:?}"
                );
            }
        }
    }

    #[test]
    fn test_cli_help_keeps_every_option_and_command() {
        let root = repo_root();
        let catalogs = load_catalogs(&root.join("source/linux/locales")).unwrap();
        let usage = catalogs["en"]
            .keys()
            .find(|k| k.starts_with("SSHBoss Linux CLI\nUsage:"))
            .unwrap()
            .clone();
        let head_re = Regex::new(r"(?m)^  ([a-z0-9, /<>\[\]|._=-]+?)  ").unwrap();
        let expected: Vec<String> = head_re
            .captures_iter(&usage)
            .map(|c| c[1].to_string())
            .collect();
        assert!(expected.len() >= 15);
        for (lang, data) in &catalogs {
            if lang == "en" {
                continue;
            }
            let got: Vec<String> = head_re
                .captures_iter(&data[&usage])
                .map(|c| c[1].to_string())
                .collect();
            assert_eq!(got, expected, "{lang}.json altered CLI usage synopsis");
        }
    }

    #[test]
    fn test_yes_no_prompts_offer_one_yes_letter() {
        let root = repo_root();
        let catalogs = load_catalogs(&root.join("source/linux/locales")).unwrap();
        let prompts: Vec<&String> = catalogs["en"]
            .keys()
            .filter(|k| k.contains("[y/N]"))
            .collect();
        assert!(!prompts.is_empty());
        let yn_re = Regex::new(r"\[([a-z])/N\]").unwrap();
        let expected = BTreeMap::from([("de", "j"), ("es", "s"), ("fr", "o")]);
        for (lang, letter) in expected {
            for prompt in &prompts {
                let text = &catalogs[lang][*prompt];
                let caps = yn_re
                    .captures(text)
                    .unwrap_or_else(|| panic!("{lang}.json lost [x/N] in {text:?}"));
                assert_eq!(&caps[1], letter);
            }
        }
    }

    #[test]
    fn catalog_validation_rejects_mismatch_duplicates_and_untranslated_strings() {
        let write_pair = |en: &str, es: &str| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("en.json"), en).unwrap();
            std::fs::write(dir.path().join("es.json"), es).unwrap();
            dir
        };
        let d1 = write_pair("{\"Hello {name}\": \"Hello {name}\"}", "{\"Hello {name}\": \"Hola {nombre}\"}");
        assert!(load_catalogs(d1.path()).unwrap_err().contains("placeholder"));

        let d2 = write_pair("{\"Hello\": \"Hello\", \"Bye\": \"Bye\"}", "{\"Hello\": \"Hola\"}");
        assert!(load_catalogs(d2.path()).unwrap_err().contains("es.json"));

        let d3 = tempfile::tempdir().unwrap();
        std::fs::write(
            d3.path().join("en.json"),
            "{\"Hello\": \"Hello\", \"Hello\": \"Hello\"}",
        )
        .unwrap();
        assert!(load_catalogs(d3.path()).unwrap_err().contains("Duplicate"));

        let d4 = tempfile::tempdir().unwrap();
        std::fs::write(d4.path().join("en.json"), "{\"Hello\": \"Other\"}").unwrap();
        assert!(load_catalogs(d4.path()).unwrap_err().contains("en.json"));

        let d5 = tempfile::tempdir().unwrap();
        std::fs::write(d5.path().join("en.json"), "{\"Hello\": \"Hello\"}").unwrap();
        let cats = load_catalogs(d5.path()).unwrap();
        assert!(check_gui_coverage(
            d5.path(),
            &cats,
            "<button>Hello</button><button>Missing</button>"
        )
        .unwrap_err()
        .contains("Missing"));
        let updated = gui_page(&cats, "  const GUI_CATALOGS = {};\n").unwrap();
        assert!(updated.contains(r#"const GUI_CATALOGS = {"en": {"Hello": "Hello"}};"#));
    }

    #[test]
    fn unified_locales_match_domain_catalogs_and_round_trip_in_check_mode() {
        let root = repo_root();
        run_build_unified_locales(&root, true).unwrap();
        run_update_translations(&root, true).unwrap();

        let unified = build_unified_catalogs(&root).unwrap();
        assert_eq!(
            unified.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["de", "en", "es", "fr"])
        );
        for (domain, rel_dir) in DOMAINS {
            let legacy = load_catalogs(&root.join(rel_dir)).unwrap();
            for (lang, entries) in &legacy {
                assert_eq!(&unified[lang][*domain], entries);
            }
        }
    }
}

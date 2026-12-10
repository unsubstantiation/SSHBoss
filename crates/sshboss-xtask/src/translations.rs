//! Single-source localization catalog loader and validator (`locales/*.json`),
//! CLI/GUI source coverage scanner, and build-time `GUI_CATALOGS` HTML injector.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::de::{MapAccess, Visitor};
use serde::Deserialize;

pub const BEGIN_GUI: &str = "  /* BEGIN GENERATED GUI CATALOGS */";
pub const END_GUI: &str = "  /* END GENERATED GUI CATALOGS */";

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
                            "Invalid translation: {key}"
                        )));
                    };
                    if key.is_empty()
                        || key.contains('\0')
                        || val_str.is_empty()
                        || val_str.contains('\0')
                    {
                        return Err(serde::de::Error::custom(format!(
                            "Invalid translation: {key}"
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnifiedCatalog {
    cli: UniqueStringMap,
    gui: UniqueStringMap,
}

pub fn placeholders(text: &str) -> Result<Vec<String>, String> {
    let valid_re = Regex::new(r"\{[a-z]+\}").unwrap();
    let stripped = valid_re.replace_all(text, "");
    if stripped.contains('{') || stripped.contains('}') {
        return Err(format!("Invalid placeholder: {text}"));
    }
    let mut names: Vec<String> = valid_re
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .collect();
    names.sort();
    Ok(names)
}

fn validate_domain_map(
    domain: &str,
    by_lang: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<(), String> {
    for data in by_lang.values() {
        for (source, translated) in data {
            let src_ph = placeholders(source)?;
            let dst_ph = placeholders(translated)?;
            if src_ph != dst_ph {
                return Err(format!("Placeholder mismatch in {domain}: {source}"));
            }
        }
    }
    let Some(english) = by_lang.get("en") else {
        return Err("en.json must contain identity translations".to_string());
    };
    if english.is_empty() || english.iter().any(|(k, v)| k != v) {
        return Err(format!(
            "en.json ({domain}) must contain identity translations"
        ));
    }
    let expected: BTreeSet<&String> = english.keys().collect();
    for (language, data) in by_lang {
        let keys: BTreeSet<&String> = data.keys().collect();
        if keys != expected {
            return Err(format!(
                "Message set differs from English in {domain}: {language}"
            ));
        }
    }
    Ok(())
}

/// Load and validate unified catalogs (`locales/{de,en,es,fr}.json`).
/// Returns `language -> domain ("cli" | "gui") -> source -> translation`.
pub fn load_unified_catalogs(
    directory: &Path,
) -> Result<BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>, String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|e| format!("failed to read {}: {e}", directory.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();

    let lang_re = Regex::new(r"^[a-z]{2,3}(?:_[A-Z]{2})?$").unwrap();
    let mut cli_by_lang = BTreeMap::new();
    let mut gui_by_lang = BTreeMap::new();

    for path in paths {
        let language = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        if !lang_re.is_match(&language) {
            return Err(format!("Invalid locale name: {language}"));
        }
        let raw = crate::read_text_lf(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let parsed: RawUnifiedCatalog =
            serde_json::from_str(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        cli_by_lang.insert(language.clone(), parsed.cli.0);
        gui_by_lang.insert(language, parsed.gui.0);
    }

    validate_domain_map("cli", &cli_by_lang)?;
    validate_domain_map("gui", &gui_by_lang)?;

    let mut unified = BTreeMap::new();
    for (lang, cli_map) in cli_by_lang {
        let gui_map = gui_by_lang.remove(&lang).unwrap_or_default();
        unified.insert(
            lang,
            BTreeMap::from([("cli".to_string(), cli_map), ("gui".to_string(), gui_map)]),
        );
    }
    Ok(unified)
}

pub fn domain_catalogs(
    unified: &BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
    domain: &str,
) -> BTreeMap<String, BTreeMap<String, String>> {
    unified
        .iter()
        .map(|(lang, doms)| (lang.clone(), doms.get(domain).cloned().unwrap_or_default()))
        .collect()
}

pub fn load_gui_catalogs(root: &Path) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let unified = load_unified_catalogs(&root.join("locales"))?;
    Ok(domain_catalogs(&unified, "gui"))
}

pub fn load_cli_catalogs(root: &Path) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let unified = load_unified_catalogs(&root.join("locales"))?;
    Ok(domain_catalogs(&unified, "cli"))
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
    if source.matches(BEGIN_GUI).count() != 1 || source.matches(END_GUI).count() != 1 {
        return Err("GUI catalog markers are missing or duplicated".to_string());
    }
    let (before, rest) = source.split_once(BEGIN_GUI).unwrap();
    let (_, after) = rest.split_once(END_GUI).unwrap();
    Ok(format!(
        "{before}{BEGIN_GUI}\n  const GUI_CATALOGS = {data};\n{END_GUI}{after}"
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

/// Extract static translatable GUI strings from HTML.
pub fn extract_html_static_messages(source: &str) -> BTreeSet<String> {
    let mut messages = BTreeSet::new();
    let mut excluded_stack: Vec<String> = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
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

        let first_ch_len = source[i..].chars().next().unwrap().len_utf8();
        let next_lt = source[i + first_ch_len..]
            .find('<')
            .map(|rel| i + first_ch_len + rel)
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

fn unescape_js_literal(quoted: &str) -> Result<String, String> {
    let inner = &quoted[1..quoted.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let chars: Vec<char> = inner.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx] != '\\' {
            out.push(chars[idx]);
            idx += 1;
            continue;
        }
        idx += 1;
        if idx >= chars.len() {
            return Err(format!("Trailing backslash in JS literal {quoted}"));
        }
        match chars[idx] {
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
            '\\' | '"' | '\'' | '/' => {
                out.push(chars[idx]);
                idx += 1;
            }
            'u' => {
                if idx + 1 < chars.len() && chars[idx + 1] == '{' {
                    let end = (idx + 2..chars.len())
                        .find(|&j| chars[j] == '}')
                        .ok_or("Unterminated JS \\u{...} escape")?;
                    let hex: String = chars[idx + 2..end].iter().collect();
                    let cp = u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?;
                    out.push(char::from_u32(cp).ok_or("Invalid JS unicode scalar")?);
                    idx = end + 1;
                } else if idx + 4 < chars.len() {
                    let hex: String = chars[idx + 1..=idx + 4].iter().collect();
                    let cp = u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?;
                    out.push(char::from_u32(cp).ok_or("Invalid JS \\uXXXX")?);
                    idx += 5;
                } else {
                    return Err("Truncated JS \\u escape".to_string());
                }
            }
            'x' if idx + 2 < chars.len() => {
                let hex: String = chars[idx + 1..=idx + 2].iter().collect();
                let cp = u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?;
                out.push(char::from_u32(cp).ok_or("Invalid JS \\xXX")?);
                idx += 3;
            }
            other => {
                out.push(other);
                idx += 1;
            }
        }
    }
    Ok(out)
}

pub fn check_gui_coverage_with_scripts(
    catalogs: &BTreeMap<String, BTreeMap<String, String>>,
    source: &str,
    scripts: &[String],
) -> Result<(), String> {
    let english = &catalogs["en"];
    let mut missing: BTreeSet<String> = extract_html_static_messages(source)
        .into_iter()
        .filter(|m| !english.contains_key(m))
        .collect();

    let stripped = if let (Some((before, _)), Some((_, after))) =
        (source.split_once(BEGIN_GUI), source.split_once(END_GUI))
    {
        format!("{before}{after}\n{}", scripts.join("\n"))
    } else {
        format!("{source}\n{}", scripts.join("\n"))
    };

    let t_re = Regex::new(r#"\bt\(\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#).unwrap();
    let tn_re = Regex::new(
        r#"\btn\(\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'),\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#,
    )
    .unwrap();

    for caps in t_re.captures_iter(&stripped) {
        let key = unescape_js_literal(&caps[1])?;
        if !english.contains_key(&key) {
            missing.insert(key);
        }
    }
    for caps in tn_re.captures_iter(&stripped) {
        for idx in [1, 2] {
            let key = unescape_js_literal(&caps[idx])?;
            if !english.contains_key(&key) {
                missing.insert(key);
            }
        }
    }
    if !missing.is_empty() {
        return Err(format!("Uncatalogued GUI messages: {missing:?}"));
    }
    Ok(())
}

pub fn check_gui_coverage(
    root: &Path,
    catalogs: &BTreeMap<String, BTreeMap<String, String>>,
    source: &str,
) -> Result<(), String> {
    let scripts: Vec<String> = crate::shared_frontend::collect_ui_ts_sources(root)?
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    check_gui_coverage_with_scripts(catalogs, source, &scripts)
}

// ---------------------------------------------------------------------------
// Rust Console CLI Message Extraction (`O13`)
// ---------------------------------------------------------------------------

pub fn rust_unescape(body: &str) -> Result<String, String> {
    let mut out = String::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] != '\\' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        if i + 1 >= chars.len() {
            return Err(format!("Trailing backslash in Rust string {body:?}"));
        }
        let mark = chars[i + 1];
        match mark {
            'n' => {
                out.push('\n');
                i += 2;
            }
            'r' => {
                out.push('\r');
                i += 2;
            }
            't' => {
                out.push('\t');
                i += 2;
            }
            '\\' | '"' | '\'' => {
                out.push(mark);
                i += 2;
            }
            '0' => {
                out.push('\0');
                i += 2;
            }
            'x' => {
                if i + 3 >= chars.len() {
                    return Err("Truncated \\x escape".to_string());
                }
                let hex: String = chars[i + 2..i + 4].iter().collect();
                let cp = u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?;
                out.push(char::from_u32(cp).ok_or("Invalid \\x char")?);
                i += 4;
            }
            'u' => {
                let end = (i + 3..chars.len())
                    .find(|&j| chars[j] == '}')
                    .ok_or("Unterminated \\u escape")?;
                let hex: String = chars[i + 3..end].iter().filter(|&&c| c != '_').collect();
                let cp = u32::from_str_radix(&hex, 16).map_err(|e| e.to_string())?;
                out.push(char::from_u32(cp).ok_or("Invalid \\u scalar")?);
                i = end + 1;
            }
            '\n' => {
                i += 2;
                while i < chars.len() && matches!(chars[i], ' ' | '\t' | '\r' | '\n') {
                    i += 1;
                }
            }
            other => return Err(format!("Unknown escape in a Rust literal: \\{other}")),
        }
    }
    Ok(out)
}

pub fn rust_first_literal(arguments: &str) -> Result<String, String> {
    let lit_re = Regex::new(r#""(?:[^"\\]|\\.)*""#).unwrap();
    let mut joined = String::new();
    for m in lit_re.find_iter(arguments) {
        let s = m.as_str();
        joined.push_str(&rust_unescape(&s[1..s.len() - 1])?);
    }
    Ok(joined)
}

pub fn rust_cli_messages_in(source: &str) -> Result<BTreeSet<String>, String> {
    let tests_re = Regex::new(r"\n#\[cfg\(test\)\]\s*\n(?:pub )?mod ").unwrap();
    let prod = tests_re.split(source).next().unwrap_or(source);
    let mut messages = BTreeSet::new();

    let tr_args_re = Regex::new(r#"(?s)\bself\.trp?\(\s*((?:"(?:[^"\\]|\\.)*"\s*)+)"#).unwrap();
    let translate_re = Regex::new(
        r#"(?s)\btranslate(?:_with)?\(\s*CatalogDomain::Cli\s*,\s*[^,]+,\s*((?:"(?:[^"\\]|\\.)*"\s*)+)"#,
    )
    .unwrap();
    let help_table_re =
        Regex::new(r"(?s)const SCRIPT_COMMAND_HELPS: &\[\(&str, &str\)\] = &\[(.*?)\n\];")
            .unwrap();
    let help_entry_re =
        Regex::new(r#"(?s)\(\s*"(?:[^"\\]|\\.)*"\s*,\s*((?:"(?:[^"\\]|\\.)*"\s*)+),?\s*\)"#)
            .unwrap();

    for re in [&tr_args_re, &translate_re] {
        for caps in re.captures_iter(prod) {
            messages.insert(rust_first_literal(&caps[1])?);
        }
    }
    if let Some(table) = help_table_re.captures(prod) {
        for caps in help_entry_re.captures_iter(&table[1]) {
            messages.insert(rust_first_literal(&caps[1])?);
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
    let use_re = Regex::new(r"CatalogDomain::Cli|\bfn trp?(?:<[^>]*>)?\(").unwrap();
    let mut crate_dirs: Vec<PathBuf> = std::fs::read_dir(&crates_dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    crate_dirs.sort();
    let mut candidates = Vec::new();
    for crate_dir in crate_dirs {
        let name = crate_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "sshboss-i18n" || name == "sshboss-xtask" {
            continue;
        }
        collect_rs_files(&crate_dir.join("src"), &mut candidates);
    }
    candidates.sort();
    let mut paths = Vec::new();
    for path in candidates {
        let text = crate::read_text_lf(&path).map_err(|e| e.to_string())?;
        if use_re.is_match(&text) {
            paths.push(path);
        }
    }
    Ok(paths)
}

pub fn rust_cli_messages(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut messages = BTreeSet::new();
    for path in rust_cli_paths(root)? {
        let text = crate::read_text_lf(&path).map_err(|e| e.to_string())?;
        messages.extend(rust_cli_messages_in(&text)?);
    }
    Ok(messages)
}

pub fn check_cli_coverage(
    root: &Path,
    catalogs: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<(), String> {
    let rust_paths = rust_cli_paths(root)?;
    if rust_paths.is_empty() {
        if !root.join("crates").is_dir() {
            return Ok(());
        }
        return Err("No CLI sources to check: no Rust catalog user found".to_string());
    }
    let messages = rust_cli_messages(root)?;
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
// Single-Source `locales/*.json` Canonicalization & Coverage Check
// ---------------------------------------------------------------------------

pub fn format_unified_catalog(
    payload: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<String, String> {
    let mut s = serde_json::to_string_pretty(payload).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}

pub fn run_update_translations(root: &Path, check: bool) -> Result<(), String> {
    let locales_dir = root.join("locales");
    let unified = load_unified_catalogs(&locales_dir)?;
    let cli_catalogs = domain_catalogs(&unified, "cli");
    let gui_catalogs = domain_catalogs(&unified, "gui");

    check_cli_coverage(root, &cli_catalogs)?;
    let gui_html_path = root.join("ui/web/index.html");
    let gui_source = crate::read_text_lf(&gui_html_path)
        .map_err(|e| format!("failed to read {}: {e}", gui_html_path.display()))?;
    check_gui_coverage(root, &gui_catalogs, &gui_source)?;

    let mut stale = Vec::new();
    for (lang, payload) in &unified {
        let path = locales_dir.join(format!("{lang}.json"));
        let formatted = format_unified_catalog(payload)?;
        if crate::read_text_lf(&path).ok().as_ref() != Some(&formatted) {
            if check {
                stale.push(path);
            } else {
                std::fs::write(&path, formatted).map_err(|e| e.to_string())?;
            }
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
                "Out-of-date localization files: {}; run `cargo run --locked -p sshboss-xtask -- update-translations`",
                names.join(", ")
            ));
        }
        return Ok(());
    }
    println!(
        "Validated and formatted {} unified locale catalog(s).",
        unified.len()
    );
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
        let source = concat!(
            "const SCRIPT_COMMAND_HELPS: &[(&str, &str)] = &[\n",
            "    (\"cp\", \"cp <source> [ <source>... ] <target>\\n  Copies files.\"),\n",
            "    (\"edit\", \"edit <file>\\n  Downloads the file.\"\n",
            "             \" Saving needs an acknowledgement.\"),\n",
            "];\n",
            "fn f(&self) {\n",
            "    self.tr(\"Plain\");\n",
            "    self.trp(\"Joined \" \"with \" \"{x}\", &[(\"x\", \"1\")]);\n",
            "    let m = translate(CatalogDomain::Cli, &locale, \"Esc\\\"aped\\nline\");\n",
            "    let w = translate_with(CatalogDomain::Cli, &locale, \"Third\", &values);\n",
            "}\n",
            "#[cfg(test)]\n",
            "mod console_sink_tests { fn g(&self) { self.tr(\"Only a probe\"); } }\n",
        );
        let got = rust_cli_messages_in(source).unwrap();
        let expected = BTreeSet::from([
            "Plain".to_string(),
            "Joined with {x}".to_string(),
            "Esc\"aped\nline".to_string(),
            "Third".to_string(),
            "cp <source> [ <source>... ] <target>\n  Copies files.".to_string(),
            "edit <file>\n  Downloads the file. Saving needs an acknowledgement.".to_string(),
        ]);
        assert_eq!(got, expected);
    }

    #[test]
    fn test_the_rust_console_sources_are_found_and_all_their_messages_catalogued() {
        let root = repo_root();
        let paths: Vec<String> = rust_cli_paths(&root)
            .unwrap()
            .into_iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(paths.iter().any(|p| p == "crates/sshboss-engine/src/script.rs"));
        assert!(paths
            .iter()
            .any(|p| p == "crates/sshboss-engine/src/url_and_raw.rs"));
        assert!(!paths.iter().any(|p| p == "crates/sshboss-i18n/src/lib.rs"));

        let messages = rust_cli_messages(&root).unwrap();
        assert!(messages.len() > 100);
        assert!(messages.contains("The value of 'transfer' must be binary, ascii or automatic."));
        assert!(messages.contains(concat!(
            "edit <file>\n",
            "  Downloads the file, opens it in the configured editor and\n",
            "  uploads it back when it changed. Saving an existing file over\n",
            "  SFTP needs 'option sftpriskypublish on' and over FTP 'option\n",
            "  ftpriskypublish on', as a 'put' does."
        )));
        let catalogs = load_cli_catalogs(&root).unwrap();
        for locale in ["es", "de", "fr"] {
            for message in &messages {
                assert!(
                    catalogs[locale].contains_key(message),
                    "{locale} carries every console key ({message:?})"
                );
            }
        }
    }

    #[test]
    fn test_gui_is_current_and_all_source_messages_have_catalogs() {
        let root = repo_root();
        assert!(!root.join("source/gui").exists());
        assert!(!root.join("source/linux/locales").exists());

        let catalogs = load_gui_catalogs(&root).unwrap();
        let page = crate::read_text_lf(root.join("ui/web/index.html")).unwrap();
        assert!(
            page.contains("const GUI_CATALOGS = {};"),
            "ui/web/index.html must keep an empty GUI_CATALOGS placeholder in source control"
        );

        let scripts: Vec<String> = crate::shared_frontend::collect_ui_ts_sources(&root)
            .unwrap()
            .into_iter()
            .map(|(_, text)| text)
            .collect();
        check_gui_coverage_with_scripts(&catalogs, &page, &scripts).unwrap();

        let mut extra = scripts.clone();
        extra.push("t('Uncatalogued extracted message')".to_string());
        assert!(check_gui_coverage_with_scripts(&catalogs, &page, &extra).is_err());

        check_cli_coverage(&root, &load_cli_catalogs(&root).unwrap()).unwrap();
        assert!(check_gui_coverage_with_scripts(
            &catalogs,
            &page.replace("Site Manager", "Uncatalogued UI label"),
            &scripts
        )
        .is_err());
        assert!(check_gui_coverage_with_scripts(
            &catalogs,
            &page.replacen("tn(", "tn(\"new singular\", \"new plural\", 2); tn(", 1),
            &scripts
        )
        .is_err());

        // Also check XSS-safe escaping of </script>, <, >, &, and U+2028.
        let mut xss_cat = BTreeMap::new();
        xss_cat.insert(
            "en".to_string(),
            BTreeMap::from([(
                "attack".to_string(),
                "</script><img src=x onerror=alert(1)>&\u{2028}".to_string(),
            )]),
        );
        let xss_page = gui_page(&xss_cat, &page).unwrap();
        let data = xss_page
            .split_once("const GUI_CATALOGS = ")
            .unwrap()
            .1
            .split_once(";\n")
            .unwrap()
            .0;
        assert!(!data.contains('<'));
        assert!(!data.contains('&'));
        let round_trip: BTreeMap<String, BTreeMap<String, String>> =
            serde_json::from_str(data).unwrap();
        assert_eq!(round_trip, xss_cat);
    }

    #[test]
    fn test_non_english_catalogs_are_not_left_in_english() {
        let root = repo_root();
        let allow = BTreeSet::from([
            "*.local, 192.168.*",
            "/etc/ssl/certs/ca.crt",
            "/tmp/sshboss-backup.json",
            "nc %host %port",
            "xfce4-session",
            "proxy.example.test",
            "sha256/...",
            "us-east-1",
            "session-actions.xml",
            "STANDARD_IA",
            "ONEZONE_IA",
            "INTELLIGENT_TIERING",
            "GLACIER_IR",
            "DEEP_ARCHIVE",
            "REDUCED_REDUNDANCY",
            "public-read",
            "authenticated-read",
            "bucket-owner-read",
            "bucket-owner-full-control",
            "SSE-S3 (AES256)",
            "SSE-KMS (aws:kms)",
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "SPICE (remote-viewer :5900)",
            "SPICE — remote-viewer :5900",
            "VNC (TigerVNC :5900)",
            "VNC — TigerVNC :5900",
            "X11 — waypipe / ssh -X",
            "X2Go / NX (SSH)",
            "RDP — xrdp :3389 (xfreerdp / mstsc)",
            "SSHBoss",
            "SFTP",
            "SCP",
            "FTP",
            "FTPS",
            "WebDAV",
            "Amazon S3",
            "F1",
            "F2",
            "F3",
            "F4",
            "F5",
            "F6",
            "F7",
            "F8",
            "F9",
            "F10",
            "Ctrl+A",
            "Ctrl+L",
            "Ctrl+N",
            "Ctrl+R",
            "KiB",
            "ASCII",
            "Binary",
            "0",
            "sshboss>",
            "path/to/key",
            "Servers/web1",
            "English",
            "Español",
            "{mode} {path}",
            "SSHBoss Commander",
            "{label} · {target}",
            "{local} ⇄ {remote}",
            "SSH",
            "TLS",
            "URL",
            "UID",
            "GID",
            "ACL",
            "MD5",
            "SHA-1",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "ETag",
            "SOCKS4",
            "SOCKS5",
            "HTTP",
            "HTTPS",
            "UTF-8",
        ]);
        let short_token_re = Regex::new(r"^[A-Z0-9+/._:-]+$").unwrap();
        let ph_re = Regex::new(r"\{[a-z]+\}").unwrap();
        let punct_re = Regex::new(r"[^A-Za-z]+").unwrap();
        let alpha_re = Regex::new(r"^[A-Za-z]+$").unwrap();

        let unified = load_unified_catalogs(&root.join("locales")).unwrap();
        let mut leftover = Vec::new();
        for domain in ["cli", "gui"] {
            let catalogs = domain_catalogs(&unified, domain);
            for (locale, catalog) in &catalogs {
                if locale == "en" {
                    continue;
                }
                for (key, value) in catalog {
                    if value != key || allow.contains(key.as_str()) {
                        continue;
                    }
                    if short_token_re.is_match(key) && key.chars().count() <= 8 {
                        continue;
                    }
                    let s1 = ph_re.replace_all(key, "");
                    let stripped = punct_re.replace_all(&s1, "");
                    if stripped.is_empty() {
                        continue;
                    }
                    if alpha_re.is_match(&stripped)
                        && stripped.chars().next().unwrap().is_ascii_uppercase()
                    {
                        continue;
                    }
                    leftover.push(format!("{locale}:{key}"));
                }
            }
        }
        assert!(
            leftover.is_empty(),
            "{:?}",
            &leftover[..leftover.len().min(20)]
        );

        let cap_word_re = Regex::new(r"^[A-Z][a-z]+$").unwrap();
        let gui_catalogs = domain_catalogs(&unified, "gui");
        let reviewed: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::from([
            (
                "de",
                BTreeSet::from([
                    "Desktop", "Editor", "English", "Hotspot", "Live", "Name", "Offline",
                    "Orange", "Pause", "Proxy", "Start", "Status", "Tabs", "Telnet", "Terminal",
                    "Text",
                ]),
            ),
            (
                "es",
                BTreeSet::from([
                    "Editor", "English", "Error", "Local", "Proxy", "Telnet", "Terminal",
                ]),
            ),
            (
                "fr",
                BTreeSet::from([
                    "Action",
                    "Destination",
                    "English",
                    "Local",
                    "Mode",
                    "Options",
                    "Orange",
                    "Pause",
                    "Permissions",
                    "Sessions",
                    "Source",
                    "Telnet",
                    "Terminal",
                    "Type",
                ]),
            ),
        ]);
        for (locale, allowed) in reviewed {
            let identical: BTreeSet<&str> = gui_catalogs[locale]
                .iter()
                .filter(|(k, v)| k == v && cap_word_re.is_match(k))
                .map(|(k, _)| k.as_str())
                .collect();
            let diff: Vec<&&str> = identical.difference(&allowed).collect();
            assert!(
                diff.is_empty(),
                "{locale} unreviewed identical labels: {diff:?}"
            );
        }
        for locale in ["de", "fr"] {
            for label in ["Sparkline", "Swap"] {
                assert_ne!(gui_catalogs[locale][label], label);
            }
        }

        let service_src = crate::shared_frontend::collect_service_sources(&root).unwrap();
        let start = service_src.find("fn sync_reason_for_page").unwrap();
        let block = &service_src[start..start + service_src[start..].find("\n}\n").unwrap()];
        let pair_re = Regex::new(r#""([^"]+)"\s*=>\s*(?:\{\s*)?"([^"]+)""#).unwrap();
        let pairs: Vec<(String, String)> = pair_re
            .captures_iter(block)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        assert!(pairs.len() > 15);
        for (planner_reason, page_phrase) in pairs {
            assert_ne!(planner_reason, page_phrase);
            for (locale, cat) in &gui_catalogs {
                assert!(
                    cat.contains_key(&page_phrase),
                    "{locale} missing sync_reason_for_page phrase {page_phrase:?}"
                );
            }
        }
    }

    #[test]
    fn test_cli_literals_survive_translation() {
        let root = repo_root();
        let protocol_re =
            Regex::new(r"\b(?:SSHBOSS-RESULT|SizeBytes|ModifiedEpoch|AccessedEpoch)\b").unwrap();
        let quoted_re = Regex::new(r"'([^'\n]+)'").unwrap();
        let angle_re = Regex::new(r"<[^>]*>").unwrap();
        let commands = BTreeSet::from([
            "option",
            "savepreset",
            "rmspreset",
            "help",
            "lock",
            "etag",
            "open",
            "savesession",
            "sessions",
            "both",
            "local",
            "remote",
            "time",
            "size",
            "checksum",
            "none",
            "either",
            "!",
            "ln",
        ]);

        let mut problems = Vec::new();
        for (locale, catalog) in load_cli_catalogs(&root).unwrap() {
            if locale == "en" {
                continue;
            }
            for (key, value) in &catalog {
                let mut wanted = extract_cli_switches(key);
                wanted.extend(extract_cli_pipe_values(key));
                wanted.extend(protocol_re.find_iter(key).map(|m| m.as_str().to_string()));
                let mut missing: Vec<String> = wanted
                    .into_iter()
                    .filter(|tok| !value.contains(tok.as_str()))
                    .collect();

                for caps in quoted_re.captures_iter(key) {
                    let literal = &caps[1];
                    let first_word = literal.split_whitespace().next().unwrap_or("");
                    if !literal.starts_with('-') && !commands.contains(first_word) {
                        continue;
                    }
                    let mut pat = String::from("'");
                    let mut last = 0usize;
                    for m in angle_re.find_iter(literal) {
                        pat.push_str(&regex::escape(&literal[last..m.start()]));
                        pat.push_str("<[^>]+>");
                        last = m.end();
                    }
                    pat.push_str(&regex::escape(&literal[last..]));
                    pat.push('\'');
                    let lit_re = Regex::new(&pat).unwrap();
                    if !lit_re.is_match(value) {
                        missing.push(format!("'{literal}'"));
                    }
                }
                if !missing.is_empty() {
                    let head: String = key.chars().take(60).collect();
                    problems.push(format!("{locale}:{head}:{missing:?}"));
                }
            }
        }
        assert!(
            problems.is_empty(),
            "{:?}",
            &problems[..problems.len().min(10)]
        );
    }

    #[test]
    fn test_cli_help_keeps_every_option_and_command() {
        let root = repo_root();
        let line_re = Regex::new(r"^  [-a-z]").unwrap();
        let head_re = Regex::new(r"^[-a-z/]+").unwrap();
        let entries = |text: &str| -> Vec<String> {
            text.split('\n')
                .filter(|line| line_re.is_match(line))
                .map(|line| head_re.find(&line[2..]).unwrap().as_str().to_string())
                .collect()
        };
        let catalogs = load_cli_catalogs(&root).unwrap();
        let key = catalogs["en"]
            .keys()
            .find(|k| k.starts_with("SSHBoss {version} - "))
            .unwrap()
            .clone();
        let exp = entries(&key);
        assert!(exp.iter().any(|e| e == "-shell"));
        for (locale, catalog) in &catalogs {
            assert_eq!(entries(&catalog[&key]), exp, "{locale} help entries drifted");
        }
    }

    #[test]
    fn test_yes_no_prompts_offer_one_yes_letter() {
        let root = repo_root();
        let yn_re = Regex::new(r"^ \[(.)/(.)\]: $").unwrap();
        for (locale, catalog) in load_cli_catalogs(&root).unwrap() {
            let upper = yn_re
                .captures(&catalog[" [Y/n]: "])
                .unwrap_or_else(|| panic!("{locale} malformed [Y/n]"));
            let lower = yn_re
                .captures(&catalog[" [y/N]: "])
                .unwrap_or_else(|| panic!("{locale} malformed [y/N]"));
            assert_eq!(upper[1].to_lowercase(), lower[1].to_lowercase());
            assert_eq!(upper[2].to_lowercase(), lower[2].to_lowercase());
            assert_ne!(upper[1].to_lowercase(), upper[2].to_lowercase());
        }
    }

    #[test]
    fn catalog_validation_rejects_mismatch_duplicates_and_untranslated_strings() {
        let write_pair = |en_gui: &str, es_gui: &str| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("en.json"),
                format!("{{\"cli\": {{\"ok\": \"ok\"}}, \"gui\": {en_gui}}}"),
            )
            .unwrap();
            std::fs::write(
                dir.path().join("es.json"),
                format!("{{\"cli\": {{\"ok\": \"vale\"}}, \"gui\": {es_gui}}}"),
            )
            .unwrap();
            dir
        };
        let d1 = write_pair(
            "{\"Hello {name}\": \"Hello {name}\"}",
            "{\"Hello {name}\": \"Hola {nombre}\"}",
        );
        assert!(load_unified_catalogs(d1.path())
            .unwrap_err()
            .contains("Placeholder"));

        let d2 = write_pair(
            "{\"Hello\": \"Hello\", \"Bye\": \"Bye\"}",
            "{\"Hello\": \"Hola\"}",
        );
        assert!(load_unified_catalogs(d2.path()).unwrap_err().contains("es"));

        let d3 = tempfile::tempdir().unwrap();
        std::fs::write(
            d3.path().join("en.json"),
            "{\"cli\": {\"ok\": \"ok\"}, \"gui\": {\"Hello\": \"Hello\", \"Hello\": \"Hello\"}}",
        )
        .unwrap();
        assert!(load_unified_catalogs(d3.path())
            .unwrap_err()
            .contains("Duplicate"));

        let d4 = tempfile::tempdir().unwrap();
        std::fs::write(
            d4.path().join("en.json"),
            "{\"cli\": {\"ok\": \"ok\"}, \"gui\": {\"Hello\": \"Other\"}}",
        )
        .unwrap();
        assert!(load_unified_catalogs(d4.path())
            .unwrap_err()
            .contains("en.json"));
    }

    #[test]
    fn unified_locales_round_trip_in_check_mode() {
        let root = repo_root();
        run_update_translations(&root, true).unwrap();
        let unified = load_unified_catalogs(&root.join("locales")).unwrap();
        assert_eq!(
            unified.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["de", "en", "es", "fr"])
        );
    }
}

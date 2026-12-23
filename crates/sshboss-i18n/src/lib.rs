//! Unified localization lookup, single-pass placeholder interpolation, catalog
//! parity walker, and localized CLI confirmation helpers (`locales/{de,en,es,fr}.json`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogDomain {
    Cli,
    Gui,
}

#[derive(Debug, Deserialize)]
struct UnifiedCatalogFile {
    cli: BTreeMap<String, String>,
    gui: BTreeMap<String, String>,
}

static CATALOGS: OnceLock<BTreeMap<&'static str, UnifiedCatalogFile>> = OnceLock::new();

fn catalogs() -> &'static BTreeMap<&'static str, UnifiedCatalogFile> {
    CATALOGS.get_or_init(|| {
        let mut map = BTreeMap::new();
        for (code, raw) in [
            ("de", include_str!("../../../locales/de.json")),
            ("en", include_str!("../../../locales/en.json")),
            ("es", include_str!("../../../locales/es.json")),
            ("fr", include_str!("../../../locales/fr.json")),
        ] {
            let parsed: UnifiedCatalogFile =
                serde_json::from_str(raw).expect("embedded unified locale JSON must be valid");
            map.insert(code, parsed);
        }
        map
    })
}

fn domain_table(
    bundle: &UnifiedCatalogFile,
    domain: CatalogDomain,
) -> &BTreeMap<String, String> {
    match domain {
        CatalogDomain::Cli => &bundle.cli,
        CatalogDomain::Gui => &bundle.gui,
    }
}

/// Normalizes BCP-47 or POSIX locale strings (`"es-MX"`, `"fr_CA.UTF-8"`) to
/// a shipped catalog code, falling back to `"en"`.
pub fn normalize_locale(raw: &str) -> &'static str {
    let trimmed = raw
        .split(['.', '@'])
        .next()
        .unwrap_or("")
        .trim()
        .replace('-', "_");
    if trimmed.is_empty() {
        return "en";
    }
    let map = catalogs();
    for &code in map.keys() {
        if code.eq_ignore_ascii_case(&trimmed) {
            return code;
        }
    }
    let base = trimmed.split('_').next().unwrap_or("").to_ascii_lowercase();
    for &code in map.keys() {
        if code == base {
            return code;
        }
    }
    "en"
}

/// Looks up `message` in `domain` for `locale`, returning the English source
/// string verbatim when untranslated or unknown.
pub fn translate<'a>(domain: CatalogDomain, locale: &str, message: &'a str) -> &'a str {
    let normalized = normalize_locale(locale);
    let Some(bundle) = catalogs().get(normalized) else {
        return message;
    };
    domain_table(bundle, domain)
        .get(message)
        .map(String::as_str)
        .unwrap_or(message)
}

/// Extracts `(yes_char, no_char)` (lowercased) from a translated `" [y/N]: "`
/// or `" [Y/n]: "` prompt suffix.
pub fn yes_no_letters(locale: &str, default_yes: bool) -> (char, char) {
    let prompt_key = if default_yes { " [Y/n]: " } else { " [y/N]: " };
    let rendered = translate(CatalogDomain::Cli, locale, prompt_key);
    if let Some(open) = rendered.find('[') {
        let after = &rendered[open + 1..];
        let mut chars = after.chars();
        if let (Some(yes_c), Some('/'), Some(no_c)) = (chars.next(), chars.next(), chars.next()) {
            return (yes_c.to_ascii_lowercase(), no_c.to_ascii_lowercase());
        }
    }
    ('y', 'n')
}

/// Evaluates an interactive confirmation answer in `locale`, accepting the
/// localized yes letter (`s` in `es`, `j` in `de`, `o` in `fr`, `y` in `en`),
/// `"y"`/`"yes"` when unambiguous, or empty input when `default_yes` is true.
pub fn parse_confirmation_answer(locale: &str, default_yes: bool, raw_input: &str) -> Option<bool> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Some(default_yes);
    }
    let (yes_char, no_char) = yes_no_letters(locale, default_yes);
    let mut chars = trimmed.chars();
    let first = chars.next()?.to_ascii_lowercase();
    if chars.next().is_none() {
        if first == yes_char || (first == 'y' && no_char != 'y') {
            return Some(true);
        }
        if first == no_char || (first == 'n' && yes_char != 'n') {
            return Some(false);
        }
    }
    if trimmed.eq_ignore_ascii_case("yes") {
        return Some(true);
    }
    if trimmed.eq_ignore_ascii_case("no") {
        return Some(false);
    }
    None
}

/// Single-pass `{placeholder}` interpolation. Replacement values are treated
/// strictly as literal text and are never rescanned for `{...}` tokens.
pub fn interpolate(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'{' {
            if let Some(rel_end) = bytes[index + 1..].iter().position(|&b| b == b'}') {
                let end = index + 1 + rel_end;
                let key = &template[index + 1..end];
                if !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase()) {
                    if let Some((_, value)) = values.iter().find(|(k, _)| *k == key) {
                        out.push_str(value);
                    } else {
                        out.push_str(&template[index..=end]);
                    }
                    index = end + 1;
                    continue;
                }
            }
        }
        let ch = template[index..].chars().next().expect("valid UTF-8 slice");
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

/// Translates `message` and applies single-pass named interpolation.
pub fn translate_with(
    domain: CatalogDomain,
    locale: &str,
    message: &str,
    values: &[(&str, &str)],
) -> String {
    interpolate(translate(domain, locale, message), values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_normalization_handles_bcp47_and_posix_variants() {
        assert_eq!(normalize_locale("es-MX"), "es");
        assert_eq!(normalize_locale("fr_CA.UTF-8"), "fr");
        assert_eq!(normalize_locale("de_DE@euro"), "de");
        assert_eq!(normalize_locale("eo"), "en");
    }

    #[test]
    fn domain_separation_preserves_cli_and_gui_wording() {
        assert_eq!(translate(CatalogDomain::Cli, "es", "upload"), "subida");
        assert_eq!(translate(CatalogDomain::Gui, "es", "upload"), "subir");
    }

    #[test]
    fn single_pass_interpolation_never_reexpands_user_data() {
        let rendered = translate_with(
            CatalogDomain::Gui,
            "es",
            "Line {line}: {snippet}",
            &[("line", "1"), ("snippet", "{line} $& %n <img>")],
        );
        assert_eq!(rendered, "L\u{00ed}nea 1: {line} $& %n <img>");
    }

    #[test]
    fn localized_yes_no_letters_match_shipped_cli_prompts() {
        assert_eq!(yes_no_letters("en", false), ('y', 'n'));
        assert_eq!(yes_no_letters("es", false), ('s', 'n'));
        assert_eq!(yes_no_letters("de", false), ('j', 'n'));
        assert_eq!(yes_no_letters("fr", false), ('o', 'n'));

        assert_eq!(parse_confirmation_answer("es", false, "s"), Some(true));
        assert_eq!(parse_confirmation_answer("de", false, "J"), Some(true));
        assert_eq!(parse_confirmation_answer("fr", false, "o"), Some(true));
        assert_eq!(parse_confirmation_answer("fr", false, ""), Some(false));
        assert_eq!(parse_confirmation_answer("fr", true, ""), Some(true));
    }
}

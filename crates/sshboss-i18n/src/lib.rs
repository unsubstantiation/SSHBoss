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

/// Available shipped locale codes in sorted order.
pub fn supported_locales() -> Vec<&'static str> {
    catalogs().keys().copied().collect()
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

/// Extracts sorted unique `{placeholder}` tokens from a template string.
pub fn extract_placeholders(template: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let bytes = template.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'{' {
            if let Some(rel_end) = bytes[index + 1..].iter().position(|&b| b == b'}') {
                let end = index + 1 + rel_end;
                let key = &template[index + 1..end];
                if !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase()) {
                    found.push(key);
                    index = end + 1;
                    continue;
                }
            }
        }
        let ch = template[index..].chars().next().expect("valid UTF-8");
        index += ch.len_utf8();
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// Walks every shipped locale and domain to verify that all `{placeholder}`
/// tokens in the English source survive intact in every translation, and that
/// every English key is present in every locale catalog.
pub fn verify_catalog_parity() -> Vec<String> {
    let map = catalogs();
    let Some(en_bundle) = map.get("en") else {
        return vec!["Missing English reference catalog".to_string()];
    };
    let mut issues = Vec::new();
    for (domain_name, domain) in [("cli", CatalogDomain::Cli), ("gui", CatalogDomain::Gui)] {
        let en_table = domain_table(en_bundle, domain);
        for (&locale, bundle) in map {
            if locale == "en" {
                continue;
            }
            let target_table = domain_table(bundle, domain);
            for (en_key, en_val) in en_table {
                let Some(translated) = target_table.get(en_key) else {
                    issues.push(format!("{locale}/{domain_name}: missing key {en_key:?}"));
                    continue;
                };
                let expected_ph = extract_placeholders(en_val);
                let actual_ph = extract_placeholders(translated);
                if expected_ph != actual_ph {
                    issues.push(format!(
                        "{locale}/{domain_name}: placeholder mismatch for {en_key:?}: expected {expected_ph:?}, got {actual_ph:?}"
                    ));
                }
            }
        }
    }
    issues
}

/// Reports keys in `domain` whose translation in `locale` is missing or still
/// identical to English (used by the localization completeness walker).
pub fn identical_to_english_keys(domain: CatalogDomain, locale: &str) -> Vec<&'static str> {
    let normalized = normalize_locale(locale);
    let map = catalogs();
    let (Some(en_bundle), Some(loc_bundle)) = (map.get("en"), map.get(normalized)) else {
        return Vec::new();
    };
    let en_table = domain_table(en_bundle, domain);
    let loc_table = domain_table(loc_bundle, domain);
    en_table
        .keys()
        .filter(|key| loc_table.get(*key).map(String::as_str) == Some(key.as_str()))
        .map(String::as_str)
        .collect()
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

/// The CLDR cardinal plural categories (UTS #35 "Language Plural Rules"),
/// in the order the rules are tried. `Other` is the one category every
/// language has, and the one a form table falls back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl PluralCategory {
    /// The category's CLDR name, as in `pluralRule-count-one`.
    pub const fn as_str(self) -> &'static str {
        match self {
            PluralCategory::Zero => "zero",
            PluralCategory::One => "one",
            PluralCategory::Two => "two",
            PluralCategory::Few => "few",
            PluralCategory::Many => "many",
            PluralCategory::Other => "other",
        }
    }

    /// The category a CLDR rule names; any other word is `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "zero" => Some(PluralCategory::Zero),
            "one" => Some(PluralCategory::One),
            "two" => Some(PluralCategory::Two),
            "few" => Some(PluralCategory::Few),
            "many" => Some(PluralCategory::Many),
            "other" => Some(PluralCategory::Other),
            _ => None,
        }
    }
}

/// The operands a plural rule reads (UTS #35 "Plural Operands"): `n` is the
/// absolute value, `i` its integer digits, `v` and `w` the number of visible
/// fraction digits with and without trailing zeros, `f` and `t` those digits
/// as a number with and without the trailing zeros. The compact-exponent
/// operands `c` and `e` are not represented - a count is never read in
/// compact notation, so `e` is `0` in every rule below, which is how the
/// rules for the million-form `many` of `es`, `fr`, `it` and `pt` reduce.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PluralOperands {
    pub n: f64,
    pub i: u64,
    pub v: u32,
    pub w: u32,
    pub f: u64,
    pub t: u64,
}

impl PluralOperands {
    /// The operands of an integer count: `n = i = count`, no fraction.
    pub fn integer(count: u64) -> Self {
        PluralOperands { n: count as f64, i: count, v: 0, w: 0, f: 0, t: 0 }
    }

    /// The operands of a decimal in the form a program prints one,
    /// `("1.50")`: digits, an optional decimal point, digits. A sign, an
    /// exponent, a separator, more than eighteen fraction digits or an
    /// integer part beyond `u64` is not a count and gives `None`.
    pub fn parse(decimal: &str) -> Option<Self> {
        let (whole, fraction) = match decimal.split_once('.') {
            Some((whole, fraction)) => (whole, fraction),
            None => (decimal, ""),
        };
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        if decimal.contains('.') && fraction.is_empty() {
            return None;
        }
        if !whole.bytes().all(|b| b.is_ascii_digit()) || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if fraction.len() > 18 {
            return None;
        }
        let i: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        let v = fraction.len() as u32;
        let f: u64 = if fraction.is_empty() { 0 } else { fraction.parse().ok()? };
        let trimmed = fraction.trim_end_matches('0');
        let w = trimmed.len() as u32;
        let t: u64 = if trimmed.is_empty() { 0 } else { trimmed.parse().ok()? };
        let n = i as f64 + f as f64 / 10f64.powi(v as i32);
        Some(PluralOperands { n, i, v, w, f, t })
    }
}

/// `n = k`: the value is exactly the whole number `k` (`1.0` and `1.00` are
/// `1`, `1.5` is not).
fn n_is(o: &PluralOperands, k: u64) -> bool {
    o.f == 0 && o.i == k
}

/// `n % modulus = low..high`. CLDR's ranges hold whole numbers only, so
/// `103` is in `3..10` under `% 100` and `103.5` is not.
fn n_mod_in(o: &PluralOperands, modulus: u64, low: u64, high: u64) -> bool {
    o.f == 0 && (low..=high).contains(&(o.i % modulus))
}

/// The `many` of `es`, `fr`, `it` and `pt`: whole millions.
fn is_million(o: &PluralOperands) -> bool {
    o.i != 0 && o.i % 1_000_000 == 0 && o.v == 0
}

/// Russian and Ukrainian: `21` and `101` are `one`, `2`-`4` (not `12`-`14`)
/// `few`, the rest of the whole numbers `many`, decimals `other`.
fn east_slavic(o: &PluralOperands) -> PluralCategory {
    if o.v != 0 {
        return PluralCategory::Other;
    }
    let i10 = o.i % 10;
    let i100 = o.i % 100;
    if i10 == 1 && i100 != 11 {
        PluralCategory::One
    } else if (2..=4).contains(&i10) && !(12..=14).contains(&i100) {
        PluralCategory::Few
    } else {
        PluralCategory::Many
    }
}

/// Polish: like the East Slavic rule, except that `0` and every whole
/// number ending in `0` or `1` (except `1` itself) are `many`.
fn polish(o: &PluralOperands) -> PluralCategory {
    if o.v != 0 {
        return PluralCategory::Other;
    }
    let i10 = o.i % 10;
    let i100 = o.i % 100;
    if o.i == 1 {
        PluralCategory::One
    } else if (2..=4).contains(&i10) && !(12..=14).contains(&i100) {
        PluralCategory::Few
    } else {
        PluralCategory::Many
    }
}

/// Czech and Slovak: `1` is `one`, `2`-`4` `few`, every decimal `many`.
fn czech(o: &PluralOperands) -> PluralCategory {
    if o.v != 0 {
        PluralCategory::Many
    } else if o.i == 1 {
        PluralCategory::One
    } else if (2..=4).contains(&o.i) {
        PluralCategory::Few
    } else {
        PluralCategory::Other
    }
}

/// Arabic: the six categories, `100`-`102` being `other` again.
fn arabic(o: &PluralOperands) -> PluralCategory {
    if n_is(o, 0) {
        PluralCategory::Zero
    } else if n_is(o, 1) {
        PluralCategory::One
    } else if n_is(o, 2) {
        PluralCategory::Two
    } else if n_mod_in(o, 100, 3, 10) {
        PluralCategory::Few
    } else if n_mod_in(o, 100, 11, 99) {
        PluralCategory::Many
    } else {
        PluralCategory::Other
    }
}

/// Hebrew: `1` and every decimal below `1` are `one`, `2` is `two`.
fn hebrew(o: &PluralOperands) -> PluralCategory {
    if (o.i == 1 && o.v == 0) || (o.i == 0 && o.v != 0) {
        PluralCategory::One
    } else if o.i == 2 && o.v == 0 {
        PluralCategory::Two
    } else {
        PluralCategory::Other
    }
}

/// Romanian: `0` and `2`-`19` are `few`, as is every decimal; `1` `one`.
fn romanian(o: &PluralOperands) -> PluralCategory {
    if o.v == 0 && o.i == 1 {
        PluralCategory::One
    } else if o.v != 0 || n_is(o, 0) || (!n_is(o, 1) && n_mod_in(o, 100, 1, 19)) {
        PluralCategory::Few
    } else {
        PluralCategory::Other
    }
}

/// Slovenian: `1`, `101`, `201` are `one`; `2`, `102` `two`; `3`-`4` and
/// every decimal `few`.
fn slovenian(o: &PluralOperands) -> PluralCategory {
    if o.v == 0 && o.i % 100 == 1 {
        PluralCategory::One
    } else if o.v == 0 && o.i % 100 == 2 {
        PluralCategory::Two
    } else if o.v != 0 || (3..=4).contains(&(o.i % 100)) {
        PluralCategory::Few
    } else {
        PluralCategory::Other
    }
}

/// Welsh: the six categories on single numbers, `0` `zero`, `3` `few`,
/// `6` `many`.
fn welsh(o: &PluralOperands) -> PluralCategory {
    if n_is(o, 0) {
        PluralCategory::Zero
    } else if n_is(o, 1) {
        PluralCategory::One
    } else if n_is(o, 2) {
        PluralCategory::Two
    } else if n_is(o, 3) {
        PluralCategory::Few
    } else if n_is(o, 6) {
        PluralCategory::Many
    } else {
        PluralCategory::Other
    }
}

/// Lithuanian: `f != 0` is `many`; `1` and `21` (not `11`) `one`; the
/// rest ending in `2`-`9` (not `12`-`19`) `few`.
fn lithuanian(o: &PluralOperands) -> PluralCategory {
    if o.f != 0 {
        PluralCategory::Many
    } else if n_mod_in(o, 10, 1, 1) && !n_mod_in(o, 100, 11, 19) {
        PluralCategory::One
    } else if n_mod_in(o, 10, 2, 9) && !n_mod_in(o, 100, 11, 19) {
        PluralCategory::Few
    } else {
        PluralCategory::Other
    }
}

/// Irish: `1` `one`, `2` `two`, `3`-`6` `few`, `7`-`10` `many`.
fn irish(o: &PluralOperands) -> PluralCategory {
    if n_is(o, 1) {
        PluralCategory::One
    } else if n_is(o, 2) {
        PluralCategory::Two
    } else if o.f == 0 && (3..=6).contains(&o.i) {
        PluralCategory::Few
    } else if o.f == 0 && (7..=10).contains(&o.i) {
        PluralCategory::Many
    } else {
        PluralCategory::Other
    }
}

/// The language subtag of a BCP 47 or POSIX locale, lowercased: the part
/// before any `-`, `_`, `.` or `@`.
fn primary_language(locale: &str) -> String {
    let tag = locale.trim();
    let end = tag.find(|c: char| c == '-' || c == '_' || c == '.' || c == '@').unwrap_or(tag.len());
    tag[..end].to_ascii_lowercase()
}

/// CLDR cardinal plural selection for `locale`, read on `operands`. The
/// shipped languages follow their CLDR rules (`fr`: `0` and `1` are `one`,
/// whole millions `many`; `es`: `1` in any spelling is `one`; `en` and `de`:
/// a whole `1`), and the rules of the languages that use `two`, `few`,
/// `many` or `zero` - Russian, Ukrainian, Polish, Czech, Slovak, Arabic,
/// Hebrew, Romanian, Slovenian, Welsh, Lithuanian, Irish - are here so a
/// form table can express them; a language without a rule reads like
/// English. The rules are transcribed from CLDR's `plurals.json`
/// (cardinal type), with `e = 0`.
pub fn plural_category(locale: &str, operands: &PluralOperands) -> PluralCategory {
    let million = is_million(operands);
    match primary_language(locale).as_str() {
        // one: i = 1 and v = 0
        "en" | "de" | "nl" | "sv" => if operands.v == 0 && operands.i == 1 { PluralCategory::One } else { PluralCategory::Other },
        // one: i = 1 and v = 0; many: e = 0 and i != 0 and i % 1000000 = 0 and v = 0
        "it" => if operands.v == 0 && operands.i == 1 { PluralCategory::One } else if million { PluralCategory::Many } else { PluralCategory::Other },
        // one: n = 1; many: as above
        "es" => if n_is(operands, 1) { PluralCategory::One } else if million { PluralCategory::Many } else { PluralCategory::Other },
        // one: i = 0..1; many: as above
        "fr" | "pt" => if operands.i <= 1 { PluralCategory::One } else if million { PluralCategory::Many } else { PluralCategory::Other },
        "ru" | "uk" => east_slavic(operands),
        "pl" => polish(operands),
        "cs" | "sk" => czech(operands),
        "ar" => arabic(operands),
        "he" | "iw" => hebrew(operands),
        "ro" => romanian(operands),
        "sl" => slovenian(operands),
        "cy" => welsh(operands),
        "lt" => lithuanian(operands),
        "ga" => irish(operands),
        // other only
        "ja" | "ko" | "zh" | "th" | "id" | "to" | "my" | "km" | "lo" | "bo" | "jbo" | "ig" | "ii" | "jv" | "kde" | "kea" | "lkt" | "nqo" | "sah" | "ses" => PluralCategory::Other,
        // a language without a rule here reads like English
        _ => if operands.v == 0 && operands.i == 1 { PluralCategory::One } else { PluralCategory::Other },
    }
}

/// The two-form shorthand of the CLDR rules: a count is singular when its
/// category is `one`. For the shipped languages this is what it always was
/// (`fr` counts `0` and `1`; `en`, `es` and `de` only `1`); for a language
/// with a rule here, `21` is singular in Russian and `1.5` is not.
pub fn is_singular(locale: &str, count: u64) -> bool {
    plural_category(locale, &PluralOperands::integer(count)) == PluralCategory::One
}

/// Translates a singular/plural pair and substitutes `{count}` alongside `values`.
pub fn translate_plural(
    domain: CatalogDomain,
    locale: &str,
    singular: &str,
    plural: &str,
    count: u64,
    extra_values: &[(&str, &str)],
) -> String {
    let chosen = if is_singular(locale, count) {
        singular
    } else {
        plural
    };
    let count_str = count.to_string();
    let mut combined = Vec::with_capacity(extra_values.len() + 1);
    combined.push(("count", count_str.as_str()));
    combined.extend_from_slice(extra_values);
    translate_with(domain, locale, chosen, &combined)
}

/// Chooses the form for `operands` from a per-category table, translates it
/// and interpolates `values`: the exact category's form when the table has
/// one, else the `Other` form, else the `One` form, else the first form. A
/// table that names a category twice keeps the first. The chosen text is
/// translated like any other message, so a language without a catalog gets
/// the table's own text back.
pub fn translate_plural_forms(
    domain: CatalogDomain,
    locale: &str,
    forms: &[(PluralCategory, &str)],
    operands: &PluralOperands,
    values: &[(&str, &str)],
) -> String {
    let category = plural_category(locale, operands);
    let chosen = forms
        .iter()
        .find(|(named, _)| *named == category)
        .or_else(|| forms.iter().find(|(named, _)| *named == PluralCategory::Other))
        .or_else(|| forms.iter().find(|(named, _)| *named == PluralCategory::One))
        .or_else(|| forms.first());
    match chosen {
        Some((_, text)) => translate_with(domain, locale, text, values),
        None => String::new(),
    }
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
    fn french_zero_uses_singular_plural_rule() {
        let fr_zero = translate_plural(
            CatalogDomain::Gui,
            "fr",
            "{count} match",
            "{count} matches",
            0,
            &[],
        );
        let es_zero = translate_plural(
            CatalogDomain::Gui,
            "es",
            "{count} match",
            "{count} matches",
            0,
            &[],
        );
        assert_eq!(fr_zero, "0 r\u{00e9}sultat");
        assert_eq!(es_zero, "0 coincidencias");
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
    fn all_shipped_catalogs_pass_placeholder_and_key_parity() {
        assert_eq!(verify_catalog_parity(), Vec::<String>::new());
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

    fn category(locale: &str, count: u64) -> PluralCategory {
        plural_category(locale, &PluralOperands::integer(count))
    }

    fn decimal(locale: &str, value: &str) -> PluralCategory {
        plural_category(locale, &PluralOperands::parse(value).expect("a count"))
    }

    #[test]
    fn shipped_languages_follow_their_cldr_rules() {
        // en, de: one: i = 1 and v = 0 - a whole 1 only.
        for locale in ["en", "en-US", "de", "de_DE@euro"] {
            assert_eq!(category(locale, 0), PluralCategory::Other, "{locale}");
            assert_eq!(category(locale, 1), PluralCategory::One, "{locale}");
            assert_eq!(category(locale, 2), PluralCategory::Other, "{locale}");
            assert_eq!(decimal(locale, "1.0"), PluralCategory::Other, "{locale}: 1.0 has v = 1");
            assert_eq!(decimal(locale, "1.5"), PluralCategory::Other, "{locale}");
        }
        // es: one: n = 1 - any spelling of 1; many: whole millions.
        assert_eq!(category("es", 0), PluralCategory::Other);
        assert_eq!(category("es", 1), PluralCategory::One);
        assert_eq!(decimal("es", "1.0"), PluralCategory::One, "es counts 1.0 as one");
        assert_eq!(decimal("es", "1.00"), PluralCategory::One);
        assert_eq!(decimal("es", "1.5"), PluralCategory::Other);
        assert_eq!(category("es", 1_000_000), PluralCategory::Many);
        assert_eq!(category("es", 2_000_000), PluralCategory::Many);
        assert_eq!(category("es", 1_000_001), PluralCategory::Other);
        assert_eq!(category("es", 999_999), PluralCategory::Other);
        assert_eq!(decimal("es", "1000000.0"), PluralCategory::Other, "a decimal million is not the whole millions' many");
        // fr, pt: one: i = 0..1 - 0, 1 and the decimals up to 1.5.
        for locale in ["fr", "fr_CA.UTF-8", "pt", "pt-BR"] {
            assert_eq!(category(locale, 0), PluralCategory::One, "{locale}");
            assert_eq!(category(locale, 1), PluralCategory::One, "{locale}");
            assert_eq!(category(locale, 2), PluralCategory::Other, "{locale}");
            assert_eq!(decimal(locale, "1.5"), PluralCategory::One, "{locale}: i = 1");
            assert_eq!(decimal(locale, "0.5"), PluralCategory::One, "{locale}: i = 0");
            assert_eq!(decimal(locale, "2.0"), PluralCategory::Other, "{locale}");
            assert_eq!(category(locale, 1_000_000), PluralCategory::Many, "{locale}");
        }
        // it: a whole 1 is one, whole millions many.
        assert_eq!(category("it", 1), PluralCategory::One);
        assert_eq!(decimal("it", "1.0"), PluralCategory::Other);
        assert_eq!(category("it", 1_000_000), PluralCategory::Many);
        // ja: other only.
        assert_eq!(category("ja", 1), PluralCategory::Other);
        assert_eq!(category("ja", 0), PluralCategory::Other);
    }

    #[test]
    fn every_category_is_reachable_in_the_languages_that_use_it() {
        // cy: zero n = 0; one n = 1; two n = 2; few n = 3; many n = 6.
        assert_eq!(category("cy", 0), PluralCategory::Zero);
        assert_eq!(category("cy", 1), PluralCategory::One);
        assert_eq!(category("cy", 2), PluralCategory::Two);
        assert_eq!(category("cy", 3), PluralCategory::Few);
        assert_eq!(category("cy", 6), PluralCategory::Many);
        assert_eq!(category("cy", 4), PluralCategory::Other);
        assert_eq!(decimal("cy", "3.0"), PluralCategory::Few);
        assert_eq!(decimal("cy", "3.5"), PluralCategory::Other, "a CLDR range or value holds whole numbers only");
        // ar: zero n = 0; one n = 1; two n = 2; few n % 100 = 3..10; many n % 100 = 11..99.
        assert_eq!(category("ar", 0), PluralCategory::Zero);
        assert_eq!(category("ar", 1), PluralCategory::One);
        assert_eq!(category("ar", 2), PluralCategory::Two);
        for n in [3u64, 10, 103, 110, 1003] {
            assert_eq!(category("ar", n), PluralCategory::Few, "ar {n}");
        }
        for n in [11u64, 26, 99, 111, 1011] {
            assert_eq!(category("ar", n), PluralCategory::Many, "ar {n}");
        }
        for n in [100u64, 101, 102, 200, 1000] {
            assert_eq!(category("ar", n), PluralCategory::Other, "ar {n}");
        }
        assert_eq!(decimal("ar", "0.0"), PluralCategory::Zero);
        assert_eq!(decimal("ar", "3.5"), PluralCategory::Other, "a decimal is not in a whole-number range");
        // he: one: i = 1 and v = 0 or i = 0 and v != 0; two: i = 2 and v = 0.
        assert_eq!(category("he", 1), PluralCategory::One);
        assert_eq!(decimal("he", "0.5"), PluralCategory::One, "the decimals below 1 are one");
        assert_eq!(decimal("he", "1.5"), PluralCategory::Other);
        assert_eq!(category("he", 2), PluralCategory::Two);
        assert_eq!(category("he", 3), PluralCategory::Other);
        assert_eq!(category("iw", 2), PluralCategory::Two, "the Java-era alias reads the same");
        // sl: one v = 0 and i % 100 = 1; two i % 100 = 2; few i % 100 = 3..4 or v != 0.
        assert_eq!(category("sl", 1), PluralCategory::One);
        assert_eq!(category("sl", 101), PluralCategory::One);
        assert_eq!(category("sl", 2), PluralCategory::Two);
        assert_eq!(category("sl", 102), PluralCategory::Two);
        assert_eq!(category("sl", 3), PluralCategory::Few);
        assert_eq!(category("sl", 5), PluralCategory::Other);
        assert_eq!(decimal("sl", "1.5"), PluralCategory::Few, "every decimal is few");
        // ro: one i = 1 and v = 0; few v != 0 or n = 0 or n != 1 and n % 100 = 1..19.
        assert_eq!(category("ro", 1), PluralCategory::One);
        assert_eq!(category("ro", 0), PluralCategory::Few);
        assert_eq!(category("ro", 2), PluralCategory::Few);
        assert_eq!(category("ro", 19), PluralCategory::Few);
        assert_eq!(category("ro", 20), PluralCategory::Other);
        assert_eq!(category("ro", 102), PluralCategory::Few);
        assert_eq!(decimal("ro", "1.5"), PluralCategory::Few);
        // lt: many f != 0; one n % 10 = 1 and n % 100 != 11..19; few n % 10 = 2..9 and n % 100 != 11..19.
        assert_eq!(category("lt", 1), PluralCategory::One);
        assert_eq!(category("lt", 21), PluralCategory::One);
        assert_eq!(category("lt", 11), PluralCategory::Other);
        assert_eq!(category("lt", 2), PluralCategory::Few);
        assert_eq!(category("lt", 9), PluralCategory::Few);
        assert_eq!(category("lt", 0), PluralCategory::Other);
        assert_eq!(category("lt", 10), PluralCategory::Other);
        assert_eq!(decimal("lt", "1.5"), PluralCategory::Many);
        // ga: one n = 1; two n = 2; few n = 3..6; many n = 7..10.
        assert_eq!(category("ga", 1), PluralCategory::One);
        assert_eq!(category("ga", 2), PluralCategory::Two);
        assert_eq!(category("ga", 3), PluralCategory::Few);
        assert_eq!(category("ga", 6), PluralCategory::Few);
        assert_eq!(category("ga", 7), PluralCategory::Many);
        assert_eq!(category("ga", 10), PluralCategory::Many);
        assert_eq!(category("ga", 11), PluralCategory::Other);
        assert_eq!(category("ga", 0), PluralCategory::Other);
    }

    #[test]
    fn slavic_forms_differ_on_the_same_numbers() {
        // ru, uk: one v = 0 and i % 10 = 1 and i % 100 != 11; few i % 10 = 2..4 and i % 100 != 12..14; many the rest.
        for locale in ["ru", "uk", "ru-RU"] {
            for n in [1u64, 21, 31, 101, 1001] {
                assert_eq!(category(locale, n), PluralCategory::One, "{locale} {n}");
            }
            for n in [2u64, 3, 4, 22, 23, 24, 102] {
                assert_eq!(category(locale, n), PluralCategory::Few, "{locale} {n}");
            }
            for n in [0u64, 5, 11, 12, 13, 14, 20, 100] {
                assert_eq!(category(locale, n), PluralCategory::Many, "{locale} {n}");
            }
            assert_eq!(decimal(locale, "1.0"), PluralCategory::Other, "{locale}: a decimal is other");
        }
        // pl: one i = 1 and v = 0; few as Russian; many also 0 and the whole numbers ending in 0 or 1.
        assert_eq!(category("pl", 1), PluralCategory::One);
        for n in [2u64, 3, 4, 22, 23, 24, 102] {
            assert_eq!(category("pl", n), PluralCategory::Few, "pl {n}");
        }
        for n in [0u64, 5, 10, 11, 12, 21, 100, 1_000_000] {
            assert_eq!(category("pl", n), PluralCategory::Many, "pl {n}");
        }
        assert_eq!(decimal("pl", "2.5"), PluralCategory::Other);
        // cs, sk: one i = 1 and v = 0; few i = 2..4 and v = 0; many v != 0.
        for locale in ["cs", "sk"] {
            assert_eq!(category(locale, 1), PluralCategory::One, "{locale}");
            assert_eq!(category(locale, 2), PluralCategory::Few, "{locale}");
            assert_eq!(category(locale, 4), PluralCategory::Few, "{locale}");
            assert_eq!(category(locale, 0), PluralCategory::Other, "{locale}");
            assert_eq!(category(locale, 5), PluralCategory::Other, "{locale}");
            assert_eq!(decimal(locale, "1.5"), PluralCategory::Many, "{locale}");
            assert_eq!(decimal(locale, "1.0"), PluralCategory::Many, "{locale}: v != 0");
        }
        // a language without a rule reads like English, and the locale is
        // read by its language subtag alone.
        assert_eq!(category("zz-Latn-ZZ", 1), PluralCategory::One);
        assert_eq!(category("zz-Latn-ZZ", 2), PluralCategory::Other);
        assert_eq!(category("  FR_ca.UTF-8", 0), PluralCategory::One);
    }

    #[test]
    fn operands_are_read_from_a_decimal_the_way_a_program_prints_it() {
        let one_fifty = PluralOperands::parse("1.50").expect("a count");
        assert_eq!(one_fifty.i, 1);
        assert_eq!(one_fifty.v, 2);
        assert_eq!(one_fifty.w, 1);
        assert_eq!(one_fifty.f, 50);
        assert_eq!(one_fifty.t, 5);
        assert_eq!(one_fifty.n, 1.5);

        let zero = PluralOperands::parse("0.0").expect("a count");
        assert_eq!((zero.i, zero.v, zero.w, zero.f, zero.t), (0, 1, 0, 0, 0));
        assert_eq!(zero.n, 0.0);

        let point_five = PluralOperands::parse(".5").expect("a count");
        assert_eq!((point_five.i, point_five.v, point_five.f, point_five.n), (0, 1, 5, 0.5));

        let twelve = PluralOperands::parse("12").expect("a count");
        assert_eq!(PluralOperands::integer(12), twelve);
        assert_eq!((twelve.n, twelve.i, twelve.v, twelve.w, twelve.f, twelve.t), (12.0, 12, 0, 0, 0, 0));

        for not_a_count in ["", "-1", "+1", "1e3", "1,5", "1.", ". 5", "abc", "1.2.3", "18446744073709551616", "1.1234567890123456789"] {
            assert!(PluralOperands::parse(not_a_count).is_none(), "{not_a_count:?} is not a count");
        }
    }

    #[test]
    fn category_names_round_trip_through_their_cldr_spelling() {
        for (category, name) in [
            (PluralCategory::Zero, "zero"),
            (PluralCategory::One, "one"),
            (PluralCategory::Two, "two"),
            (PluralCategory::Few, "few"),
            (PluralCategory::Many, "many"),
            (PluralCategory::Other, "other"),
        ] {
            assert_eq!(category.as_str(), name);
            assert_eq!(PluralCategory::from_name(name), Some(category));
        }
        assert_eq!(PluralCategory::from_name("One"), None);
        assert_eq!(PluralCategory::from_name("plural"), None);
    }

    #[test]
    fn forms_are_chosen_by_category_with_other_then_one_as_the_fallback() {
        use PluralCategory::{Few, Many, One, Other};
        let russian: &[(PluralCategory, &str)] = &[
            (One, "{count} файл"),
            (Few, "{count} файла"),
            (Many, "{count} файлов"),
            (Other, "{count} файла"),
        ];
        let forms = |count: u64| {
            translate_plural_forms(
                CatalogDomain::Gui,
                "ru",
                russian,
                &PluralOperands::integer(count),
                &[("count", &count.to_string())],
            )
        };
        assert_eq!(forms(1), "1 файл");
        assert_eq!(forms(2), "2 файла");
        assert_eq!(forms(5), "5 файлов");
        assert_eq!(forms(21), "21 файл");
        assert_eq!(forms(22), "22 файла");
        assert_eq!(forms(111), "111 файлов");
        let decimal = translate_plural_forms(
            CatalogDomain::Gui,
            "ru",
            russian,
            &PluralOperands::parse("1.5").unwrap(),
            &[("count", "1.5")],
        );
        assert_eq!(decimal, "1.5 файла", "a decimal is other, and the other form is the few one here");

        // A table with only one and other: 3 is other.
        let two_forms: &[(PluralCategory, &str)] = &[(One, "{count} match"), (Other, "{count} matches")];
        let chosen = translate_plural_forms(
            CatalogDomain::Gui,
            "en",
            two_forms,
            &PluralOperands::integer(3),
            &[("count", "3")],
        );
        assert_eq!(chosen, "3 matches");
        // The exact category wins over other even when other is listed first.
        let reversed: &[(PluralCategory, &str)] = &[(Other, "other"), (Few, "few")];
        assert_eq!(
            translate_plural_forms(CatalogDomain::Gui, "ru", reversed, &PluralOperands::integer(3), &[]),
            "few"
        );
        // Without other, one is the fallback; without one, the first form.
        let one_only: &[(PluralCategory, &str)] = &[(One, "the one form")];
        assert_eq!(
            translate_plural_forms(CatalogDomain::Gui, "en", one_only, &PluralOperands::integer(9), &[]),
            "the one form"
        );
        let few_only: &[(PluralCategory, &str)] = &[(Few, "the few form")];
        assert_eq!(
            translate_plural_forms(CatalogDomain::Gui, "en", few_only, &PluralOperands::integer(9), &[]),
            "the few form"
        );
        assert_eq!(translate_plural_forms(CatalogDomain::Gui, "en", &[], &PluralOperands::integer(9), &[]), "");

        // The chosen text is translated like any message: the French catalog
        // turns the English key into its own wording.
        let french: &[(PluralCategory, &str)] = &[(One, "{count} match"), (Other, "{count} matches")];
        assert_eq!(
            translate_plural_forms(CatalogDomain::Gui, "fr", french, &PluralOperands::integer(0), &[("count", "0")]),
            "0 résultat"
        );
        assert_eq!(
            translate_plural_forms(CatalogDomain::Gui, "fr", french, &PluralOperands::integer(2), &[("count", "2")]),
            "2 résultats"
        );
    }

    #[test]
    fn is_singular_is_the_two_form_shorthand_of_the_category() {
        for (locale, count, singular) in [
            ("en", 0u64, false),
            ("en", 1, true),
            ("en", 2, false),
            ("de", 1, true),
            ("de", 0, false),
            ("es", 1, true),
            ("es", 0, false),
            ("es", 2, false),
            ("fr", 0, true),
            ("fr", 1, true),
            ("fr", 2, false),
            ("fr", 1_000_000, false),
            ("ja", 1, false),
            ("ru", 21, true),
            ("ru", 2, false),
            ("ar", 0, false),
            ("ar", 2, false),
        ] {
            assert_eq!(is_singular(locale, count), singular, "{locale} {count}");
        }
        // The shorthand and the two-form call agree with a one/other table
        // on every count for the shipped languages and for a language whose
        // rule sends 21 to one.
        for locale in ["en", "es", "de", "fr", "ru", "cy"] {
            for count in 0u64..200 {
                let table: &[(PluralCategory, &str)] = &[(PluralCategory::One, "{count} item"), (PluralCategory::Other, "{count} items")];
                assert_eq!(
                    translate_plural(CatalogDomain::Cli, locale, "{count} item", "{count} items", count, &[]),
                    translate_plural_forms(CatalogDomain::Cli, locale, table, &PluralOperands::integer(count), &[("count", &count.to_string())]),
                    "{locale} {count}"
                );
            }
        }
    }

}

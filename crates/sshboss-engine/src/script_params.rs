//! Script command tokenization, unambiguous prefix matching, `%TIMESTAMP%` /
//! `%1%..%9%` / `%ENV%` parameter expansion, and secret-redacting log censoring.

use sshboss_platform::terminal::{local_ymdhms_wday, mktime_local_ymdhms};

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

const DAY_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrefixMatch<'a> {
    ExactOrUnique(&'a str),
    Ambiguous(String),
    None,
}

/// Resolves `text` against `names` case-insensitively, accepting an exact match
/// or an unambiguous prefix match.
pub fn resolve_prefixed_name<'a>(names: &[&'a str], text: &str) -> PrefixMatch<'a> {
    let wanted = text.trim().to_ascii_lowercase();
    if wanted.is_empty() {
        return PrefixMatch::None;
    }
    for &n in names {
        if n.eq_ignore_ascii_case(&wanted) {
            return PrefixMatch::ExactOrUnique(n);
        }
    }
    let mut matched: Vec<&'a str> = Vec::new();
    for &n in names {
        if n.to_ascii_lowercase().starts_with(&wanted) {
            matched.push(n);
        }
    }
    match matched.len() {
        0 => PrefixMatch::None,
        1 => PrefixMatch::ExactOrUnique(matched[0]),
        _ => PrefixMatch::Ambiguous(matched.join(", ")),
    }
}

fn days_in_month(year: i32, month: i32) -> i32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 31,
    }
}

/// Formats `epoch_secs` (local time) according to Delphi `FormatDateTime` tokens
/// (`yyyy`, `yy`, `mmmm`, `mmm`, `mm`, `m`, `dddd`, `ddd`, `dd`, `d`, `hh`, `h`,
/// `nn`, `n`, `ss`, `s`, `am/pm`, `a/p`, `c`, and single/double-quoted literals).
pub fn format_timestamp(epoch_secs: i64, format: &str) -> String {
    let (year, month, day, hour, min, sec, wday) = local_ymdhms_wday(epoch_secs);
    let lowered = format.to_ascii_lowercase();
    let fmt_bytes = format.as_bytes();
    let low_bytes = lowered.as_bytes();

    // Detect unquoted AM/PM marker
    let mut has_ampm = false;
    let mut scan = 0usize;
    while scan < fmt_bytes.len() {
        let q = fmt_bytes[scan];
        if q == b'"' || q == b'\'' {
            scan += 1;
            while scan < fmt_bytes.len() && fmt_bytes[scan] != q {
                scan += 1;
            }
            scan += 1;
            continue;
        }
        if lowered[scan..].starts_with("am/pm") || lowered[scan..].starts_with("a/p") {
            has_ampm = true;
            break;
        }
        scan += 1;
    }

    const TOKENS: [&str; 19] = [
        "yyyy", "mmmm", "dddd", "am/pm", "a/p", "mmm", "ddd", "yy", "mm", "dd", "hh", "nn", "ss",
        "c", "m", "d", "h", "n", "s",
    ];

    let mut out = String::new();
    let mut i = 0usize;
    while i < fmt_bytes.len() {
        let c = fmt_bytes[i];
        if c == b'"' || c == b'\'' {
            let quote = c;
            i += 1;
            while i < fmt_bytes.len() {
                if fmt_bytes[i] == quote {
                    if i + 1 < fmt_bytes.len() && fmt_bytes[i + 1] == quote {
                        out.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = format[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        let mut matched_tok: Option<&str> = None;
        for &tok in &TOKENS {
            if low_bytes[i..].starts_with(tok.as_bytes()) {
                matched_tok = Some(tok);
                break;
            }
        }
        let Some(tok) = matched_tok else {
            let ch = format[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        };
        i += tok.len();
        let display_hour = if has_ampm {
            let h12 = hour % 12;
            if h12 == 0 { 12 } else { h12 }
        } else {
            hour
        };
        match tok {
            "yyyy" => out.push_str(&format!("{year:04}")),
            "yy" => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            "mmmm" => out.push_str(MONTH_NAMES[(month.saturating_sub(1) as usize) % 12]),
            "mmm" => out.push_str(&MONTH_NAMES[(month.saturating_sub(1) as usize) % 12][..3]),
            "mm" => out.push_str(&format!("{month:02}")),
            "m" => out.push_str(&format!("{month}")),
            "dddd" => out.push_str(DAY_NAMES[(wday as usize) % 7]),
            "ddd" => out.push_str(&DAY_NAMES[(wday as usize) % 7][..3]),
            "dd" => out.push_str(&format!("{day:02}")),
            "d" => out.push_str(&format!("{day}")),
            "hh" => out.push_str(&format!("{display_hour:02}")),
            "h" => out.push_str(&format!("{display_hour}")),
            "nn" => out.push_str(&format!("{min:02}")),
            "n" => out.push_str(&format!("{min}")),
            "ss" => out.push_str(&format!("{sec:02}")),
            "s" => out.push_str(&format!("{sec}")),
            "am/pm" => out.push_str(if hour >= 12 { "PM" } else { "AM" }),
            "a/p" => out.push_str(if hour >= 12 { "P" } else { "A" }),
            "c" => out.push_str(&format!(
                "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}"
            )),
            _ => {}
        }
    }
    out
}

pub fn try_relative_time(spec: &str, base_epoch: i64, add: bool) -> Result<i64, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(
            "a relative time needs an amount and a unit (for example '-1D', '+2H', 'today' or 'yesterday')"
                .to_string(),
        );
    }
    let (mut amount, unit, start_of_unit) = if trimmed.eq_ignore_ascii_case("today") {
        (0i32, 'D', true)
    } else if trimmed.eq_ignore_ascii_case("yesterday") {
        (1i32, 'D', true)
    } else {
        let digits = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 || digits >= trimmed.len() {
            return Err(format!(
                "'{trimmed}' is not a relative time (expected for example '1D', '2H' or '30N')"
            ));
        }
        let amt: i32 = trimmed[..digits]
            .parse()
            .map_err(|_| format!("'{trimmed}' is outside the representable time range"))?;
        let mut rest = trimmed[digits..].trim();
        let mut snap = false;
        if rest.len() == 2 && rest.as_bytes()[1].eq_ignore_ascii_case(&b's') {
            snap = true;
            rest = &rest[..1];
        }
        if rest.len() != 1 {
            return Err(format!(
                "'{trimmed}' has no single time unit after the number"
            ));
        }
        (amt, rest.as_bytes()[0].to_ascii_uppercase() as char, snap)
    };

    if !add {
        amount = -amount;
    }

    let (y0, m0, d0, h0, n0, s0, _) = local_ymdhms_wday(base_epoch);
    let mut year = y0;
    let mut month = m0 as i32;
    let mut day = d0 as i32;
    let mut hour = h0 as i32;
    let mut min = n0 as i32;
    let mut sec = s0 as i32;

    let out_of_range = || format!("relative timestamp '{trimmed}' is outside the representable range");
    match unit {
        'S' => sec = sec.checked_add(amount).ok_or_else(out_of_range)?,
        'N' => {
            if start_of_unit {
                sec = 0;
            }
            min = min.checked_add(amount).ok_or_else(out_of_range)?;
        }
        'H' => {
            if start_of_unit {
                sec = 0;
                min = 0;
            }
            hour = hour.checked_add(amount).ok_or_else(out_of_range)?;
        }
        'D' => {
            if start_of_unit {
                sec = 0;
                min = 0;
                hour = 0;
            }
            day = day.checked_add(amount).ok_or_else(out_of_range)?;
        }
        'Y' => {
            if start_of_unit {
                sec = 0;
                min = 0;
                hour = 0;
                month = 1;
                day = 1;
            }
            year = year.checked_add(amount).ok_or_else(out_of_range)?;
            let max_d = days_in_month(year, month);
            day = day.clamp(1, max_d);
        }
        _ => {
            return Err(format!(
                "'{unit}' is not a time unit of this build (S seconds, N minutes, H hours, D days, Y years)"
            ));
        }
    }

    mktime_local_ymdhms(year, month, day, hour, min, sec)
        .ok_or_else(|| format!("'{trimmed}' is outside the representable time range"))
}

fn replace_all_icase(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    let lower = text.to_ascii_lowercase();
    let wanted = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&wanted) {
        let hit = pos + rel;
        out.push_str(&text[pos..hit]);
        out.push_str(replacement);
        pos = hit + wanted.len();
    }
    out.push_str(&text[pos..]);
    out
}

/// Expands `%1%..%9%`, `%TIMESTAMP%`, `%TIMESTAMP[+-offset]#format%`, and `%ENV%` placeholders.
pub fn expand_script_parameters(line: &str, parameters: &[String]) -> Result<String, String> {
    if !line.contains('%') {
        return Ok(line.to_string());
    }
    let mut expanded = line.to_string();
    for (idx, param) in parameters.iter().take(9).enumerate() {
        let token = format!("%{}%", idx + 1);
        expanded = expanded.replace(&token, param);
    }

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    if std::env::var_os("TIMESTAMP").is_none_or(|v| v.is_empty()) {
        let stamp = format_timestamp(now_epoch, "yyyymmddhhnnss");
        expanded = replace_all_icase(&expanded, "%TIMESTAMP%", &stamp);
    }

    let mut offset = 0usize;
    while offset < expanded.len() {
        let lower = expanded.to_ascii_lowercase();
        let Some(rel_start) = lower[offset..].find("%timestamp") else {
            break;
        };
        let start = offset + rel_start;
        let after_name = start + "%timestamp".len();
        let Some(rel_close) = expanded[after_name..].find('%') else {
            break;
        };
        let close = after_name + rel_close;
        let after_ch = expanded.as_bytes().get(after_name).copied().unwrap_or(0);
        if after_ch != b'+' && after_ch != b'-' && after_ch != b'#' {
            offset = after_name;
            continue;
        }
        let Some(rel_hash) = expanded[after_name..=close].find('#') else {
            let bad = &expanded[start..=close];
            return Err(format!(
                "'{bad}' is not a valid timestamp placeholder; use %TIMESTAMP%, %TIMESTAMP+1D#yyyymmdd% or %TIMESTAMP-2H#yyyy-mm-dd%."
            ));
        };
        let hash = after_name + rel_hash;
        let mut moment = now_epoch;
        if hash > after_name {
            let add = after_ch == b'+';
            let spec = &expanded[after_name + 1..hash];
            let full_tok = &expanded[start..=close];
            moment = try_relative_time(spec, moment, add).map_err(|e| {
                format!("The time offset '{spec}' in '{full_tok}' is not valid: {e}.")
            })?;
        }
        let fmt = &expanded[hash + 1..close];
        let val = format_timestamp(moment, fmt);
        expanded.replace_range(start..=close, &val);
        offset = start + val.len();
    }

    let mut pos = 0usize;
    while pos < expanded.len() {
        let Some(rel_start) = expanded[pos..].find('%') else {
            break;
        };
        let start = pos + rel_start;
        let Some(rel_close) = expanded[start + 1..].find('%') else {
            break;
        };
        let close = start + 1 + rel_close;
        let name = &expanded[start + 1..close];
        if name.is_empty() {
            // `%%` collapses to `%` or advances past empty pair
            pos = start + 1;
            continue;
        }
        if !name.chars().any(char::is_whitespace) {
            if let Ok(val) = std::env::var(name) {
                expanded.replace_range(start..=close, &val);
                pos = start + val.len();
                continue;
            }
        }
        pos = close;
    }
    Ok(expanded)
}

/// Returns `true` when `token` begins with a Windows drive prefix (`C:\...`, `D:/...`)
/// or a CLI/script switch whose value starts with a Windows drive prefix (`-keyfile=D:\...`).
fn looks_like_windows_drive_token(token: &str) -> bool {
    let val = match token.split_once('=') {
        Some((lhs, rhs)) if lhs.starts_with('-') || lhs.starts_with('/') => rhs,
        _ => token,
    };
    let bytes = val.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Splits a script command line into tokens matching `PathUtil::SplitCommandLine`:
/// `'...'` is literal; `"..."` keeps whitespace while treating `\"` and `\\` as escapes
/// and preserving any other `\` literally; `""` is an empty argument; outside quotes `\`
/// escapes the next character (except inside unquoted `<Drive>:\...` Windows paths where
/// `\` not followed by whitespace or quotes is preserved as a path separator).
pub fn tokenize_script_line(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_double = false;
    let mut in_single = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                current.push(c);
            }
        } else if in_double {
            if c == '\\' {
                if matches!(chars.peek(), Some('"' | '\\')) {
                    current.push(chars.next().unwrap());
                } else {
                    current.push('\\');
                }
            } else if c == '"' {
                in_double = false;
            } else {
                current.push(c);
            }
        } else if c == '\'' {
            in_single = true;
            in_token = true;
        } else if c == '"' {
            in_double = true;
            in_token = true;
        } else if c == '\\' {
            in_token = true;
            if looks_like_windows_drive_token(&current)
                && chars
                    .peek()
                    .is_some_and(|nc| !nc.is_ascii_whitespace() && *nc != '"' && *nc != '\'')
            {
                current.push('\\');
            } else if let Some(next_c) = chars.next() {
                current.push(next_c);
            } else {
                current.push('\\');
            }
        } else if c.is_ascii_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
        } else {
            current.push(c);
            in_token = true;
        }
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Redacts inline URL passwords (`scheme://user:secret@host`) and secret switches/rawsettings
/// (`-password=...`, `-passphrase=...`, `ProxyPassword=...`, `TunnelPassword=...`, `TunnelPassphrase=...`,
/// `S3SessionToken=...`) before writing to action or diagnostic logs.
/// Switches whose *next* word is the secret (`-password hunter2`, curl's
/// `-u user:pass`, `--proxy-user u:p`), for the token-wise censor: a value
/// written after a bare switch is not a setting of the form `key=value`.
const BARE_SECRET_SWITCHES: &[&str] = &[
    "password", "passwd", "pw", "passphrase", "proxy-password", "proxy-passphrase",
    "user", "proxy-user", "u", "token", "api-token", "secret", "private-key",
];

/// Only a switch (`-password`, `--proxy-user`, `/passphrase`) takes the next
/// word as its value; the same word in prose names no secret.
fn bare_secret_switch(token: &str) -> bool {
    if !token.starts_with(['-', '/']) {
        return false;
    }
    let bare = token.trim_start_matches(['-', '/']).to_ascii_lowercase();
    BARE_SECRET_SWITCHES.contains(&bare.as_str())
}

/// How many words the value of the named secret occupies - the scheme and
/// its credential for an `Authorization`-style header, one for everything
/// else - or `None` when the name is not a secret's. The name may carry
/// leading dashes, slashes or quotes, and the rule is the one the vault
/// import applies to field names, so the two never disagree about what a
/// secret is called: the script's switches (`-Password=`, `/passphrase:`),
/// the session store's INI keys (`proxy_password=`, `tunnel_passphrase=`),
/// an environment variable (`AWS_SECRET_ACCESS_KEY=`), an HTTP header
/// (`Authorization:`), a JSON member (`"api_key":`).
fn secret_key_words(key: &str) -> Option<usize> {
    let key = key.trim_start_matches(['-', '/', '"', '\\']).to_ascii_lowercase();
    if key.contains("authorization") {
        return Some(2);
    }
    (key.contains("password")
        || key.contains("passwd")
        || key.contains("passphrase")
        || key.contains("secret")
        || key.contains("token")
        || key.contains("credential")
        || key.contains("api_key")
        || key.contains("apikey")
        || (key.contains("private") && key.contains("key")))
    .then_some(1)
}

/// A secret setting at the start of some text: `prefix_len` covers the name,
/// the separator and any spaces, `value_len` the value, `words` how many
/// words that value is.
struct SecretSetting {
    prefix_len: usize,
    value_len: usize,
    words: usize,
}

/// Length of a secret setting's value in `rest`: a quoted value through its
/// closing quote (a backslash escapes the next character; an unterminated
/// quote runs to the end, retaining none of it), else `words` whitespace-
/// separated words.
fn secret_value_len(rest: &str, words: usize) -> usize {
    let mut chars = rest.char_indices();
    match chars.next() {
        Some((_, quote @ ('"' | '\'' ))) => {
            let mut escaped = false;
            for (i, c) in chars {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == quote {
                    return i + c.len_utf8();
                }
            }
            rest.len()
        }
        Some(_) => {
            let mut len = 0;
            let mut rest = rest;
            for word in 0..words {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                len += end;
                rest = &rest[end..];
                if word + 1 == words {
                    break;
                }
                let spaces = rest.len() - rest.trim_start().len();
                if spaces == 0 {
                    break;
                }
                len += spaces;
                rest = &rest[spaces..];
            }
            len
        }
        None => 0,
    }
}

/// The secret setting `text` starts with, when it starts with a name made
/// of setting characters, then `=` or `:`, then the value. Nothing else
/// qualifies: prose that merely mentions a password is left alone.
fn secret_setting_at(text: &str) -> Option<SecretSetting> {
    let key_len = text
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '/' | '"'))
        .map(char::len_utf8)
        .sum::<usize>();
    let key = &text[..key_len];
    let words = secret_key_words(key)?;
    let separator = text[key_len..].chars().next()?;
    if !matches!(separator, '=' | ':') {
        return None;
    }
    let after = &text[key_len + separator.len_utf8()..];
    let spaces = after.len() - after.trim_start_matches(' ').len();
    let value_len = secret_value_len(&after[spaces..], words);
    Some(SecretSetting { prefix_len: key_len + separator.len_utf8() + spaces, value_len, words })
}

/// A bare secret switch followed by its value at the start of `text`, or
/// `None` when the word is no switch or nothing follows it.
fn bare_secret_setting_at(text: &str) -> Option<SecretSetting> {
    let switch_len = text.find(char::is_whitespace).unwrap_or(text.len());
    if !bare_secret_switch(&text[..switch_len]) {
        return None;
    }
    let after = &text[switch_len..];
    let spaces = after.len() - after.trim_start_matches(' ').len();
    let value_len = secret_value_len(&after[spaces..], 1);
    (value_len > 0).then_some(SecretSetting { prefix_len: switch_len + spaces, value_len, words: 1 })
}

/// Words after `tok` that are its secret: one after a bare switch, or the
/// value of a secret setting whose own token carries none (`password=`,
/// `Authorization:`).
fn secret_words_after(tok: &str) -> usize {
    if bare_secret_switch(tok) {
        return 1;
    }
    match secret_setting_at(tok) {
        Some(setting) if setting.value_len == 0 && setting.prefix_len == tok.len() => setting.words,
        _ => 0,
    }
}

/// The token with any secret setting in it reduced to `key=***`, and any
/// URL credential masked; a token that masked to several words is quoted
/// the way the script would write it.
fn censor_single_token(tok: &str) -> String {
    if let Some(setting) = secret_setting_at(tok).filter(|setting| setting.value_len > 0) {
        return format!("{}***", &tok[..setting.prefix_len]);
    }
    let masked = mask_url_credentials_inline(tok);
    if masked.contains(' ') {
        format!("\"{}\"", masked.replace('"', "\"\""))
    } else {
        masked
    }
}

/// Mask a script line's secrets for the log: every secret setting by its
/// name, the word after a bare secret switch, and URL credentials.
pub fn censored_for_log(line: &str) -> String {
    let Ok(tokens) = tokenize_script_line(line) else {
        return mask_url_credentials_inline(line);
    };
    let mut out = Vec::with_capacity(tokens.len());
    // The word(s) after a bare switch, or after a `key=` carrying no value
    // of its own, are the secret itself.
    let mut censor_next = 0;
    for tok in tokens {
        if censor_next > 0 {
            out.push("***".to_string());
            censor_next -= 1;
            continue;
        }
        censor_next = secret_words_after(&tok);
        out.push(censor_single_token(&tok));
    }
    out.join(" ")
}

/// Redact recognized secret settings embedded in diagnostic prose while
/// preserving surrounding text. This is deliberately conservative for
/// unterminated quoted values: the remainder of the input is not logged.
pub fn redact_diagnostic_secrets(text: &str) -> String {
    let masked = mask_url_credentials_inline(text);
    let mut out = String::with_capacity(masked.len());
    let mut pos = 0;
    while pos < masked.len() {
        let boundary = pos == 0 || masked[..pos].chars().next_back().is_some_and(|c| c.is_whitespace() || matches!(c, '(' | '[' | '{' | '\'' | '"' | ',' | ';'));
        let rest = &masked[pos..];
        if boundary {
            let setting = secret_setting_at(rest)
                .or_else(|| bare_secret_setting_at(rest))
                .filter(|setting| setting.value_len > 0);
            if let Some(setting) = setting {
                out.push_str(&rest[..setting.prefix_len]);
                out.push_str("***");
                pos += setting.prefix_len + setting.value_len;
                continue;
            }
        }
        let c = rest.chars().next().expect("pos is on a char boundary");
        out.push(c);
        pos += c.len_utf8();
    }
    out
}

/// Mask each URL authority independently. Stop at URL delimiters rather than
/// searching through a following sentence for an unrelated `@`.
pub fn mask_url_credentials_inline(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    while let Some(relative) = text[pos..].find("://") {
        let authority_start = pos + relative + 3;
        out.push_str(&text[pos..authority_start]);
        let authority_end = text[authority_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"' | '<' | '>'))
            .map(|i| authority_start + i)
            .unwrap_or(text.len());
        let authority = &text[authority_start..authority_end];
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            if let Some(colon) = userinfo.find(':') {
                out.push_str(&authority[..colon + 1]);
                out.push_str("***");
                out.push_str(&authority[at..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        pos = authority_end;
    }
    out.push_str(&text[pos..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_switches_in_diagnostics_without_destroying_prose() {
        let message = r#"échec (-Password="two word secret") ProxyPassword=proxy-secret /passphrase:key-secret S3SessionToken=token-secret end"#;
        let safe = redact_diagnostic_secrets(message);
        assert_eq!(safe, "échec (-Password=***) ProxyPassword=*** /passphrase:*** S3SessionToken=*** end");
        assert_eq!(redact_diagnostic_secrets("failed -password=\"unfinished secret"), "failed -password=***");
        // A name that merely contains a secret word is still a secret's name -
        // the vault's rule - so its value is hidden too; only the prose
        // around a setting is left alone.
        assert_eq!(redact_diagnostic_secrets("prefixProxyPassword=ordinary"), "prefixProxyPassword=***");
        assert_eq!(redact_diagnostic_secrets("the password was rotated; see ProxyPassword=hidden"), "the password was rotated; see ProxyPassword=***");
        assert_eq!(redact_diagnostic_secrets("open sftp://user:urlsecret@example.com/ -password=secret"), "open sftp://user:***@example.com/ -password=***");
    }

    #[test]
    fn redacts_each_url_in_diagnostics_independently() {
        let input = "failed sftp://a:first-secret@one and ftp://b:second-secret@two/path; see https://public.example and ftps://c:third-secret@three?foo=bar";
        let got = mask_url_credentials_inline(input);
        assert_eq!(got, "failed sftp://a:***@one and ftp://b:***@two/path; see https://public.example and ftps://c:***@three?foo=bar");
        assert_eq!(mask_url_credentials_inline("sftp://example.com contact a:b@example.com"), "sftp://example.com contact a:b@example.com");
        assert_eq!(mask_url_credentials_inline("(sftp://u:p%40ss@[::1]:22/x)"), "(sftp://u:***@[::1]:22/x)");
        assert_eq!(mask_url_credentials_inline("sftp://u:pass,semi;paren)@host/path"), "sftp://u:***@host/path");
        assert_eq!(censored_for_log("open sftp://a:first-secret@one ftp://b:second-secret@two"), "open sftp://a:***@one ftp://b:***@two");
    }

    #[test]
    fn parameter_expansion_and_log_censoring_match_script_rules() {
        let got = expand_script_parameters("put %1% %UNSET_VAR_XYZ%", &["report.csv".into()])
            .unwrap();
        assert_eq!(got, "put report.csv %UNSET_VAR_XYZ%");
        assert!(expand_script_parameters("%TIMESTAMP+1D%", &[]).is_err());
        // Huge relative timestamp offsets must return a clean error instead of overflowing i32
        // (use a fixed non-zero second for 2147483647S so running on an exact :00 wall-clock
        // second does not evaluate 0i32 + i32::MAX without overflow).
        assert!(try_relative_time("2147483647S", 1_700_000_005, true).is_err());
        assert!(expand_script_parameters("%TIMESTAMP+2147483648S#yyyy%", &[]).is_err());
        assert!(expand_script_parameters("%TIMESTAMP+2147483647Y#yyyy%", &[]).is_err());
        // A literal `%` before `%ENV%` must not swallow the opening `%` of the environment token.
        std::env::set_var("SSHBOSS_TEST_PARAM_VAR", "ok_val");
        let after_pct =
            expand_script_parameters("100% of %SSHBOSS_TEST_PARAM_VAR%", &[]).unwrap();
        assert_eq!(after_pct, "100% of ok_val");
        std::env::remove_var("SSHBOSS_TEST_PARAM_VAR");
        assert_eq!(
            censored_for_log("open sftp://alice:s3cr3t@example.com/ -passphrase=mykey"),
            "open sftp://alice:***@example.com/ -passphrase=***"
        );
    }
}

//! OpenSSH `~/.ssh/config`, FileZilla `sitemanager.xml`, PuTTY session
//! (`.reg` and `~/.putty/sessions`), and `rclone.conf` session importers.

use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sshboss_crypto::encoding::percent_decode;
use crate::session_store::unescape_backslashes;
use sshboss_types::{ImportReport, ImportedSite, ProtocolScheme};

const MAX_IMPORT_ENTRIES: usize = 500;
const MAX_XML_BYTES: usize = 2 * 1024 * 1024;
const MAX_INCLUDE_DEPTH: usize = 3;
const MAX_INCLUDE_FILES: usize = 64;
const MAX_INCLUDE_FILE_BYTES: usize = 256 * 1024;

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// A directory path from an untrusted import source: control characters
/// make it unusable, so it is dropped rather than stored.
fn clean_imported_dir(dir: String) -> String {
    if has_control_char(&dir) {
        String::new()
    } else {
        dir
    }
}

fn split_ssh_config_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '#' && !in_quotes {
            break;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch.is_ascii_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn expand_tilde(raw: &str, home_dir: Option<&Path>) -> String {
    if let (Some(rest), Some(home)) = (raw.strip_prefix("~/"), home_dir) {
        return home.join(rest).to_string_lossy().into_owned();
    }
    raw.to_string()
}

fn expand_openssh_tokens(
    raw: &str,
    alias: &str,
    host: &str,
    port: u16,
    user: &str,
    home_dir: Option<&Path>,
) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let effective_user = if user.is_empty() {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_default()
    } else {
        user.to_string()
    };
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                Some('h') => {
                    chars.next();
                    out.push_str(host);
                }
                Some('n') => {
                    chars.next();
                    out.push_str(alias);
                }
                Some('p') => {
                    chars.next();
                    out.push_str(&port.to_string());
                }
                Some('r') if !effective_user.is_empty() => {
                    chars.next();
                    out.push_str(&effective_user);
                }
                Some('d') if home_dir.is_some() => {
                    chars.next();
                    out.push_str(&home_dir.unwrap().to_string_lossy());
                }
                _ => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn resolve_ssh_include_files(
    patterns: &[String],
    home_dir: Option<&Path>,
    included_budget: &mut usize,
) -> Vec<String> {
    let Some(home) = home_dir else {
        return Vec::new();
    };
    let Ok(canon_home) = std::fs::canonicalize(home) else {
        return Vec::new();
    };
    let ssh_dir = home.join(".ssh");
    let mut contents = Vec::new();
    for raw_pat in patterns {
        if *included_budget >= MAX_INCLUDE_FILES || has_control_char(raw_pat) {
            break;
        }
        let expanded = if raw_pat.starts_with("~/") {
            home.join(&raw_pat[2..])
        } else {
            let p = Path::new(raw_pat);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                ssh_dir.join(p)
            }
        };
        let Some(file_pat) = expanded.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(parent_dir) = expanded.parent() else {
            continue;
        };
        if parent_dir.to_string_lossy().contains(['*', '?']) {
            continue;
        }
        let Ok(canon_parent) = std::fs::canonicalize(parent_dir) else {
            continue;
        };
        if !canon_parent.starts_with(&canon_home) {
            continue;
        }
        let mut matched_paths = Vec::new();
        if file_pat.contains(['*', '?']) {
            let Ok(entries) = std::fs::read_dir(&canon_parent) else {
                continue;
            };
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if crate::filemask::matches_wildcard(file_pat, &name) {
                    matched_paths.push(entry.path());
                }
            }
            matched_paths.sort();
        } else {
            matched_paths.push(canon_parent.join(file_pat));
        }
        for candidate in matched_paths {
            if *included_budget >= MAX_INCLUDE_FILES {
                break;
            }
            let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
                continue;
            };
            if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_INCLUDE_FILE_BYTES as u64 {
                continue;
            }
            let Ok(canon_file) = std::fs::canonicalize(&candidate) else {
                continue;
            };
            if !canon_file.starts_with(&canon_home) {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&canon_file) {
                *included_budget += 1;
                contents.push(text);
            }
        }
    }
    contents
}

fn parse_proxy_jump_spec(raw: &str) -> Option<(Option<String>, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || has_control_char(trimmed) {
        return None;
    }
    // Multi-hop chains cannot be represented faithfully by a single jump tunnel.
    if trimmed.contains(',') {
        return None;
    }
    let (user_opt, host_port) = if let Some((u, rest)) = trimmed.rsplit_once('@') {
        // A malformed authority must not be reinterpreted as another host or
        // as the current user: that can change the route the user requested.
        if u.is_empty() || u.contains('@') || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        (Some(u.to_string()), rest)
    } else {
        (None, trimmed)
    };
    let (host, port_opt) = if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((ipv6, tail)) = rest.split_once(']') {
            if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
                return None;
            }
            let port = if let Some(p_str) = tail.strip_prefix(':') {
                Some(p_str.parse::<u16>().ok().filter(|p| *p > 0)?)
            } else if tail.is_empty() {
                None
            } else {
                return None;
            };
            (format!("[{ipv6}]"), port)
        } else {
            return None;
        }
    } else if host_port.matches(':').count() == 1 {
        let (h, p_str) = host_port.split_once(':').unwrap();
        let p = p_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        (h.trim().to_string(), Some(p))
    } else {
        // Multiple unbracketed colons are valid only as a bare IPv6 address;
        // do not mistake an invalid authority for a different jump target.
        if host_port.contains(':') && host_port.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (host_port.to_string(), None)
    };
    if host.is_empty() || host == "*" || host.chars().any(|c|
        c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '\\' | '?' | '#' | '*')) {
        return None;
    }
    Some((user_opt, host, port_opt))
}

/// Parses an OpenSSH `~/.ssh/config` file into `ImportedSite` entries,
/// expanding multi-alias `Host` blocks, `ProxyJump`, `ProxyCommand` (`%h`/`%p`/`%r`),
/// and safe `Include` files under `home_dir`. Global, wildcard `Host` and
/// evaluable `Match` blocks contribute settings with OpenSSH's
/// first-obtained-value rule, so `Host *` defaults and `Match host …`
/// overrides apply to the aliases they match. A `Match` block whose
/// criteria cannot be evaluated here (`exec`, `canonical`, `final`, …)
/// is never executed or applied: when its evaluable criteria could match
/// an alias and it sets a directive this importer carries, that alias is
/// skipped with an explicit reason instead of silently importing with
/// the wrong settings. `exec` commands from an imported file are never
/// run, so an uploaded configuration cannot execute code at import time.
pub fn parse_openssh_config(text: &str, home_dir: Option<&Path>) -> ImportReport {
    #[derive(Clone, Default)]
    struct MatchCriteria {
        /// `(key, negated, patterns)` for the evaluable keys `host`,
        /// `originalhost`, `user` and `localuser`.
        checks: Vec<(String, bool, Vec<String>)>,
        /// A criterion this importer cannot evaluate (`exec`, `canonical`,
        /// `final`, …): the block never applies, and an alias it could
        /// still match is skipped when it sets a carried directive (see
        /// the resolution loop below).
        unknown: bool,
    }

    #[derive(Clone, Default)]
    struct PendingBlock {
        /// Directives seen before the first `Host`/`Match` header: like
        /// `Host *`, they apply to every alias.
        global: bool,
        /// Plain (non-pattern) names declared by a `Host` header; only
        /// these become imported sites.
        aliases: Vec<String>,
        /// Every pattern of a `Host` header, wildcards and negations
        /// included, used to decide which aliases the block applies to.
        host_patterns: Vec<String>,
        match_criteria: Option<MatchCriteria>,
        hostname: Option<String>,
        user: Option<String>,
        port: Option<String>,
        identity_file: Option<String>,
        proxy_jump: Option<String>,
        proxy_command: Option<String>,
    }

    /// OpenSSH pattern-list semantics: the value matches when some
    /// non-negated pattern matches and no negated pattern does.
    fn ssh_pattern_list_matches(patterns: &[String], value: &str) -> bool {
        let mut matched = false;
        for pattern in patterns {
            if let Some(negated) = pattern.strip_prefix('!') {
                if crate::filemask::matches_wildcard_icase(negated, value) {
                    return false;
                }
            } else if crate::filemask::matches_wildcard_icase(pattern, value) {
                matched = true;
            }
        }
        matched
    }

    fn parse_match_criteria(tokens: &[String]) -> MatchCriteria {
        let mut criteria = MatchCriteria::default();
        let mut index = 0;
        while index < tokens.len() {
            let lower = tokens[index].to_ascii_lowercase();
            let (negated, key) = match lower.strip_prefix('!') {
                Some(rest) => (true, rest.to_string()),
                None => (false, lower),
            };
            match key.as_str() {
                "all" => {
                    if negated {
                        criteria.checks.push(("__never__".to_string(), false, Vec::new()));
                    }
                    index += 1;
                }
                "host" | "originalhost" | "user" | "localuser" => {
                    let Some(patterns) = tokens.get(index + 1) else {
                        criteria.unknown = true;
                        break;
                    };
                    criteria.checks.push((
                        key,
                        negated,
                        patterns.split(',').map(|p| p.to_string()).collect(),
                    ));
                    index += 2;
                }
                _ => {
                    // Unevaluable, but keep collecting the evaluable checks
                    // that follow: criteria are ANDed, so a later check
                    // that does not match proves the block cannot apply.
                    // Known one-argument criteria skip their argument;
                    // anything else is treated as argument-less (missing a
                    // check can only over-block, never under-block).
                    criteria.unknown = true;
                    index += match key.as_str() {
                        "exec" | "localnetwork" | "tagged" | "command" => 2,
                        _ => 1,
                    };
                }
            }
        }
        criteria
    }

    /// The evaluable checks only, ignoring any unevaluable criterion.
    /// `Match` criteria are ANDed, so when this is false the block cannot
    /// apply to the alias no matter what the unevaluable part would say.
    fn evaluable_part_matches(
        criteria: &MatchCriteria,
        alias: &str,
        user: &str,
        local_user: &str,
    ) -> bool {
        criteria.checks.iter().all(|(key, negated, patterns)| {
            let result = match key.as_str() {
                "host" | "originalhost" => ssh_pattern_list_matches(patterns, alias),
                "user" => ssh_pattern_list_matches(patterns, user),
                "localuser" => ssh_pattern_list_matches(patterns, local_user),
                _ => false,
            };
            result != *negated
        })
    }

    fn match_criteria_matches(
        criteria: &MatchCriteria,
        alias: &str,
        user: &str,
        local_user: &str,
    ) -> bool {
        !criteria.unknown && evaluable_part_matches(criteria, alias, user, local_user)
    }

    fn block_applies(block: &PendingBlock, alias: &str, user: &str, local_user: &str) -> bool {
        if block.global {
            return true;
        }
        if let Some(criteria) = &block.match_criteria {
            return match_criteria_matches(criteria, alias, user, local_user);
        }
        ssh_pattern_list_matches(&block.host_patterns, alias)
    }

    fn ensure_current(current: &mut Option<PendingBlock>) -> &mut PendingBlock {
        current.get_or_insert_with(|| PendingBlock {
            global: true,
            ..PendingBlock::default()
        })
    }

    fn flush_block(
        blk: Option<PendingBlock>,
        home_dir: Option<&Path>,
        out: &mut ImportReport,
        aliases: &[ImportedSite],
        declared: &std::collections::HashSet<String>,
        routed: &std::collections::HashSet<String>,
        nested_jumps: &std::collections::HashMap<String, Option<String>>,
        blocked_aliases: &std::collections::HashMap<String, String>,
    ) {
        let Some(block) = blk else { return };
        for alias in block.aliases {
            if out.imported.len() >= MAX_IMPORT_ENTRIES {
                return;
            }
            if let Some(reason) = blocked_aliases.get(&alias.to_ascii_lowercase()) {
                out.skip(alias, reason.clone());
                continue;
            }
            let raw_host = block
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&alias);
            let host = expand_openssh_tokens(raw_host, &alias, &alias, 22, "", home_dir);
            if host.is_empty() || has_control_char(&host) || host.contains('%') {
                out.skip(alias, "Invalid HostName".to_string());
                continue;
            }
            let port = match block.port.as_deref() {
                None | Some("") => 22u16,
                Some(raw_p) => match raw_p.parse::<u16>() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        out.skip(alias, format!("Invalid Port: {raw_p}"));
                        continue;
                    }
                },
            };
            let username = block.user.clone().unwrap_or_default();
            if has_control_char(&username) {
                out.skip(alias, "Invalid User".to_string());
                continue;
            }
            let mut private_key = None;
            if let Some(raw_key) = block.identity_file.as_deref().filter(|s| !s.is_empty()) {
                let expanded_tok =
                    expand_openssh_tokens(raw_key, &alias, &host, port, &username, home_dir);
                if !expanded_tok.contains('%') {
                    let expanded = expand_tilde(&expanded_tok, home_dir);
                    if !has_control_char(&expanded) {
                        private_key = Some(expanded);
                    }
                }
            }
            // OpenSSH applies the first of ProxyJump and ProxyCommand. This
            // parser does not preserve directive ordering, so importing both
            // would risk using a different route from the source configuration.
            if block.proxy_jump.as_deref().is_some_and(|v| !v.trim().is_empty())
                && block.proxy_command.as_deref().is_some_and(|v| !v.trim().is_empty()) {
                out.skip(
                    alias,
                    "Both ProxyJump and ProxyCommand are set; their effective order cannot be imported safely".to_string(),
                );
                continue;
            }
            let mut tunnel_host = None;
            let mut tunnel_port = None;
            let mut tunnel_username = None;
            let mut tunnel_private_key = None;
            let mut tunnel_prior_hops = None;
            if let Some(ref pj) = block.proxy_jump {
                if !pj.trim().eq_ignore_ascii_case("none") && !pj.trim().is_empty() {
                    let mut parts: Vec<String> = pj.split(',').map(str::to_owned).collect();
                    let mut expanded_aliases = std::collections::HashSet::new();
                    let mut expansion_error = false;
                    // A single jump alias may itself declare ProxyJump. Resolve
                    // this chain backwards; cycles or ambiguous/proxy-command
                    // aliases remain rejected. For an explicit list, do not
                    // reinterpret the per-host routes selected by `-J`.
                    if parts.len() == 1 {
                        loop {
                            let Some((_, host, _)) = parse_proxy_jump_spec(&parts[0]) else { break };
                            let alias_name = host.to_ascii_lowercase();
                            if !routed.contains(&alias_name) { break; }
                            if !expanded_aliases.insert(alias_name.clone()) { expansion_error = true; break; }
                            let Some(Some(route)) = nested_jumps.get(&alias_name) else { expansion_error = true; break };
                            if route.contains(',') || parts.len() >= 8 { expansion_error = true; break; }
                            parts.insert(0, route.clone());
                        }
                    }
                    if parts.len() > 8 {
                        out.skip(
                            format!("{alias} (ProxyJump {pj})"),
                            "At most eight SSH jumps can be imported".to_string(),
                        );
                        continue;
                    }
                    let mut resolved = Vec::with_capacity(parts.len());
                    let mut route_error = expansion_error.then_some("Nested ProxyJump is cyclic, ambiguous or exceeds the supported chain length");
                    for part in &parts {
                        let Some((user, jump_host, port)) = parse_proxy_jump_spec(part) else {
                            route_error = Some("Malformed ProxyJump; site not imported");
                            break;
                        };
                        let alias_name = jump_host.to_ascii_lowercase();
                        if routed.contains(&alias_name) && !expanded_aliases.contains(&alias_name) {
                            route_error = Some("Jump alias itself requires a proxy or jump host; this route cannot be imported safely");
                            break;
                        }
                        if let Some(site) = aliases.iter().find(|s| s.name.eq_ignore_ascii_case(&jump_host)) {
                            resolved.push((site.host.clone(), port.unwrap_or(site.port),
                                user.unwrap_or_else(|| site.username.clone()), site.private_key.clone()));
                        } else if declared.contains(&alias_name) {
                            route_error = Some("Jump alias has invalid or unavailable settings; site not imported");
                            break;
                        } else {
                            resolved.push((jump_host, port.unwrap_or(22), user.unwrap_or_default(), None));
                        }
                    }
                    if let Some(reason) = route_error {
                        out.skip(format!("{alias} (ProxyJump {pj})"), reason.to_string());
                        continue;
                    }
                    if let Some((last_host, last_port, last_user, last_key)) = resolved.pop() {
                        tunnel_host = Some(last_host);
                        tunnel_port = Some(last_port);
                        if !last_user.is_empty() { tunnel_username = Some(last_user); }
                        tunnel_private_key = last_key;
                    }
                    if !resolved.is_empty() {
                        // OpenSSH config does not contain verified host-key pins.
                        // Persist an explicitly incomplete chain: connection is
                        // refused until the user supplies each verified pin.
                        let user_default = sshboss_platform::terminal::current_username();
                        let preceding: Vec<_> = resolved.into_iter().map(|(host, port, user, key)| {
                            let mut hop = serde_json::json!({"host": host, "port": port,
                                "username": if user.is_empty() { user_default.clone() } else { user }, "hostkey": ""});
                            if let Some(path) = key { hop["keyfile"] = serde_json::json!(path); }
                            hop
                        }).collect();
                        tunnel_prior_hops = Some(serde_json::to_string(&preceding).expect("JSON values serialize"));
                    }
                }
            }
            let proxy_command = block
                .proxy_command
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(|raw_cmd| {
                    expand_openssh_tokens(raw_cmd, &alias, &host, port, &username, home_dir)
                })
                .filter(|cmd| !has_control_char(cmd));

            out.imported.push(ImportedSite {
                private_key: private_key,
                tunnel_host: tunnel_host,
                tunnel_port: tunnel_port,
                tunnel_username: tunnel_username,
                tunnel_private_key: tunnel_private_key,
                tunnel_prior_hops: tunnel_prior_hops,
                proxy_command: proxy_command,
                ..ImportedSite::new("openssh", alias, ProtocolScheme::Sftp, host, port, username)
            });
        }
    }

    fn parse_text_recursive(
        text: &str,
        home_dir: Option<&Path>,
        depth: usize,
        included_budget: &mut usize,
        current: &mut Option<PendingBlock>,
        blocks: &mut Vec<PendingBlock>,
        report: &mut ImportReport,
    ) {
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, val_tokens) = if let Some((lhs, rhs)) = line.split_once('=') {
                let k = lhs.trim();
                if !k.contains(char::is_whitespace) {
                    (k.to_ascii_lowercase(), split_ssh_config_tokens(rhs))
                } else {
                    let mut toks = split_ssh_config_tokens(line);
                    if toks.len() < 2 {
                        continue;
                    }
                    let first = toks.remove(0).to_ascii_lowercase();
                    (first, toks)
                }
            } else {
                let mut toks = split_ssh_config_tokens(line);
                if toks.len() < 2 {
                    continue;
                }
                let first = toks.remove(0).to_ascii_lowercase();
                (first, toks)
            };
            if val_tokens.is_empty() {
                continue;
            }

            match key.as_str() {
                "host" => {
                    if let Some(block) = current.take() { blocks.push(block); }
                    // Every pattern is retained for matching; only plain
                    // names become imported sites of their own.
                    let plain = val_tokens
                        .iter()
                        .filter(|tok| !tok.contains(['*', '?', '!']) && !has_control_char(tok))
                        .cloned()
                        .collect();
                    *current = Some(PendingBlock {
                        aliases: plain,
                        host_patterns: val_tokens.clone(),
                        ..PendingBlock::default()
                    });
                }
                "match" => {
                    if let Some(block) = current.take() { blocks.push(block); }
                    *current = Some(PendingBlock {
                        match_criteria: Some(parse_match_criteria(&val_tokens)),
                        ..PendingBlock::default()
                    });
                }
                "include" => {
                    if depth < MAX_INCLUDE_DEPTH {
                        let included =
                            resolve_ssh_include_files(&val_tokens, home_dir, included_budget);
                        if !included.is_empty() {
                            for sub_text in included {
                                parse_text_recursive(
                                    &sub_text,
                                    home_dir,
                                    depth + 1,
                                    included_budget,
                                    current,
                                    blocks,
                                    report,
                                );
                            }
                            continue;
                        }
                    }
                    report.skip(
                        format!("Include {}", val_tokens.join(" ")),
                        "Include directives matched no readable files under ~/.ssh" .to_string(),
                    );
                }
                "hostname" => {
                    ensure_current(current).hostname.get_or_insert_with(|| val_tokens[0].clone());
                }
                "user" => {
                    ensure_current(current).user.get_or_insert_with(|| val_tokens[0].clone());
                }
                "port" => {
                    ensure_current(current).port.get_or_insert_with(|| val_tokens[0].clone());
                }
                "identityfile" => {
                    let value = val_tokens.join(" ");
                    ensure_current(current).identity_file.get_or_insert(value);
                }
                "proxyjump" => {
                    let value = val_tokens.join(" ");
                    ensure_current(current).proxy_jump.get_or_insert(value);
                }
                "proxycommand" => {
                    let value = val_tokens.join(" ");
                    ensure_current(current).proxy_command.get_or_insert(value);
                }
                _ => {}
            }
        }
    }

    let mut report = ImportReport::default();
    let mut current: Option<PendingBlock> = None;
    let mut included_budget = 0usize;
    let mut blocks = Vec::new();
    parse_text_recursive(
        text,
        home_dir,
        0,
        &mut included_budget,
        &mut current,
        &mut blocks,
        &mut report,
    );
    if let Some(block) = current { blocks.push(block); }

    // Resolve each declared alias against every block in order, keeping
    // the first value obtained for each directive (OpenSSH's rule). The
    // scan is single-pass like OpenSSH's: a `Match user …` criterion
    // tests the login name obtained from the blocks before it, or the
    // local user name while no User directive has applied yet. A block
    // with unevaluable criteria (`exec`, `canonical`, …) never applies:
    // when its evaluable part could still match the alias and it carries
    // a directive not already obtained, the alias is blocked below and
    // skipped with a reason instead of importing possibly-wrong settings.
    let local_user = sshboss_platform::terminal::current_username();
    let mut effective_blocks: Vec<PendingBlock> = Vec::new();
    let mut blocked_aliases: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut seen_aliases = std::collections::HashSet::new();
    for block in &blocks {
        for alias in &block.aliases {
            if !seen_aliases.insert(alias.to_ascii_lowercase()) {
                continue;
            }
            let mut effective = PendingBlock {
                aliases: vec![alias.clone()],
                ..PendingBlock::default()
            };
            let mut blocked_directives: Vec<&'static str> = Vec::new();
            for candidate in &blocks {
                let criteria_user = effective.user.clone().unwrap_or_else(|| local_user.clone());
                if let Some(criteria) = &candidate.match_criteria {
                    if criteria.unknown {
                        if evaluable_part_matches(criteria, alias, &criteria_user, &local_user) {
                            let carried: [(&'static str, &Option<String>, &Option<String>); 6] = [
                                ("HostName", &candidate.hostname, &effective.hostname),
                                ("User", &candidate.user, &effective.user),
                                ("Port", &candidate.port, &effective.port),
                                ("IdentityFile", &candidate.identity_file, &effective.identity_file),
                                ("ProxyJump", &candidate.proxy_jump, &effective.proxy_jump),
                                ("ProxyCommand", &candidate.proxy_command, &effective.proxy_command),
                            ];
                            for (name, value, obtained) in carried {
                                if value.is_some() && obtained.is_none() && !blocked_directives.contains(&name) {
                                    blocked_directives.push(name);
                                }
                            }
                        }
                        continue;
                    }
                }
                if !block_applies(candidate, alias, &criteria_user, &local_user) {
                    continue;
                }
                if effective.hostname.is_none() { effective.hostname = candidate.hostname.clone(); }
                if effective.user.is_none() { effective.user = candidate.user.clone(); }
                if effective.port.is_none() { effective.port = candidate.port.clone(); }
                if effective.identity_file.is_none() { effective.identity_file = candidate.identity_file.clone(); }
                if effective.proxy_jump.is_none() { effective.proxy_jump = candidate.proxy_jump.clone(); }
                if effective.proxy_command.is_none() { effective.proxy_command = candidate.proxy_command.clone(); }
            }
            if !blocked_directives.is_empty() {
                blocked_aliases.insert(
                    alias.to_ascii_lowercase(),
                    format!(
                        "A Match block with criteria this importer cannot evaluate (such as exec or canonical) may set {}; resolve it manually before importing this site",
                        blocked_directives.join(", ")
                    ),
                );
            }
            effective_blocks.push(effective);
        }
    }

    // A first pass builds an order-independent alias index. Never fall back to
    // literal DNS when a declared alias was invalid or needs another route.
    let mut declared = std::collections::HashSet::new();
    let mut routed = std::collections::HashSet::new();
    let mut nested_jumps: std::collections::HashMap<String, Option<String>> = std::collections::HashMap::new();
    for block in &effective_blocks {
        let has_route = [&block.proxy_jump, &block.proxy_command].iter().any(|value| {
            value.as_deref().is_some_and(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("none"))
        });
        for alias in &block.aliases {
            let name = alias.to_ascii_lowercase();
            let unique = declared.insert(name.clone());
            let nested = if unique && block.proxy_command.is_none() {
                block.proxy_jump.as_ref().filter(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("none")).cloned()
            } else { None };
            nested_jumps.insert(name.clone(), nested);
            if has_route { routed.insert(name); }
        }
    }
    let mut index = ImportReport::default();
    for block in &effective_blocks {
        let mut base = block.clone();
        base.proxy_jump = None;
        base.proxy_command = None;
        flush_block(Some(base), home_dir, &mut index, &[], &declared, &routed, &nested_jumps, &blocked_aliases);
    }
    for block in effective_blocks {
        flush_block(Some(block), home_dir, &mut report, &index.imported, &declared, &routed, &nested_jumps, &blocked_aliases);
    }
    report
}

/// Decodes FileZilla's length-prefixed `<RemoteDir>` format
/// (`"1 0 3 srv 4 data"` -> `"/srv/data"`).
pub fn decode_filezilla_remote_dir(encoded: &str) -> String {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.len() < 3 {
        return String::new();
    }
    let Ok(prefix_len) = parts[1].parse::<usize>() else {
        return String::new();
    };
    let mut idx = 2usize;
    if prefix_len > 0 {
        idx += 1;
    }
    let mut segments = Vec::new();
    while idx + 1 < parts.len() {
        let Ok(seg_len) = parts[idx].parse::<usize>() else {
            break;
        };
        idx += 1;
        let mut seg = parts[idx].to_string();
        while seg.chars().count() < seg_len && idx + 1 < parts.len() {
            idx += 1;
            seg.push(' ');
            seg.push_str(parts[idx]);
        }
        segments.push(seg);
        idx += 1;
    }
    if segments.is_empty() {
        String::new()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn element_text(node: roxmltree::Node<'_, '_>) -> String {
    node.children()
        .filter(|c| c.is_text())
        .filter_map(|c| c.text())
        .collect::<String>()
        .trim()
        .to_string()
}

fn child_text(parent: roxmltree::Node<'_, '_>, tag: &str) -> String {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case(tag))
        .map(element_text)
        .unwrap_or_default()
}

/// Parses a FileZilla `sitemanager.xml` export while blocking XXE (`<!DOCTYPE` /
/// `<!ENTITY`) and mapping protocols (`0`->`ftp`, `1`->`sftp`, `3`->`ftpes`, `4`->`ftps`).
pub fn parse_filezilla_xml(text: &str) -> Result<ImportReport, String> {
    if text.len() > MAX_XML_BYTES {
        return Err("XML file exceeds 2 MiB safety limit".to_string());
    }
    let lower_head = text.to_ascii_lowercase();
    if lower_head.contains("<!doctype") || lower_head.contains("<!entity") {
        return Err("DOCTYPE and ENTITY declarations are not allowed in FileZilla XML".to_string());
    }
    let doc = roxmltree::Document::parse(text)
        .map_err(|err| format!("Invalid XML syntax: {err}"))?;
    let root = doc.root_element();
    let root_tag = root.tag_name().name();
    if !root_tag.eq_ignore_ascii_case("FileZilla3")
        && !root_tag.eq_ignore_ascii_case("FileZillaServer")
    {
        return Err(format!("Not a FileZilla Site Manager export (<{root_tag}>)"));
    }

    let mut report = ImportReport::default();
    for server in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("Server"))
    {
        if report.imported.len() >= MAX_IMPORT_ENTRIES {
            break;
        }
        let host = child_text(server, "Host");
        let name = {
            let n = child_text(server, "Name");
            if n.is_empty() {
                host.clone()
            } else {
                n
            }
        };
        if host.is_empty() || has_control_char(&host) || has_control_char(&name) {
            report.skip(
                if name.is_empty() { "(unnamed)".to_string() } else { name },
                "Missing or invalid Host".to_string(),
            );
            continue;
        }

        let proto_code = child_text(server, "Protocol");
        let protocol = match proto_code.as_str() {
            "" | "0" => ProtocolScheme::Ftp,
            "1" => ProtocolScheme::Sftp,
            "3" => ProtocolScheme::Ftpes,
            "4" => ProtocolScheme::Ftps,
            other => {
                report.skip(name, format!("Unsupported FileZilla Protocol code: {other}"));
                continue;
            }
        };

        let port_raw = child_text(server, "Port");
        let port = if port_raw.is_empty() {
            protocol.default_port()
        } else {
            match port_raw.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    report.skip(name, format!("Invalid Port: {port_raw}"));
                    continue;
                }
            }
        };

        let logon_type = child_text(server, "Logontype");
        let mut username = child_text(server, "User");
        if username.is_empty() && (logon_type == "0" || protocol == ProtocolScheme::Ftp) {
            username = "anonymous".to_string();
        }
        if has_control_char(&username) {
            report.skip(name, "Invalid User".to_string());
            continue;
        }

        let mut password = None;
        if let Some(pass_el) = server
            .children()
            .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("Pass"))
        {
            let enc = pass_el
                .attribute("encoding")
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let raw_pass = element_text(pass_el);
            if !raw_pass.is_empty() {
                password = match enc.as_str() {
                    "base64" => BASE64
                        .decode(raw_pass.as_bytes())
                        .ok()
                        .and_then(|bytes| String::from_utf8(bytes).ok()),
                    "crypt" => None,
                    _ => Some(raw_pass),
                };
            }
        }

        let keyfile = child_text(server, "Keyfile");
        let private_key = if !keyfile.is_empty() && !has_control_char(&keyfile) {
            Some(keyfile)
        } else {
            None
        };
        let remote_dir = decode_filezilla_remote_dir(&child_text(server, "RemoteDir"));
        let local_dir = child_text(server, "LocalDir");

        report.imported.push(ImportedSite {
            password: password,
            private_key: private_key,
            remote_directory: clean_imported_dir(remote_dir),
            local_directory: clean_imported_dir(local_dir),
            ..ImportedSite::new("filezilla", name, protocol, host, port, username)
        });
    }

    Ok(report)
}

/// Decodes one BOM-stripped UTF-16 body, converting each two-byte unit with
/// `unit` (`u16::from_le_bytes` / `u16::from_be_bytes`).
fn decode_utf16_import(
    body: &[u8],
    label: &str,
    unit: fn([u8; 2]) -> u16,
) -> Result<zeroize::Zeroizing<String>, String> {
    if body.len() % 2 != 0 {
        return Err(format!(
            "The UTF-16{label} import source has an odd byte length."
        ));
    }
    let units = body.chunks_exact(2).map(|pair| unit([pair[0], pair[1]]));
    let mut decoded = String::with_capacity(body.len() / 2);
    for ch in char::decode_utf16(units) {
        decoded.push(ch.map_err(|_| "The import source contains invalid UTF-16.".to_string())?);
    }
    Ok(zeroize::Zeroizing::new(decoded))
}

/// Decodes UTF-8 or UTF-16LE/BE (BOM-prefixed, as written by `.reg` exports)
/// import bytes into a zeroizing string.
pub fn decode_import_text_bytes(bytes: &[u8]) -> Result<zeroize::Zeroizing<String>, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16_import(&bytes[2..], "LE", u16::from_le_bytes);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16_import(&bytes[2..], "BE", u16::from_be_bytes);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "The import source is not UTF-8.".to_string())?;
    Ok(zeroize::Zeroizing::new(text.strip_prefix('\u{feff}').unwrap_or(text).to_string()))
}

fn unescape_reg_string(raw: &str) -> String {
    unescape_backslashes(raw, |ch| matches!(ch, '\\' | '"').then_some(ch))
}

fn expand_putty_proxy_command(template: &str, host: &str, port: u16, user: &str) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 1..];
        if let Some(tail) = after.strip_prefix('%') {
            out.push('%');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("host") {
            out.push_str(host);
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("port") {
            out.push_str(&port.to_string());
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("user") {
            out.push_str(user);
            rest = tail;
        } else {
            out.push('%');
            rest = after;
        }
    }
    out.push_str(rest);
    let mut trimmed = out.as_str();
    while let Some(next) = trimmed
        .strip_suffix("\\n")
        .or_else(|| trimmed.strip_suffix("\\r"))
        .or_else(|| trimmed.strip_suffix('\n'))
        .or_else(|| trimmed.strip_suffix('\r'))
    {
        trimmed = next;
    }
    trimmed.trim().to_string()
}

#[derive(Default)]
struct PuttyBlock {
    name: String,
    protocol: Option<String>,
    host_name: Option<String>,
    port_number: Option<u32>,
    user_name: Option<String>,
    public_key_file: Option<String>,
    proxy_method: Option<u32>,
    proxy_telnet_command: Option<String>,
}

/// Whether one more site may be imported under `name`; a refusal is recorded.
fn accepts_import(report: &mut ImportReport, name: &str) -> bool {
    let (label, reason) = if report.imported.len() >= MAX_IMPORT_ENTRIES {
        (name, format!("Exceeded maximum of {MAX_IMPORT_ENTRIES} imported sites"))
    } else if has_control_char(name) {
        ("invalid-name", "Name contains control characters".to_string())
    } else {
        return true;
    };
    report.skip(label.to_string(), reason);
    false
}

fn flush_putty_block(blk: Option<PuttyBlock>, report: &mut ImportReport) {
    let Some(blk) = blk else {
        return;
    };
    let name = blk.name.trim().to_string();
    if name.is_empty() || name.eq_ignore_ascii_case("Default Settings") {
        return;
    }
    if !accepts_import(report, &name) {
        return;
    }
    let proto = blk
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ssh");
    // PuTTY's own Telnet sessions import as Telnet sessions: the protocol
    // exists here, so only the ones this build cannot drive are skipped.
    let is_telnet = proto.eq_ignore_ascii_case("telnet");
    if !proto.eq_ignore_ascii_case("ssh") && !is_telnet {
        report.skip(name, format!("Unsupported PuTTY protocol '{proto}'"));
        return;
    }
    let default_port: u32 = if is_telnet { 23 } else { 22 };
    let raw_host = blk.host_name.unwrap_or_default().trim().to_string();
    if raw_host.is_empty() {
        report.skip(name, "Missing HostName".to_string());
        return;
    }
    let mut username = blk.user_name.unwrap_or_default().trim().to_string();
    let host = if let Some((u, h)) = raw_host.rsplit_once('@') {
        if username.is_empty() && !u.trim().is_empty() {
            username = u.trim().to_string();
        }
        h.trim().to_string()
    } else {
        raw_host
    };
    if host.is_empty() || has_control_char(&host) || has_control_char(&username) {
        report.skip(
            name,
            "HostName or UserName is empty or contains control characters".to_string(),
        );
        return;
    }
    let port_u32 = blk.port_number.unwrap_or(default_port);
    let port = if port_u32 == 0 {
        default_port as u16
    } else if let Ok(p) = u16::try_from(port_u32) {
        p
    } else {
        report.skip(name, format!("Invalid PortNumber {port_u32}"));
        return;
    };
    let private_key = blk
        .public_key_file
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !has_control_char(s));
    let proxy_command = if blk.proxy_method == Some(5) {
        blk.proxy_telnet_command
            .map(|cmd| expand_putty_proxy_command(cmd.trim(), &host, port, &username))
            .filter(|cmd| !cmd.is_empty() && !has_control_char(cmd))
    } else {
        None
    };

    // A Telnet session has no key and no private-key login: the fields that
    // only mean something for SSH are not carried into it.
    let (scheme, private_key) = if is_telnet {
        (ProtocolScheme::Telnet, None)
    } else {
        (ProtocolScheme::Sftp, private_key)
    };
    report.imported.push(ImportedSite {
        private_key,
        proxy_command,
        ..ImportedSite::new("putty", name, scheme, host, port, username)
    });
}

fn apply_putty_kv(blk: &mut PuttyBlock, key: &str, str_val: Option<String>, dword_val: Option<u32>) {
    match key.to_ascii_lowercase().as_str() {
        "protocol" => blk.protocol = str_val,
        "hostname" => blk.host_name = str_val,
        "username" => blk.user_name = str_val,
        "publickeyfile" => blk.public_key_file = str_val,
        "proxycommand" | "proxytelnetcommand" => blk.proxy_telnet_command = str_val,
        "portnumber" => {
            blk.port_number = dword_val.or_else(|| str_val.and_then(|v| v.trim().parse::<u32>().ok()));
        }
        "proxymethod" => {
            blk.proxy_method =
                dword_val.or_else(|| str_val.and_then(|v| v.trim().parse::<u32>().ok()));
        }
        _ => {}
    }
}

/// Parses PuTTY sessions from either an exported `.reg` file (`\SimonTatham\PuTTY\Sessions\<name>`)
/// or a single Unix `~/.putty/sessions/<name>` key=value session file.
pub fn parse_putty_sessions(text: &str, fallback_name: Option<&str>) -> Result<ImportReport, String> {
    if text.len() > MAX_XML_BYTES {
        return Err("PuTTY session file exceeds 2 MiB limit.".to_string());
    }
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let is_reg = clean.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("Windows Registry Editor")
            || trimmed.starts_with("REGEDIT4")
            || (trimmed.starts_with('[')
                && trimmed.ends_with(']')
                && trimmed
                    .to_ascii_lowercase()
                    .contains("\\simontatham\\putty\\sessions\\"))
    });

    let mut report = ImportReport::default();
    if is_reg {
        const MARKER: &str = "\\simontatham\\putty\\sessions\\";
        let mut current: Option<PuttyBlock> = None;
        let mut joined_lines: Vec<String> = Vec::new();
        for raw_line in clean.lines() {
            let line = raw_line.trim_end_matches('\r');
            if let Some(prev) = joined_lines.last_mut() {
                if prev.ends_with('\\') && !prev.ends_with("\\\\") {
                    prev.pop();
                    prev.push_str(line.trim_start());
                    continue;
                }
            }
            joined_lines.push(line.to_string());
        }
        for raw_line in &joined_lines {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                flush_putty_block(current.take(), &mut report);
                let lower = inner.to_ascii_lowercase();
                if let Some(pos) = lower.find(MARKER) {
                    let encoded = &inner[pos + MARKER.len()..];
                    if !encoded.is_empty() && !encoded.contains('\\') {
                        current = Some(PuttyBlock {
                            name: percent_decode(encoded),
                            ..PuttyBlock::default()
                        });
                    }
                }
                continue;
            }
            let Some(blk) = current.as_mut() else {
                continue;
            };
            if let Some(rest) = trimmed.strip_prefix('"') {
                let Some((key, after_key)) = rest.split_once("\"=") else {
                    continue;
                };
                let rhs = after_key.trim();
                if let Some(dword_hex) = rhs.strip_prefix("dword:") {
                    if let Ok(val) = u32::from_str_radix(dword_hex.trim(), 16) {
                        apply_putty_kv(blk, key, None, Some(val));
                    }
                } else if let Some(str_inner) = rhs.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                {
                    apply_putty_kv(blk, key, Some(unescape_reg_string(str_inner)), None);
                }
            }
        }
        flush_putty_block(current, &mut report);
    } else {
        let session_name = percent_decode(fallback_name.unwrap_or("putty-session").trim());
        let mut blk = PuttyBlock {
            name: session_name,
            ..PuttyBlock::default()
        };
        let mut saw_kv = false;
        for raw_line in clean.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            saw_kv = true;
            apply_putty_kv(&mut blk, key.trim(), Some(val.trim().to_string()), None);
        }
        if !saw_kv {
            return Err("Unrecognized PuTTY session format.".to_string());
        }
        flush_putty_block(Some(blk), &mut report);
    }
    Ok(report)
}

/// Reads all Unix PuTTY session files from `~/.putty/sessions` in deterministic
/// order, returning the combined report and a SHA-256 hex digest over file names and contents.
pub fn read_putty_sessions_dir(dir: &Path) -> Result<(ImportReport, String), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("Cannot open PuTTY sessions directory: {e}"))?;
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        files.push((name, entry.path()));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut report = ImportReport::default();
    let mut digest_buf: Vec<u8> = Vec::new();
    let mut total_bytes = 0usize;
    for (file_name, path) in files.into_iter().take(MAX_IMPORT_ENTRIES + 16) {
        let decoded_name = percent_decode(&file_name);
        if decoded_name.eq_ignore_ascii_case("Default Settings") {
            continue;
        }
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let Ok(Some(raw)) = sshboss_platform::read_capped(file, MAX_INCLUDE_FILE_BYTES) else {
            report.skip(
                decoded_name,
                "Session file could not be read or exceeds 256 KiB".to_string(),
            );
            continue;
        };
        total_bytes = total_bytes.saturating_add(raw.len());
        if total_bytes > MAX_XML_BYTES {
            return Err("PuTTY sessions directory exceeds the 2 MiB limit.".to_string());
        }
        digest_buf.extend_from_slice(file_name.as_bytes());
        digest_buf.push(0);
        digest_buf.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        digest_buf.extend_from_slice(&raw);

        match decode_import_text_bytes(&raw)
            .and_then(|t| parse_putty_sessions(&t, Some(&file_name)))
        {
            Ok(sub) => {
                report.imported.extend(sub.imported);
                report.skipped.extend(sub.skipped);
            }
            Err(reason) => report.skip(decoded_name, reason),
        }
    }
    let fingerprint = sshboss_crypto::digests::sha256_hex(&digest_buf);
    Ok((report, fingerprint))
}

fn parse_webdav_url(raw_url: &str) -> Result<(ProtocolScheme, String, u16, String), String> {
    let trimmed = raw_url.trim();
    let (scheme, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (ProtocolScheme::Davs, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (ProtocolScheme::Dav, 80u16, r)
    } else {
        return Err("WebDAV URL must start with http:// or https://".to_string());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host, port) = if let Some(bracket_rest) = host_port.strip_prefix('[') {
        let Some((ipv6, after)) = bracket_rest.split_once(']') else {
            return Err("Malformed IPv6 WebDAV host".to_string());
        };
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| "Invalid WebDAV port".to_string())?
        } else if after.is_empty() {
            default_port
        } else {
            return Err("Malformed WebDAV authority".to_string());
        };
        (ipv6.to_string(), port)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Invalid WebDAV port".to_string())?;
        (h.to_string(), port)
    } else {
        (host_port.to_string(), default_port)
    };
    if host.trim().is_empty() || has_control_char(&host) {
        return Err("Empty or invalid WebDAV host".to_string());
    }
    let clean_path = path_part
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_string();
    Ok((scheme, host, port, clean_path))
}

/// Parses SFTP, FTP/FTPS/FTPES, and WebDAV remotes from an `rclone.conf` INI file.
pub fn parse_rclone_config(text: &str, home_dir: Option<&Path>) -> Result<ImportReport, String> {
    if text.len() > MAX_XML_BYTES {
        return Err("rclone configuration exceeds 2 MiB limit.".to_string());
    }
    #[derive(Default)]
    struct RcloneSection {
        name: String,
        remote_type: Option<String>,
        host: Option<String>,
        port: Option<String>,
        user: Option<String>,
        key_file: Option<String>,
        url: Option<String>,
        tls: bool,
        explicit_tls: bool,
    }

    fn flush_rclone(sec: Option<RcloneSection>, home_dir: Option<&Path>, report: &mut ImportReport) {
        let Some(sec) = sec else {
            return;
        };
        let name = sec.name.trim().to_string();
        if name.is_empty() {
            return;
        }
        if !accepts_import(report, &name) {
            return;
        }
        let kind = sec.remote_type.unwrap_or_default().trim().to_ascii_lowercase();
        let username = sec.user.unwrap_or_default().trim().to_string();
        if has_control_char(&username) {
            report.skip(name, "Username contains control characters".to_string());
            return;
        }

        match kind.as_str() {
            "sftp" | "ftp" => {
                let host = sec.host.unwrap_or_default().trim().to_string();
                if host.is_empty() || has_control_char(&host) {
                    report.skip(name, "Missing or invalid host".to_string());
                    return;
                }
                let (protocol, default_port) = if kind == "sftp" {
                    (ProtocolScheme::Sftp, 22u16)
                } else if sec.explicit_tls {
                    (ProtocolScheme::Ftpes, 21u16)
                } else if sec.tls {
                    (ProtocolScheme::Ftps, 990u16)
                } else {
                    (ProtocolScheme::Ftp, 21u16)
                };
                let port = match sec.port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw_p) => match raw_p.parse::<u16>().ok().filter(|&p| p > 0) {
                        Some(p) => p,
                        None => {
                            report.skip(name, format!("Invalid port '{raw_p}'"));
                            return;
                        }
                    },
                    None => default_port,
                };
                let private_key = if kind == "sftp" {
                    sec.key_file
                        .map(|k| expand_tilde(k.trim(), home_dir))
                        .filter(|k| !k.is_empty() && !has_control_char(k))
                } else {
                    None
                };
                report.imported.push(ImportedSite {
                    private_key: private_key,
                    ..ImportedSite::new("rclone", name, protocol, host, port, username)
                });
            }
            "webdav" => {
                let raw_url = sec.url.unwrap_or_default();
                let (protocol, host, port, remote_dir) = match parse_webdav_url(&raw_url) {
                    Ok(parsed) => parsed,
                    Err(reason) => {
                        report.skip(name, reason);
                        return;
                    }
                };
                report.imported.push(ImportedSite {
                    remote_directory: clean_imported_dir(remote_dir),
                    ..ImportedSite::new("rclone", name, protocol, host, port, username)
                });
            }
            other => {
                let reason = if other.is_empty() {
                    "Missing rclone remote type".to_string()
                } else {
                    format!("Unsupported rclone remote type '{other}'")
                };
                report.skip(name, reason);
            }
        }
    }

    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = ImportReport::default();
    let mut current: Option<RcloneSection> = None;
    for raw_line in clean.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(sec_name) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush_rclone(current.take(), home_dir, &mut report);
            current = Some(RcloneSection {
                name: sec_name.trim().to_string(),
                ..RcloneSection::default()
            });
            continue;
        }
        let Some(sec) = current.as_mut() else {
            continue;
        };
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val_trimmed = raw_v.trim();
        let val = val_trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val_trimmed)
            .to_string();
        match key.as_str() {
            "type" => sec.remote_type = Some(val),
            "host" => sec.host = Some(val),
            "port" => sec.port = Some(val),
            "user" => sec.user = Some(val),
            "key_file" => sec.key_file = Some(val),
            "url" => sec.url = Some(val),
            "tls" => sec.tls = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
            "explicit_tls" => {
                sec.explicit_tls = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
            }
            _ => {}
        }
    }
    flush_rclone(current, home_dir, &mut report);
    Ok(report)
}

/// Decodes `PWALG_SIMPLE` (`0xA3` / `0x5C` XOR) obfuscated
/// `Password=` hex strings when no master password was used (`version == 0x00`).
/// Master-password-protected (`version != 0x00`) or malformed values return `None`
/// so the session still imports safely without a stored password.
fn decode_ini_simple_password(hex: &str, username: &str, hostname: &str) -> Option<String> {
    let trimmed = hex.trim();
    if trimmed.len() < 8 || trimmed.len() > 2048 || trimmed.len() % 2 != 0 {
        return None;
    }
    let raw_bytes = trimmed.as_bytes();
    let mut decoded = zeroize::Zeroizing::new(Vec::with_capacity(raw_bytes.len() / 2));
    let mut i = 0usize;
    while i < raw_bytes.len() {
        let hi = (raw_bytes[i] as char).to_digit(16)? as u8;
        let lo = (raw_bytes[i + 1] as char).to_digit(16)? as u8;
        let enc = (hi << 4) | lo;
        decoded.push((!enc) ^ 0xA3);
        i += 2;
    }
    let (len, offset) = if decoded[0] == 0xFF {
        if decoded[1] != 0x00 {
            return None;
        }
        let len = decoded[2] as usize;
        let shift = decoded[3] as usize;
        (len, 4usize.checked_add(shift)?)
    } else {
        let len = decoded[0] as usize;
        let shift = decoded[1] as usize;
        (len, 2usize.checked_add(shift)?)
    };
    let end = offset.checked_add(len)?;
    if end > decoded.len() {
        return None;
    }
    let clear = zeroize::Zeroizing::new(std::str::from_utf8(&decoded[offset..end]).ok()?.to_string());
    let rest = clear.strip_prefix(username)?.strip_prefix(hostname)?;
    if rest.is_empty() || has_control_char(rest) {
        return None;
    }
    Some(rest.to_string())
}

#[derive(Default)]
struct IniSessionBlock {
    name: String,
    fs_protocol: Option<u32>,
    ftps: Option<u32>,
    host_name: Option<String>,
    port_number: Option<u32>,
    user_name: Option<String>,
    password_plain: Option<zeroize::Zeroizing<String>>,
    password_obf: Option<zeroize::Zeroizing<String>>,
    public_key_file: Option<String>,
    remote_directory: Option<String>,
    local_directory: Option<String>,
    tunnel: bool,
    tunnel_host_name: Option<String>,
    tunnel_port_number: Option<u32>,
    tunnel_user_name: Option<String>,
    tunnel_public_key_file: Option<String>,
}

fn apply_ini_session_kv(blk: &mut IniSessionBlock, key: &str, raw_str: &str) {
    let parse_u32 = || raw_str.trim().parse::<u32>().ok();
    let decoded_str = || percent_decode(raw_str.trim());
    match key.to_ascii_lowercase().as_str() {
        "fsprotocol" => blk.fs_protocol = parse_u32(),
        "ftps" => blk.ftps = parse_u32(),
        "hostname" => blk.host_name = Some(decoded_str()),
        "portnumber" => blk.port_number = parse_u32(),
        "username" => blk.user_name = Some(decoded_str()),
        "passwordplain" => blk.password_plain = Some(zeroize::Zeroizing::new(decoded_str())),
        "password" => blk.password_obf = Some(zeroize::Zeroizing::new(raw_str.trim().to_string())),
        "publickeyfile" => blk.public_key_file = Some(decoded_str()),
        "remotedirectory" => blk.remote_directory = Some(decoded_str()),
        "localdirectory" => blk.local_directory = Some(decoded_str()),
        "tunnel" => {
            blk.tunnel = matches!(raw_str.trim().to_ascii_lowercase().as_str(), "1" | "on" | "true");
        }
        "tunnelhostname" => blk.tunnel_host_name = Some(decoded_str()),
        "tunnelportnumber" => blk.tunnel_port_number = parse_u32(),
        "tunnelusername" => blk.tunnel_user_name = Some(decoded_str()),
        "tunnelpublickeyfile" => blk.tunnel_public_key_file = Some(decoded_str()),
        _ => {}
    }
}

fn flush_ini_session_block(
    blk: Option<IniSessionBlock>,
    home_dir: Option<&Path>,
    report: &mut ImportReport,
) {
    let Some(blk) = blk else {
        return;
    };
    let name = blk.name.trim().to_string();
    if name.is_empty() || name.eq_ignore_ascii_case("Default Settings") {
        return;
    }
    if !accepts_import(report, &name) {
        return;
    }
    let fs_proto = blk.fs_protocol.unwrap_or(0);
    let ftps = blk.ftps.unwrap_or(0);
    let (protocol, default_port) = match fs_proto {
        0 | 5 => (ProtocolScheme::Sftp, 22u16),
        1 => (ProtocolScheme::Scp, 22u16),
        2 => match ftps {
            1 => (ProtocolScheme::Ftps, 990u16),
            2 | 3 => (ProtocolScheme::Ftpes, 21u16),
            _ => (ProtocolScheme::Ftp, 21u16),
        },
        6 => {
            if ftps != 0 {
                (ProtocolScheme::Davs, 443u16)
            } else {
                (ProtocolScheme::Dav, 80u16)
            }
        }
        7 => (ProtocolScheme::S3, 443u16),
        other => {
            report.skip(name, format!("Unsupported FSProtocol '{other}'"));
            return;
        }
    };
    let raw_host = blk.host_name.unwrap_or_default().trim().to_string();
    let host = if raw_host.is_empty() && protocol == ProtocolScheme::S3 {
        "s3.amazonaws.com".to_string()
    } else {
        raw_host.clone()
    };
    let username = blk.user_name.unwrap_or_default().trim().to_string();
    if host.is_empty() || has_control_char(&host) || has_control_char(&username) {
        report.skip(
            name,
            "HostName or UserName is empty or contains control characters".to_string(),
        );
        return;
    }
    let port_u32 = blk.port_number.unwrap_or(0);
    let port = if port_u32 == 0 {
        default_port
    } else if let Ok(p) = u16::try_from(port_u32) {
        p
    } else {
        report.skip(name, format!("Invalid PortNumber {port_u32}"));
        return;
    };

    let password = blk
        .password_plain
        .as_ref()
        .map(|s| s.as_str().to_string())
        .filter(|s| !s.is_empty() && !has_control_char(s))
        .or_else(|| {
            blk.password_obf
                .as_ref()
                .and_then(|hex| decode_ini_simple_password(hex.as_str(), &username, &raw_host))
        });

    let private_key = if matches!(protocol, ProtocolScheme::Sftp | ProtocolScheme::Scp) {
        blk.public_key_file
            .map(|k| expand_tilde(k.trim(), home_dir))
            .filter(|k| !k.is_empty() && !has_control_char(k))
    } else {
        None
    };
    let remote_directory = blk
        .remote_directory
        .unwrap_or_default()
        .trim()
        .to_string();
    let local_directory = blk
        .local_directory
        .unwrap_or_default()
        .trim()
        .to_string();

    let (tunnel_host, tunnel_port, tunnel_username, tunnel_private_key) = if blk.tunnel {
        let th = blk
            .tunnel_host_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !has_control_char(s));
        if let Some(th_val) = th {
            let tp = match blk.tunnel_port_number.unwrap_or(0) {
                0 => Some(22u16),
                raw_tp => u16::try_from(raw_tp).ok(),
            };
            let tu = blk
                .tunnel_user_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !has_control_char(s));
            let tk = blk
                .tunnel_public_key_file
                .map(|k| expand_tilde(k.trim(), home_dir))
                .filter(|k| !k.is_empty() && !has_control_char(k));
            (Some(th_val), tp, tu, tk)
        } else {
            (None, None, None, None)
        }
    } else {
        (None, None, None, None)
    };

    report.imported.push(ImportedSite {
        password: password,
        private_key: private_key,
        remote_directory: clean_imported_dir(remote_directory),
        local_directory: clean_imported_dir(local_directory),
        tunnel_host: tunnel_host,
        tunnel_port: tunnel_port,
        tunnel_username: tunnel_username,
        tunnel_private_key: tunnel_private_key,
        ..ImportedSite::new("ini", name, protocol, host, port, username)
    });
}

/// Parses exported `[Sessions\<url-encoded-name>]` `.ini` session files.
pub fn parse_ini_sessions(text: &str, home_dir: Option<&Path>) -> Result<ImportReport, String> {
    if text.len() > MAX_XML_BYTES {
        return Err("INI session file exceeds 2 MiB limit.".to_string());
    }
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = ImportReport::default();
    let mut current: Option<IniSessionBlock> = None;
    let mut saw_known_section = false;
    for raw_line in clean.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush_ini_session_block(current.take(), home_dir, &mut report);
            let lower = inner.trim().to_ascii_lowercase();
            if lower.starts_with("sessions\\") {
                saw_known_section = true;
                let encoded = &inner.trim()["Sessions\\".len()..];
                if !encoded.is_empty() && !encoded.contains('\\') {
                    current = Some(IniSessionBlock {
                        name: percent_decode(encoded),
                        ..IniSessionBlock::default()
                    });
                }
            } else if lower.starts_with("configuration")
                || lower.starts_with("bookmarks")
                || lower.starts_with("sftpserver")
            {
                saw_known_section = true;
            }
            continue;
        }
        let Some(blk) = current.as_mut() else {
            continue;
        };
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let val_trimmed = raw_v.trim();
        let unquoted = val_trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val_trimmed);
        apply_ini_session_kv(blk, raw_k.trim(), unquoted);
    }
    flush_ini_session_block(current, home_dir, &mut report);
    if !saw_known_section {
        return Err("Unrecognized INI session export format.".to_string());
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_importer_imports_plain_hosts_and_applies_wildcards_and_match() {
        let cfg = "\
            Include ~/.ssh/conf.d/*.conf\n\
            Host *\n\
              ServerAliveInterval 30\n\
            Host prod-db\n\
              HostName 10.20.30.40\n\
              User postgres\n\
              Port 2222\n\
              IdentityFile ~/.ssh/id_ed25519\n\
            Match host *.corp\n\
              User jump\n";
        let home = Path::new("/home/alice");
        let report = parse_openssh_config(cfg, Some(home));
        assert_eq!(report.imported.len(), 1);
        let site = &report.imported[0];
        assert_eq!(site.name, "prod-db");
        assert_eq!(site.host, "10.20.30.40");
        assert_eq!(site.port, 2222);
        assert_eq!(site.username, "postgres");
        let expected_key = home.join(".ssh/id_ed25519").to_string_lossy().into_owned();
        assert_eq!(site.private_key.as_deref(), Some(expected_key.as_str()));
        // Only the unmatched Include is reported: the Host * block has no
        // site of its own, and the Match block does not match prod-db, so
        // its User must not override the block's postgres.
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.skipped[0].label, "Include ~/.ssh/conf.d/*.conf");
    }

    #[test]
    fn openssh_importer_applies_host_star_match_and_global_defaults_first_value_wins() {
        let cfg = "\
            User globaluser\n\
            Host * !bastion\n\
              User staruser\n\
              Port 2200\n\
            Host *.corp\n\
              User corpuser\n\
            Host app.corp app2\n\
              HostName %n.internal.example\n\
            Host bastion\n\
              HostName bastion.example\n\
            Match host app2 user staruser\n\
              Port 2222\n\
            Match host *.corp\n\
              Port 2022\n";
        let report = parse_openssh_config(cfg, Some(Path::new("/home/alice")));
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        let by_name = |name: &str| report.imported.iter().find(|s| s.name == name).unwrap();
        // Global User comes first, so it beats Host *; Host * port applies;
        // the *.corp Match port comes before nothing else for app.corp…
        // the Match host block is after the Host * block, whose Port 2200
        // was obtained first, so 2200 wins over both later Match ports.
        let app_corp = by_name("app.corp");
        assert_eq!(app_corp.username, "globaluser");
        assert_eq!(app_corp.port, 2200);
        assert_eq!(app_corp.host, "app.corp.internal.example");
        // app2: Match user tests the provisionally resolved user
        // (globaluser), so `user staruser` does not match; port stays 2200.
        let app2 = by_name("app2");
        assert_eq!(app2.username, "globaluser");
        assert_eq!(app2.port, 2200);
        // bastion is excluded from Host * by the negated pattern: no port
        // default, but the global user still applies.
        let bastion = by_name("bastion");
        assert_eq!(bastion.username, "globaluser");
        assert_eq!(bastion.port, 22);
    }

    #[test]
    fn openssh_importer_match_blocks_supply_values_when_earlier_blocks_do_not() {
        let cfg = "\
            Host db\n\
              HostName db.internal.example\n\
            Match host db\n\
              User dbadmin\n\
              Port 2222\n\
            Match user dbadmin host db\n\
              IdentityFile ~/.ssh/db_key\n";
        let report = parse_openssh_config(cfg, Some(Path::new("/home/alice")));
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        let db = report.imported.iter().find(|s| s.name == "db").unwrap();
        assert_eq!(db.username, "dbadmin");
        assert_eq!(db.port, 2222);
        // Separator-insensitive: the expanded path keeps the config's `/`
        // after the home directory on every platform.
        assert_eq!(
            db.private_key.as_deref().map(|p| p.replace('\\', "/")),
            Some("/home/alice/.ssh/db_key".to_string())
        );
    }

    #[test]
    fn openssh_importer_expands_multi_alias_proxy_jump_tokens_and_safe_includes() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let conf_d = home.join(".ssh").join("conf.d");
        std::fs::create_dir_all(&conf_d).unwrap();
        std::fs::write(
            conf_d.join("included.conf"),
            "Host bastion\n  HostName 203.0.113.5\n  User jump\n  Port 2200\n",
        )
        .unwrap();
        let cfg = "\
            Include ~/.ssh/conf.d/*.conf\n\
            Host app-a app-b\n\
              HostName %n.internal.example\n\
              User deploy\n\
              Port 2222\n\
              ProxyJump bastion\n\
            Host via-command\n\
              HostName command.internal.example\n\
              ProxyCommand ssh -W %h:%p gateway.example\n";
        let report = parse_openssh_config(cfg, Some(home));
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        assert_eq!(report.imported.len(), 4);
        assert_eq!(report.imported[0].name, "bastion");
        let app_a = report.imported.iter().find(|s| s.name == "app-a").unwrap();
        assert_eq!(app_a.host, "app-a.internal.example");
        assert_eq!(app_a.tunnel_host.as_deref(), Some("203.0.113.5"));
        assert_eq!(app_a.tunnel_port, Some(2200));
        assert_eq!(app_a.tunnel_username.as_deref(), Some("jump"));
        let command = report.imported.iter().find(|s| s.name == "via-command").unwrap();
        assert_eq!(
            command.proxy_command.as_deref(),
            Some("ssh -W command.internal.example:22 gateway.example")
        );
        let app_b = report.imported.iter().find(|s| s.name == "app-b").unwrap();
        assert_eq!(app_b.host, "app-b.internal.example");
        assert_eq!(app_b.tunnel_host.as_deref(), Some("203.0.113.5"));
    }

    #[test]
    fn openssh_import_rejects_malformed_jump_authorities() {
        for jump in ["@bastion", "alice@@bastion", "bastion/path", "bastion?query", "*", "host:22:extra", "[not-ipv6]:22"] {
            let config = format!("Host app\n HostName private.example\n ProxyJump {jump}\n");
            let report = parse_openssh_config(&config, None);
            assert!(report.imported.is_empty(), "{jump}");
            assert!(report.skipped.iter().any(|entry| entry.label.starts_with("app ")), "{jump}");
        }
        assert!(parse_proxy_jump_spec("alice@[2001:db8::1]:2222").is_some());
    }

    #[test]
    fn openssh_import_rejects_ambiguous_proxy_directive_order() {
        for (jump, command) in [("gateway", "ssh -W %h:%p relay"), ("none", "ssh -W %h:%p relay"), ("gateway", "none")] {
            let config = format!("Host app\n ProxyJump {jump}\n ProxyCommand {command}\n");
            let report = parse_openssh_config(&config, None);
            assert!(report.imported.is_empty());
            assert!(report.skipped.iter().any(|entry| entry.reason.contains("effective order")));
        }
    }

    #[test]
    fn openssh_import_does_not_silently_drop_unrepresentable_jump_routes() {
        let config = "Host first\n  HostName first.example\n\
                      Host second\n  HostName second.example\n  ProxyJump first\n\
                      Host chained\n  HostName private.example\n  ProxyJump second\n\
                      Host explicit\n  HostName private.example\n  ProxyJump first,second\n";
        let report = parse_openssh_config(config, None);
        assert!(report.imported.iter().any(|site| site.name == "second" && site.tunnel_host.as_deref() == Some("first.example")));
        let chained = report.imported.iter().find(|site| site.name == "chained").unwrap();
        assert_eq!(chained.tunnel_host.as_deref(), Some("second.example"));
        let hops: serde_json::Value = serde_json::from_str(chained.tunnel_prior_hops.as_deref().unwrap()).unwrap();
        assert_eq!(hops[0]["host"], "first.example");
        assert_eq!(hops[0]["hostkey"], "");
        assert!(!report.imported.iter().any(|site| site.name == "explicit"));
        assert!(report.skipped.iter().any(|entry| entry.label.starts_with("explicit ")));
    }

    #[test]
    fn openssh_explicit_chain_preserves_order_and_requires_verified_pins() {
        let config = "Host app\n HostName private.example\n ProxyJump alice@first:2201,bob@SECOND:2202\n\
                      Host first\n HostName first.example\n\
                      Host second\n HostName second.example\n";
        let report = parse_openssh_config(config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        assert_eq!(app.tunnel_host.as_deref(), Some("second.example"));
        assert_eq!(app.tunnel_port, Some(2202));
        assert_eq!(app.tunnel_username.as_deref(), Some("bob"));
        let hops: serde_json::Value = serde_json::from_str(app.tunnel_prior_hops.as_deref().unwrap()).unwrap();
        assert_eq!(hops[0]["host"], "first.example");
        assert_eq!(hops[0]["port"], 2201);
        assert_eq!(hops[0]["username"], "alice");
        assert_eq!(hops[0]["hostkey"], "", "imported keys must not be implicitly trusted");
        let config = "Host app\n ProxyJump first,second\nHost first\n IdentityFile ~/.ssh/key\nHost second\n";
        let report = parse_openssh_config(config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        let hops: serde_json::Value = serde_json::from_str(app.tunnel_prior_hops.as_deref().unwrap()).unwrap();
        assert!(hops[0]["keyfile"].as_str().unwrap().ends_with(".ssh/key"));
    }

    #[test]
    fn openssh_nested_jump_cycles_and_proxy_commands_are_not_bypassed() {
        let config = "Host app\n ProxyJump second\nHost second\n HostName second.example\n ProxyJump first\n\
                      Host first\n HostName first.example\n ProxyJump outer\nHost outer\n HostName outer.example\n\
                      Host cycle-a\n ProxyJump cycle-b\nHost cycle-b\n ProxyJump cycle-a\n\
                      Host bad\n ProxyJump proxied\nHost proxied\n ProxyCommand ssh -W %h:%p relay\n";
        let report = parse_openssh_config(config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        let hops: serde_json::Value = serde_json::from_str(app.tunnel_prior_hops.as_deref().unwrap()).unwrap();
        assert_eq!(hops[0]["host"], "outer.example");
        assert_eq!(hops[1]["host"], "first.example");
        assert_eq!(app.tunnel_host.as_deref(), Some("second.example"));
        for name in ["cycle-a", "cycle-b", "bad"] {
            assert!(!report.imported.iter().any(|site| site.name == name), "{name}");
        }
    }

    #[test]
    fn openssh_import_resolves_forward_jumps_and_rejects_unusable_aliases() {
        let config = "Host app\n HostName private.example\n ProxyJump deploy@BASTION:2223\n\
                      Host bad-app\n ProxyJump broken\n\
                      Host nested-app\n ProxyJump nested\n\
                      Host cycle\n ProxyJump cycle\n\
                      Host bastion\n HostName bastion.example\n User other\n Port 2200\n\
                      Host broken\n Port nope\n\
                      Host nested\n ProxyJump bastion\n";
        let report = parse_openssh_config(config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        assert_eq!(app.tunnel_host.as_deref(), Some("bastion.example"));
        assert_eq!(app.tunnel_port, Some(2223));
        assert_eq!(app.tunnel_username.as_deref(), Some("deploy"));
        let nested = report.imported.iter().find(|site| site.name == "nested-app").unwrap();
        let nested_hops: serde_json::Value = serde_json::from_str(nested.tunnel_prior_hops.as_deref().unwrap()).unwrap();
        assert_eq!(nested_hops[0]["host"], "bastion.example");
        for name in ["bad-app", "cycle"] {
            assert!(!report.imported.iter().any(|site| site.name == name), "{name}");
            assert!(report.skipped.iter().any(|entry| entry.label.starts_with(&format!("{name} "))), "{name}");
        }
    }

    #[test]
    fn openssh_import_applies_wildcard_global_and_match_proxy_routes_per_host() {
        // A proxy in a Host * block now routes every matching alias.
        for prefix in ["Host *", "Host * special"] {
            let config = format!("{prefix}\n ProxyJump gateway\n Host app\n HostName private.example\n");
            let report = parse_openssh_config(&config, None);
            let app = report.imported.iter().find(|site| site.name == "app").unwrap_or_else(|| panic!("{prefix}: {:?}", report.skipped));
            assert_eq!(app.tunnel_host.as_deref(), Some("gateway"), "{prefix}");
        }
        // A Match proxy routes only the aliases its criteria match.
        let config = "Match host *.internal\n ProxyJump gateway\n Host app\n HostName private.example\n";
        let report = parse_openssh_config(&config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        assert_eq!(app.tunnel_host, None);
        let config = "Match host app\n ProxyJump gateway\n Host app\n HostName private.example\n";
        let report = parse_openssh_config(&config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        assert_eq!(app.tunnel_host.as_deref(), Some("gateway"));
        // A global ProxyCommand applies to every alias.
        let config = "ProxyCommand ssh -W %h:%p gateway\nHost app\n HostName private.example\n";
        let report = parse_openssh_config(config, None);
        let app = report.imported.iter().find(|site| site.name == "app").unwrap();
        assert_eq!(
            app.proxy_command.as_deref(),
            Some("ssh -W private.example:22 gateway")
        );
        // ProxyJump none in a wildcard block routes nothing.
        let harmless = "Host *\n ProxyJump none\nHost app\n HostName private.example\n";
        let app = parse_openssh_config(harmless, None).imported.iter().find(|site| site.name == "app").unwrap().clone();
        assert_eq!(app.tunnel_host, None);
        // But a proxy inside a Match block whose criteria cannot be
        // evaluated here (exec) is never applied or executed: the alias it
        // could match is skipped with a reason, not silently imported
        // without the route OpenSSH would have used.
        let config = "Match exec \"test -f ~/.ssh/flag\"\n ProxyJump gateway\n Host app\n HostName private.example\n";
        let report = parse_openssh_config(&config, None);
        assert!(report.imported.is_empty(), "{:?}", report.skipped);
        assert!(report.skipped.iter().any(|entry| entry.label == "app" && entry.reason.contains("ProxyJump")), "{:?}", report.skipped);
        // An unevaluable block whose evaluable criteria name a different
        // host cannot match this alias (criteria are ANDed), so the alias
        // imports normally; so does an alias when an earlier block already
        // supplied every directive the unevaluable block carries.
        let config = "Match exec \"test -f ~/.ssh/flag\" host other\n User someone\n Host app\n HostName private.example\n";
        let report = parse_openssh_config(&config, None);
        assert_eq!(report.imported.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.imported[0].username, "");
        let config = "Host app\n HostName private.example\n User fixed\nMatch exec \"true\"\n User someone\n HostName other.example\n";
        let report = parse_openssh_config(&config, None);
        assert_eq!(report.imported.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.imported[0].username, "fixed");
        assert_eq!(report.imported[0].host, "private.example");
        // An unevaluable block setting only directives this importer does
        // not carry cannot change the imported site and does not block it.
        let config = "Match canonical host app\n Compression yes\n Host app\n HostName private.example\n";
        let report = parse_openssh_config(&config, None);
        assert_eq!(report.imported.len(), 1, "{:?}", report.skipped);
    }

    #[test]
    fn filezilla_parser_handles_multibyte_boundary_and_late_doctype() {
        let xml = format!("<!--{}é--><FileZilla3/>", "a".repeat(8187));
        assert!(parse_filezilla_xml(&xml).is_ok());
        let xxe = format!("{}<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><FileZilla3/>", " ".repeat(9000));
        assert!(parse_filezilla_xml(&xxe).is_err());
    }

    #[test]
    fn filezilla_importer_blocks_xxe_and_decodes_base64_pass_and_remote_dir() {
        let xxe = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><FileZilla3/>";
        assert!(parse_filezilla_xml(xxe).is_err());

        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.66.5" platform="linux">
  <Servers>
    <Server>
      <Host>files.example.com</Host>
      <Port>21</Port>
      <Protocol>3</Protocol>
      <User>deploy</User>
      <Pass encoding="base64">c2VjcmV0</Pass>
      <Name>Prod FTPES</Name>
      <RemoteDir>1 0 3 srv 9 my folder</RemoteDir>
      <LocalDir>/tmp/uploads</LocalDir>
    </Server>
  </Servers>
</FileZilla3>"#;
        let report = parse_filezilla_xml(xml).expect("parse FileZilla XML");
        assert_eq!(report.imported.len(), 1);
        let site = &report.imported[0];
        assert_eq!(site.name, "Prod FTPES");
        assert_eq!(site.protocol, ProtocolScheme::Ftpes);
        assert_eq!(site.port, 21);
        assert_eq!(site.password.as_deref(), Some("secret"));
        assert_eq!(site.remote_directory, "/srv/my folder");
        assert_eq!(site.local_directory, "/tmp/uploads");
    }

    #[test]
    fn putty_importer_reads_utf16le_reg_exports_and_unix_session_directories() {
        let reg = "\
Windows Registry Editor Version 5.00\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Default%20Settings]\r\n\
\"HostName\"=\"\"\r\n\
\"Protocol\"=\"ssh\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Prod%20Bastion]\r\n\
\"HostName\"=\"ops@bastion.example.com\"\r\n\
\"Protocol\"=\"ssh\"\r\n\
\"PortNumber\"=dword:000008ae\r\n\
\"PublicKeyFile\"=\"/home/ops/.ssh/id_ed25519.ppk\"\r\n\
\"ProxyMethod\"=dword:00000005\r\n\
\"ProxyTelnetCommand\"=\"ssh -W %host:%port jump.example.com\\n\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Serial%20Console]\r\n\
\"HostName\"=\"ttyS0\"\r\n\
\"Protocol\"=\"serial\"\r\n";

        let mut utf16le = vec![0xFFu8, 0xFE];
        for unit in reg.encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_import_text_bytes(&utf16le).expect("decode UTF-16LE");
        let report = parse_putty_sessions(&decoded, None).expect("parse PuTTY .reg");
        assert_eq!(report.imported.len(), 1);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].label, "Serial Console");
        let site = &report.imported[0];
        assert_eq!(site.name, "Prod Bastion");
        assert_eq!(site.protocol, ProtocolScheme::Sftp);
        assert_eq!(site.host, "bastion.example.com");
        assert_eq!(site.port, 2222);
        assert_eq!(site.username, "ops");
        assert_eq!(site.private_key.as_deref(), Some("/home/ops/.ssh/id_ed25519.ppk"));
        assert_eq!(
            site.proxy_command.as_deref(),
            Some("ssh -W bastion.example.com:2222 jump.example.com")
        );

        let tmp = tempfile::tempdir().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::write(sessions_dir.join("Default%20Settings"), "Protocol=ssh\n").unwrap();
        std::fs::write(
            sessions_dir.join("Staging%20App"),
            "Protocol=ssh\nHostName=stage.example.com\nPortNumber=2200\nUserName=deploy\n",
        )
        .unwrap();
        let (dir_report, fp) = read_putty_sessions_dir(&sessions_dir).expect("read PuTTY dir");
        assert_eq!(fp.len(), 64);
        assert_eq!(dir_report.imported.len(), 1);
        assert_eq!(dir_report.imported[0].name, "Staging App");
        assert_eq!(dir_report.imported[0].port, 2200);
        assert_eq!(dir_report.imported[0].username, "deploy");
    }

    #[test]
    fn putty_telnet_sessions_import_as_telnet_on_port_23_and_keep_their_own_settings() {
        // PuTTY's Telnet sessions are Telnet sessions here too: the protocol
        // exists in this build, so they are imported rather than skipped, on
        // Telnet's own default port, with no SSH-only field carried over.
        let text = concat!(
            "Protocol=telnet\n",
            "HostName=old.example.com\n",
            "UserName=alice\n",
            "PublicKeyFile=/home/alice/.ssh/id_rsa.ppk\n",
        );
        let report = parse_putty_sessions(text, Some("Old%20BBS")).expect("parse PuTTY session");
        assert_eq!(report.skipped.len(), 0, "{:?}", report.skipped);
        assert_eq!(report.imported.len(), 1);
        let site = &report.imported[0];
        assert_eq!(site.name, "Old BBS");
        assert_eq!(site.protocol, ProtocolScheme::Telnet);
        assert_eq!(site.host, "old.example.com");
        assert_eq!(site.port, 23, "Telnet's own default port, not SSH's");
        assert_eq!(site.username, "alice");
        assert_eq!(site.private_key, None, "a Telnet session has no key");
        assert_eq!(site.proxy_command, None);

        // An explicit port is kept, and a protocol this build cannot drive is
        // still reported as skipped rather than imported as something else.
        let text = "Protocol=telnet\nHostName=old.example.com\nPortNumber=2323\n";
        let report = parse_putty_sessions(text, Some("Alt")).expect("parse PuTTY session");
        assert_eq!(report.imported.len(), 1);
        assert_eq!(report.imported[0].port, 2323);

        let serial = "Protocol=serial\nHostName=ttyS0\n";
        let report = parse_putty_sessions(serial, Some("Console")).expect("parse PuTTY session");
        assert!(report.imported.is_empty());
        assert_eq!(report.skipped.len(), 1);
    }

    #[test]
    fn rclone_importer_parses_sftp_ftpes_and_webdav_and_skips_cloud_remotes() {
        let cfg = "\
[prod-sftp]\n\
type = sftp\n\
host = sftp.example.com\n\
user = backup\n\
port = 2222\n\
key_file = ~/.ssh/id_ed25519\n\
\n\
[archive-ftpes]\n\
type = ftp\n\
host = ftp.example.com\n\
user = archiver\n\
explicit_tls = true\n\
\n\
[docs-davs]\n\
type = webdav\n\
url = https://dav.example.com:8443/remote.php/dav/files/alice\n\
user = alice\n\
\n\
[gdrive]\n\
type = drive\n";
        let home = Path::new("/home/alice");
        let report = parse_rclone_config(cfg, Some(home)).expect("parse rclone.conf");
        assert_eq!(report.imported.len(), 3);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].label, "gdrive");

        assert_eq!(report.imported[0].name, "prod-sftp");
        assert_eq!(report.imported[0].protocol, ProtocolScheme::Sftp);
        assert_eq!(report.imported[0].port, 2222);
        let expected_key = home.join(".ssh/id_ed25519").to_string_lossy().into_owned();
        assert_eq!(
            report.imported[0].private_key.as_deref(),
            Some(expected_key.as_str())
        );

        assert_eq!(report.imported[1].name, "archive-ftpes");
        assert_eq!(report.imported[1].protocol, ProtocolScheme::Ftpes);
        assert_eq!(report.imported[1].port, 21);

        assert_eq!(report.imported[2].name, "docs-davs");
        assert_eq!(report.imported[2].protocol, ProtocolScheme::Davs);
        assert_eq!(report.imported[2].host, "dav.example.com");
        assert_eq!(report.imported[2].port, 8443);
        assert_eq!(
            report.imported[2].remote_directory,
            "/remote.php/dav/files/alice"
        );
    }

    #[test]
    fn ini_session_importer_parses_protocols_tunnels_and_simple_passwords() {
        fn encode_simple_pw(user: &str, host: &str, pw: &str) -> String {
            let combined = format!("{user}{host}{pw}");
            let mut clear = vec![0xFFu8, 0x00u8, combined.len() as u8, 2u8, 0x11, 0x22];
            clear.extend_from_slice(combined.as_bytes());
            clear
                .into_iter()
                .map(|b| format!("{:02X}", (!b) ^ 0xA3))
                .collect()
        }

        let obf = encode_simple_pw("alice", "sftp.example.com", "s3cr3t!");
        assert!(obf.starts_with("A35C"), "{obf}");
        // Master-password encrypted blob (version = 0x01) must be ignored safely.
        let master_blob = [0xFFu8, 0x01, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8]
            .into_iter()
            .map(|b| format!("{:02X}", (!b) ^ 0xA3))
            .collect::<String>();

        let ini = format!(
            "\
[Configuration\\Interface]\n\
ConfirmExit=1\n\
\n\
[Sessions\\Default%20Settings]\n\
FSProtocol=0\n\
\n\
[Sessions\\Prod%20SFTP]\n\
HostName=sftp.example.com\n\
PortNumber=2222\n\
UserName=alice\n\
Password={obf}\n\
PublicKeyFile=~/.ssh/id_ed25519\n\
RemoteDirectory=/var/www/my%20site\n\
LocalDirectory=/tmp/local%20dir\n\
Tunnel=1\n\
TunnelHostName=bastion.example.com\n\
TunnelPortNumber=2200\n\
TunnelUserName=jump\n\
TunnelPublicKeyFile=~/.ssh/jump_key\n\
\n\
[Sessions\\Master%20FTPES]\n\
FSProtocol=2\n\
Ftps=3\n\
HostName=ftp.example.com\n\
UserName=bob\n\
Password={master_blob}\n\
\n\
[Sessions\\Bucket%20S3]\n\
FSProtocol=7\n\
UserName=AKIAIOSFODNN7EXAMPLE\n\
\n\
[Sessions\\Corp%20WebDAVS]\n\
FSProtocol=6\n\
Ftps=1\n\
HostName=dav.corp.example\n\
PortNumber=8443\n\
UserName=carol\n\
RemoteDirectory=/dav/docs\n\
\n\
[Sessions\\Unsupported]\n\
FSProtocol=99\n\
HostName=legacy.example.com\n"
        );
        let home = Path::new("/home/alice");
        let report = parse_ini_sessions(&ini, Some(home)).expect("parse INI sessions");
        assert_eq!(report.imported.len(), 4, "{:?}", report);
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].label, "Unsupported");

        let sftp = &report.imported[0];
        assert_eq!(sftp.source, "ini");
        assert_eq!(sftp.name, "Prod SFTP");
        assert_eq!(sftp.protocol, ProtocolScheme::Sftp);
        assert_eq!(sftp.host, "sftp.example.com");
        assert_eq!(sftp.port, 2222);
        assert_eq!(sftp.username, "alice");
        assert_eq!(sftp.password.as_deref(), Some("s3cr3t!"));
        assert_eq!(sftp.remote_directory, "/var/www/my site");
        assert_eq!(sftp.local_directory, "/tmp/local dir");
        assert_eq!(sftp.tunnel_host.as_deref(), Some("bastion.example.com"));
        assert_eq!(sftp.tunnel_port, Some(2200));
        assert_eq!(sftp.tunnel_username.as_deref(), Some("jump"));
        let expected_tunnel_key = home.join(".ssh/jump_key").to_string_lossy().into_owned();
        assert_eq!(
            sftp.tunnel_private_key.as_deref(),
            Some(expected_tunnel_key.as_str())
        );

        let ftpes = &report.imported[1];
        assert_eq!(ftpes.name, "Master FTPES");
        assert_eq!(ftpes.protocol, ProtocolScheme::Ftpes);
        assert_eq!(ftpes.port, 21);
        assert!(ftpes.password.is_none());

        let s3 = &report.imported[2];
        assert_eq!(s3.name, "Bucket S3");
        assert_eq!(s3.protocol, ProtocolScheme::S3);
        assert_eq!(s3.host, "s3.amazonaws.com");
        assert_eq!(s3.port, 443);

        let davs = &report.imported[3];
        assert_eq!(davs.name, "Corp WebDAVS");
        assert_eq!(davs.protocol, ProtocolScheme::Davs);
        assert_eq!(davs.port, 8443);
        assert_eq!(davs.remote_directory, "/dav/docs");
    }
}


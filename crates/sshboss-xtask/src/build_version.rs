//! Date-derived version scheme checks across `Cargo.toml`, `tauri.conf.json`,
//! `ui/package.json`, `ui/package-lock.json`, `debian/changelog`,
//! and `.github/workflows/*.yml` `SOURCE_DATE_EPOCH` guards.

use std::path::Path;

use regex::Regex;

pub fn cargo_workspace_version(root: &Path) -> Result<String, String> {
    let text = crate::read_text_lf(root.join("Cargo.toml"))
        .map_err(|e| format!("failed to read Cargo.toml: {e}"))?;
    let re = Regex::new(r"(?m)^\[workspace\.package\]\s*\nversion = \x22([^\x22]+)\x22").unwrap();
    let caps = re
        .captures(&text)
        .ok_or_else(|| "Cargo.toml has no [workspace.package] version".to_string())?;
    Ok(caps[1].to_string())
}

pub fn date_semver_parts(version: &str) -> Result<(u32, u32, u32), String> {
    let re = Regex::new(r"^([1-9]\d*)\.(\d{1,2})\.(\d{1,2})$").unwrap();
    let caps = re
        .captures(version)
        .ok_or_else(|| format!("not a date-based semver (YYYY.M.D): {version:?}"))?;
    let year: u32 = caps[1].parse().map_err(|_| format!("invalid year in {version:?}"))?;
    let month: u32 = caps[2].parse().map_err(|_| format!("invalid month in {version:?}"))?;
    let day: u32 = caps[3].parse().map_err(|_| format!("invalid day in {version:?}"))?;
    if !(year >= 1970 && (1..=12).contains(&month) && (1..=31).contains(&day)) {
        return Err(format!("date out of range in {version:?}"));
    }
    if caps[2] != month.to_string() || caps[3] != day.to_string() {
        return Err(format!("leading zero in {version:?}"));
    }
    Ok((year, month, day))
}

/// Extract bash `run:` step bodies from a GitHub Actions workflow YAML file.
pub fn workflow_bash_run_blocks(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let run_key = Regex::new(r"^\s*(?P<dash>-\s+)?run:\s*(?P<rest>.*)$").unwrap();
    let job_key = Regex::new(r"^ {2}(?P<name>[A-Za-z0-9_-]+):\s*$").unwrap();
    let mut blocks = Vec::new();
    let mut current_job = String::new();
    let mut job_windows = std::collections::BTreeMap::new();
    let mut job_shells = std::collections::BTreeMap::new();

    for line in &lines {
        if let Some(caps) = job_key.captures(line) {
            current_job = caps["name"].to_string();
        } else if !current_job.is_empty() {
            let indent = line.len() - line.trim_start_matches(' ').len();
            let trimmed = line.trim();
            if indent == 4 && trimmed.starts_with("runs-on:") && trimmed.contains("windows") {
                job_windows.insert(current_job.clone(), true);
            } else if indent == 6 && trimmed.starts_with("shell:") {
                let sh = trimmed
                    .split_once(':')
                    .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_string())
                    .unwrap_or_default();
                job_shells.insert(current_job.clone(), sh);
            }
        }
    }

    current_job.clear();
    let mut index = 0usize;
    while index < lines.len() {
        if let Some(caps) = job_key.captures(lines[index]) {
            current_job = caps["name"].to_string();
            index += 1;
            continue;
        }
        let Some(caps) = run_key.captures(lines[index]) else {
            index += 1;
            continue;
        };
        let compact = caps.name("dash").is_some();
        let line_indent = lines[index].len() - lines[index].trim_start_matches(' ').len();
        let key_indent = line_indent + if compact { 2 } else { 0 };
        let rest = caps["rest"].trim();

        let mut start = index;
        while !compact && start > 0 {
            let cand = lines[start - 1];
            let ci = cand.len() - cand.trim_start_matches(' ').len();
            if !cand.trim().is_empty() && !cand.trim_start().starts_with('#') && ci < key_indent {
                break;
            }
            start -= 1;
        }
        let mut end = index + 1;
        while end < lines.len() {
            let cand = lines[end];
            let ci = cand.len() - cand.trim_start_matches(' ').len();
            if !cand.trim().is_empty() && !cand.trim_start().starts_with('#') && ci < key_indent {
                break;
            }
            end += 1;
        }
        let mut shell: Option<String> = None;
        for cand in &lines[start..end] {
            let ci = cand.len() - cand.trim_start_matches(' ').len();
            if ci == key_indent && cand.trim().starts_with("shell:") {
                let raw_sh = cand.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                let sh = raw_sh
                    .trim_matches(['"', '\''])
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                shell = Some(sh.to_string());
            }
        }
        let effective_shell = shell
            .or_else(|| job_shells.get(&current_job).cloned())
            .unwrap_or_else(|| {
                if job_windows.get(&current_job).copied().unwrap_or(false) {
                    "pwsh".to_string()
                } else {
                    "bash".to_string()
                }
            });

        let body_opt = if !rest.is_empty() && !rest.starts_with(['|', '>']) {
            Some(rest.to_string())
        } else {
            let mut body: Vec<&str> = Vec::new();
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let cand = lines[cursor];
                let ci = cand.len() - cand.trim_start_matches(' ').len();
                if !cand.trim().is_empty() && ci <= key_indent {
                    break;
                }
                body.push(cand);
                cursor += 1;
            }
            while body.first().is_some_and(|l| l.trim().is_empty()) {
                body.remove(0);
            }
            while body.last().is_some_and(|l| l.trim().is_empty()) {
                body.pop();
            }
            if body.is_empty() {
                None
            } else {
                let base = body[0].len() - body[0].trim_start_matches(' ').len();
                Some(
                    body.into_iter()
                        .map(|l| if l.trim().is_empty() { "" } else { &l[base..] })
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            }
        };

        if matches!(effective_shell.as_str(), "bash" | "sh") {
            if let Some(b) = body_opt {
                blocks.push(b);
            }
        }
        index += 1;
    }
    blocks
}

pub fn check_all(root: &Path) -> Result<(), String> {
    let cargo_ver = cargo_workspace_version(root)?;
    let (year, month, day) = date_semver_parts(&cargo_ver)?;

    let tauri_conf: serde_json::Value = serde_json::from_str(
        &crate::read_text_lf(root.join("crates/sshboss-tauri/tauri.conf.json"))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if tauri_conf["version"].as_str() != Some(cargo_ver.as_str()) {
        return Err(format!(
            "tauri.conf.json version {:?} != Cargo.toml {cargo_ver:?}",
            tauri_conf["version"]
        ));
    }

    let ui_pkg: serde_json::Value = serde_json::from_str(
        &crate::read_text_lf(root.join("ui/package.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if ui_pkg["version"].as_str() != Some(cargo_ver.as_str()) {
        return Err("ui/package.json version mismatch".to_string());
    }
    let ui_lock: serde_json::Value = serde_json::from_str(
        &crate::read_text_lf(root.join("ui/package-lock.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if ui_lock["version"].as_str() != Some(cargo_ver.as_str())
        || ui_lock["packages"][""]["version"].as_str() != Some(cargo_ver.as_str())
    {
        return Err("ui/package-lock.json version mismatch".to_string());
    }

    let changelog =
        crate::read_text_lf(root.join("debian/changelog")).map_err(|e| e.to_string())?;
    let top = changelog.split("\n\n").next().unwrap_or("");
    let top_ver = top
        .lines()
        .next()
        .and_then(|l| l.split_once('('))
        .and_then(|(_, r)| r.split_once(')'))
        .map(|(v, _)| v)
        .ok_or("malformed debian/changelog header")?;
    if top_ver.contains('-') {
        return Err("Debian's single hyphen is reserved and the scheme skips it".to_string());
    }
    let deb_re =
        Regex::new(r"(?m)^sshboss \((\d{4})\.(\d{1,2})\.(\d{1,2})\.(\d{2})(\d{2})\) unstable; urgency=")
            .unwrap();
    let deb_caps = deb_re
        .captures(top)
        .ok_or("the top changelog entry is not a date-stamped native version")?;
    let dy: u32 = deb_caps[1].parse().unwrap();
    let dm: u32 = deb_caps[2].parse().unwrap();
    let dd: u32 = deb_caps[3].parse().unwrap();
    let dh: u32 = deb_caps[4].parse().unwrap();
    let dmin: u32 = deb_caps[5].parse().unwrap();
    if (dy, dm, dd) != (year, month, day) || dh >= 24 || dmin >= 60 {
        return Err("debian/changelog date/time mismatch".to_string());
    }
    Ok(())
}

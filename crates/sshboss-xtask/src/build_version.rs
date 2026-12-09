//! Date-derived version scheme checks across `Cargo.toml`, `tauri.conf.json`,
//! `ui/package.json`, `ui/package-lock.json`, `CMakeLists.txt`, `debian/changelog`,
//! and `.github/workflows/*.yml` `SOURCE_DATE_EPOCH` guards.

use std::path::Path;

use regex::Regex;

pub fn cargo_workspace_version(root: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(root.join("Cargo.toml"))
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
        &std::fs::read_to_string(root.join("crates/sshboss-tauri/tauri.conf.json"))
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
        &std::fs::read_to_string(root.join("ui/package.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if ui_pkg["version"].as_str() != Some(cargo_ver.as_str()) {
        return Err("ui/package.json version mismatch".to_string());
    }
    let ui_lock: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("ui/package-lock.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if ui_lock["version"].as_str() != Some(cargo_ver.as_str())
        || ui_lock["packages"][""]["version"].as_str() != Some(cargo_ver.as_str())
    {
        return Err("ui/package-lock.json version mismatch".to_string());
    }

    let cmake = std::fs::read_to_string(root.join("CMakeLists.txt")).map_err(|e| e.to_string())?;
    let cmake_re = Regex::new(r"project\(SSHBoss VERSION ([0-9.]+) LANGUAGES NONE\)").unwrap();
    let cmake_caps = cmake_re
        .captures(&cmake)
        .ok_or("CMake project() carries no version")?;
    if &cmake_caps[1] != cargo_ver {
        return Err("CMakeLists.txt version mismatch".to_string());
    }

    let changelog =
        std::fs::read_to_string(root.join("debian/changelog")).map_err(|e| e.to_string())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    #[test]
    fn build_versions_agree_across_workspace_tauri_ui_cmake_and_debian() {
        let root = repo_root();
        check_all(&root).expect("all version carriers must agree");

        for rel in [
            "Cargo.toml",
            "crates/sshboss-tauri/tauri.conf.json",
            "ui/package.json",
            "ui/package-lock.json",
        ] {
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            for stale in ["0.1.0", "1.0-7"] {
                assert!(
                    !text.contains(&format!("\"{stale}\"")),
                    "{rel} still carries {stale}"
                );
            }
        }
        let cmake = std::fs::read_to_string(root.join("CMakeLists.txt")).unwrap();
        assert!(!cmake.contains("VERSION 1.0 "));
    }

    #[test]
    fn source_date_epoch_exports_assert_commit_epoch_and_reject_bad_values() {
        let root = repo_root();
        let marker = "did not name the commit epoch";
        let mut sites = 0usize;
        let mut guards: Vec<(String, String)> = Vec::new();

        let mut wf_paths: Vec<_> = std::fs::read_dir(root.join(".github/workflows"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yml"))
            .collect();
        wf_paths.sort();

        for path in &wf_paths {
            let fname = path.file_name().unwrap().to_string_lossy().into_owned();
            let raw = std::fs::read_to_string(path).unwrap();
            let lines: Vec<&str> = raw.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if !line.contains("export SOURCE_DATE_EPOCH=") {
                    continue;
                }
                sites += 1;
                let mut window = Vec::new();
                for later in lines.iter().skip(idx).take(40) {
                    window.push(*later);
                    if later.trim() == "}" {
                        break;
                    }
                }
                assert!(
                    window.join("\n").contains(marker),
                    "{fname}:{} exports the epoch without asserting it",
                    idx + 1
                );
            }

            for block in workflow_bash_run_blocks(&raw) {
                let blines: Vec<&str> = block.lines().collect();
                for (idx, line) in blines.iter().enumerate() {
                    if !line.contains("export SOURCE_DATE_EPOCH=") {
                        continue;
                    }
                    let closing = (idx + 1..blines.len())
                        .find(|&j| blines[j].trim() == "}")
                        .unwrap_or_else(|| panic!("{fname}: export has no brace group after it"));
                    guards.push((fname.clone(), blines[idx..=closing].join("\n")));
                }
            }
        }
        assert!(sites >= 4, "expected at least 4 SOURCE_DATE_EPOCH export sites");
        assert!(guards.len() >= 4, "expected at least 4 bash SOURCE_DATE_EPOCH guards");

        if !cfg!(unix) || !Path::new("/bin/bash").exists() {
            return;
        }
        let shim_dir = tempfile::tempdir().unwrap();
        let shim = shim_dir.path().join("git");
        for (val, expect_fail) in [
            ("", true),
            ("0", true),
            ("-5", true),
            ("17x", true),
            ("1700000000", false),
        ] {
            std::fs::write(&shim, "#!/bin/sh\nprintf %s \"$EPOCH_SHIM_VALUE\"\n").unwrap();
            sshboss_platform::terminal::set_local_permissions(&shim, 0o755).unwrap();
            for (name, guard) in &guards {
                assert!(
                    !guard.contains("${{"),
                    "{name}: step carries a workflow expression"
                );
                let out = std::process::Command::new("/bin/bash")
                    .args(["-e", "-c", guard])
                    .current_dir(&root)
                    .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.path().display()))
                    .env("EPOCH_SHIM_VALUE", val)
                    .output()
                    .unwrap();
                assert_eq!(
                    !out.status.success(),
                    expect_fail,
                    "{name} for {val:?}: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if expect_fail {
                    assert!(String::from_utf8_lossy(&out.stdout)
                        .contains("::error::git show did not name the commit epoch"));
                } else {
                    assert!(out.stdout.is_empty());
                }
            }
        }

        if Path::new("/usr/bin/git").exists() && root.join(".git").exists() {
            std::fs::remove_file(&shim).unwrap();
            for (name, guard) in &guards {
                let out = std::process::Command::new("/bin/bash")
                    .args(["-e", "-c", guard])
                    .current_dir(&root)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "{name} real git failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}

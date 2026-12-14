//! Session, option, help, preset, backup, and local directory script commands.

use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
use sshboss_platform::SecretVault;
use sshboss_platform::terminal::{expand_tilde, stat_local_path};
use sshboss_types::{FileEntry, ProtocolScheme, TransferMode};
use crate::filemask::{FileMask, format_file_clock, format_file_date, has_wildcard, join_remote_path, matches_wildcard, remote_parent_and_name, resolve_remote_path};
use crate::presets::{ResumeSupportMode, TransferPreset, TransferPresetStore};
use crate::script_params::{PrefixMatch, resolve_prefixed_name};
use crate::session_store::SessionStore;
use crate::text_mode::{parse_transfer_mode, transfer_mode_name};
use crate::url_and_raw::{DefaultOsVault, ParsedSiteSpec, apply_env_credential_fallbacks, apply_raw_settings, parse_site_url, site_spec_from_stored, site_spec_from_stored_for_resave, stored_site_from_spec, validate_session_settings};
use super::{SCRIPT_COMMAND_HELPS, BatchMode, ScriptInterpreter};
use super::switches_and_format::{apply_open_switches, canonical_alias, parse_option_on_off, is_slash_switch, normalize_switch_prefix, resolve_local_against, slot_display_name_from_spec, xml_session_name};

impl ScriptInterpreter {
    pub(super) fn cmd_help(&mut self, args: &[String]) -> Result<(), String> {
        if !args.is_empty() {
            let mut had_err = false;
            for name in args {
                let lower = name.to_ascii_lowercase();
                let target = SCRIPT_COMMAND_HELPS
                    .iter()
                    .find(|(k, _)| *k == lower)
                    .or_else(|| {
                        let c = canonical_alias(&lower);
                        SCRIPT_COMMAND_HELPS.iter().find(|(k, _)| *k == c)
                    });
                if let Some((_, help_key)) = target {
                    self.out(&format!("{}", self.tr(help_key)));
                } else {
                    let msg = self.trp(
                        "Unknown command '{command}'. Type 'help' for a list of commands.",
                        &[("command", name)],
                    );
                    self.emit_error(&msg);
                    had_err = true;
                }
            }
            if had_err {
                // Already recorded via emit_error; return Ok so we don't double-count
                return Ok(());
            }
            return Ok(());
        }

        let mut output = String::new();
        for (name, help_key) in SCRIPT_COMMAND_HELPS {
            let translated = self.tr(help_key);
            if let Some(nl) = translated.find('\n') {
                let summary = translated[nl + 1..].trim_start_matches([' ', '\t']);
                if !summary.is_empty() {
                    output.push_str(&format!("{name:<8} {summary}\n"));
                }
            }
        }
        self.out(&format!("{output}"));
        Ok(())
    }

    pub(super) fn print_option_value(&self, name: &str) {
        let val = match name {
            "echo" => (if self.cfg.echo { "on" } else { "off" }).to_string(),
            "batch" => self.cfg.batch_mode.as_str().to_string(),
            "confirm" => (if self.cfg.confirm { "on" } else { "off" }).to_string(),
            "resume" => match self.resume_support {
                ResumeSupportMode::On => "on".to_string(),
                ResumeSupportMode::Off => "off".to_string(),
                ResumeSupportMode::Smart(_) => "automatic".to_string(),
            },
            "transfer" => transfer_mode_name(self.transfer_mode).to_string(),
            "preset" => self
                .active_preset_name
                .clone()
                .unwrap_or_else(|| "off".to_string()),
            "include" => {
                if self.option_mask.include.is_empty() {
                    "(none)".to_string()
                } else {
                    self.option_mask
                        .include
                        .iter()
                        .map(|r| r.text.as_str())
                        .collect::<Vec<_>>()
                        .join(";")
                }
            }
            "exclude" => {
                if self.option_mask.exclude.is_empty() {
                    "(none)".to_string()
                } else {
                    self.option_mask
                        .exclude
                        .iter()
                        .map(|r| r.text.as_str())
                        .collect::<Vec<_>>()
                        .join(";")
                }
            }
            "failonnomatch" => (if self.fail_on_nomatch { "on" } else { "off" }).to_string(),
            "synchdelete" => (if self.synch_delete { "on" } else { "off" }).to_string(),
            "sftpriskypublish" => (if self.sftp_risky_publish { "on" } else { "off" }).to_string(),
            "ftpriskypublish" => (if self.ftp_risky_publish { "on" } else { "off" }).to_string(),
            "reconnecttime" => {
                if self.reconnect_time_secs > 0 {
                    self.reconnect_time_secs.to_string()
                } else {
                    "off".to_string()
                }
            }
            "editor" => {
                if self.editor_cmd.is_empty() {
                    "(from SSHBOSS_EDITOR, VISUAL or EDITOR)".to_string()
                } else {
                    self.editor_cmd.clone()
                }
            }
            "editmaxsize" => self.edit_max_size.to_string(),
            _ => String::new(),
        };
        self.out(&format!("{}",
            self.trp("{name} = {value}", &[("name", name), ("value", &val)])));
    }

    pub(super) fn cmd_option(&mut self, args: &[String]) -> Result<(), String> {
        const OPTIONS: &[&str] = &[
            "echo",
            "batch",
            "confirm",
            "resume",
            "transfer",
            "include",
            "exclude",
            "failonnomatch",
            "synchdelete",
            "sftpriskypublish",
            "ftpriskypublish",
            "reconnecttime",
            "editor",
            "editmaxsize",
            "preset",
        ];
        if args.is_empty() {
            for &opt in OPTIONS {
                self.print_option_value(opt);
            }
            return Ok(());
        }

        if args[0].starts_with('-') {
            let supported = self.tr("supported: echo, batch, confirm, resume, transfer, include, exclude, failonnomatch, synchdelete, sftpriskypublish, ftpriskypublish, reconnecttime, editor, editmaxsize, preset");
            let hint = self.trp(
                "Syntax: option [<name> [<value>]] ({options})",
                &[("options", supported)],
            );
            return Err(self.wrong_args("option", &hint));
        }

        let opt_name = match resolve_prefixed_name(OPTIONS, &args[0]) {
            PrefixMatch::ExactOrUnique(n) => n,
            PrefixMatch::Ambiguous(m) => {
                return Err(format!("Option '{}' is ambiguous (matches: {m}).", args[0]));
            }
            PrefixMatch::None => {
                let hint = self.trp(
                    "The option '{name}' is not supported by this build.",
                    &[("name", &args[0])],
                );
                return Err(self.wrong_args("option", &hint));
            }
        };

        if args.len() == 1 {
            self.print_option_value(opt_name);
            return Ok(());
        }
        if args.len() > 2 && opt_name != "editor" {
            let supported = self.tr("supported: echo, batch, confirm, resume, transfer, include, exclude, failonnomatch, synchdelete, sftpriskypublish, ftpriskypublish, reconnecttime, editor, editmaxsize, preset");
            let hint = self.trp(
                "Syntax: option [<name> [<value>]] ({options})",
                &[("options", supported)],
            );
            return Err(self.wrong_args("option", &hint));
        }
        let val = &args[1];

        match opt_name {
            "echo" => {
                self.cfg.echo = parse_option_on_off(val, "echo")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "confirm" => {
                self.cfg.confirm = parse_option_on_off(val, "confirm")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "batch" => {
                const BATCH_VALS: &[&str] = &["on", "off", "abort", "continue"];
                match resolve_prefixed_name(BATCH_VALS, val) {
                    PrefixMatch::ExactOrUnique("on") => self.cfg.batch_mode = BatchMode::On,
                    PrefixMatch::ExactOrUnique("off") => self.cfg.batch_mode = BatchMode::Off,
                    PrefixMatch::ExactOrUnique("abort") => self.cfg.batch_mode = BatchMode::Abort,
                    PrefixMatch::ExactOrUnique("continue") => {
                        self.cfg.batch_mode = BatchMode::Continue;
                    }
                    _ => {
                        let hint =
                            self.tr("The value of 'batch' must be 'on', 'off', 'abort' or 'continue'.");
                        return Err(self.wrong_args("option", hint));
                    }
                }
            }
            "transfer" => {
                const TMODES: &[&str] = &["binary", "ascii", "automatic"];
                match resolve_prefixed_name(TMODES, val) {
                    PrefixMatch::ExactOrUnique(m) => {
                        self.transfer_mode = parse_transfer_mode(m).unwrap_or(TransferMode::Binary);
                    }
                    _ => {
                        let hint = self.tr("The value of 'transfer' must be binary, ascii or automatic.");
                        return Err(self.wrong_args("option", hint));
                    }
                }
            }
            "resume" => {
                const RMODES: &[&str] = &["on", "off", "automatic"];
                match resolve_prefixed_name(RMODES, val) {
                    PrefixMatch::ExactOrUnique("on") => self.resume_support = ResumeSupportMode::On,
                    PrefixMatch::ExactOrUnique("off") => {
                        self.resume_support = ResumeSupportMode::Off;
                    }
                    PrefixMatch::ExactOrUnique("automatic") => {
                        self.resume_support = ResumeSupportMode::Smart(100 * 1024);
                    }
                    _ => {
                        if let Ok(kb) = val.parse::<u64>() {
                            self.resume_support =
                                ResumeSupportMode::Smart(kb.saturating_mul(1024));
                        } else {
                            let hint =
                                self.tr("The value of 'resume' must be on, off or automatic.");
                            return Err(self.wrong_args("option", hint));
                        }
                    }
                }
            }
            "include" | "exclude" => {
                if val.eq_ignore_ascii_case("clear") {
                    self.option_mask = FileMask::default();
                    self.option_mask_used = false;
                } else {
                    let parsed =
                        FileMask::parse(val).map_err(|e| self.wrong_args("option", &e))?;
                    if (!parsed.include.is_empty() && !parsed.exclude.is_empty())
                        || val.contains('|')
                    {
                        return Err(self.wrong_args(
                            "option",
                            &format!(
                                "Do not use '|' in 'option {opt_name}'; set 'include' or 'exclude' separately."
                            ),
                        ));
                    }
                    let mut combined = FileMask::default();
                    if opt_name == "include" {
                        combined.include = parsed.include;
                    } else {
                        combined.exclude = if !parsed.exclude.is_empty() {
                            parsed.exclude
                        } else {
                            parsed.include
                        };
                    }
                    self.option_mask = combined;
                    self.option_mask_used = true;
                }
            }
            "failonnomatch" => {
                self.fail_on_nomatch = parse_option_on_off(val, "failonnomatch")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "synchdelete" => {
                self.synch_delete = parse_option_on_off(val, "synchdelete")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "ftpriskypublish" => {
                self.ftp_risky_publish = parse_option_on_off(val, "ftpriskypublish")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "sftpriskypublish" => {
                self.sftp_risky_publish = parse_option_on_off(val, "sftpriskypublish")
                    .map_err(|h| self.wrong_args("option", &h))?;
            }
            "reconnecttime" => {
                if val.eq_ignore_ascii_case("off") {
                    self.reconnect_time_secs = 0;
                } else {
                    let secs: u64 = val
                        .parse()
                        .ok()
                        .filter(|&s| (1..=3600).contains(&s))
                        .ok_or_else(|| {
                            let h = self.tr("The value of 'reconnecttime' must be a number of seconds from 1 to 3600, or 'off'.");
                            self.wrong_args("option", h)
                        })?;
                    self.reconnect_time_secs = secs;
                }
            }
            "editor" => {
                self.editor_cmd = args[1..].join(" ");
            }
            "editmaxsize" => {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    let h = self.tr("The value of 'editmaxsize' must be a number of bytes.");
                    return Err(self.wrong_args("option", h));
                }
                let bytes: u64 = val.parse().map_err(|_| {
                    let h = self.tr("The value of 'editmaxsize' must be a number of bytes.");
                    self.wrong_args("option", h)
                })?;
                if bytes == 0 {
                    let h =
                        self.tr("The value of 'editmaxsize' must be a positive number of bytes.");
                    return Err(self.wrong_args("option", h));
                }
                if bytes > (1u64 << 40) {
                    return Err(self.wrong_args(
                        "option",
                        "The value of 'editmaxsize' exceeds the maximum supported size (1 TiB).",
                    ));
                }
                self.edit_max_size = bytes;
            }
            "preset" => {
                if val.eq_ignore_ascii_case("off") {
                    self.presets_disabled = true;
                    self.active_preset_name = None;
                } else if val.eq_ignore_ascii_case("auto") {
                    self.presets_disabled = false;
                    self.active_preset_name = None;
                } else {
                    let store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                    let Some(found) = store.find(val) else {
                        let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
                        let p_str = p.display().to_string();
                        let h = self.trp(
                            "There is no transfer preset named '{name}' in '{path}'; create it with 'savepreset'.",
                            &[("name", val), ("path", &p_str)],
                        );
                        return Err(self.wrong_args("option", &h));
                    };
                    self.presets_disabled = false;
                    self.active_preset_name = Some(found.name.clone());
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn cmd_lcd(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            let h = self.tr("Syntax: lcd <directory>");
            return Err(self.wrong_args("lcd", h));
        }
        let expanded = expand_tilde(&args[0]);
        let candidate = if Path::new(&expanded).is_absolute() {
            PathBuf::from(expanded)
        } else {
            self.local_cwd.join(expanded)
        };
        let canon = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("Cannot change local directory to '{}': {e}", args[0]))?;
        if !canon.is_dir() {
            return Err(format!("'{}' is not a directory.", args[0]));
        }
        self.local_cwd = canon;
        self.out(&format!("{}", self.local_cwd.display()));
        Ok(())
    }

    pub(super) fn cmd_lmkdir(&mut self, args: &[String]) -> Result<(), String> {
        let mut parents = false;
        let mut dirs: Vec<String> = Vec::new();
        for a in args {
            if a.eq_ignore_ascii_case("-parents") || a.eq_ignore_ascii_case("-p") {
                parents = true;
            } else if a.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("lmkdir", &h));
            } else {
                dirs.push(a.clone());
            }
        }
        if dirs.is_empty() {
            return Err("Syntax: lmkdir [-parents] <directory>...".to_string());
        }
        for raw in dirs {
            let expanded = expand_tilde(&raw);
            let target = resolve_local_against(&self.local_cwd, &expanded);
            let res = if parents {
                std::fs::create_dir_all(&target)
            } else {
                std::fs::create_dir(&target)
            };
            if let Err(e) = res {
                return Err(format!(
                    "Cannot create local directory '{}': {e}",
                    target.display()
                ));
            }
            self.out(&format!("{}", target.display()));
        }
        Ok(())
    }

    pub(super) async fn cmd_find(&mut self, args: &[String]) -> Result<(), String> {
        const MAX_FIND_RESULTS: usize = 1000;
        const MAX_FIND_DIRS: usize = 512;
        let mut local = false;
        let mut explicit_mask: Option<String> = None;
        let mut positional: Vec<String> = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-local" {
                local = true;
            } else if low.starts_with("-name=") {
                explicit_mask = Some(a["-name=".len()..].to_string());
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("find", &h));
            } else {
                positional.push(a.clone());
            }
        }
        if positional.len() > 2 || (explicit_mask.is_some() && positional.len() > 1) {
            return Err("Syntax: find [-local] [<directory>] [<mask>]".to_string());
        }
        if local {
            let (start_dir, mask) = match positional.len() {
                0 => (
                    self.local_cwd.clone(),
                    explicit_mask.unwrap_or_else(|| "*".to_string()),
                ),
                1 => {
                    let raw = expand_tilde(&positional[0]);
                    if let Some(m) = explicit_mask {
                        (resolve_local_against(&self.local_cwd, &raw), m)
                    } else if has_wildcard(&raw) {
                        let resolved = resolve_local_against(&self.local_cwd, &raw);
                        let parent = resolved
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| self.local_cwd.clone());
                        let leaf = resolved
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "*".to_string());
                        (parent, leaf)
                    } else {
                        let resolved = resolve_local_against(&self.local_cwd, &raw);
                        if resolved.is_dir() {
                            (resolved, "*".to_string())
                        } else {
                            (self.local_cwd.clone(), positional[0].clone())
                        }
                    }
                }
                _ => {
                    let raw = expand_tilde(&positional[0]);
                    (
                        resolve_local_against(&self.local_cwd, &raw),
                        positional[1].clone(),
                    )
                }
            };
            if !start_dir.is_dir() {
                return Err(format!("'{}' is not a directory.", start_dir.display()));
            }
            let mut queue = std::collections::VecDeque::new();
            queue.push_back(start_dir);
            let mut visited_dirs = 0usize;
            let mut matches_found: Vec<String> = Vec::new();
            while let Some(dir) = queue.pop_front() {
                if visited_dirs >= MAX_FIND_DIRS || matches_found.len() >= MAX_FIND_RESULTS {
                    break;
                }
                visited_dirs += 1;
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                let mut items: Vec<(String, PathBuf, bool, bool)> = Vec::new();
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name == "." || name == ".." {
                        continue;
                    }
                    let p = entry.path();
                    let (is_dir, is_symlink) = match std::fs::symlink_metadata(&p) {
                        Ok(meta) => (meta.is_dir(), meta.file_type().is_symlink()),
                        Err(_) => (false, false),
                    };
                    items.push((name, p, is_dir, is_symlink));
                }
                items.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, p, is_dir, is_symlink) in items {
                    if matches_wildcard(&mask, &name) {
                        matches_found.push(p.display().to_string());
                        if matches_found.len() >= MAX_FIND_RESULTS {
                            break;
                        }
                    }
                    if is_dir && !is_symlink && queue.len() + visited_dirs < MAX_FIND_DIRS {
                        queue.push_back(p);
                    }
                }
            }
            if matches_found.is_empty() {
                return self.emit_no_match(&mask, "");
            }
            for m in &matches_found {
                self.out(m);
            }
            return Ok(());
        }

        let cwd = self.active_slot()?.remote_cwd.clone();
        let (start_dir, mask) = match positional.len() {
            0 => (cwd, explicit_mask.unwrap_or_else(|| "*".to_string())),
            1 => {
                let raw = &positional[0];
                if let Some(m) = explicit_mask {
                    (resolve_remote_path(&cwd, raw), m)
                } else if has_wildcard(raw) {
                    if raw.contains('/') {
                        let resolved = resolve_remote_path(&cwd, raw);
                        let (p, m) = remote_parent_and_name(&resolved);
                        (p, m)
                    } else {
                        (cwd, raw.clone())
                    }
                } else {
                    let resolved = resolve_remote_path(&cwd, raw);
                    let is_dir = matches!(
                        self.slots[self.active_slot].session.stat(&resolved).await,
                        Ok(Some(ref entry)) if entry.is_dir
                    );
                    if is_dir {
                        (resolved, "*".to_string())
                    } else {
                        (cwd, raw.clone())
                    }
                }
            }
            _ => (
                resolve_remote_path(&cwd, &positional[0]),
                positional[1].clone(),
            ),
        };
        let first_entries = match self.slots[self.active_slot].session.list_dir(&start_dir).await {
            Ok(v) => v,
            Err(e) => return Err(self.remote_error("read directory", &start_dir, &e.to_string())),
        };
        let mut queue: std::collections::VecDeque<(String, Option<Vec<FileEntry>>)> =
            std::collections::VecDeque::new();
        queue.push_back((start_dir, Some(first_entries)));
        let mut visited_dirs = 0usize;
        let mut matches_found: Vec<String> = Vec::new();
        while let Some((dir_path, preloaded)) = queue.pop_front() {
            if visited_dirs >= MAX_FIND_DIRS || matches_found.len() >= MAX_FIND_RESULTS {
                break;
            }
            visited_dirs += 1;
            let mut entries = match preloaded {
                Some(v) => v,
                None => match self.slots[self.active_slot].session.list_dir(&dir_path).await {
                    Ok(v) => v,
                    Err(_) => continue,
                },
            };
            entries.retain(|e| e.name != "." && e.name != "..");
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for entry in entries {
                let full = join_remote_path(&dir_path, &entry.name);
                if matches_wildcard(&mask, &entry.name) {
                    matches_found.push(full.clone());
                    if matches_found.len() >= MAX_FIND_RESULTS {
                        break;
                    }
                }
                if entry.is_dir && !entry.is_symlink && queue.len() + visited_dirs < MAX_FIND_DIRS {
                    queue.push_back((full, None));
                }
            }
        }
        if matches_found.is_empty() {
            return self.emit_no_match(&mask, "");
        }
        for m in &matches_found {
            self.out(m);
        }
        Ok(())
    }

    pub(super) fn emit_no_match(&self, mask: &str, detail: &str) -> Result<(), String> {
        let mut msg = format!("No files found matching '{mask}'.");
        if !detail.is_empty() {
            msg.push(' ');
            msg.push_str(detail);
        }
        if self.fail_on_nomatch {
            Err(msg)
        } else {
            self.out(&format!("{msg}"));
            Ok(())
        }
    }

    pub(super) fn cmd_lls(&self, args: &[String]) -> Result<(), String> {
        if args.len() > 1 {
            let h = self.tr("Syntax: lls [<directory>[/<mask>]]");
            return Err(self.wrong_args("lls", h));
        }
        if let Some(first) = args.first() {
            if first.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored. Prefix a filename beginning with '-' with './'.",
                    &[("switch", first)],
                );
                return Err(self.wrong_args("lls", &h));
            }
        }

        let raw_arg = args.first().map(|s| expand_tilde(s));
        let path = match &raw_arg {
            Some(expanded) => resolve_local_against(&self.local_cwd, expanded),
            None => self.local_cwd.clone(),
        };
        let mut message_mask = "*.*".to_string();
        if raw_arg.is_some() {
            if let Some(leaf) = path.file_name().map(|s| s.to_string_lossy().into_owned()) {
                if has_wildcard(&leaf) {
                    message_mask = leaf;
                }
            }
        }

        let mut matched_paths: Vec<PathBuf> = Vec::new();
        let top_info = stat_local_path(&path);
        if top_info.exists && top_info.is_dir && !has_wildcard(&path.display().to_string()) {
            let rd = match std::fs::read_dir(&path) {
                Ok(rd) => rd,
                Err(e) => return self.emit_no_match(&message_mask, &e.to_string()),
            };
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if name != "." && name != ".." {
                    matched_paths.push(item.path());
                }
            }
        } else if has_wildcard(&path.display().to_string()) {
            let dir = path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(&self.local_cwd);
            let leaf_pat = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let rd = match std::fs::read_dir(dir) {
                Ok(rd) => rd,
                Err(e) => return self.emit_no_match(&message_mask, &e.to_string()),
            };
            for item in rd.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if name != "." && name != ".." && matches_wildcard(&leaf_pat, &name) {
                    matched_paths.push(item.path());
                }
            }
        } else if top_info.exists {
            matched_paths.push(path);
        } else {
            return self.emit_no_match(&message_mask, "No such file or directory.");
        }

        matched_paths.sort();

        struct LlsRow {
            date: String,
            time: String,
            size: String,
            name: String,
        }

        let mut rows = Vec::with_capacity(matched_paths.len());
        let mut date_len = 0usize;
        let mut time_len = 0usize;
        for entry_path in matched_paths {
            let name = entry_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry_path.display().to_string());
            if name == "." {
                continue;
            }
            let info = stat_local_path(&entry_path);
            let date = format_file_date(info.mtime);
            let time = format_file_clock(info.mtime);
            let size = if info.is_dir {
                format!("{:<14}", "<DIR>")
            } else {
                format!("{:>14}", info.size)
            };
            date_len = date_len.max(date.len());
            time_len = time_len.max(time.len());
            rows.push(LlsRow {
                date,
                time,
                size,
                name,
            });
        }

        if rows.is_empty() {
            return self.emit_no_match(&message_mask, "");
        }

        for r in rows {
            self.out(&format!("{:<dw$}  {:<tw$}    {} {}",
                r.date,
                r.time,
                r.size,
                r.name,
                dw = date_len,
                tw = time_len));
        }
        Ok(())
    }

    pub(super) fn cmd_presets(&self, args: &[String]) -> Result<(), String> {
        if !args.is_empty() {
            return Err("Syntax: presets".to_string());
        }
        let store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        if store.presets().is_empty() {
            let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
            let p_str = p.display().to_string();
            self.out(&format!("{}",
                self.trp(
                    "There are no transfer presets in '{path}' (create one with 'savepreset').",
                    &[("path", &p_str)],
                )));
            return Ok(());
        }
        for p in store.presets() {
            let active = !self.presets_disabled
                && self
                    .active_preset_name
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&p.name));
            let mark = if active { "* " } else { "  " };
            self.out(&format!("{mark}{}: {}", p.name, p.describe()));
        }
        Ok(())
    }

    pub(super) fn cmd_savepreset(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() < 2 {
            return Err("Syntax: savepreset <name> <setting>[=<value>]...".to_string());
        }
        let mut store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        let mut preset = store.find(&args[0]).cloned().unwrap_or(TransferPreset {
            name: args[0].clone(),
            ..TransferPreset::default()
        });
        preset.name = args[0].clone();
        for item in &args[1..] {
            if let Some((k, v)) = item.split_once('=') {
                let k_clean = k.strip_prefix('-').unwrap_or(k);
                preset.parse_setting(k_clean, v)?;
            } else {
                let item_clean = item.strip_prefix('-').unwrap_or(item);
                preset.parse_setting(item_clean, "")?;
            }
        }
        store.add_or_update(preset)?;
        store.save_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        self.out(&format!("{}",
            self.trp("Preset '{name}' saved.", &[("name", &args[0])])));
        Ok(())
    }

    pub(super) fn cmd_rmspreset(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            return Err("Syntax: rmspreset <name>".to_string());
        }
        let mut store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        store.remove(&args[0]).map_err(|_| {
            let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
            let p_str = p.display().to_string();
            self.trp(
                "There is no transfer preset named '{name}' in '{path}'.",
                &[("name", &args[0]), ("path", &p_str)],
            )
        })?;
        store.save_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
        if self
            .active_preset_name
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(&args[0]))
        {
            self.active_preset_name = None;
        }
        self.out(&format!("Removed transfer preset '{}'.", args[0]));
        Ok(())
    }

    pub(super) async fn cmd_sessions(&mut self, args: &[String]) -> Result<(), String> {
        let vault_override = self.secret_vault.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        let mut store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;
        if args.is_empty() || (args.len() == 1 && args[0].eq_ignore_ascii_case("list")) {
            if store.sites().is_empty() {
                self.out(&format!("{}",
                    self.tr("There are no stored sessions. Use 'savesession <name>' to store the current connection.")));
                return Ok(());
            }
            for s in store.sites() {
                let port = if s.port == 0 {
                    s.protocol.default_port()
                } else {
                    s.port
                };
                let user_prefix = if s.username.is_empty() {
                    String::new()
                } else {
                    format!("{}@", s.username)
                };
                let preset_suffix = if s.preset.is_empty() {
                    String::new()
                } else {
                    format!(" (preset {})", s.preset)
                };
                self.out(&format!("{}  {}://{}{}:{}{}",
                    s.name,
                    s.protocol.as_str(),
                    user_prefix,
                    s.host,
                    port,
                    preset_suffix));
            }
            return Ok(());
        }

        if args.len() == 2 && args[0].eq_ignore_ascii_case("export") {
            let dest = PathBuf::from(expand_tilde(&args[1]));
            let mut portable = SessionStore::new();
            for s in store.sites() {
                let mut copy = s.clone();
                copy.password = None;
                copy.password_raw = None;
                copy.proxy_password = None;
                copy.proxy_password_raw = None;
                copy.tunnel.password = None;
                copy.tunnel_password_raw = None;
                copy.tunnel_passphrase = None;
                copy.tunnel_passphrase_raw = None;
                portable.upsert(copy);
            }
            let text = portable.serialize_ini(None)?;
            sshboss_platform::write_private_file_atomic(&dest, text.as_bytes())
                .map_err(|e| e.to_string())?;
            self.out(&format!("Exported {} session(s) to '{}'.",
                store.sites().len(),
                dest.display()));
            return Ok(());
        }

        if args.len() == 2 && args[0].eq_ignore_ascii_case("import") {
            let src = PathBuf::from(expand_tilde(&args[1]));
            let text = std::fs::read_to_string(&src)
                .map_err(|e| format!("Cannot read '{}': {e}", src.display()))?;
            let imported = SessionStore::parse_ini(&text, None)?;
            let count = imported.sites().len();
            for s in imported.sites() {
                store.upsert(s.clone());
            }
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            self.out(&format!("Imported {count} session(s) from '{}'.", src.display()));
            return Ok(());
        }

        if args.len() == 1 && args[0].eq_ignore_ascii_case("folders") {
            let folders = store.folders();
            if folders.is_empty() {
                self.out(&format!("{}", self.tr("There are no session folders.")));
                return Ok(());
            }
            for f in folders {
                self.out(&format!("  {f}/"));
            }
            return Ok(());
        }

        if args.len() == 1
            && (args[0].to_ascii_lowercase().starts_with("-folder=")
                || (args[0].len() > 1 && args[0].ends_with('/')))
        {
            let raw_folder = if args[0].to_ascii_lowercase().starts_with("-folder=") {
                &args[0]["-folder=".len()..]
            } else {
                &args[0]
            };
            let folder_clean = raw_folder.trim_end_matches('/');
            let prefix = format!("{folder_clean}/");
            let matched: Vec<&str> = store
                .sites()
                .iter()
                .filter(|s| !folder_clean.is_empty() && s.name.starts_with(&prefix))
                .map(|s| s.name.as_str())
                .collect();
            if matched.is_empty() {
                return Err(self.trp(
                    "There are no stored sessions in folder '{folder}'.",
                    &[("folder", raw_folder)],
                ));
            }
            for m in matched {
                self.out(&format!("  {m}"));
            }
            return Ok(());
        }

        if args.len() == 1 {
            let Some(site) = store.find(&args[0]).cloned() else {
                return Err(self.trp(
                    "There is no stored session named '{name}'.",
                    &[("name", &args[0])],
                ));
            };
            let mut spec = site_spec_from_stored(&site)?;
            self.apply_cli_defaults(&mut spec)?;
            apply_env_credential_fallbacks(&mut spec);
            validate_session_settings(&spec)?;
            return self.open_slot_from_spec(spec).await;
        }

        Err(self.wrong_args(
            "session",
            self.tr("Syntax: sessions [NAME|list|export <file>|import <file>]."),
        ))
    }

    pub(super) async fn cmd_backup(&mut self, args: &[String]) -> Result<(), String> {
        use std::io::Read;
        const SYNTAX: &str = "Syntax: backup export <file> | review <file> | import <file> <decisions.json>.";
        let sub = args.first().map(|value| value.to_ascii_lowercase()).unwrap_or_default();
        if !((sub == "export" || sub == "review") && args.len() == 2 || sub == "import" && args.len() == 3) {
            return Err(SYNTAX.into());
        }
        let path = std::path::PathBuf::from(expand_tilde(&args[1]));
        let password = match self.backup_password.clone() {
            Some(password) => password,
            None => match std::env::var("SSHBOSS_BACKUP_PASSWORD") {
                Ok(value) => Zeroizing::new(value),
                Err(_) => return Err("Set SSHBOSS_BACKUP_PASSWORD to the backup password.".into()),
            },
        };
        let vault_override = self.secret_vault.clone();
        let default_vault = sshboss_platform::NativeSecretVault::new();
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        if sub == "import" && !self.slots.is_empty() { return Err("Close open sessions before restoring a backup.".into()); }
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&self.cfg.config_dir)
            .map_err(|_| "Close any open SSHBoss window or other configuration process before using a backup.".to_string())?;
        if sub == "export" {
            vault.validate_container_export_destination(&path).map_err(|e| e.to_string())?;
            let bytes = crate::backup::export_portable_document(&self.cfg.config_dir, vault, &password, None)?;
            sshboss_platform::write_exclusive_private_file(&path, &bytes).map_err(|e| format!("Cannot export backup to '{}': {e}", args[1]))?;
            self.out(&format!("Backup exported to '{}'.", args[1]));
            return Ok(());
        }
        let limit = crate::portable_backup_document::MAX_DOCUMENT_BYTES + crate::portable_backup_envelope::HEADER_LEN + crate::portable_backup_envelope::TAG_LEN;
        let file = std::fs::File::open(&path).map_err(|e| format!("Cannot read backup: {e}"))?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("Cannot read backup: {e}"))?;
        if bytes.len() > limit { return Err("Backup exceeds size limit.".into()); }
        if sub == "review" {
            let review = crate::backup::review_portable_document(&self.cfg.config_dir, vault, &bytes, &password)?;
            let rendered = serde_json::to_string_pretty(&review).map_err(|_| "Cannot render backup review")?;
            self.out(&rendered);
            return Ok(());
        }
        let decisions_path = std::path::PathBuf::from(expand_tilde(&args[2]));
        let file = std::fs::File::open(decisions_path).map_err(|e| format!("Cannot read backup decisions: {e}"))?;
        let mut data = Zeroizing::new(Vec::new());
        file.take(1024 * 1024 + 1).read_to_end(&mut data).map_err(|e| format!("Cannot read backup decisions: {e}"))?;
        if data.len() > 1024 * 1024 { return Err("Backup decisions exceed size limit.".into()); }
        let decisions: crate::backup::PortableBackupDecisions = serde_json::from_slice(&data).map_err(|_| "Invalid backup decisions file.")?;
        crate::backup::publish_reviewed_portable_document(&self.cfg.config_dir, vault, &bytes, &password, &decisions, &lock)
            .map_err(|e| format!("Cannot restore backup from '{}': {e}", args[1]))?;
        self.active_preset_name = None;
        self.out(&format!("Backup restored from '{}'.", args[1]));
        Ok(())
    }

    pub(super) fn cmd_savesession(&mut self, args: &[String]) -> Result<(), String> {
        if args.is_empty() {
            return Err(self.wrong_args(
                "savesession",
                "Syntax: savesession <name> [ <site-url> ] [ options ]",
            ));
        }
        let name = args[0].trim();
        if name.is_empty()
            || name.starts_with('/')
            || name.ends_with('/')
            || name.contains("//")
            || name.chars().any(|c| c.is_control())
        {
            let h = self.trp("The session name '{name}' is not valid.", &[("name", name)]);
            return Err(self.wrong_args("savesession", &h));
        }

        let vault_override = self.secret_vault.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        let mut store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;

        let connected = !self.slots.is_empty();
        let mut rest_idx = 1usize;
        let mut url_had_password = false;
        let mut spec = if args.get(1).is_some_and(|a| !a.starts_with('-')) {
            rest_idx = 2;
            let parsed =
                parse_site_url(&args[1]).map_err(|e| self.wrong_args("savesession", &e))?;
            url_had_password = parsed.session.password.is_some();
            parsed
        } else if connected {
            self.slots[self.active_slot].spec.clone()
        } else if let Some(existing) = store.find(name) {
            site_spec_from_stored_for_resave(existing)
        } else {
            let mut blank = ParsedSiteSpec::default();
            blank.session.host.clear();
            blank.session.initial_dir.clear();
            blank
        };

        let mut save_password = url_had_password;
        let mut explicit_password: Option<String> = None;
        let mut save_passphrase = false;
        let mut explicit_passphrase: Option<String> = None;
        let mut port_given = false;
        let mut protocol_given = false;
        let mut switch_tokens: Vec<String> = Vec::new();
        let tail = &args[rest_idx..];
        let mut i = 0usize;
        while i < tail.len() {
            let a = &tail[i];
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            if low == "-rawsettings" || low.starts_with("-rawsettings=") {
                let explicit_count = if let Some(cs) = low.strip_prefix("-rawsettings=") {
                    let cnt: usize = cs.parse().ok().filter(|&c| c > 0).ok_or_else(|| {
                        self.wrong_args(
                            "savesession",
                            &format!("Invalid '{a}' count (expected positive integer)."),
                        )
                    })?;
                    Some(cnt)
                } else {
                    None
                };
                let mut pairs = Vec::new();
                while i + 1 < tail.len() && explicit_count.is_none_or(|c| pairs.len() < c) {
                    let next_s = &tail[i + 1];
                    if next_s.is_empty() || next_s.starts_with('-') || !next_s.contains('=') {
                        break;
                    }
                    pairs.push(next_s.clone());
                    i += 1;
                }
                if pairs.is_empty() || explicit_count.is_some_and(|c| pairs.len() != c) {
                    return Err(self.wrong_args(
                        "savesession",
                        &format!("'{a}' requires matching NAME=VALUE arguments."),
                    ));
                }
                apply_raw_settings(&mut spec, &pairs)
                    .map_err(|e| self.wrong_args("savesession", &e))?;
            } else if low.starts_with("-host=") {
                spec.session.host = norm["-host=".len()..].to_string();
            } else if low.starts_with("-port=") {
                let val = &norm["-port=".len()..];
                let p: u16 = val.parse().ok().filter(|&p| p >= 1).ok_or_else(|| {
                    let h = self.trp(
                        "Invalid port number '{value}' (expected 1 through 65535).",
                        &[("value", val)],
                    );
                    self.wrong_args("savesession", &h)
                })?;
                spec.session.port = p;
                spec.explicit_port = true;
                port_given = true;
            } else if low.starts_with("-username=") {
                spec.session.username = norm["-username=".len()..].to_string();
            } else if low.starts_with("-protocol=") {
                let val = norm["-protocol=".len()..].trim().to_ascii_lowercase();
                let proto = match val.as_str() {
                    "sftp" => ProtocolScheme::Sftp,
                    "ssh" => ProtocolScheme::Ssh,
                    "scp" => ProtocolScheme::Scp,
                    "ftp" => ProtocolScheme::Ftp,
                    "ftps" => {
                        spec.raw_fields.insert("ftps".to_string(), "1".to_string());
                        ProtocolScheme::Ftps
                    }
                    "ftpes" => {
                        spec.raw_fields.insert("ftps".to_string(), "3".to_string());
                        ProtocolScheme::Ftpes
                    }
                    "dav" | "http" => ProtocolScheme::Dav,
                    "webdav" | "https" => ProtocolScheme::Webdav,
                    "davs" => ProtocolScheme::Davs,
                    "webdavs" => ProtocolScheme::Webdavs,
                    "s3" => {
                        spec.raw_fields
                            .insert("s3_protocol".to_string(), "1".to_string());
                        ProtocolScheme::S3
                    }
                    _ => {
                        let h = self.trp(
                            "Unsupported protocol '{protocol}'.",
                            &[("protocol", &val)],
                        );
                        return Err(self.wrong_args("savesession", &h));
                    }
                };
                spec.session.protocol = proto;
                protocol_given = true;
            } else if low.starts_with("-remotedir=") {
                spec.session.initial_dir = norm["-remotedir=".len()..].to_string();
            } else if low.starts_with("-localdir=") {
                spec.session.local_dir = expand_tilde(&norm["-localdir=".len()..]);
            } else if low == "-password" {
                save_password = true;
            } else if low.starts_with("-password=") {
                save_password = true;
                explicit_password = Some(norm["-password=".len()..].to_string());
            } else if low == "-passphrase" {
                // Like -password: persist the passphrase only when the caller
                // asks, never because a connection merely used it.
                save_passphrase = true;
            } else if low.starts_with("-passphrase=") {
                save_passphrase = true;
                explicit_passphrase = Some(norm["-passphrase=".len()..].to_string());
            } else {
                switch_tokens.push(a.clone());
            }
            i += 1;
        }

        if !switch_tokens.is_empty() {
            apply_open_switches(&mut spec, &switch_tokens, true, &self.cfg.locale)
                .map_err(|e| self.wrong_args("savesession", &e))?;
        }

        if spec.session.host.trim().is_empty() {
            return Err(self.wrong_args(
                "savesession",
                "Savesession requires a host name (connect first, pass a site URL, or pass -host=HOST).",
            ));
        }

        if !port_given {
            if !connected && !spec.explicit_port {
                if let Some(cli_p) = self.cfg.cli_defaults.port {
                    spec.session.port = cli_p;
                    spec.explicit_port = true;
                }
            }
            if (!connected && !spec.explicit_port) || (protocol_given && self.cfg.cli_defaults.port.is_none()) {
                let default_p = if matches!(
                    spec.session.protocol,
                    ProtocolScheme::Ftp | ProtocolScheme::Ftps
                ) && spec.raw_fields.get("ftps").map(String::as_str) == Some("1")
                {
                    990
                } else {
                    spec.session.protocol.default_port()
                };
                spec.session.port = default_p;
            }
        }

        if save_password {
            let pw = explicit_password
                .or_else(|| spec.session.password.clone())
                .or_else(|| self.cfg.cli_defaults.password.clone())
                .or_else(|| std::env::var("SSHBOSS_PASSWORD").ok().filter(|s| !s.is_empty()));
            let Some(secret) = pw.filter(|s| !s.is_empty()) else {
                return Err(self.wrong_args(
                    "savesession",
                    self.tr("The password of this connection is not known (it was typed or taken from a key or an agent), so it cannot be stored."),
                ));
            };
            spec.session.password = Some(secret);
        } else if !url_had_password {
            spec.session.password = None;
        }
        // Mirror the password rule for the key password: a passphrase used
        // by the connection is only persisted when asked for with -passphrase;
        // the ciphertext of an unreadable stored one is preserved by the store.
        if save_passphrase {
            let pp = explicit_passphrase.or_else(|| spec.passphrase.clone());
            let Some(secret) = pp.filter(|s| !s.is_empty()) else {
                return Err(self.wrong_args(
                    "savesession",
                    self.tr("The key password of this connection is not known (it was taken from an agent or an unencrypted key), so it cannot be stored."),
                ));
            };
            spec.passphrase = Some(secret);
        } else {
            spec.passphrase = None;
        }

        validate_session_settings(&spec).map_err(|e| self.wrong_args("savesession", &e))?;
        if !spec.preset_name.is_empty() {
            let preset_store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))
                .map_err(|e| self.wrong_args("savesession", &e))?;
            if preset_store.find(&spec.preset_name).is_none() {
                let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
                let p_str = p.display().to_string();
                let h = self.trp(
                    "There is no transfer preset named '{name}' in '{path}'.",
                    &[("name", &spec.preset_name), ("path", &p_str)],
                );
                return Err(self.wrong_args("savesession", &h));
            }
        }

        let stored_non_empty_pw = spec
            .session
            .password
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let mut site = stored_site_from_spec(name, &spec);
        let site_proto = site.protocol.as_str().to_string();
        let site_user = site.username.clone();
        let site_host = site.host.clone();
        let mut staged_keys = Vec::new();
        let mut staged_tls = Vec::new();
        let transactional = vault.supports_session_material_transactions();
        if transactional {
            crate::vault_staging::stage_session_ssh_keys(&mut site, &mut staged_keys)?;
            crate::vault_staging::stage_session_tls_material(&mut site, &mut staged_tls)?;
        }
        store.upsert(site);
        if transactional {
            let mut imports: Vec<_> = staged_keys.iter().map(crate::vault_staging::StagedSessionKey::as_import).collect();
            imports.extend(staged_tls.iter().map(crate::vault_staging::StagedTlsMaterial::as_import));
            store.save_with_materials(&self.cfg.config_dir, vault, &imports)?;
        } else { store.save_to_dir(&self.cfg.config_dir, vault)?; }
        let sessions_path = self.cfg.config_dir.join("sessions.ini");
        let sessions_loc = format!(" in {}", sessions_path.display());
        self.emit_status(&self.trp(
            "Stored session '{name}' for {protocol}://{user}@{host}{location}.",
            &[
                ("name", name),
                ("protocol", &site_proto),
                ("user", &site_user),
                ("host", &site_host),
                ("location", &sessions_loc),
            ],
        ));
        if stored_non_empty_pw {
            let key_path = self.cfg.config_dir.join("sessions.key");
            let loc = format!(" under '{}'", key_path.display());
            self.emit_status(&self.trp(
                "Warning: the password was stored encrypted in the session file{location}. It is readable by this account only; remove it with 'savesession {name}' after connecting with a key or an agent.",
                &[("location", &loc), ("name", name)],
            ));
        }
        Ok(())
    }

    pub(super) fn cmd_rmsession(&mut self, args: &[String]) -> Result<(), String> {
        let vault_override = self.secret_vault.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
        let mut store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;
        if args.len() == 2 && args[0].eq_ignore_ascii_case("-folder") {
            let folder_clean = args[1].trim_end_matches('/');
            let removed = store.remove_folder(folder_clean);
            if removed == 0 {
                return Err(self.trp(
                    "There are no stored sessions in folder '{folder}'.",
                    &[("folder", &args[1])],
                ));
            }
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            let count_s = removed.to_string();
            self.emit_status(&self.trp(
                "Removed {count} stored session(s) in folder '{folder}'.",
                &[("count", &count_s), ("folder", &args[1])],
            ));
            return Ok(());
        }
        if args.len() != 1 {
            return Err(self.wrong_args(
                "rmsession",
                self.tr("Syntax: rmsession [-folder] <name>."),
            ));
        }
        if args[0].len() > 1 && args[0].ends_with('/') {
            let folder_clean = args[0].trim_end_matches('/');
            let removed = store.remove_folder(folder_clean);
            if removed == 0 {
                return Err(self.trp(
                    "There are no stored sessions in folder '{folder}'.",
                    &[("folder", &args[0])],
                ));
            }
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            let count_s = removed.to_string();
            self.emit_status(&self.trp(
                "Removed {count} stored session(s) in folder '{folder}'.",
                &[("count", &count_s), ("folder", &args[0])],
            ));
            return Ok(());
        }
        if store.remove(&args[0]) {
            store.save_to_dir(&self.cfg.config_dir, vault)?;
            self.emit_status(&self.trp(
                "Removed the stored session '{name}'.",
                &[("name", &args[0])],
            ));
            return Ok(());
        }
        Err(self.trp(
            "There is no stored session named '{name}'.",
            &[("name", &args[0])],
        ))
    }

    pub(super) fn cmd_session(&mut self, args: &[String]) -> Result<(), String> {
        if self.slots.is_empty() {
            return Err(self
                .tr("Not connected. Use 'open' to connect to a site first.")
                .to_string());
        }
        if args.len() > 1 {
            return Err(
                self.wrong_args("session", self.tr("Syntax: session [<index>]."))
            );
        }
        if !args.is_empty() {
            let idx_1: usize = args[0]
                .parse()
                .ok()
                .filter(|&n| n >= 1 && n <= self.slots.len())
                .ok_or_else(|| {
                    self.trp("Invalid session index '{index}'.", &[("index", &args[0])])
                })?;
            self.active_slot = idx_1 - 1;
            let xml_name = xml_session_name(&self.slots[self.active_slot].spec);
            self.logger.set_session_name(&xml_name);
        } else {
            // Collect first: `out` borrows the interpreter, which the
            // session list is borrowed from while it is being walked.
            let listing: Vec<String> = self
                .slots
                .iter()
                .enumerate()
                .map(|(idx, slot)| {
                    format!("{:3}  {}", idx + 1, slot_display_name_from_spec(&slot.spec))
                })
                .collect();
            for line in listing {
                self.out(&line);
            }
        }
        let active_idx_s = (self.active_slot + 1).to_string();
        let active_name = slot_display_name_from_spec(&self.slots[self.active_slot].spec);
        self.out(&format!("{}",
            self.trp(
                "Active session: {index} ({name})",
                &[("index", &active_idx_s), ("name", &active_name)],
            )));
        Ok(())
    }

    pub(super) async fn cmd_open(&mut self, args: &[String]) -> Result<(), String> {
        let mut positional = Vec::new();
        let mut switch_tokens = Vec::new();
        let mut raw_remaining: Option<usize> = None;
        let mut in_unbounded_raw = false;
        for tok in args {
            if let Some(rem) = raw_remaining {
                if rem > 0 {
                    switch_tokens.push(tok.clone());
                    raw_remaining = Some(rem - 1);
                    continue;
                }
                raw_remaining = None;
            }
            if in_unbounded_raw {
                switch_tokens.push(tok.clone());
                continue;
            }
            let norm = normalize_switch_prefix(tok);
            let low = norm.to_ascii_lowercase();
            if low == "-rawsettings" {
                in_unbounded_raw = true;
                switch_tokens.push(tok.clone());
            } else if let Some(cs) = low.strip_prefix("-rawsettings=") {
                switch_tokens.push(tok.clone());
                if let Ok(cnt) = cs.parse::<usize>() {
                    raw_remaining = Some(cnt);
                } else {
                    in_unbounded_raw = true;
                }
            } else if tok.starts_with('-') || is_slash_switch(tok) {
                switch_tokens.push(tok.clone());
            } else {
                positional.push(tok.clone());
            }
        }
        if positional.len() != 1 {
            return Err(self.wrong_args(
                "open",
                "Syntax: open <site-url-or-stored-name> [ options ]",
            ));
        }
        let target = &positional[0];
        let mut spec = if target.contains("://") {
            parse_site_url(target)?
        } else {
            let mut probe = ParsedSiteSpec::default();
            apply_open_switches(&mut probe, &switch_tokens, false, &self.cfg.locale)?;
            let vault_override = self.secret_vault.clone();
            let default_vault = DefaultOsVault;
            let vault: &dyn SecretVault = vault_override.as_deref().unwrap_or(&default_vault);
            let store = SessionStore::load_from_dir(&self.cfg.config_dir, vault)?;
            let Some(site) = store.find(target) else {
                return Err(format!(
                    "'{target}' is neither a session URL (scheme://host) nor a stored session."
                ));
            };
            site_spec_from_stored(site)?
        };
        self.apply_cli_defaults(&mut spec)?;
        apply_open_switches(&mut spec, &switch_tokens, false, &self.cfg.locale)?;
        apply_env_credential_fallbacks(&mut spec);
        validate_session_settings(&spec)?;
        self.open_slot_from_spec(spec).await?;
        Ok(())
    }

    pub(super) async fn cmd_close(&mut self, args: &[String]) -> Result<(), String> {
        if self.slots.is_empty() {
            return Err(self
                .tr("Not connected. Use 'open' to connect to a site first.")
                .to_string());
        }
        if args.len() > 1 {
            return Err(self.wrong_args("close", self.tr("Syntax: close [<index>].")));
        }
        let idx = if args.is_empty() {
            self.active_slot
        } else {
            let n: usize = args[0]
                .parse()
                .ok()
                .filter(|&n| n >= 1 && n <= self.slots.len())
                .ok_or_else(|| {
                    self.trp("Invalid session index '{index}'.", &[("index", &args[0])])
                })?;
            n - 1
        };
        if self.adopted_slot == Some(idx) {
            // The panel's own connection is the tab's; closing it here would
            // disconnect the window the user is typing in. Closing the tab
            // is what closes this session.
            return Err(self
                .tr("The panel's session is closed by closing its tab.")
                .to_string());
        }
        let removed = self.slots.remove(idx);
        let _ = removed.session.close().await;
        if let Some(adopted) = self.adopted_slot.filter(|&adopted| idx < adopted) {
            self.adopted_slot = Some(adopted - 1);
        }
        if self.active_slot >= self.slots.len() && !self.slots.is_empty() {
            self.active_slot = self.slots.len() - 1;
        }
        if !self.slots.is_empty() {
            let xml_name = xml_session_name(&self.slots[self.active_slot].spec);
            self.logger.set_session_name(&xml_name);
        }
        let closed_name = slot_display_name_from_spec(&removed.spec);
        self.out(&format!("{}",
            self.trp("Session '{name}' closed.", &[("name", &closed_name)])));
        Ok(())
    }
}

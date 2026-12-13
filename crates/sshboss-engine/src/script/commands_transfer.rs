//! File transfer (`get`/`put`), `synchronize`, `keepuptodate`, editor, WebDAV/S3, and terminal script commands.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sshboss_platform::SecretVault;
use sshboss_platform::terminal::{expand_tilde, launch_desktop_ssh_terminal, stat_local_path};
use sshboss_proto::ProgressCallback;
use sshboss_proto::webdav::{DavEtagPrecondition, dav_entity_tag};
use sshboss_types::{FileEntry, ProtocolScheme, TransferMode};
use crate::editor::{EditOptions, edit_remote_file};
use crate::filemask::{FileMask, format_ls_time, format_sync_time, has_wildcard, join_remote_path, matches_wildcard, parse_permissions_expr, remote_parent_and_name, resolve_remote_path};
use crate::keepuptodate::{KeepUpToDateOptions, run_keep_up_to_date};
use crate::presets::{PresetPermissions, ResumeSupportMode, TransferPresetStore};
use crate::script_params::{PrefixMatch, resolve_prefixed_name};
use crate::sync_planner::{SyncAction, SyncConflictPolicy, SyncCriteria, SyncMode, SyncOptions, SyncState, apply_sync_plan, plan_synchronization};
use crate::text_mode::{EolStyle, parse_transfer_mode};
use crate::transfer::{TransferFlags, download_directory_recursive, download_single_file, safe_tree_name, upload_directory_recursive, upload_single_file};
use crate::url_and_raw::{DefaultOsVault, connect_ssh_for_shell_with_vault, is_ssh_scheme, is_webdav_scheme};
use super::{BatchMode, ScriptInterpreter};
use super::switches_and_format::{run_pty_shell_session, run_mosh_shell_session, apply_raw_transfer_pair, is_slash_switch, normalize_switch_prefix, resolve_local_against};

impl ScriptInterpreter {
    pub(super) fn base_transfer_flags(&self, sample_filename: Option<&str>) -> Result<TransferFlags, String> {
        let resume_forced = matches!(self.resume_support, ResumeSupportMode::On);
        let mut flags = TransferFlags {
            transfer_mode: if resume_forced {
                TransferMode::Binary
            } else {
                self.transfer_mode
            },
            resume: resume_forced,
            resume_support: self.resume_support,
            sftp_risky_publish: self.sftp_risky_publish,
            ftp_risky_publish: self.ftp_risky_publish,
            ..TransferFlags::default()
        };

        if !self.presets_disabled {
            let store = TransferPresetStore::load_with_vault(
                &self.cfg.config_dir,
                self.secret_vault.as_deref().unwrap_or(&DefaultOsVault),
            )?;
            if let Some(ref explicit_name) = self.active_preset_name {
                let Some(p) = store.find(explicit_name) else {
                    let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
                    let p_str = p.display().to_string();
                    return Err(self.trp(
                        "There is no transfer preset named '{name}' in '{path}'.",
                        &[("name", explicit_name), ("path", &p_str)],
                    ));
                };
                flags.apply_preset(p);
            } else if let Ok(slot) = self.active_slot() {
                let hostport = format!("{}:{}", slot.spec.session.host, slot.spec.session.port);
                let local_dir = self.local_cwd.display().to_string();
                let matched = match sample_filename {
                    Some(fname) => store.match_transfer(
                        &hostport,
                        &slot.spec.session.username,
                        &slot.remote_cwd,
                        &local_dir,
                        fname,
                    ),
                    None => store.match_session(
                        &hostport,
                        &slot.spec.session.username,
                        &slot.remote_cwd,
                        &local_dir,
                    ),
                };
                if let Some(p) = matched {
                    flags.apply_preset(p);
                }
            }
        }

        if self.option_mask_used {
            flags.file_mask = self.option_mask.clone();
        }
        Ok(flags)
    }

    pub(super) async fn cmd_get(&mut self, args: &[String]) -> Result<(), String> {
        // Parse & validate switches BEFORE RequireConnection so syntax/switch errors report even offline
        let (flags, paths) = self.parse_transfer_command_args("get", args, false)?;
        if paths.is_empty() {
            return Err(self.wrong_args(
                "get",
                "Syntax: get [ <switches> ] <file>... [ <local-target> ]",
            ));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        if flags.version_id.is_some() && self.active_slot()?.session.scheme() != ProtocolScheme::S3
        {
            return Err(self.wrong_args(
                "get",
                self.tr("'-versionid' is available only for S3 downloads."),
            ));
        }

        let (sources, explicit_local_target) = if paths.len() >= 2 {
            let last = &paths[paths.len() - 1];
            (
                &paths[..paths.len() - 1],
                Some(if last == "-" {
                    PathBuf::from("-")
                } else {
                    resolve_local_against(&self.local_cwd, last)
                }),
            )
        } else {
            (&paths[..], None)
        };

        let mut matched_items: Vec<(String, FileEntry)> = Vec::new();
        for src in sources {
            let resolved = resolve_remote_path(&cwd, src);
            if flags.version_id.is_some() {
                let vid = flags.version_id.as_deref().unwrap_or("");
                let Some(entry) = self.slots[self.active_slot]
                    .session
                    .s3_stat_version(&resolved, vid)
                    .await
                    .map_err(|e| e.to_string())?
                else {
                    return Err(format!(
                        "Remote object version '{resolved}' (version '{vid}') does not exist."
                    ));
                };
                matched_items.push((resolved, entry));
            } else {
                let found = self.expand_remote_pattern(&resolved).await?;
                if found.is_empty() && self.fail_on_nomatch {
                    let msg = format!("No file matching '{src}' found.");
                    self.logger
                        .record_transfer(false, &resolved, "", None, Err(&msg));
                    return Err(msg);
                }
                matched_items.extend(found);
            }
        }

        if flags.latest_only && matched_items.len() > 1 {
            if let Some(newest) = matched_items.iter().max_by_key(|(_, e)| e.mtime).cloned() {
                matched_items = vec![newest];
            }
        }

        let target_must_be_dir = matched_items.len() > 1
            || explicit_local_target
                .as_ref()
                .is_some_and(|p| p != Path::new("-") && p.is_dir());

        if target_must_be_dir || explicit_local_target.is_none() {
            let mut names = std::collections::BTreeMap::new();
            for (path, entry) in &matched_items {
                if !flags.file_mask.accepts(&entry.name, entry.is_dir, entry.size, entry.mtime.max(0) as u64, &entry.name) {
                    continue;
                }
                if !sshboss_platform::is_sync_filename_supported(&entry.name) {
                    return Err(format!("The remote name '{}' cannot be represented safely on this filesystem.", entry.name));
                }
                let key = if sshboss_platform::sync_paths_case_insensitive() { entry.name.to_lowercase() } else { entry.name.clone() };
                if let Some((previous_path, previous_name)) = names.insert(key, (path, &entry.name)) {
                    if previous_path != path || previous_name != &entry.name {
                        return Err(format!("Remote sources '{previous_path}' and '{path}' map to the same local destination."));
                    }
                }
            }
        }
        let show_tty_progress = !self.cfg.server_mode
            && self.cfg.batch_mode == BatchMode::Off
            && std::io::stdout().is_terminal();

        for (rpath, rentry) in matched_items {
            let (mut item_flags, _) =
                self.parse_transfer_command_args_for_item("get", args, false, Some(&rentry.name))?;
            if !item_flags.file_mask.accepts(
                &rentry.name,
                rentry.is_dir,
                rentry.size,
                rentry.mtime.max(0) as u64,
                &rentry.name,
            ) {
                continue;
            }
            // A matched listing name is the server's own text. When it decides the
            // local destination it must be a single file name, or `../escape` and
            // absolute names would place the download outside the target directory.
            let to_stdout = matches!(&explicit_local_target, Some(p) if p == Path::new("-"));
            let name_decides_destination = !to_stdout
                && (target_must_be_dir || explicit_local_target.is_none());
            if name_decides_destination {
                safe_tree_name(&rentry.name)
                    .map_err(|_| {
                        format!(
                            "The server listed '{}', which is not a single file name, so it cannot decide a local destination.",
                            rentry.name
                        )
                    })
                    .map_err(|reason| self.transfer_failed(&rpath, &reason))?;
            }
            let local_dest = match &explicit_local_target {
                Some(p) if p == Path::new("-") => PathBuf::from("-"),
                Some(p) if target_must_be_dir => p.join(&rentry.name),
                Some(p) => p.clone(),
                None => self.local_cwd.join(&rentry.name),
            };
            if name_decides_destination {
                let parent = local_dest.parent().unwrap_or(Path::new("."));
                std::fs::create_dir_all(parent)
                    .map_err(|e| self.transfer_failed(&rpath, &format!("Cannot create download directory '{}': {e}", parent.display())))?;
                let root = std::fs::canonicalize(parent)
                    .map_err(|e| self.transfer_failed(&rpath, &format!("Cannot inspect download directory '{}': {e}", parent.display())))?;
                crate::transfer::check_download_tree_path(&root, &local_dest)
                    .map_err(|e| self.transfer_failed(&rpath, &e))?;
            }
            if rentry.is_dir {
                download_directory_recursive(
                    self.slots[self.active_slot].session.as_ref(),
                    &rpath,
                    &local_dest,
                    "",
                    &item_flags,
                    &mut self.logger,
                    None,
                )
                .await
                .map_err(|e| self.transfer_failed(&rpath, &e))?;
            } else {
                let is_link = std::fs::symlink_metadata(&local_dest)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink());
                if name_decides_destination && !is_link && !item_flags.append && !item_flags.resume {
                    item_flags.cleanup_download_stage = true;
                }
                let is_synthetic_missing = rentry.permissions.is_empty() && rentry.date.is_empty();
                let entry_ref = if is_synthetic_missing {
                    None
                } else {
                    Some(&rentry)
                };
                let draw_prog = show_tty_progress && local_dest != Path::new("-");
                if draw_prog && !is_synthetic_missing {
                    self.out_raw(&format!("{}", rentry.name));
                    if rentry.size > 0 {
                        let pad = 24usize.saturating_sub(rentry.name.len()).max(1);
                        self.out_raw(&format!("{:pad$}|          0.0%", "", pad = pad));
                    }
                    let _ = std::io::stdout().flush();
                }
                let last_permille = Arc::new(std::sync::atomic::AtomicU64::new(0));
                // The callback cannot borrow the interpreter: it is held by the
                // transfer. A console handle is all the progress output needs.
                let progress_console = self.console.clone();
                let prog_fn = move |done: u64, tot: u64| {
                    if !draw_prog || tot == 0 {
                        return;
                    }
                    let permille = ((done.saturating_mul(1000)) / tot).min(1000);
                    let prev = last_permille.swap(permille, std::sync::atomic::Ordering::Relaxed);
                    if permille != prev {
                        Self::progress_to(progress_console.as_ref(), &format!("\r|  {:3}.{}%    ", permille / 10, permille % 10));
                        let _ = std::io::stdout().flush();
                    }
                };
                let prog_ref: Option<&ProgressCallback> = if draw_prog {
                    Some(&prog_fn as &ProgressCallback)
                } else {
                    None
                };
                let dl_res = download_single_file(
                    self.slots[self.active_slot].session.as_ref(),
                    &rpath,
                    entry_ref,
                    &local_dest,
                    &item_flags,
                    &mut self.logger,
                    prog_ref,
                )
                .await;
                if draw_prog && !is_synthetic_missing {
                    if dl_res.is_ok() {
                        self.out_raw(&format!("\r|  100.0%    \n"));
                    } else {
                        self.out("");
                    }
                    let _ = std::io::stdout().flush();
                }
                let downloaded = dl_res.map_err(|e| self.transfer_failed(&rpath, &e))?;
                if downloaded && !self.cfg.server_mode && local_dest != Path::new("-") {
                    let dst_disp = local_dest.display().to_string();
                    let sz = stat_local_path(&local_dest).size;
                    let suffix = self.trp(" [{size} bytes]", &[("size", &sz.to_string())]);
                    self.emit_status(&format!("{dst_disp}{suffix}"));
                }
            }
        }
        Ok(())
    }

    pub(super) async fn cmd_put(&mut self, args: &[String]) -> Result<(), String> {
        let (flags, paths) = self.parse_transfer_command_args("put", args, true)?;
        if paths.is_empty() {
            return Err(self.wrong_args(
                "put",
                "Syntax: put [ <switches> ] <file>... [ <remote-target> ]",
            ));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();

        let (sources, explicit_remote_target, target_trailing_slash) = if paths.len() >= 2 {
            let last = &paths[paths.len() - 1];
            (
                &paths[..paths.len() - 1],
                Some(resolve_remote_path(&cwd, last)),
                last.ends_with('/'),
            )
        } else {
            (&paths[..], None, false)
        };

        let mut local_items: Vec<(PathBuf, String, i64, bool, u64)> = Vec::new();
        for src in sources {
            if src == "-" {
                local_items.push((PathBuf::from("-"), "stdin".to_string(), 0, false, 0));
                continue;
            }
            let expanded = expand_tilde(src);
            if has_wildcard(&expanded) {
                let full_pat = resolve_local_against(&self.local_cwd, &expanded);
                let dir = full_pat
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .unwrap_or(&self.local_cwd);
                let leaf_pat = full_pat
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let mut hit = 0usize;
                if let Ok(rd) = std::fs::read_dir(dir) {
                    let mut names: Vec<_> = rd.flatten().collect();
                    names.sort_by_key(|d| d.file_name());
                    for de in names {
                        let name = de.file_name().to_string_lossy().into_owned();
                        if matches_wildcard(&leaf_pat, &name) {
                            let st = stat_local_path(&de.path());
                            local_items.push((de.path(), name, st.mtime, st.is_dir, st.size));
                            hit += 1;
                        }
                    }
                }
                if hit == 0 && self.fail_on_nomatch {
                    return Err(format!("No local file matching '{src}' found."));
                }
            } else {
                let p = resolve_local_against(&self.local_cwd, &expanded);
                let st = stat_local_path(&p);
                if !st.exists {
                    let msg = format!("Local file '{src}' does not exist.");
                    self.logger.record_transfer(true, src, "", None, Err(&msg));
                    return Err(msg);
                }
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file".to_string());
                local_items.push((p, name, st.mtime, st.is_dir, st.size));
            }
        }

        if flags.latest_only && local_items.len() > 1 {
            if let Some(newest) = local_items.iter().max_by_key(|t| t.2).cloned() {
                local_items = vec![newest];
            }
        }

        let existing_remote_is_dir = if let Some(ref rt) = explicit_remote_target {
            self.slots[self.active_slot]
                .session
                .stat(rt)
                .await
                .ok()
                .flatten()
                .is_some_and(|e| e.is_dir)
        } else {
            true
        };
        let multi_source = local_items.len() > 1 || sources.len() > 1;
        let show_tty_progress = !self.cfg.server_mode
            && self.cfg.batch_mode == BatchMode::Off
            && std::io::stdout().is_terminal();

        for (lpath, lname, _, is_dir, sz) in local_items {
            let sample = if lpath == Path::new("-") { None } else { Some(lname.as_str()) };
            let (item_flags, _) =
                self.parse_transfer_command_args_for_item("put", args, true, sample)?;
            if lpath != Path::new("-") && !item_flags.file_mask.accepts(&lname, is_dir, sz, 0, &lname) {
                continue;
            }
            let item_target_is_dir = existing_remote_is_dir
                || multi_source
                || (!is_dir && target_trailing_slash);
            let rdest = match &explicit_remote_target {
                Some(rt) if item_target_is_dir => join_remote_path(rt, &lname),
                Some(rt) => rt.clone(),
                None => join_remote_path(&cwd, &lname),
            };
            let src_disp = lpath.display().to_string();
            if is_dir {
                upload_directory_recursive(
                    self.slots[self.active_slot].session.as_ref(),
                    &lpath,
                    &rdest,
                    "",
                    &item_flags,
                    &mut self.logger,
                    None,
                )
                .await
                .map_err(|e| self.transfer_failed(&src_disp, &e))?;
            } else {
                let draw_prog = show_tty_progress && lpath != Path::new("-");
                if draw_prog {
                    self.out_raw(&format!("{lname}"));
                    if sz > 0 {
                        let pad = 24usize.saturating_sub(lname.len()).max(1);
                        self.out_raw(&format!("{:pad$}|          0.0%", "", pad = pad));
                    }
                    let _ = std::io::stdout().flush();
                }
                let last_permille = Arc::new(std::sync::atomic::AtomicU64::new(0));
                // The callback cannot borrow the interpreter: it is held by the
                // transfer. A console handle is all the progress output needs.
                let progress_console = self.console.clone();
                let prog_fn = move |done: u64, tot: u64| {
                    if !draw_prog || tot == 0 {
                        return;
                    }
                    let permille = ((done.saturating_mul(1000)) / tot).min(1000);
                    let prev = last_permille.swap(permille, std::sync::atomic::Ordering::Relaxed);
                    if permille != prev {
                        Self::progress_to(progress_console.as_ref(), &format!("\r|  {:3}.{}%    ", permille / 10, permille % 10));
                        let _ = std::io::stdout().flush();
                    }
                };
                let prog_ref: Option<&ProgressCallback> = if draw_prog {
                    Some(&prog_fn as &ProgressCallback)
                } else {
                    None
                };
                let up_res = upload_single_file(
                    self.slots[self.active_slot].session.as_ref(),
                    &lpath,
                    &rdest,
                    &item_flags,
                    &mut self.logger,
                    prog_ref,
                )
                .await;
                if draw_prog {
                    if up_res.is_ok() {
                        self.out_raw(&format!("\r|  100.0%    \n"));
                    } else {
                        self.out("");
                    }
                    let _ = std::io::stdout().flush();
                }
                let uploaded = up_res.map_err(|e| self.transfer_failed(&src_disp, &e))?;
                if uploaded && !self.cfg.server_mode {
                    let suffix = self.trp(" [{size} bytes]", &[("size", &sz.to_string())]);
                    self.emit_status(&format!("{rdest}{suffix}"));
                }
            }
        }
        Ok(())
    }

    pub(super) fn parse_transfer_command_args(
        &self,
        cmd_name: &str,
        args: &[String],
        is_upload: bool,
    ) -> Result<(TransferFlags, Vec<String>), String> {
        self.parse_transfer_command_args_for_item(cmd_name, args, is_upload, None)
    }

    pub(super) fn parse_transfer_command_args_for_item(
        &self,
        cmd_name: &str,
        args: &[String],
        is_upload: bool,
        sample_filename: Option<&str>,
    ) -> Result<(TransferFlags, Vec<String>), String> {
        let mut flags = self
            .base_transfer_flags(sample_filename)
            .map_err(|e| self.wrong_args(cmd_name, &e))?;
        let mut resume_forced = flags.resume;
        let mut explicit_resume = false;
        let mut paths = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                paths.extend_from_slice(&args[i + 1..]);
                break;
            }
            if a == "-" || (!a.starts_with('-') && !is_slash_switch(a)) {
                paths.push(a.clone());
                i += 1;
                continue;
            }
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            match low.as_str() {
                "-delete" => flags.delete_source = true,
                "-resume" => {
                    flags.resume = true;
                    resume_forced = true;
                    explicit_resume = true;
                }
                "-append" => flags.append = true,
                "-neweronly" => flags.newer_only = true,
                "-noneweronly" => flags.newer_only = false,
                "-latest" => flags.latest_only = true,
                "-preservetime" => {
                    flags.preserve_time = true;
                    flags.preserve_time_dirs = false;
                }
                "-preservetime=all" => {
                    flags.preserve_time = true;
                    flags.preserve_time_dirs = true;
                }
                "-nopreservetime" => {
                    flags.preserve_time = false;
                    flags.preserve_time_dirs = false;
                }
                "-r" => flags.recursive = true,
                "-permissions" => {
                    flags.permissions = PresetPermissions::FromFile;
                }
                "-nopermissions" => {
                    flags.permissions = PresetPermissions::Off;
                }
                _ if low.starts_with("-permissions=") => {
                    let v = &norm["-permissions=".len()..];
                    if v.eq_ignore_ascii_case("off") {
                        flags.permissions = PresetPermissions::Off;
                    } else if v.eq_ignore_ascii_case("fromfile") {
                        flags.permissions = PresetPermissions::FromFile;
                    } else {
                        let mode = parse_permissions_expr(v, 0o644, false)
                            .map_err(|e| self.wrong_args(cmd_name, &e))?;
                        flags.permissions = PresetPermissions::Mode(mode);
                    }
                }
                _ if low.starts_with("-transfer=") => {
                    let v = &norm["-transfer=".len()..];
                    flags.transfer_mode = parse_transfer_mode(v).ok_or_else(|| {
                        self.wrong_args(
                            cmd_name,
                            &format!(
                                "Invalid '-transfer' mode '{v}' (expected binary, ascii or automatic)."
                            ),
                        )
                    })?;
                }
                _ if low.starts_with("-eol=") => {
                    let v = &norm["-eol=".len()..];
                    flags.eol_override = Some(EolStyle::parse(v).ok_or_else(|| {
                        self.wrong_args(
                            cmd_name,
                            &format!("Invalid '-eol' style '{v}' (expected lf, crlf or cr)."),
                        )
                    })?);
                }
                _ if low.starts_with("-speed=") => {
                    let v = &norm["-speed=".len()..];
                    let kb: u64 = v.parse().map_err(|_| {
                        self.wrong_args(
                            cmd_name,
                            &format!("Invalid '-speed' value '{v}' (expected KB/s)."),
                        )
                    })?;
                    flags.speed_kbytes_per_sec = if kb == 0 { None } else { Some(kb) };
                }
                _ if low.starts_with("-resumesupport=") => {
                    flags.explicit_resume_support = true;
                    let v = &norm["-resumesupport=".len()..];
                    match v.to_ascii_lowercase().as_str() {
                        "on" => {
                            flags.resume_support = ResumeSupportMode::On;
                            resume_forced = true;
                        }
                        "off" => {
                            flags.resume_support = ResumeSupportMode::Off;
                            if !explicit_resume {
                                resume_forced = false;
                                flags.resume = false;
                            }
                        }
                        "default" => {
                            flags.resume_support = ResumeSupportMode::Smart(100 * 1024);
                            if !explicit_resume {
                                resume_forced = false;
                                flags.resume = false;
                            }
                        }
                        _ => {
                            let kb: u64 = v.parse().map_err(|_| {
                                self.wrong_args(
                                    cmd_name,
                                    &format!(
                                        "Invalid '-resumesupport' value '{v}' (expected on, off, default or KB)."
                                    ),
                                )
                            })?;
                            flags.resume_support =
                                ResumeSupportMode::Smart(kb.saturating_mul(1024));
                            if !explicit_resume {
                                resume_forced = false;
                                flags.resume = false;
                            }
                        }
                    }
                }
                _ if low.starts_with("-filemask=") => {
                    let v = &norm["-filemask=".len()..];
                    if v.trim().is_empty() {
                        return Err(self.wrong_args(
                            cmd_name,
                            "The value of '-filemask' cannot be empty.",
                        ));
                    }
                    flags.file_mask =
                        FileMask::parse(v).map_err(|e| self.wrong_args(cmd_name, &e))?;
                }
                _ if low.starts_with("-versionid=") => {
                    if is_upload {
                        return Err(self.wrong_args(
                            cmd_name,
                            self.tr("'-versionid' is available only for S3 downloads."),
                        ));
                    }
                    if flags.version_id.is_some() {
                        return Err(self.wrong_args(
                            cmd_name,
                            self.tr("Give '-versionid' only once."),
                        ));
                    }
                    let v = &norm["-versionid=".len()..];
                    if v.is_empty() {
                        return Err(self.wrong_args(
                            cmd_name,
                            self.tr("The value of '-versionid' cannot be empty."),
                        ));
                    }
                    flags.version_id = Some(v.to_string());
                }
                _ if low.starts_with("-preset=") => {
                    let v = &norm["-preset=".len()..];
                    let store = TransferPresetStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                    let Some(p) = store.find(v) else {
                        return Err(format!("There is no transfer preset named '{v}'."));
                    };
                    flags.apply_preset(p);
                }
                _ if low == "-rawtransfersettings" || low.starts_with("-rawtransfersettings=") => {
                    let explicit_count = if let Some(c) = low.strip_prefix("-rawtransfersettings=")
                    {
                        let parsed = c
                            .parse::<i32>()
                            .ok()
                            .filter(|&n| n >= 0)
                            .ok_or_else(|| {
                                self.wrong_args(
                                    cmd_name,
                                    self.tr("The value of '-rawtransfersettings' is the number of settings that follow it, as in '-rawtransfersettings=2'."),
                                )
                            })? as usize;
                        Some(parsed)
                    } else {
                        None
                    };
                    let mut taken = 0usize;
                    while i + 1 < args.len() && explicit_count.is_none_or(|cap| taken < cap) {
                        let next_arg = &args[i + 1];
                        if next_arg.is_empty()
                            || next_arg.starts_with('-')
                            || !next_arg.contains('=')
                        {
                            if explicit_count.is_none() {
                                break;
                            }
                            let h = self.trp(
                                "'{name}' is not a 'key=value' raw transfer setting.",
                                &[("name", next_arg)],
                            );
                            return Err(self.wrong_args(cmd_name, &h));
                        }
                        apply_raw_transfer_pair(&mut flags, next_arg)
                            .map_err(|e| self.wrong_args(cmd_name, &e))?;
                        i += 1;
                        taken += 1;
                    }
                    if let Some(cap) = explicit_count {
                        if taken < cap {
                            let cap_s = cap.to_string();
                            let taken_s = taken.to_string();
                            let h = self.trp(
                                "'-rawtransfersettings={count}' was given, but only {taken} setting parameter(s) follow.",
                                &[("count", &cap_s), ("taken", &taken_s)],
                            );
                            return Err(self.wrong_args(cmd_name, &h));
                        }
                    }
                }
                _ => {
                    let h = self.trp(
                        "Unsupported switch '{switch}'; it will not be ignored. Prefix a filename beginning with '-' with './'.",
                        &[("switch", a)],
                    );
                    return Err(self.wrong_args(cmd_name, &h));
                }
            }
            i += 1;
        }
        if flags.append && explicit_resume {
            return Err(self.wrong_args(
                cmd_name,
                self.tr("'-append' and '-resume' cannot be used together: one continues at the end of the destination, the other at a shared offset in it."),
            ));
        }
        if resume_forced && flags.transfer_mode != TransferMode::Binary {
            return Err(self.wrong_args(
                cmd_name,
                self.tr("Resuming a transfer is binary only: an ASCII transfer converts line endings, so byte offsets do not survive."),
            ));
        }
        if flags.version_id.is_some() {
            if flags.delete_source || flags.append {
                return Err(self.wrong_args(
                    cmd_name,
                    self.tr("'-versionid' cannot be combined with '-delete' or '-append'."),
                ));
            }
            if flags.latest_only {
                return Err(self.wrong_args(
                    cmd_name,
                    self.tr("'-latest' cannot be combined with '-versionid': one names the newest object, the other one exact version."),
                ));
            }
        }
        Ok((flags, paths))
    }

    pub(super) async fn cmd_synchronize(&mut self, args: &[String]) -> Result<(), String> {
        let base_tflags = self.base_transfer_flags(None)?;
        let mut opts = SyncOptions {
            delete_obsolete: self.synch_delete,
            transfer_mode: base_tflags.transfer_mode,
            preserve_time: base_tflags.preserve_time,
            permissions: base_tflags.permissions,
            speed_kbytes_per_sec: base_tflags.speed_kbytes_per_sec,
            file_mask: base_tflags.file_mask,
            sftp_risky_publish: self.sftp_risky_publish,
            ftp_risky_publish: self.ftp_risky_publish,
            ..SyncOptions::default()
        };

        let mut positional = Vec::new();
        for a in args {
            if !a.starts_with('-') && !is_slash_switch(a) {
                positional.push(a.clone());
                continue;
            }
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            match low.as_str() {
                "-delete" => opts.delete_obsolete = true,
                "-nodelete" => opts.delete_obsolete = false,
                "-mirror" => opts.mirror = true,
                "-preview" => opts.preview_only = true,
                "-nonrecursive" => opts.recursive = false,
                "-preservetime" => opts.preserve_time = true,
                "-nopreservetime" => opts.preserve_time = false,
                "-permissions" => opts.permissions = PresetPermissions::FromFile,
                "-nopermissions" => opts.permissions = PresetPermissions::Off,
                _ if low.starts_with("-permissions=") => {
                    let mode = parse_permissions_expr(&norm["-permissions=".len()..], 0o644, false)
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                    opts.permissions = PresetPermissions::Mode(mode);
                }
                _ if low.starts_with("-criteria=") => {
                    opts.criteria = SyncCriteria::parse(&norm["-criteria=".len()..])
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                }
                _ if low.starts_with("-conflict=") => {
                    opts.conflict_policy = SyncConflictPolicy::parse(&norm["-conflict=".len()..])
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                }
                _ if low.starts_with("-filemask=") => {
                    opts.file_mask = FileMask::parse(&norm["-filemask=".len()..])
                        .map_err(|e| self.wrong_args("synchronize", &e))?;
                }
                _ if low.starts_with("-transfer=") => {
                    let v = &norm["-transfer=".len()..];
                    opts.transfer_mode = parse_transfer_mode(v).ok_or_else(|| {
                        self.wrong_args("synchronize", &format!("Invalid '-transfer' mode '{v}'."))
                    })?;
                }
                _ if low.starts_with("-speed=") => {
                    let kb: u64 = norm["-speed=".len()..]
                        .parse()
                        .map_err(|_| self.wrong_args("synchronize", "Invalid '-speed' value."))?;
                    opts.speed_kbytes_per_sec = if kb == 0 { None } else { Some(kb) };
                }
                _ => {
                    let h = self.trp(
                        "Unsupported switch '{switch}'; it will not be ignored.",
                        &[("switch", a)],
                    );
                    return Err(self.wrong_args("synchronize", &h));
                }
            }
        }

        if positional.is_empty() || positional.len() > 3 {
            return Err(self.wrong_args(
                "synchronize",
                "Syntax: synchronize local|remote|both [ <localdir> [ <remotedir> ] ] [ switches ]",
            ));
        }
        const SYNC_MODES: &[&str] = &["local", "remote", "both"];
        opts.mode = match resolve_prefixed_name(SYNC_MODES, &positional[0]) {
            PrefixMatch::ExactOrUnique(m) => SyncMode::parse(m).unwrap_or(SyncMode::Local),
            _ => {
                return Err(self.wrong_args(
                    "synchronize",
                    &format!(
                        "Invalid synchronize direction '{}' (expected local, remote or both).",
                        positional[0]
                    ),
                ));
            }
        };

        // Validate `both` combination constraints BEFORE requiring an active connection!
        if opts.mode == SyncMode::Both {
            if opts.criteria.checksum {
                return Err(self.wrong_args(
                    "synchronize",
                    self.tr("'-criteria=checksum' cannot be combined with the 'both' direction, which compares the record of the previous synchronization instead of the files; synchronize 'local' or 'remote' to compare contents."),
                ));
            }
            if !opts.criteria.time && !opts.criteria.size && !opts.criteria.checksum {
                return Err(self.wrong_args(
                    "synchronize",
                    self.tr("'-criteria=none' cannot be combined with the 'both' direction: with nothing compared there is no way to tell which side changed."),
                ));
            }
            if opts.mirror {
                return Err(self.wrong_args(
                    "synchronize",
                    self.tr("'-mirror' cannot be combined with the 'both' direction."),
                ));
            }
        }

        let local_root = if let Some(ld) = positional.get(1) {
            resolve_local_against(&self.local_cwd, &expand_tilde(ld))
        } else {
            self.local_cwd.clone()
        };
        let remote_cwd = self.active_slot()?.remote_cwd.clone();
        let remote_root = if let Some(rd) = positional.get(2) {
            resolve_remote_path(&remote_cwd, rd)
        } else {
            remote_cwd
        };
        let hostport = {
            let s = &self.active_slot()?.spec.session;
            format!("{}:{}", s.host, s.port)
        };

        let state_key =
            SyncState::make_key(&hostport, &local_root.display().to_string(), &remote_root);
        let state_file = SyncState::state_path(&self.cfg.config_dir, &state_key);
        let mut state = SyncState::load_with_vault(&state_file, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;

        let plan = plan_synchronization(
            self.slots[self.active_slot].session.as_ref(),
            &local_root,
            &remote_root,
            &opts,
            &state,
            None,
        )
        .await?;

        if opts.preview_only {
            self.out(&format!("SYNCPLAN local={}\tremote={}\tmode={}\tcriteria={}\tmask={}",
                local_root.display(),
                remote_root,
                opts.mode.as_str(),
                opts.criteria.name(),
                opts.file_mask.describe()));
            let mut n_dl = 0usize;
            let mut n_ul = 0usize;
            let mut n_del_l = 0usize;
            let mut n_del_r = 0usize;
            let mut n_conf = 0usize;
            let mut n_none = 0usize;
            let mut bytes_total = 0u64;
            for item in &plan {
                match item.action {
                    SyncAction::Download => {
                        n_dl += 1;
                        bytes_total = bytes_total.saturating_add(item.remote_size);
                    }
                    SyncAction::Upload => {
                        n_ul += 1;
                        bytes_total = bytes_total.saturating_add(item.local_size);
                    }
                    SyncAction::DeleteLocal => n_del_l += 1,
                    SyncAction::DeleteRemote => n_del_r += 1,
                    SyncAction::Conflict => n_conf += 1,
                    SyncAction::None => {
                        n_none += 1;
                        continue;
                    }
                }
                let mut detail = item.reason.clone();
                if item.local_mtime != 0 || item.remote_mtime != 0 {
                    detail.push_str(&format!(
                        " (local {}, remote {})",
                        format_sync_time(item.local_mtime),
                        format_sync_time(item.remote_mtime)
                    ));
                }
                self.out(&format!("{}\t{}\t{}", item.action.as_str(), item.rel_path, detail));
            }
            self.out(&format!("SYNCSUMMARY download={n_dl} upload={n_ul} delete-local={n_del_l} delete-remote={n_del_r} conflict={n_conf} unchanged={n_none} bytes={bytes_total}"));
        }

        let actionable_count = plan
            .iter()
            .filter(|i| i.action != SyncAction::None)
            .count();

        let applied_result = apply_sync_plan(
            self.slots[self.active_slot].session.as_ref(),
            &local_root,
            &remote_root,
            &plan,
            &opts,
            &mut state,
            &mut self.logger,
            None,
        ).await;

        // File operations may already have succeeded when a later operation
        // fails. Preserve that partial baseline before reporting the failure.
        let save_result = if !opts.preview_only && opts.mode == SyncMode::Both {
            state.save_with_vault(&state_file, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))
        } else { Ok(()) };
        let (applied, conflicts) = match (applied_result, save_result) {
            (Ok(result), Ok(())) => result,
            (Err(error), Ok(())) => return Err(error),
            (Ok(_), Err(error)) => return Err(format!("Synchronization file operations completed, but the baseline could not be saved: {error}")),
            (Err(error), Err(save_error)) => return Err(format!("Synchronization failed: {error}; its partial baseline could not be saved: {save_error}")),
        };

        if opts.preview_only {
            return Ok(());
        }

        if actionable_count == 0 {
            self.out(&format!("Nothing to synchronize."));
            return Ok(());
        }

        if conflicts > 0 {
            let mut first_msg = None;
            for item in &plan {
                if item.action == SyncAction::Conflict {
                    let msg = self.trp(
                        "Conflict: '{path}' {reason}, so it was left unchanged.",
                        &[("path", &item.rel_path), ("reason", &item.reason)],
                    );
                    if first_msg.is_none() {
                        first_msg = Some(msg);
                    } else {
                        self.emit_error(&msg);
                    }
                }
            }
            return Err(first_msg.unwrap_or_else(|| {
                format!(
                    "Synchronization encountered {conflicts} conflict(s); pass '-conflict=local|remote|newer' or resolve manually."
                )
            }));
        }
        self.out(&format!("Synchronized {applied} item(s)."));
        Ok(())
    }

    pub(super) async fn cmd_keepuptodate(&mut self, args: &[String]) -> Result<(), String> {
        let base_tflags = self.base_transfer_flags(None)?;
        let mut opts = KeepUpToDateOptions {
            delete_obsolete: self.synch_delete,
            transfer_mode: base_tflags.transfer_mode,
            preserve_time: base_tflags.preserve_time,
            permissions: base_tflags.permissions,
            speed_kbytes_per_sec: base_tflags.speed_kbytes_per_sec,
            file_mask: base_tflags.file_mask,
            sftp_risky_publish: self.sftp_risky_publish,
            ftp_risky_publish: self.ftp_risky_publish,
            ..KeepUpToDateOptions::default()
        };
        let mut positional = Vec::new();
        for a in args {
            if !a.starts_with('-') && !is_slash_switch(a) {
                positional.push(a.clone());
                continue;
            }
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            match low.as_str() {
                "-delete" => opts.delete_obsolete = true,
                "-continue" => opts.continue_on_error = true,
                "-once" => opts.max_passes = 1,
                _ if low.starts_with("-interval=") => {
                    let raw_iv = &norm["-interval=".len()..];
                    let secs: f64 = raw_iv
                        .parse()
                        .ok()
                        .filter(|&v: &f64| v > 0.0 && v <= 86_400.0)
                        .ok_or_else(|| {
                            self.wrong_args(
                                "keepuptodate",
                                "The value of '-interval' must be between 1 and 86400 seconds.",
                            )
                        })?;
                    opts.interval_ms = ((secs * 1000.0) as u64).max(50);
                }
                _ if low.starts_with("-count=") || low.starts_with("-iterations=") => {
                    let eq = norm.find('=').unwrap() + 1;
                    let n: u32 = norm[eq..]
                        .parse()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or_else(|| {
                            self.wrong_args(
                                "keepuptodate",
                                "The value of '-count' must be a positive number of passes.",
                            )
                        })?;
                    opts.max_passes = n;
                }
                _ if low.starts_with("-criteria=") => {
                    let _ = SyncCriteria::parse(&norm["-criteria=".len()..])
                        .map_err(|e| self.wrong_args("keepuptodate", &e))?;
                }
                _ if low.starts_with("-filemask=") => {
                    opts.file_mask = FileMask::parse(&norm["-filemask=".len()..])
                        .map_err(|e| self.wrong_args("keepuptodate", &e))?;
                }
                _ if low.starts_with("-transfer=") => {
                    let v = &norm["-transfer=".len()..];
                    opts.transfer_mode = parse_transfer_mode(v).ok_or_else(|| {
                        self.wrong_args("keepuptodate", &format!("Invalid '-transfer' mode '{v}'."))
                    })?;
                }
                _ => {
                    let h = self.trp(
                        "Unsupported switch '{switch}'; it will not be ignored.",
                        &[("switch", a)],
                    );
                    return Err(self.wrong_args("keepuptodate", &h));
                }
            }
        }
        if positional.len() > 2 {
            return Err(self.wrong_args(
                "keepuptodate",
                "Syntax: keepuptodate [ <localdir> [ <remotedir> ] ] [ switches ]",
            ));
        }
        let local_root = if let Some(ld) = positional.first() {
            resolve_local_against(&self.local_cwd, &expand_tilde(ld))
        } else {
            self.local_cwd.clone()
        };
        let remote_cwd = self.active_slot()?.remote_cwd.clone();
        let remote_root = if let Some(rd) = positional.get(1) {
            resolve_remote_path(&remote_cwd, rd)
        } else {
            remote_cwd
        };
        let verbose = self.cfg.log_level >= 0;
        let console = self.console.clone();
        run_keep_up_to_date(
            self.slots[self.active_slot].session.as_ref(),
            &local_root,
            &remote_root,
            None,
            &opts,
            &mut self.logger,
            // The callback cannot borrow the whole interpreter while the
            // logger inside it is mutably borrowed; a console handle is
            // enough to report progress.
            |msg| {
                if verbose {
                    Self::status_to(console.as_ref(), msg);
                }
            },
        )
        .await?;
        Ok(())
    }

    pub(super) async fn cmd_edit(&mut self, args: &[String]) -> Result<(), String> {
        let mut opts = EditOptions {
            editor: self.editor_cmd.clone(),
            max_size: self.edit_max_size,
            confirm_upload: self.is_interactive_confirm(),
            // Saving over SFTP is a publish of an existing path: it needs the
            // same acknowledgement a `put` does, and without it the upload
            // guard refuses with the line that says so.
            sftp_risky_publish: self.sftp_risky_publish,
            ftp_risky_publish: self.ftp_risky_publish,
            ..EditOptions::default()
        };
        let mut paths = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-force" {
                opts.force = true;
            } else if low == "-keep" || low == "-keeptemp" {
                opts.keep_temp_file = true;
            } else if low == "-binary" {
                opts.allow_binary = true;
            } else if low.starts_with("-editor=") {
                opts.editor = a["-editor=".len()..].to_string();
            } else if let Some(rest) = low.strip_prefix("-eol=") {
                let e = rest.to_string();
                if !matches!(e.as_str(), "preserve" | "lf" | "crlf") {
                    return Err("The value of '-eol' must be preserve, lf or crlf.".to_string());
                }
                opts.eol = e;
            } else if low.starts_with("-encoding=") {
                opts.encoding = a["-encoding=".len()..].to_string();
            } else if low == "-monitor" {
                opts.monitor = true;
                opts.monitor_passes = 1;
            } else if low.starts_with("-monitor=") {
                let val = &a["-monitor=".len()..];
                let passes: u32 = val.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
                    "The value of '-monitor' must be a positive number of passes.".to_string()
                })?;
                opts.monitor = true;
                opts.monitor_passes = passes;
            } else if a.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("edit", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1 {
            let h = self.tr("Syntax: edit [-force] [-keep] [-editor=COMMAND] <remotefile>. One file at a time.");
            return Err(self.wrong_args("edit", h));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let remote_path = resolve_remote_path(&cwd, &paths[0]);
        let verbose = self.cfg.log_level >= 0;
        let console = self.console.clone();
        edit_remote_file(
            self.slots[self.active_slot].session.as_ref(),
            &remote_path,
            &opts,
            &mut self.logger,
            // The callback cannot borrow the whole interpreter while the
            // logger inside it is mutably borrowed; a console handle is
            // enough to report progress.
            |msg| {
                if verbose {
                    Self::status_to(console.as_ref(), msg);
                }
            },
        )
        .await
    }

    pub(super) async fn cmd_etag(&mut self, args: &[String]) -> Result<(), String> {
        let mut match_etag: Option<String> = None;
        let mut nomatch_etag: Option<String> = None;
        let mut get_given = false;
        let mut clear_given = false;
        let mut paths = Vec::new();

        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-get" {
                get_given = true;
            } else if low == "-clear" {
                clear_given = true;
            } else if low.starts_with("-match=") {
                let v = &a["-match=".len()..];
                if v.is_empty() {
                    return Err(self.wrong_args("etag", "'-match=' requires a non-empty ETag."));
                }
                match_etag = Some(dav_entity_tag(v));
            } else if low.starts_with("-nomatch=") {
                let v = &a["-nomatch=".len()..];
                if v.is_empty() {
                    return Err(self.wrong_args("etag", "'-nomatch=' requires a non-empty ETag."));
                }
                nomatch_etag = Some(dav_entity_tag(v));
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("etag", &h));
            } else {
                paths.push(a.clone());
            }
        }

        if paths.len() != 1 {
            return Err(self.wrong_args(
                "etag",
                self.tr("Syntax: etag <file> -match=ETAG | -nomatch=ETAG | -get | -clear"),
            ));
        }
        if match_etag.as_deref() == Some("*") || nomatch_etag.as_deref() == Some("*") {
            return Err(self.wrong_args(
                "etag",
                self.tr("'*' is not an entity tag. Give the tag 'etag <file> -get' prints, which a path that is not there answers with."),
            ));
        }

        let mode_count = usize::from(get_given)
            + usize::from(clear_given)
            + usize::from(match_etag.is_some())
            + usize::from(nomatch_etag.is_some());
        if mode_count != 1 {
            return Err(self.wrong_args(
                "etag",
                self.tr("Give exactly one of -match=ETAG, -nomatch=ETAG, -get or -clear."),
            ));
        }

        let slot = self.active_slot()?;
        let scheme = slot.session.scheme();
        let proto_name = scheme.as_str();
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);

        if get_given {
            if !is_webdav_scheme(scheme) {
                self.out(&format!("{}",
                    self.trp(
                        "(ETag not available for {protocol} protocol.)",
                        &[("protocol", proto_name)],
                    )));
                return Ok(());
            }
            let (etag_opt, missing) = self.slots[self.active_slot]
                .session
                .dav_get_etag(&path)
                .await
                .map_err(|e| e.to_string())?;
            if let Some(etag) = etag_opt.filter(|s| !s.is_empty()) {
                self.out(&format!("{etag}"));
            } else if missing {
                self.out(&format!("{}",
                    self.trp("No ETag: '{path}' does not exist.", &[("path", &path)])));
            } else {
                self.out(&format!("{}",
                    self.trp(
                        "The server reported no ETag for '{path}'.",
                        &[("path", &path)],
                    )));
            }
            return Ok(());
        }

        if !is_webdav_scheme(scheme) {
            return Err(self.trp(
                "(ETag not available for {protocol} protocol.)",
                &[("protocol", proto_name)],
            ));
        }

        if clear_given {
            self.slots[self.active_slot]
                .session
                .dav_set_etag_precondition(&path, None)
                .await
                .map_err(|e| e.to_string())?;
            self.out(&format!("{}",
                self.trp("Cleared ETag precondition on {path}.", &[("path", &path)])));
            return Ok(());
        }

        let (hdr_kind, val) = if let Some(ref m) = match_etag {
            ("If-Match", m.clone())
        } else {
            ("If-None-Match", nomatch_etag.clone().unwrap_or_default())
        };
        let pre = DavEtagPrecondition {
            if_match: match_etag,
            if_none_match: nomatch_etag,
        };
        self.slots[self.active_slot]
            .session
            .dav_set_etag_precondition(&path, Some(pre))
            .await
            .map_err(|e| e.to_string())?;
        self.out(&format!("{}",
            self.trp(
                "{type}: {etag} on {path}.",
                &[("type", hdr_kind), ("etag", &val), ("path", &path)],
            )));
        Ok(())
    }

    pub(super) async fn cmd_lock(&mut self, args: &[String]) -> Result<(), String> {
        let mut timeout_secs = 3600u32;
        let mut paths = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low.starts_with("-timeout=") {
                timeout_secs = a["-timeout=".len()..]
                    .parse::<u32>()
                    .ok()
                    .filter(|&t| t > 0)
                    .ok_or_else(|| {
                        "'-timeout=' must be a positive number of seconds.".to_string()
                    })?;
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("lock", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1 {
            return Err("Syntax: lock <file> [-timeout=SECONDS]".to_string());
        }
        let slot = self.active_slot()?;
        if !is_webdav_scheme(slot.session.scheme()) {
            return Err("'lock' is supported only for WebDAV sessions.".to_string());
        }
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);
        let token = self.slots[self.active_slot]
            .session
            .dav_lock(&path, timeout_secs)
            .await
            .map_err(|e| e.to_string())?;
        self.out(&format!("{}",
            self.trp(
                "Locked {path} with token {token}.",
                &[("path", &path), ("token", &token)],
            )));
        Ok(())
    }

    pub(super) async fn cmd_unlock(&mut self, args: &[String]) -> Result<(), String> {
        let mut token_opt: Option<String> = None;
        let mut paths = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low.starts_with("-token=") {
                token_opt = Some(a["-token=".len()..].to_string());
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("unlock", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1 {
            return Err("Syntax: unlock <file>".to_string());
        }
        let slot = self.active_slot()?;
        if !is_webdav_scheme(slot.session.scheme()) {
            return Err("'unlock' is supported only for WebDAV sessions.".to_string());
        }
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);
        self.slots[self.active_slot]
            .session
            .dav_unlock(&path, token_opt.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        self.out(&format!("{}",
            self.trp("Unlocked {path}.", &[("path", &path)])));
        Ok(())
    }

    pub(super) async fn cmd_property(&mut self, args: &[String]) -> Result<(), String> {
        let mut get_name: Option<String> = None;
        let mut set_pair: Option<(String, String)> = None;
        let mut paths = Vec::new();

        for a in args {
            let low = a.to_ascii_lowercase();
            if low.starts_with("-get=") {
                get_name = Some(a["-get=".len()..].to_string());
            } else if low.starts_with("-set=") {
                let rest = &a["-set=".len()..];
                let Some((k, v)) = rest.split_once('=') else {
                    return Err(self.wrong_args("property", self.tr("'-set' takes NAME=VALUE.")));
                };
                set_pair = Some((k.to_string(), v.to_string()));
            } else if a.starts_with('-') {
                let h = self.trp("Unknown switch '{switch}'.", &[("switch", a)]);
                return Err(self.wrong_args("property", &h));
            } else {
                paths.push(a.clone());
            }
        }
        if paths.len() != 1
            || get_name.is_some() == set_pair.is_some()
            || get_name.as_deref() == Some("")
        {
            return Err(self.wrong_args(
                "property",
                self.tr("Syntax: property <file> -get=NAME | property <file> -set=NAME=VALUE"),
            ));
        }

        let slot = self.active_slot()?;
        if !is_webdav_scheme(slot.session.scheme()) {
            return Err("'property' is supported only for WebDAV sessions.".to_string());
        }
        let path = resolve_remote_path(&slot.remote_cwd, &paths[0]);

        if let Some((k, v)) = set_pair {
            self.slots[self.active_slot]
                .session
                .dav_set_property(&path, &k, &v)
                .await
                .map_err(|e| e.to_string())?;
            self.out(&format!("{}",
                self.trp(
                    "Set {name} on {path}.",
                    &[("name", &k), ("path", &path)],
                )));
            return Ok(());
        }

        let name = get_name.unwrap();
        match self.slots[self.active_slot]
            .session
            .dav_get_property(&path, &name)
            .await
            .map_err(|e| e.to_string())?
        {
            Some(val) => { self.out(&format!("{}",
                self.trp("{name}={value}", &[("name", &name), ("value", &val)]))); }
            None => { self.out(&format!("{}",
                self.trp(
                    "{name} is not set on {path}.",
                    &[("name", &name), ("path", &path)],
                ))); }
        }
        Ok(())
    }

    pub(super) async fn cmd_versions(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() > 1 || args.first().is_some_and(|a| a.starts_with('-')) {
            return Err(self.wrong_args("versions", self.tr("Syntax: versions [<object-or-prefix>]")));
        }
        let slot = self.active_slot()?;
        if slot.session.scheme() != ProtocolScheme::S3 {
            return Err(self.wrong_args(
                "versions",
                self.tr("The 'versions' command is available only for S3 sessions."),
            ));
        }
        let path = if let Some(arg) = args.first() {
            resolve_remote_path(&slot.remote_cwd, arg)
        } else {
            slot.remote_cwd.clone()
        };
        let versions = self.slots[self.active_slot]
            .session
            .s3_list_versions(&path)
            .await
            .map_err(|e| {
                let es = e.to_string();
                self.trp(
                    "Could not list S3 object versions for '{path}': {reason}",
                    &[("path", &path), ("reason", &es)],
                )
            })?;
        if versions.is_empty() {
            self.out(&format!("{}",
                self.trp(
                    "No S3 object versions found for '{path}'.",
                    &[("path", &path)],
                )));
            return Ok(());
        }
        self.out(&format!("{}",
            self.trp("Object versions for '{path}':", &[("path", &path)])));
        let bucket_root = match path[1..].find('/') {
            Some(idx) => &path[..idx + 1],
            None => path.as_str(),
        };
        for item in versions {
            let state = if item.is_delete_marker {
                self.tr("delete marker")
            } else if item.is_latest {
                self.tr("latest")
            } else {
                self.tr("version")
            };
            let size_str = if item.is_delete_marker {
                "-".to_string()
            } else {
                item.size.to_string()
            };
            let mod_str = if item.mtime == 0 {
                "?".to_string()
            } else {
                format_ls_time(item.mtime)
            };
            self.out(&format!("{state}  {bucket_root}/{}  {}  {size_str}  {mod_str}",
                item.key, item.version_id));
        }
        Ok(())
    }

    pub(super) async fn cmd_terminal(&mut self, args: &[String]) -> Result<(), String> {
        let mut desktop = false;
        let mut mosh_override: Option<bool> = None;
        for a in args {
            if a.eq_ignore_ascii_case("-desktop") {
                desktop = true;
            } else if a.eq_ignore_ascii_case("-mosh") {
                mosh_override = Some(true);
            } else if a.eq_ignore_ascii_case("-ssh") {
                mosh_override = Some(false);
            } else {
                return Err("Syntax: terminal [-desktop] [-mosh | -ssh]".to_string());
            }
        }
        let spec = self.active_slot()?.spec.clone();
        if !is_ssh_scheme(spec.session.protocol) {
            return Err("'terminal' requires an SSH/SFTP/SCP session.".to_string());
        }
        if desktop {
            let user = if spec.session.username.is_empty() {
                sshboss_platform::terminal::current_username()
            } else {
                spec.session.username.clone()
            };
            return launch_desktop_ssh_terminal(
                &spec.session.host,
                spec.session.port,
                &user,
                &self.slots[self.active_slot].remote_cwd,
            );
        }
        let use_mosh = mosh_override
            .unwrap_or_else(|| spec.raw_fields.get("mosh").is_some_and(|v| v == "1"));
        if use_mosh {
            if let Some(reason) = crate::url_and_raw::mosh_direct_udp_incompatibility(&spec) {
                return Err(reason);
            }
        }
        let mosh_port = sshboss_proto::mosh::MoshPortSpec::parse_optional(
            spec.raw_fields.get("mosh_port").map_or("", String::as_str),
        )?;

        let mut dial_spec = spec.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut dial_spec, &self.cfg.config_dir, vault)?;
        let (conn, jump) = connect_ssh_for_shell_with_vault(
            &dial_spec,
            &self.cfg.config_dir,
            self.is_interactive_confirm(),
            self.is_interactive_auth(),
            &self.cfg.locale,
            self.cfg.log_level,
            None,
            self.secret_vault.clone(),
        )
        .await?;

        if use_mosh {
            let installed = sshboss_proto::mosh::check_mosh_on_ssh_connection(&conn)
                .await
                .map_err(|e| e.to_string())?;
            if !installed {
                let prefs =
                    crate::PreferencesStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                let script = crate::resolve_install_script(&prefs, "mosh")
                    .map(|(eff, _, _)| eff)
                    .unwrap_or_else(sshboss_proto::mosh::mosh_install_script);
                let _ = conn.disconnect().await;
                if let Some(j) = jump {
                    let _ = j.close().await;
                }
                return Err(format!(
                    "Mosh server (mosh-server) was not detected on '{}'.\n\
                     Review the automated installer script below and run it in an interactive SSH session (`terminal -ssh`), then retry `terminal -mosh`:\n\
                     --- begin mosh installer script ---\n\
                     {script}\
                     --- end mosh installer script ---",
                    spec.session.host
                ));
            }
            let res = run_mosh_shell_session(&conn, &spec.session.host, mosh_port).await;
            let _ = conn.disconnect().await;
            if let Some(j) = jump {
                let _ = j.close().await;
            }
            return res;
        }

        let code = run_pty_shell_session(&conn).await?;
        let _ = conn.disconnect().await;
        if let Some(j) = jump {
            let _ = j.close().await;
        }
        if code != 0 {
            return Err(format!("Remote shell exited with status {code}."));
        }
        Ok(())
    }

    pub(super) async fn expand_remote_pattern(
        &mut self,
        resolved_pattern: &str,
    ) -> Result<Vec<(String, FileEntry)>, String> {
        if has_wildcard(resolved_pattern) {
            let (parent, mask) = remote_parent_and_name(resolved_pattern);
            let entries = self.slots[self.active_slot]
                .session
                .list_dir(&parent)
                .await
                .map_err(|e| e.to_string())?;
            let mut out: Vec<(String, FileEntry)> = entries
                .into_iter()
                .filter(|e| e.name != "." && e.name != ".." && matches_wildcard(&mask, &e.name))
                .map(|e| {
                    let p = join_remote_path(&parent, &e.name);
                    (p, e)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(out)
        } else {
            match self.slots[self.active_slot]
                .session
                .stat(resolved_pattern)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(mut entry) => {
                    if entry.name.is_empty() || entry.name == "/" {
                        let (_, leaf) = remote_parent_and_name(resolved_pattern);
                        if !leaf.is_empty() {
                            entry.name = leaf;
                        }
                    }
                    Ok(vec![(resolved_pattern.to_string(), entry)])
                }
                None => {
                    let (_, leaf) = remote_parent_and_name(resolved_pattern);
                    let fallback = FileEntry {
                        name: if leaf.is_empty() {
                            resolved_pattern.to_string()
                        } else {
                            leaf
                        },
                        size: 0,
                        is_dir: false,
                        is_symlink: false,
                        broken_link: false,
                        date: String::new(),
                        mtime: 0,
                        permissions: String::new(),
                        owner: None,
                        group: None,
                    };
                    Ok(vec![(resolved_pattern.to_string(), fallback)])
                }
            }
        }
    }
}

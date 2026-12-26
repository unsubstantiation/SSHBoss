//! Remote directory, file management, permission, checksum, and SSH key script commands.

use std::io::Write;
use sshboss_platform::terminal::expand_tilde;
use sshboss_proto::TransferRequest;
use sshboss_proto::ssh::extract_openssh_public_key_line;
use sshboss_types::{FileEntry, ProtocolScheme};
use crate::filemask::{format_ls_time, format_permissions_10, has_wildcard, join_remote_path, matches_wildcard, mode_from_permissions_str, parse_permissions_expr, remote_parent_and_name, resolve_remote_path};
use crate::url_and_raw::{ParsedSiteSpec, is_ssh_scheme, is_webdav_scheme};
use crate::vault_keys::{MAX_PRIVATE_KEY_BYTES, read_material, read_public_sidecar};
use super::ScriptInterpreter;
use super::switches_and_format::{is_slash_switch, normalize_switch_prefix, format_listing_line, ssh_key_identity};

impl ScriptInterpreter {
    pub(super) fn cmd_pwd(&mut self, args: &[String]) -> Result<(), String> {
        if !args.is_empty() {
            return Err("Syntax: pwd".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        self.out(&format!("{cwd}"));
        self.logger.record_cwd(&cwd, Ok(()));
        Ok(())
    }

    pub(super) async fn cmd_cd(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() > 1 {
            return Err("Syntax: cd [ <directory> ]".to_string());
        }
        let (remote_cwd, scheme) = {
            let slot = self.active_slot()?;
            (slot.remote_cwd.clone(), slot.session.scheme())
        };
        let next = if args.is_empty() {
            self.slots[self.active_slot]
                .session
                .pwd()
                .await
                .map_err(|e| self.remote_error("change directory to", "~", &e.to_string()))?
        } else {
            let candidate = if args[0] == "~" || args[0].starts_with("~/") {
                let home = self.slots[self.active_slot]
                    .session
                    .pwd()
                    .await
                    .unwrap_or_else(|_| "/".to_string());
                if args[0] == "~" {
                    home
                } else {
                    resolve_remote_path(&home, &args[0][2..])
                }
            } else {
                resolve_remote_path(&remote_cwd, &args[0])
            };
            if candidate != "/" {
                let st_opt = match self.slots[self.active_slot].session.stat(&candidate).await {
                    Ok(v) => v,
                    Err(e) => {
                        let msg =
                            self.remote_error("change directory to", &candidate, &e.to_string());
                        self.logger.record_cwd(&candidate, Err(&msg));
                        return Err(msg);
                    }
                };
                if let Some(info) = st_opt {
                    if !info.is_dir && !info.is_symlink {
                        let msg = self.remote_error(
                            "change directory to",
                            &candidate,
                            "Not a directory.",
                        );
                        self.logger.record_cwd(&candidate, Err(&msg));
                        return Err(msg);
                    }
                } else if scheme != ProtocolScheme::S3 {
                    let msg = self.remote_error(
                        "change directory to",
                        &candidate,
                        self.tr("There is no such file or directory."),
                    );
                    self.logger.record_cwd(&candidate, Err(&msg));
                    return Err(msg);
                }
            }
            self.slots[self.active_slot]
                .session
                .realpath(&candidate)
                .await
                .unwrap_or(candidate)
        };
        self.slots[self.active_slot].remote_cwd = next.clone();
        self.out(&format!("{next}"));
        self.logger.record_cwd(&next, Ok(()));
        Ok(())
    }

    pub(super) async fn cmd_ls(&mut self, args: &[String]) -> Result<(), String> {
        let mut show_all = false;
        let mut names_only = false;
        let mut target_arg: Option<String> = None;
        for a in args {
            match a.as_str() {
                "-a" => show_all = true,
                "-1" => names_only = true,
                "-l" | "-la" | "-al" => {
                    if a.contains('a') {
                        show_all = true;
                    }
                }
                s if s.starts_with('-') => {
                    return Err(self.unknown_switch("ls", s));
                }
                other => {
                    if target_arg.is_some() {
                        return Err(
                            "Syntax: ls [-l] [-a] [-1] [ <directory>[/<mask>] ]".to_string(),
                        );
                    }
                    target_arg = Some(other.to_string());
                }
            }
        }

        let cwd = self.active_slot()?.remote_cwd.clone();
        let (dir_path, mask_opt) = if let Some(ref raw) = target_arg {
            let resolved = resolve_remote_path(&cwd, raw);
            if has_wildcard(raw) {
                let (p, m) = remote_parent_and_name(&resolved);
                (p, Some(m))
            } else {
                (resolved, None)
            }
        } else {
            (cwd, None)
        };

        self.emit_status(&self.trp("Reading directory {path}...", &[("path", &dir_path)]));

        let raw_entries = match self.slots[self.active_slot]
            .session
            .list_dir(&dir_path)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                let msg = self.remote_error("read directory", &dir_path, &e.to_string());
                self.logger.record_ls(&dir_path, None, Err(&msg));
                return Err(msg);
            }
        };

        let _ = show_all;
        let mut filtered: Vec<FileEntry> = raw_entries
            .into_iter()
            .filter(|e| {
                if e.name == "." || e.name == ".." {
                    return false;
                }
                if let Some(ref m) = mask_opt {
                    if !matches_wildcard(m, &e.name) {
                        return false;
                    }
                }
                true
            })
            .collect();
        filtered.sort_by(|a, b| a.name.cmp(&b.name));

        for entry in &filtered {
            if names_only {
                self.out(&format!("{}", entry.name));
            } else {
                let link_target = if entry.is_symlink {
                    let full = join_remote_path(&dir_path, &entry.name);
                    self.slots[self.active_slot].session.readlink(&full).await.ok()
                } else {
                    None
                };
                self.out(&format!("{}", format_listing_line(entry, link_target.as_deref())));
            }
        }
        self.logger.record_ls(&dir_path, Some(&filtered), Ok(()));
        if let Some(ref m) = mask_opt {
            if filtered.is_empty() {
                let msg = format!("No files found matching '{m}'.");
                if self.fail_on_nomatch {
                    return Err(msg);
                }
                self.out(&format!("{msg}"));
            }
        }
        let count_str = filtered.len().to_string();
        let summary_key = if filtered.len() == 1 {
            "{count} entry"
        } else {
            "{count} entries"
        };
        self.emit_status(&self.trp(summary_key, &[("count", &count_str)]));
        Ok(())
    }

    pub(super) async fn cmd_stat(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            return Err("Syntax: stat <file>".to_string());
        }
        let (cwd, scheme) = {
            let slot = self.active_slot()?;
            (slot.remote_cwd.clone(), slot.session.scheme())
        };
        let path = resolve_remote_path(&cwd, &args[0]);
        match self.slots[self.active_slot].session.stat(&path).await {
            Ok(Some(entry)) => {
                let link_target = if entry.is_symlink {
                    self.slots[self.active_slot].session.readlink(&path).await.ok()
                } else {
                    None
                };
                self.out(&format!("{}", format_listing_line(&entry, link_target.as_deref())));
                self.logger.record_stat(&path, Some(&entry), Ok(()));
                Ok(())
            }
            Ok(None) => {
                let detail = if is_webdav_scheme(scheme) {
                    "No such file or directory."
                } else {
                    self.tr("There is no such file or directory.")
                };
                let msg = self.remote_error("read the attributes of", &path, detail);
                self.logger.record_stat(&path, None, Err(&msg));
                Err(msg)
            }
            Err(e) => {
                let msg = self.remote_error("read the attributes of", &path, &e.to_string());
                self.logger.record_stat(&path, None, Err(&msg));
                Err(msg)
            }
        }
    }

    pub(super) async fn cmd_attr(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 1 {
            return Err("Syntax: attr <file>".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let path = resolve_remote_path(&cwd, &args[0]);
        let Some(entry) = self.slots[self.active_slot]
            .session
            .stat(&path)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Err(format!(
                "Cannot read the attributes of '{path}': {}",
                self.tr("There is no such file or directory.")
            ));
        };
        let perms = if entry.permissions.is_empty() {
            format_permissions_10(
                if entry.is_dir { 0o755 } else { 0o644 },
                entry.is_dir,
                entry.is_symlink,
            )
        } else {
            entry.permissions.clone()
        };
        let sz_str = entry.size.to_string();
        let mod_str = format_ls_time(entry.mtime);
        self.out(&format!("{}", self.trp("Path:        {path}", &[("path", &path)])));
        self.out(&format!("{}", self.trp("Size:        {size}", &[("size", &sz_str)])));
        self.out(&format!("{}",
            self.trp("Permissions: {permissions}", &[("permissions", &perms)])));
        self.out(&format!("{}", self.trp("Modified:    {time}", &[("time", &mod_str)])));
        self.out(&format!("{}", self.trp("SizeBytes:   {size}", &[("size", &sz_str)])));
        if entry.mtime > 0 {
            let epoch = entry.mtime.to_string();
            self.out(&format!("{}",
                self.trp("ModifiedEpoch: {time}", &[("time", &epoch)])));
            self.out(&format!("{}",
                self.trp("AccessedEpoch: {time}", &[("time", &epoch)])));
        }
        let owner = match (&entry.owner, &entry.group) {
            (Some(o), Some(g)) if !o.is_empty() && !g.is_empty() => format!("{o}:{g}"),
            (Some(o), _) if !o.is_empty() => o.clone(),
            _ => "unknown".to_string(),
        };
        self.out(&format!("{}", self.trp("Owner:       {owner}", &[("owner", &owner)])));
        Ok(())
    }

    pub(super) async fn cmd_mkdir(&mut self, args: &[String]) -> Result<(), String> {
        let mut parents = false;
        let mut dirs = Vec::new();
        for a in args {
            if a.eq_ignore_ascii_case("-parents") || a.eq_ignore_ascii_case("-p") {
                parents = true;
            } else if a.starts_with('-') {
                let h = self.trp("Unsupported switch '{switch}'; it will not be ignored.", &[("switch", a)]);
                return Err(self.wrong_args("mkdir", &h));
            } else {
                dirs.push(a.clone());
            }
        }
        if dirs.is_empty() {
            return Err("Syntax: mkdir [-parents] <directory>...".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        for raw in dirs {
            let path = resolve_remote_path(&cwd, &raw);
            if parents {
                let mut cur = String::new();
                for seg in path.split('/').filter(|s| !s.is_empty()) {
                    cur.push('/');
                    cur.push_str(seg);
                    match self.slots[self.active_slot]
                        .session
                        .stat(&cur)
                        .await
                        .map_err(|e| e.to_string())?
                    {
                        Some(existing) if existing.is_dir => {}
                        Some(_) => {
                            let msg = format!(
                                "Cannot create the directory '{cur}': exists and is not a directory."
                            );
                            self.logger.record_mkdir(&cur, Err(&msg));
                            return Err(msg);
                        }
                        None => {
                            if let Err(e) = self.slots[self.active_slot].session.mkdir(&cur).await {
                                let msg = e.to_string();
                                self.logger.record_mkdir(&cur, Err(&msg));
                                return Err(msg);
                            }
                            self.logger.record_mkdir(&cur, Ok(()));
                        }
                    }
                }
            } else {
                if let Err(e) = self.slots[self.active_slot].session.mkdir(&path).await {
                    let msg = e.to_string();
                    self.logger.record_mkdir(&path, Err(&msg));
                    return Err(msg);
                }
                self.logger.record_mkdir(&path, Ok(()));
            }
        }
        Ok(())
    }

    pub(super) async fn cmd_rmdir(&mut self, args: &[String]) -> Result<(), String> {
        if args.is_empty() || args.iter().any(|a| a.starts_with('-')) {
            return Err("Syntax: rmdir <directory> [ <directory>... ]".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        for raw in args {
            let path = resolve_remote_path(&cwd, raw);
            if let Err(e) = self.slots[self.active_slot].session.remove_dir(&path).await {
                let msg = self.remote_error("remove the directory", &path, &e.to_string());
                self.logger.record_rm(&path, false, Err(&msg));
                return Err(msg);
            }
            self.logger.record_rm(&path, false, Ok(()));
        }
        Ok(())
    }

    pub(super) async fn cmd_rm(&mut self, args: &[String]) -> Result<(), String> {
        let mut only_file = false;
        let mut recursive = false;
        let mut version_id: Option<String> = None;
        let mut patterns = Vec::new();

        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-onlyfile" {
                only_file = true;
            } else if low == "-r" || low == "-recursive" {
                recursive = true;
            } else if low.starts_with("-versionid=") {
                if version_id.is_some() {
                    return Err(self.wrong_args("rm", self.tr("Give '-versionid' only once.")));
                }
                let vid = &a["-versionid=".len()..];
                if vid.is_empty() {
                    return Err(
                        self.wrong_args("rm", self.tr("The value of '-versionid' cannot be empty."))
                    );
                }
                version_id = Some(vid.to_string());
            } else if a.starts_with('-') {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("rm", &h));
            } else {
                patterns.push(a.clone());
            }
        }
        if patterns.is_empty() {
            return Err("Syntax: rm [-onlyfile] [-r] [-versionid=ID] <file>...".to_string());
        }

        let scheme = self.active_slot()?.session.scheme();
        if version_id.is_some() && scheme != ProtocolScheme::S3 {
            return Err(self.wrong_args(
                "rm",
                self.tr("'-versionid' is available only for S3 object versions."),
            ));
        }

        let cwd = self.active_slot()?.remote_cwd.clone();
        for pat in patterns {
            let resolved = resolve_remote_path(&cwd, &pat);
            if let Some(ref vid) = version_id {
                if let Err(e) = self.slots[self.active_slot]
                    .session
                    .s3_remove_version(&resolved, vid)
                    .await
                {
                    let msg = e.to_string();
                    self.logger.record_rm(&resolved, false, Err(&msg));
                    return Err(msg);
                }
                self.logger.record_rm(&resolved, false, Ok(()));
                continue;
            }

            let targets = self.expand_remote_pattern(&resolved).await?;
            if targets.is_empty() {
                if self.fail_on_nomatch {
                    let msg = format!("No file matching '{pat}' found.");
                    self.logger.record_rm(&resolved, recursive, Err(&msg));
                    return Err(msg);
                }
                continue;
            }
            for (path, entry) in targets {
                if entry.is_dir {
                    if only_file {
                        continue;
                    }
                    self.remove_remote_tree(&path).await?;
                    self.logger.record_rm(&path, true, Ok(()));
                } else {
                    if let Err(e) = self.slots[self.active_slot].session.remove_file(&path).await {
                        let msg = e.to_string();
                        self.logger.record_rm(&path, false, Err(&msg));
                        return Err(msg);
                    }
                    self.logger.record_rm(&path, false, Ok(()));
                }
            }
        }
        Ok(())
    }

    pub(super) async fn remove_remote_tree(&mut self, dir_path: &str) -> Result<(), String> {
        let entries = self.slots[self.active_slot]
            .session
            .list_dir(dir_path)
            .await
            .map_err(|e| e.to_string())?;
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child = join_remote_path(dir_path, &e.name);
            if e.is_dir && !e.is_symlink {
                Box::pin(self.remove_remote_tree(&child)).await?;
            } else {
                self.slots[self.active_slot]
                    .session
                    .remove_file(&child)
                    .await
                    .map_err(|err| err.to_string())?;
            }
        }
        self.slots[self.active_slot]
            .session
            .remove_dir(dir_path)
            .await
            .map_err(|e| e.to_string())
    }

    /// The console cannot ask, so by default it does not replace a file.
    pub(super) async fn ensure_overwrite_allowed(&self, dest_path: &str) -> Result<(), String> {
        if !self.cfg.confirm {
            return Ok(());
        }
        let existing = self.slots[self.active_slot]
            .session
            .stat(dest_path)
            .await
            .map_err(|e| self.remote_error("inspect target", dest_path, &e.to_string()))?;
        if existing.is_none() {
            return Ok(());
        }
        Err(self
            .trp("'{path}' already exists and the console cannot ask before it replaces a file. Use the file panels, or remove it first.", &[("path", dest_path)]))
    }

    pub(super) async fn copy_remote_one_file(
        &mut self,
        src_path: &str,
        src_entry: &FileEntry,
        dest_path: &str,
    ) -> Result<(), String> {
        self.ensure_overwrite_allowed(dest_path).await?;
        match self.slots[self.active_slot]
            .session
            .copy_file(src_path, dest_path)
            .await
        {
            Ok(()) => {
                self.logger
                    .record_mv_or_cp(true, src_path, dest_path, Ok(()));
                self.emit_status(&self.trp(
                    "Copied '{from}' to '{to}' on the server.",
                    &[("from", src_path), ("to", dest_path)],
                ));
                Ok(())
            }
            Err(sshboss_proto::ProtoError::UnsupportedCapability(..)) => {
                self.emit_status(
                    self.tr("The server cannot copy files by itself; copying through this client."),
                );
                match self.stream_remote_copy(src_path, src_entry, dest_path).await {
                    Ok(()) => {
                        self.logger
                            .record_mv_or_cp(true, src_path, dest_path, Ok(()));
                        self.emit_status(&self.trp(
                            "Copied '{from}' to '{to}'.",
                            &[("from", src_path), ("to", dest_path)],
                        ));
                        Ok(())
                    }
                    Err(msg) => {
                        let full = self.remote_error("copy", src_path, &msg);
                        self.logger
                            .record_mv_or_cp(true, src_path, dest_path, Err(&full));
                        Err(full)
                    }
                }
            }
            Err(e) => {
                let full = self.remote_error("copy", src_path, &e.to_string());
                self.logger
                    .record_mv_or_cp(true, src_path, dest_path, Err(&full));
                Err(full)
            }
        }
    }

    pub(super) async fn ensure_remote_dir_recursive(&mut self, dir_path: &str) -> Result<(), String> {
        let mut cur = String::new();
        for seg in dir_path.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            match self.slots[self.active_slot]
                .session
                .stat(&cur)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(e) if e.is_dir => {}
                Some(_) => {
                    return Err(format!(
                        "Cannot create the directory '{cur}': that name already exists."
                    ));
                }
                None => {
                    self.slots[self.active_slot]
                        .session
                        .mkdir(&cur)
                        .await
                        .map_err(|e| e.to_string())?;
                    self.logger.record_mkdir(&cur, Ok(()));
                }
            }
        }
        Ok(())
    }

    pub(super) async fn copy_remote_tree(
        &mut self,
        src_path: &str,
        src_entry: &FileEntry,
        dest_path: &str,
    ) -> Result<(), String> {
        if !src_entry.is_dir {
            return self.copy_remote_one_file(src_path, src_entry, dest_path).await;
        }
        self.ensure_remote_dir_recursive(dest_path)
            .await
            .map_err(|e| self.remote_error("create the directory", dest_path, &e))?;
        let mut entries = self.slots[self.active_slot]
            .session
            .list_dir(src_path)
            .await
            .map_err(|e| self.remote_error("read directory", src_path, &e.to_string()))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for child in entries {
            if child.name == "." || child.name == ".." {
                continue;
            }
            let csrc = join_remote_path(src_path, &child.name);
            let cdst = join_remote_path(dest_path, &child.name);
            Box::pin(self.copy_remote_tree(&csrc, &child, &cdst)).await?;
        }
        Ok(())
    }

    pub(super) async fn cmd_mv_or_cp(&mut self, args: &[String], is_copy: bool) -> Result<(), String> {
        let name = if is_copy { "cp" } else { "mv" };
        if args.len() < 2 || args.iter().any(|a| a.starts_with('-')) {
            return Err(self.wrong_args(name, &format!("Syntax: {name} <source>... <target>")));
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let raw_target = &args[args.len() - 1];
        let target_ends_slash = raw_target.ends_with('/');
        let target_resolved = resolve_remote_path(&cwd, raw_target);
        let target_stat = self.slots[self.active_slot]
            .session
            .stat(&target_resolved)
            .await
            .ok()
            .flatten();
        let target_exists = target_stat.is_some();
        let mut target_is_dir =
            target_ends_slash || target_stat.as_ref().is_some_and(|e| e.is_dir);

        let mut expanded_sources = Vec::new();
        for src in &args[..args.len() - 1] {
            let resolved_src = resolve_remote_path(&cwd, src);
            let matches = self.expand_remote_pattern(&resolved_src).await?;
            if matches.is_empty() {
                let msg = self.remote_error("find", src, "No matching files.");
                self.logger
                    .record_mv_or_cp(is_copy, &resolved_src, &target_resolved, Err(&msg));
                return Err(msg);
            }
            expanded_sources.extend(matches);
        }

        if expanded_sources.len() > 1 {
            if target_exists && !target_is_dir {
                return Err(self.remote_error(
                    if is_copy { "copy to" } else { "move to" },
                    &target_resolved,
                    "A directory is required for multiple source files.",
                ));
            }
            if is_copy && !target_exists {
                self.ensure_remote_dir_recursive(&target_resolved)
                    .await
                    .map_err(|e| self.remote_error("create the directory", &target_resolved, &e))?;
                target_is_dir = true;
            } else if !target_is_dir {
                return Err(format!(
                    "Target '{raw_target}' must be an existing directory when moving multiple sources."
                ));
            }
        }

        for (src_path, src_entry) in expanded_sources {
            let dest_path = if target_is_dir && (!src_entry.is_dir || target_exists || args.len() > 2) {
                join_remote_path(&target_resolved, &src_entry.name)
            } else {
                target_resolved.clone()
            };
            if is_copy {
                self.copy_remote_tree(&src_path, &src_entry, &dest_path).await?;
            } else {
                self.ensure_overwrite_allowed(&dest_path).await?;
                match self.slots[self.active_slot]
                    .session
                    .rename(&src_path, &dest_path)
                    .await
                {
                    Ok(()) => self
                        .logger
                        .record_mv_or_cp(false, &src_path, &dest_path, Ok(())),
                    Err(e) => {
                        let msg = self.remote_error("move", &src_path, &e.to_string());
                        self.logger
                            .record_mv_or_cp(false, &src_path, &dest_path, Err(&msg));
                        return Err(msg);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) async fn stream_remote_copy(
        &mut self,
        src_path: &str,
        src_entry: &FileEntry,
        dest_path: &str,
    ) -> Result<(), String> {
        let seq = {
            static STREAM_COPY_SEQ: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            STREAM_COPY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        };
        let tmp_dir = std::env::temp_dir().join(format!(
            "sshboss-cp-{}-{}-{seq}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        sshboss_platform::create_private_dir(&tmp_dir).map_err(|e| e.to_string())?;
        let tmp_file = tmp_dir.join("copy.bin");
        let res = async {
            let mut sink = tokio::fs::File::create(&tmp_file)
                .await
                .map_err(|e| format!("Cannot create temporary copy file: {e}"))?;
            self.slots[self.active_slot]
                .session
                .download(src_path, sshboss_proto::TransferRequest::default(), &mut sink, None)
                .await
                .map_err(|e| e.to_string())?;
            tokio::io::AsyncWriteExt::flush(&mut sink)
                .await
                .map_err(|e| format!("Flushing temporary copy failed: {e}"))?;
            drop(sink);
            let sz = std::fs::metadata(&tmp_file)
                .map(|m| m.len())
                .unwrap_or(src_entry.size);
            let mut src_f = tokio::fs::File::open(&tmp_file)
                .await
                .map_err(|e| format!("Opening temporary copy failed: {e}"))?;
            let req = sshboss_proto::TransferRequest {
                preserve_time: src_entry.mtime > 0,
                mtime: (src_entry.mtime > 0).then_some(src_entry.mtime),
                permissions: {
                    let m = mode_from_permissions_str(&src_entry.permissions);
                    (m != 0).then_some(m)
                },
                ..sshboss_proto::TransferRequest::default()
            };
            self.slots[self.active_slot]
                .session
                .upload(dest_path, req, &mut src_f, Some(sz), None)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        }
        .await;
        let _ = std::fs::remove_file(&tmp_file);
        let _ = std::fs::remove_dir(&tmp_dir);
        res
    }

    pub(super) async fn cmd_chmod(&mut self, args: &[String]) -> Result<(), String> {
        let mut recursive = false;
        let mut positional = Vec::new();
        for a in args {
            let low = a.to_ascii_lowercase();
            if low == "-r" || low == "-recursive" {
                recursive = true;
            } else if a.starts_with('-') && positional.is_empty() {
                let h = self.trp(
                    "Unsupported switch '{switch}'; it will not be ignored.",
                    &[("switch", a)],
                );
                return Err(self.wrong_args("chmod", &h));
            } else {
                positional.push(a.clone());
            }
        }
        if positional.len() < 2 {
            return Err(self.wrong_args(
                "chmod",
                "Syntax: chmod <mode> <file>... [-recursive]",
            ));
        }
        let mode_expr = &positional[0];
        parse_permissions_expr(mode_expr, 0o644, false)
            .map_err(|e| self.wrong_args("chmod", &e))?;
        let cwd = self.active_slot()?.remote_cwd.clone();
        let mut changed = 0usize;

        for raw in &positional[1..] {
            let resolved = resolve_remote_path(&cwd, raw);
            let matches = self.expand_remote_pattern(&resolved).await?;
            if matches.is_empty() {
                return Err(format!("Cannot find '{raw}': No matching files."));
            }
            for (path, entry) in matches {
                self.apply_chmod_entry(&path, &entry, mode_expr, recursive, &mut changed)
                    .await?;
            }
        }
        if recursive {
            self.out(&format!("{changed} {}.",
                if changed == 1 {
                    "file changed"
                } else {
                    "files changed"
                }));
        }
        Ok(())
    }

    pub(super) async fn apply_chmod_entry(
        &mut self,
        path: &str,
        entry: &FileEntry,
        mode_expr: &str,
        recursive: bool,
        changed: &mut usize,
    ) -> Result<(), String> {
        if entry.is_symlink {
            return Ok(());
        }
        let cur_mode = mode_from_permissions_str(&entry.permissions);
        let new_mode = parse_permissions_expr(mode_expr, cur_mode, entry.is_dir)?;
        if let Err(e) = self.slots[self.active_slot]
            .session
            .chmod(path, new_mode)
            .await
        {
            let msg = e.to_string();
            self.logger
                .record_chmod(path, new_mode, recursive, Err(&msg));
            return Err(msg);
        }
        self.logger.record_chmod(path, new_mode, recursive, Ok(()));
        *changed += 1;

        if recursive && entry.is_dir {
            let children = self.slots[self.active_slot]
                .session
                .list_dir(path)
                .await
                .map_err(|e| e.to_string())?;
            for c in children {
                if c.name == "." || c.name == ".." || c.is_symlink {
                    continue;
                }
                let child_path = join_remote_path(path, &c.name);
                Box::pin(self.apply_chmod_entry(&child_path, &c, mode_expr, true, changed)).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn cmd_ln(&mut self, args: &[String]) -> Result<(), String> {
        if args.len() != 2 {
            return Err("Syntax: ln <target> <link>".to_string());
        }
        let cwd = self.active_slot()?.remote_cwd.clone();
        let target = resolve_remote_path(&cwd, &args[0]);
        let link = resolve_remote_path(&cwd, &args[1]);
        self.slots[self.active_slot]
            .session
            .symlink(&target, &link)
            .await
            .map_err(|e| self.remote_error("create the symbolic link", &link, &e.to_string()))?;
        self.emit_status(&self.trp(
            "Created '{link}' pointing at '{target}'.",
            &[("link", &link), ("target", &target)],
        ));
        Ok(())
    }

    pub(super) async fn cmd_checksum(&mut self, args: &[String]) -> Result<(), String> {
        let slot = self.active_slot()?;
        if args.len() != 2 {
            let h = self.tr("Syntax: checksum <algorithm> <file> (algorithm: sha-256, sha-1, md5 or crc32)");
            return Err(self.wrong_args("checksum", h));
        }
        let alg = &args[0];
        let cwd = slot.remote_cwd.clone();
        let scheme = slot.session.scheme();
        let path = resolve_remote_path(&cwd, &args[1]);

        let st = match self.slots[self.active_slot].session.stat(&path).await {
            Ok(Some(e)) => e,
            Ok(None) => {
                let msg = self.remote_error(
                    "read the attributes of",
                    &path,
                    self.tr("There is no such file or directory."),
                );
                self.logger.record_checksum(&path, alg, None, Err(&msg));
                return Err(msg);
            }
            Err(e) => {
                let msg = self.remote_error("read the attributes of", &path, &e.to_string());
                self.logger.record_checksum(&path, alg, None, Err(&msg));
                return Err(msg);
            }
        };
        if st.is_dir {
            let h = self.trp("'{path}' is a directory, not a file.", &[("path", &path)]);
            return Err(self.wrong_args("checksum", &h));
        }

        if sshboss_crypto::digests::DigestAlgorithm::parse(alg).is_none() {
            let h = format!(
                "Unsupported checksum algorithm '{alg}' (expected sha-256, sha-384, sha-512, sha-1, md5 or crc32)."
            );
            return Err(self.wrong_args("checksum", &h));
        }

        let srv_res = self.slots[self.active_slot]
            .session
            .checksum_server_only(alg, &path)
            .await;

        let (hex, note) = match srv_res {
            Ok(Some(h)) => (h, None),
            Ok(None) => {
                let note_msg = if alg.eq_ignore_ascii_case("crc32") {
                    format!(
                        "'{alg}' is not a server-side algorithm; it is computed from the downloaded file."
                    )
                } else if matches!(scheme, ProtocolScheme::Sftp) {
                    format!(
                        "The server cannot calculate checksums; '{alg}' is computed from the downloaded file."
                    )
                } else {
                    format!(
                        "The '{}' backend cannot run a server-side checksum; '{alg}' is computed from the downloaded file.",
                        scheme.as_str()
                    )
                };
                match self.slots[self.active_slot]
                    .session
                    .checksum(alg, &path)
                    .await
                {
                    Ok(h) => (h, Some(note_msg)),
                    Err(e) => {
                        let msg = self.transfer_failed(&path, &e.to_string());
                        self.logger.record_checksum(&path, alg, None, Err(&msg));
                        return Err(msg);
                    }
                }
            }
            Err(e) => {
                let msg =
                    self.remote_error("calculate the checksum of", &path, &e.to_string());
                self.logger.record_checksum(&path, alg, None, Err(&msg));
                return Err(msg);
            }
        };

        if let Some(n) = note {
            self.emit_status(&n);
        }
        self.out(&format!("{hex} {path}"));
        self.logger
            .record_checksum(&path, alg, Some(&hex), Ok(()));
        Ok(())
    }

    pub(super) async fn cmd_call(&mut self, raw_line: &str, args: &[String]) -> Result<(), String> {
        if args.is_empty() {
            return Err("Syntax: call <command>".to_string());
        }
        let trimmed = raw_line.trim_start();
        let command_str = if let Some(rest) = trimmed.strip_prefix('!') {
            rest.trim().to_string()
        } else if let Some(idx) = trimmed.find(char::is_whitespace) {
            trimmed[idx..].trim().to_string()
        } else {
            args.join(" ")
        };
        self.exec_remote_command(&command_str).await
    }

    /// `show <command>` runs a remote shell command and prints its output,
    /// exactly as `call` does; the two names differ only in intent. Both go
    /// through the session's exec channel, so a protocol without one (and a
    /// missing session) is refused by name instead of being approximated.
    pub(super) async fn cmd_show(&mut self, raw_line: &str, args: &[String]) -> Result<(), String> {
        if args.is_empty() {
            return Err("Syntax: show <command>".to_string());
        }
        let trimmed = raw_line.trim_start();
        let command_str = match trimmed.find(char::is_whitespace) {
            Some(idx) => trimmed[idx..].trim().to_string(),
            None => args.join(" "),
        };
        if command_str.is_empty() {
            return Err("Syntax: show <command>".to_string());
        }
        self.exec_remote_command(&command_str).await
    }

    /// Runs `command_str` on the server in the session's remote directory,
    /// prints its output on the matching console channel and logs the call.
    async fn exec_remote_command(&mut self, command_str: &str) -> Result<(), String> {
        let cwd = self.active_slot()?.remote_cwd.clone();
        let exec_cmd = if cwd != "/" && !cwd.is_empty() {
            format!("cd -- '{}' && {}", cwd.replace('\'', "'\\''"), command_str)
        } else {
            command_str.to_string()
        };

        let out = match self.slots[self.active_slot]
            .session
            .exec_command(&exec_cmd)
            .await
        {
            Ok(o) => o,
            Err(e) => {
                let msg = e.to_string();
                self.logger
                    .record_call(&command_str, &cwd, "", &msg, -1, Err(&msg));
                return Err(msg);
            }
        };

        let stdout_txt = String::from_utf8_lossy(&out.stdout);
        let stderr_txt = String::from_utf8_lossy(&out.stderr);
        if !stdout_txt.is_empty() {
            self.out_raw(&format!("{stdout_txt}"));
            if !stdout_txt.ends_with('\n') {
                self.out("");
            }
            let _ = std::io::stdout().flush();
        }
        if !stderr_txt.is_empty() {
            self.err_raw(&format!("{stderr_txt}"));
            if !stderr_txt.ends_with('\n') {
                self.err("");
            }
            let _ = std::io::stderr().flush();
        }
        let code = out.exit_code.map(|c| c as i32).unwrap_or(0);
        if code == 0 {
            self.logger
                .record_call(&command_str, &cwd, &stdout_txt, &stderr_txt, 0, Ok(()));
            Ok(())
        } else {
            let msg = format!("Command '{command_str}' failed with return code {code}.");
            self.logger.record_call(
                &command_str,
                &cwd,
                &stdout_txt,
                &stderr_txt,
                code,
                Err(&msg),
            );
            Err(msg)
        }
    }

    /// The first line of public key file `source` that is not a comment, once it
    /// is known to be a public key.
    fn public_key_line(&self, text: &str, source: &str) -> Result<String, String> {
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'))
            .ok_or_else(|| self.wrong_args("copyid", &format!("'{source}' is empty.")))?;
        extract_openssh_public_key_line(line, None)
            .map_err(|e| self.wrong_args("copyid", &e.to_string()))?;
        Ok(line.to_string())
    }

    pub(super) async fn cmd_copyid(&mut self, args: &[String]) -> Result<(), String> {
        let mut explicit_passphrase: Option<String> = None;
        let mut positional = Vec::new();
        for a in args {
            let norm = normalize_switch_prefix(a);
            let low = norm.to_ascii_lowercase();
            if low.starts_with("-passphrase=") {
                explicit_passphrase = Some(norm["-passphrase=".len()..].to_string());
            } else if a.starts_with('-') || is_slash_switch(a) {
                return Err(self.unknown_switch("copyid", a));
            } else {
                positional.push(a.clone());
            }
        }
        if positional.len() > 1 {
            return Err(self.wrong_args(
                "copyid",
                "Syntax: copyid [ <keyfile> ] [-passphrase=<passphrase>]",
            ));
        }

        let (key_path, session_passphrase) = {
            let slot = self.active_slot()?;
            if !is_ssh_scheme(slot.session.scheme()) {
                return Err("'copyid' requires an SFTP or SCP session.".to_string());
            }
            let kp = if let Some(explicit) = positional.first() {
                expand_tilde(explicit)
            } else if let Some(ref cfg_kp) = slot.spec.session.keyfile {
                cfg_kp.clone()
            } else {
                return Err(self.wrong_args(
                    "copyid",
                    "No private key file is configured; pass 'copyid <keyfile>'.",
                ));
            };
            (kp, slot.spec.passphrase.clone())
        };

        let eff_passphrase = explicit_passphrase
            .as_deref()
            .or(session_passphrase.as_deref());

        let mut materialized = ParsedSiteSpec::default();
        materialized.session.keyfile = Some(key_path.clone());
        let vault = self.vault.as_ref();
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut materialized, &self.cfg.config_dir, vault)?;
        let key_path = materialized.session.keyfile.as_deref().ok_or("No SSH key is configured")?;
        let material = read_material(key_path, "SSH key file", MAX_PRIVATE_KEY_BYTES)
            .map_err(|e| self.wrong_args("copyid", &e))?;
        let raw_key = std::str::from_utf8(&material)
            .map_err(|_| self.wrong_args("copyid", &format!("'{key_path}' is not UTF-8 text.")))?;
        let trimmed_key = raw_key.trim_start_matches('\u{feff}').trim_start();
        let is_private =
            trimmed_key.starts_with("-----BEGIN ") || trimmed_key.starts_with("PuTTY-User-Key-File-");
        let pub_line = if !is_private {
            self.public_key_line(trimmed_key, key_path)?
        } else {
            match extract_openssh_public_key_line(raw_key, eff_passphrase) {
                Ok(derived) => derived,
                Err(decode_err) => {
                    // The `.pub` file beside an encrypted key needs no passphrase.
                    let sidecar = match eff_passphrase {
                        None => read_public_sidecar(key_path)?,
                        Some(_) => String::new(),
                    };
                    if sidecar.is_empty() {
                        return Err(self.wrong_args(
                            "copyid",
                            &format!("Cannot decode private key '{key_path}': {decode_err}"),
                        ));
                    }
                    self.public_key_line(&sidecar, &format!("{key_path}.pub"))?
                }
            }
        };

        let home_dir = self.slots[self.active_slot]
            .session
            .pwd()
            .await
            .map_err(|e| self.wrong_args("copyid", &e.to_string()))?;
        if home_dir.is_empty() {
            return Err(self.wrong_args(
                "copyid",
                self.tr("The home directory of the session is not known, so ~/.ssh/authorized_keys cannot be located."),
            ));
        }

        let ssh_dir = join_remote_path(&home_dir, ".ssh");
        let auth_keys = join_remote_path(&ssh_dir, "authorized_keys");

        if self.slots[self.active_slot]
            .session
            .stat(&ssh_dir)
            .await
            .map_err(|e| e.to_string())?
            .is_none()
        {
            self.slots[self.active_slot]
                .session
                .mkdir(&ssh_dir)
                .await
                .map_err(|e| {
                    self.trp(
                        "Cannot create '{path}': {reason}",
                        &[("path", &ssh_dir), ("reason", &e.to_string())],
                    )
                })?;
            let _ = self.slots[self.active_slot]
                .session
                .chmod(&ssh_dir, 0o700)
                .await;
            self.emit_status(&self.trp("Created '{path}'.", &[("path", &ssh_dir)]));
        }

        let target_id = ssh_key_identity(&pub_line);
        let mut kept: Vec<String> = Vec::new();
        let mut already_installed = false;
        if self.slots[self.active_slot]
            .session
            .stat(&auth_keys)
            .await
            .map_err(|e| e.to_string())?
            .is_some()
        {
            let mut existing_bytes: Vec<u8> = Vec::new();
            self.slots[self.active_slot]
                .session
                .download(&auth_keys, TransferRequest::default(), &mut existing_bytes, None)
                .await
                .map_err(|e| {
                    self.trp(
                        "Cannot read '{path}': {reason}",
                        &[("path", &auth_keys), ("reason", &e.to_string())],
                    )
                })?;
            let existing_text = String::from_utf8_lossy(&existing_bytes);
            for raw_l in existing_text.lines() {
                let line = raw_l.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                if !target_id.is_empty() && ssh_key_identity(line) == target_id {
                    already_installed = true;
                }
                kept.push(line.to_string());
            }
        }

        if already_installed {
            self.emit_status(&self.trp(
                "The key is already installed in '{path}'.",
                &[("path", &auth_keys)],
            ));
            return Ok(());
        }

        let mut payload = String::new();
        for l in &kept {
            payload.push_str(l);
            payload.push('\n');
        }
        payload.push_str(&pub_line);
        payload.push('\n');
        let bytes = payload.into_bytes();
        let mut reader: &[u8] = &bytes;
        self.slots[self.active_slot]
            .session
            .upload(
                &auth_keys,
                TransferRequest {
                    permissions: Some(0o600),
                    ..TransferRequest::default()
                },
                &mut reader,
                Some(bytes.len() as u64),
                None,
            )
            .await
            .map_err(|e| self.transfer_failed(&auth_keys, &e.to_string()))?;
        let _ = self.slots[self.active_slot]
            .session
            .chmod(&auth_keys, 0o600)
            .await;

        self.emit_status(&self.trp(
            "Installed the public key of '{key}' in '{path}'.",
            &[("key", &key_path), ("path", &auth_keys)],
        ));
        Ok(())
    }
}

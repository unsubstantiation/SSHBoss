//! Local pane operations, drag-and-drop staging, presets, XML logs, external editor, cleanup, and transfer queue controls.

use super::*;

fn external_edit_id() -> String {
    let mut bytes = [0u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
    format!("ext-{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn read_external_stage(path: &Path) -> Result<Vec<u8>, String> {
    let info = gui_os::stat_extended(path).map_err(|e| format!("Staged file missing: {e}"))?;
    if info.is_symlink || info.is_dir {
        return Err("Staged external edit file is no longer a regular file.".to_string());
    }
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, 16 * 1024 * 1024 + 1), &mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("Edited file exceeds the 16 MiB external editor staging limit.".to_string());
    }
    Ok(bytes)
}

impl CommanderService {
    pub(crate) fn handle_local_mkdir(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<LocalMkdirRequest>(body);
        let base = self.active_local_dir(req.tab);
        let target = match resolve_contained(&base, &req.name) {
            Ok(p) => p, Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        };
        // `LocalFs`, not `std::fs`: a granted Android folder has no pathname,
        // and the pane must be able to create a directory there too.
        match self.local_fs.mkdir_all(&target) {
            Ok(_) => ApiReply{ status: 200, payload: json!({"success": true})},
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e.to_string()})},
        }
    }
    pub(crate) fn handle_local_link(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<LocalLinkRequest>(body);
        let base = self.active_local_dir(req.tab);
        match create_local_link(&base, &req.target, &req.name) {
            Ok(_) => ApiReply{ status: 200, payload: json!({"success": true})},
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        }
    }
    /// Deletes a batch of local entries under `base`, reporting by name.
    ///
    /// The local pane and the other pane of a local tab delete identically; they
    /// differ only in the directory names resolve in. The reply mirrors the
    /// remote path's: `deleted` and `failed` by name, so a batch that partly
    /// fails names the entry that failed instead of printing one joined
    /// sentence. A batch where nothing was deleted is still an error, as before.
    pub(crate) fn delete_local_batch(&self, base: &str, names: Vec<String>) -> ApiReply {
        let mut deleted = Vec::new();
        let mut failed = Vec::new();
        for name in names {
            match resolve_contained(base, &name) {
                Ok(path) => {
                    // The kind comes from `LocalFs`, so this works for a
                    // granted Android folder as well as for a POSIX path. A
                    // symbolic link to a directory must be unlinked rather
                    // than traversed with `remove_dir_all`.
                    let is_dir = self
                        .local_fs
                        .stat(&path)
                        .map(|entry| entry.is_dir && !entry.is_symlink)
                        .unwrap_or(false);
                    let res = if is_dir { self.local_fs.remove_dir_all(&path) } else { self.local_fs.remove_file(&path) };
                    match res {
                        Ok(()) => deleted.push(json!(name)),
                        Err(e) => failed.push(json!({"name": name, "error": e.to_string()})),
                    }
                }
                Err(e) => failed.push(json!({"name": name, "error": e})),
            }
        }
        if deleted.is_empty() && !failed.is_empty() {
            let reason = failed
                .iter()
                .filter_map(|row| {
                    let name = row.get("name").and_then(Value::as_str)?;
                    let error = row.get("error").and_then(Value::as_str)?;
                    Some(format!("{name}: {error}"))
                })
                .collect::<Vec<_>>()
                .join("; ");
            return api_error(400, reason);
        }
        ApiReply{ status: 200, payload: json!({"success": true, "deleted": deleted, "failed": failed}) }
    }
    pub(crate) fn handle_local_delete(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<LocalDeleteRequest>(body);
        let base = self.active_local_dir(req.tab);
        let names = req.selected_names();
        if names.is_empty() { return ApiReply{ status: 400, payload: json!({"success": false, "error": "Select an item first."})}; }
        self.delete_local_batch(&base, names)
    }
    pub(crate) fn handle_local_rename(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<LocalRenameRequest>(body);
        let base = self.active_local_dir(req.tab);
        let old = req.old_name;
        let new = req.new_name;
        if old.is_empty() || new.is_empty() { return ApiReply{ status:400, payload: json!({"success": false, "error": "Both names are required"})}; }
        let overwrite = req.overwrite;
        let src = match resolve_contained(&base, &old) { Ok(p)=>p, Err(e)=> return ApiReply{ status:400, payload: json!({"success": false, "error": e})},};
        let dst = match resolve_contained(&base, &new) { Ok(p)=>p, Err(e)=> return ApiReply{ status:400, payload: json!({"success": false, "error": e})},};
        if src.starts_with("content://") || dst.starts_with("content://") {
            return self.rename_granted_document(&base, &old, &new, &src, &dst, overwrite);
        }
        match Self::rename_local_path(Path::new(&src), Path::new(&dst), overwrite) {
            Ok(()) => ApiReply{ status: 200, payload: json!({"success": true})},
            // `conflict` is the answer the page asks about; the message is for
            // the person who cancelled the prompt instead.
            Err(e) => ApiReply{ status: 400, payload: json!({
                "success": false,
                "conflict": e.ends_with(":conflict"),
                "error": Self::rename_error_message(&e),
            })},
        }
    }

    // Providers do not offer an atomic replace/rollback. Keep the old entry
    // under a fresh name until the source rename succeeds, and report any
    // uncertain outcome with the recovery name rather than deleting it first.
    fn rename_granted_document(&self, base: &str, old: &str, new: &str, src: &str, dst: &str, overwrite: bool) -> ApiReply {
        if src == dst { return ApiReply { status: 200, payload: json!({"success": true}) }; }
        let entries = match self.local_fs.list_dir(base) {
            Ok(entries) => entries,
            Err(error) => return api_error(400, format!("Cannot inspect the granted folder: {error}")),
        };
        let sources: Vec<_> = entries.iter().filter(|entry| entry.name == old).collect();
        let destinations: Vec<_> = entries.iter().filter(|entry| entry.name == new).collect();
        if sources.len() != 1 || destinations.len() > 1 {
            return api_error(400, "The source or destination name is missing or ambiguous in the granted folder.");
        }
        if destinations.is_empty() {
            return match self.local_fs.rename(src, new) {
                Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
                Err(error) => api_error(400, format!("Rename could not be confirmed; inspect the granted folder: {error}")),
            };
        }
        if !overwrite {
            return ApiReply { status: 400, payload: json!({"success": false, "conflict": true, "error": format!("An item already exists at {dst}.")}) };
        }
        let original = destinations[0];
        let mut random = [0u8; 16];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut random);
        let parked_name = format!(".sshboss-replace-{}", sshboss_crypto::digests::hex_encode(&random));
        if entries.iter().any(|entry| entry.name == parked_name) {
            return api_error(400, "Cannot reserve a temporary name in the granted folder; try again.");
        }
        let parked_uri = match resolve_contained(base, &parked_name) {
            Ok(uri) => uri,
            Err(error) => return api_error(400, error),
        };
        if let Err(error) = self.local_fs.rename(dst, &parked_name) {
            return api_error(400, format!("Could not park the existing entry; inspect the granted folder for '{parked_name}': {error}"));
        }
        let parked_matches = |entries: &[sshboss_types::FileEntry]| {
            let matches: Vec<_> = entries.iter().filter(|entry| entry.name == parked_name).collect();
            matches.len() == 1 && matches[0].is_dir == original.is_dir && matches[0].size == original.size
                && (original.mtime <= 0 || matches[0].mtime == original.mtime)
        };
        let current = match self.local_fs.list_dir(base) {
            Ok(entries) => entries,
            Err(error) => return api_error(400, format!("The previous entry may be at '{parked_name}'; cannot inspect the folder: {error}")),
        };
        if !parked_matches(&current) || current.iter().any(|entry| entry.name == new) {
            return api_error(400, format!("The granted folder changed while parking the previous entry; inspect '{parked_name}'."));
        }
        if let Err(error) = self.local_fs.rename(src, new) {
            let restored = self.local_fs.list_dir(base).ok().is_some_and(|entries| {
                !entries.iter().any(|entry| entry.name == new) && parked_matches(&entries)
                    && self.local_fs.rename(&parked_uri, new).is_ok()
            });
            let detail = if restored { "The previous entry was restored.".to_string() }
                else { format!("The previous entry may be at '{parked_name}'; inspect the folder.") };
            return api_error(400, format!("Rename could not be confirmed: {error}. {detail}"));
        }
        let current = match self.local_fs.list_dir(base) {
            Ok(entries) => entries,
            Err(error) => return api_error(400, format!("Rename completed, but the previous entry may remain at '{parked_name}': {error}")),
        };
        if !parked_matches(&current) || current.iter().filter(|entry| entry.name == new).count() != 1 {
            return api_error(400, format!("Rename could not be verified; the previous entry may be at '{parked_name}'."));
        }
        let removed = if original.is_dir { self.local_fs.remove_dir_all(&parked_uri) } else { self.local_fs.remove_file(&parked_uri) };
        if let Err(error) = removed {
            return api_error(400, format!("Rename completed, but the previous entry remains at '{parked_name}': {error}"));
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    /// The message for a refused rename, with the conflict marker removed.
    pub(crate) fn rename_error_message(error: &str) -> String {
        match error.strip_suffix(":conflict") {
            Some(path) => format!("An item already exists at {path}."),
            None => error.to_string(),
        }
    }

    /// Moves a local entry, never replacing one unless the caller confirmed it.
    ///
    /// The no-replace move is the rule for every path (a dropped item, a file
    /// out of the panel, a rename); `overwrite` is only ever set from an answer
    /// the page collected. A refused move says which name is taken, so the page
    /// can ask about that one instead of guessing at the error text.
    /// A sibling name the replacement can be parked under while the source moves.
    pub(crate) fn parked_replacement_path(to: &Path) -> Option<PathBuf> {
        let name = to.file_name()?.to_string_lossy().to_string();
        for attempt in 0..8u8 {
            let mut rnd = [0u8; 8];
            rand::Rng::fill_bytes(&mut rand::rng(), &mut rnd);
            let candidate = to.with_file_name(format!(
                ".{name}.sshboss-replace-{}-{attempt}-{}",
                std::process::id(),
                sshboss_crypto::digests::hex_encode(&rnd),
            ));
            if std::fs::symlink_metadata(&candidate).is_err() {
                return Some(candidate);
            }
        }
        None
    }

    pub(crate) fn rename_local_path(from: &Path, to: &Path, overwrite: bool) -> Result<(), String> {
        if from == to {
            return Ok(());
        }
        // Replacing gives up the destination only once the source has moved.
        // Removing it first and then asking for a no-replace move loses it
        // whenever that move fails - a filesystem that cannot do
        // RENAME_NOREPLACE answers EINVAL, and a permission or cross-device
        // failure does the same - which is the one outcome a user who asked to
        // replace an entry must not get. Park it beside its own name instead,
        // restore it if the move fails, and delete it only after the source is
        // in place.
        let mut parked: Option<PathBuf> = None;
        if overwrite && std::fs::symlink_metadata(from).is_err() && std::fs::symlink_metadata(to).is_ok() {
            // Nothing will move; leave the destination alone rather than park
            // and restore it for a rename that cannot happen.
            return Err(format!("Cannot rename '{}': it does not exist.", from.display()));
        }
        if overwrite && std::fs::symlink_metadata(to).is_ok() {
            // A random name is not a reservation: never overwrite an entry
            // created between choosing the name and parking the replacement.
            for _ in 0..8 {
                let parked_path = Self::parked_replacement_path(to)
                    .ok_or_else(|| format!("Cannot replace '{}': no free name beside it.", to.display()))?;
                match sshboss_platform::gui_os::rename_no_replace(to, &parked_path) {
                    Ok(()) => { parked = Some(parked_path); break; }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(format!("Cannot replace '{}': {error}", to.display())),
                }
            }
            if parked.is_none() {
                return Err(format!("Cannot replace '{}': no free name beside it.", to.display()));
            }
        }
        let moved = sshboss_platform::gui_os::rename_no_replace(from, to).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                format!("{}:conflict", to.display())
            } else {
                error.to_string()
            }
        });
        if let Err(error) = moved {
            if let Some(parked_path) = parked {
                // Put back what was there, but never by replacing something that
                // appeared while the move was failing.
                if sshboss_platform::gui_os::rename_no_replace(&parked_path, to).is_err() {
                    return Err(format!(
                        "{error}. The entry it was replacing is kept at '{}'.",
                        parked_path.display()
                    ));
                }
            }
            return Err(error);
        }
        if let Some(parked_path) = parked {
            let metadata = std::fs::symlink_metadata(&parked_path)
                .map_err(|error| format!("Renamed to '{}', but cannot inspect the replaced entry at '{}': {error}", to.display(), parked_path.display()))?;
            let removed = if metadata.file_type().is_symlink() {
                gui_os::remove_local_symlink(&parked_path)
            } else if metadata.is_dir() {
                std::fs::remove_dir_all(&parked_path)
            } else {
                std::fs::remove_file(&parked_path)
            };
            if let Err(error) = removed {
                return Err(format!(
                    "Renamed to '{}', but the replaced entry remains at '{}': {error}",
                    to.display(), parked_path.display()
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn handle_local_chmod(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let base = body
            .get("local_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tab_id));
        let names = remote_names(&body);
        let perm = body.get("permissions").or_else(|| body.get("mode")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(false);
        self.apply_local_chmod_in_dir(&base, names, &perm, recursive)
    }

    pub(crate) fn apply_local_chmod_in_dir(
        &self,
        base: &str,
        names: Vec<String>,
        perm: &str,
        recursive: bool,
    ) -> ApiReply {
        const MAX_CHMOD_DEPTH: usize = 64;
        const MAX_CHMOD_ITEMS: usize = 10_000;
        if names.is_empty() {
            return ApiReply {
                status: 400,
                payload: json!({"success": false, "error": "Select an item first."}),
            };
        }
        if names.len() > 1000 {
            return api_error(400, "Too many files selected");
        }
        if let Err(error) = sshboss_engine::filemask::parse_permissions_expr(perm, 0o644, false) {
            return api_error(400, error);
        }
        let mut changed = 0usize;
        for name in names {
            let target = match resolve_contained(base, &name) {
                Ok(p) => p,
                Err(e) => return api_error(400, e),
            };
            if is_saf_path(&target) {
                // `set_permissions_mode` is the bridge's own refusal: permissions
                // do not exist on a granted folder, so it answers before reading
                // the mode and the 0 marks the argument unused. Routing chmod
                // through it keeps the message in one place instead of restating
                // it here, and a success would mean the bridge grew a permission
                // model worth honouring.
                match self.local_fs.set_permissions_mode(&target, 0) {
                    Ok(()) => continue,
                    Err(sshboss_platform::PlatformError::UnsupportedUri(message)) => {
                        return api_error(400, message);
                    }
                    Err(error) => return api_error(400, error.to_string()),
                }
            }
            let info = match gui_os::stat_extended(Path::new(&target)) {
                Ok(s) => s,
                Err(e) => return api_error(400, e.to_string()),
            };
            if info.is_symlink {
                return api_error(
                    400,
                    format!("{name}: a symbolic link is changed through its target"),
                );
            }
            let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::from(&target), 0)];
            while let Some((cur_path, depth)) = stack.pop() {
                if changed >= MAX_CHMOD_ITEMS {
                    return api_error(
                        400,
                        format!(
                            "Recursive permission limit ({MAX_CHMOD_ITEMS} entries) reached."
                        ),
                    );
                }
                let cur_info = match gui_os::stat_extended(&cur_path) {
                    Ok(s) => s,
                    Err(e) => return api_error(400, e.to_string()),
                };
                if cur_info.is_symlink {
                    continue;
                }
                let new_mode = match sshboss_engine::filemask::parse_permissions_expr(
                    perm,
                    cur_info.mode,
                    cur_info.is_dir,
                ) {
                    Ok(m) => m,
                    Err(e) => return api_error(400, e),
                };
                if let Err(e) =
                    sshboss_platform::terminal::set_local_permissions(&cur_path, new_mode)
                {
                    return api_error(400, e.to_string());
                }
                changed += 1;
                if recursive && cur_info.is_dir {
                    if depth >= MAX_CHMOD_DEPTH {
                        return api_error(
                            400,
                            format!("Directory nesting limit ({MAX_CHMOD_DEPTH}) exceeded."),
                        );
                    }
                    let rd = match std::fs::read_dir(&cur_path) {
                        Ok(rd) => rd,
                        Err(e) => return api_error(400, e.to_string()),
                    };
                    for child_res in rd {
                        let child = match child_res {
                            Ok(c) => c,
                            Err(e) => return api_error(400, e.to_string()),
                        };
                        let child_path = child.path();
                        let Ok(meta) = std::fs::symlink_metadata(&child_path) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        stack.push((child_path, depth + 1));
                    }
                }
            }
        }
        ApiReply {
            status: 200,
            payload: json!({"success": true, "changed": changed}),
        }
    }

    pub(crate) fn handle_local_touch(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let base = body
            .get("local_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tab_id));
        let names = remote_names(&body);
        let mtime = match Self::parse_touch_mtime(&body) {
            Ok(ts) => ts,
            Err(error) => return api_error(400, error),
        };
        let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(false);
        self.apply_local_touch_in_dir(&base, names, mtime, recursive)
    }

    pub(crate) fn apply_local_touch_in_dir(
        &self,
        base: &str,
        names: Vec<String>,
        mtime: i64,
        recursive: bool,
    ) -> ApiReply {
        const MAX_TOUCH_DEPTH: usize = 64;
        const MAX_TOUCH_ITEMS: usize = 10_000;
        if names.is_empty() {
            return ApiReply {
                status: 400,
                payload: json!({"success": false, "error": "Select an item first."}),
            };
        }
        if names.len() > 1000 {
            return api_error(400, "Too many files selected");
        }
        let mut postorder_targets: Vec<PathBuf> = Vec::new();
        for name in names {
            let target = match resolve_contained(base, &name) {
                Ok(p) => p,
                Err(e) => return api_error(400, e),
            };
            if is_saf_path(&target) {
                match self.local_fs.set_mtime(&target, mtime) {
                    Ok(()) => continue,
                    Err(sshboss_platform::PlatformError::UnsupportedUri(message)) => {
                        return api_error(400, message);
                    }
                    Err(error) => return api_error(400, error.to_string()),
                }
            }
            let meta = match std::fs::symlink_metadata(&target) {
                Ok(m) => m,
                Err(e) => return api_error(400, e.to_string()),
            };
            if meta.file_type().is_symlink() {
                return api_error(
                    400,
                    format!("{name}: symbolic link timestamps are not modified directly"),
                );
            }
            if recursive && meta.is_dir() {
                let mut stack: Vec<(PathBuf, usize, bool)> =
                    vec![(PathBuf::from(&target), 0, false)];
                while let Some((cur_path, depth, visited_children)) = stack.pop() {
                    if postorder_targets.len() >= MAX_TOUCH_ITEMS {
                        return api_error(
                            400,
                            format!("Recursive timestamp limit ({MAX_TOUCH_ITEMS} entries) reached."),
                        );
                    }
                    if visited_children {
                        postorder_targets.push(cur_path);
                        continue;
                    }
                    if depth >= MAX_TOUCH_DEPTH {
                        return api_error(
                            400,
                            format!("Directory nesting limit ({MAX_TOUCH_DEPTH}) exceeded."),
                        );
                    }
                    let rd = match std::fs::read_dir(&cur_path) {
                        Ok(rd) => rd,
                        Err(e) => return api_error(400, e.to_string()),
                    };
                    stack.push((cur_path.clone(), depth, true));
                    for child_res in rd {
                        let child = match child_res {
                            Ok(c) => c,
                            Err(e) => return api_error(400, e.to_string()),
                        };
                        let child_path = child.path();
                        let Ok(child_meta) = std::fs::symlink_metadata(&child_path) else {
                            continue;
                        };
                        if child_meta.file_type().is_symlink() {
                            continue;
                        }
                        if child_meta.is_dir() {
                            stack.push((child_path, depth + 1, false));
                        } else {
                            if postorder_targets.len() >= MAX_TOUCH_ITEMS {
                                return api_error(
                                    400,
                                    format!(
                                        "Recursive timestamp limit ({MAX_TOUCH_ITEMS} entries) reached."
                                    ),
                                );
                            }
                            postorder_targets.push(child_path);
                        }
                    }
                }
            } else {
                postorder_targets.push(PathBuf::from(&target));
            }
        }
        let mut changed = 0usize;
        for target_path in postorder_targets {
            if let Err(error) = self
                .local_fs
                .set_mtime(&target_path.to_string_lossy(), mtime)
            {
                return api_error(400, error.to_string());
            }
            changed += 1;
        }
        ApiReply {
            status: 200,
            payload: json!({"success": true, "changed": changed, "mtime": mtime}),
        }
    }

    pub(crate) fn handle_local_properties(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let base = body
            .get("local_dir")
            .or_else(|| body.get("path"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tab_id));
        let checked_base = match check_local_pane_directory(&base, "local_dir") {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        self.local_properties_for_base(&checked_base, &body)
    }

    pub(crate) fn local_properties_for_base(&self, base: &str, body: &Value) -> ApiReply {
        let names: Vec<String> = body
            .get("names")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| {
                        e.get("name")
                            .and_then(Value::as_str)
                            .or(e.as_str())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_else(|| {
                body.get("name")
                    .and_then(Value::as_str)
                    .map(|s| vec![s.to_string()])
                    .unwrap_or_default()
            });
        if names.is_empty() || names.len() > 1000 {
            return api_error(400, "Select at least one item.");
        }
        let calculate_size = body
            .get("calculate_size")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut rows = Vec::new();
        for n in names {
            let p = match resolve_contained(base, &n) {
                Ok(path) => path,
                Err(error) => return api_error(400, error),
            };
            if is_saf_path(&p) {
                match self.local_fs.stat(&p) {
                    Ok(entry) => {
                        let mut row = json!({
                            "name": n,
                            "path": p,
                            "size": entry.size,
                            "is_dir": entry.is_dir,
                            "is_link": entry.is_symlink,
                            "is_symlink": entry.is_symlink,
                            "is_broken": entry.broken_link,
                            "broken_link": entry.broken_link,
                            "link_target": "",
                            "permissions": entry.permissions,
                            "mode": sshboss_engine::filemask::mode_from_permissions_str(&entry.permissions),
                            "mtime": entry.mtime,
                            "owner": entry.owner.clone().unwrap_or_default(),
                            "group": entry.group.clone().unwrap_or_default(),
                        });
                        if calculate_size && entry.is_dir && !entry.is_symlink {
                            let (total_size, file_count, dir_count, truncated) =
                                self.scan_local_dir_size(&p);
                            row["total_size"] = json!(total_size);
                            row["file_count"] = json!(file_count);
                            row["dir_count"] = json!(dir_count);
                            row["truncated"] = json!(truncated);
                        }
                        rows.push(row);
                    }
                    Err(error) => rows.push(json!({"name": n, "error": error.to_string()})),
                }
                continue;
            }
            match gui_os::stat_extended(Path::new(&p)) {
                Ok(s) => {
                    let mut row = json!({
                        "name": n,
                        "path": p,
                        "size": s.size,
                        "is_dir": s.is_dir,
                        "is_link": s.is_symlink,
                        "is_symlink": s.is_symlink,
                        "is_broken": s.broken_link,
                        "broken_link": s.broken_link,
                        "link_target": s.link_target,
                        "permissions": s.permissions,
                        "mode": s.mode,
                        "mtime": s.mtime_secs,
                        "owner": s.owner,
                        "group": s.group,
                    });
                    if calculate_size && s.is_dir && !s.is_symlink {
                        let (total_size, file_count, dir_count, truncated) =
                            self.scan_local_dir_size(&p);
                        row["total_size"] = json!(total_size);
                        row["file_count"] = json!(file_count);
                        row["dir_count"] = json!(dir_count);
                        row["truncated"] = json!(truncated);
                    }
                    rows.push(row);
                }
                Err(e) => rows.push(json!({"name": n, "error": e.to_string()})),
            }
        }
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "properties": rows,
                "name": rows.first().and_then(|v| v.get("name")).cloned().unwrap_or(json!("")),
            }),
        }
    }

    pub(crate) fn scan_local_dir_size(&self, root: &str) -> (u64, u64, u64, bool) {
        const MAX_DEPTH: usize = 64;
        const MAX_ENTRIES: usize = 25_000;
        let mut total_size = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut scanned = 0usize;
        let mut truncated = false;
        if is_saf_path(root) {
            let mut stack: Vec<(String, usize)> = vec![(root.to_string(), 0)];
            while let Some((dir_uri, depth)) = stack.pop() {
                if depth > MAX_DEPTH {
                    truncated = true;
                    continue;
                }
                let Ok(children) = self.local_fs.list_dir(&dir_uri) else {
                    truncated = true;
                    continue;
                };
                for child in children {
                    if child.name == "." || child.name == ".." || child.is_symlink {
                        continue;
                    }
                    scanned += 1;
                    if scanned > MAX_ENTRIES {
                        truncated = true;
                        return (total_size, file_count, dir_count, truncated);
                    }
                    if child.is_dir {
                        dir_count = dir_count.saturating_add(1);
                        let sub = format!(
                            "{}/document/{}",
                            dir_uri.trim_end_matches('/'),
                            sshboss_platform::encode_saf_segment(&child.name)
                        );
                        stack.push((sub, depth + 1));
                    } else {
                        file_count = file_count.saturating_add(1);
                        total_size = total_size.saturating_add(child.size);
                    }
                }
            }
            return (total_size, file_count, dir_count, truncated);
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::from(root), 0)];
        while let Some((dir_path, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                truncated = true;
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir_path) else {
                truncated = true;
                continue;
            };
            for entry_res in rd {
                let Ok(entry) = entry_res else {
                    truncated = true;
                    continue;
                };
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                scanned += 1;
                if scanned > MAX_ENTRIES {
                    truncated = true;
                    return (total_size, file_count, dir_count, truncated);
                }
                if meta.is_dir() {
                    dir_count = dir_count.saturating_add(1);
                    stack.push((p, depth + 1));
                } else {
                    file_count = file_count.saturating_add(1);
                    total_size = total_size.saturating_add(meta.len());
                }
            }
        }
        (total_size, file_count, dir_count, truncated)
    }

    pub(crate) fn compute_local_file_checksum(
        &self,
        target: &str,
        alg: sshboss_crypto::digests::DigestAlgorithm,
    ) -> Result<String, String> {
        if is_saf_path(target) {
            let entry = self.local_fs.stat(target).map_err(|e| e.to_string())?;
            if entry.is_dir {
                return Err(CHECKSUM_OF_A_DIRECTORY_UNSUPPORTED.to_string());
            }
            if entry.is_symlink {
                return Err(CHECKSUM_OF_A_SYMBOLIC_LINK_UNSUPPORTED.to_string());
            }
            let bytes = self.local_fs.read_bytes(target).map_err(|e| e.to_string())?;
            let mut hasher = sshboss_crypto::digests::StreamingHasher::new(alg);
            hasher.update(&bytes);
            return Ok(hasher.finalize_hex());
        }
        let meta = std::fs::symlink_metadata(target).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            return Err(CHECKSUM_OF_A_DIRECTORY_UNSUPPORTED.to_string());
        }
        if meta.file_type().is_symlink() {
            return Err(CHECKSUM_OF_A_SYMBOLIC_LINK_UNSUPPORTED.to_string());
        }
        let mut file = std::fs::File::open(target).map_err(|e| e.to_string())?;
        let mut hasher = sshboss_crypto::digests::StreamingHasher::new(alg);
        let mut buf = [0u8; 65_536];
        loop {
            let n = std::io::Read::read(&mut file, &mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize_hex())
    }

    pub(crate) fn compute_local_checksums_in_dir(&self, base_dir: &str, body: &Value) -> ApiReply {
        let raw_alg = body
            .get("algorithm")
            .and_then(Value::as_str)
            .unwrap_or("sha-256");
        let Some(algorithm) = checksum_algorithm(raw_alg) else {
            return api_error(
                400,
                UNSUPPORTED_CHECKSUM_ALGORITHM,
            );
        };
        let Some(alg) = sshboss_crypto::digests::DigestAlgorithm::parse(&algorithm) else {
            return api_error(
                400,
                UNSUPPORTED_CHECKSUM_ALGORITHM,
            );
        };
        let names = remote_names(body);
        if names.is_empty() {
            return api_error(400, "Select at least one file");
        }
        if names.len() > 1000 {
            return api_error(400, "Too many files selected");
        }
        let mut results = Vec::new();
        for name in names {
            let leaf = match ops::validate_leaf_name(&name) {
                Ok(leaf) => leaf,
                Err(error) => return api_error(400, error),
            };
            let target = match resolve_contained(base_dir, &leaf) {
                Ok(path) => path,
                Err(error) => return api_error(400, error),
            };
            let item = match self.compute_local_file_checksum(&target, alg) {
                Ok(hex) => json!({"name": leaf, "checksum": hex}),
                Err(err) => json!({"name": leaf, "error": err}),
            };
            results.push(item);
        }
        let manifest = commander_logic::format_checksum_manifest(&results);
        let all_names: Vec<String> = results
            .iter()
            .filter_map(|r| r.get("name").and_then(Value::as_str).map(str::to_string))
            .collect();
        let default_filename = commander_logic::default_checksum_filename(&algorithm, &all_names);
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "algorithm": algorithm,
                "results": results,
                "manifest": manifest,
                "default_filename": default_filename,
            }),
        }
    }

    pub(crate) fn handle_checksum_manifest(&self, body: Value) -> ApiReply {
        ApiReply {
            status: 200,
            payload: commander_logic::build_checksum_manifest_reply(&body),
        }
    }

    pub(crate) fn handle_checksum_verify(&self, body: Value) -> ApiReply {
        let raw_input = body
            .get("expected")
            .and_then(Value::as_str)
            .unwrap_or("");
        let results = body
            .get("results")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        ApiReply {
            status: 200,
            payload: commander_logic::verify_checksum_results(raw_input, results),
        }
    }

    pub(crate) fn handle_compare_directories(&self, body: Value) -> ApiReply {
        let criteria = body
            .get("criteria")
            .and_then(Value::as_str)
            .unwrap_or("time_or_size");
        let include_dirs = body
            .get("include_dirs")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let local = body
            .get("local_entries")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let remote = body
            .get("remote_entries")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        ApiReply {
            status: 200,
            payload: commander_logic::compare_directory_entries(local, remote, criteria, include_dirs),
        }
    }

    pub(crate) fn handle_prepare_key_install(&self, body: Value) -> ApiReply {
        let reference = body
            .get("reference")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if reference.is_empty() {
            return api_error(400, "A vault key reference is required.");
        }
        let tab_session = body.get("session").cloned().unwrap_or_else(|| {
            tabs::parse_tab_id_value(body.get("tab"))
                .and_then(|id| {
                    self.state
                        .lock()
                        .expect("state mutex")
                        .tabs
                        .get(&id)
                        .map(|t| t.describe().get("session").cloned().unwrap_or_else(|| json!({})))
                })
                .unwrap_or_else(|| json!({}))
        });
        let session = commander_logic::build_adhoc_key_session(&tab_session, reference);
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "session": session,
            }),
        }
    }

    pub(crate) fn handle_local_checksum(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let base = body
            .get("local_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tab_id));
        let checked_base = match check_local_pane_directory(&base, "local_dir") {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        self.compute_local_checksums_in_dir(&checked_base, &body)
    }

    pub(crate) fn run_local_or_saf_search(&self, raw_root: &str, body: &Value) -> ApiReply {
        let checked_root = match check_local_pane_directory(raw_root, "search directory") {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        let mask_spec = body.get("pattern").and_then(Value::as_str).unwrap_or("*");
        let extra_bounds = match Self::parse_search_filter_bounds(body) {
            Ok(bounds) => bounds,
            Err(e) => return api_error(400, e),
        };
        let mask = match FileMask::parse(mask_spec) {
            Ok(m) => m.with_extra_criteria(&extra_bounds),
            Err(e) => return api_error(400, e),
        };
        let contents = body.get("search_contents").and_then(Value::as_bool).unwrap_or(false);
        let query = body.get("content_query").and_then(Value::as_str).unwrap_or("").to_string();
        if contents && query.is_empty() {
            return api_error(400, "Enter text to search for.");
        }
        let case_sensitive = body.get("case_sensitive").and_then(Value::as_bool).unwrap_or(false);
        let encoding = body
            .get("encoding")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let search_res = if is_saf_path(&checked_root) {
            ops::search_saf_bounded_with_encoding(
                self.local_fs.as_ref(),
                &checked_root,
                &mask,
                if contents { Some(query.as_str()) } else { None },
                case_sensitive,
                encoding,
                500,
            )
        } else {
            ops::search_local_bounded_with_encoding(
                Path::new(&checked_root),
                &mask,
                if contents { Some(query.as_str()) } else { None },
                case_sensitive,
                encoding,
                500,
            )
        };
        match search_res {
            Ok(stats) => ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "matches": stats.matches,
                    "truncated": stats.truncated,
                    "scanned": stats.scanned,
                    "skipped": stats.skipped,
                    "bytes_scanned": stats.bytes_scanned,
                }),
            },
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) fn handle_local_search(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let raw_root = body
            .get("path")
            .or_else(|| body.get("local_dir"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tab_id));
        self.run_local_or_saf_search(&raw_root, &body)
    }
    pub(crate) fn handle_local_save(&self, body: Value) -> ApiReply {
        let path = body.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let base = tab_id.and_then(|id| self.state.lock().expect("m").tabs.get(&id).map(|t| t.local_dir.clone()));
        let resolved = if let Some(b) = base {
            match resolve_editor_local_path(&b, &path) {
                Ok(p) => p,
                Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
            }
        } else if is_saf_path(&path) {
            match sshboss_platform::parse_saf_document_uri(&path) {
                Ok(parsed) if !parsed.documents.is_empty() => path.clone(),
                _ => return ApiReply{ status: 400, payload: json!({"success": false, "error": "Invalid SAF document URI."})},
            }
        } else if Path::new(&path).is_absolute() {
            if path.chars().any(char::is_control)
                || Path::new(&path)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return ApiReply{ status: 400, payload: json!({"success": false, "error": "Invalid file path."})};
            }
            path.clone()
        } else {
            match resolve_contained(&self.active_local_dir(None), &path) {
                Ok(p) => p,
                Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
            }
        };
        let content = body.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let encoding_opt = body.get("encoding").and_then(Value::as_str);
        let eol_opt = body.get("eol").and_then(Value::as_str);
        let include_bom = body.get("bom").and_then(Value::as_bool);
        let mtime_ns = body
            .get("base_mtime_ns")
            .and_then(|v| {
                v.as_i64()
                    .map(|n| n as i128)
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i128>().ok()))
            })
            .or_else(|| {
                body.get("base_mtime")
                    .and_then(|v| {
                        v.as_i64()
                            .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                    })
                    .map(|v| (v as i128) * 1_000_000_000)
            });
        let create_only = body.get("create_only").and_then(Value::as_bool).unwrap_or(false);
        // A granted document writes through the bridge; a plain path keeps
        // the direct writer and its permission-bit recovery.
        if is_saf_path(&resolved) {
            if create_only && self.local_fs.stat(&resolved).is_ok() {
                return ApiReply {
                    status: 409,
                    payload: json!({"success": false, "exists": true, "error": "A file with that name already exists."}),
                };
            }
            return match ops::write_local_text_file_via_fs_encoded(self.local_fs.as_ref(), &resolved, &content, mtime_ns, encoding_opt, eol_opt, include_bom) {
                Ok(info) => ApiReply{ status: 200, payload: json!({"success": true, "info": info})},
                Err(error) => ApiReply{ status: 400, payload: json!({"success": false, "error": error})},
            };
        }
        if create_only && std::fs::symlink_metadata(&resolved).is_ok() {
            return ApiReply {
                status: 409,
                payload: json!({"success": false, "exists": true, "error": "A file with that name already exists."}),
            };
        }
        match ops::write_local_text_file_encoded(Path::new(&resolved), &content, mtime_ns, encoding_opt, eol_opt, include_bom) {
            Ok(info) => ApiReply{ status: 200, payload: json!({"success": true, "info": info})},
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        }
    }

    pub(crate) fn handle_logs(&self) -> ApiReply {
        let g = self.state.lock().expect("m");
        ApiReply{ status: 200, payload: json!({"logs": g.logs})}
    }

    pub(crate) fn preset_to_json(p: &sshboss_engine::presets::TransferPreset) -> Value {
        let transfer = p.transfer_mode.map(|m| match m {
            sshboss_types::TransferMode::Binary => "binary",
            sshboss_types::TransferMode::Ascii => "ascii",
            sshboss_types::TransferMode::Automatic => "automatic",
        });
        let preserve_time = p.preserve_time.map(|pt| {
            if pt && p.preserve_time_dirs == Some(true) {
                "all"
            } else if pt {
                "on"
            } else {
                "off"
            }
        });
        let resume_support = p.resume_support.map(|rs| match rs {
            sshboss_engine::presets::ResumeSupportMode::On => "on".to_string(),
            sshboss_engine::presets::ResumeSupportMode::Off => "off".to_string(),
            sshboss_engine::presets::ResumeSupportMode::Smart(b) => (b / 1024).to_string(),
        });
        let permissions = p.permissions.map(|perm| match perm {
            sshboss_engine::presets::PresetPermissions::Off => "off".to_string(),
            sshboss_engine::presets::PresetPermissions::FromFile => "fromfile".to_string(),
            sshboss_engine::presets::PresetPermissions::Mode(m) => format!("{m:o}"),
        });
        let eol = p.eol.map(|e| e.name().to_string());
        json!({
            "name": p.name,
            "description": p.describe(),
            "transfer": transfer,
            "preserve_time": preserve_time,
            "newer_only": p.newer_only,
            "speed": p.speed_kbytes_per_sec,
            "resumesupport": resume_support,
            "permissions": permissions,
            "eol": eol,
            "filemask": (!p.mask.is_empty()).then(|| p.mask.clone()),
            "host": p.host,
            "username": p.username,
            "remote_dir": p.remote_directory,
            "local_dir": p.local_directory,
            "mask": p.mask,
        })
    }

    pub(crate) fn handle_presets_get(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let cfg = self.config_root();
        let store = match sshboss_engine::presets::TransferPresetStore::load_with_vault(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, error),
        };
        let presets: Vec<Value> = store.presets().iter().map(Self::preset_to_json).collect();
        let mut matched: Option<String> = None;
        if let Some(tid) = query.get("tab").and_then(|s| parse_tab_id_str(Some(s))) {
            let tab_opt = self.state.lock().expect("m").tabs.get(&tid).cloned();
            if let Some(tab) = tab_opt {
                let site_preset = tab.spec.as_ref().map(|s| s.preset_name.trim()).unwrap_or("");
                if site_preset.eq_ignore_ascii_case("off") || site_preset.eq_ignore_ascii_case("none") {
                    matched = None;
                } else if !site_preset.is_empty() {
                    matched = store.find(site_preset).map(|p| p.name.clone());
                } else {
                    let filename = query.get("filename").map(String::as_str).unwrap_or("");
                    let host = tab.spec.as_ref().map(|s| s.session.host.as_str()).unwrap_or("");
                    let user = tab.spec.as_ref().map(|s| s.session.username.as_str()).unwrap_or("");
                    matched = store.match_transfer(host, user, &tab.remote_dir, &tab.local_dir, filename)
                        .map(|p| p.name.clone());
                }
            }
        }
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "presets": presets,
                "matched": matched,
                "file": sshboss_engine::presets::TransferPresetStore::default_path(&cfg).to_string_lossy(),
            }),
        }
    }

    pub(crate) fn handle_presets_save(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let name = body.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if name.is_empty() {
            return api_error(400, "A preset name is required.");
        }
        let mut preset = sshboss_engine::presets::TransferPreset {
            name,
            ..Default::default()
        };
        let mask_val = body
            .get("mask")
            .filter(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
            .or_else(|| body.get("filemask"));
        let str_pairs = [
            ("transfer", body.get("transfer")),
            ("preservetime", body.get("preserve_time").or_else(|| body.get("preservetime"))),
            ("resumesupport", body.get("resumesupport")),
            ("permissions", body.get("permissions")),
            ("eol", body.get("eol")),
            ("host", body.get("host")),
            ("username", body.get("username")),
            ("remotedir", body.get("remote_dir").or_else(|| body.get("remotedir"))),
            ("localdir", body.get("local_dir").or_else(|| body.get("localdir"))),
            ("mask", mask_val),
        ];
        for (key, val_opt) in str_pairs {
            if let Some(s) = val_opt.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                if let Err(err) = preset.parse_setting(key, s) {
                    return api_error(400, err);
                }
            }
        }
        if let Some(no) = body.get("newer_only").and_then(Value::as_bool) {
            preset.newer_only = Some(no);
        }
        if let Some(sp_val) = body.get("speed") {
            match sp_val {
                Value::Null => {}
                Value::Number(n) => {
                    if let Some(sp) = n.as_u64() {
                        if sp > 0 {
                            if let Err(err) = preset.parse_setting("speed", &sp.to_string()) {
                                return api_error(400, err);
                            }
                        }
                    } else {
                        return api_error(400, "Invalid speed value.");
                    }
                }
                Value::String(s) if !s.trim().is_empty() => {
                    if let Err(err) = preset.parse_setting("speed", s.trim()) {
                        return api_error(400, err);
                    }
                }
                _ => {}
            }
        }
        let cfg = self.config_root();
        let mut store = match sshboss_engine::presets::TransferPresetStore::load_with_vault(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, error),
        };
        if let Err(error) = store.add_or_update(preset.clone()) {
            return api_error(400, error);
        }
        if let Err(error) = store.save_with_vault(&cfg, self.secret_vault.as_ref()) {
            return api_error(500, error);
        }
        ApiReply {
            status: 200,
            payload: json!({"success": true, "preset": Self::preset_to_json(&preset)}),
        }
    }

    pub(crate) fn handle_presets_delete(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let name = body.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if name.is_empty() {
            return api_error(400, "A preset name is required.");
        }
        let cfg = self.config_root();
        let mut store = match sshboss_engine::presets::TransferPresetStore::load_with_vault(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, error),
        };
        if let Err(error) = store.remove(name) {
            return api_error(404, error);
        }
        if let Err(error) = store.save_with_vault(&cfg, self.secret_vault.as_ref()) {
            return api_error(500, error);
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    pub(crate) fn handle_xml_logs_get(&self) -> ApiReply {
        let (cfg, prefs) = {
            let g = self.state.lock().expect("m");
            (g.config_root.clone(), g.preferences.clone())
        };
        let default_path = cfg.join("session-actions.xml");
        let target = if prefs.xml_log_enabled {
            match Self::resolve_xml_log_path(&cfg, &prefs) {
                Ok(Some(p)) => p,
                Ok(None) => default_path,
                Err(err) => return api_error(400, err),
            }
        } else if !prefs.xml_log_path.trim().is_empty() {
            let mut probe = prefs.clone();
            probe.xml_log_enabled = true;
            Self::resolve_xml_log_path(&cfg, &probe).ok().flatten().unwrap_or(default_path)
        } else {
            default_path
        };
        let _guard = self.xml_log_lock.lock().expect("xml log lock");
        use std::io::{Read, Seek, SeekFrom};
        match std::fs::File::open(&target) {
            Ok(mut file) => {
                let result = (|| -> std::io::Result<(u64, Vec<u8>)> {
                    let size = file.metadata()?.len();
                    let max = 512 * 1024u64;
                    file.seek(SeekFrom::Start(size.saturating_sub(max)))?;
                    let mut bytes = Vec::new();
                    file.take(max).read_to_end(&mut bytes)?;
                    Ok((size, bytes))
                })();
                match result {
                    Ok((size, bytes)) => ApiReply { status: 200, payload: json!({
                        "success": true, "enabled": prefs.xml_log_enabled,
                        "path": target.to_string_lossy(), "exists": true,
                        "size": size, "truncated": size > 512 * 1024,
                        "content": String::from_utf8_lossy(&bytes),
                    }) },
                    Err(e) => api_error(500, format!("Cannot read XML log '{}': {e}", target.display())),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "enabled": prefs.xml_log_enabled,
                    "path": target.to_string_lossy(),
                    "exists": false,
                    "size": 0,
                    "truncated": false,
                    "content": "",
                }),
            },
            Err(e) => api_error(500, format!("Cannot read XML log '{}': {e}", target.display())),
        }
    }

    pub(crate) fn handle_xml_logs_clear(&self) -> ApiReply {
        let (cfg, prefs) = {
            let g = self.state.lock().expect("m");
            (g.config_root.clone(), g.preferences.clone())
        };
        let mut probe = prefs.clone();
        probe.xml_log_enabled = true;
        let target = match Self::resolve_xml_log_path(&cfg, &probe) {
            Ok(Some(p)) => p,
            _ => cfg.join("session-actions.xml"),
        };
        let _guard = self.xml_log_lock.lock().expect("xml log lock");
        match std::fs::remove_file(&target) {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ApiReply { status: 200, payload: json!({"success": true}) }
            }
            Err(e) => api_error(500, format!("Cannot clear XML log '{}': {e}", target.display())),
        }
    }

    pub(crate) fn handle_android_share_status(&self) -> ApiReply {
        let st = self.share_export_status.lock().expect("share status").clone();
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "active": st.active,
                "cancelled": st.cancelled,
                "files_done": st.files_done,
                "files_total": st.files_total,
                "bytes_done": st.bytes_done,
                "bytes_total": st.bytes_total,
                "current_file": st.current_file,
                "error": st.error,
            }),
        }
    }

    pub(crate) fn handle_android_share_cancel(&self) -> ApiReply {
        self.share_export_cancel
            .store(true, std::sync::atomic::Ordering::Release);
        if let Ok(mut st) = self.share_export_status.lock() {
            st.cancelled = true;
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    pub(crate) fn spawn_safe_gui_external_editor(file_path: &Path) -> Result<String, String> {
        gui_os::spawn_safe_external_editor(file_path)
    }

    pub(crate) async fn open_external_editor_async(&self, body: Value) -> ApiReply {
        if !self.desktop_spawn_allowed || !gui_os::supports_external_desktop_editor() {
            return api_error(
                501,
                "External desktop editors are only available in the native desktop window.",
            );
        }
        let side = body.get("side").and_then(Value::as_str).unwrap_or("remote");
        let raw_path = body.get("path").and_then(Value::as_str).unwrap_or("");
        if raw_path.is_empty() {
            return api_error(400, "No file path specified.");
        }
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let tab_opt = tab_id.and_then(|id| self.state.lock().expect("m").tabs.get(&id).cloned());
        if side == "local" || tab_opt.as_ref().is_some_and(|t| t.is_local && side == "remote") {
            let base = if side == "local" {
                self.active_local_dir(tab_id)
            } else {
                tab_opt
                    .as_ref()
                    .map(|t| t.other_local_dir.clone())
                    .unwrap_or_default()
            };
            let resolved = match resolve_editor_local_path(&base, raw_path) {
                Ok(p) => p,
                Err(e) => return api_error(400, e),
            };
            if is_saf_path(&resolved) {
                return api_error(400, "External desktop editors cannot open Android SAF URIs directly.");
            }
            match gui_os::stat_extended(Path::new(&resolved)) {
                Ok(i) if !i.is_dir && !i.is_symlink => {},
                Ok(_) => return api_error(400, "Only regular files can be opened in an external editor."),
                Err(e) => return api_error(400, e.to_string()),
            }
            let editor_label = match Self::spawn_safe_gui_external_editor(Path::new(&resolved)) {
                Ok(lbl) => lbl,
                Err(e) => return api_error(400, e),
            };
            let edit_id = external_edit_id();
            self.state.lock().expect("m").external_edits.insert(
                edit_id.clone(),
                ExternalEditSession {
                    id: edit_id.clone(),
                    tab_id,
                    is_remote: false,
                    target_path: resolved.clone(),
                    staged_path: PathBuf::from(&resolved),
                    staged_dir: None,
                    last_content_hash: None,
                    base_remote_mtime: None,
                    base_remote_etag: None,
                    editor_label: editor_label.clone(),
                    upload_count: 0,
                    last_error: None,
                    closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    operation_lock: Arc::new(tokio::sync::Mutex::new(())),
                },
            );
            return ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "id": edit_id,
                    "editor": editor_label,
                    "path": resolved,
                    "is_remote": false,
                }),
            };
        }

        let Some(tab) = tab_opt.filter(|t| t.connected && !t.is_local) else {
            return api_error(400, "Not connected");
        };
        let Some(session) = tab.remote.clone() else {
            return api_error(400, "Not connected");
        };
        let remote_path = match validate_remote_absolute_path(raw_path) {
            Ok(p) => p,
            Err(e) => return api_error(400, e),
        };
        let entry = match session.stat(&remote_path).await {
            Ok(Some(e)) if !e.is_dir && !e.is_symlink => e,
            Ok(Some(_)) => return api_error(400, "Only regular files can be opened in an external editor."),
            Ok(None) => return api_error(400, "The file does not exist."),
            Err(e) => return api_error(400, e.to_string()),
        };
        if entry.size > 16 * 1024 * 1024 {
            return api_error(400, "File exceeds the 16 MiB external editor staging limit.");
        }
        let remote_etag = match editor_etag(session.as_ref(), &remote_path).await {
            Ok(tag) => tag,
            Err(error) => return api_error(409, error),
        };
        let bytes = match ops::download_bounded_if_match(session.as_ref(), &remote_path, &remote_etag, 16 * 1024 * 1024).await {
            Ok(b) => b,
            Err(e) => return api_error(400, e.to_string()),
        };
        let cfg = self.config_root();
        let stage_base = cfg.join("external-edit");
        let _ = sshboss_platform::create_private_dir(&stage_base);
        let edit_id = external_edit_id();
        let stage_dir = stage_base.join(&edit_id);
        if let Err(e) = sshboss_platform::create_private_dir(&stage_dir) {
            return api_error(500, format!("Cannot create external editor staging directory: {e}"));
        }
        let leaf: String = remote_path
            .rsplit('/')
            .next()
            .unwrap_or("file.txt")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect();
        let safe_leaf = if leaf.is_empty() || leaf == "." || leaf == ".." {
            "file.txt".to_string()
        } else {
            leaf
        };
        let staged_path = stage_dir.join(&safe_leaf);
        if let Err(e) = sshboss_platform::write_private_file_atomic(&staged_path, &bytes) {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return api_error(500, format!("Cannot write staged file: {e}"));
        }
        let editor_label = match Self::spawn_safe_gui_external_editor(&staged_path) {
            Ok(lbl) => lbl,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return api_error(400, e);
            }
        };
        let closed_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.state.lock().expect("m").external_edits.insert(
            edit_id.clone(),
            ExternalEditSession {
                id: edit_id.clone(),
                tab_id: Some(tab.id),
                is_remote: true,
                target_path: remote_path.clone(),
                staged_path: staged_path.clone(),
                staged_dir: Some(stage_dir),
                last_content_hash: Some(sshboss_crypto::digests::sha256_hex(&bytes)),
                base_remote_mtime: Some(entry.mtime),
                base_remote_etag: Some(remote_etag),
                editor_label: editor_label.clone(),
                upload_count: 0,
                last_error: None,
                closed: Arc::clone(&closed_flag),
                operation_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let svc = self.clone();
            let eid = edit_id.clone();
            handle.spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    if closed_flag.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let _activity = match svc.begin_config_activity() {
                        Ok(guard) => guard,
                        Err(_) => continue,
                    };
                    if let Err(error) = svc.sync_external_editor_by_id(&eid, false).await {
                        if let Ok(mut state) = svc.state.lock() {
                            if let Some(edit) = state.external_edits.get_mut(&eid) { edit.last_error = Some(error); }
                        }
                    }
                }
            });
        }
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "id": edit_id,
                "editor": editor_label,
                "path": remote_path,
                "staged_path": staged_path.to_string_lossy(),
                "is_remote": true,
            }),
        }
    }

    pub(crate) async fn sync_external_editor_by_id(&self, edit_id: &str, force: bool) -> Result<bool, String> {
        let lock = self.state.lock().expect("m").external_edits.get(edit_id)
            .map(|edit| Arc::clone(&edit.operation_lock))
            .ok_or_else(|| "External editor session is no longer active.".to_string())?;
        let _guard = lock.lock().await;
        self.sync_external_editor_locked(edit_id, force).await
    }

    // Caller holds the session's operation lock; re-read state after acquiring it.
    async fn sync_external_editor_locked(&self, edit_id: &str, force: bool) -> Result<bool, String> {
        let entry_opt = self.state.lock().expect("m").external_edits.get(edit_id).cloned();
        let Some(edit) = entry_opt else {
            return Err("External editor session is no longer active.".to_string());
        };
        if !edit.is_remote {
            return Ok(false);
        }
        let bytes = read_external_stage(&edit.staged_path)?;
        let content_hash = sshboss_crypto::digests::sha256_hex(&bytes);
        if !force && edit.last_content_hash.as_deref() == Some(content_hash.as_str()) {
            return Ok(false);
        }
        let Some(tid) = edit.tab_id else {
            return Err("Remote tab is gone.".to_string());
        };
        let (session, tab_name) = {
            let st = self.state.lock().expect("m");
            let Some(t) = st.tabs.get(&tid).filter(|t| t.connected && !t.is_local) else {
                return Err("Remote session is disconnected.".to_string());
            };
            let Some(s) = t.remote.clone() else {
                return Err("Remote session is disconnected.".to_string());
            };
            (s, t.name.clone())
        };
        let base_etag = edit.base_remote_etag.as_deref().filter(|tag| editor_strong_etag(tag))
            .ok_or_else(|| "External editor has no verified remote version. Preserve the staged file and reopen the editor before uploading.".to_string())?;
        let existing_remote = session
            .stat(&edit.target_path)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(ref rem) = existing_remote {
            if rem.is_dir {
                return Err("Cannot overwrite a remote directory from the external editor.".to_string());
            }
            if rem.is_symlink {
                return Err("Refusing to overwrite a remote symbolic link from the external editor.".to_string());
            }
            if let Some(expected_mtime) = edit.base_remote_mtime.filter(|m| *m > 0) {
                if rem.mtime != expected_mtime {
                    let msg = format!(
                        "Remote file '{}' changed on server while open in external editor.",
                        edit.target_path
                    );
                    if let Ok(mut st) = self.state.lock() {
                        if let Some(cur) = st.external_edits.get_mut(edit_id) {
                            cur.last_error = Some(msg.clone());
                        }
                    }
                    return Err(msg);
                }
            }
        }
        let preserved_mode = existing_remote
            .as_ref()
            .map(|rem| sshboss_engine::filemask::mode_from_permissions_str(&rem.permissions))
            .filter(|&mode| mode != 0);
        let mut source = std::io::Cursor::new(bytes.as_slice());
        let written = session.upload_if_match(&edit.target_path, base_etag,
            sshboss_proto::TransferRequest { permissions: preserved_mode, ..Default::default() },
            &mut source, Some(bytes.len() as u64), None).await
            .map_err(|e| format!("External editor save failed or could not be confirmed; keep the staged file and inspect the remote destination: {e}"))?;
        if written != bytes.len() as u64 {
            return Err("External editor upload was incomplete; keep the staged file and inspect the remote destination.".into());
        }
        // A fresh HEAD alone could belong to a competing writer. Re-read that
        // version conditionally and compare bytes before adopting its tag.
        let verified = async {
            let tag = editor_etag(session.as_ref(), &edit.target_path).await?;
            let observed = ops::download_bounded_if_match(session.as_ref(), &edit.target_path, &tag, 16 * 1024 * 1024).await?;
            if observed != bytes { return Err("Remote content changed after the upload.".to_string()); }
            Ok::<_, String>(tag)
        }.await;
        let new_etag = match verified {
            Ok(tag) => tag,
            Err(error) => {
                if let Ok(mut st) = self.state.lock() {
                    if let Some(cur) = st.external_edits.get_mut(edit_id) { cur.base_remote_etag = None; }
                }
                return Err(format!("Upload completed, but its remote version could not be verified. Keep the staged file and inspect the destination before retrying: {error}"));
            }
        };
        let new_remote_mtime = session
            .stat(&edit.target_path)
            .await
            .ok()
            .flatten()
            .map(|e| e.mtime);
        self.record_gui_xml_action(&tab_name, |logger| {
            logger.record_transfer(
                true,
                &edit.staged_path.to_string_lossy(),
                &edit.target_path,
                Some(bytes.len() as u64),
                Ok(()),
            );
        });
        if let Ok(mut st) = self.state.lock() {
            if let Some(cur) = st.external_edits.get_mut(edit_id) {
                cur.last_content_hash = Some(content_hash);
                cur.base_remote_mtime = new_remote_mtime;
                cur.base_remote_etag = Some(new_etag);
                cur.upload_count += 1;
                cur.last_error = None;
            }
        }
        self.add_log(
            &format!("Uploaded external editor changes to '{}'.", edit.target_path),
            "success",
        );
        // Inert like every other send on this channel: nothing subscribes, and the
        // upload is already reported in the application log above, which the page
        // reads. See `event_sender`.
        let _ = self.event_sender().send(json!({
            "event": "external_edit_uploaded",
            "id": edit_id,
            "path": edit.target_path,
        }));
        Ok(true)
    }

    pub(crate) async fn sync_external_editor_async(&self, body: Value) -> ApiReply {
        let edit_id = body.get("id").and_then(Value::as_str).unwrap_or("");
        if edit_id.is_empty() {
            return api_error(400, "Missing external edit id.");
        }
        match self.sync_external_editor_by_id(edit_id, true).await {
            Ok(uploaded) => ApiReply {
                status: 200,
                payload: json!({"success": true, "uploaded": uploaded}),
            },
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) fn handle_external_editor_list(&self) -> ApiReply {
        let g = self.state.lock().expect("m");
        let items: Vec<Value> = g
            .external_edits
            .values()
            .map(|e| {
                json!({
                    "id": e.id,
                    "tab": e.tab_id,
                    "is_remote": e.is_remote,
                    "path": e.target_path,
                    "editor": e.editor_label,
                    "upload_count": e.upload_count,
                    "last_error": e.last_error,
                })
            })
            .collect();
        ApiReply {
            status: 200,
            payload: json!({"success": true, "sessions": items}),
        }
    }

    pub(crate) async fn close_external_editor_async(&self, body: Value) -> ApiReply {
        let edit_id = body.get("id").and_then(Value::as_str).unwrap_or("");
        let force = body.get("force").and_then(Value::as_bool).unwrap_or(false);
        let entry = self.state.lock().expect("m").external_edits.get(edit_id).cloned();
        let Some(entry) = entry else {
            return self.handle_external_editor_close(body);
        };
        // Closing, including force-close, must wait for any active upload.
        let _guard = entry.operation_lock.lock().await;
        if entry.is_remote && !force {
            if let Err(err) = self.sync_external_editor_locked(edit_id, false).await {
                return api_error(400, err);
            }
            let current = self.state.lock().expect("m").external_edits.get(edit_id).cloned();
            if let Some(edit) = current {
                let bytes = match read_external_stage(&edit.staged_path) {
                    Ok(bytes) => bytes,
                    Err(error) => return api_error(400, format!("Cannot verify staged edits before closing: {error}")),
                };
                if edit.last_content_hash.as_deref() != Some(sshboss_crypto::digests::sha256_hex(&bytes).as_str()) {
                    return api_error(409, "The staged file changed during synchronization; it was kept. Sync again before closing.");
                }
            }
        }
        self.remove_external_editor(body)
    }

    pub(crate) fn handle_external_editor_close(&self, body: Value) -> ApiReply {
        let edit_id = body.get("id").and_then(Value::as_str).unwrap_or("");
        let entry = self.state.lock().expect("m").external_edits.get(edit_id).cloned();
        if let Some(entry) = entry {
            let Ok(_guard) = entry.operation_lock.try_lock() else {
                return api_error(409, "External editor synchronization is in progress; close it again when the upload finishes.");
            };
            return self.remove_external_editor(body);
        }
        self.remove_external_editor(body)
    }

    // Caller has serialized against any upload for this session.
    fn remove_external_editor(&self, body: Value) -> ApiReply {
        let edit_id = body.get("id").and_then(Value::as_str).unwrap_or("");
        let removed = self.state.lock().expect("m").external_edits.remove(edit_id);
        if let Some(entry) = removed {
            entry
                .closed
                .store(true, std::sync::atomic::Ordering::Release);
            if let Some(dir) = entry.staged_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }
    pub(crate) fn cleanup_locations(&self, cfg: &Path) -> Result<Vec<Value>, String> {
        let mut locations = ops::list_cleanup_locations(cfg);
        if self.secret_vault.supports_session_material_transactions() {
            let entries = self.secret_vault.container_cleanup_catalog(cfg).map_err(|e| e.to_string())?
                .ok_or("Container cleanup is unavailable")?;
            // Deleting the underlying encryption key is not a category of
            // this container: it would render every remaining record unreadable.
            locations.retain(|entry| entry["id"].as_str() != Some("passwords"));
            for location in &mut locations {
                if let Some(entry) = entries.iter().find(|entry| location["id"].as_str() == Some(entry.id.as_str())) {
                    location["exists"] = json!(entry.exists);
                    location["bytes"] = json!(entry.bytes);
                    location["path"] = json!("Encrypted application container");
                    let label = match entry.id.as_str() {
                        "sessions" => "Saved site profiles (managed keys are retained)",
                        "hostkeys" => "Cached SSH server host keys",
                        "workspaces" => "Named Commander workspaces",
                        "bookmarks" => "Directory bookmarks",
                        "commands" => "Custom Explorer commands",
                        "preferences" => "Commander preferences",
                        "presets" => "Transfer settings presets",
                        "sync_state" => "Two-way synchronization baselines",
                        "monitor" => "Server monitor settings",
                        "auto_reconnect" => "Auto-reconnect session state",
                        _ => return Err("Unexpected container cleanup category".into()),
                    };
                    location["label"] = json!(label);
                }
            }
        }
        Ok(locations)
    }

    pub(crate) fn handle_cleanup_get(&self) -> ApiReply {
        let cfg = self.config_root();
        match self.cleanup_locations(&cfg) {
            Ok(locs) => ApiReply{ status: 200, payload: json!({"success": true, "locations": locs, "any": locs.iter().any(|v| v.get("exists").and_then(|e| e.as_bool()).unwrap_or(false))})},
            Err(error) => api_error(500, error),
        }
    }
    pub(crate) fn handle_cleanup_post(&self, body: Value) -> ApiReply {
        if body.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
            return ApiReply{ status: 400, payload: json!({"success": false, "error": "Removing stored data has to be confirmed."})};
        }
        let Some(raw_ids) = body.get("ids").and_then(Value::as_array) else { return api_error(400, "Select at least one item to remove."); };
        let Some(ids) = raw_ids.iter().map(|value| value.as_str().map(str::to_string)).collect::<Option<Vec<_>>>() else { return api_error(400, "Invalid cleanup selection."); };
        if ids.is_empty() { return api_error(400, "Select at least one item to remove."); }
        let cfg = self.config_root();
        if self.secret_vault.supports_session_material_transactions() {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            let locations = match self.cleanup_locations(&cfg) { Ok(value) => value, Err(error) => return api_error(500, error) };
            if ids.iter().any(|id| !locations.iter().any(|item| item["id"].as_str() == Some(id))) {
                return api_error(400, "Unknown or unsupported cleanup target; no items were removed.");
            }
            let protected = ids.iter().any(|id| is_container_cleanup_target(id));
            if protected && ids.iter().any(|id| !is_container_cleanup_target(id)) {
                return api_error(400, "Clean encrypted settings and temporary files in separate requests; no items were removed.");
            }
            if protected {
                if let Err(error) = self.ensure_full_restore_quiescent() { return api_error(409, error); }
                let removed = match self.secret_vault.container_cleanup(&cfg, &ids) {
                    Ok(Some(value)) => value,
                    Ok(None) => return api_error(500, "Container cleanup is unavailable."),
                    Err(error) => {
                        // Publication can have succeeded before a durability error.
                        // Do not retain cached settings that may now be stale.
                        let _ = self.secret_vault.lock();
                        self.queue.set_xml_log_path(None);
                        let mut state = self.state.lock().expect("state mutex");
                        state.preferences = UserPreferences::default();
                        state.auto_retry_at.clear();
                        state.auto_suspended.clear();
                        return api_error(500, format!("Container cleanup could not be confirmed: {error}. The vault was locked; unlock it and inspect the settings before retrying."));
                    },
                };
                if ids.iter().any(|id| id == "preferences") {
                    self.queue.set_xml_log_path(None);
                    self.state.lock().expect("state mutex").preferences = UserPreferences::default();
                }
                if ids.iter().any(|id| id == "auto_reconnect") {
                    let mut state = self.state.lock().expect("state mutex");
                    state.auto_retry_at.clear();
                    state.auto_suspended.clear();
                }
                let removed: Vec<Value> = removed.into_iter().map(|item| {
                    let label = locations.iter().find(|entry| entry["id"].as_str() == Some(item.id.as_str())).map(|entry| entry["label"].clone()).unwrap_or(Value::Null);
                    json!({"id": item.id, "label": label, "path": "Encrypted application container", "removed": item.exists, "error": ""})
                }).collect();
                let locations = match self.cleanup_locations(&cfg) { Ok(value) => value, Err(error) => return api_error(500, format!("Cleanup completed but its updated catalog could not be read: {error}")) };
                return ApiReply { status: 200, payload: json!({"success": true, "removed": removed, "locations": locations}) };
            }
        }
        if ids.iter().any(|id| id == "external_edit") {
            let drained: Vec<ExternalEditSession> = self.state.lock().expect("m").external_edits.drain().map(|(_, e)| e).collect();
            for entry in drained { entry.closed.store(true, std::sync::atomic::Ordering::Release); }
        }
        if ids.iter().any(|id| id == "auto_reconnect") {
            let mut g = self.state.lock().expect("m");
            g.auto_retry_at.clear();
            g.auto_suspended.clear();
        }
        match ops::execute_cleanup(&cfg, &ids) {
            Ok(removed) => match self.cleanup_locations(&cfg) {
                Ok(locs) => ApiReply{ status: 200, payload: json!({"success": true, "removed": removed, "locations": locs})},
                Err(error) => api_error(500, format!("Cleanup completed but its updated catalog could not be read: {error}")),
            },
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        }
    }
    pub(crate) fn handle_shell_pending(&self) -> ApiReply {
        let cfg = self.state.lock().expect("m").config_root.clone();
        let pending = ops::list_shell_manifests(&cfg);
        ApiReply{ status: 200, payload: json!({"success": true, "pending": pending})}
    }
    pub(crate) fn handle_shell_dismiss(&self, body: Value) -> ApiReply {
        let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cfg = self.state.lock().expect("m").config_root.clone();
        match ops::dismiss_shell_manifest(&cfg, &id) {
            Ok(_) => ApiReply{ status: 200, payload: json!({"success": true})},
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        }
    }
    /// Every path a drop carried, in the order the shell produced it.
    ///
    /// The apps reach the drop handlers differently: a browser posts one item's
    /// bytes or one staged folder, while a native window posts a list of paths
    /// the operating system handed it. Both are read here, and the list form is
    /// the authority when it is present, so a drop of twenty files is one
    /// request and one conflict answer in every app.
    pub(crate) fn drop_source_paths(body: &Value) -> Vec<String> {
        let mut paths = Vec::new();
        if let Some(list) = body.get("source_paths").and_then(Value::as_array) {
            paths.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
        } else if let Some(single) = body.get("source_path").and_then(Value::as_str) {
            paths.push(single.to_string());
        }
        paths
            .into_iter()
            // Spaces are valid filename bytes; trimming changes the source.
            .filter(|path| !path.trim().is_empty() && !path.chars().any(char::is_control))
            .collect()
    }

    /// Reads the bytes of the one file a drop named.
    ///
    /// A drop that named no path carries its content instead: base64 from the
    /// page, a bare value, or an array. One representation inside the service
    /// keeps the drop identical everywhere.
    pub(crate) fn drop_payload(&self, body: &Value) -> Result<Vec<u8>, String> {
        // Bound first: a borrow of a temporary would tie the path to the end of
        // the `if let`, which is exactly where it is needed longest.
        let paths = Self::drop_source_paths(body);
        if let Some(path) = paths.first() {
            // A native window's drop is a path, not bytes: the backend reads
            // the file itself, so the page never has to hold a whole file in
            // memory and the same endpoint serves both kinds of drop.
            return self.read_dropped_path(path);
        }
        if let Some(text) = body.get("data_base64").and_then(Value::as_str) {
            return BASE64_STD
                .decode(text)
                .map_err(|_| "The dropped file is not valid base64.".to_string());
        }
        if let Some(items) = body.as_array() {
            return Ok(json!(items).to_string().into_bytes());
        }
        if !body.is_object() {
            return Ok(body.to_string().into_bytes());
        }
        Err("The dropped file arrived without any content.".to_string())
    }

    /// Reads one file a drop named.
    pub(crate) fn read_dropped_path(&self, path: &str) -> Result<Vec<u8>, String> {
        if is_saf_path(path) {
            // A granted Android folder is not a pathname: its bytes come from
            // the document provider via `self.local_fs` (which carries the
            // active `SafBridge`), rather than `std::fs` guessing at `content://`.
            return self
                .local_fs
                .read_bytes(path)
                .map_err(|error| format!("The dropped file cannot be read: {error}"));
        }
        let meta = std::fs::symlink_metadata(path)
            .map_err(|error| format!("The dropped file cannot be read: {error}"))?;
        if meta.file_type().is_symlink() {
            return Err("A symbolic link cannot be dropped as a file.".to_string());
        }
        if !meta.is_file() {
            return Err("Only a regular file can be dropped as a file.".to_string());
        }
        if meta.len() > self.drop_staging_max_bytes {
            return Err(format!(
                "Dropped items exceed the staging limit ({} MiB).",
                self.drop_staging_max_bytes.div_ceil(1024 * 1024)
            ));
        }
        std::fs::read(path).map_err(|error| format!("The dropped file cannot be read: {error}"))
    }

    /// What one dropped path is, asked of the filesystem rather than trusted.
    pub(crate) fn dropped_path_kind(path: &str) -> Result<DroppedKind, String> {
        if is_saf_path(path) {
            return Ok(DroppedKind::SafUri);
        }
        let meta = std::fs::symlink_metadata(path)
            .map_err(|error| format!("The dropped item cannot be read: {error}"))?;
        if meta.file_type().is_symlink() {
            return Err("A symbolic link cannot be dropped.".to_string());
        }
        if meta.is_dir() {
            Ok(DroppedKind::Directory)
        } else if meta.is_file() {
            Ok(DroppedKind::File)
        } else {
            Err("Only a file or a folder can be dropped.".to_string())
        }
    }

    /// The parent directory of a dropped path and its leaf name.
    pub(crate) fn dropped_path_split(path: &str) -> Result<(String, String), String> {
        if is_saf_path(path) {
            let parsed = sshboss_platform::parse_saf_document_uri(path)
                .map_err(|error| error.to_string())?;
            if parsed.documents.is_empty() {
                return Err(
                    "The dropped SAF URI must name a document, not a tree root.".to_string(),
                );
            }
            let leaf = parsed.leaf_name();
            if leaf != leaf.trim() {
                return Err(DROPPED_NAMES_WITH_WHITESPACE_UNSUPPORTED.to_string());
            }
            return Ok((parsed.parent_uri(), leaf));
        }
        let path = Path::new(path);
        let leaf = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "The dropped item has no usable name.".to_string())?
            .to_string();
        // Transfer name validation currently normalizes surrounding whitespace.
        // Reject rather than silently copying/uploading under a different name.
        if leaf != leaf.trim() {
            return Err(DROPPED_NAMES_WITH_WHITESPACE_UNSUPPORTED.to_string());
        }
        let parent = path
            .parent()
            .map(|parent| parent.to_string_lossy().into_owned())
            .filter(|parent| !parent.is_empty())
            .ok_or_else(|| "The dropped item has no usable folder.".to_string())?;
        Ok((parent, leaf))
    }

    /// The panel directory a drop lands in, with no leaf name required.
    ///
    /// `drop_target` names one file; a drop of paths has no single leaf, and a
    /// folder-only drop has none either, so the directory is resolved on its
    /// own and each caller asks for the name it actually needs.
    pub(crate) fn drop_base_directory(&self, query: &BTreeMap<String,String>, body: &Value, local: bool) -> Result<String, ApiReply> {
        let dir_key = if local { "local_dir" } else { "remote_dir" };
        let tab_id = query.get("tab").and_then(|value| parse_tab_id_str(Some(value)))
            .or_else(|| body.get("tab").and_then(|value| {
                if value.is_number() { value.as_u64() } else { value.as_str().and_then(|text| text.parse().ok()) }
            }));
        let tab = tab_id.and_then(|id| self.state.lock().expect("m").tabs.get(&id).cloned());
        let base = query.get(dir_key).cloned()
            .or_else(|| body.get(dir_key).and_then(Value::as_str).map(str::to_string))
            .or_else(|| tab.as_ref().map(|tab| if local { tab.local_dir.clone() } else { tab.remote_dir.clone() }))
            .unwrap_or_else(|| if local { self.active_local_dir(tab_id) } else { "/".to_string() });
        let base = base.trim().to_string();
        if base.is_empty() {
            return Err(api_error(400, "The panel directory of this drop is not set."));
        }
        if base.chars().any(char::is_control) {
            return Err(api_error(400, "The panel directory must not contain control characters."));
        }
        Ok(base)
    }

    /// Saves a drop into the local panel.
    ///
    /// A browser posts bytes; a native window posts paths, one per item. Both
    /// land in the panel's own directory, and the bytes go through the same
    /// `LocalFs` the panes use, so a drop into a granted Android folder, a
    /// Windows drive or a POSIX directory behaves the same way and never
    /// bypasses the write rules (`content://` included).
    pub(crate) fn handle_local_drop(&self, query: &BTreeMap<String, String>, body: Value) -> ApiReply {
        // A drop is one of two shapes: the page's bytes for one file, or the
        // paths a native window hands over. Only the first has a leaf name of
        // its own; the second names every item, so requiring a name up front
        // would refuse every desktop drop. The target is therefore resolved
        // without demanding one, and the byte path asks for it before it
        // writes anything.
        let paths = Self::drop_source_paths(&body);
        let (base, name, relative) = match self.drop_target(query, &body, true) {
            Ok(parts) => parts,
            Err(reply) => return reply,
        };
        let destination_dir = match self.drop_destination(&base, "", &relative) {
            Ok(path) => path.to_string_lossy().into_owned(),
            Err(error) => return api_error(400, error),
        };
        if is_saf_path(&destination_dir) && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
        }
        if !paths.is_empty() && is_saf_path(&destination_dir) {
            return api_error(400, "Native path drops into granted folders are not supported safely; use a byte drop or copy from a local pane.");
        }
        if !paths.is_empty() {
            // A path drop is not a byte drop: the items keep their own names.
            // Whether they can be read is decided when they are copied, and a
            // path that cannot be read is refused there with its own reason.
            if !is_saf_path(&destination_dir) {
                if let Err(error) = self.local_fs.mkdir_all(&destination_dir) {
                    return api_error(400, format!("Cannot create the drop folder: {error}"));
                }
            }
            return self.save_dropped_paths(&destination_dir, &paths, &body);
        }
        if name.is_empty() {
            return api_error(400, "A file name is required.");
        }
        if let Err(error) = ops::validate_leaf_name(&name) {
            return api_error(400, error);
        }
        let bytes = match self.drop_payload(&body) {
            Ok(bytes) => bytes,
            Err(error) => return api_error(400, error),
        };
        let target = match self.drop_destination(&base, &name, &relative) {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        let target_path = target.to_string_lossy().into_owned();
        let overwrite = body.get("overwrite").and_then(Value::as_str) == Some("overwrite");
        let exists = if is_saf_path(&target_path) {
            self.local_fs.stat(&target_path).is_ok()
        } else {
            std::fs::symlink_metadata(&target).is_ok()
        };
        if exists && !overwrite {
            return ApiReply {
                status: 409,
                payload: json!({
                    "success": false,
                    "error": "Destination exists",
                    "conflicts": [name],
                }),
            };
        }
        if let Some(parent) = target.parent() {
            let parent = parent.to_string_lossy();
            if !parent.is_empty() && !is_saf_path(&parent) {
                if let Err(error) = self.local_fs.mkdir_all(&parent) {
                    return api_error(400, format!("Cannot create the drop folder: {error}"));
                }
            }
        }
        if let Err(error) = self.local_fs.write_bytes_atomic(&target_path, &bytes) {
            return api_error(400, format!("Cannot save the dropped file: {error}"));
        }
        self.add_log(&format!("Saved the dropped file '{target_path}'."), "info");
        ApiReply {
            status: 200,
            payload: json!({"success": true, "path": target_path, "size": bytes.len()}),
        }
    }

    /// Writes every path of a drop into `target_dir`, under its own leaf name.
    ///
    /// A name the destination already holds is reported, not replaced: the page
    /// asks the same question it asks for a byte drop and repeats the drop with
    /// the answer, so one overwrite rule governs every way a file arrives.
    pub(crate) fn save_dropped_paths(&self, target_dir: &str, paths: &[String], body: &Value) -> ApiReply {
        let overwrite = body.get("overwrite").and_then(Value::as_str) == Some("overwrite");
        let mut saved: Vec<String> = Vec::new();
        let mut conflicts: Vec<String> = Vec::new();
        let mut refused: Vec<String> = Vec::new();
        for path in paths {
            let (_, leaf) = match Self::dropped_path_split(path) {
                Ok(parts) => parts,
                Err(error) => {
                    refused.push(error);
                    continue;
                }
            };
            let target = match self.drop_destination(target_dir, &leaf, "") {
                Ok(target) => target,
                Err(error) => {
                    refused.push(error);
                    continue;
                }
            };
            let exists = std::fs::symlink_metadata(&target).is_ok();
            if exists && !overwrite {
                conflicts.push(leaf);
                continue;
            }
            match Self::dropped_path_kind(path) {
                Ok(DroppedKind::Directory) => {
                    // Copy beside the destination before replacing it. A read
                    // failure must not destroy the previously approved tree.
                    let parent = target.parent().unwrap_or_else(|| Path::new("."));
                    let source_dir = match std::fs::canonicalize(path) {
                        Ok(value) => value,
                        Err(error) => { refused.push(format!("Cannot inspect dropped folder '{leaf}': {error}")); continue; }
                    };
                    let destination_parent = match std::fs::canonicalize(parent) {
                        Ok(value) => value,
                        Err(error) => { refused.push(format!("Cannot inspect drop destination for '{leaf}': {error}")); continue; }
                    };
                    if destination_parent.starts_with(&source_dir) {
                        refused.push(format!("Cannot copy dropped folder '{leaf}' into itself."));
                        continue;
                    }
                    let stage = match tempfile::Builder::new().prefix(".sshboss-drop-").rand_bytes(16).tempdir_in(parent) {
                        Ok(stage) => stage,
                        Err(error) => { refused.push(format!("Cannot stage '{leaf}': {error}")); continue; }
                    };
                    let staged_tree = stage.path().join("tree");
                    match Self::copy_dropped_tree(path, &staged_tree) {
                        Ok(_) => match Self::rename_local_path(&staged_tree, &target, overwrite) {
                            Ok(()) => saved.push(leaf),
                            Err(error) => refused.push(format!("Cannot publish '{leaf}': {error}")),
                        },
                        Err(error) => refused.push(error),
                    }
                }
                Ok(DroppedKind::SafUri) | Ok(DroppedKind::File) => {
                    let bytes = match self.read_dropped_path(path) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            refused.push(error);
                            continue;
                        }
                    };
                    let target_path = target.to_string_lossy().into_owned();
                    match self.local_fs.write_bytes_atomic(&target_path, &bytes) {
                        Ok(()) => saved.push(leaf),
                        Err(error) => refused.push(format!("Cannot save '{leaf}': {error}")),
                    }
                }
                Err(error) => refused.push(error),
            }
        }
        if !conflicts.is_empty() {
            return ApiReply {
                status: 409,
                payload: json!({
                    "success": false,
                    "error": "Destination exists",
                    "conflicts": conflicts,
                    "saved": saved,
                }),
            };
        }
        if saved.is_empty() && !refused.is_empty() {
            return api_error(400, refused.join("\n"));
        }
        self.add_log(&format!("Saved {} dropped item(s) into '{target_dir}'.", saved.len()), "info");
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "saved": saved,
                "refused": refused,
                "path": target_dir,
            }),
        }
    }

    /// Creates the folders a dropped directory contained, including empty ones.
    pub(crate) fn handle_local_drop_dir(&self, query: &BTreeMap<String,String>, body: Value) -> ApiReply {
        // A dropped folder names no file, so no leaf name is asked for. The
        // relative sub-path is what the folder lands under; a native window
        // sends the folder's own name as that sub-path, and a folder drop with
        // neither is refused rather than guessed at.
        let base = match self.drop_base_directory(query, &body, true) {
            Ok(base) => base,
            Err(reply) => return reply,
        };
        if is_saf_path(&base) && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
        }
        let relative = query.get("relative_path").cloned()
            .or_else(|| body.get("relative_path").and_then(Value::as_str).map(str::to_string))
            .or_else(|| {
                // A native window names the dropped folder and nothing else,
                // so the folder keeps the name it has on the machine.
                Self::drop_source_paths(&body)
                    .first()
                    .and_then(|path| Path::new(path).file_name().map(|leaf| leaf.to_string_lossy().into_owned()))
            })
            .unwrap_or_default();
        if relative.is_empty() {
            return api_error(400, "A relative path is required.");
        }
        let target = match self.drop_destination(&base, "", &relative) {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        let target_path = target.to_string_lossy().into_owned();
        match self.local_fs.mkdir_all(&target_path) {
            Ok(_) => ApiReply{ status: 200, payload: json!({"success": true, "path": target_path})},
            Err(error) => api_error(400, format!("Cannot create the dropped folder: {error}")),
        }
    }

    /// Stages a dropped file and queues it for the remote panel.
    ///
    /// A drop is not a second transfer implementation: the bytes are written
    /// into app-private staging under the name the user dropped, and then the
    /// ordinary upload endpoint is called. Pause, cancel, retry, conflict
    /// detection and the overwrite rules therefore behave exactly as they do
    /// for a file copied out of the local pane.
    pub(crate) async fn handle_transfer_drop(&self, body: Value) -> ApiReply {
        let (remote_dir, mut name, relative) = match self.drop_target(&BTreeMap::new(), &body, false) {
            Ok(parts) => parts,
            Err(reply) => return reply,
        };
        let tab_id = match tabs::parse_tab_id_value(body.get("tab")) {
            Some(id) => id,
            None => return api_error(400, "Not connected"),
        };
        let tab = match self.state.lock().expect("m").tabs.get(&tab_id).cloned() {
            Some(tab) if tab.connected => tab,
            _ => return api_error(400, "Not connected"),
        };
        if tab.is_local {
            let mut local_body = body.clone();
            let dir = body
                .get("remote_dir")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| tab.other_local_dir.clone());
            local_body["local_dir"] = json!(dir);
            return self.handle_local_drop(&BTreeMap::new(), local_body);
        }
        // An operating-system drop is a list of paths: a native window hands
        // over one path per item, and the page only names them. Each item is
        // staged under its own leaf name and the queue is asked once, so one
        // drop is one queue entry, one conflict answer and the same overwrite
        // rules a transfer out of the local pane obeys. Even one native file
        // uses bounded streaming rather than being read wholly into memory.
        let source_paths = Self::drop_source_paths(&body);
        for path in &source_paths {
            if let Err(error) = Self::dropped_path_split(path) { return api_error(400, error); }
        }
        if !source_paths.is_empty() {
            let staging = match self.drop_staging_dir() {
                Ok(path) => path,
                Err(error) => return api_error(500, error),
            };
            let mut names: Vec<String> = Vec::new();
            // The private batch may also contain the current partially copied
            // file when a read or write fails. Remove the entire batch, not
            // just the names that completed successfully.
            let tidy = |reply| finish_unqueued_drop(staging.as_path(), reply);
            let mut staged_files = 0usize;
            let mut staged_bytes = 0u64;
            for path in &source_paths {
                let relative = match self.stage_dropped_path_bounded(
                    path,
                    &staging,
                    &mut staged_files,
                    &mut staged_bytes,
                ) {
                    Ok(relative) => relative,
                    Err(error) => {
                        return tidy(api_error(400, error));
                    }
                };
                if names.contains(&relative) {
                    // Two items of one drop cannot share a name: the queue
                    // would upload the same staging path twice.
                    return tidy(api_error(400, "Two dropped items have the same name."));
                }
                names.push(relative);
            }
            if names.is_empty() {
                return tidy(api_error(400, "The drop contained nothing that can be uploaded."));
            }
            let mut request = json!({
                "tab": tab.id,
                "local_dir": staging.to_string_lossy(),
                "remote_dir": remote_dir,
                "names": names,
                "__cleanup_staging": true,
            });
            // The approvals a dialog collected belong to the same request, so a
            // retry is the same drop plus one decision.
            for key in ["accept_directory_copy_risk", "accept_ftp_rename_risk", "merge_directories",
                        "overwrite", "priority", "preserve_time", "preserve_time_dirs", "conflict_versions", "resume",
                        "transfer", "speed", "filemask", "resumesupport", "newer_only", "append", "no_permissions",
                        "permissions", "preset"] {
                if let Some(value) = body.get(key) {
                    request[key] = value.clone();
                }
            }
            let reply = self.queue_transfer_async(request, true, false).await;
            if !reply.payload.get("success").and_then(Value::as_bool).unwrap_or(false) {
                // The queue took nothing (a conflict it wants confirmed, or a
                // refusal), so the staged copy is ours again. It has to go now:
                // the page retries the same drop with the decision, and a
                // staging entry that already exists would refuse that retry.
                return tidy(reply);
            }
            return reply;
        }
        let bytes = match self.drop_payload(&body) {
            Ok(bytes) => bytes,
            Err(error) => return api_error(400, error),
        };
        if bytes.len() as u64 > self.drop_staging_max_bytes {
            return api_error(
                400,
                format!(
                    "Dropped items exceed the staging limit ({} MiB).",
                    self.drop_staging_max_bytes.div_ceil(1024 * 1024)
                ),
            );
        }
        // A byte drop is one file, so it needs the name it lands under. A drop
        // that named one path already carries it.
        if name.is_empty() {
            name = source_paths
                .first()
                .and_then(|path| Self::dropped_path_split(path).ok().map(|(_, leaf)| leaf))
                .unwrap_or_default();
        }
        if name.is_empty() {
            return api_error(400, "A file name is required.");
        }
        if let Err(error) = ops::validate_leaf_name(&name) {
            return api_error(400, error);
        }
        // The panel directory plus the folder the drop carried. The leaf name
        // stays in the file name, so staging and destination agree.
        let destination_dir = if relative.is_empty() {
            remote_dir
        } else {
            match ops::validate_relative_subpath(&relative) {
                Ok(sub) => format!("{}/{}", remote_dir.trim_end_matches('/'), sub.to_string_lossy().replace('\\', "/")),
                Err(error) => return api_error(400, error),
            }
        };
        let staging = match self.drop_staging_dir() {
            Ok(path) => path,
            Err(error) => return api_error(500, error),
        };
        let staged = staging.join(&name);
        if let Err(error) = std::fs::write(&staged, &bytes) {
            return finish_unqueued_drop(&staging, api_error(500, format!("Cannot stage the dropped file: {error}")));
        }
        let mut request = json!({
            "tab": tab.id,
            "local_dir": staging.to_string_lossy(),
            "remote_dir": destination_dir,
            "names": [name],
            "__cleanup_staging": true,
        });
        for key in ["accept_directory_copy_risk", "accept_ftp_rename_risk", "merge_directories",
                    "overwrite", "priority", "preserve_time", "preserve_time_dirs", "conflict_versions", "resume",
                    "transfer", "speed", "filemask", "resumesupport", "newer_only", "append", "no_permissions",
                    "permissions", "preset"] {
            if let Some(value) = body.get(key) {
                request[key] = value.clone();
            }
        }
        let reply = self.queue_transfer_async(request, true, false).await;
        if !reply.payload.get("success").and_then(Value::as_bool).unwrap_or(false) {
            // The queue never took it, so the staged copy is ours to remove.
            return finish_unqueued_drop(&staging, reply);
        }
        reply
    }

    /// Creates the remote directories a dropped folder contained.
    pub(crate) async fn handle_transfer_drop_dir(&self, body: Value) -> ApiReply {
        if let Some(tab_id) = tabs::parse_tab_id_value(body.get("tab")) {
            if let Some(tab) = self.state.lock().expect("m").tabs.get(&tab_id).cloned() {
                if tab.connected && tab.is_local {
                    let mut local_body = body.clone();
                    let dir = body
                        .get("remote_dir")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| tab.other_local_dir.clone());
                    local_body["local_dir"] = json!(dir);
                    return self.handle_local_drop_dir(&BTreeMap::new(), local_body);
                }
            }
        }
        let remote_dir = body.get("remote_dir").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if remote_dir.is_empty() || !remote_dir.starts_with('/') {
            return api_error(400, "A destination directory is required.");
        }
        if remote_dir.chars().any(char::is_control) {
            return api_error(400, "The destination must not contain control characters.");
        }
        let relative = match body.get("relative_path").and_then(Value::as_str) {
            Some(rel) => match ops::validate_relative_subpath(rel) {
                Ok(path) => path.to_string_lossy().replace('\\', "/"),
                Err(error) => return api_error(400, error),
            },
            None => return api_error(400, "A relative path is required."),
        };
        // An empty dropped folder has no files to carry it, so each segment is
        // created deliberately; MKCOL/mkdir on an existing one is not an error.
        let mut created = remote_dir.trim_end_matches('/').to_string();
        for segment in relative.split('/').filter(|part| !part.is_empty()) {
            let leaf = match ops::validate_leaf_name(segment) {
                Ok(name) => name,
                Err(error) => return api_error(400, error),
            };
            created.push('/');
            created.push_str(&leaf);
            let request = json!({
                "tab": body.get("tab").cloned().unwrap_or(json!(0)),
                "name": leaf,
                "remote_dir": created.rsplit_once('/').map(|(parent, _)| parent.to_string()).unwrap_or_default(),
            });
            let reply = self.mkdir_remote_async_with_base(request).await;
            let ok = reply.payload.get("success").and_then(Value::as_bool).unwrap_or(false);
            // "Already exists" proves the folder is there, which is all a
            // merge into an existing tree needs.
            if !ok && !reply.payload.get("error").and_then(Value::as_str).is_some_and(|error| error.to_lowercase().contains("exist")) {
                return reply;
            }
        }
        ApiReply{ status: 200, payload: json!({"success": true, "path": created})}
    }

    /// Copies a dropped folder into `target`, never replacing what is there.
    ///
    /// `create_new` is the no-replace publication the rest of the app uses, so
    /// a staged tree cannot overwrite a file another transfer is reading. A
    /// link inside the tree is refused rather than followed: it is not a copy
    /// of the bytes the folder owns, and it would point outside the staging
    /// directory.
    pub(crate) fn stream_dropped_file_bounded(
        from: &Path,
        to: &Path,
        staged_files: &mut usize,
        staged_bytes: &mut u64,
        max_files: usize,
        max_bytes: u64,
    ) -> Result<(), String> {
        use std::io::{Read as _, Write as _};
        if *staged_files >= max_files {
            return Err(format!(
                "Dropped folder exceeds the maximum of {max_files} files for staging."
            ));
        }
        let meta = std::fs::symlink_metadata(from)
            .map_err(|error| format!("The dropped file cannot be read: {error}"))?;
        if meta.file_type().is_symlink() {
            return Err("A dropped folder must not contain symbolic links.".to_string());
        }
        if !meta.is_file() {
            return Err("A dropped folder may contain only files and folders.".to_string());
        }
        if staged_bytes.saturating_add(meta.len()) > max_bytes {
            return Err(format!(
                "Dropped items exceed the staging limit ({} MiB).",
                max_bytes.div_ceil(1024 * 1024)
            ));
        }
        let mut reader = std::fs::File::open(from)
            .map_err(|error| format!("The dropped file cannot be read: {error}"))?;
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)
            .map_err(|error| format!("Cannot write the dropped file: {error}"))?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let read_n = reader
                .read(&mut buf)
                .map_err(|error| format!("The dropped file cannot be read: {error}"))?;
            if read_n == 0 {
                break;
            }
            let next_bytes = staged_bytes.saturating_add(read_n as u64);
            if next_bytes > max_bytes {
                drop(writer);
                let _ = std::fs::remove_file(to);
                return Err(format!(
                    "Dropped items exceed the staging limit ({} MiB).",
                    max_bytes.div_ceil(1024 * 1024)
                ));
            }
            writer
                .write_all(&buf[..read_n])
                .map_err(|error| format!("Cannot write the dropped file: {error}"))?;
            *staged_bytes = next_bytes;
        }
        *staged_files += 1;
        Ok(())
    }

    pub(crate) fn copy_dropped_tree_bounded(
        source: &str,
        target: &Path,
        staged_files: &mut usize,
        staged_bytes: &mut u64,
        max_files: usize,
        max_bytes: u64,
        max_depth: usize,
    ) -> Result<(), String> {
        let mut stack = vec![(PathBuf::from(source), target.to_path_buf(), 0usize)];
        while let Some((from, to, depth)) = stack.pop() {
            if depth > max_depth {
                return Err(format!(
                    "Dropped folder exceeds the maximum directory nesting depth ({max_depth})."
                ));
            }
            let meta = std::fs::symlink_metadata(&from)
                .map_err(|error| format!("The dropped folder cannot be read: {error}"))?;
            if meta.file_type().is_symlink() {
                return Err("A dropped folder must not contain symbolic links.".to_string());
            }
            if meta.is_dir() {
                std::fs::create_dir(&to)
                    .map_err(|error| format!("Cannot create the dropped folder: {error}"))?;
                let entries = std::fs::read_dir(&from)
                    .map_err(|error| format!("The dropped folder cannot be listed: {error}"))?;
                for entry in entries {
                    let entry =
                        entry.map_err(|error| format!("Cannot read a dropped entry: {error}"))?;
                    stack.push((entry.path(), to.join(entry.file_name()), depth + 1));
                }
            } else if meta.is_file() {
                Self::stream_dropped_file_bounded(
                    &from,
                    &to,
                    staged_files,
                    staged_bytes,
                    max_files,
                    max_bytes,
                )?;
            } else {
                return Err("A dropped folder may contain only files and folders.".to_string());
            }
        }
        Ok(())
    }

    pub(crate) fn copy_dropped_tree(source: &str, target: &Path) -> Result<(usize, u64), String> {
        let mut files = 0usize;
        let mut bytes = 0u64;
        Self::copy_dropped_tree_bounded(
            source,
            target,
            &mut files,
            &mut bytes,
            usize::MAX,
            u64::MAX,
            MAX_DROP_STAGING_DEPTH,
        )?;
        Ok((files, bytes))
    }

    /// Copies one path a drop named into the staging tree, under its leaf name,
    /// enforcing cumulative file-count, byte-size, and nesting-depth bounds.
    ///
    /// The queue only reads local paths, and a granted Android URI is not one,
    /// so the bytes are brought into the app's private staging first. The item
    /// keeps its own leaf name - `report.txt`, `project/` - because that is the
    /// name the destination should show; the folders above it on the machine
    /// are not part of the drop.
    ///
    /// The staged root is created exclusively: a drop must not replace a
    /// staging entry another request is uploading from.
    pub(crate) fn stage_dropped_path_bounded(
        &self,
        source: &str,
        staging: &Path,
        staged_files: &mut usize,
        staged_bytes: &mut u64,
    ) -> Result<String, String> {
        let (_, leaf) = Self::dropped_path_split(source)?;
        let relative = leaf.clone();
        let staged = staging.join(&leaf);
        match Self::dropped_path_kind(source) {
            Ok(DroppedKind::Directory) => {
                if std::fs::symlink_metadata(&staged).is_ok() {
                    return Err(format!("'{leaf}' is already being uploaded."));
                }
                match Self::copy_dropped_tree_bounded(
                    source,
                    &staged,
                    staged_files,
                    staged_bytes,
                    self.drop_staging_max_files,
                    self.drop_staging_max_bytes,
                    self.drop_staging_max_depth,
                ) {
                    Ok(()) => Ok(relative),
                    Err(error) => {
                        // A half-copied tree is not left behind for the queue.
                        let _ = std::fs::remove_dir_all(&staged);
                        Err(error)
                    }
                }
            }
            Ok(DroppedKind::File) => {
                if std::fs::symlink_metadata(&staged).is_ok() {
                    return Err(format!("'{leaf}' is already being uploaded."));
                }
                Self::stream_dropped_file_bounded(
                    Path::new(source),
                    &staged,
                    staged_files,
                    staged_bytes,
                    self.drop_staging_max_files,
                    self.drop_staging_max_bytes,
                )?;
                Ok(relative)
            }
            Ok(DroppedKind::SafUri) => {
                if *staged_files >= self.drop_staging_max_files {
                    return Err(format!(
                        "Dropped folder exceeds the maximum of {} files for staging.",
                        self.drop_staging_max_files
                    ));
                }
                let bytes = self.read_dropped_path(source)?;
                let next_bytes = staged_bytes.saturating_add(bytes.len() as u64);
                if next_bytes > self.drop_staging_max_bytes {
                    return Err(format!(
                        "Dropped items exceed the staging limit ({} MiB).",
                        self.drop_staging_max_bytes.div_ceil(1024 * 1024)
                    ));
                }
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&staged)
                    .map_err(|_| format!("'{leaf}' is already being uploaded."))?;
                use std::io::Write as _;
                file.write_all(&bytes)
                    .map_err(|error| format!("Cannot stage the dropped file: {error}"))?;
                *staged_files += 1;
                *staged_bytes = next_bytes;
                Ok(relative)
            }
            Err(error) => Err(error),
        }
    }

    /// Allocates a private per-drop staging directory so concurrent or multi-folder
    /// drops with identical leaf names never overwrite each other's staged files.
    pub(crate) fn drop_staging_dir(&self) -> Result<PathBuf, String> {
        let root = self.config_root().join("drop-staging");
        sshboss_platform::create_private_dir(&root)
            .map_err(|error| format!("Cannot stage the dropped file: {error}"))?;
        let mut rnd = [0u8; 16];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut rnd);
        let batch = root.join(format!("drop-{}", sshboss_crypto::digests::hex_encode(&rnd)));
        sshboss_platform::create_private_dir(&batch)
            .map_err(|error| format!("Cannot stage the dropped file: {error}"))?;
        Ok(batch)
    }


    /// Reads the panel directory, the leaf name a byte drop is written under
    /// and the relative sub-path, from the query string or the JSON body.
    ///
    /// The name is optional: a drop that names paths, or a folder-only drop,
    /// carries no single leaf, and each caller asks for the name it needs.
    pub(crate) fn drop_target(&self, query: &BTreeMap<String,String>, body: &Value, local: bool) -> Result<(String, String, String), ApiReply> {
        let base = self.drop_base_directory(query, body, local)?;
        let name = query.get("name").cloned()
            .or_else(|| body.get("name").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        let relative = query.get("relative_path").cloned()
            .or_else(|| body.get("relative_path").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        Ok((base, name, relative))
    }

    /// The local path a drop lands on: the panel directory, the relative
    /// sub-path a folder drop carried, and the leaf name.
    pub(crate) fn drop_destination(&self, base: &str, name: &str, relative: &str) -> Result<PathBuf, String> {
        if is_saf_path(base) {
            let mut uri = base.to_string();
            if !relative.is_empty() {
                let path = ops::validate_relative_subpath(relative)?;
                for component in path.components() {
                    let leaf = component.as_os_str().to_str().ok_or("Invalid dropped path")?;
                    uri = resolve_contained(&uri, leaf)?;
                }
            }
            if !name.is_empty() { uri = resolve_contained(&uri, &ops::validate_leaf_name(name)?)?; }
            return Ok(PathBuf::from(uri));
        }
        let mut target = PathBuf::from(base);
        if !relative.is_empty() {
            target.push(ops::validate_relative_subpath(relative)?);
        }
        if !name.is_empty() {
            target.push(ops::validate_leaf_name(name)?);
        }
        Ok(target)
    }

    pub(crate) fn handle_session_url(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let tab_id = query.get("tab").and_then(|s| parse_tab_id_str(Some(s)));
        let g = self.state.lock().expect("m");
        let tab = tab_id.and_then(|id| g.tabs.get(&id).cloned()).or_else(|| g.tabs.values().next().cloned());
        if let Some(t) = tab {
            if t.is_local {
                return api_error(400, "A local tab has no session URL.");
            }
            if let Some(spec) = t.spec {
                let has_password = spec
                    .session
                    .password
                    .as_deref()
                    .is_some_and(|pw| !pw.is_empty());
                let want_password = matches!(
                    query.get("password").map(String::as_str),
                    Some("1" | "true")
                );
                let include_password = want_password && has_password;
                let dir_override = if !t.remote_dir.is_empty() {
                    Some(t.remote_dir.as_str())
                } else {
                    None
                };
                let clean_url = tabs::format_session_url(&spec, dir_override);
                let url = tabs::format_session_url_with_options(&spec, dir_override, include_password);
                let escaped_url = url.replace('"', "%22");
                let hk = spec.session.hostkey.trim();
                let hostkey_switch = if !hk.is_empty() && !hk.contains('"') && !hk.chars().any(char::is_control) {
                    format!(" -hostkey=\"{hk}\"")
                } else {
                    String::new()
                };
                let mut script_snippet = format!("open \"{escaped_url}\"{hostkey_switch}");
                if !t.remote_dir.is_empty()
                    && t.remote_dir != "/"
                    && !t.remote_dir.contains('"')
                    && !t.remote_dir.chars().any(char::is_control)
                {
                    script_snippet.push_str(&format!("\ncd \"{}\"", t.remote_dir));
                }
                let proto_str = spec.session.protocol.as_str();
                let openssh_command = if matches!(proto_str, "sftp" | "scp" | "ssh")
                    && !spec.session.host.is_empty()
                    && !spec.session.host.starts_with('-')
                    && !spec.session.host.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    let port = if spec.session.port == 0 {
                        spec.session.protocol.default_port()
                    } else {
                        spec.session.port
                    };
                    let user_prefix = if !spec.session.username.is_empty()
                        && !spec.session.username.starts_with('-')
                        && !spec.session.username.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        format!("{}@", spec.session.username)
                    } else {
                        String::new()
                    };
                    let host_target = if spec.session.host.contains(':') && !spec.session.host.starts_with('[') {
                        format!("[{}]", spec.session.host)
                    } else {
                        spec.session.host.clone()
                    };
                    let sh_dir = if !t.remote_dir.is_empty() && !t.remote_dir.chars().any(char::is_control) {
                        format!("'{}'", t.remote_dir.replace('\'', "'\\''"))
                    } else {
                        String::new()
                    };
                    match proto_str {
                        "ssh" => {
                            let port_arg = if port != 22 { format!(" -p {port}") } else { String::new() };
                            format!("ssh{port_arg} {user_prefix}{host_target}")
                        }
                        "scp" => {
                            let port_arg = if port != 22 { format!(" -P {port}") } else { String::new() };
                            let path_part = if sh_dir.is_empty() { "''".to_string() } else { sh_dir };
                            format!("scp{port_arg} {user_prefix}{host_target}:{path_part} .")
                        }
                        _ => {
                            let port_arg = if port != 22 { format!(" -P {port}") } else { String::new() };
                            let suffix = if sh_dir.is_empty() || t.remote_dir == "/" {
                                String::new()
                            } else {
                                format!(":{sh_dir}")
                            };
                            format!("sftp{port_arg} {user_prefix}{host_target}{suffix}")
                        }
                    }
                } else {
                    String::new()
                };
                return ApiReply {
                    status: 200,
                    payload: json!({
                        "success": true,
                        "url": url,
                        "open_command": format!("open {clean_url}"),
                        "script_snippet": script_snippet,
                        "openssh_command": openssh_command,
                        "path": t.remote_dir,
                        "include_password": include_password,
                        "has_password": has_password,
                        "protocol": proto_str,
                        "host": spec.session.host,
                    }),
                };
            }
        }
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No such tab"})}
    }

    pub(crate) fn handle_session_url_post(&self, body: Value) -> ApiReply {
        let raw_url = body.get("url").and_then(Value::as_str).unwrap_or("").trim();
        if raw_url.is_empty() {
            return api_error(400, "Enter a session URL.");
        }
        match sshboss_engine::url_and_raw::parse_site_url(raw_url) {
            Ok(spec) => ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "session": tabs::parsed_spec_to_gui_json(&spec),
                }),
            },
            Err(error) => api_error(400, error),
        }
    }
    pub(crate) fn handle_remote_transfer_targets(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let tab_id = query.get("tab").and_then(|s| parse_tab_id_str(Some(s)));
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) {
            Some(t) => t, None => return ApiReply{ status: 400, payload: json!({"success": false, "error": "Not connected"})},
        };
        if tab.is_local { return ApiReply{ status: 400, payload: json!({"success": false, "error": "A remote-to-remote copy starts in a connected remote tab."})}; }
        let tab_host_label = |t: &TabRuntime| -> String {
            if let Some(spec) = t.spec.as_ref() {
                if !spec.session.host.is_empty() {
                    if spec.session.port > 0 {
                        return format!("{}:{}", spec.session.host, spec.session.port);
                    }
                    return spec.session.host.clone();
                }
            }
            t.session_json
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let mut targets = vec![json!({"id": format!("tab:{}", tab.id), "kind": "tab", "tab": tab.id, "label": tab.name, "host": tab_host_label(&tab), "protocol": tab.remote.as_ref().map(|session| format!("{:?}", session.scheme()).to_ascii_lowercase()).unwrap_or_default(), "current": true, "connected": true})];
        for (id, other) in &g.tabs {
            if *id == tab.id || other.is_local { continue; }
            targets.push(json!({"id": format!("tab:{}", id), "kind": "tab", "tab": id, "label": other.name, "host": tab_host_label(other), "protocol": other.remote.as_ref().map(|session| format!("{:?}", session.scheme()).to_ascii_lowercase()).unwrap_or_default(), "current": false, "connected": other.connected}));
        }
        ApiReply{ status: 200, payload: json!({"success": true, "targets": targets})}
    }

    // Remote stubs for local tabs
    pub(crate) fn handle_remote_mkdir(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) {
            Some(t) => t, None => return ApiReply{ status: 400, payload: json!({"success": false, "error": "Not connected"})},
        };
        drop(g);
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if name.is_empty() { return ApiReply{ status:400, payload: json!({"success": false, "error": "A name is required"})}; }
        if tab.is_local {
            let target = match resolve_contained(&tab.other_local_dir, &name) { Ok(p)=>p, Err(e)=> return ApiReply{ status:400, payload: json!({"success": false, "error": e})},};
            match self.local_fs.mkdir_all(&target) { Ok(_)=> ApiReply{ status:200, payload: json!({"success": true})}, Err(e)=> ApiReply{ status:400, payload: json!({"success": false, "error": e.to_string()})}}
        } else {
            ApiReply{ status:400, payload: json!({
                "success": false,
                "error": "The remote mkdir needs the session-capable request path."})}
        }
    }
    pub(crate) fn handle_remote_delete(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) { Some(t)=>t, None=> return ApiReply{ status:400, payload: json!({"success": false, "error": "Not connected"})},};
        drop(g);
        let names: Vec<String> = body.get("names").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|e| e.get("name").and_then(|v| v.as_str()).or(e.as_str()).map(|s| s.to_string())).collect()).unwrap_or_else(|| body.get("name").and_then(|v| v.as_str()).map(|s| vec![s.to_string()]).unwrap_or_default());
        if tab.is_local {
            self.delete_local_batch(&tab.other_local_dir, names)
        } else {
            // A remote tab is deleted by `delete_remote_any_async`, which has
            // the session; reaching this table with one means the caller used
            // the synchronous dispatcher, which cannot await it.
            ApiReply{ status:400, payload: json!({
                "success": false,
                "error": "The remote delete needs the session-capable request path."})}
        }
    }
    pub(crate) fn handle_remote_rename(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) { Some(t)=>t, None=> return ApiReply{ status:400, payload: json!({"success": false, "error": "Not connected"})},};
        drop(g);
        let old = body.get("old_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let new = body.get("new_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if tab.is_local {
            if old.is_empty() || new.is_empty() { return ApiReply{ status:400, payload: json!({"success": false, "error": "Both names are required"})}; }
            let src = match resolve_contained(&tab.other_local_dir, &old) { Ok(p)=>p, Err(e)=> return ApiReply{ status:400, payload: json!({"success": false, "error": e})},};
            let dst = match resolve_contained(&tab.other_local_dir, &new) { Ok(p)=>p, Err(e)=> return ApiReply{ status:400, payload: json!({"success": false, "error": e})},};
            let overwrite = body.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
            if src.starts_with("content://") || dst.starts_with("content://") {
                return self.rename_granted_document(&tab.other_local_dir, &old, &new, &src, &dst, overwrite);
            }
            // The other local pane renames through the same move, so neither
            // pane can overwrite an entry without the confirmation the other one
            // requires.
            match Self::rename_local_path(Path::new(&src), Path::new(&dst), overwrite) {
                Ok(())=> ApiReply{ status:200, payload: json!({"success": true})},
                Err(e)=> ApiReply{ status:400, payload: json!({"success": false, "conflict": e.ends_with(":conflict"), "error": Self::rename_error_message(&e)})},
            }
        } else {
            ApiReply{ status:400, payload: json!({
                "success": false,
                "error": "The remote rename needs the session-capable request path."})}
        }
    }
    // The panel's own mutation calls arrive through `dispatch_async`, which
    // has the session; only a local tab reaches this table, and a local tab
    // has no server-side permissions to change.
    pub(crate) fn handle_remote_chmod(&self, body: Value) -> ApiReply { self.handle_local_chmod_for_other_pane(body) }

    pub(crate) fn handle_local_chmod_for_other_pane(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64() } else { v.as_str().and_then(|s| s.parse().ok()) });
        let tab = tab_id.and_then(|id| self.state.lock().expect("m").tabs.get(&id).cloned());
        match tab {
            Some(tab) if tab.is_local => {
                // A local tab's "remote" side is the other local directory.
                let names = remote_names(&body);
                let perm = body.get("permissions").or_else(|| body.get("mode"))
                    .and_then(|v| v.as_str()).unwrap_or("").to_string();
                let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(false);
                self.apply_local_chmod_in_dir(&tab.other_local_dir, names, &perm, recursive)
            }
            _ => api_error(400, "Not connected"),
        }
    }
    pub(crate) fn handle_remote_properties(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) { Some(t)=>t, None=> return ApiReply{ status:400, payload: json!({"success": false, "error": "Not connected"})},};
        drop(g);
        if !tab.is_local { return Self::not_implemented(); }
        self.local_properties_for_base(&tab.other_local_dir, &body)
    }
    pub(crate) fn handle_remote_rights(&self, body: Value) -> ApiReply { self.handle_remote_chmod(body) }
    pub(crate) fn handle_remote_touch(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let tab = tab_id.and_then(|id| self.state.lock().expect("m").tabs.get(&id).cloned());
        match tab {
            Some(tab) if tab.connected && tab.is_local => {
                let names = remote_names(&body);
                let mtime = match Self::parse_touch_mtime(&body) {
                    Ok(ts) => ts,
                    Err(error) => return api_error(400, error),
                };
                let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(false);
                self.apply_local_touch_in_dir(&tab.other_local_dir, names, mtime, recursive)
            }
            _ => api_error(400, "Not connected"),
        }
    }
    pub(crate) fn handle_remote_search(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else {
            return api_error(400, "Not connected");
        };
        let Some(tab) = self.state.lock().expect("m").tabs.get(&id).cloned() else {
            return api_error(400, "Not connected");
        };
        if !tab.connected || !tab.is_local {
            return api_error(400, "Not connected");
        }
        let raw_root = body
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.trim().is_empty())
            .unwrap_or(&tab.other_local_dir)
            .to_string();
        self.run_local_or_saf_search(&raw_root, &body)
    }
    pub(crate) fn handle_remote_checksum(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else {
            return api_error(400, "Not connected");
        };
        let Some(tab) = self.state.lock().expect("m").tabs.get(&id).cloned() else {
            return api_error(400, "Not connected");
        };
        if !tab.connected || !tab.is_local {
            return api_error(400, "Not connected");
        }
        let checked_base = match check_local_pane_directory(&tab.other_local_dir, "other_local_dir") {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        self.compute_local_checksums_in_dir(&checked_base, &body)
    }
    // The editor's remote save is answered in `dispatch_async`, while a
    // dual-local tab resolves its right pane synchronously.
    pub(crate) fn handle_remote_save(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else {
            return api_error(400, "Not connected");
        };
        let Some(tab) = self.state.lock().expect("m").tabs.get(&id).cloned() else {
            return api_error(400, "Not connected");
        };
        if !tab.connected || !tab.is_local {
            return api_error(400, "Not connected");
        }
        let raw_path = body.get("path").and_then(Value::as_str).unwrap_or("");
        let resolved = match resolve_editor_local_path(&tab.other_local_dir, raw_path) {
            Ok(resolved) => resolved,
            Err(error) => return api_error(400, error),
        };
        let mut local_body = body;
        local_body["path"] = json!(resolved);
        if let Some(obj) = local_body.as_object_mut() {
            obj.remove("tab");
        }
        self.handle_local_save(local_body)
    }
    pub(crate) fn handle_local_copy(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let base = body
            .get("local_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tab_id));
        self.copy_local_in_dir(&base, &body)
    }

    pub(crate) fn handle_remote_copy(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else {
            return api_error(400, "Not connected");
        };
        let Some(tab) = self.state.lock().expect("m").tabs.get(&id).cloned() else {
            return api_error(400, "Not connected");
        };
        if !tab.connected || !tab.is_local {
            return api_error(501, "A server-side copy needs a remote session.");
        }
        self.copy_local_in_dir(&tab.other_local_dir, &body)
    }

    pub(crate) fn copy_local_in_dir(&self, base_dir: &str, body: &Value) -> ApiReply {
        let source_raw = body.get("source").and_then(Value::as_str).unwrap_or("");
        let source_leaf = match ops::validate_leaf_name(source_raw) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let from = match resolve_contained(base_dir, &source_leaf) {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        let dest_raw = body.get("destination").and_then(Value::as_str).unwrap_or("").trim();
        if dest_raw.is_empty() {
            return api_error(400, "A destination path or file name is required.");
        }
        let mut destination = if is_saf_path(base_dir) {
            let sub = match ops::validate_relative_subpath(dest_raw) {
                Ok(p) => p,
                Err(error) => return api_error(400, error),
            };
            let mut cur = base_dir.to_string();
            for comp in sub.components() {
                let seg = comp.as_os_str().to_string_lossy();
                cur = match resolve_contained(&cur, &seg) {
                    Ok(next) => next,
                    Err(error) => return api_error(400, error),
                };
            }
            cur
        } else if Path::new(dest_raw).is_absolute() {
            if dest_raw.chars().any(char::is_control) {
                return api_error(400, "The destination must not contain control characters.");
            }
            dest_raw.to_string()
        } else {
            let sub = match ops::validate_relative_subpath(dest_raw) {
                Ok(p) => p,
                Err(error) => return api_error(400, error),
            };
            Path::new(base_dir).join(sub).to_string_lossy().into_owned()
        };
        if from == destination {
            return api_error(400, "Source and destination are the same file.");
        }
        if is_saf_path(&from) || is_saf_path(&destination) {
            let src_stat = match self.local_fs.stat(&from) {
                Ok(entry) if entry.is_dir => return api_error(400, "Only a single file can be copied; select the files instead."),
                Ok(entry) if entry.is_symlink => return api_error(400, "A symbolic link is not copied by name; copy its target."),
                Ok(entry) => entry,
                Err(error) => return api_error(400, error.to_string()),
            };
            if let Ok(dst_stat) = self.local_fs.stat(&destination) {
                if dst_stat.is_dir && !dst_stat.is_symlink {
                    destination = match resolve_contained(&destination, &source_leaf) {
                        Ok(next) => next,
                        Err(error) => return api_error(400, error),
                    };
                    if from == destination || self.local_fs.stat(&destination).is_ok() {
                        return api_error(400, "The destination already exists.");
                    }
                } else {
                    return api_error(400, "The destination already exists.");
                }
            }
            if let Err(error) = self.local_fs.copy_streamed(&from, &destination) {
                return api_error(400, error.to_string());
            }
            // The copy happened either way, and a granted folder has no timestamp
            // a caller can write, so a refusal is recorded rather than returned -
            // and the platform's own `UnsupportedUri` is not recorded at all.
            if let Err(error) = self.local_fs.set_mtime(&destination, src_stat.mtime) {
                sshboss_platform::terminal::note_unapplied_attribute_error(
                    &destination,
                    "modification time",
                    &error,
                );
            }
            return ApiReply { status: 200, payload: json!({"success": true, "destination": destination}) };
        }
        let src_meta = match std::fs::symlink_metadata(&from) {
            Ok(meta) if meta.file_type().is_symlink() => return api_error(400, "A symbolic link is not copied by name; copy its target."),
            Ok(meta) if meta.is_dir() => return api_error(400, "Only a single file can be copied; select the files instead."),
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => return api_error(400, "Only a regular file can be copied."),
            Err(error) => return api_error(400, error.to_string()),
        };
        // Read before the copy: afterwards the source's mode and timestamp are the
        // only record of what the copy should have carried over. A failure here is
        // not a missing file - the source was just confirmed to be a regular file -
        // and the copy goes ahead regardless, so the loss is recorded against the
        // destination rather than absorbed. It is recorded after the destination is
        // resolved below, because a copy into a directory does not land where this
        // line still thinks it will.
        let (src_ext, src_stat_problem) = match gui_os::stat_extended(Path::new(&from)) {
            Ok(info) => (Some(info), None),
            Err(error) => (None, Some(error.to_string())),
        };
        if let Ok(dst_meta) = std::fs::symlink_metadata(&destination) {
            if dst_meta.is_dir() && !dst_meta.file_type().is_symlink() {
                destination = Path::new(&destination).join(&source_leaf).to_string_lossy().into_owned();
                if from == destination || std::fs::symlink_metadata(&destination).is_ok() {
                    return api_error(400, "The destination already exists.");
                }
            } else {
                return api_error(400, "The destination already exists.");
            }
        }
        let _ = src_meta;
        match self.local_fs.copy_streamed(&from, &destination) {
            Ok(_) => {
                if let Some(problem) = &src_stat_problem {
                    sshboss_platform::terminal::note_unapplied_attribute(
                        Path::new(&destination),
                        "permissions and modification time carried over from the source",
                        &format!("the source '{from}' could not be inspected: {problem}"),
                    );
                }
                if let Some(info) = src_ext {
                    // The copy happened either way, so a mode or a timestamp the
                    // filesystem will not take is recorded for the log this service
                    // drains instead of being turned into a failed copy.
                    sshboss_platform::terminal::apply_local_permissions(
                        Path::new(&destination),
                        info.mode & 0o777,
                    );
                    if let Err(error) = self.local_fs.set_mtime(&destination, info.mtime_secs) {
                        sshboss_platform::terminal::note_unapplied_attribute_error(
                            &destination,
                            "modification time",
                            &error,
                        );
                    }
                }
                ApiReply { status: 200, payload: json!({"success": true, "destination": destination}) }
            }
            Err(error) => api_error(400, error.to_string()),
        }
    }
    pub(crate) fn handle_remote_link(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else {
            return api_error(400, "Not connected");
        };
        let Some(tab) = self.state.lock().expect("m").tabs.get(&id).cloned() else {
            return api_error(400, "Not connected");
        };
        if !tab.connected {
            return api_error(400, "Not connected");
        }
        if tab.is_local {
            let target = body.get("target").and_then(Value::as_str).unwrap_or("");
            let name = body.get("name").and_then(Value::as_str).unwrap_or("");
            return match create_local_link(&tab.other_local_dir, target, name) {
                Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
                Err(error) => api_error(400, error),
            };
        }
        api_error(501, "Symbolic links can be created only over SFTP or SCP/SSH.")
    }
    pub(crate) fn handle_sync_preview(&self, _body: Value) -> ApiReply { ApiReply{ status:400, payload: json!({"success": false, "error": "Not connected"})}}
    pub(crate) fn handle_sync_run(&self, _body: Value) -> ApiReply { ApiReply{ status:400, payload: json!({"success": false, "error": "Not connected"})}}
    pub(crate) fn handle_transfer_upload(&self, _body: Value) -> ApiReply { Self::not_implemented() }
    pub(crate) fn handle_transfer_download(&self, _body: Value) -> ApiReply { Self::not_implemented() }
    pub(crate) fn handle_transfer_move(&self, _body: Value) -> ApiReply { Self::not_implemented() }
    // Answered in `dispatch_async`: asking the queue to watch a directory is
    // what the synchronous table cannot do. A local tab has no server.
    pub(crate) fn handle_keepuptodate(&self, _body: Value) -> ApiReply { api_error(400, "Not connected") }
    pub(crate) fn handle_remote_transfer(&self, _body: Value) -> ApiReply { Self::not_implemented() }
    pub(crate) fn handle_queue_pause(&self) -> ApiReply { self.queue.pause(); ApiReply{ status:200, payload: json!({"success": true})}}
    pub(crate) fn handle_queue_resume(&self) -> ApiReply { self.queue.resume(); ApiReply{ status:200, payload: json!({"success": true})}}
    pub(crate) fn handle_queue_cancel(&self, body: Value) -> ApiReply {
        let id = parse_api_request::<QueueTaskIdRequest>(body).task_id;
        if self.queue.cancel(id) { ApiReply{ status:200, payload: json!({"success": true})} } else { api_error(400, "Task cannot be cancelled") }
    }
    pub(crate) fn handle_queue_clear(&self) -> ApiReply {
        let errors = self.queue.clear_finished();
        if errors.is_empty() { ApiReply { status: 200, payload: json!({"success": true}) } }
        else { api_error(500, format!("Some finished transfers could not be cleared because staging cleanup failed. They remain in the queue: {}", errors.join("; "))) }
    }
    pub(crate) fn handle_queue_retry(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        if self.secret_vault.supports_session_material_transactions() {
            match self.secret_vault.status(&self.config_root()) {
                Ok("unlocked") => {},
                Ok(_) => return api_error(409, "Unlock the vault before retrying queued work."),
                Err(error) => return api_error(500, error.to_string()),
            }
        }
        let req = parse_api_request::<QueueRetryRequest>(body);
        if req.all {
            let retried = self.queue.retry_all_failed();
            return ApiReply {
                status: 200,
                payload: json!({"success": true, "retried": retried}),
            };
        }
        if self.queue.retry(req.task_id) { ApiReply{ status:200, payload: json!({"success": true})} } else { api_error(400, "Task cannot be retried") }
    }
    pub(crate) fn handle_queue_priority(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<QueuePriorityRequest>(body);
        if self.queue.prioritize(req.task_id, req.position.as_deref().unwrap_or("top")) { ApiReply{ status:200, payload: json!({"success": true})} } else { api_error(400, "Task cannot be prioritized") }
    }
    pub(crate) fn handle_custom_commands(&self, body: Value) -> ApiReply {
        let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("list");
        if action == "inspect" {
            let cmd = body.get("command").and_then(Value::as_str).unwrap_or("");
            return ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "needs_selection": commander_logic::custom_template_names_file(cmd),
                    "prompts": commander_logic::extract_custom_command_prompts(cmd),
                }),
            };
        }
        if action == "prepare" {
            return ApiReply {
                status: 200,
                payload: commander_logic::prepare_custom_command_execution(&body),
            };
        }
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let cfg = self.state.lock().expect("m").config_root.clone();
        match action {
            "list" => {
                let cmds = match ops::read_custom_commands_with_vault(&cfg, self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
                let enriched = commander_logic::enrich_custom_commands_list(cmds);
                ApiReply{ status:200, payload: json!({"success": true, "commands": enriched})}
            },
            "save" => {
                let tmpl = ops::normalize_custom_command(&body);
                if tmpl.is_none() { return ApiReply{ status:400, payload: json!({"success": false, "error": "A name and a one-line command are required."})}; }
                let tmpl = tmpl.unwrap();
                let mut cmds = match ops::read_custom_commands_with_vault(&cfg, self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
                cmds.retain(|c| c.get("name").and_then(|v| v.as_str()) != tmpl.get("name").and_then(|v| v.as_str()));
                cmds.push(tmpl);
                if let Err(e) = ops::write_custom_commands_with_vault(&cfg, self.secret_vault.as_ref(), &cmds) {
                    return ApiReply{ status:500, payload: json!({"success": false, "error": e})};
                }
                let enriched = commander_logic::enrich_custom_commands_list(cmds);
                ApiReply{ status:200, payload: json!({"success": true, "commands": enriched})}
            },
            "delete" => {
                let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let mut cmds = match ops::read_custom_commands_with_vault(&cfg, self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
                let before = cmds.len();
                cmds.retain(|c| c.get("name").and_then(|v| v.as_str()) != Some(name));
                if cmds.len()==before { return ApiReply{ status:404, payload: json!({"success": false, "error": format!("There is no command '{name}'")})}; }
                if let Err(e) = ops::write_custom_commands_with_vault(&cfg, self.secret_vault.as_ref(), &cmds) {
                    return ApiReply{ status:500, payload: json!({"success": false, "error": e})};
                }
                let enriched = commander_logic::enrich_custom_commands_list(cmds);
                ApiReply{ status:200, payload: json!({"success": true, "commands": enriched})}
            },
            // The async handler answers `run`; a caller that reached this table
            // asked a shell-less page for a command, so say why it cannot.
            "run" => api_error(400, "Running a command needs the asynchronous service entry point."),
            _ => ApiReply{ status:400, payload: json!({"success": false, "error": format!("Unknown action '{action}'")})},
        }
    }
    pub(crate) fn handle_command_exec(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<CommandExecRequest>(body);
        let cmd = req.command.as_str();
        if cmd.is_empty() { return ApiReply{ status:400, payload: json!({"success": false, "error": "Empty command"})}; }
        if cmd.contains('\n') || cmd.contains('\r') { return ApiReply{ status:400, payload: json!({"success": false, "error": "A command with a newline is never written"})}; }
        // The panel's console runs through `exec_cli_command_async`; a caller
        // that reached the synchronous table still gets a real answer.
        api_error(501, "The console needs the asynchronous service entry point.")
    }

}

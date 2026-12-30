//! Directory synchronization, transfer queueing, and conflict-decision handlers.

use super::*;

pub(crate) const MAX_TRANSFER_SPEED_KIB_PER_SEC: u32 = 100_000_000;

pub(crate) fn validate_transfer_speed(speed: u32) -> Result<(), String> {
    if speed > MAX_TRANSFER_SPEED_KIB_PER_SEC {
        Err(format!(
            "Speed limit must be an integer between 0 and {MAX_TRANSFER_SPEED_KIB_PER_SEC} KiB/s."
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn parse_resume_support_setting(
    raw: &str,
) -> Result<Option<sshboss_engine::presets::ResumeSupportMode>, String> {
    use sshboss_engine::presets::ResumeSupportMode;

    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "on" => Ok(Some(ResumeSupportMode::On)),
        "off" => Ok(Some(ResumeSupportMode::Off)),
        "default" => Ok(Some(ResumeSupportMode::Smart(100 * 1024))),
        other => other
            .parse::<u64>()
            .map(|kb| Some(ResumeSupportMode::Smart(kb.saturating_mul(1024))))
            .map_err(|_| {
                "Invalid resumesupport value (expected on, off, default, or size in KiB)."
                    .to_string()
            }),
    }
}

impl CommanderService {
    /// Reads the request a `sync/preview` or `sync/run` call carries into the
    /// planner's options. The page's three-way `mode` is the console's
    /// `-direction`, and the criteria string is `-criteria`.
    pub(crate) fn sync_options_for_tab(
        body: &Value,
        is_local_tab: bool,
    ) -> Result<(std::path::PathBuf, String, sshboss_engine::sync_planner::SyncOptions), String> {
        use sshboss_engine::sync_planner::{SyncConflictPolicy, SyncCriteria, SyncMode, SyncOptions};
        let raw_mode = body.get("mode").and_then(Value::as_str).unwrap_or("local");
        let mode = SyncMode::parse(raw_mode)
            .ok_or_else(|| format!("Unknown synchronization direction '{raw_mode}'."))?;
        let criteria = SyncCriteria::parse(body.get("criteria").and_then(Value::as_str).unwrap_or("time"))?;
        let conflict_policy =
            SyncConflictPolicy::parse(body.get("conflict").and_then(Value::as_str).unwrap_or("skip"))?;
        let file_mask = sshboss_engine::filemask::FileMask::parse(text_field(body, "filemask").trim())?;
        // The dialogue offers a mirror of the source tree, which is a one-way
        // copy that deletes what the source no longer has.
        let mirror = flag_field(body, "mirror");
        let delete_obsolete = flag_field(body, "delete") || mirror;
        let local_root = check_sync_local_dir(text_field(body, "local_dir"))?;
        let remote_root = if is_local_tab {
            let right_root = check_sync_local_dir(
                text_field(body, "remote_dir"),
            )?;
            if local_root == right_root {
                return Err(
                    "Source and destination directories must not be the same.".to_string()
                );
            }
            if !is_saf_path(&local_root) && !is_saf_path(&right_root) {
                if let (Ok(cl), Ok(cr)) = (
                    std::fs::canonicalize(&local_root),
                    std::fs::canonicalize(&right_root),
                ) {
                    if cl == cr || cl.starts_with(&cr) || cr.starts_with(&cl) {
                        return Err(
                            "Source and destination directories must not be identical or nested inside one another."
                                .to_string(),
                        );
                    }
                }
            }
            right_root
        } else {
            validate_remote_absolute_path(text_field(body, "remote_dir"))?
        };
        let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(true);
        let (transfer_mode, preserve_time, speed_kbytes_per_sec) =
            Self::parse_sync_transfer_options(body)?;
        let permissions = Self::parse_sync_permissions(body)?;
        let opts = SyncOptions {
            mode,
            criteria,
            conflict_policy,
            delete_obsolete,
            mirror,
            recursive,
            transfer_mode,
            preserve_time,
            permissions,
            speed_kbytes_per_sec,
            file_mask,
            // The planner never writes: a preview stops before applying, and
            // a queued run applies through `apply_sync_plan`, which is the
            // only path that decides to stop.
            preview_only: true,
            ..SyncOptions::default()
        };
        Ok((std::path::PathBuf::from(local_root), remote_root, opts))
    }

    /// The acknowledgements a synchronize run carries for a session of
    /// `scheme`: none where the upload guard does not apply; for SFTP, SCP,
    /// SSH and FTP(S), the one the request accepted - or a 409 that names the
    /// risk and sets `staged_publish_risk`, so the page can ask and post
    /// again. The scheme list is the guard's own (`staged_publish_for`).
    pub(crate) fn staged_publish_acknowledgement(body: &Value, scheme: sshboss_types::ProtocolScheme) -> Result<(bool, bool), ApiReply> {
        let Some(publish) = sshboss_engine::transfer::staged_publish_for(scheme) else {
            return Ok((false, false));
        };
        if !flag_field(body, "accept_staged_publish_risk") {
            let protocol = match publish {
                sshboss_engine::transfer::StagedPublish::Sftp => "SFTP",
                sshboss_engine::transfer::StagedPublish::Ftp => "FTP",
            };
            return Err(ApiReply {
                status: 409,
                payload: json!({
                    "success": false,
                    "error": format!("Publishing over {protocol} replaces existing files through the server's staged mode; confirm the acknowledgement to synchronize."),
                    "staged_publish_risk": true,
                }),
            });
        }
        Ok((
            publish == sshboss_engine::transfer::StagedPublish::Sftp,
            publish == sshboss_engine::transfer::StagedPublish::Ftp,
        ))
    }

    pub(crate) fn parse_sync_permissions(
        body: &Value,
    ) -> Result<sshboss_engine::presets::PresetPermissions, String> {
        let Some(val) = body.get("permissions") else {
            return Ok(sshboss_engine::presets::PresetPermissions::Off);
        };
        let raw = match val {
            Value::Null => return Ok(sshboss_engine::presets::PresetPermissions::Off),
            Value::Bool(false) => return Ok(sshboss_engine::presets::PresetPermissions::Off),
            Value::Bool(true) => return Ok(sshboss_engine::presets::PresetPermissions::FromFile),
            Value::String(s) => s.trim(),
            _ => return Err("Invalid synchronization permissions setting.".to_string()),
        };
        match raw.to_ascii_lowercase().as_str() {
            "" | "off" | "none" => Ok(sshboss_engine::presets::PresetPermissions::Off),
            "fromfile" | "keep" | "source" => Ok(sshboss_engine::presets::PresetPermissions::FromFile),
            _ => {
                let digits = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")).unwrap_or(raw);
                if digits.is_empty()
                    || digits.len() > 4
                    || !digits.chars().all(|c| ('0'..='7').contains(&c))
                {
                    return Err(
                        "Invalid synchronization permissions (expected off, fromfile, or octal mode such as 0644)."
                            .to_string(),
                    );
                }
                let mode = u32::from_str_radix(digits, 8)
                    .map_err(|_| "Invalid octal permissions mode.".to_string())?;
                if mode > 0o7777 {
                    return Err("Octal permissions mode must be between 0000 and 7777.".to_string());
                }
                Ok(sshboss_engine::presets::PresetPermissions::Mode(mode))
            }
        }
    }

    pub(crate) fn parse_sync_transfer_options(
        body: &Value,
    ) -> Result<(sshboss_types::TransferMode, bool, Option<u64>), String> {
        let transfer_raw = text_field(body, "transfer")
            .trim();
        let transfer_mode = match transfer_raw.to_ascii_lowercase().as_str() {
            "" | "binary" => sshboss_types::TransferMode::Binary,
            "ascii" => sshboss_types::TransferMode::Ascii,
            "automatic" | "auto" => sshboss_types::TransferMode::Automatic,
            _ => {
                return Err(
                    UNSUPPORTED_TRANSFER_MODE
                        .to_string(),
                );
            }
        };
        let preserve_time = match body.get("preserve_time") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "" | "1" | "true" | "on" | "all" => true,
                "0" | "false" | "off" => false,
                _ => return Err("Invalid preserve_time setting.".to_string()),
            },
            _ => return Err("Invalid preserve_time setting.".to_string()),
        };
        let speed_kbytes_per_sec = match body.get("speed") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => match n.as_u64() {
                Some(0) => None,
                Some(v) if v <= u64::from(MAX_TRANSFER_SPEED_KIB_PER_SEC) => Some(v),
                _ => {
                    return Err(
                        format!("Speed limit must be an integer between 0 and {MAX_TRANSFER_SPEED_KIB_PER_SEC} KiB/s."),
                    );
                }
            },
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() || t == "0" {
                    None
                } else {
                    let v: u64 = t.parse().map_err(|_| {
                        format!("Speed limit must be an integer between 0 and {MAX_TRANSFER_SPEED_KIB_PER_SEC} KiB/s.")
                    })?;
                    if v > u64::from(MAX_TRANSFER_SPEED_KIB_PER_SEC) {
                        return Err(
                            format!("Speed limit must be an integer between 0 and {MAX_TRANSFER_SPEED_KIB_PER_SEC} KiB/s."),
                        );
                    }
                    Some(v)
                }
            }
            _ => {
                return Err(
                    format!("Speed limit must be an integer between 0 and {MAX_TRANSFER_SPEED_KIB_PER_SEC} KiB/s."),
                );
            }
        };
        Ok((transfer_mode, preserve_time, speed_kbytes_per_sec))
    }

    /// The session and the state key a synchronization of this tab uses.
    pub(crate) fn sync_target(
        &self,
        body: &Value,
    ) -> Result<(Arc<dyn sshboss_proto::RemoteSession>, u64, String, bool), ApiReply> {
        let tab = self.connected_tab(body)?;
        let id = tab.id;
        if tab.is_local {
            let right_raw = body
                .get("remote_dir")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&tab.other_local_dir);
            let right_checked = match check_sync_local_dir(right_raw) {
                Ok(dir) => dir,
                Err(err) => return Err(api_error(400, err)),
            };
            let session: Arc<dyn sshboss_proto::RemoteSession> = Arc::new(
                sshboss_engine::sync_planner::LocalSyncSession::new(
                    right_checked.clone(),
                    Arc::clone(&self.local_fs),
                ),
            );
            let host_key = json!(["sync", "local", &right_checked]).to_string();
            return Ok((session, id, host_key, true));
        }
        let session = match tab.remote {
            Some(session) => session,
            None => return Err(api_error(400, "Not connected")),
        };
        // The previous record is kept per endpoint and directory pair, so a
        // second run with the same tab finds the first run's state.
        let host_key = tab
            .spec
            .as_ref()
            .map(|spec| {
                json!([
                    "sync",
                    spec.session.protocol.as_str(),
                    spec.session.username,
                    spec.session.host,
                    spec.session.port
                ])
                .to_string()
            })
            .unwrap_or_else(|| format!("tab:{id}"));
        Ok((session, id, host_key, false))
    }

    fn load_sync_state(&self, host_key: &str, local: &Path, remote: &str) -> Result<sshboss_engine::sync_planner::SyncState, String> {
        use sshboss_engine::sync_planner::SyncState;
        SyncState::load(&self.config_root(), &SyncState::make_key(host_key, &local.to_string_lossy(), remote), self.secret_vault.as_ref())
    }

    pub(crate) async fn sync_preview_async(&self, body: Value) -> ApiReply {
        use sshboss_engine::sync_planner::plan_synchronization;
        let (session, _id, host_key, is_local_tab) = match self.sync_target(&body) { Ok(t) => t, Err(reply) => return reply };
        let (local_root, remote_root_raw, opts) = match Self::sync_options_for_tab(&body, is_local_tab) { Ok(t) => t, Err(error) => return api_error(400, error) };
        let planner_remote_root = if is_local_tab { "/".to_string() } else { remote_root_raw };
        let state = match self.load_sync_state(&host_key, &local_root, &planner_remote_root) { Ok(state) => state, Err(error) => return api_error(500, error) };
        let saf_fs = if is_saf_path(&local_root.to_string_lossy()) { Some(self.local_fs.as_ref()) } else { None };
        match plan_synchronization(session.as_ref(), &local_root, &planner_remote_root, &opts, &state, saf_fs).await {
            Ok(items) => ApiReply { status: 200, payload: json!({"success": true, "plan": sync_plan_json(&items)}) },
            Err(error) => api_error(400, error),
        }
    }

    /// Queues a synchronization as one task, so the queue's pause, cancel and
    /// progress apply to it exactly as they do to a transfer.
    pub(crate) async fn sync_run_async(&self, body: Value) -> ApiReply {
        let (session, id, host_key, is_local_tab) = match self.sync_target(&body) { Ok(t) => t, Err(reply) => return reply };
        let (local_root, remote_root_raw, mut opts) = match Self::sync_options_for_tab(&body, is_local_tab) { Ok(t) => t, Err(error) => return api_error(400, error) };
        let planner_remote_root = if is_local_tab { "/".to_string() } else { remote_root_raw.clone() };
        // The shared reader above defaults to preview-only so a preview can
        // never write; a run applies the plan, so it opts back out. Without
        // this the queued run plans, applies nothing, and reports success.
        opts.preview_only = false;
        // The same options a preview used, so what the user saw is what runs.
        let config_root = self.state.lock().expect("state mutex").config_root.clone();
        let local_is_dir = if is_saf_path(&local_root.to_string_lossy()) {
            self.local_fs.stat(&local_root.to_string_lossy()).is_ok_and(|info| info.is_dir && !info.is_symlink)
        } else {
            local_root.is_dir()
        };
        if !local_is_dir { return api_error(400, "The local directory does not exist.") }
        if is_local_tab {
            let right_is_dir = if is_saf_path(&remote_root_raw) {
                self.local_fs.stat(&remote_root_raw).is_ok_and(|info| info.is_dir && !info.is_symlink)
            } else {
                Path::new(&remote_root_raw).is_dir()
            };
            if !right_is_dir {
                return api_error(400, "The destination local directory does not exist.");
            }
        }
        let saf_local_target = is_saf_path(&local_root.to_string_lossy()) && opts.mode != sshboss_engine::sync_planner::SyncMode::Remote;
        let saf_other_target = is_local_tab && is_saf_path(&remote_root_raw) && opts.mode != sshboss_engine::sync_planner::SyncMode::Local;
        if (saf_local_target || saf_other_target) && !flag_field(&body, "accept_saf_publication_risk") {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
        }
        // An upload through the guard needs the acknowledgement a put needs.
        // The queue's plain upload asks per file; a synchronize asks once per
        // run, as the console's option does, and the page posts again with the
        // acceptance - the granted-folder risk's shape.
        // A download (`local`) never uploads, so it is not asked.
        if opts.mode != sshboss_engine::sync_planner::SyncMode::Local {
            match Self::staged_publish_acknowledgement(&body, session.scheme()) {
                Ok((sftp, ftp)) => {
                    opts.sftp_risky_publish = sftp;
                    opts.ftp_risky_publish = ftp;
                }
                Err(reply) => return reply,
            }
        }
        let mut excluded_paths = std::collections::BTreeSet::new();
        if let Some(raw_ex) = body.get("excluded_paths") {
            let Some(arr) = raw_ex.as_array() else {
                return api_error(400, "excluded_paths must be an array of relative paths.");
            };
            if arr.len() > 10_000 {
                return api_error(400, "Too many excluded synchronization items.");
            }
            for item in arr {
                let Some(rel) = item.as_str() else {
                    return api_error(400, "excluded_paths entries must be strings.");
                };
                let trimmed = rel.trim().trim_matches('/');
                if trimmed.is_empty()
                    || trimmed.chars().any(char::is_control)
                    || trimmed.contains('\\')
                    || trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    return api_error(400, "Invalid relative path in excluded_paths.");
                }
                excluded_paths.insert(trimmed.to_string());
            }
        }
        let _guard = self.session_key_lock.lock().expect("session key lock");
        if let Err(error) = self.load_sync_state(&host_key, &local_root, &planner_remote_root) {
            return api_error(500, error);
        }
        let job = crate::queue::QueueJob::SyncRun {
            session,
            vault: self.secret_vault.clone(),
            config_dir: config_root,
            host_key,
            local_root: local_root.clone(),
            remote_root: planner_remote_root,
            opts,
            excluded_paths,
        };
        let task_id = self.queue.enqueue(Some(id), "sync", format!("Synchronize {remote_root_raw}"),
            local_root.to_string_lossy().into_owned(), remote_root_raw, 0,
            flag_field(&body, "priority"), job);
        ApiReply { status: 200, payload: json!({"success": true, "task_id": task_id}) }
    }


    pub(crate) async fn queue_transfer_async(&self, body: Value, upload: bool, move_item: bool) -> ApiReply {
        let tab = match self.connected_tab(&body) { Ok(tab) => tab, Err(reply) => return reply };
        let id = tab.id;
        let names = match selected_names(&body) { Ok(names) => names, Err(refusal) => return refusal };
        let requested_preset_raw = text_field(&body, "preset").trim();
        let presets_disabled = requested_preset_raw.eq_ignore_ascii_case("off") || requested_preset_raw.eq_ignore_ascii_case("none");
        // A damaged preset store can contain safety-critical filters or transfer
        // modes. Never silently substitute defaults. An explicit per-request
        // opt-out does not depend on the stored settings.
        let preset_store = if presets_disabled {
            sshboss_engine::presets::TransferPresetStore::default()
        } else {
            match sshboss_engine::presets::TransferPresetStore::load(&self.config_root(), self.secret_vault.as_ref()) {
                Ok(store) => store,
                Err(error) => return api_error(500, format!("Cannot load transfer presets: {error}")),
            }
        };
        let local_dir = match body.get("local_dir").and_then(Value::as_str) {
            Some(path) => match check_local_pane_directory(path, "local_dir") { Ok(path) => path, Err(error) => return api_error(400, error) },
            None => return api_error(400, "Missing local directory"),
        };
        let other_dir = text_field(&body, "remote_dir");
        if other_dir.is_empty() || other_dir.chars().any(char::is_control) { return api_error(400, "Missing remote directory"); }
        let session = tab.remote.clone();
        if !tab.is_local && session.is_none() { return api_error(400, "Not connected"); }
        let capture_upload = flag_field(&body, "capture_upload");
        let overwrite = body.get("overwrite").and_then(Value::as_str).unwrap_or("ask");
        if overwrite != "ask" && overwrite != "overwrite" { return api_error(400, "Unsupported overwrite policy"); }
        if overwrite == "overwrite" {
            // A direct overwrite retry supersedes a retained decision for the
            // same tab, direction and names; otherwise the pending operation
            // would linger and offer a decision for work already queued. The
            // superseded operation's staged copies are released like any other
            // abandoned decision.
            let mut wanted: Vec<&str> = names.iter().map(String::as_str).collect();
            wanted.sort_unstable();
            let direction = if upload { "upload" } else { "download" };
            let stale: Vec<String> = match self.pending_conflicts.lock() {
                Ok(map) => map.iter().filter(|(_, op)| {
                    if op.tab_id != id || op.direction != direction { return false; }
                    let mut have: Vec<&str> = op.jobs.iter().map(|job| job.name.as_str()).collect();
                    have.sort_unstable();
                    have == wanted
                }).map(|(key, _)| key.clone()).collect(),
                Err(_) => Vec::new(),
            };
            for key in stale {
                let superseded = self.pending_conflicts.lock().ok().and_then(|mut map| map.remove(&key));
                if let Some(op) = superseded {
                    for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
                }
            }
        }
        let mut jobs = Vec::new();
        let mut conflicts = Vec::new();
        let mut directory_conflicts = Vec::new();
        let merge_names: std::collections::HashSet<&str> = match body.get("merge_directories") {
            None => std::collections::HashSet::new(),
            Some(Value::Array(items)) if items.iter().all(|item| item.is_string()) => items.iter().filter_map(Value::as_str).collect(),
            _ => return api_error(400, "Invalid directory merge approval"),
        };
        let mut conflict_versions = serde_json::Map::new();
        for name in names.iter().map(String::as_str) {
            let matched_preset: Option<sshboss_engine::presets::TransferPreset> = if presets_disabled {
                None
            } else if !requested_preset_raw.is_empty() && !requested_preset_raw.eq_ignore_ascii_case("auto") {
                match preset_store.find(requested_preset_raw).cloned() {
                    Some(p) => Some(p),
                    None => return api_error(400, format!("There is no transfer preset named '{requested_preset_raw}'.")),
                }
            } else {
                let site_preset_name = tab.spec.as_ref().map(|s| s.preset_name.trim()).unwrap_or("");
                if site_preset_name.eq_ignore_ascii_case("off") || site_preset_name.eq_ignore_ascii_case("none") {
                    None
                } else if !site_preset_name.is_empty() {
                    match preset_store.find(site_preset_name).cloned() {
                        Some(preset) => Some(preset),
                        None => return api_error(400, format!("The site's transfer preset '{site_preset_name}' does not exist; choose a preset or explicitly disable presets.")),
                    }
                } else {
                    let host = tab.spec.as_ref().map(|s| s.session.host.as_str()).unwrap_or("");
                    let user = tab.spec.as_ref().map(|s| s.session.username.as_str()).unwrap_or("");
                    let rdir = body.get("remote_dir").and_then(Value::as_str).unwrap_or(&tab.remote_dir);
                    let ldir = body.get("local_dir").and_then(Value::as_str).unwrap_or(&tab.local_dir);
                    preset_store.match_transfer(host, user, rdir, ldir, name).cloned()
                }
            };
            let append = flag_field(&body, "append");
            let newer_only = body
                .get("newer_only")
                .and_then(Value::as_bool)
                .or_else(|| {
                    if move_item {
                        None
                    } else {
                        matched_preset.as_ref().and_then(|p| p.newer_only)
                    }
                })
                .unwrap_or(false);
            let no_permissions = flag_field(&body, "no_permissions");
            let has_explicit_no_permissions = body.get("no_permissions").is_some();
            let explicit_permissions = match body
                .get("permissions")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => None,
                Some(raw) => {
                    let mut tmp = sshboss_engine::presets::TransferPreset::default();
                    if let Err(error) = tmp.parse_setting("permissions", raw) {
                        return api_error(400, error);
                    }
                    tmp.permissions
                }
            };
            let speed_kb = match body.get("speed") {
                None => matched_preset.as_ref().and_then(|p| p.speed_kbytes_per_sec).unwrap_or(0u64),
                Some(v) => match v.as_u64() {
                    Some(n) if n <= u64::from(MAX_TRANSFER_SPEED_KIB_PER_SEC) => n,
                    _ => return api_error(400, format!("Speed limit must be an integer between 0 and {MAX_TRANSFER_SPEED_KIB_PER_SEC} KiB/s.")),
                },
            };
            let transfer_raw = text_field(&body, "transfer").trim();
            let transfer_mode = match transfer_raw.to_ascii_lowercase().as_str() {
                "" => matched_preset.as_ref().and_then(|p| p.transfer_mode).unwrap_or(sshboss_types::TransferMode::Binary),
                "binary" => sshboss_types::TransferMode::Binary,
                "ascii" => sshboss_types::TransferMode::Ascii,
                "automatic" | "auto" => sshboss_types::TransferMode::Automatic,
                _ => return api_error(400, UNSUPPORTED_TRANSFER_MODE),
            };
            let mask_raw = text_field(&body, "filemask").trim();
            if !mask_raw.is_empty() && move_item {
                return api_error(400, FILE_MASKS_UNSUPPORTED_FOR_MOVES);
            }
            let parsed_mask = if mask_raw.is_empty() {
                if !move_item {
                    match matched_preset.as_ref().filter(|p| !p.mask.is_empty()) {
                        Some(preset) => match sshboss_engine::filemask::FileMask::parse(&preset.mask) {
                            Ok(mask) => mask,
                            Err(error) => return api_error(400, format!("Invalid transfer preset mask: {error}")),
                        },
                        None => sshboss_engine::filemask::FileMask::default(),
                    }
                } else {
                    sshboss_engine::filemask::FileMask::default()
                }
            } else {
                match sshboss_engine::filemask::FileMask::parse(mask_raw) {
                    Ok(mask) => mask,
                    Err(error) => return api_error(400, error),
                }
            };
            let resume_support_raw = text_field(&body, "resumesupport").trim();
            let (parsed_resume_support, explicit_resume_support) = match parse_resume_support_setting(resume_support_raw) {
                Ok(Some(parsed)) => (parsed, true),
                Ok(None) => match matched_preset.as_ref().and_then(|p| p.resume_support) {
                    Some(rs) => (rs, false),
                    None => (sshboss_engine::presets::ResumeSupportMode::On, false),
                },
                Err(error) => return api_error(400, error),
            };
            if move_item && (append || newer_only) {
                return api_error(400, "Moves cannot be combined with append or newer-only filtering.");
            }
            if !tab.is_local {
                let scheme = session.as_ref().unwrap().scheme();
                if matches!(scheme, sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)
                    && explicit_resume_support
                    && !matches!(parsed_resume_support, sshboss_engine::presets::ResumeSupportMode::Off)
                {
                    return api_error(400, "The SCP protocol cannot resume transfers.");
                }
            }
            let is_ftp_upload = upload && !tab.is_local && session.as_ref().is_some_and(|s| s.scheme().is_ftp());
            let ftp_risk_accepted = flag_field(&body, "accept_ftp_rename_risk");
            if is_ftp_upload && !append && !ftp_risk_accepted {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "FTP upload requires confirmation of rename risks", "ftp_rename_risk": true}) };
            }
            let resume = flag_field(&body, "resume");
            if resume && append {
                return api_error(400, "Cannot combine resume and append.");
            }
            if resume && transfer_mode != sshboss_types::TransferMode::Binary {
                return api_error(400, "Verified resume requires binary transfer mode.");
            }
            if resume && matches!(parsed_resume_support, sshboss_engine::presets::ResumeSupportMode::Off) && explicit_resume_support {
                return api_error(400, "Cannot request resume when resume support is disabled.");
            }
            if append {
                if tab.is_local {
                    return api_error(400, "Append is supported only on remote transfers.");
                }
                if upload && !session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes)) {
                    return api_error(400, "Upload append is supported only for SFTP and FTP/FTPS sessions.");
                }
            }
            let best_effort_resume = flag_field(&body, "accept_best_effort_resume_risk");
            if resume && upload && !tab.is_local {
                // The engine can continue a staged SFTP upload only after
                // reading the remote partial back and comparing every byte
                // with the local file's prefix (the script engine's
                // `-resume` + `sftpriskypublish` pairing). Nothing pins
                // either side while the rest uploads, so it needs the same
                // explicit best-effort approval as an FTP/SFTP download
                // resume below. Other protocols keep failing closed: their
                // plain upload has no prefix-verified continuation.
                if session.as_ref().is_none_or(|s| s.scheme() != sshboss_types::ProtocolScheme::Sftp) {
                    return api_error(400, GUI_UPLOAD_RESUME_UNSUPPORTED);
                }
                if !best_effort_resume {
                    return ApiReply { status: 409, payload: json!({"success": false, "error": "SFTP upload resume requires confirmation that the remote partial may not match the local file", "best_effort_resume_risk": true}) };
                }
            }
            if resume && (tab.is_local || session.as_ref().is_none_or(|s| !(keeps_etags(s.scheme()) || s.scheme().is_ftp() || s.scheme() == sshboss_types::ProtocolScheme::Sftp))) {
                return api_error(400, "Verified resume is supported only for SFTP, FTP/FTPS, WebDAV, and S3 file downloads and remote-to-local moves.");
            }
            if resume && !upload && !tab.is_local && session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes)) && !best_effort_resume {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "FTP/SFTP resume requires confirmation of source-change risk", "best_effort_resume_risk": true}) };
            }
            let local = match resolve_contained(&local_dir, name) { Ok(path) => PathBuf::from(path), Err(error) => return api_error(400, error) };
            // Publication-risk consent is not source-version/delete authority.
            // Refuse before any provider publication or remote source lookup.
            if move_item && !tab.is_local && is_saf_path(&local.to_string_lossy()) {
                return api_error(400, if upload { GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED }
                    else { GRANTED_FOLDER_MOVE_UNSUPPORTED });
            }

            if !upload && !tab.is_local && is_saf_path(&local.to_string_lossy()) && !resume
                && !flag_field(&body, "accept_saf_publication_risk")
            {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
            }
            let other = if tab.is_local {
                let directory = match check_local_pane_directory(other_dir, "other_local_dir") { Ok(path) => path, Err(error) => return api_error(400, error) };
                match resolve_contained(&directory, name) { Ok(path) => path, Err(error) => return api_error(400, error) }
            } else {
                join_remote_path(other_dir, name)
            };
            let (source, destination) = if upload { (local.to_string_lossy().into_owned(), other.clone()) } else { (other.clone(), local.to_string_lossy().into_owned()) };
            if tab.is_local && source == destination { return api_error(400, "Source and destination are the same file"); }
            if tab.is_local && move_item && (is_saf_path(&source) || is_saf_path(&destination)) {
                return api_error(400, GRANTED_FOLDER_MOVE_UNSUPPORTED);
            }

            if tab.is_local && is_saf_path(&destination) && !flag_field(&body, "accept_saf_publication_risk") {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
            }
            let size;
            let exists;
            let is_dir;
            let src_mtime: i64;
            let mut remote_entry_opt: Option<sshboss_types::FileEntry> = None;
            if tab.is_local {
                let (src_is_dir, src_len, mtime_val) = if is_saf_path(&source) || is_saf_path(&destination) {
                    let info = match self.local_fs.stat(&source) {
                        Ok(info) if !info.is_symlink => info,
                        Ok(_) => return api_error(400, "Only regular files and directories are supported"),
                        Err(error) => return api_error(400, error.to_string()),
                    };
                    (info.is_dir, if info.is_dir { 0 } else { info.size }, info.mtime)
                } else {
                    let meta = match std::fs::symlink_metadata(&source) { Ok(meta) if (meta.is_file() || meta.is_dir()) && !meta.file_type().is_symlink() => meta, Ok(_) => return api_error(400, "Only regular files and directories are supported"), Err(error) => return api_error(400, error.to_string()) };
                    let mt = gui_os::stat_extended(Path::new(&source)).map(|s| s.mtime_secs).unwrap_or(0);
                    (meta.is_dir(), if meta.is_dir() { 0 } else { meta.len() }, mt)
                };
                if src_is_dir {
                    let canon_src = std::fs::canonicalize(&source).unwrap_or_else(|_| PathBuf::from(&source));
                    let canon_dst = std::fs::canonicalize(&destination).unwrap_or_else(|_| PathBuf::from(&destination));
                    if canon_dst.starts_with(&canon_src) {
                        return api_error(400, "Cannot copy or move a directory into itself.");
                    }
                }
                is_dir = src_is_dir;
                size = src_len;
                src_mtime = mtime_val;
                exists = if is_saf_path(&destination) { self.local_fs.stat(&destination).is_ok() } else { std::fs::symlink_metadata(&destination).is_ok() };
            } else if upload {
                let local_str = local.to_string_lossy();
                let (src_is_dir, src_len, mtime_val) = if is_saf_path(&local_str) {
                    let info = match self.local_fs.stat(&local_str) {
                        Ok(info) if !info.is_symlink => info,
                        Ok(_) => return api_error(400, "Only regular files and directories can be transferred"),
                        Err(error) => return api_error(400, error.to_string()),
                    };
                    (info.is_dir, if info.is_dir { 0 } else { info.size }, info.mtime)
                } else {
                    let meta = match std::fs::symlink_metadata(&local) { Ok(meta) if (meta.is_file() || meta.is_dir()) && !meta.file_type().is_symlink() => meta, Ok(_) => return api_error(400, "Only regular files and directories can be transferred"), Err(error) => return api_error(400, error.to_string()) };
                    let mt = gui_os::stat_extended(&local).map(|s| s.mtime_secs).unwrap_or(0);
                    (meta.is_dir(), if meta.is_dir() { 0 } else { meta.len() }, mt)
                };
                is_dir = src_is_dir;
                size = src_len;
                src_mtime = mtime_val;
                exists = match session.as_ref().unwrap().stat(&other).await {
                    Ok(Some(entry)) if entry.is_symlink || entry.is_dir != is_dir => return api_error(400, "Destination type conflicts with source or is a symlink"),
                    Ok(entry) => entry.is_some(), Err(error) => return api_error(400, error.to_string()),
                };
            } else {
                let entry = match session.as_ref().unwrap().stat(&other).await { Ok(Some(entry)) if !entry.is_symlink => entry, Ok(_) => return api_error(400, "Only existing files and directories can be transferred"), Err(error) => return api_error(400, error.to_string()) };
                is_dir = entry.is_dir;
                size = if is_dir { 0 } else { entry.size };
                src_mtime = entry.mtime;
                remote_entry_opt = Some(entry);
                exists = if is_saf_path(&local.to_string_lossy()) { self.local_fs.stat(&local.to_string_lossy()).is_ok() } else { std::fs::symlink_metadata(&local).is_ok() };
            }
            if !parsed_mask.is_empty() && !parsed_mask.accepts(name, is_dir, size, src_mtime.max(0) as u64, name) {
                continue;
            }
            if (resume || append) && is_dir { return api_error(400, RESUME_OR_APPEND_FILES_ONLY); }
            if resume && is_saf_path(&local.to_string_lossy()) { return api_error(400, VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS); }
            if is_dir && !move_item {
                let scheme = session.as_ref().map(|s| s.scheme());
                let dav = scheme.is_some_and(sshboss_types::ProtocolScheme::is_webdav);
                if !tab.is_local && dav && !flag_field(&body, "accept_directory_copy_risk") {
                    return ApiReply { status: 409, payload: json!({"success": false, "error": "WebDAV directory copy requires confirmation", "directory_copy_risk": true}) };
                }
                if exists && !merge_names.contains(name) { directory_conflicts.push(name.to_string()); }
            }
            if move_item && exists {
                return api_error(409, "Moves require a new destination; overwriting is not supported.");
            }
            if move_item && !tab.is_local && is_dir && !flag_field(&body, "accept_directory_move_risk") {
                // A folder move is a copy followed by per-child deletion, never
                // one transaction: a child changed concurrently is kept and the
                // move finishes incomplete, and an interrupted run can leave a
                // partial tree or a duplicate. Ask before starting.
                return ApiReply { status: 409, payload: json!({
                    "success": false,
                    "directory_move_risk": true,
                    "error": "Directory move requires confirmation"
                }) };
            }
            if !upload || tab.is_local {
                let conflict = if is_saf_path(&destination) {
                    self.local_fs.stat(&destination).is_ok_and(|info| info.is_symlink || (is_dir && !info.is_dir) || (!is_dir && info.is_dir))
                } else {
                    let target = Path::new(&destination);
                    std::fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_symlink() || (is_dir && !m.is_dir()) || (!is_dir && !m.is_file()))
                };
                if conflict { return api_error(400, "Destination type conflicts with source or is a symlink"); }
            }
            if !is_dir && (is_saf_path(&source) || is_saf_path(&destination)) && size > sshboss_platform::MAX_SAF_DOCUMENT_BYTES {
                return api_error(400, sshboss_platform::saf_document_too_large(name, size));
            }
            if append && !upload && !is_dir && is_saf_path(&destination) {
                if let Ok(existing_dest) = self.local_fs.stat(&destination) {
                    if !existing_dest.is_dir {
                        let combined = existing_dest.size.saturating_add(size);
                        if combined > sshboss_platform::MAX_SAF_DOCUMENT_BYTES {
                            let label = sshboss_platform::saf_display_name(&existing_dest.name, &destination);
                            return api_error(400, sshboss_platform::saf_document_too_large(&label, combined));
                        }
                    }
                }
            }
            let is_dav_upload = !tab.is_local && upload && session.as_ref().unwrap().scheme().is_webdav();
            let is_s3_upload = !tab.is_local && upload && session.as_ref().unwrap().scheme() == sshboss_types::ProtocolScheme::S3;
            let mut conflict_identity: Option<String> = None;
            if exists && !is_dir && !append && overwrite == "ask" {
                conflicts.push(name.to_string());
                // Record which destination the user is about to be asked
                // about. The decision revalidates this identity, and the
                // worker revalidates it again at execution time.
                conflict_identity = if tab.is_local || !upload {
                    queue::local_destination_identity(self.local_fs.as_ref(), &destination)
                } else {
                    match session.as_ref().unwrap().stat(&other).await {
                        Ok(Some(entry)) => Some(queue::destination_identity(entry.size, entry.mtime, entry.is_dir)),
                        _ => None,
                    }
                };
                let tag = if is_dav_upload {
                    match session.as_ref().unwrap().dav_get_etag(&other).await {
                        Ok((tag, false)) => tag,
                        Ok(_) => None,
                        Err(error) => return api_error(400, error.to_string()),
                    }
                } else if is_s3_upload {
                    match session.as_ref().unwrap().s3_get_etag(&other).await {
                        Ok(tag) => tag,
                        Err(error) => return api_error(400, error.to_string()),
                    }
                } else { None };
                if let Some(tag) = tag.filter(|tag| sshboss_proto::valid_strong_etag(tag)) {
                    conflict_versions.insert(name.to_string(), json!(tag));
                }
            }
            // Approval applies only to destinations actually present at enqueue.
            // A different item appearing later must not inherit that approval.
            let allow_overwrite = overwrite == "overwrite" && exists && !is_dir && !append;
            if resume && allow_overwrite { return api_error(400, "Verified resume requires a new local destination."); }
            if resume && upload && !tab.is_local && is_dir {
                return api_error(400, "Upload resume is supported only for individual files.");
            }
            let mut flags = sshboss_engine::transfer::TransferFlags::default();
            flags.resume = resume;
            flags.allow_best_effort_resume = best_effort_resume;
            flags.append = append;
            flags.newer_only = newer_only;
            flags.transfer_mode = transfer_mode;
            flags.file_mask = parsed_mask.clone();
            flags.speed_kbytes_per_sec = if speed_kb == 0 { None } else { Some(speed_kb) };
            flags.permissions = if let Some(perms) = explicit_permissions {
                perms
            } else if no_permissions {
                sshboss_engine::presets::PresetPermissions::Off
            } else if let Some(preset_perms) = matched_preset.as_ref().and_then(|p| p.permissions) {
                if has_explicit_no_permissions
                    && matches!(preset_perms, sshboss_engine::presets::PresetPermissions::Off)
                {
                    sshboss_engine::presets::PresetPermissions::FromFile
                } else {
                    preset_perms
                }
            } else {
                sshboss_engine::presets::PresetPermissions::FromFile
            };
            flags.eol_override = matched_preset.as_ref().and_then(|p| p.eol);
            flags.ftp_risky_publish = is_ftp_upload && !append && ftp_risk_accepted;
            flags.sftp_risky_publish = resume && upload && !tab.is_local
                && session.as_ref().is_some_and(|s| s.scheme() == sshboss_types::ProtocolScheme::Sftp);
            flags.merge_directories = is_dir && exists && merge_names.contains(name);
            let is_scp_sess = session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh));
            flags.resume_support = if is_scp_sess && !explicit_resume_support {
                sshboss_engine::presets::ResumeSupportMode::Off
            } else {
                parsed_resume_support
            };
            flags.explicit_resume_support = explicit_resume_support;
            flags.preserve_time = body
                .get("preserve_time")
                .and_then(Value::as_bool)
                .or_else(|| matched_preset.as_ref().and_then(|p| p.preserve_time))
                .unwrap_or(true);
            flags.preserve_time_dirs = flags.preserve_time
                && body
                    .get("preserve_time_dirs")
                    .and_then(Value::as_bool)
                    .or_else(|| matched_preset.as_ref().and_then(|p| p.preserve_time_dirs))
                    .unwrap_or(false);
            // A directory move captures each child's validator in the worker
            // before copying; only a file has one source validator to pin.
            if (!upload && move_item && !tab.is_local && !is_dir) || (resume && !upload) {
                let sess = session.as_ref().unwrap();
                match sess.scheme() {
                    sshboss_types::ProtocolScheme::S3 => {
                        let tag = match sess.s3_get_etag(&other).await {
                            Ok(Some(tag)) if sshboss_proto::valid_strong_etag(&tag) => tag,
                            Ok(_) => return api_error(400, "S3 moves and verified resume require a strong source ETag."),
                            Err(error) => return api_error(400, error.to_string()),
                        };
                        flags.source_etag = Some(tag);
                    }
                    scheme if scheme.is_webdav() => {
                        let tag = match sess.dav_get_etag(&other).await.map(|(tag, missing)| if missing { None } else { tag }) {
                            Ok(Some(tag)) if sshboss_proto::valid_strong_etag(&tag) => tag,
                            Ok(_) => return api_error(400, "WebDAV moves and verified resume require a strong source ETag."),
                            Err(error) => return api_error(400, error.to_string()),
                        };
                        flags.source_etag = Some(tag);
                    }
                    sshboss_types::ProtocolScheme::Sftp if resume => {
                        let entry = remote_entry_opt.as_ref().expect("remote download entry");
                        flags.source_etag = Some(format!("\"sftp:{}:{}\"", entry.size, entry.mtime));
                    }
                    sshboss_types::ProtocolScheme::Ftp
                    | sshboss_types::ProtocolScheme::Ftps
                    | sshboss_types::ProtocolScheme::Ftpes
                        if resume =>
                    {
                        let entry = remote_entry_opt.as_ref().expect("remote download entry");
                        flags.source_etag = Some(format!("\"ftp:{}:{}\"", entry.size, entry.mtime));
                    }
                    _ => {}
                }
            }
            if allow_overwrite && (is_dav_upload || is_s3_upload) {
                let tag = body.get("conflict_versions").and_then(|v| v.get(name)).and_then(Value::as_str);
                match tag {
                    Some(tag) if sshboss_proto::valid_strong_etag(tag) => flags.overwrite_etag = Some(tag.to_string()),
                    _ => return api_error(400, "Overwrite requires the strong ETag returned with the original conflict."),
                }
            }
            // An explicitly requested capture fails closed with the reason
            // named: it never falls back to an ordinary upload whose outcome
            // could not be reconciled. The option applies to uploads to a
            // remote session; downloads and local-to-local copies ignore it.
            let capture_requested = capture_upload && upload && !tab.is_local;
            let mut capture_target: Option<sshboss_engine::upload_operation::UploadTarget> = None;
            if capture_requested {
                let sess = session.as_ref().unwrap();
                if move_item {
                    return api_error(400, "Captured uploads cannot move the source file. Upload with capture, verify the destination, then delete the source yourself.");
                }
                if sess.scheme() != sshboss_types::ProtocolScheme::S3 {
                    return api_error(400, "Captured uploads are available only for S3 uploads.");
                }
                let scope = match sess.captured_upload_scope() {
                    Some(scope) => scope,
                    None => return api_error(400, "Captured uploads require an S3 session with a verified account scope; this session did not provide one."),
                };
                if is_dir {
                    return api_error(400, "Captured uploads are available only for files.");
                }
                if exists {
                    return api_error(409, "Captured uploads require a new destination; the destination already exists.");
                }
                if append {
                    return api_error(400, "Captured uploads cannot be combined with append.");
                }
                if transfer_mode != sshboss_types::TransferMode::Binary {
                    return api_error(400, "Captured uploads require binary transfer mode.");
                }
                if newer_only {
                    return api_error(400, "Captured uploads cannot be combined with newer-only filtering.");
                }
                if flags.speed_kbytes_per_sec.is_some() {
                    return api_error(400, "Captured uploads do not support a speed limit; clear the speed limit or turn capture off.");
                }
                if size > sshboss_engine::upload_snapshot::MAX_UPLOAD_CAPTURE_BYTES {
                    return api_error(400, format!("Captured uploads are limited to {} bytes; this file is {size} bytes.", sshboss_engine::upload_snapshot::MAX_UPLOAD_CAPTURE_BYTES));
                }
                if is_saf_path(&local.to_string_lossy()) {
                    return api_error(400, "Captured uploads are not supported for Android granted folders.");
                }
                if flag_field(&body, "__cleanup_staging") {
                    return api_error(400, "Captured uploads are not available for staged file-manager or share uploads.");
                }
                let nonce = match sshboss_crypto::random::secure_hex(32) {
                    Ok(nonce) => nonce,
                    Err(error) => return api_error(500, format!("Secure randomness unavailable: {error}")),
                };
                capture_target = Some(sshboss_engine::upload_operation::UploadTarget {
                    session_scope: scope,
                    remote_path: other.clone(),
                    nonce,
                });
            }
            let job = if tab.is_local {
                queue::QueueJob::LocalCopyOrMove {
                    source: PathBuf::from(&source),
                    target: PathBuf::from(&destination),
                    move_item,
                    policy: if allow_overwrite { queue::ConflictPolicy::Overwrite } else { queue::ConflictPolicy::Ask },
                    flags,
                }
            } else if upload {
                if let Some(target) = capture_target {
                    // Persist the encrypted capture before anything is queued,
                    // so an interruption afterwards leaves a record the
                    // recovery panel can reconcile instead of an unowned
                    // remote object. A failure here uploads nothing.
                    let root = self.config_root().join("upload-recovery");
                    let vault: Arc<dyn sshboss_platform::SecretVault> = self.secret_vault.clone();
                    let local_for_capture = local.clone();
                    let target_for_capture = target.clone();
                    let created = tokio::task::spawn_blocking(move || -> Result<sshboss_engine::upload_operation::UploadOperation, String> {
                        sshboss_platform::create_private_dir(&root).map_err(|e| e.to_string())?;
                        let mut file = std::fs::File::open(&local_for_capture)
                            .map_err(|e| format!("Cannot open '{}' for capture: {e}", local_for_capture.display()))?;
                        let snapshot = sshboss_engine::upload_snapshot::UploadSnapshot::capture(
                            &mut file,
                            sshboss_engine::upload_snapshot::MAX_UPLOAD_CAPTURE_BYTES,
                            || false,
                        ).map_err(|e| e.to_string())?;
                        sshboss_engine::upload_recovery::create(&root, &target_for_capture, snapshot, vault)
                    }).await;
                    let operation = match created {
                        Ok(Ok(operation)) => operation,
                        Ok(Err(error)) => return api_error(409, format!("Captured upload record could not be created; nothing was uploaded: {error}")),
                        Err(error) => return api_error(500, format!("Captured upload record worker failed: {error}")),
                    };
                    queue::QueueJob::CapturedUpload {
                        session: session.as_ref().unwrap().clone(),
                        target,
                        operation: Arc::new(tokio::sync::Mutex::new(operation)),
                    }
                } else {
                    let cleanup_staging = flag_field(&body, "__cleanup_staging");
                    queue::QueueJob::RemoteUpload {
                        session: session.as_ref().unwrap().clone(),
                        local_src: local.clone(),
                        remote_dest: other,
                        allow_overwrite,
                        delete_source: move_item,
                        cleanup_path: cleanup_staging.then_some(local),
                        flags,
                    }
                }
            } else {
                queue::QueueJob::RemoteDownload { session: session.as_ref().unwrap().clone(), remote_path: other, local_dest: local, allow_overwrite, delete_source: move_item, flags }
            };
            let conflict_etag = conflict_versions.get(name).and_then(Value::as_str).map(str::to_string);
            jobs.push((name.to_string(), source, destination, size, job, conflict_identity, conflict_etag));
        }
        if !directory_conflicts.is_empty() { return ApiReply { status: 409, payload: json!({"success": false, "error": "Destination exists", "conflicts": conflicts, "directory_conflicts": directory_conflicts, "conflict_versions": conflict_versions}) }; }
        if !conflicts.is_empty() {
            // Retain the prepared jobs for an interactive decision instead of
            // refusing. Nothing is queued or overwritten until the user
            // decides for this operation; the decision revalidates every
            // destination identity before anything is enqueued.
            let op_id = match new_pending_operation_id() {
                Ok(id) => id,
                Err(error) => return api_error(500, error.to_string()),
            };
            let pending_jobs: Vec<PendingConflictJob> = jobs.into_iter().map(|(name, source, destination, size, job, identity, etag)| PendingConflictJob {
                conflict: conflicts.contains(&name),
                name, source, destination, size, job, identity, etag,
            }).collect();
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id.clone(), PendingConflictOperation {
                id: op_id.clone(),
                tab_id: id,
                direction: if upload { "upload".to_string() } else { "download".to_string() },
                priority: flag_field(&body, "priority"),
                created: std::time::Instant::now(),
                jobs: pending_jobs,
            });
            return ApiReply { status: 202, payload: json!({"success": true, "pending_conflict_operation": op_id, "conflicts": conflicts, "conflict_versions": conflict_versions}) };
        }
        if jobs.is_empty() { return api_error(400, "The file mask does not match any of the selected items."); }
        // A drop batch is transferred as a whole: otherwise filtered-out
        // staging files would have no queue owner and could never be cleaned.
        if body.get("__cleanup_staging").and_then(Value::as_bool) == Some(true) && jobs.len() != names.len() {
            return api_error(400, "The transfer settings exclude some dropped items; change the file mask and try again.");
        }
        for (name, source, destination, size, job, _, _) in jobs {
            self.queue.enqueue(Some(id), if upload { "upload" } else { "download" }, name, source, destination, size, flag_field(&body, "priority"), job);
        }
        api_success()
    }


    /// Current identity of the destination a prepared job would write to.
    pub(crate) async fn current_destination_identity(&self, job: &queue::QueueJob, destination: &str) -> Option<String> {
        match job {
            queue::QueueJob::LocalCopyOrMove { target, .. } => queue::local_destination_identity(self.local_fs.as_ref(), &target.to_string_lossy()),
            queue::QueueJob::RemoteDownload { local_dest, .. } => queue::local_destination_identity(self.local_fs.as_ref(), &local_dest.to_string_lossy()),
            queue::QueueJob::RemoteUpload { session, remote_dest, .. } => match session.stat(remote_dest).await {
                Ok(Some(entry)) => Some(queue::destination_identity(entry.size, entry.mtime, entry.is_dir)),
                _ => None,
            },
            _ => queue::local_destination_identity(self.local_fs.as_ref(), destination),
        }
    }

    /// Release the staged copy a retained job owns, if it has one. A pending
    /// decision owns its drop staging until it is applied or abandoned.
    pub(crate) fn cleanup_pending_job(&self, tab_id: u64, job: &queue::QueueJob) {
        if let queue::QueueJob::RemoteUpload { cleanup_path: Some(path), .. } = job {
            self.queue.enqueue(Some(tab_id), "cleanup", "cleanup".to_string(), path.to_string_lossy().into_owned(), String::new(), 0, false, queue::QueueJob::CleanupOnly { path: path.clone() });
        }
    }

    pub(crate) fn drop_pending_for_tab(&self, tab_id: u64) {
        let dropped: Vec<PendingConflictOperation> = match self.pending_conflicts.lock() {
            Ok(mut map) => {
                let ids: Vec<String> = map.iter().filter(|(_, op)| op.tab_id == tab_id).map(|(id, _)| id.clone()).collect();
                ids.into_iter().filter_map(|id| map.remove(&id)).collect()
            }
            Err(_) => return,
        };
        for op in &dropped {
            for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
        }
    }

    pub(crate) fn pending_conflicts_summaries(&self) -> Vec<PendingConflictSummary> {
        let mut map = match self.pending_conflicts.lock() { Ok(map) => map, Err(_) => return Vec::new() };
        // Expired operations release their staged drop copies through the
        // queue's cleanup jobs instead of leaking them.
        let expired_ids: Vec<String> = map.iter()
            .filter(|(_, op)| op.created.elapsed() >= PENDING_CONFLICT_TTL)
            .map(|(id, _)| id.clone()).collect();
        let mut expired = Vec::new();
        for expired_id in expired_ids {
            if let Some(op) = map.remove(&expired_id) { expired.push(op); }
        }
        drop(map);
        for op in &expired {
            for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
        }
        let map = match self.pending_conflicts.lock() { Ok(map) => map, Err(_) => return Vec::new() };
        map.values().map(|op| {
            let conflicts: Vec<String> = op.jobs.iter().filter(|job| job.conflict).map(|job| job.name.clone()).collect();
            let can_rename = op.jobs.iter().filter(|job| job.conflict).all(|job| matches!(job.job, queue::QueueJob::LocalCopyOrMove { .. }));
            PendingConflictSummary {
                operation_id: op.id.clone(),
                tab_id: op.tab_id,
                direction: op.direction.clone(),
                conflicts,
                can_rename,
            }
        }).collect()
    }

    /// Apply an interactive overwrite decision to one retained operation.
    /// The decision is scoped to this operation: it revalidates every
    /// destination identity and the local overlap guards, then queues only
    /// this operation's jobs. A destination that changed since the conflict
    /// was shown keeps the operation pending with refreshed identities.
    pub(crate) async fn handle_conflict_decision(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<ConflictDecisionRequest>(body);
        let op_id = match req.operation_id {
            Some(value) if !value.is_empty() => value,
            _ => return api_error(400, "Missing conflict operation id"),
        };
        let decision = match req.decision {
            Some(value) => value.to_ascii_lowercase(),
            None => return api_error(400, "Missing conflict decision"),
        };
        if !matches!(decision.as_str(), "overwrite" | "skip" | "rename" | "cancel") {
            return api_error(400, "Unsupported conflict decision");
        }
        let mut op = match self.pending_conflicts.lock().expect("pending conflicts").remove(&op_id) {
            Some(op) => op,
            None => return api_error(404, "Unknown or expired conflict operation"),
        };
        if decision == "cancel" {
            for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
            return ApiReply { status: 200, payload: json!({"success": true, "cancelled": true}) };
        }
        if decision == "rename" && op.jobs.iter().any(|pending| pending.conflict && !matches!(pending.job, queue::QueueJob::LocalCopyOrMove { .. })) {
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id, op);
            return api_error(400, "Rename is available only for local-pane copies");
        }
        // Revalidate every conflicted destination against the identity the
        // user was shown. A change refreshes the identity and keeps the
        // operation pending; it never authorizes overwriting the new file.
        let mut changed = false;
        for pending in op.jobs.iter_mut().filter(|pending| pending.conflict) {
            let destination = pending.destination.clone();
            let current = self.current_destination_identity(&pending.job, &destination).await;
            // Compare against owned copies: the destination identity is
            // rewritten below, and matching across a borrow of the field would
            // hold it for the whole match.
            let expected = pending.identity.clone();
            match (current.as_deref(), expected.as_deref()) {
                (Some(current), Some(expected)) if current == expected => {}
                // The identity could not be read when the conflict was shown.
                // Bind the approval to what is there now; the worker revalidates
                // it again before overwriting.
                (Some(current), None) => pending.identity = Some(current.to_string()),
                (None, None) => {}
                _ => {
                    pending.identity = current.clone();
                    changed = true;
                }
            }
        }
        if changed {
            let conflicts: Vec<String> = op.jobs.iter().filter(|job| job.conflict).map(|job| job.name.clone()).collect();
            let mut versions = serde_json::Map::new();
            for pending in op.jobs.iter().filter(|job| job.conflict) {
                if let Some(etag) = &pending.etag { versions.insert(pending.name.clone(), json!(etag)); }
            }
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id.clone(), op);
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Destination changed since the conflict was reported", "conflicts": conflicts, "conflict_versions": versions, "pending_conflict_operation": op_id}) };
        }
        // Overlap and self-copy guards are re-run at decision time: the
        // filesystem may have changed since the jobs were prepared. The refusal
        // is collected first so the operation can be re-inserted without moving
        // it out from under the iteration.
        let mut overlap_error: Option<String> = None;
        for pending in op.jobs.iter().filter(|pending| matches!(pending.job, queue::QueueJob::LocalCopyOrMove { .. })) {
            if let queue::QueueJob::LocalCopyOrMove { source, target, .. } = &pending.job {
                let parent = target.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
                let policy = if decision == "rename" { queue::ConflictPolicy::Rename } else { queue::ConflictPolicy::Overwrite };
                if let Err(error) = queue::check_local_conflicts_and_overlap(std::slice::from_ref(source), &parent, policy) {
                    overlap_error = Some(error.message);
                    break;
                }
            }
        }
        if let Some(message) = overlap_error {
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id, op);
            return api_error(400, message);
        }
        let PendingConflictOperation { tab_id, direction, priority, jobs, .. } = op;
        let mut queued = 0usize;
        let mut skipped = 0usize;
        for pending in jobs {
            let PendingConflictJob { name, source, destination, size, mut job, conflict, identity, etag } = pending;
            if conflict && decision == "skip" {
                self.cleanup_pending_job(tab_id, &job);
                skipped += 1;
                continue;
            }
            if conflict {
                match &mut job {
                    queue::QueueJob::LocalCopyOrMove { policy, flags, .. } => {
                        *policy = if decision == "rename" { queue::ConflictPolicy::Rename } else { queue::ConflictPolicy::Overwrite };
                        if decision == "overwrite" { if let Some(etag) = &etag { flags.overwrite_etag = Some(etag.clone()); } }
                    }
                    queue::QueueJob::RemoteUpload { allow_overwrite, flags, .. } => {
                        *allow_overwrite = true;
                        if let Some(etag) = &etag { flags.overwrite_etag = Some(etag.clone()); }
                    }
                    queue::QueueJob::RemoteDownload { allow_overwrite, flags, .. } => {
                        *allow_overwrite = true;
                        if let Some(etag) = &etag { flags.overwrite_etag = Some(etag.clone()); }
                    }
                    _ => {}
                }
            }
            let task_id = self.queue.enqueue(Some(tab_id), &direction, name, source, destination, size, priority, job);
            if conflict && decision == "overwrite" {
                if let Some(identity) = identity { self.queue.expect_destination(task_id, identity); }
            }
            queued += 1;
        }
        ApiReply { status: 200, payload: json!({"success": true, "queued": queued, "skipped": skipped}) }
    }

    pub(crate) fn handle_list_transfers(&self) -> ApiReply {
        let (transfers, paused) = self.queue.snapshot();
        // Drained here, where the page is already looking and no lock is held:
        // a queue task's dropped XML record is reported through the same channel
        // as a direct GUI record, once, whatever the task's own outcome was.
        if let Some((path, reason)) = self.queue.take_xml_log_failure() {
            self.report_xml_log_failure(&path, &reason);
        }
        let pending_conflicts = self.pending_conflicts_summaries();
        ApiReply::ok(TransfersListResponse {
            transfers,
            paused,
            pending_conflicts,
        })
    }

}

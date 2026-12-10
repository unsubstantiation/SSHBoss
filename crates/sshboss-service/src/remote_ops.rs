//! Remote filesystem, S3, WebDAV, workspace, and keep-up-to-date operations.

use super::*;

impl CommanderService {
    pub(crate) async fn mkdir_remote_async(&self, body: Value) -> ApiReply {
        self.mkdir_remote_async_with_base(body).await
    }

    /// Creates one directory below `remote_dir` (default: the tab's current
    /// directory). A dropped folder tree is built segment by segment through
    /// this, so each level is confirmed before the next one is attempted.
    pub(crate) async fn mkdir_remote_async_with_base(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "Not connected") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_mkdir(body); }
        let name = match body.get("name").and_then(Value::as_str) {
            Some(name) if !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\') && !name.contains(':') && !name.chars().any(char::is_control) => name,
            _ => return api_error(400, "A single valid directory name is required."),
        };
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        if !matches!(
            session.scheme(),
            sshboss_types::ProtocolScheme::Sftp
                | sshboss_types::ProtocolScheme::Scp
                | sshboss_types::ProtocolScheme::Ssh
                | sshboss_types::ProtocolScheme::Ftp
                | sshboss_types::ProtocolScheme::Ftps
                | sshboss_types::ProtocolScheme::Ftpes
                | sshboss_types::ProtocolScheme::Dav
                | sshboss_types::ProtocolScheme::Davs
                | sshboss_types::ProtocolScheme::Webdav
                | sshboss_types::ProtocolScheme::Webdavs
                | sshboss_types::ProtocolScheme::S3
        ) {
            return api_error(501, "Safe directory creation is not supported for this protocol.");
        }
        let base = body.get("remote_dir").and_then(Value::as_str)
            .filter(|dir| !dir.is_empty() && dir.starts_with('/') && !dir.chars().any(char::is_control))
            .unwrap_or(tab.remote_dir.as_str());
        let path = format!("{}/{}", base.trim_end_matches('/'), name);
        match session.mkdir(&path).await {
            Ok(()) => {
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mkdir(&path, Ok(()));
                });
                ApiReply { status: 200, payload: json!({"success": true}) }
            }
            Err(error) => {
                let msg = error.to_string();
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mkdir(&path, Err(&msg));
                });
                api_error(400, format!("Directory creation was not confirmed; the directory may already exist: {error}"))
            }
        }
    }

    pub(crate) async fn remote_properties_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "Not connected") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() { Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected") };
        if tab.is_local { return self.handle_remote_properties(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let calculate_size = body.get("calculate_size").and_then(Value::as_bool).unwrap_or(false);
        let names = match body.get("names").and_then(Value::as_array) { Some(names) if !names.is_empty() && names.len() <= 1000 => names, _ => return api_error(400, "Select at least one item") };
        let mut rows = Vec::new();
        for item in names {
            let name = item.as_str().or_else(|| item.get("name").and_then(Value::as_str));
            let name = match name {
                Some(name) if !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\') && !name.contains(':') && !name.chars().any(char::is_control) => name,
                _ => return api_error(400, "Invalid file name"),
            };
            let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
            match session.stat(&path).await {
                Ok(Some(entry)) => {
                    let is_link = entry.is_symlink;
                    let is_broken = entry.broken_link;
                    let link_target = if is_link {
                        session.readlink(&path).await.ok().unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let mut row = json!(entry);
                    row["path"] = json!(&path);
                    row["is_link"] = json!(is_link);
                    row["is_broken"] = json!(is_broken);
                    row["link_target"] = json!(link_target);
                    if calculate_size && entry.is_dir && !is_link {
                        let (total_size, file_count, dir_count, truncated) =
                            Self::scan_remote_dir_size(session.as_ref(), &path).await;
                        row["total_size"] = json!(total_size);
                        row["file_count"] = json!(file_count);
                        row["dir_count"] = json!(dir_count);
                        row["truncated"] = json!(truncated);
                    }
                    rows.push(row);
                }
                Ok(None) => rows.push(json!({"name": name, "error": "No such item"})),
                Err(error) => rows.push(json!({"name": name, "error": error.to_string()})),
            }
        }
        ApiReply { status: 200, payload: json!({"success": true, "name": rows.first().and_then(|r| r.get("name")).cloned().unwrap_or(json!("")), "properties": rows}) }
    }

    pub(crate) async fn scan_remote_dir_size(
        session: &dyn sshboss_proto::RemoteSession,
        root: &str,
    ) -> (u64, u64, u64, bool) {
        const MAX_DEPTH: usize = 64;
        const MAX_ENTRIES: usize = 25_000;
        let mut total_size = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut scanned = 0usize;
        let mut truncated = false;
        let mut stack: Vec<(String, usize)> = vec![(root.to_string(), 0)];
        while let Some((dir_path, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                truncated = true;
                continue;
            }
            let Ok(children) = session.list_dir(&dir_path).await else {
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
                    let sub = sshboss_engine::filemask::join_remote_path(&dir_path, &child.name);
                    stack.push((sub, depth + 1));
                } else {
                    file_count = file_count.saturating_add(1);
                    total_size = total_size.saturating_add(child.size);
                }
            }
        }
        (total_size, file_count, dir_count, truncated)
    }

    pub(crate) async fn open_workspace_async(&self, body: Value) -> ApiReply {
        let name = body.get("name").and_then(Value::as_str).unwrap_or("");
        let close_existing = body.get("close_existing").and_then(Value::as_bool).unwrap_or(false);
        let path = self.config_root().join("workspaces.json");
        let data = match self.read_workspace_store(&path) {
            Ok(data) => data, Err(error) => return api_error(500, error),
        };
        let workspace = match data.get("workspaces").and_then(|w| w.get(name)) { Some(entry) => entry, None => return api_error(400, format!("No workspace named \"{name}\" exists.")) };
        let entries = match workspace.get("tabs").and_then(Value::as_array) { Some(tabs) if !tabs.is_empty() && tabs.len() <= 100 => tabs, _ => return api_error(400, "Workspace has no valid tabs.") };
        let active = workspace.get("active").and_then(Value::as_u64).unwrap_or(0) as usize;
        let previous_tab_ids: Vec<u64> = if close_existing {
            let g = self.state.lock().expect("state mutex");
            let mut ids: Vec<u64> = g.tabs.keys().copied().chain(g.challenges.keys().copied()).collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        } else {
            Vec::new()
        };
        let mut opened = Vec::new();
        let mut failed = Vec::new();
        let mut challenges = Vec::new();
        let mut active_id = None;
        for (index, entry) in entries.iter().enumerate() {
            let label = entry.get("name").and_then(Value::as_str).unwrap_or("Unnamed tab");
            let local = entry.get("local_dir").and_then(Value::as_str).unwrap_or("");
            let remote = entry.get("remote_dir").and_then(Value::as_str).unwrap_or("");
            let result = match entry.get("kind").and_then(Value::as_str) {
                Some("local") => self.create_local_tab(local.to_string(), remote.to_string()),
                Some("remote") => {
                    match entry.get("site").and_then(Value::as_str).filter(|name| !name.is_empty()) {
                        Some(site) => self.open_tab_async(json!({"site_name": site, "name": label, "session": {"local_dir": local, "initial_dir": remote}})).await,
                        None => api_error(400, "Remote workspace tabs require a saved site."),
                    }
                }
                _ => api_error(400, "Invalid workspace tab type."),
            };
            if result.status == 200 && result.payload["success"] == true {
                if let Some(id) = result.payload["tab"]["id"].as_u64() {
                    if index == active { active_id = Some(id); }
                    opened.push(json!({"name": label, "id": id}));
                } else { failed.push(json!({"name": label, "error": "Opened tab has no ID."})); }
            } else if result.payload["challenge"]["tab"].as_u64().is_some() {
                // Keep the pending challenge alive in `state.challenges` so the UI can
                // present an interactive host-key prompt for each challenged workspace tab
                // via `POST /api/tabs/verify` (or reject it via `POST /api/tabs/close`)
                // without silently approving an unknown or changed SSH host key.
                let mut challenge = result.payload["challenge"].clone();
                challenge["name"] = json!(label);
                challenge["want_active"] = json!(index == active);
                challenges.push(challenge);
            } else {
                failed.push(json!({"name": label, "error": result.payload["error"].as_str().unwrap_or("Cannot open tab")}));
            }
        }
        if close_existing && (!opened.is_empty() || !challenges.is_empty()) {
            for prev_id in previous_tab_ids {
                let _ = self.handle_tabs_close(json!({"tab": prev_id}));
            }
            if active_id.is_none() {
                active_id = opened.first().and_then(|v| v["id"].as_u64());
            }
        }
        if let Some(id) = active_id { self.handle_tabs_select(json!({"tab": id})); }
        ApiReply { status: 200, payload: json!({"success": true, "name": name, "opened": opened, "failed": failed, "challenges": challenges, "active_tab": active_id}) }
    }

    pub(crate) async fn verify_tab_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "Missing challenge tab") };
        let mut tab = match self.state.lock().expect("state mutex").challenges.remove(&id) {
            Some(tab) => tab, None => return api_error(400, "Host-key challenge expired"),
        };
        let fingerprint = body.get("fingerprint").and_then(Value::as_str).unwrap_or("");
        let role = body.get("role").and_then(Value::as_str).unwrap_or("destination");
        if fingerprint != tab.observed_hostkey || role != tab.hostkey_role {
            self.state.lock().expect("state mutex").challenges.insert(id, tab);
            return api_error(400, "Host-key challenge did not match");
        }
        if body.get("remember").and_then(Value::as_bool).unwrap_or(false) {
            let challenge = tab.hostkey_challenge_json();
            let mut parts = fingerprint.split_whitespace();
            let (kind, key) = match (parts.next(), parts.next(), parts.next()) {
                (Some(kind), Some(key), None) => (kind, key),
                _ => {
                    self.state.lock().expect("state mutex").challenges.insert(id, tab);
                    return api_error(400, "Invalid host-key fingerprint");
                }
            };
            let path = self.config_root().join("sshhostkeys");
            let result = sshboss_engine::hostkeys::HostKeyCache::load_protected(&path, self.secret_vault.as_ref()).and_then(|mut cache| {
                cache.upsert(challenge["host"].as_str().unwrap_or(""), challenge["port"].as_u64().unwrap_or(22) as u16, kind, key)?;
                cache.save_protected(&path, self.secret_vault.as_ref())
            });
            if let Err(error) = result {
                self.state.lock().expect("state mutex").challenges.insert(id, tab);
                return api_error(500, error);
            }
        }
        let spec = tab.spec.as_mut().expect("challenge has session settings");
        if role == "tunnel" {
            match spec.session.tunnel.as_mut() { Some(tunnel) => tunnel.hostkey = fingerprint.to_string(), None => return api_error(400, "No tunnel configured") }
        } else if role == "destination" { spec.session.hostkey = fingerprint.to_string(); }
        else { return api_error(400, "Invalid host-key role"); }
        // This is a dial like any other, and the reservation it dials under is
        // the one the challenged dial left in place, so a close has to be able to
        // tell it to stop as well: without a handle here, closing a tab that is
        // waiting on a verified host key would sit out the connection timeout
        // exactly the way closing one that is waiting on a login did.
        self.state
            .lock()
            .expect("state mutex")
            .dial_cancels
            .insert(id, Arc::new(tokio::sync::Notify::new()));
        self.connect_tab(&mut tab).await
    }

    pub(crate) async fn list_remote_async(&self, path: &str) -> ApiReply {
        let query = parse_query(path.split_once('?').map(|(_, q)| q).unwrap_or(""));
        let id = query.get("tab").and_then(|s| parse_tab_id_str(Some(s)));
        let tab = id.and_then(|id| self.state.lock().expect("state mutex").tabs.get(&id).cloned());
        let tab = match tab { Some(tab) => tab, None => return api_error(400, "Not connected") };
        if tab.is_local { return self.handle_remote_list(&query); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let requested = query.get("path").filter(|p| !p.is_empty()).map(String::as_str).unwrap_or(&tab.remote_dir);
        let resolved = match session.realpath(requested).await { Ok(path) => path, Err(error) => return api_error(400, error.to_string()) };
        match session.list_dir(&resolved).await {
            Ok(entries) => {
                if let Some(current) = self.state.lock().expect("state mutex").tabs.get_mut(&tab.id) { current.remote_dir = resolved.clone(); }
                ApiReply { status: 200, payload: json!({"success": true, "path": resolved, "entries": entries}) }
            }
            Err(error) => api_error(400, error.to_string()),
        }
    }

    // Recovery never publishes, reconnects automatically or deletes a remote
    // object. All vault/filesystem work runs on a blocking worker, including
    // persistence surrounding explicitly requested read-only reconciliation.
    pub(crate) async fn upload_recovery_async(&self, body: Value, action: &'static str) -> ApiReply {
        let config = self.config_root();
        let tab_id = match tabs::parse_tab_id_value(body.get("tab")) {
            Some(id) => id, None => return api_error(400, "No active tab"),
        };
        let session = match self.state.lock().expect("state mutex").tabs.get(&tab_id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => match tab.remote {
                Some(session) => session, None => return api_error(400, "Not connected"),
            },
            _ => return api_error(400, "Not connected"),
        };
        let scope = match session.captured_upload_scope() {
            Some(scope) if session.scheme() == sshboss_types::ProtocolScheme::S3 => scope,
            _ => return api_error(400, "Upload recovery requires a connected S3 session with a verified scope."),
        };
        if action != "list" && body.get("confirm").and_then(Value::as_bool) != Some(true) {
            return api_error(400, "Explicit confirmation is required for upload recovery actions.");
        }
        let identity = body.get("identity").and_then(Value::as_str).unwrap_or("").to_string();
        let root = config.join("upload-recovery");
        let service_vault = self.secret_vault.clone();
        // Keep an owned activity permit even if the requesting future is
        // dropped. Never await a second read permit behind a queued writer.
        let activity = match self.config_activity.clone().try_read_owned() {
            Ok(permit) => permit, Err(_) => return api_error(503, "Configuration is busy; try again."),
        };
        let runtime = tokio::runtime::Handle::current();
        let result = tokio::task::spawn_blocking(move || -> Result<Value, String> {
            let _activity = activity;
            if !matches!(service_vault.status(&config), Ok("unlocked")) {
                return Err("Unlock the vault to inspect retained uploads.".into());
            }
            let vault: Arc<dyn sshboss_platform::SecretVault> = service_vault;
            use sshboss_engine::upload_recovery;
            use sshboss_engine::upload_operation::{UploadOperation, PublicationState};
            if action == "list" {
                match std::fs::symlink_metadata(&root) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(json!({"records": []})),
                    Err(error) => return Err(error.to_string()),
                    Ok(_) => {},
                }
                let mut rows = Vec::new();
                for (id, target) in upload_recovery::list(&root, vault.as_ref())? {
                    if target.session_scope != scope { continue; }
                    let status = match UploadOperation::open(&root, &id, vault.clone()) {
                        Ok(operation) => match operation.state() {
                            PublicationState::Prepared => "prepared",
                            PublicationState::Publishing | PublicationState::Unknown => "unknown",
                            PublicationState::Published => "published",
                            PublicationState::DestinationVerified => "destination_verified",
                        },
                        Err(_) => "unavailable",
                    };
                    rows.push(json!({"identity": id, "destination": target.remote_path, "state": status,
                        "can_reconcile": status == "unknown", "can_retire": matches!(status, "published" | "destination_verified")}));
                }
                return Ok(json!({"records": rows}));
            }
            let (target, mut operation) = upload_recovery::open_for_session(&root, &identity, session.as_ref(), vault.clone())?;
            match action {
                "reconcile" => runtime.block_on(async {
                    tokio::time::timeout(std::time::Duration::from_secs(60),
                        operation.reconcile_destination(&target, session.as_ref())).await
                        .map_err(|_| "Upload reconciliation timed out; outcome remains unknown.".to_string())?
                })?,
                "retire" => {
                    operation.retire_confirmed()?;
                    upload_recovery::remove_retired_target(&root, &identity, vault.as_ref())?;
                },
                _ => return Err("Unsupported upload recovery action.".into()),
            }
            Ok(json!({"success": true}))
        }).await;
        match result {
            Ok(Ok(payload)) => ApiReply { status: 200, payload },
            Ok(Err(error)) => api_error(409, error),
            Err(error) => api_error(500, format!("Upload recovery worker failed: {error}")),
        }
    }

    pub(crate) async fn remote_transfer_async(&self, body: Value) -> ApiReply {
        let move_item = match body.get("operation").and_then(Value::as_str) {
            None | Some("copy") => false,
            Some("move") => true,
            _ => return api_error(400, "Unsupported remote transfer operation."),
        };
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() { Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected") };
        let target_id = match body.get("target").and_then(Value::as_str).and_then(|v| v.strip_prefix("tab:")).and_then(|v| v.parse::<u64>().ok()) {
            Some(id) => id, None => return api_error(400, "Select an open destination session.")
        };
        let target_tab = match self.state.lock().expect("state mutex").tabs.get(&target_id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Destination session is not connected")
        };
        let target_session = match target_tab.remote { Some(session) => session, None => return api_error(400, "Destination session is not connected") };
        let same_tab = target_id == id;
        let target_is_ftp = matches!(target_session.scheme(), sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes);
        let ftp_risk_accepted = body.get("accept_ftp_rename_risk").and_then(Value::as_bool).unwrap_or(false);
        if (!same_tab || !move_item) && !matches!(
            target_session.scheme(),
            sshboss_types::ProtocolScheme::Sftp
                | sshboss_types::ProtocolScheme::Scp
                | sshboss_types::ProtocolScheme::Ssh
                | sshboss_types::ProtocolScheme::Ftp
                | sshboss_types::ProtocolScheme::Ftps
                | sshboss_types::ProtocolScheme::Ftpes
                | sshboss_types::ProtocolScheme::Dav
                | sshboss_types::ProtocolScheme::Davs
                | sshboss_types::ProtocolScheme::Webdav
                | sshboss_types::ProtocolScheme::Webdavs
                | sshboss_types::ProtocolScheme::S3
        ) {
            return api_error(501, "Remote transfers are not supported for this destination protocol.");
        }
        if !same_tab && move_item && !body.get("accept_cross_move_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Cross-server move requires confirmation", "cross_move_risk": true}) };
        }
        if (!same_tab || !move_item) && target_is_ftp && !ftp_risk_accepted {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "FTP upload requires confirmation of rename risks", "ftp_rename_risk": true}) };
        }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let source_is_dav = matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs);
        let source_is_sftp = session.scheme() == sshboss_types::ProtocolScheme::Sftp;
        let source_is_scp = matches!(session.scheme(), sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh);
        let source_is_ftp = matches!(session.scheme(), sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes);
        let source_is_s3 = session.scheme() == sshboss_types::ProtocolScheme::S3;
        if !(source_is_dav || source_is_sftp || source_is_scp || source_is_ftp || source_is_s3) {
            return api_error(501, "Remote transfers are not supported for this source protocol.");
        }
        if same_tab && move_item && !source_is_dav && !source_is_s3 && !source_is_sftp && !source_is_scp && !source_is_ftp {
            return api_error(501, "Same-session move is not supported for this protocol.");
        }
        // A mask narrows a copy; ignoring it on a move would move files the
        // user excluded, so the move keeps refusing it.
        let mask = body.get("filemask").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if !mask.is_empty() && move_item {
            return api_error(400, FILE_MASKS_UNSUPPORTED_FOR_MOVES);
        }
        let directory = body.get("directory").and_then(Value::as_str).unwrap_or("");
        if !directory.starts_with('/') || directory.contains("//") || directory.chars().any(char::is_control) || directory.contains('\\') || directory.split('/').any(|part| part == "." || part == "..") {
            return api_error(400, "An absolute remote directory without dot segments is required.");
        }
        let names = match body.get("names").and_then(Value::as_array) { Some(names) if !names.is_empty() && names.len() <= 1000 => names, _ => return api_error(400, "Select at least one file") };
        if !mask.is_empty() && !names.iter().filter_map(Value::as_str).any(|name| sshboss_engine::filemask_matches(&mask, name, false)) {
            return api_error(400, "The mask does not select any of the selected files.");
        }
        let mut jobs = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for value in names {
            let name = match value.as_str() { Some(name) if !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\') && !name.contains(':') && !name.chars().any(char::is_control) => name, _ => return api_error(400, "Invalid file name") };
            if !seen.insert(name) { return api_error(400, "Duplicate file name"); }
            // Outside the mask nothing is copied; the dialog's own text says so.
            if !mask.is_empty() && !sshboss_engine::filemask_matches(&mask, name, false) { continue; }
            let source = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
            let target = format!("{}/{}", directory.trim_end_matches('/'), name);
            if same_tab && source == target { return api_error(400, "Source and destination are the same file."); }
            let (source_entry, tag) = if source_is_dav {
                match session.dav_stat_with_etag(&source).await {
                    Ok((Some(entry), Some(tag))) if !entry.is_symlink && tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => (entry, Some(tag)),
                    Ok(_) => return api_error(400, "WebDAV transfers require an existing resource and a strong source ETag."),
                    Err(error) => return api_error(400, error.to_string()),
                }
            } else if source_is_s3 {
                let entry = match session.stat(&source).await {
                    Ok(Some(entry)) if !entry.is_symlink => entry,
                    Ok(_) => return api_error(400, "S3 transfers require an existing object or prefix."),
                    Err(error) => return api_error(400, error.to_string()),
                };
                if entry.is_dir {
                    (entry, None)
                } else {
                    let tag = match session.s3_get_etag(&source).await {
                        Ok(Some(tag)) if tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => tag,
                        Ok(_) => return api_error(400, "S3 transfers require a strong source ETag."),
                        Err(error) => return api_error(400, error.to_string()),
                    };
                    (entry, Some(tag))
                }
            } else {
                match session.stat(&source).await {
                    Ok(Some(entry)) if !entry.is_symlink => (entry, None),
                    Ok(_) => return api_error(400, "Remote transfers require an existing non-symlink source."),
                    Err(error) => return api_error(400, error.to_string()),
                }
            };
            let is_dir = source_entry.is_dir;
            const MAX_S3_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024 * 1024;
            if (!same_tab || !move_item) && target_session.scheme() == sshboss_types::ProtocolScheme::S3 && source_entry.size > MAX_S3_OBJECT_BYTES {
                return api_error(400, "Remote transfers to S3 cannot exceed 5 TiB per object.");
            }
            // A directory moves only when the server does it in one request
            // that replaces nothing: WebDAV's conditional MOVE, or SFTP's v3
            // rename onto a name that is not there (audit f4bf01d, E2). Every
            // other shape would be a copy followed by a recursive delete, which
            // is the one implementation the move contract forbids.
            let sftp_dir_move = is_dir && move_item && same_tab && source_is_sftp;
            if is_dir && move_item && !source_is_dav && !sftp_dir_move {
                return api_error(501, "Directory moves are server-side within one session, for WebDAV and SFTP only; cross-server and other-protocol directory moves are unsupported.");
            }
            if sftp_dir_move {
                // The destination is asked for before anything is queued, so a
                // taken name is a refusal and not a failed row - and a check
                // that could not be made is refused the same way, because
                // every protocol here answers a missing path with Ok(None).
                match session.stat(&target).await {
                    Ok(Some(_)) => return api_error(409, format!("{target} already exists.")),
                    Ok(None) => {}
                    Err(error) => {
                        return api_error(400, format!("Cannot check whether '{target}' already exists: {error}"))
                    }
                }
            }
            if is_dir && !move_item && source_is_dav && !body.get("accept_directory_copy_risk").and_then(Value::as_bool).unwrap_or(false) {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "Directory copy requires confirmation", "directory_copy_risk": true}) };
            }
            if is_dir && same_tab && target.starts_with(&format!("{source}/")) { return api_error(400, "Cannot move or copy a directory into itself."); }
            if is_dir && move_item && source_is_dav && !body.get("accept_directory_move_risk").and_then(Value::as_bool).unwrap_or(false) {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "Directory move requires confirmation", "directory_move_risk": true}) };
            }
            // Everything else SFTP does here is a copy through this process,
            // which cannot pin the source: that needs the confirmation the page
            // shows. The server-side rename above does not travel and does not
            // copy, so it is not asked to agree to a risk it does not have.
            if source_is_sftp && !sftp_dir_move && !body.get("accept_sftp_copy_risk").and_then(Value::as_bool).unwrap_or(false) {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "SFTP copy requires confirmation", "sftp_copy_risk": true}) };
            }
            let entry = if (same_tab && move_item && source_is_dav) || sftp_dir_move { None } else { Some(source_entry) };
            jobs.push((name.to_string(), source, target, tag, is_dir, entry, sftp_dir_move));
        }
        for (name, source, target, etag, is_dir, entry, sftp_dir_move) in jobs {
            let size = entry.as_ref().map(|entry| entry.size).unwrap_or(0);
            let job = if let Some(source_entry) = entry {
                queue::QueueJob::StagedRemoteTransfer {
                    source_session: session.clone(),
                    target_session: target_session.clone(),
                    target_tab: Some(target_id),
                    source: source.clone(),
                    target: target.clone(),
                    etag,
                    source_entry,
                    move_item,
                    target_ftp_risky_publish: target_is_ftp && ftp_risk_accepted,
                }
            } else if sftp_dir_move {
                queue::QueueJob::SessionMove { session: session.clone(), source: source.clone(), target: target.clone() }
            } else {
                queue::QueueJob::DavMove { session: session.clone(), source: source.clone(), target: target.clone(), etag: etag.expect("WebDAV move preflight requires an ETag"), is_dir }
            };
            self.queue.enqueue(Some(id), if move_item { "move" } else { "copy" }, name, source, target, size, false, job);
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    pub(crate) async fn rename_remote_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() { Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected") };
        if tab.is_local { return self.handle_remote_rename(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        if !matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs) {
            return api_error(501, "Safe remote renaming is currently supported only for WebDAV resources.");
        }
        let valid_name = |name: &str| !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\\') && !name.contains(':') && !name.chars().any(char::is_control);
        let old = body.get("old_name").and_then(Value::as_str).unwrap_or("");
        let new = body.get("new_name").and_then(Value::as_str).unwrap_or("");
        if !valid_name(old) || !valid_name(new) || old == new { return api_error(400, "Select two different single file names."); }
        let from = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), old);
        let to = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), new);
        let (tag, is_dir) = match session.dav_stat_with_etag(&from).await {
            Ok((Some(entry), Some(tag))) if !entry.is_symlink && tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => (tag, entry.is_dir),
            Ok(_) => return api_error(400, "WebDAV rename requires an existing resource and a strong source ETag."),
            Err(error) => return api_error(400, error.to_string()),
        };
        if is_dir && !body.get("accept_directory_move_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Directory move requires confirmation", "directory_move_risk": true}) };
        }
        match session.dav_move_if_match(&from, &to, &tag, is_dir).await {
            Ok(()) => {
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mv_or_cp(false, &from, &to, Ok(()));
                });
                ApiReply { status: 200, payload: json!({"success": true}) }
            }
            Err(error) => {
                let msg = error.to_string();
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mv_or_cp(false, &from, &to, Err(&msg));
                });
                api_error(400, msg)
            }
        }
    }

    /// `chmod` on the active tab. A local tab is the other pane of a local
    /// pair, so it keeps using the local filesystem; a remote tab asks the
    /// server, exactly as the console client's `chmod` does.
    pub(crate) async fn chmod_remote_async(&self, body: Value) -> ApiReply {
        const MAX_CHMOD_DEPTH: usize = 64;
        const MAX_CHMOD_ITEMS: usize = 10_000;
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_chmod(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let names = remote_names(&body);
        if names.is_empty() { return api_error(400, "Select at least one file") }
        if names.len() > 1000 { return api_error(400, "Too many files selected") }
        let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(false);
        // Validate all leaf names and the mode specification before touching any entry.
        let raw_mode = body
            .get("permissions")
            .or_else(|| body.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if let Err(error) = sshboss_engine::filemask::parse_permissions_expr(raw_mode, 0o644, false) {
            return api_error(400, error);
        }
        let mut leaves = Vec::new();
        for name in &names {
            let leaf = match ops::validate_leaf_name(name) { Ok(leaf) => leaf, Err(error) => return api_error(400, error) };
            leaves.push(leaf.to_string());
        }
        let mut failures = Vec::new();
        let mut changed = 0usize;
        for name in leaves {
            let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
            let entry = match session.stat(&path).await {
                Ok(Some(entry)) => entry,
                Ok(None) => { failures.push(format!("{name}: not found")); continue; }
                Err(error) => { failures.push(format!("{name}: {error}")); continue; }
            };
            if entry.is_symlink {
                failures.push(format!("{name}: a symbolic link is changed through its target"));
                continue;
            }
            let mut stack: Vec<(String, sshboss_types::FileEntry, usize)> = vec![(path, entry, 0)];
            while let Some((cur_path, cur_entry, depth)) = stack.pop() {
                if cur_entry.is_symlink {
                    continue;
                }
                if changed >= MAX_CHMOD_ITEMS {
                    failures.push(format!(
                        "{name}: recursive permission limit ({MAX_CHMOD_ITEMS} entries) reached"
                    ));
                    break;
                }
                let current = sshboss_engine::filemask::mode_from_permissions_str(&cur_entry.permissions);
                let mode = match sshboss_engine::filemask::parse_permissions_expr(
                    raw_mode,
                    current,
                    cur_entry.is_dir,
                ) {
                    Ok(mode) => mode,
                    Err(error) => {
                        failures.push(format!("{cur_path}: {error}"));
                        continue;
                    }
                };
                match session.chmod(&cur_path, mode).await {
                    Ok(()) => {
                        changed += 1;
                        self.record_gui_xml_action(&tab.name, |logger| {
                            logger.record_chmod(&cur_path, mode, recursive, Ok(()));
                        });
                    }
                    Err(error) => {
                        let msg = error.to_string();
                        self.record_gui_xml_action(&tab.name, |logger| {
                            logger.record_chmod(&cur_path, mode, recursive, Err(&msg));
                        });
                        failures.push(format!("{cur_path}: {error}"));
                        continue;
                    }
                }
                if recursive && cur_entry.is_dir {
                    if depth >= MAX_CHMOD_DEPTH {
                        failures.push(format!(
                            "{cur_path}: directory nesting limit ({MAX_CHMOD_DEPTH}) exceeded"
                        ));
                        continue;
                    }
                    match session.list_dir(&cur_path).await {
                        Ok(children) => {
                            for child in children {
                                if child.name == "." || child.name == ".." || child.is_symlink {
                                    continue;
                                }
                                let child_path = sshboss_engine::filemask::join_remote_path(
                                    &cur_path,
                                    &child.name,
                                );
                                stack.push((child_path, child, depth + 1));
                            }
                        }
                        Err(error) => {
                            failures.push(format!("{cur_path}: {error}"));
                        }
                    }
                }
            }
        }
        if failures.is_empty() {
            ApiReply {
                status: 200,
                payload: json!({"success": true, "changed": changed}),
            }
        } else {
            ApiReply {
                status: 400,
                payload: json!({"success": false, "changed": changed, "error": failures.join("; ")}),
            }
        }
    }

    pub(crate) async fn s3_list_versions_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote { Some(session) if session.scheme() == sshboss_types::ProtocolScheme::S3 => session, _ => return api_error(400, "S3 object versions require an active S3 session.") };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        match session.s3_list_versions(&path).await {
            Ok(versions) => ApiReply {
                status: 200,
                payload: json!({"success": true, "path": path, "name": name, "versions": versions}),
            },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) async fn s3_version_download_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote { Some(session) if session.scheme() == sshboss_types::ProtocolScheme::S3 => session, _ => return api_error(400, "S3 object versions require an active S3 session.") };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let version_id = body.get("version_id").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if version_id.is_empty() || version_id.chars().any(char::is_control) {
            return api_error(400, "A valid S3 version ID is required.");
        }
        let local_dir = match body.get("local_dir").and_then(Value::as_str) {
            Some(dir) => match check_local_pane_directory(dir, "local_dir") { Ok(p) => p, Err(error) => return api_error(400, error) },
            None => tab.local_dir.clone(),
        };
        let target_leaf = match body.get("target_name").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
            Some(custom) => match ops::validate_leaf_name(custom) { Ok(leaf) => leaf.to_string(), Err(error) => return api_error(400, error) },
            None => name.to_string(),
        };
        let local_dest = match resolve_contained(&local_dir, &target_leaf) {
            Ok(path) => PathBuf::from(path),
            Err(error) => return api_error(400, error),
        };
        let remote_path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        let entry = match session.s3_stat_version(&remote_path, &version_id).await {
            Ok(Some(entry)) if !entry.is_dir && !entry.is_symlink => entry,
            Ok(_) => return api_error(400, "The requested S3 object version does not exist or is not a regular object."),
            Err(error) => return api_error(400, error.to_string()),
        };
        let exists = if is_saf_path(&local_dest.to_string_lossy()) {
            self.local_fs.stat(&local_dest.to_string_lossy()).is_ok()
        } else {
            std::fs::symlink_metadata(&local_dest).is_ok()
        };
        let resume = body.get("resume").and_then(Value::as_bool).unwrap_or(false);
        if resume && is_saf_path(&local_dest.to_string_lossy()) {
            return api_error(400, VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS);
        }
        if resume && exists {
            return api_error(400, "Verified resume requires a new local destination; choose another name or start a fresh download.");
        }
        if is_saf_path(&local_dest.to_string_lossy()) && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
        }
        let overwrite = body.get("overwrite").and_then(Value::as_str).unwrap_or("ask");
        if exists && overwrite != "overwrite" {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Destination exists", "conflicts": [target_leaf]}) };
        }
        let mut flags = sshboss_engine::transfer::TransferFlags::default();
        flags.version_id = Some(version_id.clone());
        flags.resume = resume;
        if resume {
            let tag = match session.s3_get_version_etag(&remote_path, &version_id).await {
                Ok(Some(tag)) if tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => tag,
                Ok(_) => return api_error(400, "Version resume requires a strong source ETag."),
                Err(error) => return api_error(400, error.to_string()),
            };
            flags.source_etag = Some(tag);
        }
        flags.preserve_time = true;
        let dest_str = local_dest.to_string_lossy().into_owned();
        let job = queue::QueueJob::RemoteDownload {
            session,
            remote_path: remote_path.clone(),
            local_dest,
            allow_overwrite: exists && overwrite == "overwrite",
            delete_source: false,
            flags,
        };
        let task_id = self.queue.enqueue(Some(id), "download", format!("{target_leaf} (v:{version_id})"), remote_path, dest_str, entry.size, false, job);
        ApiReply { status: 200, payload: json!({"success": true, "task_id": task_id}) }
    }

    pub(crate) async fn s3_version_delete_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote { Some(session) if session.scheme() == sshboss_types::ProtocolScheme::S3 => session, _ => return api_error(400, "S3 object versions require an active S3 session.") };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let version_id = body.get("version_id").and_then(Value::as_str).unwrap_or("").trim();
        if version_id.is_empty() || version_id.chars().any(char::is_control) {
            return api_error(400, "A valid S3 version ID is required.");
        }
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        match session.s3_remove_version(&path, version_id).await {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) async fn s3_version_restore_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) {
            Some(id) => id,
            None => return api_error(400, "No active tab"),
        };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab,
            _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote {
            Some(session) if session.scheme() == sshboss_types::ProtocolScheme::S3 => session,
            _ => return api_error(400, "S3 object versions require an active S3 session."),
        };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let version_id = body
            .get("version_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if version_id.is_empty() || version_id.chars().any(char::is_control) {
            return api_error(400, "A valid S3 version ID is required.");
        }
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        match session.s3_restore_version(&path, version_id).await {
            Ok(()) => ApiReply {
                status: 200,
                payload: json!({"success": true, "path": path, "name": name, "version_id": version_id}),
            },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) async fn dav_lock_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote {
            Some(session) if matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs) => session,
            _ => return api_error(400, "WebDAV locks require an active WebDAV session."),
        };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        if body.get("action").and_then(Value::as_str) == Some("get") {
            return match session.dav_active_lock_token(&path).await {
                Ok(token) => ApiReply {
                    status: 200,
                    payload: json!({"success": true, "path": path, "token": token}),
                },
                Err(error) => api_error(400, error.to_string()),
            };
        }
        let timeout_secs = body.get("timeout_secs").and_then(Value::as_u64).unwrap_or(300).clamp(1, 86_400) as u32;
        match session.dav_lock(&path, timeout_secs).await {
            Ok(token) => ApiReply { status: 200, payload: json!({"success": true, "path": path, "token": token}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) async fn dav_unlock_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote {
            Some(session) if matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs) => session,
            _ => return api_error(400, "WebDAV locks require an active WebDAV session."),
        };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let token = body.get("token").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if let Some(tok) = token {
            if tok.chars().any(char::is_control) {
                return api_error(400, "Invalid lock token.");
            }
        }
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        match session.dav_unlock(&path, token).await {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true, "path": path}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) async fn dav_property_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote {
            Some(session) if matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs) => session,
            _ => return api_error(400, "WebDAV dead properties require an active WebDAV session."),
        };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let prop_name = body.get("property").and_then(Value::as_str).unwrap_or("").trim();
        if prop_name.is_empty() {
            return api_error(400, "A WebDAV property name is required.");
        }
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        match body.get("action").and_then(Value::as_str).unwrap_or("get") {
            "get" => match session.dav_get_property(&path, prop_name).await {
                Ok(value) => ApiReply { status: 200, payload: json!({"success": true, "path": path, "property": prop_name, "value": value}) },
                Err(error) => api_error(400, error.to_string()),
            },
            "set" => {
                let value = body.get("value").and_then(Value::as_str).unwrap_or("");
                match session.dav_set_property(&path, prop_name, value).await {
                    Ok(()) => ApiReply { status: 200, payload: json!({"success": true, "path": path, "property": prop_name, "value": value}) },
                    Err(error) => api_error(400, error.to_string()),
                }
            }
            "remove" => match session.dav_remove_property(&path, prop_name).await {
                Ok(()) => ApiReply {
                    status: 200,
                    payload: json!({"success": true, "path": path, "property": prop_name, "removed": true}),
                },
                Err(error) => api_error(400, error.to_string()),
            },
            _ => api_error(400, "Unsupported WebDAV property action (expected 'get', 'set', or 'remove')."),
        }
    }

    pub(crate) async fn dav_etag_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote {
            Some(session) if matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs) => session,
            _ => return api_error(400, "WebDAV ETag preconditions require an active WebDAV session."),
        };
        let name = match ops::validate_leaf_name(body.get("name").and_then(Value::as_str).unwrap_or("")) {
            Ok(leaf) => leaf,
            Err(error) => return api_error(400, error),
        };
        let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), name);
        let action = body.get("action").and_then(Value::as_str).unwrap_or("get");
        match action {
            "get" => match session.dav_get_etag(&path).await {
                Ok((etag, missing)) => ApiReply {
                    status: 200,
                    payload: json!({"success": true, "path": path, "etag": etag, "missing": missing}),
                },
                Err(error) => api_error(400, error.to_string()),
            },
            "clear" => match session.dav_set_etag_precondition(&path, None).await {
                Ok(()) => ApiReply {
                    status: 200,
                    payload: json!({"success": true, "path": path, "action": "clear"}),
                },
                Err(error) => api_error(400, error.to_string()),
            },
            "match" | "nomatch" => {
                let raw_etag = body.get("etag").and_then(Value::as_str).unwrap_or("").trim();
                if raw_etag.is_empty() || raw_etag.chars().any(char::is_control) {
                    return api_error(400, "A valid WebDAV entity tag is required.");
                }
                let normalized = sshboss_proto::webdav::dav_entity_tag(raw_etag);
                if normalized == "*" {
                    return api_error(400, "'*' is not a specific WebDAV entity tag.");
                }
                let precondition = if action == "match" {
                    sshboss_proto::webdav::DavEtagPrecondition {
                        if_match: Some(normalized.clone()),
                        if_none_match: None,
                    }
                } else {
                    sshboss_proto::webdav::DavEtagPrecondition {
                        if_match: None,
                        if_none_match: Some(normalized.clone()),
                    }
                };
                match session.dav_set_etag_precondition(&path, Some(precondition)).await {
                    Ok(()) => ApiReply {
                        status: 200,
                        payload: json!({"success": true, "path": path, "action": action, "etag": normalized}),
                    },
                    Err(error) => api_error(400, error.to_string()),
                }
            }
            _ => api_error(400, "Unsupported WebDAV ETag action (expected 'get', 'match', 'nomatch', or 'clear')."),
        }
    }

    /// Starts watching a local directory and copying changes to the destination
    /// (either a remote session or the opposite local directory on a dual-local tab).
    /// It runs as a queue item, so cancelling it is the queue's cancel and a
    /// pause holds it before its next pass.
    pub(crate) async fn keep_up_to_date_async(&self, body: Value) -> ApiReply {
        use sshboss_engine::keepuptodate::KeepUpToDateOptions;
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        let local_root = match check_sync_local_dir(body.get("local_dir").and_then(Value::as_str).unwrap_or("")) {
            Ok(dir) => dir,
            Err(error) => return api_error(400, error),
        };
        let local_is_dir = if is_saf_path(&local_root) {
            self.local_fs.stat(&local_root).is_ok_and(|info| info.is_dir && !info.is_symlink)
        } else {
            Path::new(&local_root).is_dir()
        };
        if !local_is_dir { return api_error(400, "The local directory does not exist.") }
        let (session, job_remote_root, display_dest) = if tab.is_local {
            let right_raw = body
                .get("remote_dir")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&tab.other_local_dir);
            let right_root = match check_sync_local_dir(right_raw) {
                Ok(dir) => dir,
                Err(error) => return api_error(400, error),
            };
            let right_is_dir = if is_saf_path(&right_root) {
                self.local_fs.stat(&right_root).is_ok_and(|info| info.is_dir && !info.is_symlink)
            } else {
                Path::new(&right_root).is_dir()
            };
            if !right_is_dir {
                return api_error(400, "The destination directory does not exist.");
            }
            if local_root == right_root {
                return api_error(400, "Source and destination directories must not be the same.");
            }
            if !is_saf_path(&local_root) && !is_saf_path(&right_root) {
                if let (Ok(cl), Ok(cr)) = (
                    std::fs::canonicalize(&local_root),
                    std::fs::canonicalize(&right_root),
                ) {
                    if cl == cr || cl.starts_with(&cr) || cr.starts_with(&cl) {
                        return api_error(
                            400,
                            "Source and destination directories must not be identical or nested inside one another.",
                        );
                    }
                }
            }
            let local_session: Arc<dyn sshboss_proto::RemoteSession> = Arc::new(
                sshboss_engine::sync_planner::LocalSyncSession::new(
                    right_root.clone(),
                    Arc::clone(&self.local_fs),
                ),
            );
            (local_session, "/".to_string(), right_root)
        } else {
            let session = match tab.remote {
                Some(session) => session,
                None => return api_error(400, "Not connected"),
            };
            let remote_root = match validate_remote_absolute_path(body.get("remote_dir").and_then(Value::as_str).unwrap_or("")) {
                Ok(path) => path,
                Err(error) => return api_error(400, error),
            };
            (session, remote_root.clone(), remote_root)
        };
        if tab.is_local && is_saf_path(&display_dest) && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
        }
        let mask_text = body.get("filemask").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let file_mask = if mask_text.is_empty() {
            sshboss_engine::filemask::FileMask::default()
        } else {
            match sshboss_engine::filemask::FileMask::parse(&mask_text) {
                Ok(mask) => mask, Err(error) => return api_error(400, error),
            }
        };
        let seconds = body.get("interval").and_then(Value::as_u64).unwrap_or(0);
        // The dialogue asks for seconds; the engine works in milliseconds, and
        // a zero interval means "as often as the watcher can".
        let interval_ms = seconds.saturating_mul(1000).clamp(500, 86_400_000);
        let (transfer_mode, preserve_time, speed_kbytes_per_sec) =
            match Self::parse_sync_transfer_options(&body) {
                Ok(parsed) => parsed,
                Err(error) => return api_error(400, error),
            };
        let permissions = match Self::parse_sync_permissions(&body) {
            Ok(perms) => perms,
            Err(error) => return api_error(400, error),
        };
        let delete_obsolete = body
            .get("delete")
            .or_else(|| body.get("delete_obsolete"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let continue_on_error = body
            .get("continue_on_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let opts = KeepUpToDateOptions {
            delete_obsolete,
            continue_on_error,
            interval_ms,
            max_passes: body.get("count").and_then(Value::as_u64).unwrap_or(0).min(u32::MAX as u64) as u32,
            transfer_mode,
            preserve_time,
            permissions,
            speed_kbytes_per_sec,
            file_mask,
            ..KeepUpToDateOptions::default()
        };
        let job = crate::queue::QueueJob::KeepUpToDate {
            session,
            local_root: std::path::PathBuf::from(&local_root),
            remote_root: job_remote_root,
            opts,
        };
        let task_id = self.queue.enqueue(Some(id), "keepuptodate",
            format!("Watch {local_root}"), local_root.clone(), display_dest, 0,
            body.get("priority").and_then(Value::as_bool).unwrap_or(false), job);
        ApiReply { status: 200, payload: json!({"success": true, "task_id": task_id}) }
    }

    /// The properties dialogue sends the mode as `mode`, the permissions
    /// dialogue as `permissions`; both end at the same server call.
    pub(crate) async fn rights_remote_async(&self, mut body: Value) -> ApiReply {
        if let Some(mode) = body.get("mode").and_then(Value::as_str).map(|s| s.to_string()) {
            body["permissions"] = json!(mode);
        }
        self.chmod_remote_async(body).await
    }

    pub(crate) async fn stream_remote_copy_via_temp(
        &self,
        session: &dyn sshboss_proto::RemoteSession,
        from: &str,
        src_entry: &sshboss_types::FileEntry,
        destination: &str,
    ) -> Result<(), String> {
        let stage_base = self.config_root().join("copy-staging");
        sshboss_platform::create_private_dir(&stage_base).map_err(|e| e.to_string())?;
        let mut rnd = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
        let tmp_path = stage_base.join(format!(
            "copy-{}.tmp",
            sshboss_crypto::digests::hex_encode(&rnd)
        ));
        let outcome = async {
            {
                let mut sink = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .await
                    .map_err(|e| e.to_string())?;
                session
                    .download(from, sshboss_proto::TransferRequest::default(), &mut sink, None)
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::io::AsyncWriteExt::flush(&mut sink)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let len = std::fs::metadata(&tmp_path)
                .map(|m| m.len())
                .unwrap_or(src_entry.size);
            let mode = sshboss_engine::filemask::mode_from_permissions_str(&src_entry.permissions);
            let opts = sshboss_proto::TransferRequest {
                preserve_time: src_entry.mtime > 0,
                mtime: (src_entry.mtime > 0).then_some(src_entry.mtime),
                permissions: (mode != 0).then_some(mode),
                ..Default::default()
            };
            let is_ftp = matches!(
                session.scheme(),
                sshboss_types::ProtocolScheme::Ftp
                    | sshboss_types::ProtocolScheme::Ftps
                    | sshboss_types::ProtocolScheme::Ftpes
            );
            let mut reader = tokio::fs::File::open(&tmp_path)
                .await
                .map_err(|e| e.to_string())?;
            if is_ftp {
                session
                    .upload(destination, opts, &mut reader, Some(len), None)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                match session
                    .upload_exclusive(destination, opts.clone(), &mut reader, Some(len), None)
                    .await
                {
                    Ok(_) => {}
                    Err(sshboss_proto::ProtoError::UnsupportedCapability(_, _)) => {
                        let mut fallback_reader = tokio::fs::File::open(&tmp_path)
                            .await
                            .map_err(|e| e.to_string())?;
                        session
                            .upload(destination, opts, &mut fallback_reader, Some(len), None)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Err(err) => return Err(err.to_string()),
                }
            }
            Ok(())
        }
        .await;
        let _ = std::fs::remove_file(&tmp_path);
        outcome
    }

    /// Server-side copy: one source name and an absolute or relative destination path.
    pub(crate) async fn copy_remote_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_copy(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let source = body.get("source").and_then(Value::as_str).unwrap_or("");
        let source = match ops::validate_leaf_name(source) { Ok(leaf) => leaf, Err(error) => return api_error(400, error) };
        let raw_dest = body.get("destination").and_then(Value::as_str).unwrap_or("").trim();
        if raw_dest.is_empty() {
            return api_error(400, "A destination path or file name is required.");
        }
        let dest_ends_slash = raw_dest.ends_with('/') && raw_dest.len() > 1;
        let mut destination = if raw_dest.starts_with('/') {
            match validate_remote_absolute_path(raw_dest) {
                Ok(path) => path,
                Err(error) => return api_error(400, error),
            }
        } else {
            let sub = match ops::validate_relative_subpath(raw_dest) {
                Ok(path) => path.to_string_lossy().replace('\\', "/"),
                Err(error) => return api_error(400, error),
            };
            let joined = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), sub);
            match validate_remote_absolute_path(&joined) {
                Ok(path) => path,
                Err(error) => return api_error(400, error),
            }
        };
        let from = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), source);
        if from == destination { return api_error(400, "Source and destination are the same file.") }
        let src_entry = match session.stat(&from).await {
            Ok(Some(entry)) if entry.is_dir => return api_error(400, "Only a single file can be copied on the server; select the files instead."),
            Ok(Some(entry)) if entry.is_symlink => return api_error(400, "A symbolic link is not copied by name; copy its target."),
            Ok(Some(entry)) => entry,
            Ok(None) => return api_error(400, "The source file does not exist."),
            Err(error) => return api_error(400, error.to_string()),
        };
        // Never replace an existing file from a dialogue that did not say so;
        // copying into an existing directory places the file inside it under its leaf name.
        match session.stat(&destination).await {
            Ok(Some(existing)) if existing.is_dir && !existing.is_symlink => {
                destination = format!("{}/{}", destination.trim_end_matches('/'), source);
                if from == destination {
                    return api_error(400, "Source and destination are the same file.");
                }
                // The outer check below answers a stat it could not make with a
                // refusal; this inner one absorbed it, which read a failure to
                // look as an empty destination and let the copy replace whatever
                // was inside the directory.
                match session.stat(&destination).await {
                    Ok(Some(_)) => return api_error(400, "The destination already exists."),
                    Ok(None) => {}
                    Err(error) => {
                        return api_error(
                            400,
                            format!("Cannot check whether '{destination}' already exists: {error}"),
                        )
                    }
                }
            }
            Ok(Some(_)) => return api_error(400, "The destination already exists."),
            Ok(None) if dest_ends_slash => return api_error(400, "The destination directory does not exist."),
            Ok(None) => {}
            Err(error) => return api_error(400, error.to_string()),
        }
        let copy_outcome = match session.copy_file(&from, &destination).await {
            Ok(()) => Ok(()),
            Err(sshboss_proto::ProtoError::UnsupportedCapability(..)) => {
                self.stream_remote_copy_via_temp(session.as_ref(), &from, &src_entry, &destination)
                    .await
            }
            Err(error) => Err(error.to_string()),
        };
        match copy_outcome {
            Ok(()) => {
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mv_or_cp(true, &from, &destination, Ok(()));
                });
                ApiReply { status: 200, payload: json!({"success": true, "destination": destination}) }
            }
            Err(msg) => {
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mv_or_cp(true, &from, &destination, Err(&msg));
                });
                api_error(400, msg)
            }
        }
    }

    /// Creates a symbolic link next to the selected file.
    pub(crate) async fn link_remote_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local {
            // A local tab's "remote" side is the other local directory: the
            // link is created there with the same rules as the main pane.
            let target = body.get("target").and_then(Value::as_str).unwrap_or("");
            let name = body.get("name").and_then(Value::as_str).unwrap_or("");
            return match create_local_link(&tab.other_local_dir, target, name) {
                Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
                Err(error) => api_error(400, error),
            };
        }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        if !matches!(
            session.scheme(),
            sshboss_types::ProtocolScheme::Sftp
                | sshboss_types::ProtocolScheme::Scp
                | sshboss_types::ProtocolScheme::Ssh
        ) {
            return api_error(501, "Symbolic links can be created only over SFTP or SCP/SSH.");
        }
        let target = body.get("target").and_then(Value::as_str).unwrap_or("");
        let target = match ops::validate_leaf_name(target) { Ok(leaf) => leaf, Err(error) => return api_error(400, error) };
        let name = body.get("name").and_then(Value::as_str).unwrap_or("");
        let name = match ops::validate_leaf_name(name) { Ok(leaf) => leaf, Err(error) => return api_error(400, error) };
        if target == name { return api_error(400, "A link and its target need two different names.") }
        let dir = tab.remote_dir.trim_end_matches('/');
        let link = format!("{dir}/{name}");
        // A check that could not be made is not an empty name: absorbed here it
        // read a transient failure or a directory the account cannot list as
        // "no link there", and handed the name to the server's own symlink call.
        match session.stat(&link).await {
            Ok(Some(_)) => return api_error(400, "The link name already exists."),
            Ok(None) => {}
            Err(error) => {
                return api_error(
                    400,
                    format!("Cannot check whether '{link}' already exists: {error}"),
                )
            }
        }
        // The target is relative to the link's directory, which is what a
        // server-side link means.
        match session.symlink(&target, &link).await {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) fn parse_touch_mtime(body: &Value) -> Result<i64, String> {
        const MIN_EPOCH: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
        const MAX_EPOCH: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
        let check_bounds = |secs: i64| -> Result<i64, String> {
            if (MIN_EPOCH..=MAX_EPOCH).contains(&secs) {
                Ok(secs)
            } else {
                Err("Modification timestamp is out of the supported year range (0001..9999).".to_string())
            }
        };
        match body.get("mtime") {
            Some(Value::Number(n)) => n
                .as_i64()
                .ok_or_else(|| "Invalid modification timestamp.".to_string())
                .and_then(check_bounds),
            Some(Value::String(raw)) => {
                let s = raw.trim();
                if s.is_empty() {
                    return Err("A modification timestamp is required.".to_string());
                }
                if let Ok(secs) = s.parse::<i64>() {
                    return check_bounds(secs);
                }
                let s = s.strip_suffix('Z').or_else(|| s.strip_suffix('z')).unwrap_or(s);
                let (date_part, time_part) = s
                    .split_once('T')
                    .or_else(|| s.split_once('t'))
                    .or_else(|| s.split_once(' '))
                    .ok_or_else(|| "Invalid modification timestamp (expected Unix seconds or YYYY-MM-DDTHH:MM:SS).".to_string())?;
                let mut d_it = date_part.split('-');
                let year: i32 = d_it.next().and_then(|v| v.parse().ok()).ok_or_else(|| "Invalid timestamp year.".to_string())?;
                let month: u32 = d_it.next().and_then(|v| v.parse().ok()).filter(|&m| (1..=12).contains(&m)).ok_or_else(|| "Invalid timestamp month.".to_string())?;
                let day: u32 = d_it.next().and_then(|v| v.parse().ok()).filter(|&d| (1..=31).contains(&d)).ok_or_else(|| "Invalid timestamp day.".to_string())?;
                if d_it.next().is_some() || !(1..=9999).contains(&year) {
                    return Err("Invalid timestamp date.".to_string());
                }
                let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
                let max_day = match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 => if is_leap { 29 } else { 28 },
                    _ => 31,
                };
                if day > max_day {
                    return Err("Invalid calendar day in timestamp.".to_string());
                }
                let time_main = time_part.split('.').next().unwrap_or(time_part);
                let mut t_it = time_main.split(':');
                let hour: u32 = t_it.next().and_then(|v| v.parse().ok()).filter(|&h| h <= 23).ok_or_else(|| "Invalid timestamp hour.".to_string())?;
                let minute: u32 = t_it.next().and_then(|v| v.parse().ok()).filter(|&m| m <= 59).ok_or_else(|| "Invalid timestamp minute.".to_string())?;
                let second: u32 = match t_it.next() {
                    Some(sec_str) => sec_str.parse::<u32>().ok().filter(|&sec| sec <= 59).ok_or_else(|| "Invalid timestamp second.".to_string())?,
                    None => 0,
                };
                if t_it.next().is_some() {
                    return Err("Invalid timestamp time.".to_string());
                }
                // Howard Hinnant's civil-to-days (days from 1970-01-01 UTC).
                let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
                let era = if y >= 0 { y } else { y - 399 } / 400;
                let yoe = (y - era * 400) as u64;
                let mp = if month > 2 { u64::from(month - 3) } else { u64::from(month + 9) };
                let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
                let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
                let days = era * 146_097 + (doe as i64) - 719_468;
                let secs = days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
                check_bounds(secs)
            }
            _ => Err("A modification timestamp is required.".to_string()),
        }
    }

    /// Updates modification timestamps (`set_mtime` / `touch`) on selected remote entries.
    pub(crate) async fn touch_remote_async(&self, body: Value) -> ApiReply {
        const MAX_TOUCH_DEPTH: usize = 64;
        const MAX_TOUCH_ITEMS: usize = 10_000;
        let id = match tabs::parse_tab_id_value(body.get("tab")) {
            Some(id) => id,
            None => return api_error(400, "No active tab"),
        };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab,
            _ => return api_error(400, "Not connected"),
        };
        if tab.is_local {
            return self.handle_remote_touch(body);
        }
        let session = match tab.remote {
            Some(session) => session,
            None => return api_error(400, "Not connected"),
        };
        let mtime = match Self::parse_touch_mtime(&body) {
            Ok(ts) => ts,
            Err(error) => return api_error(400, error),
        };
        let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(false);
        let names = remote_names(&body);
        if names.is_empty() {
            return api_error(400, "Select an item first.");
        }
        if names.len() > 1000 {
            return api_error(400, "Too many files selected");
        }
        let base_dir = tab.remote_dir.trim_end_matches('/');
        let mut postorder_targets: Vec<String> = Vec::new();
        for raw_name in names {
            let leaf = match ops::validate_leaf_name(&raw_name) {
                Ok(leaf) => leaf,
                Err(error) => return api_error(400, error),
            };
            let root_path = if base_dir.is_empty() {
                format!("/{leaf}")
            } else {
                format!("{base_dir}/{leaf}")
            };
            let entry = match session.stat(&root_path).await {
                Ok(Some(entry)) => entry,
                Ok(None) => return api_error(400, format!("No such item: {leaf}")),
                Err(error) => return api_error(400, error.to_string()),
            };
            if entry.is_symlink {
                return api_error(
                    400,
                    format!("{leaf}: symbolic link timestamps are not modified directly"),
                );
            }
            if recursive && entry.is_dir {
                let mut stack: Vec<(String, usize, bool)> = vec![(root_path, 0, false)];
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
                    let children = match session.list_dir(&cur_path).await {
                        Ok(list) => list,
                        Err(error) => return api_error(400, error.to_string()),
                    };
                    stack.push((cur_path.clone(), depth, true));
                    for child in children {
                        if child.name == "." || child.name == ".." || child.is_symlink {
                            continue;
                        }
                        let Ok(child_leaf) = ops::validate_leaf_name(&child.name) else {
                            continue;
                        };
                        let child_path = format!("{}/{}", cur_path.trim_end_matches('/'), child_leaf);
                        if child.is_dir {
                            stack.push((child_path, depth + 1, false));
                        } else {
                            if postorder_targets.len() >= MAX_TOUCH_ITEMS {
                                return api_error(
                                    400,
                                    format!("Recursive timestamp limit ({MAX_TOUCH_ITEMS} entries) reached."),
                                );
                            }
                            postorder_targets.push(child_path);
                        }
                    }
                }
            } else {
                postorder_targets.push(root_path);
            }
        }
        let mut changed = 0usize;
        for target_path in postorder_targets {
            match session.set_mtime(&target_path, mtime).await {
                Ok(()) => {
                    self.record_gui_xml_action(&tab.name, |logger| {
                        logger.record_touch(&target_path, mtime, Ok(()));
                    });
                    changed += 1;
                }
                Err(error) => {
                    let status = match &error {
                        sshboss_proto::ProtoError::UnsupportedCapability(..) => 501,
                        _ => 400,
                    };
                    let msg = error.to_string();
                    self.record_gui_xml_action(&tab.name, |logger| {
                        logger.record_touch(&target_path, mtime, Err(&msg));
                    });
                    return api_error(status, msg);
                }
            }
        }
        ApiReply {
            status: 200,
            payload: json!({"success": true, "changed": changed, "mtime": mtime}),
        }
    }

    /// Checksums of the selected remote files.
    pub(crate) async fn checksum_remote_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_checksum(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let algorithm = match checksum_algorithm(body.get("algorithm").and_then(Value::as_str).unwrap_or("sha-256")) {
            Some(algorithm) => algorithm,
            None => return api_error(400, UNSUPPORTED_CHECKSUM_ALGORITHM),
        };
        let names = remote_names(&body);
        if names.is_empty() { return api_error(400, "Select at least one file") }
        if names.len() > 1000 { return api_error(400, "Too many files selected") }
        let mut results = Vec::new();
        for name in names {
            let leaf = match ops::validate_leaf_name(&name) { Ok(leaf) => leaf, Err(error) => return api_error(400, error) };
            let path = format!("{}/{}", tab.remote_dir.trim_end_matches('/'), leaf);
            // A directory has no checksum; report it per file instead of
            // failing the whole selection.
            let item = match session.checksum(&algorithm, &path).await {
                Ok(hex) => {
                    self.record_gui_xml_action(&tab.name, |logger| {
                        logger.record_checksum(&path, &algorithm, Some(&hex), Ok(()));
                    });
                    json!({"name": leaf, "checksum": hex})
                }
                Err(error) => {
                    let msg = error.to_string();
                    self.record_gui_xml_action(&tab.name, |logger| {
                        logger.record_checksum(&path, &algorithm, None, Err(&msg));
                    });
                    json!({"name": leaf, "error": msg})
                }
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

    pub(crate) fn parse_optional_search_u64(body: &Value, key: &str) -> Result<Option<u64>, String> {
        let Some(val) = body.get(key) else {
            return Ok(None);
        };
        if val.is_null() {
            return Ok(None);
        }
        if let Some(n) = val.as_u64() {
            return Ok(Some(n));
        }
        if let Some(s) = val.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            return trimmed
                .parse::<u64>()
                .map(Some)
                .map_err(|_| format!("Invalid integer value for '{key}'."));
        }
        Err(format!("Invalid integer value for '{key}'."))
    }

    pub(crate) fn parse_optional_search_epoch(
        body: &Value,
        key: &str,
        end_of_day_for_date_only: bool,
    ) -> Result<Option<u64>, String> {
        let Some(val) = body.get(key) else {
            return Ok(None);
        };
        if val.is_null() {
            return Ok(None);
        }
        if let Some(n) = val.as_u64() {
            return Ok(Some(n));
        }
        if let Some(s) = val.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if let Ok(n) = trimmed.parse::<u64>() {
                return Ok(Some(n));
            }
            let base = FileMask::parse_date_criterion_epoch(trimmed)?;
            if end_of_day_for_date_only && trimmed.len() == 10 {
                return Ok(Some(base.saturating_add(86_399)));
            }
            return Ok(Some(base));
        }
        Err(format!("Invalid timestamp value for '{key}'."))
    }

    pub(crate) fn parse_search_filter_bounds(
        body: &Value,
    ) -> Result<Vec<sshboss_engine::filemask::MaskCriterion>, String> {
        use sshboss_engine::filemask::{MaskCriterion, MaskOp};
        let min_size = Self::parse_optional_search_u64(body, "min_size")?;
        let max_size = Self::parse_optional_search_u64(body, "max_size")?;
        if let (Some(min_b), Some(max_b)) = (min_size, max_size) {
            if min_b > max_b {
                return Err("Minimum file size cannot exceed maximum file size.".to_string());
            }
        }
        let modified_after = Self::parse_optional_search_epoch(body, "modified_after", false)?;
        let modified_before = Self::parse_optional_search_epoch(body, "modified_before", true)?;
        if let (Some(after_ts), Some(before_ts)) = (modified_after, modified_before) {
            if after_ts > before_ts {
                return Err(
                    "Modified-after date cannot be later than modified-before date.".to_string(),
                );
            }
        }
        let mut criteria = Vec::new();
        if let Some(bytes) = min_size {
            criteria.push(MaskCriterion::Size {
                op: MaskOp::Ge,
                bytes,
            });
        }
        if let Some(bytes) = max_size {
            criteria.push(MaskCriterion::Size {
                op: MaskOp::Le,
                bytes,
            });
        }
        if let Some(epoch_secs) = modified_after {
            criteria.push(MaskCriterion::Time {
                op: MaskOp::Ge,
                epoch_secs,
            });
        }
        if let Some(epoch_secs) = modified_before {
            criteria.push(MaskCriterion::Time {
                op: MaskOp::Le,
                epoch_secs,
            });
        }
        Ok(criteria)
    }

    /// Recursive search of the remote tree by name mask and/or content.
    pub(crate) async fn search_remote_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_search(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let root = body.get("path").and_then(Value::as_str).filter(|p| !p.is_empty()).unwrap_or(&tab.remote_dir);
        let root = match validate_remote_absolute_path(root) { Ok(path) => path, Err(error) => return api_error(400, error) };
        let mask_spec = body.get("pattern").and_then(Value::as_str).unwrap_or("*");
        let extra_bounds = match Self::parse_search_filter_bounds(&body) {
            Ok(bounds) => bounds,
            Err(error) => return api_error(400, error),
        };
        let mask = match FileMask::parse(mask_spec) {
            Ok(mask) => mask.with_extra_criteria(&extra_bounds),
            Err(error) => return api_error(400, error),
        };
        let contents = body.get("search_contents").and_then(Value::as_bool).unwrap_or(false);
        let query = body.get("content_query").and_then(Value::as_str).unwrap_or("").to_string();
        if contents && query.is_empty() { return api_error(400, "Enter text to search for.") }
        let case_sensitive = body.get("case_sensitive").and_then(Value::as_bool).unwrap_or(false);
        let encoding = body.get("encoding").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        // A name search also matches directories; a content search only files.
        match ops::search_remote_bounded_with_encoding(session.as_ref(), &root, &mask,
            if contents { Some(query.as_str()) } else { None }, case_sensitive, encoding, 500).await
        {
            Ok(stats) => ApiReply { status: 200, payload: json!({
                "success": true,
                "matches": stats.matches,
                "truncated": stats.truncated,
                "scanned": stats.scanned,
                "skipped": stats.skipped,
                "bytes_scanned": stats.bytes_scanned,
            })},
            Err(error) => api_error(400, error),
        }
    }

    /// Renames on any protocol. A same-directory rename is a plain server
    /// `rename`; WebDAV keeps its ETag-checked path so a concurrent change is
    /// still detected, and a directory move that could lose children keeps
    /// asking for the confirmation the dialogue offers.
    /// Deletes the selected entries of the remote panel.
    ///
    /// The pane's own mutation table only reaches a local tab, so a remote
    /// delete used to answer "not implemented" while the button stayed
    /// visible. The session is the same one every other remote operation uses,
    /// and the tree walk is the queue's own: a directory is emptied before it
    /// is removed, a symbolic link is unlinked rather than followed, and the
    /// server's own refusal is reported per name instead of swallowed.
    pub(crate) async fn delete_remote_any_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_delete(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let names: Vec<String> = match body.get("names").and_then(Value::as_array) {
            Some(items) if !items.is_empty() && items.len() <= 1000 => items.iter()
                .filter_map(|item| item.as_str().or_else(|| item.get("name").and_then(Value::as_str)))
                .map(str::to_string)
                .collect(),
            _ => return api_error(400, "Select at least one item"),
        };
        if names.is_empty() { return api_error(400, "Select at least one item"); }
        let directory = body.get("remote_dir").and_then(Value::as_str)
            .filter(|dir| !dir.is_empty())
            .unwrap_or(tab.remote_dir.as_str());
        if directory.chars().any(char::is_control) {
            return api_error(400, "The directory must not contain control characters.");
        }
        // A tree delete walks an unknown number of entries, so it belongs on the
        // queue: a dropped connection then leaves a row that can be retried and
        // continues from what is left, instead of a request that died midway.
        // Asking for it is explicit; a single name keeps the immediate answer.
        if body.get("recursive").and_then(Value::as_bool).unwrap_or(false) {
            let mut queued = Vec::new();
            let mut task_ids = Vec::new();
            let mut rejected = Vec::new();
            for raw in names {
                let name = match ops::validate_leaf_name(&raw) {
                    Ok(name) => name,
                    Err(error) => { rejected.push(json!({"name": raw, "error": error})); continue; }
                };
                let path = format!("{}/{}", directory.trim_end_matches('/'), name);
                let job = queue::QueueJob::RemoteTreeDelete {
                    session: Arc::clone(&session),
                    path: path.clone(),
                    removed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                };
                task_ids.push(self.queue.enqueue(Some(id), "delete", format!("Delete {name}"),
                    path, String::new(), 0, false, job));
                queued.push(name);
            }
            if queued.is_empty() {
                let reason = rejected.iter()
                    .filter_map(|row| row.get("error").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("; ");
                return api_error(400, reason);
            }
            return ApiReply { status: 200, payload: json!({
                "success": true, "queued": queued, "task_ids": task_ids,
                "failed": rejected,
            }) };
        }
        let mut removed = Vec::new();
        let mut failed = Vec::new();
        for raw in names {
            let name = match ops::validate_leaf_name(&raw) {
                Ok(name) => name,
                Err(error) => { failed.push(json!({"name": raw, "error": error})); continue; }
            };
            let path = format!("{}/{}", directory.trim_end_matches('/'), name);
            match queue::delete_remote_recursive_quiet(session.as_ref(), &path).await {
                Ok(()) => {
                    self.add_log(&format!("Deleted '{path}'."), "info");
                    self.record_gui_xml_action(&tab.name, |logger| {
                        logger.record_rm(&path, false, Ok(()));
                    });
                    removed.push(name);
                }
                // A missing top-level item is handled by stat returning None.
                // Never interpret an error string as success: a descendant may
                // have disappeared after earlier children were removed.
                Err(error) => {
                    self.record_gui_xml_action(&tab.name, |logger| {
                        logger.record_rm(&path, false, Err(&error));
                    });
                    failed.push(json!({"name": name, "error": error}));
                }
            }
        }
        if removed.is_empty() && !failed.is_empty() {
            let reason = failed.iter()
                .filter_map(|row| row.get("error").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("; ");
            return api_error(400, reason);
        }
        ApiReply { status: 200, payload: json!({
            "success": true, "deleted": removed, "failed": failed,
        }) }
    }

    pub(crate) async fn rename_remote_any_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_rename(body); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        if matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs) {
            return self.rename_remote_async(body).await;
        }
        let old = match ops::validate_leaf_name(body.get("old_name").and_then(Value::as_str).unwrap_or("")) {
            Ok(name) => name, Err(error) => return api_error(400, error),
        };
        let new = match ops::validate_leaf_name(body.get("new_name").and_then(Value::as_str).unwrap_or("")) {
            Ok(name) => name, Err(error) => return api_error(400, error),
        };
        if old == new { return api_error(400, "Select two different single file names.") }
        let dir = tab.remote_dir.trim_end_matches('/');
        let from = format!("{dir}/{old}");
        let to = format!("{dir}/{new}");
        let entry = match session.stat(&from).await {
            Ok(Some(entry)) => entry,
            Ok(None) => return api_error(400, "The selected item does not exist."),
            Err(error) => return api_error(400, error.to_string()),
        };
        if entry.is_symlink { return api_error(400, "A symbolic link is renamed through its target.") }
        if entry.is_dir && !body.get("accept_directory_move_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({
                "success": false, "directory_move_risk": true,
                "error": "The server may rename a directory without its children being listed first. Continue?"}) };
        }
        // Renaming onto an existing name would replace it on most servers, so the
        // destination is checked first - and a check that could not be made is not
        // a clean destination. The source stat above answers an error with a
        // refusal; this one absorbed it, so a poisoned FTP control connection, an
        // `ls` the server would not run or a transient SFTP failure skipped the
        // guard and let the rename replace whatever was there. Every protocol here
        // answers a missing path with Ok(None), so an Err is always "could not
        // look", including the one session type that has no stat at all - which
        // has no rename either, and now says so before pretending to try.
        match session.stat(&to).await {
            Ok(Some(_)) => return api_error(400, "The new name already exists."),
            Ok(None) => {}
            Err(error) => {
                return api_error(
                    400,
                    format!("Cannot check whether '{to}' already exists: {error}"),
                )
            }
        }
        // SFTP has a request the server refuses on a taken name, so the check
        // above is not the only thing between the rename and a replaced entry
        // there; the other protocols' rename replaces, which is why the check
        // stays for all of them (audit f4bf01d, E2).
        let renamed = if session.scheme() == sshboss_types::ProtocolScheme::Sftp {
            session.rename_no_replace(&from, &to).await
        } else {
            session.rename(&from, &to).await
        };
        match renamed {
            Ok(()) => {
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mv_or_cp(false, &from, &to, Ok(()));
                });
                ApiReply { status: 200, payload: json!({"success": true}) }
            }
            Err(error) => {
                let msg = error.to_string();
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_mv_or_cp(false, &from, &to, Err(&msg));
                });
                api_error(400, msg)
            }
        }
    }

}

//! Full-backup and key/session interchange service handlers.
//!
//! The engine owns the backup formats and transactional restore; the shared
//! key helpers remain in the parent module until vault-key consolidation.
use super::*;

/// Stable, vault-keyed comparison token for the exact saved session store.
/// A keyed token avoids publishing a raw digest of potentially secret data.
fn session_store_revision(root: &Path, vault: &dyn sshboss_platform::SecretVault) -> Result<String, String> {
    let text = SessionStore::read_ini_text(root, vault)?;
    let master = vault.load_master_key(root).map_err(|e| e.to_string())?
        .ok_or_else(|| "Unlock the local vault to review backups.".to_string())?;
    let mut bytes = zeroize::Zeroizing::new(b"sshboss selective import session revision v1\0".to_vec());
    match text {
        Some(text) => { bytes.push(1); bytes.extend_from_slice(text.as_bytes()); }
        None => bytes.push(0),
    }
    Ok(sshboss_crypto::digests::hmac_sha256_hex(&master[..], &bytes))
}

impl CommanderService {
    // Full backup data crosses IPC only as an authenticated encrypted envelope.
    // The GUI uses a smaller bound than the engine to limit WebView allocations.
    /// The exclusive configuration-activity permit must be held when calling
    /// this: it prevents IPC enqueue/retry and new connections between the
    /// check and the subsequent restore. Background work itself is tracked by
    /// the queue until its cleanup has finished.
    pub(super) fn ensure_full_restore_quiescent(&self) -> Result<(), String> {
        if self.queue.has_unfinished_work() {
            return Err("Finish or cancel all queued transfers and synchronization jobs before restoring.".into());
        }
        let state = self.state.lock().map_err(|_| "Configuration state is unavailable.".to_string())?;
        if state.external_edits.values().any(|edit| edit.is_remote)
            || state.tabs.values().any(|tab| tab.connected && !tab.is_local)
            || !state.pending_connections.is_empty()
            || !state.challenges.is_empty()
            || !state.auto_inflight.is_empty()
            || !state.x2go_pending.is_empty()
            || !state.x2go.is_empty()
            || !state.rdp_pending.is_empty()
            || !state.rdp.is_empty()
            || !state.terminals.summaries().is_empty()
        {
            return Err("Disconnect remote sessions, close terminals, and wait for connection attempts to finish before restoring.".into());
        }
        Ok(())
    }

    fn execute_full_backup_restore(
        &self,
        bundle: &sshboss_engine::backup::BackupBundle,
    ) -> Result<(), ApiReply> {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() {
            return Err(api_error(503, error));
        }
        let cfg = self.config_root();
        match self.secret_vault.load_master_key(&cfg) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(api_error(423, "Unlock the local vault before restoring a full backup.")),
            Err(error) => return Err(api_error(500, error.to_string())),
        }
        if let Err(error) = self.ensure_full_restore_quiescent() {
            return Err(api_error(409, error));
        }
        let restore_result = {
            let lock_guard = self.config_lock.lock().expect("config lock mutex");
            let lock = match lock_guard.as_ref() {
                Ok(lock) => lock,
                Err(error) => return Err(api_error(503, error)),
            };
            sshboss_engine::backup::import_backup_transactional(&cfg, bundle, self.secret_vault.as_ref(), lock)
        };
        match restore_result {
            Ok(()) => {
                // The committed bundle is the source just written. Do not
                // replace it with defaults if a post-commit read fails.
                let preferences = bundle.preferences.clone();
                let (xml_path, log_warning) = match Self::resolve_xml_log_path(&cfg, &preferences) {
                    Ok(path) => (path, None),
                    Err(error) => (None, Some(error)),
                };
                self.queue.set_xml_log_path(xml_path);
                self.queue.clear_finished();
                {
                    let mut state = self.state.lock().expect("state mutex");
                    state.preferences = preferences;
                    let removed_tabs: Vec<u64> = state
                        .tabs
                        .iter()
                        .filter_map(|(id, tab)| (!tab.is_local).then_some(*id))
                        .collect();
                    for tab_id in removed_tabs {
                        state.terminals.close_for_tab(tab_id);
                        state.tabs.remove(&tab_id);
                    }
                    if state.active_tab_id.is_some_and(|id| !state.tabs.contains_key(&id)) {
                        state.active_tab_id = state.tabs.keys().min().copied();
                    }
                    state.challenges.clear();
                    state.pending_sites.clear();
                    state.auto_pending.clear();
                    state.auto_retry_at.clear();
                    state.auto_suspended.clear();
                    let live: std::collections::BTreeSet<u64> = state.tabs.keys().copied().collect();
                    state.monitors.retain(&live);
                }
                let stale_temp_dir = cfg.join("tmp").join("unlocked-keys").join(std::process::id().to_string());
                let _ = std::fs::remove_dir_all(stale_temp_dir);
                if let Some(error) = log_warning {
                    self.add_log(&format!("Backup restored, but its transfer log path could not be used: {error}"), "error");
                }
                Ok(())
            }
            Err(error) => {
                if !matches!(sshboss_engine::backup::restore_recovery_required(&cfg), Ok(false)) {
                    self.recovery_gate.store(true, std::sync::atomic::Ordering::Release);
                    let _ = self.secret_vault.lock();
                    return Err(api_error(503, error));
                }
                Err(api_error(400, error))
            }
        }
    }

    /// Caller holds the exclusive configuration activity permit.
    fn execute_container_backup_restore(&self, snapshot: &[u8]) -> Result<(), ApiReply> {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let cfg = self.config_root();
        if !self.secret_vault.supports_session_material_transactions() { return Err(api_error(400, "This desktop container backup cannot be restored by the legacy vault.")); }
        match self.secret_vault.status(&cfg) {
            Ok("unlocked") => {},
            Ok(_) => return Err(api_error(423, "Unlock the local vault before restoring a full backup.")),
            Err(error) => return Err(api_error(500, error.to_string())),
        }
        if let Err(error) = self.ensure_full_restore_quiescent() { return Err(api_error(409, error)); }
        let preview = sshboss_engine::container_credentials::validate_container_snapshot(snapshot).map_err(|e| api_error(400, e))?;
        if let Some(monitor) = preview.monitor { monitor::validate_settings(monitor).map_err(|e| api_error(400, e))?; }
        let log_path = Self::resolve_xml_log_path(&cfg, &preview.preferences).map_err(|e| api_error(400, format!("Invalid backup preferences: {e}")))?;
        match self.secret_vault.restore_container_snapshot(&cfg, snapshot) {
            Ok(true) => {},
            Ok(false) => return Err(api_error(500, "Container restore is unavailable.")),
            Err(error) => {
                // A failure after atomic publication can leave either version on disk.
                // Force a reload instead of continuing with stale in-memory state.
                let _ = self.secret_vault.lock();
                self.queue.set_xml_log_path(None);
                let mut state = self.state.lock().expect("state mutex");
                state.preferences = UserPreferences::default();
                state.auto_retry_at.clear();
                state.auto_suspended.clear();
                return Err(api_error(500, format!("Restore could not be confirmed: {error}. The vault was locked; unlock and inspect it before retrying.")));
            }
        }
        self.queue.set_xml_log_path(log_path);
        self.queue.clear_finished();
        let mut state = self.state.lock().expect("state mutex");
        state.preferences = preview.preferences;
        state.auto_retry_at.clear();
        state.auto_suspended.clear();
        state.auto_pending.clear();
        state.pending_sites.clear();
        state.challenges.clear();
        Ok(())
    }

    /// Caller holds exclusive configuration activity for a coherent snapshot.
    fn portable_review_baseline(&self, root: &Path) -> Result<sshboss_engine::backup_comparison::SecretSnapshot, String> {
        sshboss_engine::backup::portable_review_baseline(root, self.secret_vault.as_ref())
    }

    /// The older key/session endpoint is an alias for the same document codec.
    /// It differs only in which categories are selected for export.
    pub(super) fn handle_portable_key_session_export(&self, mut body: Value) -> ApiReply {
        if body.get("plain_text").and_then(Value::as_bool).unwrap_or(false) {
            zeroize_json_secret_fields(&mut body, &["password"]);
            return api_error(400, "Plain-text backup exports are disabled.");
        }
        let Some(object) = body.as_object_mut() else { return api_error(400, "Invalid backup request."); };
        object.insert("selective".into(), Value::Bool(true));
        self.handle_portable_backup_export(body)
    }

    /// Shared full/selective export endpoint. Selection affects only category
    /// contents; the encrypted format and header are identical for both.
    pub(super) fn handle_portable_backup_export(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<Value, String> {
            if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() { return Err(error.to_string()); }
            let root = self.config_root();
            if self.secret_vault.load_master_key(&root).map_err(|e| e.to_string())?.is_none() { return Err("Unlock the local vault before exporting a backup.".into()); }
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            if body.get("plain_text").and_then(Value::as_bool).unwrap_or(false) { return Err("Plain-text backup exports are disabled.".into()); }
            if let Some(value) = body.get("categories") {
                let categories: std::collections::BTreeSet<String> = value.as_array().ok_or("Backup categories must be a list.")?.iter()
                    .map(|value| value.as_str().map(str::to_owned).ok_or("Invalid backup category."))
                    .collect::<Result<_, _>>()?;
                let read_list = |field: &str| -> Result<Vec<String>, String> {
                    body.get(field).and_then(Value::as_array).ok_or_else(|| format!("{field} must be a list."))?.iter()
                        .map(|v| v.as_str().filter(|s| !s.is_empty() && s.len() <= 1024).map(str::to_owned).ok_or_else(|| format!("Invalid {field} selection.")))
                        .collect()
                };
                let sessions = read_list("sessions")?;
                let keys = read_list("ssh_keys")?;
                let bytes = sshboss_engine::backup::export_configured_portable_document(
                    &root, self.secret_vault.as_ref(), password, &categories, &sessions, &keys,
                )?;
                let filename = offlineotp_vault::timestamped_filename(unix_now_seconds());
                let saved = match body.get("save_dir").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                    Some(dir) => Some(self.write_backup_export_to_dir(dir, &filename, &bytes)?),
                    None => None,
                };
                let mut response = json!({"success": true, "filename": filename, "data_base64": BASE64_STD.encode(&bytes)});
                if let Some(saved) = saved { response["saved_path"] = json!(saved); }
                return Ok(response);
            }
            let mut names = if body.get("selective").and_then(Value::as_bool).unwrap_or(false) {
                parse_name_selection(body.get("sessions"))?.map(|values| values.into_iter().collect::<Vec<_>>())
            } else { None };
            if let Some(names) = names.as_mut() { names.sort(); }
            let selection = if body.get("selective").and_then(Value::as_bool).unwrap_or(false) {
                let include_keys = body.get("include_vault_keys").and_then(Value::as_bool).unwrap_or(names.is_none());
                Some((names.as_deref(), include_keys))
            } else { None };
            let bytes = sshboss_engine::backup::export_portable_document(&root, self.secret_vault.as_ref(), password, selection)?;
            let filename = offlineotp_vault::timestamped_filename(unix_now_seconds());
            let saved = match body.get("save_dir").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                Some(dir) => Some(self.write_backup_export_to_dir(dir, &filename, &bytes)?),
                None => None,
            };
            let mut response = json!({"success": true, "filename": filename, "data_base64": BASE64_STD.encode(&bytes)});
            if let Some(saved) = saved { response["saved_path"] = json!(saved); }
            Ok(response)
        })();
        zeroize_json_secret_fields(&mut body, &["password"]);
        match result {
            Ok(payload) => ApiReply { status: 200, payload },
            Err(error) => api_error(400, error),
        }
    }

    /// Review an authenticated shared document without exposing its values.
    /// This endpoint does not publish changes and is not the old import route.
    pub(super) fn handle_portable_backup_review(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<Value, String> {
            if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() { return Err(error.to_string()); }
            let root = self.config_root();
            let encoded = body.get("data_base64").and_then(Value::as_str).ok_or("Choose an encrypted backup file.")?;
            let limit = sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES + sshboss_engine::portable_backup_envelope::HEADER_LEN + sshboss_engine::portable_backup_envelope::TAG_LEN;
            if encoded.len() > ((limit + 2) / 3) * 4 { return Err("Backup exceeds size limit.".into()); }
            let bytes = zeroize::Zeroizing::new(BASE64_STD.decode(encoded).map_err(|_| "Invalid backup file encoding")?);
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            let review = sshboss_engine::backup::review_portable_document(&root, self.secret_vault.as_ref(), &bytes, password)?;
            Ok(json!({"success": true, "revision": review.revision, "categories": review.categories}))
        })();
        zeroize_json_secret_fields(&mut body, &["password", "data_base64"]);
        match result {
            Ok(payload) => ApiReply { status: 200, payload },
            Err(error) => api_error(400, error),
        }
    }

    /// Apply an explicitly reviewed shared document. The router holds the
    /// exclusive configuration activity permit for the whole operation.
    pub(super) fn handle_portable_backup_commit(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<(), ApiReply> {
            if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() { return Err(api_error(503, error)); }
            self.ensure_full_restore_quiescent().map_err(|error| api_error(409, error))?;
            let root = self.config_root();
            if self.secret_vault.status(&root).map_err(|e| api_error(500, e.to_string()))? != "unlocked" {
                return Err(api_error(423, "Unlock the local vault before restoring a backup."));
            }
            let master = self.secret_vault.load_master_key(&root).map_err(|e| api_error(500, e.to_string()))?
                .ok_or_else(|| api_error(423, "Unlock the local vault before restoring a backup."))?;
            let encoded = body.get("data_base64").and_then(Value::as_str).ok_or_else(|| api_error(400, "Choose an encrypted backup file."))?;
            let limit = sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES + sshboss_engine::portable_backup_envelope::HEADER_LEN + sshboss_engine::portable_backup_envelope::TAG_LEN;
            if encoded.len() > ((limit + 2) / 3) * 4 { return Err(api_error(413, "Backup exceeds size limit.")); }
            let bytes = zeroize::Zeroizing::new(BASE64_STD.decode(encoded).map_err(|_| api_error(400, "Invalid backup file encoding."))?);
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            let incoming = sshboss_engine::portable_backup_document::open(&bytes, password).map_err(|e| api_error(400, e))?;
            let revision = body.get("revision").and_then(Value::as_str).ok_or_else(|| api_error(400, "Review the backup before restoring."))?;
            let choices: std::collections::BTreeMap<String, sshboss_engine::backup_comparison::CategoryChoice> = serde_json::from_value(body.get("choices").cloned().ok_or_else(|| api_error(400, "Choose an action for each category."))?)
                .map_err(|_| api_error(400, "Invalid backup choices."))?;
            let current = self.portable_review_baseline(&root).map_err(|e| api_error(400, e))?;
            let key = sshboss_crypto::SessionMasterKey::from_array(*master);
            let resolved = sshboss_engine::backup_comparison::resolve_reviewed(&current, &incoming, &key, revision, &choices).map_err(|e| api_error(409, e))?;
            // A category choice can create a new preference document. Validate
            // paths before any publication and use the same values afterwards.
            let preferences_bytes = sshboss_engine::backup_comparison::encode_resolved_preferences(&resolved).map_err(|e| api_error(400, e))?
                .ok_or_else(|| api_error(400, "Resolved preferences are missing."))?;
            let preferences: UserPreferences = serde_json::from_slice(&preferences_bytes).map_err(|_| api_error(400, "Invalid resolved preferences."))?;
            let xml_path = Self::resolve_xml_log_path(&root, &preferences).map_err(|e| api_error(400, e))?;
            if self.secret_vault.supports_session_material_transactions() {
                let incoming = sshboss_engine::portable_backup_document::encode(&incoming).map_err(|e| api_error(400, e))?;
                let choices = zeroize::Zeroizing::new(serde_json::to_vec(&choices).map_err(|_| api_error(400, "Invalid backup choices."))?);
                match self.secret_vault.publish_portable_restore(&root, &incoming, revision, &choices) {
                    Ok(true) => {},
                    Ok(false) => return Err(api_error(500, "Portable restore is unavailable.")),
                    Err(error) => {
                        let _ = self.secret_vault.lock();
                        self.queue.set_xml_log_path(None);
                        self.state.lock().expect("state mutex").preferences = UserPreferences::default();
                        return Err(api_error(500, format!("Restore could not be confirmed: {error}. The vault was locked; unlock and inspect it before retrying.")));
                    }
                }
            } else {
                let lock_guard = self.config_lock.lock().expect("config lock mutex");
                let lock = lock_guard.as_ref().map_err(|error| api_error(503, error))?;
                if let Err(error) = sshboss_engine::backup::publish_resolved_core_legacy(&root, &current, &resolved, self.secret_vault.as_ref(), lock) {
                    if !matches!(sshboss_engine::backup::restore_recovery_required(&root), Ok(false)) {
                        self.recovery_gate.store(true, std::sync::atomic::Ordering::Release);
                        let _ = self.secret_vault.lock();
                        return Err(api_error(503, error));
                    }
                    return Err(api_error(400, error));
                }
            }
            self.queue.set_xml_log_path(xml_path);
            self.queue.clear_finished();
            let mut state = self.state.lock().expect("state mutex");
            state.preferences = preferences;
            let removed: Vec<u64> = state.tabs.iter().filter_map(|(id, tab)| (!tab.is_local).then_some(*id)).collect();
            for id in removed { state.terminals.close_for_tab(id); state.tabs.remove(&id); }
            if state.active_tab_id.is_some_and(|id| !state.tabs.contains_key(&id)) { state.active_tab_id = state.tabs.keys().min().copied(); }
            state.challenges.clear();
            state.pending_sites.clear();
            state.auto_pending.clear();
            state.auto_retry_at.clear();
            state.auto_suspended.clear();
            let live: std::collections::BTreeSet<u64> = state.tabs.keys().copied().collect();
            state.monitors.retain(&live);
            Ok(())
        })();
        zeroize_json_secret_fields(&mut body, &["password", "data_base64"]);
        match result {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(reply) => reply,
        }
    }

    pub(super) fn handle_full_backup_import(&self, mut body: Value) -> ApiReply {
        const MAX_BACKUP: usize = 16 * 1024 * 1024;
        const MAX_ENCRYPTED: usize = MAX_BACKUP + 64;
        let result = (|| -> Result<(), ApiReply> {
            if body.get("confirm_replace").and_then(Value::as_bool) != Some(true) {
                return Err(api_error(400, "Confirm replacing current configuration before restoring a full backup."));
            }
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            let encoded = body.get("data_base64").and_then(Value::as_str).unwrap_or("");
            if encoded.is_empty() {
                return Err(api_error(400, "Choose a full backup file first."));
            }
            if encoded.len() > ((MAX_ENCRYPTED + 2) / 3) * 4 {
                return Err(api_error(400, "Full backups are limited to 16 MiB in the GUI."));
            }
            let decoded = zeroize::Zeroizing::new(
                BASE64_STD
                    .decode(encoded.as_bytes())
                    .map_err(|_| api_error(400, "Invalid backup file encoding."))?,
            );
            if decoded.len() > MAX_ENCRYPTED {
                return Err(api_error(400, "Full backups are limited to 16 MiB in the GUI."));
            }
            if self.secret_vault.supports_session_material_transactions() {
                let snapshot = sshboss_engine::backup::open_container_backup(&decoded, password).map_err(|error| api_error(400, error))?;
                self.execute_container_backup_restore(&snapshot)
            } else {
                let bundle = sshboss_engine::backup::open_encrypted_backup(&decoded, password).map_err(|error| api_error(400, error))?;
                self.execute_full_backup_restore(&bundle)
            }
        })();
        if let Some(Value::String(password)) = body.get_mut("password") {
            zeroize::Zeroize::zeroize(password);
        }
        if let Some(Value::String(encoded)) = body.get_mut("data_base64") {
            zeroize::Zeroize::zeroize(encoded);
        }
        match result {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(reply) => reply,
        }
    }

    /// The router holds exclusive configuration activity. Route CLI review
    /// through exactly the same authenticated, secret-free preview as the GUI.
    pub(super) fn exec_cli_backup_review(&self, line: &str) -> ApiReply {
        use std::io::Read;
        let reply_err = |msg: String| ApiReply { status: 200, payload: json!({"success": false, "stdout": "", "stderr": format!("{msg}\n"), "exit_code": 1}) };
        let tokens = match sshboss_engine::script_params::tokenize_script_line(line.trim()) {
            Ok(tokens) if tokens.len() == 3 => tokens,
            _ => return reply_err("Syntax: backup review <file>.".into()),
        };
        let password = match std::env::var("SSHBOSS_BACKUP_PASSWORD") {
            Ok(password) => zeroize::Zeroizing::new(password),
            Err(_) => return reply_err("Set SSHBOSS_BACKUP_PASSWORD to the backup password.".into()),
        };
        let path = PathBuf::from(sshboss_platform::terminal::expand_tilde(&tokens[2]));
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) => return reply_err(format!("Cannot read backup: {error}")),
        };
        let limit = sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES + sshboss_engine::portable_backup_envelope::HEADER_LEN + sshboss_engine::portable_backup_envelope::TAG_LEN;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        if let Err(error) = file.take(limit as u64 + 1).read_to_end(&mut bytes) { return reply_err(format!("Cannot read backup: {error}")); }
        if bytes.len() > limit { return reply_err("Backup exceeds size limit.".into()); }
        let review = self.handle_portable_backup_review(json!({"password": password.as_str(), "data_base64": BASE64_STD.encode(&*bytes)}));
        if review.status != 200 {
            return reply_err(review.payload.get("error").and_then(Value::as_str).unwrap_or("Backup review failed.").to_owned());
        }
        match serde_json::to_string_pretty(&review.payload) {
            Ok(text) => ApiReply { status: 200, payload: json!({"success": true, "stdout": format!("{text}\n"), "stderr": "", "exit_code": 0}) },
            Err(_) => reply_err("Cannot render backup review.".into()),
        }
    }

    /// GUI CLI export runs under the same exclusive activity permit as review.
    pub(super) fn exec_cli_backup_export(&self, line: &str) -> ApiReply {
        let fail = |message: String| ApiReply { status: 200, payload: json!({"success": false, "stdout": "", "stderr": format!("{message}\n"), "exit_code": 1}) };
        let tokens = match sshboss_engine::script_params::tokenize_script_line(line.trim()) {
            Ok(tokens) if tokens.len() == 3 => tokens,
            _ => return fail("Syntax: backup export <file>.".into()),
        };
        let password = match std::env::var("SSHBOSS_BACKUP_PASSWORD") {
            Ok(value) => zeroize::Zeroizing::new(value),
            Err(_) => return fail("Set SSHBOSS_BACKUP_PASSWORD to the backup password.".into()),
        };
        let _guard = self.session_key_lock.lock().expect("session key lock");
        if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() { return fail(error.to_string()); }
        let path = PathBuf::from(sshboss_platform::terminal::expand_tilde(&tokens[2]));
        if let Err(error) = self.secret_vault.validate_container_export_destination(&path) { return fail(error.to_string()); }
        let bytes = match sshboss_engine::backup::export_portable_document(&self.config_root(), self.secret_vault.as_ref(), &password, None) {
            Ok(bytes) => bytes,
            Err(error) => return fail(error),
        };
        if let Err(error) = write_exclusive_private_file(&path, &bytes) { return fail(format!("Cannot export backup: {error}")); }
        ApiReply { status: 200, payload: json!({"success": true, "stdout": format!("Backup exported to '{}'.\n", tokens[2]), "stderr": "", "exit_code": 0}) }
    }

    /// The caller has exclusive configuration activity. Reuse the normal
    /// reviewed commit so quiescence, revision checks and state reload match GUI.
    pub(super) fn exec_cli_backup_import(&self, line: &str) -> ApiReply {
        use std::io::Read;
        let fail = |message: String| ApiReply { status: 200, payload: json!({"success": false, "stdout": "", "stderr": format!("{message}\n"), "exit_code": 1}) };
        let tokens = match sshboss_engine::script_params::tokenize_script_line(line.trim()) {
            Ok(tokens) if tokens.len() == 4 => tokens,
            _ => return fail("Syntax: backup import <file> <decisions.json>. Review the backup and provide explicit category choices.".into()),
        };
        let password = match std::env::var("SSHBOSS_BACKUP_PASSWORD") {
            Ok(value) => zeroize::Zeroizing::new(value),
            Err(_) => return fail("Set SSHBOSS_BACKUP_PASSWORD to the backup password.".into()),
        };
        let read = |name: &str, limit: usize| -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
            let path = PathBuf::from(sshboss_platform::terminal::expand_tilde(name));
            let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            if bytes.len() > limit { return Err("File exceeds size limit.".into()); }
            Ok(bytes)
        };
        let limit = sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES + sshboss_engine::portable_backup_envelope::HEADER_LEN + sshboss_engine::portable_backup_envelope::TAG_LEN;
        let bytes = match read(&tokens[2], limit) { Ok(bytes) => bytes, Err(e) => return fail(format!("Cannot read backup: {e}")) };
        let decisions = match read(&tokens[3], 1024 * 1024) { Ok(bytes) => bytes, Err(e) => return fail(format!("Cannot read backup decisions: {e}")) };
        let decisions: sshboss_engine::backup::PortableBackupDecisions = match serde_json::from_slice(&decisions) {
            Ok(decisions) => decisions,
            Err(_) => return fail("Invalid backup decisions file.".into()),
        };
        let result = self.handle_portable_backup_commit(json!({"password":password.as_str(), "data_base64":BASE64_STD.encode(&*bytes), "revision":decisions.revision, "choices":decisions.choices}));
        if result.status != 200 {
            return fail(result.payload.get("error").and_then(Value::as_str).unwrap_or("Restore failed.").to_owned());
        }
        ApiReply { status: 200, payload: json!({"success": true, "stdout": format!("Backup restored from '{}'.\n", tokens[2]), "stderr": "", "exit_code": 0}) }
    }

    fn write_backup_export_to_dir(&self, save_dir: &str, filename: &str, bytes: &[u8]) -> Result<String, String> {
        let checked_dir = check_local_pane_directory(save_dir, "save_dir")?;
        let dest = resolve_contained(&checked_dir, filename)?;
        if is_saf_path(&dest) {
            // SAF providers do not all offer exclusive create; avoid replacing
            // an existing same-hour backup in the selected directory.
            if self.local_fs.list_dir(&checked_dir).map_err(|e| e.to_string())?.iter().any(|entry| entry.name == filename) {
                return Err("A backup with this name already exists in the selected folder. Choose another folder or rename the existing backup.".into());
            }
            self.local_fs.write_bytes_atomic(&dest, bytes).map_err(|e| e.to_string())?;
        } else {
            self.secret_vault.validate_container_export_destination(Path::new(&dest)).map_err(|e| e.to_string())?;
            write_exclusive_private_file(Path::new(&dest), bytes).map_err(|e| e.to_string())?;
        }
        Ok(dest)
    }

    pub(super) fn handle_full_backup_export(&self, mut body: Value) -> ApiReply {
        const MAX_BACKUP: usize = 16 * 1024 * 1024;
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let cfg = self.config_root();
        let result = (|| -> Result<Value, String> {
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            if self.secret_vault.load_master_key(&cfg).map_err(|e| e.to_string())?.is_none() {
                return Err("Unlock the local vault before using a full backup.".into());
            }
            let bytes = if self.secret_vault.supports_session_material_transactions() {
                let snapshot = self.secret_vault.export_container_snapshot(&cfg).map_err(|e| e.to_string())?.ok_or("Container backup is unavailable")?;
                let preview = sshboss_engine::container_credentials::validate_container_snapshot(&snapshot)?;
                if let Some(monitor) = preview.monitor { monitor::validate_settings(monitor)?; }
                Self::resolve_xml_log_path(&cfg, &preview.preferences)?;
                sshboss_engine::backup::seal_container_backup(&snapshot, password)?
            } else {
                let bundle = sshboss_engine::backup::export_backup(&cfg, self.secret_vault.as_ref())?;
                sshboss_engine::backup::seal_backup(&bundle, password)?
            };
            if bytes.len() > MAX_BACKUP + 64 { return Err("Full backups are limited to 16 MiB in the GUI.".into()); }
            let filename = offlineotp_vault::timestamped_filename(unix_now_seconds());
            let saved_path = match body.get("save_dir").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                Some(dir) => Some(self.write_backup_export_to_dir(dir, &filename, &bytes)?),
                None => None,
            };
            let mut resp = json!({
                "success": true,
                "data_base64": BASE64_STD.encode(&bytes),
                "filename": filename,
            });
            if let Some(saved) = saved_path {
                resp["saved_path"] = json!(saved);
            }
            Ok(resp)
        })();
        if let Some(Value::String(password)) = body.get_mut("password") {
            zeroize::Zeroize::zeroize(password);
        }
        match result {
            Ok(payload) => ApiReply { status: 200, payload },
            Err(error) => api_error(400, error),
        }
    }

    pub(super) fn handle_export_offlineotp_vault(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<ApiReply, ApiReply> {
            let plain_text = body.get("plain_text").and_then(Value::as_bool).unwrap_or(false);
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            if plain_text {
                return Err(api_error(400, "Plain-text backup exports are disabled."));
            }
            if password.is_empty() {
                return Err(api_error(400, "Choose a non-empty backup password."));
            }
            // Optional selection: an explicit array of saved-session names. When
            // present, only those sites (and the SSH keys they reference) are
            // exported; an empty array exports nothing and says so.
            let selection = parse_name_selection(body.get("sessions"))
                .map_err(|error| api_error(400, &error))?;
            let cfg = self.state.lock().expect("m").config_root.clone();
            let store = SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref())
                .map_err(|error| api_error(500, &error))?;
            let include_vault_keys = body.get("include_vault_keys").and_then(Value::as_bool).unwrap_or(selection.is_none());
            if let Some(set) = selection.as_ref() {
                if set.is_empty() && !include_vault_keys {
                    return Err(api_error(400, "Select at least one session to export."));
                }
                for name in body
                    .get("sessions")
                    .and_then(Value::as_array)
                    .map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                    .unwrap_or_default()
                {
                    if store.find(name).is_none() {
                        return Err(api_error(400, &format!("Saved session '{name}' was not found.")));
                    }
                }
            }
            let entries = offlineotp_entries_from_sessions(
                &store,
                &cfg,
                self.secret_vault.as_ref(),
                selection.as_ref(),
                include_vault_keys,
            )
            .map_err(|error| api_error(400, &error))?;
            let unix_seconds = unix_now_seconds();
            let (data, filename) = offlineotp_vault::seal(&entries, password)
                .map(|data| (data, offlineotp_vault::timestamped_filename(unix_seconds)))
                .map_err(|error| api_error(400, &error))?;
            let saved_path = match body.get("save_dir").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                Some(dir) => Some(self.write_backup_export_to_dir(dir, &filename, &data).map_err(|error| api_error(400, &error))?),
                None => None,
            };
            let mut payload = json!({
                "success": true,
                "filename": filename,
                "data_base64": BASE64_STD.encode(&data),
                "entry_count": entries.len(),
            });
            if let Some(saved) = saved_path {
                payload["saved_path"] = json!(saved);
            }
            Ok(ApiReply {
                status: 200,
                payload,
            })
        })();
        zeroize_json_secret_fields(&mut body, &["password"]);
        match result {
            Ok(reply) => reply,
            Err(reply) => reply,
        }
    }

    /// Reads the backup the user picked and lists the sessions it contains,
    /// so the page can show a tick-list without importing anything. Never
    /// returns secret material.
    pub(super) fn handle_scan_key_session_backup(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<ApiReply, ApiReply> {
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            let encoded = body.get("data_base64").and_then(Value::as_str).unwrap_or("");
            if encoded.len() > 22 * 1024 * 1024 {
                return Err(api_error(413, "The key/session backup exceeds the 16 MiB limit."));
            }
            let bytes = zeroize::Zeroizing::new(
                BASE64_STD
                    .decode(encoded.as_bytes())
                    .map_err(|_| api_error(400, "The selected file is not valid base64 data."))?,
            );
            let fingerprint = sshboss_crypto::digests::sha256_hex(&bytes);
            let encrypted = offlineotp_vault::is_encrypted_backup(&bytes);
            if !encrypted {
                return Err(api_error(400, "Only encrypted key/session backups are supported."));
            }
            if password.is_empty() {
                return Err(api_error(400, "Enter the password used to encrypt this backup."));
            }
            let imported = open_key_session_backup(&bytes, password)
                .map_err(|error| api_error(400, &error))?;
            let ignored_entries = imported.ignored_entries;
            let cfg = self.state.lock().expect("m").config_root.clone();
            let existing_names: std::collections::HashSet<String> =
                SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref())
                    .map_err(|error| api_error(500, format!("Cannot inspect existing sessions before backup import: {error}")))?
                    .sites().iter().map(|site| site.name.to_ascii_lowercase()).collect();
            let destination_revision = session_store_revision(&cfg, self.secret_vault.as_ref())
                .map_err(|error| api_error(500, error))?;
            let planned = plan_offlineotp_import(imported, None)
                .map_err(|error| api_error(400, &error))?;
            let entries: Vec<Value> = planned
                .sites
                .iter()
                .map(|candidate| {
                    let other_local_dir = candidate
                        .site
                        .extra_fields
                        .get("other_local_dir")
                        .cloned()
                        .unwrap_or_default();
                    let subline = crate::commander_logic::format_site_subline(
                        candidate.site.protocol.as_str(),
                        &candidate.site.host,
                        candidate.site.port,
                        &candidate.site.username,
                        &candidate.site.local_directory,
                        &other_local_dir,
                    );
                    json!({
                        "name": candidate.site.name,
                        "exists_in_store": existing_names.contains(&candidate.site.name.to_ascii_lowercase()),
                        "protocol": candidate.site.protocol.as_str(),
                        "host": candidate.site.host,
                        "port": candidate.site.port,
                        "username": candidate.site.username,
                        "local_dir": candidate.site.local_directory,
                        "other_local_dir": other_local_dir,
                        "subline": subline,
                        "has_password": candidate.site.password.as_ref().is_some_and(|p| !p.is_empty())
                            || candidate.site.proxy_password.as_ref().is_some_and(|p| !p.is_empty())
                            || (candidate.site.tunnel.enabled
                                && candidate.site.tunnel.password.as_ref().is_some_and(|p| !p.is_empty())),
                        "has_key_passphrase": candidate.site.key_passphrase.as_ref().is_some_and(|p| !p.is_empty())
                            || (candidate.site.tunnel.enabled
                                && candidate.site.tunnel_passphrase.as_ref().is_some_and(|p| !p.is_empty())),
                        "has_ssh_key": candidate.ssh_key.is_some() || candidate.tunnel_key.is_some(),
                    })
                })
                .collect();
            Ok(ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "encrypted": encrypted,
                    "fingerprint": fingerprint,
                    "destination_revision": destination_revision,
                    "entries": entries,
                    "entry_count": entries.len(),
                    "vault_key_count": planned.vault_keys.len(),
                    "ignored_entries": ignored_entries,
                }),
            })
        })();
        zeroize_json_secret_fields(&mut body, &["password", "data_base64"]);
        match result {
            Ok(reply) => reply,
            Err(reply) => reply,
        }
    }

    /// Inspects the backup header (magic marker) in Rust without attempting to
    /// decrypt or scan entries, so the UI knows whether an encryption password
    /// is required before invoking `/api/vault/scan`.
    pub(super) fn handle_inspect_key_session_backup(&self, mut body: Value) -> ApiReply {
        let result = (|| -> Result<ApiReply, ApiReply> {
            let encoded = body.get("data_base64").and_then(Value::as_str).unwrap_or("");
            let limit = sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES
                + sshboss_engine::portable_backup_envelope::HEADER_LEN
                + sshboss_engine::portable_backup_envelope::TAG_LEN;
            if encoded.len() > ((limit + 2) / 3) * 4 {
                return Err(api_error(413, "Backup exceeds size limit."));
            }
            let bytes = zeroize::Zeroizing::new(
                BASE64_STD
                    .decode(encoded.as_bytes())
                    .map_err(|_| api_error(400, "The selected file is not valid base64 data."))?,
            );
            // This is only a syntactic check; review authenticates the header and payload.
            if bytes.len() > limit || !sshboss_engine::portable_backup_envelope::has_header(&bytes) {
                return Err(api_error(400, "Only encrypted SSHBoss backups are supported."));
            }
            Ok(ApiReply { status: 200, payload: json!({ "success": true, "encrypted": true }) })
        })();
        zeroize_json_secret_fields(&mut body, &["data_base64"]);
        match result {
            Ok(reply) => reply,
            Err(reply) => reply,
        }
    }

    /// Summarizes session objects for the export tick-list (`subline`,
    /// `export_has_password`, `export_has_key_passphrase`, `export_has_ssh_key`).
    pub(super) fn handle_summarize_vault_sessions(&self, body: Value) -> ApiReply {
        let sessions = body
            .get("sessions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let summarized: Vec<Value> = sessions
            .into_iter()
            .map(crate::commander_logic::enrich_gui_session_export_summary)
            .collect();
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "sessions": summarized,
            }),
        }
    }

    pub(super) fn handle_import_offlineotp_vault(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<ApiReply, ApiReply> {
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            let encoded = body.get("data_base64").and_then(Value::as_str).unwrap_or("");
            if encoded.len() > 22 * 1024 * 1024 {
                return Err(api_error(413, "The key/session backup exceeds the 16 MiB limit."));
            }
            let bytes = zeroize::Zeroizing::new(
                BASE64_STD
                    .decode(encoded.as_bytes())
                    .map_err(|_| api_error(400, "The selected file is not valid base64 data."))?,
            );
            let actual_fingerprint = sshboss_crypto::digests::sha256_hex(&bytes);
            if let Some(expected_fingerprint) = body
                .get("fingerprint")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                if expected_fingerprint != actual_fingerprint {
                    return Err(api_error(
                        409,
                        "The selected backup file changed since it was read. Read the backup again before importing.",
                    ));
                }
            }
            // Only password-encrypted key/session backups are accepted.
            let encrypted = offlineotp_vault::is_encrypted_backup(&bytes);
            if !encrypted {
                return Err(api_error(400, "Only encrypted key/session backups are supported."));
            }
            if password.is_empty() {
                return Err(api_error(400, "Enter the password used to encrypt this backup."));
            }
            let imported = open_key_session_backup(&bytes, password)
                .map_err(|error| api_error(400, &error))?;
            let mut selection = parse_name_selection(body.get("sessions"))
                .map_err(|error| api_error(400, &error))?;
            let cfg = self.state.lock().expect("m").config_root.clone();
            let existing = SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref())
                .map_err(|error| api_error(500, &error))?;
            let mut replace = body.get("replace").and_then(Value::as_bool).unwrap_or(false);
            let mut explicitly_kept = 0usize;
            if let Some(value) = body.get("session_conflicts") {
                if body.get("fingerprint").and_then(Value::as_str).map(str::trim) != Some(actual_fingerprint.as_str()) {
                    return Err(api_error(409, "Read the selected backup again before importing."));
                }
                let decisions = value.as_object().ok_or_else(|| api_error(400, "Session conflict choices must be an object."))?;
                let expected = body.get("destination_revision").and_then(Value::as_str)
                    .ok_or_else(|| api_error(400, "Read the backup and review the destination before importing."))?;
                let current = session_store_revision(&cfg, self.secret_vault.as_ref()).map_err(|error| api_error(500, error))?;
                if expected != current { return Err(api_error(409, "Saved sessions changed since the backup was read. Read it again.")); }
                let selected = selection.as_mut().ok_or_else(|| api_error(400, "Choose the sessions to import."))?;
                let planned = plan_offlineotp_import(imported.clone(), Some(selected)).map_err(|error| api_error(400, error))?;
                if selected.iter().any(|name| !planned.sites.iter().any(|candidate| &candidate.site.name == name)) {
                    return Err(api_error(400, "A selected session is not present in the backup."));
                }
                let conflicts: std::collections::HashSet<String> = planned.sites.iter()
                    .filter(|candidate| existing.find(&candidate.site.name).is_some())
                    .map(|candidate| candidate.site.name.clone()).collect();
                if decisions.len() != conflicts.len() || decisions.keys().any(|name| !conflicts.contains(name)) {
                    return Err(api_error(400, "Choose what to do for each matching saved session."));
                }
                for (name, decision) in decisions {
                    match decision.as_str() {
                        Some("keep") => { selected.remove(name); explicitly_kept += 1; }
                        Some("import") => {}
                        _ => return Err(api_error(400, "Choose whether to keep or replace each matching session.")),
                    }
                }
                replace = true;
                if selected.is_empty() && planned.vault_keys.is_empty() {
                    return Ok(ApiReply { status: 200, payload: json!({"success":true, "imported":0, "skipped_existing":explicitly_kept, "ignored_entries":planned.ignored}) });
                }
            }
            // Do not let direct API callers bypass the choices required by the
            // review UI. The older `replace` flag alone is not a decision for
            // each matching item. Unreviewed imports remain possible only when
            // there are no selected conflicts.
            if body.get("session_conflicts").is_none() {
                let planned = plan_offlineotp_import(imported.clone(), selection.as_ref())
                    .map_err(|error| api_error(400, error))?;
                if planned.sites.iter().any(|candidate| existing.find(&candidate.site.name).is_some()) {
                    return Err(api_error(409, "Read the backup and choose what to do for each matching saved session."));
                }
            }
            if matches!(selection.as_ref(), Some(set) if set.is_empty())
                && plan_offlineotp_import(imported.clone(), None).map_err(|error| api_error(400, error))?.vault_keys.is_empty() {
                return Err(api_error(400, "Select at least one session to import."));
            }
            let result = if self.secret_vault.supports_session_material_transactions() {
                import_offlineotp_entries(&cfg, existing, imported, self.secret_vault.as_ref(), selection.as_ref(), replace)
            } else {
                // Journal snapshots must not race background activity which can
                // otherwise mutate a store between snapshot and rollback.
                self.ensure_full_restore_quiescent().map_err(|error| api_error(409, error))?;
                let guard = self.config_lock.lock().expect("config lock mutex");
                let lock = guard.as_ref().map_err(|error| api_error(503, error))?;
                import_legacy_key_sessions_transactional(&cfg, existing, imported, self.secret_vault.as_ref(), selection.as_ref(), replace, lock)
            };
            let (count, skipped, ignored) = result.map_err(|error| {
                if !matches!(sshboss_engine::backup::restore_recovery_required(&cfg), Ok(false)) {
                    self.recovery_gate.store(true, std::sync::atomic::Ordering::Release);
                    let _ = self.secret_vault.lock();
                    api_error(503, error)
                } else { api_error(400, error) }
            })?;
            Ok(ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "imported": count,
                    "skipped_existing": skipped + explicitly_kept,
                    "ignored_entries": ignored,
                }),
            })
        })();
        zeroize_json_secret_fields(&mut body, &["password", "data_base64"]);
        match result {
            Ok(reply) => reply,
            Err(reply) => reply,
        }
    }

}

/// Protect multi-file store publication. Every key/metadata path this import
/// stages is reserved in the journal before it is created, so recovery removes
/// it; the journal never deletes a key file that it did not reserve.
pub(super) fn import_legacy_key_sessions_transactional(
    root: &Path,
    existing: SessionStore,
    imported: offlineotp_vault::ImportedCredentialVault,
    vault: &dyn sshboss_platform::ServiceSecretVault,
    selection: Option<&std::collections::HashSet<String>>,
    replace: bool,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(usize, usize, usize), String> {
    sshboss_engine::backup::prepare_selective_merge(root, vault, lock)?;
    let result = import_offlineotp_entries_inner(root, existing, imported, vault, selection, replace, Some(lock));
    let failure = match result {
        Ok(counts) => {
            #[cfg(test)]
            super::legacy_import_crash_boundary("before-commit");
            match sshboss_engine::backup::commit_selective_merge(root, vault, lock) {
                Ok(()) => {
                    #[cfg(test)]
                    super::legacy_import_crash_boundary("committed");
                    return Ok(counts);
                },
                Err(error) => format!("Cannot confirm key/session import: {error}"),
            }
        },
        Err(error) => error,
    };
    match sshboss_engine::backup::recover_interrupted_restore(root, vault, lock) {
        Ok(true) => Err(format!("{failure}. Saved configuration was rolled back; inspect staged keys before retrying.")),
        Ok(false) => Err(format!("{failure}. Publication could not be confirmed; reopen and inspect configuration and keys before retrying.")),
        Err(error) => Err(format!("{failure}. Recovery is required before configuration can be used: {error}")),
    }
}

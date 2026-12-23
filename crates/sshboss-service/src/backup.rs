//! Full-backup and key/session interchange service handlers.
//!
//! The engine owns the backup formats and transactional restore; the shared
//! key helpers remain in the parent module until vault-key consolidation.
use super::*;
use sshboss_engine::backup::{publish_reviewed_portable_document, PortableBackupDecisions, RestoreError};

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

    /// Shared full/selective export endpoint. Selection affects only category
    /// contents; the encrypted format and header are identical for both.
    pub(super) fn handle_portable_backup_export(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let result = (|| -> Result<Value, String> {
            if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() { return Err(error.to_string()); }
            let root = self.config_root();
            if self.secret_vault.load_master_key(&root).map_err(|e| e.to_string())?.is_none() { return Err("Unlock the local vault before exporting a backup.".into()); }
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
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
                return self.portable_export_response(&body, &bytes);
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
            self.portable_export_response(&body, &bytes)
        })();
        zeroize_json_secret_fields(&mut body, &["password"]);
        match result {
            Ok(payload) => ApiReply { status: 200, payload },
            Err(error) => api_error(400, error),
        }
    }

    /// Review an authenticated shared document without exposing its values.
    /// This endpoint does not publish changes.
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
            let encoded = body.get("data_base64").and_then(Value::as_str).ok_or_else(|| api_error(400, "Choose an encrypted backup file."))?;
            let limit = sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES + sshboss_engine::portable_backup_envelope::HEADER_LEN + sshboss_engine::portable_backup_envelope::TAG_LEN;
            if encoded.len() > ((limit + 2) / 3) * 4 { return Err(api_error(413, "Backup exceeds size limit.")); }
            let bytes = zeroize::Zeroizing::new(BASE64_STD.decode(encoded).map_err(|_| api_error(400, "Invalid backup file encoding."))?);
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            let decisions = PortableBackupDecisions {
                revision: body.get("revision").and_then(Value::as_str).ok_or_else(|| api_error(400, "Review the backup before restoring."))?.to_owned(),
                choices: serde_json::from_value(body.get("choices").cloned().ok_or_else(|| api_error(400, "Choose an action for each category."))?)
                    .map_err(|_| api_error(400, "Invalid backup choices."))?,
            };
            let published = {
                let lock = self.config_lock.lock().expect("config lock mutex");
                let lock = lock.as_ref().map_err(|error| api_error(503, error))?;
                publish_reviewed_portable_document(&root, self.secret_vault.as_ref(), &bytes, password, &decisions, lock)
            };
            let preferences = match published {
                Ok(preferences) => preferences,
                Err(RestoreError::Rejected(error)) => return Err(api_error(400, error)),
                Err(RestoreError::Stale(error)) => return Err(api_error(409, error)),
                Err(RestoreError::Unconfirmed(error)) => {
                    let _ = self.secret_vault.lock();
                    if !matches!(sshboss_engine::backup::restore_recovery_required(&root), Ok(false)) {
                        self.recovery_gate.store(true, std::sync::atomic::Ordering::Release);
                        return Err(api_error(503, error));
                    }
                    self.queue.set_xml_log_path(None);
                    self.state.lock().expect("state mutex").preferences = UserPreferences::default();
                    return Err(api_error(500, format!("Restore could not be confirmed: {error}. The vault was locked; unlock and inspect it before retrying.")));
                }
            };
            let xml_path = Self::resolve_xml_log_path(&root, &preferences).map_err(|e| api_error(500, e))?;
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

    /// The words of a console `backup` command. The service runs it rather than
    /// the interpreter: it needs exclusive configuration activity.
    pub(crate) fn console_backup_command(line: &str) -> Option<Vec<String>> {
        sshboss_engine::script_params::tokenize_script_line(line.trim()).ok()
            .filter(|words| words.first().is_some_and(|word| word.eq_ignore_ascii_case("backup")))
    }

    /// Answer a console `backup` command through the same handlers as the GUI.
    pub(super) fn exec_console_backup(&self, words: &[String]) -> ApiReply {
        let password = std::env::var("SSHBOSS_BACKUP_PASSWORD").ok().map(zeroize::Zeroizing::new);
        let payload = match self.console_backup(words, password.as_ref().map(|value| value.as_str())) {
            Ok(text) => json!({"success": true, "stdout": format!("{text}\n"), "stderr": "", "exit_code": 0}),
            Err(error) => json!({"success": false, "stdout": "", "stderr": format!("{error}\n"), "exit_code": 1}),
        };
        ApiReply { status: 200, payload }
    }

    pub(super) fn console_backup(&self, words: &[String], password: Option<&str>) -> Result<String, String> {
        use sshboss_engine::{portable_backup_document::MAX_DOCUMENT_BYTES, portable_backup_envelope::{HEADER_LEN, TAG_LEN}};
        const SYNTAX: &str = "Syntax: backup export <file> | review <file> | import <file> <decisions.json>.";
        let read = |name: &str, limit: usize| -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
            use std::io::Read;
            let file = std::fs::File::open(sshboss_platform::terminal::expand_tilde(name)).map_err(|e| e.to_string())?;
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            if bytes.len() > limit { return Err("File exceeds size limit.".into()); }
            Ok(bytes)
        };
        let completed = |reply: ApiReply| if reply.status == 200 { Ok(reply.payload) } else {
            Err(reply.payload.get("error").and_then(Value::as_str).unwrap_or("The backup command failed.").to_owned())
        };
        let action = words.get(1).map(|word| word.to_ascii_lowercase()).unwrap_or_default();
        let file = match (action.as_str(), words.len()) {
            ("export" | "review", 3) | ("import", 4) => words[2].as_str(),
            _ => return Err(SYNTAX.into()),
        };
        let password = password.ok_or("Set SSHBOSS_BACKUP_PASSWORD to the backup password.")?;
        if action == "export" {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() { return Err(error.to_string()); }
            let path = PathBuf::from(sshboss_platform::terminal::expand_tilde(file));
            self.secret_vault.validate_container_export_destination(&path).map_err(|e| e.to_string())?;
            let bytes = sshboss_engine::backup::export_portable_document(&self.config_root(), self.secret_vault.as_ref(), password, None)?;
            write_exclusive_private_file(&path, &bytes).map_err(|e| format!("Cannot export backup: {e}"))?;
            return Ok(format!("Backup exported to '{file}'."));
        }
        let bytes = read(file, MAX_DOCUMENT_BYTES + HEADER_LEN + TAG_LEN).map_err(|e| format!("Cannot read backup: {e}"))?;
        let data = BASE64_STD.encode(&*bytes);
        if action == "review" {
            let review = completed(self.handle_portable_backup_review(json!({"password": password, "data_base64": data})))?;
            return serde_json::to_string_pretty(&review).map_err(|_| "Cannot render backup review.".into());
        }
        let decisions = read(&words[3], 1024 * 1024).map_err(|e| format!("Cannot read backup decisions: {e}"))?;
        let decisions: PortableBackupDecisions = serde_json::from_slice(&decisions).map_err(|_| "Invalid backup decisions file.")?;
        completed(self.handle_portable_backup_commit(json!({"password": password, "data_base64": data, "revision": decisions.revision, "choices": decisions.choices})))?;
        Ok(format!("Backup restored from '{file}'."))
    }

    /// Name the encrypted document, write it to `save_dir` when one is given,
    /// and return it.
    fn portable_export_response(&self, body: &Value, bytes: &[u8]) -> Result<Value, String> {
        let filename = sshboss_engine::portable_backup_document::timestamped_filename(unix_now_seconds());
        let saved = match body.get("save_dir").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => Some(self.write_backup_export_to_dir(dir, &filename, bytes)?),
            None => None,
        };
        let mut response = json!({"success": true, "filename": filename, "data_base64": BASE64_STD.encode(bytes)});
        if let Some(saved) = saved { response["saved_path"] = json!(saved); }
        Ok(response)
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

}


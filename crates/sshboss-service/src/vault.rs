//! Vault lifecycle and SSH key-management endpoints.
use super::*;

/// Stands in for a container that cannot be opened: every request reports why.
pub(super) struct UnavailableContainerVault(pub String);
impl UnavailableContainerVault {
    fn refuse<T>(&self) -> Result<T, sshboss_platform::PlatformError> {
        Err(sshboss_platform::PlatformError::SecretVault(self.0.clone()))
    }
}
impl SecretVault for UnavailableContainerVault {
    fn master_key(&self, _: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> { self.refuse() }
}
impl sshboss_platform::ServiceSecretVault for UnavailableContainerVault {
    fn status(&self, _: &Path) -> Result<&'static str, sshboss_platform::PlatformError> { self.refuse() }
    fn unlock_or_setup(&self, _: &Path, _: &str) -> Result<(), sshboss_platform::PlatformError> { self.refuse() }
    fn lock(&self) -> Result<(), sshboss_platform::PlatformError> { Ok(()) }
    fn change_password(&self, _: &Path, _: &str, _: &str) -> Result<(), sshboss_platform::PlatformError> { self.refuse() }
    fn inspect_stages(&self, _: &Path) -> Result<Vec<sshboss_platform::container_file::ContainerStageCandidate>, sshboss_platform::PlatformError> { self.refuse() }
    fn remove_duplicate_stage(&self, _: &Path, _: &str) -> Result<(), sshboss_platform::PlatformError> { self.refuse() }
}

impl CommanderService {
    pub(super) fn handle_vault_stage_inspect(&self) -> ApiReply {
        use sshboss_platform::container_file::ContainerStageStatus;
        match self.secret_vault.inspect_stages(&self.config_root()) {
            Ok(stages) => ApiReply { status: 200, payload: json!({"success": true, "stages": stages.into_iter().map(|stage| json!({
                "name": stage.name,
                "status": match stage.status {
                    ContainerStageStatus::Duplicate => "duplicate",
                    ContainerStageStatus::Divergent => "divergent",
                    ContainerStageStatus::Unreadable => "unreadable",
                },
            })).collect::<Vec<_>>()}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(super) fn handle_vault_stage_remove(&self, body: Value) -> ApiReply {
        if body.get("confirm").and_then(Value::as_bool) != Some(true) {
            return api_error(400, "Explicit confirmation is required to remove a duplicate stage.");
        }
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return api_error(400, "Select one recovery stage.");
        };
        match self.secret_vault.remove_duplicate_stage(&self.config_root(), name) {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(super) fn handle_vault_retry_lock(&self) -> ApiReply {
        match self.retry_config_lock() {
            Ok(()) => ApiReply { status: 200, payload: json!({ "success": true }) },
            Err(error) => api_error(503, error),
        }
    }

    pub(super) fn handle_vault_status(&self) -> ApiReply {
        let config_root = self.config_root();
        match self.secret_vault.status(&config_root) {
            Ok(status) => ApiReply { status: 200, payload: json!({"success": true, "vault": status}) },
            Err(error) => api_error(500, error.to_string()),
        }
    }

    pub(super) fn handle_vault_unlock(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let config_root = self.config_root();
        let unlock_result = {
            let password = body.get("password").and_then(Value::as_str).unwrap_or("");
            self.secret_vault.unlock_or_setup(&config_root, password)
        };
        if let Some(Value::String(password)) = body.get_mut("password") {
            zeroize::Zeroize::zeroize(password);
        }
        if let Err(error) = unlock_result {
            return api_error(400, error.to_string());
        }
        let preferences = match PreferencesStore::load(&config_root, self.secret_vault.as_ref()) {
            Ok(value) => value,
            Err(error) => { let _ = self.secret_vault.lock(); return api_error(500, format!("Could not load preferences: {error}")); }
        };
        let log_path = match Self::resolve_xml_log_path(&config_root, &preferences) {
            Ok(path) => path,
            Err(error) => { let _ = self.secret_vault.lock(); return api_error(500, format!("Invalid saved preferences: {error}")); }
        };
        self.queue.set_xml_log_path(log_path);
        self.state.lock().expect("state mutex").preferences = preferences;
        let _ = sshboss_platform::create_private_dir(&config_root.join("shell-manifests"));
        // Recover only stages protected by the cross-process owner protocol.
        if let Err(error) = sshboss_engine::vault_material::recover_abandoned_vault_material(&config_root) {
            let _ = self.secret_vault.lock();
            return api_error(500, format!("Cannot recover temporary credential files: {error}"));
        }
        ApiReply { status: 200, payload: json!({"success": true, "vault": "unlocked"}) }
    }

    pub(super) fn handle_vault_change_password(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let quiescent = self.ensure_full_restore_quiescent();
        let result = if quiescent.is_ok() {
            let current = body.get("current_password").and_then(Value::as_str).unwrap_or("");
            let new = body.get("new_password").and_then(Value::as_str).unwrap_or("");
            self.secret_vault.change_password(&self.config_root(), current, new)
        } else { Err(sshboss_platform::PlatformError::SecretVault(quiescent.err().unwrap())) };
        for field in ["current_password", "new_password"] {
            if let Some(Value::String(password)) = body.get_mut(field) { zeroize::Zeroize::zeroize(password); }
        }
        match result {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(super) fn handle_vault_lock(&self) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        // Background synchronization must persist its baseline before the key is erased.
        if self.queue.has_unfinished_work() {
            return api_error(409, "Wait for queued transfers and synchronization to finish or cancel them before locking the vault.");
        }
        // Do not discard unsynchronized external edits while disconnecting.
        {
            let state = self.state.lock().expect("state mutex");
            if state.external_edits.values().any(|edit| edit.is_remote) {
                return api_error(409, "Close the remote external editor first; its staged changes may not have been uploaded.");
            }
        }
        // Locking explicitly disconnects every tab; do not restore them later.
        {
            let state = self.state.lock().expect("state mutex");
            let result = auto_reconnect::load(&state.config_root, self.secret_vault.as_ref()).and_then(|mut intentions| {
                let before = intentions.len();
                intentions.clear();
                if intentions.len() != before { auto_reconnect::save(&state.config_root, self.secret_vault.as_ref(), &intentions)?; }
                Ok(())
            });
            if let Err(error) = result { return api_error(500, error); }
        }
        if let Err(error) = self.secret_vault.lock() {
            return api_error(500, error.to_string());
        }
        self.queue.set_xml_log_path(None);
        let mut state = self.state.lock().expect("state mutex");
        state.preferences = UserPreferences::default();
        let tab_ids: Vec<u64> = state.tabs.keys().copied().collect();
        for tab_id in tab_ids {
            self.queue.cancel_for_tab(tab_id);
            state.terminals.close_for_tab(tab_id);
            state.monitors.forget(tab_id);
        }
        self.queue.clear_finished();
        let drained_x2go: Vec<_> = state.x2go.drain().collect();
        for (_, pending) in state.rdp_pending.drain() { pending.cancel.send_replace(true); }
        let drained_rdp: Vec<_> = state.rdp.drain().collect();
        state.x2go_pending.clear();
        let drained_edits: Vec<ExternalEditSession> =
            state.external_edits.drain().map(|(_, e)| e).collect();
        state.tabs.clear();
        state.challenges.clear();
        state.pending_connections.clear();
        state.pending_sites.clear();
        state.auto_pending.clear();
        state.auto_retry_at.clear();
        state.auto_suspended.clear();
        state.active_tab_id = None;
        wipe_logs(&mut state.logs);
        drop(state);
        drop(drained_x2go);
        drop(drained_rdp);
        for edit in drained_edits {
            edit.closed.store(true, std::sync::atomic::Ordering::Release);
            if let Some(dir) = edit.staged_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        ApiReply { status: 200, payload: json!({"success": true, "vault": "locked"}) }
    }

    pub(super) fn handle_vault_ssh_keys(&self) -> ApiReply {
        let config_root = self.config_root();
        match self.secret_vault.status(&config_root) {
            Ok("unlocked") => {}
            Ok(_) => return api_error(423, "Unlock the local vault before choosing an SSH key."),
            Err(error) => return api_error(500, error.to_string()),
        }
        match self.secret_vault.list_ssh_keys(&config_root) {
            Ok(entries) => {
                let mut keys: Vec<Value> = entries.into_iter().map(|entry| json!({
                    "reference": format!("{LOCAL_VAULT_KEY_PREFIX}{}", entry.id), "label": entry.label,
                })).collect();
                keys.sort_by(|left, right| left["label"].as_str().cmp(&right["label"].as_str()));
                ApiReply { status: 200, payload: json!({"success": true, "keys": keys}) }
            }
            Err(error) => api_error(500, format!("Cannot list vault keys: {error}")),
        }
    }

    /// Remove only one explicitly confirmed vault key and its metadata. Saved
    /// sites using the key must first be updated or removed.
    pub(super) fn handle_vault_ssh_key_delete(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let config_root = self.config_root();
        match self.secret_vault.status(&config_root) {
            Ok("unlocked") => {}
            Ok(_) => return api_error(423, "Unlock the local vault before deleting an SSH key."),
            Err(error) => return api_error(500, error.to_string()),
        }
        if body.get("confirm").and_then(Value::as_bool) != Some(true) {
            return api_error(400, "Confirm SSH key deletion first.");
        }
        let Some(id) = body.get("reference").and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX))
            .filter(|id| valid_vault_key_id(id)) else {
            return api_error(400, "Invalid encrypted SSH key reference.");
        };
        let reference = format!("{LOCAL_VAULT_KEY_PREFIX}{id}");
        let store = match SessionStore::load_from_dir(&config_root, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, format!("Cannot check stored sessions: {error}")),
        };
        let mut users = Vec::new();
        for site in store.sites() {
            let prior = match site.extra_fields.get("tunnel_prior_hops") {
                Some(raw) => match sshboss_engine::jump_keys::jump_keyfiles(raw) {
                    Ok(paths) => paths.iter().any(|path| path == &reference),
                    Err(error) => return api_error(400, format!("Cannot check SSH jump key references: {error}")),
                },
                None => false,
            };
            if prior || site.private_key.as_deref() == Some(reference.as_str()) ||
                site.tunnel.keyfile.as_deref() == Some(reference.as_str()) {
                users.push(site.name.as_str());
            }
        }
        if !users.is_empty() {
            return api_error(409, format!("Cannot delete this key: stored sessions use it: {}. Change or delete those sessions first.", users.join(", ")));
        }
        match self.secret_vault.delete_ssh_key(&config_root, id) {
            Ok(true) => ApiReply { status: 200, payload: json!({"success": true, "deleted": true}) },
            Ok(false) => api_error(404, "SSH key is no longer in the vault."),
            Err(error) if error.to_string().contains("references a missing container") => api_error(409, error.to_string()),
            Err(error) => api_error(500, format!("Could not delete encrypted SSH key: {error}")),
        }
    }

    /// Points one stored session at an encrypted SSH key the vault already holds.
    ///
    /// This is the second half of the Commander's "install a vault key on this
    /// server" button. The first half ran the interpreter's own `copyid`, so the
    /// key's public half is on the server before this is called; what is left is
    /// making the stored session use the key from its next connection. That is a
    /// one-field change rather than a re-save of the whole site: the tab's own
    /// session JSON has its secrets redacted before the page ever sees it, so
    /// posting it back through `/api/sessions/save` would wipe a stored password
    /// nobody asked to remove. Only `private_key` is written here.
    ///
    /// The key's passphrase is left alone on purpose. A vault key can hold an
    /// encrypted PEM whose passphrase the site already carries, and clearing a
    /// field this route has no way to judge would break that connection instead
    /// of repairing it.
    pub(super) fn handle_vault_ssh_key_use(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let config_root = self.config_root();
        let Some(id) = body.get("reference").and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX))
            .filter(|id| valid_vault_key_id(id)) else {
            return api_error(400, "Invalid encrypted SSH key reference.");
        };
        let reference = format!("{LOCAL_VAULT_KEY_PREFIX}{id}");
        let site_name = match Self::validate_site_or_folder_path(
            body.get("site").and_then(Value::as_str).unwrap_or(""), "The stored session name") {
            Ok(name) => name,
            Err(error) => return api_error(400, error),
        };
        // Asked of the listing the key picker itself shows, so a reference this
        // route accepts and one the picker can offer cannot drift apart. It also
        // carries the vault's own answer about being locked (423) or unreadable
        // (500) rather than this route guessing at either, and it never reads
        // the private half: existence is all a stored reference needs.
        let listed = self.handle_vault_ssh_keys();
        if listed.status != 200 {
            return listed;
        }
        let known = listed.payload.get("keys").and_then(Value::as_array).is_some_and(|keys| {
            keys.iter().any(|key| key.get("reference").and_then(Value::as_str) == Some(reference.as_str()))
        });
        if !known {
            return api_error(404, "SSH key is no longer in the vault.");
        }
        let mut store = match SessionStore::load_from_dir(&config_root, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, format!("Cannot load stored sessions: {error}")),
        };
        let Some(site) = store.find(&site_name).cloned() else {
            return api_error(404, format!("No stored session is named '{site_name}'."));
        };
        if site.private_key.as_deref() == Some(reference.as_str()) {
            return ApiReply { status: 200, payload: json!({"success": true, "site": site_name,
                "reference": reference, "previous": site.private_key, "unchanged": true}) };
        }
        let previous = site.private_key.clone();
        let mut updated = site;
        updated.private_key = Some(reference.clone());
        store.upsert(updated);
        // A secret that could not be decrypted is written back untouched, so a
        // one-field edit cannot wipe it.
        if let Err(error) = store.save_to_dir(&config_root, self.secret_vault.as_ref()) {
            return api_error(500, format!("Cannot save stored sessions: {error}"));
        }
        ApiReply { status: 200, payload: json!({"success": true, "site": site_name,
            "reference": reference, "previous": previous}) }
    }

    pub(super) fn handle_vault_ssh_key_import(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let config_root = self.config_root();
        let name = body.get("name").and_then(Value::as_str).unwrap_or("")
            .rsplit(['/', '\\']).next().unwrap_or("")
            .chars().filter(|character| !character.is_control()).take(128).collect::<String>();
        let private_key = body.get("private_key").and_then(Value::as_str).unwrap_or("");
        if private_key.is_empty() || private_key.as_bytes().len() > 1024 * 1024 || private_key.contains('\0') {
            if let Some(Value::String(private_key)) = body.get_mut("private_key") {
                zeroize::Zeroize::zeroize(private_key);
            }
            return api_error(400, "Choose a non-empty SSH key file no larger than 1 MiB.");
        }
        if looks_like_public_ssh_key(private_key) {
            if let Some(Value::String(private_key)) = body.get_mut("private_key") {
                zeroize::Zeroize::zeroize(private_key);
            }
            return api_error(400, "Choose a private SSH key file, not a public key (.pub).");
        }
        // The vault stores a pair, and this handler is handed one half of it: the
        // file text, with no `.pub` beside it to read and no passphrase for an
        // encrypted one. Completing the pair from the private half is a
        // convenience, so the import succeeds either way - authentication needs
        // only what was handed over - and the reason is recorded, so an entry
        // that ends up with no fingerprint and an invented label says why in the
        // log instead of looking like a normal import.
        let derived_public = derive_public_ssh_key_or_note(name.as_str(), private_key);
        let plaintext = zeroize::Zeroizing::new(private_key.as_bytes().to_vec());
        if let Some(Value::String(private_key)) = body.get_mut("private_key") {
            zeroize::Zeroize::zeroize(private_key);
        }
        let mut random = [0u8; 16];
        if let Err(error) = rand::rngs::SysRng.try_fill_bytes(&mut random) {
            return api_error(500, format!("Secure randomness unavailable: {error}"));
        }
        let candidate = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let label = derive_vault_key_label(&name, &derived_public, &candidate);
        match self.secret_vault.import_ssh_key(&config_root, &candidate, &plaintext, &label, &derived_public) {
            Ok(result) => ApiReply { status: 200, payload: json!({
                "success": true, "reference": format!("{LOCAL_VAULT_KEY_PREFIX}{}", result.id),
                "label": result.label, "deduplicated": result.deduplicated,
            }) },
            Err(error) => api_error(400, error.to_string()),
        }
    }
}

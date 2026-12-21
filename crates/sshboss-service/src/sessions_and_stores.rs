//! User preferences, saved sessions, session importers, bookmarks, and workspaces.

use super::*;

impl CommanderService {
    pub(crate) fn handle_get_preferences(&self) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let cfg = self.config_root();
        if let Err(error) = PreferencesStore::load_with_vault(&cfg, self.secret_vault.as_ref()) {
            return api_error(500, format!("Cannot read saved preferences: {error}"));
        }
        let g = self.state.lock().expect("m");
        ApiReply{ status: 200, payload: json!({"success": true, "preferences": g.preferences, "defaults": UserPreferences::default(), "file": g.config_root.join("preferences.json").to_string_lossy()})}
    }
    pub(crate) fn handle_save_preferences(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let reset = body.get("action").and_then(Value::as_str) == Some("reset");
        let cfg = self.config_root();
        if !reset {
            if let Err(error) = PreferencesStore::load_with_vault(&cfg, self.secret_vault.as_ref()) {
                return api_error(500, format!("Cannot read saved preferences; they were not replaced: {error}"));
            }
        }
        let parsed = if reset {
            UserPreferences::default()
        } else {
            let prefs_val = body.get("preferences").cloned().unwrap_or(body.clone());
            let has_custom_scripts_field = prefs_val
                .as_object()
                .is_some_and(|m| m.contains_key("custom_install_scripts"));
            let has_preset_overrides_field = prefs_val
                .as_object().is_some_and(|m| m.contains_key("preset_overrides"));
            let parsed: Result<UserPreferences, _> = serde_json::from_value(prefs_val);
            let mut parsed = match parsed {
                Ok(p) => p,
                Err(e) => {
                    return ApiReply {
                        status: 400,
                        payload: json!({"success": false, "error": format!("Invalid preferences: {e}")}),
                    }
                }
            };
            if !has_preset_overrides_field {
                parsed.preset_overrides = self.state.lock().expect("m").preferences.preset_overrides.clone();
            }
            if has_custom_scripts_field {
                match sshboss_engine::sanitize_custom_install_scripts_map(
                    &parsed.custom_install_scripts,
                ) {
                    Ok(cleaned) => parsed.custom_install_scripts = cleaned,
                    Err(err) => {
                        return ApiReply {
                            status: 400,
                            payload: json!({"success": false, "error": err}),
                        }
                    }
                }
            } else {
                let existing = self
                    .state
                    .lock()
                    .expect("m")
                    .preferences
                    .custom_install_scripts
                    .clone();
                parsed.custom_install_scripts = existing;
            }
            parsed
        };
        for validation in [
            crate::sync_and_transfer_ops::validate_transfer_speed(parsed.speed),
            crate::sync_and_transfer_ops::parse_resume_support_setting(&parsed.resumesupport)
                .map(|_| ()),
            CommanderService::parse_sync_permissions(&json!({"permissions": &parsed.permissions}))
                .map(|_| ()),
        ] {
            if let Err(error) = validation {
                return ApiReply {
                    status: 400,
                    payload: json!({"success": false, "error": error}),
                };
            }
        }
        let cfg = self.state.lock().expect("m").config_root.clone();
        let resolved_xml = match Self::resolve_xml_log_path(&cfg, &parsed) {
            Ok(path_opt) => path_opt,
            Err(err) => {
                return ApiReply {
                    status: 400,
                    payload: json!({"success": false, "error": err}),
                };
            }
        };
        if let Err(e) = PreferencesStore::save_with_vault(&cfg, self.secret_vault.as_ref(), &parsed) {
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e})};
        }
        self.queue.set_xml_log_path(resolved_xml);
        { let mut g = self.state.lock().expect("m"); g.preferences = parsed.clone(); }
        ApiReply{ status: 200, payload: json!({"success": true, "preferences": parsed})}
    }

    pub(crate) fn handle_list_sessions(&self) -> ApiReply {
        let g = self.state.lock().expect("m");
        let cfg = g.config_root.clone();
        drop(g);
        match SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => {
                let sites: Vec<Value> = store.sites().iter().map(|s| stored_site_to_gui_json(s)).collect();
                let folders = collect_session_folders(&sites);
                ApiReply{ status: 200, payload: json!({"success": true, "sessions": sites, "file": cfg.join("sessions.ini").to_string_lossy(), "folders": folders})}
            },
            Err(e) => ApiReply{ status: 500, payload: json!({"success": false, "error": e})},
        }
    }

    pub(crate) fn handle_save_session(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let session_val = body.get("session").cloned().unwrap_or(body.clone());
        if name.is_empty() && session_val.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().is_empty() {
            return ApiReply{ status: 400, payload: json!({"success": false, "error": "A session name is required"})};
        }
        let final_name = if name.is_empty() { session_val.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string() } else { name };
        if final_name.is_empty() { return ApiReply{ status: 400, payload: json!({"success": false, "error": "A session name is required"})}; }
        // Read before protecting any new keys or changing the store. Never
        // interpret an unreadable sessions file as an empty one.
        let cfg_root = self.state.lock().expect("m").config_root.clone();
        let mut store = match SessionStore::load_from_dir(&cfg_root, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, format!("Cannot load stored sessions: {error}")),
        };
        // Validate session data via tabs parser
        let spec_res = tabs::parse_gui_session_spec(&session_val, None, &cfg_root, self.secret_vault.as_ref());
        if let Err(e) = spec_res { return ApiReply{ status: 400, payload: json!({"success": false, "error": e})}; }
        let (mut spec, _) = spec_res.unwrap();
        // The dialog sends explicit keep flags when the "Store ..." box is ticked
        // but the field was left empty on an existing session: keep the secret
        // already in the store instead of wiping it on an unrelated re-save.
        let keep_password = session_val.get("keep_password").and_then(Value::as_bool).unwrap_or(false);
        let keep_key_passphrase = session_val.get("keep_key_passphrase").and_then(Value::as_bool).unwrap_or(false);
        let keep_proxy_password = session_val.get("keep_proxy_password").and_then(Value::as_bool).unwrap_or(false);
        let keep_tunnel_password = session_val.get("keep_tunnel_password").and_then(Value::as_bool).unwrap_or(false);
        let keep_tunnel_passphrase = session_val.get("keep_tunnel_passphrase").and_then(Value::as_bool).unwrap_or(false);
        if keep_password || keep_key_passphrase || keep_proxy_password || keep_tunnel_password || keep_tunnel_passphrase {
            if let Some(existing) = store.find(&final_name) {
                if keep_password && spec.session.password.is_none() {
                    spec.session.password = existing.password.clone();
                }
                if keep_key_passphrase && spec.passphrase.is_none() {
                    spec.passphrase = existing.key_passphrase.clone();
                }
                if keep_proxy_password && spec.raw_fields.get("proxy_password").is_none_or(String::is_empty) {
                    if let Some(password) = &existing.proxy_password {
                        spec.raw_fields.insert("proxy_password".into(), password.clone());
                    }
                }
                if keep_tunnel_password && spec.session.tunnel.as_ref().is_some_and(|t| t.password.is_none()) {
                    if let (Some(tun), Some(pw)) = (spec.session.tunnel.as_mut(), existing.tunnel.password.clone()) {
                        tun.password = Some(pw);
                    }
                }
                if keep_tunnel_passphrase && spec.session.tunnel.is_some() && !spec.raw_fields.contains_key("tunnel_passphrase") {
                    if let Some(tp) = existing.tunnel_passphrase.clone() {
                        spec.raw_fields.insert("tunnel_passphrase".to_string(), tp);
                    }
                }
            }
        }
        // A temporary AWS credential survives a restart only if the user asked
        // for it: the token is stored in the same vault-sealed session store as
        // the secret key, is never returned to the page (`has_s3_session_token`
        // instead), and is never exported, because the interchange format has no
        // field for it. An empty value clears it, which is how the remember
        // switch drops the other secrets; an absent value keeps what the stored
        // site holds, since `parse_gui_session_spec` already merged it in.
        // `parse_gui_session_spec` is called without a site name here, because a
        // save must also be able to create one, so it cannot pull the stored
        // record in for us. Without this carry-over a re-save that never touched
        // the field would drop a credential the user asked to remember.
        if session_val.get("s3_session_token").is_none() {
            if let Some(token) = store.find(&final_name).and_then(|old| old.extra_fields.get("s3_session_token")) {
                spec.raw_fields.insert("s3_session_token".to_string(), token.clone());
            }
        }
        let typed_s3_token = session_val.get("s3_session_token")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.trim().is_empty());
        if let Some(raw) = spec.raw_fields.get("s3_session_token").cloned() {
            let token = raw.trim();
            // Converting the site to another protocol drops the inherited token
            // instead of failing the save; a token typed for a non-S3 session is
            // a mistake the user has to see.
            if typed_s3_token && spec.session.protocol != sshboss_types::ProtocolScheme::S3 {
                return api_error(400, "An S3 session token requires an S3 session.");
            }
            if token.is_empty() || spec.session.protocol != sshboss_types::ProtocolScheme::S3 {
                spec.raw_fields.remove("s3_session_token");
            } else if token.len() > 4096 || token.chars().any(char::is_control) {
                return api_error(400, "An S3 session token must be 4096 bytes or fewer with no control characters.");
            } else {
                spec.raw_fields.insert("s3_session_token".to_string(), token.to_string());
            }
        }
        let mut stored = tabs::build_stored_site_for_save(&final_name, &spec);
        // Remote session local folders are device-specific, not session settings.
        if stored.protocol != sshboss_types::ProtocolScheme::Local {
            stored.local_directory.clear();
            stored.extra_fields.remove("other_local_dir");
        }
        if let Some(old) = store.find(&final_name) {
            if session_val.get("preset").is_none() && stored.preset.is_empty() && !old.preset.is_empty() {
                stored.preset = old.preset.clone();
            }
            if stored.last_used.is_none() && old.last_used.is_some() {
                stored.last_used = old.last_used;
            }
            if session_val.get("tls_key_file").is_none()
                && session_val.get("tls_certificate_key_file").is_none()
                && !stored.extra_fields.contains_key("tls_certificate_key_file")
            {
                if let Some(value) = old.extra_fields.get("tls_certificate_key_file") {
                    stored.extra_fields.insert("tls_certificate_key_file".into(), value.clone());
                }
            }
            if session_val.get("ca_certificate_dir").is_none()
                && !stored.extra_fields.contains_key("ca_certificate_dir")
            {
                if let Some(value) = old.extra_fields.get("ca_certificate_dir") {
                    stored.extra_fields.insert("ca_certificate_dir".into(), value.clone());
                }
            }
        }
        for key in ["alt_hostname", "alt_port", "alt_fallback"] {
            if session_val.get(key).is_none() {
                if let Some(value) = store.find(&final_name).and_then(|old| old.extra_fields.get(key)) {
                    stored.extra_fields.insert(key.into(), value.clone());
                }
            }
        }
        if stored.protocol != sshboss_types::ProtocolScheme::Local
            && stored.extra_fields.get("alt_fallback").is_some_and(|v| v == "1")
            && stored.extra_fields.get("alt_hostname").is_none_or(|v| !tabs::valid_alternate_hostname(v)) {
            return api_error(400, "An alternate hostname is required when fallback is enabled.");
        }
        for key in ["auto_reconnect", "auto_reconnect_seconds"] {
            if let Some(value) = session_val.get(key) {
                let encoded = match (key, value) {
                    ("auto_reconnect", Value::Bool(value)) => if *value { "1".to_string() } else { "0".to_string() },
                    ("auto_reconnect_seconds", value) if value.as_u64().is_some_and(|v| (1..=3600).contains(&v)) => value.as_u64().unwrap().to_string(),
                    _ => return api_error(400, "Auto reconnect time must be an integer from 1 to 3600 seconds and its switch must be a boolean."),
                };
                stored.extra_fields.insert(key.into(), encoded);
            } else if let Some(value) = store.find(&final_name).and_then(|old| old.extra_fields.get(key)) {
                stored.extra_fields.insert(key.into(), value.clone());
            }
        }
        let mut protected_key_files = Vec::new();
        let transactional = self.secret_vault.supports_session_material_transactions();
        let mut staged_keys = Vec::new();
        let mut staged_tls = Vec::new();
        let protection = if transactional {
            stage_session_ssh_keys(&mut stored, &mut staged_keys).and_then(|_| stage_session_tls_material(&mut stored, &mut staged_tls))
        } else {
            protect_stored_ssh_keys(&mut stored, &cfg_root, self.secret_vault.as_ref(), &mut protected_key_files)
        };
        if let Err(error) = protection {
            for path in protected_key_files { let _ = std::fs::remove_file(path); }
            return api_error(400, error);
        }
        store.upsert(stored);
        let saved = if transactional {
            let mut materials: Vec<_> = staged_keys.iter().map(StagedSessionKey::as_import).collect();
            materials.extend(staged_tls.iter().map(StagedTlsMaterial::as_import));
            store.save_with_materials(&cfg_root, self.secret_vault.as_ref(), &materials)
        } else {
            store.save_to_dir(&cfg_root, self.secret_vault.as_ref())
        };
        if let Err(e) = saved {
            for path in protected_key_files { let _ = std::fs::remove_file(path); }
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e})};
        }
        {
            let mut state = self.state.lock().expect("state mutex");
            state.auto_suspended.remove(&final_name);
            if state.auto_inflight.contains(&final_name) {
                let ids: Vec<u64> = state.pending_sites.iter().filter_map(|(id, name)| (name == &final_name).then_some(*id)).collect();
                for id in ids { state.pending_connections.remove(&id); state.pending_sites.remove(&id); state.auto_pending.remove(&id); }
            }
        }
        self.add_log(&format!("Saved session {final_name}"), "success");
        ApiReply{ status: 200, payload: json!({"success": true})}
    }

    pub(crate) fn handle_copy_session(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let source = body.get("source").and_then(Value::as_str).unwrap_or("").trim();
        let name = body.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if source.is_empty() || name.is_empty() { return api_error(400, "A source and a new session name are required."); }
        let cfg = self.config_root();
        let mut store = match SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => store, Err(error) => return api_error(500, error),
        };
        if store.find(name).is_some() { return api_error(409, "A session with that name already exists."); }
        let Some(mut copy) = store.find(source).cloned() else { return api_error(404, "The source session no longer exists."); };
        copy.name = name.to_string();
        copy.last_used = None;
        store.upsert(copy);
        if let Err(error) = store.save_to_dir(&cfg, self.secret_vault.as_ref()) { return api_error(500, error); }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    pub(crate) fn validate_site_or_folder_path(raw: &str, label: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("{label} is required."));
        }
        if trimmed.starts_with('/') || trimmed.ends_with('/') {
            return Err(format!("{label} must not start or end with '/'."));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(format!("{label} must not contain control characters."));
        }
        let mut normalized = Vec::new();
        for seg in trimmed.split('/') {
            let s = seg.trim();
            if s.is_empty() || s == "." || s == ".." {
                return Err(format!("{label} contains an invalid folder segment."));
            }
            normalized.push(s);
        }
        Ok(normalized.join("/"))
    }

    pub(crate) fn handle_rename_session(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let old_raw = body
            .get("old_name")
            .or_else(|| body.get("source"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let new_raw = body
            .get("new_name")
            .or_else(|| body.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let folder = match body.get("folder") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return api_error(400, "The folder flag must be a boolean."),
        };
        let old_name = match Self::validate_site_or_folder_path(old_raw, "Current name") {
            Ok(v) => v,
            Err(error) => return api_error(400, error),
        };
        let new_name = match Self::validate_site_or_folder_path(new_raw, "New name") {
            Ok(v) => v,
            Err(error) => return api_error(400, error),
        };
        if old_name == new_name {
            return api_error(400, "The new name must be different from the current name.");
        }
        let cfg = self.config_root();
        let mut store = match SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => store,
            Err(error) => return api_error(500, error),
        };
        let renamed_count: usize;
        if folder {
            let old_prefix = format!("{old_name}/");
            let new_prefix = format!("{new_name}/");
            if new_name.starts_with(&old_prefix) {
                return api_error(400, "A folder cannot be moved inside itself.");
            }
            if !store.sites().iter().any(|s| s.name.starts_with(&old_prefix)) {
                return api_error(404, format!("No folder named '{old_name}'."));
            }
            let collision = store.sites().iter().any(|s| {
                if let Some(rest) = s.name.strip_prefix(&old_prefix) {
                    let target = format!("{new_prefix}{rest}");
                    store
                        .sites()
                        .iter()
                        .any(|other| !other.name.starts_with(&old_prefix) && other.name == target)
                } else {
                    false
                }
            });
            if collision {
                return api_error(409, "A session already exists under the destination folder.");
            }
            renamed_count = store.rename_folder(&old_name, &new_name);
            if renamed_count == 0 {
                return api_error(400, "Could not rename folder.");
            }
        } else {
            if store.find(&old_name).is_none() {
                return api_error(404, format!("No session named '{old_name}'."));
            }
            if store.find(&new_name).is_some() {
                return api_error(409, "A session with that name already exists.");
            }
            if !store.rename(&old_name, &new_name) {
                return api_error(400, "Could not rename session.");
            }
            renamed_count = 1;
        }
        // Read dependent stores before publishing the rename, including virtual
        // container-backed workspaces that have no sidecar file.
        let mut intentions = match auto_reconnect::load(&cfg, self.secret_vault.as_ref()) {
            Ok(value) => value,
            Err(error) => return api_error(500, format!("Cannot read reconnect state before rename: {error}")),
        };
        let ws_path = cfg.join("workspaces.json");
        let mut ws_data = match self.read_workspace_store(&ws_path) {
            Ok(value) => value,
            Err(error) => return api_error(500, format!("Cannot read workspaces before rename: {error}")),
        };
        let map_site_name = |site: &str| -> Option<String> {
            if folder {
                let old_prefix = format!("{old_name}/");
                site.strip_prefix(&old_prefix)
                    .map(|rest| format!("{new_name}/{rest}"))
            } else if site == old_name {
                Some(new_name.clone())
            } else {
                None
            }
        };
        let mut updated_intentions = BTreeMap::new();
        let mut intentions_changed = false;
        for (site, identity) in std::mem::take(&mut intentions) {
            if let Some(mapped) = map_site_name(&site) {
                updated_intentions.insert(mapped, identity);
                intentions_changed = true;
            } else {
                updated_intentions.insert(site, identity);
            }
        }
        let mut ws_changed = false;
        if let Some(workspaces) = ws_data.get_mut("workspaces").and_then(Value::as_object_mut) {
            for entry in workspaces.values_mut() {
                if let Some(tabs) = entry.get_mut("tabs").and_then(Value::as_array_mut) {
                    for tab in tabs {
                        let old_site = tab.get("site").and_then(Value::as_str).map(str::to_string);
                        if let Some(ref site) = old_site {
                            if let Some(mapped) = map_site_name(site) {
                                if tab.get("name").and_then(Value::as_str) == Some(site.as_str()) {
                                    tab["name"] = json!(mapped);
                                }
                                tab["site"] = json!(mapped);
                                ws_changed = true;
                            }
                        }
                    }
                }
            }
        }
        if let Err(error) = store.save_to_dir(&cfg, self.secret_vault.as_ref()) {
            return api_error(500, error);
        }
        let mut rename_warnings = Vec::new();
        if intentions_changed {
            if let Err(error) = auto_reconnect::save(&cfg, self.secret_vault.as_ref(), &updated_intentions) {
                rename_warnings.push(format!("reconnect state: {error}"));
            }
        }
        if ws_changed {
            if let Err(error) = self.write_workspace_store(&ws_path, &ws_data) {
                rename_warnings.push(format!("workspaces: {error}"));
            }
        }
        {
            let mut state = self.state.lock().expect("state mutex");
            for tab in state.tabs.values_mut() {
                if let Some(cur_site) = tab.site_name.clone() {
                    if let Some(mapped) = map_site_name(&cur_site) {
                        if tab.name == cur_site {
                            tab.name = mapped.clone();
                        }
                        tab.site_name = Some(mapped);
                    }
                }
            }
            for ch in state.challenges.values_mut() {
                if let Some(cur_site) = ch.site_name.clone() {
                    if let Some(mapped) = map_site_name(&cur_site) {
                        if ch.name == cur_site {
                            ch.name = mapped.clone();
                        }
                        ch.site_name = Some(mapped);
                    }
                }
            }
            for site in state.pending_sites.values_mut() {
                if let Some(mapped) = map_site_name(site) {
                    *site = mapped;
                }
            }
        }
        if !rename_warnings.is_empty() {
            return ApiReply { status: 500, payload: json!({
                "success": false, "renamed": renamed_count, "name": new_name,
                "error": format!("The session was renamed, but some references could not be updated: {}. Inspect workspaces and reconnect settings before retrying.", rename_warnings.join("; ")),
            }) };
        }
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "name": new_name,
                "renamed": renamed_count,
            }),
        }
    }

    pub(crate) fn handle_delete_session(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if name.is_empty() { return ApiReply{ status: 400, payload: json!({"success": false, "error": "A session name is required"})}; }
        let cfg = self.state.lock().expect("m").config_root.clone();
        let mut store = match SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref()) {
            Ok(s) => s, Err(e) => return ApiReply{ status: 500, payload: json!({"success": false, "error": e})},
        };
        let folder = match body.get("folder") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return api_error(400, "The folder flag must be a boolean."),
        };
        let removed = if folder { store.remove_folder(&name) } else { usize::from(store.remove(&name)) };
        if removed == 0 {
            let kind = if folder { "folder" } else { "session" };
            return ApiReply{ status: 400, payload: json!({"success": false, "error": format!("No {kind} named '{name}'")})};
        }
        let intent_result = auto_reconnect::load(&cfg, self.secret_vault.as_ref()).and_then(|mut intentions| {
            intentions.retain(|site, _| !(site == &name || (folder && site.starts_with(&format!("{name}/")))));
            auto_reconnect::save(&cfg, self.secret_vault.as_ref(), &intentions)
        });
        if let Err(error) = intent_result { return api_error(500, error); }
        if let Err(e) = store.save_to_dir(&cfg, self.secret_vault.as_ref()) {
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e})};
        }
        {
            let mut state = self.state.lock().expect("state mutex");
            let ids: Vec<u64> = state.pending_sites.iter().filter_map(|(id, site)| {
                (state.auto_inflight.contains(site) && (site == &name || (folder && site.starts_with(&format!("{name}/"))))).then_some(*id)
            }).collect();
            for id in ids { state.pending_connections.remove(&id); state.pending_sites.remove(&id); state.auto_pending.remove(&id); }
        }
        ApiReply{ status: 200, payload: json!({"success": true})}
    }

    pub(crate) fn handle_sessions_import_get(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let source = query.get("source").map(String::as_str).unwrap_or("");
        let path = query.get("path").map(String::as_str).unwrap_or("");
        let (path, report, fingerprint) = match read_session_import(source, path) {
            Ok(result) => result,
            Err(error) => return api_error(400, error),
        };
        let entries: Vec<Value> = report.imported.iter().map(|site| json!({
            "name": site.name, "protocol": site.protocol.as_str(), "host": site.host,
            "port": site.port, "username": site.username, "has_password": site.password.is_some(),
            "remote_dir": site.remote_directory, "local_dir": site.local_directory,
            "needs_jump_hostkeys": site.tunnel_prior_hops.is_some(),
        })).collect();
        let skipped: Vec<Value> = report.skipped.iter().map(|item| json!({"name":item.label, "reason":item.reason})).collect();
        ApiReply { status: 200, payload: json!({"success":true, "sources":[{
            "source":source, "path":path.to_string_lossy(), "exists":true,
            "entries":entries, "skipped":skipped, "fingerprint":fingerprint
        }]}) }
    }

    pub(crate) fn handle_sessions_import_post(&self, mut body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let source = body.get("source").and_then(Value::as_str).unwrap_or("").to_string();
        let raw_path = body.get("path").and_then(Value::as_str).unwrap_or("").to_string();
        let file_name = body.get("file_name").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let scan_only = body.get("scan_only").and_then(Value::as_bool).unwrap_or(false);
        let has_content = body.get("content").is_some();
        let (display_path, report, fingerprint) = if has_content {
            let parsed = match body.get("content").and_then(Value::as_str) {
                Some(content_str) => parse_session_import_content(&source, Some(&file_name), content_str),
                None => Err("The import content must be UTF-8 text.".to_string()),
            };
            zeroize_json_secret_fields(&mut body, &["content"]);
            let (report, fingerprint) = match parsed {
                Ok(result) => result,
                Err(error) => return api_error(400, error),
            };
            let label = if file_name.is_empty() {
                format!("(uploaded {source})")
            } else {
                file_name
            };
            (label, report, fingerprint)
        } else {
            let (path, report, fingerprint) = match read_session_import(&source, &raw_path) {
                Ok(result) => result,
                Err(error) => return api_error(400, error),
            };
            (path.to_string_lossy().into_owned(), report, fingerprint)
        };
        if scan_only {
            let entries: Vec<Value> = report.imported.iter().map(|site| json!({
                "name": site.name, "protocol": site.protocol.as_str(), "host": site.host,
                "port": site.port, "username": site.username, "has_password": site.password.is_some(),
                "remote_dir": site.remote_directory, "local_dir": site.local_directory,
                "has_external_key": site.private_key.is_some() || site.tunnel_private_key.is_some(),
                "has_external_jump_key": site.tunnel_prior_hops.as_deref().and_then(|raw| sshboss_engine::jump_keys::jump_keyfiles(raw).ok()).is_some_and(|paths| !paths.is_empty()),
                "needs_jump_hostkeys": site.tunnel_prior_hops.is_some(),
            })).collect();
            let skipped: Vec<Value> = report.skipped.iter().map(|item| json!({"name":item.label, "reason":item.reason})).collect();
            return ApiReply { status: 200, payload: json!({"success":true, "sources":[{
                "source":source, "path":display_path, "exists":true,
                "entries":entries, "skipped":skipped, "fingerprint":fingerprint
            }]}) };
        }
        if body.get("fingerprint").and_then(Value::as_str) != Some(fingerprint.as_str()) {
            return api_error(409, "The import source changed or has not been scanned. Refresh it before importing.");
        }
        let selection = match parse_name_selection(body.get("names")) {
            Ok(Some(names)) if !names.is_empty() => names,
            _ => return api_error(400, "Select at least one session to import."),
        };
        let overwrite = body.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
        let cfg = self.config_root();
        let mut store = match SessionStore::load_from_dir(&cfg, self.secret_vault.as_ref()) {
            Ok(store) => store, Err(error) => return api_error(500, error),
        };
        let mut unique = std::collections::HashSet::new();
        let mut found = std::collections::HashSet::new();
        let mut imported = Vec::new();
        let mut skipped = Vec::new();
        let mut omitted_keys = Vec::new();
        let mut created = Vec::new();
        let mut staged_keys = Vec::new();
        let transactional = self.secret_vault.supports_session_material_transactions();
        let result: Result<(), String> = (|| {
            for mut candidate in report.imported.into_iter().filter(|site| selection.contains(&site.name)) {
                if !unique.insert(candidate.name.to_ascii_lowercase()) {
                    return Err("The import contains duplicate selected session names.".to_string());
                }
                found.insert(candidate.name.clone());
                let existing = store.find(&candidate.name).map(|site| site.name.clone());
                if existing.is_some() && !overwrite {
                    skipped.push(json!({"name":candidate.name,"reason":"A stored session with that name already exists."}));
                    continue;
                }
                if has_content {
                    if candidate.tunnel_prior_hops.as_deref().map(sshboss_engine::jump_keys::jump_keyfiles).transpose()?.is_some_and(|keys| !keys.is_empty()) {
                        return Err(format!("Cannot import '{}' from uploaded content: a preceding jump references a local key file. Import the local OpenSSH config instead, or configure the route manually.", candidate.name));
                    }
                    if candidate.private_key.take().is_some() || candidate.tunnel_private_key.take().is_some() {
                        omitted_keys.push(candidate.name.clone());
                    }
                }
                let mut site = StoredSite::new(&candidate.name, candidate.protocol, &candidate.host);
                site.port = candidate.port;
                site.username = candidate.username;
                site.password = candidate.password;
                site.private_key = candidate.private_key;
                site.remote_directory = candidate.remote_directory;
                if site.protocol == sshboss_types::ProtocolScheme::Local { site.local_directory = candidate.local_directory; }
                if let Some(th) = candidate.tunnel_host.filter(|h| !h.trim().is_empty()) {
                    site.tunnel.enabled = true;
                    site.tunnel.host = th;
                    site.tunnel.port = candidate.tunnel_port.unwrap_or(22);
                    site.tunnel.username = candidate.tunnel_username.unwrap_or_default();
                    site.tunnel.keyfile = candidate.tunnel_private_key;
                }
                if let Some(hops) = candidate.tunnel_prior_hops {
                    site.extra_fields.insert("tunnel_prior_hops".to_string(), hops);
                }
                if let Some(pc) = candidate.proxy_command.filter(|c| !c.trim().is_empty()) {
                    site.proxy_method = "CMD".to_string();
                    site.proxy_command = pc;
                }
                validate_imported_site_with_jump_keys(&site, source == "openssh" && !has_content)?;
                if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
                    if sshboss_engine::jump_keys::jump_keyfiles(raw)?.iter().any(|path| std::path::Path::new(path).extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("pub"))) {
                        return Err("A preceding jump identity must be a private key, not a public key file.".into());
                    }
                }
                if transactional { stage_session_ssh_keys(&mut site, &mut staged_keys)?; }
                else { protect_stored_ssh_keys(&mut site, &cfg, self.secret_vault.as_ref(), &mut created)?; }
                if let Some(existing) = existing { store.remove(&existing); }
                imported.push(site.name.clone());
                store.upsert(site);
            }
            if found != selection { return Err("Some selected sessions are no longer in the import source.".to_string()); }
            if !imported.is_empty() {
                if transactional {
                    let materials: Vec<_> = staged_keys.iter().map(StagedSessionKey::as_import).collect();
                    store.save_with_materials(&cfg, self.secret_vault.as_ref(), &materials)?;
                } else { store.save_to_dir(&cfg, self.secret_vault.as_ref())?; }
            }
            Ok(())
        })();
        if let Err(error) = result {
            for file in created { let _ = std::fs::remove_file(file); }
            return api_error(400, error);
        }
        ApiReply { status: 200, payload: json!({"success":true, "path":display_path, "imported":imported, "skipped":skipped, "omitted_keys":omitted_keys}) }
    }

    pub(crate) fn handle_import_openssh(&self, body: Value) -> ApiReply {
        let text = body.get("content").and_then(|v| v.as_str()).unwrap_or("");
        let report = parse_openssh_config(text, None);
        ApiReply{ status: 200, payload: serde_json::to_value(report).unwrap_or(json!({}))}
    }
    pub(crate) fn handle_import_filezilla(&self, mut body: Value) -> ApiReply {
        let parsed = parse_filezilla_xml(body.get("content").and_then(|v| v.as_str()).unwrap_or(""));
        zeroize_json_secret_fields(&mut body, &["content"]);
        match parsed {
            Ok(r) => ApiReply{ status: 200, payload: serde_json::to_value(r).unwrap_or(json!({}))},
            Err(e) => ApiReply{ status: 400, payload: json!({"error": e})},
        }
    }

    // Missing files are new stores; unreadable or malformed files are not.
    pub(crate) fn read_json_store(path: &Path, default: Value, kind: &str) -> Result<Value, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(default),
            Err(e) => return Err(format!("Cannot read {}: {e}", path.display())),
        };
        let value: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Invalid {}: {e}", path.display()))?;
        let valid = match kind {
            "bookmarks" => {
                value.is_object()
                    && ["local", "remote"]
                        .iter()
                        .all(|key| value.get(*key).is_some_and(Value::is_array))
                    && value.get("both").is_none_or(Value::is_array)
            }
            "workspaces" => value.is_object() && value.get("workspaces").is_some_and(Value::is_object),
            _ => false,
        };
        if !valid { return Err(format!("Invalid {} structure", path.display())); }
        Ok(value)
    }

    pub(crate) fn read_bookmark_store(&self, path: &Path) -> Result<Value, String> {
        if !self.secret_vault.supports_session_material_transactions() {
            return Self::read_json_store(path, json!({"local": [], "remote": []}), "bookmarks");
        }
        let Some(bytes) = sshboss_engine::protected_file::read(path, "bookmarks", self.secret_vault.as_ref())? else {
            return Ok(json!({"local": [], "remote": []}));
        };
        let value: Value = serde_json::from_slice(&bytes).map_err(|e| format!("Invalid bookmarks: {e}"))?;
        if !value.is_object() || !["local", "remote"].iter().all(|key| value.get(*key).is_some_and(Value::is_array)) || !value.get("both").is_none_or(Value::is_array) {
            return Err("Invalid bookmarks structure".into());
        }
        Ok(value)
    }

    pub(crate) fn write_bookmark_store(&self, path: &Path, bytes: &[u8]) -> Result<(), String> {
        if self.secret_vault.supports_session_material_transactions() {
            sshboss_engine::protected_file::write(path, "bookmarks", self.secret_vault.as_ref(), bytes)
        } else {
            write_private_file_atomic(path, bytes).map_err(|e| e.to_string())
        }
    }

    pub(crate) fn handle_get_bookmarks(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let cfg = self.state.lock().expect("m").config_root.clone();
        let path = cfg.join("bookmarks.json");
        let data = match self.read_bookmark_store(&path) { Ok(data) => data, Err(e) => return api_error(500, e) };
        if let Some(side) = query.get("side") {
            if !matches!(side.as_str(), "local" | "remote" | "both") {
                return ApiReply{ status: 400, payload: json!({"success": false, "error": "side must be local, remote or both"})};
            }
            let arr = data.get(side).cloned().unwrap_or(json!([]));
            ApiReply{ status: 200, payload: json!({"success": true, "bookmarks": arr, "file": path.to_string_lossy()})}
        } else {
            ApiReply{ status: 200, payload: json!({"success": true, "bookmarks": data, "file": path.to_string_lossy()})}
        }
    }
    pub(crate) fn handle_save_bookmarks(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        // POST /api/bookmarks with raw bookmarks object
        let cfg = self.state.lock().expect("m").config_root.clone();
        let next = body.get("bookmarks").cloned().unwrap_or(body.clone());
        let path = cfg.join("bookmarks.json");
        if let Err(e) = self.read_bookmark_store(&path) { return api_error(500, e); }
        if !next.is_object()
            || !["local", "remote"].iter().all(|key| next.get(*key).is_some_and(Value::is_array))
            || !next.get("both").is_none_or(Value::is_array)
        {
            return api_error(400, "Invalid bookmarks structure.");
        }
        let bytes = serde_json::to_vec_pretty(&next).unwrap_or_default();
        if let Err(e) = self.write_bookmark_store(&path, &bytes) {
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e.to_string()})};
        }
        ApiReply{ status: 200, payload: json!({"success": true, "file": path.to_string_lossy()})}
    }
    pub(crate) fn handle_bookmarks_save(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let side = body.get("side").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let old_name = body
            .get("old_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if !matches!(side.as_str(), "local" | "remote" | "both") {
            return ApiReply{ status: 400, payload: json!({"success": false, "error": "side must be local, remote or both"})};
        }
        if name.is_empty() || name.chars().any(char::is_control) {
            return ApiReply{ status: 400, payload: json!({"success": false, "error": "A valid bookmark name is required"})};
        }
        let entry_json = if side == "both" {
            let local_path = body.get("local_path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let remote_path = body.get("remote_path").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if local_path.is_empty()
                || remote_path.is_empty()
                || local_path.chars().any(char::is_control)
                || remote_path.chars().any(char::is_control)
            {
                return ApiReply{ status: 400, payload: json!({"success": false, "error": "Both local_path and remote_path are required"})};
            }
            json!({"name": name, "local_path": local_path, "remote_path": remote_path})
        } else {
            let bm_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if bm_path.is_empty() || bm_path.chars().any(char::is_control) {
                return ApiReply{ status: 400, payload: json!({"success": false, "error": "name and path required"})};
            }
            json!({"name": name, "path": bm_path})
        };
        let cfg = self.state.lock().expect("m").config_root.clone();
        let file = cfg.join("bookmarks.json");
        let mut data = match self.read_bookmark_store(&file) { Ok(data) => data, Err(e) => return api_error(500, e) };
        if !data.is_object() { data = json!({"local": [], "remote": []}); }
        if data.get(&side).is_none() {
            if let Some(obj) = data.as_object_mut() {
                obj.insert(side.clone(), json!([]));
            }
        }
        if let Some(a) = data.get_mut(&side).and_then(|v| v.as_array_mut()) {
            if let Some(ref prev) = old_name {
                if prev != &name {
                    a.retain(|e| e.get("name").and_then(|v| v.as_str()).unwrap_or("") != name);
                }
                if let Some(existing) = a
                    .iter_mut()
                    .find(|e| e.get("name").and_then(|v| v.as_str()).unwrap_or("") == prev)
                {
                    *existing = entry_json.clone();
                } else {
                    a.push(entry_json.clone());
                }
            } else {
                a.retain(|e| e.get("name").and_then(|v| v.as_str()).unwrap_or("") != name);
                a.push(entry_json.clone());
            }
        }
        let bytes = serde_json::to_vec_pretty(&data).unwrap_or_default();
        if let Err(e) = self.write_bookmark_store(&file, &bytes) {
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e.to_string()})};
        }
        ApiReply{ status: 200, payload: json!({"success": true, "bookmark": entry_json, "file": file.to_string_lossy()})}
    }
    pub(crate) fn handle_bookmarks_reorder(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let side = body.get("side").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if !matches!(side.as_str(), "local" | "remote" | "both") {
            return ApiReply {
                status: 400,
                payload: json!({"success": false, "error": "side must be local, remote or both"}),
            };
        }
        let name = body.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if name.is_empty() || name.chars().any(char::is_control) {
            return ApiReply {
                status: 400,
                payload: json!({"success": false, "error": "A valid bookmark name is required"}),
            };
        }
        let direction = body
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(direction.as_str(), "up" | "down") {
            return ApiReply {
                status: 400,
                payload: json!({"success": false, "error": "direction must be up or down"}),
            };
        }
        let cfg = self.state.lock().expect("m").config_root.clone();
        let file = cfg.join("bookmarks.json");
        let mut data = match self.read_bookmark_store(&file) {
            Ok(data) => data,
            Err(e) => return api_error(500, e),
        };
        let Some(arr) = data.get_mut(&side).and_then(Value::as_array_mut) else {
            return api_error(404, "Bookmark not found.");
        };
        let Some(idx) = arr
            .iter()
            .position(|entry| entry.get("name").and_then(Value::as_str) == Some(name.as_str()))
        else {
            return api_error(404, "Bookmark not found.");
        };
        if direction == "up" && idx > 0 {
            arr.swap(idx, idx - 1);
        } else if direction == "down" && idx + 1 < arr.len() {
            arr.swap(idx, idx + 1);
        }
        let updated = arr.clone();
        let bytes = serde_json::to_vec_pretty(&data).unwrap_or_default();
        if let Err(e) = self.write_bookmark_store(&file, &bytes) {
            return api_error(500, e.to_string());
        }
        ApiReply {
            status: 200,
            payload: json!({"success": true, "bookmarks": updated, "file": file.to_string_lossy()}),
        }
    }

    pub(crate) fn handle_bookmarks_delete(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let side = body.get("side").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !matches!(side.as_str(), "local" | "remote" | "both") {
            return ApiReply{ status: 400, payload: json!({"success": false, "error": "side must be local, remote or both"})};
        }
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cfg = self.state.lock().expect("m").config_root.clone();
        let file = cfg.join("bookmarks.json");
        let mut data = match self.read_bookmark_store(&file) { Ok(data) => data, Err(e) => return api_error(500, e) };
        if let Some(a) = data.get_mut(&side).and_then(|v| v.as_array_mut()) {
            a.retain(|e| e.get("name").and_then(|v| v.as_str()).unwrap_or("") != name);
        }
        let bytes = serde_json::to_vec_pretty(&data).unwrap_or_default();
        if let Err(e) = self.write_bookmark_store(&file, &bytes) { return api_error(500, e.to_string()); }
        ApiReply{ status: 200, payload: json!({"success": true, "file": file.to_string_lossy()})}
    }

    pub(crate) fn read_workspace_store(&self, path: &Path) -> Result<Value, String> {
        let Some(bytes) = sshboss_engine::protected_file::read(path, "workspaces", self.secret_vault.as_ref())? else {
            return Ok(json!({"workspaces": {}}));
        };
        let value: Value = serde_json::from_slice(&bytes).map_err(|e| format!("Invalid workspace file: {e}"))?;
        if value.is_array() {
            let old: Vec<sshboss_types::WorkspaceSnapshot> = serde_json::from_value(value).map_err(|e| format!("Invalid legacy workspace file: {e}"))?;
            let mut workspaces = serde_json::Map::new();
            for item in old {
                if workspaces.contains_key(&item.name) { return Err("Duplicate legacy workspace name".into()); }
                let tabs: Vec<Value> = item.tabs.into_iter().map(|tab| json!({"name": tab.session_name, "kind": "remote", "site": tab.session_name, "local_dir": tab.local_dir, "remote_dir": tab.remote_dir})).collect();
                workspaces.insert(item.name, json!({"tabs": tabs, "active": item.active_index, "updated": 0}));
            }
            return Ok(json!({"workspaces": workspaces}));
        }
        if !value.is_object() || !value.get("workspaces").is_some_and(Value::is_object) {
            return Err("Invalid workspace structure".into());
        }
        Ok(value)
    }

    pub(crate) fn write_workspace_store(&self, path: &Path, value: &Value) -> Result<(), String> {
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(value).map_err(|e| e.to_string())?);
        sshboss_engine::protected_file::write(path, "workspaces", self.secret_vault.as_ref(), &bytes)
    }

    pub(crate) fn handle_get_workspaces(&self) -> ApiReply {
        let cfg = self.state.lock().expect("m").config_root.clone();
        let path = cfg.join("workspaces.json");
        let data = match self.read_workspace_store(&path) { Ok(data) => data, Err(e) => return api_error(500, e) };
        let mut workspaces: Vec<Value> = data
            .get("workspaces")
            .and_then(Value::as_object)
            .map(|entries| {
                entries
                    .iter()
                    .map(|(name, entry)| {
                        let tabs = entry
                            .get("tabs")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let active = entry.get("active").and_then(Value::as_u64).unwrap_or(0);
                        let updated = entry.get("updated").and_then(Value::as_u64).unwrap_or(0);
                        json!({
                            "name": name,
                            "tab_count": tabs.len(),
                            "active": active,
                            "updated": updated,
                            "tabs": tabs,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        workspaces.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        ApiReply{ status: 200, payload: json!({"success": true, "workspaces": workspaces, "file": path.to_string_lossy()})}
    }
    pub(crate) fn handle_save_workspaces(&self, body: Value) -> ApiReply {
        let cfg = self.state.lock().expect("m").config_root.clone();
        let next = if body.get("workspaces").is_some_and(|value| value.get("workspaces").is_some_and(Value::is_object)) {
            body.get("workspaces").cloned().unwrap_or_default()
        } else { body };
        let path = cfg.join("workspaces.json");
        if let Err(e) = self.read_workspace_store(&path) { return api_error(500, e); }
        if !next.is_object() || !next.get("workspaces").is_some_and(Value::is_object) { return api_error(400, "Invalid workspace structure."); }
        if let Err(e) = self.write_workspace_store(&path, &next) {
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e.to_string()})};
        }
        ApiReply{ status: 200, payload: json!({"success": true})}
    }
    pub(crate) fn handle_workspaces_save(&self, body: Value) -> ApiReply {
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if name.is_empty() { return ApiReply{ status: 400, payload: json!({"success": false, "error": "workspace name required"})}; }
        let cfg = self.state.lock().expect("m").config_root.clone();
        let (tabs, active) = {
            let g = self.state.lock().expect("m");
            let mut ordered: Vec<&TabRuntime> = g.tabs.values().collect();
            ordered.sort_by_key(|tab| tab.id);
            if ordered.iter().any(|tab| !tab.is_local && tab.site_name.as_deref().is_none_or(str::is_empty)) {
                return api_error(400, "Save each remote session as a saved site before saving a workspace; credentials are not stored in workspaces.");
            }
            let active = ordered.iter().position(|tab| Some(tab.id) == g.active_tab_id).unwrap_or(0);
            let tabs: Vec<Value> = ordered.iter().map(|t| json!({"name": t.name, "kind": if t.is_local { "local"} else {"remote"}, "local_dir": t.local_dir, "remote_dir": t.remote_dir, "site": t.site_name})).collect();
            (tabs, active)
        };
        if tabs.is_empty() { return ApiReply{ status: 400, payload: json!({"success": false, "error": "There are no open tabs to save."})}; }
        if tabs.len() > 100 { return api_error(400, "A workspace can contain at most 100 tabs."); }
        let path = cfg.join("workspaces.json");
        let mut data = match self.read_workspace_store(&path) { Ok(data) => data, Err(e) => return api_error(500, e) };
        if !data.is_object() { data = json!({}); }
        if data.get("workspaces").is_none() { data["workspaces"] = json!({}); }
        if !data["workspaces"].is_object() { return api_error(400, "Invalid workspace file."); }
        let overw = body.get("overwrite").and_then(|v| v.as_bool()).unwrap_or(false);
        if data["workspaces"].get(&name).is_some() && !overw {
            return ApiReply{ status: 409, payload: json!({"success": false, "error": format!("A workspace named \"{name}\" already exists."), "exists": true})};
        }
        let updated = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        data["workspaces"][&name] = json!({"tabs": tabs, "active": active, "updated": updated});
        if let Err(e) = self.write_workspace_store(&path, &data) {
            return ApiReply{ status: 500, payload: json!({"success": false, "error": e.to_string()})};
        }
        ApiReply{ status: 200, payload: json!({"success": true, "workspace": json!({"name": name, "updated": updated})})}
    }
    pub(crate) fn handle_workspaces_rename(&self, body: Value) -> ApiReply {
        let old_name = body
            .get("old_name")
            .or_else(|| body.get("source"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let new_name = body
            .get("new_name")
            .or_else(|| body.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if old_name.is_empty() || new_name.is_empty() {
            return api_error(400, "Both the current and new workspace names are required.");
        }
        if new_name.chars().any(char::is_control) {
            return api_error(400, "Workspace name must not contain control characters.");
        }
        if old_name == new_name {
            return api_error(400, "The new workspace name must be different from the current name.");
        }
        let overwrite = body.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
        let cfg = self.state.lock().expect("m").config_root.clone();
        let path = cfg.join("workspaces.json");
        let mut data = match self.read_workspace_store(&path) {
            Ok(data) => data,
            Err(e) => return api_error(500, e),
        };
        let Some(workspaces) = data.get_mut("workspaces").and_then(Value::as_object_mut) else {
            return api_error(400, "Invalid workspace file.");
        };
        if !workspaces.contains_key(&old_name) {
            return api_error(404, format!("No workspace named \"{old_name}\" exists."));
        }
        if workspaces.contains_key(&new_name) && !overwrite {
            return ApiReply {
                status: 409,
                payload: json!({
                    "success": false,
                    "error": format!("A workspace named \"{new_name}\" already exists."),
                    "exists": true,
                }),
            };
        }
        let Some(mut entry) = workspaces.remove(&old_name) else {
            return api_error(404, format!("No workspace named \"{old_name}\" exists."));
        };
        let updated = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if entry.is_object() {
            entry["updated"] = json!(updated);
        }
        workspaces.insert(new_name.clone(), entry);
        if let Err(e) = self.write_workspace_store(&path, &data) {
            return api_error(500, e);
        }
        ApiReply {
            status: 200,
            payload: json!({"success": true, "workspace": {"name": new_name, "updated": updated}}),
        }
    }
    pub(crate) fn handle_workspaces_delete(&self, body: Value) -> ApiReply {
        let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cfg = self.state.lock().expect("m").config_root.clone();
        let path = cfg.join("workspaces.json");
        let mut data = match self.read_workspace_store(&path) { Ok(data) => data, Err(e) => return api_error(500, e) };
        if data.get("workspaces").and_then(|w| w.get(&name)).is_none() {
            return ApiReply{ status: 400, payload: json!({"success": false, "error": format!("No workspace named \"{name}\" exists.")})};
        }
        if let Some(obj) = data.get_mut("workspaces").and_then(|v| v.as_object_mut()) { obj.remove(&name); }
        if let Err(e) = self.write_workspace_store(&path, &data) { return api_error(500, e.to_string()); }
        ApiReply{ status: 200, payload: json!({"success": true})}
    }


}

//! Session tab connection, auto-reconnect, host-key cache, and pane listing handlers.

use super::*;

fn missing_native_directory(raw: &str) -> bool {
    let path = raw.trim();
    if path.is_empty() || path.chars().any(char::is_control) || is_saf_path(path) { return false; }
    match std::fs::metadata(path) {
        Ok(metadata) => !metadata.is_dir(),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

impl CommanderService {
    pub(crate) async fn open_tab_async(&self, body: Value) -> ApiReply {
        if let Some(value) = body.get("connect_timeout") {
            if !value.as_u64().is_some_and(|n| (1..=60).contains(&n)) {
                return api_error(400, "Connection timeout must be an integer from 1 to 60 seconds.");
            }
        }
        let session = body.get("session").cloned().unwrap_or(json!({}));
        let site_name = body.get("site_name").and_then(Value::as_str).filter(|s| !s.is_empty());
        if site_name.is_none() && session_is_local(&session) { return self.handle_tabs_open(body); }
        let root = self.config_root();
        let (mut spec, mut clean) = match tabs::parse_gui_session_spec(&session, site_name, &root, self.secret_vault.as_ref()) {
            Ok(value) => value,
            Err(error) => return api_error(400, error),
        };
        if spec.session.protocol == sshboss_types::ProtocolScheme::Local
            && body.get("expected_site").is_none()
            && body.get("connect_timeout").is_none()
            && body.get("use_alt_host").and_then(Value::as_bool) != Some(true)
        {
            let right = spec
                .raw_fields
                .get("other_local_dir")
                .cloned()
                .unwrap_or_else(|| spec.session.initial_dir.clone());
            let reply = self.create_local_tab(spec.session.local_dir.clone(), right);
            if reply.status == 200 {
                if let Some(name) = site_name {
                    let _guard = self.session_key_lock.lock().expect("session key lock");
                    Self::touch_saved_site_last_used_locked(&root, self.secret_vault.as_ref(), name);
                }
            }
            return reply;
        }
        if let Some(expected) = body.get("expected_site") {
            if expected.get("host").and_then(Value::as_str) != Some(spec.session.host.as_str())
                || expected.get("port").and_then(Value::as_u64) != Some(u64::from(spec.session.port))
                || expected.get("protocol").and_then(Value::as_str) != Some(spec.session.protocol.as_str()) {
                return api_error(409, "The saved site changed. Refresh the server list and select it again.");
            }
        }
        if let Some(seconds) = body.get("connect_timeout").and_then(Value::as_u64) {
            spec.timeout_secs = seconds;
        }
        // Monitor connections must represent the exact endpoint they check.
        if body.get("expected_site").is_some() {
            if body.get("use_alt_host").and_then(Value::as_bool) == Some(true) {
                return api_error(400, "A monitored endpoint cannot be replaced with an alternate host.");
            }
            spec.raw_fields.insert("sshboss_disable_fallback".into(), "1".into());
        }
        if body.get("use_alt_host").and_then(Value::as_bool) == Some(true) {
            if let Err(error) = tabs::select_alternate(&mut spec) { return api_error(400, error); }
            spec.raw_fields.insert("sshboss_prefer_alt".into(), "1".into());
            if let Some(object) = clean.as_object_mut() {
                object.insert("host".into(), json!(spec.session.host));
                object.insert("port".into(), json!(spec.session.port));
                object.insert("hostkey".into(), json!(""));
            }
        }
        if spec.session.hostkey.trim() == "*" || spec.session.tunnel.as_ref().is_some_and(|t| t.hostkey.trim() == "*") {
            return api_error(400, WILDCARD_SSH_HOST_KEYS_UNSUPPORTED);
        }
        if let Some(object) = clean.as_object_mut() {
            for key in ["proxy_password", "passphrase", "key_passphrase", "password", "tunnel_password", "tunnel_passphrase", "clear_key_passphrase", "keep_password", "keep_key_passphrase", "keep_tunnel_password", "keep_tunnel_passphrase"] { object.remove(key); }
            if let Some(tunnel) = object.get_mut("tunnel").and_then(Value::as_object_mut) {
                for key in ["password", "passphrase"] { tunnel.remove(key); }
            }
        }
        let mut local_warning = None;
        let local = if spec.session.local_dir.is_empty() { self.default_local_dir() } else {
            match check_local_pane_directory(&spec.session.local_dir, "local_dir") {
                Ok(path) => path,
                Err(error) => {
                    // A saved location can belong to the machine that exported
                    // the session. Keep it in the store, but let manual remote
                    // connections use this machine's default when it is absent.
                    // Explicit edits, provider errors and automatic reconnects
                    // retain their existing behavior.
                    let saved_matches = site_name.is_some_and(|name| {
                        SessionStore::load_from_dir(&root, self.secret_vault.as_ref()).ok()
                            .and_then(|store| store.find(name).map(|site| site.local_directory == spec.session.local_dir))
                            .unwrap_or(false)
                    });
                    if !saved_matches || body.get("automatic").and_then(Value::as_bool) == Some(true)
                        || !missing_native_directory(&spec.session.local_dir) {
                        return api_error(400, error);
                    }
                    let fallback = self.default_local_dir();
                    let warning = format!("The saved local folder '{}' is unavailable on this device. Using '{}' for this connection; the saved folder was not changed.", spec.session.local_dir, fallback);
                    self.add_log(&warning, "warning");
                    spec.session.local_dir = fallback.clone();
                    if let Some(object) = clean.as_object_mut() { object.insert("local_dir".into(), json!(fallback)); }
                    local_warning = Some(warning);
                    fallback
                }
            }
        };
        let mut tab = {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            if body.get("automatic").and_then(Value::as_bool) == Some(true) {
                let eligible = site_name.and_then(|name| {
                    let store = SessionStore::load_from_dir(&root, self.secret_vault.as_ref()).ok()?;
                    let site = store.find(name)?;
                    let intentions = auto_reconnect::load(&root, self.secret_vault.as_ref()).ok()?;
                    let identity = auto_reconnect::Identity::of(site);
                    Some(auto_reconnect::enabled(site) && intentions.get(name) == Some(&identity)
                        && spec.session.protocol == site.protocol
                        && tabs::site_matches_endpoint(site, &spec.session.host, spec.session.port)
                        && (site.username.is_empty() || spec.session.username == site.username))
                }).unwrap_or(false);
                if !eligible { return api_error(409, "Automatic reconnection is no longer enabled for this saved session."); }
            }
            let mut state = self.state.lock().expect("state mutex");
            if let Some(name) = site_name {
                let automatic = body.get("automatic").and_then(Value::as_bool) == Some(true);
                let pending_same = state.pending_sites.values().any(|site| site == name);
                let open_same = state.tabs.values().any(|tab| tab.site_name.as_deref() == Some(name));
                if (automatic && (pending_same || open_same)) || (!automatic && state.auto_inflight.contains(name)) {
                    return api_error(409, "A connection to this saved session is already in progress.");
                }
            }
            let id = state.next_tab_id;
            state.next_tab_id += 1;
            state.pending_connections.insert(id);
            state.dial_cancels.insert(id, Arc::new(tokio::sync::Notify::new()));
            if let Some(name) = site_name { state.pending_sites.insert(id, name.to_string()); }
            if body.get("automatic").and_then(Value::as_bool) == Some(true) { state.auto_pending.insert(id); }
            TabRuntime {
                id, name: body.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&spec.session.host).to_string(),
                site_name: site_name.map(str::to_string), is_local: false, connected: false,
                local_dir: local, remote_dir: String::new(), other_local_dir: String::new(),
                observed_hostkey: String::new(), hostkey_role: String::new(), hostkey_changed: false,
                error: String::new(), spec: Some(spec), session_json: clean, remote: None,
            }
        };
        let mut reply = self.connect_tab(&mut tab).await;
        if let Some(warning) = local_warning {
            if let Some(object) = reply.payload.as_object_mut() {
                object.insert("warning".into(), json!(warning));
            }
        }
        reply
    }

    pub(crate) async fn connect_tab(&self, tab: &mut TabRuntime) -> ApiReply {
        let mut dial_spec = match tab.spec.as_ref() { Some(s) => s.clone(), None => return api_error(400, "Missing session settings") };
        let config_root = self.config_root();
        let service = self.clone();
        let tab_id = tab.id;
        let _dial_cancellation = DialCancellation { state: Arc::clone(&self.state), tab: tab_id };
        let log_sink: sshboss_proto::ssh::SshEventLogger = Arc::new(move |message| {
            service.add_log(&format!("[Connection {tab_id}] {message}"), "info");
        });
        log_sink("Preparing connection and authentication settings.");
        let _temporary_keys = match materialize_vault_key_paths(&mut dial_spec, &config_root, self.secret_vault.as_ref()) {
            Ok(files) => files,
            Err(error) => {
                log_sink("Could not prepare authentication credentials.");
                let mut state = self.state.lock().expect("state mutex");
                state.pending_connections.remove(&tab.id);
                state.pending_sites.remove(&tab.id);
                state.auto_pending.remove(&tab.id);
                if let Some(current) = state.tabs.get_mut(&tab.id) {
                    current.connected = false;
                    current.remote = None;
                    current.error = error.clone();
                }
                return api_error(400, error);
            },
        };
        log_sink(&format!("Starting connection (timeout: {} seconds).", dial_spec.timeout_secs.max(1)));
        // A dial that outlives its tab has to be told to stop rather than waited
        // out. The dispatch carrying this dial holds a shared config-activity
        // permit until it answers, and the close that removes the tab needs the
        // exclusive one, so a close that queued behind the dial would sit through
        // the whole connection timeout for a cancellation the user already asked
        // for - and would take every other request with it, because a waiting
        // writer blocks new readers. `cancel_dial` is what the close calls, from
        // outside the permit, before it asks for it. Dropping the dial here costs
        // nothing the timeout path does not already cost: both abandon the same
        // future, and the tab is gone either way.
        let cancel = self.state.lock().expect("state mutex").dial_cancels.get(&tab.id).cloned();
        let dial = tokio::time::timeout(
            std::time::Duration::from_secs(dial_spec.timeout_secs.max(1)) + std::time::Duration::from_millis(250),
            tabs::dial_gui_tab_session(&dial_spec, &config_root, false, "en", Some(log_sink.clone()), self.secret_vault.clone()),
        );
        let mut result = match cancel {
            Some(cancel) => tokio::select! {
                biased;
                () = cancel.notified() => {
                    log_sink("Connection cancelled while it was still dialing.");
                    let mut state = self.state.lock().expect("state mutex");
                    state.pending_connections.remove(&tab.id);
                    state.pending_sites.remove(&tab.id);
                    state.auto_pending.remove(&tab.id);
                    if let Some(current) = state.tabs.get_mut(&tab.id) {
                        current.connected = false;
                        current.remote = None;
                        current.error = "Connection was cancelled.".to_string();
                    }
                    return api_error(400, "Connection was cancelled.");
                }
                dialed = dial => match dialed {
                    Ok(result) => result,
                    Err(_) => Err(GuiConnectError::Failed(format!(
                        "Connection timed out after {} seconds.", dial_spec.timeout_secs.max(1)
                    ))),
                },
            },
            // No handle was registered. No caller does that today - an open and a
            // reconnect register one with the reservation they make, and the
            // host-key verification dial registers one of its own - so this is the
            // fallback for a dial nothing can signal, which waits out its timeout
            // exactly as it did before.
            None => match dial.await {
                Ok(result) => result,
                Err(_) => Err(GuiConnectError::Failed(format!(
                    "Connection timed out after {} seconds.", dial_spec.timeout_secs.max(1)
                ))),
            },
        };
        // Only a definite direct TCP-connect failure can trigger a fallback.
        // Host-key, TLS, authentication, proxy and generic timeout errors are
        // deliberately not treated as proof that the first host is offline.
        let should_fallback = !dial_spec.raw_fields.contains_key("sshboss_disable_fallback")
            && matches!(&result, Err(GuiConnectError::Failed(error)) if direct_connect_failure(&dial_spec, error))
            && dial_spec.raw_fields.get("alt_fallback").is_some_and(|v| v == "1")
            && tabs::alternate_endpoint(&dial_spec).is_ok_and(|(alt_host, alt_port)| {
                alt_host != dial_spec.session.host || alt_port != dial_spec.session.port
            });
        if should_fallback {
            if let Err(GuiConnectError::Failed(error)) = &result {
                log_sink(&format!("Primary connection failed: {error}"));
            }
            if !self.state.lock().expect("state mutex").pending_connections.contains(&tab.id) {
                return api_error(400, "Connection was cancelled.");
            }
            // Update both the private runtime spec (which holds original key
            // references) and the materialized copy used only for this dial.
            if let (Some(spec), Ok(())) = (tab.spec.as_mut(), tabs::select_alternate(&mut dial_spec)) {
                if let Err(error) = tabs::select_alternate(spec) { return api_error(400, error); }
                if let Some(object) = tab.session_json.as_object_mut() {
                    object.insert("host".into(), json!(dial_spec.session.host));
                    object.insert("port".into(), json!(dial_spec.session.port));
                    object.insert("hostkey".into(), json!(""));
                }
                log_sink(&format!("Primary host could not be reached; trying alternate host {}:{}.", dial_spec.session.host, dial_spec.session.port));
                result = match tokio::time::timeout(
                    std::time::Duration::from_secs(dial_spec.timeout_secs.max(1)),
                    tabs::dial_gui_tab_session(&dial_spec, &config_root, false, "en", Some(log_sink.clone()), self.secret_vault.clone()),
                ).await {
                    Ok(result) => result,
                    Err(_) => Err(GuiConnectError::Failed(format!("Alternate connection timed out after {} seconds.", dial_spec.timeout_secs.max(1)))),
                };
            }
        }
        // Serialize intent updates with session edits and intentional tab closes.
        let _session_guard = self.session_key_lock.lock().expect("session key lock");
        let restore_identity: Result<Option<(String, auto_reconnect::Identity)>, String> = if result.is_ok() {
            if let Some(name) = tab.site_name.as_deref() {
                SessionStore::load_from_dir(&config_root, self.secret_vault.as_ref()).map(|store| {
                    store.find(name).filter(|site| tab.spec.as_ref().is_some_and(|spec| {
                        site.protocol == spec.session.protocol
                            && tabs::site_matches_endpoint(site, &spec.session.host, spec.session.port)
                            && (site.username.is_empty() || site.username == spec.session.username)
                    })).map(|site| (name.to_string(), auto_reconnect::Identity::of(site)))
                })
            } else { Ok(None) }
        } else { Ok(None) };
        let mut state = self.state.lock().expect("state mutex");
        // Closing a tab or cancelling a challenge while dialing must not bring
        // it back to life after the asynchronous connection completes.
        if !state.pending_connections.contains(&tab.id) {
            return api_error(400, "Connection was cancelled.");
        }
        let message = match &result {
            Ok(_) => "Connection completed successfully.",
            Err(GuiConnectError::HostKeyChallenge(_)) => "Host-key verification is required; waiting for the user's decision.",
            Err(GuiConnectError::Failed(_)) => "Connection failed; see the error in the log.",
        };
        let timestamp_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_millis() as u64;
        state.logs.push(json!({"text": format!("[Connection {tab_id}] {message}"), "level": "info", "timestamp_ms": timestamp_ms}));
        if state.logs.len() > 500 { let mut old = state.logs.remove(0); wipe_log_entry(&mut old); }
        match result {
            Ok((session, remote_dir, observed)) => {
                tab.remote = Some(session);
                tab.remote_dir = remote_dir;
                tab.observed_hostkey = observed;
                tab.connected = true;
                tab.error.clear();
                state.pending_connections.remove(&tab.id);
                state.pending_sites.remove(&tab.id);
                state.auto_pending.remove(&tab.id);
                state.challenges.remove(&tab.id);
                state.active_tab_id = Some(tab.id);
                state.tabs.insert(tab.id, tab.clone());
                if let Some(name) = &tab.site_name {
                    state.auto_suspended.remove(name);
                    Self::touch_saved_site_last_used_locked(&config_root, self.secret_vault.as_ref(), name);
                }
                let warning = restore_identity.and_then(|identity| {
                    if let Some((name, identity)) = identity {
                        let mut intentions = auto_reconnect::load(&config_root, self.secret_vault.as_ref())?;
                        intentions.insert(name, identity);
                        auto_reconnect::save(&config_root, self.secret_vault.as_ref(), &intentions)?;
                    }
                    Ok(())
                }).err();
                if let Some(ref error) = warning {
                    state.logs.push(json!({"text": format!("Auto reconnect: {error}"), "level": "error"}));
                    if state.logs.len() > 500 { let mut old = state.logs.remove(0); wipe_log_entry(&mut old); }
                }
                ApiReply { status: 200, payload: json!({"success": true, "tab": tab.describe(), "warning": warning}) }
            }
            Err(GuiConnectError::HostKeyChallenge(challenge)) => {
                tabs::apply_challenge_to_tab(tab, &challenge);
                let response = tab.hostkey_challenge_json();
                state.challenges.insert(tab.id, tab.clone());
                ApiReply { status: 409, payload: json!({"success": false, "error": challenge.error, "challenge": response}) }
            }
            Err(GuiConnectError::Failed(error)) => {
                state.pending_connections.remove(&tab.id);
                state.pending_sites.remove(&tab.id);
                state.auto_pending.remove(&tab.id);
                if let Some(current) = state.tabs.get_mut(&tab.id) {
                    current.connected = false;
                    current.remote = None;
                    current.error = error.clone();
                }
                api_error(400, error)
            }
        }
    }

    pub(crate) fn touch_saved_site_last_used_locked(
        config_root: &Path,
        vault: &dyn sshboss_platform::SecretVault,
        site_name: &str,
    ) {
        let Ok(mut store) = SessionStore::load_from_dir(config_root, vault) else {
            return;
        };
        let Some(mut site) = store.find(site_name).cloned() else {
            return;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > 0 {
            site.last_used = Some(now);
            store.upsert(site);
            let _ = store.save_to_dir(config_root, vault);
        }
    }

    pub(crate) async fn reconnect_tab_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No such tab") };
        let (mut tab, ended_viewer) = {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            let root = self.config_root();
            let mut state = self.state.lock().expect("state mutex");
            state.monitors.forget(id);
            let tab = match state.tabs.get(&id).cloned() { Some(tab) => tab, None => return api_error(400, "No such tab") };
            if tab.is_local || (body.get("automatic").and_then(Value::as_bool) == Some(true) && tab.connected) {
                return ApiReply { status: 200, payload: json!({"success": true, "tab": tab.describe()}) };
            }
            if tab.spec.is_none() { return api_error(400, "Missing session settings"); }
            if body.get("automatic").and_then(Value::as_bool) == Some(true) {
                let eligible = tab.site_name.as_deref().and_then(|name| {
                    let store = SessionStore::load_from_dir(&root, self.secret_vault.as_ref()).ok()?;
                    let site = store.find(name)?;
                    let intentions = auto_reconnect::load(&root, self.secret_vault.as_ref()).ok()?;
                    let identity = auto_reconnect::Identity::of(site);
                    let spec = tab.spec.as_ref()?;
                    Some(auto_reconnect::enabled(site) && intentions.get(name) == Some(&identity)
                        && spec.session.protocol == site.protocol
                        && tabs::site_matches_endpoint(site, &spec.session.host, spec.session.port)
                        && (site.username.is_empty() || spec.session.username == site.username))
                }).unwrap_or(false);
                if !eligible { return api_error(409, "Automatic reconnection is no longer enabled for this saved session."); }
            }
            if !state.pending_connections.insert(id) { return api_error(409, "Connection already in progress"); }
            state.dial_cancels.insert(id, Arc::new(tokio::sync::Notify::new()));
            if let Some(name) = tab.site_name.as_ref() { state.pending_sites.insert(id, name.clone()); }
            if body.get("automatic").and_then(Value::as_bool) == Some(true) { state.auto_pending.insert(id); }
            if let Some(current) = state.tabs.get_mut(&id) { current.connected = false; current.remote = None; current.error.clear(); }
            state.desktop_tunnels.retain(|_, tunnel| tunnel.owner != Some(id));
            let ended_viewer = state.x2go.remove(&id);
            state.close_rdp_for_tab(id);
            (tab, ended_viewer)
        };
        drop(ended_viewer);
        // Reconnect to the directory being viewed, not the original startup
        // directory; credentials and approved host keys stay in the private spec.
        if let Some(spec) = tab.spec.as_mut() {
            spec.session.initial_dir = tab.remote_dir.clone();
            if spec.raw_fields.get("sshboss_prefer_alt").is_none_or(|v| v != "1") {
                if let Some(primary) = spec.raw_fields.remove("sshboss_primary_host") {
                    spec.session.host = primary;
                    if let Some(primary_port) = spec
                        .raw_fields
                        .remove("sshboss_primary_port")
                        .and_then(|value| value.parse::<u16>().ok())
                        .filter(|port| *port > 0)
                    {
                        spec.session.port = primary_port;
                    }
                    spec.session.hostkey = spec.raw_fields.remove("sshboss_primary_hostkey").unwrap_or_default();
                    if let Some(object) = tab.session_json.as_object_mut() {
                        object.insert("host".into(), json!(spec.session.host));
                        object.insert("port".into(), json!(spec.session.port));
                        object.insert("hostkey".into(), json!(spec.session.hostkey));
                    }
                }
            }
        }
        tab.connected = false;
        tab.remote = None;
        let reply = self.connect_tab(&mut tab).await;
        if reply.status == 200 {
            // The tab has a new session. A queued job that stopped on the
            // connection that died retries on this one; its job still holds
            // the old session (audit a94e9f8, I3, for deletes; ed3ed0c, J2,
            // for every side of the tab's jobs). The automatic reconnect
            // path comes through here too, so it needs no hook of its own.
            // The state lock is released before the queue's own is taken.
            let session = self.state.lock().expect("state mutex").tabs.get(&id).and_then(|tab| tab.remote.clone());
            if let Some(session) = session {
                self.queue.rebind_jobs(id, session);
            }
        }
        reply
    }

    /// Called once a second by the unlocked main window. All selection and
    /// reservations are made in the service, so multiple windows cannot start
    /// the same automatic attempt. Network operations never hold the locks.
    pub(crate) async fn auto_reconnect_tick(&self) -> ApiReply {
        let job = {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            let root = self.config_root();
            if !matches!(self.secret_vault.status(&root), Ok("unlocked")) {
                return ApiReply { status: 200, payload: json!({"success": true}) };
            }
            let store = match SessionStore::load_from_dir(&root, self.secret_vault.as_ref()) {
                Ok(store) => store, Err(error) => return api_error(500, error),
            };
            let intentions = match auto_reconnect::load(&root, self.secret_vault.as_ref()) {
                Ok(intentions) => intentions, Err(error) => return api_error(500, error),
            };
            let mut state = self.state.lock().expect("state mutex");
            let now = std::time::Instant::now();
            let mut selected: Option<(String, String, Option<u64>, Option<Arc<dyn sshboss_proto::RemoteSession>>)> = None;
            for site in store.sites() {
                if !auto_reconnect::enabled(site) || site.protocol == sshboss_types::ProtocolScheme::Local
                    || state.auto_inflight.contains(&site.name) || state.auto_suspended.contains(&site.name) { continue; }
                let identity = auto_reconnect::Identity::of(site);
                if intentions.get(&site.name) != Some(&identity) { continue; }
                if state.challenges.values().any(|tab| tab.site_name.as_deref() == Some(site.name.as_str()))
                    || state.pending_sites.values().any(|name| name == &site.name) { continue; }
                let matching_tab = state.tabs.values().filter(|tab| {
                    tab.site_name.as_deref() == Some(site.name.as_str()) && tab.spec.as_ref().is_some_and(|spec| {
                        spec.session.protocol == site.protocol
                            && tabs::site_matches_endpoint(site, &spec.session.host, spec.session.port)
                            && (site.username.is_empty() || site.username == spec.session.username)
                    })
                }).min_by_key(|tab| tab.connected);
                let (id, probe) = match matching_tab {
                    Some(tab) if tab.connected => {
                        if !matches!(site.protocol, sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes) { continue; }
                        (Some(tab.id), tab.remote.clone())
                    }
                    Some(tab) => (Some(tab.id), None),
                    None if state.tabs.values().any(|tab| tab.site_name.as_deref() == Some(site.name.as_str())) => continue,
                    None => (None, None),
                };
                let key = if probe.is_some() { format!("probe:{}", id.unwrap()) }
                    else { id.map(|id| format!("tab:{id}")).unwrap_or_else(|| format!("site:{}", site.name)) };
                let interval = auto_reconnect::interval(site);
                if let Some(last) = state.auto_retry_at.get(&key) {
                    if now.duration_since(*last).as_secs() < interval { continue; }
                } else if id.is_some() {
                    state.auto_retry_at.insert(key, now);
                    continue;
                }
                selected = Some((site.name.clone(), key, id, probe));
                break;
            }
            if let Some((name, key, _, _)) = &selected {
                state.auto_retry_at.insert(key.clone(), now);
                state.auto_inflight.insert(name.clone());
            }
            selected
        };
        let Some((name, key, id, probe)) = job else {
            return ApiReply { status: 200, payload: json!({"success": true}) };
        };
        let mut reservation = AutoReconnectReservation { state: Arc::clone(&self.state), name: name.clone(), completed: false };
        if let Some(session) = probe {
            if session.probe_connection().await == Some(false) {
                self.mark_connection_lost_if(id.unwrap(), &name, Some(&session));
            }
            self.state.lock().expect("state mutex").auto_retry_at.insert(key, std::time::Instant::now());
            reservation.completed = true;
            return ApiReply { status: 200, payload: json!({"success": true}) };
        }
        self.add_log(&format!("[Auto reconnect] Attempting saved session {name}."), "info");
        let result = if let Some(id) = id {
            self.reconnect_tab_async(json!({"tab": id, "automatic": true})).await
        } else {
            self.open_tab_async(json!({"name": name, "site_name": name, "session": {}, "automatic": true})).await
        };
        // Schedule the next retry from completion, not from the start of a
        // potentially slow connection attempt. Otherwise a timeout longer
        // than the configured interval can immediately trigger another dial.
        self.state.lock().expect("state mutex").auto_retry_at.insert(key, std::time::Instant::now());
        reservation.completed = true;
        if result.payload.get("challenge").is_some() {
            self.add_log(&format!("[Auto reconnect] {name}: host-key verification is required."), "error");
        } else if result.status != 200 {
            let error = result.payload["error"].as_str().unwrap_or("Connection failed.");
            let lower = error.to_ascii_lowercase();
            if lower.contains("authenticat") || lower.contains("private key") || lower.contains("passphrase")
                || lower.contains("ftp user rejected") || lower.contains("ftp acct rejected") {
                self.state.lock().expect("state mutex").auto_suspended.insert(name.clone());
                self.add_log(&format!("[Auto reconnect] {name}: authentication needs attention; automatic retries are paused until the session is saved or connected manually."), "error");
            }
            self.add_log(&format!("[Auto reconnect] {name}: {error}"), "error");
        } else {
            self.add_log(&format!("[Auto reconnect] {name}: connected."), "success");
        }
        ApiReply { status: 200, payload: json!({"success": true, "attempted": name, "result": result.payload}) }
    }

    pub(crate) fn default_local_dir(&self) -> String {
        if let Ok(roots) = self.local_fs.list_roots() {
            if let Some(preferred) = roots.iter().find(|r| r.label.starts_with("Home")) {
                return preferred.path.clone();
            }
            if let Some(first) = roots.first() { return first.path.clone(); }
        }
        "/".to_string()
    }

    pub(crate) fn active_local_dir(&self, tab_id: Option<u64>) -> String {
        let g = self.state.lock().expect("state mutex");
        if let Some(id) = tab_id {
            if let Some(tab) = g.tabs.get(&id) {
                return tab.local_dir.clone();
            }
        }
        if let Some(ref cur) = g.current_local_dir {
            return cur.clone();
        }
        drop(g);
        self.default_local_dir()
    }

    pub(crate) fn hostkey_entries_json(cache: &sshboss_engine::hostkeys::HostKeyCache) -> Vec<Value> {
        cache
            .entries()
            .iter()
            .map(|entry| {
                let (host, port) = match entry.host_port.rsplit_once('@') {
                    Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(22)),
                    None => (entry.host_port.clone(), 22u16),
                };
                json!({
                    "host_port": entry.host_port,
                    "host": host,
                    "port": port,
                    "key_type": entry.key_type,
                    "fingerprint": entry.key,
                    "pin": format!("{} {}", entry.key_type, entry.key),
                })
            })
            .collect()
    }

    pub(crate) fn handle_hostkeys_get(&self) -> ApiReply {
        let config_root = self.config_root();
        match self.secret_vault.status(&config_root) {
            Ok("unlocked") => {}
            Ok(_) => return api_error(423, "Unlock the local vault before managing SSH host keys."),
            Err(error) => return api_error(500, error.to_string()),
        }
        let path = config_root.join("sshhostkeys");
        match sshboss_engine::hostkeys::HostKeyCache::load_protected(&path, self.secret_vault.as_ref()) {
            Ok(cache) => ApiReply {
                status: 200,
                payload: json!({"success": true, "entries": Self::hostkey_entries_json(&cache)}),
            },
            Err(error) => api_error(500, error),
        }
    }

    pub(crate) fn handle_hostkeys_post(&self, body: Value) -> ApiReply {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let config_root = self.config_root();
        match self.secret_vault.status(&config_root) {
            Ok("unlocked") => {}
            Ok(_) => return api_error(423, "Unlock the local vault before managing SSH host keys."),
            Err(error) => return api_error(500, error.to_string()),
        }
        let path = config_root.join("sshhostkeys");
        let mut cache = match sshboss_engine::hostkeys::HostKeyCache::load_protected(&path, self.secret_vault.as_ref()) {
            Ok(cache) => cache,
            Err(error) => return api_error(500, error),
        };
        let action = body.get("action").and_then(Value::as_str).unwrap_or("");
        match action {
            "add" => {
                let host = body.get("host").and_then(Value::as_str).unwrap_or("").trim();
                if host.is_empty()
                    || host.contains('@')
                    || host.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return api_error(400, "Enter a valid SSH host name.");
                }
                let port = match body.get("port") {
                    None | Some(Value::Null) => 22u16,
                    Some(Value::Number(n)) => match n.as_u64().and_then(|v| u16::try_from(v).ok()) {
                        Some(p) if p > 0 => p,
                        _ => return api_error(400, "Port must be between 1 and 65535."),
                    },
                    Some(Value::String(s)) if s.trim().is_empty() => 22u16,
                    Some(Value::String(s)) => match s.trim().parse::<u16>() {
                        Ok(p) if p > 0 => p,
                        _ => return api_error(400, "Port must be between 1 and 65535."),
                    },
                    _ => return api_error(400, "Port must be between 1 and 65535."),
                };
                let mut key_type = body
                    .get("key_type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let raw_fp = body
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let fingerprint = if let Some((kt, fp)) = raw_fp.split_once(char::is_whitespace) {
                    if key_type.is_empty() {
                        key_type = kt.trim().to_string();
                    }
                    fp.trim()
                } else {
                    raw_fp
                };
                if key_type.is_empty()
                    || key_type.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return api_error(400, "Enter a valid SSH host key algorithm (e.g. ssh-ed25519).");
                }
                if fingerprint.is_empty()
                    || fingerprint == "*"
                    || fingerprint.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return api_error(400, "Enter a valid SSH host key fingerprint.");
                }
                if let Err(error) = cache.upsert(host, port, &key_type, fingerprint) {
                    return api_error(400, error);
                }
                if let Err(error) = cache.save_protected(&path, self.secret_vault.as_ref()) {
                    return api_error(500, error);
                }
                ApiReply {
                    status: 200,
                    payload: json!({"success": true, "entries": Self::hostkey_entries_json(&cache)}),
                }
            }
            "delete" => {
                let host_port = if let Some(hp) = body
                    .get("host_port")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    hp.to_ascii_lowercase()
                } else {
                    let host = body.get("host").and_then(Value::as_str).unwrap_or("").trim();
                    let port = body
                        .get("port")
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .unwrap_or(22);
                    if host.is_empty() {
                        return api_error(400, "Specify host_port and key_type to delete.");
                    }
                    sshboss_engine::hostkeys::format_host_port_key(host, port)
                };
                let key_type = body.get("key_type").and_then(Value::as_str).unwrap_or("").trim();
                if key_type.is_empty() {
                    return api_error(400, "Specify host_port and key_type to delete.");
                }
                if !cache.remove(&host_port, key_type) {
                    return api_error(404, "Cached SSH host key not found.");
                }
                if let Err(error) = cache.save_protected(&path, self.secret_vault.as_ref()) {
                    return api_error(500, error);
                }
                ApiReply {
                    status: 200,
                    payload: json!({"success": true, "entries": Self::hostkey_entries_json(&cache)}),
                }
            }
            "clear" => {
                cache.clear();
                if let Err(error) = cache.save_protected(&path, self.secret_vault.as_ref()) {
                    return api_error(500, error);
                }
                ApiReply {
                    status: 200,
                    payload: json!({"success": true, "entries": []}),
                }
            }
            "import_known_hosts" => {
                let text = if let Some(raw_content) = body.get("content").and_then(Value::as_str) {
                    if raw_content.len() > 2 * 1024 * 1024 {
                        return api_error(400, "known_hosts content is too large (limit 2 MiB).");
                    }
                    raw_content.to_string()
                } else {
                    let home = std::env::var_os("HOME")
                        .filter(|v| !v.is_empty())
                        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
                        .map(PathBuf::from);
                    let Some(home) = home else {
                        return api_error(400, HOME_DIRECTORY_UNDETERMINED);
                    };
                    let kh_path = home.join(".ssh").join("known_hosts");
                    let meta = match std::fs::symlink_metadata(&kh_path) {
                        Ok(m) => m,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            return api_error(404, "No ~/.ssh/known_hosts file was found.");
                        }
                        Err(err) => return api_error(400, format!("Cannot read ~/.ssh/known_hosts: {err}")),
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return api_error(400, "~/.ssh/known_hosts must be a regular file.");
                    }
                    if meta.len() > 2 * 1024 * 1024 {
                        return api_error(400, "~/.ssh/known_hosts is too large (limit 2 MiB).");
                    }
                    match std::fs::read_to_string(&kh_path) {
                        Ok(s) => s,
                        Err(err) => return api_error(400, format!("Cannot read ~/.ssh/known_hosts: {err}")),
                    }
                };
                let (imported, skipped) = match cache.import_openssh_known_hosts(&text) {
                    Ok(counts) => counts,
                    Err(error) => return api_error(400, error),
                };
                if imported > 0 {
                    if let Err(error) = cache.save_protected(&path, self.secret_vault.as_ref()) {
                        return api_error(500, error);
                    }
                }
                ApiReply {
                    status: 200,
                    payload: json!({
                        "success": true,
                        "imported": imported,
                        "skipped": skipped,
                        "entries": Self::hostkey_entries_json(&cache),
                    }),
                }
            }
            _ => api_error(
                400,
                "Unsupported host-key action; expected add, delete, clear or import_known_hosts.",
            ),
        }
    }

    /* A tab's `connected` said that its last answer had come back, and nothing
     * asked again. A host that is told to shut down closes the connection
     * between two answers, and the tab went on being offered as connected: the
     * badge said so, the next listing was attempted over a session that could
     * not answer, and the embedded shell - which runs over the same connection
     * and so learns first - was the only place that reported the ending. Every
     * request now asks the connection first, which is a flag read and not a
     * probe: nothing is sent to a host that may no longer be there. The frame
     * a terminal window polls is a request like any other, so the window that
     * is watching the shell die is the one whose next answer says the tab is
     * disconnected too. */

    /// Reports every tab whose connection is gone as disconnected.
    pub(crate) fn note_lost_connections(&self) {
        let lost: Vec<(u64, String)> = {
            let state = self.state.lock().expect("state mutex");
            state
                .tabs
                .values()
                .filter(|tab| tab.connected && !tab.is_local)
                .filter_map(|tab| {
                    tab.remote
                        .as_ref()
                        .filter(|session| session.connection_lost())
                        .map(|_| (tab.id, tab.name.clone()))
                })
                .collect()
        };
        for (id, name) in lost {
            self.mark_connection_lost(id, &name);
        }
    }

    /// Reports a session that will not answer again, once.
    pub(crate) fn mark_connection_lost(&self, tab_id: u64, name: &str) {
        self.mark_connection_lost_if(tab_id, name, None);
    }

    pub(crate) fn mark_connection_lost_if(&self, tab_id: u64, name: &str, expected: Option<&Arc<dyn sshboss_proto::RemoteSession>>) {
        const REASON: &str = "The connection to the server ended.";
        let (note, ended, ended_viewer) = {
            let mut state = self.state.lock().expect("state mutex");
            let Some(tab) = state.tabs.get_mut(&tab_id) else { return };
            // The status is asked every fifteen seconds and the frame of an
            // ended shell is asked for far more often than that: one ending is
            // one entry, or the log fills with the same sentence.
            if !tab.connected || expected.is_some_and(|session| tab.remote.as_ref().is_none_or(|current| !Arc::ptr_eq(current, session))) {
                return;
            }
            tab.connected = false;
            tab.error = REASON.to_string();
            // The session is let go outside this lock: dropping the last of it
            // joins the thread that watched a jump tunnel, and every other
            // request waits on this mutex.
            let ended = tab.remote.take();
            state.auto_retry_at.insert(format!("tab:{tab_id}"), std::time::Instant::now());
            state.desktop_tunnels.retain(|_, tunnel| tunnel.owner != Some(tab_id));
            let ended_viewer = state.x2go.remove(&tab_id);
            state.close_rdp_for_tab(tab_id);
            (format!("[Session] {name}: {}", REASON.to_lowercase()), ended, ended_viewer)
        };
        drop(ended_viewer);
        drop(ended);
        self.add_log(&note, "error");
    }

    pub(crate) fn handle_status(&self) -> ApiReply {
        let g = self.state.lock().expect("state mutex");
        let roots = self.local_fs.list_roots().unwrap_or_default();
        let tabs: Vec<Value> = g.tabs.values().map(|t| t.describe()).collect();
        ApiReply::ok(ServiceStatusResponse {
            connected: g.active_tab_id.is_some(),
            active_tab: g.active_tab_id,
            tabs,
            local_dir: self.default_local_dir(),
            local_roots: roots,
            remote_dir: "/".to_string(),
            other_local_dir: String::new(),
            is_local: g.tabs.values().next().map(|t| t.is_local).unwrap_or(false),
            binary: "sshboss".to_string(),
            paused: false,
            vault: self
                .secret_vault
                .status(&g.config_root)
                .unwrap_or("locked")
                .to_string(),
            preferences: g.preferences.clone(),
            sessions_file: g.config_root.join("sessions.ini").to_string_lossy().into_owned(),
            gssapi_available: sshboss_platform::gssapi_sys::is_system_gssapi_available(),
            supported_encodings: sshboss_engine::text_mode::SUPPORTED_ENCODINGS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            external_editor_supported: self.desktop_spawn_allowed
                && gui_os::supports_external_desktop_editor(),
        })
    }

    pub(crate) fn handle_local_roots(&self) -> ApiReply {
        match self.local_fs.list_roots() {
            Ok(roots) => ApiReply::ok(LocalRootsResponse { roots }),
            Err(e) => ApiReply{ status: 500, payload: json!({"error": e.to_string()})},
        }
    }

    pub(crate) fn handle_local_list(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let tab_id = query.get("tab").and_then(|id| parse_tab_id_str(Some(id)));
        let base_path = self.active_local_dir(tab_id);
        let path_to_list = query
            .get("path")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or(base_path);
        let resolved = match resolve_local_path_for_list(&path_to_list) {
            Ok(p) => p,
            Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e, "path": path_to_list})},
        };
        match self.local_fs.list_dir(&resolved) {
            Ok(entries) => {
                {
                    let mut g = self.state.lock().expect("m");
                    if let Some(tab) = tab_id.and_then(|id| g.tabs.get_mut(&id)) {
                        tab.local_dir = resolved.clone();
                    } else {
                        g.current_local_dir = Some(resolved.clone());
                    }
                }
                ApiReply::ok(LocalListResponse {
                    success: true,
                    path: resolved,
                    entries,
                })
            }
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e.to_string(), "path": resolved})},
        }
    }

    pub(crate) fn handle_local_edit_get(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let path = query.get("path").cloned().unwrap_or_default();
        let tab_id = query.get("tab").and_then(|s| parse_tab_id_str(Some(s)));
        let base = self.active_local_dir(tab_id);
        let resolved = match resolve_editor_local_path(&base, &path) {
            Ok(p) => p,
            Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        };
        let encoding_opt = query.get("encoding").map(String::as_str);
        let stat_only = query.get("stat").is_some_and(|v| v == "1");
        // A granted document reads through the bridge; a plain path keeps the
        // direct reader.
        if is_saf_path(&resolved) {
            if stat_only {
                return match ops::stat_local_text_file_via_fs(self.local_fs.as_ref(), &resolved) {
                    Ok(info) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "info": info})},
                    Err(error) => ApiReply{ status: 400, payload: json!({"success": false, "error": error})},
                };
            }
            return match ops::read_local_text_file_via_fs_encoded(self.local_fs.as_ref(), &resolved, ops::MAX_GUI_EDIT_BYTES, encoding_opt) {
                Ok((content, info)) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "content": content, "info": info})},
                Err(error) => ApiReply{ status: 400, payload: json!({"success": false, "error": error})},
            };
        }
        if stat_only {
            return match ops::stat_local_text_file(Path::new(&resolved)) {
                Ok(info) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "info": info})},
                Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
            };
        }
        match ops::read_local_text_file_encoded(Path::new(&resolved), ops::MAX_GUI_EDIT_BYTES, encoding_opt) {
            Ok((content, info)) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "content": content, "info": info})},
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        }
    }

    pub(crate) fn handle_remote_list(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let tab_id = query.get("tab").and_then(|s| parse_tab_id_str(Some(s)));
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) {
            Some(t) => t,
            None => return ApiReply{ status: 400, payload: json!({"success": false, "error": "Not connected"})},
        };
        drop(g);
        if tab.is_local {
            let req = query
                .get("path")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or(tab.other_local_dir.clone());
            let resolved = match resolve_local_path_for_list(&req) {
                Ok(p) => p,
                Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
            };
            match self.local_fs.list_dir(&resolved) {
                Ok(entries) => {
                    if let Some(current) = self.state.lock().expect("m").tabs.get_mut(&tab.id) {
                        current.other_local_dir = resolved.clone();
                    }
                    ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "entries": entries})}
                }
                Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e.to_string()})},
            }
        } else {
            ApiReply{ status: 400, payload: json!({"success": false, "error": "Remote listing requires connected session"})}
        }
    }

    pub(crate) fn handle_remote_edit_get(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let tab_id = query.get("tab").and_then(|s| parse_tab_id_str(Some(s)));
        let path = query.get("path").cloned().unwrap_or_default();
        if path.is_empty() { return ApiReply{ status: 400, payload: json!({"success": false, "error": "No file given"})}; }
        let g = self.state.lock().expect("m");
        let tab = match tab_id.and_then(|id| g.tabs.get(&id).cloned()) {
            Some(t) => t, None => return ApiReply{ status: 400, payload: json!({"success": false, "error": "Not connected"})},
        };
        drop(g);
        if tab.is_local {
            // Accepts either a leaf name or the full URI/path inside the other
            // local pane that the GUI editor constructed from its listing.
            let resolved = match resolve_editor_local_path(&tab.other_local_dir, &path) {
                Ok(p) => p, Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
            };
            let encoding_opt = query.get("encoding").map(String::as_str);
            let stat_only = query.get("stat").is_some_and(|v| v == "1");
            if is_saf_path(&resolved) {
                if stat_only {
                    return match ops::stat_local_text_file_via_fs(self.local_fs.as_ref(), &resolved) {
                        Ok(info) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "info": info})},
                        Err(error) => ApiReply{ status: 400, payload: json!({"success": false, "error": error})},
                    };
                }
                return match ops::read_local_text_file_via_fs_encoded(self.local_fs.as_ref(), &resolved, ops::MAX_GUI_EDIT_BYTES, encoding_opt) {
                    Ok((content, info)) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "content": content, "info": info})},
                    Err(error) => ApiReply{ status: 400, payload: json!({"success": false, "error": error})},
                };
            }
            if stat_only {
                return match ops::stat_local_text_file(Path::new(&resolved)) {
                    Ok(info) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "info": info})},
                    Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
                };
            }
            match ops::read_local_text_file_encoded(Path::new(&resolved), ops::MAX_GUI_EDIT_BYTES, encoding_opt) {
                Ok((c,i)) => ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "content": c, "info": i})},
                Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
            }
        } else {
            ApiReply{ status: 400, payload: json!({"success": false, "error": "Remote edit not connected"})}
        }
    }

    /// Identity of a local destination (native path or granted folder), or
    /// `None` when it cannot be read as present.

    pub(crate) fn handle_open_local_tab(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<OpenLocalTabRequest>(body);
        self.create_local_tab(req.resolved_left(), req.resolved_right())
    }

    pub(crate) fn handle_tabs_open(&self, body: Value) -> ApiReply {
        let session = body.get("session").cloned().unwrap_or(json!({}));
        if session_is_local(&session) {
            let left = session.get("local_dir").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let right = session.get("other_local_dir").or_else(|| session.get("remote_dir")).and_then(|v| v.as_str()).unwrap_or("").to_string();
            return self.create_local_tab(left, right);
        }
        // Remote tabs not yet implemented asynchronously – return hostkey challenge placeholder
        ApiReply{ status: 400, payload: json!({"success": false, "error": "Remote tabs require async connection (not yet)", "tab": json!({"id": 0})})}
    }

    pub(crate) fn create_local_tab(&self, left_raw: String, right_raw: String) -> ApiReply {
        let left = match check_local_pane_directory(&left_raw, "local_dir") {
            Ok(p) => p, Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        };
        let right = match check_local_pane_directory(&right_raw, "other_local_dir") {
            Ok(p) => p, Err(e) => return ApiReply{ status: 400, payload: json!({"success": false, "error": e})},
        };
        if left == right {
            // overlap etc. - python allows same? but we check
        }
        let mut g = self.state.lock().expect("m");
        let id = g.next_tab_id; g.next_tab_id+=1;
        let name = format!("{} ↔ {}", left.split('/').last().unwrap_or("left"), right.split('/').last().unwrap_or("right"));
        let tab = TabRuntime { id, name: name.clone(), site_name: None, is_local: true, connected: true, local_dir: left.clone(), remote_dir: right.clone(), other_local_dir: right.clone(), observed_hostkey: String::new(), hostkey_role: "destination".to_string(), hostkey_changed: false, error: String::new(), spec: None, session_json: json!({"protocol": "local", "local_dir": left, "other_local_dir": right}), remote: None };
        g.tabs.insert(id, tab.clone());
        g.active_tab_id = Some(id);
        ApiReply{ status: 200, payload: json!({"success": true, "tab": tab.describe()})}
    }

    /// Tells a dial in flight to stop, without waiting for it to notice.
    ///
    /// `dispatch_async` calls this before it asks for the exclusive
    /// config-activity permit, because asking first is what makes a close wait
    /// out the dial. `handle_tabs_close` calls it again for the callers that
    /// dispatch synchronously and so never ask for a permit at all. Sending it
    /// twice is harmless: a signal for a dial that has already answered finds no
    /// handle, since the dial removes its own on the way out.
    pub(crate) fn cancel_dial(&self, tab_id: u64) {
        let notify = {
            let state = self.state.lock().expect("state mutex");
            if !state.pending_connections.contains(&tab_id) { return; }
            // A close that will be refused must not cancel the dial: the tab stays
            // open, so its connection attempt has to be allowed to finish. Only the
            // refusal that can be settled from this lock is checked. The other one -
            // a locked vault or a pending restore recovery, which `config_dispatch_error`
            // answers 503 for - needs the exclusive permit to evaluate, and taking
            // that permit first is the deadlock this exists to avoid, so a close
            // refused for that reason does cancel the dial and leaves the tab open
            // reporting the cancellation. That is the narrower of the two evils:
            // the alternative is a freeze that lasts as long as the connection
            // timeout and holds every other request in the application with it.
            if remote_edit_open_for_tab(&state, tab_id) { return; }
            state.dial_cancels.get(&tab_id).cloned()
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }

    pub(crate) fn handle_tabs_close(&self, body: Value) -> ApiReply {
        let tab_id = parse_api_request::<TabIdRequest>(body).tab.unwrap_or(0);
        // Before the locks, so a dial parked at a server's login is told to stop
        // by the close that is about to remove its tab rather than discovering it
        // afterwards. `notify_one` keeps the signal if the dial has not reached
        // the point where it listens yet.
        self.cancel_dial(tab_id);
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let mut g = self.state.lock().expect("m");
        if remote_edit_open_for_tab(&g, tab_id) {
            return api_error(409, "Close the remote external editor first; its staged changes may not have been uploaded.");
        }
        let site = g.tabs.get(&tab_id).or_else(|| g.challenges.get(&tab_id))
            .and_then(|tab| tab.site_name.clone());
        if let Some(name) = site {
            let another = g.tabs.values().any(|tab| tab.id != tab_id && tab.site_name.as_deref() == Some(name.as_str()));
            if !another {
                let result = auto_reconnect::load(&g.config_root, self.secret_vault.as_ref()).and_then(|mut intentions| {
                    if intentions.remove(&name).is_some() { auto_reconnect::save(&g.config_root, self.secret_vault.as_ref(), &intentions)?; }
                    Ok(())
                });
                if let Err(error) = result { return api_error(500, error); }
            }
        }
        g.tabs.remove(&tab_id);
        g.challenges.remove(&tab_id);
        g.pending_connections.remove(&tab_id);
        g.pending_sites.remove(&tab_id);
        g.auto_pending.remove(&tab_id);
        g.auto_retry_at.remove(&format!("tab:{tab_id}"));
        g.auto_retry_at.remove(&format!("probe:{tab_id}"));
        // A terminal lives in a tab's connection; closing the tab must not
        // leave the shell running with no window to show it.
        g.terminals.close_for_tab(tab_id);
        g.desktop_tunnels.retain(|_, tunnel| tunnel.owner != Some(tab_id));
        let ended_viewer = g.x2go.remove(&tab_id);
        g.close_rdp_for_tab(tab_id);
        g.x2go_pending.remove(&tab_id);
        g.monitors.forget(tab_id);
        let closed_edit_ids: Vec<String> = g
            .external_edits
            .iter()
            .filter(|(_, e)| e.is_remote && e.tab_id == Some(tab_id))
            .map(|(id, _)| id.clone())
            .collect();
        let mut closed_edits = Vec::with_capacity(closed_edit_ids.len());
        for edit_id in closed_edit_ids {
            if let Some(entry) = g.external_edits.remove(&edit_id) {
                closed_edits.push(entry);
            }
        }
        if g.active_tab_id == Some(tab_id) { g.active_tab_id = g.tabs.keys().next().cloned(); }
        drop(g);
        self.queue.cancel_for_tab(tab_id);
        self.drop_pending_for_tab(tab_id);
        drop(ended_viewer);
        for entry in closed_edits {
            entry.closed.store(true, std::sync::atomic::Ordering::Release);
            if let Some(dir) = entry.staged_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        ApiReply{ status: 200, payload: json!({"success": true})}
    }
    pub(crate) fn handle_tabs_select(&self, body: Value) -> ApiReply {
        let tab_id = parse_api_request::<TabIdRequest>(body).tab;
        let mut g = self.state.lock().expect("m");
        if let Some(id) = tab_id {
            if g.tabs.contains_key(&id) { g.active_tab_id = Some(id); return ApiReply{ status: 200, payload: json!({"success": true, "tab": g.tabs.get(&id).unwrap().describe()})}; }
        }
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No such tab"})}
    }
    pub(crate) fn handle_tabs_verify(&self, _body: Value) -> ApiReply {
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No host key given"})}
    }
    pub(crate) fn handle_tabs_reconnect(&self, body: Value) -> ApiReply {
        let tab_id = parse_api_request::<TabIdRequest>(body).tab.unwrap_or(0);
        let g = self.state.lock().expect("m");
        if let Some(tab) = g.tabs.get(&tab_id) {
            if tab.is_local { return ApiReply{ status: 200, payload: json!({"success": true, "tab": tab.describe()})}; }
            return api_error(501, "Remote reconnect requires asynchronous dispatch.");
        }
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No such tab"})}
    }

}

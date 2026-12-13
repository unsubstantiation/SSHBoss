//! Host monitoring, X2Go/Mosh bridges, embedded terminals, remote editing, custom CLI commands, and remote desktop routes.

use super::*;

impl CommanderService {
    /// Lists monitorable open sessions and saved SSH sites, without credentials.
    pub(crate) fn monitor_hosts(&self) -> ApiReply {
        let state = self.state.lock().expect("state mutex");
        let mut tabs = state.tabs.values().filter(|tab| {
            tab.connected && tab.remote.as_ref().and_then(|remote| remote.ssh_connection()).is_some()
        }).map(|tab| {
            let session = &tab.spec.as_ref().expect("remote tab has settings").session;
            let key = monitor::config_key_for_session(tab.site_name.as_deref(), &session.host, session.port);
            json!({"tab": tab.id, "name": tab.name, "host": session.host, "port": session.port,
                "protocol": session.protocol.as_str(), "site": tab.site_name, "key": key})
        }).collect::<Vec<_>>();
        tabs.sort_by_key(|tab| tab["tab"].as_u64().unwrap_or(0));
        let store = match SessionStore::load_from_dir(&state.config_root, self.secret_vault.as_ref()) {
            Ok(store) => store, Err(error) => return api_error(500, format!("Cannot load stored sessions: {error}")),
        };
        let mut sites = store.sites().iter().filter(|site| {
                matches!(site.protocol, sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)
            }).map(|site| json!({"name": site.name, "host": site.host, "port": site.port,
                "protocol": site.protocol.as_str(), "key": format!("site:{}", site.name)})).collect::<Vec<_>>();
        sites.sort_by(|a,b| a["name"].as_str().cmp(&b["name"].as_str()));
        ApiReply { status: 200, payload: json!({"success": true, "tabs": tabs, "sites": sites,
            "max_hosts": monitor::MAX_HOSTS, "default_interval": monitor::DEFAULT_INTERVAL_SECS,
            "default_timeout": monitor::DEFAULT_TIMEOUT_SECS}) }
    }

    pub(crate) fn monitor_settings_get(&self) -> ApiReply {
        let config_root = self.config_root();
        match monitor::load_settings_with_vault(&config_root, self.secret_vault.as_ref()) {
            Ok(document) => ApiReply { status: 200, payload: json!({"success": true, "document": document}) },
            Err(error) => api_error(500, error),
        }
    }

    pub(crate) fn monitor_settings_post(&self, body: Value) -> ApiReply {
        let value = body.get("document").cloned().unwrap_or(body);
        let doc = match serde_json::from_value::<sshboss_types::MonitorSettingsDocument>(value) {
            Ok(doc) => doc,
            Err(error) => return api_error(400, format!("Invalid monitor settings: {error}")),
        };
        let config_root = self.config_root();
        if let Err(error) = monitor::load_settings_with_vault(&config_root, self.secret_vault.as_ref()) {
            return api_error(500, format!("Cannot replace unreadable monitor settings: {error}"));
        }
        match monitor::save_settings_with_vault(&config_root, self.secret_vault.as_ref(), doc) {
            Ok(doc) => ApiReply { status: 200, payload: json!({"success": true, "document": doc}) },
            Err(error) => api_error(400, error),
        }
    }

    /// Tests exactly one approved draft command without saving or scheduling it.
    pub(crate) async fn monitor_test_custom_async(&self, body: Value) -> ApiReply {
        if body.get("approved").and_then(Value::as_bool) != Some(true) {
            return api_error(400, "Approve running this command once before testing it.");
        }
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "Invalid monitor tab ID."); };
        let timeout = match monitor::validate_timeout(body.get("timeout")) {
            Ok(timeout) => timeout, Err(error) => return api_error(400, error),
        };
        let metric = match body.get("metric").cloned().and_then(|value| serde_json::from_value::<sshboss_types::MonitorCustomMetric>(value).ok()) {
            Some(metric) => metric, None => return api_error(400, "Invalid custom metric."),
        };
        let ssh = {
            let state = self.state.lock().expect("state mutex");
            state.tabs.get(&id).filter(|tab| tab.connected).and_then(|tab| tab.remote.as_ref())
                .and_then(|remote| remote.ssh_connection()).cloned()
        };
        let Some(ssh) = ssh else { return api_error(400, "An existing connected SSH session is required."); };
        match monitor::test_custom_metric(&ssh, metric, timeout).await {
            Ok(reading) => ApiReply { status: 200, payload: json!({"success": true, "reading": reading}) },
            Err(error) => api_error(400, error),
        }
    }

    /// Samples selected open tabs concurrently. Selection and polling live in
    /// the shared UI; closing the display stops requests, not SSH sessions.
    pub(crate) async fn monitor_sample_async(&self, body: Value) -> ApiReply {
        let timeout = match monitor::validate_timeout(body.get("timeout")) {
            Ok(timeout) => timeout, Err(error) => return api_error(400, error),
        };
        let Some(requested) = body.get("tabs").and_then(Value::as_array) else {
            return api_error(400, "Select one or more open server tabs.");
        };
        if requested.is_empty() || requested.len() > monitor::MAX_HOSTS {
            return api_error(400, format!("Select between 1 and {} servers.", monitor::MAX_HOSTS));
        }
        let mut ids = std::collections::BTreeSet::new();
        for id in requested {
            let Some(id) = tabs::parse_tab_id_value(Some(id)) else { return api_error(400, "Invalid monitor tab ID."); };
            if !ids.insert(id) { return api_error(400, "Duplicate monitor tab ID."); }
        }
        let settings = match monitor::load_settings_with_vault(&self.config_root(), self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
        let threshold = settings.settings.outage_threshold;
        let (monitors_registry, targets) = {
            let state = self.state.lock().expect("state mutex");
            let targets = ids.iter().map(|id| {
                let tab = state.tabs.get(id);
                let session = tab.and_then(|tab| tab.spec.as_ref()).map(|spec| &spec.session);
                let key = session.map(|s| monitor::config_key_for_session(
                    tab.and_then(|tab| tab.site_name.as_deref()), &s.host, s.port))
                    .unwrap_or_default();
                let customs = settings.hosts.get(&key).cloned().unwrap_or_default().custom_metrics;
                (state.monitors.clone(), *id, key,
                    tab.map(|tab| tab.name.clone()).unwrap_or_default(),
                    session.map(|s| s.host.clone()).unwrap_or_default(),
                    session.map(|s| s.port).unwrap_or(22),
                    session.map(|s| s.protocol.as_str()).unwrap_or("unknown").to_string(),
                    tab.is_some_and(|tab| tab.connected),
                    tab.filter(|tab| tab.connected).and_then(|tab| tab.remote.as_ref())
                        .and_then(|remote| remote.ssh_connection()).cloned(),
                    customs)
            }).collect::<Vec<_>>();
            (state.monitors.clone(), targets)
        };
        let mut jobs = tokio::task::JoinSet::new();
        for (monitors, id, key, name, host, port, protocol, connected, ssh, customs) in targets {
            jobs.spawn(async move {
                let sample = monitors.sample(monitor::MonitorRequest {
                    tab: id, key: &key, name: &name, host: &host, port, protocol: &protocol,
                    ssh, connected, timeout, custom_metrics: &customs, outage_threshold: threshold,
                }).await;
                if sample.status == "unsupported" { monitors.forget(id); }
                sample
            });
        }
        let mut samples = Vec::new();
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok(sample) => samples.push(sample),
                Err(error) => return api_error(500, format!("Monitoring task failed: {error}")),
            }
        }
        samples.sort_by_key(|sample: &sshboss_types::MonitorSample| ids.iter().position(|id| *id == sample.tab).unwrap_or(usize::MAX));
        monitors_registry.evaluate_alerts(&mut samples, &settings.settings, monitor::now_ms());
        for sample in &samples {
            if sample.outage_started {
                self.add_log(&format!("[Monitor] {} ({}) is offline after {} failed polls: {}",
                    sample.name, sample.host, sample.consecutive_failures, sample.error), "error");
            }
            if sample.recovered {
                self.add_log(&format!("[Monitor] {} ({}) recovered.", sample.name, sample.host), "success");
            }
        }
        ApiReply { status: 200, payload: json!({"success": true, "samples": samples}) }
    }

    /// Starts only on an existing authenticated tab; no host or credentials
    /// from the request can redirect the graphics connection to another host.
    pub(crate) async fn x2go_open(&self, body: Value) -> ApiReply {
        // Keep the tab reservation through the entire startup, even if the
        // requesting transport disappears. If nobody can receive a successful
        // open, release the registered bridge using its generation.
        let service = self.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let reply = service.x2go_open_inner(body).await;
            if let Err(reply) = sender.send(reply) {
                if reply.payload.get("success").and_then(Value::as_bool) == Some(true) {
                    let cleanup = json!({"tab": reply.payload["tab"], "generation": reply.payload["generation"]});
                    let resumed = reply.payload.get("resumed").and_then(Value::as_bool).unwrap_or(false);
                    let _ = service.x2go_finish(cleanup, resumed).await;
                }
            }
        });
        match receiver.await {
            Ok(reply) => reply,
            Err(_) => api_error(500, "X2Go startup task failed; remote state is unknown."),
        }
    }

    pub(crate) async fn x2go_open_inner(&self, body: Value) -> ApiReply {
        use sshboss_proto::x2go_control::{
            resume_command, resume_guarded_agent_with_clipboard, start_command, start_guarded_agent_with_clipboard, X2GoDesktop, X2GoLink,
        };
        use sshboss_proto::x2go_transport::GuardedKDriveSession;
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let resume_session_id = body.get("resume_session_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let allow_clipboard = x2go_clipboard_opt_in(&body);
        let desktop = match body.get("desktop").and_then(Value::as_str) {
            Some("XFCE") => Some(X2GoDesktop::Xfce),
            Some("MATE") => Some(X2GoDesktop::Mate),
            Some("LXDE") => Some(X2GoDesktop::Lxde),
            _ if resume_session_id.is_some() => None,
            _ => return api_error(400, "Select an available X2Go desktop."),
        };
        let width = body.get("width").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
        let height = body.get("height").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
        if let Some(resume_id) = resume_session_id {
            if resume_command(resume_id, width, height, X2GoLink::Lan).is_err() {
                return api_error(400, "Invalid X2Go resume session or dimensions.");
            }
        } else if start_command(width, height, desktop.unwrap_or(X2GoDesktop::Xfce), X2GoLink::Lan).is_err() {
            return api_error(400, "Invalid X2Go desktop dimensions.");
        }
        let (session, ssh) = {
            let mut state = self.state.lock().expect("state mutex");
            // An abandoned viewer may have expired and completed cleanup with
            // nobody left to call close. Reap it only after the actor finishes;
            // never race an in-flight suspend or terminate on the same tab.
            if state.x2go.get(&id).is_some_and(|entry| entry.bridge.is_finished()) {
                state.x2go.remove(&id);
            }
            if state.x2go.contains_key(&id) || state.x2go_pending.contains(&id) || state.x2go_stopping.contains(&id) { return api_error(409, "An X2Go viewer is already open, starting, or stopping for this tab."); }
            let Some(tab) = state.tabs.get(&id).filter(|tab| tab.connected && !tab.is_local) else { return api_error(400, "Not connected"); };
            let Some(session) = tab.remote.as_ref().cloned() else { return api_error(400, "Not connected"); };
            let Some(ssh) = session.ssh_connection().cloned() else { return api_error(400, "This session has no SSH connection."); };
            state.x2go_pending.insert(id);
            (session, ssh)
        };
        let _reservation = X2GoOpenReservation { state: self.state.clone(), tab: id };
        match tokio::time::timeout(std::time::Duration::from_secs(15),
            sshboss_proto::remote_desktop::check_via_ssh(session.as_ref(), sshboss_proto::remote_desktop::RemoteDesktopKind::X2Go)).await {
            Ok(Ok(true)) => {},
            Ok(Ok(false)) => return api_error(400, "X2Go KDrive components were not detected on this server."),
            _ => return api_error(400, "Could not check the X2Go server."),
        }
        let (agent, is_resumed) = if let Some(resume_id) = resume_session_id {
            match resume_guarded_agent_with_clipboard(ssh.clone(), resume_id, width, height, X2GoLink::Lan, std::time::Duration::from_secs(75), allow_clipboard).await {
                Ok(agent) => (agent, true),
                Err(error) => return api_error(400, error.to_string()),
            }
        } else {
            match start_guarded_agent_with_clipboard(ssh.clone(), width, height, desktop.expect("desktop validated"), X2GoLink::Lan, std::time::Duration::from_secs(75), allow_clipboard).await {
                Ok(agent) => (agent, false),
                Err(error) => return api_error(400, error.to_string()),
            }
        };
        let session_id_out = agent.session().session_id().to_string();
        let mut channel = match GuardedKDriveSession::attach(agent, width, height, std::time::Duration::from_secs(15)).await {
            Ok(channel) => channel,
            Err(error) => return api_error(400, error.to_string()),
        };
        if !is_resumed {
            if channel.start_desktop(desktop.expect("desktop validated")).await.is_err() {
                return match channel.close().await {
                    Ok(()) => api_error(400, "Could not start the X2Go desktop."),
                    Err(_) => api_error(400, "Could not start the X2Go desktop; agent cleanup could not be confirmed."),
                };
            }
        }
        let input_options = sshboss_proto::kdrive_input::KDriveInputOptions {
            caps_lock: body.get("caps_lock").and_then(Value::as_bool).unwrap_or(false),
            num_lock: body.get("num_lock").and_then(Value::as_bool).unwrap_or(false),
            right_alt_is_alt_gr: body.get("right_alt_is_alt_gr").and_then(Value::as_bool).unwrap_or(false),
        };
        let bridge = x2go_bridge::X2GoBridge::start_with_input_options(channel, allow_clipboard, input_options);
        let generation = match self.register_x2go_bridge(id, &ssh, bridge) {
            Ok(generation) => generation,
            Err(bridge) => return match if is_resumed { bridge.suspend().await } else { bridge.close().await } {
                Ok(()) => api_error(409, "The selected SSH session changed while X2Go was starting."),
                Err(_) => api_error(409, "The SSH session changed while X2Go was starting; agent cleanup could not be confirmed."),
            },
        };
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "tab": id,
                "generation": generation,
                "session_id": session_id_out,
                "resumed": is_resumed,
                "clipboard": allow_clipboard,
                "width": width,
                "height": height
            }),
        }
    }

    pub(crate) async fn x2go_sessions(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let ssh = {
            let state = self.state.lock().expect("state mutex");
            let Some(tab) = state.tabs.get(&id).filter(|tab| tab.connected && !tab.is_local) else {
                return api_error(400, "Not connected");
            };
            let Some(ssh) = tab.remote.as_ref().and_then(|r| r.ssh_connection()).cloned() else {
                return api_error(400, "This session has no SSH connection.");
            };
            ssh
        };
        match sshboss_proto::x2go_control::list_sessions(ssh.as_ref(), std::time::Duration::from_secs(15)).await {
            Ok(list) => {
                let items: Vec<Value> = list.into_iter().map(|s| json!({
                    "session_id": s.session_id,
                    "display": s.display,
                    "agent_pid": s.agent_pid,
                    "status": s.status,
                    "created_at": s.created_at,
                    "desktop": s.desktop,
                })).collect();
                ApiReply { status: 200, payload: json!({ "success": true, "sessions": items }) }
            }
            Err(error) => api_error(400, error.to_string()),
        }
    }

    pub(crate) async fn x2go_terminate(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let Some(session_id) = body.get("session_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) else {
            return api_error(400, "Session ID required.");
        };
        if sshboss_proto::x2go_control::validate_session_id(session_id).is_err() {
            return api_error(400, "Invalid X2Go session ID.");
        }
        let ssh = {
            let state = self.state.lock().expect("state mutex");
            let Some(tab) = state.tabs.get(&id).filter(|tab| tab.connected && !tab.is_local) else {
                return api_error(400, "Not connected");
            };
            let Some(ssh) = tab.remote.as_ref().and_then(|r| r.ssh_connection()).cloned() else {
                return api_error(400, "This session has no SSH connection.");
            };
            ssh
        };
        match sshboss_proto::x2go_control::terminate_listed_session(ssh.as_ref(), session_id, std::time::Duration::from_secs(15)).await {
            Ok(()) => ApiReply { status: 200, payload: json!({ "success": true }) },
            Err(error) => api_error(400, error.to_string()),
        }
    }

    /// Install only on the exact connection that started the agent. The caller
    /// retains ownership on failure so dropping the bridge still cleans up.
    pub(crate) fn register_x2go_bridge(&self, tab_id: u64, ssh: &Arc<sshboss_proto::ssh::SshConnection>,
                            bridge: x2go_bridge::X2GoBridge) -> Result<String, x2go_bridge::X2GoBridge> {
        let mut state = self.state.lock().expect("state mutex");
        let matches = state.tabs.get(&tab_id).filter(|tab| tab.connected && !tab.is_local)
            .and_then(|tab| tab.remote.as_ref())
            .and_then(|remote| remote.ssh_connection())
            .is_some_and(|current| Arc::ptr_eq(current, ssh));
        if !matches || state.x2go.contains_key(&tab_id) { return Err(bridge); }
        let Some(next) = state.x2go_next_generation.checked_add(1) else { return Err(bridge); };
        state.x2go_next_generation = next;
        let generation = next.to_string();
        state.x2go.insert(tab_id, X2GoRegistered { generation: generation.clone(), bridge });
        Ok(generation)
    }

    pub(crate) fn x2go_poll(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let Some(id) = query.get("tab").and_then(|value| value.parse::<u64>().ok()) else {
            return api_error(400, "No active tab");
        };
        let mut state = self.state.lock().expect("state mutex");
        let Some(registered) = state.x2go.get_mut(&id).filter(|entry| query.get("generation") == Some(&entry.generation)) else { return api_error(400, "X2Go viewer is not open."); };
        match registered.bridge.poll() {
            Ok(message) => ApiReply { status: 200, payload: json!({"success": true, "message": message}) },
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) async fn x2go_input(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let lookup_input = || {
            let state = self.state.lock().expect("state mutex");
            state
                .x2go
                .get(&id)
                .filter(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str()))
                .map(|entry| entry.bridge.input())
        };
        if let Some(event_val) = body.get("event") {
            let event = match sshboss_proto::kdrive_input::DesktopInputEvent::from_json(event_val) {
                Ok(ev) => ev,
                Err(err) => return api_error(400, err),
            };
            let Some(input) = lookup_input() else { return api_error(400, "X2Go viewer is not open."); };
            return match input.send_desktop_input(event).await {
                Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
                Err(error) => api_error(400, error),
            };
        }
        if let Some(geom) = body.get("geometry").and_then(Value::as_object) {
            let Some(width) = geom.get("width").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()) else {
                return api_error(400, "Invalid KDrive geometry.");
            };
            let Some(height) = geom.get("height").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()) else {
                return api_error(400, "Invalid KDrive geometry.");
            };
            let packet = match sshboss_proto::kdrive_input::encode_geometry_event(width, height) {
                Ok(pkt) => pkt,
                Err(err) => return api_error(400, err),
            };
            let Some(input) = lookup_input() else { return api_error(400, "X2Go viewer is not open."); };
            return match input.write(packet).await {
                Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
                Err(error) => api_error(400, error),
            };
        }
        // 41 bytes encode to exactly 56 base64 characters; cap before decoding.
        let Some(encoded) = body.get("data").and_then(Value::as_str).filter(|s| s.len() == 56) else {
            return api_error(400, "Invalid KDrive input event.");
        };
        let packet: [u8; sshboss_proto::kdrive_wire::CLIENT_EVENT_SIZE] = match BASE64_STD.decode(encoded)
            .ok().and_then(|bytes| bytes.try_into().ok()) {
                Some(packet) => packet,
                None => return api_error(400, "Invalid KDrive input event."),
            };
        let Some(input) = lookup_input() else { return api_error(400, "X2Go viewer is not open."); };
        match input.write(packet).await {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) async fn x2go_clipboard(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let Some(text) = body.get("text").and_then(Value::as_str) else {
            return api_error(400, "Clipboard text is required.");
        };
        let selection = match body.get("selection") {
            None => 0,
            Some(value) => match value.as_u64() { Some(value @ 0..=1) => value as u32, _ => return api_error(400, "Invalid X2Go clipboard selection.") },
        };
        let input = {
            let state = self.state.lock().expect("state mutex");
            match state.x2go.get(&id).filter(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str())) {
                Some(entry) => entry.bridge.input(),
                None => return api_error(400, "X2Go viewer is not open."),
            }
        };
        match input.write_clipboard(selection, text).await {
            Ok(()) => ApiReply { status: 200, payload: json!({"success": true}) },
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) async fn x2go_suspend(&self, body: Value) -> ApiReply {
        self.x2go_finish(body, true).await
    }

    pub(crate) async fn x2go_close(&self, body: Value) -> ApiReply {
        self.x2go_finish(body, false).await
    }

    pub(crate) async fn x2go_finish(&self, body: Value, suspend: bool) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let bridge = {
            let mut state = self.state.lock().expect("state mutex");
            if state.x2go.get(&id).is_some_and(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str())) {
                let bridge = state.x2go.remove(&id).map(|entry| entry.bridge);
                if bridge.is_some() { state.x2go_stopping.insert(id); }
                bridge
            } else { None }
        };
        let Some(bridge) = bridge else {
            return if suspend { api_error(400, "X2Go viewer is not open.") }
                else { ApiReply { status: 200, payload: json!({"success": true}) } };
        };
        // Serialize a replacement viewer behind remote shutdown. The detached
        // task owns the reservation so cancellation of the API request cannot
        // let an old suspend/terminate race a new session on the same tab.
        let reservation = X2GoStopReservation { state: self.state.clone(), tab: id };
        let task = tokio::spawn(async move {
            let _reservation = reservation;
            if suspend { bridge.suspend().await } else { bridge.close().await }
        });
        match task.await {
            Ok(Ok(())) => ApiReply { status: 200, payload: json!({"success": true, "suspended": suspend}) },
            Ok(Err(error)) => api_error(400, error),
            Err(_) => api_error(400, "X2Go shutdown task failed; remote state is unknown."),
        }
    }

    pub(crate) fn resolve_target_install_script(&self, target: &str) -> Option<(String, String, bool)> {
        let prefs = self.state.lock().expect("state mutex").preferences.clone();
        sshboss_engine::resolve_install_script(&prefs, target)
    }

    pub(crate) fn mutate_custom_install_script(
        &self,
        target: &str,
        body: &Value,
    ) -> Result<(String, String, bool), ApiReply> {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let Some(canon) = sshboss_engine::canonical_install_script_target(target) else {
            return Err(api_error(400, format!("Unsupported installer script target '{target}'.")));
        };
        let reset = body.get("reset").and_then(Value::as_bool).unwrap_or(false)
            || body.get("action").and_then(Value::as_str) == Some("reset");
        let default_script =
            sshboss_engine::default_install_script_for_target(canon).expect("known target");
        let (cfg, mut prefs) = {
            let g = self.state.lock().expect("state mutex");
            (g.config_root.clone(), g.preferences.clone())
        };
        PreferencesStore::load_with_vault(&cfg, self.secret_vault.as_ref())
            .map_err(|error| api_error(500, format!("Cannot read saved preferences; they were not replaced: {error}")))?;
        if reset {
            prefs.custom_install_scripts.remove(canon);
        } else {
            let Some(raw) = body
                .get("script")
                .or_else(|| body.get("install_script"))
                .and_then(Value::as_str)
            else {
                return Err(api_error(
                    400,
                    "Provide a 'script' string or set 'reset: true' to restore the default installer.",
                ));
            };
            let normalized = match sshboss_engine::normalize_install_script_text(raw) {
                Ok(s) => s,
                Err(err) => return Err(api_error(400, err)),
            };
            let default_norm = default_script.replace("\r\n", "\n").replace('\r', "\n");
            if normalized == default_norm {
                prefs.custom_install_scripts.remove(canon);
            } else {
                prefs
                    .custom_install_scripts
                    .insert(canon.to_string(), normalized);
            }
        }
        if let Err(err) = PreferencesStore::save_with_vault(&cfg, self.secret_vault.as_ref(), &prefs) {
            return Err(ApiReply {
                status: 500,
                payload: json!({ "success": false, "error": err }),
            });
        }
        {
            let mut g = self.state.lock().expect("state mutex");
            g.preferences = prefs.clone();
        }
        Ok(sshboss_engine::resolve_install_script(&prefs, canon).expect("known target"))
    }

    pub(crate) fn handle_mosh_install_script(&self, method: &str, body: Value) -> ApiReply {
        let is_mutation = method == "POST"
            && (body.get("script").is_some()
                || body.get("install_script").is_some()
                || body.get("reset").is_some()
                || body.get("action").is_some());
        let (install_script, default_install_script, is_custom) = if is_mutation {
            match self.mutate_custom_install_script("mosh", &body) {
                Ok(triple) => triple,
                Err(reply) => return reply,
            }
        } else {
            self.resolve_target_install_script("mosh")
                .unwrap_or_else(|| {
                    let d = sshboss_proto::mosh::mosh_install_script();
                    (d.clone(), d, false)
                })
        };
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "target": "mosh",
                "package": "mosh",
                "description": "Mosh (Mobile Shell) server (mosh-server) over SSH + UDP",
                "default_port_range": sshboss_proto::mosh::MOSH_DEFAULT_PORT_RANGE,
                "probe_command": sshboss_proto::mosh::MOSH_PROBE_COMMAND,
                "install_script": install_script,
                "default_install_script": default_install_script,
                "is_custom": is_custom,
            }),
        }
    }

    pub(crate) fn handle_mosh_check_sync(&self, body: Value) -> ApiReply {
        if tabs::parse_tab_id_value(body.get("tab")).is_none() {
            return api_error(400, "No active tab");
        }
        api_error(400, "Mosh server probing requires an active asynchronous SSH session.")
    }

    pub(crate) async fn handle_mosh_check_async(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else {
            return api_error(400, "No active tab");
        };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab,
            _ => return api_error(400, "Not connected"),
        };
        let Some(session) = tab.remote.as_ref() else {
            return api_error(400, "Not connected");
        };
        let Some(ssh) = session.ssh_connection() else {
            return api_error(
                501,
                "This connection has no SSH shell; open an SSH or SFTP session to check Mosh.",
            );
        };
        if let Some(spec) = tab.spec.as_ref() {
            if let Some(incompat) = sshboss_engine::url_and_raw::mosh_direct_udp_incompatibility(spec) {
                return api_error(400, incompat);
            }
        }
        let raw_port = body
            .get("mosh_port")
            .and_then(Value::as_str)
            .or_else(|| {
                tab.spec
                    .as_ref()
                    .and_then(|s| s.raw_fields.get("mosh_port").map(String::as_str))
            })
            .unwrap_or("");
        let port_spec = match sshboss_proto::mosh::MoshPortSpec::parse_optional(raw_port) {
            Ok(p) => p,
            Err(err) => return api_error(400, err),
        };
        let host = tab
            .spec
            .as_ref()
            .map(|s| s.session.host.clone())
            .unwrap_or_default();
        let ssh_port = tab
            .spec
            .as_ref()
            .map(|s| if s.session.port == 0 { 22 } else { s.session.port })
            .unwrap_or(22);

        let (mosh_script, mosh_default_script, mosh_is_custom) = self
            .resolve_target_install_script("mosh")
            .unwrap_or_else(|| {
                let d = sshboss_proto::mosh::mosh_install_script();
                (d.clone(), d, false)
            });

        match sshboss_proto::mosh::check_mosh_on_ssh_connection(&ssh).await {
            Ok(available) => ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "available": available,
                    "checked": true,
                    "via_ssh": true,
                    "tab": id,
                    "host": host,
                    "port": ssh_port,
                    "mosh_port": port_spec.map(|p| p.as_cli_arg()).unwrap_or_default(),
                    "package": "mosh",
                    "description": "Mosh (Mobile Shell) server (mosh-server) over SSH + UDP",
                    "default_port_range": sshboss_proto::mosh::MOSH_DEFAULT_PORT_RANGE,
                    "probe_command": sshboss_proto::mosh::MOSH_PROBE_COMMAND,
                    "install_script": mosh_script,
                    "default_install_script": mosh_default_script,
                    "is_custom": mosh_is_custom,
                    "can_install": true,
                    "reason": if available {
                        format!("Mosh server (mosh-server) detected on {host}.")
                    } else {
                        format!("Mosh server (mosh-server) was not found on {host}.")
                    },
                }),
            },
            Err(err) => api_error(502, format!("Could not check mosh-server on {host}: {err}")),
        }
    }

    /// Opens an embedded terminal on a tab's pooled SSH connection (either standard SSH PTY or Mosh UDP).
    pub(crate) async fn open_terminal_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let session = match tab.remote.as_ref() { Some(session) => session, None => return api_error(400, "Not connected") };
        let ssh = match session.ssh_connection() {
            Some(ssh) => ssh.clone(),
            // A terminal is an SSH shell; FTP, WebDAV and S3 have none, and
            // saying so is better than opening a window that cannot work.
            None => return api_error(501, "This connection has no SSH shell; open an SSH or SFTP session for a terminal."),
        };
        let cols = body.get("cols").and_then(Value::as_u64).unwrap_or(100) as u32;
        let rows = body.get("rows").and_then(Value::as_u64).unwrap_or(30) as u32;
        let force_ssh = body.get("force_ssh").and_then(Value::as_bool).unwrap_or(false);
        let tab_mosh = tab
            .spec
            .as_ref()
            .and_then(|s| s.raw_fields.get("mosh"))
            .is_some_and(|v| v == "1");
        let use_mosh = !force_ssh
            && body
                .get("mosh")
                .and_then(Value::as_bool)
                .unwrap_or(tab_mosh);

        let sudo_credentials = SessionStore::load_from_dir(&self.config_root(), self.secret_vault.as_ref())
            .ok().and_then(|store| saved_sudo_credentials(&tab, &store));

        if use_mosh {
            if let Some(spec) = tab.spec.as_ref() {
                if let Some(incompat) = sshboss_engine::url_and_raw::mosh_direct_udp_incompatibility(spec) {
                    return api_error(400, incompat);
                }
            }
            let raw_port = body
                .get("mosh_port")
                .and_then(Value::as_str)
                .or_else(|| {
                    tab.spec
                        .as_ref()
                        .and_then(|s| s.raw_fields.get("mosh_port").map(String::as_str))
                })
                .unwrap_or("");
            let port_spec = match sshboss_proto::mosh::MoshPortSpec::parse_optional(raw_port) {
                Ok(p) => p,
                Err(err) => return api_error(400, err),
            };
            let host = tab
                .spec
                .as_ref()
                .map(|s| s.session.host.clone())
                .unwrap_or_default();
            let ssh_port = tab
                .spec
                .as_ref()
                .map(|s| if s.session.port == 0 { 22 } else { s.session.port })
                .unwrap_or(22);

            match sshboss_proto::mosh::check_mosh_on_ssh_connection(&ssh).await {
                Ok(false) => {
                    let (mosh_script, mosh_default_script, mosh_is_custom) = self
                        .resolve_target_install_script("mosh")
                        .unwrap_or_else(|| {
                            let d = sshboss_proto::mosh::mosh_install_script();
                            (d.clone(), d, false)
                        });
                    return ApiReply {
                        status: 409,
                        payload: json!({
                            "success": false,
                            "mosh_missing": true,
                            "available": false,
                            "checked": true,
                            "via_ssh": true,
                            "tab": id,
                            "host": host,
                            "port": ssh_port,
                            "mosh_port": port_spec.map(|p| p.as_cli_arg()).unwrap_or_default(),
                            "package": "mosh",
                            "description": "Mosh (Mobile Shell) server (mosh-server) over SSH + UDP",
                            "default_port_range": sshboss_proto::mosh::MOSH_DEFAULT_PORT_RANGE,
                            "probe_command": sshboss_proto::mosh::MOSH_PROBE_COMMAND,
                            "install_script": mosh_script,
                            "default_install_script": mosh_default_script,
                            "is_custom": mosh_is_custom,
                            "can_install": true,
                            "reason": format!("Mosh server (mosh-server) was not found on {host}."),
                            "error": format!("Mosh server (mosh-server) is not installed on {host}."),
                        }),
                    };
                }
                Ok(true) => {}
                Err(err) => {
                    return api_error(502, format!("Could not check mosh-server on {host}: {err}"));
                }
            }

            let (terminal_id, event_tx) = {
                let mut g = self.state.lock().expect("state mutex");
                let terminal_id = g.terminals.allocate_id();
                let event_tx = self.event_sender();
                (terminal_id, event_tx)
            };
            return match terminal_bridge::EmbeddedTerminal::open_over_mosh(
                terminal_id.clone(),
                id,
                &ssh,
                &host,
                port_spec,
                cols,
                rows,
                Some(tab.remote_dir.as_str()),
                sudo_credentials,
                event_tx,
            )
            .await
            {
                Ok(terminal) => {
                    let (cols, rows) = terminal.dimensions();
                    let udp_port = terminal.mosh_udp_port();
                    self.state.lock().expect("state mutex").terminals.insert(terminal);
                    ApiReply {
                        status: 200,
                        payload: json!({
                            "success": true,
                            "terminal": terminal_id,
                            "transport": "mosh",
                            "udp_port": udp_port,
                            "cols": cols,
                            "rows": rows,
                        }),
                    }
                }
                Err(error) => api_error(400, error),
            };
        }

        let (terminal_id, event_tx) = {
            let mut g = self.state.lock().expect("state mutex");
            let terminal_id = g.terminals.allocate_id();
            let event_tx = self.event_sender();
            (terminal_id, event_tx)
        };
        match terminal_bridge::EmbeddedTerminal::open_over_ssh(
            terminal_id.clone(), id, &ssh, cols, rows, Some(tab.remote_dir.as_str()), sudo_credentials, event_tx,
        ).await {
            Ok(terminal) => {
                let (cols, rows) = terminal.dimensions();
                self.state.lock().expect("state mutex").terminals.insert(terminal);
                ApiReply { status: 200, payload: json!({
                    "success": true,
                    "terminal": terminal_id,
                    "transport": "ssh",
                    "cols": cols,
                    "rows": rows,
                }) }
            }
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) fn terminal_write(&self, body: Value) -> ApiReply {
        let terminal_id = body.get("terminal").and_then(Value::as_str).unwrap_or("");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal, None => return api_error(400, "This terminal is no longer open."),
        };
        // Input is base64 so a paste of arbitrary text and control bytes
        // arrives byte for byte; plain text is accepted for a simple caller.
        let data = match body.get("data").and_then(Value::as_str) {
            Some(encoded) if !encoded.is_empty() => match BASE64_STD.decode(encoded) {
                Ok(bytes) => bytes,
                Err(_) => body.get("data").and_then(Value::as_str).unwrap_or("").as_bytes().to_vec(),
            },
            // A resize arrives as the same call with empty data.
            _ => Vec::new(),
        };
        let cols = body.get("cols").and_then(Value::as_u64).unwrap_or(0) as u32;
        let rows = body.get("rows").and_then(Value::as_u64).unwrap_or(0) as u32;
        // A window that has measured its font reports the cell size on the
        // same call, because a program that asks how large the text area is in
        // pixels (CSI 14 t) can only be answered by whoever knows the font.
        let cell_width = body.get("cell_width").and_then(Value::as_u64).unwrap_or(0);
        let cell_height = body.get("cell_height").and_then(Value::as_u64).unwrap_or(0);
        if (1..=1000).contains(&cell_width) && (1..=1000).contains(&cell_height) {
            terminal.with_screen(|screen| {
                screen.set_cell_size(cell_width as u16, cell_height as u16)
            });
        }
        if cols > 0 && rows > 0 && !terminal.resize(cols, rows) {
            return api_error(400, "Invalid terminal size.");
        }
        if !data.is_empty() && !terminal.write(&data) {
            return api_error(400, "The terminal session ended.");
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    /// Scrolls a terminal's viewport through its own scrollback.
    ///
    /// This is a view operation, not shell input. Without it a window can only
    /// see the last screenful, and a program that does not implement its own
    /// paging has no way to show a line that has already gone by.
    pub(crate) fn terminal_scroll(&self, body: Value) -> ApiReply {
        let terminal_id = body.get("terminal").and_then(Value::as_str).unwrap_or("");
        let lines = body.get("lines").and_then(Value::as_i64).unwrap_or(0);
        let lines = lines.clamp(-10_000, 10_000) as i32;
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        terminal.with_screen(|screen| screen.scroll(lines));
        ApiReply { status: 200, payload: json!({ "success": true }) }
    }

    /// Starts, extends or clears the terminal's selection.
    ///
    /// Dragging on the screen is a view gesture, so it takes the same shape as
    /// scrolling: the window says which cells, the model owns what that means.
    /// A selection that is not on screen is still a selection - the person may
    /// scroll away from it - so nothing here bounds the coordinates.
    pub(crate) fn terminal_select(&self, body: Value) -> ApiReply {
        let terminal_id = body.get("terminal").and_then(Value::as_str).unwrap_or("");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        let cell = |name: &str| body.get(name).and_then(Value::as_u64).map(|value| value as usize);
        match body.get("action").and_then(Value::as_str).unwrap_or("") {
            "start" => match (cell("row"), cell("column")) {
                (Some(row), Some(column)) => {
                    terminal.with_screen(|screen| screen.select_start(row, column));
                }
                _ => return api_error(400, "A selection needs the cell it starts at."),
            },
            "extend" => match (cell("row"), cell("column")) {
                (Some(row), Some(column)) => {
                    terminal.with_screen(|screen| screen.select_extend(row, column));
                }
                _ => return api_error(400, "A selection needs the cell it extends to."),
            },
            "clear" => {
                terminal.with_screen(|screen| screen.clear_selection());
            }
            _ => return api_error(400, "A selection action is start, extend or clear."),
        }
        ApiReply { status: 200, payload: json!({ "success": true }) }
    }

    /// The text the selection covers.
    ///
    /// Read on demand rather than shipped with every frame: a frame is polled
    /// several times a second and a selection is read once, when it is copied.
    pub(crate) fn terminal_selected_text(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let terminal_id = query.get("terminal").map(String::as_str).unwrap_or("");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        let text = terminal.with_screen(|screen| screen.selection()).flatten();
        ApiReply { status: 200, payload: json!({ "success": true, "text": text }) }
    }

    /// Read the retained buffer, including scrollback, without changing selection.
    pub(crate) fn terminal_all_text(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let terminal_id = query.get("terminal").map(String::as_str).unwrap_or("");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        match terminal.with_screen(|screen| screen.all_text()) {
            Some(text) => ApiReply { status: 200, payload: json!({"success": true, "text": text}) },
            None => api_error(400, "This terminal is no longer open."),
        }
    }

    pub(crate) fn terminal_read(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let terminal_id = query.get("terminal").map(String::as_str).unwrap_or("");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal, None => return api_error(400, "This terminal is no longer open."),
        };
        let after = query.get("after").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let (data, offset, alive, exit_code) = terminal.poll(after);
        // `error` is why the session stopped, not a failure of this request:
        // a server that refuses a pty or a shell keeps the channel open and
        // silent, so the reason is the only thing that distinguishes that
        // from a shell which has simply not written anything yet.
        ApiReply { status: 200, payload: json!({
            "success": true,
            "data": BASE64_STD.encode(&data),
            "offset": offset,
            "alive": alive,
            "exit_code": exit_code,
            "error": terminal.failure(),
        })}
    }

    /// The parsed screen of an open terminal: cells, colours, cursor, modes
    /// and title, already resolved.
    ///
    /// This is what a window paints. It is not the byte history
    /// (`/api/terminal/output`) because a window that had to emulate the bytes
    /// again would be a second terminal emulator, and two emulators can
    /// disagree about the same shell. The desktop window and the page both read
    /// this, so they cannot disagree either.
    pub(crate) fn terminal_frame(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let terminal_id = query.get("terminal").map(String::as_str).unwrap_or("");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        // A frame is where a window learns whether the screen is worth
        // repainting, so it answers with the frame whether or not it changed
        // and lets the window compare. The dirty flag is reported separately
        // because a window that polls at a fixed rate still wants to know that
        // nothing moved since the last frame it painted.
        match terminal.with_screen(|screen| (screen.is_dirty(), serde_json::to_value(screen.snapshot()))) {
            Some((dirty, Ok(frame))) => ApiReply { status: 200, payload: json!({
                "success": true,
                "dirty": dirty,
                "alive": terminal.is_alive(),
                "error": terminal.failure(),
                "frame": frame,
            }) },
            Some((_, Err(error))) => api_error(500, error.to_string()),
            None => api_error(500, "This terminal has no screen."),
        }
    }

    /// The open terminals, so a window opened later can attach to one instead
    /// of opening a second shell.
    ///
    /// Each entry carries what a title bar needs and nothing that would let a
    /// caller act on a shell it does not own: the id is the handle, and it is
    /// only useful with the same authenticated caller that opened it.
    pub(crate) fn terminal_list(&self) -> ApiReply {
        let terminals = self.state.lock().expect("state mutex").terminals.summaries();
        ApiReply { status: 200, payload: json!({ "success": true, "terminals": terminals }) }
    }

    pub(crate) fn terminal_close(&self, body: Value) -> ApiReply {
        let terminal_id = body.get("terminal").and_then(Value::as_str).unwrap_or("");
        // Closing twice is not an error: the window can be closed while a poll
        // already reported the end of the session, so the answer is the same
        // whether or not there was anything left to close.
        self.state.lock().expect("state mutex").terminals.close(terminal_id);
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    /// Queues the files a file manager handed over. Nothing is uploaded until
    /// the user confirms in the page, which is what this call is.
    pub(crate) async fn consume_shell_offer_async(&self, body: Value) -> ApiReply {
        let id = match body.get("id").and_then(Value::as_str).filter(|id| !id.is_empty()) {
            Some(id) => id.to_string(),
            None => return api_error(400, "A pending selection is required."),
        };
        let tab_id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&tab_id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let config_root = self.state.lock().expect("state mutex").config_root.clone();
        // `take` removes the manifest, so a selection is offered and queued at
        // most once even if two windows poll at the same time.
        let manifest = match ops::take_shell_manifest(&config_root, &id) {
            Ok(manifest) => manifest,
            Err(error) => return api_error(400, error),
        };
        let items = manifest.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut queued = Vec::new();
        let mut missing = Vec::new();
        let mut refused = Vec::new();
        for item in items {
            let path = item.get("path").and_then(Value::as_str).unwrap_or("");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() || !Path::new(path).exists() {
                if !name.is_empty() { missing.push(name.to_string()); }
                continue;
            }
            let request = json!({
                "tab": tab.id,
                "local_dir": Path::new(path).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                "remote_dir": tab.remote_dir,
                "names": [name],
            });
            let reply = self.queue_transfer_async(request, true, false).await;
            if reply.payload.get("success").and_then(Value::as_bool).unwrap_or(false) {
                queued.push(name.to_string());
            } else {
                // The file is there but the transfer was refused (a name the
                // panel cannot take, a destination that changed). Saying
                // "missing" would send the user looking for a file that exists.
                let reason = reply.payload.get("error").and_then(Value::as_str)
                    .unwrap_or("The transfer was refused.").to_string();
                refused.push(json!({"name": name, "error": reason}));
            }
        }
        ApiReply { status: 200, payload: json!({
            "success": true, "queued": queued, "missing": missing, "refused": refused,
        }) }
    }

    /// The broadcast sender a push listener would subscribe to. Created once and
    /// shared, so a terminal opened on any request would reach the same listener
    /// as the queue's progress.
    ///
    /// Nothing subscribes to it in this distribution, and that is worth stating
    /// where the sends are rather than leaving a reader to work it out: no Rust
    /// file in the workspace calls `subscribe`, there is no event-stream endpoint
    /// in the route table, and the page's only pushed event is the window's own
    /// `native:file-drop`. The page is poll-driven - `/api/transfers`,
    /// `/api/terminal/frame`, `/api/logs` - and the terminal's bytes are kept in a
    /// ring buffer with its own dropped-byte count precisely so that polling can
    /// answer without having seen every event.
    ///
    /// So every `send` on this sender answers `Err(SendError)` for having no
    /// receivers, and discarding that result is the correct handling rather than a
    /// lost message: there is nobody to lose it to. Two things follow for whoever
    /// wires a listener up. A broadcast send does not fail when the channel is
    /// full - it overwrites the oldest value - so loss shows up at the receiver as
    /// `RecvError::Lagged(n)` and that is where it has to be handled and said. And
    /// the queue does not share this sender at all: see its construction.
    pub(crate) fn event_sender(&self) -> tokio::sync::broadcast::Sender<Value> {
        let mut slot = self.event_tx.lock().expect("event sender mutex");
        match slot.as_ref() {
            Some(sender) => sender.clone(),
            None => {
                let (sender, _) = tokio::sync::broadcast::channel(128);
                *slot = Some(sender.clone());
                sender
            }
        }
    }

    /// Reads a remote file into the page's editor.
    pub(crate) async fn remote_edit_read_async(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let id = match query.get("tab").and_then(|s| parse_tab_id_str(Some(s))) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local { return self.handle_remote_edit_get(query); }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let path = match validate_remote_absolute_path(query.get("path").map(String::as_str).unwrap_or("")) {
            Ok(path) => path, Err(error) => return api_error(400, error),
        };
        let entry = match session.stat(&path).await {
            Ok(Some(entry)) => entry,
            Ok(None) => return api_error(400, "The file does not exist."),
            Err(error) => return api_error(400, error.to_string()),
        };
        if entry.is_dir { return api_error(400, DIRECTORY_IN_THE_TEXT_EDITOR_UNSUPPORTED) }
        if entry.is_symlink { return api_error(400, "Refusing to edit a symbolic link.") }
        let etag = if editor_conditional_protocol(session.as_ref()) {
            match editor_etag(session.as_ref(), &path).await { Ok(tag) => Some(tag), Err(error) => return api_error(409, error) }
        } else { None };
        if query.get("stat").is_some_and(|v| v == "1") {
            return ApiReply { status: 200, payload: json!({
                "success": true,
                "path": path,
                "info": {
                    "size": entry.size,
                    "mtime": entry.mtime,
                    "mtime_ns": entry.mtime.to_string(),
                    "etag": etag,
                },
            })};
        }
        // The limit is the local editor's, so a file it accepts over SFTP is
        // accepted here too, and a larger one is refused before downloading it.
        if entry.size > ops::MAX_GUI_EDIT_BYTES {
            return api_error(400, format!(
                "File is too large for the built-in editor ({} bytes; maximum {} bytes).",
                entry.size, ops::MAX_GUI_EDIT_BYTES));
        }
        let read = if let Some(tag) = etag.as_deref() {
            ops::download_bounded_if_match(session.as_ref(), &path, tag, ops::MAX_GUI_EDIT_BYTES as usize).await
        } else {
            ops::download_bounded(session.as_ref(), &path, ops::MAX_GUI_EDIT_BYTES as usize).await
        };
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(error) => return api_error(400, error.to_string()),
        };
        let requested_encoding = query.get("encoding").map(String::as_str);
        let (content, enc_label, eol_style, had_bom) = match ops::decode_editor_bytes(&bytes, requested_encoding) {
            Ok(decoded) => decoded,
            Err(error) => return api_error(400, error),
        };
        ApiReply { status: 200, payload: json!({
            "success": true,
            "path": path,
            "content": content,
            "info": {
                "size": entry.size,
                "mtime": entry.mtime,
                "mtime_ns": entry.mtime.to_string(),
                "etag": etag,
                "encoding": enc_label,
                "eol": eol_style,
                "bom": had_bom,
            },
        })}
    }

    /// Saves with exclusive creation or a server-enforced strong ETag. Protocols
    /// without conditional replacement are restricted to saving a new name.
    pub(crate) async fn remote_save_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        if tab.is_local {
            // Saving on a local tab writes to the other pane's directory,
            // accepting either a single leaf name or the full path the editor
            // opened inside `tab.other_local_dir`. Remove `"tab"` afterwards so
            // `handle_local_save` does not re-resolve against `tab.local_dir`.
            let raw_path = body.get("path").and_then(Value::as_str).unwrap_or("");
            let resolved = match resolve_editor_local_path(&tab.other_local_dir, raw_path) {
                Ok(resolved) => resolved,
                Err(error) => return api_error(400, error),
            };
            let mut local_body = body.clone();
            local_body["path"] = json!(resolved);
            if let Some(obj) = local_body.as_object_mut() {
                obj.remove("tab");
            }
            return self.handle_local_save(local_body);
        }
        let session = match tab.remote { Some(session) => session, None => return api_error(400, "Not connected") };
        let path = match validate_remote_absolute_path(body.get("path").and_then(Value::as_str).unwrap_or("")) {
            Ok(path) => path, Err(error) => return api_error(400, error),
        };
        let content = body.get("content").and_then(Value::as_str).unwrap_or("");
        if content.len() as u64 > ops::MAX_GUI_EDIT_BYTES {
            return api_error(400, "Edited content is too large for the built-in editor.");
        }
        let create_only = body.get("create_only").and_then(Value::as_bool).unwrap_or(false);
        let expected = body.get("base_mtime").and_then(Value::as_i64);
        let existing = match session.stat(&path).await {
            Ok(entry) => entry,
            Err(error) => return api_error(400, error.to_string()),
        };
        if let Some(entry) = existing.as_ref() {
            if entry.is_dir { return api_error(400, OVERWRITE_A_DIRECTORY_UNSUPPORTED) }
            if entry.is_symlink { return api_error(400, EDITOR_SYMLINK_OVERWRITE_REFUSED) }
            if create_only {
                let tag = match editor_etag(session.as_ref(), &path).await {
                    Ok(tag) => tag,
                    Err(error) => return api_error(409, error),
                };
                return ApiReply { status: 409, payload: json!({
                    "success": false, "exists": true, "conflict_etag": tag,
                    "error": "A file with that name already exists.",
                }) };
            }
            if let Some(expected) = expected.filter(|seconds| *seconds > 0) {
                if entry.mtime != expected {
                    return api_error(400, "The file changed while it was open in the editor; reload before saving.");
                }
            }
        }
        if existing.is_none() && expected.is_some() && !create_only {
            return api_error(409, "The file was removed while it was open in the editor; reload before saving.");
        }
        let base_etag = body.get("base_etag").and_then(Value::as_str);
        if !create_only {
            if !editor_conditional_protocol(session.as_ref()) {
                return api_error(409, UNSAFE_REMOTE_REPLACE_UNSUPPORTED);
            }
            if !base_etag.is_some_and(editor_strong_etag) {
                return api_error(409, "A strong version from the original file is required; reload before saving.");
            }
        }
        let encoding_opt = body.get("encoding").and_then(Value::as_str);
        let eol_opt = body.get("eol").and_then(Value::as_str);
        let include_bom = body.get("bom").and_then(Value::as_bool);
        let encoded_bytes = match ops::encode_editor_text(content, encoding_opt, eol_opt, include_bom) {
            Ok(bytes) => bytes,
            Err(error) => return api_error(400, error),
        };
        if encoded_bytes.len() as u64 > ops::MAX_GUI_EDIT_BYTES {
            return api_error(400, "Edited content is too large for the built-in editor.");
        }
        // New files must use the transport's exclusive-create primitive; a
        // stat followed by a normal upload can overwrite a concurrent creator.
        // Unsupported transports must fail closed, not fall back to upload.
        // Existing-file saves require the version obtained by conditional read.
        let preserved_mode = existing
            .as_ref()
            .map(|entry| sshboss_engine::filemask::mode_from_permissions_str(&entry.permissions))
            .filter(|&mode| mode != 0);
        let save_opts = sshboss_proto::TransferRequest {
            permissions: preserved_mode,
            ..sshboss_proto::TransferRequest::default()
        };
        let upload = if create_only {
            let mut source = std::io::Cursor::new(encoded_bytes.as_slice());
            session.upload_exclusive(&path, save_opts, &mut source, Some(encoded_bytes.len() as u64), None).await
        } else {
            let mut source = std::io::Cursor::new(encoded_bytes.as_slice());
            session.upload_if_match(&path, base_etag.expect("validated ETag"), save_opts, &mut source, Some(encoded_bytes.len() as u64), None).await
        };
        match upload {
            Ok(written) if written != encoded_bytes.len() as u64 => api_error(500,
                "Editor upload was incomplete; the remote destination may be partial. Inspect it before retrying."),
            Ok(_) => {
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_transfer(true, "(editor)", &path, Some(encoded_bytes.len() as u64), Ok(()));
                });
                match session.stat(&path).await {
                    Ok(Some(entry)) => ApiReply { status: 200, payload: json!({
                        "success": true, "needs_reload": true, "message": "Saved. Reload before making further changes; the saved version has not been re-read.",
                        "info": {"size": entry.size, "mtime": entry.mtime, "mtime_ns": entry.mtime.to_string()},
                    })},
                    _ => ApiReply { status: 200, payload: json!({"success": true, "needs_reload": true, "message": "Saved. Reload before making further changes; the saved version has not been re-read."}) },
                }
            }
            Err(error) => {
                let msg = error.to_string();
                self.record_gui_xml_action(&tab.name, |logger| {
                    logger.record_transfer(true, "(editor)", &path, Some(encoded_bytes.len() as u64), Err(&msg));
                });
                api_error(400, format!("Editor save failed; a partial or completed remote destination may remain. Inspect it before retrying: {msg}"))
            }
        }
    }

    /// Builds a console interpreter wired to the tab the user is looking at.
    /// Its output goes to an attached collector rather than to the process's
    /// own terminal; the caller attaches one with `capture_console`.
    pub(crate) fn console_interpreter(
        &self,
        tab: Option<tabs::TabRuntime>,
    ) -> Result<sshboss_engine::script::ScriptInterpreter, ApiReply> {
        let config_root = self.state.lock().expect("state mutex").config_root.clone();
        let cfg = sshboss_engine::script::ScriptRunConfig {
            config_dir: config_root,
            // The GUI already asked before anything destructive; a confirm
            // inside the panel cannot be answered, so it must not wait.
            batch_mode: sshboss_engine::script::BatchMode::Abort,
            echo: false,
            log_level: 0,
            ..sshboss_engine::script::ScriptRunConfig::default()
        };
        let logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "")
            .map_err(|error| api_error(500, error.to_string()))?;
        let mut interpreter = sshboss_engine::script::ScriptInterpreter::new(cfg, logger);
        interpreter.set_secret_vault(self.secret_vault.clone());
        if let Some(ref tab) = tab {
            // The local directory is the panel's, so `lcd`/`lpwd` start where
            // the user is looking rather than at the process's own directory,
            // even when the tab is local-only or disconnected.
            if !tab.local_dir.is_empty() && Path::new(&tab.local_dir).is_dir() {
                interpreter.set_local_dir(PathBuf::from(&tab.local_dir));
            }
            // The tab's own session is shared, not reconnected: the
            // interpreter only needs the directories around it.
            if tab.connected {
                if let (Some(session), Some(spec)) = (tab.remote.clone(), tab.spec.clone()) {
                    interpreter.adopt_session(spec, session, tab.remote_dir.clone(), PathBuf::from(&tab.local_dir));
                }
            }
        }
        Ok(interpreter)
    }

    /// Runs one script-interpreter command in the GUI's CLI panel, adopting
    /// the active tab's session as the first slot.
    pub(crate) async fn exec_cli_command_async(&self, body: Value) -> ApiReply {
        let line = body.get("command").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if line.is_empty() { return api_error(400, "Type a command.") }
        if line.len() > 4096 { return api_error(400, "The command is too long.") }
        // A line with a newline would run a second command nobody typed.
        if line.contains('\n') || line.contains('\r') {
            return api_error(400, "A command with a newline is never written.");
        }
        if Self::is_cli_backup_import_command(&line) {
            return self.exec_cli_backup_import(&line);
        }
        let tab = body.get("tab").and_then(|value| tabs::parse_tab_id_value(Some(value)))
            .and_then(|id| self.state.lock().expect("state mutex").tabs.get(&id).cloned());
        let mut interpreter = match self.console_interpreter(tab.clone()) {
            Ok(interpreter) => interpreter,
            Err(reply) => return reply,
        };
        let has_tab_local_dir = tab
            .as_ref()
            .map(|t| !t.local_dir.is_empty() && Path::new(&t.local_dir).is_dir())
            .unwrap_or(false);
        if !has_tab_local_dir {
            if let Some(req_local) = body.get("local_dir").and_then(Value::as_str) {
                if !req_local.is_empty() && Path::new(req_local).is_dir() {
                    interpreter.set_local_dir(PathBuf::from(req_local));
                }
            }
        }
        let (ok, stdout, stderr) = interpreter.run_captured(&line).await;
        // `cd` and `lcd` move the panes, so the tab's directories follow the
        // interpreter's own working directories after the line ran.
        let new_local_dir = interpreter.local_dir().to_string_lossy().into_owned();
        let new_remote_dir = interpreter.working_directories().map(|(_, r)| r);
        // The interpreter starts in the process's own directory when the tab
        // has no usable local path, so the pane only follows a directory that
        // really exists.
        let new_local_dir_is_real = Path::new(&new_local_dir).is_dir();
        if let Some(ref tab) = tab {
            if let Some(current) = self.state.lock().expect("state mutex").tabs.get_mut(&tab.id) {
                if new_local_dir_is_real {
                    current.local_dir = new_local_dir.clone();
                }
                if tab.connected && !tab.is_local {
                    if let Some(ref remote_cwd) = new_remote_dir {
                        current.remote_dir = remote_cwd.clone();
                    }
                }
            }
        }
        let exit_code = if ok && interpreter.error_count() == 0 { 0 } else { 1 };
        let mut payload = json!({
            "success": ok,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
            "local_dir": new_local_dir,
        });
        if let Some(remote_cwd) = new_remote_dir {
            payload["remote_dir"] = json!(remote_cwd);
        }
        ApiReply { status: 200, payload }
    }

    /// Runs one saved Explorer command over the selected files.
    ///
    /// The page posts `{action:"run", name, filenames, tab}` and shows what each
    /// file's run printed, so this answers with one result per file and never
    /// lets one file's failure stop the rest. The command itself is a SSHBoss
    /// command line (`checksum ...`, `chmod ...`, `lls ...`, `call ...`), run by
    /// the same `ScriptInterpreter` as the CLI panel: it is never handed to a
    /// local shell, which is what made "run a local command" work on Debian and
    /// fail on Windows.
    pub(crate) async fn handle_custom_commands_async(&self, body: Value) -> ApiReply {
        let action = body.get("action").and_then(Value::as_str).unwrap_or("list");
        if action != "run" {
            return self.handle_custom_commands(body);
        }
        let config_root = self.state.lock().expect("state mutex").config_root.clone();
        let name = body.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if name.is_empty() {
            return api_error(400, "A command name is required.");
        }
        let commands = match ops::read_custom_commands_with_vault(&config_root, self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
        let template = match commands.into_iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name.as_str()))
        {
            Some(template) => template,
            None => return api_error(404, format!("There is no command '{name}'.")),
        };
        let filenames: Vec<String> = body
            .get("filenames")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let prompt_values: Vec<String> = body
            .get("prompt_values")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        // A template that names the file needs a selection to name. One that
        // does not (`terminal`, `presets`) runs once with nothing selected.
        if filenames.is_empty() && ops::template_names_a_file(&template) {
            return api_error(400, "Select at least one file or folder.");
        }
        let tab = body
            .get("tab")
            .and_then(|value| tabs::parse_tab_id_value(Some(value)))
            .and_then(|id| self.state.lock().expect("state mutex").tabs.get(&id).cloned());
        let Some(tab) = tab else {
            return api_error(400, "Open a tab first.");
        };
        let scope = template.get("scope").and_then(Value::as_str).unwrap_or("remote").to_string();
        // The page sends the panel the selection came from; a template saved for
        // the other side would otherwise act on a same-named file that is not the
        // one the user selected.
        let pane = body.get("pane").and_then(Value::as_str).unwrap_or("");
        if let Err(error) = ops::resolve_command_target(&scope, pane, &tab) {
            return api_error(400, error);
        }
        if scope != "local" && !tab.is_local && !tab.connected {
            return api_error(400, "Not connected");
        }
        // One interpreter per file, starting in the pane the template applies
        // to. `console_interpreter` only adopts a tab it considers connected, so
        // a local-only tab is presented as connected: it has no session to be
        // disconnected from, and its local pane is what the command acts on.
        let mut factory = |target: &tabs::TabRuntime| match self.console_interpreter(Some(target.clone())) {
            Ok(interpreter) => Ok(interpreter),
            Err(reply) => Err(reply
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("The command interpreter could not be started.")
                .to_string()),
        };
        let results = match ops::execute_custom_command_template_with_prompts(
            &mut factory,
            &template,
            &filenames,
            pane,
            &tab,
            &prompt_values,
            &mut |_| {},
        )
        .await
        {
            Ok(results) => results,
            Err(error) => return api_error(400, error),
        };
        // Nothing is written back into the tab's directories: the page refreshes
        // both panes after a run, and the interpreter started in the pane the
        // template applies to, so a `cd` inside a template moves the command's
        // own working directory rather than the user's panes.
        ApiReply {
            status: 200,
            payload: json!({"success": true, "results": results}),
        }
    }

    /// Installs the current key on the server by running the interpreter's
    /// own `copyid`, so the GUI and the console cannot install a key
    /// differently.
    pub(crate) async fn copy_id_async(&self, body: Value) -> ApiReply {
        let tab_id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let mut tab = match self.state.lock().expect("state mutex").tabs.get(&tab_id).cloned() {
            Some(tab) if tab.connected && !tab.is_local => tab, _ => return api_error(400, "Not connected"),
        };
        let config_root = self.config_root();
        let _temporary_keys = if let Some(spec) = tab.spec.as_mut() {
            match materialize_vault_key_paths(spec, &config_root, self.secret_vault.as_ref()) {
                Ok(files) => Some(files),
                Err(error) => return api_error(400, error),
            }
        } else { None };
        // The vault picker names the key by its opaque reference; the typed-path
        // dialogue names a file. Both become the interpreter's one argument, and
        // `copyid` resolves a `vaultkey://` reference through the vault itself,
        // so a key the user never decrypted to disk installs like any other.
        let reference = body.get("reference").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let keyfile = if reference.is_empty() {
            body.get("keyfile").and_then(Value::as_str).unwrap_or("").trim().to_string()
        } else {
            match reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX).filter(|id| valid_vault_key_id(id)) {
                Some(id) => format!("{LOCAL_VAULT_KEY_PREFIX}{id}"),
                None => return api_error(400, "Invalid encrypted SSH key reference."),
            }
        };
        // `copyid` works in the console only on an SSH session whose site
        // names a private key; it installs the matching public key, and with
        // no key configured the command would need an argument nobody typed.
        // Refusing here explains that instead of running a command whose
        // answer is a syntax hint.
        if !matches!(
            tab.remote.as_ref().map(|session| session.scheme()),
            Some(sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)
        ) {
            return api_error(400, "Installing a key needs an SSH, SFTP or SCP session.");
        }
        let configured_key = tab
            .spec
            .as_ref()
            .and_then(|spec| spec.session.keyfile.clone())
            .filter(|key| !key.trim().is_empty());
        // The dialogue accepts blank for "the key this session uses".
        let line = match (keyfile.is_empty(), configured_key) {
            (true, Some(_)) => "copyid".to_string(),
            (true, None) => {
                return api_error(400, "This site names no private key; the dialogue needs a key file.")
            }
            (false, _) => format!("copyid \"{}\"", keyfile.replace('"', "")),
        };
        let mut interpreter = match self.console_interpreter(Some(tab)) {
            Ok(interpreter) => interpreter,
            Err(reply) => return reply,
        };
        let (ok, stdout, stderr) = interpreter.run_captured(&line).await;
        if ok {
            ApiReply { status: 200, payload: json!({"success": true, "output": stdout}) }
        } else {
            let error = if stderr.trim().is_empty() { stdout.trim().to_string() } else { stderr.trim().to_string() };
            ApiReply { status: 400, payload: json!({"success": false, "error": error, "output": stdout}) }
        }
    }

    /// Download regular files for an Android share into a private directory
    /// created by the native shell. This is not exposed as a generic API route.
    /// The caller owns cleanup on every error and after the chooser expires.
    pub async fn stage_remote_share(
        &self, tab_id: u64, remote_dir: &str, names: &[String], destination: &Path,
    ) -> Result<(), String> {
        let _activity = self.begin_config_activity()?;
        use tokio::io::AsyncWriteExt;
        use share_export::{LimitedWriter, MAX_EXPORT_BYTES, MAX_EXPORT_FILES};
        if names.is_empty() || names.len() > MAX_EXPORT_FILES {
            return Err("Select between 1 and 32 files to share.".to_string());
        }
        let dir = validate_remote_absolute_path(remote_dir)?;
        if dir != remote_dir { return Err("The remote directory must not have leading or trailing whitespace.".to_string()); }
        let session = {
            let state = self.state.lock().map_err(|e| e.to_string())?;
            let tab = state.tabs.get(&tab_id).filter(|tab| tab.connected && !tab.is_local)
                .ok_or_else(|| "The selected remote session is not connected.".to_string())?;
            tab.remote.clone().ok_or_else(|| "The selected remote session is not connected.".to_string())?
        };
        let mut seen = std::collections::HashSet::new();
        let mut items = Vec::new();
        let mut expected_total = 0u64;
        for name in names {
            ops::validate_leaf_name(name)?;
            let base = destination.to_str().ok_or("Invalid private share directory.")?;
            resolve_contained(base, name)?;
            if !seen.insert(name) { return Err("Duplicate file name.".to_string()); }
            let remote = format!("{}/{}", dir.trim_end_matches('/'), name);
            let entry = session.stat(&remote).await.map_err(|e| e.to_string())?
                .ok_or_else(|| format!("File not found: {name}"))?;
            if entry.is_dir || entry.is_symlink { return Err("Only regular files can be shared.".to_string()); }
            expected_total = expected_total.checked_add(entry.size).ok_or("Shared files exceed the 512 MiB limit.")?;
            if expected_total > MAX_EXPORT_BYTES { return Err("Shared files exceed the 512 MiB limit.".to_string()); }
            items.push((remote, name, entry.size));
        }
        let files_total = items.len();
        self.share_export_cancel
            .store(false, std::sync::atomic::Ordering::Release);
        if let Ok(mut st) = self.share_export_status.lock() {
            *st = share_export::ShareExportStatus {
                active: true,
                cancelled: false,
                files_done: 0,
                files_total,
                bytes_done: 0,
                bytes_total: expected_total,
                current_file: items
                    .first()
                    .map(|(_, n, _)| (*n).clone())
                    .unwrap_or_default(),
                error: None,
            };
        }
        let progress_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut used = 0u64;
        let export_res: Result<(), String> = async {
            for (idx, (remote, name, expected)) in items.into_iter().enumerate() {
                if self
                    .share_export_cancel
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    return Err("Share export cancelled by user.".to_string());
                }
                if let Ok(mut st) = self.share_export_status.lock() {
                    st.files_done = idx;
                    st.bytes_done = progress_bytes.load(std::sync::atomic::Ordering::Acquire);
                    st.current_file = name.clone();
                }
                let target = destination.join(name);
                let file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .await
                    .map_err(|e| format!("Cannot create private share copy: {e}"))?;
                let mut sink = LimitedWriter::with_tracking(
                    file,
                    MAX_EXPORT_BYTES - used,
                    Arc::clone(&self.share_export_cancel),
                    Arc::clone(&progress_bytes),
                );
                let status_ref = Arc::clone(&self.share_export_status);
                let bytes_ref = Arc::clone(&progress_bytes);
                let progress_cb = move |_done: u64, _total: u64| {
                    if let Ok(mut st) = status_ref.lock() {
                        st.bytes_done = bytes_ref.load(std::sync::atomic::Ordering::Acquire);
                    }
                };
                let received = session
                    .download(
                        &remote,
                        Default::default(),
                        &mut sink,
                        Some(&progress_cb as &sshboss_proto::ProgressCallback),
                    )
                    .await
                    .map_err(|e| {
                        if self
                            .share_export_cancel
                            .load(std::sync::atomic::Ordering::Acquire)
                        {
                            "Share export cancelled by user.".to_string()
                        } else {
                            e.to_string()
                        }
                    })?;
                sink.flush().await.map_err(|e| e.to_string())?;
                drop(sink);
                let actual = tokio::fs::metadata(&target)
                    .await
                    .map_err(|e| e.to_string())?
                    .len();
                if received != actual || actual != expected {
                    return Err(format!(
                        "The source changed or the download was incomplete: {name}"
                    ));
                }
                used = used
                    .checked_add(actual)
                    .ok_or("Shared files exceed the 512 MiB limit.")?;
                if let Ok(mut st) = self.share_export_status.lock() {
                    st.files_done = idx + 1;
                    st.bytes_done = used;
                }
            }
            Ok(())
        }
        .await;
        if let Ok(mut st) = self.share_export_status.lock() {
            st.active = false;
            st.cancelled = self
                .share_export_cancel
                .load(std::sync::atomic::Ordering::Acquire);
            if let Err(ref err) = export_res {
                st.error = Some(err.clone());
            }
        }
        export_res
    }
    pub(crate) fn handle_desktop_recommendations(&self) -> ApiReply {
        let rec = sshboss_platform::desktop::desktop_recommendations();
        ApiReply{ status:200, payload: json!({"success": true, "recommendations": rec, "protocols": ["rdp","vnc","spice","x2go","x11"]})}
    }

    pub(crate) fn handle_desktop_ticket(&self, body: Value) -> ApiReply {
        let tab_id = tabs::parse_tab_id_value(body.get("tab"))
            .or_else(|| body.get("tabId").and_then(|v| v.as_u64()))
            .or_else(|| body.get("tab_id").and_then(|v| v.as_u64()));
        let Some(tab_id) = tab_id else {
            return ApiReply{ status:400, payload: json!({"success": false, "error": "tab is required"})};
        };
        let state = self.state.lock().expect("state mutex");
        let tab = match state.tabs.get(&tab_id) {
            Some(t) => t.clone(),
            None => return ApiReply{ status:404, payload: json!({"success": false, "error": format!("Tab {tab_id} not found")})},
        };
        drop(state);
        let Some(spec) = tab.spec.as_ref() else {
            return ApiReply{ status:400, payload: json!({"success": false, "error": "Tab has no session spec"})};
        };
        let explicit_kind = body.get("kind").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let kind = if let Some(raw_kind) = explicit_kind {
            match Self::parse_desktop_kind_str(Some(raw_kind)) {
                Ok(parsed) => parsed,
                Err(msg) => return api_error(400, msg),
            }
        } else {
            if !spec.session.protocol.is_remote_desktop() {
                return ApiReply{ status:400, payload: json!({"success": false, "error": format!("Protocol {} is not a desktop protocol", spec.session.protocol.as_str())})};
            }
            sshboss_proto::remote_desktop::RemoteDesktopKind::from_scheme(spec.session.protocol)
                .unwrap_or(sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp)
        };
        if kind == sshboss_proto::remote_desktop::RemoteDesktopKind::X2Go {
            return api_error(501, "Use the experimental X2Go viewer in Remote desktop; NX support has been removed.");
        }
        let host_override = body.get("host").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let host = host_override.unwrap_or(spec.session.host.as_str()).to_string();
        if host.chars().any(char::is_control) {
            return api_error(400, "Invalid desktop host.");
        }
        let default_kind_port = match kind {
            sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp => 3389,
            sshboss_proto::remote_desktop::RemoteDesktopKind::Vnc | sshboss_proto::remote_desktop::RemoteDesktopKind::Spice => 5900,
            _ => if spec.session.port == 0 { 22 } else { spec.session.port },
        };
        let port = body
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .unwrap_or_else(|| {
                if explicit_kind.is_some() {
                    default_kind_port
                } else if spec.session.port == 0 {
                    spec.session.protocol.default_port()
                } else {
                    spec.session.port
                }
            });
        let scheme = match kind {
            sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp => sshboss_types::ProtocolScheme::Rdp,
            sshboss_proto::remote_desktop::RemoteDesktopKind::Vnc => sshboss_types::ProtocolScheme::Vnc,
            sshboss_proto::remote_desktop::RemoteDesktopKind::Spice => sshboss_types::ProtocolScheme::Spice,
            sshboss_proto::remote_desktop::RemoteDesktopKind::X2Go => sshboss_types::ProtocolScheme::X2Go,
            sshboss_proto::remote_desktop::RemoteDesktopKind::X11 => sshboss_types::ProtocolScheme::X11,
        };
        let desktop_opts = sshboss_proto::remote_desktop::DesktopOptions::from_raw_fields(&spec.raw_fields);
        let tunneled = body.get("tunnel_via_ssh").and_then(Value::as_bool).unwrap_or(false)
            || spec.session.tunnel.as_ref().map(|t| t.enabled && !t.host.trim().is_empty()).unwrap_or(false);
        if tunneled {
            return api_error(400, "A downloadable ticket cannot create an SSH forward. Launch through a connected SSH session instead.");
        }
        let cfg = sshboss_proto::remote_desktop::RemoteDesktopConnectConfig {
            scheme,
            kind,
            host,
            port,
            username: if spec.session.username.is_empty() { None } else { Some(spec.session.username.clone()) },
            password: spec.session.password.clone().map(zeroize::Zeroizing::new),
            domain: desktop_opts.domain.clone(),
            desktop_opts,
            tls: sshboss_proto::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(15),
        };
        let target = cfg.target();
        let ticket = sshboss_proto::remote_desktop::ticket_from_config(&cfg, kind, &target, tunneled, None, None);
        ApiReply{ status:200, payload: json!({
            "success": true,
            "tab": tab_id,
            "ticket": {
                "kind": ticket.kind,
                "target": ticket.target,
                "viewer": ticket.viewer,
                "argv": ticket.argv,
                "file_extension": ticket.file_extension,
                "file_content": ticket.file_content,
                "tunneled": ticket.tunneled,
                "local_endpoint": ticket.local_endpoint,
                "has_file": ticket.file_content.is_some(),
            }
        })}
    }

    pub(crate) fn handle_desktop_launch(&self, body: Value) -> ApiReply {
        if body.get("tunnel_via_ssh").and_then(Value::as_bool).unwrap_or(false) {
            return api_error(400, "SSH desktop tunneling requires async launch with a connected SSH session.");
        }
        let tab_id = tabs::parse_tab_id_value(body.get("tab"))
            .or_else(|| body.get("tabId").and_then(|v| v.as_u64()))
            .or_else(|| body.get("tab_id").and_then(|v| v.as_u64()));
        let Some(tab_id) = tab_id else {
            return ApiReply{ status:400, payload: json!({"success": false, "error": "tab is required"})};
        };
        let state = self.state.lock().expect("state mutex");
        let tab = match state.tabs.get(&tab_id) {
            Some(t) => t.clone(),
            None => return ApiReply{ status:404, payload: json!({"success": false, "error": format!("Tab {tab_id} not found")})},
        };
        let config_root = state.config_root.clone();
        drop(state);
        let Some(spec) = tab.spec.as_ref() else {
            return ApiReply{ status:400, payload: json!({"success": false, "error": "Tab has no session spec"})};
        };
        if !spec.session.protocol.is_remote_desktop() {
            return ApiReply{ status:400, payload: json!({"success": false, "error": format!("Protocol {} is not a desktop protocol", spec.session.protocol.as_str())})};
        }
        let kind = sshboss_proto::remote_desktop::RemoteDesktopKind::from_scheme(spec.session.protocol)
            .unwrap_or(sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp);
        if kind == sshboss_proto::remote_desktop::RemoteDesktopKind::X2Go {
            return api_error(501, "Use the experimental X2Go viewer in Remote desktop; NX support has been removed.");
        }
        let port = if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port };
        let target = format!("{}:{}", spec.session.host, port);
        let desktop_opts = sshboss_proto::remote_desktop::DesktopOptions::from_raw_fields(&spec.raw_fields);
        let tunneled = spec.session.tunnel.as_ref().map(|t| t.enabled && !t.host.trim().is_empty()).unwrap_or(false);
        let cfg = sshboss_proto::remote_desktop::RemoteDesktopConnectConfig {
            scheme: spec.session.protocol,
            kind,
            host: spec.session.host.clone(),
            port,
            username: if spec.session.username.is_empty() { None } else { Some(spec.session.username.clone()) },
            password: spec.session.password.clone().map(zeroize::Zeroizing::new),
            domain: desktop_opts.domain.clone(),
            desktop_opts,
            tls: sshboss_proto::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(15),
        };
        let proto_ticket = sshboss_proto::remote_desktop::ticket_from_config(&cfg, kind, &target, tunneled, None, None);
        let ticket = sshboss_platform::desktop::DesktopTicket {
            kind: proto_ticket.kind.clone(),
            target: proto_ticket.target.clone(),
            viewer: proto_ticket.viewer.clone(),
            argv: proto_ticket.argv.clone(),
            file_content: proto_ticket.file_content.clone(),
            file_extension: proto_ticket.file_extension.clone(),
            tunneled: proto_ticket.tunneled,
            local_endpoint: proto_ticket.local_endpoint.clone(),
            local_tls_endpoint: proto_ticket.local_tls_endpoint.clone(),
        };
        // A file ticket is the honest answer here: this host cannot show the viewer
        // (or the caller said it cannot), so the client gets the `.rdp`/`.vv` body.
        let force_file_ticket = !self.desktop_spawn_allowed;
        match sshboss_platform::desktop::launch_remote_desktop(&ticket, &config_root, force_file_ticket) {
            Ok(sshboss_platform::desktop::DesktopLaunchResult::Spawned { pid, viewer, argv }) => {
                ApiReply{ status:200, payload: json!({"success": true, "launched": true, "pid": pid, "viewer": viewer.display().to_string(), "argv": argv, "kind": ticket.kind, "target": ticket.target, "local_endpoint": ticket.local_endpoint, "tunneled": ticket.tunneled})}
            },
            Ok(sshboss_platform::desktop::DesktopLaunchResult::FileTicket { path, viewer_hint }) => {
                // Read file content for HTTP clients that cannot read server filesystem.
                let file_content = proto_ticket.file_content.clone().or_else(|| std::fs::read_to_string(&path).ok());
                ApiReply{ status:200, payload: json!({"success": true, "launched": false, "file": path.display().to_string(), "file_content": file_content, "file_extension": proto_ticket.file_extension, "viewer_hint": viewer_hint, "kind": ticket.kind, "target": ticket.target, "local_endpoint": ticket.local_endpoint, "tunneled": ticket.tunneled})}
            },
            Ok(sshboss_platform::desktop::DesktopLaunchResult::BrowserGateway { url_hint }) => {
                ApiReply{ status:200, payload: json!({"success": true, "launched": false, "gateway": url_hint, "kind": ticket.kind, "viewer": ticket.viewer, "argv": ticket.argv, "target": ticket.target, "local_endpoint": ticket.local_endpoint, "tunneled": ticket.tunneled})}
            },
            Err(e) => ApiReply{ status:500, payload: json!({"success": false, "error": e})},
        }
    }

    pub(crate) fn parse_desktop_kind_str(raw: Option<&str>) -> Result<sshboss_proto::remote_desktop::RemoteDesktopKind, &'static str> {
        use sshboss_proto::remote_desktop::RemoteDesktopKind;
        Ok(match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "vnc" | "rfb" => RemoteDesktopKind::Vnc,
            "spice" => RemoteDesktopKind::Spice,
            "x2go" => RemoteDesktopKind::X2Go,
            "nx" | "nx3" => return Err("NX is no longer supported; use the experimental X2Go KDrive viewer."),
            "x11" | "x" | "waypipe" => RemoteDesktopKind::X11,
            _ => RemoteDesktopKind::Rdp,
        })
    }

    pub(crate) fn handle_desktop_install_script(
        &self,
        method: &str,
        query: &BTreeMap<String, String>,
        body: Value,
    ) -> ApiReply {
        use sshboss_proto::remote_desktop::{
            install_script_for_kind, probe_command_for_kind, server_description,
            server_package_name, x2go_xfce_install_script, RemoteDesktopKind, X2GO_DESKTOP_PROBE,
        };
        let raw_kind = query
            .get("kind")
            .map(String::as_str)
            .or_else(|| body.get("kind").and_then(Value::as_str))
            .or_else(|| body.get("target").and_then(Value::as_str));
        let is_xfce_target = raw_kind.is_some_and(|k| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "x2go_xfce" | "x2go-xfce" | "xfce"
            )
        });
        let is_mutation = method == "POST"
            && (body.get("script").is_some()
                || body.get("install_script").is_some()
                || body.get("reset").is_some()
                || body.get("action").is_some());

        if is_xfce_target {
            let (script, default_script, is_custom) = if is_mutation {
                match self.mutate_custom_install_script("x2go_xfce", &body) {
                    Ok(triple) => triple,
                    Err(reply) => return reply,
                }
            } else {
                self.resolve_target_install_script("x2go_xfce")
                    .unwrap_or_else(|| {
                        let d = x2go_xfce_install_script().to_string();
                        (d.clone(), d, false)
                    })
            };
            return ApiReply {
                status: 200,
                payload: json!({
                    "success": true,
                    "kind": "x2go_xfce",
                    "target": "x2go_xfce",
                    "package": "xfce4",
                    "description": "XFCE desktop environment for X2Go",
                    "probe_command": X2GO_DESKTOP_PROBE,
                    "install_script": script,
                    "default_install_script": default_script,
                    "is_custom": is_custom,
                }),
            };
        }

        let kind = match Self::parse_desktop_kind_str(raw_kind) {
            Ok(kind) => kind,
            Err(error) => return api_error(400, error),
        };
        let pkg = server_package_name(kind);
        let descr = server_description(kind);
        let probe = probe_command_for_kind(kind);
        let (script, default_script, is_custom) = if is_mutation {
            match self.mutate_custom_install_script(kind.as_str(), &body) {
                Ok(triple) => triple,
                Err(reply) => return reply,
            }
        } else {
            self.resolve_target_install_script(kind.as_str())
                .unwrap_or_else(|| {
                    let d = install_script_for_kind(kind);
                    (d.clone(), d, false)
                })
        };
        let mut payload = json!({
            "success": true,
            "kind": kind.as_str(),
            "target": kind.as_str(),
            "package": pkg,
            "description": descr,
            "probe_command": probe,
            "install_script": script,
            "default_install_script": default_script,
            "is_custom": is_custom,
        });
        if kind == RemoteDesktopKind::X2Go {
            let (xfce_script, xfce_default, xfce_custom) = self
                .resolve_target_install_script("x2go_xfce")
                .unwrap_or_else(|| {
                    let d = x2go_xfce_install_script().to_string();
                    (d.clone(), d, false)
                });
            payload["xfce_install_script"] = json!(xfce_script);
            payload["default_xfce_install_script"] = json!(xfce_default);
            payload["xfce_is_custom"] = json!(xfce_custom);
        }
        ApiReply { status: 200, payload }
    }

    pub(crate) fn handle_desktop_check(&self, body: Value) -> ApiReply {
        // Sync fallback: does not actually probe via SSH (needs async). Returns
        // the installer so the UI can still prompt with cancel/install.
        use sshboss_proto::remote_desktop::{server_description, server_package_name, probe_command_for_kind, install_script_for_kind};
        let kind_str = body.get("kind").and_then(|v| v.as_str()).or_else(|| body.get("protocol").and_then(|v| v.as_str()));
        let host = body.get("host").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let tab_id = tabs::parse_tab_id_value(body.get("tab")).or_else(|| body.get("tabId").and_then(|v| v.as_u64())).or_else(|| body.get("via_tab").and_then(|v| v.as_u64()));
        let mut kind = match Self::parse_desktop_kind_str(kind_str) { Ok(kind) => kind, Err(error) => return api_error(400, error) };
        let mut target_host = host.clone();
        let mut target_port: u16 = body.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        // If a desktop tab is referenced, prefer its spec for host/port/kind
        if let Some(tid) = tab_id {
            let state = self.state.lock().expect("state mutex");
            if let Some(tab) = state.tabs.get(&tid) {
                if let Some(spec) = tab.spec.as_ref() {
                    if spec.session.protocol.is_remote_desktop() {
                        kind = sshboss_proto::remote_desktop::RemoteDesktopKind::from_scheme(spec.session.protocol).unwrap_or(kind);
                        if target_host.is_empty() { target_host = spec.session.host.clone(); }
                        if target_port == 0 { target_port = if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port }; }
                    } else if target_host.is_empty() {
                        target_host = spec.session.host.clone();
                        if target_port == 0 { target_port = if spec.session.port == 0 { 22 } else { spec.session.port }; }
                    }
                }
            }
        }
        if target_host.is_empty() {
            // Try any connected SSH tab as hint
            let state = self.state.lock().expect("state mutex");
            for t in state.tabs.values() {
                if t.connected && t.spec.as_ref().map(|s| matches!(s.session.protocol, sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)).unwrap_or(false) {
                    target_host = t.spec.as_ref().map(|s| s.session.host.clone()).unwrap_or_default();
                    break;
                }
            }
        }
        if target_port == 0 {
            target_port = match kind {
                sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp => 3389,
                sshboss_proto::remote_desktop::RemoteDesktopKind::Vnc => 5900,
                sshboss_proto::remote_desktop::RemoteDesktopKind::Spice => 5900,
                _ => 22,
            };
        }
        let pkg = server_package_name(kind);
        let descr = server_description(kind);
        let (script, default_script, is_custom) = self
            .resolve_target_install_script(kind.as_str())
            .unwrap_or_else(|| {
                let d = install_script_for_kind(kind);
                (d.clone(), d, false)
            });
        let probe = probe_command_for_kind(kind);
        // Sync cannot safely run SSH exec; report not_available with script and
        // instruct client to call async /api/desktop/check for a live probe.
        ApiReply{ status:200, payload: json!({
            "success": true,
            "available": false,
            "checked": false,
            "kind": kind.as_str(),
            "host": target_host,
            "port": target_port,
            "package": pkg,
            "description": descr,
            "probe_command": probe,
            "install_script": script,
            "default_install_script": default_script,
            "is_custom": is_custom,
            "reason": format!("{descr} ({pkg}) not verified synchronously — call POST /api/desktop/check via dispatch_async with via_tab for live SSH probe, or run: {probe}"),
            "can_install": true,
            "message": format!("Remote desktop ({}) is not available on server '{}': {} ({}) not found. Install it now? The following compatible installer works on Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE and detects the OS automatically.", kind.as_str(), target_host, descr, pkg)
        })}
    }

    pub(crate) fn handle_desktop_install_sync(&self, _body: Value) -> ApiReply {
        // Sync cannot run long SSH install; prompt client to use async.
        ApiReply{ status:202, payload: json!({
            "success": false,
            "error": "Install requires async dispatch. Call POST /api/desktop/install via dispatch_async with {via_tab, kind}.",
            "install_script": "Call GET /api/desktop/install-script?kind=rdp to fetch the compatible installer, or use async install."
        })}
    }

    pub(crate) async fn handle_desktop_check_async(&self, body: Value) -> ApiReply {
        use sshboss_proto::remote_desktop::{server_description, server_package_name, probe_command_for_kind, install_script_for_kind, RemoteDesktopKind};
        let kind_str = body.get("kind").and_then(|v| v.as_str()).or_else(|| body.get("protocol").and_then(|v| v.as_str()));
        let host = body.get("host").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let via_tab_raw = body.get("via_tab").cloned().or_else(|| body.get("tab").cloned());
        let tab_id = tabs::parse_tab_id_value(via_tab_raw.as_ref()).or_else(|| body.get("tabId").and_then(|v| v.as_u64()));
        let mut kind = match Self::parse_desktop_kind_str(kind_str) { Ok(kind) => kind, Err(error) => return api_error(400, error) };
        let mut target_host = host.clone();
        let mut target_port: u16 = body.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        // Prefer desktop tab spec if provided
        let mut via_session: Option<std::sync::Arc<dyn sshboss_proto::RemoteSession>> = None;
        let mut via_tab_id: Option<u64> = None;
        let mut configured_jump = false;
        if let Some(tid) = tab_id {
            let state = self.state.lock().expect("state mutex");
            if let Some(tab) = state.tabs.get(&tid) {
                if let Some(spec) = tab.spec.as_ref() {
                    if spec.session.protocol.is_remote_desktop() {
                        configured_jump = spec.session.tunnel.as_ref().is_some_and(|tun| tun.enabled && !tun.host.trim().is_empty());
                        kind = RemoteDesktopKind::from_scheme(spec.session.protocol).unwrap_or(kind);
                        if target_host.is_empty() { target_host = spec.session.host.clone(); }
                        if target_port == 0 { target_port = if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port }; }
                    }
                }
                // If this tab itself is an SSH session, use it as via
                if tab.connected && tab.remote.as_ref().and_then(|s| s.ssh_connection()).is_some() {
                    if let Some(spec) = tab.spec.as_ref() {
                        if kind == RemoteDesktopKind::X2Go && !target_host.is_empty() && !target_host.eq_ignore_ascii_case(&spec.session.host) {
                            return api_error(400, "The selected SSH session is connected to a different host.");
                        }
                        if target_host.is_empty() { target_host = spec.session.host.clone(); }
                        let ssh_port = if spec.session.port == 0 { 22 } else { spec.session.port };
                        if kind == RemoteDesktopKind::X2Go && target_port != 0 && target_port != ssh_port {
                            return api_error(400, "The selected SSH session uses a different port.");
                        }
                    }
                    via_session = tab.remote.clone();
                    via_tab_id = Some(tid);
                }
            }
        }
        // Fallback: find any connected SSH tab with matching host
        if via_session.is_none() && tab_id.is_none() && !target_host.is_empty() {
            let state = self.state.lock().expect("state mutex");
            for (id, tab) in state.tabs.iter() {
                let is_ssh = tab.spec.as_ref().map(|s| matches!(s.session.protocol, sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)).unwrap_or(false);
                if is_ssh && tab.remote.is_some() && tab.connected {
                    let h = tab.spec.as_ref().map(|s| s.session.host.clone()).unwrap_or_default();
                    if h.eq_ignore_ascii_case(&target_host) {
                        via_session = tab.remote.clone();
                        via_tab_id = Some(*id);
                        break;
                    }
                }
            }
        }
        if target_host.is_empty() { target_host = "server".to_string(); }
        if target_port == 0 { target_port = match kind { RemoteDesktopKind::Rdp => 3389, RemoteDesktopKind::Vnc => 5900, RemoteDesktopKind::Spice => 5900, _ => 22 }; }
        let pkg = server_package_name(kind);
        let descr = server_description(kind);
        let (script, default_script, is_custom) = self
            .resolve_target_install_script(kind.as_str())
            .unwrap_or_else(|| {
                let d = install_script_for_kind(kind);
                (d.clone(), d, false)
            });
        let xfce_resolved = if kind == RemoteDesktopKind::X2Go {
            Some(self.resolve_target_install_script("x2go_xfce").unwrap_or_else(|| {
                let d = sshboss_proto::remote_desktop::x2go_xfce_install_script().to_string();
                (d.clone(), d, false)
            }))
        } else {
            None
        };
        let probe = probe_command_for_kind(kind);

        // If we have an SSH session, probe via exec
        if let Some(sess) = via_session {
            let desktop = if kind == RemoteDesktopKind::X2Go {
                Some(sshboss_proto::remote_desktop::detect_x2go_desktop(sess.as_ref()).await)
            } else { None };
            match sshboss_proto::remote_desktop::check_via_ssh(sess.as_ref(), kind).await {
                Ok(true) => {
                    return ApiReply{ status:200, payload: json!({
                        "success": true,
                        "available": true,
                        "checked": true,
                        "via_ssh": true,
                        "via_tab": via_tab_id,
                        "desktop_checked": desktop.as_ref().is_some_and(Result::is_ok),
                        "desktop": desktop.as_ref().and_then(|result| result.as_ref().ok()).and_then(|name| *name),
                        "xfce_install_script": xfce_resolved.as_ref().map(|(s, _, _)| s.clone()),
                        "default_xfce_install_script": xfce_resolved.as_ref().map(|(_, d, _)| d.clone()),
                        "xfce_is_custom": xfce_resolved.as_ref().map(|(_, _, c)| *c),
                        "kind": kind.as_str(),
                        "host": target_host,
                        "port": target_port,
                        "package": pkg,
                        "description": descr,
                        "probe_command": probe,
                        "install_script": script,
                        "default_install_script": default_script,
                        "is_custom": is_custom,
                        "reason": format!("{descr} ({pkg}) is installed on {target_host}"),
                        "can_install": true,
                        "message": format!("Remote desktop ({}) is available on server '{}'.", kind.as_str(), target_host)
                    })};
                },
                Ok(false) => {
                    return ApiReply{ status:200, payload: json!({
                        "success": true,
                        "available": false,
                        "checked": true,
                        "via_ssh": true,
                        "via_tab": via_tab_id,
                        "desktop_checked": desktop.as_ref().is_some_and(Result::is_ok),
                        "desktop": desktop.as_ref().and_then(|result| result.as_ref().ok()).and_then(|name| *name),
                        "xfce_install_script": xfce_resolved.as_ref().map(|(s, _, _)| s.clone()),
                        "default_xfce_install_script": xfce_resolved.as_ref().map(|(_, d, _)| d.clone()),
                        "xfce_is_custom": xfce_resolved.as_ref().map(|(_, _, c)| *c),
                        "kind": kind.as_str(),
                        "host": target_host,
                        "port": target_port,
                        "package": pkg,
                        "description": descr,
                        "probe_command": probe,
                        "install_script": script,
                        "default_install_script": default_script,
                        "is_custom": is_custom,
                        "reason": format!("{descr} ({pkg}) not found on {target_host} — command `{probe}` failed"),
                        "can_install": true,
                        "message": format!("Remote desktop ({}) is not available on server '{}': {} ({}) not found. Install it now?", kind.as_str(), target_host, descr, pkg),
                        "prompt": {
                            "title": format!("Remote desktop not available on {}", target_host),
                            "body": format!("{} ({}) is not installed on server '{}'. The installer below works on Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE (auto-detects via /etc/os-release and uses apt/dnf/yum/pacman/zypper). Install now or cancel?", descr, pkg, target_host),
                            "install_script": script,
                            "actions": ["cancel", "install"]
                        }
                    })};
                },
                Err(e) => {
                    return ApiReply{ status:200, payload: json!({
                        "success": true,
                        "available": false,
                        "checked": true,
                        "via_ssh": true,
                        "via_tab": via_tab_id,
                        "desktop_checked": desktop.as_ref().is_some_and(Result::is_ok),
                        "desktop": desktop.as_ref().and_then(|result| result.as_ref().ok()).and_then(|name| *name),
                        "xfce_install_script": xfce_resolved.as_ref().map(|(s, _, _)| s.clone()),
                        "default_xfce_install_script": xfce_resolved.as_ref().map(|(_, d, _)| d.clone()),
                        "xfce_is_custom": xfce_resolved.as_ref().map(|(_, _, c)| *c),
                        "kind": kind.as_str(),
                        "host": target_host,
                        "port": target_port,
                        "package": pkg,
                        "description": descr,
                        "probe_command": probe,
                        "install_script": script,
                        "default_install_script": default_script,
                        "is_custom": is_custom,
                        "reason": format!("Probe failed: {e}"),
                        "can_install": false,
                        "message": format!("Could not verify {} on {}: {e}. Installer available.", descr, target_host)
                    })};
                }
            }
        }

        // An open SSH port does not establish that X2Go is installed.
        if kind == RemoteDesktopKind::X2Go {
            return api_error(400, "Connect an SSH session to this server to check X2Go before installing.");
        }
        // A direct probe would leak the target when an SSH route was requested.
        if configured_jump || body.get("tunnel_via_ssh").and_then(Value::as_bool).unwrap_or(false) {
            return api_error(400, "Cannot probe the desktop directly when an SSH tunnel is requested. Connect an SSH session first.");
        }
        // No SSH session: try TCP probe if direct desktop port
        let tcp_ok = sshboss_proto::remote_desktop::check_tcp_availability(&target_host, target_port).await;
        if tcp_ok {
            return ApiReply{ status:200, payload: json!({
                "success": true,
                "available": true,
                "checked": true,
                "via_ssh": false,
                "kind": kind.as_str(),
                "host": target_host,
                "port": target_port,
                "package": pkg,
                "description": descr,
                "probe_command": probe,
                "install_script": script,
                "default_install_script": default_script,
                "is_custom": is_custom,
                "reason": format!("TCP connect to {target_host}:{target_port} succeeded"),
                "can_install": false
            })};
        }
        ApiReply{ status:200, payload: json!({
            "success": true,
            "available": false,
            "checked": true,
            "via_ssh": false,
            "kind": kind.as_str(),
            "host": target_host,
            "port": target_port,
            "package": pkg,
            "description": descr,
            "probe_command": probe,
            "install_script": script,
            "default_install_script": default_script,
            "is_custom": is_custom,
            "reason": format!("{descr} ({pkg}) not reachable on {target_host}:{target_port} and no SSH session to probe"),
            "can_install": false,
            "message": format!("Remote desktop ({}) does not appear to be listening on {}:{} ({}, {}). If you have SSH access, connect via SSH first and run the installer, or run this script manually on the server.", kind.as_str(), target_host, target_port, descr, pkg),
            "prompt": {
                "title": format!("Remote desktop not available on {}", target_host),
                "body": format!("{} is not listening on {}:{}. Installer for {}:\n{}", descr, target_host, target_port, pkg, script),
                "install_script": script,
                "actions": ["cancel", "install"]
            }
        })}
    }

    pub(crate) async fn handle_desktop_install_async(&self, body: Value) -> ApiReply {
        use sshboss_proto::remote_desktop::{server_package_name, install_script_for_kind, RemoteDesktopKind};
        let kind_str = body.get("kind").and_then(|v| v.as_str()).or_else(|| body.get("protocol").and_then(|v| v.as_str()));
        let kind = match Self::parse_desktop_kind_str(kind_str) { Ok(kind) => kind, Err(error) => return api_error(400, error) };
        if kind == RemoteDesktopKind::X2Go {
            return api_error(400, "Run the X2Go installer in an interactive terminal so sudo can request authorization.");
        }
        let explicit_script = if let Some(val) = body.get("script").or_else(|| body.get("install_script")) {
            let Some(raw) = val.as_str() else {
                return api_error(400, "Installer 'script' must be a string.");
            };
            match sshboss_engine::normalize_install_script_text(raw) {
                Ok(s) => Some(s),
                Err(err) => return api_error(400, err),
            }
        } else {
            None
        };
        let via_tab = body.get("via_tab").and_then(|v| v.as_u64()).or_else(|| body.get("viaTab").and_then(|v| v.as_u64())).or_else(|| tabs::parse_tab_id_value(body.get("tab"))).or_else(|| body.get("tabId").and_then(|v| v.as_u64()));
        let mut target_host = body.get("host").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let Some(vid) = via_tab else {
            return api_error(400, "Select the SSH session for the server before installing.");
        };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&vid).cloned() {
            Some(tab) if tab.connected => tab,
            _ => return api_error(400, "The selected SSH session is not connected."),
        };
        let Some(spec) = tab.spec.as_ref() else { return api_error(400, "Missing session settings"); };
        if !target_host.is_empty() && !target_host.eq_ignore_ascii_case(&spec.session.host) {
            return api_error(400, "The selected SSH session is connected to a different host.");
        }
        target_host = spec.session.host.clone();
        let Some(sess) = tab.remote.as_ref().filter(|s| {
            s.ssh_connection().is_some()
                || matches!(
                    s.scheme(),
                    sshboss_types::ProtocolScheme::Sftp
                        | sshboss_types::ProtocolScheme::Scp
                        | sshboss_types::ProtocolScheme::Ssh
                )
        }) else {
            return api_error(400, "The selected session has no SSH connection.");
        };
        let via_tab_id = Some(vid);
        let pkg = server_package_name(kind);
        let script = explicit_script.unwrap_or_else(|| {
            self.resolve_target_install_script(kind.as_str())
                .map(|(eff, _, _)| eff)
                .unwrap_or_else(|| install_script_for_kind(kind))
        });
        // For X11/SPICE etc the script is short; for RDP/VNC/X2Go it may take minutes
        match sess.exec_command(&script).await {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                let exit = out.exit_code.unwrap_or(1);
                let success = exit == 0;
                // Re-probe after install if succeeded
                let mut now_available = false;
                if success {
                    if let Ok(avail) = sshboss_proto::remote_desktop::check_via_ssh(sess.as_ref(), kind).await {
                        now_available = avail;
                    }
                }
                ApiReply{ status: if success {200} else {500}, payload: json!({
                    "success": success && (kind != RemoteDesktopKind::X2Go || now_available),
                    "error": if success && (kind != RemoteDesktopKind::X2Go || now_available) { String::new() } else if !stderr.trim().is_empty() { stderr.clone() } else { format!("Installer failed or {pkg} could not be verified (exit {exit}).") },
                    "via_tab": via_tab_id,
                    "host": target_host,
                    "kind": kind.as_str(),
                    "package": pkg,
                    "exit_code": exit,
                    "stdout": stdout,
                    "stderr": stderr,
                    "now_available": now_available,
                    "install_script": script,
                    "message": if success { format!("{pkg} installed on {target_host} — now_available={now_available}") } else { format!("Installer for {pkg} failed (exit {exit})") }
                })}
            },
            Err(e) => ApiReply{ status:500, payload: json!({"success": false, "error": format!("SSH install exec failed: {e}"), "kind": kind.as_str(), "package": pkg})},
        }
    }

    pub(crate) async fn handle_desktop_launch_async(&self, body: Value) -> ApiReply {
        use sshboss_proto::remote_desktop::{server_description, server_package_name, probe_command_for_kind, install_script_for_kind, RemoteDesktopKind, ticket_from_config, DesktopOptions, RemoteDesktopConnectConfig};
        // First, perform availability check via SSH if possible. If not available,
        // return the same prompt as /api/desktop/check so the UI can show cancel/install.
        let kind_str = body.get("kind").and_then(|v| v.as_str()).or_else(|| body.get("protocol").and_then(|v| v.as_str()));
        let mut target_host = body.get("host").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let tab_id = tabs::parse_tab_id_value(body.get("tab")).or_else(|| tabs::parse_tab_id_value(body.get("via_tab"))).or_else(|| body.get("tabId").and_then(|v| v.as_u64()));
        let mut kind = match Self::parse_desktop_kind_str(kind_str) { Ok(kind) => kind, Err(error) => return api_error(400, error) };
        let mut target_port: u16 = match body.get("port") {
            None | Some(Value::Null) => 0,
            Some(value) => match value.as_u64().and_then(|n| u16::try_from(n).ok()) {
                Some(port) => port,
                None => return api_error(400, "Invalid desktop port."),
            },
        };
        if target_host.chars().any(char::is_control) { return api_error(400, "Invalid desktop host."); }
        let mut desktop_tab_spec: Option<tabs::TabRuntime> = None;
        let mut via_session: Option<std::sync::Arc<dyn sshboss_proto::RemoteSession>> = None;
        let mut via_tab_id: Option<u64> = None;
        // Extract desktop tab spec if provided
        if let Some(tid) = tab_id {
            let state = self.state.lock().expect("state mutex");
            if let Some(tab) = state.tabs.get(&tid).cloned() {
                if let Some(spec) = tab.spec.as_ref() {
                    if spec.session.protocol.is_remote_desktop() {
                        kind = RemoteDesktopKind::from_scheme(spec.session.protocol).unwrap_or(kind);
                        if target_host.is_empty() { target_host = spec.session.host.clone(); }
                        if target_port == 0 { target_port = if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port }; }
                        desktop_tab_spec = Some(tab.clone());
                    } else if target_host.is_empty() {
                        target_host = spec.session.host.clone();
                    }
                }
                // If this tab is SSH, remember as via
                if tab.connected && tab.remote.as_ref().and_then(|s| s.ssh_connection()).is_some() {
                    if let Some(spec) = tab.spec.as_ref() {
                        if kind == RemoteDesktopKind::X2Go && !target_host.is_empty() && !target_host.eq_ignore_ascii_case(&spec.session.host) {
                            return api_error(400, "The selected SSH session is connected to a different host.");
                        }
                        if target_host.is_empty() { target_host = spec.session.host.clone(); }
                        let ssh_port = if spec.session.port == 0 { 22 } else { spec.session.port };
                        if kind == RemoteDesktopKind::X2Go && target_port != 0 && target_port != ssh_port {
                            return api_error(400, "The selected SSH session uses a different port.");
                        }
                    }
                    via_session = tab.remote.clone();
                    via_tab_id = Some(tid);
                }
            }
        }
        // Do not probe, start an agent, launch an external NX client, or return
        // a misleading gateway while the built-in KDrive viewer is incomplete.
        if kind == RemoteDesktopKind::X2Go {
            return api_error(501, "Use the experimental X2Go viewer in Remote desktop; NX support has been removed.");
        }
        // Fallback: any SSH tab with matching host
        if via_session.is_none() && tab_id.is_none() && !target_host.is_empty() {
            let state = self.state.lock().expect("state mutex");
            for (id, tab) in state.tabs.iter() {
                let is_ssh = tab.spec.as_ref().map(|s| matches!(s.session.protocol, sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)).unwrap_or(false);
                if is_ssh && tab.remote.is_some() && tab.connected {
                    let h = tab.spec.as_ref().map(|s| s.session.host.clone()).unwrap_or_default();
                    if h.eq_ignore_ascii_case(&target_host) { via_session = tab.remote.clone(); via_tab_id = Some(*id); break; }
                }
            }
        }
        if target_host.is_empty() {
            if let Some(tab) = desktop_tab_spec.as_ref() { if let Some(spec) = tab.spec.as_ref() { target_host = spec.session.host.clone(); } }
        }
        if target_port == 0 { target_port = match kind { RemoteDesktopKind::Rdp => 3389, RemoteDesktopKind::Vnc => 5900, RemoteDesktopKind::Spice => 5900, _ => 22 }; }
        let want_ssh_tunnel = body.get("tunnel_via_ssh").and_then(Value::as_bool).unwrap_or(false);
        let configured_jump = desktop_tab_spec.as_ref().and_then(|tab| tab.spec.as_ref())
            .and_then(|spec| spec.session.tunnel.as_ref())
            .is_some_and(|tun| tun.enabled && !tun.host.trim().is_empty());
        if (want_ssh_tunnel || configured_jump) && kind == RemoteDesktopKind::X11 {
            return api_error(400, "SSH jump forwarding is not supported for external X11 or Waypipe viewers.");
        }
        if want_ssh_tunnel && via_session.is_none() && !configured_jump {
            return api_error(400, "SSH desktop tunnel requested but no connected SSH session or configured jump is available.");
        }
        let pkg = server_package_name(kind);
        let descr = server_description(kind);
        let (script, default_script, is_custom) = self
            .resolve_target_install_script(kind.as_str())
            .unwrap_or_else(|| {
                let d = install_script_for_kind(kind);
                (d.clone(), d, false)
            });
        let probe = probe_command_for_kind(kind);
        if kind == RemoteDesktopKind::X2Go && via_session.is_none() {
            return api_error(400, "Connect an SSH session to this server to check X2Go before opening it.");
        }
        // If we have SSH, probe via exec; if not available, return prompt instead of launching
        let mut detected_desktop = None;
        if let Some(sess) = via_session.as_ref() {
            match sshboss_proto::remote_desktop::check_via_ssh(sess.as_ref(), kind).await {
                Ok(false) => {
                    return ApiReply{ status: 409, payload: json!({
                        "success": false,
                        "available": false,
                        "checked": true,
                        "via_ssh": true,
                        "via_tab": via_tab_id,
                        "kind": kind.as_str(),
                        "host": target_host,
                        "port": target_port,
                        "package": pkg,
                        "description": descr,
                        "probe_command": probe,
                        "install_script": script,
                        "default_install_script": default_script,
                        "is_custom": is_custom,
                        "reason": format!("{descr} ({pkg}) not found on {target_host}"),
                        "can_install": true,
                        "message": format!("Remote desktop ({}) is not available on server '{}': {} ({}) not found. Install it now?", kind.as_str(), target_host, descr, pkg),
                        "prompt": {
                            "title": format!("Remote desktop not available on {}", target_host),
                            "body": format!("{} ({}) is not installed on server '{}'. The installer below works on Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE (auto-detects via /etc/os-release). Install now or cancel?", descr, pkg, target_host),
                            "install_script": script,
                            "actions": ["cancel", "install"]
                        },
                        "error": format!("Remote desktop not available: {descr} not found on {target_host}")
                    })};
                },
                Ok(true) => {
                    if kind == RemoteDesktopKind::X2Go {
                        detected_desktop = sshboss_proto::remote_desktop::detect_x2go_desktop(sess.as_ref()).await.ok().flatten();
                    }
                },
                Err(e) => return api_error(400, format!("Could not verify the remote desktop server: {e}")),
            }
        } else if !target_host.is_empty() && matches!(kind, RemoteDesktopKind::Rdp | RemoteDesktopKind::Vnc | RemoteDesktopKind::Spice) {
            let has_jump_tunnel = configured_jump || want_ssh_tunnel;
            // When no SSH jump tunnel is configured, probe direct TCP reachability;
            // when a jump tunnel is configured, the desktop port is reached via SSH forwarding below.
            let tcp_ok = if has_jump_tunnel {
                true
            } else {
                sshboss_proto::remote_desktop::check_tcp_availability(&target_host, target_port).await
            };
            if !tcp_ok {
                return ApiReply{ status: 409, payload: json!({
                    "success": false,
                    "available": false,
                    "checked": true,
                    "via_ssh": false,
                    "kind": kind.as_str(),
                    "host": target_host,
                    "port": target_port,
                    "package": pkg,
                    "description": descr,
                    "probe_command": probe,
                    "install_script": script,
                    "default_install_script": default_script,
                    "is_custom": is_custom,
                    "reason": format!("TCP connect to {target_host}:{target_port} failed"),
                    "can_install": false,
                    "message": format!("Remote desktop ({}) does not appear to be listening on {}:{} ({}, {}). Connect via SSH first to install, or run installer manually.", kind.as_str(), target_host, target_port, descr, pkg),
                    "prompt": {
                        "title": format!("Remote desktop not available on {}", target_host),
                        "body": format!("{} is not listening on {}:{}. Installer for {}:\n{}", descr, target_host, target_port, pkg, script),
                        "install_script": script,
                        "actions": ["cancel"]
                    },
                    "error": format!("Remote desktop not listening on {target_host}:{target_port}")
                })};
            }
        }
        // Proceed with actual launch (reuse sync logic but with async context)
        // Reuse the desktop tab if provided, otherwise require host/port
        let (spec_host, spec_port, spec_protocol) = if let Some(tab) = desktop_tab_spec.as_ref() {
            if let Some(spec) = tab.spec.as_ref() {
                (spec.session.host.clone(), if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port }, spec.session.protocol)
            } else { (target_host.clone(), target_port, match kind { RemoteDesktopKind::Rdp => sshboss_types::ProtocolScheme::Rdp, RemoteDesktopKind::Vnc => sshboss_types::ProtocolScheme::Vnc, RemoteDesktopKind::Spice => sshboss_types::ProtocolScheme::Spice, RemoteDesktopKind::X2Go => sshboss_types::ProtocolScheme::X2Go, RemoteDesktopKind::X11 => sshboss_types::ProtocolScheme::X11 }) }
        } else {
            (target_host.clone(), target_port, match kind { RemoteDesktopKind::Rdp => sshboss_types::ProtocolScheme::Rdp, RemoteDesktopKind::Vnc => sshboss_types::ProtocolScheme::Vnc, RemoteDesktopKind::Spice => sshboss_types::ProtocolScheme::Spice, RemoteDesktopKind::X2Go => sshboss_types::ProtocolScheme::X2Go, RemoteDesktopKind::X11 => sshboss_types::ProtocolScheme::X11 })
        };
        // Try to find the desktop tab to get full spec (including raw_fields, tunnel)
        let tab_for_launch = if let Some(tid) = tab_id { self.state.lock().expect("m").tabs.get(&tid).cloned() } else { None };
        let (cfg, _target, mut tunneled) = if let Some(tab) = tab_for_launch.as_ref() {
            if let Some(spec) = tab.spec.as_ref() {
                let is_desktop_spec = spec.session.protocol.is_remote_desktop();
                let k = RemoteDesktopKind::from_scheme(spec.session.protocol).unwrap_or(kind);
                let host_eff = if is_desktop_spec { spec.session.host.clone() } else if !spec_host.is_empty() { spec_host.clone() } else { spec.session.host.clone() };
                let p = if is_desktop_spec {
                    if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port }
                } else {
                    spec_port
                };
                let t = format!("{}:{}", host_eff, p);
                let mut opts = DesktopOptions::from_raw_fields(&spec.raw_fields);
                if kind == RemoteDesktopKind::X2Go { opts.use_detected_x2go_desktop(detected_desktop); }
                let tun = spec.session.tunnel.as_ref().map(|t| t.enabled && !t.host.trim().is_empty()).unwrap_or(false) || want_ssh_tunnel;
                let c = RemoteDesktopConnectConfig{ scheme: if is_desktop_spec { spec.session.protocol } else { spec_protocol }, kind: k, host: host_eff, port: p, username: if spec.session.username.is_empty() { None } else { Some(spec.session.username.clone()) }, password: spec.session.password.clone().map(zeroize::Zeroizing::new), domain: opts.domain.clone(), desktop_opts: opts, tls: sshboss_proto::tls::TlsSettings::default(), proxy: None, timeout: std::time::Duration::from_secs(15) };
                (c, t, tun)
            } else { return ApiReply{ status:400, payload: json!({"success": false, "error": "Tab has no session spec"})}; }
        } else {
            if target_host.is_empty() { return ApiReply{ status:400, payload: json!({"success": false, "error": "Desktop target host is required. Provide tab with desktop session or host/kind."})}; }
            let mut opts = DesktopOptions::default();
            if kind == RemoteDesktopKind::X2Go { opts.use_detected_x2go_desktop(detected_desktop); }
            let c = RemoteDesktopConnectConfig{ scheme: spec_protocol, kind, host: spec_host.clone(), port: spec_port, username: None, password: None, domain: None, desktop_opts: opts, tls: sshboss_proto::tls::TlsSettings::default(), proxy: None, timeout: std::time::Duration::from_secs(15) };
            let t = format!("{}:{}", spec_host, spec_port);
            (c, t, want_ssh_tunnel)
        };
        let target = cfg.target();
        let mut tunnel_port_opt = None;
        // A SPICE session with a separate TLS port gets a second forward; the
        // refusal this replaced existed because only one port was forwarded.
        let mut tunnel_tls_port_opt: Option<u16> = None;
        let mut tunnel_id_opt: Option<u64> = None;
        if (tunneled || want_ssh_tunnel) && matches!(kind, RemoteDesktopKind::Rdp | RemoteDesktopKind::Vnc | RemoteDesktopKind::Spice) {
            let ssh_opt = if let Some(ssh) = via_session.as_ref().and_then(|s| s.ssh_connection()).cloned() {
                Some(ssh)
            } else if let Some(mut spec) = tab_for_launch
                .as_ref()
                .and_then(|t| t.spec.clone())
                .filter(|s| {
                    s.session
                        .tunnel
                        .as_ref()
                        .is_some_and(|tun| tun.enabled && !tun.host.trim().is_empty())
                })
            {
                let cfg_dir = self.config_root();
                let _temp_keys = match materialize_vault_key_paths(
                    &mut spec,
                    &cfg_dir,
                    self.secret_vault.as_ref(),
                ) {
                    Ok(files) => files,
                    Err(error) => return api_error(400, error),
                };
                match sshboss_engine::url_and_raw::connect_desktop_jump_tunnel(
                    &spec,
                    &cfg_dir,
                    false,
                    "en",
                    self.secret_vault.clone(),
                )
                .await
                {
                    Ok(ssh) => Some(ssh),
                    Err(sshboss_engine::url_and_raw::GuiConnectError::HostKeyChallenge(ch)) => {
                        return ApiReply {
                            status: 409,
                            payload: json!({
                                "success": false,
                                "error": ch.error,
                                "hostkey_challenge": true,
                                "fingerprint": ch.display_fingerprint,
                                "role": ch.role,
                                "changed": ch.changed,
                            }),
                        };
                    }
                    Err(sshboss_engine::url_and_raw::GuiConnectError::Failed(msg)) => {
                        return api_error(400, msg);
                    }
                }
            } else {
                None
            };
            if let Some(ssh) = ssh_opt {
                match sshboss_proto::tunnel::start_local_forward_relay(
                    std::sync::Arc::clone(&ssh),
                    cfg.host.clone(),
                    cfg.port,
                    std::time::Duration::from_secs(900),
                )
                .await
                {
                    Ok(relay) => {
                        let bound = relay.local_port();
                        let mut relays = vec![relay];
                        // The TLS port is forwarded like the main port, never
                        // terminated here: the viewer still speaks TLS to the
                        // server through this second relay. Relaying only the
                        // main port would send the viewer around the tunnel for
                        // its TLS bytes, which is what the old refusal existed
                        // to prevent; refusing the whole session is no longer
                        // the safer answer now that both ports can be forwarded
                        // and closed together.
                        if kind == RemoteDesktopKind::Spice {
                            if let Some(tls_port) = cfg.desktop_opts.spice_tls_port {
                                match sshboss_proto::tunnel::start_local_forward_relay(
                                    std::sync::Arc::clone(&ssh),
                                    cfg.host.clone(),
                                    tls_port,
                                    std::time::Duration::from_secs(900),
                                )
                                .await
                                {
                                    Ok(tls_relay) => {
                                        tunnel_tls_port_opt = Some(tls_relay.local_port());
                                        relays.push(tls_relay);
                                    }
                                    Err(e) => {
                                        for relay in relays {
                                            relay.shutdown().await;
                                        }
                                        return api_error(500, format!("Could not open the local SSH forwarder for the SPICE TLS port: {e}"));
                                    }
                                }
                            }
                        }
                        let mut state = self.state.lock().expect("m");
                        state.next_desktop_tunnel_id = state.next_desktop_tunnel_id.saturating_add(1);
                        let tid = state.next_desktop_tunnel_id;
                        state.desktop_tunnels.insert(tid, DesktopTunnelState { owner: via_tab_id.or(tab_id), relays });
                        tunnel_port_opt = Some(bound);
                        tunnel_id_opt = Some(tid);
                        tunneled = true;
                    }
                    Err(e) => return api_error(500, format!("Could not open local SSH forwarder: {e}")),
                }
            } else {
                return api_error(400, "SSH desktop tunnel requested but no connected SSH session or configured jump is available.");
            }
        }
        let proto_ticket = ticket_from_config(
            &cfg,
            kind,
            &target,
            tunneled,
            tunnel_port_opt.map(|p| format!("127.0.0.1:{p}")),
            tunnel_tls_port_opt.map(|p| format!("127.0.0.1:{p}")).as_deref(),
        );
        let ticket = sshboss_platform::desktop::DesktopTicket{ kind: proto_ticket.kind.clone(), target: proto_ticket.target.clone(), viewer: proto_ticket.viewer.clone(), argv: proto_ticket.argv.clone(), file_content: proto_ticket.file_content.clone(), file_extension: proto_ticket.file_extension.clone(), tunneled: proto_ticket.tunneled, local_endpoint: proto_ticket.local_endpoint.clone(), local_tls_endpoint: proto_ticket.local_tls_endpoint.clone() };
        let config_root = self.state.lock().expect("m").config_root.clone();
        let force_file_ticket = !self.desktop_spawn_allowed;
        match sshboss_platform::desktop::launch_remote_desktop(&ticket, &config_root, force_file_ticket) {
            Ok(sshboss_platform::desktop::DesktopLaunchResult::Spawned{ pid, viewer, argv }) => ApiReply{ status:200, payload: json!({"success": true, "launched": true, "available": true, "pid": pid, "viewer": viewer.display().to_string(), "argv": argv, "kind": kind.as_str(), "host": target_host, "target": ticket.target, "local_endpoint": ticket.local_endpoint, "local_tls_endpoint": ticket.local_tls_endpoint, "tunneled": ticket.tunneled, "tunnel_id": tunnel_id_opt})},
            Ok(sshboss_platform::desktop::DesktopLaunchResult::FileTicket{ path, viewer_hint }) => {
                let file_content = proto_ticket.file_content.clone().or_else(|| std::fs::read_to_string(&path).ok());
                ApiReply{ status:200, payload: json!({"success": true, "launched": false, "available": true, "file": path.display().to_string(), "file_content": file_content, "file_extension": proto_ticket.file_extension, "viewer_hint": viewer_hint, "kind": ticket.kind, "target": ticket.target, "local_endpoint": ticket.local_endpoint, "local_tls_endpoint": ticket.local_tls_endpoint, "tunneled": ticket.tunneled, "tunnel_id": tunnel_id_opt})}
            },
            Ok(sshboss_platform::desktop::DesktopLaunchResult::BrowserGateway{ url_hint }) => ApiReply{ status:200, payload: json!({"success": true, "launched": false, "available": true, "gateway": url_hint, "kind": ticket.kind, "viewer": ticket.viewer, "argv": ticket.argv, "target": ticket.target, "local_endpoint": ticket.local_endpoint, "local_tls_endpoint": ticket.local_tls_endpoint, "tunneled": ticket.tunneled, "tunnel_id": tunnel_id_opt})},
            Err(e) => {
                if let Some(tid) = tunnel_id_opt {
                    let removed = self.state.lock().expect("m").desktop_tunnels.remove(&tid);
                    if let Some(tunnel) = removed {
                        for relay in tunnel.relays { relay.shutdown().await; }
                    }
                }
                ApiReply{ status:500, payload: json!({"success": false, "error": e})}
            },
        }
    }

    pub(crate) async fn handle_desktop_tunnel_close_async(&self, body: Value) -> ApiReply {
        let mut relays = Vec::new();
        if let Some(id) = body.get("tunnel_id").and_then(Value::as_u64) {
            if let Some(tunnel) = self.state.lock().expect("m").desktop_tunnels.remove(&id) {
                relays.extend(tunnel.relays);
            }
        } else if let Some(tab_id) = tabs::parse_tab_id_value(body.get("tab")) {
            let mut state = self.state.lock().expect("m");
            let matching_ids: Vec<u64> = state
                .desktop_tunnels
                .iter()
                .filter_map(|(id, tunnel)| (tunnel.owner == Some(tab_id)).then_some(*id))
                .collect();
            for id in matching_ids {
                if let Some(tunnel) = state.desktop_tunnels.remove(&id) {
                    relays.extend(tunnel.relays);
                }
            }
        } else {
            return api_error(400, "tunnel_id or tab is required");
        }
        let closed = !relays.is_empty();
        for relay in relays {
            relay.shutdown().await;
        }
        ApiReply { status: 200, payload: json!({ "success": true, "closed": closed }) }
    }

    pub(crate) fn handle_desktop_tunnels_list(&self) -> ApiReply {
        let state = self.state.lock().expect("m");
        let tunnels: Vec<Value> = state
            .desktop_tunnels
            .iter()
            .map(|(id, tunnel)| {
                // The main forward is the first relay; a SPICE session's TLS
                // forward is the second. One row per tunnel, both endpoints
                // named, because they open and close together.
                let mut row = json!({
                    "tunnel_id": id,
                    "tab": tunnel.owner,
                    "local_endpoint": tunnel.relays.first()
                        .map(|relay| format!("127.0.0.1:{}", relay.local_port())),
                });
                if let Some(tls_relay) = tunnel.relays.get(1) {
                    row["local_tls_endpoint"] = json!(format!("127.0.0.1:{}", tls_relay.local_port()));
                }
                row
            })
            .collect();
        ApiReply {
            status: 200,
            payload: json!({ "success": true, "active": tunnels.len(), "tunnels": tunnels }),
        }
    }
}

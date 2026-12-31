//! Host monitoring, X2Go/Mosh bridges, embedded terminals, remote editing, custom CLI commands, and remote desktop routes.

use super::*;

/// Global cap on simultaneously open X2Go viewers (KDrive bridges plus NX
/// sessions), mirroring the RDP viewer's bound. Each viewer holds an SSH
/// graphics channel or an nxproxy process, so an unbounded count would let
/// one client exhaust local resources.
const MAX_X2GO_VIEWERS: usize = 2;

/// The UDP port range and host a tab's Mosh session uses, plus whether the
/// session needs an SSH-exec relay (jump tunnel or TCP proxy present).
fn mosh_target(tab: &tabs::TabRuntime, body: &Value) -> Result<(Option<sshboss_proto::mosh::MoshPortSpec>, String, bool), String> {
    let spec = tab.spec.as_ref();
    if let Some(reason) = spec.and_then(sshboss_engine::url_and_raw::mosh_direct_udp_incompatibility) {
        return Err(reason);
    }
    let needs_relay = spec.is_some_and(sshboss_engine::url_and_raw::mosh_needs_relay);
    let port = body
        .get("mosh_port")
        .and_then(Value::as_str)
        .or_else(|| spec.and_then(|spec| spec.raw_fields.get("mosh_port").map(String::as_str)))
        .unwrap_or("");
    let port = sshboss_proto::mosh::MoshPortSpec::parse_optional(port)?;
    Ok((port, spec.map(|spec| spec.session.host.clone()).unwrap_or_default(), needs_relay))
}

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
        match monitor::load_settings(&config_root, self.secret_vault.as_ref()) {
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
        if let Err(error) = monitor::load_settings(&config_root, self.secret_vault.as_ref()) {
            return api_error(500, format!("Cannot replace unreadable monitor settings: {error}"));
        }
        match monitor::save_settings(&config_root, self.secret_vault.as_ref(), doc) {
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
        let settings = match monitor::load_settings(&self.config_root(), self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
        // Saved monitor history seeds tabs that have not sampled yet in
        // this process, so charts survive restarts. A damaged store is
        // logged and replaced by fresh history rather than blocking polls.
        let mut persisted_history = match monitor::load_persisted_history(&self.config_root(), self.secret_vault.as_ref()) {
            Ok(value) => value,
            Err(error) => {
                self.add_log(&format!("[Monitor] Could not load saved monitor history: {error}"), "error");
                monitor::PersistedMonitorHistory::new()
            }
        };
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
        for (monitors, id, key, ..) in &targets {
            monitors.seed_history(*id, persisted_history.get(key).cloned().unwrap_or_default());
        }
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
        // Persist fresh history, throttled to one write per server key
        // per minute, so the charts survive a restart.
        let mut history_dirty = false;
        for sample in &samples {
            if sample.snapshot.is_none() || sample.key.is_empty() || sample.history.is_empty() { continue; }
            let newest = sample.history.values().flatten().map(|p| p.t).max().unwrap_or(0);
            let persisted_newest = persisted_history.get(&sample.key).and_then(|m| m.values().flatten().map(|p| p.t).max()).unwrap_or(0);
            if newest > persisted_newest && newest - persisted_newest >= 60_000 {
                persisted_history.insert(sample.key.clone(), sample.history.clone());
                history_dirty = true;
            }
        }
        if history_dirty {
            if let Err(error) = monitor::save_persisted_history(&self.config_root(), self.secret_vault.as_ref(), &persisted_history) {
                self.add_log(&format!("[Monitor] Could not save monitor history: {error}"), "error");
            }
        }
        monitors_registry.evaluate_alerts(&mut samples, &settings.settings, sshboss_types::date::unix_now_ms());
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
            backend_of_session_id, resume_command, resume_guarded_agent, start_command_for,
            start_guarded_agent_for, validate_custom_command, X2GoBackend, X2GoDesktop, X2GoLink, X2GoPack,
        };
        use sshboss_proto::x2go_transport::GuardedKDriveSession;
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let resume_session_id = body.get("resume_session_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let allow_clipboard = x2go_clipboard_opt_in(&body);
        // Sound defaults on when the agent reports
        // a sound port; an explicit false turns it off. Folder sharing is
        // opt-in per open via absolute local paths.
        let want_sound = body.get("sound").and_then(Value::as_bool).unwrap_or(true);
        let share_dirs = x2go_share_dirs(&body);
        let backend = match body.get("backend").and_then(Value::as_str) {
            None | Some("") | Some("kdrive") => X2GoBackend::KDrive,
            Some("nx") => X2GoBackend::Nx,
            Some(_) => return api_error(400, "Select the KDrive or NX X2Go backend."),
        };
        if let Some(resume_id) = resume_session_id {
            if let Some(derived) = backend_of_session_id(resume_id) {
                if derived != backend {
                    return api_error(400, format!("Session {resume_id} is a {} session; reopen it with that backend selected.", derived.as_str()));
                }
            }
        }
        // Desktop, link, pack and custom command resolve below, once the
        // tab's saved raw fields are known: per-open fields win over the
        // saved site options.
        let width = body.get("width").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
        let height = body.get("height").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
        let (session, ssh, raw_fields, orphaned_shares) = {
            let mut state = self.state.lock().expect("state mutex");
            // An abandoned viewer may have expired and completed cleanup with
            // nobody left to call close. Reap it only after the actor finishes;
            // never race an in-flight suspend or terminate on the same tab.
            let mut orphaned_shares = None;
            if state.x2go.get_mut(&id).is_some_and(|entry| entry.viewer.is_finished()) {
                state.x2go.remove(&id);
                orphaned_shares = state.x2go_shares.remove(&id);
            }
            if state.x2go.contains_key(&id) || state.x2go_pending.contains(&id) || state.x2go_stopping.contains(&id) { return api_error(409, "An X2Go viewer is already open, starting, or stopping for this tab."); }
            if state.x2go.len() + state.x2go_pending.len() >= MAX_X2GO_VIEWERS {
                return api_error(409, "Too many X2Go viewers are open or starting.");
            }
            let Some(tab) = state.tabs.get(&id).filter(|tab| tab.connected && !tab.is_local) else { return api_error(400, "Not connected"); };
            let Some(session) = tab.remote.as_ref().cloned() else { return api_error(400, "Not connected"); };
            let Some(ssh) = session.ssh_connection().cloned() else { return api_error(400, "This session has no SSH connection."); };
            let raw_fields = tab.spec.as_ref().map(|spec| spec.raw_fields.clone()).unwrap_or_default();
            state.x2go_pending.insert(id);
            (session, ssh, raw_fields, orphaned_shares)
        };
        if let Some((shares_ssh, shares)) = orphaned_shares {
            shares.close(&shares_ssh).await;
        }
        let _reservation = X2GoOpenReservation { state: self.state.clone(), tab: id };
        let site_opts = sshboss_proto::remote_desktop::DesktopOptions::from_raw_fields(&raw_fields);
        let link = match body.get("link").and_then(Value::as_str) {
            Some(value) => match X2GoLink::from_saved_name(value) {
                Some(link) => link,
                None => return api_error(400, "Invalid X2Go link type (expected lan, wan, adsl, isdn, or modem)."),
            },
            None => match site_opts.x2go_link.as_deref() {
                Some(value) => match X2GoLink::from_saved_name(value) {
                    Some(link) => link,
                    None => return api_error(400, format!("Saved X2Go link type '{value}' is not recognized (expected lan, wan, adsl, isdn, or modem).")),
                },
                None => X2GoLink::Lan,
            },
        };
        let pack = match body.get("pack").and_then(Value::as_str) {
            Some(value) => match X2GoPack::from_saved_name(value) {
                Some(pack) => pack,
                None => return api_error(400, "Invalid X2Go pack method (expected a documented token such as 16m-jpeg-9 or 16m-png)."),
            },
            None => match site_opts.x2go_pack.as_deref() {
                Some(value) => match X2GoPack::from_saved_name(value) {
                    Some(pack) => pack,
                    None => return api_error(400, format!("Saved X2Go pack method '{value}' is not recognized (expected a documented token such as 16m-jpeg-9 or 16m-png).")),
                },
                None => X2GoPack::default(),
            },
        };
        let desktop = match body.get("desktop").and_then(Value::as_str) {
            Some(value) => match X2GoDesktop::from_saved_name(value) {
                Some(desktop) => Some(desktop),
                None => return api_error(400, "Select an available X2Go desktop."),
            },
            None => match site_opts.x2go_session_type.as_deref().and_then(X2GoDesktop::from_saved_name) {
                Some(desktop) => Some(desktop),
                None if resume_session_id.is_some() => None,
                None => return api_error(400, "Select an available X2Go desktop."),
            },
        };
        let custom_command: Option<String> = match body.get("command").and_then(Value::as_str) {
            Some(value) if !value.trim().is_empty() => Some(match validate_custom_command(value) {
                Ok(valid) => valid.to_string(),
                Err(error) => return api_error(400, error),
            }),
            _ => match site_opts.x2go_command.as_deref() {
                Some(value) if !value.trim().is_empty() => Some(match validate_custom_command(value) {
                    Ok(valid) => valid.to_string(),
                    Err(error) => return api_error(400, format!("Saved X2Go custom command is invalid: {error}")),
                }),
                _ => None,
            },
        };
        if let Some(resume_id) = resume_session_id {
            if resume_command(resume_id, width, height, link, pack, allow_clipboard).is_err() {
                return api_error(400, "Invalid X2Go resume session or dimensions.");
            }
        } else if start_command_for(backend, width, height, desktop.unwrap_or(X2GoDesktop::Xfce), link, pack, allow_clipboard).is_err() {
            return api_error(400, "Invalid X2Go desktop dimensions.");
        }
        let components_ok = match backend {
            X2GoBackend::KDrive => tokio::time::timeout(std::time::Duration::from_secs(15),
                sshboss_proto::remote_desktop::check_via_ssh(session.as_ref(), sshboss_proto::remote_desktop::RemoteDesktopKind::X2Go)).await
                .unwrap_or_else(|_| Err(sshboss_proto::ProtoError::Transport("X2Go server check timed out.".into()))),
            X2GoBackend::Nx => {
                let probe = sshboss_proto::x2go_control::probe_command_for_backend(X2GoBackend::Nx);
                match tokio::time::timeout(std::time::Duration::from_secs(15), session.exec_command(probe)).await {
                    Ok(Ok(out)) => match out.exit_code {
                        Some(0) => Ok(true),
                        Some(1) => Ok(false),
                        code => Err(sshboss_proto::ProtoError::Transport(format!("Desktop probe failed (exit status {code:?}): {}", String::from_utf8_lossy(&out.stderr)))),
                    },
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(sshboss_proto::ProtoError::Transport("X2Go server check timed out.".into())),
                }
            }
        };
        match components_ok {
            Ok(true) => {},
            Ok(false) => return api_error(400, match backend {
                X2GoBackend::KDrive => "X2Go KDrive components were not detected on this server.",
                X2GoBackend::Nx => "X2Go NX components (nxagent) were not detected on this server.",
            }),
            Err(_) => return api_error(400, "Could not check the X2Go server."),
        }
        let nx_program = if backend == X2GoBackend::Nx {
            match sshboss_platform::nx_backends::find_nxproxy() {
                Some(program) => Some(program),
                None => return api_error(400, format!(
                    "No local nxproxy binary is available for NX sessions. {}",
                    sshboss_platform::nx_backends::nxproxy_install_hint()
                )),
            }
        } else {
            None
        };
        let (agent, is_resumed) = if let Some(resume_id) = resume_session_id {
            match resume_guarded_agent(ssh.clone(), resume_id, width, height, link, pack, std::time::Duration::from_secs(75), allow_clipboard).await {
                Ok(agent) => (agent, true),
                Err(error) => return api_error(400, error.to_string()),
            }
        } else {
            match start_guarded_agent_for(backend, ssh.clone(), width, height, desktop.expect("desktop validated"), link, pack, std::time::Duration::from_secs(75), allow_clipboard).await {
                Ok(agent) => (agent, false),
                Err(error) => return api_error(400, error.to_string()),
            }
        };
        let (shares_guard, sound_active, shared_dirs) = {
            let info = agent.session();
            self.begin_x2go_shares(id, &ssh, info.session_id(), info.sound_port, want_sound, &share_dirs).await
        };
        if backend == X2GoBackend::Nx {
            return self.x2go_open_nx(id, ssh.clone(), agent, is_resumed, desktop, custom_command, nx_program.expect("nx program checked"), width, height, allow_clipboard, shares_guard, sound_active, shared_dirs).await;
        }
        let session_id_out = agent.session().session_id().to_string();
        let mut channel = match GuardedKDriveSession::attach(agent, width, height, std::time::Duration::from_secs(15)).await {
            Ok(channel) => channel,
            Err(error) => return api_error(400, error.to_string()),
        };
        if !is_resumed {
            if channel.start_desktop_with_command(desktop.expect("desktop validated"), custom_command.as_deref()).await.is_err() {
                return match channel.close().await {
                    Ok(()) => api_error(400, "Could not start the X2Go desktop."),
                    Err(_) => api_error(400, "Could not start the X2Go desktop; agent cleanup could not be confirmed."),
                };
            }
        }
        let input_options = sshboss_proto::kdrive_input::KDriveInputOptions {
            caps_lock: flag_field(&body, "caps_lock"),
            num_lock: flag_field(&body, "num_lock"),
            right_alt_is_alt_gr: flag_field(&body, "right_alt_is_alt_gr"),
        };
        let bridge = x2go_bridge::X2GoBridge::start(channel, allow_clipboard, input_options);
        let generation = match self.register_x2go_viewer(id, &ssh, X2GoViewer::KDrive(bridge)) {
            Ok(generation) => generation,
            Err(viewer) => return match viewer.finish(is_resumed).await {
                Ok(()) => api_error(409, "The selected SSH session changed while X2Go was starting."),
                Err(_) => api_error(409, "The SSH session changed while X2Go was starting; agent cleanup could not be confirmed."),
            },
        };
        if let Some(guard) = shares_guard { guard.commit(); }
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
                "height": height,
                "backend": backend.as_str(),
                "link": link.name(),
                "pack": pack.name(),
                "sound": sound_active,
                "shared_dirs": shared_dirs.iter().map(|d| d.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                "custom_command": custom_command
            }),
        }
    }

    /// Shared NX startup failure: release the agent (terminating a new
    /// session, suspending a resumed one) and report whether that cleanup
    /// was confirmed.
    async fn x2go_nx_fail(agent: sshboss_proto::x2go_control::X2GoAgentGuard, message: String) -> ApiReply {
        match agent.cleanup_after_failure().await {
            Ok(()) => api_error(400, message),
            Err(_) => api_error(400, format!("{message} Agent cleanup could not be confirmed.")),
        }
    }

    /// Starts X2Go sound/folder sharing for a just-started agent session
    /// and wraps the result in a guard the caller commits once the viewer
    /// registers (see `X2GoSharesGuard`). Setup notes that matter are
    /// logged; failures never fail the desktop open.
    async fn begin_x2go_shares(
        &self,
        tab: u64,
        ssh: &Arc<sshboss_proto::ssh::SshConnection>,
        session_id: &str,
        sound_port: u16,
        want_sound: bool,
        share_dirs: &[std::path::PathBuf],
    ) -> (Option<X2GoSharesGuard>, bool, Vec<std::path::PathBuf>) {
        let effective_sound_port = if want_sound { sound_port } else { 0 };
        if effective_sound_port == 0 && share_dirs.is_empty() {
            return (None, false, Vec::new());
        }
        let start = sshboss_proto::x2go_share::start_x2go_shares(ssh, session_id, effective_sound_port, share_dirs).await;
        for warning in &start.warnings {
            self.add_log(warning, "error");
        }
        let sound_active = start.sound_active;
        let shared_dirs = start.shared_dirs;
        let mut notes: Vec<String> = Vec::new();
        if sound_active { notes.push("sound on".to_string()); }
        if !shared_dirs.is_empty() {
            let joined = shared_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", ");
            notes.push(format!("sharing {joined}"));
        }
        if !notes.is_empty() {
            self.add_log(&format!("[X2Go] {}", notes.join("; ")), "info");
        }
        let guard = if start.session.is_active() {
            Some(X2GoSharesGuard::new(self.state.clone(), tab, Arc::clone(ssh), start.session))
        } else {
            None
        };
        (guard, sound_active, shared_dirs)
    }

    /// NX attach: tunnel the agent's graphics port to a local listener,
    /// spawn nxproxy against it, and run the desktop once the proxy reports
    /// the agent connection. The desktop then lives in an nxproxy window on
    /// this host's X server; SSHBoss owns the proxy, tunnel and agent guard.
    #[allow(clippy::too_many_arguments)]
    /// Starts the private Xvfb display and frame pump backing one NX
    /// browser-viewer session. Any failure leaves the caller on the
    /// native-window path.
    async fn start_nx_browser_viewer(
        &self,
        tools: &sshboss_platform::nx_viewer_backends::NxViewerTools,
        dir: &std::path::Path,
        width: u16,
        height: u16,
        allow_clipboard: bool,
    ) -> Result<NxBrowserViewer, String> {
        use sshboss_platform::nx_viewer_backends as viewer;
        let auth = dir.join("xauth");
        viewer::create_xauth_file(&auth).map_err(|error| format!("could not create the X authority file: {error}"))?;
        let service = self.clone();
        let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |line| {
            service.add_log(&format!("[NX] {line}"), "info");
        });
        let xvfb = viewer::XvfbSession::spawn(&tools.xvfb, &tools.xwd, u32::from(width), u32::from(height), &auth, log).await?;
        let display = xvfb.display_string();
        let initial = viewer::capture_frame(&tools.xwd, &display, &auth, 96 * 1024 * 1024).await?;
        let frames = Arc::new(Mutex::new(NxFrameState {
            sequence: 1,
            width: initial.width,
            height: initial.height,
            rgba: initial.rgba,
            served: 0,
            pending_selection: None,
        }));
        let clipboard_written: Arc<Mutex<[Option<String>; 2]>> = Arc::new(Mutex::new([None, None]));
        let pump = {
            let tools = tools.clone();
            let display = display.clone();
            let auth = auth.clone();
            let frames = Arc::clone(&frames);
            let written = Arc::clone(&clipboard_written);
            tokio::spawn(async move {
                let mut last_emitted: [Option<String>; 2] = [None, None];
                let mut tick = 0u64;
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    if let Ok(frame) = viewer::capture_frame(&tools.xwd, &display, &auth, 96 * 1024 * 1024).await {
                        if let Ok(mut state) = frames.lock() {
                            state.sequence += 1;
                            state.width = frame.width;
                            state.height = frame.height;
                            state.rgba = frame.rgba;
                        }
                    }
                    tick += 1;
                    if allow_clipboard && tick % 5 == 0 {
                        for selection in [0usize, 1] {
                            let Ok(Some(text)) = viewer::clipboard_read(&tools.xclip, &display, &auth, selection as u32, 64 * 1024).await else {
                                continue;
                            };
                            if last_emitted[selection].as_deref() == Some(text.as_str()) {
                                continue;
                            }
                            let written_text = written.lock().ok().and_then(|seen| seen[selection].clone());
                            if written_text.as_deref() == Some(text.as_str()) {
                                last_emitted[selection] = Some(text);
                                continue;
                            }
                            if let Ok(mut state) = frames.lock() {
                                state.pending_selection = Some((selection as u32, text.clone()));
                            }
                            last_emitted[selection] = Some(text);
                        }
                    }
                }
            })
        };
        Ok(NxBrowserViewer { display, auth, tools: tools.clone(), allow_clipboard, frames, clipboard_written, pump, _xvfb: xvfb })
    }

    pub(crate) async fn x2go_open_nx(
        &self,
        tab: u64,
        ssh: Arc<sshboss_proto::ssh::SshConnection>,
        agent: sshboss_proto::x2go_control::X2GoAgentGuard,
        is_resumed: bool,
        desktop: Option<sshboss_proto::x2go_control::X2GoDesktop>,
        custom_command: Option<String>,
        nx_program: std::path::PathBuf,
        width: u16,
        height: u16,
        allow_clipboard: bool,
        shares_guard: Option<X2GoSharesGuard>,
        sound_active: bool,
        shared_dirs: Vec<std::path::PathBuf>,
    ) -> ApiReply {
        let (display, graphics_port, sound_port, sshfs_port, session_id_out, cookie) = {
            let session = agent.session();
            (
                session.display(),
                session.graphics_port(),
                session.sound_port,
                session.sshfs_port,
                session.session_id().to_string(),
                session.cookie().to_string(),
            )
        };
        let root = std::env::temp_dir().join("sshboss-nx");
        let dir = root.join(format!("S-{session_id_out}"));
        if let Err(error) = std::fs::create_dir_all(&dir) {
            return Self::x2go_nx_fail(agent, format!("Could not create the NX session directory: {error}")).await;
        }
        sshboss_platform::nx_backends::restrict_directory_permissions(&root);
        sshboss_platform::nx_backends::restrict_directory_permissions(&dir);
        let (tunnel, local_port) = match sshboss_proto::x2go_transport::serve_nx_tunnel(ssh.clone(), graphics_port, sound_port, sshfs_port).await {
            Ok(pair) => pair,
            Err(error) => return Self::x2go_nx_fail(agent, error.to_string()).await,
        };
        let options = match sshboss_proto::x2go_transport::nxproxy_options_content(&root, &dir, &cookie, local_port, display) {
            Ok(text) => text,
            Err(error) => {
                tunnel.abort();
                return Self::x2go_nx_fail(agent, error.to_string()).await;
            }
        };
        drop(cookie);
        let options_path = dir.join("options");
        if let Err(error) = std::fs::write(&options_path, options) {
            tunnel.abort();
            return Self::x2go_nx_fail(agent, format!("Could not write the nxproxy options file: {error}")).await;
        }
        let session_argument = match sshboss_proto::x2go_transport::nxproxy_session_argument(&options_path, display) {
            Ok(argument) => argument,
            Err(error) => {
                tunnel.abort();
                return Self::x2go_nx_fail(agent, error.to_string()).await;
            }
        };
        let service = self.clone();
        let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |line| {
            service.add_log(&format!("[NX] {line}"), "info");
        });
        // Browser viewer (when the host has the X tools): nxproxy draws
        // into a private Xvfb display and the page renders it. The Xvfb
        // session must start before nxproxy so its display can be handed
        // over; the spawn environment keeps the host DISPLAY untouched.
        let viewer_setup = match sshboss_platform::nx_viewer_backends::viewer_tools() {
            Some(tools) => match self.start_nx_browser_viewer(&tools, &dir, width, height, allow_clipboard).await {
                Ok(viewer) => Some(viewer),
                Err(error) => {
                    self.add_log(&format!("[NX] Browser viewer unavailable ({error}); opening the native nxproxy window instead."), "error");
                    None
                }
            },
            None => None,
        };
        let (spawn_environment, in_browser) = match &viewer_setup {
            Some(viewer) => (
                vec![
                    ("DISPLAY".to_string(), viewer.display.clone()),
                    ("XAUTHORITY".to_string(), viewer.auth.to_string_lossy().into_owned()),
                ],
                true,
            ),
            None => (Vec::new(), false),
        };
        let mut proxy = match sshboss_platform::nx_backends::NxProxySession::spawn_with_environment(
            &nx_program,
            &["-S".to_string(), session_argument],
            &spawn_environment,
            log,
        ) {
            Ok(proxy) => proxy,
            Err(error) => {
                tunnel.abort();
                if let Some(viewer) = &viewer_setup { viewer.pump.abort(); }
                drop(viewer_setup);
                return Self::x2go_nx_fail(agent, format!("Could not start nxproxy ({}): {error}", nx_program.display())).await;
            }
        };
        if !in_browser && !sshboss_platform::nx_backends::local_x_display_configured() {
            self.add_log("[NX] No DISPLAY is set in this process's environment; nxproxy draws into a local X server, so the desktop window needs one (start SSHBoss from a desktop session, run an X server such as VcXsrv/XQuartz, or set DISPLAY).", "error");
        }
        if in_browser {
            self.add_log(&format!("[NX] Started {} for session {session_id_out} (display :{display}); the desktop renders in the browser viewer.", nx_program.display()), "info");
        } else {
            self.add_log(&format!("[NX] Started {} for session {session_id_out} (display :{display}); the desktop opens in an nxproxy window on this computer.", nx_program.display()), "info");
        }
        if let Err(error) = proxy.wait_ready(std::time::Duration::from_secs(30)).await {
            let mut detail = error;
            if detail.len() > 1200 {
                detail = detail.split_off(detail.len() - 1200);
                while !detail.is_char_boundary(0) { detail.remove(0); }
            }
            self.add_log(&format!("[NX] {detail}"), "error");
            proxy.terminate();
            tunnel.abort();
            if let Some(viewer) = &viewer_setup { viewer.pump.abort(); }
            return Self::x2go_nx_fail(agent, "The NX session did not connect (nxproxy output is in the log).".to_string()).await;
        }
        if !is_resumed {
            let command = agent.session().desktop_command_with(desktop.expect("desktop validated for NX start"), custom_command.as_deref());
            let started = ssh.exec_command_bounded(&command, std::time::Duration::from_secs(15), 8192).await;
            if !matches!(started, Ok(out) if out.exit_code == Some(0)) {
                self.add_log("[NX] Could not start the X2Go desktop (x2goruncommand).", "error");
                proxy.terminate();
                tunnel.abort();
                if let Some(viewer) = &viewer_setup { viewer.pump.abort(); }
                return Self::x2go_nx_fail(agent, "Could not start the X2Go desktop.".to_string()).await;
            }
        }
        let viewer = X2GoViewer::Nx(Box::new(NxViewerSession { proxy, tunnel, agent, viewer: viewer_setup }));
        let generation = match self.register_x2go_viewer(tab, &ssh, viewer) {
            Ok(generation) => generation,
            Err(viewer) => return match viewer.finish(is_resumed).await {
                Ok(()) => api_error(409, "The selected SSH session changed while X2Go was starting."),
                Err(_) => api_error(409, "The selected SSH session changed while X2Go was starting; agent cleanup could not be confirmed."),
            },
        };
        if let Some(guard) = shares_guard { guard.commit(); }
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "tab": tab,
                "generation": generation,
                "session_id": session_id_out,
                "resumed": is_resumed,
                "clipboard": allow_clipboard,
                "width": width,
                "height": height,
                "backend": "nx",
                "viewer": if in_browser { "browser" } else { "native" },
                "sound": sound_active,
                "shared_dirs": shared_dirs.iter().map(|d| d.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                "custom_command": custom_command,
                "display": display,
                "proxy": nx_program.to_string_lossy(),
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
                let items: Vec<Value> = list.into_iter().map(|s| {
                    let backend = sshboss_proto::x2go_control::backend_of_session_id(&s.session_id).map(|b| b.as_str());
                    json!({
                    "session_id": s.session_id,
                    "display": s.display,
                    "agent_pid": s.agent_pid,
                    "status": s.status,
                    "created_at": s.created_at,
                    "desktop": s.desktop,
                    "backend": backend,
                })}).collect();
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
            Ok(()) => api_success(),
            Err(error) => api_error(400, error.to_string()),
        }
    }

    /// Install only on the exact connection that started the agent. The caller
    /// retains ownership on failure so dropping the bridge still cleans up.
    pub(crate) fn register_x2go_viewer(&self, tab_id: u64, ssh: &Arc<sshboss_proto::ssh::SshConnection>,
                            viewer: X2GoViewer) -> Result<String, X2GoViewer> {
        let mut state = self.state.lock().expect("state mutex");
        let matches = state.tabs.get(&tab_id).filter(|tab| tab.connected && !tab.is_local)
            .and_then(|tab| tab.remote.as_ref())
            .and_then(|remote| remote.ssh_connection())
            .is_some_and(|current| Arc::ptr_eq(current, ssh));
        if !matches || state.x2go.contains_key(&tab_id) { return Err(viewer); }
        let Some(next) = state.x2go_next_generation.checked_add(1) else { return Err(viewer); };
        state.x2go_next_generation = next;
        let generation = next.to_string();
        state.x2go.insert(tab_id, X2GoRegistered { generation: generation.clone(), viewer });
        Ok(generation)
    }

    pub(crate) fn x2go_poll(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let Some(id) = query.get("tab").and_then(|value| value.parse::<u64>().ok()) else {
            return api_error(400, "No active tab");
        };
        let mut state = self.state.lock().expect("state mutex");
        let Some(registered) = state.x2go.get_mut(&id).filter(|entry| query.get("generation") == Some(&entry.generation)) else { return api_error(400, "X2Go viewer is not open."); };
        let message = match &mut registered.viewer {
            X2GoViewer::KDrive(bridge) => match bridge.poll() {
                Ok(message) => message,
                Err(error) => return api_error(400, error),
            },
            X2GoViewer::Nx(session) => match &session.viewer {
                Some(viewer) => {
                    let mut frame_state = viewer.frames.lock().expect("nx frame state");
                    if let Some((selection, text)) = frame_state.pending_selection.take() {
                        // Same chunked-selection shape the KDrive bridge
                        // emits, with the pre-decoded text attached.
                        let data = BASE64_STD.encode(text.as_bytes());
                        let total = text.len();
                        Some(json!({"type": "selection", "selection": {
                            "selection": selection,
                            "format": 0,
                            "chunkSize": 1,
                            "first": true,
                            "last": true,
                            "compressedSize": 0,
                            "total": total,
                            "data": data,
                            "text": text,
                        }}))
                    } else if frame_state.served != frame_state.sequence {
                        frame_state.served = frame_state.sequence;
                        let data = BASE64_STD.encode(&frame_state.rgba);
                        Some(json!({"type": "frame", "frame": {
                            "width": frame_state.width,
                            "height": frame_state.height,
                            "x": -1,
                            "y": -1,
                            "cacheId": 0,
                            "windowId": 0,
                            "regions": [{"sourceId": 0, "sourceX": 0, "sourceY": 0, "x": 0, "y": 0, "width": frame_state.width, "height": frame_state.height, "data": data}],
                        }}))
                    } else {
                        None
                    }
                }
                None => Some(json!({"type": "nx-session", "running": session.proxy.is_running()})),
            },
        };
        ApiReply { status: 200, payload: json!({"success": true, "message": message}) }
    }

    /// Maps an X2Go viewer input outcome onto its reply: success, or the
    /// send failure as a 400.
    fn input_reply(result: Result<(), &'static str>) -> ApiReply {
        match result {
            Ok(()) => api_success(),
            Err(error) => api_error(400, error),
        }
    }

    pub(crate) async fn x2go_input(&self, body: Value) -> ApiReply {
        let Some(id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab"); };
        let lookup_input = || -> Result<Option<X2GoInputTarget>, &'static str> {
            let state = self.state.lock().expect("state mutex");
            let Some(entry) = state
                .x2go
                .get(&id)
                .filter(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str()))
            else { return Ok(None) };
            match &entry.viewer {
                X2GoViewer::KDrive(bridge) => Ok(Some(X2GoInputTarget::KDrive(bridge.input()))),
                X2GoViewer::Nx(session) => match &session.viewer {
                    Some(viewer) => Ok(Some(X2GoInputTarget::NxBrowser(viewer.handle()))),
                    None => Err("NX sessions take keyboard and mouse in the nxproxy window; SSHBoss does not forward input for NX sessions."),
                },
            }
        };
        if let Some(event_val) = body.get("event") {
            let event = match sshboss_proto::kdrive_input::DesktopInputEvent::from_json(event_val) {
                Ok(ev) => ev,
                Err(err) => return api_error(400, err),
            };
            let target = match lookup_input() {
                Ok(Some(target)) => target,
                Ok(None) => return api_error(400, "X2Go viewer is not open."),
                Err(error) => return api_error(400, error),
            };
            return match target {
                X2GoInputTarget::KDrive(input) => Self::input_reply(input.send_desktop_input(event).await),
                X2GoInputTarget::NxBrowser(handle) => {
                    let ops = match sshboss_proto::nx_input::nx_input_ops(&event) {
                        Ok(ops) => ops,
                        Err(error) => return api_error(400, error),
                    };
                    match sshboss_platform::nx_viewer_backends::run_input(&handle.tools.xdotool, &handle.display, &handle.auth, &ops).await {
                        Ok(()) => api_success(),
                        Err(error) => {
                            self.add_log(&format!("[NX] xdotool input failed: {error}"), "error");
                            api_error(400, "NX viewer input could not be delivered.")
                        }
                    }
                }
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
            let target = match lookup_input() {
                Ok(Some(target)) => target,
                Ok(None) => return api_error(400, "X2Go viewer is not open."),
                Err(error) => return api_error(400, error),
            };
            return match target {
                X2GoInputTarget::KDrive(input) => Self::input_reply(input.write(packet).await),
                X2GoInputTarget::NxBrowser(_) => api_error(400, "The NX browser viewer size is fixed when the session opens."),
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
        let target = match lookup_input() {
            Ok(Some(target)) => target,
            Ok(None) => return api_error(400, "X2Go viewer is not open."),
            Err(error) => return api_error(400, error),
        };
        match target {
            X2GoInputTarget::KDrive(input) => Self::input_reply(input.write(packet).await),
            X2GoInputTarget::NxBrowser(_) => api_error(400, "The NX browser viewer takes structured input events."),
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
        let target = {
            let state = self.state.lock().expect("state mutex");
            match state.x2go.get(&id).filter(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str())) {
                Some(entry) => match &entry.viewer {
                    X2GoViewer::KDrive(bridge) => X2GoInputTarget::KDrive(bridge.input()),
                    X2GoViewer::Nx(session) => match &session.viewer {
                        Some(viewer) if viewer.allow_clipboard => X2GoInputTarget::NxBrowser(viewer.handle()),
                        Some(_) => return api_error(400, "Clipboard bridging is not enabled for this NX session."),
                        None => return api_error(400, "NX clipboard is handled inside the session by nxproxy; SSHBoss does not bridge it."),
                    },
                },
                None => return api_error(400, "X2Go viewer is not open."),
            }
        };
        match target {
            X2GoInputTarget::KDrive(input) => match input.write_clipboard(selection, text).await {
                Ok(()) => api_success(),
                Err(error) => api_error(400, error),
            },
            X2GoInputTarget::NxBrowser(handle) => {
                match sshboss_platform::nx_viewer_backends::clipboard_write(&handle.tools.xclip, &handle.display, &handle.auth, selection, text).await {
                    Ok(()) => {
                        if let Ok(mut written) = handle.written.lock() {
                            written[selection as usize] = Some(text.to_string());
                        }
                        api_success()
                    }
                    Err(error) => api_error(400, format!("NX clipboard write failed: {error}")),
                }
            }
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
        let (viewer, shares) = {
            let mut state = self.state.lock().expect("state mutex");
            let generation_matches = state.x2go.get(&id).is_some_and(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str()));
            let viewer = if generation_matches {
                let viewer = state.x2go.remove(&id).map(|entry| entry.viewer);
                if viewer.is_some() { state.x2go_stopping.insert(id); }
                viewer
            } else { None };
            // Shares follow the viewer: close them with a matched finish, or
            // as orphans when no viewer is registered any more. A stale
            // generation against a live viewer must not tear them down.
            let shares = if generation_matches || !state.x2go.contains_key(&id) {
                state.x2go_shares.remove(&id)
            } else { None };
            (viewer, shares)
        };
        // Unmount and cancel forwards while the agent session is still up;
        // the viewer shutdown below suspends or terminates it.
        if let Some((shares_ssh, shares)) = shares {
            shares.close(&shares_ssh).await;
        }
        let Some(viewer) = viewer else {
            return if suspend { api_error(400, "X2Go viewer is not open.") }
                else { api_success() };
        };
        // Serialize a replacement viewer behind remote shutdown. The detached
        // task owns the reservation so cancellation of the API request cannot
        // let an old suspend/terminate race a new session on the same tab.
        let reservation = X2GoStopReservation { state: self.state.clone(), tab: id };
        let task = tokio::spawn(async move {
            let _reservation = reservation;
            viewer.finish(suspend).await
        });
        match task.await {
            Ok(Ok(())) => ApiReply { status: 200, payload: json!({"success": true, "suspended": suspend}) },
            Ok(Err(error)) => api_error(400, error),
            Err(_) => api_error(400, "X2Go shutdown task failed; remote state is unknown."),
        }
    }

    /// The script in effect for a known installer target, the shipped one, and
    /// whether the first is the user's own.
    pub(crate) fn target_install_script(&self, target: &str) -> (String, String, bool) {
        sshboss_engine::resolve_install_script(&self.state.lock().expect("state mutex").preferences, target).expect("known target")
    }

    /// Same, after storing the edit or reset a POST carries.
    fn requested_install_script(&self, method: &str, target: &str, body: &Value) -> Result<(String, String, bool), ApiReply> {
        if method == "POST" && (body.get("script").is_some() || body.get("reset").is_some()) {
            self.mutate_custom_install_script(target, body)
        } else {
            Ok(self.target_install_script(target))
        }
    }

    pub(crate) fn mutate_custom_install_script(
        &self,
        target: &str,
        body: &Value,
    ) -> Result<(String, String, bool), ApiReply> {
        let _guard = self.session_key_lock.lock().expect("session key lock");
        let Some(canon) = sshboss_engine::install_script_target(target) else {
            return Err(api_error(400, format!("Unsupported installer script target '{target}'.")));
        };
        let reset = flag_field(body, "reset");
        let default_script =
            sshboss_engine::default_install_script_for_target(canon).expect("known target");
        let (cfg, mut prefs) = {
            let g = self.state.lock().expect("state mutex");
            (g.config_root.clone(), g.preferences.clone())
        };
        PreferencesStore::load(&cfg, self.secret_vault.as_ref())
            .map_err(|error| api_error(500, format!("Cannot read saved preferences; they were not replaced: {error}")))?;
        if reset {
            prefs.custom_install_scripts.remove(canon);
        } else {
            let Some(raw) = body
                .get("script")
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
        if let Err(err) = PreferencesStore::save(&cfg, self.secret_vault.as_ref(), &prefs) {
            return Err(api_error(500, err));
        }
        {
            let mut g = self.state.lock().expect("state mutex");
            g.preferences = prefs.clone();
        }
        Ok(sshboss_engine::resolve_install_script(&prefs, canon).expect("known target"))
    }

    pub(crate) fn handle_mosh_install_script(&self, method: &str, body: Value) -> ApiReply {
        let (install_script, default_install_script, is_custom) = match self.requested_install_script(method, "mosh", &body) {
            Ok(triple) => triple,
            Err(reply) => return reply,
        };
        ApiReply {
            status: 200,
            payload: json!({
                "success": true,
                "package": "mosh",
                "description": "Mosh (Mobile Shell) server (mosh-server) over SSH + UDP",
                "probe_command": sshboss_proto::mosh::MOSH_PROBE_COMMAND,
                "install_script": install_script,
                "default_install_script": default_install_script,
                "is_custom": is_custom,
            }),
        }
    }

    pub(crate) async fn handle_mosh_check_async(&self, body: Value) -> ApiReply {
        let tab = match self.connected_remote_tab(&body) { Ok(tab) => tab, Err(reply) => return reply };
        let Some(session) = tab.remote.as_ref() else {
            return api_error(400, "Not connected");
        };
        if session.telnet_session().is_some() {
            return api_error(400, "Mosh needs an SSH connection; a Telnet session has none.");
        }
        let Some(ssh) = session.ssh_connection() else {
            return api_error(
                501,
                "This connection has no SSH shell; open an SSH or SFTP session to check Mosh.",
            );
        };
        let (port_spec, host, _needs_relay) = match mosh_target(&tab, &body) {
            Ok(target) => target,
            Err(error) => return api_error(400, error),
        };
        match sshboss_proto::mosh::check_mosh_on_ssh_connection(&ssh).await {
            Ok(available) => {
                let mut payload = self.mosh_report(&tab, port_spec, available);
                payload["success"] = json!(true);
                ApiReply { status: 200, payload }
            }
            Err(err) => api_error(502, format!("Could not check mosh-server on {host}: {err}")),
        }
    }

    /// What is known about mosh-server on a tab's host, and how to install it.
    fn mosh_report(&self, tab: &tabs::TabRuntime, port_spec: Option<sshboss_proto::mosh::MoshPortSpec>, available: bool) -> Value {
        let session = tab.spec.as_ref().map(|spec| &spec.session);
        let host = session.map_or("", |session| session.host.as_str());
        let port = session.map(|session| session.port).filter(|port| *port != 0).unwrap_or(22);
        let (script, default_script, is_custom) = self.target_install_script("mosh");
        json!({
            "available": available,
            "checked": true,
            "via_ssh": true,
            "tab": tab.id,
            "host": host,
            "port": port,
            "mosh_port": port_spec.map(|p| p.as_cli_arg()).unwrap_or_default(),
            "package": "mosh",
            "description": "Mosh (Mobile Shell) server (mosh-server) over SSH + UDP",
            "probe_command": sshboss_proto::mosh::MOSH_PROBE_COMMAND,
            "install_script": script,
            "default_install_script": default_script,
            "is_custom": is_custom,
            "can_install": true,
            "reason": if available {
                format!("Mosh server (mosh-server) detected on {host}.")
            } else {
                format!("Mosh server (mosh-server) was not found on {host}.")
            },
        })
    }

    /// Opens an embedded terminal on a tab's pooled SSH connection (either standard SSH PTY or Mosh UDP).
    pub(crate) async fn open_terminal_async(&self, body: Value) -> ApiReply {
        let tab = match self.connected_remote_tab(&body) { Ok(tab) => tab, Err(reply) => return reply };
        let id = tab.id;
        let session = match tab.remote.as_ref() { Some(session) => session, None => return api_error(400, "Not connected") };
        let cols = body.get("cols").and_then(Value::as_u64).unwrap_or(100) as u32;
        let rows = body.get("rows").and_then(Value::as_u64).unwrap_or(30) as u32;
        let force_ssh = flag_field(&body, "force_ssh");
        // A Telnet tab's terminal is the session itself: there is no SSH shell
        // to open one over, and nothing to check or install on the far end.
        // Mosh (an SSH session over UDP) has nothing to run on.
        if let Some(telnet) = session.telnet_session() {
            let wants_mosh = !force_ssh && body.get("mosh").and_then(Value::as_bool)
                .unwrap_or_else(|| tab.spec.as_ref()
                    .and_then(|s| s.raw_fields.get("mosh"))
                    .is_some_and(|v| v == "1"));
            if wants_mosh {
                return api_error(400, "Mosh needs an SSH connection; a Telnet session has none.");
            }
            let terminal_id = self.state.lock().expect("state mutex").terminals.allocate_id();
            return match terminal_bridge::EmbeddedTerminal::open_over_telnet(
                terminal_id.clone(),
                id,
                telnet,
                cols,
                rows,
            )
            .await
            {
                Ok(terminal) => {
                    let (cols, rows) = terminal.dimensions();
                    self.state.lock().expect("state mutex").terminals.insert(terminal);
                    ApiReply {
                        status: 200,
                        payload: json!({
                            "success": true,
                            "terminal": terminal_id,
                            "transport": "telnet",
                            "cols": cols,
                            "rows": rows,
                        }),
                    }
                }
                Err(error) => api_error(400, error),
            };
        }
        let ssh = match session.ssh_connection() {
            Some(ssh) => ssh.clone(),
            // A terminal is an SSH shell or a Telnet stream; FTP, WebDAV and S3
            // have neither, and saying so is better than opening a window that
            // cannot work.
            None => return api_error(501, "This connection has no SSH shell; open an SSH or SFTP session for a terminal."),
        };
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
            let (port_spec, host, needs_relay) = match mosh_target(&tab, &body) {
                Ok(target) => target,
                Err(error) => return api_error(400, error),
            };
            match sshboss_proto::mosh::check_mosh_on_ssh_connection(&ssh).await {
                Ok(false) => {
                    let mut payload = self.mosh_report(&tab, port_spec, false);
                    payload["success"] = json!(false);
                    payload["mosh_missing"] = json!(true);
                    payload["error"] = json!(format!("Mosh server (mosh-server) is not installed on {host}."));
                    return ApiReply { status: 409, payload };
                }
                Ok(true) => {}
                Err(err) => {
                    return api_error(502, format!("Could not check mosh-server on {host}: {err}"));
                }
            }

            let terminal_id = self.state.lock().expect("state mutex").terminals.allocate_id();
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
                needs_relay,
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

        let terminal_id = self.state.lock().expect("state mutex").terminals.allocate_id();
        match terminal_bridge::EmbeddedTerminal::open_over_ssh(
            terminal_id.clone(), id, &ssh, cols, rows, Some(tab.remote_dir.as_str()), sudo_credentials,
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
        let terminal_id = text_field(&body, "terminal");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal, None => return api_error(400, "This terminal is no longer open."),
        };
        // Input is base64 so a paste of arbitrary text and control bytes
        // arrives byte for byte; plain text is accepted for a simple caller.
        let data = match body.get("data").and_then(Value::as_str) {
            Some(encoded) if !encoded.is_empty() => match BASE64_STD.decode(encoded) {
                Ok(bytes) => bytes,
                Err(_) => text_field(&body, "data").as_bytes().to_vec(),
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
        api_success()
    }

    /// Scrolls a terminal's viewport through its own scrollback.
    ///
    /// This is a view operation, not shell input. Without it a window can only
    /// see the last screenful, and a program that does not implement its own
    /// paging has no way to show a line that has already gone by.
    pub(crate) fn terminal_scroll(&self, body: Value) -> ApiReply {
        let terminal_id = text_field(&body, "terminal");
        let lines = body.get("lines").and_then(Value::as_i64).unwrap_or(0);
        let lines = lines.clamp(-10_000, 10_000) as i32;
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        terminal.with_screen(|screen| screen.scroll(lines));
        api_success()
    }

    /// Starts, extends or clears the terminal's selection.
    ///
    /// Dragging on the screen is a view gesture, so it takes the same shape as
    /// scrolling: the window says which cells, the model owns what that means.
    /// A selection that is not on screen is still a selection - the person may
    /// scroll away from it - so nothing here bounds the coordinates.
    pub(crate) fn terminal_select(&self, body: Value) -> ApiReply {
        let terminal_id = text_field(&body, "terminal");
        let terminal = match self.state.lock().expect("state mutex").terminals.get(terminal_id) {
            Some(terminal) => terminal,
            None => return api_error(400, "This terminal is no longer open."),
        };
        let cell = |name: &str| body.get(name).and_then(Value::as_u64).map(|value| value as usize);
        match text_field(&body, "action") {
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
        api_success()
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
        let terminal_id = text_field(&body, "terminal");
        // Closing twice is not an error: the window can be closed while a poll
        // already reported the end of the session, so the answer is the same
        // whether or not there was anything left to close.
        self.state.lock().expect("state mutex").terminals.close(terminal_id);
        api_success()
    }

    /// Queues the files a file manager handed over. Nothing is uploaded until
    /// the user confirms in the page, which is what this call is.
    pub(crate) async fn consume_shell_offer_async(&self, body: Value) -> ApiReply {
        let id = match body.get("id").and_then(Value::as_str).filter(|id| !id.is_empty()) {
            Some(id) => id.to_string(),
            None => return api_error(400, "A pending selection is required."),
        };
        let tab = match self.connected_remote_tab(&body) { Ok(tab) => tab, Err(reply) => return reply };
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

    /// Reads a remote file into the page's editor.
    pub(crate) async fn remote_edit_read_async(&self, query: &BTreeMap<String,String>) -> ApiReply {
        let tab = match self.connected_tab_by_id(parse_tab_id_str(query.get("tab").map(String::as_str))) { Ok(tab) => tab, Err(reply) => return reply };
        if tab.is_local { return self.read_other_pane_file(&tab, query); }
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
        let etag = if keeps_etags(session.scheme()) {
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
        // Protocols without a server ETag guard the save with the checksum
        // of the bytes actually read, so a replacement can be refused after
        // the file changed underneath the editor.
        let checksum_sha256 = if etag.is_none() && editor_checksum_supported(session.scheme()) {
            Some(sshboss_crypto::digests::sha256_hex(&bytes))
        } else {
            None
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
                "checksum_sha256": checksum_sha256,
                "encoding": enc_label,
                "eol": eol_style,
                "bom": had_bom,
            },
        })}
    }

    /// Saves with exclusive creation, a server-enforced strong ETag, or —
    /// on SFTP, SCP and FTP, which have no conditional replacement — a
    /// SHA-256 of the original bytes rechecked against a staged replacement
    /// immediately before it is renamed over the original. Any other
    /// protocol is restricted to saving a new name.
    pub(crate) async fn remote_save_async(&self, body: Value) -> ApiReply {
        let tab = match self.connected_tab(&body) { Ok(tab) => tab, Err(reply) => return reply };
        if tab.is_local {
            // Saving on a local tab writes to the other pane's directory,
            // accepting either a single leaf name or the full path the editor
            // opened inside `tab.other_local_dir`. Remove `"tab"` afterwards so
            // `handle_local_save` does not re-resolve against `tab.local_dir`.
            let raw_path = text_field(&body, "path");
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
        let path = match validate_remote_absolute_path(text_field(&body, "path")) {
            Ok(path) => path, Err(error) => return api_error(400, error),
        };
        let content = text_field(&body, "content");
        if content.len() as u64 > ops::MAX_GUI_EDIT_BYTES {
            return api_error(400, "Edited content is too large for the built-in editor.");
        }
        let create_only = flag_field(&body, "create_only");
        let existing = match session.stat(&path).await {
            Ok(entry) => entry,
            Err(error) => return api_error(400, error.to_string()),
        };
        if let Some(entry) = existing.as_ref() {
            if entry.is_dir { return api_error(400, OVERWRITE_A_DIRECTORY_UNSUPPORTED) }
            if entry.is_symlink { return api_error(400, EDITOR_SYMLINK_OVERWRITE_REFUSED) }
            if create_only {
                if keeps_etags(session.scheme()) {
                    let tag = match editor_etag(session.as_ref(), &path).await {
                        Ok(tag) => tag,
                        Err(error) => return api_error(409, error),
                    };
                    return ApiReply { status: 409, payload: json!({
                        "success": false, "exists": true, "conflict_etag": tag,
                        "error": "A file with that name already exists.",
                    }) };
                }
                if editor_checksum_supported(session.scheme()) {
                    let digest = match session.checksum("sha-256", &path).await {
                        Ok(digest) if valid_editor_checksum(&digest) => digest,
                        Ok(_) => return api_error(409, UNSAFE_REMOTE_REPLACE_UNSUPPORTED),
                        Err(error) => return api_error(409, error.to_string()),
                    };
                    return ApiReply { status: 409, payload: json!({
                        "success": false, "exists": true, "conflict_checksum": digest,
                        "error": "A file with that name already exists.",
                    }) };
                }
                return api_error(409, UNSAFE_REMOTE_REPLACE_UNSUPPORTED);
            }
        }
        let base_etag = body.get("base_etag").and_then(Value::as_str);
        let base_checksum = body.get("base_checksum").and_then(Value::as_str);
        if existing.is_none() && (base_etag.is_some() || base_checksum.is_some()) && !create_only {
            return api_error(409, "The file was removed while it was open in the editor; reload before saving.");
        }
        let checksum_replace = !create_only
            && !keeps_etags(session.scheme())
            && editor_checksum_supported(session.scheme());
        if !create_only && !checksum_replace {
            if !keeps_etags(session.scheme()) {
                return api_error(409, UNSAFE_REMOTE_REPLACE_UNSUPPORTED);
            }
            if !base_etag.is_some_and(editor_strong_etag) {
                return api_error(409, "A strong version from the original file is required; reload before saving.");
            }
        }
        if checksum_replace && !base_checksum.is_some_and(valid_editor_checksum) {
            return api_error(409, "A content checksum from the original file is required; reload before saving.");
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
        // Existing-file saves require the version obtained by conditional
        // read, or the checksum of the bytes that were read.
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
        } else if checksum_replace {
            editor_save_by_checksum(
                session.as_ref(), &path,
                base_checksum.expect("validated checksum above"),
                save_opts, &encoded_bytes,
            ).await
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
            ..sshboss_engine::script::ScriptRunConfig::default()
        };
        let logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "")
            .map_err(|error| api_error(500, error.to_string()))?;
        let mut interpreter = sshboss_engine::script::ScriptInterpreter::new(cfg, logger, self.secret_vault.clone());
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
        let line = text_field(&body, "command").trim().to_string();
        if line.is_empty() { return api_error(400, "Type a command.") }
        if line.len() > 4096 { return api_error(400, "The command is too long.") }
        // A line with a newline would run a second command nobody typed.
        if line.contains('\n') || line.contains('\r') {
            return api_error(400, "A command with a newline is never written.");
        }
        if let Some(words) = Self::console_backup_command(&line) {
            return self.exec_console_backup(&words);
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
        let name = text_field(&body, "name").trim().to_string();
        if name.is_empty() {
            return api_error(400, "A command name is required.");
        }
        let commands = match sshboss_engine::custom_commands::load(&config_root, self.secret_vault.as_ref()) { Ok(value) => value, Err(error) => return api_error(500, error) };
        let template = match commands.into_iter()
            .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name.as_str()))
        {
            Some(template) => template,
            None => return api_error(404, format!("There is no command '{name}'.")),
        };
        let filenames: Vec<String> = text_list(&body, "filenames");
        let prompt_values: Vec<String> = text_list(&body, "prompt_values");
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
        let pane = text_field(&body, "pane");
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
        let results = match ops::execute_custom_command_template(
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
        let mut tab = match self.connected_remote_tab(&body) { Ok(tab) => tab, Err(reply) => return reply };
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
        let reference = text_field(&body, "reference").trim().to_string();
        let keyfile = if reference.is_empty() {
            text_field(&body, "keyfile").trim().to_string()
        } else {
            if let Err(refusal) = vault::ssh_key_id(&reference) {
                return refusal;
            }
            reference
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
        use share_export::LimitedWriter;
        use sshboss_platform::android::host::{MAX_EXPORT_FILES, MAX_SHARED_BYTES};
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
            let remote = join_remote_path(&dir, name);
            let entry = session.stat(&remote).await.map_err(|e| e.to_string())?
                .ok_or_else(|| format!("File not found: {name}"))?;
            if entry.is_dir || entry.is_symlink { return Err("Only regular files can be shared.".to_string()); }
            expected_total = expected_total.checked_add(entry.size).ok_or("Shared files exceed the 512 MiB limit.")?;
            if expected_total > MAX_SHARED_BYTES { return Err("Shared files exceed the 512 MiB limit.".to_string()); }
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
                    MAX_SHARED_BYTES - used,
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
    pub(crate) fn parse_desktop_kind_str(raw: Option<&str>) -> Result<sshboss_proto::remote_desktop::RemoteDesktopKind, &'static str> {
        use sshboss_proto::remote_desktop::RemoteDesktopKind;
        Ok(match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "x2go" => RemoteDesktopKind::X2Go,
            "" | "rdp" => RemoteDesktopKind::Rdp,
            _ => return Err("Unsupported remote desktop protocol."),
        })
    }

    pub(crate) fn handle_desktop_install_script(
        &self,
        method: &str,
        query: &BTreeMap<String, String>,
        body: Value,
    ) -> ApiReply {
        use sshboss_proto::remote_desktop::{
            probe_command_for_kind, server_description, server_package_name, RemoteDesktopKind, X2GO_DESKTOP_PROBE,
        };
        let raw_kind = query
            .get("kind")
            .map(String::as_str)
            .or_else(|| body.get("kind").and_then(Value::as_str));
        let (target, package, description, probe) = if raw_kind == Some("x2go_xfce") {
            ("x2go_xfce", "xfce4", "XFCE desktop environment for X2Go", X2GO_DESKTOP_PROBE)
        } else {
            match Self::parse_desktop_kind_str(raw_kind) {
                Ok(kind) => (kind.as_str(), server_package_name(kind), server_description(kind), probe_command_for_kind(kind)),
                Err(error) => return api_error(400, error),
            }
        };
        let (script, default_script, is_custom) = match self.requested_install_script(method, target, &body) {
            Ok(triple) => triple,
            Err(reply) => return reply,
        };
        let mut payload = json!({
            "success": true,
            "kind": target,
            "package": package,
            "description": description,
            "probe_command": probe,
            "install_script": script,
            "default_install_script": default_script,
            "is_custom": is_custom,
        });
        if target == RemoteDesktopKind::X2Go.as_str() {
            let (xfce_script, xfce_default, xfce_custom) = self.target_install_script("x2go_xfce");
            payload["xfce_install_script"] = json!(xfce_script);
            payload["default_xfce_install_script"] = json!(xfce_default);
            payload["xfce_is_custom"] = json!(xfce_custom);
        }
        ApiReply { status: 200, payload }
    }

    pub(crate) async fn handle_desktop_check_async(&self, body: Value) -> ApiReply {
        use sshboss_proto::remote_desktop::{server_description, server_package_name, probe_command_for_kind, RemoteDesktopKind};
        let kind_str = body.get("kind").and_then(|v| v.as_str());
        let kind_explicit = kind_str.is_some_and(|s| !s.trim().is_empty());
        let host = text_field(&body, "host").trim().to_string();
        let tab_id = tabs::parse_tab_id_value(body.get("tab"));
        let mut kind = match Self::parse_desktop_kind_str(kind_str) { Ok(kind) => kind, Err(error) => return api_error(400, error) };
        let x2go_backend = match body.get("x2go_backend").and_then(|v| v.as_str()) {
            None | Some("") => sshboss_proto::x2go_control::X2GoBackend::KDrive,
            Some(name) => match sshboss_proto::x2go_control::X2GoBackend::from_name(name) {
                Some(backend) => backend,
                None => return api_error(400, "Select the KDrive or NX X2Go backend."),
            },
        };
        let mut target_host = host.clone();
        let mut target_port: u16 = body.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        // Prefer desktop tab spec if provided
        let mut via_session: Option<std::sync::Arc<dyn sshboss_proto::RemoteSession>> = None;
        let mut via_tab_id: Option<u64> = None;
        let mut configured_jump = false;
        let mut configured_proxy = false;
        if let Some(tid) = tab_id {
            let state = self.state.lock().expect("state mutex");
            if let Some(tab) = state.tabs.get(&tid) {
                if let Some(spec) = tab.spec.as_ref() {
                    configured_proxy = spec.raw_fields.get("proxy_method").is_some_and(|method|
                        !matches!(method.trim().to_ascii_lowercase().as_str(), "" | "none" | "0"));
                    if spec.session.protocol.is_remote_desktop() {
                        if !kind_explicit {
                            kind = RemoteDesktopKind::from_scheme(spec.session.protocol).unwrap_or(kind);
                        }
                        let same_desktop_kind = RemoteDesktopKind::from_scheme(spec.session.protocol) == Some(kind);
                        if same_desktop_kind {
                            configured_jump = spec.session.tunnel.as_ref().is_some_and(|tun| tun.enabled && !tun.host.trim().is_empty());
                        }
                        if target_host.is_empty() { target_host = spec.session.host.clone(); }
                        if target_port == 0 && same_desktop_kind {
                            target_port = if spec.session.port == 0 { spec.session.protocol.default_port() } else { spec.session.port };
                        }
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
                let is_ssh = tab.spec.as_ref().map(|s| s.session.protocol.is_ssh()).unwrap_or(false);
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
        if target_port == 0 { target_port = if kind == RemoteDesktopKind::Rdp { 3389 } else { 22 }; }
        let pkg = server_package_name(kind);
        let descr = server_description(kind);
        let (script, default_script, is_custom) = self.target_install_script(kind.as_str());
        let xfce_resolved = (kind == RemoteDesktopKind::X2Go).then(|| self.target_install_script("x2go_xfce"));
        let probe = if kind == RemoteDesktopKind::X2Go && x2go_backend == sshboss_proto::x2go_control::X2GoBackend::Nx {
            sshboss_proto::x2go_control::probe_command_for_backend(sshboss_proto::x2go_control::X2GoBackend::Nx)
        } else {
            probe_command_for_kind(kind)
        };

        // If we have an SSH session, probe via exec
        if let Some(sess) = via_session {
            let desktop = if kind == RemoteDesktopKind::X2Go {
                Some(sshboss_proto::remote_desktop::detect_x2go_desktop(sess.as_ref()).await)
            } else { None };
            let found = if kind == RemoteDesktopKind::X2Go && x2go_backend == sshboss_proto::x2go_control::X2GoBackend::Nx {
                match sess.exec_command(probe).await {
                    Ok(out) => match out.exit_code {
                        Some(0) => Ok(true),
                        Some(1) => Ok(false),
                        code => Err(sshboss_proto::ProtoError::Transport(format!("Desktop probe failed (exit status {code:?}): {}", String::from_utf8_lossy(&out.stderr)))),
                    },
                    Err(error) => Err(error),
                }
            } else {
                sshboss_proto::remote_desktop::check_via_ssh(sess.as_ref(), kind).await
            };
            let xfce = xfce_resolved.as_ref();
            let mut report = json!({
                "success": true,
                "available": matches!(found, Ok(true)),
                "checked": true,
                "via_ssh": true,
                "via_tab": via_tab_id,
                "desktop_checked": desktop.as_ref().is_some_and(Result::is_ok),
                "desktop": desktop.as_ref().and_then(|result| result.as_ref().ok()).and_then(|name| *name),
                "xfce_install_script": xfce.map(|(script, _, _)| script),
                "default_xfce_install_script": xfce.map(|(_, default, _)| default),
                "xfce_is_custom": xfce.map(|(_, _, custom)| custom),
                "kind": kind.as_str(),
                "x2go_backend": x2go_backend.as_str(),
                "host": target_host,
                "port": target_port,
                "package": pkg,
                "description": descr,
                "probe_command": probe,
                "install_script": script,
                "default_install_script": default_script,
                "is_custom": is_custom,
                "can_install": found.is_ok(),
            });
            let (reason, message) = match found {
                Ok(true) => (
                    format!("{descr} ({pkg}) is installed on {target_host}"),
                    format!("Remote desktop ({}) is available on server '{target_host}'.", kind.as_str()),
                ),
                Ok(false) => {
                    report["prompt"] = json!({
                        "title": format!("Remote desktop not available on {target_host}"),
                        "body": format!("{descr} ({pkg}) is not installed on server '{target_host}'. The installer below works on Debian/Ubuntu, Fedora/RHEL, Arch, openSUSE (auto-detects via /etc/os-release and uses apt/dnf/yum/pacman/zypper). Install now or cancel?"),
                        "install_script": script,
                        "actions": ["cancel", "install"]
                    });
                    (
                        format!("{descr} ({pkg}) not found on {target_host} — command `{probe}` failed"),
                        format!("Remote desktop ({}) is not available on server '{target_host}': {descr} ({pkg}) not found. Install it now?", kind.as_str()),
                    )
                }
                Err(error) => (
                    format!("Probe failed: {error}"),
                    format!("Could not verify {descr} on {target_host}: {error}. Installer available."),
                ),
            };
            report["reason"] = json!(reason);
            report["message"] = json!(message);
            return ApiReply { status: 200, payload: report };
        }

        // An open SSH port does not establish that X2Go is installed.
        if kind == RemoteDesktopKind::X2Go {
            return api_error(400, "Connect an SSH session to this server to check X2Go before installing.");
        }
        // A direct probe bypasses the configured SSH route/proxy. It is
        // allowed on request, but the bypass is logged and reported in the
        // result instead of silently probing directly.
        let route_warning = if configured_jump || flag_field(&body, "tunnel_via_ssh") {
            if configured_proxy {
                Some("Probed directly, bypassing the configured SSH route and proxy.".to_string())
            } else {
                Some("Probed directly, bypassing the configured SSH route.".to_string())
            }
        } else if configured_proxy {
            Some("Probed directly, bypassing the configured proxy.".to_string())
        } else {
            None
        };
        if let Some(warning) = &route_warning {
            self.add_log(&format!("Desktop check for {target_host}:{target_port}: {warning}"), "error");
        }
        // No SSH session: try TCP probe if direct desktop port
        let tcp_ok = sshboss_proto::remote_desktop::check_tcp_availability(&target_host, target_port).await;
        if tcp_ok {
            return ApiReply{ status:200, payload: json!({
                "success": true,
                "available": true,
                "checked": true,
                "via_ssh": false,
                "route_warning": route_warning.clone(),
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
            "route_warning": route_warning.clone(),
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
        use sshboss_proto::remote_desktop::{server_package_name, RemoteDesktopKind};
        let kind_str = body.get("kind").and_then(|v| v.as_str());
        let kind = match Self::parse_desktop_kind_str(kind_str) { Ok(kind) => kind, Err(error) => return api_error(400, error) };
        if kind == RemoteDesktopKind::X2Go {
            return api_error(400, "Run the X2Go installer in an interactive terminal so sudo can request authorization.");
        }
        let explicit_script = if let Some(val) = body.get("script") {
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
        let via_tab = tabs::parse_tab_id_value(body.get("tab"));
        let mut target_host = text_field(&body, "host").to_string();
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
                || s.scheme().is_ssh()
        }) else {
            return api_error(400, "The selected session has no SSH connection.");
        };
        let via_tab_id = Some(vid);
        let pkg = server_package_name(kind);
        let script = explicit_script.unwrap_or_else(|| self.target_install_script(kind.as_str()).0);
        // Installers for RDP and X2Go may take minutes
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

}

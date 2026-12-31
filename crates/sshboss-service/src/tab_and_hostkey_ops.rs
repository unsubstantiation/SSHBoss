//! Session tab connection, auto-reconnect, host-key cache, and pane listing handlers.

use super::*;

const MAX_KNOWN_HOSTS_BYTES: usize = 2 * 1024 * 1024;
const AUTOMATIC_RECONNECT_WITHDRAWN: &str =
    "Automatic reconnection is no longer enabled for this saved session.";

/// The text of a `known_hosts` file, or `None` when there is none.
fn read_known_hosts(path: &Path) -> Result<Option<String>, String> {
    let failed = |error: std::io::Error| format!("Cannot read ~/.ssh/known_hosts: {error}");
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    if !meta.is_file() {
        return Err("~/.ssh/known_hosts must be a regular file.".to_string());
    }
    let bytes = std::fs::File::open(path)
        .and_then(|file| sshboss_platform::read_capped(file, MAX_KNOWN_HOSTS_BYTES))
        .map_err(failed)?
        .ok_or("~/.ssh/known_hosts is too large (limit 2 MiB).")?;
    std::str::from_utf8(&bytes)
        .map(|text| Some(text.to_owned()))
        .map_err(|_| "~/.ssh/known_hosts is not UTF-8 text.".to_string())
}

/// The cleartext warning for a Telnet connection: the protocol has no
/// transport security, so the login and the session are readable on the path.
const TELNET_CLEARTEXT_WARNING: &str = "Telnet is unencrypted: the login name, the password and every byte of this session cross the network in clear text.";

/// Whether an alternate-address probe may decide fallback for this spec.
///
/// WebDAV and S3 sessions are lazy clients - connecting them performs no
/// network I/O, so the dial-failure fallback below can never learn that
/// the primary endpoint is down. A short TCP probe can, but only on a
/// direct route: behind a proxy or jump tunnel the destination is meant
/// to be unreachable from here, so refusing to probe keeps those on the
/// existing explicit Alt Connect path.
fn alt_probe_applies(spec: &sshboss_engine::url_and_raw::ParsedSiteSpec) -> bool {
    if spec.session.tunnel.is_some() {
        return false;
    }
    if spec.raw_fields.get("proxy_method")
        .is_some_and(|p| !p.is_empty() && p != "0" && !p.eq_ignore_ascii_case("none")) {
        return false;
    }
    // Telnet connects eagerly, like the SSH and FTP families, so a refused
    // primary is already definite evidence by the time the dial returns.
    let scheme = spec.session.protocol;
    scheme.is_webdav() || scheme == sshboss_types::ProtocolScheme::S3
}

/// True only when every resolved address of the primary endpoint refuses
/// the connection. That is definite proof the endpoint is not listening,
/// the same evidence standard `direct_connect_failure` applies after a
/// dial: a timeout (SYN dropped), a DNS failure or a reachable endpoint
/// proves nothing about the alternate and never triggers fallback.
async fn primary_definitely_refused(
    spec: &sshboss_engine::url_and_raw::ParsedSiteSpec,
    timeout: std::time::Duration,
) -> bool {
    let port = if spec.session.port == 0 {
        spec.session.protocol.default_port()
    } else {
        spec.session.port
    };
    match tokio::time::timeout(
        timeout,
        tokio::net::TcpStream::connect((spec.session.host.as_str(), port)),
    ).await {
        Ok(Err(error)) => error.kind() == std::io::ErrorKind::ConnectionRefused,
        _ => false,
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
        if site_name.is_none() && session_is_local(&session) {
            // Local tabs need no dialling, so they are created inline here;
            // every remote tab goes through the async dial below.
            let left = session.get("local_dir").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let right = session.get("other_local_dir").and_then(|v| v.as_str()).unwrap_or("").to_string();
            return self.create_local_tab(left, right);
        }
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
        let local = if spec.session.local_dir.is_empty() {
            self.default_local_dir()
        } else {
            match check_local_pane_directory(&spec.session.local_dir, "local_dir") {
                Ok(path) => path,
                Err(error) => return api_error(400, error),
            }
        };
        let mut tab = {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            if flag_field(&body, "automatic") {
                if !site_name.is_some_and(|name| self.may_reconnect_automatically(&root, name, &spec.session)) {
                    return api_error(409, AUTOMATIC_RECONNECT_WITHDRAWN);
                }
            }
            let mut state = self.state.lock().expect("state mutex");
            if let Some(name) = site_name {
                let automatic = flag_field(&body, "automatic");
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
            if flag_field(&body, "automatic") { state.auto_pending.insert(id); }
            TabRuntime {
                id, name: body.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&spec.session.host).to_string(),
                site_name: site_name.map(str::to_string), is_local: false, connected: false,
                local_dir: local, remote_dir: String::new(), other_local_dir: String::new(),
                observed_hostkey: String::new(), hostkey_role: String::new(), hostkey_changed: false,
                error: String::new(), spec: Some(spec), session_json: clean, remote: None,
            }
        };
        self.connect_tab(&mut tab).await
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
        // WebDAV/S3 fallback: connecting is lazy, so probe the primary
        // endpoint first and switch only on a definite refusal. The
        // selection mirrors the post-dial fallback below (runtime spec,
        // dial spec and the tab's session view all move together).
        if alt_probe_applies(&dial_spec)
            && !dial_spec.raw_fields.contains_key("sshboss_disable_fallback")
            && dial_spec.raw_fields.get("alt_fallback").is_some_and(|v| v == "1")
            && tabs::alternate_endpoint(&dial_spec).is_ok_and(|(alt_host, alt_port)| {
                alt_host != dial_spec.session.host || alt_port != dial_spec.session.port
            })
        {
            let probe_timeout = std::time::Duration::from_secs(dial_spec.timeout_secs.max(1))
                .min(std::time::Duration::from_secs(5));
            let probe = primary_definitely_refused(&dial_spec, probe_timeout);
            let refused = match &cancel {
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
                    refused = probe => refused,
                },
                None => probe.await,
            };
            if refused {
                if let Some(spec) = tab.spec.as_mut() {
                    if let Err(error) = tabs::select_alternate(spec) {
                        return api_error(400, error);
                    }
                }
                if let Err(error) = tabs::select_alternate(&mut dial_spec) {
                    return api_error(400, error);
                }
                if let Some(object) = tab.session_json.as_object_mut() {
                    object.insert("host".into(), json!(dial_spec.session.host));
                    object.insert("port".into(), json!(dial_spec.session.port));
                    object.insert("hostkey".into(), json!(""));
                }
                log_sink(&format!("Primary host refused the connection; trying alternate host {}:{}.", dial_spec.session.host, dial_spec.session.port));
            }
        }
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
        push_log(&mut state.logs, &format!("[Connection {tab_id}] {message}"), "info");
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
                let mut warnings: Vec<String> = Vec::new();
                if let Some(error) = restore_identity.and_then(|identity| {
                    if let Some((name, identity)) = identity {
                        let mut intentions = auto_reconnect::load(&config_root, self.secret_vault.as_ref())?;
                        intentions.insert(name, identity);
                        auto_reconnect::save(&config_root, self.secret_vault.as_ref(), &intentions)?;
                    }
                    Ok(())
                }).err() {
                    push_log(&mut state.logs, &format!("Auto reconnect: {error}"), "error");
                    warnings.push(error);
                }
                // Telnet has no transport security of any kind: everything,
                // the login included, crosses the network in clear text. Say
                // so in the log every time, and hand the page a warning so the
                // person sees it once per connection.
                if tab.spec.as_ref().is_some_and(|spec| spec.session.protocol == sshboss_types::ProtocolScheme::Telnet) {
                    let notice = TELNET_CLEARTEXT_WARNING.to_string();
                    push_log(&mut state.logs, &format!("[Connection {tab_id}] {notice}"), "error");
                    warnings.push(notice);
                }
                let warning = match warnings.len() {
                    0 => None,
                    _ => Some(warnings.join(" ")),
                };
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
        let now = sshboss_types::date::unix_now();
        if now > 0 {
            site.last_used = Some(now);
            store.upsert(site);
            let _ = store.save_to_dir(config_root, vault);
        }
    }

    /// Whether a saved session still asks to be reconnected without being told,
    /// and these settings are still the ones it was saved with.
    fn may_reconnect_automatically(
        &self,
        root: &Path,
        name: &str,
        session: &sshboss_types::SessionConfig,
    ) -> bool {
        let vault = self.secret_vault.as_ref();
        let Ok(store) = SessionStore::load_from_dir(root, vault) else { return false };
        let Ok(intentions) = auto_reconnect::load(root, vault) else { return false };
        store.find(name).is_some_and(|site| {
            auto_reconnect::enabled(site)
                && intentions.get(name) == Some(&auto_reconnect::Identity::of(site))
                && session.protocol == site.protocol
                && tabs::site_matches_endpoint(site, &session.host, session.port)
                && (site.username.is_empty() || session.username == site.username)
        })
    }

    pub(crate) async fn reconnect_tab_async(&self, body: Value) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No such tab") };
        let (mut tab, ended_viewer, ended_shares) = {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            let root = self.config_root();
            let mut state = self.state.lock().expect("state mutex");
            state.monitors.forget(id);
            let tab = match state.tabs.get(&id).cloned() { Some(tab) => tab, None => return api_error(400, "No such tab") };
            if tab.is_local || (flag_field(&body, "automatic") && tab.connected) {
                return ApiReply { status: 200, payload: json!({"success": true, "tab": tab.describe()}) };
            }
            if tab.spec.is_none() { return api_error(400, "Missing session settings"); }
            if flag_field(&body, "automatic") {
                let allowed = tab.site_name.as_deref().zip(tab.spec.as_ref())
                    .is_some_and(|(name, spec)| self.may_reconnect_automatically(&root, name, &spec.session));
                if !allowed { return api_error(409, AUTOMATIC_RECONNECT_WITHDRAWN); }
            }
            if !state.pending_connections.insert(id) { return api_error(409, "Connection already in progress"); }
            state.dial_cancels.insert(id, Arc::new(tokio::sync::Notify::new()));
            if let Some(name) = tab.site_name.as_ref() { state.pending_sites.insert(id, name.clone()); }
            if flag_field(&body, "automatic") { state.auto_pending.insert(id); }
            if let Some(current) = state.tabs.get_mut(&id) { current.connected = false; current.remote = None; current.error.clear(); }
            let ended_viewer = state.x2go.remove(&id);
            let ended_shares = state.x2go_shares.remove(&id);
            state.close_rdp_for_tab(id);
            (tab, ended_viewer, ended_shares)
        };
        drop(ended_viewer);
        drop(ended_shares);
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
            // the old session for every side of the tab's jobs. The automatic reconnect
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
                return api_success();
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
            return api_success();
        };
        let mut reservation = AutoReconnectReservation { state: Arc::clone(&self.state), name: name.clone(), completed: false };
        if let Some(session) = probe {
            if session.probe_connection().await == Some(false) {
                self.mark_connection_lost_if(id.unwrap(), &name, Some(&session));
            }
            self.state.lock().expect("state mutex").auto_retry_at.insert(key, std::time::Instant::now());
            reservation.completed = true;
            return api_success();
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

    /// The connected tab with this id.
    pub(crate) fn connected_tab_by_id(&self, id: Option<u64>) -> Result<TabRuntime, ApiReply> {
        id.and_then(|id| self.state.lock().expect("state mutex").tabs.get(&id).filter(|tab| tab.connected).cloned())
            .ok_or_else(|| api_error(400, "Not connected"))
    }

    /// The connected tab a request names in `tab`.
    pub(crate) fn connected_tab(&self, body: &Value) -> Result<TabRuntime, ApiReply> {
        self.connected_tab_by_id(tabs::parse_tab_id_value(body.get("tab")))
    }

    /// Same, but only for a tab that is connected to a server.
    pub(crate) fn connected_remote_tab(&self, body: &Value) -> Result<TabRuntime, ApiReply> {
        self.connected_tab(body)
            .and_then(|tab| if tab.is_local { Err(api_error(400, "Not connected")) } else { Ok(tab) })
    }

    /// The directory a request names in `key`, or the local directory of its tab.
    pub(crate) fn requested_local_dir(&self, body: &Value, key: &str) -> String {
        body.get(key)
            .and_then(Value::as_str)
            .filter(|dir| !dir.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.active_local_dir(tabs::parse_tab_id_value(body.get("tab"))))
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
        if let Err(reply) = self.require_unlocked_vault(
            &config_root,
            "Unlock the local vault before managing SSH host keys.",
        ) {
            return reply;
        }
        match sshboss_engine::hostkeys::HostKeyCache::load(&config_root, self.secret_vault.as_ref()) {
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
        if let Err(reply) = self.require_unlocked_vault(
            &config_root,
            "Unlock the local vault before managing SSH host keys.",
        ) {
            return reply;
        }
        let mut cache = match sshboss_engine::hostkeys::HostKeyCache::load(&config_root, self.secret_vault.as_ref()) {
            Ok(cache) => cache,
            Err(error) => return api_error(500, error),
        };
        let action = text_field(&body, "action");
        match action {
            "add" => {
                let host = text_field(&body, "host").trim();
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
                let mut key_type = text_field(&body, "key_type")
                    .trim()
                    .to_string();
                let raw_fp = text_field(&body, "fingerprint")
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
                if let Err(error) = cache.save(&config_root, self.secret_vault.as_ref()) {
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
                    let host = text_field(&body, "host").trim();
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
                let key_type = text_field(&body, "key_type").trim();
                if key_type.is_empty() {
                    return api_error(400, "Specify host_port and key_type to delete.");
                }
                if !cache.remove(&host_port, key_type) {
                    return api_error(404, "Cached SSH host key not found.");
                }
                if let Err(error) = cache.save(&config_root, self.secret_vault.as_ref()) {
                    return api_error(500, error);
                }
                ApiReply {
                    status: 200,
                    payload: json!({"success": true, "entries": Self::hostkey_entries_json(&cache)}),
                }
            }
            "clear" => {
                cache.clear();
                if let Err(error) = cache.save(&config_root, self.secret_vault.as_ref()) {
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
                    match read_known_hosts(&kh_path) {
                        Ok(Some(text)) => text,
                        Ok(None) => return api_error(404, "No ~/.ssh/known_hosts file was found."),
                        Err(error) => return api_error(400, error),
                    }
                };
                let (imported, skipped) = match cache.import_openssh_known_hosts(&text) {
                    Ok(counts) => counts,
                    Err(error) => return api_error(400, error),
                };
                if imported > 0 {
                    if let Err(error) = cache.save(&config_root, self.secret_vault.as_ref()) {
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
        let (note, ended, ended_viewer, ended_shares) = {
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
            let ended_viewer = state.x2go.remove(&tab_id);
            let ended_shares = state.x2go_shares.remove(&tab_id);
            state.close_rdp_for_tab(tab_id);
            (format!("[Session] {name}: {}", REASON.to_lowercase()), ended, ended_viewer, ended_shares)
        };
        drop(ended_viewer);
        drop(ended_shares);
        drop(ended);
        self.add_log(&note, "error");
    }

    pub(crate) fn handle_status(&self) -> ApiReply {
        let g = self.state.lock().expect("state mutex");
        let roots = self.local_fs.list_roots().unwrap_or_default();
        let tabs: Vec<sshboss_types::TabSummary> = g.tabs.values().map(|t| t.describe()).collect();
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
            supported_encodings: sshboss_engine::text_mode::SUPPORTED_ENCODINGS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            external_editor_supported: self.desktop_spawn_allowed
                && gui_os::supports_external_desktop_editor(),
            protocol_default_ports: sshboss_types::ProtocolScheme::ALL
                .into_iter()
                .map(|protocol| (protocol.as_str().to_string(), protocol.default_port()))
                .collect(),
        })
    }

    pub(crate) fn handle_pane_filter(&self, body: Value) -> ApiReply {
        let filter = text_field(&body, "filter");
        if filter.len() > 4096 {
            return api_error(400, "Pane filter exceeds the 4096-byte limit.");
        }
        let Some(entries) = body.get("entries").and_then(Value::as_array) else {
            return api_error(400, "Pane filter entries must be a list.");
        };
        if entries.len() > 20_000 {
            return api_error(413, "Pane filter contains too many entries.");
        }
        let explicit_mask = body.get("mode").and_then(Value::as_str) == Some("mask");
        let use_mask = explicit_mask || filter.chars().any(|ch| matches!(ch, '*' | '?' | '|' | ';' | ','));
        // A mask that does not parse, such as one being typed, matches nothing.
        let mask = sshboss_engine::filemask::FileMask::parse(filter).ok();
        let needle = filter.to_lowercase();
        let matches = entries.iter().map(|entry| {
            let name = text_field(entry, "name");
            if use_mask {
                mask.as_ref().is_some_and(|mask| mask.selects_name(name, flag_field(entry, "is_dir")))
            } else {
                name.to_lowercase().contains(&needle)
            }
        }).collect::<Vec<_>>();
        ApiReply::ok(json!({"success": true, "matches": matches}))
    }

    pub(crate) fn handle_local_roots(&self) -> ApiReply {
        match self.local_fs.list_roots() {
            Ok(roots) => ApiReply::ok(LocalRootsResponse { roots }),
            Err(e) => api_error(500, e.to_string()),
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
            Err(e) => return api_error(400, e),
        };
        self.read_local_editor_file(&resolved, query)
    }

    /// The editor's view of a local file, or only its metadata with `stat=1`. A
    /// granted document reads through the bridge; a plain path is read directly.
    fn read_local_editor_file(&self, resolved: &str, query: &BTreeMap<String, String>) -> ApiReply {
        let encoding = query.get("encoding").map(String::as_str);
        let saf = is_saf_path(resolved);
        let answer = if query.get("stat").is_some_and(|v| v == "1") {
            if saf { ops::stat_local_text_file_via_fs(self.local_fs.as_ref(), resolved) } else { ops::stat_local_text_file(Path::new(resolved)) }
                .map(|info| json!({"success": true, "path": resolved, "info": info}))
        } else {
            if saf {
                ops::read_local_text_file_via_fs_encoded(self.local_fs.as_ref(), resolved, ops::MAX_GUI_EDIT_BYTES, encoding)
            } else {
                ops::read_local_text_file_encoded(Path::new(resolved), ops::MAX_GUI_EDIT_BYTES, encoding)
            }
            .map(|(content, info)| json!({"success": true, "path": resolved, "content": content, "info": info}))
        };
        match answer {
            Ok(payload) => ApiReply { status: 200, payload },
            Err(error) => api_error(400, error),
        }
    }

    /// Lists the right pane of a local-to-local tab.
    pub(crate) fn list_other_pane(&self, tab: &TabRuntime, path: &str) -> ApiReply {
        let requested = if path.is_empty() { tab.other_local_dir.as_str() } else { path };
        let resolved = match resolve_local_path_for_list(requested) {
            Ok(path) => path,
            Err(error) => return api_error(400, error),
        };
        match self.local_fs.list_dir(&resolved) {
            Ok(entries) => {
                if let Some(current) = self.state.lock().expect("m").tabs.get_mut(&tab.id) {
                    current.other_local_dir = resolved.clone();
                }
                ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "entries": entries})}
            }
            Err(error) => api_error(400, error.to_string()),
        }
    }

    /// Reads a file of the right pane of a local-to-local tab, named by its leaf
    /// or by the full path the editor built from the listing.
    pub(crate) fn read_other_pane_file(&self, tab: &TabRuntime, query: &BTreeMap<String,String>) -> ApiReply {
        let path = query.get("path").map(String::as_str).unwrap_or("");
        if path.is_empty() { return api_error(400, "No file given"); }
        match resolve_editor_local_path(&tab.other_local_dir, path) {
            Ok(resolved) => self.read_local_editor_file(&resolved, query),
            Err(error) => api_error(400, error),
        }
    }

    /// Identity of a local destination (native path or granted folder), or
    /// `None` when it cannot be read as present.

    pub(crate) fn handle_open_local_tab(&self, body: Value) -> ApiReply {
        let req = parse_api_request::<OpenLocalTabRequest>(body);
        self.create_local_tab(req.local_dir, req.other_local_dir)
    }

    pub(crate) fn create_local_tab(&self, left_raw: String, right_raw: String) -> ApiReply {
        let left = match check_local_pane_directory(&left_raw, "local_dir") {
            Ok(p) => p, Err(e) => return api_error(400, e),
        };
        let right = match check_local_pane_directory(&right_raw, "other_local_dir") {
            Ok(p) => p, Err(e) => return api_error(400, e),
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
        let ended_viewer = g.x2go.remove(&tab_id);
        let ended_shares = g.x2go_shares.remove(&tab_id);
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
        drop(ended_shares);
        for entry in closed_edits {
            entry.closed.store(true, std::sync::atomic::Ordering::Release);
            if let Some(dir) = entry.staged_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        api_success()
    }
    pub(crate) fn handle_tabs_select(&self, body: Value) -> ApiReply {
        let tab_id = parse_api_request::<TabIdRequest>(body).tab;
        let mut g = self.state.lock().expect("m");
        if let Some(id) = tab_id {
            if g.tabs.contains_key(&id) { g.active_tab_id = Some(id); return ApiReply{ status: 200, payload: json!({"success": true, "tab": g.tabs.get(&id).unwrap().describe()})}; }
        }
        api_error(400, "No such tab")
    }

}

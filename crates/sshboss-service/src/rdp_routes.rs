//! In-app RDP viewer routes, with each bridge bound to a tab and generation.
//! A requested SSH route must never fall back to a direct connection.
use super::*;
use std::time::Duration;
use sshboss_proto::rdp_connector::{
    apply_desktop_options, desktop_config, negotiate_with_channels, NegotiateFailure, RdpAudioPlayback, RdpChannelOptions, RdpDriveMapping, RdpUdpRequest,
    MAX_RDP_PIXELS,
};
use sshboss_engine::url_and_raw::ParsedSiteSpec;
use sshboss_proto::remote_desktop::DesktopOptions;
use sshboss_types::ProtocolScheme;
use sshboss_proto::rdp_session::RdpSession;
use sshboss_proto::rdp_transport::{self, RdpRoute};

const MAX_RDP_VIEWERS: usize = 2;
const FRAME_CHUNK_BYTES: usize = 512 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const NEGOTIATE_TIMEOUT: Duration = Duration::from_secs(45);

fn take_text(body: &mut Value, field: &str, max: usize) -> Option<String> {
    match body.as_object_mut()?.remove(field)? {
        Value::String(value) if value.len() <= max => Some(value),
        _ => None,
    }
}

fn valid_request_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl CommanderService {
    /// Cancel only the matching attempt, never a later viewer on the same tab.
    pub(crate) fn rdp_cancel(&self, body: Value) -> ApiReply {
        let Some(tab) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "Invalid tab."); };
        let Some(request_id) = body.get("request_id").and_then(Value::as_str).filter(|id| valid_request_id(id)) else {
            return api_error(400, "Invalid RDP request identifier.");
        };
        let state = self.state.lock().expect("state mutex");
        let pending = state.rdp_pending.get(&tab).filter(|entry| entry.request_id.as_deref() == Some(request_id));
        if let Some(pending) = pending { pending.cancel.send_replace(true); }
        ApiReply { status: 200, payload: json!({"success": true, "cancelled": pending.is_some()}) }
    }

    /// Open an explicitly requested NLA or verified TLS-only session. The
    /// password is supplied for this attempt and is never included in
    /// responses or logs; an empty password reuses the tab's saved site
    /// password for the same identity. With `save_password: true` a typed
    /// password is stored for the tab's saved site once the connection
    /// succeeds, and only while the site still matches that session. A save
    /// failure is reported in the answer, never by failing the open.
    /// SSH routes use an already authenticated tab; failures do not fall back
    /// to direct.
    pub(crate) async fn rdp_open(&self, mut body: Value) -> ApiReply {
        let Some(tab_id) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "No active tab."); };
        let Some(host) = take_text(&mut body, "host", 253).filter(|s| !s.is_empty()) else { return api_error(400, "Invalid RDP host."); };
        let Some(username) = take_text(&mut body, "username", 512).filter(|s| !s.is_empty()) else { return api_error(400, "RDP username required."); };
        // The typed password is used for this attempt only; it is never
        // stored unless the request explicitly asks for it, and never
        // included in responses or logs. An empty field may reuse the
        // tab's saved RDP site password for the same identity.
        let password = match body.as_object_mut().and_then(|object| object.remove("password")) {
            Some(Value::String(value)) if value.len() <= 4096 => value,
            _ => return api_error(400, "RDP password required."),
        };
        let typed_password_empty = password.is_empty();
        let mut password = zeroize::Zeroizing::new(password);
        let request_save_password = match body.get("save_password") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return api_error(400, "Invalid RDP save password setting."),
        };
        // Only a password the user just typed can be stored; reusing the
        // stored one saves nothing new.
        let save_requested = request_save_password && !typed_password_empty;
        let domain = match body.get("domain") {
            None | Some(Value::Null) => None,
            Some(_) => match take_text(&mut body, "domain", 512) {
                Some(value) if value.is_empty() => None,
                Some(value) => Some(value),
                None => return api_error(400, "Invalid RDP domain."),
            },
        };
        let port = match body.get("port") {
            None | Some(Value::Null) => 3389,
            Some(value) => match value.as_u64().and_then(|n| u16::try_from(n).ok()).filter(|n| *n != 0) {
                Some(port) => port, None => return api_error(400, "Invalid RDP port."),
            },
        };
        // Absent dimensions fall back to the saved site size once the tab's
        // raw fields are known; malformed present values are refused here.
        let dimension = |field: &str| -> Result<Option<u32>, ApiReply> {
            match body.get(field) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Number(n)) => match n.as_u64().and_then(|v| u32::try_from(v).ok()).filter(|v| *v > 0) {
                    Some(value) => Ok(Some(value)),
                    None => Err(api_error(400, "Invalid or excessive RDP desktop dimensions.")),
                },
                Some(_) => Err(api_error(400, "Invalid or excessive RDP desktop dimensions.")),
            }
        };
        let body_width = match dimension("width") { Ok(v) => v, Err(reply) => return reply };
        let body_height = match dimension("height") { Ok(v) => v, Err(reply) => return reply };
        // When both dimensions are present they are bounded before any tab
        // lookup or connection attempt, as before; a lone absent dimension
        // falls back to the saved site size and is bounded once resolved.
        if let (Some(width), Some(height)) = (body_width, body_height) {
            if width > 8192 || height > 8192 || u64::from(width) * u64::from(height) > u64::from(MAX_RDP_PIXELS) {
                return api_error(400, "Invalid or excessive RDP desktop dimensions.");
            }
        }
        let tls_only = match body.get("tls_only") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            _ => return api_error(400, "Invalid RDP security mode."),
        };
        let body_security = match body.get("security") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                let security = value.trim().to_ascii_lowercase();
                if matches!(security.as_str(), "auto" | "nla" | "tls" | "rdp" | "ext") {
                    Some(security)
                } else {
                    return api_error(400, "Invalid RDP security mode.");
                }
            }
            Some(_) => return api_error(400, "Invalid RDP security mode."),
        };
        let body_remote_app = match body.get("remote_app") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                match sshboss_proto::remote_desktop::valid_remote_app_program(value) {
                    Some(program) => Some(program),
                    None => return api_error(400, "Invalid RDP RemoteApp program."),
                }
            }
            Some(_) => return api_error(400, "Invalid RDP RemoteApp program."),
        };
        let body_color_depth = match body.get("color_depth") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) if n.as_u64().is_some_and(|v| matches!(v, 8 | 15 | 16 | 24 | 32)) => Some(n.as_u64().unwrap() as u8),
            Some(_) => return api_error(400, "Invalid RDP color depth."),
        };
        let via_ssh = match body.get("via_ssh") {
            None => false,
            Some(Value::Bool(value)) => *value,
            _ => return api_error(400, "Invalid RDP SSH route."),
        };
        let ca = match body.get("ca_pem") {
            None | Some(Value::Null) => None,
            Some(_) => match take_text(&mut body, "ca_pem", 65_536) {
                Some(value) => Some(value.into_bytes()),
                None => return api_error(400, "Invalid RDP CA bundle."),
            },
        };
        let request_id = match body.get("request_id") {
            None => None,
            Some(Value::String(value)) if valid_request_id(value) => Some(value.clone()),
            _ => return api_error(400, "Invalid RDP request identifier."),
        };
        // Optional per-open channel overrides; site raw settings are the
        // default when a field is absent.
        let body_audio_mode = match body.get("audio_mode") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v <= 3) => Some(n.as_u64().unwrap() as u8),
            _ => return api_error(400, "Invalid RDP audio mode."),
        };
        let body_bool = |field: &str, error: &'static str| -> Result<Option<bool>, ApiReply> {
            match body.get(field) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Bool(value)) => Ok(Some(*value)),
                _ => Err(api_error(400, error)),
            }
        };
        let body_clipboard = match body_bool("clipboard", "Invalid RDP clipboard setting.") { Ok(v) => v, Err(reply) => return reply };
        let body_drives = match body_bool("drive_redirection", "Invalid RDP drive redirection setting.") { Ok(v) => v, Err(reply) => return reply };
        let body_capture = match body_bool("audio_capture", "Invalid RDP audio capture setting.") { Ok(v) => v, Err(reply) => return reply };
        let body_compression = match body_bool("compression", "Invalid RDP compression setting.") { Ok(v) => v, Err(reply) => return reply };
        let body_fullscreen = match body_bool("fullscreen", "Invalid RDP fullscreen setting.") { Ok(v) => v, Err(reply) => return reply };
        let (cancel, mut cancelled) = tokio::sync::watch::channel(false);
        let (ssh, raw_fields, route_warning, tab_spec, tab_site) = {
            let mut state = self.state.lock().expect("state mutex");
            state.rdp.retain(|_, entry| !entry.bridge.is_finished());
            if state.rdp.contains_key(&tab_id) || state.rdp_pending.contains_key(&tab_id) {
                return api_error(409, "An RDP viewer is already open or starting for this tab.");
            }
            if state.rdp.len() + state.rdp_pending.len() >= MAX_RDP_VIEWERS {
                return api_error(409, "Too many RDP viewers are open or starting.");
            }
            let Some(tab) = state.tabs.get(&tab_id) else { return api_error(400, "No such tab."); };
            let raw_fields = tab.spec.as_ref().map(|spec| spec.raw_fields.clone()).unwrap_or_default();
            let tab_spec = tab.spec.clone();
            let tab_site = tab.site_name.clone();
            let configured_jump = tab.spec.as_ref().and_then(|spec| spec.session.tunnel.as_ref())
                .is_some_and(|tunnel| tunnel.enabled && !tunnel.host.trim().is_empty());
            let configured_proxy = tab.spec.as_ref().and_then(|spec| spec.raw_fields.get("proxy_method"))
                .is_some_and(|method| !matches!(method.trim().to_ascii_lowercase().as_str(), "" | "none" | "0"));
            // A direct connection bypasses any configured jump host/proxy.
            // That is allowed on explicit request, but never silently: the
            // bypass is logged at error level and returned to the viewer.
            let route_warning = if via_ssh {
                None
            } else if configured_jump && configured_proxy {
                Some("This connection bypasses the configured SSH jump host and proxy, and connects directly.".to_string())
            } else if configured_jump {
                Some("This connection bypasses the configured SSH jump host, and connects directly.".to_string())
            } else if configured_proxy {
                Some("This connection bypasses the configured proxy, and connects directly.".to_string())
            } else {
                None
            };
            let ssh = if via_ssh {
                let Some(ssh) = tab.remote.as_ref().filter(|_| tab.connected)
                    .and_then(|remote| remote.rdp_ssh_connection()) else {
                    return api_error(400, "A connected SSH session is required for RDP tunneling.");
                };
                Some(ssh)
            } else { None };
            state.rdp_pending.insert(tab_id, RdpPending { cancel: cancel.clone(), request_id });
            (ssh, raw_fields, route_warning, tab_spec, tab_site)
        };
        let _reservation = RdpOpenReservation { state: self.state.clone(), tab: tab_id, cancel: cancel.clone() };
        // An empty password field reuses the tab's saved RDP site password,
        // but only for the exact identity the viewer asked for. A locked
        // vault or a changed site leaves nothing to reuse.
        if password.is_empty() {
            let _guard = self.session_key_lock.lock().expect("session key lock");
            let stored = tab_spec.as_ref().and_then(|spec| {
                let store = SessionStore::load_from_dir(&self.config_root(), self.secret_vault.as_ref()).ok()?;
                saved_rdp_password(spec, tab_site.as_deref(), &store, &host, port, &username)
            });
            let Some(stored) = stored else { return api_error(400, "RDP password required."); };
            password = zeroize::Zeroizing::new(stored);
        }
        // Channel options: per-open body overrides win over site raw settings.
        let site_opts = DesktopOptions::from_raw_fields(&raw_fields);
        let channels = RdpChannelOptions {
            clipboard: body_clipboard.or(site_opts.clipboard).unwrap_or(true),
            audio_playback: RdpAudioPlayback::from_setting(body_audio_mode.or(site_opts.audio_mode)),
            audio_capture: body_capture.unwrap_or(site_opts.audio_capture),
            drives: rdp_drive_mappings(&site_opts, body_drives.unwrap_or(site_opts.drive_redirection)),
            egfx: true,
        };
        let channel_summary = (
            channels.clipboard,
            channels.audio_playback,
            channels.audio_capture,
            channels.drives.len(),
            channels.egfx,
        );
        // Saved site options are the defaults; explicit per-open fields win.
        // Dimensions fall back body -> site -> refusal, never to a silent
        // backend-invented size.
        let (Some(width), Some(height)) = (body_width.or(site_opts.width), body_height.or(site_opts.height)) else {
            return api_error(400, "Invalid or excessive RDP desktop dimensions.");
        };
        if width > 8192 || height > 8192 || u64::from(width) * u64::from(height) > u64::from(MAX_RDP_PIXELS) {
            return api_error(400, "Invalid or excessive RDP desktop dimensions.");
        }
        let (Ok(width), Ok(height)) = (u16::try_from(width), u16::try_from(height)) else {
            return api_error(400, "Invalid or excessive RDP desktop dimensions.");
        };
        let domain = domain.or_else(|| site_opts.domain.clone());
        let security_mode = match resolve_rdp_security_mode(body_security.as_deref().or(site_opts.security.as_deref()), tls_only) {
            Ok(value) => value,
            Err(error) => return api_error(400, error),
        };
        if let Some(warning) = security_mode.warning() {
            // The service log has no warning level; an unencrypted connection
            // is logged at error level so it is not missed.
            self.add_log(&format!("RDP open for {host}:{port}: {warning}"), "error");
        }
        if let Some(warning) = &route_warning {
            self.add_log(&format!("RDP open for {host}:{port}: {warning}"), "error");
        }
        let remote_app_program = body_remote_app.or_else(|| site_opts.remote_app.clone());
        let remote_app_requested = remote_app_program.is_some();
        let color_depth = body_color_depth.or(site_opts.color_depth);
        let compression = body_compression.unwrap_or(site_opts.compression);
        let fullscreen = body_fullscreen.unwrap_or(site_opts.fullscreen);
        let display_host = host.clone();
        let request_host = host.clone();
        let request_username = username.clone();
        let connect_password = password.clone();
        let connect = async move {
            const MAX_REDIRECTS: u32 = 2;
            let mut current_host = host.clone();
            let mut current_username = username.clone();
            let mut current_domain = domain.clone();
            let mut redirect = None;
            let mut redirects_followed = 0u32;
            loop {
                let route = match &ssh {
                    Some(ssh) => RdpRoute::Ssh(ssh.clone()),
                    None => RdpRoute::Direct,
                };
                let stream = rdp_transport::connect(&current_host, port, route, CONNECT_TIMEOUT)
                    .await
                    .map_err(NegotiateFailure::Failed)?;
                let mut config = desktop_config(
                    current_username.clone(),
                    connect_password.as_str().to_owned(),
                    current_domain.clone(),
                    width,
                    height,
                );
                match security_mode {
                    RdpSecurityMode::Tls => {
                        config.enable_tls = true;
                        config.enable_credssp = false;
                        config.autologon = true;
                    }
                    RdpSecurityMode::Rdstls => {
                        config.enable_tls = true;
                        config.enable_credssp = false;
                        config.autologon = true;
                    }
                    RdpSecurityMode::Standard => {
                        config.enable_tls = false;
                        config.enable_credssp = false;
                        config.enable_standard_rdp_security = true;
                        config.autologon = true;
                    }
                    RdpSecurityMode::Credssp => {}
                }
                channels.apply(&mut config);
                apply_desktop_options(&mut config, color_depth, compression);
                if let Some(program) = &remote_app_program {
                    sshboss_proto::rdp_connector::apply_remote_app(&mut config, program);
                }
                // The reliable-UDP sideband dials the primary connection's
                // exact TCP peer, so it is offered only on direct routes with
                // a TLS-protected primary (never over an SSH channel, never
                // under unencrypted standard RDP security). The connector
                // additionally requires an attached dynamic-channel container.
                let multitransport = if ssh.is_none() && security_mode != RdpSecurityMode::Standard {
                    stream.peer_addr().map(|peer| RdpUdpRequest {
                        peer,
                        server_name: stream.server_name().to_owned(),
                    })
                } else {
                    None
                };
                match negotiate_with_channels(stream, config, &channels, redirect.as_ref(), security_mode == RdpSecurityMode::Rdstls, multitransport, ca.as_deref(), NEGOTIATE_TIMEOUT).await {
                    Ok(connection) => return Ok((connection, redirects_followed, current_host)),
                    Err(NegotiateFailure::Redirected(next)) => {
                        if redirects_followed >= MAX_REDIRECTS {
                            return Err(NegotiateFailure::Failed(sshboss_proto::ProtoError::Transport(
                                "RDP server redirected the connection too many times.".into(),
                            )));
                        }
                        redirects_followed += 1;
                        if let Some(user) = &next.username {
                            if !user.is_empty() {
                                current_username = user.clone();
                            }
                        }
                        if let Some(dom) = &next.domain {
                            current_domain = Some(dom.clone());
                        }
                        if let Some(target) = &next.target_host {
                            if !target.is_empty() {
                                current_host = target.clone();
                            }
                        }
                        redirect = Some(*next);
                    }
                    Err(failure) => return Err(failure),
                }
            }
        };
        let (mut connection, redirects_followed, final_host) = tokio::select! {
            biased;
            _ = cancelled.changed() => return api_error(409, "The RDP connection was cancelled."),
            result = connect => match result {
                Ok(value) => value,
                Err(NegotiateFailure::Failed(error)) => return api_error(400, error.to_string()),
                Err(NegotiateFailure::Redirected(redirect)) => return api_error(400, format!("RDP server redirected the session to {} (session {}).", redirect.target_host.as_deref().unwrap_or("the same server"), redirect.session_id)),
            },
        };
        if redirects_followed > 0 {
            self.add_log(
                &format!("RDP followed {redirects_followed} server redirection(s); connected to {final_host}:{port}"),
                "info",
            );
        }
        self.add_log(
            &format!(
                "RDP channels for {display_host}:{port}: clipboard={}, audio={:?}, capture={}, drives={}, egfx={}",
                channel_summary.0, channel_summary.1, channel_summary.2, channel_summary.3, channel_summary.4
            ),
            "info",
        );
        self.add_log(
            &format!(
                "RDP options for {display_host}:{port}: security={}, color_depth={}, compression={}, fullscreen={}, size={}x{}, remote_app={}",
                security_mode.payload_name(),
                color_depth.map(|depth| depth.to_string()).unwrap_or_else(|| "default".into()),
                compression,
                fullscreen,
                width,
                height,
                remote_app_requested
            ),
            "info",
        );
        let unicode_input = connection.supports_unicode_input();
        let actual = connection.result.desktop_size;
        if u32::from(actual.width) * u32::from(actual.height) > MAX_RDP_PIXELS {
            return api_error(400, "The server selected an excessive RDP desktop size.");
        }
        let outbound = rdp_bridge::RdpOutbound {
            clipboard: connection.take_clipboard_messages(),
            dvc: connection.take_dvc_messages(),
        };
        let bridge = rdp_bridge::RdpBridge::start(RdpSession::new(connection), outbound);
        let registration = {
            let mut state = self.state.lock().expect("state mutex");
            let still_pending = state.rdp_pending.get(&tab_id).is_some_and(|current| current.cancel.same_channel(&cancel));
            if *cancel.borrow() || !still_pending || !state.tabs.contains_key(&tab_id) || state.rdp.contains_key(&tab_id) {
                Err(bridge)
            } else if let Some(next) = state.rdp_next_generation.checked_add(1) {
                state.rdp_next_generation = next;
                let generation = next.to_string();
                state.rdp.insert(tab_id, RdpRegistered { generation: generation.clone(), bridge, frame: None });
                Ok(generation)
            } else {
                Err(bridge)
            }
        };
        let generation = match registration {
            Ok(generation) => generation,
            Err(bridge) => {
                bridge.close().await;
                return api_error(409, "The tab changed while RDP was connecting.");
            }
        };
        // The connection is proven before the typed password is kept. A tab
        // without a saved site (or a request that did not ask) stores nothing,
        // and a failure here never discards the connection that just opened:
        // the answer reports whether the password was saved.
        let (password_saved, password_save_error) = if save_requested {
            match self.persist_rdp_password(tab_id, &request_host, port, &request_username, password.as_str()) {
                Ok(()) => (true, None),
                Err(error) => (false, Some(error)),
            }
        } else {
            (false, None)
        };
        ApiReply { status: 200, payload: json!({ "success": true, "tab": tab_id, "generation": generation,
            "width": actual.width, "height": actual.height, "unicode_input": unicode_input, "chunk_bytes": FRAME_CHUNK_BYTES,
            "redirects_followed": redirects_followed,
            "security": security_mode.payload_name(), "security_warning": security_mode.warning(),
            "route_warning": route_warning.clone(),
            "remote_app": remote_app_requested,
            "password_saved": password_saved,
            "password_save_error": password_save_error,
            "color_depth": color_depth, "compression": compression, "fullscreen": fullscreen,
            "channels": { "clipboard": channel_summary.0, "audio_playback": format!("{:?}", channel_summary.1).to_lowercase(),
                "audio_capture": channel_summary.2, "drives": channel_summary.3, "egfx": channel_summary.4 } }) }
    }

    /// Store the password of a successful RDP open for the tab's saved site.
    /// Only the connected identity may receive it: the saved site must still
    /// be an RDP site for the same endpoint, user name and protocol as both
    /// the tab's connection and the viewer's request. A stored secret the
    /// current vault key could not read is replaced by the one that just
    /// connected.
    fn persist_rdp_password(
        &self,
        tab_id: u64,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        let (spec, site_name, config_root) = {
            let state = self.state.lock().expect("state mutex");
            let Some(tab) = state.tabs.get(&tab_id) else {
                return Err("The saved site no longer exists.".to_string());
            };
            let Some(spec) = tab.spec.clone() else {
                return Err("Only a saved site can store the RDP password.".to_string());
            };
            let Some(site_name) = tab.site_name.clone() else {
                return Err("Only a saved site can store the RDP password.".to_string());
            };
            (spec, site_name, state.config_root.clone())
        };
        let _guard = self.session_key_lock.lock().expect("session key lock");
        match self.secret_vault.status(&config_root) {
            Ok("unlocked") => {}
            Ok(_) => return Err("Unlock the local vault before saving the RDP password.".to_string()),
            Err(error) => return Err(error.to_string()),
        }
        let mut store = SessionStore::load_from_dir(&config_root, self.secret_vault.as_ref())?;
        let mut site = store.find(&site_name).cloned().ok_or("The saved site no longer exists.")?;
        if spec.session.protocol != ProtocolScheme::Rdp
            || site.protocol != ProtocolScheme::Rdp
            || site.protocol != spec.session.protocol
            || !tabs::site_matches_endpoint(&site, host, port)
            || !tabs::site_matches_endpoint(&site, &spec.session.host, spec.session.port)
            || site.username != username
            || site.username != spec.session.username
        {
            return Err("The saved site no longer matches the connected RDP session.".to_string());
        }
        site.password = Some(password.to_string());
        site.password_raw = None;
        site.password_error = None;
        store.upsert(site);
        store.save_to_dir(&config_root, self.secret_vault.as_ref())?;
        // Keep the tab's redacted session view honest for the next status
        // request; the flag is not a secret and never carries the password.
        {
            let mut state = self.state.lock().expect("state mutex");
            if let Some(tab) = state.tabs.get_mut(&tab_id) {
                if tab.site_name.as_deref() == Some(site_name.as_str()) {
                    if let Some(object) = tab.session_json.as_object_mut() {
                        object.insert("has_password".into(), json!(true));
                    }
                }
            }
        }
        self.add_log(&format!("Saved the RDP password for {site_name}"), "success");
        Ok(())
    }

    /// Retrieve an ordered slice of one complete framebuffer. Each call is
    /// bounded; a missing/replayed chunk fails rather than mixing frame data.
    pub(crate) fn rdp_poll(&self, query: &BTreeMap<String, String>) -> ApiReply {
        let Some(tab) = query.get("tab").and_then(|s| s.parse::<u64>().ok()) else { return api_error(400, "Invalid tab."); };
        let requested_offset = match query.get("offset") {
            Some(value) => match value.parse::<usize>() { Ok(value) => value, Err(_) => return api_error(400, "Invalid RDP frame offset.") },
            None => 0,
        };
        let requested_sequence = match query.get("sequence") {
            Some(value) => match value.parse::<u64>() { Ok(value) => Some(value), Err(_) => return api_error(400, "Invalid RDP frame sequence.") },
            None => None,
        };
        let mut state = self.state.lock().expect("state mutex");
        let Some(entry) = state.rdp.get_mut(&tab).filter(|entry| query.get("generation") == Some(&entry.generation)) else {
            return api_error(400, "RDP viewer is not open.");
        };
        if entry.frame.is_none() {
            if requested_offset != 0 || requested_sequence.is_some() { return api_error(409, "RDP frame is no longer available."); }
            match entry.bridge.poll() {
                Ok(Some(frame)) => entry.frame = Some(RdpFrameTransfer { frame, offset: 0 }),
                Ok(None) => return ApiReply { status: 200, payload: json!({"success": true, "frame": null}) },
                Err(error) => return api_error(400, error),
            }
        } else {
            // Renew the lease without removing another queued frame while the
            // caller is still assembling this one.
            entry.bridge.renew_lease();
        }
        let transfer = entry.frame.as_mut().expect("frame initialized");
        if requested_offset != transfer.offset || (transfer.offset != 0 && requested_sequence != Some(transfer.frame.sequence)) {
            return api_error(409, "RDP frame chunk is out of order.");
        }
        let start = transfer.offset;
        let end = start.saturating_add(FRAME_CHUNK_BYTES).min(transfer.frame.pixels.len());
        let payload = json!({ "sequence": transfer.frame.sequence, "width": transfer.frame.width, "height": transfer.frame.height,
            "offset": start, "total": transfer.frame.pixels.len(), "data": BASE64_STD.encode(&transfer.frame.pixels[start..end]), "complete": end == transfer.frame.pixels.len(),
            "cursor_hidden": transfer.frame.cursor_hidden });
        transfer.offset = end;
        if end == transfer.frame.pixels.len() { entry.frame = None; }
        ApiReply { status: 200, payload: json!({"success": true, "frame": payload}) }
    }

    pub(crate) async fn rdp_input(&self, body: Value) -> ApiReply {
        let Some(tab) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "Invalid tab."); };
        let handle = {
            let state = self.state.lock().expect("state mutex");
            state.rdp.get(&tab).filter(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str()))
                .map(|entry| entry.bridge.input())
        };
        let Some(handle) = handle else { return api_error(400, "RDP viewer is not open."); };
        let result = if body.get("release").and_then(Value::as_bool) == Some(true) {
            handle.release().await
        } else if let Some(event) = body.get("event") {
            handle.send(event).await
        } else { return api_error(400, "Invalid RDP input event."); };
        match result { Ok(()) => api_success(), Err(error) => api_error(400, error) }
    }

    pub(crate) async fn rdp_close(&self, body: Value) -> ApiReply {
        let Some(tab) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "Invalid tab."); };
        let bridge = {
            let mut state = self.state.lock().expect("state mutex");
            if !state.rdp.get(&tab).is_some_and(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str())) {
                return api_error(400, "RDP viewer is not open.");
            }
            state.rdp.remove(&tab).map(|entry| entry.bridge)
        };
        if let Some(bridge) = bridge { bridge.close().await; }
        api_success()
    }

    /// Ask the server for a new desktop size over the Display Control
    /// channel. `applied:false` means the channel was not ready yet; the
    /// attempt and outcome are logged by the session layer.
    pub(crate) async fn rdp_resize(&self, body: Value) -> ApiReply {
        let Some(tab) = tabs::parse_tab_id_value(body.get("tab")) else { return api_error(400, "Invalid tab."); };
        let dimension = |field: &str| body.get(field).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).filter(|n| (1..=8192).contains(n));
        let (Some(width), Some(height)) = (dimension("width"), dimension("height")) else {
            return api_error(400, "Invalid RDP resize dimensions.");
        };
        let handle = {
            let state = self.state.lock().expect("state mutex");
            state.rdp.get(&tab).filter(|entry| body.get("generation").and_then(Value::as_str) == Some(entry.generation.as_str()))
                .map(|entry| entry.bridge.input())
        };
        let Some(handle) = handle else { return api_error(400, "RDP viewer is not open."); };
        match handle.resize(width, height).await {
            Ok(applied) => ApiReply { status: 200, payload: json!({ "success": true, "applied": applied }) },
            Err(error) => api_error(400, error),
        }
    }
}

/// The stored password of the tab's saved RDP site, only for the exact
/// identity the viewer is connecting to. A form override or a later site
/// edit must not redirect the secret.
fn saved_rdp_password(
    spec: &ParsedSiteSpec,
    site_name: Option<&str>,
    store: &SessionStore,
    host: &str,
    port: u16,
    username: &str,
) -> Option<String> {
    let site = store.find(site_name?)?;
    if spec.session.protocol != ProtocolScheme::Rdp
        || site.protocol != ProtocolScheme::Rdp
        || site.protocol != spec.session.protocol
        || !tabs::site_matches_endpoint(site, host, port)
        || !tabs::site_matches_endpoint(site, &spec.session.host, spec.session.port)
        || site.username != username
        || site.username != spec.session.username
        || site.password_error.is_some()
    {
        return None;
    }
    site.password.clone().filter(|password| !password.is_empty())
}

/// Resolve the drives to announce: explicit `rdp_drives` mappings when
/// present, otherwise (when redirection is enabled) the user's home
/// directory as a single drive named `home`.
fn rdp_drive_mappings(opts: &DesktopOptions, enabled: bool) -> Vec<RdpDriveMapping> {
    let mut mappings: Vec<RdpDriveMapping> = opts
        .drive_mappings
        .iter()
        .enumerate()
        .map(|(index, (label, root))| RdpDriveMapping {
            device_id: (index as u32).saturating_add(1),
            name: label.clone(),
            root: root.clone(),
            read_only: false,
        })
        .collect();
    if mappings.is_empty() && enabled {
        if let Some(home) = rdp_home_dir() {
            mappings.push(RdpDriveMapping { device_id: 1, name: "home".to_string(), root: home, read_only: false });
        }
    }
    mappings
}

fn rdp_home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

/// The RDP security mode a connection actually uses. Selection is always
/// explicit (saved site mode, or the per-open compatibility flag under
/// `auto`); modes never fall back to one another after a failed attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RdpSecurityMode {
    Credssp,
    Tls,
    Rdstls,
    Standard,
}

impl RdpSecurityMode {
    fn payload_name(self) -> &'static str {
        match self {
            Self::Credssp => "nla",
            Self::Tls => "tls",
            Self::Rdstls => "ext",
            Self::Standard => "rdp",
        }
    }

    /// User-facing warning for modes that do not encrypt like the enhanced
    /// security protocols do.
    fn warning(self) -> Option<&'static str> {
        match self {
            Self::Standard => Some(
                "Standard RDP security is unencrypted: credentials and session traffic \
                 are not protected on this connection.",
            ),
            Self::Credssp | Self::Tls | Self::Rdstls => None,
        }
    }
}

/// Resolve the effective RDP security mode. `security` is the lowercased
/// saved/per-open value; the legacy per-open `tls_only` flag applies only
/// under auto or no value, and an explicit flag contradicting a named mode
/// is a refusal, not a guess. RDSTLS (`ext`) initiation runs the connector's
/// RDSTLS password-credentials exchange over TLS with a zero redirection
/// GUID; it requires the TLS transport, so only an explicit `tls_only=false`
/// contradicts it.
fn resolve_rdp_security_mode(security: Option<&str>, tls_only: Option<bool>) -> Result<RdpSecurityMode, String> {
    match security {
        None | Some("auto") => Ok(if tls_only.unwrap_or(false) {
            RdpSecurityMode::Tls
        } else {
            RdpSecurityMode::Credssp
        }),
        Some("nla") => {
            if tls_only == Some(true) {
                Err("RDP security 'nla' conflicts with the TLS-only compatibility flag.".into())
            } else {
                Ok(RdpSecurityMode::Credssp)
            }
        }
        Some("tls") => {
            if tls_only == Some(false) {
                Err("RDP security 'tls' conflicts with the TLS-only compatibility flag being off.".into())
            } else {
                Ok(RdpSecurityMode::Tls)
            }
        }
        Some("rdp") => {
            if tls_only == Some(true) {
                Err("RDP security 'rdp' (standard) conflicts with the TLS-only compatibility flag.".into())
            } else {
                Ok(RdpSecurityMode::Standard)
            }
        }
        Some("ext") => {
            if tls_only == Some(false) {
                Err("RDP security 'ext' (RDSTLS) requires the TLS transport; the TLS-only compatibility flag being off conflicts with it.".into())
            } else {
                Ok(RdpSecurityMode::Rdstls)
            }
        }
        Some(other) => Err(format!("Invalid RDP security mode '{other}'.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::unlocked_service;
    use sshboss_platform::NativeLocalFs;
    use tokio::io::AsyncReadExt;

    fn test_tab(id: u64) -> tabs::TabRuntime {
        tabs::TabRuntime {
            id, name: "test".into(), site_name: None, is_local: true, connected: true,
            local_dir: String::new(), remote_dir: String::new(), other_local_dir: String::new(),
            observed_hostkey: String::new(), hostkey_role: String::new(), hostkey_changed: false,
            error: String::new(), spec: None, session_json: json!({}), remote: None,
        }
    }
    fn req(method: &str, path: &str, body: Value) -> ApiEnvelope {
        ApiEnvelope { method: method.into(), path: path.into(), body }
    }

    #[test]
    fn rdp_security_resolution_is_explicit() {
        assert_eq!(resolve_rdp_security_mode(None, None), Ok(RdpSecurityMode::Credssp));
        assert_eq!(resolve_rdp_security_mode(Some("auto"), Some(true)), Ok(RdpSecurityMode::Tls));
        assert_eq!(resolve_rdp_security_mode(Some("auto"), None), Ok(RdpSecurityMode::Credssp));
        assert!(resolve_rdp_security_mode(Some("negotiate"), None).is_err());
        assert_eq!(resolve_rdp_security_mode(Some("nla"), Some(false)), Ok(RdpSecurityMode::Credssp));
        assert_eq!(resolve_rdp_security_mode(Some("nla"), None), Ok(RdpSecurityMode::Credssp));
        assert_eq!(resolve_rdp_security_mode(Some("tls"), None), Ok(RdpSecurityMode::Tls));
        assert_eq!(resolve_rdp_security_mode(Some("tls"), Some(true)), Ok(RdpSecurityMode::Tls));
        assert!(resolve_rdp_security_mode(Some("nla"), Some(true)).is_err());
        assert!(resolve_rdp_security_mode(Some("tls"), Some(false)).is_err());
        assert_eq!(resolve_rdp_security_mode(Some("rdp"), None), Ok(RdpSecurityMode::Standard));
        assert_eq!(resolve_rdp_security_mode(Some("rdp"), Some(false)), Ok(RdpSecurityMode::Standard));
        assert!(resolve_rdp_security_mode(Some("rdp"), Some(true)).is_err());
        assert!(RdpSecurityMode::Standard.warning().unwrap().contains("unencrypted"));
        assert_eq!(RdpSecurityMode::Standard.payload_name(), "rdp");
        assert_eq!(resolve_rdp_security_mode(Some("ext"), None), Ok(RdpSecurityMode::Rdstls));
        assert_eq!(resolve_rdp_security_mode(Some("ext"), Some(true)), Ok(RdpSecurityMode::Rdstls));
        assert!(resolve_rdp_security_mode(Some("ext"), Some(false)).unwrap_err().contains("RDSTLS"));
        assert_eq!(RdpSecurityMode::Rdstls.payload_name(), "ext");
        assert!(resolve_rdp_security_mode(Some("bogus"), None).is_err());
    }

    /// Drive the same routes used by the WebView against the disposable xrdp fixture.
    #[tokio::test]
    async fn live_xrdp_service_viewer() {
        if std::env::var_os("SSHBOSS_LIVE_RDP").is_none() { return; }
        let ca = std::fs::read_to_string(std::env::var_os("SSHBOSS_RDP_CA").expect("xrdp CA path")).expect("read xrdp CA");
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        service.state.lock().unwrap().tabs.insert(7, test_tab(7));
        for via_ssh in [false, true] {
            if via_ssh {
                use sshboss_proto::remote_desktop::{DesktopOptions, RemoteDesktopConnectConfig, RemoteDesktopKind, RemoteDesktopSession};
                use sshboss_proto::ssh::SshConnectConfig;
                use sshboss_types::ProtocolScheme;
                let ca_path = std::path::PathBuf::from(std::env::var_os("SSHBOSS_RDP_CA").unwrap());
                let fingerprint = std::fs::read_to_string(ca_path.with_file_name("ssh-fingerprint")).expect("read SSH host key fingerprint");
                let jump = SshConnectConfig {
                    host: "127.0.0.1".into(), port: 22223, username: "rdptest".into(),
                    password: Some(zeroize::Zeroizing::new("fixture-password".into())),
                    pinned_host_key: Some(fingerprint.trim().to_string()), ..Default::default()
                };
                let config = RemoteDesktopConnectConfig {
                    scheme: ProtocolScheme::Rdp, kind: RemoteDesktopKind::Rdp,
                    host: "127.0.0.1".into(), port: 3389, username: None, password: None,
                    domain: None, desktop_opts: DesktopOptions::default(), tls: Default::default(),
                    proxy: None, timeout: Duration::from_secs(10),
                };
                let session = RemoteDesktopSession::connect(config, Some(&jump), 0).await.expect("open saved SSH jump");
                let (spec, _) = tabs::parse_gui_session_spec(&json!({
                    "protocol":"rdp", "host":"127.0.0.1", "port":3389,
                    "tunnel":true, "tunnel_host":"127.0.0.1", "tunnel_port":22223
                }), None, temp.path(), service.secret_vault.as_ref()).unwrap();
                let mut tab = test_tab(7);
                tab.spec = Some(spec);
                tab.remote = Some(Arc::new(session));
                service.state.lock().unwrap().tabs.insert(7, tab);
                let bypass = service.dispatch_async(req("POST", "/api/rdp/open", json!({
                    "tab":7, "host":"127.0.0.1", "port":3389, "username":"rdptest", "password":"fixture-password",
                    "width":800, "height":600, "tls_only":true, "ca_pem":ca, "via_ssh":false
                }))).await;
                // Bypassing the jump is allowed on request, with a warning.
                assert_eq!(bypass.status, 200, "{}", bypass.payload);
                assert!(bypass.payload["route_warning"].as_str().unwrap_or_default().contains("jump host"), "{}", bypass.payload);
                let bypass_generation = bypass.payload["generation"].as_str().unwrap().to_owned();
                let bypass_closed = service.dispatch_async(req("POST", "/api/rdp/close", json!({"tab":7, "generation":bypass_generation}))).await;
                assert_eq!(bypass_closed.status, 200);
            }
            let opened = service.dispatch_async(req("POST", "/api/rdp/open", json!({
                "tab":7, "host":"127.0.0.1", "port":3389, "username":"rdptest", "password":"fixture-password",
                "width":800, "height":600, "tls_only":true, "ca_pem":ca, "via_ssh":via_ssh
            }))).await;
            assert_eq!(opened.status, 200, "{}", opened.payload);
            assert!(!opened.payload.to_string().contains("fixture-password"));
            let generation = opened.payload["generation"].as_str().unwrap().to_owned();
            let mut offset = 0usize;
            let mut sequence = 0u64;
            let mut pixels = Vec::new();
            tokio::time::timeout(Duration::from_secs(90), async {
                loop {
                    let path = if offset == 0 { format!("/api/rdp/poll?tab=7&generation={generation}") }
                        else { format!("/api/rdp/poll?tab=7&generation={generation}&sequence={sequence}&offset={offset}") };
                    let reply = service.dispatch(req("GET", &path, json!({})));
                    assert_eq!(reply.status, 200, "{}", reply.payload);
                    let frame = &reply.payload["frame"];
                    if frame.is_null() { tokio::time::sleep(Duration::from_millis(30)).await; continue; }
                    assert_eq!(frame["width"], 800);
                    assert_eq!(frame["height"], 600);
                    assert_eq!(frame["offset"].as_u64().unwrap() as usize, offset);
                    sequence = frame["sequence"].as_u64().unwrap();
                    let bytes = BASE64_STD.decode(frame["data"].as_str().unwrap()).unwrap();
                    offset += bytes.len();
                    pixels.extend(bytes);
                    if frame["complete"] == true { break; }
                }
            }).await.expect("timed out receiving xrdp frame through service");
            assert_eq!(pixels.len(), 800 * 600 * 4);
            // A frame can arrive before the fixture window is focused;
            // keys sent then are lost. The fixture clears `ready` at a new
            // session's start and re-touches it while its window holds
            // focus; when sesman reattaches an older session the file is
            // simply re-touched by that session's loop. Either way,
            // removing it here makes the wait below synchronize on a
            // focus assertion from after the frame, as the proto test does.
            let _ = std::fs::remove_file("/tmp/sshboss-live-rdp/ready");
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if std::path::Path::new("/tmp/sshboss-live-rdp/ready").exists() { break; }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await.expect("timed out waiting for the xrdp fixture window to take focus");
            let (code, key) = if via_ssh { ("KeyC", "c") } else { ("KeyB", "b") };
            // Sesman may reattach this session instead of starting a fresh
            // one (the proto phase typed 'a' first), so the fixture result
            // can already hold earlier input. Expect this phase's key to
            // be appended to whatever is there, not the whole content.
            let baseline = std::fs::read("/tmp/sshboss-live-rdp/result").unwrap_or_default();
            let mut expected = baseline.clone();
            expected.extend(key.bytes());
            // Send, then watch the fixture: focus can be lost between the
            // fixture's assertion and the keys arriving (master run
            // 52074559367 accepted the input at the route but the reused
            // session's xterm never saw it). Resending every second until
            // the key lands mirrors a user typing once focus is real; only
            // the landing matters, so success is growth past the baseline
            // ending with this phase's key.
            let mut landed = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            while !landed && tokio::time::Instant::now() < deadline {
                for (code, key, down) in [(code, key, true), (code, key, false), ("Enter", "Enter", true), ("Enter", "Enter", false)] {
                    let input = service.dispatch_async(req("POST", "/api/rdp/input", json!({
                        "tab":7, "generation":generation,
                        "event":{"type":"key", "code":code, "key":key, "down":down, "location":0, "repeat":false}
                    }))).await;
                    assert_eq!(input.status, 200, "{}", input.payload);
                }
                let until = tokio::time::Instant::now() + Duration::from_secs(1);
                while tokio::time::Instant::now() < until {
                    let current = std::fs::read("/tmp/sshboss-live-rdp/result").unwrap_or_default();
                    if current.len() > baseline.len() && current.ends_with(key.as_bytes()) { landed = true; break; }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            if !landed {
                let last = std::fs::read("/tmp/sshboss-live-rdp/result").unwrap_or_default();
                panic!("service keyboard input did not reach the xrdp desktop: expected {expected:?}, fixture result holds {last:?}");
            }
            let closed = service.dispatch_async(req("POST", "/api/rdp/close", json!({"tab":7, "generation":generation}))).await;
            assert_eq!(closed.status, 200);
            assert!(service.state.lock().unwrap().rdp.is_empty());
        }
    }

    #[tokio::test]
    async fn chunks_are_ordered_generation_bound_and_closeable() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        let bytes = vec![0x5a; 512 * 257 * 4];
        let frame = sshboss_proto::rdp_session::RdpFrame { sequence: 5, width: 512, height: 257, pixels: bytes.clone(), cursor_hidden: false };
        service.state.lock().unwrap().rdp.insert(7, RdpRegistered { generation: "9".into(), bridge: rdp_bridge::test_bridge(frame), frame: None });
        assert_eq!(service.dispatch(req("GET", "/api/rdp/poll?tab=7&generation=old", json!({}))).status, 400);
        let first = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let reply = service.dispatch(req("GET", "/api/rdp/poll?tab=7&generation=9", json!({})));
                if !reply.payload["frame"].is_null() { break reply; }
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert_eq!(first.payload["frame"]["offset"], 0);
        assert_eq!(first.payload["frame"]["complete"], false);
        let chunk = BASE64_STD.decode(first.payload["frame"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(chunk, bytes[..FRAME_CHUNK_BYTES]);
        let stale = service.dispatch(req("GET", "/api/rdp/poll?tab=7&generation=9&sequence=5&offset=0", json!({})));
        assert_eq!(stale.status, 409);
        let last = service.dispatch(req("GET", &format!("/api/rdp/poll?tab=7&generation=9&sequence=5&offset={FRAME_CHUNK_BYTES}"), json!({})));
        assert_eq!(last.payload["frame"]["complete"], true);
        assert_eq!(BASE64_STD.decode(last.payload["frame"]["data"].as_str().unwrap()).unwrap(), bytes[FRAME_CHUNK_BYTES..]);
        let stale_close = service.dispatch_async(req("POST", "/api/rdp/close", json!({"tab":7,"generation":"old"}))).await;
        assert_eq!(stale_close.status, 400);
        let close = service.dispatch_async(req("POST", "/api/rdp/close", json!({"tab":7,"generation":"9"}))).await;
        assert_eq!(close.status, 200);
        assert!(!service.state.lock().unwrap().rdp.contains_key(&7));
    }

    #[tokio::test]
    async fn open_bounds_initial_desktop_dimensions_before_connecting() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        for (width, height) in [(0, 768), (8193, 1), (4097, 4096)] {
            let reply = service.dispatch_async(req("POST", "/api/rdp/open", json!({
                "tab":7, "host":"example.invalid", "username":"u", "password":"secret", "width":width, "height":height
            }))).await;
            assert_eq!(reply.status, 400);
            assert_eq!(reply.payload["error"], "Invalid or excessive RDP desktop dimensions.");
            assert!(!reply.payload.to_string().contains("secret"));
        }
        // Full HD is under the bound; it reaches tab validation rather than dialing.
        let reply = service.dispatch_async(req("POST", "/api/rdp/open", json!({
            "tab":7, "host":"example.invalid", "username":"u", "password":"secret", "width":1920, "height":1080
        }))).await;
        assert_eq!(reply.status, 400);
        assert_eq!(reply.payload["error"], "No such tab.");
        assert!(service.state.lock().unwrap().rdp_pending.is_empty());
    }

    #[tokio::test]
    async fn closing_tab_cancels_a_pending_handshake() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        service.state.lock().unwrap().tabs.insert(7, test_tab(7));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let copy = service.clone();
        let open = tokio::spawn(async move {
            copy.dispatch_async(req("POST", "/api/rdp/open", json!({"tab":7,"host":"127.0.0.1","port":port,"username":"u","password":"secret","width":800,"height":600}))).await
        });
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let mut hello = [0; 512];
        assert!(tokio::time::timeout(Duration::from_secs(5), peer.read(&mut hello)).await.unwrap().unwrap() > 0);
        let closed = service.dispatch_async(req("POST", "/api/tabs/close", json!({"tab":7}))).await;
        assert_eq!(closed.status, 200);
        let reply = tokio::time::timeout(Duration::from_secs(5), open).await.unwrap().unwrap();
        assert_eq!(reply.status, 409);
        assert!(!reply.payload.to_string().contains("secret"));
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), peer.read(&mut hello)).await.unwrap().unwrap(), 0);
        let state = service.state.lock().unwrap();
        assert!(state.rdp_pending.is_empty());
        assert!(state.rdp.is_empty());
    }

    #[tokio::test]
    async fn cancel_only_stops_the_matching_rdp_handshake() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        service.state.lock().unwrap().tabs.insert(7, test_tab(7));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let copy = service.clone();
        let open = tokio::spawn(async move {
            copy.dispatch_async(req("POST", "/api/rdp/open", json!({"tab":7,"host":"127.0.0.1","port":port,"username":"u","password":"secret","width":800,"height":600,"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}))).await
        });
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let mut hello = [0; 512];
        assert!(tokio::time::timeout(Duration::from_secs(5), peer.read(&mut hello)).await.unwrap().unwrap() > 0);
        let stale = service.dispatch_async(req("POST", "/api/rdp/cancel", json!({"tab":7,"request_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}))).await;
        assert_eq!(stale.payload["cancelled"], false);
        assert!(!open.is_finished());
        let cancelled = service.dispatch_async(req("POST", "/api/rdp/cancel", json!({"tab":7,"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}))).await;
        assert_eq!(cancelled.payload["cancelled"], true);
        let reply = tokio::time::timeout(Duration::from_secs(5), open).await.unwrap().unwrap();
        assert_eq!(reply.status, 409);
        assert!(!reply.payload.to_string().contains("secret"));
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), peer.read(&mut hello)).await.unwrap().unwrap(), 0);
        let state = service.state.lock().unwrap();
        assert!(state.tabs.contains_key(&7));
        assert!(state.rdp_pending.is_empty());
        assert!(state.rdp.is_empty());
    }

    #[tokio::test]
    async fn saved_rdp_jump_is_used_for_the_viewer_without_direct_fallback() {
        use sshboss_proto::remote_desktop::{DesktopOptions, RemoteDesktopConnectConfig, RemoteDesktopKind, RemoteDesktopSession};
        use sshboss_proto::ssh::SshConnectConfig;
        use sshboss_types::ProtocolScheme;
        use sshboss_test_support::{generate_ed25519_ssh_key, start_mock_ssh_server};

        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        let key = generate_ed25519_ssh_key(41, "test");
        let (jump_port, fingerprint, _, fs) = start_mock_ssh_server(42, key.private_key.public_key().clone(), true).await;
        fs.lock().await.forward_target_override = Some("127.0.0.1".into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let jump = SshConnectConfig {
            host: "127.0.0.1".into(), port: jump_port, username: "tester".into(),
            password: Some(zeroize::Zeroizing::new("correct-horse-battery".into())),
            pinned_host_key: Some(fingerprint), ..Default::default()
        };
        let config = RemoteDesktopConnectConfig {
            scheme: ProtocolScheme::Rdp, kind: RemoteDesktopKind::Rdp,
            host: "rdp.example.invalid".into(), port, username: None, password: None,
            domain: None, desktop_opts: DesktopOptions::default(), tls: Default::default(),
            proxy: None, timeout: Duration::from_secs(5),
        };
        let session = RemoteDesktopSession::connect(config, Some(&jump), 0).await.unwrap();
        let (spec, _) = tabs::parse_gui_session_spec(&json!({
            "protocol":"rdp", "host":"rdp.example.invalid", "port":port,
            "tunnel":true, "tunnel_host":"127.0.0.1", "tunnel_port":jump_port
        }), None, temp.path(), service.secret_vault.as_ref()).unwrap();
        let mut tab = test_tab(7);
        tab.spec = Some(spec);
        tab.remote = Some(Arc::new(session));
        service.state.lock().unwrap().tabs.insert(7, tab);
        let request = |via_ssh| json!({"tab":7, "host":"rdp.example.invalid", "port":port,
            "username":"u", "password":"secret", "width":800, "height":600, "via_ssh":via_ssh,
            "request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"});
        let bypassed = service.dispatch_async(req("POST", "/api/rdp/open", request(false))).await;
        assert_eq!(bypassed.status, 400);
        assert!(!bypassed.payload["error"].as_str().unwrap_or_default().contains("must not be bypassed"), "{}", bypassed.payload);
        let logs = service.state.lock().unwrap().logs.clone();
        assert!(logs.iter().any(|entry| entry["text"].as_str().unwrap_or_default().contains("bypasses the configured SSH jump host")), "{logs:?}");
        let copy = service.clone();
        let body = request(true);
        let open = tokio::spawn(async move { copy.dispatch_async(req("POST", "/api/rdp/open", body)).await });
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        let mut hello = [0; 512];
        assert!(tokio::time::timeout(Duration::from_secs(5), peer.read(&mut hello)).await.unwrap().unwrap() > 0);
        let cancelled = service.dispatch_async(req("POST", "/api/rdp/cancel", json!({
            "tab":7, "request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }))).await;
        assert_eq!(cancelled.payload["cancelled"], true);
        let reply = tokio::time::timeout(Duration::from_secs(5), open).await.unwrap().unwrap();
        assert_eq!(reply.status, 409);
        assert!(!reply.payload.to_string().contains("secret"));
        let closed = service.dispatch_async(req("POST", "/api/tabs/close", json!({"tab":7}))).await;
        assert_eq!(closed.status, 200);
    }

    #[tokio::test]
    async fn direct_rdp_warns_and_proceeds_past_the_tab_proxy() {
        let temp = tempfile::tempdir().unwrap();
        let service = Arc::new(unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new())));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (spec, _) = tabs::parse_gui_session_spec(&json!({
            "protocol":"rdp", "host":"127.0.0.1", "port":port,
            "proxy_method":"socks5", "proxy_host":"proxy.example", "proxy_port":1080
        }), None, temp.path(), service.secret_vault.as_ref()).unwrap();
        let mut tab = test_tab(7);
        tab.spec = Some(spec);
        service.state.lock().unwrap().tabs.insert(7, tab);
        let svc = service.clone();
        let opening = tokio::spawn(async move {
            svc.dispatch_async(req("POST", "/api/rdp/open", json!({
                "tab":7, "host":"127.0.0.1", "port":port, "username":"u", "password":"secret", "width":800, "height":600
            }))).await
        });
        // The direct transport connects to the RDP host despite the proxy;
        // dropping the peer then fails negotiation fast.
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket);
        let reply = opening.await.unwrap();
        assert_eq!(reply.status, 400);
        let error = reply.payload["error"].as_str().unwrap_or_default();
        assert!(!error.contains("configured proxy"), "{error}");
        // The bypass was reported in the service log instead of refused.
        let logs = service.state.lock().unwrap().logs.clone();
        assert!(logs.iter().any(|entry| entry["text"].as_str().unwrap_or_default().contains("bypasses the configured proxy")), "{logs:?}");
        assert!(service.state.lock().unwrap().rdp_pending.is_empty());
        // The probe also proceeds directly and reports the bypass.
        let check = service.dispatch_async(req("POST", "/api/desktop/check", json!({
            "tab":7, "kind":"rdp", "host":"127.0.0.1", "port":port
        }))).await;
        assert_eq!(check.status, 200);
        assert_eq!(check.payload["available"], true);
        assert!(check.payload["route_warning"].as_str().unwrap_or_default().contains("proxy"), "{}", check.payload);
    }

    #[tokio::test]
    async fn ssh_route_never_falls_back_to_direct_tcp() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        service.state.lock().unwrap().tabs.insert(7, test_tab(7));
        let reply = service.dispatch_async(req("POST", "/api/rdp/open", json!({"tab":7,"host":"127.0.0.1","username":"u","password":"secret","width":800,"height":600,"via_ssh":true}))).await;
        assert_eq!(reply.status, 400);
        assert!(!reply.payload.to_string().contains("secret"));
        assert!(service.state.lock().unwrap().rdp_pending.is_empty());
    }
    /// A saved RDP site whose password can be stored or reused: the tab is
    /// the saved site at the same endpoint and user name.
    fn insert_saved_rdp_tab(service: &CommanderService, name: &str, host: &str, port: u16, username: &str) -> u64 {
        let config = service.config_root();
        let (spec, _) = tabs::parse_gui_session_spec(
            &json!({"protocol": "rdp", "host": host, "port": port, "username": username}),
            Some(name), &config, service.secret_vault.as_ref(),
        ).unwrap();
        let mut tab = test_tab(9);
        tab.is_local = false;
        tab.spec = Some(spec);
        tab.site_name = Some(name.to_string());
        service.state.lock().unwrap().tabs.insert(9, tab);
        9
    }

    fn save_rdp_site(service: &CommanderService, name: &str, host: &str, port: u16, username: &str, password: &str) {
        let reply = service.dispatch(req("POST", "/api/sessions/save", json!({
            "name": name,
            "session": {"protocol": "rdp", "host": host, "port": port, "username": username, "password": password}
        })));
        assert_eq!(reply.status, 200, "{}", reply.payload);
    }

    #[tokio::test]
    async fn rdp_open_validates_save_password_and_requires_a_password_or_stored_site() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        service.state.lock().unwrap().tabs.insert(7, test_tab(7));
        let invalid = service.dispatch_async(req("POST", "/api/rdp/open", json!({
            "tab": 7, "host": "127.0.0.1", "username": "u", "password": "secret",
            "width": 800, "height": 600, "save_password": "yes"
        }))).await;
        assert_eq!(invalid.status, 400, "{}", invalid.payload);
        assert_eq!(invalid.payload["error"], "Invalid RDP save password setting.");
        // A tab without a saved site has no stored password to reuse.
        let missing = service.dispatch_async(req("POST", "/api/rdp/open", json!({
            "tab": 7, "host": "127.0.0.1", "username": "u", "password": "", "width": 800, "height": 600
        }))).await;
        assert_eq!(missing.status, 400, "{}", missing.payload);
        assert_eq!(missing.payload["error"], "RDP password required.");
        assert!(service.state.lock().unwrap().rdp_pending.is_empty());

        // A saved site with no stored password cannot supply one either.
        save_rdp_site(&service, "win", "127.0.0.1", 3389, "alice", "");
        insert_saved_rdp_tab(&service, "win", "127.0.0.1", 3389, "alice");
        let not_stored = service.dispatch_async(req("POST", "/api/rdp/open", json!({
            "tab": 9, "host": "127.0.0.1", "port": 3389, "username": "alice",
            "password": "", "width": 800, "height": 600
        }))).await;
        assert_eq!(not_stored.status, 400, "{}", not_stored.payload);
        assert_eq!(not_stored.payload["error"], "RDP password required.");
    }

    #[tokio::test]
    async fn rdp_open_reuses_a_stored_site_password_only_for_the_asked_identity() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        save_rdp_site(&service, "win", "127.0.0.1", 3389, "alice", "stored-pass");
        insert_saved_rdp_tab(&service, "win", "127.0.0.1", 3389, "alice");
        // A different user name is never given the stored password.
        let other_user = service.dispatch_async(req("POST", "/api/rdp/open", json!({
            "tab": 9, "host": "127.0.0.1", "port": 3389, "username": "bob",
            "password": "", "width": 800, "height": 600
        }))).await;
        assert_eq!(other_user.status, 400, "{}", other_user.payload);
        assert_eq!(other_user.payload["error"], "RDP password required.");
        // The matching identity passes the password check and dials; with
        // nothing listening the failure is the connection, not the password.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        save_rdp_site(&service, "win", "127.0.0.1", port, "alice", "stored-pass");
        insert_saved_rdp_tab(&service, "win", "127.0.0.1", port, "alice");
        let dialed = service.dispatch_async(req("POST", "/api/rdp/open", json!({
            "tab": 9, "host": "127.0.0.1", "port": port, "username": "alice",
            "password": "", "width": 800, "height": 600
        }))).await;
        assert_ne!(dialed.payload["error"], "RDP password required.", "{}", dialed.payload);
        assert!(!dialed.payload.to_string().contains("stored-pass"));
    }

    #[test]
    fn saved_rdp_password_answers_only_for_the_exact_identity() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path();
        let vault = sshboss_test_support::UnlockedVault;
        let (spec, _) = tabs::parse_gui_session_spec(
            &json!({"protocol": "rdp", "host": "127.0.0.1", "port": 3389, "username": "alice"}),
            None, config, &vault,
        ).unwrap();
        let mut store = SessionStore::new();
        let mut site = StoredSite::new("win", ProtocolScheme::Rdp, "127.0.0.1");
        site.username = "alice".into();
        site.password = Some("stored-pass".into());
        store.upsert(site);
        assert_eq!(saved_rdp_password(&spec, Some("win"), &store, "127.0.0.1", 3389, "alice").as_deref(), Some("stored-pass"));
        assert_eq!(saved_rdp_password(&spec, Some("win"), &store, "127.0.0.1", 3389, "bob"), None);
        assert_eq!(saved_rdp_password(&spec, Some("win"), &store, "127.0.0.2", 3389, "alice"), None);
        assert_eq!(saved_rdp_password(&spec, Some("other"), &store, "127.0.0.1", 3389, "alice"), None);
        assert_eq!(saved_rdp_password(&spec, None, &store, "127.0.0.2", 3389, "alice"), None);
        let mut unavailable = store.find("win").unwrap().clone();
        unavailable.password_error = Some("The vault key is needed to decrypt the saved password".into());
        store.upsert(unavailable);
        assert_eq!(saved_rdp_password(&spec, Some("win"), &store, "127.0.0.1", 3389, "alice"), None);
    }

    #[test]
    fn rdp_password_persists_only_for_the_matching_saved_site() {
        let temp = tempfile::tempdir().unwrap();
        let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
        save_rdp_site(&service, "win", "127.0.0.1", 3389, "alice", "");
        let config = service.config_root();
        insert_saved_rdp_tab(&service, "win", "127.0.0.1", 3389, "alice");
        let mismatch = "The saved site no longer matches the connected RDP session.";
        assert_eq!(service.persist_rdp_password(9, "127.0.0.1", 3389, "bob", "s3cret").unwrap_err(), mismatch);
        assert_eq!(service.persist_rdp_password(9, "127.0.0.1", 3390, "alice", "s3cret").unwrap_err(), mismatch);
        assert_eq!(service.persist_rdp_password(9, "127.0.0.2", 3389, "alice", "s3cret").unwrap_err(), mismatch);
        let store = SessionStore::load_from_dir(&config, service.secret_vault.as_ref()).unwrap();
        assert!(store.find("win").unwrap().password.is_none());
        assert_eq!(service.persist_rdp_password(9, "127.0.0.1", 3389, "alice", "s3cret"), Ok(()));
        let store = SessionStore::load_from_dir(&config, service.secret_vault.as_ref()).unwrap();
        assert_eq!(store.find("win").unwrap().password.as_deref(), Some("s3cret"));
        let ini = service.secret_vault.read_session_ini(&config).unwrap();
        assert!(!ini.contains("s3cret"), "the stored password is encrypted");
        assert_eq!(service.state.lock().unwrap().tabs.get(&9).unwrap().session_json["has_password"], true);
        // A tab without a saved site stores nothing.
        let mut plain = test_tab(10);
        plain.spec = service.state.lock().unwrap().tabs.get(&9).unwrap().spec.clone();
        service.state.lock().unwrap().tabs.insert(10, plain);
        assert_eq!(service.persist_rdp_password(10, "127.0.0.1", 3389, "alice", "s3cret").unwrap_err(),
            "Only a saved site can store the RDP password.");
        // A saved site that no longer exists is refused, not recreated.
        service.state.lock().unwrap().tabs.get_mut(&9).unwrap().site_name = Some("gone".into());
        assert_eq!(service.persist_rdp_password(9, "127.0.0.1", 3389, "alice", "s3cret").unwrap_err(),
            "The saved site no longer exists.");
    }

    #[test]
    fn rdp_password_save_needs_an_unlocked_vault() {
        let config = tempfile::tempdir().unwrap();
        let app = tempfile::tempdir().unwrap();
        let service = CommanderService::application(config.path().to_path_buf(), Arc::new(NativeLocalFs::new()), Ok(app.path().to_path_buf()));
        service.state.lock().unwrap().tabs.insert(9, test_tab(9));
        let (spec, _) = tabs::parse_gui_session_spec(
            &json!({"protocol": "rdp", "host": "127.0.0.1", "port": 3389, "username": "alice"}),
            None, config.path(), service.secret_vault.as_ref(),
        ).unwrap();
        {
            let mut state = service.state.lock().unwrap();
            let tab = state.tabs.get_mut(&9).unwrap();
            tab.spec = Some(spec);
            tab.site_name = Some("win".into());
        }
        assert_eq!(service.persist_rdp_password(9, "127.0.0.1", 3389, "alice", "s3cret").unwrap_err(),
            "Unlock the local vault before saving the RDP password.");
    }
}

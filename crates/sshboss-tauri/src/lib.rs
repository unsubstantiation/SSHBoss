//! Tauri v2 desktop & mobile host adapter (`sshboss-tauri`).
//!
//! Exposes `CommanderService::dispatch` directly over Tauri's in-process IPC
//! (`invoke("sshboss_invoke", ...)`), eliminating localhost TCP sockets and
//! bearer tokens when running as a native Linux, Windows, or Android app.
//!
//! Android runs the same service in app-private storage. The Storage Access
//! Framework, share sheet, and foreground service bridges are traits
//! in `sshboss-platform`; the generated Kotlin project registers them, and every
//! operation they would serve fails closed until it does. Granted SAF trees are
//! ordinary local roots and its documents go through the same `LocalFs` calls
//! as files under `/` or `C:\`, so the same page code drives both apps.

use sshboss_service::CommanderService;
use sshboss_types::{ApiEnvelope, ApiReply, HostCapabilitiesResponse, HostPlatform};

pub mod android;
#[cfg(all(not(target_os = "android"), feature = "native-shell"))]
pub mod desktop_biometric;
pub mod navigation;

#[derive(Clone)]
pub struct TauriBridge {
    service: CommanderService,
    android: std::sync::Arc<android::AndroidState>,
    launch_urls: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<String>>>,
    // Serialize peek, manifest publication and acknowledgement across windows.
    share_handoff: std::sync::Arc<std::sync::Mutex<()>>,
}

/// The desktop window's bridge. Android builds its own in the setup hook, where
/// the application directories and the keystore are known.
#[cfg(not(target_os = "android"))]
impl Default for TauriBridge {
    fn default() -> Self {
        let application_dir = std::env::current_exe()
            .map_err(|error| error.to_string())
            .and_then(|path| path.parent().map(std::path::Path::to_path_buf).ok_or_else(|| "Executable has no parent directory".to_string()))
            .map(|exe_dir| sshboss_platform::container_file::resolve_application_dir(&exe_dir, &sshboss_platform::default_config_dir()));
        Self::for_desktop_window(CommanderService::application(
            sshboss_platform::default_config_dir(), std::sync::Arc::new(sshboss_platform::NativeLocalFs::new()), application_dir, None))
    }
}

impl TauriBridge {
    pub fn new(service: CommanderService) -> Self {
        Self::with_android_state(service, std::sync::Arc::new(android::AndroidState::new()))
    }

    pub fn with_android_state(service: CommanderService, android: std::sync::Arc<android::AndroidState>) -> Self {
        // Every desktop construction path registers the same host cipher. An
        // explicitly supplied bridge is preserved for embedders and tests.
        #[cfg(all(not(target_os = "android"), feature = "native-shell"))]
        if !android.biometric_bridge_available() {
            desktop_biometric::register_desktop_biometric(&android, &service.config_root());
        }
        Self { service, android, launch_urls: Default::default(), share_handoff: Default::default() }
    }

    /// Bridge for a windowed desktop host; local external editors are permitted.
    #[cfg(not(target_os = "android"))]
    pub fn for_desktop_window(service: CommanderService) -> Self {
        Self::with_android_state(
            service.with_desktop_spawn(true),
            std::sync::Arc::new(android::AndroidState::new()),
        )
    }

    /// Bridge for Android, where desktop external editors cannot be spawned.
    pub fn for_android_app(service: CommanderService, android: std::sync::Arc<android::AndroidState>) -> Self {
        Self::with_android_state(service, android).for_no_viewer()
    }

    /// Disable desktop process spawning for hosts that cannot show such windows.
    pub fn for_no_viewer(self) -> Self {
        Self {
            service: self.service.with_desktop_spawn(false),
            android: self.android,
            launch_urls: self.launch_urls,
            share_handoff: self.share_handoff,
        }
    }

    #[cfg(any(test, all(not(target_os = "android"), feature = "native-shell")))]
    fn enqueue_launch_url(&self, url: String) -> bool {
        if !sshboss_platform::cli_args::is_session_url(&url) { return false; }
        let Ok(mut queue) = self.launch_urls.lock() else { return false; };
        if queue.len() >= 16 { return false; }
        queue.push_back(url);
        true
    }

    /// Direct IPC entrypoint invoked by `TauriTransport` in `ui/src/transport/tauri.ts`.
    pub fn invoke(&self, envelope: ApiEnvelope) -> ApiReply {
        self.answer_from_host(&envelope).unwrap_or_else(|| self.service.dispatch(envelope))
    }

    /// The reply to a request the shell answers itself. `None` leaves it to
    /// the shared service.
    fn answer_from_host(&self, envelope: &ApiEnvelope) -> Option<ApiReply> {
        if is_host_capabilities_request(envelope) {
            return Some(ApiReply::ok(self.host_capabilities()));
        }
        self.stage_incoming_android_shares(envelope)
    }

    /// One host-authored capability profile for the shared WebView. The
    /// platform is a compile-time fact; Android bridge flags are read from the
    /// registered runtime adapters so an absent plugin fails closed.
    fn host_capabilities(&self) -> HostCapabilitiesResponse {
        let platform = current_host_platform();
        let bridges = HostCapabilityBridges {
            saf_trees: self.android.saf_bridge_available(),
            share_intents: self.android.share_bridge_available(),
            foreground_transfers: self.android.foreground_service_available(),
            biometrics: self.android.biometric_bridge_available(),
        };
        host_capabilities_for(
            platform,
            bridges,
            sshboss_platform::gssapi_sys::is_system_gssapi_available(),
            sshboss_platform::nx_backends::find_nxproxy().is_some(),
        )
    }

    fn stage_incoming_android_shares(&self, envelope: &ApiEnvelope) -> Option<ApiReply> {
        if !envelope.method.eq_ignore_ascii_case("GET")
            || envelope.path.split('?').next() != Some("/api/shell/pending") { return None; }
        let Ok(_activity) = self.service.begin_config_activity() else { return None; };
        let result = (|| -> Result<(), String> {
            let _lock = self.share_handoff.lock().map_err(|_| "Share hand-off lock failed".to_string())?;
            let paths = self.android_state().staged_share_paths().map_err(|e| e.to_string())?;
            publish_pending_shares(&paths, |path| {
                sshboss_service::ops::record_android_share_manifest(&self.service.config_root(), path)
                    .map(|_| ())
            }, |path| {
                self.android_state().acknowledge_share_paths(&[path.to_path_buf()]).map_err(|e| e.to_string())
            })
        })();
        result.err().map(|error| ApiReply { status: 500, payload: serde_json::json!({
            "success": false, "error": format!("Cannot register shared files; retrying: {error}")
        }) })
    }

    pub async fn invoke_async(&self, envelope: ApiEnvelope) -> ApiReply {
        match self.answer_from_host(&envelope) {
            Some(reply) => reply,
            None => self.service.dispatch_async(envelope).await,
        }
    }

    pub fn android_state(&self) -> &std::sync::Arc<android::AndroidState> {
        &self.android
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct HostCapabilityBridges {
    saf_trees: bool,
    share_intents: bool,
    foreground_transfers: bool,
    biometrics: bool,
}

fn current_host_platform() -> HostPlatform {
    if cfg!(target_os = "android") {
        HostPlatform::Android
    } else if cfg!(target_os = "windows") {
        HostPlatform::Windows
    } else if cfg!(target_os = "linux") {
        HostPlatform::Linux
    } else {
        HostPlatform::Unknown
    }
}

/// Construct one profile from facts the Rust host owns. This is kept pure so
/// every supported target profile can be checked on any test runner.
fn host_capabilities_for(
    platform: HostPlatform,
    bridges: HostCapabilityBridges,
    gssapi_available: bool,
    nxproxy_available: bool,
) -> HostCapabilitiesResponse {
    let android = platform == HostPlatform::Android;
    let desktop = matches!(platform, HostPlatform::Linux | HostPlatform::Windows);
    if !android && !desktop {
        return HostCapabilitiesResponse {
            transport: "tauri".to_string(),
            platform,
            native_ipc: false,
            local_roots: false,
            saf_trees: false,
            share_intents: false,
            foreground_transfers: false,
            file_drop: false,
            native_file_drop: false,
            desktop_launchers: false,
            terminal: false,
            background_transfers: false,
            ssh_agent: false,
            gssapi: false,
            gssapi_kex: false,
            nx3: false,
            biometrics: false,
        };
    }
    let foreground_transfers = android && bridges.foreground_transfers;
    HostCapabilitiesResponse {
        transport: "tauri".to_string(),
        platform,
        native_ipc: true,
        local_roots: true,
        saf_trees: android && bridges.saf_trees,
        share_intents: android && bridges.share_intents,
        foreground_transfers,
        file_drop: true,
        native_file_drop: desktop,
        desktop_launchers: desktop || android,
        terminal: true,
        background_transfers: if android { foreground_transfers } else { desktop },
        ssh_agent: desktop,
        gssapi: desktop && gssapi_available,
        gssapi_kex: desktop
            && gssapi_available
            && sshboss_proto::gssapi::is_gssapi_kex_supported(),
        nx3: desktop && nxproxy_available,
        // Every supported host registers a biometric bridge when it has one:
        // Android Keystore, Windows Hello, or fprintd. Whether a biometric is
        // enrolled is the runtime status, not this capability.
        biometrics: bridges.biometrics,
    }
}

fn is_host_capabilities_request(envelope: &ApiEnvelope) -> bool {
    let (method, path) = ("GET", "/api/host/capabilities");
    envelope.method.eq_ignore_ascii_case(method) && envelope.path.split('?').next() == Some(path)
}

// Kept separate so the failure/retry contract is testable without Android.
fn publish_pending_shares(
    pending: &[std::path::PathBuf],
    mut publish: impl FnMut(&std::path::Path) -> Result<(), String>,
    mut acknowledge: impl FnMut(&std::path::Path) -> Result<(), String>,
) -> Result<(), String> {
    for path in pending {
        publish(path)?;
        acknowledge(path)?;
    }
    Ok(())
}

#[cfg(feature = "native-shell")]
pub mod commands {
    use sshboss_types::{ApiEnvelope, ApiReply};
    use serde_json::json;

    use super::TauriBridge;

    #[tauri::command]
    pub async fn sshboss_invoke(
        state: tauri::State<'_, TauriBridge>,
        envelope: ApiEnvelope,
    ) -> Result<ApiReply, String> {
        Ok(state.invoke_async(envelope).await)
    }

    /// Biometric material stays inside the native bridge; the WebView never
    /// receives the recovered password. The ordinary vault gate still checks
    /// passwords, recovery journals, and configuration locking on both paths.
    #[cfg(not(target_os = "android"))]
    #[tauri::command]
    pub async fn sshboss_biometric_status(
        window: tauri::WebviewWindow,
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<serde_json::Value, String> {
        let context = super::desktop_biometric::prompt_context(&window).map_err(|e| e.to_string())?;
        status_biometric(state.inner().clone(), context).await
    }

    #[cfg(target_os = "android")]
    #[tauri::command]
    pub async fn sshboss_biometric_status(state: tauri::State<'_, TauriBridge>) -> Result<serde_json::Value, String> {
        status_biometric(state.inner().clone(), Default::default()).await
    }

    async fn status_biometric(
        app: TauriBridge,
        context: sshboss_platform::android::host::BiometricPromptContext,
    ) -> Result<serde_json::Value, String> {
        let bridge = app.android_state().biometric_bridge().ok_or_else(|| "Biometrics are unavailable".to_string())?;
        tauri::async_runtime::spawn_blocking(move || {
            bridge.status_with_context(&context).map_err(|e| e.to_string())
        }).await.map_err(|e| e.to_string())?
    }

    fn vault_is(app: &TauriBridge, state: &str) -> bool {
        let reply = app.invoke(ApiEnvelope { method: "GET".into(), path: "/api/vault/status".into(), body: json!({}) });
        reply.status == 200 && reply.payload["vault"] == state
    }

    /// Whether the shared service accepts `password` for the vault.
    fn unlock_vault(app: &TauriBridge, password: &str) -> bool {
        let reply = app.invoke(ApiEnvelope { method: "POST".into(), path: "/api/vault/unlock".into(), body: json!({"password": password}) });
        reply.status == 200 && reply.payload["success"] == true
    }

    #[cfg(not(target_os = "android"))]
    #[tauri::command]
    pub async fn sshboss_biometric_enroll(
        window: tauri::WebviewWindow,
        state: tauri::State<'_, TauriBridge>,
        password: String,
    ) -> Result<serde_json::Value, String> {
        let context = super::desktop_biometric::prompt_context(&window).map_err(|e| e.to_string())?;
        enroll_biometric(state.inner().clone(), password, context).await
    }

    #[cfg(target_os = "android")]
    #[tauri::command]
    pub async fn sshboss_biometric_enroll(state: tauri::State<'_, TauriBridge>, password: String) -> Result<serde_json::Value, String> {
        enroll_biometric(state.inner().clone(), password, Default::default()).await
    }

    async fn enroll_biometric(
        app: TauriBridge,
        password: String,
        context: sshboss_platform::android::host::BiometricPromptContext,
    ) -> Result<serde_json::Value, String> {
        let biometric = app.android_state().biometric_bridge().ok_or_else(|| "Biometrics are unavailable".to_string())?;
        let password = zeroize::Zeroizing::new(password);
        tauri::async_runtime::spawn_blocking(move || {
            if !vault_is(&app, "unlocked") { return Err("Unlock the vault with its password first".to_string()); }
            if !unlock_vault(&app, &password) { return Err("Vault password verification failed".to_string()); }
            biometric.enroll_with_context(&password, &context).map_err(|e| e.to_string())?;
            Ok(json!({"success": true}))
        }).await.map_err(|e| e.to_string())?
    }

    #[cfg(not(target_os = "android"))]
    #[tauri::command]
    pub async fn sshboss_biometric_unlock(
        window: tauri::WebviewWindow,
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<serde_json::Value, String> {
        let context = super::desktop_biometric::prompt_context(&window).map_err(|e| e.to_string())?;
        unlock_biometric(state.inner().clone(), context).await
    }

    #[cfg(target_os = "android")]
    #[tauri::command]
    pub async fn sshboss_biometric_unlock(state: tauri::State<'_, TauriBridge>) -> Result<serde_json::Value, String> {
        unlock_biometric(state.inner().clone(), Default::default()).await
    }

    async fn unlock_biometric(
        app: TauriBridge,
        context: sshboss_platform::android::host::BiometricPromptContext,
    ) -> Result<serde_json::Value, String> {
        let biometric = app.android_state().biometric_bridge().ok_or_else(|| "Biometrics are unavailable".to_string())?;
        tauri::async_runtime::spawn_blocking(move || {
            if !vault_is(&app, "locked") { return Err("The vault is not locked; use your password".to_string()); }
            let password = biometric.unlock_with_context(&context).map_err(|e| e.to_string())?;
            if !unlock_vault(&app, &password) { return Err("Biometric unlock failed; use your vault password".to_string()); }
            Ok(json!({"success": true}))
        }).await.map_err(|e| e.to_string())?
    }

    #[tauri::command]
    pub async fn sshboss_biometric_disable(state: tauri::State<'_, TauriBridge>) -> Result<serde_json::Value, String> {
        let bridge = state.android_state().biometric_bridge().ok_or("Biometrics are unavailable")?;
        tauri::async_runtime::spawn_blocking(move || {
            bridge.disable().map_err(|e| e.to_string())?;
            Ok(json!({"success": true}))
        }).await.map_err(|e| e.to_string())?
    }

    /// Only the main window may consume pending URLs. They are reviewed by the
    /// user and never opened automatically, and are not persisted to disk.
    #[cfg(not(target_os = "android"))]
    #[tauri::command]
    pub fn sshboss_take_launch_url(window: tauri::WebviewWindow, state: tauri::State<'_, TauriBridge>) -> Option<String> {
        if window.label() != "main" { return None; }
        state.launch_urls.lock().ok()?.pop_front()
    }

    /// Opens one terminal in its own OS window.
    ///
    /// A terminal used to be a modal inside the main window, so a person
    /// watching a build had it either in front of the file panes or behind
    /// them. A window can be alt-tabbed to on its own, moved to a second
    /// screen, and kept beside the editor while the file panes stay where they
    /// were; that is the whole reason it is a window and not a modal.
    ///
    /// The new window is labelled `terminal-<id>`, which is what tells the page
    /// inside it which terminal it is showing. Reopening the same terminal
    /// focuses the window that already exists rather than stacking a second one
    /// on the same shell - two windows on one terminal is not a bug, but two
    /// windows nobody asked for is.
    #[cfg(not(target_os = "android"))]
    #[tauri::command]
    pub async fn sshboss_open_terminal_window(
        app: tauri::AppHandle,
        state: tauri::State<'_, TauriBridge>,
        terminal: String,
        title: String,
        cols: u32,
        rows: u32,
    ) -> Result<serde_json::Value, String> {
        use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

        // The label is built from an id the backend chose (`term-N`), but it is
        // still an identifier handed in from the page, so it is reduced to the
        // characters a window label may contain instead of trusted.
        let safe: String = terminal
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if safe.is_empty() {
            return Err("A terminal window needs a terminal.".into());
        }
        let label = format!("terminal-{safe}");
        if let Some(existing) = app.get_webview_window(&label) {
            let _ = existing.show();
            let _ = existing.unminimize();
            existing.set_focus().map_err(|e| e.to_string())?;
            return Ok(json!({ "label": label, "existing": true }));
        }

        let title = if title.trim().is_empty() { "Terminal".to_string() } else { title };
        // Each terminal gets its own document, which is what makes the window a
        // terminal instead of a second copy of the commander. The page reads
        // the terminal from the window's own label, so a window cannot end up
        // showing a shell another window is already drawing.
        // The page usually reads its window's own label from the Tauri JS
        // internals (see terminalWindowLabel in ui/src/platform/page-bridge.ts).
        // That path depends on the internals' shape, so the label is also
        // injected before any page script runs; terminalWindowId() in the page
        // prefers the shim and falls back to this. The label is reduced to
        // [A-Za-z0-9_-] above, so inlining it into a script is safe.
        let init_script = format!("window.__SSHBOSS_TERMINAL_LABEL__ = \"{label}\";");
        let builder = WebviewWindowBuilder::new(&app, &label, WebviewUrl::App("index.html".into()))
            .title(title)
            // Sized for the grid the shell already has, so opening a window does
            // not immediately resize the remote PTY and reflow the program the
            // person is watching. The page measures its real font and corrects
            // this on the first frame.
            .inner_size((cols.max(20) as f64 * 9.0 + 32.0).clamp(420.0, 1920.0),
                        (rows.max(5) as f64 * 18.0 + 64.0).clamp(200.0, 1200.0))
            .min_inner_size(280.0, 120.0)
            // A terminal is a window you keep beside the file panes, not a fixed
            // box: it is meant to be resized to fit half a screen or a second
            // monitor, and the page tells the remote PTY about every resize.
            .resizable(true)
            .focused(true)
            // `&str` on the 2.1 API, `Into<String>` later: both are satisfied.
            .initialization_script(init_script.as_str())
            // A terminal is a text surface, and a dropped file has nowhere to
            // go in it. Left enabled, the webview would swallow the drop before
            // the page could see it, so a person dragging a file onto a
            // terminal would watch nothing happen.
            .disable_drag_drop_handler()
            .build()
            .map_err(|e| e.to_string())?;
        super::apply_native_window_icon(&app, &builder);
        // Explicitly claim OS keyboard focus for the new window so typing
        // immediately reaches the terminal instead of the Commander window
        // behind it on Wayland/X11/Windows window managers.
        let _ = builder.show();
        let _ = builder.set_focus();
        // A closed window is a shell nobody is looking at, so closing it closes
        // the shell. The page cannot be relied on here: a window being
        // destroyed does not run its unload handlers, so a remote PTY would
        // outlive the window for as long as the app ran, holding its SSH
        // channel open on the server.
        let closed_id = terminal.clone();
        let service = state.service.clone();
        builder.on_window_event(move |event| {
            if let tauri::WindowEvent::Destroyed = event {
                let _ = service.dispatch(ApiEnvelope {
                    method: "POST".to_string(),
                    path: "/api/terminal/close".to_string(),
                    body: json!({ "terminal": closed_id }),
                });
            }
        });

        Ok(json!({ "label": label, "existing": false }))
    }

    /// Runs `work` on the thread GTK allows clipboard access from.
    #[cfg(target_os = "linux")]
    fn on_gtk_main_thread<T: Send + 'static>(
        app: &tauri::AppHandle,
        timed_out: &str,
        work: impl FnOnce() -> Result<T, sshboss_platform::PlatformError> + Send + 'static,
    ) -> Result<T, String> {
        if sshboss_platform::linux::is_gtk_main_thread() {
            return work().map_err(|e| e.to_string());
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        app.run_on_main_thread(move || {
            let _ = tx.send(work());
        })
        .map_err(|e| e.to_string())?;
        rx.recv_timeout(std::time::Duration::from_millis(1500))
            .map_err(|_| timed_out.to_string())?
            .map_err(|e| e.to_string())
    }

    /// Reads UTF-8 text from the native OS clipboard so terminal right-click
    /// paste works reliably across Linux (Wayland/X11 WebKitGTK), Windows
    /// (unfocused WebView2), and Android (`ClipboardManager`).
    #[tauri::command]
    pub async fn sshboss_read_clipboard(
        app: tauri::AppHandle,
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<serde_json::Value, String> {
        let _ = (&app, &state);
        #[cfg(target_os = "linux")]
        let result = on_gtk_main_thread(
            &app,
            "Timed out reading GTK clipboard.",
            sshboss_platform::linux::read_clipboard_text_on_main_thread,
        );
        #[cfg(target_os = "windows")]
        let result = sshboss_platform::windows::read_clipboard_text();
        #[cfg(target_os = "android")]
        let result = state.android_state().read_clipboard_text();
        Ok(match result {
            Ok(text) => json!({ "success": true, "text": text }),
            Err(error) => json!({ "success": false, "error": error.to_string() }),
        })
    }

    /// Writes UTF-8 text to the native OS clipboard across Linux, Windows, and Android.
    #[tauri::command]
    pub async fn sshboss_write_clipboard(
        app: tauri::AppHandle,
        state: tauri::State<'_, TauriBridge>,
        text: String,
    ) -> Result<serde_json::Value, String> {
        let _ = (&app, &state);
        #[cfg(target_os = "linux")]
        let result = on_gtk_main_thread(&app, "Timed out writing GTK clipboard.", move || {
            sshboss_platform::linux::write_clipboard_text_on_main_thread(&text)
        });
        #[cfg(target_os = "windows")]
        let result = sshboss_platform::windows::write_clipboard_text(&text);
        #[cfg(target_os = "android")]
        let result = state.android_state().write_clipboard_text(&text);
        Ok(match result {
            Ok(()) => json!({ "success": true }),
            Err(error) => json!({ "success": false, "error": error.to_string() }),
        })
    }

    #[tauri::command]
    pub async fn sshboss_request_saf_tree(
        state: tauri::State<'_, TauriBridge>,
        uri: String,
    ) -> Result<serde_json::Value, String> {
        let entry = super::android::register_saf_tree(&state.android_state(), &uri)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "success": true, "root": entry }))
    }

    /// Opens Android's document picker and returns the granted tree URI.
    ///
    /// The shell cannot open the picker from Rust without an activity result
    /// callback, so the Kotlin plugin installs a launcher and answers here. A
    /// cancelled picker is a normal `{ "cancelled": true }`, not an error, so
    /// the page can leave the root switcher where it was.
    #[tauri::command]
    pub async fn sshboss_pick_saf_tree(
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<serde_json::Value, String> {
        match state.android_state().pick_saf_tree() {
            Ok(Some(uri)) => {
                let root = super::android::register_saf_tree(&state.android_state(), &uri)
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "success": true, "uri": uri, "root": root }))
            }
            Ok(None) => Ok(json!({ "success": true, "cancelled": true })),
            Err(error) => Ok(json!({ "success": false, "error": error.to_string() })),
        }
    }

    /// Android's launch URLs arrive as ACTION_VIEW intents the plugin stages,
    /// not as process arguments. Only a well-formed session URL reaches the
    /// page - it is reviewed there and never connected implicitly. The take
    /// acknowledges what it hands over and every URL that could never be
    /// reviewed, so a restart does not re-offer either.
    #[cfg(target_os = "android")]
    #[tauri::command]
    pub async fn sshboss_take_launch_url(
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<Option<String>, String> {
        let android = std::sync::Arc::clone(state.android_state());
        tauri::async_runtime::spawn_blocking(move || {
            let staged = android.staged_link_uris().map_err(|e| e.to_string())?;
            let (taken, mut acknowledge) =
                sshboss_platform::cli_args::split_reviewable_session_url(staged);
            if let Some(url) = taken.as_ref() {
                acknowledge.push(url.clone());
            }
            android.acknowledge_link_uris(&acknowledge).map_err(|e| e.to_string())?;
            Ok(taken)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    #[tauri::command]
    pub async fn sshboss_handle_share_intent(
        state: tauri::State<'_, TauriBridge>,
        uris: Vec<String>,
    ) -> Result<serde_json::Value, String> {
        let _activity = state.service.begin_config_activity()?;
        let staged = state
            .android_state()
            .stage_share_uris(&uris)
            .map_err(|e| e.to_string())?;
        // Record pending manifest identical to desktop --shell-upload flow.
        let cfg_dir = state.service.config_root();
        let staged_buf: Vec<std::path::PathBuf> = staged;
        let manifest = sshboss_service::ops::record_shell_upload_manifest(&cfg_dir, &staged_buf)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "success": true, "staged": staged_buf, "manifest": manifest }))
    }

    /// Prepare a private export before granting the chosen Android app read
    /// access. The batch is never supplied by the webview and is discarded on
    /// every failure; chooser success retains it for the receiver to read. What
    /// the answer reports is that the chooser opened - never that the receiver
    /// read anything, which happens afterwards in another process.
    #[cfg(target_os = "android")]
    #[tauri::command]
    pub async fn sshboss_share_files(
        state: tauri::State<'_, TauriBridge>,
        side: String,
        tab: Option<u64>,
        directory: String,
        names: Vec<String>,
    ) -> Result<serde_json::Value, String> {
        let _activity = state.service.begin_config_activity()?;
        if names.is_empty() || names.len() > sshboss_platform::android::host::MAX_EXPORT_FILES {
            return Err("Select between 1 and 32 files to share.".to_string());
        }
        let mut seen = std::collections::HashSet::new();
        for name in &names {
            sshboss_service::ops::validate_leaf_name(name)?;
            if !seen.insert(name) { return Err("Duplicate file name.".to_string()); }
        }
        if side != "local" && side != "remote" { return Err("Invalid share source.".to_string()); }
        if side == "remote" && tab.is_none() { return Err("No active remote session.".to_string()); }
        let bridge = state.android_state().export_bridge().map_err(|e| e.to_string())?;
        // The batch discards itself unless the chooser opened, so every early
        // return below - a cancelled or refused remote download included -
        // leaves no private cache behind that nobody was offered. That rule is
        // `share_export::ExportBatch`, which the host suites test; this command
        // is compiled for Android only.
        let batch = sshboss_service::share_export::ExportBatch::prepare(bridge.clone())?;
        if side == "remote" {
            state.service.stage_remote_share(tab.unwrap(), &directory, &names, batch.path()).await?;
        } else {
            bridge.stage_local_export(batch.path(), &directory, &names).map_err(|e| e.to_string())?;
        }
        batch.open(&names)?;
        Ok(json!({ "success": true }))
    }

    /// Opens Android browser intents, or the project's fixed website on
    /// desktop. Desktop must not expose a general-purpose URI launcher to IPC.
    #[tauri::command]
    pub async fn sshboss_open_external_uri(
        state: tauri::State<'_, TauriBridge>,
        uri: String,
    ) -> Result<serde_json::Value, String> {
        #[cfg(target_os = "android")]
        state.android_state().open_external_uri(&uri).map_err(|e| e.to_string())?;
        #[cfg(not(target_os = "android"))]
        {
            let _ = state;
            if uri != "https://fairuniversal.com" {
                return Err("Unsupported external URI".to_string());
            }
            sshboss_platform::gui_os::open_url_in_browser(&uri)?;
        }
        Ok(json!({ "opened": true }))
    }

    #[tauri::command]
    pub async fn sshboss_foreground_start(
        state: tauri::State<'_, TauriBridge>,
        title: String,
        ongoing: usize,
    ) -> Result<serde_json::Value, String> {
        state
            .android_state()
            .foreground_start(&title, ongoing)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "success": true, "running": true }))
    }

    #[tauri::command]
    pub async fn sshboss_foreground_update(
        state: tauri::State<'_, TauriBridge>,
        done: u64,
        total: u64,
    ) -> Result<serde_json::Value, String> {
        state
            .android_state()
            .foreground_update(done, total)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "success": true }))
    }

    #[tauri::command]
    pub async fn sshboss_foreground_stop(
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<serde_json::Value, String> {
        state.android_state().foreground_stop().map_err(|e| e.to_string())?;
        Ok(json!({ "success": true, "running": false }))
    }

    /// Drains newly delivered Android `ACTION_SEND`, `ACTION_SEND_MULTIPLE`, and
    /// `ACTION_VIEW` intents from the thin Kotlin activity shim into the durable
    /// Rust incoming-intent store immediately when `onNewIntent` fires.
    #[tauri::command]
    pub async fn sshboss_drain_android_intents(
        state: tauri::State<'_, TauriBridge>,
    ) -> Result<serde_json::Value, String> {
        let android = std::sync::Arc::clone(state.android_state());
        tauri::async_runtime::spawn_blocking(move || {
            android.drain_pending_intents().map_err(|e| e.to_string())?;
            Ok(json!({ "success": true }))
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

#[cfg(all(feature = "native-shell", target_os = "android"))]
static SHARED_ANDROID_SERVICE: std::sync::OnceLock<CommanderService> = std::sync::OnceLock::new();

#[cfg(all(feature = "native-shell", not(target_os = "android")))]
fn apply_native_window_icon(app: &tauri::AppHandle, window: &tauri::WebviewWindow) {
    #[cfg(windows)]
    if let Ok(hwnd) = window.hwnd() {
        if sshboss_platform::windows::apply_embedded_app_icon_to_window(hwnd.0) {
            return;
        }
    }
    if let Some(icon) = app.default_window_icon() {
        let _ = window.set_icon(icon.clone());
    }
}

#[cfg(all(feature = "native-shell", not(target_os = "android")))]
fn focus_or_recreate_main_window(app: &tauri::AppHandle) {
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        return;
    }
    if let Ok(win) =
        WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
            .title("SSHBoss")
            .inner_size(1280.0, 820.0)
            .min_inner_size(360.0, 540.0)
            .build()
    {
        apply_native_window_icon(app, &win);
        let _ = win.set_focus();
    }
}

#[cfg(feature = "native-shell")]
fn build_native_app_with_bridge(
    #[allow(unused_variables)] desktop_bridge: Option<TauriBridge>,
) -> tauri::Builder<tauri::Wry> {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder.plugin(android::mobile_plugin());
    // Tauri asks every registered plugin about each top-level navigation, for
    // every webview it creates - including the window declared in
    // `tauri.conf.json`, which no builder in this file ever sees. This is what
    // keeps a packaged window on the application's own document: hostile content
    // cannot replace the UI in the process that holds the vault and the IPC
    // commands, and cannot turn the window into a browser for a remote origin.
    let builder = builder.plugin(
        tauri::plugin::Builder::<tauri::Wry, ()>::new("sshboss-navigation")
            .on_navigation(|_webview, url| navigation::allow_webview_navigation(url.as_str()))
            .build(),
    );
    #[cfg(not(target_os = "android"))]
    let builder = builder
        .manage(desktop_bridge.unwrap_or_default())
        .setup(|app| {
            use tauri::Manager;
            #[cfg(windows)]
            sshboss_platform::windows::notify_shell_exe_icon_updated();
            #[cfg(target_os = "linux")]
            sshboss_platform::linux::apply_gtk_default_icon_name();
            if let Some(win) = app.get_webview_window("main") {
                apply_native_window_icon(app.handle(), &win);
            }
            if app.state::<TauriBridge>().service.has_config_lock() {
                let app_handle = app.handle().clone();
                let bridge = app.state::<TauriBridge>().inner().clone();
                // The automation handler dispatches into the same service the
                // window drives, so a script can reach exactly what the page can
                // and nothing more. It runs on the channel's own thread, one
                // request at a time; that thread is not a runtime worker, so it
                // waits on the async dispatcher here. Dispatching synchronously
                // instead would answer every session route - opening a tab,
                // listing a remote directory, queueing a transfer - with the
                // not-found shape, because those live in the async table.
                let automation = bridge.clone();
                match sshboss_platform::SingleInstanceServer::start_with_automation(
                    &sshboss_platform::default_config_dir(),
                    move |url| {
                        if let Some(url) = url {
                            if !bridge.enqueue_launch_url(url) { return false; }
                        }
                        let handle = app_handle.clone();
                        let _ = app_handle.run_on_main_thread(move || {
                            focus_or_recreate_main_window(&handle);
                        });
                        true
                    },
                    move |envelope| {
                        let service = automation.service.clone();
                        tauri::async_runtime::block_on(async move {
                            service.dispatch_automation(envelope).await
                        })
                    },
                ) {
                    Ok(instance_guard) => { app.manage(instance_guard); }
                    Err(error) => eprintln!("Could not start single-instance activation: {error}"),
                }
            } else {
                eprintln!("Single-instance activation unavailable: configuration lock not held");
            }
            Ok(())
        });
    #[cfg(target_os = "android")]
    let builder = builder.setup(|app| {
        use tauri::Manager;
        let files = app.path().app_data_dir()?;
        let cache = app.path().app_cache_dir()?;
        std::fs::create_dir_all(&files)?;
        std::fs::create_dir_all(&cache)?;
        // Android's default /data/local/tmp is not writable to app processes.
        // Set paths before constructing the service or starting any transfers.
        std::env::set_var("SSHBOSS_ANDROID_FILES_DIR", &files);
        std::env::set_var("TMPDIR", &cache);
        // Reuse one process-wide `CommanderService` across Android Activity
        // destruction/recreation when returning after background idle so the
        // new Activity never contends with the same process's `.configuration.lock`
        // or discards active sessions and vault state.
        let state = app.state::<std::sync::Arc<android::AndroidState>>().inner().clone();
        let service = SHARED_ANDROID_SERVICE
            .get_or_init(|| {
                let filesystem = sshboss_platform::NativeLocalFs::with_saf(state.clone());
                CommanderService::application(
                    sshboss_platform::default_config_dir(),
                    std::sync::Arc::new(filesystem),
                    Ok(files),
                    Some(state.clone()),
                )
            })
            .clone();
        let _ = service.retry_config_lock();
        app.manage(TauriBridge::for_android_app(service, state));
        Ok(())
    });
    // A window with `dragDropEnabled` consumes the drop before the page sees it,
    // so the page's HTML5 handler never runs in the native window. The paths the
    // operating system produced are handed to the page instead, and the page
    // queues them through the same endpoint a browser's byte drop uses: one
    // queue, one conflict answer, one overwrite rule in all three apps.
    #[cfg(not(target_os = "android"))]
    let builder = builder.on_window_event(|window, event| {
        use tauri::{Emitter, WindowEvent};
        // The setup callback can run before Windows exposes a usable HWND. The
        // harness and single-instance activation both focus the native window,
        // so apply the embedded small *and* large icons once that handle exists.
        // Tauri's fallback `set_icon` only sets ICON_SMALL on Windows.
        #[cfg(windows)]
        if let WindowEvent::Focused(true) = &event {
            if let Ok(hwnd) = window.hwnd() {
                sshboss_platform::windows::apply_embedded_app_icon_to_window(hwnd.0);
            }
        }
        if let WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, position }) = event {
            // The webview converts the physical position to CSS pixels and
            // identifies the pane under the cursor.
            if let Some(warning) =
                deliver_drop_paths(|name, payload| window.emit(name, payload).map_err(|e| e.to_string()), &paths, (position.x, position.y))
            {
                eprintln!("{warning}");
            }
        }
    });
    builder.invoke_handler(tauri::generate_handler![
            commands::sshboss_invoke,
            commands::sshboss_biometric_status,
            commands::sshboss_biometric_enroll,
            commands::sshboss_biometric_unlock,
            commands::sshboss_biometric_disable,
            #[cfg(target_os = "android")]
            commands::sshboss_take_launch_url,
            #[cfg(not(target_os = "android"))]
            commands::sshboss_take_launch_url,
            #[cfg(not(target_os = "android"))]
            commands::sshboss_open_terminal_window,
            commands::sshboss_read_clipboard,
            commands::sshboss_write_clipboard,
            commands::sshboss_request_saf_tree,
            commands::sshboss_pick_saf_tree,
            commands::sshboss_handle_share_intent,
            #[cfg(target_os = "android")]
            commands::sshboss_share_files,
            commands::sshboss_open_external_uri,
            commands::sshboss_foreground_start,
            commands::sshboss_foreground_update,
            commands::sshboss_foreground_stop,
            commands::sshboss_drain_android_intents
        ])
}

#[cfg(feature = "native-shell")]
pub fn build_native_app() -> tauri::Builder<tauri::Wry> {
    build_native_app_with_bridge(None)
}

#[cfg(feature = "native-shell")]
pub fn run_native_app(context: tauri::Context<tauri::Wry>) {
    run_native_app_with_url(context, None);
}

#[cfg(feature = "native-shell")]
pub fn run_native_app_with_url(context: tauri::Context<tauri::Wry>, #[allow(unused_variables)] url: Option<String>) {
    #[cfg(not(target_os = "android"))]
    {
        let bridge = TauriBridge::default();
        if !bridge.service.has_config_lock() {
            let cfg_dir = sshboss_platform::default_config_dir();
            if sshboss_platform::try_signal_running_instance_with_url(&cfg_dir, url.as_deref()) {
                return;
            }
            for _ in 0..15 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                if bridge.service.retry_config_lock().is_ok() {
                    break;
                }
                if sshboss_platform::try_signal_running_instance_with_url(&cfg_dir, url.as_deref()) {
                    return;
                }
            }
        }
        if let Some(url) = url { let _ = bridge.enqueue_launch_url(url); }
        #[cfg(target_os = "linux")]
        sshboss_platform::linux::configure_desktop_app_identity(
            include_bytes!("../icons/icon.png"),
            include_bytes!("../../../debian/sshboss.png"),
        );
        build_native_app_with_bridge(Some(bridge))
            .run(context)
            .expect("failed to run SSHBoss Tauri shell");
    }
    #[cfg(target_os = "android")]
    {
        build_native_app()
            .run(context)
            .expect("failed to run SSHBoss Tauri shell");
    }
}

#[cfg(all(feature = "native-shell", target_os = "android"))]
#[tauri::mobile_entry_point]
pub fn run() {
    run_native_app(tauri::generate_context!());
}

/// Hands the operating system's drop to the page: the payload is the lossy
/// paths and the physical position, and `emit` is the window's own. The emit
/// is the whole delivery - the window consumed the drop before the page could
/// see it, so a refusal means the user dropped files and nothing at all will
/// happen. There is no channel left to say that through - the page cannot be
/// reached, and a dialog would need the same webview - so the refusal comes
/// back as the warning the handler prints, with the reason and the count and
/// never a path: a desktop window's stderr can end up in a log nobody
/// expected, and what the user dragged is not this process's to publish.
/// The emit is an argument so a case can refuse it; no run has made a real
/// webview refuse one.
pub fn deliver_drop_paths(
    emit: impl FnOnce(&str, serde_json::Value) -> Result<(), String>,
    paths: &[std::path::PathBuf],
    position: (f64, f64),
) -> Option<String> {
    let payload = serde_json::json!({
        "paths": paths.iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
        "position": { "x": position.0, "y": position.1 },
    });
    match emit("native:file-drop", payload) {
        Ok(()) => None,
        Err(error) => Some(format!(
            "Warning: a drop of {} path(s) could not be handed to the page ({error}); nothing will be queued for it.",
            paths.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The warning the drag-drop handler prints when the page could not be
    /// reached - the one the `gui.native-path-drop` row said had never been
    /// produced - is produced here by an emit that refuses: it names the
    /// count and the reason and never a path, and the payload a willing emit
    /// receives is the lossy paths with the position.
    #[test]
    fn a_refused_drop_hand_off_is_reported_with_the_count_and_the_reason_and_never_a_path() {
        let paths = vec![std::path::PathBuf::from("/home/someone/secret-plan.txt"), std::path::PathBuf::from("/home/someone/notes.txt")];
        let warning = deliver_drop_paths(|_, _| Err("webview gone".to_string()), &paths, (10.0, 20.0))
            .expect("the refusal is reported");
        assert_eq!(
            warning,
            "Warning: a drop of 2 path(s) could not be handed to the page (webview gone); nothing will be queued for it."
        );
        assert!(!warning.contains("secret-plan"), "the paths are not printed: {warning}");
        let mut seen: Option<(String, serde_json::Value)> = None;
        let delivered = deliver_drop_paths(
            |name, payload| {
                seen = Some((name.to_string(), payload));
                Ok(())
            },
            &paths,
            (10.0, 20.0),
        );
        assert!(delivered.is_none(), "a willing emit is not reported: {delivered:?}");
        let (name, payload) = seen.expect("the emit was called once");
        assert_eq!(name, "native:file-drop");
        assert_eq!(payload["paths"], json!(["/home/someone/secret-plan.txt", "/home/someone/notes.txt"]));
        assert_eq!(payload["position"]["x"], 10.0);
        assert_eq!(payload["position"]["y"], 20.0);
    }

    #[test]
    fn shared_paths_are_acknowledged_only_after_publication() {
        let pending = vec![std::path::PathBuf::from("staged-one"), std::path::PathBuf::from("staged-two")];
        let mut acknowledged = Vec::new();
        let result = publish_pending_shares(&pending,
            |path| if path.ends_with("staged-two") { Err("disk full".into()) } else { Ok(()) },
            |path| { acknowledged.push(path.to_path_buf()); Ok(()) });
        assert!(result.is_err());
        assert_eq!(acknowledged, pending[..1]);
        let mut published = Vec::new();
        publish_pending_shares(&pending[1..], |path| { published.push(path.to_path_buf()); Ok(()) },
            |path| { acknowledged.push(path.to_path_buf()); Ok(()) }).unwrap();
        assert_eq!(published, pending[1..]);
        assert_eq!(acknowledged, pending);
    }

    /// A directory removed when the case ends.
    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    /// A bridge whose configuration and vault are in a directory of its own.
    fn scratch_bridge(filesystem: sshboss_platform::NativeLocalFs) -> (Scratch, TauriBridge) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("sshboss-tauri-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let service = CommanderService::application(root.join("config"), std::sync::Arc::new(filesystem), Ok(root.clone()), None);
        (Scratch(root), TauriBridge::new(service))
    }

    #[test]
    fn launch_url_queue_is_bounded_and_rejects_untrusted_schemes() {
        let (_root, bridge) = scratch_bridge(sshboss_platform::NativeLocalFs::new());
        assert!(!bridge.enqueue_launch_url("https://example.test".into()));
        for i in 0..16 { assert!(bridge.enqueue_launch_url(format!("sftp://host/{i}"))); }
        assert!(!bridge.enqueue_launch_url("sftp://host/overflow".into()));
        let mut queue = bridge.launch_urls.lock().unwrap();
        assert_eq!(queue.pop_front().as_deref(), Some("sftp://host/0"));
        assert_eq!(queue.len(), 15);
    }

    /// A SAF tree that lives in memory, so the desktop test can drive the same
    /// `content://` listing and write paths the Android app uses.
    #[derive(Default)]
    struct MemorySaf {
        written: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    impl sshboss_platform::android::SafBridge for MemorySaf {
        fn request_tree(&self) -> Result<Option<String>, sshboss_platform::PlatformError> {
            Ok(Some("content://com.example/tree/primary%3ADocuments".to_string()))
        }
        fn granted_trees(
            &self,
        ) -> Result<Vec<sshboss_types::LocalRootEntry>, sshboss_platform::PlatformError> {
            Ok(vec![sshboss_types::LocalRootEntry {
                path: "content://com.example/tree/primary%3ADocuments".to_string(),
                label: "Documents (SAF)".to_string(),
                kind: "saf_tree".to_string(),
                read_only: false,
            }])
        }
        fn list_tree(
            &self,
            _tree_uri: &str,
        ) -> Result<Vec<sshboss_types::FileEntry>, sshboss_platform::PlatformError> {
            Ok(self
                .written
                .lock()
                .unwrap()
                .iter()
                .map(|(uri, bytes)| sshboss_types::FileEntry {
                    name: uri.rsplit('/').next().unwrap_or_default().to_string(),
                    size: bytes.len() as u64,
                    is_dir: false,
                    is_symlink: false,
                    broken_link: false,
                    date: String::new(),
                    mtime: 0,
                    permissions: String::new(),
                    owner: None,
                    group: None,
                })
                .collect())
        }
        fn stat_uri(
            &self,
            uri: &str,
        ) -> Result<sshboss_types::FileEntry, sshboss_platform::PlatformError> {
            self.list_tree(uri)?
                .into_iter()
                .find(|entry| uri.ends_with(&entry.name))
                .ok_or_else(|| sshboss_platform::PlatformError::UnsupportedUri(uri.to_string()))
        }
        fn read_uri_bytes(
            &self,
            uri: &str,
        ) -> Result<Vec<u8>, sshboss_platform::PlatformError> {
            self.written
                .lock()
                .unwrap()
                .iter()
                .find(|(name, _)| name == uri)
                .map(|(_, bytes)| bytes.clone())
                .ok_or_else(|| sshboss_platform::PlatformError::UnsupportedUri(uri.to_string()))
        }
        fn read_uri_chunk(
            &self,
            uri: &str,
            offset: u64,
            length: usize,
        ) -> Result<Vec<u8>, sshboss_platform::PlatformError> {
            Ok(self.read_uri_bytes(uri)?.into_iter().skip(offset as usize).take(length).collect())
        }
        fn append_uri_chunk(
            &self,
            uri: &str,
            data: &[u8],
        ) -> Result<(), sshboss_platform::PlatformError> {
            let mut written = self.written.lock().unwrap();
            let (_, bytes) = written
                .iter_mut()
                .find(|(name, _)| name == uri)
                .ok_or_else(|| sshboss_platform::PlatformError::UnsupportedUri(uri.to_string()))?;
            bytes.extend_from_slice(data);
            Ok(())
        }
        fn write_uri_bytes(
            &self,
            parent_uri: &str,
            name: &str,
            data: &[u8],
        ) -> Result<String, sshboss_platform::PlatformError> {
            if name.contains('/') {
                return Err(sshboss_platform::PlatformError::UnsupportedUri(
                    name.to_string(),
                ));
            }
            let uri = format!("{parent_uri}/document/{name}");
            self.written.lock().unwrap().push((uri.clone(), data.to_vec()));
            Ok(uri)
        }
        fn mkdir_uri(
            &self,
            parent_uri: &str,
            name: &str,
        ) -> Result<String, sshboss_platform::PlatformError> {
            Ok(format!("{parent_uri}/document/{name}"))
        }
        fn delete_uri(&self, uri: &str) -> Result<(), sshboss_platform::PlatformError> {
            self.written.lock().unwrap().retain(|(name, _)| name != uri);
            Ok(())
        }
        fn rename_uri(
            &self,
            uri: &str,
            new_name: &str,
        ) -> Result<String, sshboss_platform::PlatformError> {
            let mut written = self.written.lock().unwrap();
            let Some((name, _)) = written.iter_mut().find(|(name, _)| name == uri) else {
                return Err(sshboss_platform::PlatformError::UnsupportedUri(uri.to_string()));
            };
            let parent = name.rsplit_once('/').map(|(parent, _)| parent).unwrap_or_default();
            *name = format!("{parent}/document/{new_name}");
            Ok(name.clone())
        }
    }

    #[test]
    fn tauri_bridge_routes_status_without_network_socket() {
        let (_root, bridge) = scratch_bridge(sshboss_platform::NativeLocalFs::new());
        let reply = bridge.invoke(ApiEnvelope {
            method: "GET".to_string(),
            path: "/api/status".to_string(),
            body: json!({}),
        });
        assert_eq!(reply.status, 200);
        assert!(reply.payload.get("local_roots").is_some());
    }

    #[test]
    fn host_capability_profiles_match_the_shared_rust_typescript_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../fixtures/api/host-capabilities-contract.json"
        ))
        .unwrap();
        let profiles = json!({
            "linux": host_capabilities_for(
                HostPlatform::Linux,
                HostCapabilityBridges { biometrics: true, ..HostCapabilityBridges::default() },
                true,
                true,
            ),
            "windows": host_capabilities_for(
                HostPlatform::Windows,
                HostCapabilityBridges { biometrics: true, ..HostCapabilityBridges::default() },
                true,
                true,
            ),
            "android": host_capabilities_for(
                HostPlatform::Android,
                HostCapabilityBridges {
                    saf_trees: true,
                    share_intents: true,
                    foreground_transfers: true,
                    biometrics: true,
                },
                false,
                false,
            ),
        });
        assert_eq!(profiles, fixture["profiles"]);
    }

    #[test]
    fn supported_hosts_fail_closed_without_a_biometric_bridge() {
        for platform in [HostPlatform::Linux, HostPlatform::Windows, HostPlatform::Android] {
            let profile = host_capabilities_for(
                platform,
                HostCapabilityBridges::default(),
                false,
                false,
            );
            assert!(!profile.biometrics, "{platform:?} granted biometrics without a bridge");
        }
    }

    #[test]
    fn unknown_host_capability_profile_fails_closed_even_if_bridges_were_passed() {
        let profile = serde_json::to_value(host_capabilities_for(
            HostPlatform::Unknown,
            HostCapabilityBridges {
                saf_trees: true,
                share_intents: true,
                foreground_transfers: true,
                biometrics: true,
            },
            true,
            true,
        ))
        .unwrap();
        assert_eq!(profile["platform"], "unknown");
        for capability in [
            "nativeIpc",
            "localRoots",
            "safTrees",
            "shareIntents",
            "foregroundTransfers",
            "fileDrop",
            "nativeFileDrop",
            "desktopLaunchers",
            "terminal",
            "backgroundTransfers",
            "sshAgent",
            "gssapi",
            "gssapiKex",
            "nx3",
            "biometrics",
        ] {
            assert_eq!(profile[capability], false, "unknown host grants {capability}");
        }
    }

    #[test]
    fn host_capability_endpoint_reports_the_compiled_platform_and_registered_bridges() {
        let (_root, bridge) = scratch_bridge(sshboss_platform::NativeLocalFs::new());
        let reply = bridge.invoke(ApiEnvelope {
            method: "GET".to_string(),
            path: "/api/host/capabilities".to_string(),
            body: json!({}),
        });
        assert_eq!(reply.status, 200);
        let android = bridge.android_state();
        let registered = HostCapabilityBridges {
            saf_trees: android.saf_bridge_available(),
            share_intents: android.share_bridge_available(),
            foreground_transfers: android.foreground_service_available(),
            biometrics: android.biometric_bridge_available(),
        };
        assert_eq!(
            reply.payload,
            serde_json::to_value(host_capabilities_for(
                current_host_platform(),
                registered,
                sshboss_platform::gssapi_sys::is_system_gssapi_available(),
                sshboss_platform::nx_backends::find_nxproxy().is_some(),
            ))
            .unwrap()
        );
    }

    #[test]
    fn granted_tree_is_a_local_root_and_serves_the_same_listing_api() {
        let (_root, bridge) = scratch_bridge(sshboss_platform::NativeLocalFs::with_saf(std::sync::Arc::new(MemorySaf::default())));
        let tree = "content://com.example/tree/primary%3ADocuments";

        let roots = bridge.invoke(ApiEnvelope {
            method: "GET".to_string(),
            path: "/api/local/roots".to_string(),
            body: json!({}),
        });
        assert_eq!(roots.status, 200);
        assert!(
            roots.payload["roots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|root| root["path"] == json!(tree) && root["kind"] == json!("saf_tree")),
            "a granted tree has to be listed in the same root switcher: {}",
            roots.payload
        );

        let listing = bridge.invoke(ApiEnvelope {
            method: "GET".to_string(),
            path: format!("/api/local/list?path={}", tree.replace('%', "%25")),
            body: json!({}),
        });
        assert_eq!(listing.status, 200, "{}", listing.payload);
        assert_eq!(listing.payload["path"], json!(tree));
    }

    /// The desktop window can open external editors; a headless service cannot.
    #[cfg(not(target_os = "android"))]
    #[test]
    fn desktop_window_bridge_may_spawn_an_editor() {
        assert!(
            TauriBridge::default().service.desktop_spawn_allowed(),
            "the desktop window must be allowed to start an editor"
        );
        let (_root, bridge) = scratch_bridge(sshboss_platform::NativeLocalFs::new());
        assert!(
            !bridge.service.desktop_spawn_allowed(),
            "a service that was never told where it runs must not spawn editors"
        );
    }

    #[test]
    fn tauri_bridge_android_share_and_foreground_noop_on_desktop() {
        let bridge = TauriBridge::default();
        // Register SAF tree validates URI without needing Kotlin.
        let res = android::register_saf_tree(
            &bridge.android,
            "content://com.android.externalstorage.documents/tree/primary%3ADocuments",
        );
        assert!(res.is_ok());
        assert_eq!(res.unwrap().kind, "saf_tree");
        // Foreground no-ops on desktop
        assert!(bridge.android.foreground_start("test", 1).is_ok());
        assert!(bridge.android.foreground_update(100, 200).is_ok());
        assert!(bridge.android.foreground_stop().is_ok());
    }
}

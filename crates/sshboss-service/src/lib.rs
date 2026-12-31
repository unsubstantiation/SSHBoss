//! Transport-neutral Commander backend service (`CommanderService`).
//!
//! `sshboss-tauri` (native Linux, Windows, and Android shell) routes every UI
//! command through `CommanderService::dispatch` (sync) and `dispatch_async`
//! (async for remote).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sshboss_engine::{
    decode_import_text_bytes, filemask::{join_remote_path, FileMask},
    parse_filezilla_xml, parse_ini_sessions, parse_openssh_config, parse_putty_sessions,
    parse_rclone_config, read_putty_sessions_dir, PreferencesStore, SessionStore, StoredSite,
};
use sshboss_engine::container_credentials::ContainerSessionVault;
use sshboss_engine::vault_material::materialize_vault_key_paths;
use sshboss_engine::vault_staging::{derive_public_ssh_key_or_note, stage_session_ssh_keys, stage_session_tls_material, StagedSessionKey, StagedTlsMaterial};
use sshboss_engine::vault_keys::{SSH_KEY_SCHEME, valid_id as valid_vault_key_id};
use sshboss_platform::{
    gui_os, is_saf_path, write_exclusive_private_file, LocalFs, SecretVault,
};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use sshboss_types::{
    parse_api_request, ApiEnvelope, ApiReply, AutomationRunResponse, AutomationStepResult,
    ConflictDecisionRequest, LocalLinkRequest,
    LocalListResponse, LocalMkdirRequest, LocalRenameRequest, LocalRootsResponse,
    OpenLocalTabRequest, PendingConflictSummary, QueuePriorityRequest, QueueRetryRequest,
    QueueTaskIdRequest, ServiceStatusResponse, TabIdRequest, TransfersListResponse,
    UserPreferences,
};
use serde_json::{json, Value};

pub mod auto_reconnect;
pub mod automation_script;
pub mod cli_actions;
pub mod commander_logic;
pub mod monitor;
pub mod ops;
pub mod queue;
pub mod rdp_bridge;
pub mod share_export;
pub mod tabs;
pub mod terminal_bridge;
pub mod x2go_bridge;
mod vault;
mod backup;
mod desktop_and_terminal;
mod rdp_routes;
mod interchange;
mod recursive_touch;
mod local_and_drop_ops;
mod remote_ops;
mod router;
mod sessions_and_stores;
mod sync_and_transfer_ops;
mod tab_and_hostkey_ops;
use interchange::*;

use tabs::{TabRuntime, parse_tab_id_str, session_is_local, collect_session_folders, stored_site_to_gui_json};
use sshboss_engine::url_and_raw::GuiConnectError;

/// Only use the encrypted stored site's password for the same connected
/// identity. A form override or a later site edit must not redirect a secret.
fn saved_sudo_credentials(
    tab: &TabRuntime,
    store: &SessionStore,
) -> Option<(String, String)> {
    let spec = tab.spec.as_ref()?;
    let site = store.find(tab.site_name.as_deref()?)?;
    if site.extra_fields.get("sudo_password_auto").map(String::as_str) != Some("1")
        || spec.raw_fields.get("sudo_password_auto").map(String::as_str) != Some("1")
        || !tabs::site_matches_endpoint(site, &spec.session.host, spec.session.port)
        || site.username != spec.session.username
        || site.protocol != spec.session.protocol
        || site.password_error.is_some() {
        return None;
    }
    let password = site.password.as_ref().filter(|p| !p.is_empty())?;
    if spec.session.password.as_ref() != Some(password) { return None; }
    Some((site.username.clone(), password.clone()))
}

/// What a dropped path turned out to be, once the filesystem was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DroppedKind {
    /// A regular file the backend can read itself.
    File,
    /// A directory: copied as a tree, never read as bytes.
    Directory,
    /// A granted Android folder; its bytes come from the document provider.
    SafUri,
}

#[derive(Clone)]
struct ExternalEditSession {
    id: String,
    tab_id: Option<u64>,
    is_remote: bool,
    target_path: String,
    staged_path: PathBuf,
    staged_dir: Option<PathBuf>,
    last_content_hash: Option<String>,
    base_remote_mtime: Option<i64>,
    base_remote_etag: Option<String>,
    editor_label: String,
    upload_count: u64,
    last_error: Option<String>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    operation_lock: Arc<tokio::sync::Mutex<()>>,
}

struct InnerState {
    config_root: PathBuf,
    current_local_dir: Option<String>,
    next_tab_id: u64,
    active_tab_id: Option<u64>,
    tabs: HashMap<u64, TabRuntime>,
    challenges: HashMap<u64, TabRuntime>,
    pending_connections: std::collections::HashSet<u64>,
    /// How a close reaches a dial that is still in flight. The reservation above
    /// says a connection is coming; this is the handle that tells it to stop,
    /// registered with the reservation and removed when the dial answers.
    dial_cancels: HashMap<u64, Arc<tokio::sync::Notify>>,
    logs: Vec<Value>,
    auto_retry_at: HashMap<String, std::time::Instant>,
    auto_inflight: std::collections::HashSet<String>,
    auto_suspended: std::collections::HashSet<String>,
    pending_sites: HashMap<u64, String>,
    auto_pending: std::collections::HashSet<u64>,
    preferences: UserPreferences,
    /// Last API activity (Unix ms), for vault idle auto-lock. Stamped on
    /// every dispatch after the idle check reads the previous value.
    last_activity_ms: u64,
    /// Embedded terminals, one per open terminal window.
    terminals: terminal_bridge::TerminalRegistry,
    x2go: HashMap<u64, X2GoRegistered>,
    /// Live X2Go sound/folder-sharing sessions keyed by tab, with the SSH
    /// connection they were started on (unmount and forward-cancel need it).
    x2go_shares: HashMap<u64, (Arc<sshboss_proto::ssh::SshConnection>, sshboss_proto::x2go_share::X2GoShareSession)>,
    rdp: HashMap<u64, RdpRegistered>,
    rdp_pending: HashMap<u64, RdpPending>,
    rdp_next_generation: u64,
    x2go_next_generation: u64,
    x2go_pending: std::collections::HashSet<u64>,
    x2go_stopping: std::collections::HashSet<u64>,
    monitors: monitor::Monitors,
    external_edits: HashMap<String, ExternalEditSession>,
}

// Releases a site reservation even if the requesting window disappears mid-dial.
struct AutoReconnectReservation { state: Arc<Mutex<InnerState>>, name: String, completed: bool }
impl Drop for AutoReconnectReservation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.auto_inflight.remove(&self.name);
            if !self.completed {
                let ids: Vec<u64> = state.pending_sites.iter().filter_map(|(id, name)| (name == &self.name && state.auto_pending.contains(id)).then_some(*id)).collect();
                for id in ids { state.pending_sites.remove(&id); state.pending_connections.remove(&id); state.auto_pending.remove(&id); }
            }
        }
    }
}

/// The action log keeps this many of the newest lines.
const MAX_LOG_ENTRIES: usize = 500;

/// Adds one line to the action log and drops the oldest one past the limit.
fn push_log(logs: &mut Vec<Value>, text: &str, level: &str) {
    logs.push(json!({"text": text, "level": level, "timestamp_ms": sshboss_types::date::unix_now_ms()}));
    if logs.len() > MAX_LOG_ENTRIES {
        wipe_log_entry(&mut logs.remove(0));
    }
}

// Logs are kept only in process memory. Wipe the owned text on eviction,
// explicit lock, and normal service destruction; copies in a browser or OS
// crash dump cannot be guaranteed to be erased.
fn wipe_log_entry(entry: &mut Value) {
    use zeroize::Zeroize;
    match entry {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => for item in items { wipe_log_entry(item); },
        Value::Object(fields) => for value in fields.values_mut() { wipe_log_entry(value); },
        _ => {},
    }
}
fn wipe_logs(logs: &mut Vec<Value>) {
    for entry in logs.iter_mut() { wipe_log_entry(entry); }
    logs.clear();
}
impl Drop for InnerState {
    fn drop(&mut self) { wipe_logs(&mut self.logs); }
}

/// Whether a remote external editor still holds staged changes for this tab,
/// which is the one reason `handle_tabs_close` refuses to close it. `cancel_dial`
/// asks the same question before it signals, so that a close which will be
/// refused does not take the tab's connection attempt down with it.
fn remote_edit_open_for_tab(state: &InnerState, tab_id: u64) -> bool {
    state.external_edits.values().any(|edit| edit.is_remote && edit.tab_id == Some(tab_id))
}

struct RdpPending {
    cancel: tokio::sync::watch::Sender<bool>,
    request_id: Option<String>,
}

struct RdpRegistered {
    generation: String,
    bridge: rdp_bridge::RdpBridge,
    frame: Option<RdpFrameTransfer>,
}
struct RdpFrameTransfer { frame: sshboss_proto::rdp_session::RdpFrame, offset: usize }

impl InnerState {
    /// Cancel an in-flight dial and drop the active viewer for a changed tab.
    fn close_rdp_for_tab(&mut self, tab: u64) {
        if let Some(pending) = self.rdp_pending.remove(&tab) { pending.cancel.send_replace(true); }
        self.rdp.remove(&tab);
    }
}

struct RdpOpenReservation {
    state: Arc<Mutex<InnerState>>,
    tab: u64,
    cancel: tokio::sync::watch::Sender<bool>,
}
impl Drop for RdpOpenReservation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            if state.rdp_pending.get(&self.tab).is_some_and(|current| current.cancel.same_channel(&self.cancel)) {
                state.rdp_pending.remove(&self.tab);
            }
        }
    }
}

// A generation correlates delayed browser requests with the bridge that issued
// them. It is not an authentication credential; normal API access controls apply.
struct X2GoRegistered { generation: String, viewer: X2GoViewer }

/// One open X2Go viewer: the built-in KDrive bridge, or a managed local
/// nxproxy process serving an NX session (its tunnel and agent guard are
/// cleaned up with the handle; dropping the guard schedules the agent's
/// terminate-on-new / suspend-on-resumed cleanup).
enum X2GoViewer {
    KDrive(x2go_bridge::X2GoBridge),
    Nx(Box<NxViewerSession>),
}

struct NxViewerSession {
    proxy: sshboss_platform::nx_backends::NxProxySession,
    tunnel: sshboss_proto::x2go_transport::NxTunnelHandle,
    agent: sshboss_proto::x2go_control::X2GoAgentGuard,
    /// Browser-viewer state when the desktop renders into a private Xvfb
    /// display shown in the page; `None` keeps the native nxproxy window.
    viewer: Option<NxBrowserViewer>,
}

/// Live NX browser-viewer state: the private display, its tools, the
/// latest captured frame plus pending clipboard text, and the pump task
/// filling them. The pump is aborted by `finish`; the Xvfb child dies
/// with this struct.
struct NxBrowserViewer {
    display: String,
    auth: std::path::PathBuf,
    tools: sshboss_platform::nx_viewer_backends::NxViewerTools,
    allow_clipboard: bool,
    frames: Arc<Mutex<NxFrameState>>,
    /// Texts this service wrote into each selection (index = viewer
    /// selection), so the pump does not echo them back to the browser.
    clipboard_written: Arc<Mutex<[Option<String>; 2]>>,
    pump: tokio::task::JoinHandle<()>,
    _xvfb: sshboss_platform::nx_viewer_backends::XvfbSession,
}

/// Clonable NX browser-viewer handles for the input and clipboard routes
/// (the live session itself stays in the tab registry).
#[derive(Clone)]
struct NxViewerHandle {
    display: String,
    auth: std::path::PathBuf,
    tools: sshboss_platform::nx_viewer_backends::NxViewerTools,
    written: Arc<Mutex<[Option<String>; 2]>>,
}

/// Where an X2Go input/clipboard request goes: the KDrive bridge, or a
/// browser-viewer NX display driven through the external X tools.
enum X2GoInputTarget {
    KDrive(x2go_bridge::X2GoInput),
    NxBrowser(NxViewerHandle),
}

impl NxBrowserViewer {
    fn handle(&self) -> NxViewerHandle {
        NxViewerHandle {
            display: self.display.clone(),
            auth: self.auth.clone(),
            tools: self.tools.clone(),
            written: Arc::clone(&self.clipboard_written),
        }
    }
}

/// Latest captured frame and outbound selection state, filled by the
/// pump task and drained by the poll route.
struct NxFrameState {
    sequence: u64,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    served: u64,
    pending_selection: Option<(u32, String)>,
}

impl X2GoViewer {
    fn is_finished(&mut self) -> bool {
        match self {
            X2GoViewer::KDrive(bridge) => bridge.is_finished(),
            X2GoViewer::Nx(session) => !session.proxy.is_running(),
        }
    }

    async fn finish(self, suspend: bool) -> Result<(), &'static str> {
        match self {
            X2GoViewer::KDrive(bridge) => {
                if suspend { bridge.suspend().await } else { bridge.close().await }
            }
            X2GoViewer::Nx(session) => {
                let NxViewerSession { mut proxy, tunnel, agent, viewer } = *session;
                proxy.terminate();
                tunnel.abort();
                if let Some(viewer) = viewer {
                    viewer.pump.abort();
                }
                if suspend {
                    agent.suspend().await
                        .map_err(|_| "X2Go session suspend failed.")
                } else {
                    agent.close().await
                        .map_err(|_| "X2Go agent cleanup failed.")
                }
            }
        }
    }
}

fn x2go_clipboard_opt_in(body: &Value) -> bool {
    flag_field(body, "allow_clipboard")
}

/// The per-open X2Go folder-sharing list: absolute local directory paths
/// from the `share_dirs` array. Non-absolute or non-string entries are
/// dropped; the proto layer further keeps existing directories only.
fn x2go_share_dirs(body: &Value) -> Vec<std::path::PathBuf> {
    let Some(items) = body.get("share_dirs").and_then(Value::as_array) else { return Vec::new() };
    let mut dirs = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else { continue };
        let text = text.trim();
        if text.is_empty() { continue; }
        let path = std::path::PathBuf::from(text);
        if path.is_absolute() { dirs.push(path); }
    }
    dirs
}

/// Owns a just-started X2Go share session until the viewer registration
/// commits it to the tab's slot. Dropping an uncommitted guard closes the
/// shares in the background (unmount/forward-cancel are async); the proto
/// session's own Drop remains the synchronous backstop.
struct X2GoSharesGuard {
    state: Arc<Mutex<InnerState>>,
    tab: u64,
    ssh: Arc<sshboss_proto::ssh::SshConnection>,
    session: Option<sshboss_proto::x2go_share::X2GoShareSession>,
}

impl X2GoSharesGuard {
    fn new(state: Arc<Mutex<InnerState>>, tab: u64, ssh: Arc<sshboss_proto::ssh::SshConnection>, session: sshboss_proto::x2go_share::X2GoShareSession) -> Self {
        Self { state, tab, ssh, session: Some(session) }
    }

    fn commit(mut self) {
        if let Some(session) = self.session.take() {
            match self.state.lock() {
                Ok(mut state) => {
                    state.x2go_shares.insert(self.tab, (Arc::clone(&self.ssh), session));
                }
                Err(_) => {
                    // Poisoned state: the session drops here (sync cleanup).
                }
            }
        }
    }
}

impl Drop for X2GoSharesGuard {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else { return };
        let ssh = Arc::clone(&self.ssh);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { session.close(&ssh).await });
        }
        // Without a runtime the session's Drop still aborts its tasks and
        // stops the embedded server.
    }
}

/// Clears a tab's in-progress reservation even if an open request is cancelled.
struct X2GoOpenReservation { state: Arc<Mutex<InnerState>>, tab: u64 }
impl Drop for X2GoOpenReservation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() { state.x2go_pending.remove(&self.tab); }
    }
}

// Kept by the detached shutdown task, including when its API caller cancels.
struct X2GoStopReservation { state: Arc<Mutex<InnerState>>, tab: u64 }
impl Drop for X2GoStopReservation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() { state.x2go_stopping.remove(&self.tab); }
    }
}

/// Drops a dial's cancellation handle when the dial answers, however it answers,
/// so a close that arrives after it cannot signal a connection that is already
/// finished and leave the signal waiting for the next one.
struct DialCancellation { state: Arc<Mutex<InnerState>>, tab: u64 }
impl Drop for DialCancellation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() { state.dial_cancels.remove(&self.tab); }
    }
}

pub const MAX_DROP_STAGING_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_DROP_STAGING_FILES: usize = 4_096;
pub const MAX_DROP_STAGING_DEPTH: usize = 64;

/// One prepared transfer job held back because its destination already
/// exists. The job is not queued until the user decides; the decision is
/// scoped to this operation only and never leaks into another transfer.
struct PendingConflictJob {
    name: String,
    source: String,
    destination: String,
    size: u64,
    job: queue::QueueJob,
    conflict: bool,
    /// Destination identity (size:mtime:kind) when the conflict was reported.
    identity: Option<String>,
    /// Strong ETag for WebDAV/S3 destinations, when the protocol gave one.
    etag: Option<String>,
}

struct PendingConflictOperation {
    id: String,
    tab_id: u64,
    direction: String,
    priority: bool,
    created: std::time::Instant,
    jobs: Vec<PendingConflictJob>,
}

/// Pending conflict decisions expire: a decision made long after the conflict
/// was shown would approve overwriting a destination nobody is looking at.
const PENDING_CONFLICT_TTL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

fn new_pending_operation_id() -> Result<String, sshboss_platform::PlatformError> {
    let id = sshboss_crypto::random::secure_hex(16)
        .map_err(|error| sshboss_platform::PlatformError::SecretVault(error.to_string()))?;
    Ok(format!("conflict-{id}"))
}

#[derive(Clone)]
pub struct CommanderService {
    local_fs: Arc<dyn LocalFs>,
    secret_vault: Arc<dyn sshboss_platform::ServiceSecretVault>,
    state: Arc<Mutex<InnerState>>,
    session_key_lock: Arc<Mutex<()>>,
    // Held for the service lifetime: a second cooperating instance must not
    // read or write a directory while restore or recovery is in progress.
    config_lock: Arc<Mutex<Result<sshboss_platform::ConfigDirectoryLock, String>>>,
    storage_startup_error: Option<String>,
    // Ordinary IPC operations hold a shared permit. Full restore requires the
    // exclusive permit, so it cannot overlap requests that began before it.
    config_activity: Arc<tokio::sync::RwLock<()>>,
    queue: queue::QueueManager,
    /// Transfer operations held for an interactive overwrite decision.
    pending_conflicts: Arc<Mutex<HashMap<String, PendingConflictOperation>>>,
    xml_log_lock: Arc<Mutex<()>>,
    // The XML log path a dropped record has already been reported for. Every
    // operation records, so reporting each drop would push real entries out of a
    // user log that keeps its last 500; one line per configured path is enough
    // to say the log has a gap and why.
    xml_log_failure_reported: Arc<Mutex<Option<PathBuf>>>,
    share_export_status: Arc<Mutex<share_export::ShareExportStatus>>,
    share_export_cancel: Arc<std::sync::atomic::AtomicBool>,
    /// External editors are allowed only on hosts that can display their windows.
    /// Headless and Android hosts keep this disabled.
    desktop_spawn_allowed: bool,
    drop_staging_max_files: usize,
    drop_staging_max_bytes: u64,
    drop_staging_max_depth: usize,
}

impl CommanderService {
    /// The application's service. Its vault is `sshboss.dat` in
    /// `application_dir`. The vault is intentionally portable: it uses the
    /// same password-only format on every build, so a copy opens anywhere with
    /// the password. That directory is not created or permission-modified; a
    /// vault that cannot be used keeps the whole service unavailable.
    pub fn application(
        config_root: PathBuf,
        local_fs: Arc<dyn LocalFs>,
        application_dir: Result<PathBuf, String>,
    ) -> Self {
        let vault = application_dir.and_then(|directory| {
            let same = std::fs::canonicalize(&directory).ok()
                .zip(std::fs::canonicalize(&config_root).ok()).is_some_and(|(app, config)| app == config);
            // Settings and single-instance helpers harden their own directory,
            // which must not change the application's permissions.
            if same { return Err("the configuration directory must not be the application directory".into()); }
            ContainerSessionVault::new_locked(&config_root, &directory.join("sshboss.dat"))
        });
        match vault {
            Ok(vault) => Self::new(config_root, local_fs, Arc::new(vault)),
            Err(error) => {
                let error = format!("Cannot open application container: {error}");
                let mut service = Self::new(config_root, local_fs, Arc::new(vault::UnavailableContainerVault(error.clone())));
                service.storage_startup_error = Some(error.clone());
                *service.config_lock.lock().expect("config lock mutex") = Err(error);
                service
            }
        }
    }

    /// A service for `config_root` that keeps its data in `secret_vault`.
    pub fn new(config_root: PathBuf, local_fs: Arc<dyn LocalFs>, secret_vault: Arc<dyn sshboss_platform::ServiceSecretVault>) -> Self {
        let config_lock = Self::open_config(&config_root);
        let queue = queue::QueueManager::new(local_fs.clone());
        let xml_log_lock = queue.xml_log_lock();
        Self {
            local_fs,
            secret_vault,
            state: Arc::new(Mutex::new(InnerState {
                config_root,
                current_local_dir: None,
                next_tab_id: 1,
                active_tab_id: None,
                tabs: HashMap::new(),
                challenges: HashMap::new(),
                pending_connections: std::collections::HashSet::new(),
                dial_cancels: HashMap::new(),
                logs: Vec::new(),
                auto_retry_at: HashMap::new(),
                auto_inflight: std::collections::HashSet::new(),
                auto_suspended: std::collections::HashSet::new(),
                pending_sites: HashMap::new(),
                auto_pending: std::collections::HashSet::new(),
                // The saved ones are inside the vault.
                preferences: UserPreferences::default(),
                last_activity_ms: sshboss_types::date::unix_now_ms(),
                terminals: terminal_bridge::TerminalRegistry::default(),
                x2go: HashMap::new(),
                x2go_shares: HashMap::new(),
                rdp: HashMap::new(),
                rdp_pending: HashMap::new(),
                rdp_next_generation: 0,
                x2go_pending: std::collections::HashSet::new(),
                x2go_stopping: std::collections::HashSet::new(),
                x2go_next_generation: 0,
                monitors: monitor::Monitors::default(),
                external_edits: HashMap::new(),
            })),
            session_key_lock: Arc::new(Mutex::new(())),
            config_lock: Arc::new(Mutex::new(config_lock)),
            storage_startup_error: None,
            config_activity: Arc::new(tokio::sync::RwLock::new(())),
            queue,
            pending_conflicts: Arc::new(Mutex::new(HashMap::new())),
            xml_log_lock,
            xml_log_failure_reported: Arc::new(Mutex::new(None)),
            share_export_status: Arc::new(Mutex::new(share_export::ShareExportStatus::default())),
            share_export_cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            desktop_spawn_allowed: false,
            drop_staging_max_files: MAX_DROP_STAGING_FILES,
            drop_staging_max_bytes: MAX_DROP_STAGING_BYTES,
            drop_staging_max_depth: MAX_DROP_STAGING_DEPTH,
        }
    }

    fn open_config(config_root: &Path) -> Result<sshboss_platform::ConfigDirectoryLock, String> {
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(config_root)
            .map_err(|error| format!("Cannot open configuration: {error}"))?;
        let _ = sshboss_platform::create_private_dir(&config_root.join("shell-manifests"));
        Ok(lock)
    }

    /// Configures private drop-staging bounds (file count, total bytes, and
    /// directory depth) enforced when staging dropped paths for upload.
    pub fn with_drop_staging_limits(
        mut self,
        max_files: usize,
        max_bytes: u64,
        max_depth: usize,
    ) -> Self {
        self.drop_staging_max_files = max_files.max(1);
        self.drop_staging_max_bytes = max_bytes.max(1);
        self.drop_staging_max_depth = max_depth.max(1);
        self
    }

    pub(crate) fn resolve_xml_log_path(config_root: &Path, prefs: &UserPreferences) -> Result<Option<PathBuf>, String> {
        sshboss_engine::config_stores::resolve_xml_log_path(config_root, prefs)
    }

    pub(crate) fn record_gui_xml_action(
        &self,
        session_name: &str,
        record_fn: impl FnOnce(&mut sshboss_engine::xml_log::SessionLogger),
    ) {
        let xml_path = {
            let Ok(g) = self.state.lock() else { return };
            Self::resolve_xml_log_path(&g.config_root, &g.preferences)
                .ok()
                .flatten()
        };
        let Some(path) = xml_path else { return };
        let Ok(_guard) = self.xml_log_lock.lock() else {
            self.report_xml_log_failure(
                &path,
                "the log lock is held by a writer that panicked",
            );
            return;
        };
        match sshboss_engine::xml_log::SessionLogger::open_append_xml(&path, session_name) {
            Ok(mut logger) => {
                record_fn(&mut logger);
                // The operation succeeded and stays succeeded: a best-effort
                // record is not a reason to fail it. What it cannot do is vanish,
                // because then the log has a gap nobody can explain afterwards.
                // Finished under the same lock, before the reason is read: the
                // closing tag is a write like any other, and the drop below would
                // write it after the last chance to report it.
                logger.finish();
                if let Some(reason) = logger.write_failure() {
                    self.report_xml_log_failure(&path, &reason);
                }
            }
            Err(e) => self.report_xml_log_failure(&path, &e),
        }
    }

    /// Says in the user log that a session log record was dropped, or that the
    /// log could not be made private to this user.
    ///
    /// This is a report, not an error return: the caller's operation already
    /// succeeded, and the XML log is not a tamper-proof audit trail - it is a
    /// best-effort record a local user can edit, truncate or point anywhere, so
    /// its absence proves nothing about the operation and its presence proves
    /// only that a write succeeded at the time.
    pub(crate) fn report_xml_log_failure(&self, path: &Path, reason: &str) {
        {
            let Ok(mut reported) = self.xml_log_failure_reported.lock() else { return };
            if reported.as_deref() == Some(path) {
                return;
            }
            *reported = Some(path.to_path_buf());
        }
        self.add_log(
            &sshboss_engine::xml_log::censor_log_reason(&format!(
                "Session log problem at '{}': {reason}",
                path.display()
            )),
            "error",
        );
    }

    /// Logs what earlier work could not do and nobody was there to hear.
    pub(crate) fn report_refusals(&self) {
        #[cfg(test)]
        let _drain_guard = match try_enter_global_report_drain() {
            Some(guard) => guard,
            None => return,
        };
        self.report_unwiped_secret_material();
        self.report_unapplied_attributes();
        self.report_unrecorded_key_metadata();
    }

    /// Says in the user log that decrypted key material outlived the connection
    /// that needed it.
    ///
    /// The engine materializes vault keys and TLS certificates into a private
    /// stage directory and removes them in a `Drop`, where there is no caller
    /// left to answer, so it records what survived and this drains it beside the
    /// lost-connection note: every call the page makes is a chance to say it.
    /// Unlike a dropped log record the operation itself is unaffected - the
    /// connection finished, and its result was already reported - so this is a
    /// report about a file, not about the transfer. It is the one failure here
    /// nothing else would surface: the vault looks locked and the session looks
    /// closed either way, and the next vault unlock's recovery scan tries again
    /// without saying whether it managed.
    ///
    /// Not censored, unlike the log-write report beside it: both strings are made
    /// here rather than quoted from a failure. The path is one `vault_material`
    /// generated from a validated vault key id inside the stage root, and the
    /// reason is an operating-system message that names no input, so there is no
    /// caller-supplied credential for the censor to catch - and running a path
    /// through the script tokenizer would eat the backslashes of a UNC stage root,
    /// which is the one thing the user needs to find the file.
    fn report_unwiped_secret_material(&self) {
        for (path, reason) in sshboss_engine::vault_material::take_unwiped_secret_material() {
            self.add_log(
                &format!(
                    "Decrypted key material could not be removed from '{}': {reason}. \
                     It is no longer tracked by the vault, so delete the file yourself.",
                    path.display()
                ),
                "error",
            );
        }
    }

    /// Says in the user log that files arrived without the attributes asked for.
    ///
    /// The operation succeeded - the bytes are on disk - so this is not an error
    /// return, and it is aggregated because a tree download can fail the same way
    /// on every file it contains: a few paths are named and the rest counted, so
    /// the reason stays visible without filling the 500-entry ring. It is logged
    /// at error level because this log has no warning level and the alternative is
    /// a line the page renders as ordinary news, which is the wrong weight for a
    /// private key that landed at 0644 or a save that took the executable bit off
    /// a script. The refusal is reported on the call after the one that hit it,
    /// because the drain is at the top of the dispatch: the page polls often
    /// enough that this is immediate in practice.
    fn report_unapplied_attributes(&self) {
        let (examples, total) = sshboss_platform::terminal::take_unapplied_attributes();
        if total == 0 {
            return;
        }
        let named: Vec<String> = examples
            .iter()
            .map(|item| format!("'{}' ({}): {}", item.path.display(), item.attribute, item.reason))
            .collect();
        let detail = examples_and_more(&named, total);
        let files = if total == 1 { "file" } else { "files" };
        self.add_log(
            &format!(
                "Could not apply the requested attributes to {total} {files}: {detail}. \
                 The files themselves are complete; only the permissions or timestamps asked \
                 for did not happen."
            ),
            "error",
        );
    }

    /// Reports a key pair the vault could not store whole, once per drain.
    ///
    /// Nothing here fails an import. Storing a key in the vault is optional, the
    /// private half is everything authentication needs, and refusing an import
    /// over the other half would cost the user their key. The line exists because
    /// the alternative is an entry that shows no fingerprint and is listed as
    /// `SSH key 4f2a9c1b`, with nothing anywhere to tell that apart from a key
    /// whose comment happens to be empty.
    fn report_unrecorded_key_metadata(&self) {
        let (total, examples) = sshboss_engine::vault_staging::take_unrecorded_key_metadata();
        if total == 0 {
            return;
        }
        let named: Vec<String> = examples
            .iter()
            .map(|(subject, reason)| format!("'{subject}': {reason}"))
            .collect();
        let detail = examples_and_more(&named, total);
        // Counted refusals, not counted keys: one key that loses both its public
        // file and its label is two of these, and the detail names it twice.
        let times = if total == 1 { "time" } else { "times" };
        self.add_log(
            &format!(
                "An SSH key went into the vault without the other half of its pair, or without \
                 its label, {total} {times}: {detail}. The private half is stored and the key \
                 authenticates, because that half is all authentication needs. What an \
                 incomplete pair costs is the fingerprint the vault shows and the match against \
                 the same key on a later import, which is then made by the private half alone; a \
                 missing label costs the name the entry is listed under."
            ),
            "error",
        );
    }

    /// Allow the native host to launch supported external desktop editors.
    /// Headless and browser-like hosts must keep this disabled.
    pub fn with_desktop_spawn(mut self, allowed: bool) -> Self {
        self.desktop_spawn_allowed = allowed;
        self
    }

    /// Whether this host permits external desktop editor processes.
    pub fn desktop_spawn_allowed(&self) -> bool {
        self.desktop_spawn_allowed
    }

    pub fn config_root(&self) -> PathBuf {
        self.state.lock().expect("state mutex").config_root.clone()
    }

    pub fn add_log(&self, text: &str, level: &str) {
        let mut g = self.state.lock().expect("state mutex");
        push_log(&mut g.logs, text, level);
    }

    /// Returns whether this service instance holds the configuration directory lock.
    pub fn has_config_lock(&self) -> bool {
        self.config_lock.lock().expect("config lock mutex").is_ok()
    }

    /// Explicitly retries acquiring the configuration directory lock after an
    /// earlier startup contention has cleared. Ordinary IPC dispatch never
    /// calls this implicitly.
    pub fn retry_config_lock(&self) -> Result<(), String> {
        if let Some(error) = &self.storage_startup_error { return Err(error.clone()); }
        let mut guard = self.config_lock.lock().expect("config lock mutex");
        if guard.is_ok() {
            return Ok(());
        }
        *guard = Ok(Self::open_config(&self.config_root())?);
        Ok(())
    }

    /// Check whether it is safe for the host to access configuration data.
    pub fn config_access_ready(&self) -> Result<(), String> {
        self.config_lock.lock().expect("config lock mutex").as_ref().map(|_| ()).map_err(Clone::clone)
    }

    /// Hold a shared permit for native-host operations outside IPC dispatch.
    /// This never blocks a UI thread; callers can report busy and retry.
    pub fn begin_config_activity(&self) -> Result<tokio::sync::OwnedRwLockReadGuard<()>, String> {
        let guard = self.config_activity.clone().try_read_owned()
            .map_err(|_| "Configuration is busy with a full backup restore.".to_string())?;
        self.config_access_ready()?;
        Ok(guard)
    }

    // No request may observe an unlocked vault before its preferences have
    // been loaded, so unlock is as exclusive as restore.
    pub(crate) fn needs_exclusive_config_activity(req: &ApiEnvelope) -> bool {
        if !req.method.eq_ignore_ascii_case("POST") {
            return false;
        }
        match req.path.split('?').next() {
            Some("/api/backup/portable-export" | "/api/backup/review" | "/api/backup/commit" | "/api/vault/unlock" | "/api/vault/lock" | "/api/vault/change-password" | "/api/vault/stages/inspect" | "/api/vault/stages/remove" | "/api/vault/retry-lock" | "/api/tabs/close" | "/api/editor/external/close" | "/api/cleanup") => true,
            Some("/api/command/exec") => req
                .body
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|line| Self::console_backup_command(line).is_some()),
            _ => false,
        }
    }

    pub(crate) fn config_dispatch_error(&self, req: &ApiEnvelope) -> Option<ApiReply> {
        if req.method.eq_ignore_ascii_case("POST")
            && req.path.split('?').next() == Some("/api/vault/retry-lock")
        {
            return None;
        }
        self.config_access_ready().err().map(|error| api_error(503, error))
    }
}

/// Parses an optional `sessions` array from a request body. Names are
/// returned as a set; `None` means the caller did not restrict the

/// Fail closed: do not infer network failure from authentication, host-key,
/// TLS, proxy, server replies, or a generic whole-operation timeout.
fn direct_connect_failure(spec: &sshboss_engine::url_and_raw::ParsedSiteSpec, error: &str) -> bool {
    if spec.session.tunnel.is_some() || spec.raw_fields.get("proxy_method")
        .is_some_and(|p| !p.is_empty() && p != "0" && !p.eq_ignore_ascii_case("none")) { return false; }
    if !matches!(spec.session.protocol, sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp
        | sshboss_types::ProtocolScheme::Ssh | sshboss_types::ProtocolScheme::Ftp
        | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes
        | sshboss_types::ProtocolScheme::Telnet) { return false; }
    let endpoint = format!("{}:{}", spec.session.host, spec.session.port);
    error.starts_with(&format!("Could not connect to {endpoint}: "))
        || error == format!("Timed out connecting to {endpoint}.")
}

// Only call before ownership of any batch member has been given to the queue.
// A failed cleanup supersedes conflict/approval prompts, so the UI cannot
// automatically restage and hide a plaintext copy left by the first attempt.
fn finish_unqueued_drop(path: &Path, reply: ApiReply) -> ApiReply {
    finish_unqueued_drop_with(path, reply, |p| std::fs::remove_dir_all(p))
}

fn finish_unqueued_drop_with(path: &Path, reply: ApiReply, remove: impl FnOnce(&Path) -> std::io::Result<()>) -> ApiReply {
    match remove(path) {
        Ok(()) => reply,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => reply,
        Err(error) => {
            let original = reply.payload.get("error").and_then(Value::as_str).unwrap_or("The drop was not queued.");
            api_error(500, format!("{original} Temporary drop staging '{}' could not be removed: {error}. It may contain sensitive data; inspect it before removing it manually.", path.display()))
        }
    }
}

fn editor_strong_etag(tag: &str) -> bool {
    sshboss_proto::valid_strong_etag(tag)
}

/// Protocols whose servers answer conditional requests on an ETag.
fn keeps_etags(scheme: sshboss_types::ProtocolScheme) -> bool {
    scheme.is_webdav() || scheme == sshboss_types::ProtocolScheme::S3
}

async fn editor_etag(session: &dyn sshboss_proto::RemoteSession, path: &str) -> Result<String, String> {
    let tag = match session.scheme() {
        scheme if scheme.is_webdav() => {
            let (tag, missing) = session.dav_get_etag(path).await.map_err(|e| e.to_string())?;
            if missing { return Err("The remote file no longer exists.".into()); }
            tag
        }
        sshboss_types::ProtocolScheme::S3 => session.s3_get_etag(path).await.map_err(|e| e.to_string())?,
        _ => return Err(UNSAFE_REMOTE_REPLACE_UNSUPPORTED.into()),
    };
    tag.filter(|tag| editor_strong_etag(tag)).ok_or_else(|| "The server did not provide a strong ETag; safe editing of this remote file is unavailable.".into())
}

/// Protocols whose editor save can be guarded by a content checksum instead
/// of a server ETag: each can exclusive-create a staged sibling (FTP through
/// its server-named STOU file), checksum the destination, and rename the
/// stage over it.
fn editor_checksum_supported(scheme: sshboss_types::ProtocolScheme) -> bool {
    matches!(scheme,
        sshboss_types::ProtocolScheme::Sftp
        | sshboss_types::ProtocolScheme::Scp
        | sshboss_types::ProtocolScheme::Ssh
        | sshboss_types::ProtocolScheme::Ftp
        | sshboss_types::ProtocolScheme::Ftps
        | sshboss_types::ProtocolScheme::Ftpes)
}

fn valid_editor_checksum(value: &str) -> bool {
    sshboss_crypto::digests::is_lower_hex(value, 64)
}

/// Replace `path` with `bytes` after proving the destination still holds the
/// content `base_checksum` was taken from. The proof is a SHA-256 over the
/// destination's bytes, rechecked after the replacement is staged under an
/// exclusive name and immediately before the rename that publishes it; the
/// residue is the same check-to-rename window every staged publish here
/// documents, not a silent best effort. A failed proof or rename removes the
/// stage on a best-effort basis and leaves the destination untouched.
async fn editor_save_by_checksum(
    session: &dyn sshboss_proto::RemoteSession,
    path: &str,
    base_checksum: &str,
    opts: sshboss_proto::TransferRequest,
    bytes: &[u8],
) -> Result<u64, sshboss_proto::ProtoError> {
    let changed = || sshboss_proto::ProtoError::Transport(
        "The file changed while it was open in the editor; reload before saving.".to_string());
    let (dir, name) = match path.rfind('/') {
        Some(0) => ("/", &path[1..]),
        Some(idx) => (&path[..idx], &path[idx + 1..]),
        None => return Err(changed()),
    };
    if name.is_empty() {
        return Err(changed());
    }
    let stage = if session.scheme().is_ftp() {
        let mut source = std::io::Cursor::new(bytes);
        let (written, stage) = session.upload_ftp_unique(dir, opts, &mut source, Some(bytes.len() as u64), None).await?;
        if written != bytes.len() as u64 {
            let _ = session.remove_file(&stage).await;
            return Err(sshboss_proto::ProtoError::Transport(
                "Editor upload was incomplete; the staged file was removed.".to_string()));
        }
        stage
    } else {
        let stage = format!("{}/.{name}.sshboss-edit-{}.tmp",
            dir.trim_end_matches('/'), sshboss_crypto::random::unique_hex(8));
        let mut source = std::io::Cursor::new(bytes);
        let written = session.upload_exclusive(&stage, opts, &mut source, Some(bytes.len() as u64), None).await?;
        if written != bytes.len() as u64 {
            let _ = session.remove_file(&stage).await;
            return Err(sshboss_proto::ProtoError::Transport(
                "Editor upload was incomplete; the staged file was removed.".to_string()));
        }
        stage
    };
    let current = match session.stat(path).await {
        Ok(Some(entry)) if !entry.is_dir && !entry.is_symlink => {
            session.checksum("sha-256", path).await
        }
        Ok(_) => Err(changed()),
        Err(error) => Err(sshboss_proto::ProtoError::Transport(format!(
            "Cannot verify the destination before saving: {error}"))),
    };
    match current {
        Ok(sum) if sum.eq_ignore_ascii_case(base_checksum) => {}
        Ok(_) => {
            let _ = session.remove_file(&stage).await;
            return Err(changed());
        }
        Err(error) if matches!(error, sshboss_proto::ProtoError::Transport(ref m) if m.starts_with("The file changed")) => {
            let _ = session.remove_file(&stage).await;
            return Err(error);
        }
        Err(error) => {
            let _ = session.remove_file(&stage).await;
            return Err(sshboss_proto::ProtoError::Transport(format!(
                "Cannot verify the destination before saving: {error}")));
        }
    }
    match session.rename(&stage, path).await {
        Ok(()) => Ok(bytes.len() as u64),
        Err(error) => {
            let _ = session.remove_file(&stage).await;
            Err(sshboss_proto::ProtoError::Transport(format!(
                "Editor save could not publish the staged file '{stage}'; it was removed if possible. The original file is unchanged: {error}")))
        }
    }
}

/// One refusal on the automation channel, in the same `{status, payload}` shape
/// every successful reply uses, so a client parses one form and not two.
fn automation_error(status: u16, message: &str) -> (u16, String) {
    (status, serde_json::json!({"status": status, "payload": {"success": false, "error": message}}).to_string())
}

/// The named examples, and how many of `total` they leave out.
fn examples_and_more(named: &[String], total: usize) -> String {
    let mut detail = named.join("; ");
    if total > named.len() {
        detail.push_str(&format!("; and {} more", total - named.len()));
    }
    detail
}

/// A text field of a JSON object, empty when it is absent.
fn text_field<'a>(object: &'a Value, key: &str) -> &'a str {
    object.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The texts in a list field of a JSON object, none when it is absent.
fn text_list(object: &Value, key: &str) -> Vec<String> {
    let items = object.get(key).and_then(Value::as_array).into_iter().flatten();
    items.filter_map(Value::as_str).map(str::to_string).collect()
}

/// A flag of a JSON object, off when it is absent.
fn flag_field(object: &Value, key: &str) -> bool {
    object.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn api_success() -> ApiReply {
    ApiReply { status: 200, payload: json!({"success": true}) }
}

fn api_error(status: u16, error: impl Into<String>) -> ApiReply {
    ApiReply { status, payload: json!({"success": false, "error": error.into()}) }
}

fn resolve_local_path_for_list(path: &str) -> Result<String, String> {
    if path.trim().is_empty() { return Err("No path given".to_string()); }
    // A granted Android folder is a `content://` tree, not a filesystem path:
    // `Path::is_absolute` is false for it, but the `LocalFs` can list it. The
    // URI is validated structurally, so a malformed one is refused with the
    // same message a relative path gets.
    if is_saf_path(path) {
        sshboss_platform::parse_saf_document_uri(path).map_err(|error| error.to_string())?;
        return Ok(path.to_string());
    }
    let p = Path::new(path);
    if !p.is_absolute() { return Err("The local directory of this panel is not set.".to_string()); }
    let abs = p.to_path_buf();
    // For list we allow any absolute path, but check existence via local_fs later
    Ok(abs.to_string_lossy().into_owned())
}
fn resolve_contained(base: &str, name: &str) -> Result<String, String> {
    if name.is_empty() || name=="." || name==".." || name.contains('/') || name.contains('\\') || name.contains(':') || name.contains('\0') || Path::new(name).components().count() != 1 {
        return Err(format!("\"{name}\" is not a single file name in this directory."));
    }
    if name.chars().any(|c| c.is_control()) { return Err("A file name must not contain a control character.".to_string()); }
    if is_saf_path(base) {
        let base = base.trim_end_matches('/');
        sshboss_platform::parse_saf_document_uri(base).map_err(|error| error.to_string())?;
        return Ok(sshboss_platform::append_saf_child_uri(base, name));
    }
    if base.is_empty() || !Path::new(base).is_absolute() { return Err("The local directory of this panel is not set.".to_string()); }
    let base_path = Path::new(base);
    let target = base_path.join(name);
    // lexical containment check: target must be within base
    let base_abs = base_path.to_path_buf();
    let target_abs = target.to_path_buf();
    // Use commonpath logic
    let base_str = base_abs.to_string_lossy().to_string();
    let target_str = target_abs.to_string_lossy().to_string();
    if !target_str.starts_with(&base_str) { return Err("The path is outside the panel directory.".to_string()); }
    Ok(target_str)
}

/// Resolves an editor target inside `base`, accepting either a single leaf
/// name (`"note.txt"`) or the full child path/URI that the Commander GUI
/// constructs via `joinPath(state[side].path, entry.name)`.
fn resolve_editor_local_path(base: &str, raw_path: &str) -> Result<String, String> {
    if raw_path.is_empty() {
        return Err("No file given".to_string());
    }
    if is_saf_path(raw_path) {
        if !is_saf_path(base) {
            return Err("The path is outside the panel directory.".to_string());
        }
        let parsed_base =
            sshboss_platform::parse_saf_document_uri(base.trim_end_matches('/'))
                .map_err(|error| error.to_string())?;
        let parsed_target = sshboss_platform::parse_saf_document_uri(raw_path)
            .map_err(|error| error.to_string())?;
        // Like a native path, an absolute SAF editor target must be a direct
        // child of this pane, not merely somewhere under the same tree grant.
        // Compare the URI's structured document segments; string-prefix checks
        // would confuse sibling names and escaped separators. This is a lexical
        // check: provider document IDs can be opaque aliases, so it is not an
        // authorization boundary for opaque DocumentsProvider IDs.
        if parsed_target.tree_uri() != parsed_base.tree_uri()
            || parsed_target.documents.len() != parsed_base.documents.len() + 1
            || parsed_target.documents[..parsed_base.documents.len()] != parsed_base.documents[..]
        {
            return Err("The path is outside the panel directory.".to_string());
        }
        return Ok(raw_path.to_string());
    }
    let candidate = Path::new(raw_path);
    if candidate.is_absolute() && !is_saf_path(base) {
        if raw_path.chars().any(char::is_control)
            || candidate.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err("The path is outside the panel directory.".to_string());
        }
        let base_path = Path::new(base);
        if let (Some(parent), Some(leaf)) =
            (candidate.parent(), candidate.file_name().and_then(|n| n.to_str()))
        {
            let same_parent = parent == base_path
                || (parent.canonicalize().ok().is_some()
                    && parent.canonicalize().ok() == base_path.canonicalize().ok());
            if same_parent {
                return resolve_contained(base, leaf);
            }
        }
        return Err("The path is outside the panel directory.".to_string());
    }
    resolve_contained(base, raw_path)
}
/// The entries an operation on a selection names, in the order they were chosen.
fn selected_names(body: &Value) -> Result<Vec<String>, ApiReply> {
    const MAX_SELECTED_NAMES: usize = 1000;
    let items = body.get("names").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    if items.is_empty() {
        return Err(api_error(400, "Select an item first."));
    }
    if items.len() > MAX_SELECTED_NAMES {
        return Err(api_error(400, "Too many items selected."));
    }
    let mut names: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item.as_str() else { return Err(api_error(400, "Invalid file name")) };
        if names.iter().any(|earlier| earlier == name) {
            return Err(api_error(400, "Duplicate file name"));
        }
        names.push(name.to_string());
    }
    Ok(names)
}

/// Bounds of one recursive permission change.
const MAX_CHMOD_DEPTH: usize = 64;
const MAX_CHMOD_ITEMS: usize = 10_000;
const SYMLINK_MODE_REFUSAL: &str = "a symbolic link is changed through its target";

/// The answer to a permission change: how many entries it reached and what failed.
fn permissions_reply(changed: usize, failures: &[String]) -> ApiReply {
    if failures.is_empty() {
        return ApiReply { status: 200, payload: json!({"success": true, "changed": changed}) };
    }
    ApiReply {
        status: 400,
        payload: json!({"success": false, "changed": changed, "error": failures.join("; ")}),
    }
}

/// Adds the size and entry counts of a scanned directory to its properties row.
fn add_tree_size(
    row: &mut Value,
    (total_size, file_count, dir_count, truncated): (u64, u64, u64, bool),
) {
    row["total_size"] = json!(total_size);
    row["file_count"] = json!(file_count);
    row["dir_count"] = json!(dir_count);
    row["truncated"] = json!(truncated);
}

/// An absolute remote path without dot segments, control characters or
/// backslashes – the shape every server accepts and the one the page shows.
fn validate_remote_absolute_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err("An absolute remote path is required.".to_string());
    }
    if trimmed.contains('\\') || trimmed.contains("//") || trimmed.chars().any(char::is_control) {
        return Err("A remote path must not contain backslashes, empty segments or control characters.".to_string());
    }
    if trimmed.split('/').any(|part| part == "." || part == "..") {
        return Err("A remote path must not contain dot segments.".to_string());
    }
    Ok(trimmed.to_string())
}

/// The canonical spelling of a checksum algorithm, when it is one the
/// protocols implement.
fn checksum_algorithm(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "sha256" | "sha-256" => Some("sha-256".to_string()),
        "sha384" | "sha-384" => Some("sha-384".to_string()),
        "sha512" | "sha-512" => Some("sha-512".to_string()),
        "sha1" | "sha-1" => Some("sha-1".to_string()),
        "md5" => Some("md5".to_string()),
        "crc32" => Some("crc32".to_string()),
        _ => None,
    }
}

/// The plan as the page draws it: one item per path with the action, the
/// relative path and the reason, plus the counts the summary line shows. The
/// action names match the page's own (`delete-local`, not `deletelocal`).
fn sync_plan_json(items: &[sshboss_engine::sync_planner::SyncItem]) -> Value {
    use sshboss_engine::sync_planner::SyncAction;
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        let action = match item.action {
            SyncAction::None => "unchanged",
            SyncAction::Upload => "upload",
            SyncAction::Download => "download",
            SyncAction::DeleteLocal => "delete-local",
            SyncAction::DeleteRemote => "delete-remote",
            SyncAction::Conflict => "conflict",
        };
        *counts.entry(action).or_insert(0) += 1;
        rows.push(json!({
            "action": action,
            "path": item.rel_path,
            "is_dir": item.is_directory,
            "size": item.local_size.max(item.remote_size),
            "reason": sync_reason_for_page(&item.reason),
        }));
    }
    let summary: serde_json::Map<String, Value> =
        counts.into_iter().map(|(action, count)| (action.to_string(), json!(count))).collect();
    json!({"items": rows, "summary": Value::Object(summary), "truncated": false})
}

/// The plan's reason as the page expects it: a sentence the GUI catalogs carry
/// a translation for. The planner's own wording stays unchanged; a phrase
/// the catalogs do not know is passed through unchanged,
/// so a new reason shows up untranslated rather than missing.
fn sync_reason_for_page(reason: &str) -> String {
    let key = match reason {
        "up to date" => "unchanged",
        "missing locally" => "the other side does not have it",
        "missing on remote" => "the other side does not have it",
        "new locally" => "it is new on the local side",
        "new on remote" => "it is new on the remote side",
        "deleted locally" => "it was removed on the other side since the last synchronization",
        "deleted on remote" => "it was removed on the other side since the last synchronization",
        "removed locally since last sync" => {
            "it was removed on the other side since the last synchronization"
        }
        "removed on remote since last sync" => {
            "it was removed on the other side since the last synchronization"
        }
        "modified locally" => "it changed locally since the last synchronization",
        "modified on remote" => "it changed remotely since the last synchronization",
        "modified on both sides (conflict)" => {
            "it changed on both sides since the last synchronization"
        }
        "modified on both sides with identical timestamps" => {
            "it changed on both sides since the last synchronization"
        }
        "local is newer" => "the local file is newer",
        "remote is newer" => "the remote file is newer",
        "size differs" => "the sizes differ",
        "contents differ" => "the local file differs",
        "timestamp differs (-mirror)" => "the local file is newer",
        "type mismatch (file vs directory)" => "it is a directory on one side and a file on the other",
        "conflict resolved in favour of local" => "conflict resolved in favour of the local file",
        "conflict resolved in favour of remote" => "conflict resolved in favour of the remote file",
        "conflict resolved in favour of newer local file" => {
            "conflict resolved in favour of the newer local file"
        }
        "conflict resolved in favour of newer remote file" => {
            "conflict resolved in favour of the newer remote file"
        }
        other => other,
    };
    key.to_string()
}

/// The refusal for a local action the granted-folder bridge does not
/// implement. Listing, creating, renaming, deleting, editing, saving and
/// reading properties inside a granted folder go through `LocalFs`;
/// everything else — transfers, synchronization and directory watching —
/// needs a plain filesystem path, so the refusal names the limitation
/// instead of failing later with a path error. `action` is a gerund
/// phrase such as `"Synchronizing"` or `"Moving files"`.
fn saf_unsupported(action: &str) -> String {
    format!("{action} needs a folder in app storage, not a granted Android folder.")
}

/// A local directory synchronization or directory watching may use: an
/// absolute plain path. A granted folder is refused before the absolute-path
/// check so it gets the limitation's name, not "an absolute directory is
/// required", which is true but explains nothing about a tree the system
/// picker legitimately granted.
/// The local root a synchronization or keep-up-to-date run accepts: a plain
/// absolute directory, or a granted folder kept verbatim (`LocalFs` is what
/// proves it is a real root). Existence is checked by the callers, which own
/// the filesystem.
fn check_sync_local_dir(raw: &str) -> Result<String, String> {
    let dir = raw.trim().to_string();
    if is_saf_path(&dir) {
        sshboss_platform::parse_saf_document_uri(&dir).map_err(|error| error.to_string())?;
        return Ok(dir);
    }
    if dir.is_empty() || !Path::new(&dir).is_absolute() {
        return Err("An absolute local directory is required.".to_string());
    }
    Ok(dir)
}

/// Creates `name` as a symbolic link to `target` inside one local pane
/// directory. Both are single leaves, like the remote form: the target is
/// relative to the link's directory, the two names must differ, and the
/// link name must not exist yet. A granted folder has no links to create,
/// so it gets the limitation's name instead of a filesystem error.
fn create_local_link(base: &str, target: &str, name: &str) -> Result<(), String> {
    if is_saf_path(base) {
        return Err(saf_unsupported("Creating symbolic links"));
    }
    let target = ops::validate_leaf_name(target)?;
    let name = ops::validate_leaf_name(name)?;
    if target == name {
        return Err("A link and its target need two different names.".to_string());
    }
    let link = resolve_contained(base, &name)?;
    if std::fs::symlink_metadata(&link).is_ok() {
        return Err("The link name already exists.".to_string());
    }
    gui_os::create_local_symlink(&target, Path::new(&link)).map_err(|error| error.to_string())
}

fn check_local_pane_directory(raw: &str, label: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty() { return Err(format!("The {label} is required.")); }
    if t.chars().any(|c| c.is_control()) { return Err(format!("The {label} must not contain control characters.")); }
    // A granted Android folder has no pathname to canonicalize; it is kept
    // verbatim and `LocalFs` is what proves it is a real root.
    if is_saf_path(t) {
        sshboss_platform::parse_saf_document_uri(t).map_err(|error| error.to_string())?;
        return Ok(t.to_string());
    }
    let p = Path::new(t);
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or(PathBuf::from(".")).join(p) };
    if !abs.is_dir() { return Err(format!("The {label} does not exist or is not a directory.")); }
    Ok(abs.canonicalize().unwrap_or(abs).to_string_lossy().into_owned())
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() { continue; }
        let (k,v) = match pair.split_once('=') { Some((k,v)) => (percent_decode_form(k), percent_decode_form(v)), None => (percent_decode_form(pair), String::new())};
        map.insert(k,v);
    }
    map
}
fn percent_decode_form(input: &str) -> String {
    // Query strings are form-encoded: a literal `+` stands for a space, and a
    // percent escape decodes to the same bytes either way, so the shared
    // percent-decoder runs after the substitution.
    sshboss_crypto::encoding::percent_decode(&input.replace('+', " "))
}

#[cfg(test)]
static GLOBAL_REPORT_TEST_MUTEX: Mutex<()> = Mutex::new(());
#[cfg(test)]
static GLOBAL_REPORT_TEST_RWLOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());
#[cfg(test)]
std::thread_local! {
    static IN_GLOBAL_REPORT_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
enum GlobalReportDrainGuard {
    TestOwner,
    Shared(#[allow(dead_code)] std::sync::RwLockReadGuard<'static, ()>),
}

#[cfg(test)]
fn try_enter_global_report_drain() -> Option<GlobalReportDrainGuard> {
    if IN_GLOBAL_REPORT_TEST.with(|flag| flag.get()) {
        return Some(GlobalReportDrainGuard::TestOwner);
    }
    match GLOBAL_REPORT_TEST_RWLOCK.try_read() {
        Ok(guard) => Some(GlobalReportDrainGuard::Shared(guard)),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            Some(GlobalReportDrainGuard::Shared(poisoned.into_inner()))
        }
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

#[cfg(test)]
pub(crate) struct GlobalReportTestScope {
    _write_guard: std::sync::RwLockWriteGuard<'static, ()>,
    _mutex_guard: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl GlobalReportTestScope {
    pub(crate) fn acquire() -> Self {
        let mutex_guard = GLOBAL_REPORT_TEST_MUTEX
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let write_guard = GLOBAL_REPORT_TEST_RWLOCK
            .write()
            .unwrap_or_else(|p| p.into_inner());
        IN_GLOBAL_REPORT_TEST.with(|flag| flag.set(true));
        Self {
            _write_guard: write_guard,
            _mutex_guard: mutex_guard,
        }
    }
}

#[cfg(test)]
impl Drop for GlobalReportTestScope {
    fn drop(&mut self) {
        IN_GLOBAL_REPORT_TEST.with(|flag| flag.set(false));
    }
}


#[cfg(test)]
#[path = "service_tests/mod.rs"]
mod tests;

//! Transport-neutral Commander backend service (`CommanderService`).
//!
//! `sshboss-tauri` (native Linux, Windows, and Android shell) routes every UI
//! command through `CommanderService::dispatch` (sync) and `dispatch_async`
//! (async for remote).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::Rng;
use sshboss_engine::{
    decode_import_text_bytes, filemask::FileMask,
    offlineotp_vault::{self, CredentialEntry, LoginRecord, SshKeyRecord},
    parse_filezilla_xml, parse_ini_sessions, parse_openssh_config, parse_putty_sessions,
    parse_rclone_config, read_putty_sessions_dir, PreferencesStore, SessionStore, StoredSite,
};
use sshboss_engine::vault_material::materialize_vault_key_paths;
use sshboss_engine::vault_staging::{derive_public_ssh_key_or_note, note_unrecorded_key_metadata, stage_session_ssh_keys, stage_session_tls_material, StagedSessionKey, StagedTlsMaterial};
use sshboss_engine::vault_keys::{valid_id as valid_vault_key_id, list_ids as list_vault_key_ids, read_file as read_vault_key_file};
use sshboss_platform::{
    config_dir, gui_os, write_exclusive_private_file, write_private_file_atomic, LocalFs,
    NativeLocalFs, NativeSecretVault, SecretVault,
};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use sshboss_types::{
    parse_api_request, ApiEnvelope, ApiReply, AutomationRunResponse, AutomationStepResult,
    CommandExecRequest, ConflictDecisionRequest, LocalDeleteRequest, LocalLinkRequest,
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

/// The relays one desktop tunnel owns and the tab that owns them. A SPICE
/// session with a separate TLS port owns two - one per forwarded port - and
/// they are opened, listed, closed and cleaned up together: a tunnel that
/// forwards the main port but not the TLS port would send the viewer around
/// the tunnel for its TLS bytes, and one left behind after close would keep an
/// unauthenticated loopback path to the desktop open.
struct DesktopTunnelState {
    owner: Option<u64>,
    relays: Vec<sshboss_proto::tunnel::LocalForwardRelay>,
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
    /// Embedded terminals, one per open terminal window.
    terminals: terminal_bridge::TerminalRegistry,
    x2go: HashMap<u64, X2GoRegistered>,
    rdp: HashMap<u64, RdpRegistered>,
    rdp_pending: HashMap<u64, RdpPending>,
    rdp_next_generation: u64,
    x2go_next_generation: u64,
    x2go_pending: std::collections::HashSet<u64>,
    x2go_stopping: std::collections::HashSet<u64>,
    desktop_tunnels: HashMap<u64, DesktopTunnelState>,
    next_desktop_tunnel_id: u64,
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
struct X2GoRegistered { generation: String, bridge: x2go_bridge::X2GoBridge }

fn x2go_clipboard_opt_in(body: &Value) -> bool {
    // The current field is authoritative even if malformed; never turn on
    // sharing via the legacy alias when an explicit current field is present.
    match body.get("allow_clipboard") {
        Some(value) => value.as_bool().unwrap_or(false),
        None => body.get("clipboard").and_then(Value::as_bool).unwrap_or(false),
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

fn new_pending_operation_id() -> String {
    let mut random = [0u8; 16];
    rand::rng().fill_bytes(&mut random);
    format!("conflict-{}", random.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
}

#[derive(Clone)]
pub struct CommanderService {
    local_fs: Arc<dyn LocalFs>,
    secret_vault: Arc<dyn sshboss_platform::ServiceSecretVault>,
    legacy_secret_vault: Arc<dyn SecretVault>,
    state: Arc<Mutex<InnerState>>,
    event_tx: Arc<Mutex<Option<tokio::sync::broadcast::Sender<Value>>>>,
    session_key_lock: Arc<Mutex<()>>,
    // Held for the service lifetime: a second cooperating instance must not
    // read or write a directory while restore or recovery is in progress.
    config_lock: Arc<Mutex<Result<sshboss_platform::ConfigDirectoryLock, String>>>,
    preserve_config_directory: bool,
    storage_startup_error: Option<String>,
    // Remains set through unlock, journal recovery, reload and migration; the
    // journal alone disappears before the in-memory state is ready to use.
    recovery_gate: Arc<std::sync::atomic::AtomicBool>,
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
    /// Whether the caller that built this service can show a *server-side* window.
    ///
    /// A launch is only allowed to start a viewer when the transport that asked for
    /// it can also display it: the native window can, the HTTP host cannot (its
    /// browser is on some other machine), and Android always answers through a
    /// `hostCapabilities` intent. Default is `false` for exactly that reason — a
    /// service built by code that never said where it runs must not spawn viewers
    /// on the user's behalf.
    desktop_spawn_allowed: bool,
    drop_staging_max_files: usize,
    drop_staging_max_bytes: u64,
    drop_staging_max_depth: usize,
}

impl Default for CommanderService {
    fn default() -> Self {
        Self::new(config_dir(), Arc::new(NativeLocalFs::new()))
    }
}

impl CommanderService {
    pub(crate) fn not_implemented() -> ApiReply {
        ApiReply { status: 501, payload: json!({
            "success": false,
            "error": "This operation is not yet implemented in the native application."
        }) }
    }

    pub fn new(config_root: PathBuf, local_fs: Arc<dyn LocalFs>) -> Self {
        Self::with_secret_vault(config_root, local_fs, Arc::new(NativeSecretVault::new()))
    }

    pub fn with_secret_vault(
        config_root: PathBuf,
        local_fs: Arc<dyn LocalFs>,
        secret_vault: Arc<dyn SecretVault>,
    ) -> Self {
        Self::construct(config_root, local_fs, secret_vault, false)
    }

    /// Construct the native desktop service without changing directory permissions.
    pub fn desktop_application(config_root: PathBuf, local_fs: Arc<dyn LocalFs>, application_dir: Result<PathBuf, String>) -> Self {
        // The legacy settings and single-instance helpers harden their parent
        // directory. Refuse the overlapping layout until those stores are moved
        // rather than changing the application's directory permissions.
        let overlaps = application_dir.as_ref().ok().and_then(|dir| std::fs::canonicalize(dir).ok())
            .zip(std::fs::canonicalize(&config_root).ok()).is_some_and(|(app, config)| app == config);
        let mut service = Self::construct(config_root, local_fs, Arc::new(NativeSecretVault::new()), true)
            .with_application_container(application_dir);
        if overlaps {
            let error = "Configuration directory must not be the application directory until remaining settings are moved into the application container.".to_string();
            service.storage_startup_error = Some(error.clone());
            *service.config_lock.lock().expect("config lock mutex") = Err(error);
        }
        service
    }

    pub(crate) fn construct(config_root: PathBuf, local_fs: Arc<dyn LocalFs>, secret_vault: Arc<dyn SecretVault>, preserve_config_directory: bool) -> Self {
        let config_lock = if preserve_config_directory {
            sshboss_platform::ConfigDirectoryLock::try_acquire_preserving_directory(&config_root)
        } else {
            sshboss_platform::ConfigDirectoryLock::try_acquire(&config_root)
        }.map_err(|error| format!("Cannot open configuration: {error}"));
        // A pending or unreadable journal means the files may be mixed. Do
        // not load preferences or modify temporary-key state before recovery.
        let recovery_needed = !matches!(sshboss_engine::backup::restore_recovery_required(&config_root), Ok(false));
        let safe_to_read = config_lock.is_ok() && !recovery_needed;
        let preferences = if safe_to_read {
            let _ = sshboss_platform::create_private_dir(&config_root.join("shell-manifests"));
            cleanup_stale_temporary_keys(&config_root);
            if preserve_config_directory { UserPreferences::default() } else { PreferencesStore::load(&config_root).unwrap_or_default() }
        } else {
            UserPreferences::default()
        };
        // The queue is handed a broadcast sender whose receiver is dropped on this
        // very line, and nothing later gives it another, so its `receiver_count()`
        // is permanently zero: the two places that would build a transfer-progress
        // event skip building it. That is the shape the product actually has - the
        // page polls `/api/transfers` - but it means wiring a listener onto
        // `event_sender()` alone would not make the queue's progress live.
        let queue = queue::QueueManager::new(tokio::sync::broadcast::channel(64).0, local_fs.clone());
        let xml_log_lock = queue.xml_log_lock();
        let initial_xml = Self::resolve_xml_log_path(&config_root, &preferences).ok().flatten();
        queue.set_xml_log_path(initial_xml);
        Self {
            local_fs,
            secret_vault: Arc::new(sshboss_platform::password_vault::PasswordSecretVault::new()),
            legacy_secret_vault: secret_vault,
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
                preferences,
                terminals: terminal_bridge::TerminalRegistry::default(),
                x2go: HashMap::new(),
                rdp: HashMap::new(),
                rdp_pending: HashMap::new(),
                rdp_next_generation: 0,
                x2go_pending: std::collections::HashSet::new(),
                x2go_stopping: std::collections::HashSet::new(),
                x2go_next_generation: 0,
                desktop_tunnels: HashMap::new(),
                next_desktop_tunnel_id: 0,
                monitors: monitor::Monitors::default(),
                external_edits: HashMap::new(),
            })),
            event_tx: Arc::new(Mutex::new(None)),
            session_key_lock: Arc::new(Mutex::new(())),
            config_lock: Arc::new(Mutex::new(config_lock)),
            preserve_config_directory,
            storage_startup_error: None,
            recovery_gate: Arc::new(std::sync::atomic::AtomicBool::new(recovery_needed)),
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

    /// Use the application container for secrets. The directory is not created
    /// or permission-modified here; failures are surfaced rather than falling
    /// back to the legacy vault.
    pub fn with_application_container(mut self, application_dir: Result<PathBuf, String>) -> Self {
        let root = self.config_root();
        let result = application_dir.and_then(|directory| {
            sshboss_engine::container_credentials::ContainerSessionVault::new_locked(&root, &directory.join("sshboss.dat"))
        });
        self.secret_vault = match result {
            Ok(vault) => Arc::new(vault),
            Err(error) => {
                let error = format!("Cannot open application container: {error}");
                self.storage_startup_error = Some(error.clone());
                *self.config_lock.lock().expect("config lock mutex") = Err(error.clone());
                Arc::new(vault::UnavailableContainerVault(error))
            }
        };
        self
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

    /// Attaches an Android Keystore hardware-backed key wrapper so the local
    /// password vault also binds `sessions.key` to the device's `AndroidKeyStore`.
    pub fn with_keystore_bridge(
        mut self,
        bridge: Arc<dyn sshboss_platform::android::KeystoreBridge>,
    ) -> Self {
        self.secret_vault = Arc::new(
            sshboss_platform::password_vault::PasswordSecretVault::with_keystore(bridge),
        );
        self
    }

    pub(crate) fn resolve_xml_log_path(
        config_root: &Path,
        prefs: &UserPreferences,
    ) -> Result<Option<PathBuf>, String> {
        if !prefs.xml_log_enabled {
            return Ok(None);
        }
        let raw = prefs.xml_log_path.trim();
        if raw.is_empty() {
            return Ok(Some(config_root.join("session-actions.xml")));
        }
        if raw.chars().any(char::is_control) {
            return Err("XML log path must not contain control characters.".to_string());
        }
        let candidate = Path::new(raw);
        if candidate
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("XML log path must not contain '..' parent traversal.".to_string());
        }
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            config_root.join(candidate)
        };
        let ext_ok = resolved
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xml"));
        if !ext_ok {
            return Err("XML log file path must end with '.xml'.".to_string());
        }
        if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err("XML log path must be a regular file, not a directory or symlink.".to_string());
            }
        }
        Ok(Some(resolved))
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
    pub(crate) fn report_unapplied_attributes(&self) {
        #[cfg(test)]
        let _drain_guard = match try_enter_global_report_drain() {
            Some(guard) => guard,
            None => return,
        };
        let (examples, total) = sshboss_platform::terminal::take_unapplied_attributes();
        if total == 0 {
            return;
        }
        let named = examples
            .iter()
            .map(|item| format!("'{}' ({}): {}", item.path.display(), item.attribute, item.reason))
            .collect::<Vec<String>>()
            .join("; ");
        let detail = if total > examples.len() {
            format!("{named}; and {} more", total - examples.len())
        } else {
            named
        };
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

    pub(crate) fn report_unwiped_secret_material(&self) {
        #[cfg(test)]
        let _drain_guard = match try_enter_global_report_drain() {
            Some(guard) => guard,
            None => return,
        };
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

    /// Reports a key pair the vault could not store whole, once per drain.
    ///
    /// Nothing here fails an import. Storing a key in the vault is optional, the
    /// private half is everything authentication needs, and refusing an import
    /// over the other half would cost the user their key. The line exists because
    /// the alternative is an entry that shows no fingerprint and is listed as
    /// `SSH key 4f2a9c1b`, with nothing anywhere to tell that apart from a key
    /// whose comment happens to be empty.
    pub(crate) fn report_unrecorded_key_metadata(&self) {
        #[cfg(test)]
        let _drain_guard = match try_enter_global_report_drain() {
            Some(guard) => guard,
            None => return,
        };
        let (total, examples) = sshboss_engine::vault_staging::take_unrecorded_key_metadata();
        if total == 0 {
            return;
        }
        let named = examples
            .iter()
            .map(|(subject, reason)| format!("'{subject}': {reason}"))
            .collect::<Vec<String>>()
            .join("; ");
        let detail = if total > examples.len() {
            format!("{named}; and {} more", total - examples.len())
        } else {
            named
        };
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

    /// Says that a record kept for a later resume could not be kept.
    ///
    /// The transfer the record belonged to is not being called a failure here and
    /// must not be: an S3 multipart upload whose checkpoint sidecar could not be
    /// written uploaded its object anyway, and the protocol crate records the loss
    /// rather than returning it for exactly that reason. What the user has to hear
    /// is what the record was for. The app resumes an interrupted upload from it
    /// and aborts an unfinished one with the upload id in it, so without it the
    /// next attempt starts from the beginning and the parts already handed to the
    /// server stay there with nothing here able to clear them.
    pub(crate) fn report_lost_records(&self) {
        #[cfg(test)]
        let _drain_guard = match try_enter_global_report_drain() {
            Some(guard) => guard,
            None => return,
        };
        let (examples, total) = sshboss_platform::terminal::take_lost_records();
        if total == 0 {
            return;
        }
        let named = examples
            .iter()
            .map(|item| format!("'{}' ({}): {}", item.path.display(), item.kind, item.reason))
            .collect::<Vec<String>>()
            .join("; ");
        let detail = if total > examples.len() {
            format!("{named}; and {} more", total - examples.len())
        } else {
            named
        };
        let times = if total == 1 { "time" } else { "times" };
        self.add_log(
            &format!(
                "A record kept for resuming a transfer could not be kept, {total} {times}: \
                 {detail}. The transfers themselves are not being reported as failures - what \
                 they were asked to move arrived. What is lost is the resume: an interrupted \
                 upload of the same object now starts again from the beginning, and an upload \
                 already under way can no longer be resumed or aborted from here, so the parts \
                 it sent stay on the server."
            ),
            "error",
        );
    }

    /// Declares that the caller can show a viewer window on this machine, so
    /// `/api/desktop/launch` may start it instead of writing a ticket file.
    ///
    /// Only the native window host may pass `true`. The HTTP host cannot: the
    /// browser may be on another computer, so a viewer started here would be
    /// invisible to the person who clicked. Android does not reach this either —
    /// the page opens a `hostCapabilities` intent before it reads the ticket.
    pub fn with_desktop_spawn(mut self, allowed: bool) -> Self {
        self.desktop_spawn_allowed = allowed;
        self
    }

    /// Whether `/api/desktop/launch` may start the resolved viewer on this machine.
    pub fn desktop_spawn_allowed(&self) -> bool {
        self.desktop_spawn_allowed
    }

    pub fn config_root(&self) -> PathBuf {
        self.state.lock().expect("state mutex").config_root.clone()
    }

    pub fn add_log(&self, text: &str, level: &str) {
        let mut g = self.state.lock().expect("state mutex");
        let timestamp_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_millis() as u64;
        g.logs.push(json!({"text": text, "level": level, "timestamp_ms": timestamp_ms}));
        if g.logs.len() > 500 { let mut old = g.logs.remove(0); wipe_log_entry(&mut old); }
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
        let config_root = self.config_root();
        let acquired = if self.preserve_config_directory {
            sshboss_platform::ConfigDirectoryLock::try_acquire_preserving_directory(&config_root)
        } else {
            sshboss_platform::ConfigDirectoryLock::try_acquire(&config_root)
        }.map_err(|error| format!("Cannot open configuration: {error}"))?;
        let recovery_needed = !matches!(
            sshboss_engine::backup::restore_recovery_required(&config_root),
            Ok(false)
        );
        self.recovery_gate
            .store(recovery_needed, std::sync::atomic::Ordering::Release);
        if !recovery_needed {
            let _ = sshboss_platform::create_private_dir(&config_root.join("shell-manifests"));
            cleanup_stale_temporary_keys(&config_root);
            let preferences = if self.preserve_config_directory { UserPreferences::default() } else { PreferencesStore::load(&config_root).unwrap_or_default() };
            let initial_xml = Self::resolve_xml_log_path(&config_root, &preferences)
                .ok()
                .flatten();
            self.queue.set_xml_log_path(initial_xml);
            self.state.lock().expect("state mutex").preferences = preferences;
        }
        *guard = Ok(acquired);
        Ok(())
    }

    /// Check whether it is safe for the host to access configuration data.
    /// Only vault status/unlock may proceed while a restore journal exists.
    pub fn config_access_ready(&self) -> Result<(), String> {
        if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() {
            return Err(error.clone());
        }
        if self.recovery_gate.load(std::sync::atomic::Ordering::Acquire) {
            return Err("Unlock the vault to recover an interrupted backup restore or key/session import.".into());
        }
        match sshboss_engine::backup::restore_recovery_required(&self.config_root()) {
            Ok(false) => Ok(()),
            Ok(true) => Err("Unlock the vault to recover an interrupted backup restore or key/session import.".into()),
            Err(error) => Err(format!("Cannot inspect restore recovery state: {error}")),
        }
    }

    /// Hold a shared permit for native-host operations outside IPC dispatch.
    /// This never blocks a UI thread; callers can report busy and retry.
    pub fn begin_config_activity(&self) -> Result<tokio::sync::OwnedRwLockReadGuard<()>, String> {
        let guard = self.config_activity.clone().try_read_owned()
            .map_err(|_| "Configuration is busy with recovery or a full backup restore.".to_string())?;
        self.config_access_ready()?;
        Ok(guard)
    }

    // Unlock may recover a journal and migrate stores, so it must be just as
    // exclusive as restore. In particular, no request may observe an unlocked
    // vault between recovery, migration and reloading in-memory preferences.
    pub(crate) fn is_cli_backup_import_command(line: &str) -> bool {
        let Ok(tokens) = sshboss_engine::script_params::tokenize_script_line(line.trim()) else {
            return false;
        };
        tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("backup")
            && tokens[1].eq_ignore_ascii_case("import")
    }

    pub(crate) fn needs_exclusive_config_activity(req: &ApiEnvelope) -> bool {
        if !req.method.eq_ignore_ascii_case("POST") {
            return false;
        }
        match req.path.split('?').next() {
            Some("/api/backup/import" | "/api/vault/import" | "/api/vault/unlock" | "/api/vault/lock" | "/api/vault/change-password" | "/api/vault/stages/inspect" | "/api/vault/stages/remove" | "/api/vault/retry-lock" | "/api/tabs/close" | "/api/editor/external/close" | "/api/cleanup") => true,
            Some("/api/command/exec") => req
                .body
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(Self::is_cli_backup_import_command),
            _ => false,
        }
    }

    pub(crate) fn config_dispatch_error(&self, req: &ApiEnvelope) -> Option<ApiReply> {
        if req.method.eq_ignore_ascii_case("POST")
            && req.path.split('?').next() == Some("/api/vault/retry-lock")
        {
            return None;
        }
        if let Err(error) = self.config_lock.lock().expect("config lock mutex").as_ref() {
            return Some(api_error(503, error));
        }
        let allowed_during_recovery = matches!(
            (req.method.to_ascii_uppercase().as_str(), req.path.split('?').next().unwrap_or("")),
            ("GET", "/api/vault/status") | ("POST", "/api/vault/unlock")
        );
        match sshboss_engine::backup::restore_recovery_required(&self.config_root()) {
            Ok(pending) if pending || self.recovery_gate.load(std::sync::atomic::Ordering::Acquire) => {
                if allowed_during_recovery { None } else {
                    Some(api_error(503, "Unlock the vault to recover an interrupted backup restore or key/session import."))
                }
            }
            Ok(_) => None,
            Err(error) => Some(api_error(503, format!("Cannot inspect restore recovery state: {error}"))),
        }
    }

}

fn unix_now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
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
        | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes) { return false; }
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
    tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2
        && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control)
}

fn editor_conditional_protocol(session: &dyn sshboss_proto::RemoteSession) -> bool {
    matches!(session.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs | sshboss_types::ProtocolScheme::S3)
}

async fn editor_etag(session: &dyn sshboss_proto::RemoteSession, path: &str) -> Result<String, String> {
    let tag = match session.scheme() {
        sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs => {
            let (tag, missing) = session.dav_get_etag(path).await.map_err(|e| e.to_string())?;
            if missing { return Err("The remote file no longer exists.".into()); }
            tag
        }
        sshboss_types::ProtocolScheme::S3 => session.s3_get_etag(path).await.map_err(|e| e.to_string())?,
        _ => return Err(UNSAFE_REMOTE_REPLACE_UNSUPPORTED.into()),
    };
    tag.filter(|tag| editor_strong_etag(tag)).ok_or_else(|| "The server did not provide a strong ETag; safe editing of this remote file is unavailable.".into())
}

/// One refusal on the automation channel, in the same `{status, payload}` shape
/// every successful reply uses, so a client parses one form and not two.
fn automation_error(status: u16, message: &str) -> (u16, String) {
    (status, serde_json::json!({"status": status, "payload": {"success": false, "error": message}}).to_string())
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
        return Ok(format!(
            "{base}/document/{}",
            sshboss_platform::encode_saf_segment(name)
        ));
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
/// The names a remote operation targets: an object list (`names: [{name}]`),
/// a string list, or a single `name`. Order is kept and duplicates removed.
fn remote_names(body: &Value) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    {
        let mut push = |name: &str| {
            let name = name.trim();
            if !name.is_empty() && seen.insert(name.to_string()) { out.push(name.to_string()); }
        };
        match body.get("names") {
            Some(Value::Array(items)) => {
                for item in items {
                    if let Some(name) = item.as_str() {
                        push(name);
                    } else if let Some(name) = item.get("name").and_then(Value::as_str) {
                        push(name);
                    }
                }
            }
            Some(Value::String(name)) => push(name),
            _ => {}
        }
    }
    if out.is_empty() {
        if let Some(name) = body.get("name").and_then(Value::as_str) {
            let name = name.trim();
            if !name.is_empty() && seen.insert(name.to_string()) { out.push(name.to_string()); }
        }
    }
    out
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
fn is_container_cleanup_target(id: &str) -> bool {
    matches!(id, "sessions" | "passwords" | "hostkeys" | "workspaces" | "bookmarks" | "commands" | "preferences" | "presets" | "sync_state" | "monitor" | "auto_reconnect")
}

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

/// True when `path` is a granted Android folder (`content://` tree URI).
pub(crate) fn is_saf_path(path: &str) -> bool {
    path.starts_with("content://")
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
        let (k,v) = match pair.split_once('=') { Some((k,v)) => (percent_decode(k), percent_decode(v)), None => (percent_decode(pair), String::new())};
        map.insert(k,v);
    }
    map
}
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i=0;
    while i < bytes.len() {
        if bytes[i]==b'+' { out.push(b' '); i+=1; }
        else if bytes[i]==b'%' && i+2 < bytes.len() {
            if let (Some(hi), Some(lo)) = ((bytes[i+1] as char).to_digit(16), (bytes[i+2] as char).to_digit(16)) {
                out.push(((hi<<4)|lo) as u8); i+=3; continue;
            }
            out.push(bytes[i]); i+=1;
        } else { out.push(bytes[i]); i+=1; }
    }
    String::from_utf8_lossy(&out).into_owned()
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

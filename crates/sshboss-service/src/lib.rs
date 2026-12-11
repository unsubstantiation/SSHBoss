#![allow(clippy::too_many_arguments)]
#![allow(unused_variables, unused_imports, unused_mut, clippy::all)]
//! Transport-neutral Commander backend service (`CommanderService`).
//!
//! `sshboss-tauri` (native Linux, Windows, and Android shell) routes every UI
//! command through `CommanderService::dispatch` (sync) and `dispatch_async`
//! (async for remote).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::RngCore;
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
    ApiEnvelope, ApiReply, SessionConfig, TabSummary, TransferQueueItem, UserPreferences,
};
use serde_json::{json, Value};

pub mod auto_reconnect;
pub mod automation_script;
pub mod cli_actions;
pub mod commander_logic;
pub mod monitor;
pub mod ops;
pub mod queue;
pub mod share_export;
pub mod tabs;
pub mod terminal_bridge;
pub mod x2go_bridge;
mod vault;
mod backup;
mod desktop_and_terminal;
mod interchange;
mod local_and_drop_ops;
mod remote_ops;
mod sessions_and_stores;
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
    last_mtime_ns: i128,
    base_remote_mtime: Option<i64>,
    base_remote_etag: Option<String>,
    editor_label: String,
    upload_count: u64,
    last_error: Option<String>,
    closed: Arc<std::sync::atomic::AtomicBool>,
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
    rand::thread_rng().fill_bytes(&mut random);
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
    fn not_implemented() -> ApiReply {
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

    fn construct(config_root: PathBuf, local_fs: Arc<dyn LocalFs>, secret_vault: Arc<dyn SecretVault>, preserve_config_directory: bool) -> Self {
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

    fn resolve_xml_log_path(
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

    fn record_gui_xml_action(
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
    /// only that a write succeeded at the time. See
    /// `docs/remaining-parity-priorities.md`, which states the same limit for
    /// anyone reading the log as evidence.
    fn report_xml_log_failure(&self, path: &Path, reason: &str) {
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
    fn report_unapplied_attributes(&self) {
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

    fn report_unwiped_secret_material(&self) {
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
    fn report_unrecorded_key_metadata(&self) {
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
    fn report_lost_records(&self) {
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
    fn is_cli_backup_import_command(line: &str) -> bool {
        let Ok(tokens) = sshboss_engine::script_params::tokenize_script_line(line.trim()) else {
            return false;
        };
        tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("backup")
            && tokens[1].eq_ignore_ascii_case("import")
    }

    fn needs_exclusive_config_activity(req: &ApiEnvelope) -> bool {
        if !req.method.eq_ignore_ascii_case("POST") {
            return false;
        }
        match req.path.split('?').next() {
            Some("/api/backup/import" | "/api/vault/import" | "/api/vault/unlock" | "/api/vault/lock" | "/api/vault/change-password" | "/api/vault/retry-lock" | "/api/tabs/close" | "/api/editor/external/close" | "/api/cleanup") => true,
            Some("/api/command/exec") => req
                .body
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(Self::is_cli_backup_import_command),
            _ => false,
        }
    }

    fn config_dispatch_error(&self, req: &ApiEnvelope) -> Option<ApiReply> {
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

    // Synchronous dispatch for HTTP and Tauri – handles all local and file-backed endpoints.
    pub fn dispatch(&self, req: ApiEnvelope) -> ApiReply {
        if Self::needs_exclusive_config_activity(&req) {
            let Ok(_guard) = self.config_activity.try_write() else {
                return api_error(503, "Configuration is busy; try again.");
            };
            return self.dispatch_inner(req);
        }
        let Ok(_guard) = self.config_activity.try_read() else {
            return api_error(503, "Configuration is busy with recovery or a full backup restore.");
        };
        self.dispatch_inner(req)
    }

    /// Largest envelope the local automation channel accepts. The channel is
    /// local and one request per connection; a larger body is a mistake, or an
    /// attempt to make the application buffer it.
    pub const AUTOMATION_MAX_ENVELOPE: usize = 1 << 20;

    /// Run one request delivered by the local automation channel: the same
    /// envelope the page sends, from a script that holds this instance's token.
    ///
    /// The channel adds reach, not privilege. It dispatches through the same
    /// dispatcher the window uses, so a route that withholds something from the
    /// page withholds it here too, and every guard the route carries applies
    /// unchanged. What it cannot reach is a non-API path, or a method the local
    /// API does not serve.
    ///
    /// This is the asynchronous half, for hosts whose channel thread can wait on
    /// the runtime. It is the half that reaches a session: opening a tab, listing
    /// a remote directory and queueing a transfer live in the async table, and the
    /// synchronous dispatcher answers every one of them with the not-found shape.
    /// A channel wired only to `dispatch_automation` therefore cannot carry a
    /// session at all, which is what the desktop host did until this existed.
    pub async fn dispatch_automation_async(&self, envelope: &str) -> (u16, String) {
        match Self::automation_envelope(envelope) {
            Ok(req) => {
                let reply = self.dispatch_async(req).await;
                (reply.status, serde_json::json!({"status": reply.status, "payload": reply.payload}).to_string())
            }
            Err(reply) => reply,
        }
    }

    /// The synchronous half, kept for a host whose channel thread cannot wait on
    /// the runtime. It reaches the local and file-backed routes only.
    pub fn dispatch_automation(&self, envelope: &str) -> (u16, String) {
        match Self::automation_envelope(envelope) {
            Ok(req) => {
                let reply = self.dispatch(req);
                (reply.status, serde_json::json!({"status": reply.status, "payload": reply.payload}).to_string())
            }
            Err(reply) => reply,
        }
    }

    /// The channel's own guards, shared by both halves so they cannot drift: a
    /// size cap checked before anything parses, a JSON object envelope, GET or
    /// POST, and an `/api/` path.
    fn automation_envelope(envelope: &str) -> Result<ApiEnvelope, (u16, String)> {
        if envelope.len() > Self::AUTOMATION_MAX_ENVELOPE {
            return Err(automation_error(413, "An automation request must be 1 MiB or smaller."));
        }
        let Ok(req) = serde_json::from_str::<ApiEnvelope>(envelope) else {
            return Err(automation_error(400, "An automation request must be a JSON object with a method and a path."));
        };
        if !matches!(req.method.to_ascii_uppercase().as_str(), "GET" | "POST") {
            return Err(automation_error(400, "An automation request must use GET or POST."));
        }
        if !req.path.starts_with("/api/") {
            return Err(automation_error(400, "Automation requests address the local API only (/api/...)."));
        }
        Ok(req)
    }

    /// Run a script: one action per line, each dispatched where the page's own
    /// request goes (`crates/sshboss-service/src/automation_script.rs` holds the
    /// vocabulary).
    ///
    /// Every line is parsed before any of them runs, so a typo in the last line
    /// cannot leave the first two done and the rest unread. The lines then run in
    /// order and the script stops at the first route that refuses: a later line
    /// usually depends on an earlier one - `open-tab` before `list-remote`, a
    /// transfer before the `transfers` that waits for it - and continuing past a
    /// refusal turns one failure into a page of unrelated ones.
    ///
    /// The answer is `200` with a `success` of its own, because the script ran:
    /// whether the work it asked for succeeded is in each result's status and in
    /// `stopped_at`, which names the line that refused.
    pub(crate) async fn handle_automation_run(&self, body: Value) -> ApiReply {
        let lines: Vec<String> = match (body.get("script").and_then(Value::as_str), body.get("lines")) {
            (Some(script), _) => script.lines().map(str::to_string).collect(),
            (None, Some(Value::Array(items))) => {
                let mut lines = Vec::with_capacity(items.len());
                for item in items {
                    let Some(line) = item.as_str() else {
                        return api_error(400, "Every entry in `lines` must be a string.");
                    };
                    lines.push(line.to_string());
                }
                lines
            }
            (None, Some(_)) => return api_error(400, "`lines` must be an array of strings."),
            (None, None) => return api_error(400, "A script needs `script` text or a `lines` array."),
        };
        // Comments and blank lines are what make a script readable; they are not
        // lines the vocabulary has to know about.
        let lines: Vec<String> = lines
            .into_iter()
            .filter(|line| {
                let trimmed = line.trim();
                !trimmed.is_empty() && !trimmed.starts_with('#')
            })
            .collect();
        if lines.is_empty() {
            return api_error(400, "The script has no lines to run.");
        }
        if lines.len() > automation_script::MAX_SCRIPT_LINES {
            return api_error(400, format!("A script may run at most {} lines.", automation_script::MAX_SCRIPT_LINES));
        }
        let mut invocations = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            match automation_script::parse_line(line) {
                Ok(invocation) => invocations.push(invocation),
                Err(error) => return api_error(400, format!("Line {}: {error}", index + 1)),
            }
        }
        let mut results = Vec::with_capacity(invocations.len());
        let mut stopped_at = None;
        for (index, invocation) in invocations.into_iter().enumerate() {
            let reply = self.dispatch_async(invocation.envelope).await;
            let failed = reply.status >= 400;
            results.push(json!({
                "line": index + 1,
                "action": invocation.action,
                "status": reply.status,
                "payload": reply.payload,
            }));
            if failed {
                stopped_at = Some(index + 1);
                break;
            }
        }
        ApiReply {
            status: 200,
            payload: json!({ "success": stopped_at.is_none(), "results": results, "stopped_at": stopped_at }),
        }
    }

    fn dispatch_inner(&self, req: ApiEnvelope) -> ApiReply {
        if let Some(error) = self.config_dispatch_error(&req) { return error; }
        self.note_lost_connections();
        self.report_unwiped_secret_material();
        self.report_unapplied_attributes();
        self.report_unrecorded_key_metadata();
        self.report_lost_records();
        let method = req.method.to_ascii_uppercase();
        let (raw_path, query_str) = match req.path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (req.path.as_str(), ""),
        };
        let query = parse_query(query_str);
        match (method.as_str(), raw_path) {
            ("GET", "/api/status") => self.handle_status(),
            // This native service has no account server or account isolation;
            // it answers as signed out
            // and signing out succeeds. The page offers the entry on every
            // host, and an unrouted answer there was a 404 the person saw as a
            // broken menu item.
            ("GET", "/api/login") => ApiReply { status: 200, payload: json!({
                "success": true, "logged_in": false, "accounts_enabled": false, "username": "", "csrf_token": "",
            }) },
            ("POST", "/api/login") => ApiReply { status: 400, payload: json!({
                "success": false, "accounts_enabled": false, "error": "Accounts not enabled",
            }) },
            ("POST", "/api/logout") => ApiReply { status: 200, payload: json!({ "success": true, "accounts_enabled": false }) },
            ("GET", "/api/presets") => self.handle_presets_get(&query),
            ("POST", "/api/presets/save") => self.handle_presets_save(req.body),
            ("POST", "/api/presets/delete") => self.handle_presets_delete(req.body),
            ("GET", "/api/logs/xml") => self.handle_xml_logs_get(),
            ("POST", "/api/logs/xml/clear") => self.handle_xml_logs_clear(),
            ("GET", "/api/android/share/status") => self.handle_android_share_status(),
            ("POST", "/api/android/share/cancel") => self.handle_android_share_cancel(),
            ("GET", "/api/editor/external") => self.handle_external_editor_list(),
            ("POST", "/api/editor/external/close") => self.handle_external_editor_close(req.body),
            ("GET", "/api/vault/status") => self.handle_vault_status(),
            ("POST", "/api/vault/retry-lock") => self.handle_vault_retry_lock(),
            ("POST", "/api/vault/unlock") => self.handle_vault_unlock(req.body),
            ("POST", "/api/vault/lock") => self.handle_vault_lock(),
            ("POST", "/api/vault/change-password") => self.handle_vault_change_password(req.body),
            ("GET", "/api/vault/keys") => self.handle_vault_ssh_keys(),
            ("POST", "/api/vault/keys/import") => self.handle_vault_ssh_key_import(req.body),
            ("POST", "/api/vault/keys/delete") => self.handle_vault_ssh_key_delete(req.body),
            ("POST", "/api/vault/keys/use") => self.handle_vault_ssh_key_use(req.body),
            ("GET", "/api/hostkeys") => self.handle_hostkeys_get(),
            ("POST", "/api/hostkeys") => self.handle_hostkeys_post(req.body),
            ("GET", "/api/local/roots") => self.handle_local_roots(),
            ("GET", "/api/local/list") => self.handle_local_list(&query),
            ("GET", "/api/local/edit") => self.handle_local_edit_get(&query),
            ("GET", "/api/remote/list") => self.handle_remote_list(&query),
            ("GET", "/api/remote/edit") => self.handle_remote_edit_get(&query),
            ("GET", "/api/preferences") => self.handle_get_preferences(),
            ("POST", "/api/preferences") => self.handle_save_preferences(req.body),
            ("GET", "/api/sessions") => self.handle_list_sessions(),
            ("GET", "/api/x2go/poll") => self.x2go_poll(&query),
            ("GET", "/api/monitor/hosts") => self.monitor_hosts(),
            ("GET", "/api/monitor/settings") => self.monitor_settings_get(),
            ("POST", "/api/monitor/settings") => self.monitor_settings_post(req.body),
            ("POST", "/api/vault/scan") => self.handle_scan_key_session_backup(req.body),
            ("POST", "/api/vault/inspect-backup") => self.handle_inspect_key_session_backup(req.body),
            ("POST", "/api/vault/summarize-sessions") => self.handle_summarize_vault_sessions(req.body),
            ("POST", "/api/vault/export") => self.handle_export_offlineotp_vault(req.body),
            ("POST", "/api/vault/import") => self.handle_import_offlineotp_vault(req.body),
            ("POST", "/api/backup/export") => self.handle_full_backup_export(req.body),
            ("POST", "/api/backup/import") => self.handle_full_backup_import(req.body),
            ("POST", "/api/sessions/save") => self.handle_save_session(req.body),
            ("POST", "/api/sessions/copy") => self.handle_copy_session(req.body),
            ("POST", "/api/sessions/rename") => self.handle_rename_session(req.body),
            ("POST", "/api/sessions/delete") => self.handle_delete_session(req.body),
            ("GET", "/api/sessions/import") => self.handle_sessions_import_get(&query),
            ("POST", "/api/sessions/import") => self.handle_sessions_import_post(req.body),
            ("POST", "/api/import/openssh") => self.handle_import_openssh(req.body),
            ("POST", "/api/import/filezilla") => self.handle_import_filezilla(req.body),
            ("GET", "/api/bookmarks") => self.handle_get_bookmarks(&query),
            ("POST", "/api/bookmarks") => self.handle_save_bookmarks(req.body),
            ("POST", "/api/bookmarks/save") => self.handle_bookmarks_save(req.body),
            ("POST", "/api/bookmarks/reorder") => self.handle_bookmarks_reorder(req.body),
            ("POST", "/api/bookmarks/delete") => self.handle_bookmarks_delete(req.body),
            ("GET", "/api/workspaces") => self.handle_get_workspaces(),
            ("POST", "/api/workspaces") => self.handle_save_workspaces(req.body),
            ("POST", "/api/workspaces/save") => self.handle_workspaces_save(req.body),
            ("POST", "/api/workspaces/rename") => self.handle_workspaces_rename(req.body),
            ("POST", "/api/workspaces/delete") => self.handle_workspaces_delete(req.body),
            ("GET", "/api/transfers") => self.handle_list_transfers(),
            ("POST", "/api/tabs/local") => self.handle_open_local_tab(req.body),
            ("POST", "/api/tabs/open") => self.handle_tabs_open(req.body),
            ("POST", "/api/tabs/close") => self.handle_tabs_close(req.body),
            ("POST", "/api/tabs/select") => self.handle_tabs_select(req.body),
            ("POST", "/api/tabs/verify") => self.handle_tabs_verify(req.body),
            ("POST", "/api/tabs/reconnect") => self.handle_tabs_reconnect(req.body),
            ("POST", "/api/local/mkdir") => self.handle_local_mkdir(req.body),
            ("POST", "/api/local/delete") => self.handle_local_delete(req.body),
            ("POST", "/api/local/rename") => self.handle_local_rename(req.body),
            ("POST", "/api/local/copy") => self.handle_local_copy(req.body),
            ("POST", "/api/local/chmod") => self.handle_local_chmod(req.body),
            ("POST", "/api/local/touch") => self.handle_local_touch(req.body),
            ("POST", "/api/local/properties") => self.handle_local_properties(req.body),
            ("POST", "/api/local/checksum") => self.handle_local_checksum(req.body),
            ("POST", "/api/checksum/manifest") => self.handle_checksum_manifest(req.body),
            ("POST", "/api/checksum/verify") => self.handle_checksum_verify(req.body),
            ("POST", "/api/compare-directories") => self.handle_compare_directories(req.body),
            ("POST", "/api/session/prepare-key-install") => self.handle_prepare_key_install(req.body),
            ("POST", "/api/local/search") => self.handle_local_search(req.body),
            ("POST", "/api/local/link") => self.handle_local_link(req.body),
            ("POST", "/api/local/save") => self.handle_local_save(req.body),
            ("POST", "/api/local/drop") => self.handle_local_drop(&query, req.body),
            ("POST", "/api/local/drop-dir") => self.handle_local_drop_dir(&query, req.body),
            ("GET", "/api/logs") => self.handle_logs(),
            ("GET", "/api/cleanup") => self.handle_cleanup_get(),
            ("POST", "/api/cleanup") => self.handle_cleanup_post(req.body),
            ("GET", "/api/shell/pending") => self.handle_shell_pending(),
            ("POST", "/api/shell/dismiss") => self.handle_shell_dismiss(req.body),
            ("GET", "/api/session/url") => self.handle_session_url(&query),
            ("POST", "/api/session/url") => self.handle_session_url_post(req.body),
            ("GET", "/api/remote/transfer/targets") => self.handle_remote_transfer_targets(&query),
            ("POST", "/api/remote/mkdir") => self.handle_remote_mkdir(req.body),
            ("POST", "/api/remote/delete") => self.handle_remote_delete(req.body),
            ("POST", "/api/remote/rename") => self.handle_remote_rename(req.body),
            ("POST", "/api/remote/copy") => self.handle_remote_copy(req.body),
            ("POST", "/api/remote/link") => self.handle_remote_link(req.body),
            ("POST", "/api/remote/save") => self.handle_remote_save(req.body),
            ("POST", "/api/remote/properties") => self.handle_remote_properties(req.body),
            ("POST", "/api/remote/rights") => self.handle_remote_rights(req.body),
            ("POST", "/api/remote/touch") => self.handle_remote_touch(req.body),
            ("POST", "/api/remote/checksum") => self.handle_remote_checksum(req.body),
            ("POST", "/api/sync/preview") => self.handle_sync_preview(req.body),
            ("POST", "/api/sync/run") => self.handle_sync_run(req.body),
            ("POST", "/api/transfer/upload") => self.handle_transfer_upload(req.body),
            ("POST", "/api/transfer/download") => self.handle_transfer_download(req.body),
            ("POST", "/api/transfer/move") => self.handle_transfer_move(req.body),
            ("POST", "/api/transfer/keepuptodate") => self.handle_keepuptodate(req.body),
            ("POST", "/api/remote/transfer") => self.handle_remote_transfer(req.body),
            ("POST", "/api/queue/pause") => self.handle_queue_pause(),
            ("POST", "/api/queue/resume") => self.handle_queue_resume(),
            ("POST", "/api/queue/cancel") => self.handle_queue_cancel(req.body),
            ("POST", "/api/queue/clear") => self.handle_queue_clear(),
            ("POST", "/api/queue/retry") => self.handle_queue_retry(req.body),
            ("POST", "/api/queue/priority") => self.handle_queue_priority(req.body),
            // `list`/`save`/`delete` only. `run` needs the console interpreter,
            // which is async, so it is answered by the asynchronous entry point.
            ("POST", "/api/custom-commands") => self.handle_custom_commands(req.body),
            ("POST", "/api/command/exec") => self.handle_command_exec(req.body),
            ("GET", "/api/desktop/recommendations") => self.handle_desktop_recommendations(),
            ("GET", "/api/desktop/install-script") => self.handle_desktop_install_script("GET", &query, req.body),
            ("POST", "/api/desktop/install-script") => self.handle_desktop_install_script("POST", &query, req.body),
            ("POST", "/api/desktop/ticket") => self.handle_desktop_ticket(req.body),
            ("POST", "/api/desktop/launch") => self.handle_desktop_launch(req.body),
            ("POST", "/api/desktop/check") => self.handle_desktop_check(req.body),
            ("POST", "/api/desktop/install") => self.handle_desktop_install_sync(req.body),
            ("GET", "/api/mosh/install-script") => self.handle_mosh_install_script("GET", Value::Null),
            ("POST", "/api/mosh/install-script") => self.handle_mosh_install_script("POST", req.body),
            ("POST", "/api/mosh/check") => self.handle_mosh_check_sync(req.body),
            // A terminal window reads the model and paints it from here: none
            // of these needs the interpreter or the network, because the shell
            // behind them was opened with the tab's own connection. Opening one
            // does need it, so that stays in the asynchronous entry point.
            ("POST", "/api/terminal/input") => self.terminal_write(req.body),
            ("POST", "/api/terminal/close") => self.terminal_close(req.body),
            ("POST", "/api/terminal/scroll") => self.terminal_scroll(req.body),
            ("GET", "/api/terminal/output") => self.terminal_read(&query),
            ("GET", "/api/terminal/frame") => self.terminal_frame(&query),
            ("GET", "/api/terminal/list") => self.terminal_list(),
            ("POST", "/api/terminal/select") => self.terminal_select(req.body),
            ("GET", "/api/terminal/selection") => self.terminal_selected_text(&query),
            ("GET", "/api/terminal/text") => self.terminal_all_text(&query),
            _ => ApiReply { status: 404, payload: json!({"error": format!("Unknown endpoint: {} {}", method, raw_path)})},
        }
    }

    pub async fn dispatch_async(&self, req: ApiEnvelope) -> ApiReply {
        let (method, raw_path) = {
            let m = req.method.to_ascii_uppercase();
            let p = req.path.split('?').next().unwrap_or(&req.path).to_string();
            (m, p)
        };
        // The script runner parses lines without touching config or session
        // state and dispatches each line back through `dispatch_async`, where
        // each step acquires its own shared or exclusive `config_activity`
        // permit. Holding a shared permit across the outer runner would
        // deadlock on `vault-unlock`, `vault-lock` and `close-tab`, which need
        // the exclusive permit.
        if let ("POST", "/api/automation/run") = (method.as_str(), raw_path.as_str()) {
            return Box::pin(self.handle_automation_run(req.body)).await;
        }
        // A close must not queue behind the dial it is closing: the dial's
        // dispatch holds a shared config-activity permit until it answers and a
        // close needs the exclusive one, so the wait would last as long as the
        // connection timeout and every other request would queue behind it. The
        // signal is deliberately outside the permit - taking the permit first is
        // what deadlocks it - and the close still runs its full teardown under
        // the permit afterwards, so nothing about what a close is exclusive
        // against changes.
        if method == "POST" && raw_path == "/api/tabs/close" {
            if let Some(tab_id) = tabs::parse_tab_id_value(req.body.get("tab")) {
                self.cancel_dial(tab_id);
            }
        }
        let _exclusive;
        let _shared;
        if Self::needs_exclusive_config_activity(&req) {
            _exclusive = Some(self.config_activity.write().await);
            _shared = None;
        } else {
            _exclusive = None;
            _shared = Some(self.config_activity.read().await);
        }
        if let Some(error) = self.config_dispatch_error(&req) { return error; }
        // The fallback calls the inner synchronous dispatcher under this same
        // permit, avoiding a second read lock while a restore is waiting.
        self.note_lost_connections();
        self.report_unwiped_secret_material();
        self.report_unapplied_attributes();
        self.report_unrecorded_key_metadata();
        self.report_lost_records();
        match (method.as_str(), raw_path.as_str()) {
            ("POST", "/api/custom-commands") => self.handle_custom_commands_async(req.body).await,
            ("POST", "/api/tabs/open") => self.open_tab_async(req.body).await,
            ("POST", "/api/tabs/verify") => self.verify_tab_async(req.body).await,
            ("POST", "/api/tabs/reconnect") => self.reconnect_tab_async(req.body).await,
            ("POST", "/api/auto-reconnect/tick") => self.auto_reconnect_tick().await,
            ("POST", "/api/remote/mkdir") => self.mkdir_remote_async(req.body).await,
            ("POST", "/api/remote/properties") => Box::pin(self.remote_properties_async(req.body)).await,
            ("POST", "/api/workspaces/open") => Box::pin(self.open_workspace_async(req.body)).await,
            // These need a live session, so they resolve here rather than in the
            // synchronous table, which only answers local and file-backed calls.
            ("POST", "/api/remote/chmod") => self.chmod_remote_async(req.body).await,
            ("POST", "/api/remote/copy") => self.copy_remote_async(req.body).await,
            ("POST", "/api/remote/rights") => self.rights_remote_async(req.body).await,
            ("POST", "/api/remote/touch") => self.touch_remote_async(req.body).await,
            ("POST", "/api/transfer/keepuptodate") => self.keep_up_to_date_async(req.body).await,
            ("POST", "/api/session/copyid") => self.copy_id_async(req.body).await,
            ("POST", "/api/remote/link") => self.link_remote_async(req.body).await,
            ("POST", "/api/remote/checksum") => self.checksum_remote_async(req.body).await,
            ("POST", "/api/remote/search") => self.search_remote_async(req.body).await,
            ("POST", "/api/remote/rename") => self.rename_remote_any_async(req.body).await,
            ("POST", "/api/remote/delete") => self.delete_remote_any_async(req.body).await,
            ("POST", "/api/monitor/sample") => self.monitor_sample_async(req.body).await,
            ("POST", "/api/session/terminal") => self.open_terminal_async(req.body).await,
            ("POST", "/api/x2go/open") => self.x2go_open(req.body).await,
            ("POST", "/api/x2go/sessions") => self.x2go_sessions(req.body).await,
            ("POST", "/api/x2go/input") => self.x2go_input(req.body).await,
            ("POST", "/api/x2go/clipboard") => self.x2go_clipboard(req.body).await,
            ("POST", "/api/x2go/suspend") => self.x2go_suspend(req.body).await,
            ("POST", "/api/x2go/terminate") => self.x2go_terminate(req.body).await,
            ("POST", "/api/x2go/close") => self.x2go_close(req.body).await,
            ("POST", "/api/shell/consume") => self.consume_shell_offer_async(req.body).await,
            ("GET", "/api/remote/edit") => self.remote_edit_read_async(&parse_query(req.path.split_once('?').map(|(_, q)| q).unwrap_or(""))).await,
            ("POST", "/api/remote/save") => self.remote_save_async(req.body).await,
            ("POST", "/api/editor/external") => self.open_external_editor_async(req.body).await,
            ("POST", "/api/editor/external/sync") => self.sync_external_editor_async(req.body).await,
            ("POST", "/api/editor/external/close") => self.close_external_editor_async(req.body).await,
            ("POST", "/api/command/exec") => Box::pin(self.exec_cli_command_async(req.body)).await,
            ("POST", "/api/sync/preview") => Box::pin(self.sync_preview_async(req.body)).await,
            ("POST", "/api/sync/run") => Box::pin(self.sync_run_async(req.body)).await,
            ("POST", "/api/transfer/drop") => self.handle_transfer_drop(req.body).await,
            ("POST", "/api/transfer/drop-dir") => self.handle_transfer_drop_dir(req.body).await,
            ("POST", "/api/uploads/recovery/list") => self.upload_recovery_async(req.body, "list").await,
            ("POST", "/api/uploads/recovery/reconcile") => self.upload_recovery_async(req.body, "reconcile").await,
            ("POST", "/api/uploads/recovery/retire") => self.upload_recovery_async(req.body, "retire").await,
            ("POST", "/api/transfer/upload") => self.queue_transfer_async(req.body, true, false).await,
            ("POST", "/api/transfer/conflict-decision") => self.handle_conflict_decision(req.body).await,
            ("POST", "/api/transfer/download") => self.queue_transfer_async(req.body, false, false).await,
            ("POST", "/api/transfer/move") => {
                let upload = match req.body.get("direction").and_then(Value::as_str) {
                    Some("upload") => true, Some("download") => false,
                    _ => return api_error(400, "Invalid move direction"),
                };
                self.queue_transfer_async(req.body, upload, true).await
            }
            ("GET", "/api/remote/list") => self.list_remote_async(&req.path).await,
            ("POST", "/api/remote/transfer") => self.remote_transfer_async(req.body).await,
            ("POST", "/api/desktop/check") => self.handle_desktop_check_async(req.body).await,
            ("POST", "/api/desktop/install") => self.handle_desktop_install_async(req.body).await,
            ("POST", "/api/desktop/launch") => self.handle_desktop_launch_async(req.body).await,
            ("POST", "/api/desktop/tunnel-close") => self.handle_desktop_tunnel_close_async(req.body).await,
            ("GET", "/api/desktop/tunnels") => self.handle_desktop_tunnels_list(),
            ("POST", "/api/desktop/ticket") => self.handle_desktop_ticket(req.body),
            ("POST", "/api/mosh/check") => self.handle_mosh_check_async(req.body).await,
            ("POST", "/api/s3/versions") => self.s3_list_versions_async(req.body).await,
            ("POST", "/api/s3/version-download") => self.s3_version_download_async(req.body).await,
            ("POST", "/api/s3/version-delete") => self.s3_version_delete_async(req.body).await,
            ("POST", "/api/s3/version-restore") => self.s3_version_restore_async(req.body).await,
            ("POST", "/api/dav/lock") => self.dav_lock_async(req.body).await,
            ("POST", "/api/dav/unlock") => self.dav_unlock_async(req.body).await,
            ("POST", "/api/dav/property") => self.dav_property_async(req.body).await,
            ("POST", "/api/dav/etag") => self.dav_etag_async(req.body).await,
            _ => self.dispatch_inner(req),
        }
    }

    async fn open_tab_async(&self, body: Value) -> ApiReply {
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
        let local = if spec.session.local_dir.is_empty() { self.default_local_dir() } else {
            match check_local_pane_directory(&spec.session.local_dir, "local_dir") {
                Ok(path) => path, Err(error) => return api_error(400, error),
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
        self.connect_tab(&mut tab).await
    }

    async fn connect_tab(&self, tab: &mut TabRuntime) -> ApiReply {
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

    fn touch_saved_site_last_used_locked(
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

    async fn reconnect_tab_async(&self, body: Value) -> ApiReply {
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
    async fn auto_reconnect_tick(&self) -> ApiReply {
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

    /// Reads the request a `sync/preview` or `sync/run` call carries into the
    /// planner's options. The page's three-way `mode` is the console's
    /// `-direction`, and the criteria string is `-criteria`.
    #[cfg(test)]
    fn sync_options_from(body: &Value) -> Result<(std::path::PathBuf, String, sshboss_engine::sync_planner::SyncOptions), String> {
        Self::sync_options_for_tab(body, false)
    }

    fn sync_options_for_tab(
        body: &Value,
        is_local_tab: bool,
    ) -> Result<(std::path::PathBuf, String, sshboss_engine::sync_planner::SyncOptions), String> {
        use sshboss_engine::sync_planner::{SyncConflictPolicy, SyncCriteria, SyncMode, SyncOptions};
        let mode = match body.get("mode").and_then(Value::as_str).unwrap_or("local") {
            "local" => SyncMode::Local,
            "remote" => SyncMode::Remote,
            "both" => SyncMode::Both,
            other => return Err(format!("Unknown synchronization direction '{other}'.")),
        };
        let raw_criteria = body.get("criteria").and_then(Value::as_str).unwrap_or("time").trim().to_ascii_lowercase();
        let mut criteria = SyncCriteria { time: false, size: false, checksum: false };
        let mut recognised = false;
        for part in raw_criteria.split([';', ',', ' ']).filter(|p| !p.is_empty()) {
            recognised = true;
            match part {
                "time" => criteria.time = true,
                "size" => criteria.size = true,
                "checksum" => criteria.checksum = true,
                "either" | "both" => { criteria.time = true; criteria.size = true; }
                // 'none' means "copy whatever differs", which the planner
                // expresses by comparing nothing but existence.
                "none" => {}
                other => return Err(format!("Unknown synchronization criteria '{other}'.")),
            }
        }
        if !recognised { criteria.time = true; }
        let conflict_policy = match body.get("conflict").and_then(Value::as_str).unwrap_or("skip") {
            "skip" => SyncConflictPolicy::Skip,
            "local" => SyncConflictPolicy::Local,
            "remote" => SyncConflictPolicy::Remote,
            "newer" => SyncConflictPolicy::Newer,
            other => return Err(format!("Unknown conflict policy '{other}'.")),
        };
        // An empty mask is the dialogue's "every file", the same default the
        // engine carries; only a mask the user typed is parsed.
        let mask_text = body.get("filemask").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let file_mask = if mask_text.is_empty() {
            sshboss_engine::filemask::FileMask::default()
        } else {
            sshboss_engine::filemask::FileMask::parse(&mask_text).map_err(|error| error.to_string())?
        };
        // The dialogue offers a mirror of the source tree, which is a one-way
        // copy that deletes what the source no longer has.
        let mirror = body.get("mirror").and_then(Value::as_bool).unwrap_or(false);
        let delete_obsolete = body.get("delete").and_then(Value::as_bool).unwrap_or(false) || mirror;
        let local_root = check_sync_local_dir(body.get("local_dir").and_then(Value::as_str).unwrap_or(""))?;
        let remote_root = if is_local_tab {
            let right_root = check_sync_local_dir(
                body.get("remote_dir").and_then(Value::as_str).unwrap_or(""),
            )?;
            if local_root == right_root {
                return Err(
                    "Source and destination directories must not be the same.".to_string()
                );
            }
            if !is_saf_path(&local_root) && !is_saf_path(&right_root) {
                if let (Ok(cl), Ok(cr)) = (
                    std::fs::canonicalize(&local_root),
                    std::fs::canonicalize(&right_root),
                ) {
                    if cl == cr || cl.starts_with(&cr) || cr.starts_with(&cl) {
                        return Err(
                            "Source and destination directories must not be identical or nested inside one another."
                                .to_string(),
                        );
                    }
                }
            }
            right_root
        } else {
            validate_remote_absolute_path(body.get("remote_dir").and_then(Value::as_str).unwrap_or(""))?
        };
        let recursive = body.get("recursive").and_then(Value::as_bool).unwrap_or(true);
        let (transfer_mode, preserve_time, speed_kbytes_per_sec) =
            Self::parse_sync_transfer_options(body)?;
        let permissions = Self::parse_sync_permissions(body)?;
        let opts = SyncOptions {
            mode,
            criteria,
            conflict_policy,
            delete_obsolete,
            mirror,
            recursive,
            transfer_mode,
            preserve_time,
            permissions,
            speed_kbytes_per_sec,
            file_mask,
            // The planner never writes: a preview stops before applying, and
            // a queued run applies through `apply_sync_plan`, which is the
            // only path that decides to stop.
            preview_only: true,
            ..SyncOptions::default()
        };
        Ok((std::path::PathBuf::from(local_root), remote_root, opts))
    }

    /// The acknowledgements a synchronize run carries for a session of
    /// `scheme`: none where the upload guard does not apply; for SFTP, SCP,
    /// SSH and FTP(S), the one the request accepted - or a 409 that names the
    /// risk and sets `staged_publish_risk`, so the page can ask and post
    /// again. The scheme list is the guard's own (`staged_publish_for`).
    fn staged_publish_acknowledgement(body: &Value, scheme: sshboss_types::ProtocolScheme) -> Result<(bool, bool), ApiReply> {
        let Some(publish) = sshboss_engine::transfer::staged_publish_for(scheme) else {
            return Ok((false, false));
        };
        if !body.get("accept_staged_publish_risk").and_then(Value::as_bool).unwrap_or(false) {
            let protocol = match publish {
                sshboss_engine::transfer::StagedPublish::Sftp => "SFTP",
                sshboss_engine::transfer::StagedPublish::Ftp => "FTP",
            };
            return Err(ApiReply {
                status: 409,
                payload: json!({
                    "success": false,
                    "error": format!("Publishing over {protocol} replaces existing files through the server's staged mode; confirm the acknowledgement to synchronize."),
                    "staged_publish_risk": true,
                }),
            });
        }
        Ok((
            publish == sshboss_engine::transfer::StagedPublish::Sftp,
            publish == sshboss_engine::transfer::StagedPublish::Ftp,
        ))
    }

    fn parse_sync_permissions(
        body: &Value,
    ) -> Result<sshboss_engine::presets::PresetPermissions, String> {
        let Some(val) = body.get("permissions") else {
            return Ok(sshboss_engine::presets::PresetPermissions::Off);
        };
        let raw = match val {
            Value::Null => return Ok(sshboss_engine::presets::PresetPermissions::Off),
            Value::Bool(false) => return Ok(sshboss_engine::presets::PresetPermissions::Off),
            Value::Bool(true) => return Ok(sshboss_engine::presets::PresetPermissions::FromFile),
            Value::String(s) => s.trim(),
            _ => return Err("Invalid synchronization permissions setting.".to_string()),
        };
        match raw.to_ascii_lowercase().as_str() {
            "" | "off" | "none" => Ok(sshboss_engine::presets::PresetPermissions::Off),
            "fromfile" | "keep" | "source" => Ok(sshboss_engine::presets::PresetPermissions::FromFile),
            _ => {
                let digits = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")).unwrap_or(raw);
                if digits.is_empty()
                    || digits.len() > 4
                    || !digits.chars().all(|c| ('0'..='7').contains(&c))
                {
                    return Err(
                        "Invalid synchronization permissions (expected off, fromfile, or octal mode such as 0644)."
                            .to_string(),
                    );
                }
                let mode = u32::from_str_radix(digits, 8)
                    .map_err(|_| "Invalid octal permissions mode.".to_string())?;
                if mode > 0o7777 {
                    return Err("Octal permissions mode must be between 0000 and 7777.".to_string());
                }
                Ok(sshboss_engine::presets::PresetPermissions::Mode(mode))
            }
        }
    }

    fn parse_sync_transfer_options(
        body: &Value,
    ) -> Result<(sshboss_types::TransferMode, bool, Option<u64>), String> {
        let transfer_raw = body
            .get("transfer")
            .or_else(|| body.get("transfer_mode"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let transfer_mode = match transfer_raw.to_ascii_lowercase().as_str() {
            "" | "binary" => sshboss_types::TransferMode::Binary,
            "ascii" => sshboss_types::TransferMode::Ascii,
            "automatic" | "auto" => sshboss_types::TransferMode::Automatic,
            _ => {
                return Err(
                    UNSUPPORTED_TRANSFER_MODE
                        .to_string(),
                );
            }
        };
        let preserve_time = match body.get("preserve_time") {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "" | "1" | "true" | "on" | "all" => true,
                "0" | "false" | "off" => false,
                _ => return Err("Invalid preserve_time setting.".to_string()),
            },
            _ => return Err("Invalid preserve_time setting.".to_string()),
        };
        let speed_kbytes_per_sec = match body.get("speed") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => match n.as_u64() {
                Some(0) => None,
                Some(v) if v <= 100_000_000 => Some(v),
                _ => {
                    return Err(
                        "Speed limit must be an integer between 0 and 100000000 KiB/s.".to_string(),
                    );
                }
            },
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() || t == "0" {
                    None
                } else {
                    let v: u64 = t.parse().map_err(|_| {
                        "Speed limit must be an integer between 0 and 100000000 KiB/s.".to_string()
                    })?;
                    if v > 100_000_000 {
                        return Err(
                            "Speed limit must be an integer between 0 and 100000000 KiB/s."
                                .to_string(),
                        );
                    }
                    Some(v)
                }
            }
            _ => {
                return Err(
                    "Speed limit must be an integer between 0 and 100000000 KiB/s.".to_string(),
                );
            }
        };
        Ok((transfer_mode, preserve_time, speed_kbytes_per_sec))
    }

    /// The session and the state key a synchronization of this tab uses.
    fn sync_target(
        &self,
        body: &Value,
    ) -> Result<(Arc<dyn sshboss_proto::RemoteSession>, u64, String, String, String, bool), ApiReply> {
        let id = match tabs::parse_tab_id_value(body.get("tab")) {
            Some(id) => id,
            None => return Err(api_error(400, "No active tab")),
        };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab,
            _ => return Err(api_error(400, "Not connected")),
        };
        if tab.is_local {
            let right_raw = body
                .get("remote_dir")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&tab.other_local_dir);
            let right_checked = match check_sync_local_dir(right_raw) {
                Ok(dir) => dir,
                Err(err) => return Err(api_error(400, err)),
            };
            let session: Arc<dyn sshboss_proto::RemoteSession> = Arc::new(
                sshboss_engine::sync_planner::LocalSyncSession::new(
                    right_checked.clone(),
                    Arc::clone(&self.local_fs),
                ),
            );
            let host_key = json!(["sync-v2", "local", &right_checked]).to_string();
            let legacy_host_key = format!("local:{right_checked}");
            return Ok((session, id, host_key, legacy_host_key, right_checked, true));
        }
        let session = match tab.remote {
            Some(session) => session,
            None => return Err(api_error(400, "Not connected")),
        };
        // The previous record is kept per endpoint and directory pair, so a
        // second run with the same tab finds the first run's state.
        let host_key = tab
            .spec
            .as_ref()
            .map(|spec| {
                json!([
                    "sync-v2",
                    spec.session.protocol.as_str(),
                    spec.session.username,
                    spec.session.host,
                    spec.session.port
                ])
                .to_string()
            })
            .unwrap_or_else(|| format!("tab:{id}"));
        let legacy_host_key = tab
            .spec
            .as_ref()
            .map(|spec| format!("{}:{}", spec.session.host, spec.session.port))
            .unwrap_or_else(|| format!("tab:{id}"));
        Ok((session, id, host_key, legacy_host_key, tab.remote_dir.clone(), false))
    }

    fn sync_state_path(config_root: &Path, host_key: &str, legacy_host: &str, local: &Path, remote: &str) -> Result<PathBuf, String> {
        use sshboss_engine::sync_planner::SyncState;
        let local = local.to_string_lossy();
        let path = SyncState::state_path(config_root, &SyncState::make_key(host_key, &local, remote));
        let legacy = SyncState::state_path(config_root, &SyncState::make_key(legacy_host, &local, remote));
        if !path.try_exists().map_err(|e| format!("Cannot inspect synchronization state: {e}"))?
            && legacy.try_exists().map_err(|e| format!("Cannot inspect synchronization state: {e}"))? {
            return Err(format!("An older synchronization baseline at '{}' does not identify the remote account. Back it up and remove it only after reviewing the previous history; then preview synchronization again.", legacy.display()));
        }
        Ok(path)
    }

    async fn sync_preview_async(&self, body: Value) -> ApiReply {
        use sshboss_engine::sync_planner::{plan_synchronization, SyncState};
        let (session, _id, host_key, legacy_host, _dir, is_local_tab) = match self.sync_target(&body) { Ok(t) => t, Err(reply) => return reply };
        let (local_root, remote_root_raw, opts) = match Self::sync_options_for_tab(&body, is_local_tab) { Ok(t) => t, Err(error) => return api_error(400, error) };
        let planner_remote_root = if is_local_tab { "/".to_string() } else { remote_root_raw };
        let config_root = self.state.lock().expect("state mutex").config_root.clone();
        let state_file = match Self::sync_state_path(&config_root, &host_key, &legacy_host, &local_root, &planner_remote_root) { Ok(path) => path, Err(error) => return api_error(409, error) };
        let state = match SyncState::load_with_vault(&state_file, self.secret_vault.as_ref()) { Ok(state) => state, Err(error) => return api_error(500, error) };
        let saf_fs = if is_saf_path(&local_root.to_string_lossy()) { Some(self.local_fs.as_ref()) } else { None };
        match plan_synchronization(session.as_ref(), &local_root, &planner_remote_root, &opts, &state, saf_fs).await {
            Ok(items) => ApiReply { status: 200, payload: json!({"success": true, "plan": sync_plan_json(&items)}) },
            Err(error) => api_error(400, error),
        }
    }

    /// Queues a synchronization as one task, so the queue's pause, cancel and
    /// progress apply to it exactly as they do to a transfer.
    async fn sync_run_async(&self, body: Value) -> ApiReply {
        let (session, id, host_key, legacy_host, _dir, is_local_tab) = match self.sync_target(&body) { Ok(t) => t, Err(reply) => return reply };
        let (local_root, remote_root_raw, mut opts) = match Self::sync_options_for_tab(&body, is_local_tab) { Ok(t) => t, Err(error) => return api_error(400, error) };
        let planner_remote_root = if is_local_tab { "/".to_string() } else { remote_root_raw.clone() };
        // The shared reader above defaults to preview-only so a preview can
        // never write; a run applies the plan, so it opts back out. Without
        // this the queued run plans, applies nothing, and reports success.
        opts.preview_only = false;
        // The same options a preview used, so what the user saw is what runs.
        let config_root = self.state.lock().expect("state mutex").config_root.clone();
        if let Err(error) = Self::sync_state_path(&config_root, &host_key, &legacy_host, &local_root, &planner_remote_root) { return api_error(409, error); }
        let local_is_dir = if is_saf_path(&local_root.to_string_lossy()) {
            self.local_fs.stat(&local_root.to_string_lossy()).is_ok_and(|info| info.is_dir && !info.is_symlink)
        } else {
            local_root.is_dir()
        };
        if !local_is_dir { return api_error(400, "The local directory does not exist.") }
        if is_local_tab {
            let right_is_dir = if is_saf_path(&remote_root_raw) {
                self.local_fs.stat(&remote_root_raw).is_ok_and(|info| info.is_dir && !info.is_symlink)
            } else {
                Path::new(&remote_root_raw).is_dir()
            };
            if !right_is_dir {
                return api_error(400, "The destination local directory does not exist.");
            }
        }
        let saf_local_target = is_saf_path(&local_root.to_string_lossy()) && opts.mode != sshboss_engine::sync_planner::SyncMode::Remote;
        let saf_other_target = is_local_tab && is_saf_path(&remote_root_raw) && opts.mode != sshboss_engine::sync_planner::SyncMode::Local;
        if (saf_local_target || saf_other_target) && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false) {
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
        }
        // An upload through the guard needs the acknowledgement a put needs
        // (audit 376d5f5, O14). The queue's plain upload asks per file; a
        // synchronize asks once per run, as the console's option does, and
        // the page posts again with the acceptance - the granted-folder
        // risk's shape. Before this the run carried neither acknowledgement,
        // so every upload over SFTP or FTP was refused by the guard.
        // A download (`local`) never uploads, so it is not asked.
        if opts.mode != sshboss_engine::sync_planner::SyncMode::Local {
            match Self::staged_publish_acknowledgement(&body, session.scheme()) {
                Ok((sftp, ftp)) => {
                    opts.sftp_risky_publish = sftp;
                    opts.ftp_risky_publish = ftp;
                }
                Err(reply) => return reply,
            }
        }
        let mut excluded_paths = std::collections::BTreeSet::new();
        if let Some(raw_ex) = body.get("excluded_paths") {
            let Some(arr) = raw_ex.as_array() else {
                return api_error(400, "excluded_paths must be an array of relative paths.");
            };
            if arr.len() > 10_000 {
                return api_error(400, "Too many excluded synchronization items.");
            }
            for item in arr {
                let Some(rel) = item.as_str() else {
                    return api_error(400, "excluded_paths entries must be strings.");
                };
                let trimmed = rel.trim().trim_matches('/');
                if trimmed.is_empty()
                    || trimmed.chars().any(char::is_control)
                    || trimmed.contains('\\')
                    || trimmed.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    return api_error(400, "Invalid relative path in excluded_paths.");
                }
                excluded_paths.insert(trimmed.to_string());
            }
        }
        let _guard = self.session_key_lock.lock().expect("session key lock");
        if self.secret_vault.supports_session_material_transactions() {
            if let Err(error) = sshboss_engine::sync_planner::SyncState::load_with_vault(&Self::sync_state_path(&config_root, &host_key, &legacy_host, &local_root, &planner_remote_root).expect("checked state path"), self.secret_vault.as_ref()) {
                return api_error(500, error);
            }
        }
        let job = crate::queue::QueueJob::SyncRun {
            session,
            vault: self.secret_vault.clone(),
            config_dir: config_root,
            host_key,
            local_root: local_root.clone(),
            remote_root: planner_remote_root,
            opts,
            excluded_paths,
        };
        let task_id = self.queue.enqueue(Some(id), "sync", format!("Synchronize {remote_root_raw}"),
            local_root.to_string_lossy().into_owned(), remote_root_raw, 0,
            body.get("priority").and_then(Value::as_bool).unwrap_or(false), job);
        ApiReply { status: 200, payload: json!({"success": true, "task_id": task_id}) }
    }


    async fn queue_transfer_async(&self, body: Value, upload: bool, move_item: bool) -> ApiReply {
        let id = match tabs::parse_tab_id_value(body.get("tab")) { Some(id) => id, None => return api_error(400, "No active tab") };
        let tab = match self.state.lock().expect("state mutex").tabs.get(&id).cloned() {
            Some(tab) if tab.connected => tab, _ => return api_error(400, "Not connected"),
        };
        let names = match body.get("names").and_then(Value::as_array) {
            Some(names) if !names.is_empty() && names.len() <= 1000 => names,
            _ => return api_error(400, "Select at least one file"),
        };
        let requested_preset_raw = body.get("preset").and_then(Value::as_str).unwrap_or("").trim();
        let presets_disabled = requested_preset_raw.eq_ignore_ascii_case("off") || requested_preset_raw.eq_ignore_ascii_case("none");
        // A damaged preset store can contain safety-critical filters or transfer
        // modes. Never silently substitute defaults. An explicit per-request
        // opt-out does not depend on the stored settings.
        let preset_store = if presets_disabled {
            sshboss_engine::presets::TransferPresetStore::default()
        } else {
            match sshboss_engine::presets::TransferPresetStore::load_with_vault(&self.config_root(), self.secret_vault.as_ref()) {
                Ok(store) => store,
                Err(error) => return api_error(500, format!("Cannot load transfer presets: {error}")),
            }
        };
        let local_dir = match body.get("local_dir").and_then(Value::as_str) {
            Some(path) => match check_local_pane_directory(path, "local_dir") { Ok(path) => path, Err(error) => return api_error(400, error) },
            None => return api_error(400, "Missing local directory"),
        };
        let other_dir = body.get("remote_dir").and_then(Value::as_str).unwrap_or("");
        if other_dir.is_empty() || other_dir.chars().any(char::is_control) { return api_error(400, "Missing remote directory"); }
        let session = tab.remote.clone();
        if !tab.is_local && session.is_none() { return api_error(400, "Not connected"); }
        let overwrite = body.get("overwrite").and_then(Value::as_str).unwrap_or("ask");
        if overwrite != "ask" && overwrite != "overwrite" { return api_error(400, "Unsupported overwrite policy"); }
        if overwrite == "overwrite" {
            // A direct overwrite retry supersedes a retained decision for the
            // same tab, direction and names; otherwise the pending operation
            // would linger and offer a decision for work already queued. The
            // superseded operation's staged copies are released like any other
            // abandoned decision.
            let mut wanted: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
            wanted.sort_unstable();
            let direction = if upload { "upload" } else { "download" };
            let stale: Vec<String> = match self.pending_conflicts.lock() {
                Ok(map) => map.iter().filter(|(_, op)| {
                    if op.tab_id != id || op.direction != direction { return false; }
                    let mut have: Vec<&str> = op.jobs.iter().map(|job| job.name.as_str()).collect();
                    have.sort_unstable();
                    have == wanted
                }).map(|(key, _)| key.clone()).collect(),
                Err(_) => Vec::new(),
            };
            for key in stale {
                let superseded = self.pending_conflicts.lock().ok().and_then(|mut map| map.remove(&key));
                if let Some(op) = superseded {
                    for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
                }
            }
        }
        let mut jobs = Vec::new();
        let mut conflicts = Vec::new();
        let mut directory_conflicts = Vec::new();
        let merge_names: std::collections::HashSet<&str> = match body.get("merge_directories") {
            None => std::collections::HashSet::new(),
            Some(Value::Array(items)) if items.iter().all(|item| item.is_string()) => items.iter().filter_map(Value::as_str).collect(),
            _ => return api_error(400, "Invalid directory merge approval"),
        };
        let mut conflict_versions = serde_json::Map::new();
        let mut seen = std::collections::HashSet::new();
        for value in names {
            let name = match value.as_str() { Some(name) => name, None => return api_error(400, "Invalid file name") };
            if !seen.insert(name) { return api_error(400, "Duplicate file name") };
            let matched_preset: Option<sshboss_engine::presets::TransferPreset> = if presets_disabled {
                None
            } else if !requested_preset_raw.is_empty() && !requested_preset_raw.eq_ignore_ascii_case("auto") {
                match preset_store.find(requested_preset_raw).cloned() {
                    Some(p) => Some(p),
                    None => return api_error(400, format!("There is no transfer preset named '{requested_preset_raw}'.")),
                }
            } else {
                let site_preset_name = tab.spec.as_ref().map(|s| s.preset_name.trim()).unwrap_or("");
                if site_preset_name.eq_ignore_ascii_case("off") || site_preset_name.eq_ignore_ascii_case("none") {
                    None
                } else if !site_preset_name.is_empty() {
                    match preset_store.find(site_preset_name).cloned() {
                        Some(preset) => Some(preset),
                        None => return api_error(400, format!("The site's transfer preset '{site_preset_name}' does not exist; choose a preset or explicitly disable presets.")),
                    }
                } else {
                    let host = tab.spec.as_ref().map(|s| s.session.host.as_str()).unwrap_or("");
                    let user = tab.spec.as_ref().map(|s| s.session.username.as_str()).unwrap_or("");
                    let rdir = body.get("remote_dir").and_then(Value::as_str).unwrap_or(&tab.remote_dir);
                    let ldir = body.get("local_dir").and_then(Value::as_str).unwrap_or(&tab.local_dir);
                    preset_store.match_transfer(host, user, rdir, ldir, name).cloned()
                }
            };
            let append = body.get("append").and_then(Value::as_bool).unwrap_or(false);
            let newer_only = body
                .get("newer_only")
                .and_then(Value::as_bool)
                .or_else(|| {
                    if move_item {
                        None
                    } else {
                        matched_preset.as_ref().and_then(|p| p.newer_only)
                    }
                })
                .unwrap_or(false);
            let no_permissions = body.get("no_permissions").and_then(Value::as_bool).unwrap_or(false);
            let has_explicit_no_permissions = body.get("no_permissions").is_some();
            let explicit_permissions = match body
                .get("permissions")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => None,
                Some(raw) => {
                    let mut tmp = sshboss_engine::presets::TransferPreset::default();
                    if let Err(error) = tmp.parse_setting("permissions", raw) {
                        return api_error(400, error);
                    }
                    tmp.permissions
                }
            };
            let speed_kb = match body.get("speed") {
                None => matched_preset.as_ref().and_then(|p| p.speed_kbytes_per_sec).unwrap_or(0u64),
                Some(v) => match v.as_u64() {
                    Some(n) if n <= 100_000_000 => n,
                    _ => return api_error(400, "Speed limit must be an integer between 0 and 100000000 KiB/s."),
                },
            };
            let transfer_raw = body.get("transfer").and_then(Value::as_str).unwrap_or("").trim();
            let transfer_mode = match transfer_raw.to_ascii_lowercase().as_str() {
                "" => matched_preset.as_ref().and_then(|p| p.transfer_mode).unwrap_or(sshboss_types::TransferMode::Binary),
                "binary" => sshboss_types::TransferMode::Binary,
                "ascii" => sshboss_types::TransferMode::Ascii,
                "automatic" | "auto" => sshboss_types::TransferMode::Automatic,
                _ => return api_error(400, UNSUPPORTED_TRANSFER_MODE),
            };
            let mask_raw = body.get("filemask").and_then(Value::as_str).unwrap_or("").trim();
            if !mask_raw.is_empty() && move_item {
                return api_error(400, FILE_MASKS_UNSUPPORTED_FOR_MOVES);
            }
            let parsed_mask = if mask_raw.is_empty() {
                if !move_item {
                    match matched_preset.as_ref().filter(|p| !p.mask.is_empty()) {
                        Some(preset) => match sshboss_engine::filemask::FileMask::parse(&preset.mask) {
                            Ok(mask) => mask,
                            Err(error) => return api_error(400, format!("Invalid transfer preset mask: {error}")),
                        },
                        None => sshboss_engine::filemask::FileMask::default(),
                    }
                } else {
                    sshboss_engine::filemask::FileMask::default()
                }
            } else {
                match sshboss_engine::filemask::FileMask::parse(mask_raw) {
                    Ok(mask) => mask,
                    Err(error) => return api_error(400, error),
                }
            };
            let resume_support_raw = body.get("resumesupport").and_then(Value::as_str).unwrap_or("").trim();
            let (parsed_resume_support, explicit_resume_support) = match resume_support_raw.to_ascii_lowercase().as_str() {
                "" => match matched_preset.as_ref().and_then(|p| p.resume_support) {
                    Some(rs) => (rs, false),
                    None => (sshboss_engine::presets::ResumeSupportMode::On, false),
                },
                "on" => (sshboss_engine::presets::ResumeSupportMode::On, true),
                "off" => (sshboss_engine::presets::ResumeSupportMode::Off, true),
                "default" => (sshboss_engine::presets::ResumeSupportMode::Smart(100 * 1024), true),
                other => match other.parse::<u64>() {
                    Ok(kb) => (sshboss_engine::presets::ResumeSupportMode::Smart(kb.saturating_mul(1024)), true),
                    Err(_) => return api_error(400, "Invalid resumesupport value (expected on, off, default, or size in KiB)."),
                },
            };
            if move_item && (append || newer_only) {
                return api_error(400, "Moves cannot be combined with append or newer-only filtering.");
            }
            if !tab.is_local {
                let scheme = session.as_ref().unwrap().scheme();
                if matches!(scheme, sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)
                    && explicit_resume_support
                    && !matches!(parsed_resume_support, sshboss_engine::presets::ResumeSupportMode::Off)
                {
                    return api_error(400, "The SCP protocol cannot resume transfers.");
                }
            }
            let is_ftp_upload = upload && !tab.is_local && session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes));
            let ftp_risk_accepted = body.get("accept_ftp_rename_risk").and_then(Value::as_bool).unwrap_or(false);
            if is_ftp_upload && !append && !ftp_risk_accepted {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "FTP upload requires confirmation of rename risks", "ftp_rename_risk": true}) };
            }
            let resume = body.get("resume").and_then(Value::as_bool).unwrap_or(false);
            if resume && append {
                return api_error(400, "Cannot combine resume and append.");
            }
            if resume && transfer_mode != sshboss_types::TransferMode::Binary {
                return api_error(400, "Verified resume requires binary transfer mode.");
            }
            if resume && matches!(parsed_resume_support, sshboss_engine::presets::ResumeSupportMode::Off) && explicit_resume_support {
                return api_error(400, "Cannot request resume when resume support is disabled.");
            }
            if append {
                if tab.is_local {
                    return api_error(400, "Append is supported only on remote transfers.");
                }
                if upload && !session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes)) {
                    return api_error(400, "Upload append is supported only for SFTP and FTP/FTPS sessions.");
                }
            }
            if resume && upload && !tab.is_local {
                return api_error(400, GUI_UPLOAD_RESUME_UNSUPPORTED);
            }
            if resume && (upload || tab.is_local || session.as_ref().is_none_or(|s| !matches!(s.scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs | sshboss_types::ProtocolScheme::S3 | sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes))) {
                return api_error(400, "Verified resume is supported only for SFTP, FTP/FTPS, WebDAV, and S3 file downloads and remote-to-local moves.");
            }
            let best_effort_resume = body.get("accept_best_effort_resume_risk").and_then(Value::as_bool).unwrap_or(false);
            if resume && !upload && !tab.is_local && session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Ftp | sshboss_types::ProtocolScheme::Ftps | sshboss_types::ProtocolScheme::Ftpes)) && !best_effort_resume {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "FTP/SFTP resume requires confirmation of source-change risk", "best_effort_resume_risk": true}) };
            }
            let local = match resolve_contained(&local_dir, name) { Ok(path) => PathBuf::from(path), Err(error) => return api_error(400, error) };
            // Publication-risk consent is not source-version/delete authority.
            // Refuse before any provider publication or remote source lookup.
            if move_item && !tab.is_local && is_saf_path(&local.to_string_lossy()) {
                return api_error(400, if upload { GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED }
                    else { GRANTED_FOLDER_MOVE_UNSUPPORTED });
            }

            if !upload && !tab.is_local && is_saf_path(&local.to_string_lossy()) && !resume
                && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false)
            {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
            }
            let other = if tab.is_local {
                let directory = match check_local_pane_directory(other_dir, "other_local_dir") { Ok(path) => path, Err(error) => return api_error(400, error) };
                match resolve_contained(&directory, name) { Ok(path) => path, Err(error) => return api_error(400, error) }
            } else {
                format!("{}/{}", other_dir.trim_end_matches('/'), name)
            };
            let (source, destination) = if upload { (local.to_string_lossy().into_owned(), other.clone()) } else { (other.clone(), local.to_string_lossy().into_owned()) };
            if tab.is_local && source == destination { return api_error(400, "Source and destination are the same file"); }
            if tab.is_local && move_item && (is_saf_path(&source) || is_saf_path(&destination)) {
                return api_error(400, GRANTED_FOLDER_MOVE_UNSUPPORTED);
            }

            if tab.is_local && is_saf_path(&destination) && !body.get("accept_saf_publication_risk").and_then(Value::as_bool).unwrap_or(false) {
                return ApiReply { status: 409, payload: json!({"success": false, "error": "Granted-folder publication requires confirmation of overwrite and partial-file risks", "saf_publication_risk": true}) };
            }
            let size;
            let exists;
            let is_dir;
            let src_mtime: i64;
            let mut remote_entry_opt: Option<sshboss_types::FileEntry> = None;
            if tab.is_local {
                let (src_is_dir, src_len, mtime_val) = if is_saf_path(&source) || is_saf_path(&destination) {
                    let info = match self.local_fs.stat(&source) {
                        Ok(info) if !info.is_symlink => info,
                        Ok(_) => return api_error(400, "Only regular files and directories are supported"),
                        Err(error) => return api_error(400, error.to_string()),
                    };
                    (info.is_dir, if info.is_dir { 0 } else { info.size }, info.mtime)
                } else {
                    let meta = match std::fs::symlink_metadata(&source) { Ok(meta) if (meta.is_file() || meta.is_dir()) && !meta.file_type().is_symlink() => meta, Ok(_) => return api_error(400, "Only regular files and directories are supported"), Err(error) => return api_error(400, error.to_string()) };
                    let mt = gui_os::stat_extended(Path::new(&source)).map(|s| s.mtime_secs).unwrap_or(0);
                    (meta.is_dir(), if meta.is_dir() { 0 } else { meta.len() }, mt)
                };
                if src_is_dir {
                    let canon_src = std::fs::canonicalize(&source).unwrap_or_else(|_| PathBuf::from(&source));
                    let canon_dst = std::fs::canonicalize(&destination).unwrap_or_else(|_| PathBuf::from(&destination));
                    if canon_dst.starts_with(&canon_src) {
                        return api_error(400, "Cannot copy or move a directory into itself.");
                    }
                }
                is_dir = src_is_dir;
                size = src_len;
                src_mtime = mtime_val;
                exists = if is_saf_path(&destination) { self.local_fs.stat(&destination).is_ok() } else { std::fs::symlink_metadata(&destination).is_ok() };
            } else if upload {
                let local_str = local.to_string_lossy();
                let (src_is_dir, src_len, mtime_val) = if is_saf_path(&local_str) {
                    let info = match self.local_fs.stat(&local_str) {
                        Ok(info) if !info.is_symlink => info,
                        Ok(_) => return api_error(400, "Only regular files and directories can be transferred"),
                        Err(error) => return api_error(400, error.to_string()),
                    };
                    (info.is_dir, if info.is_dir { 0 } else { info.size }, info.mtime)
                } else {
                    let meta = match std::fs::symlink_metadata(&local) { Ok(meta) if (meta.is_file() || meta.is_dir()) && !meta.file_type().is_symlink() => meta, Ok(_) => return api_error(400, "Only regular files and directories can be transferred"), Err(error) => return api_error(400, error.to_string()) };
                    let mt = gui_os::stat_extended(&local).map(|s| s.mtime_secs).unwrap_or(0);
                    (meta.is_dir(), if meta.is_dir() { 0 } else { meta.len() }, mt)
                };
                is_dir = src_is_dir;
                size = src_len;
                src_mtime = mtime_val;
                exists = match session.as_ref().unwrap().stat(&other).await {
                    Ok(Some(entry)) if entry.is_symlink || entry.is_dir != is_dir => return api_error(400, "Destination type conflicts with source or is a symlink"),
                    Ok(entry) => entry.is_some(), Err(error) => return api_error(400, error.to_string()),
                };
            } else {
                let entry = match session.as_ref().unwrap().stat(&other).await { Ok(Some(entry)) if !entry.is_symlink => entry, Ok(_) => return api_error(400, "Only existing files and directories can be transferred"), Err(error) => return api_error(400, error.to_string()) };
                is_dir = entry.is_dir;
                size = if is_dir { 0 } else { entry.size };
                src_mtime = entry.mtime;
                remote_entry_opt = Some(entry);
                exists = if is_saf_path(&local.to_string_lossy()) { self.local_fs.stat(&local.to_string_lossy()).is_ok() } else { std::fs::symlink_metadata(&local).is_ok() };
            }
            if !parsed_mask.is_empty() && !parsed_mask.accepts(name, is_dir, size, src_mtime.max(0) as u64, name) {
                continue;
            }
            if (resume || append) && is_dir { return api_error(400, RESUME_OR_APPEND_FILES_ONLY); }
            if resume && is_saf_path(&local.to_string_lossy()) { return api_error(400, VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS); }
            if append && !upload && is_saf_path(&local.to_string_lossy()) && !self.local_fs.supports_saf_append() {
                return api_error(400, GRANTED_FOLDER_APPEND_UNSUPPORTED);
            }
            if move_item && !tab.is_local && is_dir { return api_error(400, "Remote directory moves are not supported."); }
            if is_dir && !move_item {
                let scheme = session.as_ref().map(|s| s.scheme());
                let dav = matches!(scheme, Some(sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs));
                if !tab.is_local && dav && !body.get("accept_directory_copy_risk").and_then(Value::as_bool).unwrap_or(false) {
                    return ApiReply { status: 409, payload: json!({"success": false, "error": "WebDAV directory copy requires confirmation", "directory_copy_risk": true}) };
                }
                if exists && !merge_names.contains(name) { directory_conflicts.push(name.to_string()); }
            }
            if move_item && exists {
                return api_error(409, "Moves require a new destination; overwriting is not supported.");
            }
            if !upload || tab.is_local {
                let conflict = if is_saf_path(&destination) {
                    self.local_fs.stat(&destination).is_ok_and(|info| info.is_symlink || (is_dir && !info.is_dir) || (!is_dir && info.is_dir))
                } else {
                    let target = Path::new(&destination);
                    std::fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_symlink() || (is_dir && !m.is_dir()) || (!is_dir && !m.is_file()))
                };
                if conflict { return api_error(400, "Destination type conflicts with source or is a symlink"); }
            }
            if !is_dir && (is_saf_path(&source) || is_saf_path(&destination)) && size > sshboss_platform::MAX_SAF_DOCUMENT_BYTES {
                return api_error(400, sshboss_platform::saf_document_too_large(name, size));
            }
            if append && !upload && !is_dir && is_saf_path(&destination) {
                if let Ok(existing_dest) = self.local_fs.stat(&destination) {
                    if !existing_dest.is_dir {
                        let combined = existing_dest.size.saturating_add(size);
                        if combined > sshboss_platform::MAX_SAF_DOCUMENT_BYTES {
                            let label = sshboss_platform::saf_display_name(&existing_dest.name, &destination);
                            return api_error(400, sshboss_platform::saf_document_too_large(&label, combined));
                        }
                    }
                }
            }
            let is_dav_upload = !tab.is_local && upload && matches!(session.as_ref().unwrap().scheme(), sshboss_types::ProtocolScheme::Dav | sshboss_types::ProtocolScheme::Davs | sshboss_types::ProtocolScheme::Webdav | sshboss_types::ProtocolScheme::Webdavs);
            let is_s3_upload = !tab.is_local && upload && session.as_ref().unwrap().scheme() == sshboss_types::ProtocolScheme::S3;
            let mut conflict_identity: Option<String> = None;
            if exists && !is_dir && !append && overwrite == "ask" {
                conflicts.push(name.to_string());
                // Record which destination the user is about to be asked
                // about. The decision revalidates this identity, and the
                // worker revalidates it again at execution time.
                conflict_identity = if tab.is_local || !upload {
                    self.local_destination_identity(&destination)
                } else {
                    match session.as_ref().unwrap().stat(&other).await {
                        Ok(Some(entry)) => Some(queue::destination_identity(entry.size, entry.mtime, entry.is_dir)),
                        _ => None,
                    }
                };
                let tag = if is_dav_upload {
                    match session.as_ref().unwrap().dav_get_etag(&other).await {
                        Ok((tag, false)) => tag,
                        Ok(_) => None,
                        Err(error) => return api_error(400, error.to_string()),
                    }
                } else if is_s3_upload {
                    match session.as_ref().unwrap().s3_get_etag(&other).await {
                        Ok(tag) => tag,
                        Err(error) => return api_error(400, error.to_string()),
                    }
                } else { None };
                if let Some(tag) = tag.filter(|tag| tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control)) {
                    conflict_versions.insert(name.to_string(), json!(tag));
                }
            }
            // Approval applies only to destinations actually present at enqueue.
            // A different item appearing later must not inherit that approval.
            let allow_overwrite = overwrite == "overwrite" && exists && !is_dir && !append;
            if resume && allow_overwrite { return api_error(400, "Verified resume requires a new local destination."); }
            let mut flags = sshboss_engine::transfer::TransferFlags::default();
            flags.resume = resume;
            flags.allow_best_effort_resume = best_effort_resume;
            flags.append = append;
            flags.newer_only = newer_only;
            flags.transfer_mode = transfer_mode;
            flags.file_mask = parsed_mask.clone();
            flags.speed_kbytes_per_sec = if speed_kb == 0 { None } else { Some(speed_kb) };
            flags.permissions = if let Some(perms) = explicit_permissions {
                perms
            } else if no_permissions {
                sshboss_engine::presets::PresetPermissions::Off
            } else if let Some(preset_perms) = matched_preset.as_ref().and_then(|p| p.permissions) {
                if has_explicit_no_permissions
                    && matches!(preset_perms, sshboss_engine::presets::PresetPermissions::Off)
                {
                    sshboss_engine::presets::PresetPermissions::FromFile
                } else {
                    preset_perms
                }
            } else {
                sshboss_engine::presets::PresetPermissions::FromFile
            };
            flags.eol_override = matched_preset.as_ref().and_then(|p| p.eol);
            flags.ftp_risky_publish = is_ftp_upload && !append && ftp_risk_accepted;
            flags.merge_directories = is_dir && exists && merge_names.contains(name);
            let is_scp_sess = session.as_ref().is_some_and(|s| matches!(s.scheme(), sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh));
            flags.resume_support = if is_scp_sess && !explicit_resume_support {
                sshboss_engine::presets::ResumeSupportMode::Off
            } else {
                parsed_resume_support
            };
            flags.explicit_resume_support = explicit_resume_support;
            flags.preserve_time = body
                .get("preserve_time")
                .and_then(Value::as_bool)
                .or_else(|| matched_preset.as_ref().and_then(|p| p.preserve_time))
                .unwrap_or(true);
            flags.preserve_time_dirs = flags.preserve_time
                && body
                    .get("preserve_time_dirs")
                    .and_then(Value::as_bool)
                    .or_else(|| matched_preset.as_ref().and_then(|p| p.preserve_time_dirs))
                    .unwrap_or(false);
            if (!upload && move_item && !tab.is_local) || resume {
                let sess = session.as_ref().unwrap();
                match sess.scheme() {
                    sshboss_types::ProtocolScheme::S3 => {
                        let tag = match sess.s3_get_etag(&other).await {
                            Ok(Some(tag)) if tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => tag,
                            Ok(_) => return api_error(400, "S3 moves and verified resume require a strong source ETag."),
                            Err(error) => return api_error(400, error.to_string()),
                        };
                        flags.source_etag = Some(tag);
                    }
                    sshboss_types::ProtocolScheme::Dav
                    | sshboss_types::ProtocolScheme::Davs
                    | sshboss_types::ProtocolScheme::Webdav
                    | sshboss_types::ProtocolScheme::Webdavs => {
                        let tag = match sess.dav_get_etag(&other).await.map(|(tag, missing)| if missing { None } else { tag }) {
                            Ok(Some(tag)) if tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => tag,
                            Ok(_) => return api_error(400, "WebDAV moves and verified resume require a strong source ETag."),
                            Err(error) => return api_error(400, error.to_string()),
                        };
                        flags.source_etag = Some(tag);
                    }
                    sshboss_types::ProtocolScheme::Sftp if resume => {
                        let entry = remote_entry_opt.as_ref().expect("remote download entry");
                        flags.source_etag = Some(format!("\"sftp:{}:{}\"", entry.size, entry.mtime));
                    }
                    sshboss_types::ProtocolScheme::Ftp
                    | sshboss_types::ProtocolScheme::Ftps
                    | sshboss_types::ProtocolScheme::Ftpes
                        if resume =>
                    {
                        let entry = remote_entry_opt.as_ref().expect("remote download entry");
                        flags.source_etag = Some(format!("\"ftp:{}:{}\"", entry.size, entry.mtime));
                    }
                    _ => {}
                }
            }
            if allow_overwrite && (is_dav_upload || is_s3_upload) {
                let tag = body.get("conflict_versions").and_then(|v| v.get(name)).and_then(Value::as_str);
                match tag {
                    Some(tag) if tag.starts_with('"') && tag.ends_with('"') && tag.len() >= 2 && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control) => flags.overwrite_etag = Some(tag.to_string()),
                    _ => return api_error(400, "Overwrite requires the strong ETag returned with the original conflict."),
                }
            }
            let job = if tab.is_local {
                queue::QueueJob::LocalCopyOrMove {
                    source: PathBuf::from(&source),
                    target: PathBuf::from(&destination),
                    move_item,
                    policy: if allow_overwrite { queue::ConflictPolicy::Overwrite } else { queue::ConflictPolicy::Ask },
                    flags,
                }
            } else if upload {
                let cleanup_staging = body
                    .get("__cleanup_staging")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                queue::QueueJob::RemoteUpload {
                    session: session.as_ref().unwrap().clone(),
                    local_src: local.clone(),
                    remote_dest: other,
                    allow_overwrite,
                    delete_source: move_item,
                    cleanup_path: cleanup_staging.then_some(local),
                    flags,
                }
            } else {
                queue::QueueJob::RemoteDownload { session: session.as_ref().unwrap().clone(), remote_path: other, local_dest: local, allow_overwrite, delete_source: move_item, flags }
            };
            let conflict_etag = conflict_versions.get(name).and_then(Value::as_str).map(str::to_string);
            jobs.push((name.to_string(), source, destination, size, job, conflict_identity, conflict_etag));
        }
        if !directory_conflicts.is_empty() { return ApiReply { status: 409, payload: json!({"success": false, "error": "Destination exists", "conflicts": conflicts, "directory_conflicts": directory_conflicts, "conflict_versions": conflict_versions}) }; }
        if !conflicts.is_empty() {
            // Retain the prepared jobs for an interactive decision instead of
            // refusing. Nothing is queued or overwritten until the user
            // decides for this operation; the decision revalidates every
            // destination identity before anything is enqueued.
            let op_id = new_pending_operation_id();
            let pending_jobs: Vec<PendingConflictJob> = jobs.into_iter().map(|(name, source, destination, size, job, identity, etag)| PendingConflictJob {
                conflict: conflicts.contains(&name),
                name, source, destination, size, job, identity, etag,
            }).collect();
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id.clone(), PendingConflictOperation {
                id: op_id.clone(),
                tab_id: id,
                direction: if upload { "upload".to_string() } else { "download".to_string() },
                priority: body.get("priority").and_then(Value::as_bool).unwrap_or(false),
                created: std::time::Instant::now(),
                jobs: pending_jobs,
            });
            return ApiReply { status: 202, payload: json!({"success": true, "pending_conflict_operation": op_id, "conflicts": conflicts, "conflict_versions": conflict_versions}) };
        }
        if jobs.is_empty() { return api_error(400, "The file mask does not match any of the selected items."); }
        // A drop batch is transferred as a whole: otherwise filtered-out
        // staging files would have no queue owner and could never be cleaned.
        if body.get("__cleanup_staging").and_then(Value::as_bool) == Some(true) && jobs.len() != names.len() {
            return api_error(400, "The transfer settings exclude some dropped items; change the file mask and try again.");
        }
        for (name, source, destination, size, job, _, _) in jobs {
            self.queue.enqueue(Some(id), if upload { "upload" } else { "download" }, name, source, destination, size, body.get("priority").and_then(Value::as_bool).unwrap_or(false), job);
        }
        ApiReply { status: 200, payload: json!({"success": true}) }
    }

    fn default_local_dir(&self) -> String {
        if let Ok(roots) = self.local_fs.list_roots() {
            if let Some(preferred) = roots.iter().find(|r| r.label.starts_with("Home")) {
                return preferred.path.clone();
            }
            if let Some(first) = roots.first() { return first.path.clone(); }
        }
        "/".to_string()
    }

    fn active_local_dir(&self, tab_id: Option<u64>) -> String {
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

    fn hostkey_entries_json(cache: &sshboss_engine::hostkeys::HostKeyCache) -> Vec<Value> {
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

    fn handle_hostkeys_get(&self) -> ApiReply {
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

    fn handle_hostkeys_post(&self, body: Value) -> ApiReply {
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
    fn note_lost_connections(&self) {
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
    fn mark_connection_lost(&self, tab_id: u64, name: &str) {
        self.mark_connection_lost_if(tab_id, name, None);
    }

    fn mark_connection_lost_if(&self, tab_id: u64, name: &str, expected: Option<&Arc<dyn sshboss_proto::RemoteSession>>) {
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
            (format!("[Session] {name}: {}", REASON.to_lowercase()), ended, ended_viewer)
        };
        drop(ended_viewer);
        drop(ended);
        self.add_log(&note, "error");
    }

    fn handle_status(&self) -> ApiReply {
        let g = self.state.lock().expect("state mutex");
        let roots = self.local_fs.list_roots().unwrap_or_default();
        let tabs: Vec<Value> = g.tabs.values().map(|t| t.describe()).collect();
        ApiReply { status: 200, payload: json!({
            "connected": g.active_tab_id.is_some(),
            "active_tab": g.active_tab_id,
            "tabs": tabs,
            "local_dir": self.default_local_dir(),
            "local_roots": roots,
            "remote_dir": "/",
            "other_local_dir": "",
            "is_local": g.tabs.values().next().map(|t| t.is_local).unwrap_or(false),
            "binary": "sshboss",
            "paused": false,
            "vault": self.secret_vault.status(&g.config_root).unwrap_or("locked"),
            "preferences": g.preferences,
            "sessions_file": g.config_root.join("sessions.ini").to_string_lossy(),
            "gssapi_available": sshboss_platform::gssapi_sys::is_system_gssapi_available(),
            "supported_encodings": sshboss_engine::text_mode::SUPPORTED_ENCODINGS,
            "external_editor_supported": self.desktop_spawn_allowed && gui_os::supports_external_desktop_editor(),
        })}
    }

    fn handle_local_roots(&self) -> ApiReply {
        match self.local_fs.list_roots() {
            Ok(roots) => ApiReply{ status: 200, payload: json!({"roots": roots})},
            Err(e) => ApiReply{ status: 500, payload: json!({"error": e.to_string()})},
        }
    }

    fn handle_local_list(&self, query: &BTreeMap<String,String>) -> ApiReply {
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
                ApiReply{ status: 200, payload: json!({"success": true, "path": resolved, "entries": entries})}
            }
            Err(e) => ApiReply{ status: 400, payload: json!({"success": false, "error": e.to_string(), "path": resolved})},
        }
    }

    fn handle_local_edit_get(&self, query: &BTreeMap<String,String>) -> ApiReply {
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

    fn handle_remote_list(&self, query: &BTreeMap<String,String>) -> ApiReply {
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

    fn handle_remote_edit_get(&self, query: &BTreeMap<String,String>) -> ApiReply {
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
    fn local_destination_identity(&self, path: &str) -> Option<String> {
        if is_saf_path(path) {
            self.local_fs.stat(path).ok().map(|info| queue::destination_identity(info.size, info.mtime, info.is_dir))
        } else {
            std::fs::symlink_metadata(path).ok().map(|meta| {
                let mtime = meta.modified().ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64).unwrap_or(0);
                queue::destination_identity(meta.len(), mtime, meta.is_dir())
            })
        }
    }

    /// Current identity of the destination a prepared job would write to.
    async fn current_destination_identity(&self, job: &queue::QueueJob, destination: &str) -> Option<String> {
        match job {
            queue::QueueJob::LocalCopyOrMove { target, .. } => self.local_destination_identity(&target.to_string_lossy()),
            queue::QueueJob::RemoteDownload { local_dest, .. } => self.local_destination_identity(&local_dest.to_string_lossy()),
            queue::QueueJob::RemoteUpload { session, remote_dest, .. } => match session.stat(remote_dest).await {
                Ok(Some(entry)) => Some(queue::destination_identity(entry.size, entry.mtime, entry.is_dir)),
                _ => None,
            },
            _ => self.local_destination_identity(destination),
        }
    }

    /// Release the staged copy a retained job owns, if it has one. A pending
    /// decision owns its drop staging until it is applied or abandoned.
    fn cleanup_pending_job(&self, tab_id: u64, job: &queue::QueueJob) {
        if let queue::QueueJob::RemoteUpload { cleanup_path: Some(path), .. } = job {
            self.queue.enqueue(Some(tab_id), "cleanup", "cleanup".to_string(), path.to_string_lossy().into_owned(), String::new(), 0, false, queue::QueueJob::CleanupOnly { path: path.clone() });
        }
    }

    fn drop_pending_for_tab(&self, tab_id: u64) {
        let dropped: Vec<PendingConflictOperation> = match self.pending_conflicts.lock() {
            Ok(mut map) => {
                let ids: Vec<String> = map.iter().filter(|(_, op)| op.tab_id == tab_id).map(|(id, _)| id.clone()).collect();
                ids.into_iter().filter_map(|id| map.remove(&id)).collect()
            }
            Err(_) => return,
        };
        for op in &dropped {
            for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
        }
    }

    fn pending_conflicts_json(&self) -> Vec<Value> {
        let mut map = match self.pending_conflicts.lock() { Ok(map) => map, Err(_) => return Vec::new() };
        // Expired operations release their staged drop copies through the
        // queue's cleanup jobs instead of leaking them.
        let expired_ids: Vec<String> = map.iter()
            .filter(|(_, op)| op.created.elapsed() >= PENDING_CONFLICT_TTL)
            .map(|(id, _)| id.clone()).collect();
        let mut expired = Vec::new();
        for expired_id in expired_ids {
            if let Some(op) = map.remove(&expired_id) { expired.push(op); }
        }
        drop(map);
        for op in &expired {
            for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
        }
        let mut map = match self.pending_conflicts.lock() { Ok(map) => map, Err(_) => return Vec::new() };
        map.values().map(|op| {
            let conflicts: Vec<&str> = op.jobs.iter().filter(|job| job.conflict).map(|job| job.name.as_str()).collect();
            let can_rename = op.jobs.iter().filter(|job| job.conflict).all(|job| matches!(job.job, queue::QueueJob::LocalCopyOrMove { .. }));
            json!({
                "operation_id": op.id,
                "tab_id": op.tab_id,
                "direction": op.direction,
                "conflicts": conflicts,
                "can_rename": can_rename,
            })
        }).collect()
    }

    /// Apply an interactive overwrite decision to one retained operation.
    /// The decision is scoped to this operation: it revalidates every
    /// destination identity and the local overlap guards, then queues only
    /// this operation's jobs. A destination that changed since the conflict
    /// was shown keeps the operation pending with refreshed identities.
    async fn handle_conflict_decision(&self, body: Value) -> ApiReply {
        let op_id = match body.get("operation_id").and_then(Value::as_str) {
            Some(value) if !value.is_empty() => value.to_string(),
            _ => return api_error(400, "Missing conflict operation id"),
        };
        let decision = match body.get("decision").and_then(Value::as_str) {
            Some(value) => value.to_ascii_lowercase(),
            None => return api_error(400, "Missing conflict decision"),
        };
        if !matches!(decision.as_str(), "overwrite" | "skip" | "rename" | "cancel") {
            return api_error(400, "Unsupported conflict decision");
        }
        let mut op = match self.pending_conflicts.lock().expect("pending conflicts").remove(&op_id) {
            Some(op) => op,
            None => return api_error(404, "Unknown or expired conflict operation"),
        };
        if decision == "cancel" {
            for pending in &op.jobs { self.cleanup_pending_job(op.tab_id, &pending.job); }
            return ApiReply { status: 200, payload: json!({"success": true, "cancelled": true}) };
        }
        if decision == "rename" && op.jobs.iter().any(|pending| pending.conflict && !matches!(pending.job, queue::QueueJob::LocalCopyOrMove { .. })) {
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id, op);
            return api_error(400, "Rename is available only for local-pane copies");
        }
        // Revalidate every conflicted destination against the identity the
        // user was shown. A change refreshes the identity and keeps the
        // operation pending; it never authorizes overwriting the new file.
        let mut changed = false;
        for pending in op.jobs.iter_mut().filter(|pending| pending.conflict) {
            let destination = pending.destination.clone();
            let current = self.current_destination_identity(&pending.job, &destination).await;
            // Compare against owned copies: the destination identity is
            // rewritten below, and matching across a borrow of the field would
            // hold it for the whole match.
            let expected = pending.identity.clone();
            match (current.as_deref(), expected.as_deref()) {
                (Some(current), Some(expected)) if current == expected => {}
                // The identity could not be read when the conflict was shown.
                // Bind the approval to what is there now; the worker revalidates
                // it again before overwriting.
                (Some(current), None) => pending.identity = Some(current.to_string()),
                (None, None) => {}
                _ => {
                    pending.identity = current.clone();
                    changed = true;
                }
            }
        }
        if changed {
            let conflicts: Vec<String> = op.jobs.iter().filter(|job| job.conflict).map(|job| job.name.clone()).collect();
            let mut versions = serde_json::Map::new();
            for pending in op.jobs.iter().filter(|job| job.conflict) {
                if let Some(etag) = &pending.etag { versions.insert(pending.name.clone(), json!(etag)); }
            }
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id.clone(), op);
            return ApiReply { status: 409, payload: json!({"success": false, "error": "Destination changed since the conflict was reported", "conflicts": conflicts, "conflict_versions": versions, "pending_conflict_operation": op_id}) };
        }
        // Overlap and self-copy guards are re-run at decision time: the
        // filesystem may have changed since the jobs were prepared. The refusal
        // is collected first so the operation can be re-inserted without moving
        // it out from under the iteration.
        let mut overlap_error: Option<String> = None;
        for pending in op.jobs.iter().filter(|pending| matches!(pending.job, queue::QueueJob::LocalCopyOrMove { .. })) {
            if let queue::QueueJob::LocalCopyOrMove { source, target, .. } = &pending.job {
                let parent = target.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
                let policy = if decision == "rename" { queue::ConflictPolicy::Rename } else { queue::ConflictPolicy::Overwrite };
                if let Err(error) = queue::check_local_conflicts_and_overlap(std::slice::from_ref(source), &parent, policy) {
                    overlap_error = Some(error.message);
                    break;
                }
            }
        }
        if let Some(message) = overlap_error {
            self.pending_conflicts.lock().expect("pending conflicts").insert(op_id, op);
            return api_error(400, message);
        }
        let PendingConflictOperation { tab_id, direction, priority, jobs, .. } = op;
        let mut queued = 0usize;
        let mut skipped = 0usize;
        for pending in jobs {
            let PendingConflictJob { name, source, destination, size, mut job, conflict, identity, etag } = pending;
            if conflict && decision == "skip" {
                self.cleanup_pending_job(tab_id, &job);
                skipped += 1;
                continue;
            }
            if conflict {
                match &mut job {
                    queue::QueueJob::LocalCopyOrMove { policy, flags, .. } => {
                        *policy = if decision == "rename" { queue::ConflictPolicy::Rename } else { queue::ConflictPolicy::Overwrite };
                        if decision == "overwrite" { if let Some(etag) = &etag { flags.overwrite_etag = Some(etag.clone()); } }
                    }
                    queue::QueueJob::RemoteUpload { allow_overwrite, flags, .. } => {
                        *allow_overwrite = true;
                        if let Some(etag) = &etag { flags.overwrite_etag = Some(etag.clone()); }
                    }
                    queue::QueueJob::RemoteDownload { allow_overwrite, flags, .. } => {
                        *allow_overwrite = true;
                        if let Some(etag) = &etag { flags.overwrite_etag = Some(etag.clone()); }
                    }
                    _ => {}
                }
            }
            let task_id = self.queue.enqueue(Some(tab_id), &direction, name, source, destination, size, priority, job);
            if conflict && decision == "overwrite" {
                if let Some(identity) = identity { self.queue.expect_destination(task_id, identity); }
            }
            queued += 1;
        }
        ApiReply { status: 200, payload: json!({"success": true, "queued": queued, "skipped": skipped}) }
    }

    fn handle_list_transfers(&self) -> ApiReply {
        let (transfers, paused) = self.queue.snapshot();
        // Drained here, where the page is already looking and no lock is held:
        // a queue task's dropped XML record is reported through the same channel
        // as a direct GUI record, once, whatever the task's own outcome was.
        if let Some((path, reason)) = self.queue.take_xml_log_failure() {
            self.report_xml_log_failure(&path, &reason);
        }
        let pending_conflicts = self.pending_conflicts_json();
        ApiReply{ status: 200, payload: json!({"transfers": transfers, "paused": paused, "pending_conflicts": pending_conflicts})}
    }

    fn handle_open_local_tab(&self, body: Value) -> ApiReply {
        let left = body.get("local_dir").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let right = body.get("remote_dir").or_else(|| body.get("other_local_dir")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        self.create_local_tab(left, right)
    }

    fn handle_tabs_open(&self, body: Value) -> ApiReply {
        let session = body.get("session").cloned().unwrap_or(json!({}));
        if session_is_local(&session) {
            let left = session.get("local_dir").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let right = session.get("other_local_dir").or_else(|| session.get("remote_dir")).and_then(|v| v.as_str()).unwrap_or("").to_string();
            return self.create_local_tab(left, right);
        }
        // Remote tabs not yet implemented asynchronously – return hostkey challenge placeholder
        ApiReply{ status: 400, payload: json!({"success": false, "error": "Remote tabs require async connection (not yet)", "tab": json!({"id": 0})})}
    }

    fn create_local_tab(&self, left_raw: String, right_raw: String) -> ApiReply {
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
    fn cancel_dial(&self, tab_id: u64) {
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

    fn handle_tabs_close(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) }).unwrap_or(0);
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
    fn handle_tabs_select(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) });
        let mut g = self.state.lock().expect("m");
        if let Some(id) = tab_id {
            if g.tabs.contains_key(&id) { g.active_tab_id = Some(id); return ApiReply{ status: 200, payload: json!({"success": true, "tab": g.tabs.get(&id).unwrap().describe()})}; }
        }
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No such tab"})}
    }
    fn handle_tabs_verify(&self, body: Value) -> ApiReply {
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No host key given"})}
    }
    fn handle_tabs_reconnect(&self, body: Value) -> ApiReply {
        let tab_id = body.get("tab").and_then(|v| if v.is_number() { v.as_u64()} else { v.as_str().and_then(|s| s.parse().ok()) }).unwrap_or(0);
        let g = self.state.lock().expect("m");
        if let Some(tab) = g.tabs.get(&tab_id) {
            if tab.is_local { return ApiReply{ status: 200, payload: json!({"success": true, "tab": tab.describe()})}; }
            return api_error(501, "Remote reconnect requires asynchronous dispatch.");
        }
        ApiReply{ status: 400, payload: json!({"success": false, "error": "No such tab"})}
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
/// a translation for. The planner's own wording is the console client's and
/// stays there; a phrase the catalogs do not know is passed through unchanged,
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
#[path = "service_tests.rs"]
mod tests;

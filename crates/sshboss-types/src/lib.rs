//! Shared serializable domain models and RPC payloads for SSHBoss.
//!
//! `sshboss-tauri` (native Linux, Windows, and Android app shell) exchanges
//! these types with the TypeScript Commander frontend (`ui/`).

use serde::{Deserialize, Serialize};

pub mod api;
pub mod date;
pub use api::*;

/// Supported transport schemes, keeping explicit (`ftpes`) and implicit
/// (`ftps`) FTP-over-TLS distinct as well as local-to-local tabs (`local`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolScheme {
    Sftp,
    Scp,
    Ssh,
    Ftp,
    Ftps,
    Ftpes,
    Dav,
    Davs,
    Webdav,
    Webdavs,
    S3,
    Local,
    /// Microsoft Remote Desktop Protocol (RDP).
    Rdp,
    /// X2Go over SSH; the built-in KDrive viewer is experimental and requires a KDrive server.
    X2Go,
    /// Plain Telnet (RFC 854): an interactive terminal only, with no file operations.
    /// Telnet sends its credentials and data in cleartext, so it is offered only
    /// where the user chooses it explicitly.
    Telnet,
}

impl ProtocolScheme {
    pub const ALL: [Self; 15] = [
        Self::Sftp, Self::Scp, Self::Ssh, Self::Ftp, Self::Ftps, Self::Ftpes,
        Self::Dav, Self::Davs, Self::Webdav, Self::Webdavs, Self::S3, Self::Local,
        Self::Rdp, Self::X2Go, Self::Telnet,
    ];

    /// Canonical lowercase protocol token used on the TypeScript/API boundary.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Scp => "scp",
            Self::Ssh => "ssh",
            Self::Ftp => "ftp",
            Self::Ftps => "ftps",
            Self::Ftpes => "ftpes",
            Self::Dav => "dav",
            Self::Davs => "davs",
            Self::Webdav => "webdav",
            Self::Webdavs => "webdavs",
            Self::S3 => "s3",
            Self::Local => "local",
            Self::Rdp => "rdp",
            Self::X2Go => "x2go",
            Self::Telnet => "telnet",
        }
    }

    /// Default TCP port for network protocols, or `0` for `local`.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Sftp | Self::Scp | Self::Ssh => 22,
            Self::Ftp | Self::Ftpes => 21,
            Self::Ftps => 990,
            Self::Dav => 80,
            Self::Davs | Self::Webdav | Self::Webdavs | Self::S3 => 443,
            Self::Local => 0,
            Self::Rdp => 3389,
            Self::X2Go => 22,
            Self::Telnet => 23,
        }
    }

    /// Parses a protocol scheme token case-insensitively (`"sftp"`, `"ftpes"`, `"s3"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sftp" => Some(Self::Sftp),
            "scp" => Some(Self::Scp),
            "ssh" => Some(Self::Ssh),
            "ftp" => Some(Self::Ftp),
            "ftps" => Some(Self::Ftps),
            "ftpes" => Some(Self::Ftpes),
            "dav" | "http" => Some(Self::Dav),
            "davs" | "https" => Some(Self::Davs),
            "webdav" => Some(Self::Webdav),
            "webdavs" => Some(Self::Webdavs),
            "s3" => Some(Self::S3),
            "local" => Some(Self::Local),
            "rdp" => Some(Self::Rdp),
            "x2go" => Some(Self::X2Go),
            "telnet" => Some(Self::Telnet),
            _ => None,
        }
    }

    /// Returns true for interactive remote-desktop protocols that open a viewer rather than a file tree.
    pub const fn is_remote_desktop(self) -> bool {
        matches!(
            self,
            Self::Rdp | Self::X2Go
        )
    }

    /// True for the SSH-family file protocols (SFTP, SCP, SSH shell).
    pub const fn is_ssh(self) -> bool {
        matches!(self, Self::Sftp | Self::Scp | Self::Ssh)
    }

    /// True for the FTP-family protocols (FTP, explicit FTPS, implicit FTPS).
    pub const fn is_ftp(self) -> bool {
        matches!(self, Self::Ftp | Self::Ftps | Self::Ftpes)
    }

    /// True for the WebDAV-family protocols (DAV, DAVS, WebDAV, WebDAVS).
    pub const fn is_webdav(self) -> bool {
        matches!(self, Self::Dav | Self::Davs | Self::Webdav | Self::Webdavs)
    }

    /// True for every protocol that moves files to and from a server.
    pub const fn transfers_files(self) -> bool {
        self.is_ssh() || self.is_ftp() || self.is_webdav() || matches!(self, Self::S3)
    }
}

/// Strict `0`/`1`-style boolean tokens (`0`, `off`, `no`, `false` / `1`, `on`,
/// `yes`, `true`), trimmed and lowercased. Shared by stored extra fields and
/// `-rawsettings` validation.
pub fn parse_strict_bool_token(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "no" | "false" => Some(false),
        "1" | "on" | "yes" | "true" => Some(true),
        _ => None,
    }
}

/// Boolean tokens that also accept `2`/`auto`/`automatic` as `true` (proxy
/// DNS and localhost toggles where `2` selects automatic behaviour).
pub fn parse_auto_bool_token(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "no" | "false" => Some(false),
        "1" | "2" | "on" | "yes" | "true" | "auto" | "automatic" => Some(true),
        _ => None,
    }
}

/// Raw transfer setting booleans: `1`/`on`/`true` and `0`/`off`/`false`,
/// trimmed and lowercased (no `yes`/`no`).
pub fn parse_raw_transfer_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" => Some(true),
        "0" | "off" | "false" => Some(false),
        _ => None,
    }
}

/// Truthy-only boolean for desktop option lists (`1`, `on`, `yes`, `true`);
/// every other value is `false`.
pub fn parse_truthy_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "yes" | "true"
    )
}

/// Independent SSH jump-host (tunnel) configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyfile: Option<String>,
    #[serde(default)]
    pub hostkey: String,
    #[serde(default)]
    pub local_port: u16,
}

/// Stored or ad-hoc session descriptor shared between CLI and Commander UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionConfig {
    pub name: String,
    pub protocol: ProtocolScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyfile: Option<String>,
    #[serde(default)]
    pub hostkey: String,
    #[serde(default)]
    pub initial_dir: String,
    #[serde(default)]
    pub local_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelConfig>,
}

/// Non-secret summary of a saved session returned to Commander session lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSessionSummary {
    pub name: String,
    pub folder: String,
    pub leaf_name: String,
    pub protocol: ProtocolScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub has_password: bool,
    pub has_key_passphrase: bool,
    pub has_unreadable_secret: bool,
    pub initial_dir: String,
    pub local_dir: String,
}

/// Session candidate parsed from OpenSSH `~/.ssh/config` or FileZilla XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedSite {
    pub source: String,
    pub name: String,
    pub protocol: ProtocolScheme,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default)]
    pub remote_directory: String,
    #[serde(default)]
    pub local_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_private_key: Option<String>,
    /// Serialized preceding jumps; empty pins require verification before use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_prior_hops: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_command: Option<String>,
}

impl ImportedSite {
    /// The identity every importer starts from: no secrets, no directories,
    /// no tunnel, no proxy. Importers fill in `source` and whatever else
    /// their format carries, usually through struct-update syntax.
    pub fn new(
        source: &str,
        name: String,
        protocol: ProtocolScheme,
        host: String,
        port: u16,
        username: String,
    ) -> Self {
        Self {
            source: source.to_string(),
            name,
            protocol,
            host,
            port,
            username,
            password: None,
            private_key: None,
            remote_directory: String::new(),
            local_directory: String::new(),
            tunnel_host: None,
            tunnel_port: None,
            tunnel_username: None,
            tunnel_private_key: None,
            tunnel_prior_hops: None,
            proxy_command: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedImportEntry {
    pub label: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported: Vec<ImportedSite>,
    pub skipped: Vec<SkippedImportEntry>,
}

impl ImportReport {
    /// Records a candidate this importer refused, with the reason shown in
    /// the import summary.
    pub fn skip(&mut self, label: impl Into<String>, reason: impl Into<String>) {
        self.skipped.push(SkippedImportEntry {
            label: label.into(),
            reason: reason.into(),
        });
    }
}

/// File or directory entry returned to either Commander panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default)]
    pub broken_link: bool,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub permissions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Local volume, POSIX root, or Android SAF document-tree root selectable in
/// the Local panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRootEntry {
    /// Machine-usable root path or URI (e.g. `"/"`, `"C:\\"`, or `"content://..."`).
    pub path: String,
    /// Short display label (e.g. `"/"`, `"C: (System)"`, `"Downloads (SAF)"`).
    pub label: String,
    /// `"posix"`, `"drive"`, `"unc"`, `"app_private"`, or `"saf_tree"`.
    pub kind: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferMode {
    #[default]
    Binary,
    Ascii,
    Automatic,
}

/// Persisted Commander user preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPreferences {
    /// Empty selects site/rule matching; "off" disables presets.
    #[serde(default)]
    pub preset: String,
    /// Settings chosen by hand, which an automatically matched preset does not
    /// replace.
    #[serde(default)]
    pub preset_overrides: Vec<String>,
    pub transfer: TransferMode,
    pub filemask: String,
    pub speed: u32,
    pub resumesupport: String,
    pub resume: bool,
    pub preserve_time: bool,
    pub newer_only: bool,
    pub append: bool,
    pub no_permissions: bool,
    pub priority: bool,
    /// Retain an encrypted copy of S3 uploads so an unknown outcome can be
    /// reconciled later. Off by default: enabling it changes an upload into a
    /// create-only publication of the retained copy.
    #[serde(default)]
    pub capture_upload: bool,
    /// Lock the vault after this many idle minutes (0 = never). Locking
    /// disconnects tabs exactly like locking by hand; while transfers or a
    /// remote external-editor upload are pending, the lock waits for them.
    #[serde(default)]
    pub vault_auto_lock_minutes: u32,
    pub confirm_overwrite: bool,
    pub confirm_delete: bool,
    /// Permission mode applied to transferred files: empty follows the
    /// source, `"off"` writes none, `"fromfile"` copies the source's mode and
    /// an octal mode such as `"0644"` sets one.
    #[serde(default)]
    pub permissions: String,
    /// Preserve the modification time of transferred directories, not only
    /// of the files inside them.
    #[serde(default)]
    pub preserve_time_dirs: bool,
    #[serde(default)]
    pub xml_log_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub xml_log_path: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub custom_install_scripts: std::collections::BTreeMap<String, String>,
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            preset: String::new(),
            preset_overrides: Vec::new(),
            transfer: TransferMode::Binary,
            filemask: String::new(),
            speed: 0,
            resumesupport: String::new(),
            resume: false,
            preserve_time: true,
            newer_only: false,
            append: false,
            no_permissions: false,
            priority: false,
            capture_upload: false,
            vault_auto_lock_minutes: 0,
            confirm_overwrite: true,
            confirm_delete: true,
            permissions: String::new(),
            preserve_time_dirs: false,
            xml_log_enabled: false,
            xml_log_path: String::new(),
            custom_install_scripts: std::collections::BTreeMap::new(),
        }
    }
}

/// Summary of an open Commander tab.
///
/// `session` is the redacted session JSON emitted by the service. It
/// intentionally remains a JSON object because local, remote-desktop and
/// protocol-specific fields coexist there; the surrounding summary is typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSummary {
    pub id: u64,
    pub name: String,
    pub connected: bool,
    #[serde(default)]
    pub is_local: bool,
    #[serde(default)]
    pub is_desktop: bool,
    #[serde(default)]
    pub can_install_ssh_key: bool,
    #[serde(default)]
    pub protocol: String,
    pub local_dir: String,
    pub remote_dir: String,
    #[serde(default)]
    pub other_local_dir: String,
    #[serde(default)]
    pub session: serde_json::Value,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub observed_hostkey: String,
    #[serde(default)]
    pub error: String,
}

/// Queued background operation state as returned by `/api/transfers` and its
/// `transfers:updated` event. Keep this aligned with `QueuedTransferTask::as_json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferQueueItem {
    pub id: u64,
    pub tab_id: Option<u64>,
    pub direction: String,
    pub label: String,
    pub detail: String,
    pub source: String,
    pub destination: String,
    pub local_path: String,
    pub remote_path: String,
    pub status: String,
    pub percent: f64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub error: Option<String>,
    pub cleanup_error: Option<String>,
    pub retryable: bool,
    pub retry_blocked_reason: Option<String>,
    pub upload_publication_state: Option<String>,
    pub delete_removed: Option<u64>,
}

/// Host-key challenge distinguishing the jump host from the destination server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyChallenge {
    pub tab_id: u64,
    /// `"destination"` or `"tunnel"`.
    pub role: String,
    /// `"unknown"` or `"changed"`.
    pub state: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
}

/// Transport-neutral request envelope dispatched by `TauriTransport`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEnvelope {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: serde_json::Value,
}

/// Transport-neutral response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiReply {
    pub status: u16,
    pub payload: serde_json::Value,
}

impl ApiReply {
    pub fn ok<T: Serialize>(dto: T) -> Self {
        Self {
            status: 200,
            payload: serde_json::to_value(dto).unwrap_or_else(|_| serde_json::json!({})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ports_distinguish_explicit_and_implicit_ftps() {
        assert_eq!(ProtocolScheme::Sftp.default_port(), 22);
        assert_eq!(ProtocolScheme::Ftp.default_port(), 21);
        assert_eq!(ProtocolScheme::Ftpes.default_port(), 21);
        assert_eq!(ProtocolScheme::Ftps.default_port(), 990);
        assert_eq!(ProtocolScheme::Local.default_port(), 0);
        assert_eq!(ProtocolScheme::Telnet.default_port(), 23);
        for scheme in ProtocolScheme::ALL {
            assert_eq!(ProtocolScheme::parse(scheme.as_str()), Some(scheme));
        }
    }

    #[test]
    fn scheme_family_predicates_match_the_documented_sets() {
        assert!(ProtocolScheme::Sftp.is_ssh() && ProtocolScheme::Scp.is_ssh() && ProtocolScheme::Ssh.is_ssh());
        assert!(!ProtocolScheme::S3.is_ssh() && !ProtocolScheme::X2Go.is_ssh());
        assert!(ProtocolScheme::Ftp.is_ftp() && ProtocolScheme::Ftps.is_ftp() && ProtocolScheme::Ftpes.is_ftp());
        assert!(!ProtocolScheme::Sftp.is_ftp());
        assert!(ProtocolScheme::Dav.is_webdav() && ProtocolScheme::Davs.is_webdav());
        assert!(ProtocolScheme::Webdav.is_webdav() && ProtocolScheme::Webdavs.is_webdav());
        assert!(!ProtocolScheme::S3.is_webdav());
        assert!(ProtocolScheme::Rdp.is_remote_desktop() && ProtocolScheme::X2Go.is_remote_desktop());
        assert!(!ProtocolScheme::Local.is_remote_desktop());
        // Telnet is an interactive terminal, not a desktop and not a file protocol.
        assert!(!ProtocolScheme::Telnet.is_remote_desktop());
        assert!(!ProtocolScheme::Telnet.is_ssh());
        assert!(!ProtocolScheme::Telnet.is_ftp());
        assert!(!ProtocolScheme::Telnet.is_webdav());
        assert!(!ProtocolScheme::Telnet.transfers_files());
        assert_eq!(ProtocolScheme::Telnet.as_str(), "telnet");
    }

    #[test]
    fn boolean_token_predicates_keep_their_token_sets() {
        for token in ["0", "off", "no", "false", " Off "] {
            assert_eq!(parse_strict_bool_token(token), Some(false), "{token}");
            assert_eq!(parse_auto_bool_token(token), Some(false), "{token}");
        }
        for token in ["1", "on", "yes", "true"] {
            assert_eq!(parse_strict_bool_token(token), Some(true), "{token}");
            assert_eq!(parse_auto_bool_token(token), Some(true), "{token}");
        }
        assert_eq!(parse_auto_bool_token("2"), Some(true));
        assert_eq!(parse_auto_bool_token("automatic"), Some(true));
        assert_eq!(parse_strict_bool_token("2"), None);
        assert_eq!(parse_strict_bool_token("perhaps"), None);
        assert_eq!(parse_raw_transfer_bool("on"), Some(true));
        assert_eq!(parse_raw_transfer_bool("yes"), None);
        assert!(parse_truthy_bool("TRUE"));
        assert!(!parse_truthy_bool("2"));
    }

    #[test]
    fn x2go_does_not_alias_removed_nx_protocols() {
        assert_eq!(ProtocolScheme::parse("x2go"), Some(ProtocolScheme::X2Go));
        assert_eq!(ProtocolScheme::parse("nx"), None);
        assert_eq!(ProtocolScheme::parse("nx3"), None);
    }

    #[test]
    fn preferences_round_trip_matches_gui_json_keys() {
        let prefs = UserPreferences::default();
        let value = serde_json::to_value(&prefs).expect("serialize preferences");
        assert_eq!(value["transfer"], "binary");
        assert_eq!(value["confirm_overwrite"], true);
        assert_eq!(value["preserve_time"], true);
        assert_eq!(value["permissions"], "");
        assert_eq!(value["preserve_time_dirs"], false);
        assert!(value.get("custom_install_scripts").is_none());
        let decoded: UserPreferences = serde_json::from_value(value).expect("deserialize");
        assert_eq!(decoded, prefs);

        let mut customized = UserPreferences::default();
        customized
            .custom_install_scripts
            .insert("mosh".to_string(), "#!/bin/sh\ndoas apk add mosh\n".to_string());
        let encoded_custom = serde_json::to_value(&customized).expect("serialize custom");
        assert_eq!(
            encoded_custom["custom_install_scripts"]["mosh"],
            "#!/bin/sh\ndoas apk add mosh\n"
        );
        let decoded_custom: UserPreferences =
            serde_json::from_value(encoded_custom).expect("deserialize custom");
        assert_eq!(decoded_custom, customized);
    }
}

/// One logical CPU's contribution to a physical core. Percentages are null
/// until two valid counters have been observed on the same SSH connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorCpuThread {
    pub id: u32,
    pub percent: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorCpuCore {
    pub socket: Option<u32>,
    pub core: u32,
    pub threads: Vec<MonitorCpuThread>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorCpu {
    pub model: String,
    pub logical_count: u32,
    pub percent: Option<f64>,
    pub cores: Vec<MonitorCpuCore>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorMemory {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorDisk {
    pub device: String,
    pub mount: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub percent: f64,
}

/// Vendor-neutral telemetry. An absent sensor is null, never an invented
/// zero or a vendor-independent guessed power/thermal limit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorGpu {
    pub index: u32,
    pub vendor: String,
    pub name: String,
    pub percent: Option<f64>,
    pub memory_used_bytes: Option<u64>,
    pub memory_total_bytes: Option<u64>,
    #[serde(default)]
    pub vram_percent: Option<f64>,
    pub power_watts: Option<f64>,
    pub power_limit_watts: Option<f64>,
    pub temperature_c: Option<f64>,
    pub temperature_limit_c: Option<f64>,
    #[serde(default)]
    pub thermal_fill_percent: Option<f64>,
    pub temperature_sensor: String,
    pub driver: String,
    pub pcie_generation: Option<u32>,
    pub pcie_width: Option<u32>,
    #[serde(default)]
    pub pcie_quality_percent: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorSwap {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    /// Zero when the host has no swap; absent swap telemetry stays null.
    pub percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorNetworkInterface {
    pub name: String,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_bytes_per_sec: Option<f64>,
    pub tx_bytes_per_sec: Option<f64>,
    pub rx_rate_text: String,
    pub tx_rate_text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorNetwork {
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    /// Null until two samples exist, or when counters reset/wrap.
    pub rx_bytes_per_sec: Option<f64>,
    pub tx_bytes_per_sec: Option<f64>,
    #[serde(default)]
    pub rx_rate_text: String,
    #[serde(default)]
    pub tx_rate_text: String,
    #[serde(default)]
    pub interfaces: Vec<MonitorNetworkInterface>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorMetricParse {
    #[default]
    Number,
    Regex,
    Text,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorMetricDisplay {
    #[default]
    Sparkline,
    BigNumber,
    Text,
}

/// A user-approved remote command sampled alongside the fixed built-in probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorCustomMetric {
    pub id: String,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub parse: MonitorMetricParse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    #[serde(default)]
    pub display: MonitorMetricDisplay,
    #[serde(default)]
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorCustomReading {
    pub id: String,
    pub name: String,
    pub parse: MonitorMetricParse,
    pub display: MonitorMetricDisplay,
    pub unit: String,
    pub value: Option<f64>,
    pub text: String,
    #[serde(default)]
    pub display_text: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorSnapshot {
    pub hostname: String,
    pub primary_ip: String,
    pub uptime_seconds: Option<f64>,
    pub load_average: Vec<f64>,
    pub cpu: MonitorCpu,
    pub memory: Option<MonitorMemory>,
    #[serde(default)]
    pub swap: Option<MonitorSwap>,
    #[serde(default)]
    pub network: Option<MonitorNetwork>,
    pub disks: Vec<MonitorDisk>,
    #[serde(default)]
    pub disk_max_percent: Option<f64>,
    pub gpus: Vec<MonitorGpu>,
    #[serde(default)]
    pub gpu_mean_percent: Option<f64>,
    #[serde(default)]
    pub gpu_total_power_watts: Option<f64>,
    pub cuda_version: String,
    #[serde(default)]
    pub custom: Vec<MonitorCustomReading>,
    /// Missing optional tools/sensors, distinct from a failed SSH sample.
    pub warnings: Vec<String>,
}

/// One point of a monitor history series: a value at a sample time
/// (milliseconds since the Unix epoch).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorHistoryPoint {
    #[serde(default)]
    pub t: u64,
    #[serde(default)]
    pub v: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorSample {
    pub tab: u64,
    /// Stable settings key for the saved site or unsaved SSH identity.
    #[serde(default)]
    pub key: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    /// ok, error, disconnected, unsupported or busy.
    pub status: String,
    pub sampled_at: u64,
    pub latency_ms: u64,
    pub error: String,
    pub snapshot: Option<MonitorSnapshot>,
    /// Retained last good telemetry when the latest poll did not succeed.
    #[serde(default)]
    pub stale_snapshot: Option<MonitorSnapshot>,
    /// Timestamp (ms) of the last successful sample for this server.
    #[serde(default)]
    pub last_good_sampled_at: Option<u64>,
    /// Rolling history series maintained by the backend engine and
    /// persisted per server across restarts (see the monitor docs for the
    /// retention window). Points carry their sample time so series with
    /// gaps stay aligned.
    #[serde(default)]
    pub history: std::collections::BTreeMap<String, Vec<MonitorHistoryPoint>>,
    /// Precomputed 400x48 SVG polyline coordinate lists per series key.
    #[serde(default)]
    pub sparklines: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub outage_since_ms: Option<u64>,
    #[serde(default)]
    pub outage_duration_text: Option<String>,
    #[serde(default)]
    pub outage: bool,
    #[serde(default)]
    pub outage_started: bool,
    #[serde(default)]
    pub recovered: bool,
    /// `"warn"` on outage start or `"success"` on recovery when notices are enabled.
    #[serde(default)]
    pub notice_tone: Option<String>,
    /// Cooldown-gated audible alert decision computed by the backend registry.
    #[serde(default)]
    pub should_beep: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorSettings {
    pub interval_secs: f64,
    pub connect_timeout_secs: f64,
    pub poll_timeout_secs: f64,
    pub outage_threshold: u32,
    pub notify_on_outage: bool,
    pub beep_on_outage: bool,
    pub beep_cooldown_secs: u32,
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            interval_secs: 5.0,
            connect_timeout_secs: 10.0,
            poll_timeout_secs: 10.0,
            outage_threshold: 3,
            notify_on_outage: true,
            beep_on_outage: false,
            beep_cooldown_secs: 10,
        }
    }
}

/// Optional resource thresholds. Missing limits disable that alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorResourceAlerts {
    pub cpu_percent: Option<f64>,
    pub memory_percent: Option<f64>,
    pub disk_percent: Option<f64>,
    pub gpu_temperature_c: Option<f64>,
    pub sustained_seconds: u32,
    pub cooldown_seconds: u32,
}

impl Default for MonitorResourceAlerts {
    fn default() -> Self {
        Self { cpu_percent: None, memory_percent: None, disk_percent: None,
            gpu_temperature_c: None, sustained_seconds: 30, cooldown_seconds: 300 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorHostConfig {
    pub enabled_metrics: Vec<String>,
    pub custom_metrics: Vec<MonitorCustomMetric>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub resource_alerts: MonitorResourceAlerts,
}

impl Default for MonitorHostConfig {
    fn default() -> Self {
        Self {
            enabled_metrics: default_monitor_metrics(),
            custom_metrics: Vec::new(),
            paused: false,
            resource_alerts: MonitorResourceAlerts::default(),
        }
    }
}

pub fn default_monitor_metrics() -> Vec<String> {
    ["cpu", "mem", "swap", "disk", "load", "net", "gpu"]
        .iter().map(|s| s.to_string()).collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorSettingsDocument {
    pub version: u32,
    pub settings: MonitorSettings,
    pub hosts: std::collections::BTreeMap<String, MonitorHostConfig>,
}

impl Default for MonitorSettingsDocument {
    fn default() -> Self {
        Self { version: 1, settings: MonitorSettings::default(), hosts: std::collections::BTreeMap::new() }
    }
}

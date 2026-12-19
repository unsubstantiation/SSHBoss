//! OS-isolated local filesystem, configuration directory, secret-vault, and
//! directory-watcher abstractions (`linux`, `windows`, and `android`).
//!
//! No crate outside `sshboss-platform` and `sshboss-tauri` may depend directly
//! on Win32, POSIX, or Android platform APIs.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sshboss_types::{FileEntry, LocalRootEntry};
use rand::TryRng;
use thiserror::Error;
use zeroize::Zeroizing;

pub mod cli_args;
pub mod url_registration;
pub mod password_vault;
pub mod password_policy;
pub mod container_cipher;
pub mod container_file;
pub mod gssapi_sys;
pub mod gui_os;
pub mod harness_os;
pub mod terminal;
pub mod watcher;

#[cfg(any(not(windows), test))]
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}


#[cfg(test)]
mod executable_file_tests {
    #[test]
    fn checks_file_type_and_executable_permissions() {
        let dir = std::env::temp_dir().join(format!("sshboss-executable-test-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("tool");
        std::fs::write(&file, b"test").unwrap();
        assert!(!super::is_executable_file(&dir));
        assert!(!super::is_executable_file(&dir.join("missing")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!super::is_executable_file(&file));
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(super::is_executable_file(&file));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Best-effort OS/distribution identifier for display-only backup metadata.
/// Linux reports the `ID` from `/etc/os-release`; other targets use Rust's OS
/// identifier. The filesystem probe lives in the platform crate, not the engine.
pub fn distribution_id() -> String {
    #[cfg(target_os = "linux")]
    if let Some(id) = linux::distribution_id() {
        return id;
    }
    std::env::consts::OS.to_string()
}

/// Whether synchronization must conservatively detect case aliases on the
/// host filesystem. This is not a complete model of filesystem-specific rules.
pub fn sync_paths_case_insensitive() -> bool {
    cfg!(windows)
}

/// Refuse names that Win32 can alias or cannot safely open. Other platforms
/// still enforce common single-component validation in the synchronization engine.
pub fn is_sync_filename_supported(name: &str) -> bool {
    if !cfg!(windows) { return true; }
    if name.ends_with(['.', ' ']) || name.contains(['<', '>', '"', '|', '?', '*']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        | "COM¹" | "COM²" | "COM³" | "LPT¹" | "LPT²" | "LPT³")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9')) {
        return false;
    }
    true
}

#[cfg(unix)]
mod unix_fs;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
use linux as sys;

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
use windows as sys;

pub mod android;
#[cfg(target_os = "android")]
use android as sys;

/// Join one already-validated provider name onto a SAF document URI. This is
/// the only place that builds the `document/` segment layout.
pub use android::host::append_saf_child_uri;

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
mod fallback_unix {
    use std::path::{Path, PathBuf};

    use sshboss_types::LocalRootEntry;

    // Unix hosts outside the named backends still get the audited owner-only
    // file and no-follow mechanics. Directory sync below intentionally remains
    // a refusal: this fallback does not claim durability it cannot verify.
    #[cfg(unix)]
    pub use crate::unix_fs::{
        atomic_replace, create_exclusive_private_file, create_fifo, create_private_file,
        ensure_private_dir, file_identity, format_permissions, open_private_temp_file,
        open_regular_file_no_follow, set_mode,
    };

    #[cfg(not(unix))]
    use std::fs::{File, OpenOptions};
    #[cfg(not(unix))]
    use std::io::Write;
    #[cfg(not(unix))]
    use crate::PlatformError;

    pub fn default_config_dir() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(".config")
            .join("sshboss")
    }

    pub fn list_roots() -> Vec<LocalRootEntry> {
        vec![LocalRootEntry {
            path: "/".to_string(),
            label: "/".to_string(),
            kind: "posix".to_string(),
            read_only: false,
        }]
    }

    #[cfg(not(unix))]
    pub fn format_permissions(_meta: &std::fs::Metadata) -> String {
        String::new()
    }

    #[cfg(not(unix))]
    pub fn set_mode(_path: &Path, _mode: u32) -> Result<(), PlatformError> {
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn open_private_temp_file(path: &Path) -> Result<File, PlatformError> {
        Ok(OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?)
    }

    #[cfg(not(unix))]
    pub fn create_exclusive_private_file(path: &Path, content: &[u8]) -> Result<(), PlatformError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    PlatformError::AlreadyExists(path.display().to_string())
                } else {
                    PlatformError::Io(err)
                }
            })?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn sync_directory(_path: &Path) -> Result<(), crate::PlatformError> {
        Err(crate::PlatformError::Unsupported(
            "Directory durability is not implemented on this platform".to_string(),
        ))
    }

    #[cfg(not(unix))]
    pub fn atomic_replace(temp_path: &Path, target_path: &Path) -> Result<(), PlatformError> {
        std::fs::rename(temp_path, target_path)?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn open_regular_file_no_follow(path: &Path) -> Option<File> {
        let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return None;
        }
        Some(file)
    }

    #[cfg(not(unix))]
    pub fn file_identity(_file: &File, _pin: bool) -> Option<((u64, u64, u64), Option<File>)> {
        None
    }

    #[cfg(not(unix))]
    pub fn create_private_file(path: &Path) -> Result<File, PlatformError> {
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?)
    }

    #[cfg(not(unix))]
    pub fn create_fifo(_path: &Path) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "no FIFO on this platform".to_string(),
        ))
    }

    pub fn ssh_agent_missing_reason() -> Option<&'static str> {
        None
    }

    pub async fn connect_ssh_agent() -> Result<Option<Box<dyn crate::AsyncStream>>, crate::PlatformError> {
        Ok(None)
    }
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
use fallback_unix as sys;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const MASTER_KEY_LEN: usize = 32;

/// User-facing reason reported when SSH agent authentication fails on a
/// platform that has no agent at all. Linux and Windows builds probe for an
/// agent socket instead, so they report no static reason.
pub const SSH_AGENT_MISSING_MESSAGE: &str = "SSH agent authentication is not available on Android: the platform has no agent. Use a private key file instead.";

/// Largest single document the granted-folder policy allows (64 MiB). Reads and
/// writes stream across the bridge in 1 MiB (`SAF_CHUNK_BYTES`) chunks when
/// supported (`readUriChunk`, `beginWriteUri`, `appendUriChunk`), while callers
/// keep this explicit per-document bound via `stat` before staging or publishing
/// and refuse larger documents naming the cap and the app-storage workaround.
pub const MAX_SAF_DOCUMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Names the document, its size and the bridge cap when a file is too large
/// to cross into or out of a granted folder. Every refusal that enforces
/// `MAX_SAF_DOCUMENT_BYTES` uses this sentence so the cap reads the same
/// from copies, transfers and synchronization.
pub fn saf_document_too_large(name: &str, size: u64) -> String {
    format!(
        "'{name}' is larger than a granted folder can carry ({} bytes; maximum 64 MiB per file). Move it to app storage first.",
        size
    )
}

/// Names a granted document in a message a person has to act on.
///
/// A provider chooses its own document ids. Shared storage happens to use the
/// path (`primary:Download/report.pdf`), so a URI leaf reads like a file name;
/// Drive and most third-party providers hand out an opaque token
/// (`1a2B3c4D…`) that appears nowhere in the folder the user is looking at,
/// and the URI carries it percent-encoded on top of that. A refusal built from
/// the URI leaf therefore names something the reader cannot find.
///
/// `reported` is the display name the provider itself gave - a `FileEntry`
/// from `stat_uri` or `list_tree` - and it wins whenever it is usable. A name
/// carrying a control character is not: it reaches a log line or a dialog, and
/// a provider is not trusted to keep either readable, so the decoded URI leaf
/// is used instead. `parse_saf_document_uri` refuses control characters in
/// every decoded segment, which makes that fallback safe.
pub fn saf_display_name(reported: &str, uri: &str) -> String {
    let reported = reported.trim();
    if !reported.is_empty() && !reported.chars().any(char::is_control) {
        return reported.to_string();
    }
    let decoded = parse_saf_document_uri(uri).map(|parsed| parsed.leaf_name()).unwrap_or_default();
    if decoded.is_empty() { uri.to_string() } else { decoded }
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("Filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Target file already exists: {0}")]
    AlreadyExists(String),
    #[error("Unsupported local URI or path: {0}")]
    UnsupportedUri(String),
    #[error("Secret vault error: {0}")]
    SecretVault(String),
    #[error("Directory watcher error: {0}")]
    Watch(String),
    #[error("Not supported on this platform: {0}")]
    Unsupported(String),
    /// The platform supports the operation but withholds it from this process
    /// or account until a requirement is met. Kept apart from [`Self::Unsupported`]
    /// because "not supported on this platform" tells a user to give up, while
    /// this tells them what to change.
    #[error("Operating system requirement: {0}")]
    Requirement(String),
}

/// Bidirectional async byte stream (e.g. Unix `SSH_AUTH_SOCK`, Windows
/// `\\.\pipe\openssh-ssh-agent`, or an in-memory duplex channel) usable by
/// platform-neutral protocol crates without exposing OS socket types.
pub trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

/// Connects to the host OS SSH agent if one is reachable (`SSH_AUTH_SOCK` on
/// Linux, `\\.\pipe\openssh-ssh-agent` on Windows, `None` on Android).
pub async fn connect_system_ssh_agent() -> Result<Option<Box<dyn AsyncStream>>, PlatformError> {
    sys::connect_ssh_agent().await
}

/// Platform-neutral local filesystem contract consumed by the transfer engine,
/// synchronizer, CLI, and Commander UI.
pub trait LocalFs: Send + Sync {
    fn list_roots(&self) -> Result<Vec<LocalRootEntry>, PlatformError>;
    fn list_dir(&self, path: &str) -> Result<Vec<FileEntry>, PlatformError>;
    fn stat(&self, path: &str) -> Result<FileEntry, PlatformError>;
    fn mkdir_all(&self, path: &str) -> Result<(), PlatformError>;
    fn remove_file(&self, path: &str) -> Result<(), PlatformError>;
    fn remove_dir_all(&self, path: &str) -> Result<(), PlatformError>;
    fn rename(&self, from: &str, to: &str) -> Result<(), PlatformError>;
    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, PlatformError>;
    fn write_bytes_atomic(&self, path: &str, data: &[u8]) -> Result<(), PlatformError>;
    fn set_mtime(&self, path: &str, mtime: i64) -> Result<(), PlatformError>;
    fn set_permissions_mode(&self, path: &str, mode: u32) -> Result<(), PlatformError>;

    /// Streams `source` (`content://` or OS path) into `dest_path` without holding
    /// the entire file in memory when backed by a chunked SAF bridge.
    fn stage_to_file(&self, source: &str, dest_path: &Path) -> Result<u64, PlatformError> {
        let bytes = self.read_bytes(source)?;
        if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest_path, &bytes)?;
        Ok(bytes.len() as u64)
    }

    /// Streams `staged_path` into `dest` (`content://` or OS path) without holding
    /// the entire file in memory when backed by a chunked SAF bridge.
    fn publish_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError> {
        let bytes = std::fs::read(staged_path)?;
        self.write_bytes_atomic(dest, &bytes)?;
        Ok(bytes.len() as u64)
    }

    /// Whether this filesystem can stream chunked appends into a granted
    /// `content://` document (`begin_write_uri` + `append_uri_chunk`).
    fn supports_saf_append(&self) -> bool {
        false
    }

    /// Appends `staged_path` onto `dest` (`content://` or OS path) in bounded
    /// chunks without truncating an existing destination or buffering the file
    /// in memory. Creates `dest` if it does not exist yet.
    fn append_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError> {
        if dest.starts_with("content://") {
            return Err(PlatformError::Unsupported(format!(
                "Chunked SAF append is not implemented by this bridge for '{dest}'"
            )));
        }
        let mut src = std::fs::File::open(staged_path)?;
        let target = Path::new(dest);
        if let Ok(meta) = std::fs::symlink_metadata(target) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(PlatformError::Unsupported(format!(
                    "Cannot append to non-file '{dest}'"
                )));
            }
        } else if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(target)?;
        let written = std::io::copy(&mut src, &mut out)?;
        out.sync_all()?;
        Ok(written)
    }

    /// Copies a single regular file between any two `LocalFs` paths (`content://` or OS)
    /// in bounded chunks.
    fn copy_streamed(&self, source: &str, dest: &str) -> Result<u64, PlatformError> {
        let bytes = self.read_bytes(source)?;
        self.write_bytes_atomic(dest, &bytes)?;
        Ok(bytes.len() as u64)
    }
}

/// Optional storage override for the decoded session INI. `Unhandled` keeps
/// the legacy filesystem implementation; handled backends must fail closed.
pub enum SessionIniRead {
    Unhandled,
    Missing,
    Plaintext(Zeroizing<String>),
}

/// Optional virtual storage for a domain-separated protected file.
pub enum ProtectedFileRead {
    Unhandled,
    Missing,
    Plaintext(Zeroizing<Vec<u8>>),
}

/// Material referenced by a saved session and resolved by its vault backend.
#[derive(Clone, Copy)]
pub enum VaultMaterialKind { SshPrivate, SshPublic, Tls }

pub enum VaultMaterialRead {
    Unhandled,
    Missing,
    Plaintext(Zeroizing<Vec<u8>>),
}

/// Public SSH key metadata returned by a vault backend.
pub struct VaultSshKeyInfo {
    pub id: String,
    pub label: String,
}

pub struct VaultSshKeyImport {
    pub id: String,
    pub label: String,
    pub deduplicated: bool,
}

/// Borrowed material staged for one atomic session-store update. Callers retain
/// ownership of sensitive bytes and should zeroize them after use.
pub enum VaultMaterialImport<'a> {
    Ssh { id: &'a str, private: &'a [u8], label: &'a str, public_key: &'a str },
    Tls { id: &'a str, data: &'a [u8] },
    PublicKey { id: &'a str, public_key: &'a str },
}

/// Compare and replace a protected domain as part of the session transaction.
/// `expected` is None only when the record was absent at the snapshot.
pub struct VaultProtectedChange<'a> {
    pub domain: &'a str,
    pub expected: Option<&'a [u8]>,
    pub value: &'a [u8],
}

/// Metadata for one logical category within an encrypted application container.
pub struct ContainerCleanupEntry {
    pub id: String,
    pub exists: bool,
    pub bytes: usize,
}

/// Platform-neutral `sessions.key` master-key vault. The key file itself is an
/// owner-only private file; secrecy comes from the password wrap (`SSHBVLT1`),
/// which is the only wrapping on every build.
pub trait SecretVault: Send + Sync {
    fn load_master_key(&self, config_dir: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError>;
    fn load_or_create_master_key(&self, config_dir: &Path) -> Result<Zeroizing<[u8; 32]>, PlatformError>;
    /// Backends may store session INI in an authenticated container instead of
    /// `sessions.ini`. A handled write must be atomic and refuse locked access.
    fn read_session_ini(&self, _config_dir: &Path) -> Result<SessionIniRead, PlatformError> {
        Ok(SessionIniRead::Unhandled)
    }
    fn write_session_ini(&self, _config_dir: &Path, _text: &str) -> Result<bool, PlatformError> {
        Ok(false)
    }
    /// True only if session/material updates can be published as one transaction.
    fn supports_session_material_transactions(&self) -> bool { false }
    /// The old full-backup codec operates on separate files. Virtual storage
    /// backends must opt out until a compatible backup/restore exists.
    fn supports_legacy_full_backup(&self) -> bool { true }
    /// Atomically publish sessions and new referenced material, or return false
    /// without side effects when unsupported. Errors must not trigger fallback.
    fn write_session_ini_with_materials(&self, _config_dir: &Path, _text: &str, _materials: &[VaultMaterialImport<'_>], _protected: &[VaultProtectedChange<'_>]) -> Result<bool, PlatformError> {
        Ok(false)
    }
    /// A handled backend must authenticate data, preserve domain separation,
    /// validate the requested location and fail closed when locked.
    fn read_protected_file(&self, _path: &Path, _domain: &str) -> Result<ProtectedFileRead, PlatformError> {
        Ok(ProtectedFileRead::Unhandled)
    }
    fn write_protected_file(&self, _path: &Path, _domain: &str, _value: &[u8]) -> Result<bool, PlatformError> {
        Ok(false)
    }
    /// Remove a virtual protected record. A backend returning false has not
    /// handled the request; errors must never trigger a filesystem fallback.
    fn remove_protected_file(&self, _path: &Path, _domain: &str) -> Result<bool, PlatformError> { Ok(false) }
    /// Enumerate a supported class of protected records, without exposing data.
    /// None means this backend does not handle the class.
    fn list_protected_domains(&self, _config_dir: &Path, _prefix: &str) -> Result<Option<Vec<String>>, PlatformError> { Ok(None) }
    /// List and atomically remove supported logical cleanup categories.
    /// None means the backend does not implement container cleanup.
    fn container_cleanup_catalog(&self, _config_dir: &Path) -> Result<Option<Vec<ContainerCleanupEntry>>, PlatformError> { Ok(None) }
    fn container_cleanup(&self, _config_dir: &Path, _ids: &[String]) -> Result<Option<Vec<ContainerCleanupEntry>>, PlatformError> { Ok(None) }
    /// Export a validated container snapshot in memory. Implementations must
    /// retain device-local recovery records; callers must protect the snapshot
    /// immediately with the portable backup envelope.
    fn export_container_snapshot(&self, _config_dir: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> { Ok(None) }
    /// Atomically recheck and publish a reviewed portable-category restore.
    /// `incoming` is private decrypted document data and must never be sent to
    /// an untrusted client; `choices` is a JSON category-choice map. A false
    /// return means unsupported, not permission for an unsafe fallback. The
    /// caller excludes configuration activity. A backend must invalidate its
    /// unlocked session if publication may have occurred but durability could
    /// not be confirmed; callers must inspect after an error before retrying.
    fn publish_portable_restore(&self, _config_dir: &Path, _incoming: &[u8], _revision: &str, _choices: &[u8]) -> Result<bool, PlatformError> { Ok(false) }
    /// Reject export destinations that would overwrite live container state or its lock.
    fn validate_container_export_destination(&self, _path: &Path) -> Result<(), PlatformError> { Ok(()) }
    /// Optional virtual key-material lookup; handled backends must not fall
    /// back to unrelated filesystem material for missing or locked entries.
    fn read_vault_material(&self, _config_dir: &Path, _kind: VaultMaterialKind, _id: &str) -> Result<VaultMaterialRead, PlatformError> {
        Ok(VaultMaterialRead::Unhandled)
    }
    /// None means the legacy filesystem implementation must handle the call.
    fn list_vault_ssh_keys(&self, _config_dir: &Path) -> Result<Option<Vec<VaultSshKeyInfo>>, PlatformError> { Ok(None) }
    /// IDs of public-only keys, excluding public halves of private keys.
    fn list_vault_public_keys(&self, _config_dir: &Path) -> Result<Option<Vec<String>>, PlatformError> { Ok(None) }
    fn import_vault_ssh_key(&self, _config_dir: &Path, _id: &str, _private: &[u8], _label: &str, _public: &str) -> Result<Option<VaultSshKeyImport>, PlatformError> { Ok(None) }
    /// Some(false) indicates a handled request whose key was not found.
    fn delete_vault_ssh_key(&self, _config_dir: &Path, _id: &str) -> Result<Option<bool>, PlatformError> { Ok(None) }
    /// The local password vault protects the entire session store, not just secrets.
    fn protects_session_store(&self) -> bool { false }
    fn seal_session_store(&self, _plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::SecretVault("This vault cannot encrypt session metadata".into()))
    }
    fn open_session_store(&self, _encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(PlatformError::SecretVault("Unlock the local vault to read encrypted sessions".into()))
    }
}

/// Vault lifecycle used by the Commander service. Implementations may keep a
/// derived key while unlocked but must never retain the supplied password.
pub trait ServiceSecretVault: SecretVault {
    fn status(&self, config_dir: &Path) -> Result<&'static str, PlatformError>;
    fn unlock_or_setup(&self, config_dir: &Path, password: &str, legacy: &dyn SecretVault) -> Result<(), PlatformError>;
    fn lock(&self) -> Result<(), PlatformError>;
    /// Inspect only under an authenticated, exclusively locked container session.
    fn inspect_container_stages(&self, _config_dir: &Path) -> Result<Vec<container_file::ContainerStageCandidate>, PlatformError> {
        Err(PlatformError::Unsupported("Vault stage recovery is not supported by this vault".into()))
    }
    /// Remove only a specifically named, freshly verified duplicate stage.
    fn remove_container_duplicate_stage(&self, _config_dir: &Path, _name: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Vault stage recovery is not supported by this vault".into()))
    }
    /// Atomically re-encrypt a supported unlocked vault. Unsupported backends
    /// must not fall back to another storage format.
    fn change_password(&self, _config_dir: &Path, _current: &str, _new: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Changing this vault password is not supported".into()))
    }
    fn seal_local_blob(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        self.seal_session_store(plaintext)
    }
    fn open_local_blob(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        self.open_session_store(encrypted)
    }
}

#[derive(Default)]
pub struct NativeLocalFs {
    /// Android Storage Access Framework bridge. On every other platform this is
    /// `None`, but the field and the `content://` paths below exist everywhere so
    /// the same code can be unit-tested against a mock bridge on a desktop host.
    saf: Option<std::sync::Arc<dyn android::SafBridge>>,
}

impl NativeLocalFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Local filesystem that can also reach user-granted SAF document trees.
    pub fn with_saf(saf: std::sync::Arc<dyn android::SafBridge>) -> Self {
        Self { saf: Some(saf) }
    }

    /// The registered SAF bridge, if the shell installed one.
    pub fn saf_bridge(&self) -> Option<&std::sync::Arc<dyn android::SafBridge>> {
        self.saf.as_ref()
    }
}

/// A `content://` tree or document URI split into the pieces `DocumentsContract`
/// needs: the authority, the granted tree id, and the document ids below it.
///
/// Only the URI structure is inspected here - never the decoded path segments -
/// so a document id that happens to contain `/` or `:` cannot be mistaken for a
/// traversal, and a name is always passed to the bridge as a single component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafDocumentPath<'a> {
    pub authority: &'a str,
    /// The granted tree id, as it appears after `/tree/` (`primary:Documents`).
    pub tree: &'a str,
    /// Document ids below the tree, outermost first.
    pub documents: Vec<&'a str>,
}

impl<'a> SafDocumentPath<'a> {
    /// The URI of the granted tree itself.
    pub fn tree_uri(&self) -> String {
        format!("content://{}/tree/{}", self.authority, self.tree)
    }

    /// The URI of the directory holding this document, or the tree when the
    /// URI names the tree itself.
    pub fn parent_uri(&self) -> String {
        let mut uri = self.tree_uri();
        for document in self.documents.iter().take(self.documents.len().saturating_sub(1)) {
            uri.push_str("/document/");
            uri.push_str(document);
        }
        uri
    }

    /// The URI's own leaf: a document id, or the tree id for a bare tree URI.
    pub fn leaf(&self) -> &'a str {
        self.documents.last().copied().unwrap_or(self.tree)
    }

    /// The leaf name with Android's `%XX` escapes resolved (`primary%3ADocs`).
    pub fn leaf_name(&self) -> String {
        percent_decode(self.leaf())
    }
}

/// Escapes URI-reserved characters (`%`, `?`, `#`, `/`) in a single SAF child
/// display name so appending `/document/<encoded>` preserves literal `%XX`,
/// `?`, and `#` characters across `Uri.parse` and `percent_decode`.
pub fn encode_saf_segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            '/' => out.push_str("%2F"),
            _ => out.push(ch),
        }
    }
    out
}

fn saf_segment_has_dot_traversal(decoded: &str) -> bool {
    decoded.is_empty()
        || decoded.chars().any(char::is_control)
        || decoded
            .split(['/', '\\', ':'])
            .any(|part| part == "." || part == "..")
}

/// Parses `content://authority/tree/<tree>[/document/<id>[/document/<id>...]]`.
pub fn parse_saf_document_uri(uri: &str) -> Result<SafDocumentPath<'_>, PlatformError> {
    let unsupported = || PlatformError::UnsupportedUri(uri.to_string());
    if uri.contains('\0')
        || uri.contains('?')
        || uri.contains('#')
        || uri.chars().any(char::is_control)
    {
        return Err(unsupported());
    }
    let rest = uri.strip_prefix("content://").ok_or_else(unsupported)?;
    let (authority, path) = rest.split_once('/').ok_or_else(unsupported)?;
    if authority.is_empty() || authority == "." || authority == ".." {
        return Err(unsupported());
    }
    let tree_and_rest = path.strip_prefix("tree/").ok_or_else(unsupported)?;
    let (tree, tail) = match tree_and_rest.split_once('/') {
        Some((tree, tail)) => (tree, tail),
        None => (tree_and_rest, ""),
    };
    if tree.is_empty() || saf_segment_has_dot_traversal(&percent_decode(tree)) {
        return Err(unsupported());
    }
    let mut documents = Vec::new();
    if !tail.is_empty() {
        let document = tail.strip_prefix("document/").ok_or_else(unsupported)?;
        for segment in document.split("/document/") {
            if segment.is_empty() || saf_segment_has_dot_traversal(&percent_decode(segment)) {
                return Err(unsupported());
            }
            documents.push(segment);
        }
    }
    Ok(SafDocumentPath { authority, tree, documents })
}

fn saf_mkdir_all(bridge: &dyn android::SafBridge, path: &str) -> Result<(), PlatformError> {
    let parsed = parse_saf_document_uri(path)?;
    // The bridge creates one directory below a parent, so walk from the granted
    // tree down. An intermediate directory is created once, never twice, and an
    // existing one is accepted by the bridge.
    let mut parent = parsed.tree_uri();
    for document in &parsed.documents {
        let name = percent_decode(document);
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        parent = bridge.mkdir_uri(&parent, &name)?;
    }
    Ok(())
}

fn saf_write_bytes(
    bridge: &dyn android::SafBridge,
    path: &str,
    data: &[u8],
) -> Result<(), PlatformError> {
    let parsed = parse_saf_document_uri(path)?;
    if parsed.documents.is_empty() {
        // A granted tree is a directory; writing over it would replace a whole
        // subtree with one file.
        return Err(PlatformError::UnsupportedUri(path.to_string()));
    }
    let name = parsed.leaf_name();
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(PlatformError::UnsupportedUri(path.to_string()));
    }
    bridge.write_uri_bytes(&parsed.parent_uri(), &name, data)?;
    Ok(())
}

fn saf_rename(
    bridge: &dyn android::SafBridge,
    from: &str,
    to: &str,
) -> Result<(), PlatformError> {
    let parsed = parse_saf_document_uri(from)?;
    if parsed.documents.is_empty() {
        return Err(PlatformError::UnsupportedUri(from.to_string()));
    }
    if to.is_empty()
        || to.starts_with("content://")
        || to.contains('/')
        || to.contains('\\')
        || to.chars().any(char::is_control)
        || to == "."
        || to == ".."
    {
        return Err(PlatformError::UnsupportedUri(to.to_string()));
    }
    bridge.rename_uri(from, to)?;
    Ok(())
}

/// Decodes `%XX` escapes in place, leaving bytes that are not a complete escape
/// untouched. This is the workspace's one percent-decoder: WebDAV paths, PuTTY
/// import names, service query strings and SAF document ids all decode through
/// it so a malformed escape cannot behave differently per caller.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (
                (bytes[index + 1] as char).to_digit(16),
                (bytes[index + 2] as char).to_digit(16),
            ) {
                out.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn resolve_os_path(path: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        windows::to_extended_length_path(Path::new(path))
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from(path)
    }
}

fn entry_from_symlink_meta(
    name: String,
    full_path: &Path,
    meta: &std::fs::Metadata,
) -> FileEntry {
    let file_type = meta.file_type();
    let is_symlink = file_type.is_symlink();
    let (is_dir, broken_link, effective_size) = if is_symlink {
        match std::fs::metadata(full_path) {
            Ok(target_meta) => {
                let dir = target_meta.is_dir();
                (dir, false, if dir { 0 } else { target_meta.len() })
            }
            Err(_) => (false, true, 0),
        }
    } else {
        let dir = file_type.is_dir();
        (dir, false, if dir { 0 } else { meta.len() })
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    #[cfg(unix)]
    let (owner, group) = {
        use std::os::unix::fs::MetadataExt;
        (Some(meta.uid().to_string()), Some(meta.gid().to_string()))
    };
    #[cfg(not(unix))]
    let (owner, group) = (None, None);
    FileEntry {
        name,
        size: effective_size,
        is_dir,
        is_symlink,
        broken_link,
        date: if mtime > 0 {
            gui_os::format_listing_date(mtime)
        } else {
            String::new()
        },
        mtime,
        permissions: sys::format_permissions(meta),
        owner,
        group,
    }
}

impl LocalFs for NativeLocalFs {
    fn list_roots(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
        // Each target collects its own roots and tree grants; a grant the
        // shell cannot enumerate is left out rather than hiding the roots that
        // did resolve.
        #[cfg(target_os = "android")]
        {
            sys::list_roots(self.saf.as_deref())
        }
        #[cfg(not(target_os = "android"))]
        {
            // Only a host with a SAF bridge (a test on a desktop) can have
            // granted trees on top of its own filesystem roots.
            let mut roots = sys::list_roots();
            if let Some(bridge) = self.saf.as_deref() {
                roots.extend(bridge.granted_trees()?);
            }
            Ok(roots)
        }
    }

    fn list_dir(&self, path: &str) -> Result<Vec<FileEntry>, PlatformError> {
        if path.starts_with("content://") {
            let _ = parse_saf_document_uri(path)?;
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.list_tree(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }

        let resolved = resolve_os_path(path);
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&resolved)? {
            let item = item?;
            let item_path = item.path();
            let meta = std::fs::symlink_metadata(&item_path)?;
            let name = item.file_name().to_string_lossy().into_owned();
            entries.push(entry_from_symlink_meta(name, &item_path, &meta));
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn stat(&self, path: &str) -> Result<FileEntry, PlatformError> {
        if path.starts_with("content://") {
            let _ = parse_saf_document_uri(path)?;
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.stat_uri(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        let resolved = resolve_os_path(path);
        let meta = std::fs::symlink_metadata(&resolved)?;
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string());
        Ok(entry_from_symlink_meta(name, &resolved, &meta))
    }

    fn mkdir_all(&self, path: &str) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            if let Some(bridge) = self.saf.as_deref() {
                return saf_mkdir_all(bridge, path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        std::fs::create_dir_all(resolve_os_path(path))?;
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            let parsed = parse_saf_document_uri(path)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(path.to_string()));
            }
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.delete_uri(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        let resolved = resolve_os_path(path);
        #[cfg(windows)]
        {
            match std::fs::remove_file(&resolved) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if std::fs::symlink_metadata(&resolved)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                    {
                        std::fs::remove_dir(&resolved)?;
                        return Ok(());
                    }
                    return Err(err.into());
                }
            }
        }
        #[cfg(not(windows))]
        {
            std::fs::remove_file(resolved)?;
            Ok(())
        }
    }

    fn remove_dir_all(&self, path: &str) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            let parsed = parse_saf_document_uri(path)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(path.to_string()));
            }
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.delete_uri(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        std::fs::remove_dir_all(resolve_os_path(path))?;
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), PlatformError> {
        if from.starts_with("content://") || to.starts_with("content://") {
            if let Some(bridge) = self.saf.as_deref() {
                return saf_rename(bridge, from, to);
            }
            return Err(PlatformError::UnsupportedUri(from.to_string()));
        }
        sys::atomic_replace(Path::new(from), Path::new(to))
    }

    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, PlatformError> {
        if path.starts_with("content://") {
            let parsed = parse_saf_document_uri(path)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(path.to_string()));
            }
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.read_uri_bytes(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        Ok(std::fs::read(resolve_os_path(path))?)
    }

    fn write_bytes_atomic(&self, path: &str, data: &[u8]) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            // A SAF document has no pathname to rename onto, so the bridge
            // writes the bytes itself instead of stage-then-rename.
            if let Some(bridge) = self.saf.as_deref() {
                return saf_write_bytes(bridge, path, data);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        let target = Path::new(path);
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(
            ".{}.tmp.{}.{}",
            target
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default(),
            std::process::id(),
            seq
        );
        let temp_path = parent.join(temp_name);
        {
            let mut f = std::fs::File::create(resolve_os_path(&temp_path.to_string_lossy()))?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        if let Err(err) = sys::atomic_replace(&temp_path, target) {
            let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
            return Err(err);
        }
        Ok(())
    }

    fn set_mtime(&self, path: &str, mtime: i64) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            // `DocumentsContract` has no last-modified column the caller can
            // write, so preserving a timestamp fails loudly instead of
            // reporting a transfer as complete when it was not preserved.
            return Err(PlatformError::UnsupportedUri(
                "Timestamps cannot be set on a granted Android folder.".to_string(),
            ));
        }
        let target = resolve_os_path(path);
        let file = terminal::open_path_for_set_times(&target)?;
        let times = std::fs::FileTimes::new()
            .set_modified(terminal::system_time_from_unix_secs(mtime));
        file.set_times(times)?;
        Ok(())
    }

    fn set_permissions_mode(&self, path: &str, mode: u32) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            return Err(PlatformError::UnsupportedUri(
                "POSIX permissions do not exist on a granted Android folder.".to_string(),
            ));
        }
        sys::set_mode(Path::new(path), mode)
    }

    fn stage_to_file(&self, source: &str, dest_path: &Path) -> Result<u64, PlatformError> {
        if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
        }
        if source.starts_with("content://") {
            let parsed = parse_saf_document_uri(source)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(source.to_string()));
            }
            let Some(bridge) = self.saf.as_deref() else {
                return Err(PlatformError::UnsupportedUri(source.to_string()));
            };
            let mut out = sys::open_private_temp_file(&resolve_os_path(&dest_path.to_string_lossy()))?;
            let mut offset = 0u64;
            loop {
                let chunk = bridge.read_uri_chunk(source, offset, android::SAF_CHUNK_BYTES)?;
                if chunk.is_empty() {
                    break;
                }
                out.write_all(&chunk)?;
                let len = chunk.len();
                offset = offset.saturating_add(len as u64);
                if len < android::SAF_CHUNK_BYTES {
                    break;
                }
            }
            out.sync_all()?;
            return Ok(offset);
        }
        let mut src = std::fs::File::open(resolve_os_path(source))?;
        let mut out = sys::open_private_temp_file(&resolve_os_path(&dest_path.to_string_lossy()))?;
        let written = std::io::copy(&mut src, &mut out)?;
        out.sync_all()?;
        Ok(written)
    }

    fn publish_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError> {
        if dest.starts_with("content://") {
            let Some(bridge) = self.saf.as_deref() else {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            };
            if !bridge.supports_chunked_write() {
                let bytes = std::fs::read(resolve_os_path(&staged_path.to_string_lossy()))?;
                saf_write_bytes(bridge, dest, &bytes)?;
                return Ok(bytes.len() as u64);
            }
            let parsed = parse_saf_document_uri(dest)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            }
            let name = parsed.leaf_name();
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            }
            // The stage is opened before the destination is created. Opening a
            // granted document for writing truncates it - that is what the
            // provider's `"wt"` output stream does - so a stage that is missing
            // or unreadable has to fail while the destination still holds the
            // bytes it held before this download was attempted.
            let mut src = std::fs::File::open(resolve_os_path(&staged_path.to_string_lossy()))?;
            let target_uri = bridge.begin_write_uri(&parsed.parent_uri(), &name)?;
            let mut buf = vec![0u8; android::SAF_CHUNK_BYTES];
            let mut total = 0u64;
            loop {
                use std::io::Read as _;
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bridge.append_uri_chunk(&target_uri, &buf[..n])?;
                total = total.saturating_add(n as u64);
            }
            return Ok(total);
        }
        let mut src = std::fs::File::open(resolve_os_path(&staged_path.to_string_lossy()))?;
        let target = Path::new(dest);
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(
            ".{}.tmp.{}.{}",
            target.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(),
            std::process::id(),
            seq
        ));
        let written = {
            let mut out = std::fs::File::create(resolve_os_path(&temp_path.to_string_lossy()))?;
            let w = std::io::copy(&mut src, &mut out)?;
            out.sync_all()?;
            w
        };
        if let Err(err) = sys::atomic_replace(&temp_path, target) {
            let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
            return Err(err);
        }
        Ok(written)
    }

    fn supports_saf_append(&self) -> bool {
        self.saf
            .as_deref()
            .is_some_and(|bridge| bridge.supports_chunked_write())
    }

    fn append_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError> {
        if dest.starts_with("content://") {
            let Some(bridge) = self.saf.as_deref() else {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            };
            if !bridge.supports_chunked_write() {
                return Err(PlatformError::Unsupported(format!(
                    "Chunked SAF append is not implemented by this bridge for '{dest}'"
                )));
            }
            let parsed = parse_saf_document_uri(dest)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            }
            let name = parsed.leaf_name();
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            }
            // Open and inspect the stage before touching the provider so a
            // missing or non-regular stage never creates an empty document.
            let resolved_stage = resolve_os_path(&staged_path.to_string_lossy());
            let stage_meta = std::fs::symlink_metadata(&resolved_stage)?;
            if stage_meta.file_type().is_symlink() || !stage_meta.is_file() {
                return Err(PlatformError::Unsupported(format!(
                    "Cannot append non-regular staged file '{}'",
                    staged_path.display()
                )));
            }
            let src_len = stage_meta.len();
            let mut src = std::fs::File::open(&resolved_stage)?;

            let target_uri = match bridge.stat_uri(dest) {
                Ok(existing) => {
                    if existing.is_dir || existing.is_symlink {
                        return Err(PlatformError::Unsupported(format!(
                            "Cannot append to non-file '{dest}'"
                        )));
                    }
                    let combined = existing.size.saturating_add(src_len);
                    if combined > MAX_SAF_DOCUMENT_BYTES {
                        let label = saf_display_name(&existing.name, dest);
                        return Err(PlatformError::Unsupported(saf_document_too_large(
                            &label, combined,
                        )));
                    }
                    dest.to_string()
                }
                Err(stat_err) => {
                    // Distinguish a genuinely missing child from a revoked
                    // grant or an unreadable existing child by listing the
                    // parent first; never call `begin_write_uri` (`"wt"`) when
                    // the parent already lists `name`.
                    let children = bridge.list_tree(&parsed.parent_uri())?;
                    if children.iter().any(|entry| entry.name == name) {
                        return Err(stat_err);
                    }
                    if src_len > MAX_SAF_DOCUMENT_BYTES {
                        return Err(PlatformError::Unsupported(saf_document_too_large(
                            &name, src_len,
                        )));
                    }
                    bridge.begin_write_uri(&parsed.parent_uri(), &name)?
                }
            };

            let mut buf = vec![0u8; android::SAF_CHUNK_BYTES];
            let mut total = 0u64;
            loop {
                use std::io::Read as _;
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bridge.append_uri_chunk(&target_uri, &buf[..n])?;
                total = total.saturating_add(n as u64);
            }
            return Ok(total);
        }

        let resolved_stage = resolve_os_path(&staged_path.to_string_lossy());
        let stage_meta = std::fs::symlink_metadata(&resolved_stage)?;
        if stage_meta.file_type().is_symlink() || !stage_meta.is_file() {
            return Err(PlatformError::Unsupported(format!(
                "Cannot append non-regular staged file '{}'",
                staged_path.display()
            )));
        }
        let mut src = std::fs::File::open(&resolved_stage)?;
        let resolved_dest = resolve_os_path(dest);
        if let Ok(meta) = std::fs::symlink_metadata(&resolved_dest) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(PlatformError::Unsupported(format!(
                    "Cannot append to non-file '{dest}'"
                )));
            }
        } else if let Some(parent) = Path::new(&resolved_dest)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&resolved_dest)?;
        let written = std::io::copy(&mut src, &mut out)?;
        out.sync_all()?;
        Ok(written)
    }

    fn copy_streamed(&self, source: &str, dest: &str) -> Result<u64, PlatformError> {
        if !source.starts_with("content://") && !dest.starts_with("content://") {
            return self.publish_from_file(Path::new(source), dest);
        }
        let Some(bridge) = self.saf.as_deref() else {
            return Err(PlatformError::UnsupportedUri(
                if source.starts_with("content://") { source } else { dest }.to_string(),
            ));
        };
        if dest.starts_with("content://") && !bridge.supports_chunked_write() {
            let bytes = self.read_bytes(source)?;
            self.write_bytes_atomic(dest, &bytes)?;
            return Ok(bytes.len() as u64);
        }
        if source.starts_with("content://") && !dest.starts_with("content://") {
            let target = Path::new(dest);
            let parent = target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_path = parent.join(format!(
                ".{}.tmp.{}.{}",
                target.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(),
                std::process::id(),
                seq
            ));
            let written = self.stage_to_file(source, &temp_path)?;
            if let Err(err) = sys::atomic_replace(&temp_path, target) {
                let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
                return Err(err);
            }
            return Ok(written);
        }
        if !source.starts_with("content://") && dest.starts_with("content://") {
            return self.publish_from_file(Path::new(source), dest);
        }
        let parsed_src = parse_saf_document_uri(source)?;
        if parsed_src.documents.is_empty() {
            return Err(PlatformError::UnsupportedUri(source.to_string()));
        }
        let parsed = parse_saf_document_uri(dest)?;
        if parsed.documents.is_empty() {
            return Err(PlatformError::UnsupportedUri(dest.to_string()));
        }
        let name = parsed.leaf_name();
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(PlatformError::UnsupportedUri(dest.to_string()));
        }
        // The source's first chunk is read before the destination is created,
        // because opening a granted document for writing truncates it. A source
        // that was deleted, whose grant was revoked or whose provider simply
        // refuses the read therefore fails the copy while the destination still
        // holds the bytes it held before, instead of leaving an empty document
        // where the copy was meant to land.
        let first = bridge.read_uri_chunk(source, 0, android::SAF_CHUNK_BYTES)?;
        let target_uri = bridge.begin_write_uri(&parsed.parent_uri(), &name)?;
        let mut offset = 0u64;
        if !first.is_empty() {
            bridge.append_uri_chunk(&target_uri, &first)?;
            offset = first.len() as u64;
        }
        if first.len() < android::SAF_CHUNK_BYTES {
            return Ok(offset);
        }
        loop {
            let chunk = bridge.read_uri_chunk(source, offset, android::SAF_CHUNK_BYTES)?;
            if chunk.is_empty() {
                break;
            }
            bridge.append_uri_chunk(&target_uri, &chunk)?;
            let len = chunk.len();
            offset = offset.saturating_add(len as u64);
            if len < android::SAF_CHUNK_BYTES {
                break;
            }
        }
        Ok(offset)
    }
}

/// Static reason a platform reports when it has no SSH agent to ask, or
/// `None` when the build probes for an agent socket instead.
pub fn ssh_agent_missing_reason() -> Option<&'static str> {
    sys::ssh_agent_missing_reason()
}

/// Default per-user configuration directory (`~/.config/sshboss` on Linux,
/// `%APPDATA%\SSHBoss` on Windows, app-private `config` on Android).
pub fn default_config_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("SSHBOSS_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_dir);
    }
    sys::default_config_dir()
}

/// Alias used by `CommanderService` for the active per-user config directory.
pub fn config_dir() -> PathBuf {
    default_config_dir()
}

/// Whether a process identifier is still live; used to reap private per-process
/// key material left behind by an unclean shutdown.
pub fn process_is_running(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    { return windows::process_is_running(pid); }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    { return Path::new("/proc").join(pid.to_string()).exists(); }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
    { let _ = pid; true }
}

/// Atomically writes sensitive configuration files (`sessions.ini`,
/// `sessions.key`, `sshhostkeys`) with owner-only permissions.
pub fn write_private_file_atomic(target: &Path, content: &[u8]) -> Result<(), PlatformError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    sys::ensure_private_dir(parent)?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sshboss".to_string());
    let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut file = sys::open_private_temp_file(&temp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
    }

    if let Err(err) = sys::atomic_replace(&temp_path, target) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    Ok(())
}

/// Atomically writes a sensitive file (such as an encrypted backup export)
/// with owner-only (`0600` / owner-only DACL) file permissions into an
/// arbitrary user directory WITHOUT altering the parent directory's existing
/// permissions or Windows DACL.
pub fn write_owner_only_file_atomic(target: &Path, content: &[u8]) -> Result<(), PlatformError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sshboss".to_string());
    let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut file = sys::open_private_temp_file(&resolve_os_path(&temp_path.to_string_lossy()))?;
        file.write_all(content)?;
        file.sync_all()?;
    }

    if let Err(err) = sys::atomic_replace(&temp_path, target) {
        let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
        return Err(err);
    }
    Ok(())
}

/// Atomically replaces `target_path` with `temp_path` on the same filesystem
/// (handling Windows `MOVEFILE_REPLACE_EXISTING` and extended-length paths).
pub fn atomic_replace_file(temp_path: &Path, target_path: &Path) -> Result<(), PlatformError> {
    sys::atomic_replace(temp_path, target_path)
}

/// Publishes `source` at `target` when, and only when, nothing exists there.
///
/// Publication happens on the destination's filesystem, so a crash leaves
/// either no file or the whole file - never a half-written one - and a
/// concurrent actor that created `target` first is reported as
/// [`PlatformError::AlreadyExists`] instead of being overwritten.
///
/// The no-replace move is the one primitive: a hard link is not. A link fails
/// on filesystems that do not support them (FAT, some network shares) and on
/// Android's own storage, where they are unavailable by policy, and the
/// fallback that would replace the destination is exactly what must not
/// happen. `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows,
/// `renameat2(RENAME_NOREPLACE)` on Linux and Android, and `renamex_np` on
/// macOS all answer `EEXIST`/`ERROR_ALREADY_EXISTS` for an occupied name and
/// never replace it.
pub fn publish_no_replace(source: &Path, target: &Path) -> Result<(), PlatformError> {
    match gui_os::rename_no_replace(source, target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(PlatformError::AlreadyExists(target.display().to_string()))
        }
        Err(error) => Err(PlatformError::Io(error)),
    }
}

/// Creates `path` (and missing parent directories) with owner-only (`0700` on Unix) permissions.
pub fn create_private_dir(path: &Path) -> Result<(), PlatformError> {
    sys::ensure_private_dir(path)
}

/// Flush directory metadata for durable rename/create/delete ordering.
/// Fails closed on filesystems or platforms that cannot provide this barrier.
pub fn sync_directory(path: &Path) -> Result<(), PlatformError> {
    sys::sync_directory(path)
}

/// Creates a brand-new owner-only file (`O_CREAT | O_EXCL`, `0600` on Unix),
/// refusing to overwrite an existing file (used by `ConvertPpkToOpenSsh`).
pub fn write_exclusive_private_file(target: &Path, content: &[u8]) -> Result<(), PlatformError> {
    sys::create_exclusive_private_file(target, content)
}

/// Opens an existing file for read/write that the caller locks or truncates,
/// refusing symbolic links, reparse points, special files, and files that are
/// hard-linked more than once. `None` means "not a private, ordinary file".
pub fn open_private_file_no_follow(target: &Path) -> Result<std::fs::File, PlatformError> {
    sys::open_regular_file_no_follow(target)
        .ok_or_else(|| PlatformError::Io(std::io::Error::other(
            "not an ordinary, singly-linked file")))
}

/// Opaque identity of an opened file on its volume (`dev` + `ino` on Unix,
/// volume serial + 64-bit file index on Windows), used to verify a pathname
/// still names the exact file that was opened earlier before unlinking it.
/// On Unix a cloned descriptor is retained so `st_ino` cannot be recycled
/// if the pathname is unlinked and recreated while the caller works.
#[derive(Debug)]
pub struct FileIdentity {
    id: (u64, u64, u64),
    _pin: Option<std::fs::File>,
}

/// Captures the volume-and-inode identity of an already-opened [`std::fs::File`].
pub fn file_identity(file: &std::fs::File) -> Option<FileIdentity> {
    let (id, _pin) = sys::file_identity(file, true)?;
    Some(FileIdentity { id, _pin })
}

/// Removes `target` only when it is still an ordinary, singly-linked file
/// with the same [`FileIdentity`] as `expected` (sparing a symlink or a
/// replacement created at the pathname after the original handle closed).
pub fn remove_private_file_if_same(target: &Path, expected: FileIdentity) {
    let matches = match sys::open_regular_file_no_follow(target) {
        Some(current) => sys::file_identity(&current, false).map(|(id, _)| id) == Some(expected.id),
        None => false,
    };
    drop(expected);
    if matches {
        let _ = std::fs::remove_file(target);
    }
}

/// Creates a brand-new owner-only file (`0600` on Unix) for content the caller
/// writes and locks itself; unlike `write_exclusive_private_file` the handle
/// stays open, so the caller keeps an exclusive `flock` for its lifetime.
pub fn create_private_file(target: &Path) -> Result<std::fs::File, PlatformError> {
    sys::create_private_file(target)
}

/// An advisory, interprocess exclusive lock for one configuration directory.
/// The persistent lock file must never be renamed or unlinked: all cooperating
/// processes must lock the same file for the full duration of their access.
/// This does not protect against older clients or arbitrary external writers.
pub struct ConfigDirectoryLock {
    file: std::fs::File,
    root: PathBuf,
}

impl Drop for ConfigDirectoryLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl ConfigDirectoryLock {
    /// Try to acquire the lock without waiting. Dropping the returned guard,
    /// including on normal process termination, releases the OS lock. The OS
    /// also releases it if the process is killed.
    pub fn try_acquire(config_dir: &Path) -> Result<Self, PlatformError> {
        Self::acquire(config_dir, false)
    }

    /// Do not alter permissions of an existing configuration directory.
    pub fn try_acquire_preserving_directory(config_dir: &Path) -> Result<Self, PlatformError> {
        Self::acquire(config_dir, true)
    }

    fn acquire(config_dir: &Path, preserve_directory: bool) -> Result<Self, PlatformError> {
        if preserve_directory && config_dir.is_dir() {
            // In particular this may be the application directory.
        } else {
            create_private_dir(config_dir)?;
        }
        let path = config_dir.join(".configuration.lock");
        let file = match std::fs::symlink_metadata(&path) {
            Ok(_) => open_private_file_no_follow(&path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match create_private_file(&path) {
                    Ok(file) => file,
                    // Another cooperating process may create it first.
                    Err(PlatformError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => open_private_file_no_follow(&path)?,
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(PlatformError::Io(e)),
        };
        file.try_lock().map_err(|error| PlatformError::Io(std::io::Error::other(
            format!("Cannot acquire configuration directory lock: {error}"))))?;
        let root = std::fs::canonicalize(config_dir).map_err(PlatformError::Io)?;
        Ok(Self { file, root })
    }

    /// Check that this guard was acquired for this configuration directory.
    pub fn covers_directory(&self, config_dir: &Path) -> bool {
        std::fs::canonicalize(config_dir).is_ok_and(|path| path == self.root)
    }
}

/// Whether another process currently holds the configuration-directory lock
/// file at `lock_path`. Opens the persistent lock file and tries the same
/// advisory lock `ConfigDirectoryLock` takes; a held lock reports `true`.
pub fn config_lock_held(lock_path: &Path) -> Result<bool, PlatformError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(PlatformError::Io)?;
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(PlatformError::Io(e)),
    }
}

const INSTANCE_IPC_FILE: &str = ".instance-ipc";

/// What one automation request may carry, and the wire cap that covers its
/// base64 expansion. Both are enforced on each side: the client refuses to
/// send more, the server stops reading at the wire cap.
pub const AUTOMATION_MAX_REQUEST: usize = 1 << 20;
const AUTOMATION_MAX_WIRE: usize = (AUTOMATION_MAX_REQUEST / 3 + 1) * 4 + 128;

type AutomationHandler = std::sync::Arc<dyn Fn(&str) -> (u16, String) + Send + Sync>;

/// Compares two byte slices without leaking where they differ through timing.
/// The workspace's one constant-time compare: the automation-token check, the
/// vault staging dedup and the service interchange all share it.
pub fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Owner-authenticated loopback IPC listener used by the primary desktop window
/// so launching `sshboss-gui` a second time activates/restores the existing
/// window instead of failing with a configuration directory lock error.
pub struct SingleInstanceServer {
    endpoint_file: PathBuf,
    addr: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl SingleInstanceServer {
    pub fn start<F>(config_dir: &Path, on_activate: F) -> Result<Self, PlatformError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        Self::start_with_urls(config_dir, move |url| {
            if url.is_some() { return false; }
            on_activate();
            true
        })
    }

    /// Authenticated activation with an optional untrusted URL. The callback must
    /// return false if it cannot retain the URL; credentials are never written to disk.
    pub fn start_with_urls<F>(config_dir: &Path, on_activate: F) -> Result<Self, PlatformError>
    where
        F: Fn(Option<String>) -> bool + Send + Sync + 'static,
    {
        Self::start_with(config_dir, on_activate, None)
    }

    /// The same authenticated channel, plus one request/response command for
    /// local automation. `on_request` receives the envelope text the caller
    /// sent and returns the status and payload to send back; what it may reach
    /// is the service's decision, not this transport's.
    pub fn start_with_automation<F, G>(
        config_dir: &Path,
        on_activate: F,
        on_request: G,
    ) -> Result<Self, PlatformError>
    where
        F: Fn(Option<String>) -> bool + Send + Sync + 'static,
        G: Fn(&str) -> (u16, String) + Send + Sync + 'static,
    {
        let handler: AutomationHandler = std::sync::Arc::new(on_request);
        Self::start_with(config_dir, on_activate, Some(handler))
    }

    fn start_with<F>(
        config_dir: &Path,
        on_activate: F,
        on_request: Option<AutomationHandler>,
    ) -> Result<Self, PlatformError>
    where
        F: Fn(Option<String>) -> bool + Send + Sync + 'static,
    {
        create_private_dir(config_dir)?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        let mut raw_token = Zeroizing::new([0u8; 32]);
        rand::rngs::SysRng
            .try_fill_bytes(&mut *raw_token)
            .map_err(|error| PlatformError::SecretVault(format!("Secure randomness unavailable: {error}")))?;
        let token_hex = Zeroizing::new(
            raw_token
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
        let endpoint_file = config_dir.join(INSTANCE_IPC_FILE);
        let record = Zeroizing::new(format!("{addr} {}\n", token_hex.as_str()));
        write_private_file_atomic(&endpoint_file, record.as_bytes())?;

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let expected_activate = Zeroizing::new(format!("ACTIVATE {}", token_hex.as_str()));
        let expected_request = Zeroizing::new(format!("REQUEST {}", token_hex.as_str()));
        std::thread::Builder::new()
            .name("sshboss-single-instance".to_string())
            .spawn(move || {
                use std::io::{BufRead, BufReader, Read, Write as _};
                for incoming in listener.incoming() {
                    if stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        continue;
                    };
                    // A request may carry a large envelope; the cap below is what
                    // bounds the read, so the timeout only has to stop a peer that
                    // never finishes sending.
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
                    let mut line = Zeroizing::new(String::new());
                    let read_ok = {
                        let mut reader = BufReader::new((&stream).take(AUTOMATION_MAX_WIRE as u64));
                        reader.read_line(&mut line).is_ok() && line.ends_with('\n')
                    };
                    if !read_ok { continue; }
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                    let Some((command, rest)) = trimmed.split_once(' ') else { continue; };
                    let (token, encoded) = rest.split_once(' ').unwrap_or((rest, ""));
                    let expected = match command {
                        "ACTIVATE" => &expected_activate,
                        "REQUEST" => &expected_request,
                        _ => continue,
                    };
                    let auth = Zeroizing::new(format!("{command} {token}"));
                    if !constant_time_bytes_eq(auth.as_bytes(), expected.as_bytes()) { continue; }
                    if command == "REQUEST" {
                        let Some(handler) = on_request.as_ref() else {
                            // A build with no automation handler still tells a
                            // client holding the right token why, because the
                            // token already proves it is the user's own process.
                            let _ = stream.write_all(b"ERR unsupported\n");
                            let _ = stream.flush();
                            continue;
                        };
                        let Some(bytes) = BASE64.decode(encoded).ok() else {
                            let _ = stream.write_all(b"ERR bad-envelope\n");
                            let _ = stream.flush();
                            continue;
                        };
                        let Ok(envelope) = String::from_utf8(bytes) else {
                            let _ = stream.write_all(b"ERR bad-envelope\n");
                            let _ = stream.flush();
                            continue;
                        };
                        let (status, payload) = handler(&envelope);
                        let reply = Zeroizing::new(format!("OK {status} {}\n", BASE64.encode(payload.as_bytes())));
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.flush();
                        continue;
                    }
                    let url = if encoded.is_empty() { None } else {
                        let Ok(bytes) = BASE64.decode(encoded) else { continue; };
                        let Ok(value) = String::from_utf8(bytes) else { continue; };
                        if !cli_args::is_session_url(&value) { continue; }
                        Some(value)
                    };
                    if on_activate(url) {
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                    }
                }
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            endpoint_file,
            addr,
            stop,
        })
    }
}

impl Drop for SingleInstanceServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = std::fs::remove_file(&self.endpoint_file);
        let _ = std::net::TcpStream::connect_timeout(
            &self.addr,
            std::time::Duration::from_millis(50),
        );
    }
}

/// Signals an already-running primary desktop instance for `config_dir` to show
/// and focus its main window, returning `true` when the primary acknowledged.
pub fn try_signal_running_instance(config_dir: &Path) -> bool {
    try_signal_running_instance_with_url(config_dir, None)
}

/// Read the running instance's endpoint and token. The file is opened without
/// following a symlink and must already be owner-only, so a token another
/// account planted is not a token this process will use.
fn read_instance_endpoint(config_dir: &Path) -> Option<(std::net::SocketAddr, Zeroizing<String>)> {
    use std::io::Read;
    let endpoint_file = config_dir.join(INSTANCE_IPC_FILE);
    let mut file = open_private_file_no_follow(&endpoint_file).ok()?;
    let mut contents = Zeroizing::new(String::new());
    file.read_to_string(&mut contents).ok()?;
    let mut parts = contents.split_whitespace();
    let (Some(addr_str), Some(token)) = (parts.next(), parts.next()) else {
        return None;
    };
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let addr = addr_str.parse::<std::net::SocketAddr>().ok()?;
    if !addr.ip().is_loopback() {
        return None;
    }
    Some((addr, Zeroizing::new(token.to_string())))
}

/// Deliver a URL in memory over the authenticated channel, never via the endpoint file.
pub fn try_signal_running_instance_with_url(config_dir: &Path, url: Option<&str>) -> bool {
    if url.is_some_and(|value| !cli_args::is_session_url(value)) { return false; }
    use std::io::{BufRead, BufReader};
    let Some((addr, token)) = read_instance_endpoint(config_dir) else {
        return false;
    };
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(350))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(350)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(350)));
    let msg = Zeroizing::new(match url {
        Some(value) => format!("ACTIVATE {} {}\n", token.as_str(), BASE64.encode(value)),
        None => format!("ACTIVATE {}\n", token.as_str()),
    });
    if stream.write_all(msg.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    let mut reply = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut reply).is_ok() && reply.trim() == "OK"
}

/// Send one automation request to the running instance for `config_dir` and
/// return its status and payload.
///
/// This is the whole client protocol: read the endpoint file, connect to the
/// loopback address it names, present the token, send a base64 envelope, read
/// one line of status and one line of base64 payload. A wrapper in another
/// language has to do the same three things and nothing else; none of them
/// requires a build of this crate.
pub fn automation_request(config_dir: &Path, envelope: &str) -> Result<(u16, String), PlatformError> {
    use std::io::{BufRead, BufReader};
    if envelope.len() > AUTOMATION_MAX_REQUEST {
        return Err(PlatformError::Unsupported(
            "An automation request must be 1 MiB or smaller.".to_string(),
        ));
    }
    let (addr, token) = read_instance_endpoint(config_dir).ok_or_else(|| {
        PlatformError::Unsupported(
            "No running instance is published for this configuration directory.".to_string(),
        )
    })?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(350))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let wire = Zeroizing::new(format!("REQUEST {} {}\n", token.as_str(), BASE64.encode(envelope)));
    stream.write_all(wire.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let trimmed = status_line.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed == "ERR unsupported" {
        return Err(PlatformError::Unsupported(
            "This build has no automation channel.".to_string(),
        ));
    }
    if trimmed == "ERR bad-envelope" {
        return Err(PlatformError::Unsupported(
            "The instance refused the envelope as unreadable.".to_string(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("OK ") else {
        return Err(PlatformError::Unsupported(
            "The instance did not answer the automation request.".to_string(),
        ));
    };
    // The status and the payload share one line: `OK <status> <base64>`. Reading
    // a second line here would wait for a reply the server never sends, so the
    // split is the protocol, not a convenience.
    let (status_text, encoded) = rest.split_once(' ').unwrap_or((rest, ""));
    let status = status_text.parse::<u16>().map_err(|_| {
        PlatformError::Unsupported("The instance answered with a status this client cannot read.".to_string())
    })?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        PlatformError::Unsupported("The instance answered with a payload this client cannot read.".to_string())
    })?;
    let payload = String::from_utf8(bytes).map_err(|_| {
        PlatformError::Unsupported("The instance answered with a payload that is not UTF-8.".to_string())
    })?;
    Ok((status, payload))
}

/// Creates a FIFO at `target` for tests that must prove a special file is
/// refused. Only Unix can make one, so Windows reports `Unsupported` and the
/// caller skips the assertion instead of pretending the case is covered.
pub fn create_fifo_fixture(target: &Path) -> Result<(), PlatformError> {
    sys::create_fifo(target)
}

/// Legacy master-key loader: reads `sessions.key` in the formats old builds
/// wrote (raw bytes or base64). The vault itself is password-only on every
/// build — the hardware-backed wrappers were never wired and have been
/// removed rather than left as dead surface.
#[derive(Default)]
pub struct NativeSecretVault {}

impl NativeSecretVault {
    pub fn new() -> Self {
        Self::default()
    }
}

fn decode_stored_master_key(raw_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
    if raw_bytes.starts_with(b"SSHBVLT1") || raw_bytes.starts_with(b"SSHBKST1") {
        return Err(PlatformError::SecretVault(
            "sessions.key is protected by the local vault; unlock it in SSHBoss Commander first".to_string(),
        ));
    }
    if raw_bytes.len() == MASTER_KEY_LEN {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(raw_bytes);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| PlatformError::SecretVault("Invalid master key encoding".to_string()))?
        .trim();

    let decoded = Zeroizing::new(
        BASE64
            .decode(text.as_bytes())
            .map_err(|_| PlatformError::SecretVault("Invalid base64 master key".to_string()))?,
    );
    if decoded.len() != MASTER_KEY_LEN {
        return Err(PlatformError::SecretVault(
            "Invalid sessions.key length".to_string(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl SecretVault for NativeSecretVault {
    fn load_master_key(
        &self,
        config_dir: &Path,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError> {
        let key_path = config_dir.join("sessions.key");
        let raw = match std::fs::read(&key_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PlatformError::Io(err)),
        };
        let key = decode_stored_master_key(&raw)?;
        Ok(Some(key))
    }

    fn load_or_create_master_key(
        &self,
        config_dir: &Path,
    ) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        if let Some(existing) = self.load_master_key(config_dir)? {
            return Ok(existing);
        }
        let mut generated = Zeroizing::new([0u8; 32]);
        rand::rngs::SysRng
            .try_fill_bytes(&mut *generated)
            .map_err(|error| PlatformError::SecretVault(format!("Secure randomness unavailable: {error}")))?;
        let key_path = config_dir.join("sessions.key");

        // New legacy keys are plain base64: the hardware-backed wrappers were
        // never wired and have been removed, so there is nothing to wrap with.
        let encoded = format!("{}\n", BASE64.encode(*generated));
        write_private_file_atomic(&key_path, encoded.as_bytes())?;
        Ok(generated)
    }
}

#[cfg(test)]
#[path = "saf_tests.rs"]
mod tests;

/// Validates client-side automation guards (`GET` or `POST`, `/api/...` path,
/// and the `1 MiB` envelope ceiling) before opening a loopback socket, then
/// sends the authenticated request over `.instance-ipc`.
pub fn automation_send_raw(
    config_dir: &Path,
    method: &str,
    path: &str,
    body_json: Option<&str>,
) -> Result<(u16, String), PlatformError> {
    if !path.starts_with("/api/") || path.bytes().any(|b| b.is_ascii_control()) {
        return Err(PlatformError::Unsupported(
            "Automation requests address the local API only (/api/...).".to_string(),
        ));
    }
    let method_upper = method.trim().to_ascii_uppercase();
    if method_upper != "GET" && method_upper != "POST" {
        return Err(PlatformError::Unsupported(
            "An automation request must use GET or POST.".to_string(),
        ));
    }
    let body = match body_json.map(str::trim) {
        Some(text) if !text.is_empty() => text,
        _ => "null",
    };
    let escaped_path = path.replace('\\', "\\\\").replace('"', "\\\"");
    let envelope = Zeroizing::new(format!(
        "{{\"method\":\"{method_upper}\",\"path\":\"{escaped_path}\",\"body\":{body}}}"
    ));
    if envelope.len() > AUTOMATION_MAX_REQUEST {
        return Err(PlatformError::Unsupported(
            "An automation request must be 1 MiB or smaller.".to_string(),
        ));
    }
    automation_request(config_dir, &envelope)
}


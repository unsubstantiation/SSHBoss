//! Android-specific app-private filesystem paths and the Storage Access
//! Framework (`content://`) bridge contract.

#[path = "android_host.rs"]
pub mod host;

// The SAF bridge is compiled on every host so a desktop build can test the
// `content://` paths; the filesystem backend below it is Unix only.
use std::path::PathBuf;

use sshboss_types::{FileEntry, LocalRootEntry};

use crate::PlatformError;

/// Default chunk size (1 MiB) for streaming Storage Access Framework reads/writes
/// across the Android plugin bridge so multi-megabyte transfers never materialize
/// a full Base64 JSON buffer in the JVM or Rust heap.
pub const SAF_CHUNK_BYTES: usize = 1024 * 1024;

/// Reads a document from its start through `read`, which answers up to
/// `SAF_CHUNK_BYTES` at the offset it is given, and hands every chunk to
/// `write`. A chunk shorter than that is the last one. Returns the length read.
pub(crate) fn for_each_saf_chunk(
    mut read: impl FnMut(u64) -> Result<Vec<u8>, PlatformError>,
    mut write: impl FnMut(&[u8]) -> Result<(), PlatformError>,
) -> Result<u64, PlatformError> {
    let mut offset = 0u64;
    loop {
        let chunk = read(offset)?;
        if chunk.is_empty() {
            return Ok(offset);
        }
        write(&chunk)?;
        offset = offset.saturating_add(chunk.len() as u64);
        if chunk.len() < SAF_CHUNK_BYTES {
            return Ok(offset);
        }
    }
}

/// Bridge implemented by the Tauri Android plugin to enumerate and operate on
/// user-granted Storage Access Framework (`content://`) document trees without
/// leaking JNI types into shared Rust crates.
///
/// The contract below is what a `DocumentsProvider` actually offers, which is
/// considerably less than a filesystem offers. Every caller has to hold these
/// limits, because none of them can be repaired in Rust:
///
/// * **Document ids belong to the provider.** Shared storage happens to use the
///   path as the id (`primary:Download/report.pdf`), so a URI leaf looks like a
///   file name. Drive and most third-party providers hand out an opaque token
///   instead. The adapter therefore resolves a name against the provider's own
///   child listing before it builds a URI, and the URI a create returns is the
///   provider's: its shape says nothing about the name that was requested, so
///   callers must not compare the two, and user-facing messages have to name
///   the document with [`crate::saf_display_name`] rather than with a URI leaf.
/// * **A display name is not a key.** `createDocument` is free to store the
///   bytes under a different name when the requested one is taken, which is
///   what happens when a second writer creates the same name concurrently, and
///   a folder may list two entries that share one display name. Neither can be
///   addressed entry-by-entry through a name, so nothing here is exactly once
///   and no write can be reported as having landed where it was asked to.
/// * **Publication is not atomic.** `begin_write_uri` opens the destination
///   with truncation the way the provider's `"wt"` stream does, so there is no
///   point in the sequence at which a reader sees either the old document or
///   the new one and nothing in between. Callers that can choose the order read
///   the source first, so a source that fails leaves the destination alone.
/// * **Access can be withdrawn at any moment.** The user can revoke a grant
///   while an operation is in flight, and the provider can refuse a document it
///   listed a moment earlier. Every method must then return its error: an
///   implementation that answered a revoked tree with an empty listing or a
///   zero size would tell the synchronizer that the user emptied the folder,
///   and a mirror run would delete the other side to match.
/// * **Metadata is optional.** A provider may report no size, an mtime of `0`
///   for a document it has not dated, and no permissions, owner or date string,
///   because `DocumentsContract` guarantees none of them. POSIX-only attributes
///   are refused outright rather than emulated.
pub trait SafBridge: Send + Sync {
    /// Opens the system document picker and waits for the user's answer.
    ///
    /// `Ok(None)` means the user cancelled. The plugin keeps the pending
    /// activity-result callback; Rust only sees the decision.
    fn request_tree(&self) -> Result<Option<String>, PlatformError>;
    /// Every tree whose permission the app still holds, including trees granted
    /// in an earlier run, so a persisted root is still listed after a restart.
    ///
    /// A revoked tree drops out of this list. That is the only signal a caller
    /// gets: a tab opened over it keeps its URI, and the operations below are
    /// what report the withdrawal.
    fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError>;
    fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError>;
    fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError>;
    fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError>;
    /// Creates or replaces the document `name` under `parent_uri` and returns
    /// the URI the provider gave it, which is not necessarily `parent_uri` plus
    /// `name` - see the trait documentation on document ids and display names.
    fn write_uri_bytes(&self, parent_uri: &str, name: &str, data: &[u8]) -> Result<String, PlatformError>;
    /// Creates the folder `name` under `parent_uri`, or accepts the one that is
    /// already there, and returns the URI the provider gave it.
    fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError>;
    fn delete_uri(&self, uri: &str) -> Result<(), PlatformError>;
    fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError>;

    /// Reads up to `length` bytes starting at `offset` from a `content://` URI
    /// without holding the rest of the document in memory. Returning fewer
    /// than `length` bytes (or empty) signals EOF.
    fn read_uri_chunk(&self, uri: &str, offset: u64, length: usize) -> Result<Vec<u8>, PlatformError>;

    /// Creates or truncates a document under `parent_uri` and returns its URI
    /// for subsequent `append_uri_chunk` calls.
    ///
    /// The truncation is the provider's, not a choice this crate makes: opening
    /// a granted document for writing hands back an empty one. A caller that
    /// still has to find out whether its source is readable must do that first.
    fn begin_write_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        self.write_uri_bytes(parent_uri, name, &[])
    }

    /// Appends a chunk of bytes to an existing document.
    fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError>;
}

/// Bridge for staging incoming Android Share Sheet intents (`ACTION_SEND` /
/// `ACTION_SEND_MULTIPLE`).
pub trait ShareBridge: Send + Sync {
    /// Peek without consuming; paths are acknowledged only after manifest publication.
    fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError>;
    /// Session URLs staged from ACTION_VIEW intents: peeked, and acknowledged
    /// once the page has taken one for review. Defaults to nothing staged, so
    /// a desktop or a test double needs no link staging of its own.
    fn staged_link_uris(&self) -> Result<Vec<String>, PlatformError> { Ok(Vec::new()) }
    fn acknowledge_link_uris(&self, _uris: &[String]) -> Result<(), PlatformError> { Ok(()) }
    fn acknowledge_share_paths(&self, paths: &[PathBuf]) -> Result<(), PlatformError>;
    fn stage_uris(&self, uris: &[String]) -> Result<Vec<PathBuf>, PlatformError>;
    /// Allocate, populate and hand out one private outgoing-share batch.
    fn prepare_export(&self) -> Result<PathBuf, PlatformError>;
    fn stage_local_export(&self, batch: &std::path::Path, directory: &str, names: &[String]) -> Result<(), PlatformError>;
    fn open_export(&self, batch: &std::path::Path, names: &[String]) -> Result<(), PlatformError>;
    fn discard_export(&self, batch: &std::path::Path) -> Result<(), PlatformError>;
}

/// Opens a safe external URI through Android's package resolver. This is used
/// for Android RDP viewer apps and ordinary web URLs; the native
/// plugin validates the scheme and never starts a shell command.
pub trait ExternalUriBridge: Send + Sync {
    fn open_external_uri(&self, uri: &str) -> Result<(), PlatformError>;
}

/// Bridge for the Android `ForegroundService` that keeps the process alive
/// while transfers or `keepuptodate` watches are active.
pub trait ForegroundServiceBridge: Send + Sync {
    fn start(&self, title: &str, ongoing_transfers: usize) -> Result<(), PlatformError>;
    fn update_progress(&self, bytes_done: u64, bytes_total: u64) -> Result<(), PlatformError>;
    fn stop(&self) -> Result<(), PlatformError>;
    fn is_running(&self) -> bool;
}

/// Hardware-backed AES-256-GCM key wrapper (`AndroidKeyStore`) that binds the
/// application container to this device, so a copy of `sshboss.dat` cannot be
/// attacked anywhere else.
pub trait KeystoreBridge: Send + Sync {
    fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError>;
    fn unwrap_key(&self, wrapped: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, PlatformError>;
}

/// Bridge for reading and writing UTF-8 text on Android's `ClipboardManager`
/// when WebView `navigator.clipboard` access is restricted.
pub trait ClipboardBridge: Send + Sync {
    fn read_text(&self) -> Result<String, PlatformError>;
    fn write_text(&self, text: &str) -> Result<(), PlatformError>;
}

pub fn default_config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SSHBOSS_ANDROID_FILES_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("config");
    }
    user_config_base()
        .map(|base| base.join("sshboss"))
        .unwrap_or_else(|| std::env::temp_dir().join("sshboss"))
}

/// Per-user configuration base on Android: `$HOME/.config`.
pub fn user_config_base() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".config"))
}

pub fn app_files_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SSHBOSS_ANDROID_FILES_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    std::env::temp_dir().join("sshboss-files")
}

pub fn list_roots(saf: Option<&dyn SafBridge>) -> Result<Vec<LocalRootEntry>, PlatformError> {
    let app_root = app_files_dir();
    let mut roots = vec![LocalRootEntry {
        path: app_root.to_string_lossy().into_owned(),
        label: "App Storage".to_string(),
        kind: "app_private".to_string(),
        read_only: false,
    }];
    if let Some(bridge) = saf {
        roots.extend(bridge.granted_trees()?);
    }
    Ok(roots)
}

#[cfg(unix)]
pub use crate::unix_fs::{
    atomic_replace, create_exclusive_private_file, create_fifo, create_private_file,
    ensure_private_dir, file_identity, format_permissions, open_private_temp_file,
    open_regular_file_no_follow, set_mode, sync_directory,
};

pub fn ssh_agent_missing_reason() -> Option<&'static str> {
    Some(crate::SSH_AGENT_MISSING_MESSAGE)
}

pub async fn connect_ssh_agent() -> Result<Option<Box<dyn crate::AsyncStream>>, PlatformError> {
    Ok(None)
}


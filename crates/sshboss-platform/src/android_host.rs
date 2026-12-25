//! Pure-Rust Android host policy, persistence, quota/TTL staging, SAF segment
//! resolution, keystore/biometric credential framing, and notification formatting.
//!
//! Moving this logic out of `SSHBossAndroidPlugin.kt` keeps the Kotlin plugin
//! limited to thin Android framework shims (`Activity`, `Intent`, `ContentResolver`,
//! `DocumentsContract`, `FileProvider`, `BiometricPrompt`, `AndroidKeyStore`,
//! `ClipboardManager`, and `Service`), while compiling and unit-testing all
//! state machines, security invariants, and filesystem operations across Linux,
//! Windows, and Android.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sshboss_crypto::encoding::percent_decode;
use sshboss_types::{FileEntry, LocalRootEntry};
use zeroize::Zeroizing;

use super::{for_each_saf_chunk, KeystoreBridge, SafBridge, SAF_CHUNK_BYTES};
use crate::sys::{create_private_file, ensure_private_dir, set_mode};
use crate::{
    encode_saf_segment, gui_os::format_listing_date, is_saf_leaf_name, is_saf_path, parent_dir,
    parse_saf_document_uri, sync_directory, write_private_file_atomic, PlatformError,
};

/// The most one share may carry, whichever direction it goes.
pub const MAX_SHARED_BYTES: u64 = 512 * 1024 * 1024;

pub const MAX_EXPORT_FILES: usize = 32;
pub const EXPORT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

pub const MAX_SHARED_ITEMS: usize = 100;
pub const INCOMING_SHARE_TTL: Duration = Duration::from_secs(3 * 24 * 60 * 60);
pub const MAX_STAGED_LINK_LEN: usize = 8192;

pub const BIOMETRIC_MIN_ENVELOPE_BYTES: usize = 12 + 16;
pub const BIOMETRIC_MAX_ENVELOPE_BYTES: usize = 8192;
pub const KEYSTORE_IV_BYTES: usize = 12;
pub const KEYSTORE_TAG_BYTES: usize = 16;

/// The UI dispatcher used by a desktop biometric prompt. The closure is sent
/// to the window's own UI thread; the biometric operation waits on a worker,
/// never on that thread.
#[cfg(windows)]
pub type BiometricUiDispatch = Arc<
    dyn Fn(Box<dyn FnOnce() + Send + 'static>) -> Result<(), PlatformError> + Send + Sync,
>;

/// Opaque prompt context passed through the shared credential store.
///
/// Android uses the default value and keeps its existing Keystore prompt. On
/// Windows the context carries the HWND supplied by Tauri, a main-thread
/// dispatcher, and a strong window owner for the asynchronous operation's
/// lifetime. No foreground-window lookup is involved.
#[derive(Clone, Default)]
pub struct BiometricPromptContext {
    #[cfg(all(windows, feature = "desktop-biometrics"))]
    pub(crate) hwnd: Option<usize>,
    #[cfg(all(windows, feature = "desktop-biometrics"))]
    pub(crate) dispatch: Option<BiometricUiDispatch>,
    #[cfg(all(windows, feature = "desktop-biometrics"))]
    pub(crate) window_guard: Option<Arc<dyn Send + Sync>>,
    #[cfg(all(windows, feature = "desktop-biometrics"))]
    pub(crate) alive: Option<Arc<AtomicBool>>,
}

#[cfg(all(windows, feature = "desktop-biometrics"))]
impl BiometricPromptContext {
    pub fn new(
        hwnd: usize,
        dispatch: BiometricUiDispatch,
        window_guard: Arc<dyn Send + Sync>,
    ) -> Self {
        Self {
            hwnd: (hwnd != 0).then_some(hwnd),
            dispatch: Some(dispatch),
            window_guard: Some(window_guard),
            alive: Some(Arc::new(AtomicBool::new(true))),
        }
    }

    pub fn with_alive_flag(mut self, alive: Arc<AtomicBool>) -> Self {
        self.alive = Some(alive);
        self
    }
}

const PENDING_SET_HEADER: &str = "SSHBOSS-PENDING-V1";

fn random_batch_id() -> Result<String, PlatformError> {
    sshboss_crypto::random::secure_hex(16).map_err(|error| PlatformError::SecretVault(error.to_string()))
}

/// Replaces `path` with owner-only `content`, and asks the filesystem to keep
/// the new directory entry across a crash where it can.
fn write_durable_private_file(path: &Path, content: &[u8]) -> Result<(), PlatformError> {
    write_private_file_atomic(path, content)?;
    let _ = sync_directory(parent_dir(path));
    Ok(())
}

/// Adds `count` bytes to what a share carries so far, refusing to pass
/// [`MAX_SHARED_BYTES`].
fn add_shared_bytes(total: &mut u64, count: u64) -> Result<(), PlatformError> {
    *total = total.saturating_add(count);
    if *total > MAX_SHARED_BYTES {
        return Err(PlatformError::Unsupported(
            "shared files exceed the 512 MiB limit".to_string(),
        ));
    }
    Ok(())
}

/// Removes every directory below `root` last changed more than `lifetime`
/// before `now`, except those `keep` names.
fn remove_expired_batches(
    root: &Path,
    now: SystemTime,
    lifetime: Duration,
    keep: impl Fn(&Path) -> bool,
) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if keep(&path) {
            continue;
        }
        let expired = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > lifetime);
        if expired {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

// ---------------------------------------------------------------------------
// 1. External URI validation (`openExternalUri`)
// ---------------------------------------------------------------------------

/// Validates an external URI before passing it to Android's `ACTION_VIEW`
/// resolver. Allows only `http` and `https` without embedded credentials,
/// whitespace, control characters, or backslashes.
pub fn validate_external_uri(raw: &str) -> Result<(), PlatformError> {
    let invalid = || {
        PlatformError::UnsupportedUri(
            "External URI is invalid or uses an unsupported scheme".to_string(),
        )
    };
    if raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return Err(invalid());
    }
    let Some((scheme_raw, after_scheme)) = raw.split_once("://") else {
        return Err(invalid());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(invalid());
    }
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    let host_port = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, port_part)) = rest.split_once(']') else {
            return Err(invalid());
        };
        if ipv6.is_empty() || !ipv6.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.') {
            return Err(invalid());
        }
        port_part
    } else {
        let (host, port_part) = match authority.rsplit_once(':') {
            Some((h, _)) => (h, &authority[h.len()..]),
            None => (authority, ""),
        };
        if host.is_empty() || host.contains(':') {
            return Err(invalid());
        }
        port_part
    };
    if let Some(port_str) = host_port.strip_prefix(':') {
        let Ok(port) = port_str.parse::<u16>() else {
            return Err(invalid());
        };
        if port == 0 {
            return Err(invalid());
        }
    } else if !host_port.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Durable 0600 string-set persistence (replaces SharedPreferences)
// ---------------------------------------------------------------------------

struct DurableStringSet {
    path: PathBuf,
    lock: Mutex<()>,
}

impl DurableStringSet {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    fn read_unlocked(&self) -> Result<BTreeSet<String>, PlatformError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
            Err(err) => return Err(PlatformError::Io(err)),
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| PlatformError::Unsupported("Corrupted pending Android state".to_string()))?;
        let mut lines = text.lines();
        if lines.next() != Some(PENDING_SET_HEADER) {
            return Err(PlatformError::Unsupported(
                "Invalid pending Android state header".to_string(),
            ));
        }
        let mut out = BTreeSet::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let decoded = BASE64
                .decode(line)
                .map_err(|_| PlatformError::Unsupported("Corrupted pending Android entry".to_string()))?;
            let value = String::from_utf8(decoded)
                .map_err(|_| PlatformError::Unsupported("Non-UTF8 pending Android entry".to_string()))?;
            out.insert(value);
        }
        Ok(out)
    }

    fn write_unlocked(&self, entries: &BTreeSet<String>) -> Result<(), PlatformError> {
        let mut encoded = String::from(PENDING_SET_HEADER);
        encoded.push('\n');
        for entry in entries {
            encoded.push_str(&BASE64.encode(entry.as_bytes()));
            encoded.push('\n');
        }
        write_durable_private_file(&self.path, encoded.as_bytes())
    }

    fn list(&self) -> Result<Vec<String>, PlatformError> {
        let _guard = self.lock.lock().unwrap();
        Ok(self.read_unlocked()?.into_iter().collect())
    }

    fn insert_all<I, S>(&self, items: I) -> Result<(), PlatformError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let _guard = self.lock.lock().unwrap();
        let mut current = self.read_unlocked()?;
        let before = current.len();
        for item in items {
            current.insert(item.into());
        }
        if current.len() != before || !self.path.exists() {
            self.write_unlocked(&current)?;
        }
        Ok(())
    }

    fn remove_all<I, S>(&self, items: I) -> Result<(), PlatformError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let _guard = self.lock.lock().unwrap();
        let mut current = self.read_unlocked()?;
        let before = current.len();
        for item in items {
            current.remove(item.as_ref());
        }
        if current.len() != before {
            self.write_unlocked(&current)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Incoming share staging, sanitization & pending link/share stores
// ---------------------------------------------------------------------------

/// Reader for arbitrary `content://` streams granted through Android's Share
/// Sheet (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`), which need not be SAF trees.
pub trait RawContentReader: Send + Sync {
    fn display_name(&self, uri: &str) -> Result<Option<String>, PlatformError>;
    fn read_chunk(&self, uri: &str, offset: u64, length: usize) -> Result<Vec<u8>, PlatformError>;
}

/// Sanitizes an untrusted `OpenableColumns.DISPLAY_NAME` reported by a sharing
/// provider: replaces characters outside `[A-Za-z0-9._ -]` with `'_'`, caps at
/// 100 characters, trims whitespace, and defaults empty/dot names to `"shared-file"`.
pub fn sanitize_shared_filename(display_name: Option<&str>) -> String {
    let candidate = display_name.map(|raw| {
        raw.chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ' ' | '-') {
                    ch
                } else {
                    '_'
                }
            })
            .take(100)
            .collect::<String>()
            .trim()
            .to_string()
    });
    match candidate.as_deref() {
        Some(name) if !name.is_empty() && name != "." && name != ".." => name.to_string(),
        _ => "shared-file".to_string(),
    }
}

/// Bounds what an incoming `ACTION_VIEW` intent may stage for later review.
/// `sshboss_platform::cli_args::split_reviewable_session_url` decides whether
/// a staged link is actually a reviewable session URL.
pub fn validate_staged_view_uri(uri: &str) -> bool {
    let count = uri.chars().count();
    (1..=MAX_STAGED_LINK_LEN).contains(&count) && !uri.chars().any(char::is_control)
}

pub struct IncomingIntentStore {
    share_dir: PathBuf,
    pending_shares: DurableStringSet,
    pending_links: DurableStringSet,
    stage_lock: Mutex<()>,
}

impl IncomingIntentStore {
    pub fn new(data_dir: &Path, cache_dir: &Path) -> Self {
        Self {
            share_dir: cache_dir.join("incoming-shares"),
            pending_shares: DurableStringSet::new(data_dir.join(".android-incoming-shares")),
            pending_links: DurableStringSet::new(data_dir.join(".android-incoming-links")),
            stage_lock: Mutex::new(()),
        }
    }

    pub fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError> {
        Ok(self
            .pending_shares
            .list()?
            .into_iter()
            .map(PathBuf::from)
            .collect())
    }

    pub fn acknowledge_share_paths(&self, paths: &[PathBuf]) -> Result<(), PlatformError> {
        if paths.is_empty() {
            return Ok(());
        }
        let strings: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        self.pending_shares.remove_all(&strings)
    }

    pub fn staged_link_uris(&self) -> Result<Vec<String>, PlatformError> {
        self.pending_links.list()
    }

    pub fn acknowledge_link_uris(&self, uris: &[String]) -> Result<(), PlatformError> {
        if uris.is_empty() {
            return Ok(());
        }
        self.pending_links.remove_all(uris)
    }

    pub fn record_view_uris(&self, uris: &[String]) -> Result<(), PlatformError> {
        let valid: Vec<String> = uris
            .iter()
            .filter(|uri| validate_staged_view_uri(uri))
            .cloned()
            .collect();
        if valid.is_empty() {
            return Ok(());
        }
        self.pending_links.insert_all(valid)
    }

    fn sweep_stale_orphans_unlocked(&self, now: SystemTime) {
        let Ok(pending) = self.pending_shares.list() else {
            return;
        };
        let protected: BTreeSet<PathBuf> = pending
            .into_iter()
            .filter_map(|p| PathBuf::from(p).parent().map(Path::to_path_buf))
            .collect();
        remove_expired_batches(&self.share_dir, now, INCOMING_SHARE_TTL, |path| {
            protected.contains(path)
        });
    }

    /// Stages up to 100 `content://` URIs into owner-only files under
    /// `<cache_dir>/incoming-shares/<batch>/<name>` within a single 512 MiB
    /// budget, rolling back every created batch directory if any item fails.
    pub fn stage_uris(
        &self,
        uris: &[String],
        reader: &dyn RawContentReader,
    ) -> Result<Vec<PathBuf>, PlatformError> {
        self.stage_uris_at(uris, reader, SystemTime::now())
    }

    pub fn stage_uris_at(
        &self,
        uris: &[String],
        reader: &dyn RawContentReader,
        now: SystemTime,
    ) -> Result<Vec<PathBuf>, PlatformError> {
        if uris.is_empty() {
            return Err(PlatformError::SecretVault("No files shared".to_string()));
        }
        if uris.len() > MAX_SHARED_ITEMS {
            return Err(PlatformError::Unsupported(
                "a maximum of 100 shared items is supported".to_string(),
            ));
        }
        let _guard = self.stage_lock.lock().unwrap();
        ensure_private_dir(&self.share_dir)?;
        self.sweep_stale_orphans_unlocked(now);

        let mut staged = Vec::with_capacity(uris.len());
        let mut batches = Vec::with_capacity(uris.len());
        let mut total_bytes = 0u64;

        let outcome = (|| -> Result<(), PlatformError> {
            for raw in uris {
                if !is_saf_path(raw) || raw.chars().any(char::is_control) {
                    return Err(PlatformError::UnsupportedUri(
                        "only content URIs can be shared".to_string(),
                    ));
                }
                let reported = reader.display_name(raw)?;
                let name = sanitize_shared_filename(reported.as_deref());
                let batch = self.share_dir.join(random_batch_id()?);
                ensure_private_dir(&batch)?;
                batches.push(batch.clone());

                let dest = batch.join(&name);
                let mut out = create_private_file(&dest)?;
                for_each_saf_chunk(
                    |offset| reader.read_chunk(raw, offset, SAF_CHUNK_BYTES),
                    |chunk| {
                        add_shared_bytes(&mut total_bytes, chunk.len() as u64)?;
                        out.write_all(chunk).map_err(PlatformError::from)
                    },
                )?;
                out.sync_all()?;
                drop(out);
                set_mode(&dest, 0o600)?;
                staged.push(dest);
            }
            Ok(())
        })();

        if let Err(err) = outcome {
            for batch in &batches {
                let _ = std::fs::remove_dir_all(batch);
            }
            return Err(err);
        }
        Ok(staged)
    }

    /// Stages one `ACTION_SEND` / `ACTION_SEND_MULTIPLE` URI list and records
    /// the staged paths durably, rolling back the staged directories if durable
    /// recording fails.
    pub fn stage_and_record_share_intent(
        &self,
        uris: &[String],
        reader: &dyn RawContentReader,
    ) -> Result<Vec<PathBuf>, PlatformError> {
        let files = self.stage_uris(uris, reader)?;
        let strings: Vec<String> = files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        if let Err(err) = self.pending_shares.insert_all(strings) {
            for file in &files {
                if let Some(batch) = file.parent() {
                    let _ = std::fs::remove_dir_all(batch);
                }
            }
            return Err(err);
        }
        Ok(files)
    }
}

// ---------------------------------------------------------------------------
// 4. Outgoing share batch manager (`prepareExport` / `stageLocalExport` / `openExport` / `discardExport`)
// ---------------------------------------------------------------------------

/// Validates 1..=32 distinct outgoing share leaf names with no path separators,
/// colons, dot-segments, or control characters.
pub fn validate_export_names(names: &[String]) -> Result<(), PlatformError> {
    if names.is_empty() || names.len() > MAX_EXPORT_FILES {
        return Err(PlatformError::Unsupported(
            "select between 1 and 32 distinct files".to_string(),
        ));
    }
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name.as_str()) {
            return Err(PlatformError::Unsupported(
                "select between 1 and 32 distinct files".to_string(),
            ));
        }
        if !is_saf_leaf_name(name) || name.contains(['\\', ':']) {
            return Err(PlatformError::Unsupported("invalid file name".to_string()));
        }
    }
    Ok(())
}

pub fn mime_for_filename(name: &str) -> &'static str {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "log" | "conf" | "ini" | "cfg" | "pub" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "xml" | "xsd" => "application/xml",
        "yaml" | "yml" => "application/yaml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "xz" => "application/x-xz",
        "bz2" => "application/x-bzip2",
        "7z" => "application/x-7z-compressed",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "flac" => "audio/flac",
        "m4a" => "audio/mp4",
        "mp4" => "video/mp4",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "apk" => "application/vnd.android.package-archive",
        "pem" | "crt" | "cer" => "application/x-pem-file",
        _ => "application/octet-stream",
    }
}

/// Computes the chooser MIME type for a list of staged export filenames:
/// returns the single shared MIME type when all files match, or `"*/*"` when mixed.
pub fn export_mime_for_names(names: &[String]) -> &'static str {
    let mut distinct = BTreeSet::new();
    for name in names {
        distinct.insert(mime_for_filename(name));
    }
    if distinct.len() == 1 {
        distinct.into_iter().next().unwrap_or("application/octet-stream")
    } else {
        "*/*"
    }
}

pub struct OutgoingExportStore {
    export_root: PathBuf,
    app_data_dir: PathBuf,
    active: Mutex<BTreeSet<PathBuf>>,
}

impl OutgoingExportStore {
    pub fn new(cache_dir: &Path, app_data_dir: &Path) -> Self {
        Self {
            export_root: cache_dir.join("outgoing-shares"),
            app_data_dir: app_data_dir.to_path_buf(),
            active: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn cleanup_old_exports(&self) {
        self.cleanup_old_exports_at(SystemTime::now());
    }

    pub fn cleanup_old_exports_at(&self, now: SystemTime) {
        let active = self.active.lock().unwrap();
        remove_expired_batches(&self.export_root, now, EXPORT_LIFETIME, |path| {
            active.contains(path)
                || path.canonicalize().is_ok_and(|canonical| active.contains(&canonical))
        });
    }

    fn active_batch_canonical(&self, batch: &Path) -> Result<PathBuf, PlatformError> {
        let invalid = || PlatformError::Unsupported("invalid or expired share batch".to_string());
        if !batch.is_dir() {
            return Err(invalid());
        }
        let canon_root = self.export_root.canonicalize().map_err(|_| invalid())?;
        let canon_batch = batch.canonicalize().map_err(|_| invalid())?;
        if canon_batch.parent() != Some(canon_root.as_path()) {
            return Err(invalid());
        }
        let active = self.active.lock().unwrap();
        if !active.contains(&canon_batch) {
            return Err(invalid());
        }
        Ok(canon_batch)
    }

    pub fn prepare_export(&self) -> Result<PathBuf, PlatformError> {
        self.cleanup_old_exports();
        ensure_private_dir(&self.export_root)?;
        let batch = self.export_root.join(random_batch_id()?);
        ensure_private_dir(&batch)?;
        let canon = batch.canonicalize()?;
        self.active.lock().unwrap().insert(canon);
        Ok(batch)
    }

    pub fn stage_local_export(
        &self,
        batch: &Path,
        directory: &str,
        names: &[String],
        saf: Option<&dyn SafBridge>,
    ) -> Result<(), PlatformError> {
        validate_export_names(names)?;
        let canon_batch = self.active_batch_canonical(batch)?;
        let mut total = 0u64;

        for name in names {
            let dest = canon_batch.join(name);
            let mut out = create_private_file(&dest)?;
            if is_saf_path(directory) {
                parse_saf_document_uri(directory)?;
                let saf = saf.ok_or_else(|| {
                    PlatformError::UnsupportedUri("SAF bridge is not available".to_string())
                })?;
                let child_uri = append_saf_child_uri(directory, name);
                let entry = saf.stat_uri(&child_uri)?;
                if entry.is_dir {
                    return Err(PlatformError::Unsupported(
                        "only files can be shared".to_string(),
                    ));
                }
                for_each_saf_chunk(
                    |offset| saf.read_uri_chunk(&child_uri, offset, SAF_CHUNK_BYTES),
                    |chunk| {
                        add_shared_bytes(&mut total, chunk.len() as u64)?;
                        out.write_all(chunk).map_err(PlatformError::from)
                    },
                )?;
            } else {
                let refused = || {
                    PlatformError::Unsupported(
                        "only regular files in app storage can be shared".to_string(),
                    )
                };
                let app_root = self.app_data_dir.canonicalize().map_err(|_| refused())?;
                let source = Path::new(directory).join(name);
                if !std::fs::symlink_metadata(&source).is_ok_and(|meta| meta.is_file()) {
                    return Err(refused());
                }
                let canon_src = source.canonicalize().map_err(|_| refused())?;
                if !canon_src.starts_with(&app_root) {
                    return Err(refused());
                }
                let mut src = std::fs::File::open(&canon_src)?;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let count = src.read(&mut buf)?;
                    if count == 0 {
                        break;
                    }
                    add_shared_bytes(&mut total, count as u64)?;
                    out.write_all(&buf[..count])?;
                }
            }
            out.sync_all()?;
        }
        Ok(())
    }

    pub fn discard_export(&self, batch: &Path) -> Result<(), PlatformError> {
        let canon_batch = self.active_batch_canonical(batch)?;
        let _ = std::fs::remove_dir_all(&canon_batch);
        self.active.lock().unwrap().remove(&canon_batch);
        Ok(())
    }

    pub fn open_export_with<F>(
        &self,
        batch: &Path,
        names: &[String],
        launch_chooser: F,
    ) -> Result<(), PlatformError>
    where
        F: FnOnce(&[PathBuf], &str) -> Result<(), PlatformError>,
    {
        validate_export_names(names)?;
        let canon_batch = self.active_batch_canonical(batch)?;
        let mut files = Vec::with_capacity(names.len());
        let mut total = 0u64;
        for name in names {
            let refused =
                || PlatformError::Unsupported("a staged file is missing or invalid".to_string());
            let candidate = canon_batch.join(name);
            let meta = std::fs::symlink_metadata(&candidate).map_err(|_| refused())?;
            if !meta.is_file() {
                return Err(refused());
            }
            let canon_file = candidate.canonicalize().map_err(|_| refused())?;
            if canon_file.parent() != Some(canon_batch.as_path()) {
                return Err(refused());
            }
            add_shared_bytes(&mut total, meta.len())?;
            files.push(canon_file);
        }
        let mime = export_mime_for_names(names);
        launch_chooser(&files, mime)?;
        if let Ok(handle) = crate::terminal::open_path_for_set_times(&canon_batch) {
            let _ = handle.set_times(std::fs::FileTimes::new().set_modified(SystemTime::now()));
        }
        self.active.lock().unwrap().remove(&canon_batch);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 5. SAF segment resolution, entry formatting, and chunked SafBridge adapter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSafGrant {
    pub tree_uri: String,
    pub tree_doc_id: String,
    pub display_name: Option<String>,
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSafMetadata {
    pub doc_id: String,
    pub display_name: Option<String>,
    pub size: u64,
    pub is_dir: bool,
    pub mtime_secs: i64,
}

/// Minimal Android `DocumentsContract` / `ContentResolver` primitives. All URI
/// validation, child-name-to-document-ID resolution, collision checks, sorting,
/// date formatting, and multi-chunk streaming run in Rust on top of this trait.
pub trait RawSafProvider: Send + Sync {
    fn pick_tree(&self) -> Result<Option<String>, PlatformError>;
    fn persisted_grants(&self) -> Result<Vec<RawSafGrant>, PlatformError>;
    fn list_children(
        &self,
        tree_uri: &str,
        parent_doc_id: &str,
    ) -> Result<Vec<RawSafMetadata>, PlatformError>;
    fn stat_doc(&self, tree_uri: &str, doc_id: &str) -> Result<RawSafMetadata, PlatformError>;
    fn read_doc_chunk(
        &self,
        tree_uri: &str,
        doc_id: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, PlatformError>;
    fn create_or_truncate_doc(
        &self,
        tree_uri: &str,
        parent_doc_id: &str,
        existing_doc_id: Option<&str>,
        name: &str,
    ) -> Result<String, PlatformError>;
    fn append_doc_chunk(
        &self,
        tree_uri: &str,
        doc_id: &str,
        data: &[u8],
    ) -> Result<(), PlatformError>;
    fn create_dir_doc(
        &self,
        tree_uri: &str,
        parent_doc_id: &str,
        name: &str,
    ) -> Result<String, PlatformError>;
    fn delete_doc(&self, tree_uri: &str, doc_id: &str) -> Result<(), PlatformError>;
    fn rename_doc(
        &self,
        tree_uri: &str,
        doc_id: &str,
        new_name: &str,
    ) -> Result<String, PlatformError>;
}

pub fn append_saf_child_uri(parent_uri: &str, name: &str) -> String {
    format!(
        "{}/document/{}",
        parent_uri.trim_end_matches('/'),
        encode_saf_segment(name)
    )
}

fn validate_saf_leaf_name(name: &str) -> Result<(), PlatformError> {
    if !is_saf_leaf_name(name) {
        return Err(PlatformError::UnsupportedUri(format!(
            "Invalid SAF document name: {name:?}"
        )));
    }
    Ok(())
}

fn to_saf_file_entry(meta: RawSafMetadata) -> FileEntry {
    let fallback = meta
        .doc_id
        .rsplit(['/', ':'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("document")
        .to_string();
    let name = meta
        .display_name
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    let mtime = meta.mtime_secs.max(0);
    FileEntry {
        name,
        size: if meta.is_dir { 0 } else { meta.size },
        is_dir: meta.is_dir,
        is_symlink: false,
        broken_link: false,
        date: if mtime > 0 {
            format_listing_date(mtime)
        } else {
            String::new()
        },
        mtime,
        permissions: String::new(),
        owner: None,
        group: None,
    }
}

/// Resolves a structured `content://<authority>/tree/<grant>[/document/<seg>...]`
/// URI to `(tree_uri, provider_document_id)` by walking one directory listing
/// at a time from the granted tree root.
///
/// Exact `doc_id` matches win (shared-storage providers where the document ID
/// is `primary:Download/report.pdf`), falling back to the first matching
/// `display_name` (opaque providers such as Google Drive). Descendant opaque IDs
/// are never accepted directly without appearing in their parent's listing,
/// preserving the folder boundary.
pub fn resolve_saf_document_id(
    uri: &str,
    provider: &dyn RawSafProvider,
) -> Result<(String, String), PlatformError> {
    let parsed = parse_saf_document_uri(uri)?;
    let tree_uri = parsed.tree_uri();
    let grant_id = percent_decode(parsed.tree);
    if parsed.documents.is_empty() {
        return Ok((tree_uri, grant_id));
    }
    let mut current = grant_id.clone();
    for (idx, segment) in parsed.documents.iter().enumerate() {
        let wanted = percent_decode(segment);
        let children = provider.list_children(&tree_uri, &current)?;
        let mut found: Option<String> = None;
        for child in children {
            if child.doc_id == wanted {
                found = Some(child.doc_id);
                break;
            }
            if found.is_none() && child.display_name.as_deref() == Some(wanted.as_str()) {
                found = Some(child.doc_id);
            }
        }
        if let Some(resolved) = found {
            current = resolved;
        } else if idx == 0 && wanted == grant_id {
            // `DocumentsContract.buildDocumentUriUsingTree(treeUri, grantId)`
            // encodes the root document as `/tree/<grantId>/document/<grantId>`.
            current = grant_id.clone();
        } else {
            return Err(PlatformError::UnsupportedUri(format!(
                "no document named {wanted} in this folder"
            )));
        }
    }
    Ok((tree_uri, current))
}

pub struct SafProviderAdapter<P> {
    provider: Arc<P>,
}

impl<P: RawSafProvider> SafProviderAdapter<P> {
    pub fn new(provider: Arc<P>) -> Self {
        Self { provider }
    }
}

impl<P: RawSafProvider> SafBridge for SafProviderAdapter<P> {
    fn request_tree(&self) -> Result<Option<String>, PlatformError> {
        self.provider.pick_tree()
    }

    fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
        let grants = self.provider.persisted_grants()?;
        let mut out = Vec::with_capacity(grants.len());
        for grant in grants {
            let label = grant
                .display_name
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    parse_saf_document_uri(&grant.tree_uri)
                        .ok()
                        .map(|p| p.leaf_name())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| "Shared folder".to_string());
            out.push(LocalRootEntry {
                path: grant.tree_uri,
                label: format!("{label} (SAF)"),
                kind: "saf_tree".to_string(),
                read_only: !grant.writable,
            });
        }
        Ok(out)
    }

    fn list_tree(&self, uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
        let (tree_uri, parent_doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        let children = self.provider.list_children(&tree_uri, &parent_doc_id)?;
        let mut entries: Vec<FileEntry> = children.into_iter().map(to_saf_file_entry).collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError> {
        let (tree_uri, doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        let meta = self.provider.stat_doc(&tree_uri, &doc_id)?;
        Ok(to_saf_file_entry(meta))
    }

    fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
        let (tree_uri, doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        let mut out = Vec::new();
        for_each_saf_chunk(
            |offset| self.provider.read_doc_chunk(&tree_uri, &doc_id, offset, SAF_CHUNK_BYTES),
            |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        Ok(out)
    }

    fn read_uri_chunk(
        &self,
        uri: &str,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, PlatformError> {
        let want = length.min(4 * 1024 * 1024);
        let (tree_uri, doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        if want == 0 {
            return Ok(Vec::new());
        }
        self.provider.read_doc_chunk(&tree_uri, &doc_id, offset, want)
    }

    fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
        let (tree_uri, doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        if !data.is_empty() {
            self.provider.append_doc_chunk(&tree_uri, &doc_id, data)?;
        }
        Ok(())
    }

    fn write_uri_bytes(
        &self,
        parent_uri: &str,
        name: &str,
        data: &[u8],
    ) -> Result<String, PlatformError> {
        validate_saf_leaf_name(name)?;
        let (tree_uri, parent_doc_id) = resolve_saf_document_id(parent_uri, &*self.provider)?;
        let children = self.provider.list_children(&tree_uri, &parent_doc_id)?;
        let existing = children
            .into_iter()
            .find(|c| c.display_name.as_deref() == Some(name));
        if existing.as_ref().is_some_and(|c| c.is_dir) {
            return Err(PlatformError::Unsupported(
                "a folder already has that name".to_string(),
            ));
        }
        let doc_id = self.provider.create_or_truncate_doc(
            &tree_uri,
            &parent_doc_id,
            existing.as_ref().map(|c| c.doc_id.as_str()),
            name,
        )?;
        for chunk in data.chunks(SAF_CHUNK_BYTES) {
            self.provider.append_doc_chunk(&tree_uri, &doc_id, chunk)?;
        }
        Ok(append_saf_child_uri(parent_uri, name))
    }

    fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        validate_saf_leaf_name(name)?;
        let (tree_uri, parent_doc_id) = resolve_saf_document_id(parent_uri, &*self.provider)?;
        let children = self.provider.list_children(&tree_uri, &parent_doc_id)?;
        if let Some(existing) = children
            .into_iter()
            .find(|c| c.display_name.as_deref() == Some(name))
        {
            if !existing.is_dir {
                return Err(PlatformError::Unsupported(
                    "an item already has that name".to_string(),
                ));
            }
        } else {
            self.provider
                .create_dir_doc(&tree_uri, &parent_doc_id, name)?;
        }
        Ok(append_saf_child_uri(parent_uri, name))
    }

    fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
        let (tree_uri, doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        self.provider.delete_doc(&tree_uri, &doc_id)
    }

    fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
        validate_saf_leaf_name(new_name)?;
        let parsed = parse_saf_document_uri(uri)?;
        let (tree_uri, doc_id) = resolve_saf_document_id(uri, &*self.provider)?;
        self.provider.rename_doc(&tree_uri, &doc_id, new_name)?;
        Ok(append_saf_child_uri(&parsed.parent_uri(), new_name))
    }
}

// ---------------------------------------------------------------------------
// 6. Biometric credential store (`no_backup/biometric-vault-v1`)
// ---------------------------------------------------------------------------

pub trait RawBiometricCipher: Send + Sync {
    fn is_available(&self) -> Result<bool, PlatformError>;
    fn encrypt_with_prompt(&self, plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), PlatformError>;
    fn decrypt_with_prompt(
        &self,
        iv: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError>;
    fn delete_key(&self) -> Result<(), PlatformError>;

    /// Context-aware variants default to the original Android/Keystore path.
    /// Desktop ciphers override only the operations that need a native window.
    fn is_available_with_context(
        &self,
        _context: &BiometricPromptContext,
    ) -> Result<bool, PlatformError> {
        self.is_available()
    }

    fn encrypt_with_prompt_context(
        &self,
        plaintext: &[u8],
        _context: &BiometricPromptContext,
    ) -> Result<([u8; 12], Vec<u8>), PlatformError> {
        self.encrypt_with_prompt(plaintext)
    }

    fn decrypt_with_prompt_context(
        &self,
        iv: &[u8; 12],
        ciphertext: &[u8],
        _context: &BiometricPromptContext,
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        self.decrypt_with_prompt(iv, ciphertext)
    }
}

pub struct BiometricCredentialStore {
    credential_file: PathBuf,
    busy: AtomicBool,
}

struct BusyReset<'a>(&'a AtomicBool);
impl Drop for BusyReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl BiometricCredentialStore {
    pub fn new(no_backup_dir: &Path) -> Self {
        Self {
            credential_file: no_backup_dir.join("biometric-vault-v1"),
            busy: AtomicBool::new(false),
        }
    }

    fn acquire_busy(&self) -> Result<BusyReset<'_>, PlatformError> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(PlatformError::SecretVault(
                "A biometric operation is in progress".to_string(),
            ));
        }
        Ok(BusyReset(&self.busy))
    }

    fn credential_error() -> PlatformError {
        PlatformError::SecretVault(
            "Biometric credential unavailable; use your vault password".to_string(),
        )
    }

    /// Validate an existing destination without following a link or accepting
    /// a hard-linked file. Re-enrollment may replace a valid private envelope,
    /// but must never write through an attacker-selected pathname.
    fn validate_credential_target(&self) -> Result<(), PlatformError> {
        match std::fs::symlink_metadata(&self.credential_file) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(Self::credential_error());
                }
                let file = crate::open_private_file_no_follow(&self.credential_file)
                    .map_err(|_| Self::credential_error())?;
                drop(file);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Self::credential_error()),
        }
    }

    fn remove_credential_file(&self) -> Result<(), PlatformError> {
        match std::fs::symlink_metadata(&self.credential_file) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(Self::credential_error());
                }
                let file = crate::open_private_file_no_follow(&self.credential_file)
                    .map_err(|_| Self::credential_error())?;
                let identity = crate::file_identity(&file).ok_or_else(Self::credential_error)?;
                drop(file);
                crate::remove_private_file_if_same(&self.credential_file, identity);
                match std::fs::symlink_metadata(&self.credential_file) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let _ = crate::sync_directory(crate::parent_dir(&self.credential_file));
                        Ok(())
                    }
                    Ok(_) => Err(Self::credential_error()),
                    Err(_) => Err(Self::credential_error()),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Self::credential_error()),
        }
    }

    pub fn status(&self, cipher: &dyn RawBiometricCipher) -> (bool, bool) {
        self.status_with_context(cipher, &BiometricPromptContext::default())
    }

    pub fn status_with_context(
        &self,
        cipher: &dyn RawBiometricCipher,
        context: &BiometricPromptContext,
    ) -> (bool, bool) {
        let available = cipher.is_available_with_context(context).unwrap_or(false);
        // Do not follow a symlink, FIFO, or multiply-linked file when deciding
        // whether enrollment exists. Status is advisory; unlock repeats all
        // checks on the opened descriptor and caps the read.
        let enabled = crate::open_private_file_no_follow(&self.credential_file).is_ok();
        (available, enabled)
    }

    pub fn enroll(
        &self,
        password: &str,
        cipher: &dyn RawBiometricCipher,
    ) -> Result<(), PlatformError> {
        self.enroll_with_context(password, cipher, &BiometricPromptContext::default())
    }

    pub fn enroll_with_context(
        &self,
        password: &str,
        cipher: &dyn RawBiometricCipher,
        context: &BiometricPromptContext,
    ) -> Result<(), PlatformError> {
        let _busy = self.acquire_busy()?;
        self.validate_credential_target()?;
        if !cipher.is_available_with_context(context).unwrap_or(false) {
            return Err(PlatformError::SecretVault(
                "Strong biometrics are unavailable; use your vault password".to_string(),
            ));
        }
        let pt = Zeroizing::new(password.as_bytes().to_vec());
        let (iv, ct) = cipher.encrypt_with_prompt_context(&pt, context)?;
        let total_len = iv.len() + ct.len();
        if ct.len() < KEYSTORE_TAG_BYTES || !(BIOMETRIC_MIN_ENVELOPE_BYTES..=BIOMETRIC_MAX_ENVELOPE_BYTES).contains(&total_len) {
            return Err(PlatformError::SecretVault(
                "Biometric credential unavailable; use your vault password".to_string(),
            ));
        }
        let mut envelope = Vec::with_capacity(total_len);
        envelope.extend_from_slice(&iv);
        envelope.extend_from_slice(&ct);
        write_durable_private_file(&self.credential_file, &envelope)
    }

    pub fn unlock(
        &self,
        cipher: &dyn RawBiometricCipher,
    ) -> Result<Zeroizing<String>, PlatformError> {
        self.unlock_with_context(cipher, &BiometricPromptContext::default())
    }

    pub fn unlock_with_context(
        &self,
        cipher: &dyn RawBiometricCipher,
        context: &BiometricPromptContext,
    ) -> Result<Zeroizing<String>, PlatformError> {
        let _busy = self.acquire_busy()?;
        if !cipher.is_available_with_context(context).unwrap_or(false) {
            return Err(PlatformError::SecretVault(
                "Strong biometrics are unavailable; use your vault password".to_string(),
            ));
        }
        let mut file = crate::open_private_file_no_follow(&self.credential_file).map_err(|_| {
            PlatformError::SecretVault(
                "Biometric credential unavailable; use your vault password".to_string(),
            )
        })?;
        let wrapped = crate::read_capped(&mut file, BIOMETRIC_MAX_ENVELOPE_BYTES)
            .map_err(|_| {
                PlatformError::SecretVault(
                    "Biometric credential unavailable; use your vault password".to_string(),
                )
            })?
            .ok_or_else(|| PlatformError::SecretVault("Invalid biometric credential".to_string()))?
            .to_vec();
        if !(BIOMETRIC_MIN_ENVELOPE_BYTES..=BIOMETRIC_MAX_ENVELOPE_BYTES).contains(&wrapped.len()) {
            return Err(PlatformError::SecretVault(
                "Invalid biometric credential".to_string(),
            ));
        }
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&wrapped[..12]);
        let plaintext = cipher.decrypt_with_prompt_context(&iv, &wrapped[12..], context)?;
        let text = std::str::from_utf8(&plaintext).map_err(|_| {
            PlatformError::SecretVault(
                "Biometric credential unavailable; use your vault password".to_string(),
            )
        })?;
        Ok(Zeroizing::new(text.to_string()))
    }

    pub fn disable(&self, cipher: &dyn RawBiometricCipher) -> Result<(), PlatformError> {
        let _busy = self.acquire_busy()?;
        // Delete only the exact ordinary file that was opened. A symlink or a
        // concurrent replacement is not silently removed as if it were ours.
        self.remove_credential_file()?;
        cipher.delete_key().map_err(|_| {
            PlatformError::SecretVault("Could not disable biometric unlock".to_string())
        })
    }
}

// ---------------------------------------------------------------------------
// 7. Keystore AES-GCM envelope framing
// ---------------------------------------------------------------------------

pub trait RawKeystoreCipher: Send + Sync {
    fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PlatformError>;
    fn decrypt(
        &self,
        iv: &[u8; KEYSTORE_IV_BYTES],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError>;
}

pub struct KeystoreEnvelopeAdapter<C> {
    cipher: Arc<C>,
}

impl<C: RawKeystoreCipher> KeystoreEnvelopeAdapter<C> {
    pub fn new(cipher: Arc<C>) -> Self {
        Self { cipher }
    }
}

impl<C: RawKeystoreCipher> KeystoreBridge for KeystoreEnvelopeAdapter<C> {
    fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let (iv, ct) = self.cipher.encrypt(plaintext)?;
        if iv.len() != KEYSTORE_IV_BYTES || ct.len() < plaintext.len() + KEYSTORE_TAG_BYTES {
            return Err(PlatformError::SecretVault(
                "Unexpected Android Keystore GCM envelope dimensions".to_string(),
            ));
        }
        let mut out = Vec::with_capacity(iv.len() + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        if wrapped.len() < KEYSTORE_IV_BYTES + KEYSTORE_TAG_BYTES {
            return Err(PlatformError::SecretVault(
                "Corrupted Android Keystore envelope".to_string(),
            ));
        }
        let mut iv = [0u8; KEYSTORE_IV_BYTES];
        iv.copy_from_slice(&wrapped[..KEYSTORE_IV_BYTES]);
        self.cipher.decrypt(&iv, &wrapped[KEYSTORE_IV_BYTES..])
    }
}

// ---------------------------------------------------------------------------
// 8. Foreground service notification formatting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundNotificationSpec {
    pub title: String,
    pub subtitle: String,
    pub is_transfer: bool,
    pub progress_max: u32,
    pub progress_value: u32,
    pub indeterminate: bool,
}

pub fn format_foreground_notification(
    title: &str,
    ongoing_count: usize,
    done: u64,
    total: u64,
) -> ForegroundNotificationSpec {
    let effective_title = if title.trim().is_empty() {
        "SSHBoss transfers".to_string()
    } else {
        title.to_string()
    };
    let is_transfer = total > 0
        || ongoing_count > 1
        || effective_title.to_ascii_lowercase().contains("transfer");
    let subtitle = if total > 0 {
        format!("{} KiB of {} KiB", done / 1024, total / 1024)
    } else if is_transfer {
        format!("{ongoing_count} active transfer(s)")
    } else {
        "Active session kept connected in background".to_string()
    };
    let (progress_max, progress_value, indeterminate) = if total > 0 {
        let clamped = done.min(total);
        let pct = ((clamped.saturating_mul(100)) / total) as u32;
        (100, pct, false)
    } else if is_transfer {
        (0, 0, true)
    } else {
        (0, 0, false)
    };
    ForegroundNotificationSpec {
        title: effective_title,
        subtitle,
        is_transfer,
        progress_max,
        progress_value,
        indeterminate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct ScopedDir(PathBuf);

    impl ScopedDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sshboss-{prefix}-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScopedDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn external_uri_validator_enforces_web_scheme_and_authority() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../fixtures/external-uris.json"
        ))
        .expect("external URI fixture");
        let cases = |key: &str| -> Vec<&str> {
            fixture[key]
                .as_array()
                .unwrap_or_else(|| panic!("fixture {key} is an array"))
                .iter()
                .map(|value| value.as_str().expect("URI string"))
                .collect()
        };
        for allowed in cases("allowed") {
            assert!(
                validate_external_uri(allowed).is_ok(),
                "expected allowed URI {allowed:?}"
            );
        }
        for refused in cases("refused")
            .into_iter()
            .chain(cases("native_only_refused"))
        {
            assert!(
                validate_external_uri(refused).is_err(),
                "expected refused URI {refused:?}"
            );
        }
    }

    #[test]
    fn incoming_share_store_sanitizes_bounds_rolls_back_and_survives_restart() {
        struct FakeReader {
            files: BTreeMap<String, (Option<String>, Vec<u8>)>,
        }
        impl RawContentReader for FakeReader {
            fn display_name(&self, uri: &str) -> Result<Option<String>, PlatformError> {
                self.files
                    .get(uri)
                    .map(|(n, _)| n.clone())
                    .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))
            }
            fn read_chunk(
                &self,
                uri: &str,
                offset: u64,
                length: usize,
            ) -> Result<Vec<u8>, PlatformError> {
                let (_, data) = self
                    .files
                    .get(uri)
                    .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?;
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(length).min(data.len());
                Ok(data[start..end].to_vec())
            }
        }

        assert_eq!(sanitize_shared_filename(None), "shared-file");
        assert_eq!(sanitize_shared_filename(Some("..")), "shared-file");
        assert_eq!(
            sanitize_shared_filename(Some("../evil/name?.txt")),
            ".._evil_name_.txt"
        );

        let root = ScopedDir::new("android-incoming");
        let data = root.path().join("data");
        let cache = root.path().join("cache");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&cache).unwrap();

        let store = IncomingIntentStore::new(&data, &cache);
        let mut map = BTreeMap::new();
        map.insert(
            "content://provider/item/1".to_string(),
            (Some("marker.txt".to_string()), b"saf-edited".to_vec()),
        );
        map.insert(
            "content://provider/item/2".to_string(),
            (Some("..".to_string()), b"second".to_vec()),
        );
        let reader = FakeReader { files: map };

        // A failing batch rolls back earlier staged files from the same call.
        let bad = store.stage_uris(
            &[
                "content://provider/item/1".to_string(),
                "file:///etc/passwd".to_string(),
            ],
            &reader,
        );
        assert!(bad.is_err());
        assert_eq!(
            std::fs::read_dir(cache.join("incoming-shares"))
                .unwrap()
                .count(),
            0
        );

        // Durable intent staging survives recreating the store (process restart).
        let staged = store
            .stage_and_record_share_intent(
                &[
                    "content://provider/item/1".to_string(),
                    "content://provider/item/2".to_string(),
                ],
                &reader,
            )
            .unwrap();
        assert_eq!(staged.len(), 2);
        store
            .record_view_uris(&[
                "sftp://example.com/path".to_string(),
                "sftp://example.com/path".to_string(),
                "bad\ncontrol".to_string(),
            ])
            .unwrap();

        let reopened = IncomingIntentStore::new(&data, &cache);
        assert_eq!(reopened.staged_link_uris().unwrap(), vec!["sftp://example.com/path"]);
        let pending = reopened.staged_share_paths().unwrap();
        assert_eq!(pending.len(), 2);

        // Orphan sweep deletes unreferenced old batches while keeping unacknowledged ones.
        let orphan = cache.join("incoming-shares").join("orphan-batch");
        std::fs::create_dir_all(&orphan).unwrap();
        let future = SystemTime::now() + INCOMING_SHARE_TTL + Duration::from_secs(60);
        reopened
            .stage_uris_at(&["content://provider/item/1".to_string()], &reader, future)
            .unwrap();
        assert!(!orphan.exists(), "expired orphan batch must be swept");
        for kept in &pending {
            assert!(kept.is_file(), "unacknowledged share must survive sweep");
        }

        reopened.acknowledge_share_paths(&pending[..1]).unwrap();
        assert_eq!(reopened.staged_share_paths().unwrap().len(), 1);
        reopened
            .acknowledge_link_uris(&["sftp://example.com/path".to_string()])
            .unwrap();
        assert!(reopened.staged_link_uris().unwrap().is_empty());
    }

    #[test]
    fn outgoing_export_store_enforces_active_batches_app_root_and_chooser_lifecycle() {
        let root = ScopedDir::new("android-export");
        let data = root.path().join("data");
        let cache = root.path().join("cache");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(data.join("report.pdf"), b"%PDF-1.7").unwrap();
        std::fs::write(data.join("notes.txt"), b"hello").unwrap();
        std::fs::write(outside.join("secret.txt"), b"nope").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.txt"), data.join("link.txt")).unwrap();

        let store = OutgoingExportStore::new(&cache, &data);
        assert_eq!(export_mime_for_names(&["report.pdf".to_string()]), "application/pdf");
        assert_eq!(
            export_mime_for_names(&["report.pdf".to_string(), "notes.txt".to_string()]),
            "*/*"
        );

        let batch = store.prepare_export().unwrap();
        // Outside app_data_dir must be refused.
        assert!(store
            .stage_local_export(
                &batch,
                outside.to_str().unwrap(),
                &["secret.txt".to_string()],
                None
            )
            .is_err());
        #[cfg(unix)]
        assert!(store
            .stage_local_export(
                &batch,
                data.to_str().unwrap(),
                &["link.txt".to_string()],
                None
            )
            .is_err());

        store
            .stage_local_export(
                &batch,
                data.to_str().unwrap(),
                &["report.pdf".to_string(), "notes.txt".to_string()],
                None,
            )
            .unwrap();

        // Chooser failure keeps the batch active so ExportBatch::drop can discard it.
        assert!(store
            .open_export_with(
                &batch,
                &["report.pdf".to_string(), "notes.txt".to_string()],
                |_files, _mime| Err(PlatformError::Unsupported("no app".to_string()))
            )
            .is_err());
        store.discard_export(&batch).unwrap();
        assert!(!batch.exists());

        // Chooser success retains the batch and retires its active token, then TTL cleans it.
        let batch2 = store.prepare_export().unwrap();
        store
            .stage_local_export(
                &batch2,
                data.to_str().unwrap(),
                &["report.pdf".to_string()],
                None,
            )
            .unwrap();
        let mut seen_mime = String::new();
        store
            .open_export_with(&batch2, &["report.pdf".to_string()], |files, mime| {
                assert_eq!(files.len(), 1);
                seen_mime = mime.to_string();
                Ok(())
            })
            .unwrap();
        assert_eq!(seen_mime, "application/pdf");
        assert!(batch2.exists());
        assert!(store.discard_export(&batch2).is_err());

        let after_ttl = SystemTime::now() + EXPORT_LIFETIME + Duration::from_secs(60);
        store.cleanup_old_exports_at(after_ttl);
        assert!(!batch2.exists());
    }

    #[test]
    fn saf_resolver_and_adapter_handle_opaque_ids_literal_document_names_and_collisions() {
        struct MapProvider {
            listings: Mutex<BTreeMap<String, Vec<RawSafMetadata>>>,
        }
        impl RawSafProvider for MapProvider {
            fn pick_tree(&self) -> Result<Option<String>, PlatformError> {
                Ok(None)
            }
            fn persisted_grants(&self) -> Result<Vec<RawSafGrant>, PlatformError> {
                Ok(vec![RawSafGrant {
                    tree_uri: "content://drive.example/tree/rootId".to_string(),
                    tree_doc_id: "rootId".to_string(),
                    display_name: Some("Work Drive".to_string()),
                    writable: true,
                }])
            }
            fn list_children(
                &self,
                _tree_uri: &str,
                parent_doc_id: &str,
            ) -> Result<Vec<RawSafMetadata>, PlatformError> {
                Ok(self
                    .listings
                    .lock()
                    .unwrap()
                    .get(parent_doc_id)
                    .cloned()
                    .unwrap_or_default())
            }
            fn stat_doc(
                &self,
                _tree_uri: &str,
                doc_id: &str,
            ) -> Result<RawSafMetadata, PlatformError> {
                let guard = self.listings.lock().unwrap();
                for children in guard.values() {
                    if let Some(found) = children.iter().find(|c| c.doc_id == doc_id) {
                        return Ok(found.clone());
                    }
                }
                Err(PlatformError::UnsupportedUri(doc_id.to_string()))
            }
            fn read_doc_chunk(
                &self,
                _tree_uri: &str,
                doc_id: &str,
                offset: u64,
                length: usize,
            ) -> Result<Vec<u8>, PlatformError> {
                let bytes = doc_id.as_bytes();
                let start = (offset as usize).min(bytes.len());
                let end = start.saturating_add(length).min(bytes.len());
                Ok(bytes[start..end].to_vec())
            }
            fn create_or_truncate_doc(
                &self,
                _tree_uri: &str,
                _parent_doc_id: &str,
                existing_doc_id: Option<&str>,
                name: &str,
            ) -> Result<String, PlatformError> {
                Ok(existing_doc_id
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("new-{name}")))
            }
            fn append_doc_chunk(
                &self,
                _tree_uri: &str,
                _doc_id: &str,
                _data: &[u8],
            ) -> Result<(), PlatformError> {
                Ok(())
            }
            fn create_dir_doc(
                &self,
                _tree_uri: &str,
                _parent_doc_id: &str,
                name: &str,
            ) -> Result<String, PlatformError> {
                Ok(format!("dir-{name}"))
            }
            fn delete_doc(&self, _tree_uri: &str, _doc_id: &str) -> Result<(), PlatformError> {
                Ok(())
            }
            fn rename_doc(
                &self,
                _tree_uri: &str,
                _doc_id: &str,
                new_name: &str,
            ) -> Result<String, PlatformError> {
                Ok(format!("renamed-{new_name}"))
            }
        }

        let mut map = BTreeMap::new();
        map.insert(
            "rootId".to_string(),
            vec![
                RawSafMetadata {
                    doc_id: "9zY8x".to_string(),
                    display_name: Some("Photos".to_string()),
                    size: 0,
                    is_dir: true,
                    mtime_secs: 1_700_000_000,
                },
                RawSafMetadata {
                    doc_id: "1a2B3c".to_string(),
                    display_name: Some("report.pdf".to_string()),
                    size: 42,
                    is_dir: false,
                    mtime_secs: 1_700_000_000,
                },
            ],
        );
        map.insert(
            "9zY8x".to_string(),
            vec![RawSafMetadata {
                doc_id: "4kL5m".to_string(),
                display_name: Some("beach.jpg".to_string()),
                size: 99,
                is_dir: false,
                mtime_secs: 0,
            }],
        );
        map.insert(
            "document".to_string(),
            vec![RawSafMetadata {
                doc_id: "folder-id".to_string(),
                display_name: Some("document".to_string()),
                size: 0,
                is_dir: true,
                mtime_secs: 0,
            }],
        );
        map.insert(
            "folder-id".to_string(),
            vec![RawSafMetadata {
                doc_id: "file-id".to_string(),
                display_name: Some("document".to_string()),
                size: 5,
                is_dir: false,
                mtime_secs: 0,
            }],
        );

        let provider = Arc::new(MapProvider {
            listings: Mutex::new(map),
        });
        assert_eq!(
            resolve_saf_document_id(
                "content://drive.example/tree/rootId/document/Photos/document/beach.jpg",
                &*provider
            )
            .unwrap()
            .1,
            "4kL5m"
        );
        // Descendant opaque ID cannot be resolved directly under the root folder.
        assert!(resolve_saf_document_id(
            "content://drive.example/tree/rootId/document/4kL5m",
            &*provider
        )
        .is_err());
        // Literal "document" tree, folder, and leaf name resolve by position.
        assert_eq!(
            resolve_saf_document_id(
                "content://drive.example/tree/document/document/document/document/document",
                &*provider
            )
            .unwrap()
            .1,
            "file-id"
        );

        let adapter = SafProviderAdapter::new(provider);
        assert_eq!(
            adapter.granted_trees().unwrap()[0].label,
            "Work Drive (SAF)"
        );
        let listed = adapter
            .list_tree("content://drive.example/tree/rootId")
            .unwrap();
        assert_eq!(listed[0].name, "Photos");
        assert_eq!(listed[1].name, "report.pdf");
        assert!(!listed[1].date.is_empty());

        // Writing a file over a folder name or mkdir over a file name is refused.
        assert!(adapter
            .begin_write_uri("content://drive.example/tree/rootId", "Photos")
            .is_err());
        assert!(adapter
            .mkdir_uri("content://drive.example/tree/rootId", "report.pdf")
            .is_err());
    }

    #[test]
    fn biometric_and_keystore_stores_persist_validate_and_frame_envelopes() {
        struct MockBio;
        impl RawBiometricCipher for MockBio {
            fn is_available(&self) -> Result<bool, PlatformError> {
                Ok(true)
            }
            fn encrypt_with_prompt(
                &self,
                plaintext: &[u8],
            ) -> Result<([u8; 12], Vec<u8>), PlatformError> {
                let mut ct = plaintext.to_vec();
                ct.extend_from_slice(&[0xAA; 16]);
                Ok(([0x11; 12], ct))
            }
            fn decrypt_with_prompt(
                &self,
                iv: &[u8; 12],
                ciphertext: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
                assert_eq!(iv, &[0x11; 12]);
                Ok(Zeroizing::new(ciphertext[..ciphertext.len() - 16].to_vec()))
            }
            fn delete_key(&self) -> Result<(), PlatformError> {
                Ok(())
            }
        }

        let dir = ScopedDir::new("android-bio");
        let bio = BiometricCredentialStore::new(dir.path());
        assert_eq!(bio.status(&MockBio), (true, false));
        bio.enroll("correct horse battery staple", &MockBio).unwrap();
        assert_eq!(bio.status(&MockBio), (true, true));
        assert_eq!(
            &*bio.unlock(&MockBio).unwrap(),
            "correct horse battery staple"
        );

        // Corrupted short envelope is rejected.
        std::fs::write(&bio.credential_file, [0u8; 10]).unwrap();
        assert!(bio.unlock(&MockBio).is_err());
        bio.disable(&MockBio).unwrap();
        assert_eq!(bio.status(&MockBio), (true, false));

        // Re-enrollment remains supported, and an over-limit file is refused
        // without being passed to the cipher or read without a bound.
        bio.enroll("first password", &MockBio).unwrap();
        bio.enroll("replacement password", &MockBio).unwrap();
        assert_eq!(&*bio.unlock(&MockBio).unwrap(), "replacement password");
        std::fs::write(
            &bio.credential_file,
            vec![0u8; BIOMETRIC_MAX_ENVELOPE_BYTES + 1],
        )
        .unwrap();
        assert!(bio.unlock(&MockBio).is_err());
        bio.disable(&MockBio).unwrap();

        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            std::fs::write(&outside, b"must survive").unwrap();
            std::os::unix::fs::symlink(&outside, &bio.credential_file).unwrap();
            assert_eq!(bio.status(&MockBio), (true, false));
            assert!(bio.enroll("must not be written", &MockBio).is_err());
            assert!(bio.unlock(&MockBio).is_err());
            assert!(bio.disable(&MockBio).is_err());
            assert_eq!(std::fs::read(&outside).unwrap(), b"must survive");
            std::fs::remove_file(&bio.credential_file).unwrap();

            std::fs::hard_link(&outside, &bio.credential_file).unwrap();
            assert_eq!(bio.status(&MockBio), (true, false));
            assert!(bio.enroll("must not be written", &MockBio).is_err());
            assert!(bio.unlock(&MockBio).is_err());
            assert!(bio.disable(&MockBio).is_err());
            assert_eq!(std::fs::read(&outside).unwrap(), b"must survive");
            std::fs::remove_file(&bio.credential_file).unwrap();
        }

        struct MockKs;
        impl RawKeystoreCipher for MockKs {
            fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PlatformError> {
                let mut ct = plaintext.to_vec();
                ct.extend_from_slice(&[0x55; 16]);
                Ok((vec![0x22; 12], ct))
            }
            fn decrypt(
                &self,
                iv: &[u8; 12],
                ciphertext: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
                assert_eq!(iv, &[0x22; 12]);
                Ok(Zeroizing::new(ciphertext[..ciphertext.len() - 16].to_vec()))
            }
        }

        let ks = KeystoreEnvelopeAdapter::new(Arc::new(MockKs));
        let wrapped = ks.wrap_key(b"32-byte-master-key-material-0000").unwrap();
        assert_eq!(wrapped.len(), 12 + 32 + 16);
        assert_eq!(
            &*ks.unwrap_key(&wrapped).unwrap(),
            b"32-byte-master-key-material-0000"
        );
        assert!(ks.unwrap_key(&[0u8; 27]).is_err());

        let n_prog = format_foreground_notification("SSHBoss transfers", 2, 2048, 4096);
        assert_eq!(n_prog.subtitle, "2 KiB of 4 KiB");
        assert_eq!(n_prog.progress_value, 50);
        assert!(!n_prog.indeterminate);

        let n_keep = format_foreground_notification("Active session", 1, 0, 0);
        assert!(!n_keep.is_transfer);
        assert_eq!(n_keep.subtitle, "Active session kept connected in background");
    }
}

//! Priority transfer queue (`QueueManager`) with background Tokio worker,
//! pause/resume/cancel/retry/prioritize/clear, remote upload/download/move,
//! local-to-local copy/move (`ask`/`overwrite`/`skip`/`rename`), remote-to-remote
//! copy/move, staging file cleanup (`cleanup_path`), and `sync/run` + `keepuptodate`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sshboss_engine::filemask::join_remote_path;
use sshboss_engine::keepuptodate::{run_keep_up_to_date, KeepUpToDateOptions};
use sshboss_engine::sync_planner::{
    apply_sync_plan, plan_synchronization, SyncAction, SyncItem, SyncOptions, SyncState,
};
use sshboss_engine::text_mode::{convert_eol_bytes, wants_ascii_conversion, EolStyle};
use sshboss_engine::transfer::{
    append_staged_file_to_saf, apply_downloaded_attrs, check_not_cancelled_before_publication,
    download_single_file, publish_staged_file_to_saf,
    publish_staged_tree_to_saf, safe_tree_name, stage_saf_upload_source, upload_single_file,
    TransferFlags,
};
use sshboss_engine::upload_operation::{PublicationState, UploadOperation, UploadTarget};
use sshboss_engine::xml_log::SessionLogger;
use sshboss_platform::terminal::{
    apply_local_file_times, apply_local_permissions, clear_interrupted, is_interrupted,
};
use sshboss_platform::LocalFs;
use sshboss_proto::{ProgressCallback, RemoteSession};
use sshboss_types::{ProtocolScheme, TransferMode};
use tokio::sync::Notify;

mod local_copy;
#[cfg(test)]
mod queue_tests;

pub use local_copy::{
    check_local_conflicts_and_overlap, delete_remote_recursive_quiet, remove_path_any,
};
use local_copy::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    Ask,
    Overwrite,
    Skip,
    Rename,
}

impl ConflictPolicy {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("ask").trim().to_ascii_lowercase().as_str() {
            "" | "ask" => Ok(Self::Ask),
            "overwrite" | "replace" => Ok(Self::Overwrite),
            "skip" => Ok(Self::Skip),
            "rename" => Ok(Self::Rename),
            other => Err(format!("Unsupported overwrite policy '{other}'.")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LocalConflictError {
    pub message: String,
    pub conflicts: Vec<String>,
}

#[derive(Clone)]
pub enum QueueJob {
    // Internal adapter only: execution validates live session scope against
    // target before persisting intent or sending requests. No public resume route.
    CapturedUpload {
        session: Arc<dyn RemoteSession>,
        target: UploadTarget,
        operation: Arc<tokio::sync::Mutex<UploadOperation>>,
    },
    // Only a cleanup diagnostic remains; no remote session or credentials.
    CleanupOnly { path: PathBuf },
    RemoteDownload {
        session: Arc<dyn RemoteSession>,
        remote_path: String,
        local_dest: PathBuf,
        allow_overwrite: bool,
        delete_source: bool,
        flags: TransferFlags,
    },
    RemoteUpload {
        session: Arc<dyn RemoteSession>,
        local_src: PathBuf,
        remote_dest: String,
        allow_overwrite: bool,
        delete_source: bool,
        cleanup_path: Option<PathBuf>,
        flags: TransferFlags,
    },
    LocalCopyOrMove {
        source: PathBuf,
        target: PathBuf,
        move_item: bool,
        policy: ConflictPolicy,
        flags: TransferFlags,
    },
    DavMove {
        session: Arc<dyn RemoteSession>,
        source: String,
        target: String,
        etag: String,
        is_dir: bool,
    },
    // A server-side rename within one session that replaces nothing: SFTP's
    // directory move. One request, no copy, no delete -
    // a refusal leaves the source where it was, and a lost answer is "not
    // confirmed", never "rolled back".
    SessionMove {
        session: Arc<dyn RemoteSession>,
        source: String,
        target: String,
    },
    StagedRemoteTransfer {
        source_session: Arc<dyn RemoteSession>,
        target_session: Arc<dyn RemoteSession>,
        // The tab the target session came from. The row is the source tab's,
        // so this is what lets a reconnect of the destination tab re-bind the
        // target side after a drop (see `rebind_jobs`).
        target_tab: Option<u64>,
        source: String,
        target: String,
        etag: Option<String>,
        source_entry: sshboss_types::FileEntry,
        move_item: bool,
        target_ftp_risky_publish: bool,
    },
    RemoteToRemote {
        src_session: Arc<dyn RemoteSession>,
        dst_session: Arc<dyn RemoteSession>,
        same_endpoint: bool,
        src_path: String,
        dst_path: String,
        move_item: bool,
        staging_root: PathBuf,
    },
    // A recursive delete that runs on the queue instead of inside the request
    // that asked for it: a dropped connection leaves a retryable row rather
    // than a request that died, and a retry continues from the entries that are
    // still there. `removed` is the count the current pass has deleted.
    RemoteTreeDelete {
        session: Arc<dyn RemoteSession>,
        path: String,
        removed: Arc<AtomicU64>,
    },
    SyncRun {
        session: Arc<dyn RemoteSession>,
        vault: Arc<dyn sshboss_platform::ServiceSecretVault>,
        config_dir: PathBuf,
        host_key: String,
        local_root: PathBuf,
        remote_root: String,
        opts: SyncOptions,
        excluded_paths: BTreeSet<String>,
    },
    KeepUpToDate {
        session: Arc<dyn RemoteSession>,
        local_root: PathBuf,
        remote_root: String,
        opts: KeepUpToDateOptions,
    },
}

// This is a best-effort change detector, not an atomic compare-and-unlink.
// Destination directories and local writers must still be trusted.
fn ensure_move_source_unchanged(path: &Path, before: &std::fs::Metadata) -> Result<(), String> {
    let after = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Move incomplete: destination was uploaded, but local source could not be verified before deletion: {e}"))?;
    let same = sshboss_platform::gui_os::same_file_snapshot(before, &after)
        .map_err(|e| format!("Move incomplete: cannot verify local source metadata: {e}"))?;
    if !same {
        return Err("Move incomplete: destination was uploaded, but the local source changed or was replaced and was not deleted. Inspect both copies before retrying.".to_string());
    }
    Ok(())
}

// Preserve both the operation error and any baseline-save error. A partial
// sync changes files before failing; an unsaved baseline can affect later plans.
fn sync_apply_failure(error: &str, save_result: Result<(), String>) -> String {
    match save_result {
        Ok(()) => format!("Synchronization incomplete; some file operations may have already completed. Inspect both sides before retrying: {error}"),
        Err(save_error) => format!("Synchronization baseline save failed after an incomplete run; some file operations may have already completed. Inspect both sides and the baseline before retrying. Operation error: {error}. Baseline error: {save_error}"),
    }
}

// A cancellation must not hide a potentially committed move or an unsaved
// synchronization baseline: both require explicit recovery before retrying.
fn failure_requires_attention(error: &str) -> bool {
    error.starts_with("Captured upload incomplete:") || error.starts_with("Move incomplete:") || error.starts_with("Synchronization baseline save failed")
}

// Cancellation can race with an operation or a cleanup failure. Do not discard
// the underlying diagnostic just because the cancellation flag is also set.
fn cancellation_message(job: &QueueJob, error: &str) -> String {
    let warning = match job {
        QueueJob::RemoteDownload { session, .. } | QueueJob::RemoteUpload { session, .. }
            if session.scheme().is_ftp() =>
                " Reconnect the FTP session before further transfers. A partial or completed destination or temporary file may remain; inspect it before retrying.",
        QueueJob::SyncRun { .. } | QueueJob::KeepUpToDate { .. } =>
                " Some synchronization operations may already have completed; inspect both sides before retrying.",
        QueueJob::RemoteDownload { flags, .. } if flags.merge_directories =>
                " A merge that had begun publication may have left files in the destination.",
        QueueJob::CapturedUpload { .. } | QueueJob::RemoteUpload { .. } | QueueJob::StagedRemoteTransfer { .. } =>
                " A partial or completed remote destination or temporary file may remain; inspect it before retrying.",
        QueueJob::LocalCopyOrMove { .. } =>
                " A directory operation may have left changes at the destination; inspect it before retrying.",
        _ => "",
    };
    if error == "Cancelled by user." || error.is_empty() {
        format!("Cancelled by user.{warning}")
    } else {
        format!("Cancelled by user.{warning} Details: {error}")
    }
}

/// Removes user-excluded items from a synchronization plan without marking
/// un-synchronized files as `SyncAction::None` (which would falsely record
/// them in the two-way `SyncState` baseline). Also skips deleting any
/// directory whose descendant was excluded so `remove_dir` never fails on
/// kept children.
pub fn filter_excluded_sync_items(
    items: Vec<SyncItem>,
    excluded_paths: &BTreeSet<String>,
) -> Vec<SyncItem> {
    if excluded_paths.is_empty() {
        return items;
    }
    let path_or_ancestor_excluded = |rel: &str| -> bool {
        if excluded_paths.contains(rel) {
            return true;
        }
        let mut cur = rel;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if excluded_paths.contains(parent) {
                return true;
            }
            cur = parent;
        }
        false
    };
    items
        .into_iter()
        .filter(|item| {
            if matches!(item.action, SyncAction::None | SyncAction::Conflict) {
                return true;
            }
            if path_or_ancestor_excluded(&item.rel_path) {
                return false;
            }
            if item.is_directory
                && matches!(item.action, SyncAction::DeleteLocal | SyncAction::DeleteRemote)
            {
                let prefix = format!("{}/", item.rel_path);
                if excluded_paths.iter().any(|ex| ex.starts_with(&prefix)) {
                    return false;
                }
            }
            true
        })
        .collect()
}

// Directory copies reject symlinks and use no-replace publication for files.
// Approved merges do not replace files and may leave already-copied entries on
// error. New downloaded trees are staged privately before atomic publication.
// The staged tree is on the destination filesystem. Publication uses atomic
// create-if-absent hard links; never delete entries already merged on failure,
// since another actor may have replaced them in the meantime.
fn merge_staged_local_tree(
    stage: &Path,
    target: &Path,
    preserve_time_dirs: bool,
    cancel: &AtomicBool,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled during merge publication.".to_string()); }
    let target_meta = std::fs::symlink_metadata(target).map_err(|e| format!("Cannot inspect merge directory '{}': {e}", target.display()))?;
    if !target_meta.is_dir() || target_meta.file_type().is_symlink() { return Err(format!("Merge destination '{}' is not a directory.", target.display())); }
    for entry in std::fs::read_dir(stage).map_err(|e| format!("Cannot read staged tree: {e}"))? {
        if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled during merge publication.".to_string()); }
        let entry = entry.map_err(|e| format!("Cannot read staged entry: {e}"))?;
        let name = entry.file_name();
        let name_text = name.to_str().ok_or("Invalid staged entry name")?;
        safe_tree_name(name_text)?;
        let src = entry.path(); let dst = target.join(&name);
        let meta = std::fs::symlink_metadata(&src).map_err(|e| format!("Cannot inspect staged entry: {e}"))?;
        if meta.file_type().is_symlink() { return Err("Refusing a staged symlink.".to_string()); }
        if meta.is_dir() {
            match std::fs::create_dir(&dst) {
                Ok(()) => {},
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {},
                Err(error) => return Err(format!("Cannot create merge directory '{}': {error}", dst.display())),
            }
            merge_staged_local_tree(&src, &dst, preserve_time_dirs, cancel, depth + 1)?;
        } else if meta.is_file() {
            // Publication is atomic and never replaces an existing file, on
            // every platform: the platform crate picks the primitive.
            sshboss_platform::publish_no_replace(&src, &dst)
                .map_err(|e| format!("Cannot publish merge file '{}': {e}", dst.display()))?;
        } else { return Err("Refusing a staged non-file.".to_string()); }
    }
    if preserve_time_dirs {
        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(stage) {
            if ext.mtime_secs > 0 {
                apply_local_file_times(target, ext.mtime_secs, ext.mtime_secs);
            }
        }
    }
    Ok(())
}

async fn download_staged_remote_tree(
    session: &dyn RemoteSession, remote: &str, local: &Path,
    flags: &TransferFlags, logger: &mut SessionLogger, progress: Option<&ProgressCallback>, depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) { return Err("Transfer cancelled.".to_string()); }
    let entry = session.stat(remote).await.map_err(|e| e.to_string())?.ok_or("Remote directory disappeared.")?;
    if !entry.is_dir || entry.is_symlink { return Err("Remote directory changed or is a symlink.".to_string()); }
    // The session's own recursive stream (SCP's `scp -r -f`) lands the whole
    // tree in one exec where it has one; the stage is fresh at the root,
    // binary mode keeps the walk's text conversion out of play, and a
    // session without a stream - or a tree it will not vouch for - keeps
    // the walk below.
    if depth == 0 && flags.transfer_mode == TransferMode::Binary {
        if let Some(outcome) = sshboss_engine::transfer::download_tree_stream(session, remote, local, flags, progress).await {
            let result = outcome.map(|stats| {
                logger.record_transfer(false, remote, &local.to_string_lossy(), Some(stats.bytes), Ok(()));
            });
            if let Err(error) = &result {
                logger.record_transfer(false, remote, &local.to_string_lossy(), None, Err(error.as_str()));
            }
            return result;
        }
    }
    match std::fs::symlink_metadata(local) {
        Ok(meta) if flags.merge_directories && meta.is_dir() && !meta.file_type().is_symlink() => {},
        Ok(_) => return Err(format!("Directory destination '{}' already exists or is not a directory.", local.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(local).map_err(|e| format!("Cannot create new directory '{}': {e}", local.display()))?,
        Err(error) => return Err(format!("Cannot inspect directory '{}': {error}", local.display())),
    }
    let entries = session.list_dir(remote).await.map_err(|e| e.to_string())?;
    if entries.len() > 100_000 { return Err("Directory entry limit exceeded.".to_string()); }
    for item in entries {
        if item.name == "." || item.name == ".." { continue; }
        safe_tree_name(&item.name)?;
        if item.is_symlink { return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string()); }
        let from = join_remote_path(remote, &item.name);
        let to = local.join(&item.name);
        let is_dav = session.scheme().is_webdav();
        let is_s3 = session.scheme() == ProtocolScheme::S3;
        let (current, child_etag) = if is_dav {
            let (entry, etag) = session.dav_stat_with_etag(&from).await.map_err(|e| e.to_string())?;
            (entry.ok_or("Remote entry disappeared.")?, etag)
        } else if is_s3 && !item.is_dir {
            let entry = session.stat(&from).await.map_err(|e| e.to_string())?.ok_or("Remote entry disappeared.")?;
            let etag = session.s3_get_etag(&from).await.map_err(|e| e.to_string())?;
            (entry, etag)
        } else {
            (session.stat(&from).await.map_err(|e| e.to_string())?.ok_or("Remote entry disappeared.")?, None)
        };
        if current.is_symlink { return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string()); }
        if !flags.file_mask.is_empty()
            && !flags.file_mask.accepts(
                &item.name,
                current.is_dir,
                current.size,
                current.mtime.max(0) as u64,
                &item.name,
            )
        {
            continue;
        }
        if current.is_dir {
            Box::pin(download_staged_remote_tree(session, &from, &to, flags, logger, progress, depth + 1)).await?;
        } else {
            if flags.merge_directories {
                match std::fs::symlink_metadata(&to) {
                    Ok(_) => return Err(format!("Cannot merge: destination '{}' already exists.", to.display())),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                    Err(error) => return Err(format!("Cannot inspect '{}': {error}", to.display())),
                }
            }
            let ascii_conv = wants_ascii_conversion(flags.transfer_mode, &item.name);
            let mut child_flags = flags.clone();
            child_flags.transfer_mode = TransferMode::Binary;
            child_flags.source_etag = if is_dav {
                Some(child_etag.ok_or("WebDAV tree files require a strong ETag.")?)
            } else if is_s3 {
                child_etag
            } else {
                None
            };
            let transferred = download_single_file(session, &from, Some(&current), &to, &child_flags, logger, progress).await?;
            if transferred {
                let received = std::fs::metadata(&to).map_err(|e| format!("Cannot inspect staged file '{}': {e}", to.display()))?.len();
                if received != current.size {
                    return Err(format!("Remote file '{from}' changed length or was incompletely downloaded; refusing to publish the tree."));
                }
                if ascii_conv {
                    let raw = std::fs::read(&to).map_err(|e| format!("Cannot read staged file '{}': {e}", to.display()))?;
                    let converted = convert_eol_bytes(&raw, child_flags.eol_override.unwrap_or_else(EolStyle::local_native));
                    std::fs::write(&to, &converted).map_err(|e| format!("Cannot write converted file '{}': {e}", to.display()))?;
                    apply_downloaded_attrs(&to, &current, flags);
                }
            }
        }
    }
    if flags.preserve_time && flags.preserve_time_dirs && entry.mtime > 0 {
        apply_local_file_times(local, entry.mtime, entry.mtime);
    }
    Ok(())
}

async fn upload_staged_or_binary_file(
    session: &dyn RemoteSession,
    local_src: &Path,
    remote_dest: &str,
    flags: &TransferFlags,
    logger: &mut SessionLogger,
    progress: Option<&ProgressCallback>,
) -> Result<bool, String> {
    let leaf = local_src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !flags.file_mask.is_empty() {
        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(local_src) {
            if !flags.file_mask.accepts(&leaf, ext.is_dir, ext.size, ext.mtime_secs.max(0) as u64, &leaf) {
                return Ok(false);
            }
        }
    }
    if !flags.append && wants_ascii_conversion(flags.transfer_mode, &leaf) {
        if flags.newer_only {
            let local_stat = sshboss_platform::gui_os::stat_extended(local_src);
            let remote_stat = session.stat(remote_dest).await;
            match newer_only_decision(
                newer_only_source(&local_stat),
                newer_only_remote_destination(&remote_stat),
            ) {
                NewerCheck::Transfer => {}
                NewerCheck::Skip => return Ok(false),
                NewerCheck::Refuse(reason) => return Err(unchecked_newer_only(&leaf, &reason)),
            }
        }
        let raw = std::fs::read(local_src)
            .map_err(|e| format!("Cannot read local file '{}': {e}", local_src.display()))?;
        let target_eol = flags.eol_override.unwrap_or(EolStyle::Crlf);
        let converted = convert_eol_bytes(&raw, target_eol);
        let stage_dir = sshboss_engine::transfer::stage_dir("sshboss-ascii-up-")
            .map_err(|e| format!("Cannot create temporary ASCII staging directory: {e}"))?;
        let stage_file = stage_dir.path().join(if leaf.is_empty() { "payload" } else { &leaf });
        std::fs::write(&stage_file, &converted)
            .map_err(|e| format!("Cannot stage converted file: {e}"))?;
        match sshboss_platform::gui_os::stat_extended(local_src) {
            Ok(ext) => {
                apply_local_permissions(&stage_file, ext.mode);
                apply_local_file_times(&stage_file, ext.mtime_secs, ext.mtime_secs);
            }
            // The upload reads the mode and the time to carry from this staged
            // file, so a source that could not be read means the converted copy
            // goes up with the staging directory's own attributes and nobody says
            // so. Noted rather than refused: the bytes are still the ones the user
            // asked for, and failing the transfer over an unreadable mode would
            // cost more than the mode is worth.
            Err(error) => {
                let source = local_src.to_string_lossy().into_owned();
                sshboss_platform::terminal::note_unapplied_attribute_error(
                    &source,
                    "permissions and modification time",
                    &error,
                );
            }
        }
        let mut bin_flags = flags.clone();
        bin_flags.transfer_mode = TransferMode::Binary;
        bin_flags.delete_source = false;
        return upload_single_file(session, &stage_file, remote_dest, &bin_flags, logger, progress).await;
    }
    upload_single_file(session, local_src, remote_dest, flags, logger, progress).await
}

async fn upload_new_remote_tree(
    session: &dyn RemoteSession, local: &Path, remote: &str,
    flags: &TransferFlags, logger: &mut SessionLogger, progress: Option<&ProgressCallback>, depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) { return Err("Transfer cancelled.".to_string()); }
    let meta = std::fs::symlink_metadata(local).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.file_type().is_symlink() { return Err("Local directory changed or is a symlink.".to_string()); }
    let fresh = match session.stat(remote).await.map_err(|e| e.to_string())? {
        Some(entry) if flags.merge_directories && entry.is_dir && !entry.is_symlink => false,
        Some(_) => return Err(format!("Directory destination '{remote}' already exists or is not a directory.")),
        None => true,
    };
    // The session's own recursive stream (SCP's `scp -r -t`) sends the whole
    // tree in one exec where it has one. Only into a destination that does
    // not exist - the peer's sink overwrites what it finds - and only in
    // binary mode; the stream creates the directory itself.
    if fresh && depth == 0 && flags.transfer_mode == TransferMode::Binary {
        if let Some(outcome) = sshboss_engine::transfer::upload_tree_stream(session, local, remote, flags, progress).await {
            let result = outcome.map(|stats| {
                logger.record_transfer(true, &local.to_string_lossy(), remote, Some(stats.bytes), Ok(()));
            });
            if let Err(error) = &result {
                logger.record_transfer(true, &local.to_string_lossy(), remote, None, Err(error.as_str()));
            }
            return result;
        }
    }
    if fresh {
        session.mkdir(remote).await.map_err(|e| e.to_string())?;
    }
    let entries = std::fs::read_dir(local).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    for entry in entries {
        count += 1;
        if count > 100_000 { return Err("Directory entry limit exceeded.".to_string()); }
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().map_err(|_| "Non-UTF-8 file name is not supported.".to_string())?;
        safe_tree_name(&name)?;
        let from = entry.path();
        let to = join_remote_path(remote, &name);
        let meta = std::fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() { return Err("Refusing to transfer a local symlink.".to_string()); }
        let mtime_u64 = sshboss_platform::gui_os::stat_extended(&from)
            .map(|s| s.mtime_secs.max(0) as u64)
            .unwrap_or(0);
        if !flags.file_mask.is_empty()
            && !flags.file_mask.accepts(&name, meta.is_dir(), meta.len(), mtime_u64, &name)
        {
            continue;
        }
        if meta.is_dir() {
            Box::pin(upload_new_remote_tree(session, &from, &to, flags, logger, progress, depth + 1)).await?;
        } else if meta.is_file() {
            if flags.merge_directories {
                match session.stat(&to).await.map_err(|e| e.to_string())? {
                    Some(_) => return Err(format!("Cannot merge: destination '{to}' already exists.")),
                    None => {},
                }
            }
            upload_staged_or_binary_file(session, &from, &to, flags, logger, progress).await?;
        } else { return Err("Refusing to transfer a non-file.".to_string()); }
    }
    if flags.preserve_time && flags.preserve_time_dirs {
        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(local) {
            if ext.mtime_secs > 0 {
                let _ = session.set_mtime(remote, ext.mtime_secs).await;
            }
        }
    }
    Ok(())
}

/// One child of a moved remote or local directory, captured before the
/// copy starts. Remote children carry the strong ETag their deletion is
/// conditional on where the protocol has one; every entry also carries the
/// stat identity the deletion compares against where it does not.
struct TreeChildSnapshot {
    /// Slash-separated path relative to the moved directory's root.
    rel: String,
    is_dir: bool,
    size: u64,
    mtime: i64,
    etag: Option<String>,
}

/// Walks a remote directory and records each child (relative path, entry,
/// ETag) so a folder move can verify every deletion against what it copied.
/// Refuses symlinks and server-supplied names that could escape the tree.
async fn snapshot_remote_tree(
    session: &dyn RemoteSession,
    remote: &str,
    rel: &str,
    depth: usize,
) -> Result<Vec<TreeChildSnapshot>, String> {
    if depth > 64 {
        return Err("Directory nesting limit exceeded.".to_string());
    }
    let entries = session
        .list_dir(remote)
        .await
        .map_err(|e| format!("Move incomplete: cannot list the remote directory '{remote}' before copying it: {e}"))?;
    if entries.len() > 100_000 {
        return Err("Directory entry limit exceeded.".to_string());
    }
    // A server controls listing names. Reject the entire listing before
    // copying any child if a name could escape this directory.
    for entry in &entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        if !crate::ops::is_remote_listing_component(&entry.name) {
            return Err(format!("Invalid entry name in directory '{remote}'."));
        }
        safe_tree_name(&entry.name)?;
    }
    let mut out = Vec::new();
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        let child = join_remote_path(remote, &entry.name);
        let child_rel = if rel.is_empty() { entry.name.clone() } else { format!("{rel}/{}", entry.name) };
        let (current, etag) = if session.scheme().is_webdav() {
            let (current, etag) = session
                .dav_stat_with_etag(&child)
                .await
                .map_err(|e| format!("Move incomplete: cannot inspect remote source '{child}': {e}"))?;
            (current.ok_or_else(|| format!("Move incomplete: remote source '{child}' disappeared before it could be copied."))?, etag)
        } else if session.scheme() == ProtocolScheme::S3 && !entry.is_dir {
            let current = session
                .stat(&child)
                .await
                .map_err(|e| format!("Move incomplete: cannot inspect remote source '{child}': {e}"))?
                .ok_or_else(|| format!("Move incomplete: remote source '{child}' disappeared before it could be copied."))?;
            let etag = session
                .s3_get_etag(&child)
                .await
                .map_err(|e| format!("Move incomplete: cannot read the remote ETag of '{child}': {e}"))?;
            (current, etag)
        } else {
            let current = session
                .stat(&child)
                .await
                .map_err(|e| format!("Move incomplete: cannot inspect remote source '{child}': {e}"))?
                .ok_or_else(|| format!("Move incomplete: remote source '{child}' disappeared before it could be copied."))?;
            (current, None)
        };
        if current.is_symlink {
            return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string());
        }
        out.push(TreeChildSnapshot {
            rel: child_rel.clone(),
            is_dir: entry.is_dir,
            size: current.size,
            mtime: current.mtime,
            // A weak ETag cannot pin a conditional delete; the stat
            // comparison stands in for it, as it does on protocols without
            // ETags at all.
            etag: etag.filter(|tag| sshboss_proto::valid_strong_etag(tag)),
        });
        if entry.is_dir {
            let children = Box::pin(snapshot_remote_tree(session, &child, &child_rel, depth + 1)).await?;
            out.extend(children);
        }
    }
    Ok(out)
}

/// Deletes the remote children captured by `snapshot_remote_tree`. Every
/// entry is verified first, against the same snapshot the copy was made
/// from, and only then removed deepest-first: files conditional on the strong
/// ETag where the protocol has one (`remove_if_match`), otherwise on the size
/// and modification time the transfer compared; directories after their
/// children. A mismatch or failure leaves the rest in place and reports the
/// move incomplete.
async fn delete_snapshotted_remote_tree(
    session: &dyn RemoteSession,
    remote: &str,
    children: &[TreeChildSnapshot],
) -> Result<(), String> {
    let mut ordered: Vec<&TreeChildSnapshot> = children.iter().collect();
    // Deepest first: longer relative paths before their parent directories.
    ordered.sort_by(|a, b| b.rel.len().cmp(&a.rel.len()).then_with(|| b.rel.cmp(&a.rel)));
    let supports_if_match = super::keeps_etags(session.scheme());
    let mut verified: Vec<(&TreeChildSnapshot, Option<String>, bool)> = Vec::with_capacity(ordered.len());
    for child in &ordered {
        let path = join_remote_path(remote, &child.rel);
        if child.is_dir {
            let after = session
                .stat(&path)
                .await
                .map_err(|e| format!("Move incomplete: the destination copy is complete, but remote directory '{path}' could not be verified before deletion: {e}"))?;
            let still_there = match after {
                None => false,
                Some(after) if after.is_dir && !after.is_symlink => true,
                Some(_) => {
                    return Err(format!("Move incomplete: the destination copy is complete, but remote directory '{path}' changed during transfer and was kept intact."));
                }
            };
            verified.push((*child, None, still_there));
        } else if let Some(etag) = child.etag.as_deref().filter(|_| supports_if_match) {
            verified.push((*child, Some(etag.to_string()), true));
        } else {
            let after = session
                .stat(&path)
                .await
                .map_err(|e| format!("Move incomplete: the destination copy is complete, but remote source '{path}' could not be verified before deletion: {e}"))?
                .ok_or_else(|| format!("Move incomplete: the destination copy is complete, and remote source '{path}' disappeared before deletion."))?;
            if after.is_dir || after.is_symlink || after.size != child.size || after.mtime != child.mtime {
                return Err(format!("Move incomplete: the destination copy is complete, but remote source '{path}' changed during transfer and was kept intact."));
            }
            verified.push((*child, None, true));
        }
    }
    for (child, etag, present) in verified {
        if !present {
            continue;
        }
        let path = join_remote_path(remote, &child.rel);
        if child.is_dir {
            // A WebDAV DELETE removes the collection whether or not it gained
            // children while the copy ran; listing it here, after its own
            // snapshot children are gone, is that protocol's only guard
            // against taking an entry the snapshot does not cover with it.
            if session.scheme().is_webdav() {
                let remaining = session
                    .list_dir(&path)
                    .await
                    .map_err(|e| format!("Move incomplete: the destination copy is complete, but remote directory '{path}' could not be checked before deletion: {e}"))?;
                if !remaining.iter().all(|item| item.name == "." || item.name == "..") {
                    return Err(format!("Move incomplete: the destination copy is complete, but remote directory '{path}' gained an entry during transfer and was kept intact."));
                }
            }
            session.remove_dir(&path).await.map_err(|e| {
                format!("Move incomplete: the destination copy is complete, but remote directory '{path}' could not be removed: {e}")
            })?;
        } else if let Some(etag) = etag {
            session.remove_if_match(&path, &etag).await.map_err(|e| {
                format!("Move incomplete: the destination copy is complete, but remote source deletion could not be confirmed; '{path}' may or may not exist: {e}")
            })?;
        } else {
            session.remove_file(&path).await.map_err(|e| {
                format!("Move incomplete: the destination copy is complete, but remote source '{path}' could not be removed: {e}")
            })?;
        }
    }
    Ok(())
}

/// One entry of a local directory tree, captured before an upload move reads
/// it: the metadata snapshot the deletion afterwards is verified against.
struct LocalTreeChildSnapshot {
    /// Slash-separated path relative to the moved directory's root.
    rel: String,
    is_dir: bool,
    meta: std::fs::Metadata,
}

/// Records a local directory tree before an upload move reads it, so the
/// deletion afterwards can verify every entry against what was uploaded.
fn snapshot_local_tree(local: &Path, rel: &str, depth: usize) -> Result<Vec<LocalTreeChildSnapshot>, String> {
    if depth > 64 {
        return Err("Directory nesting limit exceeded.".to_string());
    }
    let mut out = Vec::new();
    let entries = std::fs::read_dir(local)
        .map_err(|e| format!("Move incomplete: cannot read the local directory '{}' before uploading it: {e}", local.display()))?;
    let mut count = 0usize;
    for entry in entries {
        count += 1;
        if count > 100_000 {
            return Err("Directory entry limit exceeded.".to_string());
        }
        let entry = entry.map_err(|e| format!("Move incomplete: cannot read a local entry: {e}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "Non-UTF-8 file name is not supported.".to_string())?;
        safe_tree_name(&name)?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Move incomplete: cannot inspect local source '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to transfer a local symlink.".to_string());
        }
        let child_rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        let is_dir = meta.is_dir();
        out.push(LocalTreeChildSnapshot { rel: child_rel.clone(), is_dir, meta });
        if is_dir {
            let children = snapshot_local_tree(&path, &child_rel, depth + 1)?;
            out.extend(children);
        }
    }
    Ok(out)
}

/// Deletes the local children captured by `snapshot_local_tree` after their
/// upload. Every entry is verified against its snapshot first and only then
/// removed deepest-first, so a file or directory changed during the upload is
/// kept and the move reports incomplete instead of deleting it.
fn delete_snapshotted_local_tree(
    local: &Path,
    children: &[LocalTreeChildSnapshot],
) -> Result<(), String> {
    let mut ordered: Vec<&LocalTreeChildSnapshot> = children.iter().collect();
    ordered.sort_by(|a, b| b.rel.len().cmp(&a.rel.len()).then_with(|| b.rel.cmp(&a.rel)));
    for child in &ordered {
        let path = local.join(&child.rel);
        let after = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Move incomplete: destination was uploaded, but local source '{}' could not be verified before deletion: {e}", path.display()))?;
        let unchanged = if child.is_dir {
            sshboss_platform::gui_os::same_directory_snapshot(&child.meta, &after)
                .map_err(|e| format!("Move incomplete: cannot verify local directory metadata: {e}"))?
        } else {
            sshboss_platform::gui_os::same_file_snapshot(&child.meta, &after)
                .map_err(|e| format!("Move incomplete: cannot verify local source metadata: {e}"))?
        };
        if !unchanged {
            let kind = if child.is_dir { "directory" } else { "source" };
            return Err(format!("Move incomplete: destination was uploaded, but the local {kind} '{}' changed or was replaced and was not deleted. Inspect both copies before retrying.", path.display()));
        }
    }
    for child in ordered {
        let path = local.join(&child.rel);
        if child.is_dir {
            std::fs::remove_dir(&path).map_err(|e| {
                format!("Move incomplete: destination was uploaded, but local directory '{}' could not be removed: {e}", path.display())
            })?;
        } else {
            std::fs::remove_file(&path).map_err(|e| {
                format!("Move incomplete: destination was uploaded, but local source '{}' could not be removed: {e}", path.display())
            })?;
        }
    }
    Ok(())
}

fn task_supports_cancellation(job: &QueueJob) -> bool {
    match job {
        QueueJob::CapturedUpload { .. }
        | QueueJob::LocalCopyOrMove { .. }
        | QueueJob::StagedRemoteTransfer { .. }
        | QueueJob::KeepUpToDate { .. }
        | QueueJob::SyncRun { .. } => true,
        QueueJob::RemoteDownload { session, .. } | QueueJob::RemoteUpload { session, .. } => session.scheme().transfers_files(),
        _ => false,
    }
}

#[derive(Clone)]
pub struct QueuedTransferTask {
    pub id: u64,
    pub tab_id: Option<u64>,
    pub direction: String,
    pub label: String,
    pub source: String,
    pub destination: String,
    pub status: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub error: Option<String>,
    // Once cleanup has started, even a surviving path may be partially removed.
    // Never retry the transfer from it; cleanup can be retried separately.
    pub cleanup_started: bool,
    pub cleanup_stage_removed: bool,
    pub cleanup_done: bool,
    pub cleanup_error: Option<String>,
    pub cancel_flag: Arc<AtomicBool>,
    pub job: QueueJob,
}

// Eligibility is a current-state hint, not permission to skip execution-time
// source/destination checks. Missing or unreadable owned staging is not reusable.
fn transfer_retry_blocked_reason(status: &str, cleanup_started: bool, staging: Option<&Path>) -> Option<&'static str> {
    if !matches!(status, "failed" | "cancelled") {
        Some("task_not_failed_or_cancelled")
    } else if cleanup_started {
        Some("cleanup_started")
    } else if staging.is_some_and(|path| !path.exists()) {
        Some("staging_unavailable")
    } else {
        None
    }
}

#[cfg(test)]
fn transfer_retryable(status: &str, cleanup_started: bool, staging: Option<&Path>) -> bool {
    transfer_retry_blocked_reason(status, cleanup_started, staging).is_none()
}

impl QueuedTransferTask {
    fn is_retryable(&self) -> bool {
        self.retry_blocked_reason().is_none()
    }

    fn retry_blocked_reason(&self) -> Option<&'static str> {
        let staging = match &self.job {
            QueueJob::RemoteUpload { cleanup_path: Some(path), .. } => Some(path.as_path()),
            _ => None,
        };
        let lifecycle = transfer_retry_blocked_reason(&self.status, self.cleanup_started, staging);
        if lifecycle.is_some() { return lifecycle; }
        if let QueueJob::CapturedUpload { operation, .. } = &self.job {
            // Busy/unknown state is never permission to repeat publication.
            return match operation.try_lock() {
                Ok(operation) if operation.state() == PublicationState::Prepared => None,
                _ => Some("captured_upload_requires_review"),
            };
        }
        None
    }

    pub fn as_json(&self) -> Value {
        // Compute once: do not probe owned staging twice per snapshot.
        let retry_blocked_reason = self.retry_blocked_reason();
        let percent = if self.status == "completed" {
            100.0
        } else if self.bytes_total > 0 {
            ((self.bytes_done as f64 / self.bytes_total as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let (local_path, remote_path) = if self.direction.starts_with("upload")
            || self.direction == "keepuptodate"
        {
            (&self.source, &self.destination)
        } else {
            (&self.destination, &self.source)
        };
        let detail = if !self.label.is_empty() {
            self.label.clone()
        } else if !self.source.is_empty() || !self.destination.is_empty() {
            format!("{} \u{2192} {}", self.source, self.destination)
        } else {
            self.direction.clone()
        };
        let publication_state = match &self.job {
            QueueJob::CapturedUpload { operation, .. } => Some(match operation.try_lock() {
                Ok(operation) => match operation.state() {
                    PublicationState::Prepared => "prepared",
                    PublicationState::Publishing => "publishing",
                    PublicationState::Published => "published",
                    PublicationState::Unknown => "unknown",
                    PublicationState::DestinationVerified => "destination_verified",
                },
                Err(_) => "busy",
            }),
            _ => None,
        };
        let delete_removed = match &self.job {
            QueueJob::RemoteTreeDelete { removed, .. } => Some(removed.load(Ordering::Relaxed)),
            _ => None,
        };
        json!({
            "upload_publication_state": publication_state,
            "delete_removed": delete_removed,
            "id": self.id,
            "tab_id": self.tab_id,
            "direction": self.direction,
            "label": self.label,
            "detail": detail,
            "source": self.source,
            "destination": self.destination,
            "local_path": local_path,
            "remote_path": remote_path,
            "status": match self.status.as_str() { "queued" => "Queued", "running" => "Running", "completed" => "Completed", "failed" => "Failed", "cancelled" => "Cancelled", other => other },
            "percent": percent,
            "bytes_done": self.bytes_done,
            "bytes_total": self.bytes_total,
            "speed_bps": self.speed_bps,
            "error": self.error,
            "cleanup_error": self.cleanup_error,
            "retryable": retry_blocked_reason.is_none(),
            "retry_blocked_reason": retry_blocked_reason,
        })
    }

    fn cleanup_staging(&mut self) {
        let path = match &self.job {
            QueueJob::RemoteUpload { cleanup_path: Some(path), .. } | QueueJob::CleanupOnly { path } => path.clone(),
            _ => return,
        };
        if self.cleanup_done { return; }
        self.cleanup_started = true;
        // Release the remote session when a failed/completed operation becomes
        // cleanup-only, especially before vault lock or configuration restore.
        self.job = QueueJob::CleanupOnly { path: path.clone() };
        self.cleanup_error = cleanup_staging_path(&path, &mut self.cleanup_stage_removed).err();
        self.cleanup_done = self.cleanup_error.is_none();
    }
}

fn cleanup_staging_path(path: &Path, stage_removed: &mut bool) -> Result<(), String> {
    cleanup_staging_path_with(path, stage_removed, remove_path_any, |parent| std::fs::remove_dir(parent))
}

// A drop directory can be shared by queued tasks. Only remove it if empty;
// never recursively remove a sibling task's staging data.
fn cleanup_staging_path_with(
    path: &Path,
    stage_removed: &mut bool,
    remove_stage: impl FnOnce(&Path) -> Result<(), String>,
    remove_dir: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<(), String> {
    if !*stage_removed {
        remove_stage(path).map_err(|e| format!("Cannot remove temporary upload staging '{}': {e}. Inspect the file before removing it manually.", path.display()))?;
        *stage_removed = true;
    }
    if let Some(parent) = path.parent().filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("drop-"))) {
        match remove_dir(parent) {
            Ok(()) => {},
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty) => {},
            Err(e) => return Err(format!("Cannot remove temporary upload staging directory '{}': {e}. Inspect it before removing it manually.", parent.display())),
        }
    }
    Ok(())

}

struct QueueState {
    next_id: u64,
    paused: bool,
    worker_started: bool,
    // True through post-task staging cleanup, even after status changes.
    worker_active: bool,
    tasks: Vec<QueuedTransferTask>,
    // Destination identity approved by an interactive conflict decision,
    // keyed by task id. The worker revalidates it at execution time: an
    // overwrite approval covers only the destination that was shown to the
    // user, never whatever happens to be there when the task runs.
    //
    // The binding lives as long as the task does, so a retry (which reuses the
    // task and its id) cannot outrun the approval it inherited. It is dropped
    // when the finished task is cleared.
    expected_destinations: std::collections::HashMap<u64, String>,
}

/// Canonical identity of a destination at the moment a conflict was shown:
/// size, modification time and kind. Compared again at decision time and at
/// execution time; any change invalidates the approval.
pub fn destination_identity(size: u64, mtime: i64, is_dir: bool) -> String {
    format!("{size}:{mtime}:{}", if is_dir { "dir" } else { "file" })
}

/// Identity of a local destination (native path or granted folder), or `None`
/// when it cannot be read as present. The queue's overwrite revalidation and
/// the sync/transfer conflict checks read the same destination the same way.
pub fn local_destination_identity(local_fs: &dyn LocalFs, path: &str) -> Option<String> {
    if crate::is_saf_path(path) {
        local_fs.stat(path).ok().map(|info| destination_identity(info.size, info.mtime, info.is_dir))
    } else {
        std::fs::symlink_metadata(path).ok().map(|meta| {
            let mtime = meta.modified().ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64).unwrap_or(0);
            destination_identity(meta.len(), mtime, meta.is_dir())
        })
    }
}

#[derive(Clone)]
pub struct QueueManager {
    inner: Arc<Mutex<QueueState>>,
    notify: Arc<Notify>,
    local_fs: Arc<dyn LocalFs>,
    xml_log_path: Arc<Mutex<Option<PathBuf>>>,
    xml_log_lock: Arc<Mutex<()>>,
    // Why the task logger's records were dropped, and the path they were meant
    // for. The queue has no user log of its own, so the service drains this when
    // it lists transfers and reports it the way it reports a direct GUI record.
    xml_log_failure: Arc<Mutex<Option<(PathBuf, String)>>>,
}

impl QueueManager {
    pub fn new(local_fs: Arc<dyn LocalFs>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(QueueState {
                next_id: 1,
                paused: false,
                worker_started: false,
                worker_active: false,
                tasks: Vec::new(),
                expected_destinations: std::collections::HashMap::new(),
            })),
            notify: Arc::new(Notify::new()),
            local_fs,
            xml_log_path: Arc::new(Mutex::new(None)),
            xml_log_lock: Arc::new(Mutex::new(())),
            xml_log_failure: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_xml_log_path(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.xml_log_path.lock() {
            *guard = path;
        }
    }

    pub(crate) fn xml_log_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.xml_log_lock)
    }

    /// Keeps the reason a task's XML records could not be written.
    ///
    /// Only the first reason is kept, because the later ones are its
    /// consequences: once the header cannot be written nothing after it parses.
    /// A task logger is XML-only (`open_shared_xml` sets no text log), so the
    /// reason always names the action log.
    pub(crate) fn note_xml_log_failure(&self, reason: &str) {
        let Some(path) = self.xml_log_path.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if let Ok(mut failure) = self.xml_log_failure.lock() {
            if failure.is_none() {
                *failure = Some((path, reason.to_string()));
            }
        }
    }

    /// Takes the pending reason, so it is reported once and not on every list.
    pub(crate) fn take_xml_log_failure(&self) -> Option<(PathBuf, String)> {
        self.xml_log_failure.lock().ok().and_then(|mut g| g.take())
    }

    pub(crate) fn open_task_logger(&self) -> SessionLogger {
        if let Ok(guard) = self.xml_log_path.lock() {
            if let Some(ref path) = *guard {
                return SessionLogger::open_shared_xml(path.clone(), self.xml_log_lock());
            }
        }
        SessionLogger::default()
    }

    fn ensure_worker_running(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let should_spawn = {
            let mut g = self.inner.lock().expect("queue mutex");
            if g.worker_started {
                false
            } else {
                g.worker_started = true;
                true
            }
        };
        if should_spawn {
            let q = self.clone();
            handle.spawn(async move {
                q.worker_loop().await;
            });
        }
    }

    pub fn snapshot(&self) -> (Vec<Value>, bool) {
        let g = self.inner.lock().expect("queue mutex");
        let list = g.tasks.iter().map(QueuedTransferTask::as_json).collect();
        (list, g.paused)
    }

    /// Bind a queued overwrite to the destination identity the user approved.
    /// The worker refuses to overwrite anything else, even if the task is
    /// retried or the destination is replaced after the decision.
    pub fn expect_destination(&self, id: u64, identity: String) {
        if let Ok(mut g) = self.inner.lock() {
            g.expected_destinations.insert(id, identity);
        }
    }

    fn expected_destination(&self, id: u64) -> Option<String> {
        self.inner.lock().ok().and_then(|g| g.expected_destinations.get(&id).cloned())
    }

    /// Execution-time revalidation of an approved overwrite. Returns the
    /// refusal when the destination is not the one that was approved.
    fn check_expected_local_destination(&self, task_id: u64, path: &str) -> Result<(), String> {
        let Some(expected) = self.expected_destination(task_id) else { return Ok(()) };
        match local_destination_identity(self.local_fs.as_ref(), path) {
            Some(current) if current == expected => Ok(()),
            Some(_) => Err("Destination changed since overwrite was approved; refusing to overwrite.".to_string()),
            None => Err("Destination changed since overwrite was approved: it no longer exists.".to_string()),
        }
    }

    /// Fail closed if anything is queued, executing, or still cleaning up.
    /// A caller excluding enqueue/retry concurrently may use this to refuse
    /// configuration restore while background transfers can touch files.
    pub fn has_unfinished_work(&self) -> bool {
        self.inner.lock().map(|g| g.worker_active || g.tasks.iter().any(|task| matches!(task.status.as_str(), "queued" | "running"))).unwrap_or(true)
    }

    pub fn enqueue(
        &self,
        tab_id: Option<u64>,
        direction: &str,
        label: String,
        source: String,
        destination: String,
        bytes_total: u64,
        high_priority: bool,
        job: QueueJob,
    ) -> u64 {
        let id = {
            let mut g = self.inner.lock().expect("queue mutex");
            let id = g.next_id;
            g.next_id += 1;
            let task = QueuedTransferTask {
                id,
                tab_id,
                direction: direction.to_string(),
                label,
                source,
                destination,
                status: "queued".to_string(),
                bytes_done: 0,
                bytes_total,
                speed_bps: 0,
                error: None,
                cleanup_started: false,
                cleanup_stage_removed: false,
                cleanup_done: false,
                cleanup_error: None,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job,
            };
            if high_priority {
                let pos = g
                    .tasks
                    .iter()
                    .position(|t| t.status == "queued")
                    .unwrap_or(g.tasks.len());
                g.tasks.insert(pos, task);
            } else {
                g.tasks.push(task);
            }
            id
        };
        self.ensure_worker_running();
        self.notify.notify_one();
        id
    }

    pub fn pause(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.paused = true;
        }
    }

    pub fn resume(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.paused = false;
        }
        self.ensure_worker_running();
        self.notify.notify_one();
    }

    pub fn cancel(&self, id: u64) -> bool {
        let mut changed = false;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            if let Some(t) = g.tasks.iter_mut().find(|t| t.id == id) {
                if t.status == "queued" {
                    t.cancel_flag.store(true, Ordering::SeqCst);
                    t.status = "cancelled".to_string();
                    t.error = Some("Cancelled by user.".to_string());
                    // Serialize cleanup with retry, clear, and quiescence checks.
                    t.cleanup_staging();
                    changed = true;
                } else if t.status == "running" && task_supports_cancellation(&t.job) {
                    t.cancel_flag.store(true, Ordering::SeqCst);
                    changed = true;
                }
            }
        }
        if changed { self.notify.notify_one(); }
        changed
    }

    pub fn cancel_for_tab(&self, tab_id: u64) {
        {
            let mut g = self.inner.lock().expect("queue mutex");
            for t in &mut g.tasks {
                if t.tab_id == Some(tab_id) && (t.status == "queued" || (t.status == "running" && task_supports_cancellation(&t.job))) {
                    t.cancel_flag.store(true, Ordering::SeqCst);
                    if t.status == "queued" {
                        t.status = "cancelled".to_string();
                        t.error = Some("Tab closed.".to_string());
                        t.cleanup_staging();
                    }
                }
            }
        }
        self.notify.notify_one();
    }

    pub fn retry(&self, id: u64) -> bool {
        let mut ok = false;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            if let Some(t) = g.tasks.iter_mut().find(|t| t.id == id) {
                if t.is_retryable() {
                    t.status = "queued".to_string();
                    t.bytes_done = 0;
                    t.speed_bps = 0;
                    t.error = None;
                    t.cancel_flag = Arc::new(AtomicBool::new(false));
                    if let QueueJob::RemoteTreeDelete { removed, .. } = &t.job {
                        removed.store(0, Ordering::SeqCst);
                    }
                    ok = true;
                }
            }
        }
        if ok {
            self.ensure_worker_running();
            self.notify.notify_one();
        }
        ok
    }

    /// A reconnect gives a tab a new session, and a queued job that stopped on
    /// the connection that died must retry on the new one: the job holds the
    /// session it was queued with, so without this the retry runs on a dead
    /// connection and fails again. Every side that is the tab's is re-bound:
    /// the one session of a download, an upload, a captured upload, a WebDAV
    /// move, a session move, a tree delete, a synchronization or a
    /// keep-up-to-date watcher, and the source side of a transfer between two
    /// sessions, whose row is the source tab's. That transfer's target side
    /// is re-bound by a reconnect of the tab it names (`target_tab`), which
    /// the row's own tab would never match. Returns how many sides moved.
    pub fn rebind_jobs(&self, tab_id: u64, session: Arc<dyn RemoteSession>) -> usize {
        let mut rebound = 0;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            for task in g.tasks.iter_mut() {
                let own = task.tab_id == Some(tab_id);
                match &mut task.job {
                    QueueJob::CapturedUpload { session: current, .. }
                    | QueueJob::RemoteDownload { session: current, .. }
                    | QueueJob::RemoteUpload { session: current, .. }
                    | QueueJob::DavMove { session: current, .. }
                    | QueueJob::SessionMove { session: current, .. }
                    | QueueJob::RemoteTreeDelete { session: current, .. }
                    | QueueJob::SyncRun { session: current, .. }
                    | QueueJob::KeepUpToDate { session: current, .. } if own => {
                        *current = Arc::clone(&session);
                        rebound += 1;
                    }
                    QueueJob::StagedRemoteTransfer { source_session, target_session, target_tab, .. } => {
                        if own {
                            *source_session = Arc::clone(&session);
                            rebound += 1;
                        }
                        if *target_tab == Some(tab_id) {
                            *target_session = Arc::clone(&session);
                            rebound += 1;
                        }
                    }
                    // The service does not build this one today; its
                    // destination side would need the tab it came from.
                    QueueJob::RemoteToRemote { src_session, .. } if own => {
                        *src_session = Arc::clone(&session);
                        rebound += 1;
                    }
                    _ => {}
                }
            }
        }
        rebound
    }

    pub fn retry_all_failed(&self) -> usize {
        let mut count = 0usize;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            for t in &mut g.tasks {
                if t.is_retryable() {
                    t.status = "queued".to_string();
                    t.bytes_done = 0;
                    t.speed_bps = 0;
                    t.error = None;
                    t.cancel_flag = Arc::new(AtomicBool::new(false));
                    count += 1;
                }
            }
        }
        if count > 0 {
            self.ensure_worker_running();
            self.notify.notify_one();
        }
        count
    }

    pub fn prioritize(&self, id: u64, action: &str) -> bool {
        let mut g = self.inner.lock().expect("queue mutex");
        let Some(idx) = g
            .tasks
            .iter()
            .position(|t| t.id == id && t.status == "queued")
        else {
            return false;
        };
        let queued_indices: Vec<usize> = g
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| (t.status == "queued").then_some(i))
            .collect();
        let Some(qpos) = queued_indices.iter().position(|&i| i == idx) else {
            return false;
        };
        match action {
            "top" => {
                let first = queued_indices[0];
                if idx != first {
                    let item = g.tasks.remove(idx);
                    g.tasks.insert(first, item);
                }
            }
            "bottom" => {
                let last = *queued_indices.last().unwrap_or(&idx);
                if idx != last {
                    let item = g.tasks.remove(idx);
                    g.tasks.insert(last, item);
                }
            }
            "up" => {
                if qpos > 0 {
                    let prev_idx = queued_indices[qpos - 1];
                    g.tasks.swap(idx, prev_idx);
                }
            }
            "down" => {
                if qpos + 1 < queued_indices.len() {
                    let next_idx = queued_indices[qpos + 1];
                    g.tasks.swap(idx, next_idx);
                }
            }
            _ => return false,
        }
        drop(g);
        true
    }

    /// Retry staging cleanup, keeping failed rows and their diagnostics visible.
    /// Do not race a retry or worker cleanup while inspecting/removing staging.
    pub fn clear_finished(&self) -> Vec<String> {
        let mut failures = Vec::new();
        {
            let mut g = self.inner.lock().expect("queue mutex");
            let finished: Vec<u64> = g.tasks.iter()
                .filter(|t| matches!(t.status.as_str(), "completed" | "failed" | "cancelled"))
                .map(|t| t.id).collect();
            g.tasks.retain_mut(|t| {
                if !matches!(t.status.as_str(), "completed" | "failed" | "cancelled") { return true; }
                t.cleanup_staging();
                if let Some(error) = &t.cleanup_error {
                    failures.push(format!("Task {}: {error}", t.id));
                    true
                } else { false }
            });
            for id in finished { g.expected_destinations.remove(&id); }
        }
        failures
    }

    // Exactly one worker consumes the queue. notify_one retains a permit when
    // enqueue or resume races the worker between inspecting the queue and
    // registering its wait; notify_waiters would lose that wakeup.
    async fn worker_loop(&self) {
        loop {
            let next_task = {
                let mut g = self.inner.lock().expect("queue mutex");
                let task = if g.paused {
                    None
                } else if let Some(t) = g.tasks.iter_mut().find(|t| t.status == "queued") {
                    t.status = "running".to_string();
                    t.error = None;
                    Some(t.clone())
                } else {
                    None
                };
                if task.is_some() { g.worker_active = true; }
                task
            };

            let Some(task) = next_task else {
                self.notify.notified().await;
                continue;
            };

            let result = self.execute_task(&task).await;
            let cancelled = task.cancel_flag.load(Ordering::SeqCst);

            {
                let mut g = self.inner.lock().expect("queue mutex");
                let mut clean = false;
                if let Some(t) = g.tasks.iter_mut().find(|t| t.id == task.id) {
                    let must_report_failure = result.as_ref().is_err_and(|e| failure_requires_attention(e));
                    if cancelled && result.is_err() && !must_report_failure {
                        t.status = "cancelled".to_string();
                        t.error = Some(cancellation_message(&task.job, result.as_ref().err().map(String::as_str).unwrap_or("")));
                        clean = true;
                    } else {
                        match result {
                            Ok(()) => {
                                t.status = "completed".to_string();
                                if t.bytes_total > 0 {
                                    t.bytes_done = t.bytes_total;
                                }
                                clean = true;
                            }
                            Err(err) => {
                                t.status = "failed".to_string();
                                t.error = Some(if matches!(task.job, QueueJob::RemoteUpload { .. }) {
                                    format!("{err} The remote upload may have partly or fully succeeded; inspect the destination and any temporary files before retrying.")
                                } else { err });
                            }
                        }
                    }
                    t.speed_bps = 0;
                    if clean { t.cleanup_staging(); }
                }
                g.worker_active = false;
            }
        }
    }

    fn make_progress_cb(&self, task_id: u64, cancel_flag: Arc<AtomicBool>) -> Arc<dyn Fn(u64, u64) + Send + Sync> {
        let inner = Arc::clone(&self.inner);
        let started = Instant::now();
        Arc::new(move |done: u64, total: u64| {
            if cancel_flag.load(Ordering::SeqCst) {
                return;
            }
            loop {
                let paused = inner.lock().map(|g| g.paused).unwrap_or(false);
                if !paused {
                    break;
                }
                if cancel_flag.load(Ordering::SeqCst) {
                    return;
                }
                match tokio::runtime::Handle::try_current() {
                    Ok(handle)
                        if handle.runtime_flavor()
                            == tokio::runtime::RuntimeFlavor::MultiThread =>
                    {
                        tokio::task::block_in_place(|| {
                            std::thread::sleep(Duration::from_millis(40))
                        });
                    }
                    _ => std::thread::sleep(Duration::from_millis(40)),
                }
            }
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let speed = (done as f64 / elapsed) as u64;
            if let Ok(mut g) = inner.lock() {
                if let Some(t) = g.tasks.iter_mut().find(|t| t.id == task_id) {
                    t.bytes_done = done;
                    if total > 0 {
                        t.bytes_total = total;
                    }
                    t.speed_bps = speed;
                }
            }
        })
    }

    async fn execute_task(&self, task: &QueuedTransferTask) -> Result<(), String> {
        if task.cancel_flag.load(Ordering::SeqCst) {
            return Err("Cancelled by user.".to_string());
        }
        // A pause holds the next item, but a single transfer cannot be frozen
        // midway; saying so is better than a row that reports running while
        // nothing moves. The watcher is a queue item like any other, so this
        // guard is what lets the page pause it without a special case here.
        if matches!(task.job, QueueJob::KeepUpToDate { .. }) {
            while !task.cancel_flag.load(Ordering::SeqCst) {
                let paused = self.inner.lock().map(|g| g.paused).unwrap_or(false);
                if !paused {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if task.cancel_flag.load(Ordering::SeqCst) {
                return Err("Cancelled by user.".to_string());
            }
        }
        let progress = self.make_progress_cb(task.id, Arc::clone(&task.cancel_flag));
        let mut logger = self.open_task_logger();

        let result = match &task.job {
            QueueJob::CleanupOnly { .. } => Err("Cleanup-only queue entries cannot be executed.".into()),
            QueueJob::RemoteTreeDelete { session, path, removed } => {
                removed.store(0, Ordering::SeqCst);
                delete_remote_tree(session.as_ref(), path, 0, removed.as_ref())
                    .await
                    .map_err(|error| {
                        // The walk is depth-first and stops at the first failure,
                        // so what is left is exactly what a retry deletes.
                        format!(
                            "Deleting '{path}' stopped with {} entries already deleted; the \
                             tree may be partially deleted. {error} Entries after the failed \
                             one were not attempted; retrying continues where this pass \
                             stopped.",
                            removed.load(Ordering::SeqCst))
                    })
            }
            QueueJob::CapturedUpload { session, target, operation } => {
                let mut operation = operation.lock().await;
                if task.cancel_flag.load(Ordering::SeqCst) {
                    return Err("Cancelled by user.".into());
                }
                // Dropping an in-flight publication future does not roll back a
                // request. Persist Unknown after cancellation, retaining bytes.
                let outcome = {
                    let publication = operation.publish_create_only(target, session.as_ref());
                    tokio::pin!(publication);
                    loop {
                        tokio::select! {
                            result = &mut publication => break Some(result),
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                                if task.cancel_flag.load(Ordering::SeqCst) { break None; }
                            }
                        }
                    }
                };
                let result = match outcome {
                    Some(Ok(_)) => Ok(()),
                    Some(Err(error)) => Err(format!("Captured upload incomplete: {error}")),
                    None => {
                        let saved = if operation.state() == PublicationState::Publishing {
                            operation.finish_publication(false)
                        } else { Ok(()) };
                        Err(format!("Captured upload incomplete: cancelled; destination may exist. Capture retained for inspection.{}",
                            saved.err().map(|e| format!(" State persistence failed: {e}")).unwrap_or_default()))
                    }
                };
                // This task stays in the queue history with its handle; at a
                // terminal state it must not keep the record lease, or the
                // recovery panel cannot open the record to inspect or retire
                // it until the history is cleared.
                operation.release_lease_at_terminal_state();
                result
            },
            QueueJob::RemoteDownload {
                session,
                remote_path,
                local_dest,
                allow_overwrite,
                delete_source,
                flags,
            } => {
                if *delete_source && crate::is_saf_path(&local_dest.to_string_lossy()) {
                    return Err(crate::GRANTED_FOLDER_MOVE_UNSUPPORTED.to_string());
                }
                let entry = if let Some(ref vid) = flags.version_id {
                    session
                        .s3_stat_version(remote_path, vid)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("Remote item '{remote_path}' (version '{vid}') does not exist."))?
                } else {
                    session
                        .stat(remote_path)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("Remote item '{remote_path}' does not exist."))?
                };
                self.check_expected_local_destination(task.id, &local_dest.to_string_lossy())?;
                let saf_dest = crate::is_saf_path(&local_dest.to_string_lossy());
                if saf_dest {
                    // Permissive on a refused stat, and it has to stay that way:
                    // the granted-folder bridge reports a document that is not
                    // there and one it cannot read as the same error - every
                    // `MobileBridge::call` failure arrives as
                    // `PlatformError::Unsupported` - so refusing here would fail
                    // the first download into every folder that has nothing in it
                    // yet. The no-replace half of this decision is made again at
                    // publication, where `publish_staged_file_to_saf` refuses an
                    // existing destination; that check has the same blind spot and
                    // says so.
                    if let Ok(info) = self.local_fs.stat(&local_dest.to_string_lossy()) {
                        let allowed_dir = entry.is_dir && flags.merge_directories && info.is_dir && !info.is_symlink;
                        let allowed_file = !entry.is_dir && (*allow_overwrite || flags.append) && !info.is_dir && !info.is_symlink;
                        if !allowed_dir && !allowed_file { return Err("Destination changed or merge/overwrite was not approved.".to_string()); }
                    }
                } else {
                    // An OS path does tell "not there" apart from "could not
                    // look", so this side refuses. What the check decides is
                    // whether the write may replace what is already there, and
                    // whether it may write through a symlink somebody put there
                    // after the task was queued.
                    match std::fs::symlink_metadata(local_dest) {
                        Ok(meta) => {
                            let allowed_dir = entry.is_dir && flags.merge_directories && meta.is_dir() && !meta.file_type().is_symlink();
                            let allowed_file = !entry.is_dir && (*allow_overwrite || flags.append) && meta.is_file() && !meta.file_type().is_symlink();
                            if !allowed_dir && !allowed_file { return Err("Destination changed or merge/overwrite was not approved.".to_string()); }
                        }
                        // No destination yet, which is the ordinary case: this
                        // download is what creates it.
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(format!(
                                "Cannot check whether the destination '{}' changed: {error}",
                                local_dest.display()));
                        }
                    }
                }
                let mut f = flags.clone();
                // Moves delete separately with source verification, only after
                // local publication has succeeded.
                f.delete_source = false;
                f.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                f.no_clobber = !*allow_overwrite && !f.append;
                f.cleanup_download_stage = !f.append && !f.resume;
                if entry.is_dir {
                    f.no_clobber = true;
                    f.cleanup_download_stage = true;
                    let mut stage_flags = f.clone(); stage_flags.merge_directories = false;
                    // For a move, snapshot the remote tree before any of its
                    // bytes are fetched: that snapshot is what the deletion
                    // below verifies each child against after publication.
                    let move_children = if *delete_source && !saf_dest {
                        Some(snapshot_remote_tree(session.as_ref(), remote_path, "", 0).await?)
                    } else {
                        None
                    };
                    if saf_dest {
                        let stage = sshboss_engine::transfer::stage_dir("sshboss-saf-download-")
                            .map_err(|e| format!("Cannot create download staging directory: {e}"))?;
                        let staged_tree = stage.path().join("contents");
                        download_staged_remote_tree(session.as_ref(), remote_path, &staged_tree, &stage_flags, &mut logger, Some(&*progress), 0).await?;
                        check_not_cancelled_before_publication(Some(&*task.cancel_flag))?;
                        let fs = self.local_fs.clone();
                        let dest = local_dest.to_string_lossy().into_owned();
                        let merge = f.merge_directories;
                        let cancel = Arc::clone(&task.cancel_flag);
                        let published = tokio::task::spawn_blocking(move || {
                            publish_staged_tree_to_saf(fs.as_ref(), &staged_tree, &dest, merge, &cancel)
                        })
                        .await
                        .map_err(|e| format!("Local worker panicked: {e}"))?;
                        published?;
                    } else {
                        let parent = sshboss_platform::parent_dir(local_dest);
                        let stage = sshboss_engine::transfer::stage_dir_in(".sshboss-tree-", parent)
                            .map_err(|e| format!("Cannot create temporary directory in '{}': {e}", parent.display()))?;
                        let staged_tree = stage.path().join("contents");
                        download_staged_remote_tree(session.as_ref(), remote_path, &staged_tree, &stage_flags, &mut logger, Some(&*progress), 0).await?;
                        check_not_cancelled_before_publication(Some(&*task.cancel_flag))?;
                        if f.merge_directories {
                            merge_staged_local_tree(
                                &staged_tree,
                                local_dest,
                                f.preserve_time && f.preserve_time_dirs,
                                &task.cancel_flag,
                                0,
                            )?;
                        } else {
                            sshboss_platform::gui_os::rename_no_replace(&staged_tree, local_dest)
                                .map_err(|e| format!("Cannot publish downloaded directory '{}': {e}", local_dest.display()))?;
                        }
                    }
                    if let Some(children) = move_children {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: local tree was published, but cancellation left the remote source intact.".to_string());
                        }
                        delete_snapshotted_remote_tree(session.as_ref(), remote_path, &children).await?;
                    }
                } else {
                    if entry.is_symlink { return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string()); }
                    let leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
                    let ascii_conv = wants_ascii_conversion(f.transfer_mode, leaf);
                    let transferred = if saf_dest {
                        if f.resume {
                            return Err(crate::VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string());
                        }
                        if f.newer_only {
                            // Permissive on a refused read, and it stays that way
                            // for the reason `destination_state`'s granted-folder
                            // arm gives: the bridge answers a document that is not
                            // there and one it cannot read identically, so refusing
                            // here would fail the first download into every folder
                            // that has nothing in it yet. The three OS-path sites
                            // beside this one do refuse, through
                            // `newer_only_decision`.
                            if let Ok(existing) = self.local_fs.stat(&local_dest.to_string_lossy()) {
                                if !existing.is_dir && entry.mtime > 0 && existing.mtime >= entry.mtime {
                                    return Ok(());
                                }
                            }
                        }
                        let stage = sshboss_engine::transfer::stage_dir("sshboss-saf-download-")
                            .map_err(|e| format!("Cannot create download staging directory: {e}"))?;
                        let staged_file = stage.path().join("contents");
                        let mut sf = f.clone();
                        sf.transfer_mode = TransferMode::Binary;
                        sf.append = false;
                        sf.no_clobber = true;
                        sf.cleanup_download_stage = true;
                        let transferred = download_single_file(session.as_ref(), remote_path, Some(&entry), &staged_file, &sf, &mut logger, Some(&*progress)).await?;
                        if transferred {
                            if ascii_conv {
                                let raw = std::fs::read(&staged_file).map_err(|e| e.to_string())?;
                                let converted = convert_eol_bytes(&raw, f.eol_override.unwrap_or_else(EolStyle::local_native));
                                std::fs::write(&staged_file, &converted).map_err(|e| e.to_string())?;
                            }
                            let fs = self.local_fs.clone();
                            let dest = local_dest.to_string_lossy().into_owned();
                            let no_replace = !*allow_overwrite;
                            let append = f.append;
                            let cancel = Arc::clone(&task.cancel_flag);
                            let published = tokio::task::spawn_blocking(move || {
                                if append {
                                    append_staged_file_to_saf(fs.as_ref(), &staged_file, &dest, &cancel)
                                } else {
                                    publish_staged_file_to_saf(fs.as_ref(), &staged_file, &dest, no_replace, &cancel)
                                }
                            })
                            .await
                            .map_err(|e| format!("Local worker panicked: {e}"))?;
                            published?;
                        }
                        transferred
                    } else if f.resume {
                        if !f.file_mask.is_empty()
                            && !f.file_mask.accepts(leaf, false, entry.size, entry.mtime.max(0) as u64, leaf)
                        {
                            false
                        } else {
                            sshboss_engine::transfer::download_verified_resume(session.as_ref(), remote_path, &entry, local_dest, &f, &mut logger, Some(&*progress)).await?;
                            true
                        }
                    } else if ascii_conv && !f.append {
                        let parent = sshboss_platform::parent_dir(local_dest);
                        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create local directory '{}': {e}", parent.display()))?;
                        let stage_dir = sshboss_engine::transfer::stage_dir_in(".sshboss-ascii-dl-", parent)
                            .map_err(|e| format!("Cannot create temporary download directory: {e}"))?;
                        let staged_raw = stage_dir.path().join("raw");
                        let mut sf = f.clone();
                        sf.transfer_mode = TransferMode::Binary;
                        sf.no_clobber = true;
                        sf.cleanup_download_stage = true;
                        if sf.newer_only {
                            let local_stat = sshboss_platform::gui_os::stat_extended(local_dest);
                            match newer_only_decision(
                                newer_only_entry_side(&entry),
                                newer_only_local_destination(&local_stat),
                            ) {
                                NewerCheck::Transfer => {}
                                NewerCheck::Skip => return Ok(()),
                                NewerCheck::Refuse(reason) => {
                                    return Err(unchecked_newer_only(leaf, &reason));
                                }
                            }
                        }
                        let staged_ok = download_single_file(session.as_ref(), remote_path, Some(&entry), &staged_raw, &sf, &mut logger, Some(&*progress)).await?;
                        if staged_ok {
                            let raw = std::fs::read(&staged_raw).map_err(|e| format!("Cannot read staged download: {e}"))?;
                            let converted = convert_eol_bytes(&raw, f.eol_override.unwrap_or_else(EolStyle::local_native));
                            let staged_conv = stage_dir.path().join("converted");
                            std::fs::write(&staged_conv, &converted).map_err(|e| format!("Cannot write converted download: {e}"))?;
                            apply_downloaded_attrs(&staged_conv, &entry, &f);
                            check_not_cancelled_before_publication(Some(&*task.cancel_flag))?;
                            if f.no_clobber {
                                sshboss_platform::publish_no_replace(&staged_conv, local_dest).map_err(|e| format!("Cannot publish downloaded file '{}': {e}", local_dest.display()))?;
                            } else {
                                std::fs::rename(&staged_conv, local_dest).map_err(|e| format!("Cannot replace local file '{}': {e}", local_dest.display()))?;
                            }
                        }
                        staged_ok
                    } else {
                        download_single_file(session.as_ref(), remote_path, Some(&entry), local_dest, &f, &mut logger, Some(&*progress)).await?
                    };
                    if *delete_source && transferred {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: local file was published, but cancellation left the remote source intact.".to_string());
                        }
                        let supports_if_match = super::keeps_etags(session.scheme());
                        if let Some(etag) = f.source_etag.as_deref().filter(|_| supports_if_match) {
                            session.remove_if_match(remote_path, etag).await.map_err(|e| format!("Move incomplete: local file was published, but remote source deletion could not be confirmed; the source may or may not exist: {e}"))?;
                        } else {
                            let after = session.stat(remote_path).await.map_err(|e| format!("Move incomplete: local file was published, but remote source could not be verified before deletion: {e}"))?
                                .ok_or_else(|| "Move incomplete: local file was published, and remote source disappeared before deletion.".to_string())?;
                            if after.is_dir || after.is_symlink || after.size != entry.size || after.mtime != entry.mtime {
                                return Err("Move incomplete: local file was published, but remote source changed during transfer and was kept intact.".to_string());
                            }
                            session.remove_file(remote_path).await.map_err(|e| format!("Move incomplete: local file was published, but remote source deletion failed: {e}"))?;
                        }
                    }
                }
                Ok(())
            }
            QueueJob::RemoteUpload {
                session,
                local_src,
                remote_dest,
                allow_overwrite,
                delete_source,
                flags,
                ..
            } => {
                let orig_local_src = local_src.clone();
                let saf_source = crate::is_saf_path(&orig_local_src.to_string_lossy());
                // A provider URI has no stable conditional-delete primitive.
                // Refuse before staging or publishing rather than delete a
                // document that may have changed during upload.
                if saf_source && *delete_source {
                    return Err(crate::GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED.to_string());
                }
                if let Some(expected) = self.expected_destination(task.id) {
                    let current = match session.stat(remote_dest).await.map_err(|e| e.to_string())? {
                        Some(entry) => destination_identity(entry.size, entry.mtime, entry.is_dir),
                        None => return Err("Destination changed since overwrite was approved: it no longer exists.".to_string()),
                    };
                    if current != expected {
                        return Err("Destination changed since overwrite was approved; refusing to overwrite.".to_string());
                    }
                }
                let upload_stage = if saf_source {
                    let fs = self.local_fs.clone();
                    let uri = orig_local_src.to_string_lossy().into_owned();
                    let cancel = Arc::clone(&task.cancel_flag);
                    let staged = tokio::task::spawn_blocking(move || {
                        stage_saf_upload_source(fs.as_ref(), &uri, &cancel)
                    })
                    .await
                    .map_err(|e| format!("Local worker panicked: {e}"))?;
                    Some(staged?)
                } else {
                    None
                };
                let local_src: &Path = upload_stage.as_ref().map(|stage| stage.root.as_path()).unwrap_or(local_src);
                let source_meta = std::fs::symlink_metadata(local_src).map_err(|e| format!("Cannot inspect local source '{}': {e}", local_src.display()))?;
                if let Some(entry) = session.stat(remote_dest).await.map_err(|e| e.to_string())? {
                    let allowed_dir = source_meta.is_dir() && !source_meta.file_type().is_symlink() && flags.merge_directories && entry.is_dir && !entry.is_symlink;
                    let allowed_file = source_meta.is_file() && (*allow_overwrite || flags.append) && !entry.is_dir && !entry.is_symlink;
                    if !allowed_dir && !allowed_file { return Err("Destination changed or merge/overwrite was not approved.".to_string()); }
                }
                // A resumed upload continues exactly this partial: the
                // engine reads it back and compares its bytes with the
                // local prefix before appending, and discards it when they
                // differ, so finding it here is the expected case.
                if !flags.ftp_risky_publish && !flags.append && !flags.resume {
                    if let Some(stage) = sshboss_engine::transfer::remote_stage_path(remote_dest, None) {
                        if session.stat(&stage).await.map_err(|e| e.to_string())?.is_some() {
                            return Err(format!("A partial file already exists at '{stage}'; remove it before retrying."));
                        }
                    }
                }
                let meta = source_meta;
                let mut f = flags.clone();
                f.delete_source = false;
                f.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                f.no_clobber = !*allow_overwrite && !f.append && !f.ftp_risky_publish;
                if *allow_overwrite && !f.append && session.scheme().is_ssh() {
                    f.sftp_risky_publish = true;
                    f.no_clobber = false;
                }
                // Exclusive creation and staged publication are separate
                // modes; the engine refuses their combination. A resumed
                // SFTP upload arrives with staged publication already set
                // and no_clobber still on (the destination is new).
                if f.sftp_risky_publish {
                    f.no_clobber = false;
                }
                if meta.is_dir() {
                    f.no_clobber = !f.ftp_risky_publish;
                    f.sftp_risky_publish = false;
                    // For a move, snapshot the local tree before the upload
                    // reads it: the deletion below verifies each entry against
                    // that snapshot, so anything changed meanwhile is kept.
                    let move_children = if *delete_source {
                        Some(snapshot_local_tree(&orig_local_src, "", 0)?)
                    } else {
                        None
                    };
                    upload_new_remote_tree(session.as_ref(), local_src, remote_dest, &f, &mut logger, Some(&*progress), 0).await
                        .map_err(|e| format!("Upload failed; a partial remote tree may remain: {e}"))?;
                    if let Some(children) = move_children {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: destination tree was uploaded, but cancellation left the local source intact.".to_string());
                        }
                        delete_snapshotted_local_tree(&orig_local_src, &children)?;
                    }
                } else {
                    if meta.file_type().is_symlink() || !meta.is_file() { return Err("Refusing to transfer a symlink or non-file.".to_string()); }
                    let transferred = upload_staged_or_binary_file(
                        session.as_ref(),
                        local_src,
                        remote_dest,
                        &f,
                        &mut logger,
                        Some(&*progress),
                    )
                    .await.map_err(|e| format!("Upload failed; a partial or completed remote destination or temporary file may remain: {e}"))?;
                    if *delete_source && transferred {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: destination was uploaded, but cancellation left the local source intact.".to_string());
                        }
                        ensure_move_source_unchanged(&orig_local_src, &meta)?;
                        std::fs::remove_file(&orig_local_src)
                            .map_err(|e| format!("Move incomplete: destination was uploaded, but local source could not be removed: {e}"))?;
                    }
                }
                Ok(())
            }
            QueueJob::LocalCopyOrMove {
                source,
                target,
                move_item,
                policy,
                flags,
            } => {
                self.check_expected_local_destination(task.id, &target.to_string_lossy())?;
                let mv = *move_item;
                let pol = *policy;
                let local_flags = flags.clone();
                let cancel = Arc::clone(&task.cancel_flag);
                let prog = progress.clone();
                if crate::is_saf_path(&source.to_string_lossy()) || crate::is_saf_path(&target.to_string_lossy()) {
                    let fs = self.local_fs.clone();
                    let src = source.to_string_lossy().into_owned();
                    let dst = target.to_string_lossy().into_owned();
                    if mv {
                        return Err(crate::GRANTED_FOLDER_MOVE_UNSUPPORTED.to_string());
                    }
                    tokio::task::spawn_blocking(move || {
                        execute_local_item_fs(fs.as_ref(), &src, &dst, pol, &local_flags, &cancel, &*prog)
                    })
                    .await
                    .map_err(|e| format!("Local worker panicked: {e}"))?
                } else {
                    let src = source.clone();
                    let dst = target.clone();
                    tokio::task::spawn_blocking(move || {
                        execute_local_item(&src, &dst, mv, pol, &local_flags, &cancel, &*prog)
                    })
                    .await
                    .map_err(|e| format!("Local worker panicked: {e}"))?
                }
            }
            QueueJob::StagedRemoteTransfer { source_session, target_session, target_tab: _, source, target, etag, source_entry, move_item, target_ftp_risky_publish } => {
                let stage = sshboss_engine::transfer::stage_dir("sshboss-cross-move-")
                    .map_err(|e| format!("Cannot create local move staging directory: {e}"))?;
                let payload = stage.path().join("payload");
                let mut download_flags = TransferFlags::default();
                download_flags.no_clobber = true;
                download_flags.cleanup_download_stage = true;
                download_flags.resume_support = sshboss_engine::presets::ResumeSupportMode::On;
                download_flags.source_etag = etag.clone();
                download_flags.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                if source_entry.is_dir {
                    // For a move, snapshot the remote tree before any of its
                    // bytes are fetched: that snapshot is what the deletion
                    // below verifies each child against after publication.
                    let move_children = if *move_item {
                        Some(snapshot_remote_tree(source_session.as_ref(), source, "", 0).await?)
                    } else {
                        None
                    };
                    download_staged_remote_tree(source_session.as_ref(), source, &payload, &download_flags, &mut logger, Some(&*progress), 0).await?;
                    if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled before upload; source remains.".to_string()); }
                    let mut flags = TransferFlags::default();
                    flags.ftp_risky_publish = *target_ftp_risky_publish;
                    flags.no_clobber = !*target_ftp_risky_publish;
                    flags.preserve_time = false;
                    flags.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                    upload_new_remote_tree(target_session.as_ref(), &payload, target, &flags, &mut logger, Some(&*progress), 0).await
                        .map_err(|e| if *move_item {
                            format!("Move incomplete: upload failed; source remains and a partial remote tree may remain: {e}")
                        } else {
                            format!("Copy failed; source remains and a partial remote tree may remain: {e}")
                        })?;
                    // For a move, delete the source tree after successful upload.
                    if let Some(children) = move_children {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: destination tree was uploaded, but cancellation left the source intact.".to_string());
                        }
                        delete_snapshotted_remote_tree(source_session.as_ref(), source, &children).await
                            .map_err(|e| format!("Move incomplete: destination tree was uploaded, but source deletion failed: {e}"))?;
                    }
                    return Ok(());
                }
                download_single_file(source_session.as_ref(), source, Some(source_entry), &payload, &download_flags, &mut logger, Some(&*progress)).await?;
                let staged_len = std::fs::metadata(&payload).map_err(|e| format!("Cannot inspect staged move: {e}"))?.len();
                if staged_len != source_entry.size { return Err("Source length changed during conditional download; source remains.".to_string()); }
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled before upload; source remains.".to_string()); }
                let mut upload_flags = TransferFlags::default();
                upload_flags.ftp_risky_publish = *target_ftp_risky_publish;
                upload_flags.no_clobber = !*target_ftp_risky_publish;
                upload_flags.preserve_time = false;
                upload_flags.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                upload_single_file(target_session.as_ref(), &payload, target, &upload_flags, &mut logger, Some(&*progress)).await
                    .map_err(|e| if *move_item { format!("Move incomplete: source remains; destination may contain a partial or completed file: {e}") } else { format!("Copy failed; source remains and destination may contain a partial or completed file: {e}") })?;
                if !*move_item { return Ok(()); }
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Move incomplete: destination was uploaded; cancellation left the source in place.".to_string()); }
                if let Some(etag) = etag.as_deref() {
                    source_session.remove_if_match(source, etag).await
                        .map_err(|e| format!("Move incomplete: destination was uploaded; source deletion was not confirmed and the source may or may not remain: {e}"))?;
                } else {
                    let after = source_session.stat(source).await
                        .map_err(|e| format!("Move incomplete: destination was uploaded; source could not be verified before deletion: {e}"))?
                        .ok_or_else(|| "Move incomplete: destination was uploaded; source disappeared before deletion.".to_string())?;
                    if after.is_dir || after.is_symlink || after.size != source_entry.size || after.mtime != source_entry.mtime {
                        return Err("Move incomplete: destination was uploaded, but source changed during transfer and was kept intact.".to_string());
                    }
                    source_session.remove_file(source).await
                        .map_err(|e| format!("Move incomplete: destination was uploaded; source deletion failed: {e}"))?;
                }
                Ok(())
            }
            QueueJob::DavMove { session, source, target, etag, is_dir } => {
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled by user.".to_string()); }
                session.dav_move_if_match(source, target, etag, *is_dir).await
                    .map_err(|e| format!("Move incomplete: {e}"))?;
                Ok(())
            }
            QueueJob::SessionMove { session, source, target } => {
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled by user.".to_string()); }
                session.rename_no_replace(source, target).await
                    .map_err(|e| format!("Move not confirmed: {e}"))?;
                Ok(())
            }
            QueueJob::RemoteToRemote {
                src_session,
                dst_session,
                same_endpoint,
                src_path,
                dst_path,
                move_item,
                staging_root,
            } => {
                execute_remote_to_remote(
                    src_session.as_ref(),
                    dst_session.as_ref(),
                    *same_endpoint,
                    src_path,
                    dst_path,
                    *move_item,
                    staging_root,
                    &*progress,
                )
                .await
            }
            QueueJob::SyncRun {
                session,
                vault,
                config_dir,
                host_key,
                local_root,
                remote_root,
                opts,
                excluded_paths,
            } => {
                let state_key = SyncState::make_key(
                    host_key,
                    &local_root.to_string_lossy(),
                    remote_root,
                );
                let mut state = SyncState::load(config_dir, &state_key, vault.as_ref())?;
                // A granted root plans and applies through `LocalFs`; a
                // plain root keeps the direct path, byte for byte as before.
                let saf_fs = if crate::is_saf_path(&local_root.to_string_lossy()) {
                    Some(self.local_fs.as_ref())
                } else {
                    None
                };
                let mut run_opts = opts.clone();
                run_opts.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                let planned_items = plan_synchronization(
                    session.as_ref(),
                    local_root,
                    remote_root,
                    &run_opts,
                    &state,
                    saf_fs,
                )
                .await?;
                let items = filter_excluded_sync_items(planned_items, excluded_paths);
                if let Err(err) = apply_sync_plan(
                    session.as_ref(),
                    local_root,
                    remote_root,
                    &items,
                    &run_opts,
                    &mut state,
                    &mut logger,
                    saf_fs,
                )
                .await
                {
                    return Err(sync_apply_failure(&err, state.save(config_dir, &state_key, vault.as_ref())));
                }
                state.save(config_dir, &state_key, vault.as_ref()).map_err(|error| format!("Synchronization file operations completed, but the baseline could not be saved: {error}"))?;
                Ok(())
            }
            QueueJob::KeepUpToDate {
                session,
                local_root,
                remote_root,
                opts,
            } => {
                let saf_fs = if crate::is_saf_path(&local_root.to_string_lossy()) {
                    Some(self.local_fs.as_ref())
                } else {
                    None
                };
                let mut run_opts = opts.clone();
                run_opts.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                run_opts.install_signal_handlers = false;
                let result = run_keep_up_to_date(
                    session.as_ref(),
                    local_root,
                    remote_root,
                    saf_fs,
                    &run_opts,
                    &mut logger,
                    |_| {},
                )
                .await;
                if is_interrupted() {
                    clear_interrupted();
                    return Err("Watching the directory stopped.".to_string());
                }
                result.map(|_| ())
            }
        };
        // The row reports the transfer, and a record that could not be written
        // must not change that: the transfer is what the user asked for and the
        // log is best-effort. It still has to be handed on, or a queue task's
        // missing records stay invisible while a GUI operation's are reported.
        if let Some(reason) = logger.write_failure() {
            self.note_xml_log_failure(&reason);
        }
        result
    }
}

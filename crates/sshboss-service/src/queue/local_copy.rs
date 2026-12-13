//! Local-to-local, SAF, newer-only, and remote-to-remote transfer execution helpers.

use std::io::{Read, Write};

use rand::Rng;
use sshboss_engine::transfer::{download_directory_recursive, upload_directory_recursive};
use sshboss_platform::gui_os::create_local_symlink_path;
use sshboss_platform::{saf_document_too_large, MAX_SAF_DOCUMENT_BYTES};

use super::*;

/// The hazard a per-destination existence check cannot see: a directory that
/// would be copied or moved into itself or into one of its own subdirectories,
/// which the copy would follow into its own output until cancelled.
/// `canon_dest` is the canonicalized path the operation writes into, so the
/// comparison is by identity and not by spelling.
fn local_directory_into_itself(source: &Path, canon_dest: &Path) -> bool {
    match std::fs::canonicalize(source) {
        Ok(canon_src) => canon_src.is_dir() && canon_dest.starts_with(&canon_src),
        // A source this process cannot resolve is the copy's own problem to
        // report; inventing an overlap from an unresolved path would refuse
        // copies that are fine.
        Err(_) => false,
    }
}

/// Where an operation writing `path` will really write, canonicalized: `path`
/// itself when it exists, otherwise the nearest ancestor that does. A
/// destination that is not there yet still has to be compared against the
/// source, and the only part of it that can be resolved is the directory it
/// would be created in.
fn canonical_write_root(path: &Path) -> PathBuf {
    let mut probe: &Path = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(probe) {
            return canon;
        }
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            _ => return path.to_path_buf(),
        }
    }
}

pub fn check_local_conflicts_and_overlap(
    sources: &[PathBuf],
    dest_dir: &Path,
    policy: ConflictPolicy,
) -> Result<(), LocalConflictError> {
    let canon_dest = std::fs::canonicalize(dest_dir).unwrap_or_else(|_| dest_dir.to_path_buf());
    let mut conflicts = Vec::new();

    for src in sources {
        let Some(name_os) = src.file_name() else {
            return Err(LocalConflictError {
                message: format!("Invalid source path '{}'.", src.display()),
                conflicts: Vec::new(),
            });
        };
        let name = name_os.to_string_lossy().into_owned();
        let target = dest_dir.join(name_os);

        if src == &target {
            return Err(LocalConflictError {
                message: format!("Source and destination are identical ('{name}')."),
                conflicts: Vec::new(),
            });
        }
        if local_directory_into_itself(src, &canon_dest) {
            return Err(LocalConflictError {
                message: format!(
                    "Cannot copy or move directory '{name}' into itself or one of its subdirectories."
                ),
                conflicts: Vec::new(),
            });
        }

        if policy == ConflictPolicy::Ask {
            match local_destination_state(&target) {
                LocalDestinationState::Present(_) => conflicts.push(name),
                LocalDestinationState::Missing => {}
                // Listing this name as a conflict would tell the user something
                // already exists at a destination nobody could read, and leaving
                // it out lets the ask pass with no question asked at all. Neither
                // is an answer, so the preflight says it could not make one.
                LocalDestinationState::Unknown(reason) => {
                    return Err(LocalConflictError {
                        message: unchecked_destination(target.display(), &reason),
                        conflicts: Vec::new(),
                    });
                }
            }
        }
    }

    if !conflicts.is_empty() {
        return Err(LocalConflictError {
            message: format!(
                "{} destination item(s) already exist: {}",
                conflicts.len(),
                conflicts.join(", ")
            ),
            conflicts,
        });
    }
    Ok(())
}

/// The OS-path twin of `destination_state`: what
/// `std::fs::symlink_metadata` of a local destination means when a conflict
/// policy is about to be applied to it.
///
/// These are the checks the desktop copy and move paths run, and every one of
/// them decides whether a write may replace what is already there, whether `Ask`
/// asks, whether `Skip` skips, and whether `Rename` renames. `NotFound` is the
/// ordinary answer - this copy is what creates the destination - and is the only
/// one a caller may proceed on. Anything else is a check that was not made.
enum LocalDestinationState {
    Missing,
    Present(std::fs::Metadata),
    Unknown(String),
}

fn local_destination_state(target: &Path) -> LocalDestinationState {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => LocalDestinationState::Present(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => LocalDestinationState::Missing,
        Err(error) => LocalDestinationState::Unknown(error.to_string()),
    }
}

fn unique_local_target(target: &Path) -> PathBuf {
    // Only a name whose absence was proven is offered; see `unique_fs_target`.
    if matches!(local_destination_state(target), LocalDestinationState::Missing) {
        return target.to_path_buf();
    }
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let (stem, ext) = match file_name.rfind('.') {
        Some(idx) if idx > 0 => (&file_name[..idx], &file_name[idx..]),
        _ => (file_name.as_str(), ""),
    };
    for n in 1..10_000 {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if matches!(local_destination_state(&candidate), LocalDestinationState::Missing) {
            return candidate;
        }
    }
    let mut rnd = [0u8; 4];
    rand::rng().fill_bytes(&mut rnd);
    parent.join(format!(
        "{stem}-{}{ext}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

pub fn remove_path_any(path: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Windows reports ERROR_PATH_NOT_FOUND both for an absent path and
            // for a non-directory ancestor. Only the former is safe to treat
            // as already removed. Walk up until an existing directory is found.
            let mut ancestor = path.parent();
            while let Some(parent) = ancestor.filter(|p| !p.as_os_str().is_empty()) {
                match std::fs::metadata(parent) {
                    Ok(meta) if meta.is_dir() => return Ok(()),
                    Ok(_) => return Err(format!("Cannot remove '{}': an ancestor is not a directory", path.display())),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => ancestor = parent.parent(),
                    Err(error) => return Err(error.to_string()),
                }
            }
            return Ok(());
        },
        Err(e) => return Err(e.to_string()),
    };
    if meta.file_type().is_symlink() {
        sshboss_platform::gui_os::remove_local_symlink(path).map_err(|e| e.to_string())
    } else if !meta.is_dir() {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    } else {
        std::fs::remove_dir_all(path).map_err(|e| e.to_string())
    }
}

pub(super) fn execute_local_item_with_flags(
    source: &Path,
    target: &Path,
    move_item: bool,
    policy: ConflictPolicy,
    flags: &TransferFlags,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let src_meta = std::fs::symlink_metadata(source)
        .map_err(|e| format!("Cannot inspect '{}': {e}", source.display()))?;
    if move_item {
        if policy != ConflictPolicy::Ask || src_meta.file_type().is_symlink() {
            return Err("Local moves require a new destination and a non-symlink source.".to_string());
        }
        return sshboss_platform::gui_os::rename_no_replace(source, target)
            .map_err(|e| format!("Cannot atomically move '{}' to '{}': {e}", source.display(), target.display()));
    }

    let mut effective_target = target.to_path_buf();
    match local_destination_state(&effective_target) {
        LocalDestinationState::Present(dst_meta) => {
            match policy {
                ConflictPolicy::Skip => {
                    if !src_meta.is_dir() || src_meta.file_type().is_symlink() {
                        return Ok(());
                    }
                }
                ConflictPolicy::Rename => {
                    effective_target = unique_local_target(&effective_target);
                }
                ConflictPolicy::Overwrite => {}
                ConflictPolicy::Ask => {
                    if !(src_meta.is_dir()
                        && !src_meta.file_type().is_symlink()
                        && flags.merge_directories
                        && dst_meta.is_dir()
                        && !dst_meta.file_type().is_symlink())
                    {
                        return Err(format!(
                            "Destination '{}' already exists.",
                            effective_target.display()
                        ));
                    }
                }
            }
        }
        LocalDestinationState::Missing => {}
        LocalDestinationState::Unknown(reason) => {
            return Err(unchecked_destination(effective_target.display(), &reason));
        }
    }

    // The per-item guard above answers whether this one destination may be
    // written. Two decisions it cannot make are made here, before the first
    // byte moves, and until now nothing outside a test module could reach
    // either (D5): a source that would land on itself, which an `Overwrite`
    // copy would truncate in place, and a directory copied or moved into itself
    // or one of its own subdirectories, which
    // `local_copy_recursive_with_flags` has no guard against and would follow
    // into its own output until cancelled.
    //
    // Both are `check_local_conflicts_and_overlap`'s decisions, shared with it
    // rather than duplicated. That function's third decision - the list of
    // destination items that already exist - is not called here, and cannot be:
    // it is written for many sources landing in one destination *directory*,
    // while `QueueJob::LocalCopyOrMove` carries one source and that source's
    // full destination path. Handing it that path would make it join the
    // source's name onto a file and ask about a location nothing writes to,
    // which under `Ask` refuses a legitimate `merge_directories` copy whose
    // destination tree already holds an entry named like the source. Existence
    // is the guard's answer above, in all five policy arms.
    let item_name = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| source.display().to_string());
    if source == effective_target.as_path() {
        return Err(format!("Source and destination are identical ('{item_name}')."));
    }
    if local_directory_into_itself(source, &canonical_write_root(&effective_target)) {
        return Err(format!(
            "Cannot copy or move directory '{item_name}' into itself or one of its subdirectories."
        ));
    }

    let mut copied = 0u64;
    let total = compute_local_size(source);
    local_copy_recursive_with_flags(
        source,
        &effective_target,
        policy,
        flags,
        cancel,
        &mut copied,
        total,
        progress,
    )
}

#[cfg(test)]
pub(super) fn execute_local_item(
    source: &Path,
    target: &Path,
    move_item: bool,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    execute_local_item_with_flags(
        source,
        target,
        move_item,
        policy,
        &TransferFlags::default(),
        cancel,
        progress,
    )
}

pub(super) fn local_copy_recursive_with_flags(
    source: &Path,
    target: &Path,
    policy: ConflictPolicy,
    flags: &TransferFlags,
    cancel: &AtomicBool,
    copied: &mut u64,
    total: u64,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let meta = std::fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    let ft = meta.file_type();
    if ft.is_dir() {
        match local_destination_state(target) {
            LocalDestinationState::Present(existing) => {
                if existing.file_type().is_symlink() || !existing.is_dir() {
                    match policy {
                        ConflictPolicy::Skip => return Ok(()),
                        ConflictPolicy::Overwrite => remove_path_any(target)?,
                        ConflictPolicy::Rename => {
                            let alt = unique_local_target(target);
                            return local_copy_recursive_with_flags(source, &alt, policy, flags, cancel, copied, total, progress);
                        }
                        ConflictPolicy::Ask => return Err("Destination is not a directory.".to_string()),
                    }
                }
            }
            LocalDestinationState::Missing => {}
            LocalDestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target.display(), &reason));
            }
        }
        std::fs::create_dir_all(target).map_err(|e| e.to_string())?;
        let mut children: Vec<_> = std::fs::read_dir(source)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let child_src = child.path();
            let child_name = child.file_name().to_string_lossy().into_owned();
            if let Ok(cmeta) = std::fs::symlink_metadata(&child_src) {
                let cmtime = sshboss_platform::gui_os::stat_extended(&child_src)
                    .map(|s| s.mtime_secs.max(0) as u64)
                    .unwrap_or(0);
                if !flags.file_mask.is_empty()
                    && !flags.file_mask.accepts(&child_name, cmeta.is_dir(), cmeta.len(), cmtime, &child_name)
                {
                    continue;
                }
            }
            let child_dst = target.join(child.file_name());
            local_copy_recursive_with_flags(&child_src, &child_dst, policy, flags, cancel, copied, total, progress)?;
        }
        if flags.preserve_time && flags.preserve_time_dirs {
            if let Ok(src_ext) = sshboss_platform::gui_os::stat_extended(source) {
                if src_ext.mtime_secs > 0 {
                    apply_local_file_times(target, src_ext.mtime_secs, src_ext.mtime_secs);
                }
            }
        }
        return Ok(());
    }
    if flags.newer_only {
        let source_stat = sshboss_platform::gui_os::stat_extended(source);
        let target_stat = sshboss_platform::gui_os::stat_extended(target);
        match newer_only_decision(
            newer_only_source(&source_stat),
            newer_only_local_destination(&target_stat),
        ) {
            NewerCheck::Transfer => {}
            NewerCheck::Skip => return Ok(()),
            NewerCheck::Refuse(reason) => {
                let name = source.file_name().map(|s| s.to_string_lossy().into_owned());
                return Err(unchecked_newer_only(
                    name.unwrap_or_else(|| source.to_string_lossy().into_owned()),
                    &reason,
                ));
            }
        }
    }
    let bytes_before = *copied;
    let Some(copied_target) = local_copy_leaf(source, target, policy, cancel, copied, total, progress)? else {
        return Ok(());
    };
    if !ft.is_symlink() {
        if let PresetPermissions::Mode(mode) = flags.permissions {
            apply_local_permissions(&copied_target, mode);
        }
        if !flags.preserve_time {
            if let Ok(now_secs) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                let now = now_secs.as_secs() as i64;
                apply_local_file_times(&copied_target, now, now);
            }
        }
    }
    if let Some(kb) = flags.speed_kbytes_per_sec.filter(|&s| s > 0) {
        let delta = copied.saturating_sub(bytes_before);
        let millis = delta.saturating_mul(1000) / kb.saturating_mul(1024).max(1);
        if millis > 0 {
            std::thread::sleep(Duration::from_millis(millis.min(5_000)));
        }
    }
    Ok(())
}

fn compute_local_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if !meta.is_dir() {
        return meta.len();
    }
    let mut sum = 0u64;
    if let Ok(rd) = std::fs::read_dir(path) {
        for entry in rd.flatten() {
            sum = sum.saturating_add(compute_local_size(&entry.path()));
        }
    }
    sum
}

fn local_copy_leaf(
    source: &Path,
    target: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    copied: &mut u64,
    total: u64,
    progress: &ProgressCallback,
) -> Result<Option<PathBuf>, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let meta = std::fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    let ft = meta.file_type();

    if ft.is_symlink() {
        let link_dest = std::fs::read_link(source).map_err(|e| e.to_string())?;
        match local_destination_state(target) {
            LocalDestinationState::Present(_) => match policy {
                ConflictPolicy::Skip => return Ok(None),
                ConflictPolicy::Overwrite => {
                    // Create the replacement first, in the same directory so
                    // relative link targets retain their intended spelling.
                    let parent = target.parent().unwrap_or_else(|| Path::new("."));
                    for _ in 0..8 {
                        let mut random = [0u8; 16];
                        rand::rng().fill_bytes(&mut random);
                        let stage = parent.join(format!(".sshboss-link-{}", sshboss_crypto::digests::hex_encode(&random)));
                        match create_local_symlink_path(&link_dest, &stage) {
                            Ok(()) => {
                                if cancel.load(Ordering::SeqCst) {
                                    let _ = sshboss_platform::gui_os::remove_local_symlink(&stage);
                                    return Err("Cancelled by user.".to_string());
                                }
                                let result = crate::CommanderService::rename_local_path(&stage, target, true);
                                if result.is_err() && std::fs::read_link(&stage).is_ok_and(|value| value == link_dest) {
                                    let _ = sshboss_platform::gui_os::remove_local_symlink(&stage);
                                }
                                return result.map(|()| Some(target.to_path_buf()));
                            }
                            Err(sshboss_platform::PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                            Err(error) => return Err(error.to_string()),
                        }
                    }
                    return Err("Cannot allocate a temporary name for the copied link.".to_string());
                }
                ConflictPolicy::Rename => {
                    let alt = unique_local_target(target);
                    return local_copy_leaf(source, &alt, policy, cancel, copied, total, progress);
                }
                ConflictPolicy::Ask => return Err(format!("Destination '{}' already exists.", target.display())),
            },
            LocalDestinationState::Missing => {},
            LocalDestinationState::Unknown(reason) => return Err(unchecked_destination(target.display(), &reason)),
        }
        create_local_symlink_path(&link_dest, target).map_err(|e| e.to_string())?;
        return Ok(Some(target.to_path_buf()));
    }

    match local_destination_state(target) {
        LocalDestinationState::Present(existing) => {
            match policy {
                ConflictPolicy::Skip => return Ok(None),
                ConflictPolicy::Overwrite if existing.is_file() && !existing.file_type().is_symlink() => {},
                ConflictPolicy::Overwrite => return Err(crate::SYMLINK_OR_NON_FILE_OVERWRITE_REFUSED.to_string()),
                ConflictPolicy::Rename => {
                    let alt = unique_local_target(target);
                    return local_copy_leaf(source, &alt, policy, cancel, copied, total, progress);
                }
                ConflictPolicy::Ask => {
                    return Err(format!("Destination '{}' already exists.", target.display()));
                }
            }
        }
        LocalDestinationState::Missing => {}
        LocalDestinationState::Unknown(reason) => {
            return Err(unchecked_destination(target.display(), &reason));
        }
    }

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_name = format!(
        ".sshboss-part-{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let tmp_path = parent.join(tmp_name);

    let mut created_tmp = false;
    let copy_res = (|| -> Result<(), String> {
        let mut reader = std::fs::File::open(source).map_err(|e| e.to_string())?;
        let mut writer = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path).map_err(|e| e.to_string())?;
        created_tmp = true;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("Cancelled by user.".to_string());
            }
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            *copied = copied.saturating_add(n as u64);
            progress(*copied, total);
            if cancel.load(Ordering::SeqCst) {
                return Err("Cancelled by user.".to_string());
            }
        }
        writer.sync_all().map_err(|e| e.to_string())?;
        drop(writer);

        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(source) {
            apply_local_permissions(&tmp_path, ext.mode);
            apply_local_file_times(&tmp_path, ext.mtime_secs, ext.mtime_secs);
        }
        if policy == ConflictPolicy::Ask || policy == ConflictPolicy::Skip || policy == ConflictPolicy::Rename {
            // Publish without replacing a destination created after preflight.
            sshboss_platform::publish_no_replace(&tmp_path, target).map_err(|e| e.to_string())?;
            // Android's publication moves the staged name; elsewhere it is a
            // second link, and the staged copy has to go.
            let _ = std::fs::remove_file(&tmp_path);
        } else {
            std::fs::rename(&tmp_path, target).map_err(|e| e.to_string())?;
        }
        Ok(())
    })();

    if copy_res.is_err() && created_tmp {
        let _ = std::fs::remove_file(&tmp_path);
    }
    copy_res.map(|()| Some(target.to_path_buf()))
}

/// Splits a granted document URI into its parent URI and leaf name. Only
/// URIs the service itself built are ever split here — `resolve_contained`
/// leaves and `join_fs_child` joins — so every `/document/` segment is one
/// leaf and `rsplit_once` inverts the join exactly.
fn saf_split_uri(uri: &str) -> Option<(String, String)> {
    let parsed = sshboss_platform::parse_saf_document_uri(uri).ok()?;
    if parsed.documents.is_empty() {
        return None;
    }
    Some((parsed.parent_uri(), parsed.leaf_name()))
}

/// Joins one listed name onto a directory that is either a granted document
/// URI or a plain path, mirroring `Path::join` for the URI side.
fn join_fs_child(dir: &str, name: &str) -> String {
    if crate::is_saf_path(dir) {
        format!(
            "{}/document/{}",
            dir.trim_end_matches('/'),
            sshboss_platform::encode_saf_segment(name)
        )
    } else {
        Path::new(dir).join(name).to_string_lossy().into_owned()
    }
}

/// Splits a copy target into the parent and leaf a unique-name search
/// needs, for either side of a mixed copy.
fn split_fs_parent(target: &str) -> (String, String) {
    if crate::is_saf_path(target) {
        if let Some((parent, leaf)) = saf_split_uri(target) {
            return (parent, leaf);
        }
        return (target.to_string(), "item".to_string());
    }
    let path = Path::new(target);
    let parent = path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| ".".to_string());
    let leaf = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "item".to_string());
    (parent, leaf)
}

/// The `{stem} ({n}){ext}` search of `unique_local_target` over `LocalFs`,
/// so a renamed copy lands on the same name whatever side it lands on.
fn unique_fs_target(fs: &dyn LocalFs, target: &str) -> String {
    // Only a name whose absence was proven is offered here. A stat that could not
    // be made does not mean "free": on an OS path it keeps the search going, and
    // the random name below stays the last resort it already was. A granted
    // folder cannot prove absence at all - see `destination_state` - so it reads
    // as free there, exactly as it did before this checked.
    if matches!(destination_state(fs, target), DestinationState::Missing) {
        return target.to_string();
    }
    let (parent, file_name) = split_fs_parent(target);
    let (stem, ext) = match file_name.rfind('.') {
        Some(idx) if idx > 0 => (file_name[..idx].to_string(), file_name[idx..].to_string()),
        _ => (file_name.clone(), String::new()),
    };
    for n in 1..10_000 {
        let candidate = join_fs_child(&parent, &format!("{stem} ({n}){ext}"));
        if matches!(destination_state(fs, &candidate), DestinationState::Missing) {
            return candidate;
        }
    }
    let mut rnd = [0u8; 4];
    rand::rng().fill_bytes(&mut rnd);
    join_fs_child(&parent, &format!("{stem}-{}{ext}", rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// The `compute_local_size` walk over `LocalFs`: stats only, so the bridge
/// cap does not apply until bytes actually move.
fn compute_fs_size(fs: &dyn LocalFs, path: &str) -> u64 {
    let Ok(info) = fs.stat(path) else {
        return 0;
    };
    if info.is_symlink {
        return 0;
    }
    if !info.is_dir {
        return info.size;
    }
    let mut sum = 0u64;
    if let Ok(entries) = fs.list_dir(path) {
        for entry in entries {
            sum = sum.saturating_add(compute_fs_size(fs, &join_fs_child(path, &entry.name)));
        }
    }
    sum
}

#[cfg(test)]
pub(super) fn execute_local_item_fs(
    fs: &dyn LocalFs,
    source: &str,
    target: &str,
    move_item: bool,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    execute_local_item_fs_with_flags(
        fs,
        source,
        target,
        move_item,
        policy,
        &TransferFlags::default(),
        cancel,
        progress,
    )
}

pub(super) fn execute_local_item_fs_with_flags(
    fs: &dyn LocalFs,
    source: &str,
    target: &str,
    move_item: bool,
    policy: ConflictPolicy,
    flags: &TransferFlags,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    if move_item && (crate::is_saf_path(source) || crate::is_saf_path(target)) {
        return Err(crate::GRANTED_FOLDER_MOVE_UNSUPPORTED.to_string());
    }
    let src = fs.stat(source).map_err(|e| format!("Cannot inspect '{source}': {e}"))?;
    if src.is_symlink {
        let verb = if move_item { "move" } else { "copy" };
        return Err(format!("Cannot {verb} a symbolic link into or out of a granted folder."));
    }
    if flags.append {
        if move_item || src.is_dir {
            return Err(crate::RESUME_OR_APPEND_FILES_ONLY.to_string());
        }
        if crate::is_saf_path(target) && !fs.supports_saf_append() {
            return Err(crate::GRANTED_FOLDER_APPEND_UNSUPPORTED.to_string());
        }
        if src.size > MAX_SAF_DOCUMENT_BYTES {
            let name = sshboss_platform::saf_display_name(&src.name, source);
            return Err(saf_document_too_large(&name, src.size));
        }
        let written = if crate::is_saf_path(source) {
            let stage = tempfile::Builder::new()
                .prefix("sshboss-saf-append-")
                .rand_bytes(16)
                .tempdir()
                .map_err(|e| format!("Cannot create staging directory: {e}"))?;
            let staged_file = stage.path().join("contents");
            fs.stage_to_file(source, &staged_file)
                .map_err(|e| e.to_string())?;
            if crate::is_saf_path(target) {
                append_staged_file_to_saf(fs, &staged_file, target, cancel)?
            } else {
                fs.append_from_file(&staged_file, target)
                    .map_err(|e| e.to_string())?
            }
        } else if crate::is_saf_path(target) {
            append_staged_file_to_saf(fs, Path::new(source), target, cancel)?
        } else {
            fs.append_from_file(Path::new(source), target)
                .map_err(|e| e.to_string())?
        };
        progress(written, written);
        return Ok(());
    }
    if move_item {
        if policy != ConflictPolicy::Ask {
            return Err("Local moves require a new destination and a non-symlink source.".to_string());
        }
        // SAF endpoints were rejected above. This legacy native-only helper
        // path is not provider move authority; production native jobs use
        // execute_local_item's same-filesystem move instead.
        match destination_state(fs, target) {
            DestinationState::Present(_) => {
                return Err(format!("Destination '{target}' already exists."));
            }
            DestinationState::Missing => {}
            DestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target, &reason));
            }
        }
        let mut copied = 0u64;
        let total = compute_fs_size(fs, source);
        local_copy_recursive_fs(fs, source, target, policy, cancel, &mut copied, total, progress)?;
        if src.is_dir {
            fs.remove_dir_all(source).map_err(|e| e.to_string())?;
        } else {
            fs.remove_file(source).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let mut effective_target = target.to_string();
    match destination_state(fs, &effective_target) {
        DestinationState::Present(_) => {
            match policy {
                ConflictPolicy::Skip => {
                    if !src.is_dir {
                        return Ok(());
                    }
                }
                ConflictPolicy::Rename => {
                    effective_target = unique_fs_target(fs, &effective_target);
                }
                ConflictPolicy::Overwrite => {}
                ConflictPolicy::Ask => {
                    return Err(format!("Destination '{effective_target}' already exists."));
                }
            }
        }
        DestinationState::Missing => {}
        DestinationState::Unknown(reason) => {
            return Err(unchecked_destination(&effective_target, &reason));
        }
    }

    let mut copied = 0u64;
    let total = compute_fs_size(fs, source);
    local_copy_recursive_fs(fs, source, &effective_target, policy, cancel, &mut copied, total, progress)?;
    Ok(())
}

/// What a `LocalFs::stat` of a destination means when a conflict policy is
/// about to be applied to it.
///
/// `Missing` is the only answer a caller may proceed on. `Unknown` is not a
/// destination state at all - it is a check that could not be made - and
/// proceeding on it applies a policy nobody was able to evaluate: `Ask` does not
/// ask, `Skip` does not skip, `Rename` does not rename, the refusal to overwrite
/// a symlink is never reached, and a move deletes its source afterwards anyway.
///
/// A granted folder is the one destination that keeps the permissive reading,
/// and that is the bridge's contract rather than a judgement call: every
/// `MobileBridge::call` failure arrives as `PlatformError::Unsupported`, so a
/// document that is simply not there is indistinguishable from one that could
/// not be read. Refusing there would fail the first copy into every folder that
/// has nothing in it yet, which on a granted folder is the ordinary case. An OS
/// path tells the two apart through `io::ErrorKind::NotFound`, exactly as
/// `LocalSyncSession::stat` does. `publish_staged_file_to_saf`'s own no-replace
/// check has the same blind spot for the same reason.
pub(super) enum DestinationState {
    Missing,
    Present(sshboss_types::FileEntry),
    Unknown(String),
}

pub(super) fn destination_state(fs: &dyn LocalFs, target: &str) -> DestinationState {
    match fs.stat(target) {
        Ok(entry) => DestinationState::Present(entry),
        Err(sshboss_platform::PlatformError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            DestinationState::Missing
        }
        Err(_) if crate::is_saf_path(target) => DestinationState::Missing,
        Err(error) => DestinationState::Unknown(error.to_string()),
    }
}

/// The refusal for a destination that could not be checked.
pub(super) fn unchecked_destination(target: impl std::fmt::Display, reason: &str) -> String {
    format!("Cannot check whether '{target}' already exists: {reason}")
}

/// One side of an "only if newer" comparison, read.
///
/// The filter compares the source's modification time with the destination's and
/// leaves the file alone when the destination is at least as new. Three of the
/// four places it is applied wrapped both reads in
/// `if let (Ok(source), Ok(destination))`, so a timestamp that could not be read
/// made the comparison vanish and the file transferred: "only if newer" became
/// "every file", silently, on a tree of any size. This is the doctrine
/// [`destination_state`] already applies to an overwrite check - a check that
/// could not be made is not an answer, and proceeding on it applies a policy
/// nobody was able to evaluate - with two deliberate exceptions. A file that is
/// not there is the copy's own error to report rather than the filter's, so
/// `NotFound` on either side transfers and fails later on its own terms; and a
/// timestamp of zero carries nothing to compare with, which is what an FTP
/// server without `MDTM` and an S3 prefix answer, so it transfers too instead of
/// refusing a working configuration.
#[derive(Debug)]
pub(super) enum NewerSide {
    /// Seconds since the epoch, comparable against the other side.
    Mtime(i64),
    /// Read, but not a value the comparison may use: a destination that is a
    /// directory has nothing to be newer than a file, a timestamp of zero says
    /// nothing, and a path that is not there is the copy's error to report.
    NotComparable,
    /// The read failed for a reason that is not "not there", with the reason.
    Unreadable(String),
}

/// What the filter decided once both sides are known.
#[derive(Debug)]
pub(super) enum NewerCheck {
    /// Copy the bytes.
    Transfer,
    /// The destination is at least as new as the source; leave it alone.
    Skip,
    /// A timestamp could not be read, so the filter cannot be honoured.
    Refuse(String),
}

/// Reads the local source of the comparison.
pub(super) fn newer_only_source(
    local: &Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError>,
) -> NewerSide {
    match local {
        Ok(ext) if ext.mtime_secs > 0 => NewerSide::Mtime(ext.mtime_secs),
        Ok(_) => NewerSide::NotComparable,
        Err(sshboss_platform::PlatformError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            NewerSide::NotComparable
        }
        Err(error) => NewerSide::Unreadable(format!("the source timestamp could not be read: {error}")),
    }
}

/// Reads a local destination of the comparison.
pub(super) fn newer_only_local_destination(
    local: &Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError>,
) -> NewerSide {
    match local {
        Ok(ext) if ext.is_dir || ext.mtime_secs <= 0 => NewerSide::NotComparable,
        Ok(ext) => NewerSide::Mtime(ext.mtime_secs),
        Err(sshboss_platform::PlatformError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            NewerSide::NotComparable
        }
        Err(error) => {
            NewerSide::Unreadable(format!("the destination timestamp could not be read: {error}"))
        }
    }
}

/// Reads a remote destination of the comparison. Every protocol answers a path
/// that is not there with `Ok(None)` - SFTP and WebDAV from their own stat, FTP
/// from a 550, SCP from the server's own wording, S3 from the key - so an `Err`
/// here is a read that failed, not an absent file.
pub(super) fn newer_only_remote_destination<E: std::fmt::Display>(
    remote: &Result<Option<sshboss_types::FileEntry>, E>,
) -> NewerSide {
    match remote {
        Ok(Some(entry)) => newer_only_entry_side(entry),
        Ok(None) => NewerSide::NotComparable,
        Err(error) => {
            NewerSide::Unreadable(format!("the destination timestamp could not be read: {error}"))
        }
    }
}

/// Reads the side of the comparison that a listing already answered. A directory
/// has nothing to be newer than a file, and a timestamp of zero says nothing -
/// which is what an FTP server without `MDTM` and an S3 prefix report.
pub(super) fn newer_only_entry_side(entry: &sshboss_types::FileEntry) -> NewerSide {
    if entry.is_dir || entry.mtime <= 0 {
        NewerSide::NotComparable
    } else {
        NewerSide::Mtime(entry.mtime)
    }
}

/// Decides the filter from both sides.
pub(super) fn newer_only_decision(source: NewerSide, destination: NewerSide) -> NewerCheck {
    let source = match source {
        NewerSide::Mtime(secs) => secs,
        NewerSide::NotComparable => return NewerCheck::Transfer,
        NewerSide::Unreadable(reason) => return NewerCheck::Refuse(reason),
    };
    match destination {
        NewerSide::Mtime(secs) if secs >= source => NewerCheck::Skip,
        NewerSide::Mtime(_) | NewerSide::NotComparable => NewerCheck::Transfer,
        NewerSide::Unreadable(reason) => NewerCheck::Refuse(reason),
    }
}

/// The refusal for a filter that could not be applied.
pub(super) fn unchecked_newer_only(name: impl std::fmt::Display, reason: &str) -> String {
    format!("Cannot check whether '{name}' is newer than its destination: {reason}")
}

fn local_copy_recursive_fs(
    fs: &dyn LocalFs,
    source: &str,
    target: &str,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    copied: &mut u64,
    total: u64,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let meta = fs.stat(source).map_err(|e| e.to_string())?;
    if meta.is_symlink {
        // Reached for links nested inside a moved directory; top-level links
        // are refused at enqueue time, for copies and moves alike.
        return Err("Cannot carry a symbolic link into or out of a granted folder.".to_string());
    }

    if meta.is_dir {
        match destination_state(fs, target) {
            DestinationState::Present(existing) => {
                if existing.is_symlink || !existing.is_dir {
                    match policy {
                        ConflictPolicy::Skip => return Ok(()),
                        ConflictPolicy::Overwrite => {
                            if existing.is_dir {
                                fs.remove_dir_all(target).map_err(|e| e.to_string())?;
                            } else {
                                fs.remove_file(target).map_err(|e| e.to_string())?;
                            }
                        }
                        ConflictPolicy::Rename => {
                            let alt = unique_fs_target(fs, target);
                            return local_copy_recursive_fs(fs, source, &alt, policy, cancel, copied, total, progress);
                        }
                        ConflictPolicy::Ask => {
                            return Err("Destination is not a directory.".to_string());
                        }
                    }
                }
            }
            DestinationState::Missing => {}
            DestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target, &reason));
            }
        }
        fs.mkdir_all(target).map_err(|e| e.to_string())?;
        let mut children = fs.list_dir(source).map_err(|e| e.to_string())?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for child in children {
            let child_src = join_fs_child(source, &child.name);
            let child_dst = join_fs_child(target, &child.name);
            local_copy_recursive_fs(fs, &child_src, &child_dst, policy, cancel, copied, total, progress)?;
        }
        return Ok(());
    }

    match destination_state(fs, target) {
        DestinationState::Present(existing) => {
            match policy {
                ConflictPolicy::Skip => return Ok(()),
                ConflictPolicy::Overwrite if !existing.is_dir && !existing.is_symlink => {}
                ConflictPolicy::Overwrite => return Err(crate::SYMLINK_OR_NON_FILE_OVERWRITE_REFUSED.to_string()),
                ConflictPolicy::Rename => {
                    let alt = unique_fs_target(fs, target);
                    return local_copy_recursive_fs(fs, source, &alt, policy, cancel, copied, total, progress);
                }
                ConflictPolicy::Ask => {
                    return Err(format!("Destination '{target}' already exists."));
                }
            }
        }
        DestinationState::Missing => {}
        DestinationState::Unknown(reason) => {
            return Err(unchecked_destination(target, &reason));
        }
    }

    // One side of this copy is always a granted folder, so these bytes
    // always cross the bridge whole: the cap is checked on the stat, before
    // the read spends the memory.
    if meta.size > MAX_SAF_DOCUMENT_BYTES {
        // The refusal names the document, not the URI's last segment: on a
        // provider with opaque ids that segment is a token the user cannot find
        // in the folder they are looking at.
        let name = sshboss_platform::saf_display_name(&meta.name, source);
        return Err(saf_document_too_large(&name, meta.size));
    }
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let written = fs.copy_streamed(source, target).map_err(|e| e.to_string())?;
    // A granted target has no timestamps to set; a plain target keeps the
    // source's seconds, modes aside (a granted source has none to give). A
    // refusal on the plain side is the same lost attribute the rest of the
    // client reports, so it reaches the log instead of ending here.
    if !crate::is_saf_path(target) {
        if let Err(error) = fs.set_mtime(target, meta.mtime) {
            sshboss_platform::terminal::note_unapplied_attribute_error(target, "modification time", &error);
        }
    }
    *copied = copied.saturating_add(written);
    progress(*copied, total);
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_remote_to_remote(
    src_session: &dyn RemoteSession,
    dst_session: &dyn RemoteSession,
    same_endpoint: bool,
    src_path: &str,
    dst_path: &str,
    move_item: bool,
    staging_root: &Path,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if same_endpoint && move_item {
        src_session
            .rename(src_path, dst_path)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let entry = src_session
        .stat(src_path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Remote item '{src_path}' does not exist."))?;

    if same_endpoint && !entry.is_dir {
        if src_session.copy_file(src_path, dst_path).await.is_ok() {
            if move_item {
                src_session.remove_file(src_path).await.map_err(|e| {
                    format!(
                        "Move incomplete: destination '{dst_path}' was copied, but remote source '{src_path}' could not be removed: {e}"
                    )
                })?;
            }
            return Ok(());
        }
    }

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let stage_dir = staging_root.join(format!(
        "r2r-{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    std::fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

    let mut logger = SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let mut flags = TransferFlags::default();
    let res = if entry.is_dir {
        flags.recursive = true;
        let local_tree = stage_dir.join("tree");
        let r1 = download_directory_recursive(
            src_session,
            src_path,
            &local_tree,
            "",
            &flags,
            &mut logger,
            Some(progress),
        )
        .await;
        match r1 {
            Ok(_) => upload_directory_recursive(
                dst_session,
                &local_tree,
                dst_path,
                "",
                &flags,
                &mut logger,
                Some(progress),
            )
            .await
            .map(|_| ()),
            Err(e) => Err(e),
        }
    } else {
        let local_file = stage_dir.join("payload.bin");
        let r1 = download_single_file(
            src_session,
            src_path,
            Some(&entry),
            &local_file,
            &flags,
            &mut logger,
            Some(progress),
        )
        .await;
        match r1 {
            Ok(_) => upload_single_file(
                dst_session,
                &local_file,
                dst_path,
                &flags,
                &mut logger,
                Some(progress),
            )
            .await
            .map(|_| ()),
            Err(e) => Err(e),
        }
    };

    let _ = std::fs::remove_dir_all(&stage_dir);
    res?;

    if move_item {
        if entry.is_dir {
            delete_remote_recursive_quiet(src_session, src_path).await?;
        } else {
            src_session
                .remove_file(src_path)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub async fn delete_remote_recursive_quiet(
    session: &dyn RemoteSession,
    remote_path: &str,
) -> Result<(), String> {
    let counter = AtomicU64::new(0);
    delete_remote_tree(session, remote_path, 0, &counter).await.map_err(|error| {
        // Depth-first, one entry at a time: the first failure leaves the rest of
        // that directory (and everything after it) untouched. Say so, and say
        // what a retry does, instead of reporting only that something failed.
        format!(
            "Deletion of '{remote_path}' failed; the tree may be partially deleted. \
             {error}. Entries after the failed one in the same directory were not \
             attempted; running the deletion again continues where it stopped."
        )
    })
}

pub(super) async fn delete_remote_tree(
    session: &dyn RemoteSession,
    remote_path: &str,
    depth: usize,
    removed: &AtomicU64,
) -> Result<(), String> {
    if depth > 64 {
        return Err(format!("Directory nesting limit exceeded at '{remote_path}'."));
    }
    let Some(entry) = session
        .stat(remote_path)
        .await
        .map_err(|e| format!("Cannot inspect '{remote_path}' before deleting it: {e}"))?
    else {
        return Ok(());
    };
    if entry.is_symlink || !entry.is_dir {
        session
            .remove_file(remote_path)
            .await
            .map_err(|e| format!("Cannot delete '{remote_path}': {e}"))?;
        removed.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let children = session
        .list_dir(remote_path)
        .await
        .map_err(|e| format!("Cannot list '{remote_path}'; nothing inside it was deleted: {e}"))?;
    if children.len() > 100_000 {
        return Err(format!("Directory entry limit exceeded at '{remote_path}'."));
    }
    // A server controls listing names. Reject the entire listing before
    // deleting any child if a name could escape this directory.
    for child in &children {
        let name = &child.name;
        if name == "." || name == ".." { continue; }
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.chars().any(char::is_control) {
            return Err(format!("Invalid entry name in directory '{remote_path}'."));
        }
    }
    for child in children {
        if child.name == "." || child.name == ".." {
            continue;
        }
        let child_path = join_remote_path(remote_path, &child.name);
        if child.is_dir && !child.is_symlink {
            Box::pin(delete_remote_tree(session, &child_path, depth + 1, removed)).await?;
        } else {
            session
                .remove_file(&child_path)
                .await
                .map_err(|e| format!("Cannot delete '{child_path}': {e}"))?;
            removed.fetch_add(1, Ordering::Relaxed);
        }
    }
    session
        .remove_dir(remote_path)
        .await
        .map_err(|e| format!("Cannot remove the emptied directory '{remote_path}': {e}"))?;
    removed.fetch_add(1, Ordering::Relaxed);
    Ok(())
}


//! Private filesystem primitives shared by the Linux and Android Unix
//! backends. Their path/root policy differs; their owner-only file, no-follow
//! open, identity, FIFO, and directory-sync mechanics do not.

use std::fs::{File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::PlatformError;

pub fn format_permissions(meta: &std::fs::Metadata) -> String {
    format!("{:04o}", meta.mode() & 0o7777)
}

pub fn set_mode(path: &Path, mode: u32) -> Result<(), PlatformError> {
    std::fs::set_permissions(path, Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    let existed = dir.exists();
    std::fs::create_dir_all(dir)?;
    if let Err(err) = std::fs::set_permissions(dir, Permissions::from_mode(0o700)) {
        if !existed || err.kind() != std::io::ErrorKind::PermissionDenied {
            return Err(PlatformError::Io(err));
        }
    }
    Ok(())
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.mode(0o600);
    options
}

pub fn open_private_temp_file(path: &Path) -> Result<File, PlatformError> {
    Ok(private_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?)
}

pub fn create_exclusive_private_file(path: &Path, content: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = private_options()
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
    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(path);
        return Err(PlatformError::Io(err));
    }
    Ok(())
}

/// Opens an existing file for read/write without following a symbolic link
/// and without blocking on a FIFO; `None` means "not an ordinary file".
/// `O_NOFOLLOW` refuses a symlink at the last path component, `O_NONBLOCK`
/// keeps a special file from hanging the open, and a file that is not singly
/// linked is refused so a hard link to someone else's file is never truncated.
pub fn open_regular_file_no_follow(path: &Path) -> Option<File> {
    let file = private_options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.nlink() != 1 || file_type_is_special(&metadata) {
        return None;
    }
    Some(file)
}

fn file_type_is_special(metadata: &std::fs::Metadata) -> bool {
    metadata.mode() & libc::S_IFMT != libc::S_IFREG
}

pub fn file_identity(file: &File, pin: bool) -> Option<((u64, u64, u64), Option<File>)> {
    let kept = if pin {
        Some(file.try_clone().ok()?)
    } else {
        None
    };
    let metadata = kept.as_ref().unwrap_or(file).metadata().ok()?;
    Some(((metadata.dev(), 0, metadata.ino()), kept))
}

/// Creates a FIFO (`mkfifo`) so a test can prove a special file is refused.
pub fn create_fifo(path: &Path) -> Result<(), PlatformError> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| PlatformError::Unsupported("path contains a NUL byte".to_string()))?;
    // SAFETY: `name` is a NUL-terminated C string and the mode is a plain int.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(PlatformError::Io(std::io::Error::last_os_error()))
    }
}

/// Creates a file that only its owner may read (`0600`).
pub fn create_private_file(path: &Path) -> Result<File, PlatformError> {
    Ok(private_options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?)
}

/// Directory-sync durability. Linux and Android re-export this through their
/// platform modules; the generic fallback keeps its explicit refusal instead.
#[allow(dead_code)]
pub fn sync_directory(path: &Path) -> Result<(), PlatformError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

pub fn atomic_replace(temp_path: &Path, target_path: &Path) -> Result<(), PlatformError> {
    std::fs::rename(temp_path, target_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_are_owner_only_and_exclusive() {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-unix-fs-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret");
        create_exclusive_private_file(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(create_exclusive_private_file(&path, b"second").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_follow_open_refuses_symlinks_and_hard_links() {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-unix-fs-links-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        create_exclusive_private_file(&target, b"data").unwrap();
        let symlink = dir.join("symlink");
        std::os::unix::fs::symlink(&target, &symlink).unwrap();
        assert!(open_regular_file_no_follow(&symlink).is_none());
        let hardlink = dir.join("hardlink");
        std::fs::hard_link(&target, &hardlink).unwrap();
        assert!(open_regular_file_no_follow(&target).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

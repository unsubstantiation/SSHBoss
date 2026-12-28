//! Filesystem attribute helpers whose values differ per operating
//! system, shared by protocol servers that report SFTP-style metadata.

use std::path::Path;

/// `(uid, gid, mode)` for `metadata`: the raw Unix mode (file type bits
/// included) where the platform exposes it, synthesised owner/mode
/// values elsewhere.
pub fn metadata_owner_mode(metadata: &std::fs::Metadata) -> (u32, u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (metadata.uid(), metadata.gid(), metadata.mode())
    }
    #[cfg(not(unix))]
    {
        let mode = if metadata.is_dir() {
            0o40755
        } else if metadata.file_type().is_symlink() {
            0o120777
        } else {
            0o100644
        };
        (0, 0, mode)
    }
}

/// Creates a symbolic link; an unsupported-operation error off Unix.
pub fn create_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, link);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symbolic links are not supported on this platform",
        ))
    }
}

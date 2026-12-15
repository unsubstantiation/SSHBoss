//! Temp-directory allocation and cleanup shared by the smoke harnesses
//! (`desktop_smokes`, `desktop_uri_smoke`, `android_smoke`,
//! `packaging_smokes`, `desktop_vault_smoke`): one unique-name allocator and
//! one removal guard instead of five copies of each.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Creates a uniquely named directory below `RUNNER_TEMP` (or the system temp
/// directory), named `{prefix}-{pid}-{nanos}-{seq}`.
pub(crate) fn create_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for seq in 0..1000u32 {
        let dir = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp dir {}: {e}", dir.display())),
        }
    }
    Err(format!("could not allocate temp dir for {prefix}"))
}

/// A directory that is removed when the guard goes out of scope.
pub(crate) struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    /// Allocates a unique directory for `prefix` and guards it for removal.
    pub(crate) fn new(prefix: &str) -> Result<Self, String> {
        create_temp_dir(prefix).map(Self)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Joins the last `count` lines of `text` with `\n` for error reports and
/// GitHub annotations that quote a failing process's log tail.
pub(crate) fn tail_lines(text: &str, count: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(count);
    all[start..].join("\n")
}

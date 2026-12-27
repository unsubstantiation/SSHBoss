//! Encrypted application container file operations.
//!
//! A stable sidecar lock coordinates cooperating processes across atomic
//! replacements. The directory must be trusted against arbitrary renames by
//! other users; neither this lock nor pathname checks defeat hostile writers
//! with directory write access. Plaintext is never written to disk.
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::android::KeystoreBridge;
use crate::{container_cipher, PlatformError};

#[cfg(unix)]
fn create_owner_file(path: &Path) -> Result<File, PlatformError> {
    crate::create_private_file(path)
}

#[cfg(windows)]
fn create_owner_file(path: &Path) -> Result<File, PlatformError> {
    crate::windows::create_container_private_file(path)
}

// Add actionable context only for actual permission failures. Do not turn
// contention, corruption, or wrong passwords into misleading location errors.
fn creation_error(error: PlatformError, parent: &Path) -> PlatformError {
    match error {
        PlatformError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            PlatformError::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
                format!("Cannot create the application vault or lock in {}: {e}. Run the portable executable from a writable, trusted folder; move the existing sshboss.dat with it. Do not run as administrator to work around this.", parent.display())))
        }
        other => other,
    }
}

fn invalid(message: &str) -> PlatformError {
    PlatformError::Io(std::io::Error::other(message))
}

// A failed publication may already have replaced the vault (for example if
// the directory flush failed). Preserve the original error and disclose any
// ciphertext stage that could not be removed; never suggest retry is harmless.
fn publication_failure(error: PlatformError, stage: &Path, cleanup: std::io::Result<()>) -> PlatformError {
    let cleanup_note = match cleanup {
        Ok(()) => String::new(),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(" Encrypted temporary file '{}' could not be removed: {e}. Inspect it only after all application instances are closed.", stage.display()),
    };
    PlatformError::Io(std::io::Error::other(format!(
        "Application vault publication failed or durability could not be confirmed; the vault may already have changed. Reopen and verify it before retrying: {error}.{cleanup_note}"
    )))
}

/// Exclusive access to a container. Keep the guard while reading and updating.
/// The lock file is persistent and must not be unlinked while clients may run.
pub struct ContainerFile {
    path: PathBuf,
    parent: PathBuf,
    lock: File,
    keystore: Option<Arc<dyn KeystoreBridge>>,
}

const STAGE_TOO_LARGE: &str = "Container stage exceeds size limit";

fn read_encrypted(path: &Path, too_large: &str) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    let file = crate::open_private_file_no_follow(path)?;
    crate::read_capped(file, container_cipher::MAX_ENVELOPE)?.ok_or_else(|| invalid(too_large))
}

impl Drop for ContainerFile {
    fn drop(&mut self) {
        // Explicit `unlock()` (`flock(LOCK_UN)` / `UnlockFileEx`) releases the
        // kernel open-file-description lock synchronously even if a concurrent
        // thread is between `fork()` and `execve()` with an inherited FD.
        let _ = self.lock.unlock();
    }
}

/// Choose the directory that holds `sshboss.dat`.
///
/// The portable layout keeps the vault beside the executable, and an
/// existing vault there always wins - even in a now-read-only directory,
/// where opening it must fail loudly instead of silently starting over
/// with an empty vault elsewhere. Only a first run whose executable
/// directory cannot be written to (an installed package under `/usr/bin`,
/// say) falls back to a `vault` subdirectory of the configuration
/// directory; the fallback directory is created private here because the
/// container lock canonicalizes its parent. A failed probe for any other
/// reason (missing directory, transient error) also takes the fallback,
/// where the ordinary creation errors remain loud.
pub fn resolve_application_dir(exe_dir: &Path, config_dir: &Path) -> PathBuf {
    if exe_dir.join("sshboss.dat").is_file() || probe_writable(exe_dir) {
        return exe_dir.to_path_buf();
    }
    let fallback = config_dir.join("vault");
    let _ = crate::create_private_dir(&fallback);
    fallback
}

/// Whether `dir` accepts a new file right now, proven by creating one
/// and removing it again. Permission bits alone would lie under ACLs,
/// capabilities and root, so the probe is the fact itself.
fn probe_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(
        ".sshboss-write-probe-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_file) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

impl ContainerFile {
    /// Acquire the stable sidecar lock without altering or creating the parent.
    pub fn try_acquire(path: &Path) -> Result<Self, PlatformError> {
        let name = path.file_name().ok_or_else(|| invalid("Container requires a file name"))?;
        let parent = crate::parent_dir(path);
        let parent = std::fs::canonicalize(parent)?;
        if !parent.is_dir() { return Err(invalid("Container parent is not a directory")); }
        let path = parent.join(name);
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        let lock = match create_owner_file(&lock_path) {
            Ok(file) => file,
            Err(PlatformError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => crate::open_private_file_no_follow(&lock_path).map_err(|e| creation_error(e, &parent))?,
            Err(e) => return Err(creation_error(e, &parent)),
        };
        lock.try_lock().map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => invalid("The application vault is in use by another window or process. Close it there and try again."),
            std::fs::TryLockError::Error(error) => invalid(&format!("Cannot acquire container lock: {error}")),
        })?;
        Ok(Self { path, parent, lock, keystore: None })
    }

    /// Bind the container to this device's keystore: one created through it
    /// opens only here, and an unbound one is refused.
    pub fn bound_to(mut self, keystore: Option<Arc<dyn KeystoreBridge>>) -> Self {
        self.keystore = keystore;
        self
    }

    fn device(&self) -> container_cipher::Device<'_> { self.keystore.as_deref() }

    fn read_envelope(&self) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        read_encrypted(&self.path, "Application vault exceeds size limit")
    }

    /// Authenticate once, retaining only the derived key and file lock.
    /// Consuming the guard on error releases the lock; no password is retained.
    pub fn unlock(self, password: &str) -> Result<(UnlockedContainer, Zeroizing<Vec<u8>>), PlatformError> {
        let (key, plaintext) = container_cipher::unlock(&self.read_envelope()?, password, self.device())?;
        Ok((UnlockedContainer { file: self, key }, plaintext))
    }

    /// Create a new container without replacing an existing file.
    pub fn create(&self, password: &str, value: &[u8]) -> Result<(), PlatformError> {
        let encrypted = container_cipher::seal(value, password, self.device())?;
        self.publish(&encrypted, false)
    }

    fn publish(&self, encrypted: &[u8], replace: bool) -> Result<(), PlatformError> {
        let suffix = sshboss_crypto::random::secure_hex(16)
            .map_err(|e| PlatformError::Io(std::io::Error::other(e)))?;
        let temp = self.parent.join(format!(".sshboss-container-{suffix}.tmp"));
        let mut file = create_owner_file(&temp).map_err(|e| creation_error(e, &self.parent))?;
        let result = (|| -> Result<(), PlatformError> {
            file.write_all(encrypted)?;
            file.sync_all()?;
            drop(file);
            if replace { crate::atomic_replace_file(&temp, &self.path)?; }
            else { crate::publish_no_replace(&temp, &self.path)?; }
            // Failure here means publication may have succeeded, but durable
            // directory metadata could not be confirmed; report it explicitly.
            crate::sync_directory(&self.parent)?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(publication_failure(error, &temp, std::fs::remove_file(&temp))),
        }
    }
}

/// Classification never authorizes deletion: removal authenticates again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerStageStatus {
    Duplicate,
    Divergent,
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerStageCandidate {
    pub name: String,
    pub status: ContainerStageStatus,
}

fn valid_stage_name(name: &str) -> bool {
    name.strip_prefix(".sshboss-container-")
        .and_then(|value| value.strip_suffix(".tmp"))
        .is_some_and(|suffix| sshboss_crypto::digests::is_lower_hex(suffix, 32))
}

/// An authenticated, exclusively locked container session. Drop to erase its
/// key and release the file lock. The key is never exposed to callers.
pub struct UnlockedContainer {
    file: ContainerFile,
    key: container_cipher::UnlockedKey,
}

impl UnlockedContainer {
    pub fn path(&self) -> &Path { &self.file.path }

    /// Verify a password without replacing the active key or retaining it.
    pub fn verify_password(&self, password: &str) -> Result<(), PlatformError> {
        let envelope = self.file.read_envelope()?;
        self.key.open(&envelope)?;
        container_cipher::open(&envelope, password, self.file.device())?;
        Ok(())
    }

    pub fn open(&self) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        self.key.open(&self.file.read_envelope()?)
    }

    /// Inspect candidate encrypted stages while retaining all files. A candidate
    /// may have changed by the time a caller acts; deletion always rechecks it.
    /// The caller must keep other application instances closed and the parent
    /// directory trusted, just as for duplicate removal.
    pub fn inspect_recovery_stages(&self) -> Result<Vec<ContainerStageCandidate>, PlatformError> {
        let current = self.open()?;
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&self.file.parent)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue; };
            if !valid_stage_name(&name) { continue; }
            if names.len() >= 256 {
                return Err(invalid("Too many recovery stages to inspect safely; retain them for manual recovery"));
            }
            names.push(name);
        }
        names.sort();
        Ok(names.into_iter().map(|name| {
            let status = (|| -> Result<ContainerStageStatus, PlatformError> {
                let ciphertext = read_encrypted(&self.file.parent.join(&name), STAGE_TOO_LARGE)?;
                let staged = self.key.open(&ciphertext)?;
                Ok(if staged.as_slice() == current.as_slice() { ContainerStageStatus::Duplicate } else { ContainerStageStatus::Divergent })
            })().unwrap_or(ContainerStageStatus::Unreadable);
            ContainerStageCandidate { name, status }
        }).collect())
    }

    /// Remove one explicitly selected abandoned stage only if it decrypts with
    /// this unlocked session's key and is byte-for-byte identical in plaintext
    /// to the authenticated live container. Different, malformed, misnamed
    /// or inaccessible files are never removed. The caller must ensure all other
    /// application instances are closed and the trusted parent is not being
    /// modified by non-cooperating writers. This is not automatic recovery:
    /// a stage with different contents may contain the only copy of an update.
    pub fn remove_verified_duplicate_stage(&self, stage_name: &std::ffi::OsStr) -> Result<(), PlatformError> {
        let name = stage_name.to_str().ok_or_else(|| invalid("Invalid container stage name"))?;
        if !valid_stage_name(name) { return Err(invalid("Invalid container stage name")); }
        // Authenticate the live file before examining or removing any stage.
        let current = self.open()?;
        let path = self.file.parent.join(stage_name);
        let ciphertext = read_encrypted(&path, STAGE_TOO_LARGE)?;
        let staged = self.key.open(&ciphertext)?;
        if staged.as_slice() != current.as_slice() {
            return Err(invalid("Container stage differs from the current vault; retain it for manual recovery"));
        }
        std::fs::remove_file(&path)?;
        // If the sync fails, the deletion may have happened; never claim it
        // definitely did not. Neither path reports or writes plaintext.
        crate::sync_directory(&self.file.parent).map_err(|e| invalid(&format!("Duplicate stage removal may have succeeded, but directory durability could not be confirmed: {e}")))?;
        Ok(())
    }

    /// Authenticate the old envelope before atomic replacement. The original
    /// salt stays fixed for this session; each replacement gets a fresh nonce.
    pub fn save(&mut self, value: &[u8]) -> Result<(), PlatformError> {
        self.save_with(value, |file, bytes| file.publish(bytes, true))
    }

    fn save_with(&mut self, value: &[u8], publish: impl FnOnce(&ContainerFile, &[u8]) -> Result<(), PlatformError>) -> Result<(), PlatformError> {
        let _old = self.open()?;
        let encrypted = self.key.seal(value)?;
        publish(&self.file, &encrypted)
    }

    /// Verify the current password, then publish a fresh salt/key atomically.
    /// The boolean marks a publication error: replacement might have happened,
    /// so callers MUST drop this session and force an unlock before reuse.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), (PlatformError, bool)> {
        self.change_password_with(current, new, |file, bytes| file.publish(bytes, true))
    }

    fn change_password_with(&mut self, current: &str, new: &str, publish: impl FnOnce(&ContainerFile, &[u8]) -> Result<(), PlatformError>) -> Result<(), (PlatformError, bool)> {
        let existing = self.file.read_envelope().map_err(|e| (e, false))?;
        let plaintext = self.key.open(&existing).map_err(|e| (e, false))?;
        container_cipher::open(&existing, current, self.file.device()).map_err(|e| (e, false))?;
        let encrypted = container_cipher::seal(&plaintext, new, self.file.device()).map_err(|e| (e, false))?;
        let (key, _) = container_cipher::unlock(&encrypted, new, self.file.device()).map_err(|e| (e, false))?;
        publish(&self.file, &encrypted).map_err(|e| (e, true))?;
        self.key = key;
        Ok(())
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plaintext at `path`, opened as a new process would.
    fn contents(path: &Path, password: &str) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        ContainerFile::try_acquire(path)?.unlock(password).map(|(_, plaintext)| plaintext)
    }

    #[test]
    fn application_dir_stays_beside_a_writable_executable() {
        let dir = std::env::temp_dir().join(format!("sshboss-appdir-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let config = dir.join("config");
        assert_eq!(resolve_application_dir(&dir, &config), dir);
        // The probe file is removed again; nothing is left behind.
        assert!(!config.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn application_dir_falls_back_when_executable_dir_is_missing() {
        let base = std::env::temp_dir().join(format!("sshboss-appdir-{}-{}", std::process::id(), rand::random::<u64>()));
        let exe_dir = base.join("no-such-bin");
        let config = base.join("config");
        let resolved = resolve_application_dir(&exe_dir, &config);
        assert_eq!(resolved, config.join("vault"));
        assert!(resolved.is_dir(), "the fallback directory must exist for the container lock");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn application_dir_fallback_respects_existing_vault_and_readonly_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("sshboss-appdir-{}-{}", std::process::id(), rand::random::<u64>()));
        let exe_dir = base.join("bin");
        std::fs::create_dir_all(&exe_dir).unwrap();
        let config = base.join("config");
        // An existing vault wins even when the directory is read-only:
        // falling back would silently present a different, empty vault.
        std::fs::write(exe_dir.join("sshboss.dat"), b"existing").unwrap();
        std::fs::set_permissions(&exe_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(resolve_application_dir(&exe_dir, &config), exe_dir);
        std::fs::set_permissions(&exe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_file(exe_dir.join("sshboss.dat")).unwrap();
        std::fs::set_permissions(&exe_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        if probe_writable(&exe_dir) {
            // Root (or a capability) ignores the mode bits; the fallback
            // is unreachable here and the writable answer is correct.
            std::fs::set_permissions(&exe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let resolved = resolve_application_dir(&exe_dir, &config);
        assert_eq!(resolved, config.join("vault"));
        assert!(resolved.is_dir());
        std::fs::set_permissions(&exe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn publication_failure_preserves_error_and_reports_retained_ciphertext() {
        let stage = Path::new(".sshboss-container-test.tmp");
        let error = publication_failure(invalid("simulated flush failure"), stage,
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated cleanup failure"))).to_string();
        assert!(error.contains("simulated flush failure"), "{error}");
        assert!(error.contains("simulated cleanup failure"), "{error}");
        assert!(error.contains(".sshboss-container-test.tmp"), "{error}");
        assert!(error.contains("may already have changed"), "{error}");
        let missing = publication_failure(invalid("publish"), stage,
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))).to_string();
        assert!(!missing.contains("could not be removed"), "{missing}");
    }

    #[test]
    fn interrupted_publication_reopens_complete_old_or_new_container() {
        let dir = std::env::temp_dir().join(format!("sshboss-publish-fault-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("sshboss.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("test password", b"old complete snapshot").unwrap();
        let (mut session, _) = file.unlock("test password").ok().unwrap();
        assert!(session.save_with(b"new complete snapshot", |_, _| {
            Err(PlatformError::Io(std::io::Error::other("injected before publication")))
        }).is_err());
        drop(session);
        let file = ContainerFile::try_acquire(&path).unwrap();
        let (mut session, old) = file.unlock("test password").ok().unwrap();
        assert_eq!(old.as_slice(), b"old complete snapshot");
        assert!(session.save_with(b"new complete snapshot", |file, bytes| {
            file.publish(bytes, true)?;
            Err(PlatformError::Io(std::io::Error::other("injected after publication")))
        }).is_err());
        drop(session);
        assert_eq!(contents(&path, "test password").unwrap().as_slice(), b"new complete snapshot");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rekey_reports_uncertainty_after_publication() {
        let dir = std::env::temp_dir().join(format!("sshboss-rekey-fault-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let file = ContainerFile::try_acquire(&dir.join("sshboss.dat")).unwrap();
        file.create("old password", b"secret").unwrap();
        let (mut session, _) = file.unlock("old password").ok().unwrap();
        let (_, uncertain) = session.change_password_with("old password", "new password", |file, bytes| {
            file.publish(bytes, true)?;
            Err(PlatformError::Io(std::io::Error::other("injected durability failure")))
        }).unwrap_err();
        assert!(uncertain);
        drop(session);
        let path = dir.join("sshboss.dat");
        assert!(contents(&path, "old password").is_err());
        assert_eq!(contents(&path, "new password").unwrap().as_slice(), b"secret");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn password_change_authenticates_and_preserves_data() {
        let dir = std::env::temp_dir().join(format!("sshboss-rekey-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("sshboss.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("old password", b"secret").unwrap();
        let (mut session, _) = file.unlock("old password").ok().unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(session.change_password("wrong password", "new password").is_err());
        assert!(session.change_password("old password", "short").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        session.change_password("old password", "new password").unwrap();
        assert_ne!(std::fs::read(&path).unwrap(), before);
        assert_eq!(session.open().unwrap().as_slice(), b"secret");
        session.save(b"updated").unwrap();
        drop(session);
        assert!(contents(&path, "old password").is_err());
        assert_eq!(contents(&path, "new password").unwrap().as_slice(), b"updated");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn password_change_replaces_the_envelope_and_leaves_copies_on_the_old_password() {
        // Changing the password builds a new vault: the opened data is
        // re-sealed under the new password with a fresh salt (so the derived
        // key changes, not just the nonce), the live file is replaced, and
        // the session stays unlocked under the new password. A copy made
        // before the change is a separate file and still opens with the old
        // password; copies are never rewritten by a password change.
        let dir = std::env::temp_dir().join(format!("sshboss-rekey-copy-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("sshboss.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("old password", b"secret").unwrap();
        let (mut session, _) = file.unlock("old password").ok().unwrap();
        let before = std::fs::read(&path).unwrap();
        let copy_path = dir.join("sshboss-copy.dat");
        std::fs::write(&copy_path, &before).unwrap();
        session.change_password("old password", "new password").unwrap();
        let after = std::fs::read(&path).unwrap();
        // Magic (8 bytes) then the 16-byte salt: a fresh salt means the
        // key derived from the old password cannot open the new envelope.
        assert_ne!(&before[8..24], &after[8..24], "password change must derive a new key from a fresh salt");
        assert_eq!(session.open().unwrap().as_slice(), b"secret");
        drop(session);
        assert!(contents(&path, "old password").is_err());
        assert_eq!(contents(&path, "new password").unwrap().as_slice(), b"secret");
        assert_eq!(contents(&copy_path, "old password").unwrap().as_slice(), b"secret");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unlocked_session_saves_without_retaining_password_and_rejects_swapped_file() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-session-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("test password", b"first").unwrap();
        let (mut session, first) = file.unlock("test password").ok().unwrap();
        assert_eq!(first.as_slice(), b"first");
        assert!(ContainerFile::try_acquire(&path).is_err());
        session.save(b"second").unwrap();
        let second = std::fs::read(&path).unwrap();
        session.save(b"second").unwrap();
        let third = std::fs::read(&path).unwrap();
        assert_ne!(second, third, "each save has a new nonce");
        assert_eq!(session.open().unwrap().as_slice(), b"second");
        // A replacement from a different password derivation cannot be overwritten.
        let swapped = container_cipher::seal(b"foreign", "test password", None).unwrap();
        std::fs::write(&path, &swapped).unwrap();
        assert!(session.open().is_err());
        assert!(session.save(b"must not replace").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), swapped);
        drop(session);
        assert!(contents(&path, "wrong password").is_err());
        assert_eq!(contents(&path, "test password").unwrap().as_slice(), b"foreign");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_application_directory_reports_portable_location() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sshboss-container-readonly-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = ContainerFile::try_acquire(&dir.join("sshboss.dat"));
        // Privileged users can bypass filesystem mode bits. CI runs unprivileged.
        if let Err(error) = &result {
            let message = error.to_string();
            assert!(message.contains("writable, trusted folder"), "{message}");
            assert!(message.contains(&dir.display().to_string()), "{message}");
            assert!(!dir.join("sshboss.dat").exists());
            assert!(!dir.join("sshboss.dat.lock").exists());
        } else {
            eprintln!("Skipping permission assertion: process bypasses directory mode bits");
        }
        drop(result);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o555);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn create_save_lock_and_failure_preserve_data() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        assert!(ContainerFile::try_acquire(&path).is_err());
        container.create("test password", b"secret").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(!before.windows(6).any(|w| w == b"secret"));
        assert!(container.create("test password", b"replacement").is_err());
        assert!(container.unlock("wrong password").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let (mut session, _) = ContainerFile::try_acquire(&path).unwrap().unlock("test password").ok().unwrap();
        session.save(b"updated").unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o755);
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(session);
        assert_eq!(contents(&path, "test password").unwrap().as_slice(), b"updated");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn container_lock_excludes_another_process() {
        use std::time::{Duration, Instant};
        const CHILD: &str = "SSHBOSS_CONTAINER_LOCK_TEST_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let dir = PathBuf::from(root);
            let _guard = ContainerFile::try_acquire(&dir.join("vault.dat")).unwrap();
            std::fs::write(dir.join("ready"), b"ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            while !dir.join("release").exists() {
                assert!(Instant::now() < deadline, "parent did not release child");
                std::thread::sleep(Duration::from_millis(20));
            }
            return;
        }
        let dir = std::env::temp_dir().join(format!("sshboss-container-process-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact").arg("container_file::tests::container_lock_excludes_another_process")
            .env(CHILD, &dir).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.join("ready").exists() && Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() { break; }
            std::thread::sleep(Duration::from_millis(20));
        }
        let ready = dir.join("ready").exists();
        let excluded = ready && ContainerFile::try_acquire(&dir.join("vault.dat")).is_err();
        // An abrupt termination must release the OS lock without unlinking it.
        if ready { child.kill().unwrap(); }
        let status = child.wait().unwrap();
        assert!(ready && excluded && !status.success(), "child lock was not exclusive");
        drop(ContainerFile::try_acquire(&dir.join("vault.dat")).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // The hard-link test below skips filesystems that report unsupported
    // operations. Rust 1.100 maps ENOTSUP as well as EOPNOTSUPP to this kind,
    // including platforms where those errno values differ.
    #[cfg(unix)]
    #[test]
    fn unsupported_hard_link_errors_have_a_portable_kind() {
        for errno in [libc::ENOTSUP, libc::EOPNOTSUPP] {
            assert_eq!(
                std::io::Error::from_raw_os_error(errno).kind(),
                std::io::ErrorKind::Unsupported,
            );
        }
    }

    #[test]
    fn container_refuses_hardlinked_vault() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-links-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"original").unwrap();
        let before = std::fs::read(&path).unwrap();
        let linked = std::fs::hard_link(&path, dir.join("alias"));
        let opened = container.unlock("test password").map(drop);
        match linked {
            Ok(()) => {
                assert!(opened.is_err());
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied) => {},
            Err(e) => panic!("hard link creation failed: {e}"),
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn verified_duplicate_cleanup_refuses_ambiguous_or_corrupt_stages() {
        let dir = std::env::temp_dir().join(format!("sshboss-stage-clean-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"current").unwrap();
        let (session, _) = container.unlock("test password").ok().unwrap();
        let name = ".sshboss-container-0123456789abcdef0123456789abcdef.tmp";
        let stage = dir.join(name);
        let write_stage = |bytes: &[u8]| {
            let mut file = create_owner_file(&stage).unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        };
        assert!(session.remove_verified_duplicate_stage(std::ffi::OsStr::new("../vault.dat")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&path, &stage).unwrap();
            assert_eq!(session.inspect_recovery_stages().unwrap()[0].status, ContainerStageStatus::Unreadable);
            assert!(session.remove_verified_duplicate_stage(std::ffi::OsStr::new(name)).is_err());
            assert!(std::fs::symlink_metadata(&stage).is_ok());
            std::fs::remove_file(&stage).unwrap();
            std::fs::hard_link(&path, &stage).unwrap();
            // The live file itself is now linked; inspection must fail closed.
            assert!(session.inspect_recovery_stages().is_err());
            assert!(session.remove_verified_duplicate_stage(std::ffi::OsStr::new(name)).is_err());
            assert!(stage.exists());
            std::fs::remove_file(&stage).unwrap();
        }
        write_stage(b"damaged");
        assert_eq!(session.inspect_recovery_stages().unwrap()[0].status, ContainerStageStatus::Unreadable);
        assert!(session.remove_verified_duplicate_stage(std::ffi::OsStr::new(name)).is_err());
        assert!(stage.exists());
        std::fs::remove_file(&stage).unwrap();
        write_stage(&session.key.seal(b"a newer snapshot").unwrap());
        assert_eq!(session.inspect_recovery_stages().unwrap()[0].status, ContainerStageStatus::Divergent);
        assert!(session.remove_verified_duplicate_stage(std::ffi::OsStr::new(name)).is_err());
        assert!(stage.exists());
        std::fs::remove_file(&stage).unwrap();
        write_stage(&session.key.seal(b"current").unwrap());
        assert_eq!(session.inspect_recovery_stages().unwrap()[0].status, ContainerStageStatus::Duplicate);
        session.remove_verified_duplicate_stage(std::ffi::OsStr::new(name)).unwrap();
        assert!(!stage.exists());
        assert_eq!(session.open().unwrap().as_slice(), b"current");
        drop(session);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn abandoned_encrypted_stage_does_not_replace_existing_container() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-stage-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"original").unwrap();
        let stage = dir.join(".interrupted.tmp");
        let mut file = create_owner_file(&stage).unwrap();
        file.write_all(&container_cipher::seal(b"new content", "test password", None).unwrap()).unwrap();
        file.sync_all().unwrap();
        drop(file); // Simulate termination before atomic publication.
        drop(container);
        assert_eq!(contents(&path, "test password").unwrap().as_slice(), b"original");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_file_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-damage-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"secret").unwrap();
        let mut damaged = std::fs::read(&path).unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &damaged).unwrap();
        assert!(container.unlock("test password").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bound_container_survives_saves_and_a_password_change_but_not_a_move() {
        use crate::container_cipher::TestKeystore;
        let dir = std::env::temp_dir().join(format!("sshboss-container-bound-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("sshboss.dat");
        let on = |device: u8| ContainerFile::try_acquire(&path).unwrap().bound_to(Some(Arc::new(TestKeystore(device))));
        let file = on(0);
        file.create("old password", b"first").unwrap();
        let (mut session, _) = file.unlock("old password").ok().unwrap();
        session.verify_password("old password").unwrap();
        session.save(b"second").unwrap();
        session.change_password("old password", "new password").unwrap();
        drop(session);
        assert!(on(1).unlock("new password").is_err());
        assert!(contents(&path, "new password").is_err());
        assert!(on(0).unlock("old password").is_err());
        assert_eq!(on(0).unlock("new password").ok().unwrap().1.as_slice(), b"second");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

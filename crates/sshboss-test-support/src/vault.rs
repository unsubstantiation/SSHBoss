//! Vaults for cases that are not about the vault.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use sshboss_platform::container_file::ContainerStageCandidate;
use sshboss_platform::{local_blob, PlatformError, SecretVault, ServiceSecretVault, VaultMaterialImport, VaultMaterialKind, VaultProtectedChange};
use zeroize::Zeroizing;

const KEY: [u8; 32] = [0x5e; 32];

fn no_password() -> PlatformError { PlatformError::SecretVault("this test vault has no password".into()) }
fn locked() -> PlatformError { PlatformError::SecretVault("Vault is locked".into()) }

/// An unlocked vault without state of its own: every record is a file under
/// `config_dir/test-vault`, so a case can open the same directory repeatedly
/// and never pays for a password derivation.
pub struct UnlockedVault;

impl UnlockedVault {
    fn file(config_dir: &Path, name: &str) -> PathBuf {
        config_dir.join("test-vault").join(name.replace(':', "="))
    }

    fn read(config_dir: &Path, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        match std::fs::read(Self::file(config_dir, name)) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn write(config_dir: &Path, name: &str, value: &[u8]) -> Result<(), PlatformError> {
        std::fs::create_dir_all(config_dir.join("test-vault"))?;
        Ok(std::fs::write(Self::file(config_dir, name), value)?)
    }
}

impl SecretVault for UnlockedVault {
    fn master_key(&self, _: &Path) -> Result<Zeroizing<[u8; 32]>, PlatformError> { Ok(Zeroizing::new(KEY)) }
    fn read_session_ini(&self, config_dir: &Path) -> Result<Zeroizing<String>, PlatformError> {
        let bytes = Self::read(config_dir, "sessions")?.unwrap_or_default();
        Ok(Zeroizing::new(String::from_utf8(bytes.to_vec()).expect("the store is text")))
    }
    fn write_session_ini(&self, config_dir: &Path, text: &str) -> Result<(), PlatformError> { Self::write(config_dir, "sessions", text.as_bytes()) }
    fn write_session_ini_with_materials(&self, config_dir: &Path, text: &str, materials: &[VaultMaterialImport<'_>], protected: &[VaultProtectedChange<'_>]) -> Result<(), PlatformError> {
        for material in materials {
            match material {
                VaultMaterialImport::Ssh { id, private, public_key, .. } => {
                    Self::write(config_dir, &format!("private-{id}"), private)?;
                    Self::write(config_dir, &format!("public-{id}"), public_key.as_bytes())?;
                }
                VaultMaterialImport::PublicKey { id, public_key } => Self::write(config_dir, &format!("public-{id}"), public_key.as_bytes())?,
                VaultMaterialImport::Tls { id, data } => Self::write(config_dir, &format!("tls-{id}"), data)?,
            }
        }
        assert!(protected.is_empty(), "this vault does not publish protected changes with sessions");
        self.write_session_ini(config_dir, text)
    }
    fn read_material(&self, config_dir: &Path, kind: VaultMaterialKind, id: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let prefix = match kind {
            VaultMaterialKind::SshPrivate => "private",
            VaultMaterialKind::SshPublic => "public",
            VaultMaterialKind::Tls => "tls",
        };
        Self::read(config_dir, &format!("{prefix}-{id}"))
    }
    fn read_protected(&self, config_dir: &Path, domain: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> { Self::read(config_dir, domain) }
    fn write_protected(&self, config_dir: &Path, domain: &str, value: &[u8]) -> Result<(), PlatformError> { Self::write(config_dir, domain, value) }
    fn remove_protected(&self, config_dir: &Path, domain: &str) -> Result<(), PlatformError> {
        match std::fs::remove_file(Self::file(config_dir, domain)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }
    fn list_protected_domains(&self, config_dir: &Path, prefix: &str) -> Result<Vec<String>, PlatformError> {
        let entries = match std::fs::read_dir(config_dir.join("test-vault")) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut domains = Vec::new();
        for entry in entries {
            let domain = entry?.file_name().to_string_lossy().replace('=', ":");
            if domain.starts_with(prefix) { domains.push(domain); }
        }
        Ok(domains)
    }
    fn seal_local_blob(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> { local_blob::seal(plaintext, &KEY) }
    fn open_local_blob(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> { local_blob::open(encrypted, &KEY) }
}

impl ServiceSecretVault for UnlockedVault {
    fn status(&self, _: &Path) -> Result<&'static str, PlatformError> { Ok("unlocked") }
    fn unlock_or_setup(&self, _: &Path, _: &str) -> Result<(), PlatformError> { Ok(()) }
    fn lock(&self) -> Result<(), PlatformError> { Ok(()) }
    fn change_password(&self, _: &Path, _: &str, _: &str) -> Result<(), PlatformError> { Err(no_password()) }
    fn inspect_stages(&self, _: &Path) -> Result<Vec<ContainerStageCandidate>, PlatformError> { Err(no_password()) }
    fn remove_duplicate_stage(&self, _: &Path, _: &str) -> Result<(), PlatformError> { Err(no_password()) }
}

/// Protected records in memory, for cases that inspect them or lock the vault.
#[derive(Default)]
pub struct RecordVault {
    pub records: Mutex<BTreeMap<String, Vec<u8>>>,
    pub locked: AtomicBool,
}

impl RecordVault {
    fn unlocked(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>>, PlatformError> {
        if self.locked.load(Ordering::SeqCst) { return Err(locked()); }
        Ok(self.records.lock().expect("records"))
    }
}

impl SecretVault for RecordVault {
    fn master_key(&self, _: &Path) -> Result<Zeroizing<[u8; 32]>, PlatformError> { self.unlocked().map(|_| Zeroizing::new(KEY)) }
    fn read_protected(&self, _: &Path, domain: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        Ok(self.unlocked()?.get(domain).cloned().map(Zeroizing::new))
    }
    fn write_protected(&self, _: &Path, domain: &str, value: &[u8]) -> Result<(), PlatformError> {
        self.unlocked()?.insert(domain.to_string(), value.to_vec());
        Ok(())
    }
    fn remove_protected(&self, _: &Path, domain: &str) -> Result<(), PlatformError> {
        self.unlocked()?.remove(domain);
        Ok(())
    }
    fn list_protected_domains(&self, _: &Path, prefix: &str) -> Result<Vec<String>, PlatformError> {
        Ok(self.unlocked()?.keys().filter(|key| key.starts_with(prefix)).cloned().collect())
    }
}

//! Named configuration records inside the vault.
use std::path::Path;
use sshboss_platform::SecretVault;
use zeroize::Zeroizing;

/// The settings stores. Synchronization and S3 recovery records have their own
/// numbered domains.
pub const STORES: &[&str] = &[
    "workspaces", "ssh-host-keys", "auto-reconnect", "preferences",
    "bookmarks", "transfer-presets", "monitor", "custom-commands",
];

pub fn read_store(config_dir: &Path, domain: &str, vault: &dyn SecretVault) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    vault.read_protected(config_dir, domain).map_err(|e| e.to_string())
}

pub fn write_store(config_dir: &Path, domain: &str, vault: &dyn SecretVault, value: &[u8]) -> Result<(), String> {
    vault.write_protected(config_dir, domain, value).map_err(|e| e.to_string())
}

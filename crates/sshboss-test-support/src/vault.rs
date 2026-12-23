//! An already unlocked file vault, for cases that are not about the vault.
use std::path::Path;

use sshboss_platform::password_vault::{open_blob_with_master_key, seal_blob_with_master_key};
use sshboss_platform::{PlatformError, SecretVault};
use zeroize::Zeroizing;

const KEY: [u8; 32] = [0x5e; 32];

/// Seals exactly as the password vault does, under a fixed key, so a case does
/// not pay for a password derivation.
pub struct UnlockedVault;

impl SecretVault for UnlockedVault {
    fn load_master_key(&self, _: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError> {
        Ok(Some(Zeroizing::new(KEY)))
    }
    fn load_or_create_master_key(&self, _: &Path) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        Ok(Zeroizing::new(KEY))
    }
    fn seal_session_store(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        seal_blob_with_master_key(plaintext, &KEY)
    }
    fn open_session_store(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        open_blob_with_master_key(encrypted, &KEY)
    }
}

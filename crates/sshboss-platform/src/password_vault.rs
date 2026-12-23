//! Password-protected wrapping for SSHBoss's local master key.
//!
//! The password is used only to unwrap the random data-encryption key. The
//! password itself is never retained; the unwrapped key exists in memory only
//! while the vault is unlocked.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rand::TryRng;
use sshboss_crypto::kdf_aead::{
    aes256gcm_open, aes256gcm_seal, argon2id_key_32, Argon2idParams,
};
use zeroize::Zeroizing;

use crate::android::KeystoreBridge;
use crate::{write_private_file_atomic, PlatformError, SecretVault};

const WRAP_MAGIC: &[u8; 8] = b"SSHBVLT1";
const KEYSTORE_MAGIC: &[u8; 8] = b"SSHBKST1";
const BLOB_MAGIC: &[u8; 8] = b"SSHBBLB1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MASTER_KEY_LEN: usize = 32;
const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_ITERATIONS: u32 = 3;

fn fill_secure_random(bytes: &mut [u8]) -> Result<(), PlatformError> {
    rand::rngs::SysRng
        .try_fill_bytes(bytes)
        .map_err(|error| vault_error(&format!("Secure randomness unavailable: {error}")))
}

#[derive(Default)]
pub struct PasswordSecretVault {
    master_key: Mutex<Option<Zeroizing<[u8; MASTER_KEY_LEN]>>>,
    keystore: Mutex<Option<Arc<dyn KeystoreBridge>>>,
}

impl PasswordSecretVault {
    pub fn new() -> Self { Self::default() }

    pub fn with_keystore(keystore: Arc<dyn KeystoreBridge>) -> Self {
        Self {
            master_key: Mutex::new(None),
            keystore: Mutex::new(Some(keystore)),
        }
    }

    pub fn set_keystore(&self, keystore: Arc<dyn KeystoreBridge>) {
        if let Ok(mut guard) = self.keystore.lock() {
            *guard = Some(keystore);
        }
    }

    pub fn has_keystore(&self) -> bool {
        self.keystore.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// `setup_required`, `locked`, or `unlocked`.
    pub fn status(&self, config_dir: &Path) -> Result<&'static str, PlatformError> {
        if self.master_key.lock().map_err(lock_error)?.is_some() { return Ok("unlocked"); }
        match std::fs::read(config_dir.join("sessions.key")) {
            Ok(_) => Ok("locked"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok("setup_required"),
            Err(err) => Err(PlatformError::Io(err)),
        }
    }

    /// Set the password on first use, or unlock an existing password-wrapped (or Android Keystore + password) master key.
    pub fn unlock_or_setup(&self, config_dir: &Path, password: &str) -> Result<(), PlatformError> {
        let keystore = self.keystore.lock().map_err(lock_error)?.clone();
        let key_path = config_dir.join("sessions.key");
        let existing = match std::fs::read(&key_path) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(PlatformError::Io(err)),
        };
        if existing.is_none() { crate::password_policy::validate_new_password(password).map_err(vault_error)?; }
        let mut needs_save = false;
        let master = match existing.as_deref() {
            Some(bytes) if bytes.starts_with(KEYSTORE_MAGIC) => {
                let ks = keystore.as_deref().ok_or_else(|| {
                    vault_error("Vault key is bound to Android Keystore, which is unavailable on this host")
                })?;
                let inner = ks.unwrap_key(&bytes[KEYSTORE_MAGIC.len()..])?;
                if !inner.starts_with(WRAP_MAGIC) {
                    return Err(vault_error("Corrupted Android Keystore vault envelope"));
                }
                unwrap_master_key(&inner, password)?
            }
            Some(bytes) if bytes.starts_with(WRAP_MAGIC) => {
                if keystore.is_some() {
                    return Err(vault_error("Vault key is not bound to Android Keystore"));
                }
                unwrap_master_key(bytes, password)?
            }
            Some(_) => return Err(vault_error("Unrecognized vault key file")),
            None => {
                needs_save = true;
                let mut generated = Zeroizing::new([0u8; MASTER_KEY_LEN]);
                fill_secure_random(&mut *generated)?;
                generated
            }
        };
        if needs_save {
            let wrapped = wrap_master_key(&master, password)?;
            let persisted = if let Some(ks) = keystore.as_deref() {
                let hw = ks.wrap_key(&wrapped)?;
                let mut out = Vec::with_capacity(KEYSTORE_MAGIC.len() + hw.len());
                out.extend_from_slice(KEYSTORE_MAGIC);
                out.extend_from_slice(&hw);
                out
            } else {
                wrapped
            };
            write_private_file_atomic(&key_path, &persisted)?;
        }
        *self.master_key.lock().map_err(lock_error)? = Some(master);
        Ok(())
    }

    pub fn lock(&self) -> Result<(), PlatformError> {
        *self.master_key.lock().map_err(lock_error)? = None;
        Ok(())
    }

    pub fn seal_local_blob(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let master = self.master_key_copy()?;
        seal_blob_with_master_key(plaintext, &master)
    }

    pub fn open_local_blob(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let master = self.master_key_copy()?;
        open_blob_with_master_key(encrypted, &master)
    }

    fn master_key_copy(&self) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, PlatformError> {
        self.master_key.lock().map_err(lock_error)?.as_ref()
            .map(|key| Zeroizing::new(**key))
            .ok_or_else(|| vault_error("Vault is locked"))
    }
}

impl SecretVault for PasswordSecretVault {
    fn seal_session_store(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        self.seal_local_blob(plaintext)
    }

    fn open_session_store(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        self.open_local_blob(encrypted)
    }

    fn load_master_key(&self, _config_dir: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError> {
        let guard = self.master_key.lock().map_err(lock_error)?;
        Ok(guard.as_ref().map(|key| Zeroizing::new(**key)))
    }

    fn load_or_create_master_key(&self, _config_dir: &Path) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        self.master_key_copy()
    }
}

impl crate::ServiceSecretVault for PasswordSecretVault {
    fn status(&self, config_dir: &Path) -> Result<&'static str, PlatformError> {
        PasswordSecretVault::status(self, config_dir)
    }
    fn unlock_or_setup(&self, config_dir: &Path, password: &str) -> Result<(), PlatformError> {
        PasswordSecretVault::unlock_or_setup(self, config_dir, password)
    }
    fn lock(&self) -> Result<(), PlatformError> {
        PasswordSecretVault::lock(self)
    }
}

/// Encrypt a local-vault blob with an already unlocked master key.
pub fn seal_blob_with_master_key(plaintext: &[u8], master: &[u8; 32]) -> Result<Vec<u8>, PlatformError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_secure_random(&mut nonce)?;
    let ciphertext = aes256gcm_seal(master, &nonce, plaintext, BLOB_MAGIC)
        .map_err(|_| vault_error("Could not encrypt local vault data"))?;
    let mut output = Vec::with_capacity(BLOB_MAGIC.len() + nonce.len() + ciphertext.len());
    output.extend_from_slice(BLOB_MAGIC);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Open a local-vault blob using the source key contained inside an already
/// authenticated portable backup. The plaintext must never be written to disk.
pub fn open_blob_with_master_key(encrypted: &[u8], master: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    if encrypted.len() < BLOB_MAGIC.len() + NONCE_LEN + 16 || !encrypted.starts_with(BLOB_MAGIC) {
        return Err(vault_error("Invalid encrypted local vault data"));
    }
    let nonce_start = BLOB_MAGIC.len();
    let ciphertext_start = nonce_start + NONCE_LEN;
    let nonce: &[u8; NONCE_LEN] = (&encrypted[nonce_start..ciphertext_start])
        .try_into()
        .expect("AES-GCM nonce length");
    aes256gcm_open(master, nonce, &encrypted[ciphertext_start..], BLOB_MAGIC)
        .map_err(|_| vault_error("Could not decrypt local vault data"))
}

fn derive_wrapping_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
    let params = Argon2idParams {
        memory_kib: ARGON_MEMORY_KIB,
        iterations: ARGON_ITERATIONS,
        lanes: 1,
    };
    argon2id_key_32(password.as_bytes(), salt, params)
        .map_err(|_| vault_error("Could not derive vault key"))
}

fn wrap_master_key(master: &[u8; MASTER_KEY_LEN], password: &str) -> Result<Vec<u8>, PlatformError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    fill_secure_random(&mut salt)?;
    fill_secure_random(&mut nonce)?;
    let wrapping_key = derive_wrapping_key(password, &salt)?;
    let encrypted = aes256gcm_seal(&wrapping_key, &nonce, master, WRAP_MAGIC)
        .map_err(|_| vault_error("Could not protect vault master key"))?;
    let mut output = Vec::with_capacity(WRAP_MAGIC.len() + SALT_LEN + NONCE_LEN + encrypted.len());
    output.extend_from_slice(WRAP_MAGIC);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&encrypted);
    Ok(output)
}

fn unwrap_master_key(bytes: &[u8], password: &str) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, PlatformError> {
    let header_len = WRAP_MAGIC.len() + SALT_LEN + NONCE_LEN;
    if bytes.len() < header_len + MASTER_KEY_LEN + 16 { return Err(vault_error("Corrupted password-protected vault key")); }
    let salt_start = WRAP_MAGIC.len();
    let nonce_start = salt_start + SALT_LEN;
    let ciphertext_start = nonce_start + NONCE_LEN;
    let wrapping_key = derive_wrapping_key(password, &bytes[salt_start..nonce_start])?;
    let nonce: &[u8; NONCE_LEN] = (&bytes[nonce_start..ciphertext_start])
        .try_into()
        .expect("AES-GCM nonce length");
    let plaintext = aes256gcm_open(&wrapping_key, nonce, &bytes[ciphertext_start..], WRAP_MAGIC)
        .map_err(|_| vault_error("Incorrect vault password or damaged vault"))?;
    if plaintext.len() != MASTER_KEY_LEN { return Err(vault_error("Invalid unwrapped vault key length")); }
    let mut master = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    master.copy_from_slice(&plaintext);
    Ok(master)
}

fn lock_error<T>(_error: std::sync::PoisonError<T>) -> PlatformError { vault_error("Local vault state is unavailable") }
fn vault_error(message: &str) -> PlatformError { PlatformError::SecretVault(message.to_string()) }

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::Aes256Gcm;

    #[test]
    fn setup_refuses_a_password_below_the_floor() {
        let dir = std::env::temp_dir().join(format!("sshboss-password-floor-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = PasswordSecretVault::new();
        assert!(vault.unlock_or_setup(&dir, "1234567").is_err());
        assert!(vault.unlock_or_setup(&dir, "😀😀😀😀").is_err());
        assert_eq!(vault.status(&dir).unwrap(), "setup_required");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unrecognized_key_files_are_refused_and_kept() {
        let dir = std::env::temp_dir().join(format!("sshboss-unrecognized-key-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.key");
        std::fs::write(&path, [42u8; MASTER_KEY_LEN]).unwrap();
        let vault = PasswordSecretVault::new();
        assert_eq!(vault.status(&dir).unwrap(), "locked");
        assert!(vault.unlock_or_setup(&dir, "correct horse battery staple").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), [42u8; MASTER_KEY_LEN]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn password_vault_setup_unlock_and_lock_round_trip() {
        let dir = std::env::temp_dir().join(format!("sshboss-password-vault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault = PasswordSecretVault::new();
        assert_eq!(vault.status(&dir).unwrap(), "setup_required");
        vault.unlock_or_setup(&dir, "correct horse battery staple").unwrap();
        assert_eq!(vault.status(&dir).unwrap(), "unlocked");
        let plaintext = b"private key material";
        let encrypted = vault.seal_local_blob(plaintext).unwrap();
        assert!(!encrypted.windows(plaintext.len()).any(|window| window == &plaintext[..]));
        let opened = vault.open_local_blob(&encrypted).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
        vault.lock().unwrap();
        assert_eq!(vault.status(&dir).unwrap(), "locked");
        assert!(vault.unlock_or_setup(&dir, "wrong password here").is_err());
        vault.unlock_or_setup(&dir, "correct horse battery staple").unwrap();
        let opened = vault.open_local_blob(&encrypted).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
        vault.lock().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn android_keystore_bridge_wraps_the_master_key_envelope() {
        struct MockKeystore {
            secret: [u8; 32],
        }
        impl KeystoreBridge for MockKeystore {
            fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
                let mut nonce = [0u8; NONCE_LEN];
                fill_secure_random(&mut nonce)?;
                let cipher = Aes256Gcm::new_from_slice(&self.secret).unwrap();
                let ct = cipher.encrypt(nonce.as_slice().try_into().expect("AES-GCM nonce length"), Payload { msg: plaintext, aad: KEYSTORE_MAGIC }).unwrap();
                let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                Ok(out)
            }
            fn unwrap_key(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
                if wrapped.len() < NONCE_LEN + 16 {
                    return Err(vault_error("Invalid keystore ciphertext"));
                }
                let cipher = Aes256Gcm::new_from_slice(&self.secret).unwrap();
                let pt = cipher
                    .decrypt((&wrapped[..NONCE_LEN]).try_into().expect("AES-GCM nonce length"), Payload { msg: &wrapped[NONCE_LEN..], aad: KEYSTORE_MAGIC })
                    .map_err(|_| vault_error("Keystore unwrap failed"))?;
                Ok(Zeroizing::new(pt))
            }
        }

        let dir = std::env::temp_dir().join(format!("sshboss-keystore-vault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ks = Arc::new(MockKeystore { secret: [0x5a; 32] });
        let hw_vault = PasswordSecretVault::with_keystore(ks.clone());
        assert_eq!(hw_vault.status(&dir).unwrap(), "setup_required");
        hw_vault.unlock_or_setup(&dir, "correct horse battery staple").unwrap();
        let disk = std::fs::read(dir.join("sessions.key")).unwrap();
        assert!(disk.starts_with(KEYSTORE_MAGIC));
        let sealed = hw_vault.seal_local_blob(b"site-secret").unwrap();
        hw_vault.lock().unwrap();
        assert_eq!(hw_vault.status(&dir).unwrap(), "locked");

        // Without the device Keystore key, an offline copy fails closed even with the right password.
        let offline = PasswordSecretVault::new();
        assert!(offline.unlock_or_setup(&dir, "correct horse battery staple").is_err());

        // With the device Keystore key, unlocking succeeds and wrong passwords still fail.
        let reopened = PasswordSecretVault::with_keystore(ks);
        assert!(reopened.unlock_or_setup(&dir, "wrong password!").is_err());
        reopened.unlock_or_setup(&dir, "correct horse battery staple").unwrap();
        assert_eq!(reopened.open_local_blob(&sealed).unwrap().as_slice(), b"site-secret");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

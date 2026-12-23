//! Named configuration stores and authenticated, domain-separated vault files.
use std::path::Path;
use sshboss_platform::{write_private_file_atomic, SecretVault};
use zeroize::Zeroizing;

const HEADER: &[u8] = b"SSHBOSS-PROTECTED-FILE-1\n";

/// A named configuration store. The file vault seals only the stores marked
/// `sealed`; it keeps the others as private files, because the app needs them
/// before the vault is unlocked. The container vault encrypts all of them.
struct Store {
    domain: &'static str,
    file: &'static str,
    sealed: bool,
}

const STORES: &[Store] = &[
    Store { domain: "workspaces", file: "workspaces.json", sealed: true },
    Store { domain: "ssh-host-keys", file: "sshhostkeys", sealed: true },
    Store { domain: "auto-reconnect", file: "auto-reconnect.json", sealed: true },
    Store { domain: "preferences", file: "preferences.json", sealed: false },
    Store { domain: "bookmarks", file: "bookmarks.json", sealed: false },
    Store { domain: "transfer-presets", file: "transfer-presets.ini", sealed: false },
    Store { domain: "monitor", file: "monitor.json", sealed: false },
    Store { domain: "custom-commands", file: "custom-commands.json", sealed: false },
];

fn store(domain: &str) -> Result<&'static Store, String> {
    STORES.iter().find(|store| store.domain == domain).ok_or_else(|| format!("Unknown configuration store: {domain}"))
}

pub(crate) fn store_file(domain: &str) -> Option<&'static str> {
    store(domain).ok().map(|store| store.file)
}

/// Read a named store through whichever backend holds it.
pub fn read_store(config_dir: &Path, domain: &str, vault: &dyn SecretVault) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let store = store(domain)?;
    let path = config_dir.join(store.file);
    if store.sealed { read(&path, domain, vault) } else { read_private(&path, domain, vault) }
}

/// Replace a named store through whichever backend holds it.
pub fn write_store(config_dir: &Path, domain: &str, vault: &dyn SecretVault, value: &[u8]) -> Result<(), String> {
    let store = store(domain)?;
    let path = config_dir.join(store.file);
    if store.sealed { write(&path, domain, vault, value) } else { write_private(&path, domain, vault, value) }
}

/// Read a file the container vault encrypts and the file vault keeps private.
pub(crate) fn read_private(path: &Path, domain: &str, vault: &dyn SecretVault) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if vault.supports_session_material_transactions() { return read(path, domain, vault); }
    read_file(path)
}

/// Replace a file the container vault encrypts and the file vault keeps private.
pub(crate) fn write_private(path: &Path, domain: &str, vault: &dyn SecretVault, value: &[u8]) -> Result<(), String> {
    if vault.supports_session_material_transactions() { return write(path, domain, vault, value); }
    write_private_file_atomic(path, value).map_err(|e| e.to_string())
}

fn read_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Cannot read {}: {e}", path.display())),
    }
}

pub fn read(path: &Path, domain: &str, vault: &dyn SecretVault) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match vault.read_protected_file(path, domain).map_err(|e| e.to_string())? {
        sshboss_platform::ProtectedFileRead::Unhandled => {},
        sshboss_platform::ProtectedFileRead::Missing => return Ok(None),
        sshboss_platform::ProtectedFileRead::Plaintext(value) => return Ok(Some(value)),
    }
    let Some(bytes) = read_file(path)? else { return Ok(None) };
    let ciphertext = bytes.strip_prefix(HEADER).ok_or_else(|| format!("Invalid protected {domain} file"))?;
    let plaintext = vault.open_session_store(ciphertext).map_err(|e| e.to_string())?;
    let context = format!("SSHBoss protected file: {domain}\n");
    let value = plaintext.strip_prefix(context.as_bytes()).ok_or_else(|| format!("Invalid protected {domain} file"))?;
    Ok(Some(Zeroizing::new(value.to_vec())))
}

pub fn write(path: &Path, domain: &str, vault: &dyn SecretVault, value: &[u8]) -> Result<(), String> {
    if vault.write_protected_file(path, domain, value).map_err(|e| e.to_string())? { return Ok(()); }
    let mut payload = Zeroizing::new(format!("SSHBoss protected file: {domain}\n").into_bytes());
    payload.extend_from_slice(value);
    let sealed = vault.seal_session_store(&payload).map_err(|e| e.to_string())?;
    let mut bytes = HEADER.to_vec();
    bytes.extend_from_slice(&sealed);
    write_private_file_atomic(path, &bytes).map_err(|e| e.to_string())
}

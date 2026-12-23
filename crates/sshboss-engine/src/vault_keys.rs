//! What a saved session and the vault agree on: how a session field names saved
//! material, which fields may, and how large each kind may be.
use std::io::ErrorKind;
use std::path::Path;

use zeroize::Zeroizing;

/// Prefixes of a session field that names material in the vault instead of a
/// file. The material's identifier follows.
pub const SSH_KEY_SCHEME: &str = "vaultkey://";
pub const PUBLIC_KEY_SCHEME: &str = "vaultpub://";
pub const TLS_SCHEME: &str = "vaulttls://";

/// Session settings that name an SSH public key.
pub const PUBLIC_KEY_FIELDS: [&str; 2] =
    ["sshboss_public_key_file", "sshboss_tunnel_public_key_file"];
/// Session settings that name TLS material.
pub const TLS_FIELDS: [&str; 4] = [
    "ca_certificate_file",
    "tls_certificate_file",
    "certificate",
    "tls_certificate_key_file",
];

pub const MAX_PRIVATE_KEY_BYTES: usize = 1024 * 1024;
pub const MAX_PUBLIC_KEY_BYTES: usize = 32 * 1024;
pub const MAX_TLS_BYTES: usize = 384 * 1024;

/// The name shown for a key that has no label.
pub fn default_label(id: &str) -> String {
    format!("SSH key {}", &id[..id.len().min(8)])
}

/// Reads the file a session names as its `what`. `None` means it does not
/// exist.
fn read_file(
    path: &Path,
    what: &str,
    limit: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let failed = |error: std::io::Error| format!("Cannot read {what} '{}': {error}", path.display());
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(format!("The {what} '{}' is not a regular file.", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error)),
    }
    let file = std::fs::File::open(path).map_err(failed)?;
    match sshboss_platform::read_capped(file, limit).map_err(failed)? {
        Some(bytes) => Ok(Some(bytes)),
        None => Err(format!(
            "The {what} '{}' is larger than {} KiB.",
            path.display(),
            limit / 1024
        )),
    }
}

/// Reads the file `path` that a session names as its `what`, which must exist
/// and hold something. A leading `~` stands for the home directory.
pub(crate) fn read_material(
    path: &str,
    what: &str,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = sshboss_platform::terminal::expand_tilde(path);
    match read_file(Path::new(&path), what, limit)? {
        Some(bytes) if !bytes.is_empty() => Ok(bytes),
        Some(_) => Err(format!("The {what} '{path}' is empty.")),
        None => Err(format!("The {what} '{path}' does not exist.")),
    }
}

/// The text of the `.pub` file beside the private key `path`, or an empty text
/// when there is none.
pub(crate) fn read_public_sidecar(path: &str) -> Result<String, String> {
    let path = format!("{}.pub", sshboss_platform::terminal::expand_tilde(path));
    let Some(bytes) = read_file(Path::new(&path), "SSH public key", MAX_PUBLIC_KEY_BYTES)? else {
        return Ok(String::new());
    };
    std::str::from_utf8(&bytes)
        .map(str::to_owned)
        .map_err(|_| format!("The SSH public key '{path}' is not UTF-8 text."))
}

/// Vault key and TLS material identifiers are exactly 16 bytes encoded as hex.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    #[test]
    fn valid_ids_are_exactly_hex() {
        assert!(super::valid_id("abcdef0123456789ABCDEF0123456789"));
        for id in ["", "123", "0123456789abcdef0123456789abcdeg", "0123456789abcdef0123456789abcd/0"] {
            assert!(!super::valid_id(id));
        }
    }

    #[test]
    fn material_files_are_bounded_and_a_missing_sidecar_is_no_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        let path = key.to_str().unwrap();
        assert!(super::read_material(path, "SSH key", 15).unwrap_err().contains("does not exist"));
        assert_eq!(super::read_public_sidecar(path).unwrap(), "");

        std::fs::write(&key, b"ssh-ed25519 key").unwrap();
        assert_eq!(super::read_material(path, "SSH key", 15).unwrap().as_slice(), b"ssh-ed25519 key");
        assert!(super::read_material(path, "SSH key", 14).unwrap_err().contains("larger than"));
        assert!(super::read_material(dir.path().to_str().unwrap(), "SSH key", 15).unwrap_err().contains("not a regular file"));

        std::fs::write(&key, b"").unwrap();
        assert!(super::read_material(path, "SSH key", 15).unwrap_err().contains("is empty"));

        std::fs::write(dir.path().join("key.pub"), [0xffu8, 0xfe]).unwrap();
        assert!(super::read_public_sidecar(path).unwrap_err().contains("not UTF-8 text"));
    }
}

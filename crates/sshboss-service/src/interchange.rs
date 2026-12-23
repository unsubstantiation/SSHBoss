//! Session import scanning, SSH key material normalization, and shared refusal messages.

use super::*;
use sshboss_platform::constant_time_bytes_eq;

/// Read and parse a local import file with a strict cap. Fingerprint the bytes
/// so a changed source cannot silently replace a different selection after scan.
pub(crate) fn read_session_import(source: &str, raw_path: &str) -> Result<(PathBuf, sshboss_types::ImportReport, String), String> {
    use std::io::Read as _;
    let home = std::env::var_os("HOME").filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty())).map(PathBuf::from);
    let config_base = || -> Result<PathBuf, String> {
        std::env::var_os(if cfg!(windows) { "APPDATA" } else { "XDG_CONFIG_HOME" })
            .filter(|value| !value.is_empty()).map(PathBuf::from)
            .or_else(|| home.as_ref().map(|home| home.join(".config")))
            .ok_or_else(|| "Cannot determine the configuration directory.".to_string())
    };
    let path = if raw_path.trim().is_empty() {
        match source {
            "openssh" => home.as_ref().ok_or(HOME_DIRECTORY_UNDETERMINED)?.join(".ssh").join("config"),
            "filezilla" => config_base()?.join("filezilla").join("sitemanager.xml"),
            "ini" => config_base()?.join("sshboss").join("sessions.ini"),
            "putty" => home.as_ref().ok_or(HOME_DIRECTORY_UNDETERMINED)?.join(".putty").join("sessions"),
            "rclone" => config_base()?.join("rclone").join("rclone.conf"),
            _ => return Err("Unknown session import source.".to_string()),
        }
    } else {
        if !matches!(source, "openssh" | "filezilla" | "ini" | "putty" | "rclone") {
            return Err("Unknown session import source.".to_string());
        }
        PathBuf::from(sshboss_platform::terminal::expand_tilde(raw_path.trim()))
    };
    if source == "putty" && path.is_dir() {
        let (report, fingerprint) = read_putty_sessions_dir(&path)?;
        return Ok((path, report, fingerprint));
    }
    let file = std::fs::File::open(&path).map_err(|error| format!("Cannot open import source: {error}"))?;
    if !file.metadata().map_err(|error| error.to_string())?.is_file() { return Err("The import source must be a regular file.".to_string()); }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(2 * 1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|error| format!("Cannot read import source: {error}"))?;
    if bytes.len() > 2 * 1024 * 1024 { return Err("The import source exceeds the 2 MiB limit.".to_string()); }
    let fingerprint = sshboss_crypto::digests::sha256_hex(&bytes);
    let text = if matches!(source, "putty" | "ini") {
        decode_import_text_bytes(&bytes)?
    } else {
        let s = std::str::from_utf8(&bytes).map_err(|_| "The import source is not UTF-8.".to_string())?;
        zeroize::Zeroizing::new(s.to_string())
    };
    let report = match source {
        "openssh" => parse_openssh_config(&text, home.as_deref()),
        "filezilla" => parse_filezilla_xml(&text)?,
        "ini" => parse_ini_sessions(&text, home.as_deref())?,
        "putty" => parse_putty_sessions(&text, path.file_name().and_then(|n| n.to_str()))?,
        "rclone" => parse_rclone_config(&text, home.as_deref())?,
        _ => return Err("Unknown session import source.".to_string()),
    };
    Ok((path, report, fingerprint))
}

pub(crate) fn parse_session_import_content(
    source: &str,
    file_name: Option<&str>,
    text: &str,
) -> Result<(sshboss_types::ImportReport, String), String> {
    if !matches!(source, "openssh" | "filezilla" | "ini" | "putty" | "rclone") {
        return Err("Unknown session import source.".to_string());
    }
    if text.len() > 2 * 1024 * 1024 {
        return Err("The import source exceeds the 2 MiB limit.".to_string());
    }
    let fingerprint = sshboss_crypto::digests::sha256_hex(text.as_bytes());
    let report = match source {
        "openssh" => parse_openssh_config(text, None),
        "filezilla" => parse_filezilla_xml(text)?,
        "ini" => parse_ini_sessions(text, None)?,
        "putty" => parse_putty_sessions(text, file_name.filter(|s| !s.is_empty()))?,
        "rclone" => parse_rclone_config(text, None)?,
        _ => return Err("Unknown session import source.".to_string()),
    };
    Ok((report, fingerprint))
}

pub(crate) fn zeroize_json_secret_fields(body: &mut Value, keys: &[&str]) {
    for key in keys {
        if let Some(Value::String(secret)) = body.get_mut(*key) {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

pub(crate) fn parse_name_selection(value: Option<&Value>) -> Result<Option<std::collections::HashSet<String>>, String> {
    let Some(value) = value else { return Ok(None) };
    let items = value
        .as_array()
        .ok_or_else(|| "The session selection must be a list of session names.".to_string())?;
    let mut names = std::collections::HashSet::with_capacity(items.len());
    for item in items {
        let name = item
            .as_str()
            .filter(|name| !name.is_empty() && name.len() <= 1024)
            .ok_or_else(|| "The session selection contains an invalid session name.".to_string())?;
        names.insert(name.to_string());
    }
    Ok(Some(names))
}

pub(crate) fn looks_like_public_ssh_key(raw_key_text: &str) -> bool {
    let trimmed = raw_key_text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with("---- BEGIN SSH2 PUBLIC KEY ----")
        || trimmed.starts_with("-----BEGIN PUBLIC KEY-----")
        || trimmed.starts_with("-----BEGIN RSA PUBLIC KEY-----")
    {
        return true;
    }
    if trimmed.starts_with("-----BEGIN ") || trimmed.starts_with("PuTTY-User-Key-File-") {
        return false;
    }
    for line in trimmed.lines() {
        let candidate = line.trim();
        if candidate.is_empty() || candidate.starts_with('#') {
            continue;
        }
        if let Some((alg, rest)) = candidate.split_once(char::is_whitespace) {
            if !rest.trim().is_empty()
                && (alg.starts_with("ssh-")
                    || alg.starts_with("ecdsa-sha2-")
                    || alg.starts_with("sk-ssh-")
                    || alg.starts_with("sk-ecdsa-"))
            {
                return true;
            }
        }
        break;
    }
    false
}

pub(crate) use sshboss_engine::vault_staging::{
    derive_vault_key_label, read_bounded_key, read_bounded_key_optional,
    sanitize_vault_key_label,
};

pub(crate) fn read_vault_key_label(key_dir: &Path, id: &str) -> String {
    let label_path = key_dir.join(format!("{id}.label"));
    std::fs::read_to_string(&label_path)
        .ok()
        .filter(|label| label.len() <= 512)
        .map(|label| sanitize_vault_key_label(&label))
        .filter(|label| !label.is_empty())
        .or_else(|| {
            let public_path = key_dir.join(format!("{id}.pub"));
            let public = read_bounded_key_optional(&public_path, 32 * 1024).ok()?;
            if public.trim().is_empty() {
                return None;
            }
            Some(derive_vault_key_label("", &public, id))
        })
        .unwrap_or_else(|| format!("SSH key {}", &id[..id.len().min(8)]))
}

pub(crate) fn find_existing_vault_key_id(
    key_dir: &Path,
    plaintext_private: &[u8],
    vault: &dyn sshboss_platform::ServiceSecretVault,
) -> Option<String> {
    if plaintext_private.is_empty() {
        return None;
    }
    let entries = std::fs::read_dir(key_dir).ok()?;
    let mut candidate_ids = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else { continue };
        let Some(id) = file_name.strip_suffix(".key.vault") else { continue };
        if valid_vault_key_id(id) {
            candidate_ids.push(id.to_string());
        }
    }
    candidate_ids.sort();
    for id in candidate_ids {
        let encrypted_path = key_dir.join(format!("{id}.key.vault"));
        let Ok(metadata) = std::fs::symlink_metadata(&encrypted_path) else { continue };
        if !metadata.file_type().is_file() || metadata.len() > 1024 * 1024 + 64 {
            continue;
        }
        let Ok(encrypted) = std::fs::read(&encrypted_path) else { continue };
        let Ok(opened) = vault.open_local_blob(&encrypted) else { continue };
        if constant_time_bytes_eq(opened.as_slice(), plaintext_private) {
            return Some(id);
        }
    }
    None
}

pub(crate) fn backfill_vault_key_metadata(
    key_dir: &Path,
    id: &str,
    explicit_label: Option<&str>,
    public_key: &str,
    overwrite_existing: bool,
) {
    // These sidecar writes are the last step of an import that has already
    // stored the key itself and already answered the caller, so a refusal here
    // has nowhere to go but the record the service drains. Without it a full or
    // read-only configuration directory leaves an entry with no public key and
    // no label, indistinguishable from one whose key simply has no comment.
    let subject = explicit_label
        .map(sanitize_vault_key_label)
        .filter(|clean| !clean.is_empty())
        // `chars` rather than a byte slice: an id is hex in every path that
        // reaches here, but a panic inside a report about a failed write would
        // replace the report with a crash.
        .unwrap_or_else(|| format!("vault key {}", id.chars().take(8).collect::<String>()));
    if !public_key.is_empty() {
        let public_path = key_dir.join(format!("{id}.pub"));
        if overwrite_existing {
            if std::fs::symlink_metadata(&public_path)
                .map(|meta| meta.file_type().is_file())
                .unwrap_or(true)
            {
                if let Err(error) = write_private_file_atomic(&public_path, public_key.as_bytes()) {
                    note_unrecorded_key_metadata(
                        &subject,
                        &format!("writing the public key file '{}': {error}", public_path.display()),
                    );
                }
            }
        } else if std::fs::symlink_metadata(&public_path).is_err() {
            if let Err(error) = write_exclusive_private_file(&public_path, public_key.as_bytes()) {
                note_unrecorded_key_metadata(
                    &subject,
                    &format!("writing the public key file '{}': {error}", public_path.display()),
                );
            }
        }
    }
    if let Some(raw_label) = explicit_label {
        let clean = sanitize_vault_key_label(raw_label);
        if !clean.is_empty() {
            let label_path = key_dir.join(format!("{id}.label"));
            if overwrite_existing {
                if std::fs::symlink_metadata(&label_path)
                    .map(|meta| meta.file_type().is_file())
                    .unwrap_or(true)
                {
                    if let Err(error) = write_private_file_atomic(&label_path, clean.as_bytes()) {
                        note_unrecorded_key_metadata(
                            &subject,
                            &format!("writing the label file '{}': {error}", label_path.display()),
                        );
                    }
                }
            } else if std::fs::symlink_metadata(&label_path).is_err() {
                if let Err(error) = write_exclusive_private_file(&label_path, clean.as_bytes()) {
                    note_unrecorded_key_metadata(
                        &subject,
                        &format!("writing the label file '{}': {error}", label_path.display()),
                    );
                }
            }
        }
    }
}

// One wording per refusal. Each of these answers existed as two spellings, or as
// one spelling written out in two modules, so a test or a translation that matched
// one of them missed the other and a reader could not tell whether two messages
// were one decision. The punctuation is settled here and every site uses the
// constant. Two of them stay separate on purpose: the granted-folder resume
// refusal has a short form for an endpoint that offers `resume` alone and a long
// form for the two sites that also take `append`, and the file-mask refusal is one
// sentence shared by the remote endpoint and the queue, because both refuse a mask
// on a move and the queue's moves are not only remote ones.
pub(crate) const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str =
    sshboss_engine::portable_session_validation::WILDCARD_SSH_HOST_KEYS_UNSUPPORTED;
pub(crate) const FILE_MASKS_UNSUPPORTED_FOR_MOVES: &str =
    "File masks are not supported for moves.";
pub(crate) const GUI_UPLOAD_RESUME_UNSUPPORTED: &str =
    "Upload resume is not supported in the GUI; restart as a fresh upload. Existing remote partial files are not reused or removed.";
pub(crate) const RESUME_OR_APPEND_FILES_ONLY: &str =
    "Resume and append are supported only for individual files.";
pub(crate) const VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS: &str =
    "Verified resume is not supported for granted folders.";
pub(crate) const GRANTED_FOLDER_APPEND_UNSUPPORTED: &str =
    "Granted-folder append requires chunked SAF write support.";
pub(crate) const DROPPED_NAMES_WITH_WHITESPACE_UNSUPPORTED: &str =
    "Dropped names with leading or trailing whitespace are not supported.";

// The refusals that were written out at more than one site with one spelling. Each
// is one answer, so each is one constant: a site that spelled it out again would
// be a second home for the same sentence, which `check_repo_hygiene.py` fails.
pub(crate) const BINARY_FILE_EDIT_REFUSED: &str =
    "Refusing to edit binary file containing NUL bytes.";
pub(crate) const CHECKSUM_OF_A_DIRECTORY_UNSUPPORTED: &str =
    "Cannot compute a checksum of a directory.";
pub(crate) const CHECKSUM_OF_A_SYMBOLIC_LINK_UNSUPPORTED: &str =
    "Cannot compute a checksum of a symbolic link.";
pub(crate) const DIRECTORY_IN_THE_TEXT_EDITOR_UNSUPPORTED: &str =
    "Cannot open a directory in the text editor.";
pub(crate) const EDITOR_SYMLINK_OVERWRITE_REFUSED: &str =
    "Refusing to overwrite a symbolic link from the editor.";
pub(crate) const GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED: &str =
    "Moving from an Android granted folder to a remote session is unsupported; copy the file and delete it manually after verifying it.";
pub(crate) const GRANTED_FOLDER_MOVE_UNSUPPORTED: &str =
    "Moving into or out of an Android granted folder is unsupported; copy the item and delete the source manually after verifying it.";
pub(crate) const HOME_DIRECTORY_UNDETERMINED: &str =
    "Cannot determine the home directory.";
pub(crate) const OVERWRITE_A_DIRECTORY_UNSUPPORTED: &str =
    "Cannot overwrite a directory.";
pub(crate) const REMOTE_SYMLINK_TRANSFER_REFUSED: &str =
    "Refusing to transfer a remote symlink.";
pub(crate) const RESTORE_WITHOUT_THE_WRAPPED_VAULT_KEY_UNRECOVERABLE: &str =
    "Cannot recover restore: the existing password-wrapped vault key is missing or unavailable.";
pub(crate) const SYMLINK_OR_NON_FILE_OVERWRITE_REFUSED: &str =
    "Refusing to overwrite a symlink or non-file.";
pub(crate) const UNIQUE_ENCRYPTED_SSH_KEY_FILE_UNAVAILABLE: &str =
    "Cannot allocate a unique encrypted SSH key file.";
pub(crate) const UNSAFE_REMOTE_REPLACE_UNSUPPORTED: &str =
    "This protocol cannot safely replace an existing remote file. Save to a new name instead.";
pub(crate) const UNSUPPORTED_CHECKSUM_ALGORITHM: &str =
    "Unsupported checksum algorithm; use sha-256, sha-384, sha-512, sha-1, md5 or crc32.";
pub(crate) const UNSUPPORTED_TRANSFER_MODE: &str =
    "Unsupported transfer mode (expected binary, ascii, or automatic).";

pub(crate) const LOCAL_VAULT_KEY_PREFIX: &str = "vaultkey://";
pub(crate) const LOCAL_VAULT_TLS_PREFIX: &str = "vaulttls://";
pub(crate) const TLS_VAULT_BLOB_LIMIT: u64 = 384 * 1024;

pub(crate) fn is_inline_pinned_public_key_token(raw_item: &str) -> bool {
    sshboss_engine::portable_session_validation::is_inline_pinned_public_key_token(raw_item)
}

pub(crate) fn validate_imported_site_with_jump_keys(site: &StoredSite, allow_jump_keys: bool) -> Result<(), String> {
    sshboss_engine::portable_session_validation::validate_imported_site_with_jump_keys(site, allow_jump_keys)
}

pub(crate) fn cleanup_stale_temporary_keys(config_root: &Path) {
    let root = config_root.join("tmp").join("unlocked-keys");
    let Ok(entries) = std::fs::read_dir(root) else { return; };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else { continue; };
        if pid != std::process::id() && !sshboss_platform::process_is_running(pid) {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}


pub(crate) fn protect_stored_ssh_keys(
    site: &mut StoredSite,
    config_root: &Path,
    vault: &dyn sshboss_platform::ServiceSecretVault,
    created: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if let Some(raw) = site.extra_fields.get("tunnel_prior_hops").cloned() {
        let mapped = sshboss_engine::jump_keys::map_jump_keyfiles(&raw, |path| {
            protect_one_ssh_key(path, config_root, vault, created)
        })?;
        site.extra_fields.insert("tunnel_prior_hops".into(), mapped);
    }
    site.extra_fields.retain(|key, _| {
        let key = key.to_ascii_lowercase();
        !key.contains("keyfile") && !key.ends_with("private_key_file")
    });
    for field in ["ca_certificate_file", "tls_certificate_file", "tls_certificate_key_file"] {
        if let Some(id) = site.extra_fields.get(field).and_then(|v| v.strip_prefix(LOCAL_VAULT_TLS_PREFIX)) {
            if !valid_vault_key_id(id) {
                return Err(format!("Saved vault TLS reference in '{field}' is invalid."));
            }
            let blob = config_root.join("keys").join(format!("{id}.tls.vault"));
            if !std::fs::symlink_metadata(&blob).is_ok_and(|meta| meta.file_type().is_file()) {
                return Err(format!("Saved vault TLS material referenced by '{field}' is no longer in the vault."));
            }
        }
    }
    if let Some(path) = site.private_key.clone() {
        site.private_key = Some(protect_one_ssh_key(&path, config_root, vault, created)?);
    }
    if let Some(path) = site.tunnel.keyfile.clone() {
        site.tunnel.keyfile = Some(protect_one_ssh_key(&path, config_root, vault, created)?);
    }
    Ok(())
}

pub(crate) fn protect_one_ssh_key(
    path: &str,
    config_root: &Path,
    vault: &dyn sshboss_platform::ServiceSecretVault,
    created: &mut Vec<PathBuf>,
) -> Result<String, String> {
    if let Some(id) = path.strip_prefix(LOCAL_VAULT_KEY_PREFIX) {
        if !valid_vault_key_id(id) {
            return Err("Saved encrypted SSH key reference is invalid.".to_string());
        }
        let key = config_root.join("keys").join(format!("{id}.key.vault"));
        if !std::fs::symlink_metadata(&key).is_ok_and(|metadata| metadata.file_type().is_file()) {
            return Err("Saved encrypted SSH key is no longer in the vault.".to_string());
        }
        return Ok(path.to_string());
    }
    let expanded = sshboss_platform::terminal::expand_tilde(path);
    let source = PathBuf::from(expanded);
    if source.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("pub")) {
        return Ok(path.to_string()); // Public keys are not confidential.
    }
    let metadata = std::fs::metadata(&source)
        .map_err(|error| format!("Cannot read private SSH key '{}': {error}", source.display()))?;
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err(format!("Private SSH key '{}' is not a regular file under 1 MiB.", source.display()));
    }
    use std::io::Read as _;
    let file = std::fs::File::open(&source)
        .map_err(|error| format!("Cannot read private SSH key '{}': {error}", source.display()))?;
    let mut plaintext = zeroize::Zeroizing::new(Vec::with_capacity(1024 * 1024 + 1));
    file.take(1024 * 1024 + 1).read_to_end(&mut plaintext)
        .map_err(|error| format!("Cannot read private SSH key '{}': {error}", source.display()))?;
    if plaintext.len() > 1024 * 1024 {
        return Err(format!("Private SSH key '{}' is not a regular file under 1 MiB.", source.display()));
    }
    let encrypted = vault.seal_local_blob(&plaintext).map_err(|error| error.to_string())?;
    let mut public_source = source.as_os_str().to_os_string();
    public_source.push(".pub");
    let mut public_text = read_bounded_key_optional(&PathBuf::from(public_source), 32 * 1024)?;
    if public_text.is_empty() {
        if let Ok(private_utf8) = std::str::from_utf8(&plaintext) {
            public_text = derive_public_ssh_key_or_note(&source.display().to_string(), private_utf8);
        }
    }
    let source_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let key_dir = config_root.join("keys");
    sshboss_platform::create_private_dir(&key_dir).map_err(|error| error.to_string())?;
    if let Some(existing_id) = find_existing_vault_key_id(&key_dir, &plaintext, vault) {
        backfill_vault_key_metadata(
            &key_dir,
            &existing_id,
            (!source_name.is_empty()).then_some(source_name),
            &public_text,
            false,
        );
        return Ok(format!("{LOCAL_VAULT_KEY_PREFIX}{existing_id}"));
    }
    'attempt: for _ in 0..8 {
        let mut random = [0u8; 16];
        rand::rngs::SysRng
            .try_fill_bytes(&mut random)
            .map_err(|error| format!("Secure randomness unavailable: {error}"))?;
        let id = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let encrypted_path = key_dir.join(format!("{id}.key.vault"));
        match write_exclusive_private_file(&encrypted_path, &encrypted) {
            Ok(()) => created.push(encrypted_path.clone()),
            Err(sshboss_platform::PlatformError::AlreadyExists(_)) => continue 'attempt,
            Err(error) => {
                let _ = std::fs::remove_file(&encrypted_path);
                return Err(error.to_string());
            }
        }
        let label = derive_vault_key_label(source_name, &public_text, &id);
        let label_path = key_dir.join(format!("{id}.label"));
        match write_exclusive_private_file(&label_path, label.as_bytes()) {
            Ok(()) => created.push(label_path.clone()),
            Err(sshboss_platform::PlatformError::AlreadyExists(_)) => {
                let _ = std::fs::remove_file(&encrypted_path);
                created.retain(|created_path| created_path != &encrypted_path);
                continue 'attempt;
            }
            Err(error) => {
                let _ = std::fs::remove_file(&label_path);
                let _ = std::fs::remove_file(&encrypted_path);
                created.retain(|created_path| created_path != &encrypted_path);
                return Err(error.to_string());
            }
        }
        if !public_text.is_empty() {
            let public_path = key_dir.join(format!("{id}.pub"));
            match write_exclusive_private_file(&public_path, public_text.as_bytes()) {
                Ok(()) => created.push(public_path),
                Err(sshboss_platform::PlatformError::AlreadyExists(_)) => {
                    let _ = std::fs::remove_file(&label_path);
                    let _ = std::fs::remove_file(&encrypted_path);
                    created.retain(|created_path| created_path != &label_path && created_path != &encrypted_path);
                    continue 'attempt;
                }
                Err(error) => {
                    let _ = std::fs::remove_file(&public_path);
                    let _ = std::fs::remove_file(&label_path);
                    let _ = std::fs::remove_file(&encrypted_path);
                    created.retain(|created_path| created_path != &label_path && created_path != &encrypted_path);
                    return Err(error.to_string());
                }
            }
        }
        return Ok(format!("{LOCAL_VAULT_KEY_PREFIX}{id}"));
    }
    Err(UNIQUE_ENCRYPTED_SSH_KEY_FILE_UNAVAILABLE.to_string())
}

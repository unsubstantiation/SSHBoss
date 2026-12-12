//! Session import scanning, SSH key material normalization, and OfflineOTP interchange.

use super::*;

/// operation. An explicitly empty selection is allowed here and rejected by
/// the handlers with a clear message.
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

pub(crate) use sshboss_engine::vault_staging::{derive_vault_key_label, sanitize_vault_key_label, OFFLINEOTP_SSH_SUFFIX, OFFLINEOTP_TUNNEL_SUFFIX};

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

pub(crate) fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in left.iter().zip(right.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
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

/// Opens an encrypted or plain-text key/session backup. Callers detect the
/// format by `offlineotp_vault::is_encrypted_backup` (the magic marker),
/// never by the file extension.
pub(crate) fn open_key_session_backup(
    bytes: &[u8],
    password: &str,
    encrypted: bool,
) -> Result<offlineotp_vault::ImportedCredentialVault, String> {
    if encrypted {
        offlineotp_vault::open(bytes, password)
    } else {
        offlineotp_vault::open_plain(bytes)
    }
}

// Reserved label prefix for standalone private keys; the source ID makes
// labels unique, while the suffix preserves the user-visible key name.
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
    "Wildcard SSH host keys are not supported.";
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
pub(crate) const LEGACY_FULL_BACKUP_RESTORE_UNSUPPORTED: &str =
    "Legacy full backups cannot be restored to the desktop container; use key/session import instead.";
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

pub(crate) const OFFLINEOTP_VAULT_KEY_PREFIX: &str = "SSHBoss vault key v1:";
pub(crate) const OFFLINEOTP_SESSION_JSON: &str = "sshboss_session_json";
pub(crate) const LOCAL_VAULT_KEY_PREFIX: &str = "vaultkey://";
pub(crate) const LOCAL_VAULT_PUBLIC_KEY_PREFIX: &str = "vaultpub://";
pub(crate) const LOCAL_VAULT_TLS_PREFIX: &str = "vaulttls://";
pub(crate) const OFFLINEOTP_SSH_KEY_LABEL: &str = "sshboss_ssh_key_label";
pub(crate) const OFFLINEOTP_TUNNEL_KEY_LABEL: &str = "sshboss_tunnel_key_label";
pub(crate) const OFFLINEOTP_CA_CERT_B64: &str = "sshboss_ca_cert_b64";
pub(crate) const OFFLINEOTP_TLS_CERT_B64: &str = "sshboss_tls_cert_b64";
pub(crate) const OFFLINEOTP_TLS_KEY_B64: &str = "sshboss_tls_key_b64";
pub(crate) const OFFLINEOTP_CACHED_HOSTKEYS_B64: &str = "sshboss_cached_hostkeys_b64";
pub(crate) const OFFLINEOTP_TRANSFER_PRESET_B64: &str = "sshboss_transfer_preset_b64";
pub(crate) const TLS_VAULT_BLOB_LIMIT: u64 = 384 * 1024;

pub(crate) fn build_offlineotp_key_label(site_name: &str, suffix: &str) -> String {
    let max_prefix_bytes = 1024usize.saturating_sub(suffix.len());
    if site_name.len() <= max_prefix_bytes {
        return format!("{site_name}{suffix}");
    }
    let mut end = max_prefix_bytes;
    while end > 0 && !site_name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &site_name[..end])
}

pub(crate) fn sanitize_offlineotp_ssh_host(host: &str) -> String {
    if !host.is_empty() && host.len() <= 255 && !host.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        host.to_string()
    } else {
        String::new()
    }
}

pub(crate) fn sanitize_offlineotp_ssh_username(username: &str) -> String {
    if !username.is_empty() && username.len() <= 128 && !username.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        username.to_string()
    } else {
        String::new()
    }
}

pub(crate) fn allowed_session_hostkey_endpoints(site: &StoredSite) -> std::collections::HashSet<String> {
    let mut allowed = std::collections::HashSet::new();
    if matches!(
        site.protocol,
        sshboss_types::ProtocolScheme::Sftp
            | sshboss_types::ProtocolScheme::Scp
            | sshboss_types::ProtocolScheme::Ssh
            | sshboss_types::ProtocolScheme::X2Go
            | sshboss_types::ProtocolScheme::X11
    ) {
        if !site.host.trim().is_empty() {
            let primary_port = if site.port == 0 { site.protocol.default_port() } else { site.port };
            allowed.insert(sshboss_engine::hostkeys::format_host_port_key(&site.host, primary_port));
        }
        if let Some(alt_host) = site.extra_fields.get("alt_hostname").map(String::as_str).filter(|h| !h.trim().is_empty()) {
            let alt_port = tabs::effective_site_alt_port(site);
            allowed.insert(sshboss_engine::hostkeys::format_host_port_key(alt_host, alt_port));
        }
    }
    if site.tunnel.enabled && !site.tunnel.host.trim().is_empty() {
        let tunnel_port = if site.tunnel.port == 0 { 22 } else { site.tunnel.port };
        allowed.insert(sshboss_engine::hostkeys::format_host_port_key(&site.tunnel.host, tunnel_port));
    }
    allowed
}

pub(crate) fn is_inline_pinned_public_key_token(raw_item: &str) -> bool {
    let item = raw_item.trim();
    if item.is_empty() {
        return true;
    }
    if item.starts_with("sha256//")
        || item.starts_with("SHA256//")
        || item.starts_with("sha256:")
        || item.starts_with("SHA256:")
    {
        return true;
    }
    if item.len() == 64 && item.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let expanded = sshboss_platform::terminal::expand_tilde(item);
    if Path::new(&expanded).is_file() {
        return false;
    }
    BASE64_STD.decode(item.as_bytes()).is_ok_and(|b| b.len() == 32)
        || base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(item.as_bytes())
            .is_ok_and(|b| b.len() == 32)
}

pub(crate) fn normalize_exported_pinned_public_key(pin: &str) -> Result<String, String> {
    if pin.trim().is_empty() {
        return Ok(String::new());
    }
    let all_inline = pin
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .all(is_inline_pinned_public_key_token);
    if all_inline {
        return Ok(pin.to_string());
    }
    let mut expanded_segments = Vec::new();
    for raw_item in pin.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        if is_inline_pinned_public_key_token(raw_item) {
            expanded_segments.push(raw_item.to_string());
        } else {
            expanded_segments.push(sshboss_platform::terminal::expand_tilde(raw_item));
        }
    }
    let digests = sshboss_proto::tls::parse_pinned_public_keys(&expanded_segments.join(";"))
        .map_err(|error| error.to_string())?;
    Ok(digests
        .iter()
        .map(|digest| format!("sha256//{}", BASE64_STD.encode(digest)))
        .collect::<Vec<_>>()
        .join(";"))
}

pub(crate) fn read_tls_blob_for_export(
    path_or_ref: &str,
    config_root: &Path,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(id) = path_or_ref.strip_prefix(LOCAL_VAULT_TLS_PREFIX) {
        if !valid_vault_key_id(id) {
            return Err(format!("Saved {label} reference is invalid."));
        }
        let plain = match secret_vault.read_vault_material(config_root, sshboss_platform::VaultMaterialKind::Tls, id).map_err(|e| e.to_string())? {
            sshboss_platform::VaultMaterialRead::Plaintext(value) => value,
            sshboss_platform::VaultMaterialRead::Missing => return Err(format!("Saved {label} is no longer in the vault.")),
            sshboss_platform::VaultMaterialRead::Unhandled => {
                let encrypted_path = config_root.join("keys").join(format!("{id}.tls.vault"));
                let metadata = std::fs::metadata(&encrypted_path).map_err(|error| format!("Cannot read saved {label}: {error}"))?;
                if metadata.len() > TLS_VAULT_BLOB_LIMIT + 64 { return Err(format!("Saved {label} exceeds the 384 KiB interchange limit.")); }
                let encrypted = std::fs::read(&encrypted_path).map_err(|error| format!("Cannot read saved {label}: {error}"))?;
                secret_vault.open_local_blob(&encrypted).map_err(|error| error.to_string())?
            }
        };
        if plain.is_empty() || plain.len() as u64 > TLS_VAULT_BLOB_LIMIT {
            return Err(format!("Saved {label} has an invalid size."));
        }
        return Ok(plain.to_vec());
    }
    let expanded = sshboss_platform::terminal::expand_tilde(path_or_ref);
    let path = PathBuf::from(expanded);
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("Cannot read {label} '{}': {error}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > TLS_VAULT_BLOB_LIMIT {
        return Err(format!(
            "{label} '{}' must be a non-empty regular file up to 384 KiB.",
            path.display()
        ));
    }
    use std::io::Read as _;
    let file = std::fs::File::open(&path)
        .map_err(|error| format!("Cannot read {label} '{}': {error}", path.display()))?;
    let mut bytes = Vec::with_capacity((TLS_VAULT_BLOB_LIMIT + 1) as usize);
    file.take(TLS_VAULT_BLOB_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read {label} '{}': {error}", path.display()))?;
    if bytes.is_empty() || bytes.len() as u64 > TLS_VAULT_BLOB_LIMIT {
        return Err(format!(
            "{label} '{}' must be a non-empty regular file up to 384 KiB.",
            path.display()
        ));
    }
    Ok(bytes)
}

pub(crate) fn read_ca_bundle_for_export(
    site: &StoredSite,
    config_root: &Path,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
) -> Result<Option<Vec<u8>>, String> {
    let mut combined = Vec::<u8>::new();
    if let Some(ca_file) = site
        .extra_fields
        .get("ca_certificate_file")
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
    {
        combined.extend_from_slice(&read_tls_blob_for_export(
            ca_file,
            config_root,
            secret_vault,
            "CA certificate file",
        )?);
    }
    if let Some(ca_dir) = site
        .extra_fields
        .get("ca_certificate_dir")
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
    {
        let expanded = sshboss_platform::terminal::expand_tilde(ca_dir);
        let dir_path = PathBuf::from(&expanded);
        let entries = std::fs::read_dir(&dir_path).map_err(|error| {
            format!(
                "Cannot read CA certificate directory '{}': {error}",
                dir_path.display()
            )
        })?;
        let mut cert_paths = Vec::<PathBuf>::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                format!(
                    "Cannot read CA certificate directory '{}': {error}",
                    dir_path.display()
                )
            })?;
            let path = entry.path();
            // The TLS connection loader accepts PEM files regardless of their
            // suffix (including OpenSSL hashed .0 names). Match it here.
            if std::fs::metadata(&path).is_ok_and(|meta| meta.is_file()) {
                cert_paths.push(path);
            }
        }
        cert_paths.sort();
        for cert_path in cert_paths {
            let bytes = read_tls_blob_for_export(
                &cert_path.to_string_lossy(),
                config_root,
                secret_vault,
                "CA certificate file",
            )?;
            if !bytes.windows(11).any(|window| window == b"-----BEGIN ") {
                continue;
            }
            if !combined.is_empty() && !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            if combined.len().saturating_add(bytes.len()) as u64 > TLS_VAULT_BLOB_LIMIT {
                return Err(format!(
                    "Combined CA certificate bundle for '{}' exceeds the 384 KiB interchange limit.",
                    site.name
                ));
            }
            combined.extend_from_slice(&bytes);
        }
    }
    if combined.is_empty() {
        Ok(None)
    } else {
        Ok(Some(combined))
    }
}

pub(crate) fn offlineotp_entries_from_sessions(
    store: &SessionStore,
    config_root: &Path,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
    selection: Option<&std::collections::HashSet<String>>,
    include_vault_keys: bool,
) -> Result<Vec<CredentialEntry>, String> {
    let hostkey_cache = sshboss_engine::hostkeys::HostKeyCache::load_protected(
        &config_root.join("sshhostkeys"),
        secret_vault,
    )?;
    let preset_store = sshboss_engine::presets::TransferPresetStore::load_with_vault(config_root, secret_vault)?;

    let mut entries = Vec::new();
    for site in store.sites() {
        if let Some(selection) = selection {
            if !selection.contains(&site.name) {
                continue;
            }
        }
        if site.name.trim().is_empty() || site.name.len() > 1024
            || site.name.contains(']') || site.name.chars().any(char::is_control)
        {
            return Err(format!("Saved session '{}' has a name that cannot be represented safely in an OfflineOTP import.", site.name));
        }
        if site.password_raw.is_some()
            || site.key_passphrase_raw.is_some()
            || site.proxy_password_raw.is_some()
            || site.tunnel_password_raw.is_some()
            || site.tunnel_passphrase_raw.is_some()
            || site.password_error.is_some()
            || site.key_passphrase_error.is_some()
            || site.proxy_error.is_some()
            || site.tunnel_error.is_some()
            || site.setting_error.is_some()
        {
            return Err(format!(
                "Cannot export '{}' because one or more saved secrets or settings could not be read safely. Fix the affected session first.",
                site.name
            ));
        }
        // OfflineOTP exposes a single login/password pair. Never silently
        // replace distinct legacy S3 credentials with a different pair.
        if site.protocol == sshboss_types::ProtocolScheme::S3 {
            if site.extra_fields.get("s3_access_key").is_some_and(|v| !v.is_empty() && !site.username.is_empty() && v != &site.username)
                || site.extra_fields.get("s3_secret_key").is_some_and(|v| !v.is_empty() && site.password.as_ref().is_some_and(|p| !p.is_empty() && p != v)) {
                return Err(format!("Cannot export '{}' because its S3 credentials conflict with its saved login.", site.name));
            }
        } else if site.extra_fields.get("s3_access_key").is_some_and(|v| !v.is_empty())
            || site.extra_fields.get("s3_secret_key").is_some_and(|v| !v.is_empty()) {
            return Err(format!("Cannot export '{}' because it contains S3 credentials on a non-S3 session.", site.name));
        }
        if site.extra_fields.get("s3_session_token").is_some_and(|token| !token.is_empty()) {
            return Err(format!("Cannot export '{}' because the interchange format has no field for a saved S3 session token.", site.name));
        }
        if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
            if !sshboss_engine::jump_keys::jump_keyfiles(raw)?.is_empty() {
                return Err(format!("Cannot export '{}' in this interchange format because it cannot carry preceding-jump SSH keys. Use a full backup instead.", site.name));
            }
        }
        for (key, value) in &site.extra_fields {
            if !value.is_empty() && is_local_path_vault_field(key)
                && !matches!(key.as_str(), "ca_certificate_file" | "ca_certificate_dir" | "tls_certificate_file" | "tls_certificate_key_file" | "certificate" | "sshboss_public_key_file" | "sshboss_tunnel_public_key_file") {
                return Err(format!("Cannot export '{}' because saved path setting '{key}' cannot be restored safely.", site.name));
            }
            if !value.is_empty() && is_sensitive_vault_field(key) && key != "s3_secret_key" {
                return Err(format!("Cannot export '{}' because saved setting '{key}' is a credential that SSHBoss cannot safely restore as a session.", site.name));
            }
        }
        let mut exported_password = if site.protocol == sshboss_types::ProtocolScheme::S3 {
            site.extra_fields
                .get("s3_secret_key")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| site.password.clone())
        } else {
            site.password.clone()
        };
        if exported_password.as_deref().is_none_or(str::is_empty) {
            exported_password = site.extra_fields.get("s3_secret_key").cloned();
        }
        let mut exported_username = if site.protocol == sshboss_types::ProtocolScheme::S3 {
            site.extra_fields
                .get("s3_access_key")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| site.username.clone())
        } else {
            site.username.clone()
        };
        if exported_username.is_empty() {
            exported_username = site.extra_fields.get("s3_access_key").cloned().unwrap_or_default();
        }
        // Keep private key and certificate file paths out of the portable session JSON;
        // SSH keys travel in sibling SSH_KEY entries and TLS certificates/keys travel in
        // encrypted metadata blobs staged into private vault files on import.
        let mut portable_site = site.clone();
        portable_site.private_key = None;
        portable_site.tunnel.keyfile = None;
        portable_site.password = exported_password.clone();
        portable_site.username = exported_username.clone();
        if let Some(pin) = portable_site.extra_fields.get("pinned_public_key").cloned() {
            let normalized = normalize_exported_pinned_public_key(&pin)
                .map_err(|error| format!("Cannot export pinned public key for '{}': {error}", site.name))?;
            if normalized.is_empty() {
                portable_site.extra_fields.remove("pinned_public_key");
            } else {
                portable_site.extra_fields.insert("pinned_public_key".to_string(), normalized);
            }
        }
        portable_site.extra_fields.retain(|key, _| {
            !key.eq_ignore_ascii_case("s3_access_key") && !is_sensitive_vault_field(key) && !is_local_path_vault_field(key)
        });
        validate_imported_site(&portable_site)?;
        let session_json = serde_json::to_string(&portable_site)
            .map_err(|error| format!("Cannot encode saved session '{}': {error}", site.name))?;
        let mut metadata = BTreeMap::from([(OFFLINEOTP_SESSION_JSON.to_string(), session_json)]);

        if let Some(ca_bytes) = read_ca_bundle_for_export(site, config_root, secret_vault)? {
            metadata.insert(OFFLINEOTP_CA_CERT_B64.to_string(), BASE64_STD.encode(ca_bytes));
        }
        if let Some(cert_ref) = site
            .extra_fields
            .get("tls_certificate_file")
            .or_else(|| site.extra_fields.get("certificate"))
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
        {
            let cert_bytes = read_tls_blob_for_export(cert_ref, config_root, secret_vault, "TLS client certificate")?;
            metadata.insert(OFFLINEOTP_TLS_CERT_B64.to_string(), BASE64_STD.encode(cert_bytes));
        }
        if let Some(key_ref) = site
            .extra_fields
            .get("tls_certificate_key_file")
            .map(String::as_str)
            .filter(|v| !v.trim().is_empty())
        {
            let key_bytes = read_tls_blob_for_export(key_ref, config_root, secret_vault, "TLS client private key")?;
            metadata.insert(OFFLINEOTP_TLS_KEY_B64.to_string(), BASE64_STD.encode(key_bytes));
        }
        let allowed_hostkeys = allowed_session_hostkey_endpoints(site);
        if !allowed_hostkeys.is_empty() {
            let mut scoped_cache = sshboss_engine::hostkeys::HostKeyCache::new();
            for entry in hostkey_cache.entries() {
                if allowed_hostkeys.contains(&entry.host_port) {
                    if let Some((hk_host, hk_port_str)) = entry.host_port.rsplit_once('@') {
                        if let Ok(hk_port) = hk_port_str.parse::<u16>() {
                            scoped_cache.upsert(hk_host, hk_port, &entry.key_type, &entry.key)?;
                        }
                    }
                }
            }
            let serialized = scoped_cache.serialize();
            if !serialized.is_empty() {
                metadata.insert(OFFLINEOTP_CACHED_HOSTKEYS_B64.to_string(), BASE64_STD.encode(serialized.as_bytes()));
            }
        }
        if !site.preset.is_empty() {
            let preset = preset_store.find(&site.preset)
                .ok_or_else(|| format!("Cannot export '{}' because its transfer preset '{}' is missing.", site.name, site.preset))?;
            let mut single_preset = sshboss_engine::presets::TransferPresetStore::default();
            single_preset.add_or_update(preset.clone())?;
            metadata.insert(
                OFFLINEOTP_TRANSFER_PRESET_B64.to_string(),
                BASE64_STD.encode(single_preset.serialize_ini().as_bytes()),
            );
        }

        let main_key_ref = site
            .private_key
            .as_deref()
            .filter(|path| !path.is_empty())
            .or_else(|| {
                site.extra_fields
                    .get("sshboss_public_key_file")
                    .map(String::as_str)
                    .filter(|path| !path.is_empty())
            });
        if let Some(path) = main_key_ref {
            let label = build_offlineotp_key_label(&site.name, OFFLINEOTP_SSH_SUFFIX);
            let (mut public_key, private_key) = read_offlineotp_keypair(path, config_root, secret_vault)?;
            if let Some(separate) = site.extra_fields.get("sshboss_public_key_file").filter(|v| !v.is_empty() && v.as_str() != path) {
                let (other_public, _) = read_offlineotp_keypair(separate, config_root, secret_vault)?;
                if !public_key.is_empty() && !other_public.is_empty() && public_key != other_public {
                    return Err(format!("Cannot export '{}' because its SSH public key files disagree.", site.name));
                }
                if public_key.is_empty() { public_key = other_public; }
            }
            if public_key.is_empty() {
                public_key = derive_public_ssh_key_or_note(&label, &private_key);
            }
            entries.push(CredentialEntry::SshKey(SshKeyRecord {
                label: label.clone(),
                public_key,
                private_key,
                host: sanitize_offlineotp_ssh_host(&site.host),
                port: site.port,
                username: sanitize_offlineotp_ssh_username(&site.username),
                password: String::new(),
            }));
            metadata.insert(OFFLINEOTP_SSH_KEY_LABEL.to_string(), label);
        }
        let tunnel_key_ref = site
            .tunnel
            .keyfile
            .as_deref()
            .filter(|path| !path.is_empty())
            .or_else(|| {
                site.extra_fields
                    .get("sshboss_tunnel_public_key_file")
                    .map(String::as_str)
                    .filter(|path| !path.is_empty())
            });
        if let Some(path) = tunnel_key_ref {
            let label = build_offlineotp_key_label(&site.name, OFFLINEOTP_TUNNEL_SUFFIX);
            let (mut public_key, private_key) = read_offlineotp_keypair(path, config_root, secret_vault)?;
            if let Some(separate) = site.extra_fields.get("sshboss_tunnel_public_key_file").filter(|v| !v.is_empty() && v.as_str() != path) {
                let (other_public, _) = read_offlineotp_keypair(separate, config_root, secret_vault)?;
                if !public_key.is_empty() && !other_public.is_empty() && public_key != other_public {
                    return Err(format!("Cannot export '{}' because its jump-host public key files disagree.", site.name));
                }
                if public_key.is_empty() { public_key = other_public; }
            }
            if public_key.is_empty() {
                public_key = derive_public_ssh_key_or_note(&label, &private_key);
            }
            entries.push(CredentialEntry::SshKey(SshKeyRecord {
                label: label.clone(),
                public_key,
                private_key,
                host: sanitize_offlineotp_ssh_host(&site.tunnel.host),
                port: site.tunnel.port,
                username: sanitize_offlineotp_ssh_username(&site.tunnel.username),
                password: String::new(),
            }));
            metadata.insert(OFFLINEOTP_TUNNEL_KEY_LABEL.to_string(), label);
        }

        let host = if site.host.contains(':') && !site.host.starts_with('[') {
            format!("[{}]", site.host)
        } else {
            site.host.clone()
        };
        let port = if site.port == 0 { site.protocol.default_port() } else { site.port };
        let url = if site.protocol == sshboss_types::ProtocolScheme::Local || host.is_empty() {
            "sshboss://saved-session".to_string()
        } else {
            format!("{}://{}:{port}", site.protocol.as_str(), host)
        };
        entries.push(CredentialEntry::Login(LoginRecord {
            label: site.name.clone(),
            url,
            username: exported_username,
            password: exported_password.unwrap_or_default(),
            metadata,
        }));
    }
    if include_vault_keys {
        if let Some(keys) = secret_vault.list_vault_ssh_keys(config_root).map_err(|e| e.to_string())? {
            let public_ids = secret_vault.list_vault_public_keys(config_root).map_err(|e| e.to_string())?
                .ok_or("Vault does not support public-only key enumeration")?;
            if keys.len() > 2000 || public_ids.len() > 4000 { return Err("Too many vault keys to export.".into()); }
            for key in keys {
                let (public_key, private_key) = read_offlineotp_keypair(&format!("{LOCAL_VAULT_KEY_PREFIX}{}", key.id), config_root, secret_vault)?;
                if private_key.is_empty() { return Err("Saved vault SSH key is empty.".into()); }
                if sanitize_vault_key_label(&key.label) != key.label { return Err("Vault SSH key label is invalid.".into()); }
                entries.push(CredentialEntry::SshKey(SshKeyRecord {
                    label: format!("{OFFLINEOTP_VAULT_KEY_PREFIX}{}:{}", key.id, key.label),
                    public_key, private_key, host: String::new(), port: 0, username: String::new(), password: String::new(),
                }));
            }
            for id in public_ids {
                let (public_key, _) = read_offlineotp_keypair(&format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{id}"), config_root, secret_vault)?;
                let label = derive_vault_key_label("", &public_key, &id);
                entries.push(CredentialEntry::SshKey(SshKeyRecord {
                    label: format!("{OFFLINEOTP_VAULT_KEY_PREFIX}{id}:{label}"),
                    public_key, private_key: String::new(), host: String::new(), port: 0, username: String::new(), password: String::new(),
                }));
            }
        } else {
        let dir = config_root.join("keys");
        let ids = list_vault_key_ids(&dir, ".key.vault", 2000)?;
        let all_public_ids = list_vault_key_ids(&dir, ".pub", 4000)?;
        let private_ids: HashMap<String, &str> = ids.iter().map(|id| (id.to_ascii_lowercase(), id.as_str())).collect();
        let mut public_ids = Vec::new();
        for id in all_public_ids {
            if let Some(private_id) = private_ids.get(&id.to_ascii_lowercase()) {
                if *private_id != id.as_str() { return Err("Vault public key ID differs in case from its private key.".into()); }
            } else {
                public_ids.push(id);
            }
        }
        for id in public_ids {
            let (public_key, _) = read_offlineotp_keypair(&format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{id}"), config_root, secret_vault)?;
            let label = read_export_vault_key_label(&dir, &id, &public_key)?;
            entries.push(CredentialEntry::SshKey(SshKeyRecord {
                label: format!("{OFFLINEOTP_VAULT_KEY_PREFIX}{id}:{label}"),
                public_key, private_key: String::new(), host: String::new(), port: 0,
                username: String::new(), password: String::new(),
            }));
        }
        for id in ids {
            let (public_key, private_key) = read_offlineotp_keypair(&format!("{LOCAL_VAULT_KEY_PREFIX}{id}"), config_root, secret_vault)?;
            if private_key.is_empty() { return Err("Saved vault SSH key is empty.".into()); }
            let label = read_export_vault_key_label(&dir, &id, &public_key)?;
            entries.push(CredentialEntry::SshKey(SshKeyRecord {
                label: format!("{OFFLINEOTP_VAULT_KEY_PREFIX}{id}:{label}"),
                public_key, private_key, host: String::new(), port: 0,
                username: String::new(), password: String::new(),
            }));
        }
        }
    }
    if entries.is_empty() {
        return Err(if selection.is_some() {
            "Select at least one session to export.".to_string()
        } else {
            "There are no saved sessions or SSH keys to export.".to_string()
        });
    }
    Ok(entries)
}

// Exported labels must be read with the same bounded, no-follow policy as
// key metadata; the picker can continue to use its best-effort display label.
pub(crate) fn read_export_vault_key_label(dir: &Path, id: &str, public_key: &str) -> Result<String, String> {
    match read_vault_key_file(&dir.join(format!("{id}.label")), 512)? {
        Some(bytes) => {
            let label = String::from_utf8(bytes).map_err(|_| "Vault SSH key label is not UTF-8.")?;
            if sanitize_vault_key_label(&label) != label { return Err("Vault SSH key label is invalid.".into()); }
            if label.is_empty() { Ok(derive_vault_key_label("", public_key, id)) } else { Ok(label) }
        }
        None => Ok(derive_vault_key_label("", public_key, id)),
    }
}

pub(crate) fn read_export_public_key(config_root: &Path, vault: &dyn SecretVault, id: &str, limit: u64, required: bool) -> Result<String, String> {
    let bytes = match vault.read_vault_material(config_root, sshboss_platform::VaultMaterialKind::SshPublic, id).map_err(|e| e.to_string())? {
        sshboss_platform::VaultMaterialRead::Plaintext(value) => Some(value.to_vec()),
        sshboss_platform::VaultMaterialRead::Missing => None,
        sshboss_platform::VaultMaterialRead::Unhandled => read_vault_key_file(&config_root.join("keys").join(format!("{id}.pub")), limit as usize)?,
    };
    match bytes {
        Some(value) if value.len() as u64 <= limit => String::from_utf8(value).map_err(|_| "Vault SSH public key is not UTF-8 text.".into()),
        Some(_) => Err("SSH key exceeds OfflineOTP's 32 KiB per-key limit.".into()),
        None if required => Err("Saved SSH public key is no longer in the vault.".into()),
        None => Ok(String::new()),
    }
}

pub(crate) fn read_offlineotp_keypair(
    path: &str,
    config_root: &Path,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
) -> Result<(String, String), String> {
    const LIMIT: u64 = 32 * 1024;
    if let Some(id) = path.strip_prefix(LOCAL_VAULT_KEY_PREFIX) {
        if !valid_vault_key_id(id) {
            return Err("Saved encrypted SSH key reference is invalid.".to_string());
        }
        let private = match secret_vault.read_vault_material(config_root, sshboss_platform::VaultMaterialKind::SshPrivate, id).map_err(|e| e.to_string())? {
            sshboss_platform::VaultMaterialRead::Plaintext(value) => value,
            sshboss_platform::VaultMaterialRead::Missing => return Err("Saved encrypted SSH key is no longer in the vault.".into()),
            sshboss_platform::VaultMaterialRead::Unhandled => {
                let encrypted_path = config_root.join("keys").join(format!("{id}.key.vault"));
                let encrypted = read_vault_key_file(&encrypted_path, 1024 * 1024 + 64)?.ok_or("Saved encrypted SSH key is no longer in the vault.")?;
                secret_vault.open_local_blob(&encrypted).map_err(|error| error.to_string())?
            }
        };
        if private.len() as u64 > LIMIT {
            return Err("SSH key exceeds OfflineOTP's 32 KiB per-key limit.".to_string());
        }
        let private = String::from_utf8(private.to_vec())
            .map_err(|_| "SSH private key is not UTF-8 text.".to_string())?;
        let public = read_export_public_key(config_root, secret_vault, id, LIMIT, false)?;
        return Ok((public, private));
    }
    if let Some(id) = path.strip_prefix(LOCAL_VAULT_PUBLIC_KEY_PREFIX) {
        if !valid_vault_key_id(id) {
            return Err("Saved SSH public key reference is invalid.".to_string());
        }
        let public = read_export_public_key(config_root, secret_vault, id, LIMIT, true)?;
        if public.trim().is_empty() {
            return Err("Saved SSH public key contains no key text.".to_string());
        }
        return Ok((public, String::new()));
    }
    let expanded = sshboss_platform::terminal::expand_tilde(path);
    let key_path = PathBuf::from(expanded);
    let is_public_path = key_path.extension().and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pub"));
    let (private_path, public_path) = if is_public_path {
        (key_path.with_extension(""), key_path.clone())
    } else {
        let mut public = key_path.as_os_str().to_os_string();
        public.push(".pub");
        (key_path.clone(), PathBuf::from(public))
    };
    let (public, private) = if is_public_path {
        (read_bounded_key(&public_path, LIMIT)?, read_bounded_key_optional(&private_path, LIMIT)?)
    } else {
        (read_bounded_key_optional(&public_path, LIMIT)?, read_bounded_key(&private_path, LIMIT)?)
    };
    if public.trim().is_empty() && private.trim().is_empty() {
        return Err(format!("SSH key '{}' contains no key text.", path));
    }
    Ok((public, private))
}

pub(crate) fn read_bounded_key(path: &Path, limit: u64) -> Result<String, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("Cannot read SSH key '{}': {error}", path.display()))?;
    if metadata.len() > limit {
        return Err(format!("SSH key '{}' exceeds OfflineOTP's 32 KiB per-key limit.", path.display()));
    }
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|error| format!("Cannot read SSH key '{}': {error}", path.display()))?;
    let mut bytes = Vec::with_capacity((limit + 1) as usize);
    file.take(limit + 1).read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read SSH key '{}': {error}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("SSH key '{}' exceeds OfflineOTP's 32 KiB per-key limit.", path.display()));
    }
    String::from_utf8(bytes).map_err(|_| format!("SSH key '{}' is not UTF-8 text.", path.display()))
}

pub(crate) fn read_bounded_key_optional(path: &Path, limit: u64) -> Result<String, String> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.len() <= limit => read_bounded_key(path, limit)
            .map_err(|error| error.replace("SSH key", "SSH public key")),
        Ok(_) => Err(format!("SSH key '{}' exceeds OfflineOTP's 32 KiB per-key limit.", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("Cannot read SSH public key '{}': {error}", path.display())),
    }
}

pub(crate) struct OfflineOtpImportSite {
    pub(crate) site: StoredSite,
    pub(crate) ssh_key_label: Option<String>,
    pub(crate) tunnel_key_label: Option<String>,
    pub(crate) ssh_key: Option<SshKeyRecord>,
    pub(crate) tunnel_key: Option<SshKeyRecord>,
    pub(crate) ca_cert_b64: Option<String>,
    pub(crate) tls_cert_b64: Option<String>,
    pub(crate) tls_key_b64: Option<String>,
    pub(crate) cached_hostkeys: Vec<sshboss_engine::hostkeys::CachedHostKeyEntry>,
    pub(crate) transfer_preset: Option<sshboss_engine::presets::TransferPreset>,
}

pub(crate) struct OfflineOtpImportPlan {
    pub(crate) sites: Vec<OfflineOtpImportSite>,
    pub(crate) vault_keys: Vec<SshKeyRecord>,
    pub(crate) ignored: usize,
}

pub(crate) fn decode_imported_tls_b64(encoded: &str, label: &str) -> Result<Vec<u8>, String> {
    let bytes = BASE64_STD
        .decode(encoded.as_bytes())
        .map_err(|error| format!("Imported {label} is not valid Base64: {error}"))?;
    if bytes.is_empty() || bytes.len() as u64 > TLS_VAULT_BLOB_LIMIT {
        return Err(format!("Imported {label} must be between 1 byte and 384 KiB."));
    }
    Ok(bytes)
}

pub(crate) fn parse_imported_cached_hostkeys(
    site: &StoredSite,
    encoded: &str,
) -> Result<Vec<sshboss_engine::hostkeys::CachedHostKeyEntry>, String> {
    let bytes = BASE64_STD
        .decode(encoded.as_bytes())
        .map_err(|error| format!("Imported SSH host key cache is not valid Base64: {error}"))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "Imported SSH host key cache is not UTF-8 text.".to_string())?;
    sshboss_engine::hostkeys::HostKeyCache::validate(text)?;
    let parsed = sshboss_engine::hostkeys::HostKeyCache::parse(text);
    let allowed = allowed_session_hostkey_endpoints(site);
    for entry in parsed.entries() {
        if !allowed.contains(&entry.host_port) {
            return Err(format!(
                "Imported session '{}' contains a cached SSH host key for '{}' that does not match the session's own endpoints.",
                site.name, entry.host_port
            ));
        }
    }
    Ok(parsed.entries().to_vec())
}

pub(crate) fn parse_imported_transfer_preset(
    site: &StoredSite,
    encoded: &str,
) -> Result<sshboss_engine::presets::TransferPreset, String> {
    if site.preset.trim().is_empty() {
        return Err(format!(
            "Imported session '{}' carries a transfer preset payload without a preset name.",
            site.name
        ));
    }
    let bytes = BASE64_STD
        .decode(encoded.as_bytes())
        .map_err(|error| format!("Imported transfer preset is not valid Base64: {error}"))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "Imported transfer preset is not UTF-8 text.".to_string())?;
    let store = sshboss_engine::presets::TransferPresetStore::parse_ini(text, "imported transfer preset")?;
    if store.presets().len() != 1 {
        return Err(format!(
            "Imported session '{}' must carry exactly one transfer preset definition.",
            site.name
        ));
    }
    let preset = store.presets()[0].clone();
    if !preset.name.eq_ignore_ascii_case(&site.preset) {
        return Err(format!(
            "Imported transfer preset '{}' does not match session preset '{}'.",
            preset.name, site.preset
        ));
    }
    Ok(preset)
}

/// Pairs SSH keys with their login entries and resolves which sites a
/// backup contains, without touching disk. `selection`, when given, keeps
/// only the named sites (and the keys they reference).
pub(crate) fn plan_offlineotp_import(
    imported: offlineotp_vault::ImportedCredentialVault,
    selection: Option<&std::collections::HashSet<String>>,
) -> Result<OfflineOtpImportPlan, String> {
    let mut ignored = imported.ignored_entries;
    let mut sites = Vec::<OfflineOtpImportSite>::new();
    let mut keys = Vec::<SshKeyRecord>::new();
    let mut vault_keys = Vec::<SshKeyRecord>::new();

    for entry in imported.entries {
        match entry {
            CredentialEntry::Login(login) => {
                let mut site = if let Some(encoded) = login.metadata.get(OFFLINEOTP_SESSION_JSON) {
                    serde_json::from_str::<StoredSite>(encoded)
                        .map_err(|error| format!("Saved SSHBoss session metadata is invalid: {error}"))?
                } else if login.url.trim().is_empty() {
                    StoredSite::new(&login.label, sshboss_types::ProtocolScheme::Sftp, "")
                } else {
                    match tabs::parse_desktop_uri(&login.url, true) {
                        Ok((spec, _)) => StoredSite::from_session_config(&spec.session),
                        Err(_) => {
                            ignored += 1;
                            continue;
                        }
                    }
                };
                site.name = login.label.clone();
                if !login.username.is_empty() {
                    site.username = login.username.clone();
                }
                site.password = (!login.password.is_empty()).then_some(login.password);
                clear_imported_key_paths(&mut site);
                validate_imported_site(&site)?;
                let ca_cert_b64 = login.metadata.get(OFFLINEOTP_CA_CERT_B64).filter(|s| !s.is_empty()).cloned();
                if let Some(encoded) = ca_cert_b64.as_deref() {
                    decode_imported_tls_b64(encoded, "CA certificate")?;
                }
                let tls_cert_b64 = login.metadata.get(OFFLINEOTP_TLS_CERT_B64).filter(|s| !s.is_empty()).cloned();
                if let Some(encoded) = tls_cert_b64.as_deref() {
                    decode_imported_tls_b64(encoded, "TLS client certificate")?;
                }
                let tls_key_b64 = login.metadata.get(OFFLINEOTP_TLS_KEY_B64).filter(|s| !s.is_empty()).cloned();
                if let Some(encoded) = tls_key_b64.as_deref() {
                    decode_imported_tls_b64(encoded, "TLS client private key")?;
                }
                let cached_hostkeys = match login.metadata.get(OFFLINEOTP_CACHED_HOSTKEYS_B64).filter(|s| !s.is_empty()) {
                    Some(encoded) => parse_imported_cached_hostkeys(&site, encoded)?,
                    None => Vec::new(),
                };
                let transfer_preset = match login.metadata.get(OFFLINEOTP_TRANSFER_PRESET_B64).filter(|s| !s.is_empty()) {
                    Some(encoded) => Some(parse_imported_transfer_preset(&site, encoded)?),
                    None => None,
                };
                sites.push(OfflineOtpImportSite {
                    site,
                    ssh_key_label: login.metadata.get(OFFLINEOTP_SSH_KEY_LABEL).cloned(),
                    tunnel_key_label: login.metadata.get(OFFLINEOTP_TUNNEL_KEY_LABEL).cloned(),
                    ssh_key: None,
                    tunnel_key: None,
                    ca_cert_b64,
                    tls_cert_b64,
                    tls_key_b64,
                    cached_hostkeys,
                    transfer_preset,
                });
            }
            CredentialEntry::SshKey(mut key) => {
                if let Some(rest) = key.label.strip_prefix(OFFLINEOTP_VAULT_KEY_PREFIX) {
                    let (id, label) = rest.split_once(':').ok_or("Invalid standalone vault key label")?;
                    if !valid_vault_key_id(id)
                        || label.is_empty() || (key.private_key.is_empty() && key.public_key.is_empty())
                        || !key.host.is_empty() || !key.username.is_empty() || !key.password.is_empty() {
                        return Err("Invalid standalone vault key entry.".into());
                    }
                    key.label = label.to_string();
                    vault_keys.push(key);
                } else { keys.push(key); }
            },
        }
    }

    {
        let mut key_labels = std::collections::HashSet::new();
        for key in &keys {
            if !key_labels.insert(key.label.clone()) {
                return Err(format!("The OfflineOTP backup contains duplicate SSH key label '{}'.", key.label));
            }
        }
        let mut referenced_key_labels = std::collections::HashSet::new();
        for candidate in &sites {
            for label in [candidate.ssh_key_label.as_deref(), candidate.tunnel_key_label.as_deref()].into_iter().flatten() {
                if !key_labels.contains(label) {
                    return Err(format!("Saved session '{}' refers to missing SSH key '{}'.", candidate.site.name, label));
                }
                if !referenced_key_labels.insert(label.to_string()) {
                    return Err(format!("SSH key '{}' is linked to more than one saved session.", label));
                }
            }
        }
    }

    let mut paired_keys = std::collections::HashSet::new();
    for key in &keys {
        let explicit_main = sites.iter().position(|candidate|
            candidate.ssh_key_label.as_deref() == Some(key.label.as_str()));
        let explicit_tunnel = sites.iter().position(|candidate|
            candidate.tunnel_key_label.as_deref() == Some(key.label.as_str()));
        // Older interchange files may not have explicit labels. Match only an
        // unambiguous endpoint, including its port, rather than silently binding
        // a key to the first of several otherwise similar sessions.
        let fallback = if explicit_main.is_none() && explicit_tunnel.is_none() {
            let matches: Vec<usize> = sites.iter().enumerate().filter_map(|(index, candidate)| {
                (candidate.ssh_key.is_none()
                    && candidate.ssh_key_label.is_none()
                    && matches!(candidate.site.protocol,
                        sshboss_types::ProtocolScheme::Sftp | sshboss_types::ProtocolScheme::Scp | sshboss_types::ProtocolScheme::Ssh)
                    && !key.host.is_empty()
                    && candidate.site.host.eq_ignore_ascii_case(&key.host)
                    && candidate.site.port == if key.port == 0 { 22 } else { key.port }
                    && candidate.site.username == key.username).then_some(index)
            }).collect();
            if matches.len() > 1 {
                return Err(format!("SSH key '{}' matches multiple saved sessions; its intended session cannot be determined safely.", key.label));
            }
            matches.first().copied()
        } else { None };
        if let Some(index) = explicit_main.or(explicit_tunnel).or(fallback) {
            let target = &mut sites[index];
            if explicit_tunnel == Some(index) {
                target.tunnel_key = Some(key.clone());
            } else {
                target.ssh_key = Some(key.clone());
            }
            if target.site.password.is_none() && !key.password.is_empty() {
                target.site.password = Some(key.password.clone());
            }
            paired_keys.insert(key.label.clone());
        }
    }

    for key in &keys {
        if paired_keys.contains(&key.label) {
            continue;
        }
        let mut site = StoredSite::new(&key.label, sshboss_types::ProtocolScheme::Sftp, &key.host);
        site.port = if key.port == 0 { 22 } else { key.port };
        site.username = key.username.clone();
        site.password = (!key.password.is_empty()).then(|| key.password.clone());
        validate_imported_site(&site)?;
        sites.push(OfflineOtpImportSite {
            site,
            ssh_key_label: None,
            tunnel_key_label: None,
            ssh_key: Some(key.clone()),
            tunnel_key: None,
            ca_cert_b64: None,
            tls_cert_b64: None,
            tls_key_b64: None,
            cached_hostkeys: Vec::new(),
            transfer_preset: None,
        });
    }

    // Filter by the user's selection before the duplicate-name check so
    // selecting one of two same-named sites is possible.
    if let Some(selection) = selection {
        sites.retain(|candidate| selection.contains(&candidate.site.name));
    }
    let mut seen = std::collections::HashSet::new();
    for candidate in &sites {
        if !seen.insert(candidate.site.name.to_ascii_lowercase()) {
            return Err("The OfflineOTP backup contains duplicate SSHBoss session names.".to_string());
        }
    }
    Ok(OfflineOtpImportPlan { sites, vault_keys, ignored })
}

#[derive(Default)]
pub(crate) struct OfflineOtpMaterialStage {
    existing_ssh: Vec<StagedSessionKey>,
    existing_public: Vec<(String, String)>,
    ssh: Vec<StagedSessionKey>,
    public: Vec<(String, String)>,
    tls: Vec<(String, zeroize::Zeroizing<Vec<u8>>)>,
}

pub(crate) fn random_vault_material_id() -> String {
    let mut random = [0u8; 16];
    rand::rng().fill_bytes(&mut random);
    random.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl OfflineOtpMaterialStage {
    pub(crate) fn existing_public(root: &Path, vault: &dyn SecretVault, id: &str, required: bool) -> Result<String, String> {
        match vault.read_vault_material(root, sshboss_platform::VaultMaterialKind::SshPublic, id).map_err(|e| e.to_string())? {
            sshboss_platform::VaultMaterialRead::Plaintext(bytes) if bytes.len() <= 32 * 1024 => String::from_utf8(bytes.to_vec()).map_err(|_| "Existing public key is not UTF-8".into()),
            sshboss_platform::VaultMaterialRead::Missing if !required => Ok(String::new()),
            _ => Err("Cannot read existing vault public key".into()),
        }
    }

    pub(crate) fn load_existing(root: &Path, vault: &dyn SecretVault) -> Result<Self, String> {
        let mut stage = Self::default();
        let keys = vault.list_vault_ssh_keys(root).map_err(|e| e.to_string())?.ok_or("Transactional vault does not enumerate SSH keys")?;
        let public_ids = vault.list_vault_public_keys(root).map_err(|e| e.to_string())?.ok_or("Transactional vault does not enumerate public keys")?;
        if keys.len() > 2000 || public_ids.len() > 4000 { return Err("Too many existing vault keys".into()); }
        for key in keys {
            if !valid_vault_key_id(&key.id) { return Err("Invalid existing SSH key ID".into()); }
            let private = match vault.read_vault_material(root, sshboss_platform::VaultMaterialKind::SshPrivate, &key.id).map_err(|e| e.to_string())? {
                sshboss_platform::VaultMaterialRead::Plaintext(bytes) if !bytes.is_empty() && bytes.len() <= 1024 * 1024 => bytes,
                _ => return Err("Cannot read existing vault SSH key".into()),
            };
            let public = Self::existing_public(root, vault, &key.id, false)?;
            stage.existing_ssh.push(StagedSessionKey { id: key.id, private, label: key.label, public });
        }
        for id in public_ids {
            if !valid_vault_key_id(&id) { return Err("Invalid existing public key ID".into()); }
            let public = Self::existing_public(root, vault, &id, true)?;
            if public.is_empty() { return Err("Existing public key is empty".into()); }
            stage.existing_public.push((id, public));
        }
        Ok(stage)
    }

    pub(crate) fn stage_key(&mut self, key: &SshKeyRecord, strict_label: bool) -> Result<(Option<String>, Option<String>), String> {
        if key.private_key.len() > 32 * 1024 || key.public_key.len() > 32 * 1024 {
            return Err("Imported SSH key exceeds the 32 KiB per-key limit.".into());
        }
        let public = if key.public_key.is_empty() { derive_public_ssh_key_or_note(&key.label, &key.private_key) } else { key.public_key.clone() };
        if key.private_key.is_empty() {
            if public.is_empty() { return Err("Imported SSH key is empty.".into()); }
            if let Some((id, _)) = self.existing_public.iter().chain(&self.public).find(|(_, value)| *value == public) {
                return Ok((None, Some(format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{id}"))));
            }
            if let Some(existing) = self.existing_ssh.iter().chain(&self.ssh).find(|record| record.public == public) {
                return Ok((None, Some(format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{}", existing.id))));
            }
            let id = random_vault_material_id();
            self.public.push((id.clone(), public));
            return Ok((None, Some(format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{id}"))));
        }
        if let Some(existing) = self.existing_ssh.iter().chain(&self.ssh).find(|record| constant_time_bytes_eq(&record.private, key.private_key.as_bytes())) {
            if strict_label && existing.label != sanitize_vault_key_label(&key.label) {
                return Err(format!("Cannot restore vault key '{}' because the same private key already has different metadata.", key.label));
            }
            if !public.is_empty() && existing.public != public {
                return Err("Imported records contain conflicting public keys for the same private key.".into());
            }
            return Ok((Some(format!("{LOCAL_VAULT_KEY_PREFIX}{}", existing.id)), (!existing.public.is_empty()).then(|| format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{}", existing.id))));
        }
        let id = random_vault_material_id();
        let label = derive_vault_key_label(&key.label, &public, &id);
        let public_ref = (!public.is_empty()).then(|| format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{id}"));
        self.ssh.push(StagedSessionKey { id: id.clone(), private: zeroize::Zeroizing::new(key.private_key.as_bytes().to_vec()), label, public });
        Ok((Some(format!("{LOCAL_VAULT_KEY_PREFIX}{id}")), public_ref))
    }

    pub(crate) fn stage_tls(&mut self, encoded: &str, label: &str) -> Result<String, String> {
        let bytes = zeroize::Zeroizing::new(decode_imported_tls_b64(encoded, label)?);
        if let Some((id, _)) = self.tls.iter().find(|(_, existing)| constant_time_bytes_eq(existing, &bytes)) {
            return Ok(format!("{LOCAL_VAULT_TLS_PREFIX}{id}"));
        }
        let id = random_vault_material_id();
        self.tls.push((id.clone(), bytes));
        Ok(format!("{LOCAL_VAULT_TLS_PREFIX}{id}"))
    }

    pub(crate) fn imports(&self) -> Vec<sshboss_platform::VaultMaterialImport<'_>> {
        let mut imports: Vec<_> = self.ssh.iter().map(StagedSessionKey::as_import).collect();
        imports.extend(self.public.iter().map(|(id, public_key)| sshboss_platform::VaultMaterialImport::PublicKey { id, public_key }));
        imports.extend(self.tls.iter().map(|(id, data)| sshboss_platform::VaultMaterialImport::Tls { id, data }));
        imports
    }
}

pub(crate) fn container_protected_snapshot(root: &Path, vault: &dyn SecretVault, domain: &str, name: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    match vault.read_protected_file(&root.join(name), domain).map_err(|e| e.to_string())? {
        sshboss_platform::ProtectedFileRead::Plaintext(bytes) => Ok(Some(bytes)),
        sshboss_platform::ProtectedFileRead::Missing => Ok(None),
        sshboss_platform::ProtectedFileRead::Unhandled => Err("Transactional vault does not handle protected records".into()),
    }
}

pub(crate) fn import_offlineotp_entries(
    config_root: &Path,
    store: SessionStore,
    imported: offlineotp_vault::ImportedCredentialVault,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
    selection: Option<&std::collections::HashSet<String>>,
    replace_same_names: bool,
) -> Result<(usize, usize, usize), String> {
    if secret_vault.supports_session_material_transactions() {
        import_offlineotp_entries_inner(config_root, store, imported, secret_vault, selection, replace_same_names, None)
    } else {
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(config_root).map_err(|e| e.to_string())?;
        backup::import_legacy_key_sessions_transactional(config_root, store, imported, secret_vault, selection, replace_same_names, &lock)
    }
}

pub(crate) fn import_offlineotp_entries_inner(
    config_root: &Path,
    mut store: SessionStore,
    imported: offlineotp_vault::ImportedCredentialVault,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
    selection: Option<&std::collections::HashSet<String>>,
    replace_same_names: bool,
    material_lock: Option<&sshboss_platform::ConfigDirectoryLock>,
) -> Result<(usize, usize, usize), String> {
    let transactional = secret_vault.supports_session_material_transactions();
    if !transactional && material_lock.is_none() {
        return Err("Legacy import requires a prepared, locked material journal.".into());
    }
    let mut materials = OfflineOtpMaterialStage::default();
    let mut created_files = Vec::<PathBuf>::new();
    let mut sessions_published = false;
    let result = (|| {
        let OfflineOtpImportPlan { sites, vault_keys, ignored } = plan_offlineotp_import(imported, selection)?;
        if transactional && (!vault_keys.is_empty() || sites.iter().any(|site| site.ssh_key.is_some() || site.tunnel_key.is_some())) {
            materials = OfflineOtpMaterialStage::load_existing(config_root, secret_vault)?;
        }
        // Stage standalone keys first, so referenced keys deduplicate against
        // the restored user label rather than inventing a session-derived one.
        for key in &vault_keys {
            if transactional {
                materials.stage_key(key, true)?;
                continue;
            }
            let dir = config_root.join("keys");
            if key.private_key.is_empty() {
                let found = match std::fs::read_dir(&dir) {
                    Ok(items) => {
                        let mut found = false;
                        for item in items {
                            let item = item.map_err(|e| e.to_string())?;
                            let name = item.file_name();
                            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".pub")) else { continue };
                            if valid_vault_key_id(id)
                                && item.file_type().map_err(|e| e.to_string())?.is_file()
                                && read_bounded_key(&item.path(), 32 * 1024)? == key.public_key {
                                found = true;
                                break;
                            }
                        }
                        found
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(format!("Cannot inspect vault public keys: {e}")),
                };
                if found { continue; }
            }
            if let Some(id) = find_existing_vault_key_id(&dir, key.private_key.as_bytes(), secret_vault) {
                let existing_label = read_vault_key_label(&dir, &id);
                let existing_public = read_bounded_key_optional(&dir.join(format!("{id}.pub")), 32 * 1024)?;
                if existing_label != sanitize_vault_key_label(&key.label)
                    || (!existing_public.is_empty() && !key.public_key.is_empty() && existing_public != key.public_key) {
                    return Err(format!("Cannot restore vault key '{}' because the same private key already has different metadata.", key.label));
                }
            }
            stage_offlineotp_key(config_root, key, secret_vault, &mut created_files, material_lock)?;
        }
        let hostkeys_snapshot = if transactional { container_protected_snapshot(config_root, secret_vault, "ssh-host-keys", "sshhostkeys")? } else { None };
        let mut hostkey_cache = sshboss_engine::hostkeys::HostKeyCache::load_protected(
            &config_root.join("sshhostkeys"),
            secret_vault,
        )?;
        let mut hostkeys_changed = false;
        let mut hostkeys_examined = false;
        let preset_snapshot = if transactional { container_protected_snapshot(config_root, secret_vault, "transfer-presets", "transfer-presets.ini")? } else { None };
        let mut preset_store = sshboss_engine::presets::TransferPresetStore::load_with_vault(config_root, secret_vault)?;
        let mut presets_changed = false;
        let mut replaced_existing_names = Vec::<String>::new();
        let mut skipped = 0usize;
        let mut staged_site_names = Vec::new();
        for mut candidate in sites {
            let existing_name = store.find(&candidate.site.name).map(|site| site.name.clone());
            if existing_name.is_some() && !replace_same_names {
                skipped += 1;
                continue;
            }
            if let Some(name) = &existing_name {
                replaced_existing_names.push(name.clone());
            }
            // Serialized paths are local to the exporting computer and are never trusted on import.
            clear_imported_key_paths(&mut candidate.site);
            if let Some(key) = candidate.ssh_key.as_ref() {
                let (private_path, public_path) = if transactional { materials.stage_key(key, false)? } else { stage_offlineotp_key(config_root, key, secret_vault, &mut created_files, material_lock)? };
                candidate.site.private_key = private_path;
                if let Some(public) = public_path {
                    candidate.site.extra_fields.insert("sshboss_public_key_file".into(), public);
                }
            }
            if let Some(key) = candidate.tunnel_key.as_ref() {
                let (private_path, public_path) = if transactional { materials.stage_key(key, false)? } else { stage_offlineotp_key(config_root, key, secret_vault, &mut created_files, material_lock)? };
                candidate.site.tunnel.keyfile = private_path;
                if let Some(public) = public_path {
                    candidate.site.extra_fields.insert("sshboss_tunnel_public_key_file".into(), public);
                }
            }
            if let Some(encoded) = candidate.ca_cert_b64.as_deref() {
                let tls_ref = if transactional { materials.stage_tls(encoded, "CA certificate")? } else { stage_offlineotp_tls_blob(config_root, encoded, secret_vault, &mut created_files, "CA certificate", material_lock)? };
                candidate.site.extra_fields.insert("ca_certificate_file".into(), tls_ref);
            }
            if let Some(encoded) = candidate.tls_cert_b64.as_deref() {
                let tls_ref = if transactional { materials.stage_tls(encoded, "TLS client certificate")? } else { stage_offlineotp_tls_blob(config_root, encoded, secret_vault, &mut created_files, "TLS client certificate", material_lock)? };
                candidate.site.extra_fields.insert("tls_certificate_file".into(), tls_ref);
            }
            if let Some(encoded) = candidate.tls_key_b64.as_deref() {
                let tls_ref = if transactional { materials.stage_tls(encoded, "TLS client private key")? } else { stage_offlineotp_tls_blob(config_root, encoded, secret_vault, &mut created_files, "TLS client private key", material_lock)? };
                candidate.site.extra_fields.insert("tls_certificate_key_file".into(), tls_ref);
            }
            if !candidate.cached_hostkeys.is_empty() { hostkeys_examined = true; }
            for hk in &candidate.cached_hostkeys {
                let Some((hk_host, hk_port_str)) = hk.host_port.rsplit_once('@') else { continue; };
                let Ok(hk_port) = hk_port_str.parse::<u16>() else { continue; };
                let existing_fp = hostkey_cache.lookup(hk_host, hk_port, &hk.key_type);
                match existing_fp {
                    Some(existing) if existing != hk.key.as_str() => return Err(format!(
                        "Cannot import '{}': cached SSH host key for {} conflicts with an existing key. Resolve the conflict first.",
                        candidate.site.name, hk.host_port
                    )),
                    Some(_) => {},
                    None => {
                        hostkey_cache.upsert(hk_host, hk_port, &hk.key_type, &hk.key)?;
                        hostkeys_changed = true;
                    }
                }
            }
            if let Some(preset) = candidate.transfer_preset.take() {
                if let Some(existing) = preset_store.find(&preset.name) {
                    // Presets are shared with other sessions. Even an explicit
                    // session replacement must not silently change those sessions.
                    let mut comparable = preset.clone();
                    comparable.name = existing.name.clone();
                    if existing != &comparable {
                        return Err(format!("Cannot import '{}': transfer preset '{}' conflicts with an existing preset. Resolve the conflict first.", candidate.site.name, preset.name));
                    }
                } else {
                    preset_store.add_or_update(preset)?;
                    presets_changed = true;
                }
            }
            validate_imported_site(&candidate.site)?;
            // find() is case-insensitive, whereas upsert() replaces exact names
            // and preserves unreadable secrets. A confirmed replacement must
            // remove the actual old entry instead of keeping a stale duplicate
            // or mixing its credentials with the imported session.
            if let Some(name) = existing_name { store.remove(&name); }
            store.upsert(candidate.site.clone());
            staged_site_names.push(candidate.site.name);
        }
        if staged_site_names.is_empty() {
            if transactional && !materials.imports().is_empty() {
                store.save_with_materials(config_root, secret_vault, &materials.imports())
                    .map_err(|error| format!("Cannot confirm imported SSH keys: {error}. Publication may have occurred; reopen and inspect before retrying."))?;
            }
            return Ok((0, skipped, ignored));
        }
        let preset_value = zeroize::Zeroizing::new(preset_store.serialize_ini());
        let hostkeys_value = zeroize::Zeroizing::new(hostkey_cache.serialize());
        let mut reconnect_snapshot = None;
        let mut reconnect_value = None;
        if transactional && !replaced_existing_names.is_empty() {
            reconnect_snapshot = container_protected_snapshot(config_root, secret_vault, "auto-reconnect", "auto-reconnect.json")?;
            let mut intentions = auto_reconnect::load(config_root, secret_vault)?;
            for name in &replaced_existing_names { intentions.remove(name); }
            reconnect_value = Some(zeroize::Zeroizing::new(serde_json::to_vec(&intentions).map_err(|e| e.to_string())?));
        }
        // An atomic write can report an error after publishing (for example,
        // if its durability barrier fails). Do not delete keys at that point.
        sessions_published = true;
        if transactional {
            let imports = materials.imports();
            let mut protected = Vec::new();
            if presets_changed {
                protected.push(sshboss_platform::VaultProtectedChange { domain: "transfer-presets", expected: preset_snapshot.as_ref().map(|v| v.as_slice()), value: preset_value.as_bytes() });
            }
            if hostkeys_examined {
                protected.push(sshboss_platform::VaultProtectedChange { domain: "ssh-host-keys", expected: hostkeys_snapshot.as_ref().map(|v| v.as_slice()), value: hostkeys_value.as_bytes() });
            }
            if let Some(value) = reconnect_value.as_ref() {
                protected.push(sshboss_platform::VaultProtectedChange { domain: "auto-reconnect", expected: reconnect_snapshot.as_ref().map(|v| v.as_slice()), value });
            }
            store.save_with_materials_and_protected(config_root, secret_vault, &imports, &protected)
        } else {
            store.save_to_dir(config_root, secret_vault)
        }.map_err(|error| if transactional {
            format!("Cannot confirm imported sessions: {error}. Publication may have occurred; reopen and inspect before retrying.")
        } else { format!("Cannot save imported sessions: {error}") })?;
        #[cfg(test)]
        if !transactional { legacy_import_crash_boundary("sessions-published"); }
        if hostkeys_changed && !transactional {
            hostkey_cache.save_protected(&config_root.join("sshhostkeys"), secret_vault)
                .map_err(|error| format!("Cannot save imported SSH host keys: {error}"))?;
            #[cfg(test)]
            legacy_import_crash_boundary("hostkeys-published");
        }
        if presets_changed && !transactional {
            preset_store.save_to_dir(config_root)
                .map_err(|error| format!("Cannot save imported transfer presets: {error}"))?;
            #[cfg(test)]
            legacy_import_crash_boundary("presets-published");
        }
        if !transactional && !replaced_existing_names.is_empty() {
            let mut intentions = auto_reconnect::load(config_root, secret_vault)
                .map_err(|error| format!("Cannot load reconnect intentions: {error}"))?;
            let before = intentions.len();
            for replaced in &replaced_existing_names { intentions.remove(replaced); }
            if intentions.len() != before {
                auto_reconnect::save(config_root, secret_vault, &intentions)
                    .map_err(|error| format!("Cannot save reconnect intentions: {error}"))?;
                #[cfg(test)]
                legacy_import_crash_boundary("reconnect-published");
            }
        }
        Ok((staged_site_names.len(), skipped, ignored))
    })();

    finish_offlineotp_import(result, sessions_published, &created_files, |path| std::fs::remove_file(path))
}

pub(crate) fn finish_offlineotp_import(
    result: Result<(usize, usize, usize), String>,
    sessions_published: bool,
    created_files: &[PathBuf],
    remove: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<(usize, usize, usize), String> {
    match result {
        Err(error) if !sessions_published => {
            match cleanup_unpublished_import_files(created_files, remove) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(format!("{error} {cleanup}")),
            }
        }
        // A failed publication barrier can mean sessions already reference the
        // material. Keep it until journal recovery / explicit inspection.
        other => other,
    }
}

/// Only call for paths owned by this import, before any session publication
/// attempt. This is best-effort cleanup, not durable crash recovery. Try every
/// path even after a failure, and never recursively remove a substituted tree.
pub(crate) fn cleanup_unpublished_import_files(
    created: &[PathBuf],
    mut remove: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let mut failed = 0usize;
    let mut details = Vec::new();
    for path in created.iter().rev() {
        match remove(path) {
            Ok(()) => {},
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => {
                failed += 1;
                // Bound diagnostics for a large import; retain the total count.
                if details.len() < 8 {
                    details.push(format!("{}: {error}", path.display()));
                }
            }
        }
    }
    if failed == 0 { return Ok(()); }
    Err(format!(
        "Import cleanup could not remove {failed} staged material file(s): {}. Material may remain on this device; inspect vault keys and metadata before retrying. No session publication was attempted.",
        details.join("; ")
    ))
}

pub(crate) fn is_sensitive_vault_field(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    if key == "sudo_password_auto" {
        return false;
    }
    key.contains("password")
        || key.contains("passphrase")
        || key.contains("secret")
        || key.contains("token")
        || (key.contains("private") && key.contains("key"))
}

pub(crate) fn is_local_path_vault_field(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.ends_with("_file")
        || key.ends_with("_path")
        || key.contains("keyfile")
        || key == "ca_certificate_dir"
        || key == "certificate"
}

pub(crate) fn clear_imported_key_paths(site: &mut StoredSite) {
    site.private_key = None;
    site.tunnel.keyfile = None;
    site.password_raw = None;
    site.password_error = None;
    site.key_passphrase_raw = None;
    site.key_passphrase_error = None;
    site.proxy_password_raw = None;
    site.tunnel_password_raw = None;
    site.tunnel_passphrase_raw = None;
    site.proxy_error = None;
    site.tunnel_error = None;
    site.setting_error = None;
    site.extra_fields.retain(|key, _| {
        !key.eq_ignore_ascii_case("s3_access_key") && !is_sensitive_vault_field(key) && !is_local_path_vault_field(key)
    });
}

pub(crate) fn validate_imported_site(site: &StoredSite) -> Result<(), String> {
    validate_imported_site_with_jump_keys(site, false)
}

/// Only a local OpenSSH file import may supply paths to be staged locally.
pub(crate) fn validate_imported_site_with_jump_keys(site: &StoredSite, allow_jump_keys: bool) -> Result<(), String> {
    if site.name.trim().is_empty() || site.name.len() > 1024
        || site.name.contains(']') || site.name.chars().any(char::is_control)
    {
        return Err("The imported session name is invalid.".to_string());
    }
    let text_values = [
        ("host", site.host.as_str()),
        ("username", site.username.as_str()),
        ("password", site.password.as_deref().unwrap_or("")),
        ("key password", site.key_passphrase.as_deref().unwrap_or("")),
        ("host key", site.hostkey.as_deref().unwrap_or("")),
        ("remote directory", site.remote_directory.as_str()),
        ("local directory", site.local_directory.as_str()),
        ("preset", site.preset.as_str()),
        ("proxy method", site.proxy_method.as_str()),
        ("proxy host", site.proxy_host.as_str()),
        ("proxy username", site.proxy_username.as_str()),
        ("proxy password", site.proxy_password.as_deref().unwrap_or("")),
        ("proxy command", site.proxy_command.as_str()),
        ("proxy exclusions", site.proxy_exclude.as_str()),
        ("proxy DNS mode", site.proxy_dns.as_str()),
        ("tunnel host", site.tunnel.host.as_str()),
        ("tunnel username", site.tunnel.username.as_str()),
        ("tunnel password", site.tunnel.password.as_deref().unwrap_or("")),
        ("tunnel host key", site.tunnel.hostkey.as_str()),
        ("tunnel passphrase", site.tunnel_passphrase.as_deref().unwrap_or("")),
    ];
    for (label, value) in text_values {
        validate_imported_ini_text(value, label)?;
    }
    if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
        // Even when allowed, parse the list before any key file is opened.
        let keys = sshboss_engine::jump_keys::jump_keyfiles(raw)?;
        if !allow_jump_keys && !keys.is_empty() {
            return Err("Imported interchange sessions cannot carry preceding-jump key paths; configure them locally after import.".to_string());
        }
    }
    if site.hostkey.as_deref().is_some_and(|hk| hk.trim() == "*")
        || site.tunnel.hostkey.trim() == "*"
    {
        return Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string());
    }
    for (key, value) in &site.extra_fields {
        if key.is_empty() || key.len() > 128
            || !key.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err("An imported session contains an invalid setting name.".to_string());
        }
        validate_imported_ini_text(value, key)?;
    }
    if let Some(sudo_auto) = site.extra_fields.get("sudo_password_auto") {
        if !matches!(sudo_auto.as_str(), "0" | "1" | "") {
            return Err("Imported sudo_password_auto must be '0' or '1'.".to_string());
        }
    }
    if let Some(alt_fb) = site.extra_fields.get("alt_fallback") {
        if !matches!(alt_fb.as_str(), "0" | "1" | "") {
            return Err("Imported alt_fallback must be '0' or '1'.".to_string());
        }
    }
    if let Some(alt_port) = site.extra_fields.get("alt_port").filter(|v| !v.is_empty()) {
        if alt_port.parse::<u16>().ok().is_none_or(|port| port == 0) {
            return Err("Imported alt_port must be an integer from 1 to 65535.".to_string());
        }
    }
    if let Some(pin) = site.extra_fields.get("pinned_public_key").filter(|v| !v.trim().is_empty()) {
        for raw_item in pin.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if !is_inline_pinned_public_key_token(raw_item) {
                return Err("Imported pinned_public_key must use inline SHA-256 SPKI hashes, not local file paths.".to_string());
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_imported_ini_text(value: &str, label: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!("Imported {label} contains unsupported control characters."));
    }
    Ok(())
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
        rand::rng().fill_bytes(&mut random);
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

pub(crate) fn find_existing_vault_tls_id(
    key_dir: &Path,
    plaintext: &[u8],
    vault: &dyn sshboss_platform::ServiceSecretVault,
) -> Option<String> {
    let entries = std::fs::read_dir(key_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue; };
        let Some(id) = name_str.strip_suffix(".tls.vault") else { continue; };
        if !valid_vault_key_id(id) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue; };
        if !meta.is_file() || meta.len() > TLS_VAULT_BLOB_LIMIT + 64 {
            continue;
        }
        let Ok(encrypted) = std::fs::read(entry.path()) else { continue; };
        let Ok(existing) = vault.open_local_blob(&encrypted) else { continue; };
        if existing.as_slice() == plaintext {
            return Some(id.to_string());
        }
    }
    None
}

/// Do not follow a substituted keys directory while staging journaled material.
pub(crate) fn ensure_import_key_directory(root: &Path) -> Result<PathBuf, String> {
    let dir = root.join("keys");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if !meta.file_type().is_dir() => return Err("Vault key path is not a directory.".into()),
        Ok(_) => {},
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e.to_string()),
    }
    sshboss_platform::create_private_dir(&dir).map_err(|e| e.to_string())?;
    sshboss_platform::sync_directory(root).map_err(|e| e.to_string())?;
    Ok(dir)
}

pub(crate) fn import_target_exists(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(format!("Unsafe imported material target: {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// The configuration lock excludes cooperating writers. Never retry a target
/// collision after reserving ownership: abort and recover the transaction.
pub(crate) fn publish_import_material(
    root: &Path,
    vault: &dyn sshboss_platform::ServiceSecretVault,
    lock: Option<&sshboss_platform::ConfigDirectoryLock>,
    files: &[(PathBuf, zeroize::Zeroizing<Vec<u8>>)],
    created: &mut Vec<PathBuf>,
) -> Result<(), String> {
    publish_import_material_with(root, vault, lock, files, created,
        |file, bytes| {
            use std::io::Write as _;
            file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| e.to_string())
        },
        |path| sshboss_platform::sync_directory(path).map_err(|e| e.to_string()))
}

// Thread-local and test-only: unrelated parallel tests cannot arm a crash stop.
#[cfg(test)]
std::thread_local! {
    pub(crate) static LEGACY_IMPORT_CRASH_STOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    pub(crate) static LEGACY_IMPORT_CRASH_SKIP: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn legacy_import_crash_boundary(boundary: &str) {
    if LEGACY_IMPORT_CRASH_STOP.with(|stop| stop.get() == Some(boundary)) {
        let skip = LEGACY_IMPORT_CRASH_SKIP.with(|remaining| {
            let count = remaining.get();
            if count > 0 { remaining.set(count - 1); }
            count > 0
        });
        if skip { return; }
        use std::io::Write as _;
        println!("SSHBOSS_SERVICE_IMPORT_READY");
        std::io::stdout().flush().unwrap();
        loop { std::thread::park(); }
    }
}

pub(crate) fn publish_import_material_with(
    root: &Path,
    vault: &dyn sshboss_platform::ServiceSecretVault,
    lock: Option<&sshboss_platform::ConfigDirectoryLock>,
    files: &[(PathBuf, zeroize::Zeroizing<Vec<u8>>)],
    created: &mut Vec<PathBuf>,
    mut write: impl FnMut(&mut std::fs::File, &[u8]) -> Result<(), String>,
    mut sync: impl FnMut(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let lock = lock.ok_or("Legacy material staging requires a configuration lock.")?;
    let mut names = Vec::new();
    for (path, _) in files {
        let relative = path.strip_prefix(root).map_err(|_| "Material path is outside the configuration directory.")?;
        let name = relative.to_str().ok_or("Material path is not UTF-8.")?.replace('\\', "/");
        names.push(name);
    }
    sshboss_engine::backup::reserve_selective_merge_material(root, vault, lock, &names)?;
    #[cfg(test)]
    legacy_import_crash_boundary("reserved");
    for (path, bytes) in files {
        let mut file = sshboss_platform::create_private_file(path).map_err(|e| e.to_string())?;
        // Track the target before write/sync, so even a partial write is owned.
        created.push(path.clone());
        #[cfg(test)]
        legacy_import_crash_boundary("created");
        write(&mut file, bytes)?;
        #[cfg(test)]
        legacy_import_crash_boundary("written");
    }
    sync(&root.join("keys"))?;
    #[cfg(test)]
    legacy_import_crash_boundary("keys-synced");
    sync(root)?;
    #[cfg(test)]
    legacy_import_crash_boundary("material-synced");
    Ok(())
}

pub(crate) fn stage_offlineotp_tls_blob(
    config_root: &Path,
    encoded: &str,
    vault: &dyn sshboss_platform::ServiceSecretVault,
    created: &mut Vec<PathBuf>,
    label: &str,
    lock: Option<&sshboss_platform::ConfigDirectoryLock>,
) -> Result<String, String> {
    let plaintext = zeroize::Zeroizing::new(decode_imported_tls_b64(encoded, label)?);
    let key_dir = ensure_import_key_directory(config_root)?;
    if let Some(existing_id) = find_existing_vault_tls_id(&key_dir, &plaintext, vault) {
        return Ok(format!("{LOCAL_VAULT_TLS_PREFIX}{existing_id}"));
    }
    let encrypted = zeroize::Zeroizing::new(vault.seal_local_blob(&plaintext).map_err(|e| e.to_string())?);
    for _ in 0..8 {
        let id = random_vault_material_id();
        let path = key_dir.join(format!("{id}.tls.vault"));
        if import_target_exists(&path)? { continue; }
        publish_import_material(config_root, vault, lock, &[(path, encrypted)], created)?;
        return Ok(format!("{LOCAL_VAULT_TLS_PREFIX}{id}"));
    }
    Err(format!("Cannot allocate a unique encrypted {label} file."))
}

pub(crate) fn stage_offlineotp_key(
    config_root: &Path,
    key: &SshKeyRecord,
    secret_vault: &dyn sshboss_platform::ServiceSecretVault,
    created: &mut Vec<PathBuf>,
    lock: Option<&sshboss_platform::ConfigDirectoryLock>,
) -> Result<(Option<String>, Option<String>), String> {
    let dir = ensure_import_key_directory(config_root)?;
    let effective_public = if !key.public_key.is_empty() {
        key.public_key.clone()
    } else { derive_public_ssh_key_or_note(&key.label, &key.private_key) };
    if !key.private_key.is_empty() {
        if let Some(existing_id) = find_existing_vault_key_id(&dir, key.private_key.as_bytes(), secret_vault) {
            // Reusing the same private bytes must not silently pair the
            // session with a different existing public key. Check before any
            // label backfill or journal ownership is published.
            let public_path = dir.join(format!("{existing_id}.pub"));
            if !effective_public.is_empty() && import_target_exists(&public_path)? {
                let existing_public = read_bounded_key(&public_path, 32 * 1024)?;
                if existing_public != effective_public {
                    return Err("Imported records contain conflicting public keys for the same private key.".into());
                }
            }
            let label = sanitize_vault_key_label(&key.label);
            let mut files = Vec::new();
            for (suffix, value) in [("pub", effective_public.as_str()), ("label", label.as_str())] {
                if value.is_empty() { continue; }
                let path = dir.join(format!("{existing_id}.{suffix}"));
                if !import_target_exists(&path)? {
                    files.push((path, zeroize::Zeroizing::new(value.as_bytes().to_vec())));
                }
            }
            if !files.is_empty() {
                publish_import_material(config_root, secret_vault, lock, &files, created)?;
            }
            let public_ref = import_target_exists(&dir.join(format!("{existing_id}.pub")))?
                .then(|| format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{existing_id}"));
            return Ok((Some(format!("{LOCAL_VAULT_KEY_PREFIX}{existing_id}")), public_ref));
        }
    }
    for _ in 0..8 {
        let stem = random_vault_material_id();
        let mut files = Vec::new();
        let private_ref = if !key.private_key.is_empty() {
            let encrypted = secret_vault.seal_local_blob(key.private_key.as_bytes()).map_err(|e| e.to_string())?;
            files.push((dir.join(format!("{stem}.key.vault")), zeroize::Zeroizing::new(encrypted)));
            let label = derive_vault_key_label(&key.label, &effective_public, &stem);
            files.push((dir.join(format!("{stem}.label")), zeroize::Zeroizing::new(label.into_bytes())));
            Some(format!("{LOCAL_VAULT_KEY_PREFIX}{stem}"))
        } else { None };
        let public_ref = if !effective_public.is_empty() {
            files.push((dir.join(format!("{stem}.pub")), zeroize::Zeroizing::new(effective_public.as_bytes().to_vec())));
            Some(format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{stem}"))
        } else { None };
        if files.is_empty() { return Err("Imported SSH key is empty.".into()); }
        let mut collision = false;
        for (path, _) in &files { collision |= import_target_exists(path)?; }
        if collision { continue; }
        publish_import_material(config_root, secret_vault, lock, &files, created)?;
        return Ok((private_ref, public_ref));
    }
    Err("Cannot allocate a unique imported SSH key filename.".to_string())
}

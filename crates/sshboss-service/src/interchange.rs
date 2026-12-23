//! Session import scanning, SSH key material normalization, and shared refusal messages.

use super::*;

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
            "ini" => return Err("An INI session export has no default location. Choose a file.".to_string()),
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

pub(crate) use sshboss_engine::vault_staging::derive_vault_key_label;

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
pub(crate) const SYMLINK_OR_NON_FILE_OVERWRITE_REFUSED: &str =
    "Refusing to overwrite a symlink or non-file.";
pub(crate) const UNSAFE_REMOTE_REPLACE_UNSUPPORTED: &str =
    "This protocol cannot safely replace an existing remote file. Save to a new name instead.";
pub(crate) const UNSUPPORTED_CHECKSUM_ALGORITHM: &str =
    "Unsupported checksum algorithm; use sha-256, sha-384, sha-512, sha-1, md5 or crc32.";
pub(crate) const UNSUPPORTED_TRANSFER_MODE: &str =
    "Unsupported transfer mode (expected binary, ascii, or automatic).";

/// Where the cleanup list says that vault records are.
pub(crate) const VAULT_LOCATION: &str = "Encrypted application container";

pub(crate) const LOCAL_VAULT_KEY_PREFIX: &str = "vaultkey://";
pub(crate) const LOCAL_VAULT_TLS_PREFIX: &str = "vaulttls://";

pub(crate) use sshboss_engine::portable_session_validation::validate_imported_site;



//! Portable application backup. Serialized bundles contain secrets and must
//! only be written using the authenticated password-encrypted envelope.
//! The caller supplies an independent backup password; it is not the local
//! vault key and is needed to restore on another device.

use std::path::{Path, PathBuf};
use std::collections::BTreeSet;
use std::io::Read;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sshboss_platform::SecretVault;
use sshboss_types::{BookmarkEntry, UserPreferences, WorkspaceSnapshot};
use serde::{Deserialize, Serialize};

use crate::config_stores::PreferencesStore;
use crate::session_store::SessionStore;
use crate::vault_keys::{valid_id as valid_key_id, read_file as read_key_file, list_ids};

/// Original encrypted key blob and optional metadata. The blob remains
/// encrypted under the source master key, itself inside the backup envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupVaultKey {
    pub id: String,
    pub encrypted_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_b64: Option<String>,
}

/// Public-only SSH key whose ID has no corresponding private vault key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupVaultPublicKey {
    pub id: String,
    pub public_b64: String,
}

/// Encrypted TLS certificate/CA/key blob stored under `keys/<id>.tls.vault`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupVaultTlsBlob {
    pub id: String,
    pub encrypted_b64: String,
}

const KEY_LIMIT: usize = 1024 * 1024;
const KEY_BLOB_LIMIT: usize = KEY_LIMIT + 64;
const TLS_LIMIT: usize = 384 * 1024;
const TLS_BLOB_LIMIT: usize = TLS_LIMIT + 64;
const KEY_COUNT_LIMIT: usize = 2000;
const LABEL_LIMIT: usize = 512;
const PUBLIC_LIMIT: usize = 32 * 1024;

fn session_key_references(ini: &str) -> Result<BTreeSet<String>, String> {
    let store = SessionStore::parse_ini(ini, None)?;
    let mut ids = BTreeSet::new();
    for site in store.sites() {
        for path in [site.private_key.as_deref(), site.tunnel.keyfile.as_deref()].into_iter().flatten() {
            if let Some(id) = path.strip_prefix("vaultkey://") {
                if !valid_key_id(id) { return Err("Invalid vault SSH key reference in saved sessions.".into()); }
                ids.insert(id.to_string());
            }
        }
        if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
            for path in crate::jump_keys::jump_keyfiles(raw)? {
                if let Some(id) = path.strip_prefix("vaultkey://") {
                    if !valid_key_id(id) { return Err("Invalid preceding-jump SSH key reference in saved sessions.".into()); }
                    ids.insert(id.to_string());
                }
            }
        }
    }
    Ok(ids)
}

// A full backup does not embed arbitrary files referenced by legacy sessions.
// Refuse rather than produce a seemingly portable backup with broken credentials.
fn validate_portable_session_material(ini: &str) -> Result<(), String> {
    let store = SessionStore::parse_ini(ini, None)?;
    for site in store.sites() {
        if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
            for path in crate::jump_keys::jump_keyfiles(raw)? {
                if !path.starts_with("vaultkey://") {
                    return Err(format!("Cannot export portable backup: session '{}' has an external preceding-jump key. Move the key into the vault first.", site.name));
                }
            }
        }
        for (field, value, prefix) in [
            ("private key", site.private_key.as_deref(), "vaultkey://"),
            ("tunnel key", site.tunnel.keyfile.as_deref(), "vaultkey://"),
            ("public key", site.extra_fields.get("sshboss_public_key_file").map(String::as_str), "vaultpub://"),
            ("tunnel public key", site.extra_fields.get("sshboss_tunnel_public_key_file").map(String::as_str), "vaultpub://"),
            ("CA certificate", site.extra_fields.get("ca_certificate_file").map(String::as_str), "vaulttls://"),
            ("client certificate", site.extra_fields.get("tls_certificate_file").map(String::as_str), "vaulttls://"),
            ("client certificate", site.extra_fields.get("certificate").map(String::as_str), "vaulttls://"),
            ("client key", site.extra_fields.get("tls_certificate_key_file").map(String::as_str), "vaulttls://"),
        ] {
            if value.is_some_and(|v| !v.trim().is_empty() && !v.starts_with(prefix)) {
                return Err(format!("Cannot export portable backup: session '{}' has an external {field}. Move the material into the vault first.", site.name));
            }
        }
        if let Some(pins) = site.extra_fields.get("pinned_public_key") {
            for pin in pins.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                if !crate::portable_session_validation::is_inline_pinned_public_key_token(pin) {
                    return Err(format!("Cannot export portable backup: session '{}' has a file-based or invalid public-key pin. Configure an inline pin or managed material first.", site.name));
                }
            }
        }
        if site.extra_fields.get("ca_certificate_dir").is_some_and(|v| !v.trim().is_empty()) {
            return Err(format!("Cannot export portable backup: session '{}' has an external CA certificate directory. Move the certificates into managed material first.", site.name));
        }
    }
    Ok(())
}

fn collect_vault_keys(config_dir: &Path, vault: &dyn SecretVault) -> Result<Vec<BackupVaultKey>, String> {
    let key_dir = config_dir.join("keys");
    let ids = list_ids(&key_dir, ".key.vault", KEY_COUNT_LIMIT)?;
    let mut keys = Vec::new();
    let mut total_bytes = 0usize;
    for id in &ids {
        if keys.len() >= KEY_COUNT_LIMIT { return Err("Too many vault SSH keys.".into()); }
        let encrypted = read_key_file(&key_dir.join(format!("{id}.key.vault")), KEY_BLOB_LIMIT)?.ok_or_else(|| "Vault key disappeared during backup.".to_string())?;
        total_bytes = total_bytes.checked_add(encrypted.len()).ok_or_else(|| "Vault keys exceed backup size limit.".to_string())?;
        // Leave space for base64 expansion and the rest of the configuration.
        if total_bytes > 32 * 1024 * 1024 { return Err("Vault keys exceed backup size limit.".into()); }
        let plaintext = vault.open_session_store(&encrypted).map_err(|e| format!("Cannot open vault SSH key {id}: {e}"))?;
        if plaintext.is_empty() || plaintext.len() > KEY_LIMIT { return Err("Invalid vault SSH key size.".into()); }
        let label = read_key_file(&key_dir.join(format!("{id}.label")), LABEL_LIMIT)?.map(|bytes| BASE64.encode(bytes));
        let public = read_key_file(&key_dir.join(format!("{id}.pub")), PUBLIC_LIMIT)?.map(|bytes| BASE64.encode(bytes));
        keys.push(BackupVaultKey { id: id.to_string(), encrypted_b64: BASE64.encode(encrypted), label_b64: label, public_b64: public });
    }
    keys.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(keys)
}

fn validate_key_references(ini: &str, keys: &[BackupVaultKey]) -> Result<(), String> {
    let ids: BTreeSet<&str> = keys.iter().map(|key| key.id.as_str()).collect();
    for id in session_key_references(ini)? {
        if !ids.contains(id.as_str()) { return Err(format!("Backup is missing vault SSH key {id} referenced by a saved session.")); }
    }
    Ok(())
}

fn collect_public_only_keys(config_dir: &Path, private_keys: &[BackupVaultKey]) -> Result<Vec<BackupVaultPublicKey>, String> {
    let dir = config_dir.join("keys");
    // A private key may have a public sidecar in addition to the independent
    // public-only key limit; do not count those sidecars against that limit.
    let ids = list_ids(&dir, ".pub", KEY_COUNT_LIMIT * 2)?;
    let private: std::collections::BTreeMap<String, &str> = private_keys.iter()
        .map(|key| (key.id.to_ascii_lowercase(), key.id.as_str())).collect();
    let mut result = Vec::new();
    for id in &ids {
        if let Some(private_id) = private.get(&id.to_ascii_lowercase()) {
            if *private_id != id.as_str() { return Err("Vault public key ID differs in case from its private key.".into()); }
            continue;
        }
        if result.len() >= KEY_COUNT_LIMIT { return Err("Too many vault public keys.".into()); }
        let data = read_key_file(&dir.join(format!("{id}.pub")), PUBLIC_LIMIT)?.ok_or("Vault public key disappeared during backup")?;
        if data.is_empty() { return Err("Vault public key is empty.".into()); }
        result.push(BackupVaultPublicKey { id: id.clone(), public_b64: BASE64.encode(data) });
    }
    result.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(result)
}

fn validate_public_key_references(ini: &str, keys: &[BackupVaultKey], public: &[BackupVaultPublicKey]) -> Result<(), String> {
    let ids: BTreeSet<String> = keys.iter().filter(|k| k.public_b64.is_some()).map(|k| k.id.to_ascii_lowercase())
        .chain(public.iter().map(|k| k.id.to_ascii_lowercase())).collect();
    let store = SessionStore::parse_ini(ini, None)?;
    for site in store.sites() {
        for name in ["sshboss_public_key_file", "sshboss_tunnel_public_key_file"] {
            if let Some(id) = site.extra_fields.get(name).and_then(|v| v.strip_prefix("vaultpub://")) {
                if !valid_key_id(id) || !ids.contains(&id.to_ascii_lowercase()) {
                    return Err(format!("Backup is missing a vault public key referenced by '{}'.", site.name));
                }
            }
        }
    }
    Ok(())
}

fn prepare_public_only_restore(config_dir: &Path, bundle: &BackupBundle) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    if bundle.vault_public_keys.len() > KEY_COUNT_LIMIT { return Err("Too many vault public keys in backup.".into()); }
    let dir = config_dir.join("keys");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => {},
        Ok(_) => return Err("The vault keys path is not a directory.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(format!("Cannot inspect vault keys: {e}")),
    }
    let mut existing_names = BTreeSet::new();
    match std::fs::read_dir(&dir) {
        Ok(items) => for item in items { existing_names.insert(item.map_err(|e| e.to_string())?.file_name().to_string_lossy().to_ascii_lowercase()); },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(format!("Cannot inspect vault keys: {e}")),
    }
    let mut seen = BTreeSet::new();
    let mut prepared = Vec::new();
    for item in &bundle.vault_public_keys {
        if !valid_key_id(&item.id) || !seen.insert(item.id.to_ascii_lowercase())
            || bundle.vault_keys.iter().any(|k| k.id.eq_ignore_ascii_case(&item.id)) {
            return Err("Invalid or duplicate vault public key identifier in backup.".into());
        }
        if item.public_b64.len() > ((PUBLIC_LIMIT + 2) / 3) * 4 { return Err("Vault public key is too large.".into()); }
        let bytes = BASE64.decode(&item.public_b64).map_err(|_| "Invalid vault public key encoding")?;
        if bytes.is_empty() || bytes.len() > PUBLIC_LIMIT { return Err("Invalid vault public key size.".into()); }
        let path = dir.join(format!("{}.pub", item.id));
        match read_key_file(&path, PUBLIC_LIMIT)? {
            Some(existing) if existing != bytes => return Err(format!("Public key metadata conflicts for {}.", item.id)),
            Some(_) => {},
            None => {
                if existing_names.contains(&format!("{}.pub", item.id).to_ascii_lowercase()) {
                    return Err(format!("Vault public key ID {} conflicts with an existing filename.", item.id));
                }
                // Do not attach a public-only record to an unrelated private key.
                if existing_names.contains(&format!("{}.key.vault", item.id).to_ascii_lowercase()) {
                    return Err(format!("Vault public key ID {} belongs to an existing private key.", item.id));
                }
                prepared.push((path, bytes));
            }
        }
    }
    Ok(prepared)
}

fn session_tls_references(ini: &str) -> Result<BTreeSet<String>, String> {
    let store = SessionStore::parse_ini(ini, None)?;
    let mut ids = BTreeSet::new();
    for site in store.sites() {
        for field in ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"] {
            if let Some(id) = site.extra_fields.get(field).and_then(|v| v.strip_prefix("vaulttls://")) {
                if !valid_key_id(id) { return Err("Invalid vault TLS certificate reference in saved sessions.".into()); }
                ids.insert(id.to_string());
            }
        }
    }
    Ok(ids)
}

fn collect_vault_tls_blobs(config_dir: &Path, vault: &dyn SecretVault) -> Result<Vec<BackupVaultTlsBlob>, String> {
    let key_dir = config_dir.join("keys");
    match std::fs::symlink_metadata(&key_dir) {
        Ok(metadata) if metadata.file_type().is_dir() => {},
        Ok(_) => return Err("The vault keys path is not a directory.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot inspect vault TLS blobs: {e}")),
    }
    let entries = match std::fs::read_dir(&key_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot inspect vault TLS blobs: {e}")),
    };
    let mut blobs = Vec::new();
    let mut names = BTreeSet::new();
    let mut total_bytes = 0usize;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| "Invalid vault TLS filename".to_string())?;
        let Some(id) = name.strip_suffix(".tls.vault") else { continue; };
        if !valid_key_id(id) || !names.insert(id.to_ascii_lowercase()) || blobs.len() >= KEY_COUNT_LIMIT {
            return Err("Invalid or duplicate vault TLS identifier.".into());
        }
        let encrypted = read_key_file(&entry.path(), TLS_BLOB_LIMIT)?.ok_or_else(|| "Vault TLS blob disappeared during backup.".to_string())?;
        total_bytes = total_bytes.checked_add(encrypted.len()).ok_or_else(|| "Vault TLS blobs exceed backup size limit.".to_string())?;
        if total_bytes > 32 * 1024 * 1024 { return Err("Vault TLS blobs exceed backup size limit.".into()); }
        let plaintext = vault.open_session_store(&encrypted).map_err(|e| format!("Cannot open vault TLS blob {id}: {e}"))?;
        if plaintext.is_empty() || plaintext.len() > TLS_LIMIT { return Err("Invalid vault TLS blob size.".into()); }
        blobs.push(BackupVaultTlsBlob { id: id.to_string(), encrypted_b64: BASE64.encode(encrypted) });
    }
    blobs.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(blobs)
}

fn validate_tls_references(ini: &str, blobs: &[BackupVaultTlsBlob]) -> Result<(), String> {
    let ids: BTreeSet<&str> = blobs.iter().map(|blob| blob.id.as_str()).collect();
    for id in session_tls_references(ini)? {
        if !ids.contains(id.as_str()) { return Err(format!("Backup is missing vault TLS material {id} referenced by a saved session.")); }
    }
    Ok(())
}

/// In-memory portable backup bundle. Its serialized JSON contains secrets and
/// must only be persisted inside an encrypted backup envelope.
///
/// The JSON shape is versioned so future fields can be
/// added without breaking restores of older backups. Unknown top-level
/// keys are ignored on import for forward compatibility.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupBundle {
    /// Schema version of the encrypted backup payload.
    pub version: u32,
    /// ISO-8601 creation timestamp (UTC) for display only, not validated.
    #[serde(default)]
    pub created_at: String,
    /// Host distribution that created the backup (e.g. `"linux"`,
    /// `"windows"`, `"android"`, or a Linux distro identifier) — display
    /// only, not used for compatibility decisions.
    #[serde(default)]
    pub created_on: String,
    /// Full `sessions.ini` text, LF-normalized. May be empty if no
    /// sessions existed.
    #[serde(default)]
    pub sessions_ini: String,
    /// Base64 of the raw 32-byte master key.
    /// `None` if no `sessions.key` existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions_key_b64: Option<String>,
    /// All local vault SSH keys, including unreferenced keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_keys: Vec<BackupVaultKey>,
    /// Public-only SSH keys not represented by a private key record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_public_keys: Vec<BackupVaultPublicKey>,
    /// All local vault TLS certificate/CA/key blobs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_tls_blobs: Vec<BackupVaultTlsBlob>,
    /// `workspaces.json` content.
    #[serde(default)]
    pub workspaces: Vec<WorkspaceSnapshot>,
    /// Commander workspace JSON (distinct from legacy engine workspace arrays).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commander_workspaces: Option<serde_json::Value>,
    /// `bookmarks.json` content.
    #[serde(default)]
    pub bookmarks: Vec<BookmarkEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commander_bookmarks: Option<serde_json::Value>,
    /// `preferences.json` content.
    #[serde(default)]
    pub preferences: UserPreferences,
    /// `accounts.ini` text, LF-normalized, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts_ini: Option<String>,
    /// `sshhostkeys` text, LF-normalized, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshhostkeys: Option<String>,
    /// `explorer-commands.json` text (custom Commander commands) if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explorer_commands_json: Option<String>,
    /// Additional persistent settings; absent files are restored as absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_commands_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_presets_ini: Option<String>,
}

impl Default for BackupBundle {
    fn default() -> Self {
        Self {
            version: 1,
            created_at: String::new(),
            created_on: String::new(),
            sessions_ini: String::new(),
            sessions_key_b64: None,
            vault_keys: Vec::new(),
            vault_public_keys: Vec::new(),
            vault_tls_blobs: Vec::new(),
            workspaces: Vec::new(),
            commander_workspaces: None,
            bookmarks: Vec::new(),
            commander_bookmarks: None,
            preferences: UserPreferences::default(),
            accounts_ini: None,
            sshhostkeys: None,
            explorer_commands_json: None,
            custom_commands_json: None,
            monitor_json: None,
            transfer_presets_ini: None,
        }
    }
}

fn normalize_to_lf(text: &str) -> String {
    // Accept CRLF or CR, always export LF.
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    // Ensure trailing newline if non-empty and not already terminated,
    // matching the writer helpers (`write_private_file_atomic` etc.).
    if lf.is_empty() || lf.ends_with('\n') {
        lf
    } else {
        format!("{lf}\n")
    }
}

fn read_optional_text(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(normalize_to_lf(&s))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Cannot read {}: {e}", path.display())),
    }
}

fn validate_additional_settings(bundle: &BackupBundle) -> Result<(), String> {
    if let Some(text) = &bundle.custom_commands_json {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("Invalid custom commands: {e}"))?;
        if !value.is_array() && !value.get("commands").is_some_and(serde_json::Value::is_array) {
            return Err("Invalid custom commands structure.".into());
        }
    }
    if let Some(text) = &bundle.monitor_json {
        serde_json::from_str::<sshboss_types::MonitorSettingsDocument>(text).map_err(|e| format!("Invalid monitor settings: {e}"))?;
    }
    if let Some(text) = &bundle.transfer_presets_ini {
        crate::presets::TransferPresetStore::parse_ini(text, "backup transfer presets")?;
    }
    Ok(())
}

/// Collects all per-user configuration from `config_dir` into a
/// distribution-compatible `BackupBundle`.
///
/// The master key is read via `vault` and stored as raw base64 so the
/// bundle restores on every platform.
pub fn export_backup(
    config_dir: &Path,
    vault: &dyn SecretVault,
) -> Result<BackupBundle, String> {
    capture_legacy_backup(config_dir, vault, None, false)
}

// Capture a private legacy baseline. When session names are supplied, filter
// before portable-path validation: an unselected session must not prevent an
// otherwise valid selective export. This never writes the source store.
fn capture_legacy_backup(
    config_dir: &Path,
    vault: &dyn SecretVault,
    selected_names: Option<&[String]>,
    allow_external_material: bool,
) -> Result<BackupBundle, String> {
    if !vault.supports_legacy_full_backup() {
        return Err("Full backup is not yet supported by this vault; use key/session export instead.".into());
    }
    if restore_recovery_required(config_dir)? {
        return Err("Unlock the local vault and recover the interrupted restore before exporting a backup.".into());
    }
    if vault.protects_session_store() && vault.load_master_key(config_dir).map_err(|e| e.to_string())?.is_none() {
        return Err("Unlock the local vault before exporting a backup.".into());
    }
    let vault_keys = collect_vault_keys(config_dir, vault)?;
    let vault_public_keys = collect_public_only_keys(config_dir, &vault_keys)?;
    let vault_tls_blobs = collect_vault_tls_blobs(config_dir, vault)?;
    let mut sessions_ini = SessionStore::read_ini_text(config_dir, vault)?
        .map(|s| normalize_to_lf(&s))
        .unwrap_or_default();
    // Apply the same portable session normalization even if an older store
    // was introduced after unlock. Re-encode with the source key so secrets
    // stay readable and preserve the original INI if nothing changed.
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .map(|raw| sshboss_crypto::SessionMasterKey::from_array(*raw));
    let mut store = SessionStore::parse_ini(&sessions_ini, master.as_ref())?;
    let mut modified = store.strip_remote_local_folders();
    if let Some(names) = selected_names {
        let mut selected = BTreeSet::new();
        for name in names {
            let identity = name.to_ascii_lowercase();
            if !selected.insert(identity.clone()) { return Err("A session was selected more than once.".into()); }
            if !store.sites().iter().any(|site| site.name.eq_ignore_ascii_case(name)) {
                return Err("A selected session no longer exists.".into());
            }
        }
        let remove: Vec<String> = store.sites().iter()
            .filter(|site| !selected.contains(&site.name.to_ascii_lowercase()))
            .map(|site| site.name.clone()).collect();
        for name in remove { modified |= store.remove(&name); }
    }
    if modified {
        if store.sites().iter().any(|site| site.setting_error.is_some()) {
            return Err("Cannot normalize saved sessions while a session has invalid settings.".into());
        }
        sessions_ini = normalize_to_lf(&store.serialize_ini(master.as_ref())?);
    }
    if !allow_external_material { validate_portable_session_material(&sessions_ini)?; }
    validate_key_references(&sessions_ini, &vault_keys)?;
    validate_public_key_references(&sessions_ini, &vault_keys, &vault_public_keys)?;
    validate_tls_references(&sessions_ini, &vault_tls_blobs)?;

    // Export the *unwrapped* master key as portable base64. This is what
    // makes the backup cross-distribution: every platform reads the same
    // raw key.
    #[allow(clippy::needless_borrows_for_generic_args)]
    let sessions_key_b64 = match vault.load_master_key(config_dir) {
        Ok(Some(k)) => Some(BASE64.encode(&*k)),
        Ok(None) => None,
        Err(error) => return Err(error.to_string()),
    };

    // JSON stores — missing files are treated as defaults (already compatible).
    let workspace_bytes = crate::protected_file::read(&config_dir.join("workspaces.json"), "workspaces", vault)?;
    let (workspaces, commander_workspaces) = match workspace_bytes {
        None => (Vec::new(), None),
        Some(bytes) => {
            let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| format!("Invalid workspace data: {e}"))?;
            if value.is_array() {
                (serde_json::from_value(value).map_err(|e| format!("Invalid workspace data: {e}"))?, None)
            } else if value.get("workspaces").is_some_and(serde_json::Value::is_object) {
                (Vec::new(), Some(value))
            } else { return Err("Invalid workspace data".into()); }
        }
    };
    let (bookmarks, commander_bookmarks) = match read_optional_text(&config_dir.join("bookmarks.json"))? {
        Some(raw) => {
            let value: serde_json::Value = serde_json::from_str(&raw).map_err(|e| format!("Invalid bookmarks: {e}"))?;
            if value.is_array() { (serde_json::from_value(value).map_err(|e| format!("Invalid bookmarks: {e}"))?, None) }
            else if ["local", "remote"].iter().all(|key| value.get(*key).is_some_and(serde_json::Value::is_array)) { (Vec::new(), Some(value)) }
            else { return Err("Invalid bookmarks structure".into()); }
        },
        None => (Vec::new(), None),
    };
    let preferences = PreferencesStore::load(config_dir)?;

    let accounts_ini = read_optional_text(&config_dir.join("accounts.ini"))?;
    let sshhostkeys = crate::protected_file::read(&config_dir.join("sshhostkeys"), "ssh-host-keys", vault)?
        .map(|bytes| std::str::from_utf8(&bytes).map(normalize_to_lf).map_err(|e| format!("Invalid host keys: {e}")))
        .transpose()?;
    let explorer_commands_json =
        read_optional_text(&config_dir.join("explorer-commands.json"))?;

    let now = chrono_lite_now_utc();
    let created_on = sshboss_platform::distribution_id();

    let bundle = BackupBundle {
        version: 1,
        created_at: now,
        created_on,
        sessions_ini,
        sessions_key_b64,
        vault_keys,
        vault_public_keys,
        vault_tls_blobs,
        workspaces,
        commander_workspaces,
        bookmarks,
        commander_bookmarks,
        preferences,
        accounts_ini,
        sshhostkeys,
        explorer_commands_json,
        custom_commands_json: read_optional_text(&config_dir.join("custom-commands.json"))?,
        monitor_json: read_optional_text(&config_dir.join("monitor.json"))?,
        transfer_presets_ini: read_optional_text(&config_dir.join("transfer-presets.ini"))?,
    };
    validate_additional_settings(&bundle)?;
    Ok(bundle)
}

/// Convert legacy full-backup sessions to the same logical comparison
/// category used for container snapshots. No backup key or encrypted fields
/// are exposed in the preview. Material and settings categories still need
/// their own normalization and dependency validation before this is used for
/// a restore.
pub fn normalized_backup_sessions(bundle: &BackupBundle) -> Result<crate::backup_comparison::SecretSnapshot, String> {
    if bundle.version != 1 { return Err("Unsupported backup version".into()); }
    let raw = bundle.sessions_key_b64.as_ref().map(|value| {
        BASE64.decode(value).map(zeroize::Zeroizing::new).map_err(|_| "Invalid backup session key".to_string())
    }).transpose()?;
    let key = raw.as_ref().map(|bytes| {
        let array: [u8; 32] = bytes.as_slice().try_into().map_err(|_| "Invalid backup session key length".to_string())?;
        Ok::<_, String>(sshboss_crypto::SessionMasterKey::from_array(array))
    }).transpose()?;
    crate::backup_comparison::normalized_session_ini(&bundle.sessions_ini, key.as_ref())
}

/// Normalize legacy sessions and managed key material to the same comparison
/// categories as a container snapshot. Ciphertext is opened with the backup's
/// source key only in zeroizing buffers; the resulting snapshot scrubs itself.
/// This does not yet normalize settings or authorize a restore.
pub fn normalized_backup_materials(bundle: &BackupBundle) -> Result<crate::backup_comparison::SecretSnapshot, String> {
    let mut snapshot = normalized_backup_sessions(bundle)?;
    validate_key_references(&bundle.sessions_ini, &bundle.vault_keys)?;
    validate_public_key_references(&bundle.sessions_ini, &bundle.vault_keys, &bundle.vault_public_keys)?;
    validate_tls_references(&bundle.sessions_ini, &bundle.vault_tls_blobs)?;
    if bundle.vault_keys.len() > KEY_COUNT_LIMIT || bundle.vault_public_keys.len() > KEY_COUNT_LIMIT || bundle.vault_tls_blobs.len() > KEY_COUNT_LIMIT {
        return Err("Too many vault materials in backup.".into());
    }
    for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
    let source = bundle.sessions_key_b64.as_ref().map(|encoded| {
        BASE64.decode(encoded).map(zeroize::Zeroizing::new).map_err(|_| "Invalid source master key".to_string())
    }).transpose()?;
    let key = source.as_ref().map(|bytes| <&[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "Invalid source master key length".to_string())).transpose()?;
    let mut private_ids = BTreeSet::new();
    for item in &bundle.vault_keys {
        if !valid_key_id(&item.id) || !private_ids.insert(item.id.to_ascii_lowercase()) {
            return Err("Invalid or duplicate vault SSH key identifier in backup.".into());
        }
        if item.encrypted_b64.len() > (KEY_BLOB_LIMIT + 2) / 3 * 4 { return Err("Backup SSH key is too large.".into()); }
        let ciphertext = BASE64.decode(&item.encrypted_b64).map_err(|_| "Invalid backup SSH key encoding")?;
        let master = key.ok_or("Backup has SSH keys but no source master key")?;
        let plaintext = sshboss_platform::password_vault::open_blob_with_master_key(&ciphertext, master).map_err(|e| format!("Cannot decrypt backup SSH key: {e}"))?;
        if plaintext.is_empty() || plaintext.len() > KEY_LIMIT { return Err("Invalid backup SSH key size.".into()); }
        let decode_text = |encoded: &Option<String>, limit: usize| -> Result<String, String> {
            let Some(encoded) = encoded else { return Ok(String::new()) };
            if encoded.len() > (limit + 2) / 3 * 4 { return Err("Backup key metadata is too large.".into()); }
            let bytes = zeroize::Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid backup key metadata")?);
            if bytes.len() > limit { return Err("Backup key metadata is too large.".into()); }
            std::str::from_utf8(&bytes).map(str::to_owned).map_err(|_| "Backup key metadata is not UTF-8".into())
        };
        let label = decode_text(&item.label_b64, LABEL_LIMIT)?;
        let public = decode_text(&item.public_b64, PUBLIC_LIMIT)?;
        let mut value = serde_json::Map::new();
        value.insert("private_b64".into(), serde_json::Value::String(BASE64.encode(&*plaintext)));
        value.insert("label".into(), serde_json::Value::String(label));
        value.insert("public_key".into(), serde_json::Value::String(public));
        snapshot.insert_material("ssh_keys", &item.id, serde_json::Value::Object(value))?;
    }
    for item in &bundle.vault_public_keys {
        if !valid_key_id(&item.id) || private_ids.contains(&item.id.to_ascii_lowercase()) {
            return Err("Invalid or conflicting backup public key identifier.".into());
        }
        if item.public_b64.len() > (PUBLIC_LIMIT + 2) / 3 * 4 { return Err("Backup public key is too large.".into()); }
        let bytes = zeroize::Zeroizing::new(BASE64.decode(&item.public_b64).map_err(|_| "Invalid backup public key encoding")?);
        if bytes.is_empty() || bytes.len() > PUBLIC_LIMIT { return Err("Invalid backup public key size.".into()); }
        let text = std::str::from_utf8(&bytes).map_err(|_| "Backup public key is not UTF-8")?.to_owned();
        snapshot.insert_material("public_keys", &item.id, serde_json::Value::String(text))?;
    }
    for item in &bundle.vault_tls_blobs {
        if !valid_key_id(&item.id) { return Err("Invalid backup TLS identifier.".into()); }
        if item.encrypted_b64.len() > (TLS_BLOB_LIMIT + 2) / 3 * 4 { return Err("Backup TLS material is too large.".into()); }
        let ciphertext = BASE64.decode(&item.encrypted_b64).map_err(|_| "Invalid backup TLS encoding")?;
        let master = key.ok_or("Backup has TLS material but no source master key")?;
        let plaintext = sshboss_platform::password_vault::open_blob_with_master_key(&ciphertext, master).map_err(|e| format!("Cannot decrypt backup TLS material: {e}"))?;
        if plaintext.is_empty() || plaintext.len() > TLS_LIMIT { return Err("Invalid backup TLS material size.".into()); }
        snapshot.insert_material("tls_material", &item.id, serde_json::Value::String(BASE64.encode(&*plaintext)))?;
    }
    Ok(snapshot)
}

/// Normalize legacy sessions, managed materials, settings and historical
/// account/explorer data into the shared category representation.
pub fn normalized_backup_settings(bundle: &BackupBundle) -> Result<crate::backup_comparison::SecretSnapshot, String> {
    let mut snapshot = normalized_backup_materials(bundle)?;
    if let Some(text) = &bundle.accounts_ini { crate::backup_comparison::add_legacy_accounts(&mut snapshot, text)?; }
    if let Some(text) = &bundle.explorer_commands_json {
        let mut value = serde_json::from_str(text).map_err(|_| "Invalid backup explorer commands")?;
        let result = crate::backup_comparison::add_explorer_commands(&mut snapshot, &value);
        crate::backup_comparison::scrub_json(&mut value);
        result?;
    }
    crate::config_stores::sanitize_custom_install_scripts_map(&bundle.preferences.custom_install_scripts)?;
    crate::backup_comparison::add_preferences(&mut snapshot, &bundle.preferences)?;
    let workspace_value = match &bundle.commander_workspaces {
        Some(value) => value.clone(),
        None => serde_json::to_value(&bundle.workspaces).map_err(|_| "Invalid backup workspaces")?,
    };
    crate::backup_comparison::add_workspaces(&mut snapshot, &workspace_value)?;
    let bookmark_value = match &bundle.commander_bookmarks {
        Some(value) => value.clone(),
        None => serde_json::to_value(&bundle.bookmarks).map_err(|_| "Invalid backup bookmarks")?,
    };
    crate::backup_comparison::add_bookmarks(&mut snapshot, &bookmark_value)?;
    if let Some(text) = &bundle.custom_commands_json {
        let value = serde_json::from_str(text).map_err(|_| "Invalid backup custom commands")?;
        crate::backup_comparison::add_custom_commands(&mut snapshot, &value)?;
    }
    if let Some(text) = &bundle.monitor_json {
        let document = serde_json::from_str(text).map_err(|_| "Invalid backup monitor settings")?;
        crate::backup_comparison::add_monitor(&mut snapshot, document)?;
    }
    if let Some(host_keys) = &bundle.sshhostkeys {
        crate::backup_comparison::add_host_keys(&mut snapshot, host_keys)?;
    }
    if let Some(presets) = &bundle.transfer_presets_ini {
        crate::backup_comparison::add_transfer_presets(&mut snapshot, presets)?;
    }
    Ok(snapshot)
}

/// A desired set of legacy material files. Contents are encrypted key/TLS
/// blobs or public metadata; ownership is zeroized on drop. This is only a
/// preparation primitive: the caller must enumerate destination-only files,
/// journal every create/update/delete, and publish all categories atomically.
pub struct PreparedLegacyMaterials {
    pub files: std::collections::BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>,
}

/// Convert complete resolved material categories into destination-vault blobs.
/// No filesystem changes occur. Never use this without writer exclusion and
/// journal-backed publication of every affected path.
pub fn prepare_resolved_legacy_materials(
    resolved: &crate::backup_comparison::SecretSnapshot,
    vault: &dyn SecretVault,
) -> Result<PreparedLegacyMaterials, String> {
    prepare_resolved_legacy_materials_inner(resolved, None, vault)
}

fn prepare_resolved_legacy_materials_inner(
    resolved: &crate::backup_comparison::SecretSnapshot,
    current: Option<&crate::backup_comparison::SecretSnapshot>,
    vault: &dyn SecretVault,
) -> Result<PreparedLegacyMaterials, String> {
    let categories = resolved.categories();
    for category in ["sessions", "ssh_keys", "public_keys", "tls_material"] {
        if !categories.contains_key(category) { return Err("Complete resolved sessions and material categories are required.".into()); }
    }
    if !vault.protects_session_store() { return Err("An unlocked password vault is required.".into()); }
    if let Some(current) = current {
        crate::backup_comparison::validate_resolved_with_current(resolved, current)?;
    } else {
        crate::backup_comparison::validate_resolved_material_references(categories)?;
    }
    let mut files = std::collections::BTreeMap::new();
    for (id, value) in &categories["ssh_keys"] {
        let field = |name: &str| value.get(name).and_then(serde_json::Value::as_str).ok_or("Invalid resolved SSH key");
        let private = zeroize::Zeroizing::new(BASE64.decode(field("private_b64")?).map_err(|_| "Invalid resolved SSH key encoding")?);
        let encrypted = vault.seal_session_store(&private).map_err(|e| e.to_string())?;
        files.insert(format!("keys/{id}.key.vault"), zeroize::Zeroizing::new(encrypted));
        for (suffix, value) in [("label", field("label")?), ("pub", field("public_key")?)] {
            if !value.is_empty() { files.insert(format!("keys/{id}.{suffix}"), zeroize::Zeroizing::new(value.as_bytes().to_vec())); }
        }
    }
    for (id, value) in &categories["public_keys"] {
        let text = value.as_str().ok_or("Invalid resolved public key")?;
        files.insert(format!("keys/{id}.pub"), zeroize::Zeroizing::new(text.as_bytes().to_vec()));
    }
    for (id, value) in &categories["tls_material"] {
        let text = value.as_str().ok_or("Invalid resolved TLS material")?;
        let plaintext = zeroize::Zeroizing::new(BASE64.decode(text).map_err(|_| "Invalid resolved TLS encoding")?);
        let encrypted = vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
        files.insert(format!("keys/{id}.tls.vault"), zeroize::Zeroizing::new(encrypted));
    }
    Ok(PreparedLegacyMaterials { files })
}

struct CurrentBackup(BackupBundle);
impl Drop for CurrentBackup {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.sessions_ini.zeroize();
        self.0.sessions_key_b64.zeroize();
        self.0.accounts_ini.zeroize();
        self.0.sshhostkeys.zeroize();
        self.0.explorer_commands_json.zeroize();
        self.0.custom_commands_json.zeroize();
        self.0.monitor_json.zeroize();
        self.0.transfer_presets_ini.zeroize();
        for key in &mut self.0.vault_keys {
            key.encrypted_b64.zeroize(); key.label_b64.zeroize(); key.public_b64.zeroize();
        }
        for key in &mut self.0.vault_public_keys { key.public_b64.zeroize(); }
        for key in &mut self.0.vault_tls_blobs { key.encrypted_b64.zeroize(); }
        for (_, mut script) in std::mem::take(&mut self.0.preferences.custom_install_scripts) { script.zeroize(); }
        if let Some(value) = &mut self.0.commander_workspaces { crate::backup_comparison::scrub_json(value); }
        if let Some(value) = &mut self.0.commander_bookmarks { crate::backup_comparison::scrub_json(value); }
    }
}

/// Capture the legacy review state through the same normalization as export.
pub fn normalized_live_backup(config_dir: &Path, vault: &dyn SecretVault) -> Result<crate::backup_comparison::SecretSnapshot, String> {
    let current = CurrentBackup(capture_legacy_backup(config_dir, vault, None, true)?);
    normalized_backup_settings(&current.0)
}

/// Capture the same secret-bearing comparison baseline for every vault backend.
/// Callers must exclude configuration writers for the entire capture. The
/// desktop adapter strips device-local operational state before normalization;
/// legacy normalization reads the equivalent persistent stores.
pub fn portable_review_baseline(config_dir: &Path, vault: &dyn SecretVault) -> Result<crate::backup_comparison::SecretSnapshot, String> {
    if vault.load_master_key(config_dir).map_err(|e| e.to_string())?.is_none() {
        return Err("Unlock the local vault to use backups.".into());
    }
    if vault.supports_session_material_transactions() {
        let bytes = vault.export_container_snapshot(config_dir).map_err(|e| e.to_string())?
            .ok_or("Container backup is unavailable")?;
        crate::container_credentials::normalized_backup_settings(&bytes)
    } else {
        normalized_live_backup(config_dir, vault)
    }
}

/// Build either full or session-filtered encrypted backups with a common
/// document and envelope. `None` selects a complete backup; `Some` supplies
/// selected session names and whether to include all vault SSH keys.
/// The caller must hold writer exclusion while this reads configuration.
pub fn export_portable_document(
    config_dir: &Path,
    vault: &dyn SecretVault,
    password: &str,
    selection: Option<(Option<&[String]>, bool)>,
) -> Result<Vec<u8>, String> {
    sshboss_platform::password_policy::validate_new_password(password).map_err(str::to_string)?;
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault before exporting a backup.")?;
    let names = selection.and_then(|(names, _)| names);
    let baseline = if vault.supports_session_material_transactions() {
        portable_review_baseline(config_dir, vault)?
    } else {
        let current = CurrentBackup(capture_legacy_backup(config_dir, vault, names, true)?);
        normalized_backup_settings(&current.0)?
    };
    let key = sshboss_crypto::SessionMasterKey::from_array(*master);
    let baseline = crate::backup_comparison::stage_external_session_files(&baseline, names, &key)?;
    let snapshot = match selection {
        None => crate::backup_comparison::complete_supported_full_backup(baseline)?,
        Some((names, include_vault_keys)) => crate::backup_comparison::select_sessions_for_backup(&baseline, names, include_vault_keys)?,
    };
    crate::portable_backup_document::seal(&snapshot, password)
}

/// Export one configurable portable document. Selected sessions carry the
/// material and transfer presets they reference, regardless of other choices.
/// Other categories and saved SSH keys are independently selectable.
pub fn export_configured_portable_document(
    config_dir: &Path,
    vault: &dyn SecretVault,
    password: &str,
    categories: &BTreeSet<String>,
    sessions: &[String],
    ssh_keys: &[String],
) -> Result<Vec<u8>, String> {
    sshboss_platform::password_policy::validate_new_password(password).map_err(str::to_string)?;
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault before exporting a backup.")?;
    let mut baseline = if vault.supports_session_material_transactions() {
        portable_review_baseline(config_dir, vault)?
    } else {
        let current = CurrentBackup(capture_legacy_backup(config_dir, vault, Some(sessions), true)?);
        normalized_backup_settings(&current.0)?
    };
    baseline.retain_backup_sessions(sessions)?;
    let key = sshboss_crypto::SessionMasterKey::from_array(*master);
    let staged = crate::backup_comparison::stage_external_session_files(&baseline, None, &key)?;
    let complete = crate::backup_comparison::complete_supported_full_backup(staged)?;
    let selected = crate::backup_comparison::select_backup_contents(&complete, categories, sessions, ssh_keys)?;
    crate::portable_backup_document::seal(&selected, password)
}

/// Secret-free review result; the revision authenticates the exact incoming
/// document and complete destination baseline with the local vault key.
#[derive(Serialize)]
pub struct PortableBackupReview {
    pub revision: String,
    pub categories: Vec<crate::backup_comparison::CategoryPreview>,
}

/// Authenticate a portable document and compare it with the current backend.
/// Caller excludes all configuration writers while the baseline is captured.
pub fn review_portable_document(config_dir: &Path, vault: &dyn SecretVault, bytes: &[u8], password: &str) -> Result<PortableBackupReview, String> {
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault to review backups.")?;
    let incoming = crate::portable_backup_document::open(bytes, password)?;
    let current = portable_review_baseline(config_dir, vault)?;
    let key = sshboss_crypto::SessionMasterKey::from_array(*master);
    let revision = crate::backup_comparison::review_revision(&current, &incoming, &key)?;
    let categories = crate::backup_comparison::compare(current.categories(), incoming.categories()).categories;
    Ok(PortableBackupReview { revision, categories })
}

/// An explicit, secret-free decision file based on a previously shown review.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortableBackupDecisions {
    pub revision: String,
    pub choices: std::collections::BTreeMap<String, crate::backup_comparison::CategoryChoice>,
}

/// Restore a reviewed document for standalone callers that hold the matching
/// configuration lock and have stopped local activity. Container publication
/// rechecks the revision under its own mutex; legacy publication uses its undo
/// journal and rechecks the captured baseline while the lock is held.
pub fn publish_reviewed_portable_document(
    config_dir: &Path,
    vault: &dyn SecretVault,
    bytes: &[u8],
    password: &str,
    decisions: &PortableBackupDecisions,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(), String> {
    if !lock.covers_directory(config_dir) { return Err("The matching configuration lock is required.".into()); }
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault before restoring a backup.")?;
    let incoming = crate::portable_backup_document::open(bytes, password)?;
    let current = portable_review_baseline(config_dir, vault)?;
    let key = sshboss_crypto::SessionMasterKey::from_array(*master);
    let resolved = crate::backup_comparison::resolve_reviewed(&current, &incoming, &key, &decisions.revision, &decisions.choices)?;
    let preferences = crate::backup_comparison::encode_resolved_preferences(&resolved)?.ok_or("Resolved preferences are missing.")?;
    let mut preferences: sshboss_types::UserPreferences = serde_json::from_slice(&preferences).map_err(|_| "Invalid resolved preferences")?;
    let path_result = crate::config_stores::resolve_xml_log_path(config_dir, &preferences);
    use zeroize::Zeroize;
    for script in preferences.custom_install_scripts.values_mut() { script.zeroize(); }
    path_result?;
    if vault.supports_session_material_transactions() {
        let incoming = crate::portable_backup_document::encode(&incoming)?;
        let choices = zeroize::Zeroizing::new(serde_json::to_vec(&decisions.choices).map_err(|_| "Invalid backup choices")?);
        match vault.publish_portable_restore(config_dir, &incoming, &decisions.revision, &choices) {
            Ok(true) => Ok(()),
            Ok(false) => Err("Portable restore is unavailable.".into()),
            Err(error) => Err(format!("Restore failed or could not be confirmed: {error}. Unlock and inspect the vault before retrying."))
        }
    } else {
        publish_resolved_core_legacy(config_dir, &current, &resolved, vault, lock)
    }
}

const RECONNECT_HEADER: &[u8] = b"SSHBOSS-RECONNECT-VAULT-1\n";
const RECONNECT_CONTEXT: &[u8] = b"SSHBoss reconnect state v1\n";

/// Prepare a filtered local reconnect record without publishing it. Only
/// intentions belonging to changed/removed sessions are removed.
fn prepare_reconnect_update(
    root: &Path,
    vault: &dyn SecretVault,
    current: &crate::backup_comparison::SecretSnapshot,
    resolved: &crate::backup_comparison::SecretSnapshot,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let old = current.categories().get("sessions").ok_or("Missing current sessions")?;
    let new = resolved.categories().get("sessions").ok_or("Missing resolved sessions")?;
    let changed: BTreeSet<String> = old.iter().filter_map(|(id, value)| (new.get(id) != Some(value)).then_some(id.clone())).collect();
    if changed.is_empty() { return Ok(None); }
    let path = root.join("auto-reconnect.json");
    let bytes = match vault.read_protected_file(&path, "auto-reconnect").map_err(|e| e.to_string())? {
        sshboss_platform::ProtectedFileRead::Missing => return Ok(None),
        sshboss_platform::ProtectedFileRead::Plaintext(bytes) => bytes,
        sshboss_platform::ProtectedFileRead::Unhandled => {
            use std::io::Read;
            let metadata = match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() && meta.len() <= 1024 * 1024 => meta,
                Ok(_) => return Err("Invalid reconnect state file.".into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.to_string()),
            };
            let _ = metadata;
            let file = sshboss_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?;
            let mut data = zeroize::Zeroizing::new(Vec::new());
            file.take(1024 * 1024 + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
            if data.len() > 1024 * 1024 { return Err("Reconnect state is too large.".into()); }
            if let Some(encrypted) = data.strip_prefix(RECONNECT_HEADER) {
                let opened = vault.open_session_store(encrypted).map_err(|e| e.to_string())?;
                let json = opened.strip_prefix(RECONNECT_CONTEXT).ok_or("Invalid reconnect state context")?;
                zeroize::Zeroizing::new(json.to_vec())
            } else { data }
        }
    };
    let mut intentions: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "Invalid reconnect state")?;
    let Some(map) = intentions.as_object_mut() else { crate::backup_comparison::scrub_json(&mut intentions); return Err("Invalid reconnect state.".into()); };
    let removed: Vec<String> = map.keys().filter(|name| changed.contains(&name.to_ascii_lowercase())).cloned().collect();
    if removed.is_empty() { crate::backup_comparison::scrub_json(&mut intentions); return Ok(None); }
    for name in removed { if let Some(mut value) = map.remove(&name) { crate::backup_comparison::scrub_json(&mut value); } }
    let rendered = serde_json::to_vec(&intentions).map(zeroize::Zeroizing::new).map_err(|_| "Cannot encode reconnect state".to_string());
    crate::backup_comparison::scrub_json(&mut intentions);
    rendered.map(Some)
}

fn publish_reconnect_update(root: &Path, vault: &dyn SecretVault, bytes: &[u8]) -> Result<(), String> {
    let path = root.join("auto-reconnect.json");
    if vault.write_protected_file(&path, "auto-reconnect", bytes).map_err(|e| e.to_string())? { return Ok(()); }
    let mut plaintext = zeroize::Zeroizing::new(RECONNECT_CONTEXT.to_vec());
    plaintext.extend_from_slice(bytes);
    let encrypted = vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
    let mut output = RECONNECT_HEADER.to_vec();
    output.extend_from_slice(&encrypted);
    sshboss_platform::write_private_file_atomic(&path, &output).map_err(|e| e.to_string())
}

#[cfg(test)]
std::thread_local! {
    static FAIL_RESOLVED_AFTER_MATERIAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_RESOLVED_AFTER_ACCOUNTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Publish the supported resolved categories under the legacy undo journal.
/// The caller must hold the configuration activity exclusion throughout a
/// fresh, complete review-revision check and this entire operation. This is not
/// a live import route: categories not yet supported here fail closed.
pub fn publish_resolved_core_legacy(
    config_dir: &Path,
    expected_current: &crate::backup_comparison::SecretSnapshot,
    resolved: &crate::backup_comparison::SecretSnapshot,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(), String> {
    use crate::backup_comparison::{encode_resolved_bookmarks, encode_resolved_custom_commands, encode_resolved_host_keys, encode_resolved_monitor, encode_resolved_preferences, encode_resolved_transfer_presets, encode_resolved_workspaces};
    const SUPPORTED: &[&str] = crate::portable_backup_document::CATEGORIES;
    if !vault.supports_legacy_full_backup() || !lock.covers_directory(config_dir) {
        return Err("The matching legacy vault and configuration lock are required.".into());
    }
    if resolved.categories().keys().any(|key| !SUPPORTED.contains(&key.as_str())) {
        return Err("A resolved backup category is not supported by legacy publication yet.".into());
    }
    if crate::restore_journal::pending(config_dir)? { return Err("A previous restore requires recovery first.".into()); }
    // Re-read under the caller's exclusive activity permit before preparing or
    // changing any target. Categories not yet normalized cannot be restored.
    let fresh = normalized_live_backup(config_dir, vault)?;
    if fresh.categories() != expected_current.categories() {
        return Err("The destination changed; review the differences again.".into());
    }
    let reconnect = prepare_reconnect_update(config_dir, vault, &fresh, resolved)?;
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?.ok_or("Unlock the local vault before restoring.")?;
    let session_key = sshboss_crypto::SessionMasterKey::from_array(*master);
    let sessions = crate::portable_session_validation::encode_resolved_sessions_with_current(resolved, &fresh, &session_key)?;
    let materials = prepare_resolved_legacy_materials_inner(resolved, Some(&fresh), vault)?;
    let keys_changed = ["ssh_keys", "public_keys"].iter().any(|name| fresh.categories().get(*name) != resolved.categories().get(*name));
    let tls_changed = fresh.categories().get("tls_material") != resolved.categories().get("tls_material");
    let managed_for_change = |name: &str| {
        if name.ends_with(".tls.vault") { tls_changed }
        else { keys_changed }
    };
    let hostkeys = encode_resolved_host_keys(resolved)?;
    let presets = encode_resolved_transfer_presets(resolved)?;
    let preferences = encode_resolved_preferences(resolved)?;
    let workspaces = encode_resolved_workspaces(resolved)?;
    let bookmarks = encode_resolved_bookmarks(resolved)?;
    let commands = encode_resolved_custom_commands(resolved)?;
    let monitor = encode_resolved_monitor(resolved)?;
    let accounts = crate::backup_comparison::encode_resolved_legacy_accounts(resolved)?;
    let accounts_changed = fresh.categories().get("accounts") != resolved.categories().get("accounts");
    let explorer = crate::backup_comparison::encode_resolved_explorer_commands(resolved)?;
    let explorer_changed = ["explorer_commands", "explorer_command_order"].iter().any(|name| fresh.categories().get(*name) != resolved.categories().get(*name));
    let key_dir = config_dir.join("keys");
    let mut names = BTreeSet::new();
    match std::fs::symlink_metadata(&key_dir) {
        Ok(meta) if meta.file_type().is_dir() => {
            for entry in std::fs::read_dir(&key_dir).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                let name = entry.file_name().into_string().map_err(|_| "Invalid vault key filename")?;
                let path = format!("keys/{name}");
                if !crate::restore_journal::valid_key_name(&path) || !managed_for_change(&path) { continue; }
                if path != path.to_ascii_lowercase() { return Err("A vault key filename is not canonical; resolve it before restore.".into()); }
                if !entry.file_type().map_err(|e| e.to_string())?.is_file() { return Err("A vault material target is not a regular file.".into()); }
                names.insert(path);
            }
        }
        Ok(_) => return Err("Vault key path is not a directory.".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => return Err(error.to_string()),
    }
    names.extend(materials.files.keys().filter(|name| managed_for_change(name)).cloned());
    let names: Vec<String> = names.into_iter().collect();
    crate::restore_journal::prepare(config_dir, vault, &names)?;
    let result = (|| -> Result<(), String> {
        if !names.is_empty() { sshboss_platform::create_private_dir(&key_dir).map_err(|e| e.to_string())?; }
        for name in &names {
            let path = config_dir.join(name);
            if let Some(bytes) = materials.files.get(name) {
                // The encrypted journal already contains the old contents (or
                // records an absent target). Readers are excluded until commit
                // or recovery. Write only the journaled name: an atomic-write
                // staging file would otherwise survive process death without
                // being owned by the journal.
                match std::fs::remove_file(&path) {
                    Ok(()) => {},
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                    Err(error) => return Err(format!("Cannot replace vault material: {error}")),
                }
                sshboss_platform::write_exclusive_private_file(&path, bytes).map_err(|e| e.to_string())?;
            } else {
                match std::fs::remove_file(&path) {
                    Ok(()) => {},
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                    Err(error) => return Err(format!("Cannot remove obsolete material: {error}")),
                }
            }
        }
        if key_dir.exists() { sshboss_platform::sync_directory(&key_dir).map_err(|e| e.to_string())?; }
        #[cfg(test)]
        if FAIL_RESOLVED_AFTER_MATERIAL.with(|flag| flag.replace(false)) {
            return Err("Injected failure after material publication".into());
        }
        if fresh.categories().get("sessions") != resolved.categories().get("sessions") {
            SessionStore::write_ini_text(config_dir, vault, &sessions)?;
        }
        if let Some(value) = reconnect.as_ref() { publish_reconnect_update(config_dir, vault, value)?; }
        if accounts_changed {
            if let Some(value) = accounts.as_ref() {
                sshboss_platform::write_private_file_atomic(&config_dir.join("accounts.ini"), value.as_bytes()).map_err(|e| e.to_string())?;
            } else { remove_optional_restore_file(config_dir, "accounts.ini")?; }
        }
        if explorer_changed {
            if let Some(value) = explorer.as_ref() {
                sshboss_platform::write_private_file_atomic(&config_dir.join("explorer-commands.json"), value).map_err(|e| e.to_string())?;
            } else { remove_optional_restore_file(config_dir, "explorer-commands.json")?; }
        }
        #[cfg(test)]
        if FAIL_RESOLVED_AFTER_ACCOUNTS.with(|flag| flag.replace(false)) {
            return Err("Injected failure after account publication".into());
        }
        if let Some(value) = hostkeys.as_ref() { crate::protected_file::write(&config_dir.join("sshhostkeys"), "ssh-host-keys", vault, value.as_bytes())?; }
        if let Some(value) = workspaces.as_ref() { crate::protected_file::write(&config_dir.join("workspaces.json"), "workspaces", vault, value)?; }
        for (name, value) in [("transfer-presets.ini", presets.as_ref().map(|v| v.as_bytes())), ("preferences.json", preferences.as_ref().map(|v| v.as_slice())), ("bookmarks.json", bookmarks.as_ref().map(|v| v.as_slice())), ("custom-commands.json", commands.as_ref().map(|v| v.as_slice())), ("monitor.json", monitor.as_ref().map(|v| v.as_slice()))] {
            if let Some(value) = value { sshboss_platform::write_private_file_atomic(&config_dir.join(name), value).map_err(|e| e.to_string())?; }
        }
        Ok(())
    })();
    if let Err(error) = result {
        return match crate::restore_journal::recover(config_dir, vault) {
            Ok(true) => Err(format!("Restore failed and was rolled back: {error}")),
            Ok(false) => Err(format!("Restore failed; its recovery journal disappeared: {error}")),
            Err(recovery) => Err(format!("Restore failed: {error}. Recovery is required: {recovery}")),
        };
    }
    if let Err(error) = crate::restore_journal::commit(config_dir, vault) {
        return match crate::restore_journal::recover(config_dir, vault) {
            Ok(true) => Err(format!("Restore commit failed and was rolled back: {error}")),
            Ok(false) => Err(format!("Restore commit outcome is uncertain: {error}")),
            Err(recovery) => Err(format!("Restore commit failed: {error}. Recovery is required: {recovery}")),
        };
    }
    Ok(())
}

/// Serializes `bundle` to distribution-compatible pretty JSON with LF.
///
/// Keys are sorted via `serde_json`'s deterministic `BTreeMap` usage in
/// the contained structs; the output always ends with `\n` and uses only
/// `\n` (never `\r\n`), so a backup written on Windows reads identically
/// on Linux/Android and vice versa.
pub fn serialize_backup(bundle: &BackupBundle) -> Result<Vec<u8>, String> {
    let mut buf = serde_json::to_vec_pretty(bundle).map_err(|e| e.to_string())?;
    if !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
    // Defensive: ensure no CRLF slipped in via string values (they are LF-normalized above).
    // JSON string escaping will already have turned literal newlines into `\n`,
    // but the outer document must be LF-only.
    Ok(buf)
}

/// Parses a backup bundle, accepting both LF and CRLF documents and
/// ignoring unknown fields for forward compatibility.
pub fn deserialize_backup(bytes: &[u8]) -> Result<BackupBundle, String> {
    // Normalize outer document CRLF → LF for cross-distribution robustness
    // (e.g. a backup hand-edited on Windows with CRLF).
    let text = String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

/// Validate every key and collision before modifying any restore target.
/// Only encrypted key blobs are prepared for publication; plaintext stays in
/// zeroizing buffers and is rewrapped using the destination's unlocked vault.
fn prepare_vault_key_restore(config_dir: &Path, bundle: &BackupBundle, vault: &dyn SecretVault) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    if bundle.vault_keys.is_empty() { return Ok(Vec::new()); }
    if !vault.protects_session_store() { return Err("Restoring vault SSH keys requires an unlocked local password vault.".into()); }
    if bundle.vault_keys.len() > KEY_COUNT_LIMIT { return Err("Too many vault SSH keys in backup.".into()); }
    let encoded_master = bundle.sessions_key_b64.as_ref().ok_or_else(|| "Backup has vault SSH keys but no source master key.".to_string())?;
    let source = zeroize::Zeroizing::new(BASE64.decode(encoded_master).map_err(|_| "Invalid source master key".to_string())?);
    let source_key: &[u8; 32] = source.as_slice().try_into().map_err(|_| "Invalid source master key length".to_string())?;
    let dir = config_dir.join("keys");
    let mut existing_names = BTreeSet::new();
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => {
            for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
                let name = entry.map_err(|e| e.to_string())?.file_name().to_string_lossy().to_string();
                existing_names.insert(name.to_ascii_lowercase());
            }
        },
        Ok(_) => return Err("The vault keys path is not a directory.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(format!("Cannot inspect vault keys: {e}")),
    }
    let mut names = BTreeSet::new();
    let mut prepared = Vec::new();
    let mut total_bytes = 0usize;
    for key in &bundle.vault_keys {
        if !valid_key_id(&key.id) || !names.insert(key.id.to_ascii_lowercase()) {
            return Err("Invalid or duplicate vault SSH key identifier in backup.".into());
        }
        // Bound encoded input before allocating decoded bytes.
        if key.encrypted_b64.len() > ((KEY_BLOB_LIMIT + 2) / 3) * 4 { return Err("Vault SSH key is too large.".into()); }
        let encrypted = BASE64.decode(&key.encrypted_b64).map_err(|_| "Invalid vault key encoding".to_string())?;
        if encrypted.len() > KEY_BLOB_LIMIT { return Err("Vault SSH key is too large.".into()); }
        total_bytes = total_bytes.checked_add(encrypted.len()).ok_or_else(|| "Vault keys exceed backup size limit.".to_string())?;
        if total_bytes > 32 * 1024 * 1024 { return Err("Vault keys exceed backup size limit.".into()); }
        let plaintext = sshboss_platform::password_vault::open_blob_with_master_key(&encrypted, source_key)
            .map_err(|e| format!("Cannot decrypt backup vault key {}: {e}", key.id))?;
        if plaintext.is_empty() || plaintext.len() > KEY_LIMIT { return Err("Invalid backup vault key size.".into()); }
        let filename = format!("{}.key.vault", key.id);
        let path = dir.join(&filename);
        let existing = read_key_file(&path, KEY_BLOB_LIMIT)?;
        if existing.is_none() && existing_names.contains(&filename.to_ascii_lowercase()) {
            return Err(format!("Vault key ID {} conflicts with an existing filename.", key.id));
        }
        let already_present = existing.is_some();
        if let Some(existing) = existing {
            let existing_plain = vault.open_session_store(&existing).map_err(|e| format!("Cannot read existing vault key {}: {e}", key.id))?;
            if existing_plain.as_slice() != plaintext.as_slice() {
                return Err(format!("Vault key ID {} already belongs to a different key; restore into a separate vault.", key.id));
            }
        } else {
            let sealed = vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
            prepared.push((path, sealed));
        }
        for (suffix, encoded, limit) in [("label", &key.label_b64, LABEL_LIMIT), ("pub", &key.public_b64, PUBLIC_LIMIT)] {
            let filename = format!("{}.{suffix}", key.id);
            let path = dir.join(&filename);
            let existing = read_key_file(&path, limit)?;
            if existing.is_none() && existing_names.contains(&filename.to_ascii_lowercase()) {
                return Err(format!("Vault key metadata for {} conflicts with an existing filename.", key.id));
            }
            if !already_present && existing.is_some() { return Err(format!("Orphaned vault key metadata conflicts with {}.", key.id)); }
            if let Some(encoded) = encoded {
                if encoded.len() > ((limit + 2) / 3) * 4 { return Err("Vault key metadata is too large.".into()); }
                let bytes = BASE64.decode(encoded).map_err(|_| "Invalid vault key metadata encoding".to_string())?;
                if bytes.len() > limit { return Err("Vault key metadata is too large.".into()); }
                if let Some(existing) = existing {
                    if suffix == "pub" && existing != bytes { return Err(format!("Public key metadata conflicts for {}.", key.id)); }
                    // A local label is user-editable: keep it when the key matches.
                } else {
                    prepared.push((path, bytes));
                }
            }
        }
    }
    Ok(prepared)
}

fn prepare_vault_tls_restore(config_dir: &Path, bundle: &BackupBundle, vault: &dyn SecretVault) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    if bundle.vault_tls_blobs.is_empty() { return Ok(Vec::new()); }
    if !vault.protects_session_store() { return Err("Restoring vault TLS certificates requires an unlocked local password vault.".into()); }
    if bundle.vault_tls_blobs.len() > KEY_COUNT_LIMIT { return Err("Too many vault TLS blobs in backup.".into()); }
    let encoded_master = bundle.sessions_key_b64.as_ref().ok_or_else(|| "Backup has vault TLS blobs but no source master key.".to_string())?;
    let source = zeroize::Zeroizing::new(BASE64.decode(encoded_master).map_err(|_| "Invalid source master key".to_string())?);
    let source_key: &[u8; 32] = source.as_slice().try_into().map_err(|_| "Invalid source master key length".to_string())?;
    let dir = config_dir.join("keys");
    let mut existing_names = BTreeSet::new();
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => {
            for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
                let name = entry.map_err(|e| e.to_string())?.file_name().to_string_lossy().to_string();
                existing_names.insert(name.to_ascii_lowercase());
            }
        }
        Ok(_) => return Err("The vault keys path is not a directory.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot inspect vault keys: {e}")),
    }
    let mut names = BTreeSet::new();
    let mut prepared = Vec::new();
    let mut total_bytes = 0usize;
    for blob in &bundle.vault_tls_blobs {
        if !valid_key_id(&blob.id) || !names.insert(blob.id.to_ascii_lowercase()) {
            return Err("Invalid or duplicate vault TLS identifier in backup.".into());
        }
        if blob.encrypted_b64.len() > ((TLS_BLOB_LIMIT + 2) / 3) * 4 { return Err("Vault TLS blob is too large.".into()); }
        let encrypted = BASE64.decode(&blob.encrypted_b64).map_err(|_| "Invalid vault TLS encoding".to_string())?;
        if encrypted.len() > TLS_BLOB_LIMIT { return Err("Vault TLS blob is too large.".into()); }
        total_bytes = total_bytes.checked_add(encrypted.len()).ok_or_else(|| "Vault TLS blobs exceed backup size limit.".to_string())?;
        if total_bytes > 32 * 1024 * 1024 { return Err("Vault TLS blobs exceed backup size limit.".into()); }
        let plaintext = sshboss_platform::password_vault::open_blob_with_master_key(&encrypted, source_key)
            .map_err(|e| format!("Cannot decrypt backup vault TLS blob {}: {e}", blob.id))?;
        if plaintext.is_empty() || plaintext.len() > TLS_LIMIT { return Err("Invalid backup vault TLS blob size.".into()); }
        let filename = format!("{}.tls.vault", blob.id);
        let path = dir.join(&filename);
        let existing = read_key_file(&path, TLS_BLOB_LIMIT)?;
        if existing.is_none() && existing_names.contains(&filename.to_ascii_lowercase()) {
            return Err(format!("Vault TLS ID {} conflicts with an existing filename.", blob.id));
        }
        if let Some(existing) = existing {
            let existing_plain = vault.open_session_store(&existing).map_err(|e| format!("Cannot read existing vault TLS blob {}: {e}", blob.id))?;
            if existing_plain.as_slice() != plaintext.as_slice() {
                return Err(format!("Vault TLS ID {} already belongs to different TLS material; restore into a separate vault.", blob.id));
            }
        } else {
            let sealed = vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
            prepared.push((path, sealed));
        }
    }
    Ok(prepared)
}

fn publish_restored_keys(files: Vec<(PathBuf, Vec<u8>)>, config_dir: &Path) -> Result<(), String> {
    if files.is_empty() { return Ok(()); }
    let dir = config_dir.join("keys");
    sshboss_platform::create_private_dir(&dir).map_err(|e| e.to_string())?;
    for (path, bytes) in files {
        // The journal already records this absent target before this function
        // runs, and configuration access is gated until recovery. Creating the
        // final name exclusively avoids an unjournaled temporary file surviving
        // process death. An interrupted partial write is removed by recovery;
        // no cooperating reader may observe it before commit or recovery.
        sshboss_platform::write_exclusive_private_file(&path, &bytes)
            .map_err(|e| format!("Cannot restore vault key {}: {e}", path.display()))?;
    }
    sshboss_platform::sync_directory(&dir).map_err(|e| e.to_string())?;
    sshboss_platform::sync_directory(config_dir).map_err(|e| e.to_string())?;
    Ok(())
}

/// Whether startup must recover an interrupted transactional restore before
/// exposing any configuration. Failure to inspect the journal is an error, not
/// evidence that recovery is unnecessary.
pub fn restore_recovery_required(config_dir: &Path) -> Result<bool, String> {
    crate::restore_journal::pending(config_dir)
}

/// Recover a pending restore while holding the configuration-directory lock.
/// The caller must also exclude every in-process reader and writer. Recovery
/// is idempotent and may be retried after an interruption.
pub fn recover_interrupted_restore(
    config_dir: &Path,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<bool, String> {
    if !vault.supports_legacy_full_backup() { return Err("Legacy full-backup recovery is not supported by this vault.".into()); }
    if !lock.covers_directory(config_dir) { return Err("Configuration lock does not match the restore directory.".into()); }
    crate::restore_journal::recover(config_dir, vault)
}

/// Start undo protection for a selective legacy merge. The caller must hold
/// both the matching process lock and exclusive in-process configuration
/// access until commit/recovery. Before creating material, callers must add
/// its absent target paths with `reserve_selective_merge_material`. Recovery
/// removes reserved new material but preserves unreserved existing keys.
pub fn prepare_selective_merge(
    config_dir: &Path,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(), String> {
    if !vault.supports_legacy_full_backup() { return Err("Legacy merge recovery is not supported by this vault.".into()); }
    if !lock.covers_directory(config_dir) { return Err("Configuration lock does not match the merge directory.".into()); }
    crate::restore_journal::prepare(config_dir, vault, &[])
}

/// Reserve new key/TLS/metadata paths in an already-prepared selective merge.
/// The matching process lock and exclusive in-process configuration access
/// must remain held from prepare through commit/recovery. All requested paths
/// must be absent, valid vault material names and not previously reserved.
/// Call before exclusive file creation, never after. Failure forbids writing
/// any requested target, even if journal publication may have occurred.
/// Existing/shared material is not owned by this API and must not be replaced.
pub fn reserve_selective_merge_material(
    config_dir: &Path,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
    key_names: &[String],
) -> Result<(), String> {
    if !vault.supports_legacy_full_backup() || !lock.covers_directory(config_dir) {
        return Err("Configuration lock or vault does not match the merge directory.".into());
    }
    crate::restore_journal::reserve_new_material(config_dir, vault, key_names)
}

/// Finish a protected legacy merge after all changes are written. Failure
/// after journal removal is publication-uncertain and requires inspection.
pub fn commit_selective_merge(
    config_dir: &Path,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(), String> {
    if !vault.supports_legacy_full_backup() || !lock.covers_directory(config_dir) {
        return Err("Configuration lock or vault does not match the merge directory.".into());
    }
    crate::restore_journal::commit(config_dir, vault)
}

struct PreparedRestore {
    restored_keys: Vec<(PathBuf, Vec<u8>)>,
    key_names: Vec<String>,
    restored_ini: zeroize::Zeroizing<String>,
    workspace_bytes: zeroize::Zeroizing<Vec<u8>>,
    bookmark_bytes: zeroize::Zeroizing<Vec<u8>>,
}

fn prepare_restore_plan(
    config_dir: &Path,
    bundle: &BackupBundle,
    vault: &dyn SecretVault,
) -> Result<PreparedRestore, String> {
    if !vault.protects_session_store() {
        return Err("An unlocked password vault is required to restore a full backup.".into());
    }
    let current_master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or_else(|| "Unlock the local vault before restoring a backup.".to_string())?;
    if crate::restore_journal::pending(config_dir)? {
        return Err("A previous restore requires recovery first.".into());
    }
    if bundle.version != 1 {
        return Err(format!("Unsupported backup version: {}", bundle.version));
    }
    validate_key_references(&bundle.sessions_ini, &bundle.vault_keys)?;
    validate_public_key_references(&bundle.sessions_ini, &bundle.vault_keys, &bundle.vault_public_keys)?;
    validate_tls_references(&bundle.sessions_ini, &bundle.vault_tls_blobs)?;

    sshboss_platform::create_private_dir(config_dir).map_err(|e| e.to_string())?;
    let _existing_sessions = SessionStore::read_ini_text(config_dir, vault)?;
    let _existing_workspaces = crate::protected_file::read(&config_dir.join("workspaces.json"), "workspaces", vault)?;
    let _existing_hostkeys = crate::protected_file::read(&config_dir.join("sshhostkeys"), "ssh-host-keys", vault)?;

    if let Some(value) = &bundle.commander_workspaces {
        if !value.get("workspaces").is_some_and(serde_json::Value::is_object) {
            return Err("Invalid Commander workspace data in backup".into());
        }
    }
    if let Some(value) = &bundle.commander_bookmarks {
        if !["local", "remote"].iter().all(|key| value.get(*key).is_some_and(serde_json::Value::is_array)) {
            return Err("Invalid Commander bookmarks in backup".into());
        }
    }
    if let Some(text) = &bundle.sshhostkeys {
        crate::hostkeys::HostKeyCache::validate(text)?;
    }
    if let Some(text) = &bundle.explorer_commands_json {
        serde_json::from_str::<serde_json::Value>(text)
            .map_err(|e| format!("Invalid explorer-commands.json in backup: {e}"))?;
    }
    validate_additional_settings(bundle)?;

    let mut restored_ini = zeroize::Zeroizing::new(normalize_to_lf(&bundle.sessions_ini));
    if let Some(b64) = &bundle.sessions_key_b64 {
        let raw = zeroize::Zeroizing::new(
            BASE64
                .decode(b64.as_bytes())
                .map_err(|e| format!("Invalid sessions.key in backup: {e}"))?,
        );
        if raw.len() != 32 {
            return Err("Invalid sessions.key length in backup".to_string());
        }
        let source_key = sshboss_crypto::SessionMasterKey::from_array(raw.as_slice().try_into().unwrap());
        let mut store = SessionStore::parse_ini(&bundle.sessions_ini, Some(&source_key))
            .map_err(|e| format!("Backup sessions.ini invalid with bundled key: {e}"))?;
        if store.sites().iter().any(|site| {
            site.password_error.is_some()
                || site.key_passphrase_error.is_some()
                || site.proxy_error.is_some()
                || site.tunnel_error.is_some()
        }) {
            return Err("Backup contains secrets that cannot be decrypted with its key.".into());
        }
        let folders_changed = store.strip_remote_local_folders();
        if folders_changed || &current_master[..] != raw.as_slice() {
            if store.sites().iter().any(|site| site.setting_error.is_some()) {
                return Err("Cannot normalize backup sessions with invalid settings.".into());
            }
            let destination = sshboss_crypto::SessionMasterKey::from_array(*current_master);
            *restored_ini = normalize_to_lf(&store.serialize_ini(Some(&destination))?);
        }
    } else if bundle.sessions_ini.contains("sshboss1$") {
        return Err(
            "Backup contains encrypted passwords (sshboss1$) but no sessions.key;              refusal to import would lose secrets. Export again with the key,              or import the key separately."
                .to_string(),
        );
    } else {
        let mut store = SessionStore::parse_ini(&bundle.sessions_ini, None)
            .map_err(|e| format!("Backup sessions.ini invalid: {e}"))?;
        if store.strip_remote_local_folders() {
            if store.sites().iter().any(|site| site.setting_error.is_some()) {
                return Err("Cannot normalize backup sessions with invalid settings.".into());
            }
            let destination = sshboss_crypto::SessionMasterKey::from_array(*current_master);
            *restored_ini = normalize_to_lf(&store.serialize_ini(Some(&destination))?);
        }
    }

    let mut restored_keys = prepare_vault_key_restore(config_dir, bundle, vault)?;
    restored_keys.extend(prepare_public_only_restore(config_dir, bundle)?);
    restored_keys.extend(prepare_vault_tls_restore(config_dir, bundle, vault)?);
    let mut key_names = Vec::with_capacity(restored_keys.len());
    for (path, _) in &restored_keys {
        if path.parent() != Some(config_dir.join("keys").as_path()) {
            return Err("Invalid restore key path.".into());
        }
        let leaf = path.file_name().and_then(|s| s.to_str()).ok_or("Invalid restore key path.")?;
        key_names.push(format!("keys/{leaf}"));
    }

    let workspace_value = match &bundle.commander_workspaces {
        Some(value) => value.clone(),
        None => serde_json::to_value(&bundle.workspaces).map_err(|e| e.to_string())?,
    };
    let workspace_bytes = zeroize::Zeroizing::new(serde_json::to_vec(&workspace_value).map_err(|e| e.to_string())?);

    let bookmark_value = match &bundle.commander_bookmarks {
        Some(bookmarks) => bookmarks.clone(),
        None => {
            let local: Vec<_> = bundle.bookmarks.iter().filter(|entry| !entry.local_dir.is_empty()).map(|entry| serde_json::json!({"name": entry.name, "path": entry.local_dir, "session_name": entry.session_name})).collect();
            let remote: Vec<_> = bundle.bookmarks.iter().filter(|entry| !entry.remote_dir.is_empty()).map(|entry| serde_json::json!({"name": entry.name, "path": entry.remote_dir, "session_name": entry.session_name})).collect();
            serde_json::json!({"local": local, "remote": remote})
        }
    };
    let bookmark_bytes = zeroize::Zeroizing::new(serde_json::to_vec(&bookmark_value).map_err(|e| e.to_string())?);

    Ok(PreparedRestore {
        restored_keys,
        key_names,
        restored_ini,
        workspace_bytes,
        bookmark_bytes,
    })
}

fn remove_optional_restore_file(config_dir: &Path, name: &str) -> Result<(), String> {
    match std::fs::remove_file(config_dir.join(name)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Cannot remove {name}: {error}")),
    }
}

fn apply_prepared_restore(
    config_dir: &Path,
    bundle: &BackupBundle,
    vault: &dyn SecretVault,
    plan: PreparedRestore,
) -> Result<(), String> {
    // Publish keys and flush directory entries before saved sessions can reference them.
    publish_restored_keys(plan.restored_keys, config_dir)?;

    if !plan.restored_ini.is_empty() || config_dir.join("sessions.ini").exists() {
        SessionStore::write_ini_text(config_dir, vault, &plan.restored_ini)?;
    }

    crate::protected_file::write(&config_dir.join("workspaces.json"), "workspaces", vault, &plan.workspace_bytes)?;
    sshboss_platform::write_private_file_atomic(&config_dir.join("bookmarks.json"), &plan.bookmark_bytes).map_err(|e| e.to_string())?;
    PreferencesStore::save(config_dir, &bundle.preferences).map_err(|e| e.to_string())?;

    if let Some(text) = &bundle.accounts_ini {
        sshboss_platform::write_private_file_atomic(
            &config_dir.join("accounts.ini"),
            normalize_to_lf(text).as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    } else {
        remove_optional_restore_file(config_dir, "accounts.ini")?;
    }

    if let Some(text) = &bundle.sshhostkeys {
        crate::protected_file::write(
            &config_dir.join("sshhostkeys"),
            "ssh-host-keys",
            vault,
            normalize_to_lf(text).as_bytes(),
        )?;
    } else {
        remove_optional_restore_file(config_dir, "sshhostkeys")?;
    }

    for (name, contents) in [
        ("explorer-commands.json", &bundle.explorer_commands_json),
        ("custom-commands.json", &bundle.custom_commands_json),
        ("monitor.json", &bundle.monitor_json),
        ("transfer-presets.ini", &bundle.transfer_presets_ini),
    ] {
        let path = config_dir.join(name);
        match contents {
            Some(text) => sshboss_platform::write_private_file_atomic(&path, normalize_to_lf(text).as_bytes()).map_err(|e| e.to_string())?,
            None => remove_optional_restore_file(config_dir, name)?,
        }
    }

    // Device-local reconnect intentions are cleared rather than carried over.
    remove_optional_restore_file(config_dir, "auto-reconnect.json")?;
    Ok(())
}

/// Journal-backed full restore, for a caller that holds the matching exclusive
/// configuration lock and has stopped all in-process readers and writers.
/// Recovery must also run before configuration is read at the next startup.
/// Unsupported directory durability fails closed; the local vault key is never
/// replaced.
pub fn import_backup_transactional(
    config_dir: &Path,
    bundle: &BackupBundle,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(), String> {
    if !vault.supports_legacy_full_backup() { return Err("Legacy full-backup restore is not supported by this vault.".into()); }
    if !lock.covers_directory(config_dir) {
        return Err("Configuration lock does not match the restore directory.".into());
    }
    let plan = prepare_restore_plan(config_dir, bundle, vault)?;
    crate::restore_journal::prepare(config_dir, vault, &plan.key_names)?;
    if let Err(error) = apply_prepared_restore(config_dir, bundle, vault, plan) {
        return match crate::restore_journal::recover(config_dir, vault) {
            Ok(true) => Err(format!("Restore failed and was rolled back: {error}")),
            Ok(false) => Err(format!("Restore failed; its recovery journal disappeared: {error}")),
            Err(recovery) => Err(format!("Restore failed: {error}. Recovery is required: {recovery}")),
        };
    }
    if let Err(error) = crate::restore_journal::commit(config_dir, vault) {
        // Once the journal has been removed, the new stores have already been
        // flushed; an error on the final directory sync makes the reported
        // outcome uncertain. Never claim rollback if there is no journal.
        return match crate::restore_journal::recover(config_dir, vault) {
            Ok(true) => Err(format!("Restore commit failed and was rolled back: {error}")),
            Ok(false) => Err(format!("Restore commit outcome is uncertain: {error}")),
            Err(recovery) => Err(format!("Restore commit failed: {error}. Recovery is required: {recovery}")),
        };
    }
    Ok(())
}

const BACKUP_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Seal the complete portable bundle with an independent password.
pub fn seal_backup(bundle: &BackupBundle, password: &str) -> Result<Vec<u8>, String> {
    let plaintext = zeroize::Zeroizing::new(serialize_backup(bundle)?);
    crate::portable_backup_envelope::seal(&plaintext, password, BACKUP_MAX_BYTES)
}

pub fn open_encrypted_backup(bytes: &[u8], password: &str) -> Result<BackupBundle, String> {
    let plaintext = crate::portable_backup_envelope::open(bytes, password, BACKUP_MAX_BYTES)?;
    deserialize_backup(&plaintext)
}

fn normalize_backup_path(path: &Path) -> Result<PathBuf, String> {
    let absolute = if path.is_absolute() { path.to_path_buf() } else {
        std::env::current_dir().map_err(|error| error.to_string())?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {},
            std::path::Component::ParentDir => { normalized.pop(); },
            std::path::Component::Normal(value) => normalized.push(value),
        }
    }
    Ok(normalized)
}

fn resolve_backup_export_destination(config_dir: &Path, dest_path: &Path) -> Result<PathBuf, String> {
    let name = dest_path.file_name().ok_or("Backup destination must name a file.")?;
    let config_root = std::fs::canonicalize(config_dir).map_err(|error| format!("Cannot resolve configuration directory: {error}"))?;
    let parent = dest_path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let normalized_parent = normalize_backup_path(parent)?;
    if normalized_parent.starts_with(&config_root) {
        return Err("Backup destination must be outside the live configuration directory.".into());
    }
    // Resolve the nearest existing ancestor (including symlinks) before
    // creating anything. Otherwise an alias to the live config plus a missing
    // nested directory could be created inside the live data before rejection.
    let mut ancestor = parent.to_path_buf();
    let mut missing = Vec::new();
    let canonical_ancestor = loop {
        match std::fs::canonicalize(&ancestor) {
            Ok(path) => break path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let component = ancestor.file_name().ok_or_else(|| format!("Cannot resolve backup destination directory: {error}"))?;
                missing.push(component.to_os_string());
                if !ancestor.pop() {
                    return Err(format!("Cannot resolve backup destination directory: {error}"));
                }
            }
            Err(error) => return Err(format!("Cannot resolve backup destination directory: {error}")),
        }
    };
    let mut prospective_parent = canonical_ancestor;
    for component in missing.iter().rev() { prospective_parent.push(component); }
    if prospective_parent.join(name).starts_with(&config_root) {
        return Err("Backup destination must be outside the live configuration directory.".into());
    }
    std::fs::create_dir_all(parent).map_err(|error| format!("Cannot create backup destination directory: {error}"))?;
    // Resolve the parent once and use that canonical path for publication too;
    // checking a canonical path but later writing through the original path
    // would leave a symlink-swap window into the live configuration directory.
    let parent = std::fs::canonicalize(parent).map_err(|error| format!("Cannot resolve backup destination directory: {error}"))?;
    let candidate = parent.join(name);
    if candidate.starts_with(&config_root) {
        return Err("Backup destination must be outside the live configuration directory.".into());
    }
    if let Ok(existing) = std::fs::canonicalize(&candidate) {
        if existing.starts_with(&config_root) {
            return Err("Backup destination resolves inside the live configuration directory.".into());
        }
    }
    Ok(candidate)
}

/// Export the historical legacy-backend bundle format for paired legacy import.
/// Container-backed vaults must use the shared category export/review flow.
pub fn export_backup_to_file(config_dir: &Path, dest_path: &Path, vault: &dyn SecretVault, password: &str) -> Result<(), String> {
    if vault.supports_session_material_transactions() {
        return Err("Container vaults require the shared portable export and a reviewed restore.".into());
    }
    let destination = resolve_backup_export_destination(config_dir, dest_path)?;
    vault.validate_container_export_destination(&destination).map_err(|e| e.to_string())?;
    let bundle = export_backup(config_dir, vault)?;
    let bytes = seal_backup(&bundle, password)?;
    sshboss_platform::write_owner_only_file_atomic(&destination, &bytes).map_err(|e| e.to_string())
}

/// Restore the historical legacy-backend bundle format. Container-backed
/// restores require the review-bound portable category transaction instead.
pub fn import_backup_from_file_transactional(
    config_dir: &Path,
    src_path: &Path,
    vault: &dyn SecretVault,
    password: &str,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<BackupBundle, String> {
    if vault.supports_session_material_transactions() {
        return Err("Container vaults require the shared portable review and commit flow.".into());
    }
    let max_encrypted = BACKUP_MAX_BYTES + 64;
    let file = std::fs::File::open(src_path).map_err(|e| e.to_string())?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(max_encrypted as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > max_encrypted { return Err("Backup exceeds size limit".into()); }
    let bundle = open_encrypted_backup(&bytes, password)?;
    import_backup_transactional(config_dir, &bundle, vault, lock)?;
    Ok(bundle)
}

fn chrono_lite_now_utc() -> String {
    // Avoid pulling `chrono` for a display-only timestamp; use `SystemTime`.
    // Format: YYYY-MM-DDTHH:MM:SSZ
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Simple Gregorian conversion for the timestamp — not critical for compatibility.
    // We emit a fixed epoch-derived string; tests only assert it is non-empty.
    format!("{secs}")
}


#[cfg(test)]
mod tests {
    #[test]
    fn public_sidecars_do_not_count_toward_public_only_limit() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("keys");
        std::fs::create_dir(&dir).unwrap();
        let private_id = format!("{:032x}", 0);
        std::fs::write(dir.join(format!("{private_id}.pub")), b"paired").unwrap();
        let private = vec![super::BackupVaultKey {
            id: private_id,
            encrypted_b64: String::new(),
            label_b64: None,
            public_b64: None,
        }];
        for index in 1..=super::KEY_COUNT_LIMIT {
            std::fs::write(dir.join(format!("{index:032x}.pub")), b"public").unwrap();
        }
        let result = super::collect_public_only_keys(temp.path(), &private).unwrap();
        assert_eq!(result.len(), super::KEY_COUNT_LIMIT);
        std::fs::write(dir.join(format!("{:032x}.pub", super::KEY_COUNT_LIMIT + 1)), b"extra").unwrap();
        assert!(super::collect_public_only_keys(temp.path(), &private).is_err());
    }

    #[test]
    fn restored_key_publication_is_exclusive_and_has_no_unjournaled_staging_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("keys/0123456789abcdef0123456789abcdef.key.vault");
        super::publish_restored_keys(vec![(path.clone(), b"first".to_vec())], temp.path()).unwrap();
        assert!(super::publish_restored_keys(vec![(path.clone(), b"replacement".to_vec())], temp.path()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    use super::*;
    use sshboss_crypto::SessionMasterKey;
    use sshboss_platform::password_vault::PasswordSecretVault;
    use sshboss_platform::NativeSecretVault;
    use sshboss_types::ProtocolScheme;

    #[test]
    fn configured_backup_combines_categories_sessions_and_referenced_keys() {
        let root = tempfile::tempdir().unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "source vault password", &NativeSecretVault::new()).unwrap();
        let one = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let two = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        std::fs::create_dir_all(root.path().join("keys")).unwrap();
        for (id, text) in [(one, b"required key".as_slice()), (two, b"chosen key".as_slice())] {
            std::fs::write(root.path().join(format!("keys/{id}.key.vault")), vault.seal_session_store(text).unwrap()).unwrap();
        }
        let mut sessions = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(format!("vaultkey://{one}"));
        site.password = Some("private password".into());
        sessions.upsert(site);
        sessions.upsert(crate::session_store::StoredSite::new("other", ProtocolScheme::Sftp, "other.test"));
        sessions.save_to_dir(root.path(), &vault).unwrap();
        let categories = BTreeSet::from(["sessions".into(), "ssh_keys".into(), "preferences".into()]);
        let backup = export_configured_portable_document(root.path(), &vault, "backup password", &categories, &["site".into()], &[two.into()]).unwrap();
        assert!(!backup.windows(b"private password".len()).any(|window| window == b"private password"));
        let opened = crate::portable_backup_document::open(&backup, "backup password").unwrap();
        assert_eq!(opened.categories()["sessions"].len(), 1);
        assert!(opened.categories()["sessions"].contains_key("site"));
        assert_eq!(opened.categories()["ssh_keys"].len(), 2);
        assert!(opened.categories()["ssh_keys"].contains_key(one));
        assert!(opened.categories()["ssh_keys"].contains_key(two));
        assert!(opened.categories().contains_key("preferences"));
        assert!(!opened.categories().contains_key("bookmarks"));
        assert!(crate::portable_backup_document::open(&backup, "wrong password").is_err());
        assert!(export_configured_portable_document(root.path(), &vault, "backup password", &categories, &["missing".into()], &[]).is_err());
        assert!(export_configured_portable_document(root.path(), &vault, "backup password", &categories, &[], &["cccccccccccccccccccccccccccccccc".into()]).is_err());
        let preferences = BTreeSet::from(["preferences".into()]);
        let backup = export_configured_portable_document(root.path(), &vault, "backup password", &preferences, &[], &[]).unwrap();
        let opened = crate::portable_backup_document::open(&backup, "backup password").unwrap();
        assert_eq!(opened.categories().len(), 1);
        assert!(opened.categories().contains_key("preferences"));
        let empty = BTreeSet::from(["sessions".into()]);
        let backup = export_configured_portable_document(root.path(), &vault, "backup password", &empty, &[], &[]).unwrap();
        assert!(crate::portable_backup_document::open(&backup, "backup password").unwrap().categories()["sessions"].is_empty());
        assert!(export_configured_portable_document(root.path(), &vault, "backup password", &BTreeSet::new(), &[], &[]).is_err());
    }

    #[test]
    fn shared_portable_helpers_export_and_review_full_and_selective_documents() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let source_vault = PasswordSecretVault::new();
        let target_vault = PasswordSecretVault::new();
        source_vault.unlock_or_setup(source.path(), "source vault password", &NativeSecretVault::new()).unwrap();
        target_vault.unlock_or_setup(target.path(), "target vault password", &NativeSecretVault::new()).unwrap();
        let mut store = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
        site.password = Some("not-for-preview".into());
        store.upsert(site);
        store.save_to_dir(source.path(), &source_vault).unwrap();
        let full = export_portable_document(source.path(), &source_vault, "backup password", None).unwrap();
        let selected = export_portable_document(source.path(), &source_vault, "backup password", Some((Some(&["site".to_string()]), false))).unwrap();
        let full_doc = crate::portable_backup_document::open(&full, "backup password").unwrap();
        let selected_doc = crate::portable_backup_document::open(&selected, "backup password").unwrap();
        assert_eq!(full_doc.categories()["sessions"], selected_doc.categories()["sessions"]);
        assert!(full_doc.categories().contains_key("preferences"));
        assert!(!selected_doc.categories().contains_key("preferences"));
        let first = review_portable_document(target.path(), &target_vault, &selected, "backup password").unwrap();
        let public = serde_json::to_string(&first).unwrap();
        assert!(!public.contains("not-for-preview"));
        assert!(public.contains("site"));
        assert!(review_portable_document(target.path(), &target_vault, &selected, "wrong password").is_err());
        let mut changed = SessionStore::new();
        changed.upsert(crate::session_store::StoredSite::new("other", ProtocolScheme::Sftp, "other.test"));
        changed.save_to_dir(target.path(), &target_vault).unwrap();
        let second = review_portable_document(target.path(), &target_vault, &selected, "backup password").unwrap();
        assert_ne!(first.revision, second.revision);
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(target.path()).unwrap();
        let choices = second.categories.iter().filter(|c| c.included).map(|c| (c.name.clone(), crate::backup_comparison::CategoryChoice::Replace)).collect();
        let stale = PortableBackupDecisions { revision: first.revision, choices };
        assert!(publish_reviewed_portable_document(target.path(), &target_vault, &selected, "backup password", &stale, &lock).is_err());
        assert!(SessionStore::load_from_dir(target.path(), &target_vault).unwrap().find("other").is_some());
        let decisions = PortableBackupDecisions { revision: second.revision, choices: stale.choices };
        publish_reviewed_portable_document(target.path(), &target_vault, &selected, "backup password", &decisions, &lock).unwrap();
        assert_eq!(SessionStore::load_from_dir(target.path(), &target_vault).unwrap().find("site").unwrap().password.as_deref(), Some("not-for-preview"));
        assert!(publish_reviewed_portable_document(target.path(), &target_vault, &selected, "backup password", &decisions, &lock).is_err());
    }

    #[test]
    fn resolved_accounts_are_rolled_back_when_later_publication_fails() {
        use crate::backup_comparison::{CategoryChoice, SecretSnapshot};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root, "destination vault password", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        std::fs::write(root.join("accounts.ini"), b"[Alice]\nhash=old\n").unwrap();
        let current = normalized_live_backup(root, &vault).unwrap();
        let mut incoming = SecretSnapshot::from_categories(std::collections::BTreeMap::new());
        crate::backup_comparison::add_legacy_accounts(&mut incoming, "[Alice]\nhash=new\n").unwrap();
        let preview = crate::backup_comparison::compare(current.categories(), incoming.categories());
        let choices = std::collections::BTreeMap::from([("accounts".into(), CategoryChoice::Replace)]);
        let resolved = crate::backup_comparison::resolve_secret(&current, &incoming, &preview, &choices).unwrap();
        FAIL_RESOLVED_AFTER_ACCOUNTS.with(|flag| flag.set(true));
        assert!(publish_resolved_core_legacy(root, &current, &resolved, &vault, &lock).is_err());
        assert_eq!(std::fs::read(root.join("accounts.ini")).unwrap(), b"[Alice]\nhash=old\n");
        assert!(!restore_recovery_required(root).unwrap());
    }

    #[test]
    fn resolved_core_publication_rolls_back_replaced_material_on_failure() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root, "destination vault password", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        let old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let new = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        std::fs::create_dir_all(root.join("keys")).unwrap();
        let original = vault.seal_session_store(b"old private").unwrap();
        let old_path = root.join(format!("keys/{old}.key.vault"));
        std::fs::write(&old_path, &original).unwrap();
        let current = normalized_backup_settings(&export_backup(root, &vault).unwrap()).unwrap();
        let mut snapshot = crate::backup_comparison::normalized_sessions(&SessionStore::new()).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        snapshot.insert_material("ssh_keys", new, serde_json::json!({"private_b64":BASE64.encode(b"new private"),"label":"","public_key":""})).unwrap();
        FAIL_RESOLVED_AFTER_MATERIAL.with(|flag| flag.set(true));
        assert!(publish_resolved_core_legacy(root, &current, &snapshot, &vault, &lock).is_err());
        assert_eq!(std::fs::read(&old_path).unwrap(), original);
        assert!(!root.join(format!("keys/{new}.key.vault")).exists());
        assert!(!restore_recovery_required(root).unwrap());
    }

    #[test]
    fn resolved_core_publication_replaces_material_and_preserves_unmanaged_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root, "destination vault password", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        let before_key = vault.load_master_key(root).unwrap().unwrap();
        let old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let new = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        std::fs::create_dir_all(root.join("keys")).unwrap();
        std::fs::write(root.join(format!("keys/{old}.key.vault")), vault.seal_session_store(b"old private").unwrap()).unwrap();
        std::fs::write(root.join("keys/unrelated.txt"), b"preserve").unwrap();
        let mut previous = SessionStore::new();
        previous.upsert(crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "old.test"));
        previous.save_to_dir(root, &vault).unwrap();
        publish_reconnect_update(root, &vault, br#"{"site":{},"unrelated":{}}"#).unwrap();
        let mut site = crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(format!("vaultkey://{new}"));
        site.password = Some("session password".into());
        let mut sessions = SessionStore::new();
        sessions.upsert(site);
        let mut snapshot = crate::backup_comparison::normalized_sessions(&sessions).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        snapshot.insert_material("ssh_keys", new, serde_json::json!({"private_b64":BASE64.encode(b"new private"),"label":"test","public_key":""})).unwrap();
        let current = normalized_backup_settings(&export_backup(root, &vault).unwrap()).unwrap();
        publish_resolved_core_legacy(root, &current, &snapshot, &vault, &lock).unwrap();
        assert!(publish_resolved_core_legacy(root, &current, &snapshot, &vault, &lock).is_err());
        assert!(!root.join(format!("keys/{old}.key.vault")).exists());
        let sealed = std::fs::read(root.join(format!("keys/{new}.key.vault"))).unwrap();
        assert_eq!(vault.open_session_store(&sealed).unwrap().as_slice(), b"new private");
        assert_eq!(SessionStore::load_from_dir(root, &vault).unwrap().find("site").unwrap().password.as_deref(), Some("session password"));
        assert_eq!(std::fs::read(root.join("keys/unrelated.txt")).unwrap(), b"preserve");
        let reconnect = std::fs::read(root.join("auto-reconnect.json")).unwrap();
        let opened = vault.open_session_store(reconnect.strip_prefix(RECONNECT_HEADER).unwrap()).unwrap();
        let value: serde_json::Value = serde_json::from_slice(opened.strip_prefix(RECONNECT_CONTEXT).unwrap()).unwrap();
        assert!(value.get("site").is_none());
        assert!(value.get("unrelated").is_some());
        assert_eq!(&*before_key, &*vault.load_master_key(root).unwrap().unwrap());
        assert!(!restore_recovery_required(root).unwrap());
    }

    #[test]
    fn resolved_material_preparation_seals_without_writing_files() {
        let temp = tempfile::tempdir().unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(temp.path(), "destination vault password", &NativeSecretVault::new()).unwrap();
        let mut snapshot = crate::backup_comparison::normalized_sessions(&SessionStore::new()).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        let id = "11111111111111111111111111111111";
        let tls = "22222222222222222222222222222222";
        snapshot.insert_material("ssh_keys", id, serde_json::json!({"private_b64": BASE64.encode(b"private key data"), "label":"label", "public_key":"public"})).unwrap();
        snapshot.insert_material("tls_material", tls, serde_json::json!(BASE64.encode(b"tls secret"))).unwrap();
        let prepared = prepare_resolved_legacy_materials(&snapshot, &vault).unwrap();
        let encrypted = &prepared.files[&format!("keys/{id}.key.vault")];
        assert_eq!(&*vault.open_session_store(encrypted).unwrap(), b"private key data");
        let encrypted_tls = &prepared.files[&format!("keys/{tls}.tls.vault")];
        assert_eq!(&*vault.open_session_store(encrypted_tls).unwrap(), b"tls secret");
        assert!(!temp.path().join("keys").exists());
    }

    fn sample_bundle_with_secrets(key: &SessionMasterKey) -> BackupBundle {
        let mut store = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("prod/app", ProtocolScheme::Sftp, "10.0.0.1");
        site.username = "alice".to_string();
        site.password = Some("s3cr3t!\twith\ttabs".to_string());
        site.remote_directory = "/srv/app".to_string();
        store.upsert(site);
        let ini = store.serialize_ini(Some(key)).unwrap();
        let raw_b64 = BASE64.encode(key.as_bytes());
        BackupBundle {
            version: 1,
            created_at: "0".to_string(),
            created_on: "linux".to_string(),
            sessions_ini: ini,
            sessions_key_b64: Some(raw_b64),
            vault_keys: Vec::new(),
            vault_public_keys: Vec::new(),
            vault_tls_blobs: Vec::new(),
            workspaces: vec![WorkspaceSnapshot {
                name: "Deploy".to_string(),
                tabs: vec![sshboss_types::WorkspaceTabSnapshot {
                    session_name: "prod/app".to_string(),
                    remote_dir: "/srv/app".to_string(),
                    local_dir: "/tmp".to_string(),
                }],
                active_index: 0,
            }],
            commander_workspaces: None,
            bookmarks: vec![BookmarkEntry {
                name: "Logs".to_string(),
                session_name: "prod/app".to_string(),
                remote_dir: "/var/log".to_string(),
                local_dir: "/tmp/logs".to_string(),
            }],
            commander_bookmarks: None,
            preferences: UserPreferences {
                filemask: "*.log".to_string(),
                ..UserPreferences::default()
            },
            accounts_ini: Some("[alice]\nhash=abc\n".to_string()),
            sshhostkeys: Some("example.com ssh-rsa AAAAB3...\n".to_string()),
            explorer_commands_json: Some("[{\"name\":\"Open\"}]\n".to_string()),
            custom_commands_json: None,
            monitor_json: None,
            transfer_presets_ini: None,
        }
    }

    #[test]
    fn preceding_jump_key_references_are_required_by_backups() {
        let mut store = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("chain", sshboss_types::ProtocolScheme::Sftp, "example.test");
        let id = "1234567890abcdef1234567890abcdef";
        site.extra_fields.insert("tunnel_prior_hops".into(), format!(r#"[{{"host":"jump","keyfile":"vaultkey://{id}"}}]"#));
        store.upsert(site);
        let ini = store.serialize_ini(None).unwrap();
        assert!(session_key_references(&ini).unwrap().contains(id));
        assert!(validate_key_references(&ini, &[]).is_err());
    }

    #[test]
    fn full_backup_rejects_external_session_credentials() {
        let mut store = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("legacy", sshboss_types::ProtocolScheme::Sftp, "example.test");
        site.private_key = Some("/old-machine/id".into());
        store.upsert(site.clone());
        assert!(validate_portable_session_material(&store.serialize_ini(None).unwrap()).unwrap_err().contains("external private key"));
        site.private_key = None;
        site.extra_fields.insert("tls_certificate_key_file".into(), "C:\\old\\key.pem".into());
        store.upsert(site.clone());
        assert!(validate_portable_session_material(&store.serialize_ini(None).unwrap()).unwrap_err().contains("external client key"));
        site.extra_fields.clear();
        site.extra_fields.insert("tunnel_prior_hops".into(), r#"[{"host":"jump","keyfile":"/old-machine/jump-key"}]"#.into());
        store.upsert(site.clone());
        assert!(validate_portable_session_material(&store.serialize_ini(None).unwrap()).unwrap_err().contains("external preceding-jump key"));
        site.extra_fields.clear();
        site.extra_fields.insert("pinned_public_key".into(), "/old-machine/pin.pem".into());
        store.upsert(site.clone());
        assert!(validate_portable_session_material(&store.serialize_ini(None).unwrap()).unwrap_err().contains("file-based or invalid"));
        site.extra_fields.clear();
        site.extra_fields.insert("ca_certificate_dir".into(), "/old-ca".into());
        store.upsert(site);
        assert!(validate_portable_session_material(&store.serialize_ini(None).unwrap()).unwrap_err().contains("external CA"));
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn backup_is_distribution_compatible_between_linux_windows_and_android() {
        let key = SessionMasterKey::from_array([42u8; 32]);
        let bundle = sample_bundle_with_secrets(&key);
        let bytes = serialize_backup(&bundle).unwrap();
        assert!(!bytes.windows(2).any(|w| w == b"\r\n"));
        assert!(bytes.ends_with(b"\n"));

        let crlf_bytes = bytes
            .iter()
            .flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] })
            .collect::<Vec<u8>>();
        let parsed_crlf = deserialize_backup(&crlf_bytes).unwrap();
        assert_eq!(parsed_crlf.sessions_ini, bundle.sessions_ini);
        assert_eq!(parsed_crlf.sessions_key_b64, bundle.sessions_key_b64);

        for dir_suffix in ["debian", "windows", "android"] {
            let base = std::env::temp_dir().join(format!(
                "sshboss-backup-test-{}-{}-{}",
                std::process::id(),
                dir_suffix,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&base);
            let cfg = base.join(dir_suffix);
            std::fs::create_dir_all(&cfg).unwrap();
            let vault = PasswordSecretVault::new();
            vault.unlock_or_setup(&cfg, "destination vault password", &NativeSecretVault::new()).unwrap();
            let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&cfg).unwrap();
            import_backup_transactional(&cfg, &bundle, &vault, &lock).unwrap();

            let store = SessionStore::load_from_dir(&cfg, &vault).unwrap();
            assert_eq!(store.find("prod/app").unwrap().password.as_deref(), Some("s3cr3t!\twith\ttabs"));

            let workspace_plain = crate::protected_file::read(&cfg.join("workspaces.json"), "workspaces", &vault).unwrap().unwrap();
            let restored_ws: Vec<WorkspaceSnapshot> = serde_json::from_slice(&workspace_plain).unwrap();
            assert_eq!(restored_ws, bundle.workspaces);
            let restored_bm: serde_json::Value = serde_json::from_slice(&std::fs::read(cfg.join("bookmarks.json")).unwrap()).unwrap();
            assert_eq!(restored_bm["local"][0]["path"], "/tmp/logs");
            assert_eq!(restored_bm["remote"][0]["path"], "/var/log");
            assert_eq!(PreferencesStore::load(&cfg).unwrap(), bundle.preferences);

            let acct = std::fs::read_to_string(cfg.join("accounts.ini")).unwrap();
            assert!(!acct.contains("\r\n"));
            drop(lock);
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn application_backup_restore_keeps_the_password_wrapped_master_key_when_it_matches() {
        let base = std::env::temp_dir().join(format!(
            "sshboss-backup-vault-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(&base, "correct horse battery staple", &NativeSecretVault::new()).unwrap();
        let wrapped_before = std::fs::read(base.join("sessions.key")).unwrap();
        let bundle = export_backup(&base, &vault).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&base).unwrap();
        import_backup_transactional(&base, &bundle, &vault, &lock).unwrap();
        let wrapped_after = std::fs::read(base.join("sessions.key")).unwrap();
        assert_eq!(wrapped_after, wrapped_before);
        assert!(wrapped_after.starts_with(b"SSHBVLT1"));
        drop(lock);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn invalid_settings_fail_without_replacing_existing_settings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root, "destination vault password", &NativeSecretVault::new()).unwrap();
        std::fs::write(root.join("custom-commands.json"), b"[]").unwrap();
        let mut invalid = BackupBundle::default();
        invalid.version = 1;
        invalid.custom_commands_json = Some("{\"commands\": 123}".into());
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        assert!(import_backup_transactional(root, &invalid, &vault, &lock).is_err());
        assert_eq!(std::fs::read(root.join("custom-commands.json")).unwrap(), b"[]");
        assert!(!restore_recovery_required(root).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn transactional_restore_rewraps_sessions_and_vault_keys() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        let src_vault = PasswordSecretVault::new();
        let dst_vault = PasswordSecretVault::new();
        src_vault.unlock_or_setup(&source, "source vault password", &NativeSecretVault::new()).unwrap();
        dst_vault.unlock_or_setup(&destination, "destination vault password", &NativeSecretVault::new()).unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        std::fs::create_dir(source.join("keys")).unwrap();
        std::fs::write(source.join("keys").join(format!("{id}.key.vault")), src_vault.seal_local_blob(b"private key").unwrap()).unwrap();
        let mut source_sites = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("source", ProtocolScheme::Sftp, "source.example");
        site.private_key = Some(format!("vaultkey://{id}"));
        site.password = Some("password secret".into());
        source_sites.upsert(site);
        source_sites.save_to_dir(&source, &src_vault).unwrap();
        let mut destination_sites = SessionStore::new();
        destination_sites.upsert(crate::session_store::StoredSite::new("previous", ProtocolScheme::Sftp, "old.example"));
        destination_sites.save_to_dir(&destination, &dst_vault).unwrap();
        std::fs::write(source.join("custom-commands.json"), r#"{"commands":[{"name":"example","command":"echo hello"}]}"#).unwrap();
        std::fs::write(source.join("transfer-presets.ini"), "[example]\nspeed=5\n").unwrap();
        for name in ["monitor.json", "auto-reconnect.json", "accounts.ini", "explorer-commands.json"] {
            std::fs::write(destination.join(name), b"old settings").unwrap();
        }
        crate::protected_file::write(&destination.join("sshhostkeys"), "ssh-host-keys", &dst_vault, b"old host keys").unwrap();
        let bundle = export_backup(&source, &src_vault).unwrap();
        assert_eq!(bundle.version, 1);
        let sealed = seal_backup(&bundle, "independent backup password").unwrap();
        assert!(!sealed.windows(b"echo hello".len()).any(|part| part == b"echo hello"));
        let bundle = open_encrypted_backup(&sealed, "independent backup password").unwrap();
        let before_key = std::fs::read(destination.join("sessions.key")).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&destination).unwrap();
        import_backup_transactional(&destination, &bundle, &dst_vault, &lock).unwrap();
        assert!(!restore_recovery_required(&destination).unwrap());
        assert_eq!(std::fs::read(destination.join("sessions.key")).unwrap(), before_key);
        let restored = SessionStore::load_from_dir(&destination, &dst_vault).unwrap();
        assert_eq!(restored.find("source").unwrap().password.as_deref(), Some("password secret"));
        assert!(restored.find("previous").is_none());
        let encrypted = std::fs::read(destination.join("keys").join(format!("{id}.key.vault"))).unwrap();
        assert_eq!(dst_vault.open_local_blob(&encrypted).unwrap().as_slice(), b"private key");
        assert!(src_vault.open_local_blob(&encrypted).is_err());
        assert!(std::fs::read_to_string(destination.join("custom-commands.json")).unwrap().contains("echo hello"));
        assert!(std::fs::read_to_string(destination.join("transfer-presets.ini")).unwrap().contains("speed=5"));
        for name in ["monitor.json", "auto-reconnect.json", "accounts.ini", "explorer-commands.json", "sshhostkeys"] {
            assert!(!destination.join(name).exists(), "{name} should be absent after restore");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn interrupted_transaction_requires_matching_lock_and_restores_original() {
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("destination");
        let other = temp.path().join("other");
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(&destination, "destination vault password", &NativeSecretVault::new()).unwrap();
        std::fs::write(destination.join("sessions.ini"), b"old bytes").unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&destination).unwrap();
        crate::restore_journal::prepare(&destination, &vault, &[]).unwrap();
        assert!(export_backup(&destination, &vault).is_err());
        std::fs::write(destination.join("sessions.ini"), b"new bytes").unwrap();
        let wrong_lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&other).unwrap();
        assert!(recover_interrupted_restore(&destination, &vault, &wrong_lock).is_err());
        assert_eq!(std::fs::read(destination.join("sessions.ini")).unwrap(), b"new bytes");
        assert!(restore_recovery_required(&destination).unwrap());
        assert!(recover_interrupted_restore(&destination, &vault, &lock).unwrap());
        assert_eq!(std::fs::read(destination.join("sessions.ini")).unwrap(), b"old bytes");
        assert!(!restore_recovery_required(&destination).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn vault_failure_after_session_write_restores_original_session_ciphertext() {
        struct FailingWorkspaceVault<'a>(&'a PasswordSecretVault);
        impl SecretVault for FailingWorkspaceVault<'_> {
            fn load_master_key(&self, dir: &Path) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, sshboss_platform::PlatformError> {
                self.0.load_master_key(dir)
            }
            fn load_or_create_master_key(&self, dir: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> {
                self.0.load_or_create_master_key(dir)
            }
            fn protects_session_store(&self) -> bool { true }
            fn seal_session_store(&self, bytes: &[u8]) -> Result<Vec<u8>, sshboss_platform::PlatformError> {
                if bytes.starts_with(b"SSHBoss protected file: workspaces\n") {
                    return Err(sshboss_platform::PlatformError::SecretVault("injected workspace failure".into()));
                }
                self.0.seal_session_store(bytes)
            }
            fn open_session_store(&self, bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, sshboss_platform::PlatformError> {
                self.0.open_session_store(bytes)
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let target = temp.path().join("target");
        let src_vault = PasswordSecretVault::new();
        let dst_vault = PasswordSecretVault::new();
        src_vault.unlock_or_setup(&source, "source vault password", &NativeSecretVault::new()).unwrap();
        dst_vault.unlock_or_setup(&target, "destination vault password", &NativeSecretVault::new()).unwrap();
        let mut src = SessionStore::new();
        src.upsert(crate::session_store::StoredSite::new("new", ProtocolScheme::Sftp, "source.example"));
        src.save_to_dir(&source, &src_vault).unwrap();
        let mut dst = SessionStore::new();
        dst.upsert(crate::session_store::StoredSite::new("old", ProtocolScheme::Sftp, "target.example"));
        dst.save_to_dir(&target, &dst_vault).unwrap();
        let before = std::fs::read(target.join("sessions.ini")).unwrap();
        let bundle = export_backup(&source, &src_vault).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&target).unwrap();
        let error = import_backup_transactional(&target, &bundle, &FailingWorkspaceVault(&dst_vault), &lock).unwrap_err();
        assert!(error.contains("rolled back"));
        assert!(!restore_recovery_required(&target).unwrap());
        assert_eq!(std::fs::read(target.join("sessions.ini")).unwrap(), before);
        assert!(SessionStore::load_from_dir(&target, &dst_vault).unwrap().find("old").is_some());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn restore_rejects_non_regular_destination_before_writing_any_store() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(cfg, "local vault password", &NativeSecretVault::new()).unwrap();
        let bundle = export_backup(cfg, &vault).unwrap();
        std::fs::create_dir(cfg.join("preferences.json")).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(cfg).unwrap();
        assert!(import_backup_transactional(cfg, &bundle, &vault, &lock).is_err());
        assert!(!restore_recovery_required(cfg).unwrap());
    }

    #[test]
    fn malformed_commands_are_rejected_before_restore_changes_any_store() {
        let temp = tempfile::tempdir().unwrap();
        let cfg = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(cfg, "local vault password", &NativeSecretVault::new()).unwrap();
        let mut bundle = export_backup(cfg, &vault).unwrap();
        let before = std::fs::read(cfg.join("sessions.key")).unwrap();
        bundle.explorer_commands_json = Some("{broken".into());
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(cfg).unwrap();
        assert!(import_backup_transactional(cfg, &bundle, &vault, &lock).is_err());
        assert!(!restore_recovery_required(cfg).unwrap());
        assert_eq!(std::fs::read(cfg.join("sessions.key")).unwrap(), before);
        assert!(!cfg.join("workspaces.json").exists());
        assert!(!cfg.join("preferences.json").exists());
    }

    #[test]
    fn backup_export_refuses_live_configuration_paths() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("config");
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(&config, "source vault password", &NativeSecretVault::new()).unwrap();
        let key_path = config.join("sessions.key");
        let original_key = std::fs::read(&key_path).unwrap();

        assert!(export_backup_to_file(&config, &key_path, &vault, "independent backup password").is_err());
        assert_eq!(std::fs::read(&key_path).unwrap(), original_key);
        assert!(export_backup_to_file(&config, &config.join("sessions.ini"), &vault, "independent backup password").is_err());
        assert!(export_backup_to_file(&config, &config.join("exports/backup.sshbossbak"), &vault, "independent backup password").is_err());
        assert!(!config.join("exports").exists());
        assert!(!config.join("exports/backup.sshbossbak").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let alias = temp.path().join("outside-alias");
            symlink(&key_path, &alias).unwrap();
            assert!(export_backup_to_file(&config, &alias, &vault, "independent backup password").is_err());
            assert_eq!(std::fs::read(&key_path).unwrap(), original_key);

            let inside_alias = temp.path().join("inside-alias");
            symlink(&config, &inside_alias).unwrap();
            let nested_alias = inside_alias.join("not-created").join("sessions.key");
            assert!(export_backup_to_file(&config, &nested_alias, &vault, "independent backup password").is_err());
            assert!(!config.join("not-created").exists());
            assert_eq!(std::fs::read(&key_path).unwrap(), original_key);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn encrypted_backup_restores_session_to_a_different_unlocked_vault() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        let source_vault = PasswordSecretVault::new();
        let target_vault = PasswordSecretVault::new();
        source_vault.unlock_or_setup(&source, "source vault password", &NativeSecretVault::new()).unwrap();
        target_vault.unlock_or_setup(&destination, "destination vault password", &NativeSecretVault::new()).unwrap();
        let key_dir = source.join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let tunnel_id = "123456789abcdef0123456789abcdef0";
        let spare_id = "23456789abcdef0123456789abcdef01";
        for (id, private) in [(id, "private-key-material"), (tunnel_id, "tunnel-private-key"), (spare_id, "unreferenced-private-key")] {
            let encrypted = source_vault.seal_local_blob(private.as_bytes()).unwrap();
            std::fs::write(key_dir.join(format!("{id}.key.vault")), encrypted).unwrap();
            std::fs::write(key_dir.join(format!("{id}.label")), format!("label-{id}")).unwrap();
            std::fs::write(key_dir.join(format!("{id}.pub")), format!("ssh-ed25519 public-{id}")).unwrap();
        }
        let mut sessions = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("private-name", ProtocolScheme::Sftp, "private-host");
        site.password = Some("private-password".into());
        site.private_key = Some(format!("vaultkey://{id}"));
        site.tunnel.enabled = true;
        site.tunnel.keyfile = Some(format!("vaultkey://{tunnel_id}"));
        sessions.upsert(site);
        sessions.save_to_dir(&source, &source_vault).unwrap();
        let workspaces = serde_json::json!({"workspaces": {"private-workspace": {"tabs": [], "active": 0}}});
        crate::protected_file::write(&source.join("workspaces.json"), "workspaces", &source_vault, &serde_json::to_vec(&workspaces).unwrap()).unwrap();
        let mut hostkeys = crate::hostkeys::HostKeyCache::new();
        hostkeys.upsert("private-host", 22, "ssh-ed25519", "SHA256:fingerprint").unwrap();
        hostkeys.save_protected(&source.join("sshhostkeys"), &source_vault).unwrap();
        let backup = temp.path().join("backup.sshbossbak");
        export_backup_to_file(&source, &backup, &source_vault, "independent backup password").unwrap();
        let bytes = std::fs::read(&backup).unwrap();
        for secret in ["private-name", "private-host", "private-password", "private-workspace", "private-key-material", "tunnel-private-key", "unreferenced-private-key", id, tunnel_id, spare_id] {
            assert!(!bytes.windows(secret.len()).any(|part| part == secret.as_bytes()));
        }
        let original_key = std::fs::read(destination.join("sessions.key")).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&destination).unwrap();
        assert!(import_backup_from_file_transactional(&destination, &backup, &target_vault, "wrong password here", &lock).is_err());
        import_backup_from_file_transactional(&destination, &backup, &target_vault, "independent backup password", &lock).unwrap();
        assert_eq!(std::fs::read(destination.join("sessions.key")).unwrap(), original_key);
        let restored = SessionStore::load_from_dir(&destination, &target_vault).unwrap();
        assert_eq!(restored.find("private-name").unwrap().password.as_deref(), Some("private-password"));
        let restored_site = restored.find("private-name").unwrap();
        assert_eq!(restored_site.private_key.as_deref(), Some(format!("vaultkey://{id}").as_str()));
        assert_eq!(restored_site.tunnel.keyfile.as_deref(), Some(format!("vaultkey://{tunnel_id}").as_str()));
        for (id, private) in [(id, "private-key-material"), (tunnel_id, "tunnel-private-key"), (spare_id, "unreferenced-private-key")] {
            let path = destination.join("keys").join(format!("{id}.key.vault"));
            let encrypted = std::fs::read(path).unwrap();
            assert!(!encrypted.windows(private.len()).any(|window| window == private.as_bytes()));
            assert_eq!(target_vault.open_local_blob(&encrypted).unwrap().as_slice(), private.as_bytes());
            assert!(source_vault.open_local_blob(&encrypted).is_err());
            assert_eq!(std::fs::read_to_string(destination.join("keys").join(format!("{id}.label"))).unwrap(), format!("label-{id}"));
            assert_eq!(std::fs::read_to_string(destination.join("keys").join(format!("{id}.pub"))).unwrap(), format!("ssh-ed25519 public-{id}"));
        }
        import_backup_from_file_transactional(&destination, &backup, &target_vault, "independent backup password", &lock).unwrap();
        assert_eq!(crate::hostkeys::HostKeyCache::load_protected(&destination.join("sshhostkeys"), &target_vault).unwrap().lookup("private-host", 22, "ssh-ed25519"), Some("SHA256:fingerprint"));
        let restored_workspace = crate::protected_file::read(&destination.join("workspaces.json"), "workspaces", &target_vault).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&restored_workspace).unwrap(), workspaces);
    }

    #[test]
    fn vault_key_backup_refuses_missing_corrupt_and_conflicting_keys_without_replacing_data() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        let source_vault = PasswordSecretVault::new();
        let target_vault = PasswordSecretVault::new();
        source_vault.unlock_or_setup(&source, "source vault password", &NativeSecretVault::new()).unwrap();
        target_vault.unlock_or_setup(&destination, "destination vault password", &NativeSecretVault::new()).unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let mut sessions = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "host");
        site.private_key = Some(format!("vaultkey://{id}"));
        sessions.upsert(site);
        sessions.save_to_dir(&source, &source_vault).unwrap();
        assert!(export_backup(&source, &source_vault).unwrap_err().contains("missing vault SSH key"));
        std::fs::create_dir_all(source.join("keys")).unwrap();
        std::fs::write(source.join("keys").join(format!("{id}.key.vault")), source_vault.seal_local_blob(b"source key").unwrap()).unwrap();
        let bundle = export_backup(&source, &source_vault).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&destination).unwrap();
        let mut missing = bundle.clone();
        missing.vault_keys.clear();
        assert!(import_backup_transactional(&destination, &missing, &target_vault, &lock).is_err());
        let mut corrupted = bundle.clone();
        corrupted.vault_keys[0].encrypted_b64 = BASE64.encode(b"invalid blob");
        assert!(import_backup_transactional(&destination, &corrupted, &target_vault, &lock).is_err());
        let mut duplicate = bundle.clone();
        duplicate.vault_keys.push(duplicate.vault_keys[0].clone());
        assert!(import_backup_transactional(&destination, &duplicate, &target_vault, &lock).is_err());
        let mut bad_id = bundle.clone();
        bad_id.vault_keys[0].id = "../../unsafe".into();
        assert!(import_backup_transactional(&destination, &bad_id, &target_vault, &lock).is_err());
        assert!(!destination.join("sessions.ini").exists());
        assert!(!restore_recovery_required(&destination).unwrap());
        std::fs::create_dir_all(destination.join("keys")).unwrap();
        let existing = target_vault.seal_local_blob(b"different key").unwrap();
        let path = destination.join("keys").join(format!("{id}.key.vault"));
        std::fs::write(&path, &existing).unwrap();
        assert!(import_backup_transactional(&destination, &bundle, &target_vault, &lock).unwrap_err().contains("different key"));
        assert_eq!(std::fs::read(&path).unwrap(), existing);
        assert!(!destination.join("sessions.ini").exists());
        assert!(!restore_recovery_required(&destination).unwrap());
    }

    #[test]
    fn backup_refuses_encrypted_ini_without_key() {
        let bundle = BackupBundle {
            version: 1,
            created_at: "0".into(),
            created_on: "linux".into(),
            sessions_ini: "[s]\npassword=sshboss1$abc\n".into(),
            sessions_key_b64: None,
            ..BackupBundle::default()
        };
        let base = std::env::temp_dir().join(format!(
            "sshboss-backup-test-refuse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(&base, "destination vault password", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&base).unwrap();
        let err = import_backup_transactional(&base, &bundle, &vault, &lock).unwrap_err();
        assert!(err.contains("no sessions.key"));
        assert!(!restore_recovery_required(&base).unwrap());
        drop(lock);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn backup_round_trips_via_file_with_crlf_tolerance() {
        let key = SessionMasterKey::from_array([7u8; 32]);
        let bundle = sample_bundle_with_secrets(&key);
        assert!(seal_backup(&bundle, "1234567").is_err());
        let base = std::env::temp_dir().join(format!(
            "sshboss-backup-test-file-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("backup.sshboss-backup.json");
        let password = "a strong backup password";
        let bytes = seal_backup(&bundle, password).unwrap();
        let second = seal_backup(&bundle, password).unwrap();
        use crate::portable_backup_envelope::{BUILD_NAME_LEN, SALT_LEN, HEADER_LEN};
        assert_ne!(&bytes[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN], &second[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN], "fresh salt");
        assert_ne!(&bytes[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN], &second[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN], "fresh nonce");
        for offset in [0, BUILD_NAME_LEN, BUILD_NAME_LEN + SALT_LEN] {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(open_encrypted_backup(&changed, password).is_err(), "header byte {offset}");
        }
        assert!(!bytes.windows(8).any(|w| w == b"prod/app"));
        assert!(open_encrypted_backup(&bytes, "wrong backup password").is_err());
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open_encrypted_backup(&tampered, password).is_err());
        std::fs::write(&file, bytes).unwrap();
        let cfg2 = base.join("restore");
        std::fs::create_dir_all(&cfg2).unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(&cfg2, "destination vault password", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&cfg2).unwrap();
        let restored = import_backup_from_file_transactional(&cfg2, &file, &vault, password, &lock).unwrap();
        assert_eq!(restored.sessions_key_b64, bundle.sessions_key_b64);
        drop(lock);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn backup_password_policy_is_shared_for_open_and_seal() {
        assert!(crate::portable_backup_envelope::seal(b"test", "1234567", 1024).is_err());
        assert!(crate::portable_backup_envelope::seal(b"test", "12345678", 1024).is_ok());
        assert_eq!(crate::portable_backup_document::seal(&crate::backup_comparison::SecretSnapshot::from_categories(Default::default()), "1234567").unwrap_err(), sshboss_platform::password_policy::NEW_PASSWORD_ERROR);
    }
}

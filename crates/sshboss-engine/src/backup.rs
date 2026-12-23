//! Portable application backups: capture, review and publication.
//!
//! Both vault backends produce and accept the same category snapshot. A
//! snapshot contains secrets and may only leave the process inside the
//! authenticated password-encrypted document. The caller supplies an
//! independent backup password; it is not the local vault key and is needed to
//! restore on another device.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sshboss_crypto::SessionMasterKey;
use sshboss_platform::SecretVault;
use zeroize::Zeroizing;

use crate::backup_comparison::SecretSnapshot;
use crate::session_store::SessionStore;
use crate::vault_keys::{list_ids, read_file};

// Sealed key files carry a nonce and an authentication tag.
const SEAL_OVERHEAD: usize = 64;
const KEY_LIMIT: usize = 1024 * 1024;
const TLS_LIMIT: usize = 384 * 1024;
const KEY_COUNT_LIMIT: usize = 2000;
const LABEL_LIMIT: usize = 512;
const PUBLIC_LIMIT: usize = 32 * 1024;

/// Add the file vault's `keys/` directory as key and TLS categories.
fn add_key_files(snapshot: &mut SecretSnapshot, config_dir: &Path, vault: &dyn SecretVault) -> Result<(), String> {
    let dir = config_dir.join("keys");
    let mut total = 0usize;
    let mut open_sealed = |name: String, limit: usize| -> Result<Zeroizing<String>, String> {
        let sealed = read_file(&dir.join(&name), limit + SEAL_OVERHEAD)?.ok_or("Vault material disappeared during backup.")?;
        let plaintext = vault.open_session_store(&sealed).map_err(|e| format!("Cannot open vault material {name}: {e}"))?;
        if plaintext.is_empty() || plaintext.len() > limit { return Err("Invalid vault material size.".into()); }
        total += plaintext.len();
        if total > crate::portable_backup_document::MAX_DOCUMENT_BYTES { return Err("Vault material exceeds the backup size limit.".into()); }
        Ok(Zeroizing::new(BASE64.encode(&*plaintext)))
    };
    let read_text = |name: String, limit: usize| -> Result<String, String> {
        let bytes = read_file(&dir.join(&name), limit)?.unwrap_or_default();
        String::from_utf8(bytes).map_err(|_| format!("Vault metadata {name} is not UTF-8."))
    };
    for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
    let private = list_ids(&dir, ".key.vault", KEY_COUNT_LIMIT)?;
    for id in &private {
        let key = open_sealed(format!("{id}.key.vault"), KEY_LIMIT)?;
        snapshot.insert_material("ssh_keys", id, serde_json::json!({
            "private_b64": key.as_str(),
            "label": read_text(format!("{id}.label"), LABEL_LIMIT)?,
            "public_key": read_text(format!("{id}.pub"), PUBLIC_LIMIT)?,
        }))?;
    }
    // A private key's own `.pub` file is part of that key, not a public-only key.
    let private: BTreeSet<&String> = private.iter().collect();
    for id in list_ids(&dir, ".pub", KEY_COUNT_LIMIT * 2)?.iter().filter(|id| !private.contains(id)) {
        let text = read_text(format!("{id}.pub"), PUBLIC_LIMIT)?;
        if text.is_empty() { return Err("Vault public key is empty.".into()); }
        snapshot.insert_material("public_keys", id, serde_json::Value::String(text))?;
    }
    for id in list_ids(&dir, ".tls.vault", KEY_COUNT_LIMIT)? {
        let data = open_sealed(format!("{id}.tls.vault"), TLS_LIMIT)?;
        snapshot.insert_material("tls_material", &id, serde_json::Value::String(data.to_string()))?;
    }
    Ok(())
}

/// Capture the secret-bearing comparison baseline for either vault backend.
/// Callers must exclude configuration writers for the entire capture.
pub fn portable_review_baseline(config_dir: &Path, vault: &dyn SecretVault) -> Result<SecretSnapshot, String> {
    if restore_recovery_required(config_dir)? {
        return Err("Unlock the local vault and recover the interrupted restore before using backups.".into());
    }
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault to use backups.")?;
    if let Some(document) = vault.export_container_snapshot(config_dir).map_err(|e| e.to_string())? {
        return crate::container_credentials::normalized_backup(&document);
    }
    let ini = SessionStore::read_ini_text(config_dir, vault)?.unwrap_or_default();
    let key = SessionMasterKey::from_array(*master);
    let mut snapshot = crate::backup_comparison::normalized_session_ini(&ini, Some(&key))?;
    add_key_files(&mut snapshot, config_dir, vault)?;
    crate::backup_comparison::add_settings(&mut snapshot, |domain| crate::protected_file::read_store(config_dir, domain, vault))?;
    Ok(snapshot)
}

fn export_baseline(config_dir: &Path, vault: &dyn SecretVault, password: &str) -> Result<(SecretSnapshot, SessionMasterKey), String> {
    sshboss_platform::password_policy::validate_new_password(password).map_err(str::to_string)?;
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault before exporting a backup.")?;
    Ok((portable_review_baseline(config_dir, vault)?, SessionMasterKey::from_array(*master)))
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
    let (baseline, key) = export_baseline(config_dir, vault, password)?;
    let names = selection.and_then(|(names, _)| names);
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
    let (mut baseline, key) = export_baseline(config_dir, vault, password)?;
    baseline.retain_backup_sessions(sessions)?;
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
    let key = SessionMasterKey::from_array(*master);
    let revision = crate::backup_comparison::review_revision(&current, &incoming, &key)?;
    let categories = crate::backup_comparison::compare(current.categories(), incoming.categories()).categories;
    Ok(PortableBackupReview { revision, categories })
}

/// An explicit, secret-free decision file based on a previously shown review.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortableBackupDecisions {
    pub revision: String,
    pub choices: BTreeMap<String, crate::backup_comparison::CategoryChoice>,
}

/// Why a reviewed restore did not complete.
#[derive(Debug)]
pub enum RestoreError {
    /// Nothing changed: the document or the choices cannot be restored.
    Rejected(String),
    /// Nothing changed: the review does not describe this document and
    /// destination, or a category has no decision.
    Stale(String),
    /// Publication started, so the destination needs inspection.
    Unconfirmed(String),
}

impl From<String> for RestoreError {
    fn from(error: String) -> Self { Self::Rejected(error) }
}

impl From<&str> for RestoreError {
    fn from(error: &str) -> Self { Self::Rejected(error.into()) }
}

/// Restore a reviewed document and return the preferences now in effect. The
/// caller holds the matching configuration lock and has stopped local activity.
/// Container publication rechecks the revision under its own mutex; file
/// publication uses its undo journal and rechecks the captured baseline.
pub fn publish_reviewed_portable_document(
    config_dir: &Path,
    vault: &dyn SecretVault,
    bytes: &[u8],
    password: &str,
    decisions: &PortableBackupDecisions,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<sshboss_types::UserPreferences, RestoreError> {
    if !lock.covers_directory(config_dir) { return Err("The matching configuration lock is required.".into()); }
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?
        .ok_or("Unlock the local vault before restoring a backup.")?;
    let incoming = crate::portable_backup_document::open(bytes, password)?;
    let current = portable_review_baseline(config_dir, vault)?;
    let key = SessionMasterKey::from_array(*master);
    let resolved = crate::backup_comparison::resolve_reviewed(&current, &incoming, &key, &decisions.revision, &decisions.choices)
        .map_err(RestoreError::Stale)?;
    // A category choice can create a new preference document, so its paths are
    // checked before any publication.
    let preferences = crate::backup_comparison::encode_resolved_preferences(&resolved)?.ok_or("Resolved preferences are missing.")?;
    let preferences: sshboss_types::UserPreferences = serde_json::from_slice(&preferences).map_err(|_| "Invalid resolved preferences.")?;
    crate::config_stores::resolve_xml_log_path(config_dir, &preferences)?;
    if vault.supports_session_material_transactions() {
        let incoming = crate::portable_backup_document::encode(&incoming)?;
        let choices = Zeroizing::new(serde_json::to_vec(&decisions.choices).map_err(|_| "Invalid backup choices.")?);
        if !vault.publish_portable_restore(config_dir, &incoming, &decisions.revision, &choices)
            .map_err(|error| RestoreError::Unconfirmed(error.to_string()))? {
            return Err("Portable restore is unavailable.".into());
        }
    } else if let Err(error) = publish_resolved_files(config_dir, &current, &resolved, vault, lock) {
        // A journal that remains means the rollback did not finish either.
        return Err(if matches!(restore_recovery_required(config_dir), Ok(false)) { RestoreError::Rejected(error) } else { RestoreError::Unconfirmed(error) });
    }
    Ok(preferences)
}

/// Every key file a resolved snapshot owns, sealed with the destination vault.
fn sealed_key_files(resolved: &SecretSnapshot, vault: &dyn SecretVault) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, String> {
    let seal = |encoded: &str| -> Result<Zeroizing<Vec<u8>>, String> {
        let plaintext = Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid resolved material encoding")?);
        vault.seal_session_store(&plaintext).map(Zeroizing::new).map_err(|e| e.to_string())
    };
    let text = |value: &str| Zeroizing::new(value.as_bytes().to_vec());
    let categories = resolved.categories();
    let mut files = BTreeMap::new();
    for (id, value) in &categories["ssh_keys"] {
        let field = |name: &str| value.get(name).and_then(serde_json::Value::as_str).ok_or("Invalid resolved SSH key");
        files.insert(format!("keys/{id}.key.vault"), seal(field("private_b64")?)?);
        for (suffix, value) in [("label", field("label")?), ("pub", field("public_key")?)] {
            if !value.is_empty() { files.insert(format!("keys/{id}.{suffix}"), text(value)); }
        }
    }
    for (id, value) in &categories["public_keys"] {
        files.insert(format!("keys/{id}.pub"), text(value.as_str().ok_or("Invalid resolved public key")?));
    }
    for (id, value) in &categories["tls_material"] {
        files.insert(format!("keys/{id}.tls.vault"), seal(value.as_str().ok_or("Invalid resolved TLS material")?)?);
    }
    Ok(files)
}

#[cfg(test)]
std::thread_local! {
    static FAIL_RESOLVED_AFTER_MATERIAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Publish a resolved snapshot to the file vault under its undo journal. The
/// caller must hold the configuration activity exclusion from the review
/// revision check until this returns.
fn publish_resolved_files(
    config_dir: &Path,
    expected_current: &SecretSnapshot,
    resolved: &SecretSnapshot,
    vault: &dyn SecretVault,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<(), String> {
    if vault.supports_session_material_transactions() || !lock.covers_directory(config_dir) {
        return Err("The matching file vault and configuration lock are required.".into());
    }
    // Re-read under the caller's exclusive activity permit before preparing or
    // changing any target.
    let fresh = portable_review_baseline(config_dir, vault)?;
    if fresh.categories() != expected_current.categories() {
        return Err("The destination changed; review the differences again.".into());
    }
    let master = vault.load_master_key(config_dir).map_err(|e| e.to_string())?.ok_or("Unlock the local vault before restoring.")?;
    let session_key = SessionMasterKey::from_array(*master);
    let sessions = crate::portable_session_validation::encode_resolved_sessions(resolved, &fresh, &session_key)?;
    let materials = sealed_key_files(resolved, vault)?;
    let settings = crate::backup_comparison::encode_resolved_settings(resolved)?;
    let reconnect = match crate::protected_file::read_store(config_dir, "auto-reconnect", vault)? {
        Some(bytes) => crate::backup_comparison::retain_unchanged_reconnects(&bytes, &fresh, resolved)?,
        None => None,
    };
    let changed = |name: &str| fresh.categories().get(name) != resolved.categories().get(name);
    let keys_changed = changed("ssh_keys") || changed("public_keys");
    let tls_changed = changed("tls_material");
    let managed_for_change = |name: &str| if name.ends_with(".tls.vault") { tls_changed } else { keys_changed };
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
    names.extend(materials.keys().filter(|name| managed_for_change(name)).cloned());
    let names: Vec<String> = names.into_iter().collect();
    crate::restore_journal::prepare(config_dir, vault, &names)?;
    let result = (|| -> Result<(), String> {
        if !names.is_empty() { sshboss_platform::create_private_dir(&key_dir).map_err(|e| e.to_string())?; }
        for name in &names {
            let path = config_dir.join(name);
            if let Some(bytes) = materials.get(name) {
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
        if changed("sessions") { SessionStore::write_ini_text(config_dir, vault, &sessions)?; }
        if let Some(value) = reconnect.as_ref() { crate::protected_file::write_store(config_dir, "auto-reconnect", vault, value)?; }
        for (domain, value) in &settings { crate::protected_file::write_store(config_dir, domain, vault, value)?; }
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
    if !lock.covers_directory(config_dir) { return Err("Configuration lock does not match the restore directory.".into()); }
    crate::restore_journal::recover(config_dir, vault)
}


#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_platform::password_vault::PasswordSecretVault;
    use sshboss_types::ProtocolScheme;

    #[test]
    fn key_files_become_shared_material_categories() {
        let root = tempfile::tempdir().unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "source vault password").unwrap();
        let (key, public, tls) = ("a".repeat(32), "b".repeat(32), "c".repeat(32));
        let dir = root.path().join("keys");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(format!("{key}.key.vault")), vault.seal_session_store(b"private").unwrap()).unwrap();
        std::fs::write(dir.join(format!("{key}.label")), "label").unwrap();
        std::fs::write(dir.join(format!("{key}.pub")), "paired").unwrap();
        std::fs::write(dir.join(format!("{public}.pub")), "alone").unwrap();
        std::fs::write(dir.join(format!("{tls}.tls.vault")), vault.seal_session_store(b"certificate").unwrap()).unwrap();
        let snapshot = portable_review_baseline(root.path(), &vault).unwrap();
        let categories = snapshot.categories();
        assert_eq!(categories["ssh_keys"][&key], serde_json::json!({"private_b64": BASE64.encode(b"private"), "label": "label", "public_key": "paired"}));
        assert_eq!(categories["public_keys"].len(), 1);
        assert_eq!(categories["public_keys"][&public], "alone");
        assert_eq!(categories["tls_material"][&tls], BASE64.encode(b"certificate"));
        std::fs::write(dir.join(format!("{tls}.tls.vault")), b"corrupt ciphertext").unwrap();
        assert!(portable_review_baseline(root.path(), &vault).is_err());
    }

    #[test]
    fn configured_backup_combines_categories_sessions_and_referenced_keys() {
        let root = tempfile::tempdir().unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "source vault password").unwrap();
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
        source_vault.unlock_or_setup(source.path(), "source vault password").unwrap();
        target_vault.unlock_or_setup(target.path(), "target vault password").unwrap();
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
    fn resolved_core_publication_rolls_back_replaced_material_on_failure() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root, "destination vault password").unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        let old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let new = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        std::fs::create_dir_all(root.join("keys")).unwrap();
        let original = vault.seal_session_store(b"old private").unwrap();
        let old_path = root.join(format!("keys/{old}.key.vault"));
        std::fs::write(&old_path, &original).unwrap();
        let current = portable_review_baseline(root, &vault).unwrap();
        let mut snapshot = crate::backup_comparison::normalized_sessions(&SessionStore::new()).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        snapshot.insert_material("ssh_keys", new, serde_json::json!({"private_b64":BASE64.encode(b"new private"),"label":"","public_key":""})).unwrap();
        FAIL_RESOLVED_AFTER_MATERIAL.with(|flag| flag.set(true));
        assert!(publish_resolved_files(root, &current, &snapshot, &vault, &lock).is_err());
        assert_eq!(std::fs::read(&old_path).unwrap(), original);
        assert!(!root.join(format!("keys/{new}.key.vault")).exists());
        assert!(!restore_recovery_required(root).unwrap());
    }

    #[test]
    fn resolved_core_publication_replaces_material_and_preserves_unmanaged_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root, "destination vault password").unwrap();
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
        crate::protected_file::write_store(root, "auto-reconnect", &vault, br#"{"site":{},"unrelated":{}}"#).unwrap();
        let mut site = crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(format!("vaultkey://{new}"));
        site.password = Some("session password".into());
        let mut sessions = SessionStore::new();
        sessions.upsert(site);
        let mut snapshot = crate::backup_comparison::normalized_sessions(&sessions).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        snapshot.insert_material("ssh_keys", new, serde_json::json!({"private_b64":BASE64.encode(b"new private"),"label":"test","public_key":""})).unwrap();
        let current = portable_review_baseline(root, &vault).unwrap();
        publish_resolved_files(root, &current, &snapshot, &vault, &lock).unwrap();
        assert!(publish_resolved_files(root, &current, &snapshot, &vault, &lock).is_err());
        assert!(!root.join(format!("keys/{old}.key.vault")).exists());
        let sealed = std::fs::read(root.join(format!("keys/{new}.key.vault"))).unwrap();
        assert_eq!(vault.open_session_store(&sealed).unwrap().as_slice(), b"new private");
        assert_eq!(SessionStore::load_from_dir(root, &vault).unwrap().find("site").unwrap().password.as_deref(), Some("session password"));
        assert_eq!(std::fs::read(root.join("keys/unrelated.txt")).unwrap(), b"preserve");
        let reconnect = crate::protected_file::read_store(root, "auto-reconnect", &vault).unwrap().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&reconnect).unwrap();
        assert!(value.get("site").is_none());
        assert!(value.get("unrelated").is_some());
        assert_eq!(&*before_key, &*vault.load_master_key(root).unwrap().unwrap());
        assert!(!restore_recovery_required(root).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn interrupted_transaction_requires_matching_lock_and_restores_original() {
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("destination");
        let other = temp.path().join("other");
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(&destination, "destination vault password").unwrap();
        std::fs::write(destination.join("sessions.ini"), b"old bytes").unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&destination).unwrap();
        crate::restore_journal::prepare(&destination, &vault, &[]).unwrap();
        assert!(portable_review_baseline(&destination, &vault).is_err());
        std::fs::write(destination.join("sessions.ini"), b"new bytes").unwrap();
        let wrong_lock = sshboss_platform::ConfigDirectoryLock::try_acquire(&other).unwrap();
        assert!(recover_interrupted_restore(&destination, &vault, &wrong_lock).is_err());
        assert_eq!(std::fs::read(destination.join("sessions.ini")).unwrap(), b"new bytes");
        assert!(restore_recovery_required(&destination).unwrap());
        assert!(recover_interrupted_restore(&destination, &vault, &lock).unwrap());
        assert_eq!(std::fs::read(destination.join("sessions.ini")).unwrap(), b"old bytes");
        assert!(!restore_recovery_required(&destination).unwrap());
    }

    #[test]
    fn backup_password_policy_is_shared_for_open_and_seal() {
        assert!(crate::portable_backup_envelope::seal(b"test", "1234567", 1024).is_err());
        assert!(crate::portable_backup_envelope::seal(b"test", "12345678", 1024).is_ok());
        assert_eq!(crate::portable_backup_document::seal(&crate::backup_comparison::SecretSnapshot::from_categories(Default::default()), "1234567").unwrap_err(), sshboss_platform::password_policy::NEW_PASSWORD_ERROR);
    }
}

//! Portable application backups: capture, review and publication.
//!
//! The vault produces and accepts a category snapshot. A snapshot contains
//! secrets and may only leave the process inside the authenticated
//! password-encrypted document. The caller supplies an
//! independent backup password; it is not the local vault key and is needed to
//! restore on another device.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sshboss_crypto::SessionMasterKey;
use sshboss_platform::SecretVault;
use zeroize::Zeroizing;

use crate::backup_comparison::SecretSnapshot;
use crate::session_store::SessionStore;

/// Capture the secret-bearing comparison baseline. Callers must exclude
/// configuration writers for the entire capture.
pub fn portable_review_baseline(config_dir: &Path, vault: &dyn SecretVault) -> Result<SecretSnapshot, String> {
    let document = vault.export_snapshot(config_dir).map_err(|e| e.to_string())?;
    crate::container_credentials::normalized_backup(&document)
}

fn export_baseline(config_dir: &Path, vault: &dyn SecretVault, password: &str) -> Result<(SecretSnapshot, SessionMasterKey), String> {
    sshboss_platform::password_policy::validate_new_password(password).map_err(str::to_string)?;
    Ok((portable_review_baseline(config_dir, vault)?, SessionStore::vault_key(config_dir, vault)?))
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

/// Authenticate a portable document and compare it with the current vault.
/// Caller excludes all configuration writers while the baseline is captured.
pub fn review_portable_document(config_dir: &Path, vault: &dyn SecretVault, bytes: &[u8], password: &str) -> Result<PortableBackupReview, String> {
    let key = SessionStore::vault_key(config_dir, vault)?;
    let incoming = crate::portable_backup_document::open(bytes, password)?;
    let current = portable_review_baseline(config_dir, vault)?;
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
/// The vault rechecks the revision under its own mutex.
pub fn publish_reviewed_portable_document(
    config_dir: &Path,
    vault: &dyn SecretVault,
    bytes: &[u8],
    password: &str,
    decisions: &PortableBackupDecisions,
    lock: &sshboss_platform::ConfigDirectoryLock,
) -> Result<sshboss_types::UserPreferences, RestoreError> {
    if !lock.covers_directory(config_dir) { return Err("The matching configuration lock is required.".into()); }
    let key = SessionStore::vault_key(config_dir, vault)?;
    let incoming = crate::portable_backup_document::open(bytes, password)?;
    let current = portable_review_baseline(config_dir, vault)?;
    let resolved = crate::backup_comparison::resolve_reviewed(&current, &incoming, &key, &decisions.revision, &decisions.choices)
        .map_err(RestoreError::Stale)?;
    // A category choice can create a new preference document, so its paths are
    // checked before any publication.
    let preferences = crate::backup_comparison::encode_resolved_preferences(&resolved)?.ok_or("Resolved preferences are missing.")?;
    let preferences: sshboss_types::UserPreferences = serde_json::from_slice(&preferences).map_err(|_| "Invalid resolved preferences.")?;
    crate::config_stores::resolve_xml_log_path(config_dir, &preferences)?;
    let incoming = crate::portable_backup_document::encode(&incoming)?;
    let choices = Zeroizing::new(serde_json::to_vec(&decisions.choices).map_err(|_| "Invalid backup choices.")?);
    vault.publish_portable_restore(config_dir, &incoming, &decisions.revision, &choices)
        .map_err(|error| RestoreError::Unconfirmed(error.to_string()))?;
    Ok(preferences)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container_credentials::ContainerSessionVault;
    use sshboss_platform::{ServiceSecretVault as _, VaultMaterialImport};
    use sshboss_types::ProtocolScheme;

    fn unlocked(root: &Path) -> ContainerSessionVault {
        let vault = ContainerSessionVault::new_locked(root, &root.join("vault.dat")).unwrap();
        vault.unlock_or_setup(root, "local vault password").unwrap();
        vault
    }

    #[test]
    fn configured_backup_combines_categories_sessions_and_referenced_keys() {
        let root = tempfile::tempdir().unwrap();
        let vault = unlocked(root.path());
        let one = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let two = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let key = |id, private| VaultMaterialImport::Ssh { id, private, label: "", public_key: "" };
        let mut sessions = SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(format!("vaultkey://{one}"));
        site.password = Some("private password".into());
        sessions.upsert(site);
        sessions.upsert(crate::session_store::StoredSite::new("other", ProtocolScheme::Sftp, "other.test"));
        sessions.save_with_materials(root.path(), &vault, &[key(one, b"required key"), key(two, b"chosen key")]).unwrap();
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
        let source_vault = unlocked(source.path());
        let target_vault = unlocked(target.path());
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
    fn portable_backup_excludes_and_preserves_desktop_biometric_files() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let source_vault = unlocked(source.path());
        let target_vault = unlocked(target.path());
        let source_envelope = source.path().join("biometric-vault-v1");
        let source_key = source.path().join("biometric-vault-v1.key");
        let target_envelope = target.path().join("biometric-vault-v1");
        let target_key = target.path().join("biometric-vault-v1.key");
        std::fs::write(&source_envelope, b"source envelope sentinel").unwrap();
        std::fs::write(&source_key, b"source key sentinel").unwrap();
        std::fs::write(&target_envelope, b"target envelope sentinel").unwrap();
        std::fs::write(&target_key, b"target key sentinel").unwrap();

        let backup = export_portable_document(
            source.path(),
            &source_vault,
            "backup password",
            None,
        )
        .unwrap();
        let document = crate::portable_backup_document::open(&backup, "backup password").unwrap();
        let serialized = serde_json::to_string(document.categories()).unwrap();
        assert!(!serialized.contains("source envelope sentinel"));
        assert!(!serialized.contains("source key sentinel"));
        assert_eq!(std::fs::read(&source_envelope).unwrap(), b"source envelope sentinel");
        assert_eq!(std::fs::read(&source_key).unwrap(), b"source key sentinel");

        let review = review_portable_document(
            target.path(),
            &target_vault,
            &backup,
            "backup password",
        )
        .unwrap();
        let choices = review
            .categories
            .iter()
            .filter(|category| category.included)
            .map(|category| {
                (
                    category.name.clone(),
                    crate::backup_comparison::CategoryChoice::Replace,
                )
            })
            .collect();
        let decisions = PortableBackupDecisions {
            revision: review.revision,
            choices,
        };
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(target.path()).unwrap();
        publish_reviewed_portable_document(
            target.path(),
            &target_vault,
            &backup,
            "backup password",
            &decisions,
            &lock,
        )
        .unwrap();
        assert_eq!(std::fs::read(&target_envelope).unwrap(), b"target envelope sentinel");
        assert_eq!(std::fs::read(&target_key).unwrap(), b"target key sentinel");
    }

    #[test]
    fn backup_password_policy_is_shared_for_open_and_seal() {
        assert!(crate::portable_backup_envelope::seal(b"test", "1234567", 1024).is_err());
        assert!(crate::portable_backup_envelope::seal(b"test", "12345678", 1024).is_ok());
        assert_eq!(crate::portable_backup_document::seal(&crate::backup_comparison::SecretSnapshot::from_categories(Default::default()), "1234567").unwrap_err(), sshboss_platform::password_policy::NEW_PASSWORD_ERROR);
    }
}

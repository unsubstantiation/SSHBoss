//! Saved preferences and the customizable installer scripts they hold.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sshboss_platform::SecretVault;
use sshboss_proto::remote_desktop::{
    install_script_for_kind, x2go_xfce_install_script, RemoteDesktopKind,
};
use sshboss_types::UserPreferences;

/// Validate and resolve the XML action-log destination before publishing preferences.
pub fn resolve_xml_log_path(config_root: &Path, prefs: &UserPreferences) -> Result<Option<PathBuf>, String> {
        if !prefs.xml_log_enabled {
            return Ok(None);
        }
        let raw = prefs.xml_log_path.trim();
        if raw.is_empty() {
            return Ok(Some(config_root.join("session-actions.xml")));
        }
        if raw.chars().any(char::is_control) {
            return Err("XML log path must not contain control characters.".to_string());
        }
        let candidate = Path::new(raw);
        if candidate
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("XML log path must not contain '..' parent traversal.".to_string());
        }
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            config_root.join(candidate)
        };
        let ext_ok = resolved
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xml"));
        if !ext_ok {
            return Err("XML log file path must end with '.xml'.".to_string());
        }
        if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err("XML log path must be a regular file, not a directory or symlink.".to_string());
            }
        }
        Ok(Some(resolved))
     }

/// Upper bound on a customized remote installer script stored in preferences or
/// submitted for execution.
pub const MAX_CUSTOM_INSTALL_SCRIPT_BYTES: usize = 64 * 1024;

/// Canonical installer script targets customizable by the user.
pub const INSTALL_SCRIPT_TARGETS: &[&str] = &[
    "mosh",
    "rdp",
    "x2go",
    "x2go_xfce",
];

/// Maps a target or protocol alias to its canonical installer script key.
pub fn canonical_install_script_target(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mosh" => Some("mosh"),
        "rdp" | "xrdp" => Some("rdp"),
        "x2go" => Some("x2go"),
        "x2go_xfce" | "x2go-xfce" | "xfce" => Some("x2go_xfce"),
        _ => None,
    }
}

/// Returns the shipped built-in installer script for a canonical or aliased target.
pub fn default_install_script_for_target(target: &str) -> Option<String> {
    match canonical_install_script_target(target)? {
        "mosh" => Some(sshboss_proto::mosh::mosh_install_script()),
        "rdp" => Some(install_script_for_kind(RemoteDesktopKind::Rdp)),
        "x2go" => Some(install_script_for_kind(RemoteDesktopKind::X2Go)),
        "x2go_xfce" => Some(x2go_xfce_install_script().to_string()),
        _ => None,
    }
}

/// Validates and normalizes an edited or customized installer script (CRLF -> LF,
/// non-empty, no NUL bytes, bounded to `MAX_CUSTOM_INSTALL_SCRIPT_BYTES`).
pub fn normalize_install_script_text(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("Installer script must not contain NUL bytes.".to_string());
    }
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.len() > MAX_CUSTOM_INSTALL_SCRIPT_BYTES {
        return Err("Installer script exceeds the 64 KiB limit.".to_string());
    }
    if normalized.trim().is_empty() {
        return Err("Installer script must not be empty.".to_string());
    }
    Ok(normalized)
}

/// Validates and canonicalizes a `custom_install_scripts` map. Entries identical
/// to the shipped built-in script are omitted so `is_custom` reflects actual changes.
pub fn sanitize_custom_install_scripts_map(
    raw: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut cleaned = BTreeMap::new();
    for (key, value) in raw {
        let Some(canon) = canonical_install_script_target(key) else {
            return Err(format!("Unsupported installer script target '{key}'."));
        };
        let normalized = normalize_install_script_text(value)?;
        let default_norm = default_install_script_for_target(canon)
            .map(|d| d.replace("\r\n", "\n").replace('\r', "\n"))
            .unwrap_or_default();
        if normalized != default_norm {
            cleaned.insert(canon.to_string(), normalized);
        }
    }
    Ok(cleaned)
}

/// Resolves `(effective_script, default_script, is_custom)` for `target`.
pub fn resolve_install_script(
    prefs: &UserPreferences,
    target: &str,
) -> Option<(String, String, bool)> {
    let canon = canonical_install_script_target(target)?;
    let default_script = default_install_script_for_target(canon)?;
    if let Some(custom_raw) = prefs.custom_install_scripts.get(canon) {
        if let Ok(normalized) = normalize_install_script_text(custom_raw) {
            if normalized != default_script {
                return Some((normalized, default_script, true));
            }
        }
    }
    Some((default_script.clone(), default_script, false))
}

pub struct PreferencesStore;

impl PreferencesStore {
    /// Container-backed preferences are unavailable until the vault is unlocked.
    pub fn load(config_dir: &Path, vault: &dyn SecretVault) -> Result<UserPreferences, String> {
        match crate::protected_file::read_store(config_dir, "preferences", vault)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("Invalid saved preferences: {e}")),
            None => Ok(UserPreferences::default()),
        }
    }

    pub fn save(config_dir: &Path, vault: &dyn SecretVault, prefs: &UserPreferences) -> Result<(), String> {
        let rendered = zeroize::Zeroizing::new(serde_json::to_vec(prefs).map_err(|e| format!("Cannot serialize preferences: {e}"))?);
        crate::protected_file::write_store(config_dir, "preferences", vault, &rendered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let vault = sshboss_test_support::UnlockedVault;
        assert_eq!(PreferencesStore::load(dir.path(), &vault).unwrap(), UserPreferences::default());
        let prefs = UserPreferences { filemask: "*.rs".into(), newer_only: true, ..Default::default() };
        PreferencesStore::save(dir.path(), &vault, &prefs).unwrap();
        assert_eq!(PreferencesStore::load(dir.path(), &vault).unwrap(), prefs);
    }

    #[test]
    fn custom_install_scripts_normalize_crlf_enforce_bounds_and_fall_back_to_defaults() {
        for &target in INSTALL_SCRIPT_TARGETS {
            let prefs = UserPreferences::default();
            let (effective, default_script, is_custom) =
                resolve_install_script(&prefs, target).expect("known target");
            assert!(!is_custom);
            assert_eq!(effective, default_script);
            assert!(default_script.starts_with("#!/bin/bash\n"));
        }

        assert_eq!(
            normalize_install_script_text("#!/bin/sh\r\necho custom\r\n").unwrap(),
            "#!/bin/sh\necho custom\n"
        );
        assert!(normalize_install_script_text("   \n\t  ").is_err());
        assert!(normalize_install_script_text("#!/bin/sh\necho \0 bad\n").is_err());
        assert!(
            normalize_install_script_text(&"x".repeat(MAX_CUSTOM_INSTALL_SCRIPT_BYTES + 1))
                .is_err()
        );

        let mut raw = BTreeMap::new();
        raw.insert("XFCE".to_string(), "#!/bin/sh\r\ndoas apk add xfce4\r\n".to_string());
        raw.insert(
            "mosh".to_string(),
            default_install_script_for_target("mosh").unwrap(),
        );
        let cleaned = sanitize_custom_install_scripts_map(&raw).unwrap();
        assert_eq!(cleaned.len(), 1);
        assert_eq!(
            cleaned.get("x2go_xfce").map(String::as_str),
            Some("#!/bin/sh\ndoas apk add xfce4\n")
        );

        let mut prefs = UserPreferences::default();
        prefs.custom_install_scripts = cleaned;
        let (xfce_eff, xfce_def, xfce_custom) =
            resolve_install_script(&prefs, "x2go_xfce").unwrap();
        assert!(xfce_custom);
        assert_eq!(xfce_eff, "#!/bin/sh\ndoas apk add xfce4\n");
        assert_ne!(xfce_eff, xfce_def);

        let (mosh_eff, mosh_def, mosh_custom) = resolve_install_script(&prefs, "mosh").unwrap();
        assert!(!mosh_custom);
        assert_eq!(mosh_eff, mosh_def);
    }
}

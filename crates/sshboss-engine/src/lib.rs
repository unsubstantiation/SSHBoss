//! Shared transfer, synchronization, filemask, permission, session-storage,
//! host-key cache, and session-importer engine.

pub mod backup;
pub mod byte_size;
pub mod backup_comparison;
pub mod config_stores;
pub mod container_credentials;
pub mod editor;
pub mod filemask;
pub mod hostkeys;
pub mod importers;
pub mod jump_keys;
pub mod offlineotp_vault;
pub mod portable_backup_envelope;
pub mod portable_backup_document;
pub mod portable_session_validation;
pub mod keepuptodate;
pub mod monitor_settings;
pub mod presets;
pub mod protected_file;
pub(crate) mod restore_journal;
pub mod script;
pub mod script_params;
pub mod session_store;
pub mod sync_planner;
pub mod text_mode;
pub mod transfer;
pub mod upload_snapshot;
pub mod upload_operation;
pub mod upload_recovery;
pub mod url_and_raw;
pub mod xml_log;
pub mod vault_keys;
pub mod vault_material;
pub mod vault_staging;

use sshboss_crypto::SessionMasterKey;
use sshboss_types::SessionConfig;

pub use config_stores::{
    canonical_install_script_target, default_install_script_for_target,
    normalize_install_script_text, resolve_install_script, sanitize_custom_install_scripts_map,
    BookmarksStore, PreferencesStore, WorkspacesStore, INSTALL_SCRIPT_TARGETS,
    MAX_CUSTOM_INSTALL_SCRIPT_BYTES,
};
pub use hostkeys::{format_host_port_key, CachedHostKeyEntry, HostKeyCache};
pub use importers::{
    decode_filezilla_remote_dir, decode_import_text_bytes, parse_filezilla_xml,
    parse_ini_sessions, parse_openssh_config, parse_putty_sessions, parse_rclone_config,
    read_putty_sessions_dir,
};
pub use session_store::{escape_ini_value, unescape_ini_value, SessionStore, StoredSite};

/// Standard partial-upload suffix used before atomic rename to destination.
pub fn filepart_name(target_name: &str) -> String {
    format!("{target_name}.filepart")
}

/// Evaluates the name-only form of the authoritative
/// [`filemask::FileMask`] syntax. Both comma and semicolon separate tokens;
/// `|` separates include and exclude groups. Wildcards are case-sensitive and
/// Unicode-scalar aware, matching the transfer mask for this subset.
///
/// This compatibility helper intentionally does not evaluate size/date
/// criteria or relative-path tokens; the transfer engine does so through
/// `FileMask::accepts`. Such transfer-only masks are rejected rather than
/// evaluated against incomplete metadata. Callers that have the full entry
/// should use `FileMask::accepts` directly.
pub fn filemask_matches(mask_spec: &str, name: &str, is_directory: bool) -> bool {
    let mask = match filemask::FileMask::parse(mask_spec) {
        Ok(mask) => mask,
        Err(_) => return false,
    };
    let is_name_only = mask
        .include
        .iter()
        .chain(&mask.exclude)
        .all(|token| token.criteria.is_empty() && !token.is_path);
    if !is_name_only {
        return false;
    }
    mask.accepts_name(name, is_directory)
}

/// Parses an octal (`0644`, `755`) or symbolic (`u+x,go-w`) permission mode
/// against `current_mode`, matching `chmod` semantics in `Commands.cpp`.
///
/// The parsing itself lives in [`filemask::parse_permissions_expr`], which the
/// script interpreter, the service handlers and this wrapper all share, so a
/// mode means the same thing everywhere.
pub fn parse_chmod_spec(spec: &str, current_mode: u32) -> Result<u32, String> {
    filemask::parse_permissions_expr(spec, current_mode, false)
}

/// Convenience wrapper parsing `sessions.ini` into `SessionConfig` profiles.
pub fn parse_sessions_ini(
    ini_text: &str,
    master_key: Option<&SessionMasterKey>,
) -> Result<Vec<SessionConfig>, String> {
    let store = SessionStore::parse_ini(ini_text, master_key)?;
    Ok(store
        .sites()
        .iter()
        .map(StoredSite::to_session_config)
        .collect())
}

/// Convenience wrapper serializing `SessionConfig` profiles into `sessions.ini`.
pub fn serialize_sessions_ini(
    sessions: &[SessionConfig],
    master_key: Option<&SessionMasterKey>,
) -> Result<String, String> {
    let mut store = SessionStore::new();
    for cfg in sessions {
        store.upsert(StoredSite::from_session_config(cfg));
    }
    store.serialize_ini(master_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_types::ProtocolScheme;

    #[test]
    fn filemask_supports_include_and_exclude_lists() {
        assert!(filemask_matches("*.rs;*.toml|target*", "lib.rs", false));
        assert!(!filemask_matches("*.rs;*.toml|*test*", "lib_test.rs", false));
        assert!(!filemask_matches("*.LOG", "transfer.log", false));
        assert!(filemask_matches("*.LOG", "transfer.LOG", false));
        assert!(filemask_matches("*.rs,*.toml", "lib.toml", false));
        assert!(!filemask_matches("*.*", "README", false));
        assert!(filemask_matches("", "anything", false));
        assert!(filemask_matches("a|b|c", "a", false) == false);
    }

    #[test]
    fn filemask_matches_shared_conformance_table() {
        #[derive(serde::Deserialize)]
        struct Case {
            mask: String,
            name: String,
            is_dir: bool,
            expected: bool,
        }
        #[derive(serde::Deserialize)]
        struct Fixture {
            cases: Vec<Case>,
        }
        let fixture: Fixture = serde_json::from_str(include_str!(
            "../../../fixtures/masks/conformance.json"
        ))
        .expect("shared filemask conformance fixture");
        for case in fixture.cases {
            assert_eq!(
                filemask_matches(&case.mask, &case.name, case.is_dir),
                case.expected,
                "mask={:?} name={:?} is_dir={}",
                case.mask,
                case.name,
                case.is_dir
            );
            // The canonical transfer matcher must agree for this simple
            // name-only subset, not merely the compatibility helper.
            let canonical = filemask::FileMask::parse(&case.mask)
                .map(|mask| mask.accepts_name(&case.name, case.is_dir))
                .unwrap_or(false);
            assert_eq!(
                canonical, case.expected,
                "FileMask disagreement for mask={:?} name={:?} is_dir={}",
                case.mask, case.name, case.is_dir
            );
        }
    }

    #[test]
    fn chmod_supports_octal_and_symbolic_modes() {
        assert_eq!(parse_chmod_spec("0640", 0o777).unwrap(), 0o640);
        assert_eq!(parse_chmod_spec("u+x,go-w", 0o664).unwrap(), 0o744);
        assert_eq!(parse_chmod_spec("a=r", 0o755).unwrap(), 0o444);
    }

    #[test]
    fn sessions_ini_round_trips_encrypted_passwords() {
        let key = SessionMasterKey::from_array([9u8; 32]);
        let sample = vec![SessionConfig {
            name: "prod-sftp".to_string(),
            protocol: ProtocolScheme::Sftp,
            host: "10.0.0.12".to_string(),
            port: 2222,
            username: "deploy".to_string(),
            password: Some("hunter2!".to_string()),
            keyfile: None,
            hostkey: "SHA256:abc123".to_string(),
            initial_dir: "/var/www".to_string(),
            local_dir: String::new(),
            tunnel: None,
        }];
        let rendered = serialize_sessions_ini(&sample, Some(&key)).expect("serialize");
        assert!(rendered.contains("password=sshboss1$"));
        assert!(!rendered.contains("hunter2!"));
        let parsed = parse_sessions_ini(&rendered, Some(&key)).expect("parse");
        assert_eq!(parsed, sample);
    }
}

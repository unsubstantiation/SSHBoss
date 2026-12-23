//! Shared transfer, synchronization, filemask, permission, session-storage,
//! host-key cache, and session-importer engine.

pub mod backup;
pub mod byte_size;
pub mod backup_comparison;
pub mod config_stores;
pub mod container_credentials;
pub mod custom_commands;
pub mod editor;
pub mod filemask;
pub mod hostkeys;
pub mod importers;
pub mod jump_keys;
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


pub use config_stores::{
    canonical_install_script_target, default_install_script_for_target,
    normalize_install_script_text, resolve_install_script, sanitize_custom_install_scripts_map,
    PreferencesStore, INSTALL_SCRIPT_TARGETS,
    MAX_CUSTOM_INSTALL_SCRIPT_BYTES,
};
pub use hostkeys::{format_host_port_key, CachedHostKeyEntry, HostKeyCache};
pub use importers::{
    decode_filezilla_remote_dir, decode_import_text_bytes, parse_filezilla_xml,
    parse_ini_sessions, parse_openssh_config, parse_putty_sessions, parse_rclone_config,
    read_putty_sessions_dir,
};
pub use session_store::{escape_ini_value, unescape_ini_value, SessionStore, StoredSite};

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

#[cfg(test)]
mod tests {
    use super::*;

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

}

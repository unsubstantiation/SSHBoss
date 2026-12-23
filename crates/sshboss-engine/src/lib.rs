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
    default_install_script_for_target, install_script_target,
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

/// The item stored under `name`, or failing that one whose name differs only in case.
pub(crate) fn find_by_name<'a, T>(
    items: &'a [T],
    name: &str,
    name_of: impl Fn(&T) -> &str,
) -> Option<&'a T> {
    items
        .iter()
        .find(|item| name_of(item) == name)
        .or_else(|| items.iter().find(|item| name_of(item).eq_ignore_ascii_case(name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filemask_supports_include_and_exclude_lists() {
        let accepts = |mask: &str, name: &str| {
            filemask::FileMask::parse(mask).unwrap().accepts_name(name, false)
        };
        assert!(accepts("*.rs;*.toml|target*", "lib.rs"));
        assert!(!accepts("*.rs;*.toml|*test*", "lib_test.rs"));
        assert!(!accepts("*.LOG", "transfer.log"));
        assert!(accepts("*.LOG", "transfer.LOG"));
        assert!(accepts("*.rs,*.toml", "lib.toml"));
        assert!(!accepts("*.*", "README"));
        assert!(accepts("", "anything"));
        assert!(filemask::FileMask::parse("a|b|c").is_err());
    }

    #[test]
    fn filemask_follows_the_shared_conformance_table() {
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
            let accepted = filemask::FileMask::parse(&case.mask)
                .map(|mask| mask.accepts_name(&case.name, case.is_dir))
                .unwrap_or(false);
            assert_eq!(
                accepted, case.expected,
                "mask={:?} name={:?} is_dir={}",
                case.mask, case.name, case.is_dir
            );
        }
    }
}

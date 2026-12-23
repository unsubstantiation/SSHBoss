//! Workspace build, translation, packaging, parity, hygiene, and CI tooling
//! (`cargo xtask` / `cargo run --locked -p sshboss-xtask -- <subcommand>`).

use std::path::{Path, PathBuf};

pub mod android_cdp;
pub mod android_emulator_cases;
pub mod android_listeners;
pub mod android_project;
pub mod android_saf_harness;
pub mod android_sdk;
pub mod android_signing;
pub mod android_smoke;
pub mod android_ui_driver;
pub mod atspi;
pub mod build_version;
pub mod cargo_resolution;
pub mod desktop_entry;
pub mod desktop_smokes;
pub mod desktop_uri_smoke;
pub mod desktop_vault_smoke;
pub mod live_fixtures;
pub mod live_kerberos_ci;
pub mod native_chooser;
pub mod native_listeners;
pub mod packaging_smokes;
pub mod portable_linux;
pub mod repo_hygiene;
pub mod run_cargo_ci;
pub mod shared_frontend;
pub mod smoke_support;
pub mod translations;
pub mod ui_build;
pub mod wayland_compatibility;
pub mod windows_automation_smoke;
pub mod windows_container_gui_smoke;
pub mod windows_native_listeners;
pub mod workflow_load;
pub mod xml_schema;

/// Default repository root resolved from `CARGO_MANIFEST_DIR`.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("sshboss-xtask must live under crates/sshboss-xtask")
        .to_path_buf()
}

/// Read a UTF-8 text file with CRLF normalized to LF (matching Python's universal-newline `read_text`).
pub fn read_text_lf(path: impl AsRef<Path>) -> std::io::Result<String> {
    std::fs::read_to_string(path).map(|s| s.replace("\r\n", "\n"))
}

/// Lowercase hex SHA-256 of `bytes`, shared by the UI build stamp, cargo
/// resolution records and the Android APK identity notice.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Whether `text` is exactly `len` lowercase hex digits.
pub(crate) fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lowercase hex SHA-256 of the file at `path`, with the read error naming it.
pub(crate) fn sha256_hex_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

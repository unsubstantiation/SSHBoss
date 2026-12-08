//! Workspace build, translation, packaging, and Android preparation tooling
//! (`cargo xtask` / `cargo run --locked -p sshboss-xtask -- <subcommand>`).

use std::path::{Path, PathBuf};

pub mod android_project;
pub mod android_signing;
pub mod build_version;
pub mod desktop_entry;
pub mod translations;

/// Default repository root resolved from `CARGO_MANIFEST_DIR`.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("sshboss-xtask must live under crates/sshboss-xtask")
        .to_path_buf()
}

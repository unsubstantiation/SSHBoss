//! Saved custom commands (`custom-commands.json`) and the shipped defaults.
use std::path::Path;

use serde_json::Value;
use sshboss_platform::SecretVault;
use zeroize::Zeroizing;

const DOMAIN: &str = "custom-commands";

/// The shipped document, in the format the store uses.
pub(crate) fn default_document() -> Value {
    serde_json::from_str(include_str!("../../../ui/explorer-commands.json")).expect("bundled custom commands are valid JSON")
}

/// The command list of a store document.
pub(crate) fn commands(document: &Value) -> Result<&Vec<Value>, String> {
    let object = document.as_object().ok_or("Invalid custom commands")?;
    if object.len() != 2 || object.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("Unsupported custom commands document.".into());
    }
    object.get("commands").and_then(Value::as_array).ok_or_else(|| "Invalid custom commands".into())
}

/// The saved commands, or the shipped ones when nothing was ever saved.
pub fn load(config_dir: &Path, vault: &dyn SecretVault) -> Result<Vec<Value>, String> {
    let document = match crate::protected_file::read_store(config_dir, DOMAIN, vault)? {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("Invalid custom commands: {e}"))?,
        None => default_document(),
    };
    commands(&document).cloned()
}

pub fn save(config_dir: &Path, vault: &dyn SecretVault, commands: &[Value]) -> Result<(), String> {
    let document = serde_json::json!({"version": 1, "commands": commands});
    let bytes = Zeroizing::new(serde_json::to_vec(&document).map_err(|e| e.to_string())?);
    crate::protected_file::write_store(config_dir, DOMAIN, vault, &bytes)
}

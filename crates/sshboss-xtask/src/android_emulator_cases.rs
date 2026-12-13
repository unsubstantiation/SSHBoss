//! Pure-Rust Android emulator WebView + Rust service verification phases driven
//! over the forwarded Chrome DevTools socket (`android-emulator-smoke`).
//!
//! Drives Android WebView and Rust service verification phases over Chrome DevTools.

#![allow(non_snake_case)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::android_cdp::{decode_uri_component, AttemptOutcome, CdpSession, InvokeError};
use crate::android_signing::write_private;

/// All valid phases accepted by `run_emulator_phase`.
pub const DECLARED_PHASES: &[&str] = &[
    "initial",
    "backup-setup",
    "interruption-export",
    "interruption-import",
    "full-interruption-import",
    "interruption-recover",
    "reopen-vault",
    "tampered-key",
    "tampered-sessions",
    "backup-restore",
    "backup-roundtrip",
    "portable-export",
    "portable-setup",
    "portable-import",
    "portable-reopen",
    "damaged-journal",
    "saf-pick-start",
    "saf-pick-finish",
    "saf-reopen",
    "share-fail",
    "share-intent",
    "bio-setup",
    "bio-enroll-start",
    "bio-enroll-finish",
    "bio-unlock-start",
    "bio-wrong-check",
    "bio-unlock-finish",
    "bio-invalidated",
];

/// Phases that prepare or interrupt state for a subsequent cited `verifyAndroid*` case.
pub const FIXTURE_PHASES: &[&str] = &[
    "initial",
    "backup-setup",
    "interruption-export",
    "interruption-import",
    "full-interruption-import",
];

const LONG_TIMEOUT_PHASES: &[&str] = &[
    "backup-restore",
    "backup-roundtrip",
    "portable-export",
    "portable-setup",
    "portable-import",
    "portable-reopen",
    "interruption-export",
    "interruption-import",
    "full-interruption-import",
    "interruption-recover",
];

/// Host-side portable/interruption bundle persisted across app clears/restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortableBackupBundle {
    #[serde(rename = "backupBase64", default)]
    pub backup_base64: String,
    #[serde(
        rename = "fullBackupBase64",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub full_backup_base64: Option<String>,
    #[serde(
        rename = "selectiveBase64",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub selective_base64: Option<String>,
    #[serde(
        rename = "keyReference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub key_reference: Option<String>,
}

/// Parameters passed into an emulator verification phase.
pub struct EmulatorPhaseConfig<'a> {
    pub cdp_port: u16,
    pub dav_port: u16,
    pub ssh_port: u16,
    pub ssh_key_b64: &'a str,
    pub application: &'a str,
    pub root_file: Option<&'a Path>,
    pub phase: &'a str,
    pub portable_file: Option<&'a Path>,
}

pub struct PhaseContext<'a> {
    cdp_port: u16,
    dav_port: u16,
    ssh_port: u16,
    ssh_key_b64: &'a str,
    application: &'a str,
    phase: &'a str,
    portable_backup: Option<PortableBackupBundle>,
}

fn invoke_ok(cdp: &mut CdpSession, method: &str, path: &str, body: Value) -> Result<Value, String> {
    cdp.invoke(method, path, body).map_err(|e| e.to_string())
}

fn invoke_err(
    cdp: &mut CdpSession,
    method: &str,
    path: &str,
    body: Value,
) -> Result<InvokeError, String> {
    match cdp.attempt(method, path, body)? {
        AttemptOutcome::Ok(reply) => {
            Err(format!("expected {method} {path} to fail, got: {reply}"))
        }
        AttemptOutcome::Refused(err) => Ok(err),
    }
}

fn status_local_dir(cdp: &mut CdpSession) -> Result<String, String> {
    let st = invoke_ok(cdp, "GET", "/api/status", json!({}))?;
    st.get("local_dir")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("missing local_dir in /api/status: {st}"))
}

fn vault_state(cdp: &mut CdpSession) -> Result<String, String> {
    let st = invoke_ok(cdp, "GET", "/api/vault/status", json!({}))?;
    Ok(st
        .get("vault")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string())
}

fn sorted_session_names(cdp: &mut CdpSession) -> Result<Vec<String>, String> {
    let listed = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?;
    let mut names: Vec<String> = listed
        .get("sessions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    Ok(names)
}

fn transfer_ids(cdp: &mut CdpSession) -> Result<BTreeSet<i64>, String> {
    let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
    Ok(listed
        .get("transfers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("id").and_then(Value::as_i64))
                .collect()
        })
        .unwrap_or_default())
}

fn merge_json_objects(mut a: Value, b: Value) -> Value {
    if let (Some(ma), Some(mb)) = (a.as_object_mut(), b.as_object()) {
        for (k, v) in mb {
            ma.insert(k.clone(), v.clone());
        }
    }
    a
}

fn run_saf_transfer_task(cdp: &mut CdpSession, path: &str, body: Value) -> Result<(), String> {
    let previous = transfer_ids(cdp)?;
    let req_body = merge_json_objects(body, json!({ "accept_saf_publication_risk": true }));
    let reply = invoke_ok(cdp, "POST", path, req_body)?;
    if reply.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("SAF transfer was not queued ({path}): {reply}"));
    }
    if reply.get("pending_conflict_operation").is_some() {
        return Err(format!("SAF transfer requires an unexpected conflict decision ({path}): {reply}"));
    }
    let mut last_tasks = Value::Null;
    for _ in 0..240 {
        let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = listed
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|t| {
                    t.get("id")
                        .and_then(Value::as_i64)
                        .is_some_and(|id| !previous.contains(&id))
                })
            })
        {
            match task.get("status").and_then(Value::as_str) {
                Some("Completed") => return Ok(()),
                Some("Failed" | "Cancelled") => {
                    return Err(format!("SAF transfer failed: {task}"));
                }
                _ => {}
            }
        }
        last_tasks = listed;
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!("SAF transfer timed out ({path}); reply: {reply}; last queue: {last_tasks}"))
}

pub fn tamper_last_ciphertext_byte(data_base64: &str) -> Result<(Vec<u8>, String), String> {
    let mut bytes = BASE64
        .decode(data_base64)
        .map_err(|e| format!("decode backup base64: {e}"))?;
    let last = bytes
        .last_mut()
        .ok_or_else(|| "empty backup ciphertext".to_string())?;
    *last ^= 1;
    let reencoded = BASE64.encode(&bytes);
    *bytes.last_mut().unwrap() ^= 1;
    Ok((bytes, reencoded))
}

pub fn extract_saf_tree_grant_id(tree_uri: &str) -> Result<String, String> {
    let (_, encoded_grant) = tree_uri
        .split_once("/tree/")
        .ok_or_else(|| format!("SAF tree URI missing /tree/ segment: {tree_uri}"))?;
    decode_uri_component(encoded_grant)
}

// ---------------------------------------------------------------------------
// Fixture phases (prepare or interrupt state for cited verifyAndroid* cases)
// ---------------------------------------------------------------------------


mod protocol_and_ui_cases;
mod saf_cases;
mod vault_and_backup;

pub use protocol_and_ui_cases::*;
pub use saf_cases::*;
pub use vault_and_backup::*;

fn dispatch_emulator_phase(cdp: &mut CdpSession, ctx: &PhaseContext<'_>) -> Result<Value, String> {
    match ctx.phase {
        "backup-setup" => run_fixture_backup_setup(cdp, ctx),
        "interruption-export" => run_fixture_interruption_export(cdp),
        "interruption-import" => run_fixture_interruption_import(cdp, ctx),
        "full-interruption-import" => run_fixture_full_interruption_import(cdp, ctx),
        phase if phase.starts_with("bio-") => verifyAndroidBiometrics(cdp, ctx),
        "damaged-journal" => verifyAndroidDamagedRestoreJournal(cdp),
        "saf-pick-start" | "saf-pick-finish" | "saf-reopen" => {
            verifyAndroidGrantedSafEditing(cdp, ctx)
        }
        "portable-export" | "portable-setup" | "portable-import" | "portable-reopen" => {
            verifyAndroidBackupAcrossVaults(cdp, ctx)
        }
        "backup-restore" => verifyAndroidFullBackupRestore(cdp),
        "backup-roundtrip" => verifyAndroidKeySessionRoundTrip(cdp),
        "interruption-recover" => verifyAndroidInterruptedImportRecovered(cdp),
        "share-fail" => verifyAndroidFailedShareRetained(cdp),
        "share-intent" => verifyAndroidIncomingShareIntent(cdp),
        "reopen-vault" => verifyAndroidVaultRestart(cdp),
        "tampered-key" | "tampered-sessions" => verifyAndroidVaultTampering(cdp, ctx),
        "initial" => run_fixture_initial(cdp, ctx),
        other => Err(format!("unknown smoke phase: {other}")),
    }
}

/// Validate configuration, connect to the Android WebView over CDP, execute `cfg.phase`,
/// persist `portableData` / `root` host files, and return the summary log line.
pub fn run_emulator_phase(cfg: &EmulatorPhaseConfig<'_>) -> Result<String, String> {
    if !DECLARED_PHASES.contains(&cfg.phase) {
        return Err(format!("unknown smoke phase: {}", cfg.phase));
    }
    if cfg.ssh_port == 0 {
        return Err("SSH fixture port is required".to_string());
    }
    if cfg.ssh_key_b64.is_empty()
        || !cfg
            .ssh_key_b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err("disposable SSH fixture key is required".to_string());
    }
    if cfg.application.is_empty() || !cfg.application.contains('.') {
        return Err("the harness must pass the application ID".to_string());
    }

    let needs_portable_file = cfg.phase.starts_with("portable-")
        || matches!(
            cfg.phase,
            "interruption-export" | "interruption-import" | "full-interruption-import"
        );
    if needs_portable_file && cfg.portable_file.is_none() {
        return Err("portable backup phase requires a private host file".to_string());
    }

    let portable_backup = if matches!(
        cfg.phase,
        "portable-import" | "portable-reopen" | "interruption-import" | "full-interruption-import"
    ) {
        let path = cfg
            .portable_file
            .ok_or_else(|| "missing portable backup file path".to_string())?;
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read portable backup {}: {e}", path.display()))?;
        Some(
            serde_json::from_str::<PortableBackupBundle>(&raw)
                .map_err(|e| format!("parse portable backup {}: {e}", path.display()))?,
        )
    } else {
        None
    };

    let mut cdp = CdpSession::connect_tauri_page(cfg.cdp_port, 60)?;
    let timeout = if LONG_TIMEOUT_PHASES.contains(&cfg.phase) {
        Duration::from_secs(300)
    } else {
        Duration::from_secs(120)
    };
    cdp.set_default_timeout(timeout);
    if let Err(e) = cdp.wait_for_tauri_ready() {
        cdp.close();
        return Err(e);
    }

    let ctx = PhaseContext {
        cdp_port: cfg.cdp_port,
        dav_port: cfg.dav_port,
        ssh_port: cfg.ssh_port,
        ssh_key_b64: cfg.ssh_key_b64,
        application: cfg.application,
        phase: cfg.phase,
        portable_backup,
    };

    let res = dispatch_emulator_phase(&mut cdp, &ctx);
    cdp.close();
    let mut value = res?;

    if matches!(cfg.phase, "portable-export" | "interruption-export") {
        let portable_val = value
            .get("portableData")
            .cloned()
            .ok_or_else(|| "portable backup missing".to_string())?;
        let has_backup = portable_val
            .get("backupBase64")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !has_backup {
            return Err("portable backup missing".to_string());
        }
        let path = cfg
            .portable_file
            .ok_or_else(|| "portable backup phase requires a private host file".to_string())?;
        let serialized = serde_json::to_string(&portable_val)
            .map_err(|e| format!("serialize portableData: {e}"))?;
        write_private(path, &serialized)?;
        if let Some(obj) = value.as_object_mut() {
            // Never print backup ciphertext in CI logs.
            obj.remove("portableData");
        }
    }

    if let Some(root_path) = cfg.root_file {
        if !matches!(cfg.phase, "damaged-journal" | "saf-pick-start") {
            let root_str = value
                .get("root")
                .and_then(Value::as_str)
                .unwrap_or("");
            fs::write(root_path, root_str)
                .map_err(|e| format!("write {}: {e}", root_path.display()))?;
        }
    }

    Ok(format!(
        "Android WebView and Rust service smoke test passed: {}\n",
        value
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_phase_is_valid_and_partitioned_between_fixtures_and_cases() {
        assert!(DECLARED_PHASES.len() > 20);
        let unique: BTreeSet<&str> = DECLARED_PHASES.iter().copied().collect();
        assert_eq!(unique.len(), DECLARED_PHASES.len());
        for &fixture in FIXTURE_PHASES {
            assert!(
                unique.contains(fixture),
                "fixture phase {fixture} must be declared"
            );
        }
    }

    #[test]
    fn tamper_last_ciphertext_byte_flips_trailing_bit_without_mutating_original() {
        let raw = b"SSHBBAK1ciphertext_payload_bytes";
        let b64 = BASE64.encode(raw);
        let (orig, tampered_b64) = tamper_last_ciphertext_byte(&b64).unwrap();
        assert_eq!(orig, raw);
        let tampered = BASE64.decode(tampered_b64).unwrap();
        assert_ne!(tampered, raw);
        assert_eq!(&tampered[..tampered.len() - 1], &raw[..raw.len() - 1]);
        assert_eq!(*tampered.last().unwrap(), raw.last().unwrap() ^ 1);
    }

    #[test]
    fn extracts_decoded_saf_grant_id_from_tree_uri() {
        let uri = "content://com.android.externalstorage.documents/tree/primary%3ADocuments%2FSSHBoss-Ungranted-Smoke";
        assert_eq!(
            extract_saf_tree_grant_id(uri).unwrap(),
            "primary:Documents/SSHBoss-Ungranted-Smoke"
        );
    }
}

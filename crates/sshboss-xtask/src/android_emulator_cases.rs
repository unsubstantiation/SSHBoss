//! Pure-Rust Android emulator WebView + Rust service verification phases driven
//! over the forwarded Chrome DevTools socket (`android-emulator-smoke`).
//!
//! Replaces the retired `tools/android_emulator_smoke.mjs` script while keeping
//! the exact `verifyAndroid*` case identifiers cited by `docs/upstream-parity.json`.

#![allow(non_snake_case)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::android_cdp::{
    decode_uri_component, encode_uri_component, fetch_cdp_targets, AttemptOutcome, CdpSession,
    InvokeError,
};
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
        return Err("SAF transfer was not queued".to_string());
    }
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
        thread::sleep(Duration::from_millis(250));
    }
    Err("SAF transfer timed out".to_string())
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

fn run_fixture_backup_setup(cdp: &mut CdpSession, ctx: &PhaseContext<'_>) -> Result<Value, String> {
    let root = status_local_dir(cdp)?;
    if vault_state(cdp)? != "setup_required" {
        return Err("Backup fixture expected a fresh vault".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "android-smoke-vault-site",
            "session": {
                "protocol": "dav",
                "host": "127.0.0.1",
                "port": ctx.dav_port,
                "username": "testuser",
                "password": "testpass",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    Ok(json!({ "root": root, "backupFixture": true }))
}

fn run_fixture_interruption_export(cdp: &mut CdpSession) -> Result<Value, String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "different destination vault password" }),
    )?;
    // Batch the 100 + 500 synthetic key imports inside WebView IPC so fixture
    // staging completes in two CDP evaluations rather than 600 round trips.
    cdp.evaluate(
        "(async () => {\n\
           for (let i = 0; i < 100; i++) {\n\
             await window.SSHBossTransport.request('POST', '/api/vault/keys/import', {\n\
               name: 'interrupt-fixture-' + i,\n\
               private_key: 'test-only-' + i + '-' + 'x'.repeat(4096),\n\
             });\n\
           }\n\
           return true;\n\
         })()",
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "interruption-only",
            "session": {
                "protocol": "sftp",
                "host": "invalid.example",
                "username": "test",
            }
        }),
    )?;
    let exported = invoke_ok(
        cdp,
        "POST",
        "/api/vault/export",
        json!({
            "password": "interruption backup password",
            "include_vault_keys": true,
        }),
    )?;
    let Some(selective_b64) = exported
        .get("data_base64")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty() && exported.get("success").and_then(Value::as_bool) == Some(true)
        })
    else {
        return Err("Cannot export interruption fixture".to_string());
    };

    cdp.evaluate(
        "(async () => {\n\
           for (let i = 0; i < 500; i++) {\n\
             const staged = await window.SSHBossTransport.request('POST', '/api/vault/keys/import', {\n\
               name: 'full-interrupt-fixture-' + i,\n\
               private_key: 'test-only-full-' + i,\n\
             });\n\
             if (!staged.success || !staged.reference?.startsWith('vaultkey://')) {\n\
               throw new Error('Cannot stage full interruption key ' + i);\n\
             }\n\
           }\n\
           return true;\n\
         })()",
    )?;

    let full = invoke_ok(
        cdp,
        "POST",
        "/api/backup/export",
        json!({ "password": "interruption backup password" }),
    )?;
    let Some(full_b64) = full
        .get("data_base64")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && full.get("success").and_then(Value::as_bool) == Some(true))
    else {
        return Err("Cannot export full interruption fixture".to_string());
    };
    let root = status_local_dir(cdp)?;
    Ok(json!({
        "root": root,
        "portableData": {
            "backupBase64": selective_b64,
            "fullBackupBase64": full_b64,
        }
    }))
}

fn run_fixture_interruption_import(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
) -> Result<Value, String> {
    let bundle = ctx
        .portable_backup
        .as_ref()
        .ok_or_else(|| "interruption-import requires portable backup data".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    // The host watcher force-stops the app after the durable journal appears.
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/import",
        json!({
            "password": "interruption backup password",
            "data_base64": bundle.backup_base64,
            "replace": true,
        }),
    )?;
    Err("Interruption fixture finished before force-stop".to_string())
}

fn run_fixture_full_interruption_import(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
) -> Result<Value, String> {
    let bundle = ctx
        .portable_backup
        .as_ref()
        .ok_or_else(|| "full-interruption-import requires portable backup data".to_string())?;
    let full_b64 = bundle
        .full_backup_base64
        .as_deref()
        .ok_or_else(|| "full-interruption-import missing fullBackupBase64".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/backup/import",
        json!({
            "password": "interruption backup password",
            "data_base64": full_b64,
            "confirm_replace": true,
        }),
    )?;
    Err(
        "The full import committed before the harness paused the app, so no interruption was observed"
            .to_string(),
    )
}

// ---------------------------------------------------------------------------
// Cited verification cases (`docs/upstream-parity.json` -> `android-emulator`)
// ---------------------------------------------------------------------------

pub fn verifyAndroidInterruptedImportRecovered(cdp: &mut CdpSession) -> Result<Value, String> {
    let gate_err = invoke_err(cdp, "GET", "/api/sessions", json!({}))?;
    if gate_err.status != Some(503) {
        return Err("Interrupted import did not gate configuration".to_string());
    }
    let wrong_err = invoke_err(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "wrong password" }),
    )?;
    if wrong_err.status != Some(400) {
        return Err("Wrong password unlocked pending recovery".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    let names = sorted_session_names(cdp)?;
    if !names.iter().any(|n| n == "android-smoke-vault-site")
        || names.iter().any(|n| n == "interruption-only")
    {
        return Err("Interrupted import did not recover original sessions".to_string());
    }
    let root = status_local_dir(cdp)?;
    Ok(json!({ "root": root, "interruptedImportRecovered": true }))
}

pub fn verifyAndroidBiometrics(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
) -> Result<Value, String> {
    let phase = ctx.phase;
    let root = status_local_dir(cdp)?;

    if phase == "bio-setup" {
        if vault_state(cdp)? != "setup_required" {
            return Err("Biometric fixture expected a fresh vault".to_string());
        }
        invoke_ok(
            cdp,
            "POST",
            "/api/vault/unlock",
            json!({ "password": "different destination vault password" }),
        )?;
        invoke_ok(
            cdp,
            "POST",
            "/api/sessions/save",
            json!({
                "name": "android-smoke-vault-site",
                "session": {
                    "protocol": "dav",
                    "host": "127.0.0.1",
                    "port": ctx.dav_port,
                    "username": "testuser",
                    "password": "testpass",
                    "local_dir": root,
                    "initial_dir": "/",
                }
            }),
        )?;
        return Ok(json!({ "root": root, "biometricFixture": true }));
    }

    if phase == "bio-enroll-start" {
        if vault_state(cdp)? != "locked" {
            return Err("Biometric enrollment expected a locked vault".to_string());
        }
        invoke_ok(
            cdp,
            "POST",
            "/api/vault/unlock",
            json!({ "password": "different destination vault password" }),
        )?;
        let status = cdp.native_invoke("sshboss_biometric_status", None)?;
        if status.get("available").and_then(Value::as_bool) != Some(true)
            || status.get("enabled").and_then(Value::as_bool) == Some(true)
        {
            return Err(format!("Enrolled emulator fingerprint unavailable: {status}"));
        }
        cdp.evaluate(
            "(() => {\n\
               window.__bioResult = window.__TAURI_INTERNALS__\n\
                 .invoke('sshboss_biometric_enroll', { password: 'different destination vault password' })\n\
                 .then(() => ({ ok: true }), error => ({ ok: false, error: String(error) }));\n\
               return true;\n\
             })()",
        )?;
        return Ok(json!({ "root": root, "biometricPrompt": "enroll" }));
    }

    if phase == "bio-enroll-finish" {
        let result = cdp.evaluate("window.__bioResult")?;
        let status = cdp.native_invoke("sshboss_biometric_status", None)?;
        if result.get("ok").and_then(Value::as_bool) != Some(true)
            || status.get("enabled").and_then(Value::as_bool) != Some(true)
        {
            return Err(format!("Biometric enrollment failed: {result}"));
        }
        let direct = cdp.evaluate(
            "Promise.race([\n\
               window.__TAURI_INTERNALS__.invoke('plugin:sshboss-android|biometricUnlock')\n\
                 .then(() => 'accepted', () => 'refused'),\n\
               new Promise(r => setTimeout(() => r('pending'), 3000)),\n\
             ])",
        )?;
        if direct.as_str() != Some("refused") {
            return Err(format!(
                "WebView could invoke password-bearing biometric plugin: {direct}"
            ));
        }
        return Ok(json!({
            "root": root,
            "biometricEnrolled": true,
            "directPluginRefused": true,
        }));
    }

    if phase == "bio-invalidated" {
        if vault_state(cdp)? != "locked" {
            return Err("Invalidation test expected locked vault".to_string());
        }
        if cdp.native_invoke("sshboss_biometric_unlock", None).is_ok()
            || vault_state(cdp)? != "locked"
        {
            return Err("Enrollment change did not invalidate biometric unlock".to_string());
        }
        invoke_ok(
            cdp,
            "POST",
            "/api/vault/unlock",
            json!({ "password": "different destination vault password" }),
        )?;
        let opened = invoke_ok(
            cdp,
            "POST",
            "/api/tabs/open",
            json!({ "site_name": "android-smoke-vault-site" }),
        )?;
        if opened
            .get("tab")
            .and_then(|t| t.get("connected"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Err("Password recovery after biometric invalidation failed".to_string());
        }
        invoke_ok(
            cdp,
            "POST",
            "/api/tabs/close",
            json!({ "tab": opened["tab"]["id"] }),
        )?;
        cdp.native_invoke("sshboss_biometric_disable", None)?;
        return Ok(json!({
            "root": root,
            "enrollmentChangeInvalidated": true,
            "passwordRecovery": true,
        }));
    }

    if phase == "bio-unlock-start" {
        if vault_state(cdp)? != "locked" {
            return Err("Biometric unlock expected a locked vault".to_string());
        }
        let status = cdp.native_invoke("sshboss_biometric_status", None)?;
        if status.get("enabled").and_then(Value::as_bool) != Some(true) {
            return Err("Biometric enrollment did not survive restart".to_string());
        }
        cdp.evaluate(
            "(() => {\n\
               window.__bioResult = window.__TAURI_INTERNALS__\n\
                 .invoke('sshboss_biometric_unlock')\n\
                 .then(() => ({ ok: true }), error => ({ ok: false, error: String(error) }));\n\
               return true;\n\
             })()",
        )?;
        return Ok(json!({ "root": root, "biometricPrompt": "unlock" }));
    }

    if phase == "bio-wrong-check" {
        if vault_state(cdp)? != "locked" {
            return Err("Unenrolled fingerprint unlocked the vault".to_string());
        }
        return Ok(json!({ "root": root, "wrongFingerprintRefused": true }));
    }

    // bio-unlock-finish
    let result = cdp.evaluate("window.__bioResult")?;
    if result.get("ok").and_then(Value::as_bool) != Some(true) || vault_state(cdp)? != "unlocked" {
        return Err(format!("Biometric vault unlock failed: {result}"));
    }
    let opened = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-smoke-vault-site" }),
    )?;
    if opened
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Biometric unlock did not recover saved credentials".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/tabs/close",
        json!({ "tab": opened["tab"]["id"] }),
    )?;
    cdp.native_invoke("sshboss_biometric_disable", None)?;
    if cdp
        .native_invoke("sshboss_biometric_status", None)?
        .get("enabled")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err("Biometric disable left the credential enabled".to_string());
    }
    invoke_ok(cdp, "POST", "/api/vault/lock", json!({}))?;
    if cdp.native_invoke("sshboss_biometric_unlock", None).is_ok()
        || vault_state(cdp)? != "locked"
    {
        return Err("Disabled biometrics still unlocked the vault".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "different destination vault password" }),
    )?;
    Ok(json!({
        "root": root,
        "biometricUnlock": true,
        "savedCredentialRecovered": true,
        "disableAndPasswordFallback": true,
    }))
}

pub fn verifyAndroidVaultRestart(cdp: &mut CdpSession) -> Result<Value, String> {
    let state = vault_state(cdp)?;
    if state != "locked" {
        return Err(format!("Restart did not lock vault: {state}"));
    }
    let wrong = invoke_err(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "wrong vault password" }),
    )?;
    if wrong.status != Some(400) {
        return Err("Wrong vault password was not rejected".to_string());
    }
    if vault_state(cdp)? != "locked" {
        return Err("Wrong password unlocked the vault".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    let sessions = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?;
    let list = sessions
        .get("sessions")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing sessions array".to_string())?;
    if !list
        .iter()
        .any(|s| s.get("name").and_then(Value::as_str) == Some("android-smoke-vault-site"))
    {
        return Err("Saved site missing after restart".to_string());
    }
    if list.iter().any(|s| {
        s.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.starts_with("android-site-manager/"))
    }) {
        return Err("Deleted site manager fixtures returned after restart".to_string());
    }
    if sessions.to_string().contains("testpass") {
        return Err("Saved site listing exposed password".to_string());
    }
    let opened = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-smoke-vault-site" }),
    )?;
    if opened
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err(format!("Saved site did not reconnect after restart: {opened}"));
    }
    let root = status_local_dir(cdp)?;
    Ok(json!({
        "root": root,
        "vaultRestart": true,
        "wrongPasswordRefused": true,
        "savedSiteReconnect": true,
    }))
}

pub fn verifyAndroidVaultTampering(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
) -> Result<Value, String> {
    if vault_state(cdp)? != "locked" {
        return Err("Damaged vault did not start locked".to_string());
    }
    let unlock_err = invoke_err(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    let expected = if ctx.phase == "tampered-key" {
        400
    } else {
        500
    };
    if unlock_err.status != Some(expected) {
        return Err(format!(
            "Damaged vault unlock did not fail as expected: {:?}",
            unlock_err.status
        ));
    }
    if vault_state(cdp)? != "locked" {
        return Err("Damaged vault did not remain locked".to_string());
    }
    let save_err = invoke_err(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "must-not-replace-store",
            "session": {
                "protocol": "dav",
                "host": "invalid.example",
                "username": "test",
                "password": "test",
            }
        }),
    )?;
    if save_err.status.is_none_or(|code| code < 400) {
        return Err("Save unexpectedly accepted with damaged vault".to_string());
    }
    let root = status_local_dir(cdp)?;
    Ok(json!({ "root": root, "tamperedVaultRefused": ctx.phase }))
}

pub fn verifyAndroidFullBackupRestore(cdp: &mut CdpSession) -> Result<Value, String> {
    if vault_state(cdp)? != "locked" {
        return Err("Expected locked vault before backup test".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    let backup_password = "independent android backup password";
    let backup = invoke_ok(
        cdp,
        "POST",
        "/api/backup/export",
        json!({ "password": backup_password }),
    )?;
    let Some(data_b64) = backup
        .get("data_base64")
        .and_then(Value::as_str)
        .filter(|_| backup.get("success").and_then(Value::as_bool) == Some(true))
    else {
        return Err("Invalid encrypted backup envelope".to_string());
    };
    let (encrypted_bytes, tampered_b64) = tamper_last_ciphertext_byte(data_b64)?;
    if !encrypted_bytes.starts_with(b"SSHBBAK1") {
        return Err("Invalid encrypted backup envelope".to_string());
    }
    for secret in ["android-smoke-vault-site", "testuser", "testpass"] {
        if encrypted_bytes
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
        {
            return Err("Backup exposed site metadata in plaintext".to_string());
        }
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "after-backup-site",
            "session": {
                "protocol": "sftp",
                "host": "after-backup.example",
                "username": "other",
            }
        }),
    )?;
    let expected_before = vec![
        "after-backup-site".to_string(),
        "android-smoke-vault-site".to_string(),
    ];
    if sorted_session_names(cdp)? != expected_before {
        return Err("Backup precondition sites missing".to_string());
    }

    for (body, expected_status, label) in [
        (
            json!({
                "password": backup_password,
                "data_base64": data_b64,
                "confirm_replace": false,
            }),
            400u16,
            "Unconfirmed restore",
        ),
        (
            json!({
                "password": "incorrect backup password",
                "data_base64": data_b64,
                "confirm_replace": true,
            }),
            400u16,
            "Wrong backup password",
        ),
        (
            json!({
                "password": backup_password,
                "data_base64": tampered_b64,
                "confirm_replace": true,
            }),
            400u16,
            "Corrupted backup",
        ),
    ] {
        let err = invoke_err(cdp, "POST", "/api/backup/import", body)?;
        if err.status != Some(expected_status) {
            return Err(format!(
                "{label} returned unexpected status: {:?}",
                err.status
            ));
        }
        if sorted_session_names(cdp)? != expected_before {
            return Err(format!("{label} altered saved sites"));
        }
    }

    let connected = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-smoke-vault-site" }),
    )?;
    if connected
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Cannot connect for active-session restore guard".to_string());
    }
    let good = json!({
        "password": backup_password,
        "data_base64": data_b64,
        "confirm_replace": true,
    });
    let active_err = invoke_err(cdp, "POST", "/api/backup/import", good.clone())?;
    if active_err.status != Some(409) {
        return Err(format!(
            "Restore with an active remote session returned unexpected status: {:?}",
            active_err.status
        ));
    }
    if sorted_session_names(cdp)? != expected_before {
        return Err("Restore with an active remote session altered saved sites".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/tabs/close",
        json!({ "tab": connected["tab"]["id"] }),
    )?;

    let restored = invoke_ok(cdp, "POST", "/api/backup/import", good)?;
    if restored.get("success").and_then(Value::as_bool) != Some(true)
        || sorted_session_names(cdp)? != vec!["android-smoke-vault-site".to_string()]
    {
        return Err("Restored saved sites differ from backup".to_string());
    }
    let reopened = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-smoke-vault-site" }),
    )?;
    if reopened
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Restored saved credentials cannot connect".to_string());
    }
    let root = status_local_dir(cdp)?;
    Ok(json!({
        "root": root,
        "backupRestore": true,
        "restoreRefusals": true,
    }))
}

pub fn verifyAndroidKeySessionRoundTrip(cdp: &mut CdpSession) -> Result<Value, String> {
    if vault_state(cdp)? != "locked" {
        return Err("Expected a locked vault before the key/session round trip".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    let root = status_local_dir(cdp)?;
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "roundtrip-alpha",
            "session": {
                "protocol": "sftp",
                "host": "192.0.2.10",
                "port": 2222,
                "username": "alice",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "roundtrip-beta",
            "session": {
                "protocol": "sftp",
                "host": "192.0.2.11",
                "username": "bob",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    let before = sorted_session_names(cdp)?;
    if !before.iter().any(|n| n == "roundtrip-alpha")
        || !before.iter().any(|n| n == "roundtrip-beta")
    {
        return Err("Round trip sites missing before export".to_string());
    }

    let exported = invoke_ok(
        cdp,
        "POST",
        "/api/vault/export",
        json!({
            "password": "android roundtrip export password",
            "plain_text": false,
            "sessions": ["roundtrip-alpha", "roundtrip-beta"],
            "include_vault_keys": false,
            "save_dir": "",
        }),
    )?;
    let Some(data_b64) = exported
        .get("data_base64")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty() && exported.get("success").and_then(Value::as_bool) == Some(true)
        })
    else {
        let keys = exported
            .as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        return Err(format!("Key/session export returned no backup: {keys}"));
    };
    let export_bytes = BASE64
        .decode(data_b64)
        .map_err(|e| format!("decode selective export: {e}"))?;
    if export_bytes
        .windows("roundtrip-alpha".len())
        .any(|w| w == b"roundtrip-alpha")
    {
        return Err("Key/session export exposed a site name in plaintext".to_string());
    }

    let wrong_pw = invoke_err(
        cdp,
        "POST",
        "/api/vault/import",
        json!({
            "password": "not the export password",
            "data_base64": data_b64,
            "replace": false,
            "sessions": ["roundtrip-alpha"],
        }),
    )?;
    if wrong_pw.status != Some(400) {
        return Err("Key/session import accepted another password".to_string());
    }
    if sorted_session_names(cdp)? != before {
        return Err("Refused import altered saved sites".to_string());
    }

    let connected = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-smoke-vault-site" }),
    )?;
    if connected
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Cannot connect for the active-session import guard".to_string());
    }
    let active_refusal = invoke_err(
        cdp,
        "POST",
        "/api/vault/import",
        json!({
            "password": "android roundtrip export password",
            "data_base64": data_b64,
            "replace": false,
            "sessions": ["roundtrip-alpha", "roundtrip-beta"],
        }),
    )?;
    if active_refusal.status != Some(409) {
        return Err("Key/session import ran while a remote session was connected".to_string());
    }
    if sorted_session_names(cdp)? != before {
        return Err("Refused restore altered saved sites".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/tabs/close",
        json!({ "tab": connected["tab"]["id"] }),
    )?;

    for name in ["roundtrip-alpha", "roundtrip-beta"] {
        invoke_ok(cdp, "POST", "/api/sessions/delete", json!({ "name": name }))?;
    }
    if sorted_session_names(cdp)?
        .iter()
        .any(|n| n.starts_with("roundtrip-"))
    {
        return Err("Round trip sites survived their deletion".to_string());
    }

    let restored = invoke_ok(
        cdp,
        "POST",
        "/api/vault/import",
        json!({
            "password": "android roundtrip export password",
            "data_base64": data_b64,
            "replace": false,
            "sessions": ["roundtrip-alpha", "roundtrip-beta"],
        }),
    )?;
    if restored.get("success").and_then(Value::as_bool) != Some(true)
        || restored.get("imported").and_then(Value::as_i64) != Some(2)
        || restored.get("skipped_existing").and_then(Value::as_i64) != Some(0)
        || restored.get("ignored_entries").and_then(Value::as_i64) != Some(0)
    {
        return Err(format!(
            "Key/session import did not restore both sites: {restored}"
        ));
    }

    let stored = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?;
    let empty_arr = Vec::new();
    let sessions = stored
        .get("sessions")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);
    let find_site = |name: &str| {
        sessions
            .iter()
            .find(|s| s.get("name").and_then(Value::as_str) == Some(name))
    };
    let port_of = |site: &Value| {
        site.get("port")
            .and_then(Value::as_i64)
            .or_else(|| site.get("port").and_then(Value::as_str)?.parse::<i64>().ok())
    };

    let Some(alpha) = find_site("roundtrip-alpha") else {
        return Err("Restored site roundtrip-alpha missing".to_string());
    };
    if alpha.get("host").and_then(Value::as_str) != Some("192.0.2.10")
        || port_of(alpha) != Some(2222)
        || alpha.get("username").and_then(Value::as_str) != Some("alice")
    {
        return Err(format!(
            "Restored site lost its HostName, Port or User: {alpha}"
        ));
    }
    let Some(beta) = find_site("roundtrip-beta") else {
        return Err("Restored site roundtrip-beta missing".to_string());
    };
    if beta.get("host").and_then(Value::as_str) != Some("192.0.2.11")
        || port_of(beta) != Some(22)
        || beta.get("username").and_then(Value::as_str) != Some("bob")
    {
        return Err(format!(
            "Restored site lost its HostName, Port or User: {beta}"
        ));
    }

    for name in ["roundtrip-alpha", "roundtrip-beta"] {
        invoke_ok(cdp, "POST", "/api/sessions/delete", json!({ "name": name }))?;
    }
    if sorted_session_names(cdp)?
        .iter()
        .any(|n| n.starts_with("roundtrip-"))
    {
        return Err("Round trip sites survived their cleanup".to_string());
    }
    Ok(json!({
        "root": root,
        "keySessionRoundTrip": true,
        "importRefusedWhileConnected": true,
        "wrongPasswordRefused": true,
    }))
}

pub fn verifyAndroidBackupAcrossVaults(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
) -> Result<Value, String> {
    let phase = ctx.phase;
    let state = vault_state(cdp)?;
    let expected = if phase == "portable-setup" {
        "setup_required"
    } else {
        "locked"
    };
    if state != expected {
        return Err(format!("Unexpected portable backup vault status: {state}"));
    }
    let password = if phase == "portable-export" {
        "android smoke vault password"
    } else {
        "different destination vault password"
    };
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": password }),
    )?;
    let root = status_local_dir(cdp)?;
    if phase == "portable-setup" {
        return Ok(json!({ "root": root, "destinationVaultSetUp": true }));
    }

    let key_fixture = String::from_utf8(
        BASE64
            .decode(ctx.ssh_key_b64)
            .map_err(|e| format!("decode SSH fixture key: {e}"))?,
    )
    .map_err(|e| format!("SSH fixture key is not UTF-8: {e}"))?;

    if phase == "portable-export" {
        let key = invoke_ok(
            cdp,
            "POST",
            "/api/vault/keys/import",
            json!({ "name": "portable-fixture-key", "private_key": key_fixture }),
        )?;
        let key_ref = key
            .get("reference")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let valid_ref = key_ref
            .strip_prefix("vaultkey://")
            .is_some_and(|hex| hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()));
        if key.get("success").and_then(Value::as_bool) != Some(true) || !valid_ref {
            return Err("Fixture key import failed".to_string());
        }
        invoke_ok(
            cdp,
            "POST",
            "/api/sessions/save",
            json!({
                "name": "portable-key-site",
                "session": {
                    "protocol": "sftp",
                    "host": "127.0.0.1",
                    "port": ctx.ssh_port,
                    "username": "testuser",
                    "keyfile": key_ref,
                    "local_dir": root,
                    "initial_dir": "/",
                }
            }),
        )?;
        let exported = invoke_ok(
            cdp,
            "POST",
            "/api/backup/export",
            json!({ "password": "portable android backup password" }),
        )?;
        let exp_b64 = exported
            .get("data_base64")
            .and_then(Value::as_str)
            .unwrap_or("");
        let exp_bytes = BASE64.decode(exp_b64).unwrap_or_default();
        if exported.get("success").and_then(Value::as_bool) != Some(true)
            || !exp_bytes.starts_with(b"SSHBBAK1")
        {
            return Err("Portable backup export failed".to_string());
        }
        let selective = invoke_ok(
            cdp,
            "POST",
            "/api/vault/export",
            json!({ "password": "portable interchange password" }),
        )?;
        let sel_b64 = selective
            .get("data_base64")
            .and_then(Value::as_str)
            .unwrap_or("");
        if selective.get("success").and_then(Value::as_bool) != Some(true) || sel_b64.is_empty() {
            return Err("Selective export failed".to_string());
        }
        return Ok(json!({
            "root": root,
            "portableData": {
                "backupBase64": exp_b64,
                "selectiveBase64": sel_b64,
                "keyReference": key_ref,
            }
        }));
    }

    let portable = ctx
        .portable_backup
        .as_ref()
        .ok_or_else(|| format!("{phase} requires portable backup data"))?;
    let expected_key_ref = portable
        .key_reference
        .as_deref()
        .ok_or_else(|| "portable bundle missing keyReference".to_string())?;

    if phase == "portable-import" {
        let restored = invoke_ok(
            cdp,
            "POST",
            "/api/backup/import",
            json!({
                "password": "portable android backup password",
                "data_base64": portable.backup_base64,
                "confirm_replace": true,
            }),
        )?;
        if restored.get("success").and_then(Value::as_bool) != Some(true) {
            return Err("Portable backup restore failed".to_string());
        }
        let before = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?["sessions"].clone();
        let sel_b64 = portable
            .selective_base64
            .as_deref()
            .ok_or_else(|| "portable bundle missing selectiveBase64".to_string())?;
        let (_, damaged_sel_b64) = tamper_last_ciphertext_byte(sel_b64)?;

        for bad_body in [
            json!({
                "password": "wrong password",
                "data_base64": sel_b64,
                "sessions": ["portable-key-site"],
                "replace": true,
            }),
            json!({
                "password": "portable interchange password",
                "data_base64": damaged_sel_b64,
                "sessions": ["portable-key-site"],
                "replace": true,
            }),
        ] {
            let err = invoke_err(cdp, "POST", "/api/vault/import", bad_body)?;
            if err.status.is_none_or(|s| s < 400) {
                return Err("Invalid selective import was accepted".to_string());
            }
            let now = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?["sessions"].clone();
            if now != before {
                return Err("Invalid selective import changed sessions".to_string());
            }
        }
        let merged = invoke_ok(
            cdp,
            "POST",
            "/api/vault/import",
            json!({
                "password": "portable interchange password",
                "data_base64": sel_b64,
                "sessions": ["portable-key-site"],
                "replace": true,
            }),
        )?;
        if merged.get("success").and_then(Value::as_bool) != Some(true)
            || merged.get("imported").and_then(Value::as_i64) != Some(1)
        {
            return Err("Selective import failed".to_string());
        }
    }

    let sessions = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?;
    let empty_arr = Vec::new();
    let site_list = sessions
        .get("sessions")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);
    if !site_list
        .iter()
        .any(|s| s.get("name").and_then(Value::as_str) == Some("android-smoke-vault-site"))
    {
        return Err("Portable restore omitted saved site".to_string());
    }
    let key_site = site_list
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some("portable-key-site"));
    if key_site
        .and_then(|s| s.get("private_key"))
        .and_then(Value::as_str)
        != Some(expected_key_ref)
    {
        return Err("Restored site key reference differs".to_string());
    }

    let listed_keys = invoke_ok(cdp, "GET", "/api/vault/keys", json!({}))?;
    if !listed_keys
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|k| {
                k.get("reference").and_then(Value::as_str) == Some(expected_key_ref)
                    && k.get("label").and_then(Value::as_str) == Some("portable-fixture-key")
            })
        })
    {
        return Err("Restored key metadata missing".to_string());
    }

    let duplicate = invoke_ok(
        cdp,
        "POST",
        "/api/vault/keys/import",
        json!({ "name": "portable-fixture-key", "private_key": key_fixture }),
    )?;
    if duplicate.get("deduplicated").and_then(Value::as_bool) != Some(true)
        || duplicate.get("reference").and_then(Value::as_str) != Some(expected_key_ref)
    {
        return Err("Restored key cannot be decrypted to the original fixture".to_string());
    }

    let ssh_connection = match cdp.attempt(
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "portable-key-site" }),
    )? {
        AttemptOutcome::Ok(reply) => reply,
        AttemptOutcome::Refused(err) => {
            let challenge = err.payload.get("challenge").cloned().unwrap_or(Value::Null);
            if err.status != Some(409) || challenge.is_null() {
                return Err(err.to_string());
            }
            if challenge.get("host").and_then(Value::as_str) != Some("127.0.0.1")
                || challenge.get("port").and_then(Value::as_u64) != Some(ctx.ssh_port as u64)
            {
                return Err("Unexpected SSH fixture host-key challenge".to_string());
            }
            invoke_ok(
                cdp,
                "POST",
                "/api/tabs/verify",
                json!({
                    "tab": challenge["tab"],
                    "role": challenge["role"],
                    "fingerprint": challenge["fingerprint"],
                    "remember": false,
                }),
            )?
        }
    };
    if ssh_connection
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Restored private key failed SFTP authentication".to_string());
    }
    let ssh_tab_id = ssh_connection["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing SSH tab id".to_string())?;
    let ssh_list = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/list?tab={ssh_tab_id}&path={}",
            encode_uri_component("/")
        ),
        json!({}),
    )?;
    if !ssh_list
        .get("entries")
        .is_some_and(Value::is_array)
    {
        return Err("Restored SSH connection could not list the fixture".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/tabs/close",
        json!({ "tab": ssh_tab_id }),
    )?;
    let opened = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-smoke-vault-site" }),
    )?;
    if opened
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Portable restored credential failed to authenticate".to_string());
    }
    Ok(json!({ "root": root, "portableBackupPhase": phase }))
}

pub fn verifyAndroidDamagedRestoreJournal(cdp: &mut CdpSession) -> Result<Value, String> {
    if vault_state(cdp)? != "locked" {
        return Err("Expected locked vault with a pending journal".to_string());
    }
    for (method, path, body) in [
        ("GET", "/api/sessions", json!({})),
        (
            "POST",
            "/api/vault/unlock",
            json!({ "password": "different destination vault password" }),
        ),
        (
            "POST",
            "/api/sessions/save",
            json!({ "name": "must-not-save", "session": { "protocol": "sftp", "host": "fixture.invalid" } }),
        ),
    ] {
        let err = invoke_err(cdp, method, path, body)?;
        if err.status != Some(503) {
            return Err(format!("Expected recovery gate for {path}: {:?}", err.status));
        }
    }
    if vault_state(cdp)? != "locked" {
        return Err("Failed recovery left vault unlocked".to_string());
    }
    Ok(json!({ "damagedJournalRefused": true }))
}

pub fn verifyAndroidGrantedSafEditing(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
) -> Result<Value, String> {
    let phase = ctx.phase;
    if phase == "saf-pick-start" {
        cdp.evaluate(
            "(() => {\n\
               window.__smokeSafPicker = window.__TAURI_INTERNALS__.invoke('sshboss_pick_saf_tree');\n\
               return true;\n\
             })()",
        )?;
        return Ok(json!({ "safPickerStarted": true }));
    }

    let roots = invoke_ok(cdp, "GET", "/api/local/roots", json!({}))?;
    let tree = if phase == "saf-pick-finish" {
        let picked = cdp.evaluate("window.__smokeSafPicker")?;
        let uri = picked
            .get("uri")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if picked.get("success").and_then(Value::as_bool) != Some(true)
            || picked.get("cancelled").and_then(Value::as_bool) == Some(true)
            || uri.is_empty()
        {
            return Err("System picker did not grant a folder".to_string());
        }
        if !uri.contains("SSHBoss-Ungranted-Smoke") {
            return Err(format!("Picker returned the wrong folder: {uri}"));
        }
        uri
    } else {
        roots
            .get("roots")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find_map(|entry| {
                    let kind = entry.get("kind").and_then(Value::as_str)?;
                    let path = entry.get("path").and_then(Value::as_str)?;
                    (kind == "saf_tree" && path.contains("SSHBoss-Ungranted-Smoke"))
                        .then(|| path.to_string())
                })
            })
            .ok_or_else(|| "Persisted SAF root missing".to_string())?
    };

    let roots_after = invoke_ok(cdp, "GET", "/api/local/roots", json!({}))?;
    if !roots_after
        .get("roots")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|entry| {
                entry.get("path").and_then(Value::as_str) == Some(tree.as_str())
                    && entry.get("read_only").and_then(Value::as_bool) != Some(true)
            })
        })
    {
        return Err("Writable SAF root not listed".to_string());
    }

    let root = status_local_dir(cdp)?;
    let local_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": tree, "remote_dir": root }),
    )?;
    let tab = local_tab["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing SAF local tab id".to_string())?;

    let listing = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={tab}&path={}",
            encode_uri_component(&tree)
        ),
        json!({}),
    )?;
    if !listing
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("marker.txt"))
        })
    {
        return Err("SAF provider did not list marker".to_string());
    }

    let before = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={tab}&path=marker.txt"),
        json!({}),
    )?;
    let expected = if phase == "saf-pick-finish" {
        "saf-original"
    } else {
        "saf-edited"
    };
    if before.get("content").and_then(Value::as_str) != Some(expected) {
        return Err("Unexpected provider bytes".to_string());
    }

    if phase == "saf-pick-finish" {
        let document = format!(
            "{tree}/document/{}",
            encode_uri_component("primary:Documents/SSHBoss-Ungranted-Smoke/marker.txt")
        );
        let refusal = cdp
            .native_invoke(
                "sshboss_handle_share_intent",
                Some(json!({ "uris": [document, "file:///not-a-content-uri"] })),
            )
            .err()
            .unwrap_or_default();
        if !refusal.contains("only content URIs") {
            return Err(format!(
                "Mixed share did not reach the invalid second URI: {refusal}"
            ));
        }

        let mtime = before
            .get("info")
            .and_then(|i| i.get("mtime"))
            .and_then(Value::as_i64)
            .ok_or_else(|| "missing SAF marker mtime".to_string())?;
        let stale_ns = ((mtime as i128) * 1_000_000_000 - 1).to_string();
        let stale_err = invoke_err(
            cdp,
            "POST",
            "/api/local/save",
            json!({
                "tab": tab,
                "path": "marker.txt",
                "content": "stale write",
                "base_mtime_ns": stale_ns,
            }),
        )?;
        if stale_err.status != Some(400) {
            return Err("Stale SAF editor save was not refused".to_string());
        }

        invoke_ok(
            cdp,
            "POST",
            "/api/local/save",
            json!({ "tab": tab, "path": "marker.txt", "content": "saf-edited" }),
        )?;
        let edited = invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={tab}&path=marker.txt"),
            json!({}),
        )?;
        if edited.get("content").and_then(Value::as_str) != Some("saf-edited") {
            return Err("SAF edited bytes differ".to_string());
        }

        invoke_ok(
            cdp,
            "POST",
            "/api/local/save",
            json!({ "tab": tab, "path": "created.txt", "content": "created via SAF" }),
        )?;
        let created = invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={tab}&path=created.txt"),
            json!({}),
        )?;
        if created.get("content").and_then(Value::as_str) != Some("created via SAF") {
            return Err("SAF created bytes differ".to_string());
        }

        let props = invoke_ok(
            cdp,
            "POST",
            "/api/local/properties",
            json!({ "tab": tab, "names": ["created.txt"] }),
        )?;
        let first_prop = props
            .get("properties")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(Value::Null);
        if first_prop.get("name").and_then(Value::as_str) != Some("created.txt")
            || first_prop.get("size").and_then(Value::as_i64) != Some(15)
            || first_prop.get("is_dir").and_then(Value::as_bool) != Some(false)
        {
            return Err(format!("SAF file properties differ: {props}"));
        }

        verifyAndroidSafEditorBoundary(cdp, &tree, tab, &root)?;
        verifyAndroidGrantedSafTransfers(cdp, ctx, &tree, tab, &root)?;
    }

    Ok(json!({ "root": root, "safEditing": phase }))
}

pub fn verifyAndroidSafEditorBoundary(
    cdp: &mut CdpSession,
    tree: &str,
    tab: i64,
    root: &str,
) -> Result<(), String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": tab, "name": "editor-boundary" }),
    )?;
    let subdir = format!("{tree}/document/editor-boundary");
    let nested = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": subdir, "remote_dir": root }),
    )?;
    let nested_tab = nested["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing nested SAF tab id".to_string())?;

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": nested_tab, "path": "inside.txt", "content": "inside" }),
    )?;
    let own = format!("{subdir}/document/inside.txt");
    let read = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/edit?tab={nested_tab}&path={}",
            encode_uri_component(&own)
        ),
        json!({}),
    )?;
    if read.get("content").and_then(Value::as_str) != Some("inside") {
        return Err("SAF pane cannot open its direct child".to_string());
    }

    // A literal name equal to the URI separator is still a name.
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": nested_tab, "name": "document" }),
    )?;
    let document_dir = format!("{subdir}/document/document");
    let doc_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": document_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing literal document tab id".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": doc_tab, "path": "document", "content": "literal document" }),
    )?;
    let literal = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={doc_tab}&path=document"),
        json!({}),
    )?;
    if literal.get("content").and_then(Value::as_str) != Some("literal document") {
        return Err("SAF literal document name did not resolve".to_string());
    }

    let sibling = format!("{tree}/document/marker.txt");
    let read_sibling = invoke_err(
        cdp,
        "GET",
        &format!(
            "/api/local/edit?tab={nested_tab}&path={}",
            encode_uri_component(&sibling)
        ),
        json!({}),
    )?;
    if read_sibling.status != Some(400) {
        return Err("SAF pane accepted a sibling editor read".to_string());
    }
    let save_sibling = invoke_err(
        cdp,
        "POST",
        "/api/local/save",
        json!({
            "tab": nested_tab,
            "path": sibling,
            "content": "outside overwrite",
        }),
    )?;
    if save_sibling.status != Some(400) {
        return Err("SAF pane accepted a sibling editor save".to_string());
    }

    let grant_id = extract_saf_tree_grant_id(tree)?;
    let direct_child = format!(
        "{tree}/document/{}",
        encode_uri_component(&format!("{grant_id}/marker.txt"))
    );
    let marker = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/edit?tab={tab}&path={}",
            encode_uri_component(&direct_child)
        ),
        json!({}),
    )?;
    if marker.get("content").and_then(Value::as_str) != Some("saf-edited") {
        return Err("Direct child provider ID did not resolve".to_string());
    }

    let descendant_alias = format!(
        "{tree}/document/{}",
        encode_uri_component(&format!("{grant_id}/editor-boundary/inside.txt"))
    );
    let alias_err = invoke_err(
        cdp,
        "GET",
        &format!(
            "/api/local/edit?tab={tab}&path={}",
            encode_uri_component(&descendant_alias)
        ),
        json!({}),
    )?;
    if alias_err.status != Some(400) {
        return Err("SAF pane accepted a descendant document ID as a direct child".to_string());
    }
    let unchanged = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={tab}&path=marker.txt"),
        json!({}),
    )?;
    if unchanged.get("content").and_then(Value::as_str) != Some("saf-edited") {
        return Err("Refused sibling save changed provider bytes".to_string());
    }
    Ok(())
}

pub fn verifyAndroidGrantedSafTransfers(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
    tree: &str,
    local_tab: i64,
    root: &str,
) -> Result<(), String> {
    let opened = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({
            "session": {
                "protocol": "dav",
                "host": "127.0.0.1",
                "port": ctx.dav_port,
                "username": "testuser",
                "password": "testpass",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    if opened
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Cannot open WebDAV for SAF transfers".to_string());
    }
    let tab = opened["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing WebDAV tab id".to_string())?;

    verifyAndroidGrantedSafLocalCopyMove(cdp, tree, local_tab, root)?;

    run_saf_transfer_task(
        cdp,
        "/api/transfer/upload",
        json!({
            "tab": tab,
            "local_dir": tree,
            "remote_dir": "/",
            "names": ["created.txt"],
        }),
    )?;
    let remote = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/created.txt")
        ),
        json!({}),
    )?;
    if remote.get("content").and_then(Value::as_str) != Some("created via SAF") {
        return Err("SAF upload bytes differ on WebDAV".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/saf-down.txt",
            "content": "download into SAF",
        }),
    )?;
    let resume_refused = invoke_err(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": tree,
            "remote_dir": "/",
            "names": ["saf-down.txt"],
            "resume": true,
        }),
    )?;
    let resume_re = Regex::new(r"(?i)verified resume.*granted folders").unwrap();
    if resume_refused.status != Some(400) || !resume_re.is_match(&resume_refused.message) {
        return Err("Verified resume into a granted folder was not refused".to_string());
    }

    let pub_risk = invoke_err(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": tree,
            "remote_dir": "/",
            "names": ["saf-down.txt"],
        }),
    )?;
    if pub_risk.status != Some(409)
        || pub_risk
            .payload
            .get("saf_publication_risk")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("SAF download did not require publication-risk approval".to_string());
    }

    run_saf_transfer_task(
        cdp,
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": tree,
            "remote_dir": "/",
            "names": ["saf-down.txt"],
            "accept_saf_publication_risk": true,
        }),
    )?;
    let downloaded = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={local_tab}&path=saf-down.txt"),
        json!({}),
    )?;
    if downloaded.get("content").and_then(Value::as_str) != Some("download into SAF") {
        return Err("SAF download bytes differ".to_string());
    }

    // Existing provider documents are retained as a pending conflict operation
    // (`pending_conflict_operation`) and cancelled via `/api/transfer/conflict-decision`
    // without publishing bytes (`docs/transfer-safety.md`).
    let pending = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": tree,
            "remote_dir": "/",
            "names": ["saf-down.txt"],
            "accept_saf_publication_risk": true,
        }),
    )?;
    let Some(op_id) = pending
        .get("pending_conflict_operation")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err("Existing SAF destination was not retained as a pending conflict".to_string());
    };
    if !pending
        .get("conflicts")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|c| c.as_str() == Some("saf-down.txt")))
    {
        return Err("Existing SAF destination was not named among the conflicts".to_string());
    }
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={local_tab}&path=saf-down.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("download into SAF")
    {
        return Err("Pending SAF conflict published provider bytes".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/conflict-decision",
        json!({ "operation_id": op_id, "decision": "cancel" }),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={local_tab}&path=saf-down.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("download into SAF")
    {
        return Err("Existing SAF destination was not protected".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/saf-move.txt",
            "content": "move into SAF",
        }),
    )?;
    let move_err = invoke_err(
        cdp,
        "POST",
        "/api/transfer/move",
        json!({
            "tab": tab,
            "direction": "download",
            "local_dir": tree,
            "remote_dir": "/",
            "names": ["saf-move.txt"],
            "accept_saf_publication_risk": true,
        }),
    )?;
    let listing = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/list?tab={tab}&path={}",
            encode_uri_component("/")
        ),
        json!({}),
    )?;
    let source_kept = listing
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("saf-move.txt"))
        });
    if move_err.status != Some(400) || !source_kept {
        return Err("Refused WebDAV move lost its source".to_string());
    }
    let grant_listing = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={local_tab}&path={}",
            encode_uri_component(tree)
        ),
        json!({}),
    )?;
    if grant_listing
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("saf-move.txt"))
        })
    {
        return Err("Refused move published a provider document".to_string());
    }

    verifyAndroidRemoteEditingAndInterruptedDelete(cdp, tab)?;
    verifyAndroidGrantedSafSync(cdp, tree, local_tab, root, tab)?;
    verifyAndroidGrantedSafNestedSync(cdp, tree, local_tab, root, tab)?;
    verifyAndroidGrantedSafTreeTransfers(cdp, tree, local_tab, root, tab)?;
    verifyAndroidGrantedSafDocumentCap(cdp, tree, root, tab)?;
    Ok(())
}

pub fn verifyAndroidRemoteEditingAndInterruptedDelete(
    cdp: &mut CdpSession,
    tab: i64,
) -> Result<(), String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "android-encoding" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/android-encoding/legacy.txt",
            "content": "café\r\n",
            "encoding": "windows-1252",
            "eol": "crlf",
        }),
    )?;
    let utf8_err = invoke_err(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/android-encoding/legacy.txt")
        ),
        json!({}),
    )?;
    if utf8_err.status != Some(400) {
        return Err("Non-UTF-8 remote file opened as UTF-8".to_string());
    }
    let edit = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}&encoding=windows-1252",
            encode_uri_component("/android-encoding/legacy.txt")
        ),
        json!({}),
    )?;
    if edit.get("content").and_then(Value::as_str) != Some("café\r\n")
        || edit
            .get("info")
            .and_then(|i| i.get("encoding"))
            .and_then(Value::as_str)
            != Some("windows-1252")
    {
        return Err("Remote legacy text decoded incorrectly".to_string());
    }
    let search = invoke_ok(
        cdp,
        "POST",
        "/api/remote/search",
        json!({
            "tab": tab,
            "path": "/android-encoding",
            "pattern": "*.txt",
            "search_contents": true,
            "content_query": "café",
            "encoding": "windows-1252",
        }),
    )?;
    let matches = search
        .get("matches")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if matches.len() != 1 || matches[0].get("name").and_then(Value::as_str) != Some("legacy.txt") {
        return Err(format!("Remote legacy text search failed: {search}"));
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "path": "/android-encoding/legacy.txt",
            "content": "naïve\n",
            "encoding": "windows-1252",
            "eol": "crlf",
            "base_etag": edit["info"]["etag"],
        }),
    )?;
    let saved = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}&encoding=windows-1252",
            encode_uri_component("/android-encoding/legacy.txt")
        ),
        json!({}),
    )?;
    if saved.get("content").and_then(Value::as_str) != Some("naïve\r\n") {
        return Err("Remote legacy text save failed".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "android-partial" }),
    )?;
    for name in ["a.txt", "b.txt"] {
        invoke_ok(
            cdp,
            "POST",
            "/api/remote/save",
            json!({
                "tab": tab,
                "create_only": true,
                "path": format!("/android-partial/{name}"),
                "content": name,
            }),
        )?;
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/android-other.txt",
            "content": "other",
        }),
    )?;
    let result = invoke_ok(
        cdp,
        "POST",
        "/api/remote/delete",
        json!({ "tab": tab, "names": ["android-other.txt", "android-partial"] }),
    )?;
    let deleted: Vec<&str> = result
        .get("deleted")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let failed_first = result
        .get("failed")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);
    if deleted != vec!["android-other.txt"]
        || failed_first.get("name").and_then(Value::as_str) != Some("android-partial")
        || !failed_first
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("partially deleted")
    {
        return Err(format!(
            "Interrupted remote delete was not reported: {result}"
        ));
    }
    let remaining = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/list?tab={tab}&path={}",
            encode_uri_component("/android-partial")
        ),
        json!({}),
    )?;
    let rem_names: Vec<&str> = remaining
        .get("entries")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if rem_names.contains(&"a.txt") || !rem_names.contains(&"b.txt") {
        return Err("Interrupted delete did not leave expected partial tree".to_string());
    }
    Ok(())
}

pub fn verifyAndroidGrantedSafDocumentCap(
    cdp: &mut CdpSession,
    tree: &str,
    root: &str,
    tab: i64,
) -> Result<(), String> {
    let dir = format!("{tree}/document/cap-fixture");
    let local = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing cap-fixture local tab id".to_string())?;

    let entries = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={local}&path={}",
            encode_uri_component(&dir)
        ),
        json!({}),
    )?;
    if !entries
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|e| {
                e.get("name").and_then(Value::as_str) == Some("oversize.bin")
                    && e.get("size").and_then(Value::as_i64) == Some(67_108_865)
            })
        })
    {
        return Err(format!(
            "Provider cap fixture missing or wrong size: {entries}"
        ));
    }

    let expect_cap = |cdp: &mut CdpSession, path: &str, body: Value| -> Result<(), String> {
        let err = invoke_err(cdp, "POST", path, body)?;
        if err.status != Some(400)
            || !err.message.contains("oversize.bin")
            || !err.message.contains("64 MiB")
        {
            return Err(format!(
                "Expected named provider document-cap refusal from {path}"
            ));
        }
        Ok(())
    };

    let remote_name = "oversize-download.bin";
    let before_queue = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?
        .get("transfers")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    for (path, extra) in [
        ("/api/transfer/download", json!({})),
        ("/api/transfer/move", json!({ "direction": "download" })),
    ] {
        let req = merge_json_objects(
            json!({
                "tab": tab,
                "local_dir": tree,
                "remote_dir": "/",
                "names": [remote_name],
                "accept_saf_publication_risk": true,
            }),
            extra,
        );
        let err = invoke_err(cdp, "POST", path, req)?;
        let ok = err.status == Some(400)
            && if path == "/api/transfer/move" {
                err.message.contains("Moving into or out")
            } else {
                err.message.contains(remote_name) && err.message.contains("64 MiB")
            };
        if !ok {
            return Err(format!(
                "Expected over-cap WebDAV to SAF refusal from {path}"
            ));
        }
    }

    let after_queue = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?
        .get("transfers")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if after_queue != before_queue {
        return Err("Over-cap SAF download was queued".to_string());
    }

    let root_saf_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": tree, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing root SAF tab".to_string())?;
    let target = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={root_saf_tab}&path={}",
            encode_uri_component(tree)
        ),
        json!({}),
    )?;
    if target
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some(remote_name))
        })
    {
        return Err("Over-cap download created a provider document".to_string());
    }

    let source = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/list?tab={tab}&path={}",
            encode_uri_component("/")
        ),
        json!({}),
    )?;
    if !source
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|e| {
                e.get("name").and_then(Value::as_str) == Some(remote_name)
                    && e.get("size").and_then(Value::as_i64) == Some(67_108_865)
            })
        })
    {
        return Err("Over-cap move altered the WebDAV source".to_string());
    }

    expect_cap(
        cdp,
        "/api/transfer/upload",
        json!({ "tab": tab, "local_dir": dir, "remote_dir": "/", "names": ["oversize.bin"] }),
    )?;
    expect_cap(
        cdp,
        "/api/transfer/upload",
        json!({ "tab": local, "local_dir": dir, "remote_dir": root, "names": ["oversize.bin"] }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "cap-fixture" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/cap-fixture/oversize.bin",
            "content": "small remote fixture",
        }),
    )?;
    expect_cap(
        cdp,
        "/api/sync/preview",
        json!({
            "tab": tab,
            "local_dir": dir,
            "remote_dir": "/cap-fixture",
            "mode": "remote",
            "criteria": "checksum",
        }),
    )?;

    let remote = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/cap-fixture/oversize.bin")
        ),
        json!({}),
    )?;
    if remote.get("content").and_then(Value::as_str) != Some("small remote fixture") {
        return Err("Cap refusal changed remote file".to_string());
    }
    let after = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={local}&path={}",
            encode_uri_component(&dir)
        ),
        json!({}),
    )?;
    if !after
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|e| {
                e.get("name").and_then(Value::as_str) == Some("oversize.bin")
                    && e.get("size").and_then(Value::as_i64) == Some(67_108_865)
            })
        })
    {
        return Err("Cap refusal changed provider file".to_string());
    }
    let root_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": root, "remote_dir": dir }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing root tab".to_string())?;
    let private_files = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={root_tab}&path={}",
            encode_uri_component(root)
        ),
        json!({}),
    )?;
    if private_files
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("oversize.bin"))
        })
    {
        return Err("Cap refusal left a local destination".to_string());
    }
    Ok(())
}

pub fn verifyAndroidGrantedSafTreeTransfers(
    cdp: &mut CdpSession,
    tree: &str,
    local_tab: i64,
    root: &str,
    tab: i64,
) -> Result<(), String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local_tab, "name": "transfer-tree-up" }),
    )?;
    let up = format!("{tree}/document/transfer-tree-up");
    let up_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": up, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing up_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": up_tab, "name": "nested" }),
    )?;
    let child = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": format!("{up}/document/nested"), "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing child tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": child, "path": "up.txt", "content": "provider tree upload" }),
    )?;

    let upload = json!({
        "tab": tab,
        "local_dir": tree,
        "remote_dir": "/",
        "names": ["transfer-tree-up"],
    });
    let up_refusal = invoke_err(cdp, "POST", "/api/transfer/upload", upload.clone())?;
    if up_refusal.status != Some(409)
        || up_refusal
            .payload
            .get("directory_copy_risk")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("WebDAV tree upload did not require risk confirmation".to_string());
    }
    run_saf_transfer_task(
        cdp,
        "/api/transfer/upload",
        merge_json_objects(upload, json!({ "accept_directory_copy_risk": true })),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/transfer-tree-up/nested/up.txt")
        ),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("provider tree upload")
    {
        return Err("SAF tree upload differs".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "transfer-tree-down" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/transfer-tree-down", "name": "nested" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/transfer-tree-down/nested/down.txt",
            "content": "provider tree download",
        }),
    )?;
    let download = json!({
        "tab": tab,
        "local_dir": tree,
        "remote_dir": "/",
        "names": ["transfer-tree-down"],
        "accept_saf_publication_risk": true,
    });
    let down_refusal = invoke_err(cdp, "POST", "/api/transfer/download", download.clone())?;
    if down_refusal.status != Some(409)
        || down_refusal
            .payload
            .get("directory_copy_risk")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("WebDAV tree download did not require risk confirmation".to_string());
    }
    run_saf_transfer_task(
        cdp,
        "/api/transfer/download",
        merge_json_objects(download, json!({ "accept_directory_copy_risk": true })),
    )?;
    let down_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({
            "local_dir": format!("{tree}/document/transfer-tree-down/document/nested"),
            "remote_dir": root,
        }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing down_tab".to_string())?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={down_tab}&path=down.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("provider tree download")
    {
        return Err("SAF tree download differs".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local_tab, "name": "transfer-merge" }),
    )?;
    let merge_dir = format!("{tree}/document/transfer-merge");
    let merge_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": merge_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing merge_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": merge_tab, "path": "keep.txt", "content": "keep provider bytes" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "transfer-merge" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/transfer-merge/new.txt",
            "content": "merged server bytes",
        }),
    )?;
    let merge = json!({
        "tab": tab,
        "local_dir": tree,
        "remote_dir": "/",
        "names": ["transfer-merge"],
        "accept_directory_copy_risk": true,
        "accept_saf_publication_risk": true,
    });
    let merge_refusal = invoke_err(cdp, "POST", "/api/transfer/download", merge.clone())?;
    let has_conflict = merge_refusal
        .payload
        .get("directory_conflicts")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|c| c.as_str() == Some("transfer-merge")));
    if merge_refusal.status != Some(409) || !has_conflict {
        return Err("SAF tree merge did not require confirmation".to_string());
    }
    run_saf_transfer_task(
        cdp,
        "/api/transfer/download",
        merge_json_objects(
            merge.clone(),
            json!({ "merge_directories": ["transfer-merge"] }),
        ),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={merge_tab}&path=keep.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("keep provider bytes")
        || invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={merge_tab}&path=new.txt"),
            json!({}),
        )?
        .get("content")
        .and_then(Value::as_str)
            != Some("merged server bytes")
    {
        return Err("SAF tree merge did not preserve and add files".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/transfer-merge/keep.txt",
            "content": "must not overwrite provider",
        }),
    )?;
    let prev_dl = transfer_ids(cdp)?;
    let reply = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        merge_json_objects(merge, json!({ "merge_directories": ["transfer-merge"] })),
    )?;
    if reply.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("SAF conflicting tree merge was not queued".to_string());
    }
    let mut dl_failed = false;
    for _ in 0..120 {
        let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = listed
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|t| {
                    t.get("id")
                        .and_then(Value::as_i64)
                        .is_some_and(|id| !prev_dl.contains(&id))
                })
            })
        {
            match task.get("status").and_then(Value::as_str) {
                Some("Failed") => {
                    dl_failed = true;
                    break;
                }
                Some("Completed" | "Cancelled") => {
                    return Err(format!(
                        "Conflicting SAF merge unexpectedly finished: {task}"
                    ));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !dl_failed
        || invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={merge_tab}&path=keep.txt"),
            json!({}),
        )?
        .get("content")
        .and_then(Value::as_str)
            != Some("keep provider bytes")
    {
        return Err("SAF conflicting tree merge did not preserve destination".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local_tab, "name": "transfer-merge-up" }),
    )?;
    let merge_up_dir = format!("{tree}/document/transfer-merge-up");
    let merge_up_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": merge_up_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing merge_up_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": merge_up_tab, "path": "new.txt", "content": "merged provider bytes" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "transfer-merge-up" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/transfer-merge-up/keep.txt",
            "content": "keep server bytes",
        }),
    )?;
    let merge_up = json!({
        "tab": tab,
        "local_dir": tree,
        "remote_dir": "/",
        "names": ["transfer-merge-up"],
        "accept_directory_copy_risk": true,
    });
    let up_merge_refusal = invoke_err(cdp, "POST", "/api/transfer/upload", merge_up.clone())?;
    let has_up_conflict = up_merge_refusal
        .payload
        .get("directory_conflicts")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|c| c.as_str() == Some("transfer-merge-up")));
    if up_merge_refusal.status != Some(409) || !has_up_conflict {
        return Err("SAF upload tree merge did not require confirmation".to_string());
    }
    run_saf_transfer_task(
        cdp,
        "/api/transfer/upload",
        merge_json_objects(
            merge_up.clone(),
            json!({ "merge_directories": ["transfer-merge-up"] }),
        ),
    )?;
    let remote_keep = format!(
        "/api/remote/edit?tab={tab}&path={}",
        encode_uri_component("/transfer-merge-up/keep.txt")
    );
    let remote_new = format!(
        "/api/remote/edit?tab={tab}&path={}",
        encode_uri_component("/transfer-merge-up/new.txt")
    );
    if invoke_ok(cdp, "GET", &remote_keep, json!({}))?
        .get("content")
        .and_then(Value::as_str)
        != Some("keep server bytes")
        || invoke_ok(cdp, "GET", &remote_new, json!({}))?
            .get("content")
            .and_then(Value::as_str)
            != Some("merged provider bytes")
    {
        return Err("SAF upload tree merge did not preserve and add files".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": merge_up_tab, "path": "keep.txt", "content": "must not overwrite server" }),
    )?;
    let before_up_conflict = transfer_ids(cdp)?;
    let conflict_up = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/upload",
        merge_json_objects(
            merge_up,
            json!({ "merge_directories": ["transfer-merge-up"] }),
        ),
    )?;
    if conflict_up.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("Conflicting SAF upload merge was not queued".to_string());
    }
    let mut up_failed = false;
    for _ in 0..120 {
        let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = listed
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|t| {
                    t.get("id")
                        .and_then(Value::as_i64)
                        .is_some_and(|id| !before_up_conflict.contains(&id))
                })
            })
        {
            match task.get("status").and_then(Value::as_str) {
                Some("Failed") => {
                    up_failed = true;
                    break;
                }
                Some("Completed" | "Cancelled") => {
                    return Err(format!(
                        "Conflicting SAF upload merge unexpectedly finished: {task}"
                    ));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !up_failed
        || invoke_ok(cdp, "GET", &remote_keep, json!({}))?
            .get("content")
            .and_then(Value::as_str)
            != Some("keep server bytes")
    {
        return Err("Conflicting SAF upload merge did not preserve destination".to_string());
    }
    Ok(())
}

pub fn verifyAndroidGrantedSafLocalCopyMove(
    cdp: &mut CdpSession,
    tree: &str,
    saf_tab: i64,
    root: &str,
) -> Result<(), String> {
    let root_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": root, "remote_dir": tree }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing root_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": root_tab, "name": "saf-local-copy" }),
    )?;
    let plain = format!("{root}/saf-local-copy");
    let plain_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": plain, "remote_dir": tree }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing plain_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": saf_tab, "path": "provider-copy.txt", "content": "provider copy bytes" }),
    )?;
    run_saf_transfer_task(
        cdp,
        "/api/transfer/upload",
        json!({
            "tab": saf_tab,
            "local_dir": tree,
            "remote_dir": plain,
            "names": ["provider-copy.txt"],
        }),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={plain_tab}&path=provider-copy.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("provider copy bytes")
    {
        return Err("SAF to local copy differs".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": plain_tab, "path": "plain-move.txt", "content": "plain move bytes" }),
    )?;
    let native_move = invoke_err(
        cdp,
        "POST",
        "/api/transfer/move",
        json!({
            "tab": plain_tab,
            "direction": "upload",
            "local_dir": plain,
            "remote_dir": tree,
            "names": ["plain-move.txt"],
            "accept_saf_publication_risk": true,
        }),
    )?;
    if native_move.status != Some(400)
        || invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={plain_tab}&path=plain-move.txt"),
            json!({}),
        )?
        .get("content")
        .and_then(Value::as_str)
            != Some("plain move bytes")
    {
        return Err("Refused local move lost its source".to_string());
    }

    let grant_list = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={saf_tab}&path={}",
            encode_uri_component(tree)
        ),
        json!({}),
    )?;
    if grant_list
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("plain-move.txt"))
        })
    {
        return Err("Refused local move created a destination".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": plain_tab, "path": "provider-copy.txt", "content": "protected destination" }),
    )?;
    let conflict_move = invoke_err(
        cdp,
        "POST",
        "/api/transfer/move",
        json!({
            "tab": saf_tab,
            "direction": "upload",
            "local_dir": tree,
            "remote_dir": plain,
            "names": ["provider-copy.txt"],
        }),
    )?;
    if conflict_move.status != Some(400)
        || invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={saf_tab}&path=provider-copy.txt"),
            json!({}),
        )?
        .get("content")
        .and_then(Value::as_str)
            != Some("provider copy bytes")
        || invoke_ok(
            cdp,
            "GET",
            &format!("/api/local/edit?tab={plain_tab}&path=provider-copy.txt"),
            json!({}),
        )?
        .get("content")
        .and_then(Value::as_str)
            != Some("protected destination")
    {
        return Err("Conflicting SAF move did not preserve both files".to_string());
    }

    run_saf_transfer_task(
        cdp,
        "/api/transfer/upload",
        json!({
            "tab": saf_tab,
            "local_dir": tree,
            "remote_dir": plain,
            "names": ["editor-boundary"],
        }),
    )?;
    let nested = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": format!("{plain}/editor-boundary"), "remote_dir": tree }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing nested copy tab".to_string())?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={nested}&path=inside.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("inside")
    {
        return Err("Nested SAF copy differs".to_string());
    }
    Ok(())
}

pub fn verifyAndroidGrantedSafNestedSync(
    cdp: &mut CdpSession,
    tree: &str,
    local_tab: i64,
    root: &str,
    tab: i64,
) -> Result<(), String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local_tab, "name": "nested-sync" }),
    )?;
    let local_dir = format!("{tree}/document/nested-sync");
    let local = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": local_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing nested-sync local tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local, "name": "from-provider" }),
    )?;
    let local_child = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": format!("{local_dir}/document/from-provider"), "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing local_child tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local_child, "name": "nested" }),
    )?;
    let local_grandchild = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({
            "local_dir": format!("{local_dir}/document/from-provider/document/nested"),
            "remote_dir": root,
        }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing local_grandchild tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": local_grandchild, "path": "up.txt", "content": "nested provider upload" }),
    )?;

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "nested-sync" }),
    )?;
    let remote_dir = "/nested-sync";
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": remote_dir, "name": "from-server" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/nested-sync/from-server", "name": "nested" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/nested-sync/from-server/nested/down.txt",
            "content": "nested server download",
        }),
    )?;

    let sync_base = json!({ "tab": tab, "local_dir": local_dir, "remote_dir": remote_dir });
    run_saf_transfer_task(
        cdp,
        "/api/sync/run",
        merge_json_objects(sync_base.clone(), json!({ "mode": "local" })),
    )?;
    let download_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({
            "local_dir": format!("{local_dir}/document/from-server/document/nested"),
            "remote_dir": root,
        }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing download_tab".to_string())?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={download_tab}&path=down.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("nested server download")
    {
        return Err("Nested provider sync download differs".to_string());
    }

    run_saf_transfer_task(
        cdp,
        "/api/sync/run",
        merge_json_objects(sync_base.clone(), json!({ "mode": "remote" })),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/nested-sync/from-provider/nested/up.txt")
        ),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("nested provider upload")
    {
        return Err("Nested provider sync upload differs".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": local, "path": "poll-first.txt", "content": "first poll" }),
    )?;
    let poll = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/keepuptodate",
        merge_json_objects(sync_base.clone(), json!({ "count": 2, "interval": 10 })),
    )?;
    let Some(poll_id) = poll
        .get("task_id")
        .and_then(Value::as_i64)
        .filter(|_| poll.get("success").and_then(Value::as_bool) == Some(true))
    else {
        return Err("Cannot start provider polling".to_string());
    };
    let mut first_seen = false;
    for _ in 0..120 {
        let list = invoke_ok(
            cdp,
            "GET",
            &format!(
                "/api/remote/list?tab={tab}&path={}",
                encode_uri_component(remote_dir)
            ),
            json!({}),
        )?;
        if list
            .get("entries")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|e| e.get("name").and_then(Value::as_str) == Some("poll-first.txt"))
            })
        {
            first_seen = true;
            break;
        }
        let transfers = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = transfers
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t.get("id").and_then(Value::as_i64) == Some(poll_id))
            })
        {
            if matches!(
                task.get("status").and_then(Value::as_str),
                Some("Failed" | "Completed" | "Cancelled")
            ) {
                return Err(format!("Provider polling ended before first file: {task}"));
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !first_seen {
        return Err("Initial provider polling pass timed out".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": local, "path": "poll-later.txt", "content": "second poll" }),
    )?;
    let mut completed = false;
    for _ in 0..180 {
        let transfers = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = transfers
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t.get("id").and_then(Value::as_i64) == Some(poll_id))
            })
        {
            match task.get("status").and_then(Value::as_str) {
                Some("Completed") => {
                    completed = true;
                    break;
                }
                Some("Failed" | "Cancelled") => {
                    return Err(format!("Provider polling failed: {task}"));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !completed {
        return Err("Second provider polling pass timed out".to_string());
    }
    if invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/nested-sync/poll-later.txt")
        ),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("second poll")
    {
        return Err("Second provider polling pass missed new file".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": local, "path": "cancel-first.txt", "content": "before cancellation" }),
    )?;
    let watch = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/keepuptodate",
        merge_json_objects(sync_base, json!({ "count": 0, "interval": 60 })),
    )?;
    let Some(watch_id) = watch
        .get("task_id")
        .and_then(Value::as_i64)
        .filter(|_| watch.get("success").and_then(Value::as_bool) == Some(true))
    else {
        return Err("Cannot start cancellable provider polling".to_string());
    };
    let mut cancel_pass_seen = false;
    for _ in 0..120 {
        let list = invoke_ok(
            cdp,
            "GET",
            &format!(
                "/api/remote/list?tab={tab}&path={}",
                encode_uri_component(remote_dir)
            ),
            json!({}),
        )?;
        if list
            .get("entries")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|e| e.get("name").and_then(Value::as_str) == Some("cancel-first.txt"))
            })
        {
            cancel_pass_seen = true;
            break;
        }
        let transfers = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = transfers
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t.get("id").and_then(Value::as_i64) == Some(watch_id))
            })
        {
            if matches!(
                task.get("status").and_then(Value::as_str),
                Some("Failed" | "Completed" | "Cancelled")
            ) {
                return Err(format!("Cancellable provider polling ended early: {task}"));
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !cancel_pass_seen {
        return Err("Cancellable provider polling initial pass timed out".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": local, "path": "cancel-later.txt", "content": "must remain local" }),
    )?;
    let started_cancel = Instant::now();
    let cancelled = invoke_ok(
        cdp,
        "POST",
        "/api/queue/cancel",
        json!({ "task_id": watch_id }),
    )?;
    if cancelled.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("Provider polling cancellation was refused".to_string());
    }
    let mut stopped = false;
    for _ in 0..40 {
        let transfers = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        if let Some(task) = transfers
            .get("transfers")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|t| t.get("id").and_then(Value::as_i64) == Some(watch_id))
            })
        {
            match task.get("status").and_then(Value::as_str) {
                Some("Cancelled") => {
                    stopped = true;
                    break;
                }
                Some("Failed" | "Completed") => {
                    return Err(format!("Unexpected cancelled polling status: {task}"));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !stopped || started_cancel.elapsed() >= Duration::from_secs(12) {
        return Err("Provider polling did not cancel promptly".to_string());
    }
    let final_list = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/list?tab={tab}&path={}",
            encode_uri_component(remote_dir)
        ),
        json!({}),
    )?;
    if final_list
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("cancel-later.txt"))
        })
    {
        return Err("Cancelled provider polling uploaded a later file".to_string());
    }
    Ok(())
}

pub fn verifyAndroidGrantedSafSync(
    cdp: &mut CdpSession,
    tree: &str,
    local_tab: i64,
    root: &str,
    tab: i64,
) -> Result<(), String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": local_tab, "name": "sync-fixture" }),
    )?;
    let local_dir = format!("{tree}/document/sync-fixture");
    let sync_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": local_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing sync_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/mkdir",
        json!({ "tab": tab, "remote_dir": "/", "name": "sync-fixture" }),
    )?;
    let remote_dir = "/sync-fixture";
    let sync_base = json!({ "tab": tab, "local_dir": local_dir, "remote_dir": remote_dir });

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": sync_tab, "path": "upload.txt", "content": "from provider" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "create_only": true,
            "path": "/sync-fixture/download.txt",
            "content": "from webdav",
        }),
    )?;

    let preview = invoke_ok(
        cdp,
        "POST",
        "/api/sync/preview",
        merge_json_objects(sync_base.clone(), json!({ "mode": "local" })),
    )?;
    if !preview
        .get("plan")
        .and_then(|p| p.get("items"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("action").and_then(Value::as_str) == Some("download")
                    && item.get("path").and_then(Value::as_str) == Some("download.txt")
            })
        })
    {
        return Err(format!("SAF sync preview omitted remote file: {preview}"));
    }

    run_saf_transfer_task(
        cdp,
        "/api/sync/run",
        merge_json_objects(sync_base.clone(), json!({ "mode": "local" })),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={sync_tab}&path=download.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("from webdav")
    {
        return Err("SAF synchronization download differs".to_string());
    }

    run_saf_transfer_task(
        cdp,
        "/api/sync/run",
        merge_json_objects(sync_base.clone(), json!({ "mode": "remote" })),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/sync-fixture/upload.txt")
        ),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("from provider")
    {
        return Err("SAF synchronization upload differs".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": sync_tab, "path": "upload.txt", "content": "new provider!" }),
    )?;
    let checksum = invoke_ok(
        cdp,
        "POST",
        "/api/sync/preview",
        merge_json_objects(
            sync_base.clone(),
            json!({ "mode": "remote", "criteria": "checksum" }),
        ),
    )?;
    if !checksum
        .get("plan")
        .and_then(|p| p.get("items"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("action").and_then(Value::as_str) == Some("upload")
                    && item.get("path").and_then(Value::as_str) == Some("upload.txt")
            })
        })
    {
        return Err(format!("SAF checksum missed changed bytes: {checksum}"));
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": sync_tab, "path": "delete-me.txt", "content": "obsolete" }),
    )?;
    run_saf_transfer_task(
        cdp,
        "/api/sync/run",
        merge_json_objects(
            sync_base.clone(),
            json!({ "mode": "local", "delete": true }),
        ),
    )?;
    let local_list = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/list?tab={sync_tab}&path={}",
            encode_uri_component(&local_dir)
        ),
        json!({}),
    )?;
    if local_list
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("delete-me.txt"))
        })
    {
        return Err("SAF synchronization did not delete obsolete local file".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "tab": sync_tab, "path": "watch.txt", "content": "watched provider file" }),
    )?;
    run_saf_transfer_task(
        cdp,
        "/api/transfer/keepuptodate",
        merge_json_objects(sync_base, json!({ "count": 1 })),
    )?;
    if invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/sync-fixture/watch.txt")
        ),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("watched provider file")
    {
        return Err("SAF keep-up-to-date missed the file".to_string());
    }
    Ok(())
}

pub fn verifyAndroidFailedShareRetained(cdp: &mut CdpSession) -> Result<Value, String> {
    let root = status_local_dir(cdp)?;
    let mut refused = false;
    for _ in 0..30 {
        if let AttemptOutcome::Refused(err) = cdp.attempt("GET", "/api/shell/pending", json!({}))? {
            if err.status == Some(500) {
                refused = true;
                break;
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    if !refused {
        return Err("Blocked manifest publication did not report an error".to_string());
    }
    let retried = invoke_err(cdp, "GET", "/api/shell/pending", json!({}))?;
    if retried.status != Some(500) {
        return Err("Failed publication was not retried".to_string());
    }
    Ok(json!({ "root": root, "failedShareRetained": true }))
}

pub fn verifyAndroidIncomingShareIntent(cdp: &mut CdpSession) -> Result<Value, String> {
    let root = status_local_dir(cdp)?;
    let mut offer: Option<Value> = None;
    for _ in 0..30 {
        let pending = invoke_ok(cdp, "GET", "/api/shell/pending", json!({}))?;
        offer = pending
            .get("pending")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|item| {
                        item.get("items")
                            .and_then(Value::as_array)
                            .is_some_and(|files| {
                                files.iter().any(|f| {
                                    f.get("name").and_then(Value::as_str) == Some("marker.txt")
                                })
                            })
                    })
                    .cloned()
            });
        if offer.is_some() {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let Some(offer) = offer else {
        return Err("Android SEND intent did not produce a pending manifest".to_string());
    };
    let item = offer["items"]
        .as_array()
        .and_then(|files| {
            files
                .iter()
                .find(|f| f.get("name").and_then(Value::as_str) == Some("marker.txt"))
        })
        .ok_or_else(|| "marker.txt missing from pending offer".to_string())?;
    let item_path = item["path"]
        .as_str()
        .ok_or_else(|| "missing shared item path".to_string())?;
    let parent_end = item_path
        .rfind('/')
        .ok_or_else(|| format!("shared path missing parent separator: {item_path}"))?;
    let parent = &item_path[..parent_end];
    let item_name = item["name"].as_str().unwrap_or("marker.txt");

    let local = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": parent, "remote_dir": root }),
    )?;
    let local_id = local["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing share local tab id".to_string())?;
    let read = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/local/edit?tab={local_id}&path={}",
            encode_uri_component(item_name)
        ),
        json!({}),
    )?;
    if read.get("content").and_then(Value::as_str) != Some("saf-edited") {
        return Err("Shared document contents differ".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/shell/dismiss",
        json!({ "id": offer["id"] }),
    )?;
    Ok(json!({ "root": root, "incomingShareIntent": true }))
}

pub fn verifyAndroidViewerUriRefusals(cdp: &mut CdpSession) -> Result<(), String> {
    for uri in [
        "javascript:alert(1)",
        "rdp://example.com/path",
        "vnc://example.com/?password=secret",
        "spice://example.com/#fragment",
        "rdp://user:secret@example.com/",
        "rdp://example.com/with space",
    ] {
        if cdp
            .native_invoke("sshboss_open_external_uri", Some(json!({ "uri": uri })))
            .is_ok()
        {
            return Err(format!(
                "Android external URI bridge accepted an unsafe URI: {uri}"
            ));
        }
    }
    Ok(())
}

pub fn verifyAndroidUngrantedSafRefusals(cdp: &mut CdpSession) -> Result<(), String> {
    let tree =
        "content://com.android.externalstorage.documents/tree/primary%3ADocuments%2FSSHBoss-Ungranted-Smoke";
    let document_uri = format!("{tree}/document/marker.txt");
    let roots = invoke_ok(cdp, "GET", "/api/local/roots", json!({}))?;
    if roots
        .get("roots")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("path").and_then(Value::as_str) == Some(tree))
        })
    {
        return Err("Ungranted folder appeared among persisted roots".to_string());
    }
    if cdp
        .native_invoke("sshboss_request_saf_tree", Some(json!({ "uri": tree })))
        .is_ok()
    {
        return Err("Ungranted SAF folder registration succeeded".to_string());
    }
    let list_err = invoke_err(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(tree)),
        json!({}),
    )?;
    if list_err.status != Some(400) {
        return Err(format!(
            "Expected ungranted SAF refusal for /api/local/list: {:?}",
            list_err.status
        ));
    }
    let save_err = invoke_err(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "path": document_uri, "content": "unexpected overwrite" }),
    )?;
    if save_err.status != Some(400) {
        return Err(format!(
            "Expected ungranted SAF refusal for /api/local/save: {:?}",
            save_err.status
        ));
    }
    let after = invoke_ok(cdp, "GET", "/api/local/roots", json!({}))?;
    if after
        .get("roots")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("path").and_then(Value::as_str) == Some(tree))
        })
    {
        return Err("Refused SAF folder was persisted".to_string());
    }
    Ok(())
}

pub fn verifyAndroidWebViewRendering(cdp: &mut CdpSession, root: &str) -> Result<(), String> {
    let hostile_name = "<img src=x onerror=alert(1)>.txt";
    let saved = invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({
            "path": format!("{root}/{hostile_name}"),
            "content": "rendering fixture",
        }),
    )?;
    if saved.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("Cannot create rendering fixture".to_string());
    }
    let listing = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(root)),
        json!({}),
    )?;
    let entries = listing
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing local entries".to_string())?;
    if !entries
        .iter()
        .any(|e| e.get("name").and_then(Value::as_str) == Some(hostile_name))
    {
        return Err("Hostile-looking file missing from IPC listing".to_string());
    }
    let entries_js = serde_json::to_string(entries).map_err(|e| e.to_string())?;
    let hostile_js = serde_json::to_string(hostile_name).map_err(|e| e.to_string())?;
    cdp.evaluate(&format!(
        "(async () => {{\n\
           const guiState = state;\n\
           const hostileName = {hostile_js};\n\
           const previousTabs = guiState.tabs, previousActive = guiState.activeTab;\n\
           const previousEntries = guiState.local.entries, previousSelection = guiState.local.selection;\n\
           const originalRequest = window.SSHBossTransport.request;\n\
           try {{\n\
             guiState.local.entries = {entries_js};\n\
             guiState.local.selection = new Set();\n\
             window.renderPane('local');\n\
             const pane = document.getElementById('localFileList');\n\
             const hostileRow = Array.from(pane.querySelectorAll('tr')).find(row => row.dataset.name === hostileName);\n\
             if (!hostileRow || !hostileRow.textContent.includes(hostileName) || hostileRow.querySelector('img,svg,[onerror]')) {{\n\
               throw new Error('Filename became executable WebView markup');\n\
             }}\n\
             guiState.tabs = [{{ id: '1)\" onmouseover=\"window.__tabPwned=1', name: hostileName, connected: false }}];\n\
             guiState.activeTab = null;\n\
             window.renderTabs();\n\
             const tabs = document.getElementById('tabStrip');\n\
             if (!tabs.textContent.includes(hostileName) || tabs.querySelector('img,svg,[onmouseover],[onerror]')) {{\n\
               throw new Error('Tab data became executable WebView markup');\n\
             }}\n\
             window.SSHBossTransport.request = function(method, path, body) {{\n\
               if (method === 'GET' && path === '/api/transfers') return Promise.resolve({{ paused: false, transfers: [\n\
                 {{ id: '1)\" onmouseover=\"window.__queuePwned=1', status: 'Queued', type: 'Download' }},\n\
                 {{ id: 7, status: 'Running', type: hostileName, source: hostileName, bytes_total: 10, bytes_done: 1, percent: '0\" onmouseover=\"window.__queuePwned=1' }}\n\
               ] }});\n\
               return originalRequest.call(this, method, path, body);\n\
             }};\n\
             await window.refreshQueue();\n\
             const queue = document.getElementById('queueList');\n\
             if (queue.children.length !== 1 || !queue.textContent.includes(hostileName) || queue.querySelector('img,svg,[onmouseover],[onerror]') || queue.querySelector('.progress-bar')?.style.width !== '0%') {{\n\
               throw new Error('Malformed queue data became executable WebView markup');\n\
             }}\n\
             return true;\n\
           }} finally {{\n\
             window.SSHBossTransport.request = originalRequest;\n\
             guiState.tabs = previousTabs; guiState.activeTab = previousActive;\n\
             guiState.local.entries = previousEntries; guiState.local.selection = previousSelection;\n\
             window.renderTabs(); window.renderPane('local');\n\
             await window.refreshQueue();\n\
           }}\n\
         }})()"
    ))?;
    Ok(())
}

pub fn verifyAndroidAgentRefusal(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
    root: &str,
) -> Result<(), String> {
    let open_err = invoke_err(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({
            "session": {
                "protocol": "sftp",
                "host": "127.0.0.1",
                "port": ctx.ssh_port,
                "username": "testuser",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    let challenge = open_err
        .payload
        .get("challenge")
        .cloned()
        .unwrap_or(Value::Null);
    if open_err.status != Some(409)
        || challenge.get("host").and_then(Value::as_str) != Some("127.0.0.1")
        || challenge.get("port").and_then(Value::as_u64) != Some(ctx.ssh_port as u64)
        || challenge
            .get("fingerprint")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err("Expected SSH fixture host-key challenge".to_string());
    }
    let refusal = invoke_err(
        cdp,
        "POST",
        "/api/tabs/verify",
        json!({
            "tab": challenge["tab"],
            "role": challenge["role"],
            "fingerprint": challenge["fingerprint"],
            "remember": false,
        }),
    )?;
    let re =
        Regex::new(r"(?i)SSH agent authentication is not available on Android.*private key file")
            .unwrap();
    if refusal.status != Some(400) || !re.is_match(&refusal.message) {
        return Err(format!(
            "Expected Android SSH agent refusal: {}",
            refusal.message
        ));
    }
    Ok(())
}

pub fn verifyAndroidWebDavResumeRefusals(
    cdp: &mut CdpSession,
    tab: i64,
    root: &str,
) -> Result<(), String> {
    let wait_failed = |cdp: &mut CdpSession, index: usize| -> Result<Value, String> {
        for _ in 0..120 {
            let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
            if let Some(task) = listed
                .get("transfers")
                .and_then(Value::as_array)
                .and_then(|a| a.get(index))
            {
                match task.get("status").and_then(Value::as_str) {
                    Some("Failed") => return Ok(task.clone()),
                    Some("Completed" | "Cancelled") => {
                        return Err(format!("Expected resume refusal: {task}"));
                    }
                    _ => {}
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err("Expected failed resume task timed out".to_string())
    };

    let make_checkpoint = |cdp: &mut CdpSession, dir: &str, partial: &str| -> Result<(), String> {
        let made = invoke_ok(
            cdp,
            "POST",
            "/api/local/mkdir",
            json!({ "tab": tab, "name": dir }),
        )?;
        if made.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(format!("Cannot create resume safety directory: {dir}"));
        }
        let saved = invoke_ok(
            cdp,
            "POST",
            "/api/local/save",
            json!({
                "path": format!("{root}/{dir}/smoke-upload.txt.filepart"),
                "content": partial,
            }),
        )?;
        if saved.get("success").and_then(Value::as_bool) != Some(true) {
            return Err("Cannot create resume safety checkpoint".to_string());
        }
        Ok(())
    };

    let assert_checkpoint_unchanged =
        |cdp: &mut CdpSession, dir: &str, expected: &str| -> Result<(), String> {
            let dir_path = format!("{root}/{dir}");
            let listing = invoke_ok(
                cdp,
                "GET",
                &format!("/api/local/list?path={}", encode_uri_component(&dir_path)),
                json!({}),
            )?;
            if listing
                .get("entries")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|e| e.get("name").and_then(Value::as_str) == Some("smoke-upload.txt"))
                })
            {
                return Err("Rejected resume published a final file".to_string());
            }
            let local_tab = invoke_ok(
                cdp,
                "POST",
                "/api/tabs/local",
                json!({ "local_dir": dir_path, "remote_dir": root }),
            )?["tab"]["id"]
                .as_i64()
                .ok_or_else(|| "missing checkpoint tab".to_string())?;
            let checkpoint = invoke_ok(
                cdp,
                "GET",
                &format!("/api/local/edit?tab={local_tab}&path=smoke-upload.txt.filepart"),
                json!({}),
            )?;
            if checkpoint.get("content").and_then(Value::as_str) != Some(expected) {
                return Err("Rejected resume changed its checkpoint".to_string());
            }
            Ok(())
        };

    make_checkpoint(cdp, "smoke-stale", "incorrect")?;
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": format!("{root}/smoke-stale"),
            "remote_dir": "/",
            "names": ["smoke-upload.txt"],
            "resume": true,
        }),
    )?;
    let stale = wait_failed(cdp, 3)?;
    if !stale
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("match")
    {
        return Err(format!(
            "Stale prefix failed for an unexpected reason: {stale}"
        ));
    }
    assert_checkpoint_unchanged(cdp, "smoke-stale", "incorrect")?;

    make_checkpoint(cdp, "smoke-changed", "Android")?;
    invoke_ok(cdp, "POST", "/api/queue/pause", json!({}))?;
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": format!("{root}/smoke-changed"),
            "remote_dir": "/",
            "names": ["smoke-upload.txt"],
            "resume": true,
        }),
    )?;
    let original = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/smoke-upload.txt")
        ),
        json!({}),
    )?;
    let changed = invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": tab,
            "path": "/smoke-upload.txt",
            "content": "Android Xust-backed transfer",
            "base_etag": original["info"]["etag"],
        }),
    )?;
    if changed.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("Cannot change the remote fixture: {changed}"));
    }
    invoke_ok(cdp, "POST", "/api/queue/resume", json!({}))?;
    let changed_task = wait_failed(cdp, 4)?;
    let etag_re = Regex::new(r"(?i)etag|precondition|changed|conditional prefix range").unwrap();
    if !etag_re.is_match(changed_task.get("error").and_then(Value::as_str).unwrap_or("")) {
        return Err(format!(
            "Changed representation failed for an unexpected reason: {changed_task}"
        ));
    }
    assert_checkpoint_unchanged(cdp, "smoke-changed", "Android")
}

pub fn verifyAndroidSftpResume(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
    root: &str,
) -> Result<i64, String> {
    let open_err = invoke_err(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({
            "session": {
                "protocol": "sftp",
                "host": "127.0.0.1",
                "port": ctx.ssh_port,
                "username": "testuser",
                "password": "testpass",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    let challenge = open_err
        .payload
        .get("challenge")
        .cloned()
        .unwrap_or(Value::Null);
    if open_err.status != Some(409)
        || challenge.get("host").and_then(Value::as_str) != Some("127.0.0.1")
        || challenge.get("port").and_then(Value::as_u64) != Some(ctx.ssh_port as u64)
    {
        return Err("Expected SFTP fixture host-key challenge".to_string());
    }
    let verified = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/verify",
        json!({
            "tab": challenge["tab"],
            "role": challenge["role"],
            "fingerprint": challenge["fingerprint"],
            "remember": false,
        }),
    )?;
    if verified
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("SFTP fixture did not authenticate".to_string());
    }
    let sftp_tab = verified["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing sftp_tab".to_string())?;

    invoke_ok(
        cdp,
        "POST",
        "/api/remote/save",
        json!({
            "tab": sftp_tab,
            "create_only": true,
            "path": "/resume-fixture.txt",
            "content": "Android SFTP resume fixture",
        }),
    )?;

    let make_checkpoint = |cdp: &mut CdpSession, dir: &str, bytes: &str| -> Result<String, String> {
        invoke_ok(
            cdp,
            "POST",
            "/api/local/mkdir",
            json!({ "tab": sftp_tab, "name": dir }),
        )?;
        invoke_ok(
            cdp,
            "POST",
            "/api/local/save",
            json!({
                "path": format!("{root}/{dir}/resume-fixture.txt.filepart"),
                "content": bytes,
            }),
        )?;
        Ok(format!("{root}/{dir}"))
    };

    let wait_task =
        |cdp: &mut CdpSession, previous: &BTreeSet<i64>, expected: &str| -> Result<Value, String> {
            for _ in 0..120 {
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
                    let st = task.get("status").and_then(Value::as_str).unwrap_or("");
                    if st == expected {
                        return Ok(task.clone());
                    }
                    if matches!(st, "Failed" | "Completed" | "Cancelled") {
                        return Err(format!("Unexpected SFTP resume result: {task}"));
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
            Err("SFTP resume timed out".to_string())
        };

    let good_dir = make_checkpoint(cdp, "sftp-resume-good", "Android SFTP")?;
    let body = json!({
        "tab": sftp_tab,
        "local_dir": good_dir,
        "remote_dir": "/",
        "names": ["resume-fixture.txt"],
        "resume": true,
    });
    let risk_err = invoke_err(cdp, "POST", "/api/transfer/download", body.clone())?;
    if risk_err.status != Some(409)
        || risk_err
            .payload
            .get("best_effort_resume_risk")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err("SFTP resume did not require explicit best-effort consent".to_string());
    }

    let previous = transfer_ids(cdp)?;
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        merge_json_objects(body.clone(), json!({ "accept_best_effort_resume_risk": true })),
    )?;
    wait_task(cdp, &previous, "Completed")?;
    let good_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": good_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing good_tab".to_string())?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={good_tab}&path=resume-fixture.txt"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("Android SFTP resume fixture")
    {
        return Err("SFTP resumed bytes differ".to_string());
    }

    let stale_dir = make_checkpoint(cdp, "sftp-resume-stale", "wrong prefix")?;
    let before_stale = transfer_ids(cdp)?;
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        merge_json_objects(
            body,
            json!({
                "local_dir": stale_dir,
                "accept_best_effort_resume_risk": true,
            }),
        ),
    )?;
    wait_task(cdp, &before_stale, "Failed")?;
    let listing = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(&stale_dir)),
        json!({}),
    )?;
    if listing
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("resume-fixture.txt"))
        })
    {
        return Err("Rejected SFTP resume published a destination".to_string());
    }
    let stale_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": stale_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing stale_tab".to_string())?;
    if invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={stale_tab}&path=resume-fixture.txt.filepart"),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("wrong prefix")
    {
        return Err("Rejected SFTP resume changed the checkpoint".to_string());
    }
    Ok(sftp_tab)
}

pub fn verifyAndroidLocalSymlinks(cdp: &mut CdpSession, root: &str) -> Result<(), String> {
    let base_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": root, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing symlink base_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": base_tab, "name": "symlink-smoke" }),
    )?;
    let sym_dir = format!("{root}/symlink-smoke");
    let sym_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": sym_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing sym_tab".to_string())?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({
            "path": format!("{sym_dir}/target.txt"),
            "content": "android symlink target",
        }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": sym_tab, "name": "subdir" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/link",
        json!({ "tab": sym_tab, "target": "target.txt", "name": "file-link.txt" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/link",
        json!({ "tab": sym_tab, "target": "subdir", "name": "dir-link" }),
    )?;
    let listing = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(&sym_dir)),
        json!({}),
    )?;
    let entries = listing
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing symlink listing entries: {listing}"))?;
    let find_link = |name: &str, expected_target: &str| -> Result<(), String> {
        let entry = entries
            .iter()
            .find(|e| e.get("name").and_then(Value::as_str) == Some(name))
            .ok_or_else(|| format!("missing symlink {name} in {listing}"))?;
        if entry.get("is_symlink").and_then(Value::as_bool) != Some(true)
            || entry.get("link_target").and_then(Value::as_str) != Some(expected_target)
        {
            return Err(format!("unexpected symlink metadata for {name}: {entry}"));
        }
        Ok(())
    };
    find_link("file-link.txt", "target.txt")?;
    find_link("dir-link", "subdir")?;

    let read_via_link = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={sym_tab}&path=file-link.txt"),
        json!({}),
    )?;
    if read_via_link.get("content").and_then(Value::as_str) != Some("android symlink target") {
        return Err(format!("reading file symlink returned unexpected content: {read_via_link}"));
    }
    Ok(())
}

pub fn verifyAndroidServerMonitor(cdp: &mut CdpSession, sftp_tab: i64) -> Result<(), String> {
    let hosts = invoke_ok(cdp, "GET", "/api/monitor/hosts", json!({}))?;
    let tabs = hosts
        .get("tabs")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing monitor tabs array: {hosts}"))?;
    if !tabs
        .iter()
        .any(|t| t.get("tab").and_then(Value::as_i64) == Some(sftp_tab))
    {
        return Err(format!("monitor hosts did not list connected sftp_tab {sftp_tab}: {hosts}"));
    }
    let settings = invoke_ok(cdp, "GET", "/api/monitor/settings", json!({}))?;
    if settings.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("monitor settings query failed: {settings}"));
    }
    let sample = invoke_ok(
        cdp,
        "POST",
        "/api/monitor/sample",
        json!({ "tabs": [sftp_tab] }),
    )?;
    let reading = sample
        .get("samples")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| format!("missing monitor sample reading: {sample}"))?;
    if reading.get("status").and_then(Value::as_str) != Some("ok") {
        return Err(format!("Android monitor sample did not return ok: {sample}"));
    }
    let snapshot = reading
        .get("snapshot")
        .ok_or_else(|| format!("missing monitor snapshot: {reading}"))?;
    let total_mem = snapshot
        .get("memory")
        .and_then(|m| m.get("total_bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let logical_cpus = snapshot
        .get("cpu")
        .and_then(|c| c.get("logical_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let hostname = snapshot
        .get("hostname")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if total_mem == 0 || logical_cpus == 0 || hostname.is_empty() {
        return Err(format!(
            "Android monitor snapshot missing metrics: mem={total_mem} cpus={logical_cpus} host={hostname:?}"
        ));
    }
    Ok(())
}

pub fn verifyAndroidTransferPreset(
    cdp: &mut CdpSession,
    tab: i64,
    root: &str,
) -> Result<(), String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/presets/save",
        json!({ "name": "android-text-only", "mask": "*.preset-txt" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "path": format!("{root}/allowed.preset-txt"), "content": "preset allowed" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "path": format!("{root}/excluded.preset-bin"), "content": "preset excluded" }),
    )?;

    let previous = transfer_ids(cdp)?;
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/upload",
        json!({
            "tab": tab,
            "local_dir": root,
            "remote_dir": "/",
            "names": ["allowed.preset-txt", "excluded.preset-bin"],
            "preset": "android-text-only",
        }),
    )?;
    let mut completed = false;
    for _ in 0..120 {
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
                Some("Completed") => {
                    completed = true;
                    break;
                }
                Some("Failed" | "Cancelled") => {
                    return Err(format!("Preset transfer failed: {task}"));
                }
                _ => {}
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !completed {
        return Err("Preset transfer timed out".to_string());
    }

    let listing = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/list?tab={tab}&path={}",
            encode_uri_component("/")
        ),
        json!({}),
    )?;
    let remote_names: Vec<&str> = listing
        .get("entries")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if !remote_names.contains(&"allowed.preset-txt") || remote_names.contains(&"excluded.preset-bin")
    {
        return Err("Preset filter did not control WebDAV upload".to_string());
    }
    if invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/remote/edit?tab={tab}&path={}",
            encode_uri_component("/allowed.preset-txt")
        ),
        json!({}),
    )?
    .get("content")
    .and_then(Value::as_str)
        != Some("preset allowed")
    {
        return Err("Preset transfer content differs".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/presets/delete",
        json!({ "name": "android-text-only" }),
    )?;
    let deleted_err = invoke_err(
        cdp,
        "POST",
        "/api/transfer/upload",
        json!({
            "tab": tab,
            "local_dir": root,
            "remote_dir": "/",
            "names": ["excluded.preset-bin"],
            "preset": "android-text-only",
        }),
    )?;
    if deleted_err.status != Some(400) {
        return Err("Deleted explicit preset silently fell back to defaults".to_string());
    }

    invoke_ok(
        cdp,
        "POST",
        "/api/presets/save",
        json!({
            "name": "android-wrong-host",
            "host": "wrong.invalid",
            "mask": "*.auto-txt",
            "transfer": "ascii",
        }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/presets/save",
        json!({
            "name": "android-auto-text",
            "host": "127.0.0.1",
            "mask": "*.auto-txt",
            "transfer": "binary",
        }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/presets/save",
        json!({
            "name": "android-auto-binary",
            "host": "127.0.0.1",
            "mask": "*.auto-bin",
            "transfer": "binary",
        }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "path": format!("{root}/one.auto-txt"), "content": "text auto" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({ "path": format!("{root}/two.auto-bin"), "content": "binary auto" }),
    )?;
    let matched = invoke_ok(
        cdp,
        "GET",
        &format!(
            "/api/presets?tab={tab}&filename={}",
            encode_uri_component("one.auto-txt")
        ),
        json!({}),
    )?;
    if matched.get("matched").and_then(Value::as_str) != Some("android-auto-text") {
        return Err(format!("Automatic preset ignored session rule: {matched}"));
    }

    let old_tasks = transfer_ids(cdp)?;
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/upload",
        json!({
            "tab": tab,
            "local_dir": root,
            "remote_dir": "/",
            "names": ["one.auto-txt", "two.auto-bin"],
        }),
    )?;
    let mut mixed_done = false;
    for _ in 0..120 {
        let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
        let new_tasks: Vec<&Value> = listed
            .get("transfers")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|t| {
                        t.get("id")
                            .and_then(Value::as_i64)
                            .is_some_and(|id| !old_tasks.contains(&id))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if new_tasks.iter().any(|t| {
            matches!(
                t.get("status").and_then(Value::as_str),
                Some("Failed" | "Cancelled")
            )
        }) {
            return Err(format!("Automatic preset transfer failed: {new_tasks:?}"));
        }
        if new_tasks.len() == 2
            && new_tasks
                .iter()
                .all(|t| t.get("status").and_then(Value::as_str) == Some("Completed"))
        {
            mixed_done = true;
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !mixed_done {
        return Err("Mixed automatic presets did not queue and finish both files".to_string());
    }
    for (name, content) in [("one.auto-txt", "text auto"), ("two.auto-bin", "binary auto")] {
        if invoke_ok(
            cdp,
            "GET",
            &format!(
                "/api/remote/edit?tab={tab}&path={}",
                encode_uri_component(&format!("/{name}"))
            ),
            json!({}),
        )?
        .get("content")
        .and_then(Value::as_str)
            != Some(content)
        {
            return Err(format!("Automatic preset transfer differs: {name}"));
        }
    }
    for name in [
        "android-wrong-host",
        "android-auto-text",
        "android-auto-binary",
    ] {
        invoke_ok(cdp, "POST", "/api/presets/delete", json!({ "name": name }))?;
    }
    Ok(())
}

pub fn verifyAndroidSiteManager(
    cdp: &mut CdpSession,
    ctx: &PhaseContext<'_>,
    root: &str,
) -> Result<(), String> {
    let session = json!({
        "protocol": "dav",
        "host": "127.0.0.1",
        "port": ctx.dav_port,
        "username": "testuser",
        "password": "testpass",
        "local_dir": root,
        "initial_dir": "/",
    });
    for name in [
        "android-site-manager/team",
        "android-site-manager/team/one",
        "android-site-manager/team/nested/two",
        "android-site-manager/teamwork/one",
    ] {
        invoke_ok(
            cdp,
            "POST",
            "/api/sessions/save",
            json!({ "name": name, "session": session }),
        )?;
    }

    let conflict = invoke_err(
        cdp,
        "POST",
        "/api/sessions/rename",
        json!({
            "old_name": "android-site-manager/team",
            "new_name": "android-site-manager/teamwork",
            "folder": true,
        }),
    )?;
    if conflict.status != Some(409) {
        return Err("Conflicting folder rename was not refused".to_string());
    }
    let renamed = invoke_ok(
        cdp,
        "POST",
        "/api/sessions/rename",
        json!({
            "old_name": "android-site-manager/team",
            "new_name": "android-site-manager/edge",
            "folder": true,
        }),
    )?;
    if renamed.get("renamed").and_then(Value::as_i64) != Some(2) {
        return Err(format!("Unexpected folder rename count: {renamed}"));
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/rename",
        json!({
            "old_name": "android-site-manager/edge/one",
            "new_name": "android-site-manager/edge/primary",
        }),
    )?;
    let found = sorted_session_names(cdp)?;
    for name in [
        "android-site-manager/team",
        "android-site-manager/edge/primary",
        "android-site-manager/edge/nested/two",
        "android-site-manager/teamwork/one",
    ] {
        if !found.iter().any(|n| n == name) {
            return Err(format!("Site rename lost {name}"));
        }
    }
    if found.iter().any(|n| {
        n == "android-site-manager/team/one" || n == "android-site-manager/edge/one"
    }) {
        return Err("Old site name survived rename".to_string());
    }
    let connected = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({ "site_name": "android-site-manager/edge/primary" }),
    )?;
    if connected
        .get("tab")
        .and_then(|t| t.get("connected"))
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("Renamed site did not retain working credentials".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/tabs/close",
        json!({ "tab": connected["tab"]["id"] }),
    )?;

    // Drive the live WebView's siteSearchInput, siteSortSelect, and renderSites().
    cdp.evaluate(
        "(async () => {\n\
           await loadSessions();\n\
           const shown = () => Array.from(document.querySelectorAll('#siteList .site-item > span:not(.site-color-swatch)')).map(span => span.textContent);\n\
           const filterBox = document.getElementById('siteSearchInput');\n\
           const sortBox = document.getElementById('siteSortSelect');\n\
           if (!filterBox || !sortBox || sortBox.value !== 'name') throw new Error('Site list lost its filter box or sort select');\n\
           filterBox.value = '';\n\
           sortBox.value = 'name';\n\
           renderSites();\n\
           const byName = shown();\n\
           for (const name of ['android-site-manager/team', 'android-site-manager/edge/primary', 'android-site-manager/edge/nested/two', 'android-site-manager/teamwork/one']) {\n\
             if (!byName.includes(name)) throw new Error('The site list does not show ' + name + ': ' + byName.join(', '));\n\
           }\n\
           sortBox.value = 'recent';\n\
           renderSites();\n\
           const recent = shown();\n\
           if (recent[0] !== 'android-site-manager/edge/primary') throw new Error('Recent sort did not put the connected site first: ' + recent.join(', '));\n\
           if (recent.length !== byName.length) throw new Error('Recent sort changed which sites are listed');\n\
           filterBox.value = 'teamwork';\n\
           renderSites();\n\
           const narrowed = shown();\n\
           if (narrowed.length !== 1 || narrowed[0] !== 'android-site-manager/teamwork/one') throw new Error('Filter by name did not narrow to one site: ' + narrowed.join(', '));\n\
           filterBox.value = '192.0.2';\n\
           renderSites();\n\
           if (shown().length !== 0) throw new Error('A host no site has matched something');\n\
           filterBox.value = 'no-such-site';\n\
           renderSites();\n\
           if (shown().length !== 0 || !document.getElementById('siteList').textContent.includes('No matching sessions.')) throw new Error('A filter nothing matches did not say so');\n\
           filterBox.value = '';\n\
           sortBox.value = 'name';\n\
           renderSites();\n\
           return true;\n\
         })()",
    )?;

    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/delete",
        json!({ "name": "android-site-manager/edge", "folder": true }),
    )?;
    let remaining = sorted_session_names(cdp)?;
    if remaining
        .iter()
        .any(|n| n.starts_with("android-site-manager/edge/"))
        || !remaining.iter().any(|n| n == "android-site-manager/team")
        || !remaining
            .iter()
            .any(|n| n == "android-site-manager/teamwork/one")
    {
        return Err("Folder delete affected wrong sites".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/delete",
        json!({ "name": "android-site-manager/team" }),
    )?;
    invoke_ok(
        cdp,
        "POST",
        "/api/sessions/delete",
        json!({ "name": "android-site-manager/teamwork", "folder": true }),
    )?;
    if sorted_session_names(cdp)?
        .iter()
        .any(|n| n.starts_with("android-site-manager/"))
    {
        return Err("Site deletion failed".to_string());
    }

    // OpenSSH config import scan + fingerprint guard + selective commit.
    let config = "Host imported-alpha\n  HostName 192.0.2.10\n  Port 2222\n  User alice\n\nHost imported-beta\n  HostName 192.0.2.11\n  User bob\n";
    let scanned = invoke_ok(
        cdp,
        "POST",
        "/api/sessions/import",
        json!({
            "source": "openssh",
            "file_name": "config",
            "content": config,
            "scan_only": true,
        }),
    )?;
    let record = scanned
        .get("sources")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);
    let entry_names: Vec<&str> = record
        .get("entries")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if scanned.get("success").and_then(Value::as_bool) != Some(true)
        || entry_names != vec!["imported-alpha", "imported-beta"]
    {
        return Err(format!(
            "Import scan did not list the two hosts of the config: {scanned}"
        ));
    }
    let fingerprint = record
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|fp| fp.len() == 64)
        .ok_or_else(|| format!("Import scan carried no fingerprint: {record}"))?
        .to_string();

    let stale_err = invoke_err(
        cdp,
        "POST",
        "/api/sessions/import",
        json!({
            "source": "openssh",
            "file_name": "config",
            "content": config,
            "names": ["imported-alpha"],
            "overwrite": false,
            "fingerprint": "0".repeat(64),
        }),
    )?;
    if stale_err.status != Some(409) {
        return Err("Import against a fingerprint of another scan was not refused".to_string());
    }

    let committed = invoke_ok(
        cdp,
        "POST",
        "/api/sessions/import",
        json!({
            "source": "openssh",
            "file_name": "config",
            "content": config,
            "names": ["imported-alpha", "imported-beta"],
            "overwrite": false,
            "fingerprint": fingerprint,
        }),
    )?;
    let mut committed_names: Vec<&str> = committed
        .get("imported")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    committed_names.sort_unstable();
    if committed_names != vec!["imported-alpha", "imported-beta"] {
        return Err(format!(
            "Import did not commit both hosts: {committed}"
        ));
    }

    let stored = invoke_ok(cdp, "GET", "/api/sessions", json!({}))?;
    let empty_arr = Vec::new();
    let sessions = stored
        .get("sessions")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);
    let port_of = |site: &Value| {
        site.get("port")
            .and_then(Value::as_i64)
            .or_else(|| site.get("port").and_then(Value::as_str)?.parse::<i64>().ok())
    };
    let Some(alpha) = sessions
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some("imported-alpha"))
    else {
        return Err("Imported site imported-alpha missing".to_string());
    };
    if alpha.get("host").and_then(Value::as_str) != Some("192.0.2.10")
        || port_of(alpha) != Some(2222)
        || alpha.get("username").and_then(Value::as_str) != Some("alice")
    {
        return Err(format!(
            "Imported site lost its HostName, Port or User: {alpha}"
        ));
    }
    let Some(beta) = sessions
        .iter()
        .find(|s| s.get("name").and_then(Value::as_str) == Some("imported-beta"))
    else {
        return Err("Imported site imported-beta missing".to_string());
    };
    if beta.get("host").and_then(Value::as_str) != Some("192.0.2.11")
        || port_of(beta) != Some(22)
        || beta.get("username").and_then(Value::as_str) != Some("bob")
    {
        return Err(format!(
            "Imported site without a Port did not default to 22: {beta}"
        ));
    }

    cdp.evaluate(
        "(async () => {\n\
           await loadSessions();\n\
           document.getElementById('siteSearchInput').value = 'imported-';\n\
           renderSites();\n\
           const importedShown = Array.from(document.querySelectorAll('#siteList .site-item > span:not(.site-color-swatch)')).map(span => span.textContent);\n\
           if (importedShown.length !== 2 || !importedShown.includes('imported-alpha') || !importedShown.includes('imported-beta')) {\n\
             throw new Error('The page does not list the imported sites: ' + importedShown.join(', '));\n\
           }\n\
           document.getElementById('siteSearchInput').value = '';\n\
           renderSites();\n\
           return true;\n\
         })()",
    )?;

    for name in ["imported-alpha", "imported-beta"] {
        invoke_ok(cdp, "POST", "/api/sessions/delete", json!({ "name": name }))?;
    }
    if sorted_session_names(cdp)?
        .iter()
        .any(|n| n.starts_with("imported-"))
    {
        return Err("Imported sites survived their cleanup".to_string());
    }
    Ok(())
}

fn verifyNavigationGuard(
    cdp: &mut CdpSession,
    cdp_port: u16,
    summary: &mut Value,
) -> Result<(), String> {
    let document_state = |cdp: &mut CdpSession| -> Result<Value, String> {
        let raw = cdp.evaluate_with_timeout(
            "JSON.stringify({href: location.href, title: document.title, ready: document.readyState, transport: window.SSHBossTransport?.mode ?? null})",
            Duration::from_secs(10),
        )?;
        serde_json::from_str(raw.as_str().unwrap_or("null")).map_err(|e| e.to_string())
    };
    let page_targets = || -> Result<Vec<String>, String> {
        Ok(fetch_cdp_targets(cdp_port, Duration::from_secs(5))?
            .into_iter()
            .filter(|t| t.target_type == "page")
            .map(|t| t.url)
            .collect())
    };

    let before = document_state(cdp)?;
    let before_href = before
        .get("href")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !before_href.contains("tauri.localhost") {
        return Err(format!(
            "unexpected WebView document before the navigation probe: {before}"
        ));
    }
    if before.get("transport").and_then(Value::as_str) != Some("tauri") {
        return Err("WebView lost the Tauri transport before the navigation probe".to_string());
    }
    if page_targets()?.len() != 1 {
        return Err("expected exactly one WebView page before the navigation probe".to_string());
    }

    cdp.evaluate_with_timeout(
        "(() => { setTimeout(() => { location.href = 'https://example.com/'; window.open('https://evil.example.test/window.html', '_blank'); }, 0); return true; })()",
        Duration::from_secs(10),
    )?;
    thread::sleep(Duration::from_secs(5));

    let after = document_state(cdp)?;
    if after.get("href").and_then(Value::as_str) != Some(before_href.as_str()) {
        return Err(format!(
            "packaged WebView left the application document: {after}"
        ));
    }
    if after.get("transport").and_then(Value::as_str) != Some("tauri") {
        return Err(
            "the application document lost its Tauri transport after a refused navigation"
                .to_string(),
        );
    }
    if after.get("ready").and_then(Value::as_str) != Some("complete") {
        return Err(format!("WebView document after the navigation probe: {after}"));
    }
    let targets = page_targets()?;
    if targets.len() != 1 {
        return Err(format!(
            "window.open produced another WebView page: {targets:?}"
        ));
    }

    if let Some(obj) = summary.as_object_mut() {
        obj.insert(
            "navigationGuardRefusedRemoteDocument".to_string(),
            Value::Bool(true),
        );
        obj.insert(
            "navigationGuardRefusedNewWindow".to_string(),
            Value::Bool(true),
        );
    }
    Ok(())
}

fn run_fixture_initial(cdp: &mut CdpSession, ctx: &PhaseContext<'_>) -> Result<Value, String> {
    let caps = cdp.evaluate("window.SSHBossCore.hostCapabilities({ host: window })")?;
    for bridge in [
        "safTrees",
        "shareIntents",
        "foregroundTransfers",
        "desktopLaunchers",
    ] {
        if caps.get(bridge).and_then(Value::as_bool) != Some(true) {
            return Err(format!("Native Android capability not registered: {bridge}"));
        }
    }

    verifyAndroidViewerUriRefusals(cdp)?;
    verifyAndroidUngrantedSafRefusals(cdp)?;

    cdp.native_invoke(
        "sshboss_foreground_start",
        Some(json!({ "title": "Android smoke transfer", "ongoing": 1 })),
    )?;
    cdp.native_invoke(
        "sshboss_foreground_update",
        Some(json!({ "done": 512, "total": 1024 })),
    )?;
    cdp.native_invoke("sshboss_foreground_stop", None)?;

    let root = status_local_dir(cdp)?;
    if !root.contains(ctx.application) {
        return Err(format!("Not using app-private storage: {root}"));
    }

    let mkdir = invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "name": "smoke-download" }),
    )?;
    if mkdir.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("Local mkdir failed: {mkdir}"));
    }
    let save = invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({
            "path": format!("{root}/smoke-upload.txt"),
            "content": "Android Rust-backed transfer",
        }),
    )?;
    if save.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("Local save failed: {save}"));
    }
    let marker = invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({
            "path": format!("{root}/android-smoke-marker.txt"),
            "content": "android-smoke",
        }),
    )?;
    if marker.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("Marker write failed: {marker}"));
    }

    verifyAndroidWebViewRendering(cdp, &root)?;
    verifyAndroidAgentRefusal(cdp, ctx, &root)?;

    let opened = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/open",
        json!({
            "session": {
                "protocol": "dav",
                "host": "127.0.0.1",
                "port": ctx.dav_port,
                "username": "testuser",
                "password": "testpass",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    if opened.get("success").and_then(Value::as_bool) != Some(true)
        || opened
            .get("tab")
            .and_then(|t| t.get("connected"))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(format!("WebDAV connect failed: {opened}"));
    }
    let tab = opened["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing WebDAV tab id".to_string())?;

    let wait_transfer = |cdp: &mut CdpSession, index: usize| -> Result<(), String> {
        for _ in 0..120 {
            let listed = invoke_ok(cdp, "GET", "/api/transfers", json!({}))?;
            if let Some(task) = listed
                .get("transfers")
                .and_then(Value::as_array)
                .and_then(|a| a.get(index))
            {
                match task.get("status").and_then(Value::as_str) {
                    Some("Completed") => return Ok(()),
                    Some("Failed" | "Cancelled") => {
                        return Err(format!("Transfer failed: {task}"));
                    }
                    _ => {}
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
        Err("Transfer timed out".to_string())
    };

    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/upload",
        json!({
            "tab": tab,
            "local_dir": root,
            "remote_dir": "/",
            "names": ["smoke-upload.txt"],
        }),
    )?;
    wait_transfer(cdp, 0)?;

    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": format!("{root}/smoke-download"),
            "remote_dir": "/",
            "names": ["smoke-upload.txt"],
        }),
    )?;
    wait_transfer(cdp, 1)?;

    let dl_dir = format!("{root}/smoke-download");
    let list = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(&dl_dir)),
        json!({}),
    )?;
    if !list
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("smoke-upload.txt"))
        })
    {
        return Err("Downloaded file not listed".to_string());
    }

    let blocked = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": dl_dir,
            "remote_dir": "/",
            "names": ["smoke-upload.txt"],
        }),
    )?;
    let Some(op_id) = blocked
        .get("pending_conflict_operation")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(format!(
            "Existing download was not protected from overwrite: {blocked}"
        ));
    };
    if !blocked
        .get("conflicts")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|c| c.as_str() == Some("smoke-upload.txt")))
    {
        return Err(format!(
            "Existing download was not protected from overwrite: {blocked}"
        ));
    }
    let cancelled = invoke_ok(
        cdp,
        "POST",
        "/api/transfer/conflict-decision",
        json!({ "operation_id": op_id, "decision": "cancel" }),
    )?;
    if cancelled.get("success").and_then(Value::as_bool) != Some(true)
        || cancelled.get("cancelled").and_then(Value::as_bool) != Some(true)
    {
        return Err(format!(
            "Pending download conflict was not cancellable: {cancelled}"
        ));
    }
    let survived = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(&dl_dir)),
        json!({}),
    )?;
    if !survived
        .get("entries")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|e| e.get("name").and_then(Value::as_str) == Some("smoke-upload.txt"))
        })
    {
        return Err("Cancelling the download conflict removed the destination".to_string());
    }

    invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/list?path={}", encode_uri_component(&root)),
        json!({}),
    )?;
    let resume_mkdir = invoke_ok(
        cdp,
        "POST",
        "/api/local/mkdir",
        json!({ "tab": tab, "name": "smoke-resume" }),
    )?;
    if resume_mkdir.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("Resume mkdir failed: {resume_mkdir}"));
    }
    let partial_save = invoke_ok(
        cdp,
        "POST",
        "/api/local/save",
        json!({
            "path": format!("{root}/smoke-resume/smoke-upload.txt.filepart"),
            "content": "Android",
        }),
    )?;
    if partial_save.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!("Partial save failed: {partial_save}"));
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/transfer/download",
        json!({
            "tab": tab,
            "local_dir": format!("{root}/smoke-resume"),
            "remote_dir": "/",
            "names": ["smoke-upload.txt"],
            "resume": true,
        }),
    )?;
    wait_transfer(cdp, 2)?;
    let resumed_tab = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": format!("{root}/smoke-resume"), "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing resumed_tab".to_string())?;
    let resumed = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={resumed_tab}&path=smoke-upload.txt"),
        json!({}),
    )?;
    if resumed.get("content").and_then(Value::as_str) != Some("Android Rust-backed transfer") {
        return Err("Resumed bytes differ".to_string());
    }

    verifyAndroidWebDavResumeRefusals(cdp, tab, &root)?;
    let sftp_tab = verifyAndroidSftpResume(cdp, ctx, &root)?;
    verifyAndroidLocalSymlinks(cdp, &root)?;

    let local = invoke_ok(
        cdp,
        "POST",
        "/api/tabs/local",
        json!({ "local_dir": dl_dir, "remote_dir": root }),
    )?["tab"]["id"]
        .as_i64()
        .ok_or_else(|| "missing dl local tab".to_string())?;
    let contents = invoke_ok(
        cdp,
        "GET",
        &format!("/api/local/edit?tab={local}&path=smoke-upload.txt"),
        json!({}),
    )?;
    if contents.get("content").and_then(Value::as_str) != Some("Android Rust-backed transfer") {
        return Err("Downloaded bytes differ".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/local/rename",
        json!({
            "tab": local,
            "old_name": "smoke-upload.txt",
            "new_name": "renamed.txt",
        }),
    )?;

    verifyAndroidTransferPreset(cdp, tab, &root)?;

    if vault_state(cdp)? != "setup_required" {
        return Err("Expected a fresh emulator vault".to_string());
    }
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "android smoke vault password" }),
    )?;
    verifyAndroidServerMonitor(cdp, sftp_tab)?;
    let bio_status = cdp.native_invoke("sshboss_biometric_status", None)?;
    if bio_status.get("enabled").and_then(Value::as_bool) != Some(false)
        || !bio_status.get("available").is_some_and(Value::is_boolean)
    {
        return Err("Fresh vault unexpectedly enabled biometrics".to_string());
    }
    if cdp
        .native_invoke(
            "sshboss_biometric_enroll",
            Some(json!({ "password": "wrong vault password" })),
        )
        .is_ok()
        || cdp
            .native_invoke("sshboss_biometric_status", None)?
            .get("enabled")
            .and_then(Value::as_bool)
            == Some(true)
    {
        return Err("Wrong password enabled biometrics".to_string());
    }

    let saved_site = invoke_ok(
        cdp,
        "POST",
        "/api/sessions/save",
        json!({
            "name": "android-smoke-vault-site",
            "session": {
                "protocol": "dav",
                "host": "127.0.0.1",
                "port": ctx.dav_port,
                "username": "testuser",
                "password": "testpass",
                "local_dir": root,
                "initial_dir": "/",
            }
        }),
    )?;
    if saved_site.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("Cannot save Android vault site".to_string());
    }

    verifyAndroidSiteManager(cdp, ctx, &root)?;

    let locked = invoke_ok(cdp, "POST", "/api/vault/lock", json!({}))?;
    if locked.get("success").and_then(Value::as_bool) != Some(true)
        || vault_state(cdp)? != "locked"
    {
        return Err("Vault did not lock".to_string());
    }
    if cdp.native_invoke("sshboss_biometric_unlock", None).is_ok()
        || vault_state(cdp)? != "locked"
    {
        return Err("Unenrolled biometric unlock did not fail closed".to_string());
    }

    let doc_meta = cdp.evaluate("({ mode: window.SSHBossTransport.mode, title: document.title })")?;
    let mut summary = json!({
        "transport": doc_meta.get("mode").cloned().unwrap_or(Value::Null),
        "root": root,
        "title": doc_meta.get("title").cloned().unwrap_or(Value::Null),
        "upload": true,
        "download": true,
        "resume": true,
        "resumeSafetyRefusals": true,
        "conflict": true,
        "externalUriValidation": true,
        "webViewRendering": true,
        "ungrantedSafRefused": true,
        "unenrolledBiometricsRefused": true,
        "siteFilterSort": true,
        "siteImport": true,
    });
    verifyNavigationGuard(cdp, ctx.cdp_port, &mut summary)?;
    Ok(summary)
}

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

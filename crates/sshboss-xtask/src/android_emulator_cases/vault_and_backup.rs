//! Android emulator CDP vault, biometric, and backup verification scenarios.

use crate::android_cdp::encode_uri_component;

use super::*;

/// Exercise the same revision-bound category decisions as the application UI.
fn reviewed_restore_body(cdp: &mut CdpSession, password: &str, data: &str, merge_sessions: bool) -> Result<Value, String> {
    let review = invoke_ok(cdp, "POST", "/api/backup/review", json!({"password":password, "data_base64":data}))?;
    let mut choices = serde_json::Map::new();
    for category in review.get("categories").and_then(Value::as_array).ok_or("Backup review has no categories")? {
        if category.get("included").and_then(Value::as_bool) != Some(true) { continue; }
        let name = category.get("name").and_then(Value::as_str).ok_or("Invalid backup review category")?;
        let choice = if merge_sessions && name == "sessions" {
            let mut conflicts = serde_json::Map::new();
            for item in category.get("items").and_then(Value::as_array).ok_or("Invalid session review")? {
                if item.get("kind").and_then(Value::as_str) == Some("conflict") {
                    conflicts.insert(item.get("name").and_then(Value::as_str).ok_or("Invalid session conflict")?.into(), json!("use_imported"));
                }
            }
            json!({"action":"merge", "conflicts":conflicts})
        } else { json!({"action":"replace"}) };
        choices.insert(name.into(), choice);
    }
    let revision = review.get("revision").and_then(Value::as_str).ok_or("Backup review has no revision")?;
    Ok(json!({"password":password, "data_base64":data, "revision":revision, "choices":choices}))
}

pub(super) fn run_fixture_backup_setup(cdp: &mut CdpSession, ctx: &PhaseContext<'_>) -> Result<Value, String> {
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

// Keep fixture staging bounded per DevTools evaluation. On slow emulators a
// single promise containing hundreds of encrypted container writes can hold a
// CDP request open for minutes. Every import still completes and is checked.
fn stage_interruption_keys(cdp: &mut CdpSession, full: bool, count: usize) -> Result<(), String> {
    let (name_prefix, key_prefix) = if full {
        ("full-interrupt-fixture-", "test-only-full-")
    } else {
        ("interrupt-fixture-", "test-only-")
    };
    for start in (0..count).step_by(10) {
        let end = (start + 10).min(count);
        let expression = format!(r#"(async () => {{
            for (let i = {start}; i < {end}; i++) {{
                const staged = await window.SSHBossTransport.request('POST', '/api/vault/keys/import', {{
                    name: '{name_prefix}' + i,
                    private_key: '{key_prefix}' + i + {padding},
                }});
                if (!staged.success || !staged.reference?.startsWith('vaultkey://')) {{
                    throw new Error('Cannot stage interruption key ' + i);
                }}
            }}
            return true;
        }})()"#, padding = if full { "''" } else { "'-' + 'x'.repeat(4096)" });
        cdp.evaluate(&expression)
            .map_err(|error| format!("Staging {name_prefix} keys {start}..{end}: {error}"))?;
    }
    Ok(())
}

pub(super) fn run_fixture_interruption_export(cdp: &mut CdpSession) -> Result<Value, String> {
    invoke_ok(
        cdp,
        "POST",
        "/api/vault/unlock",
        json!({ "password": "different destination vault password" }),
    )?;
    stage_interruption_keys(cdp, false, 100)?;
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

    stage_interruption_keys(cdp, true, 500)?;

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

pub(super) fn run_fixture_interruption_import(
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
    let reviewed = reviewed_restore_body(cdp, "interruption backup password", &bundle.backup_base64, true)?;
    invoke_ok(cdp, "POST", "/api/vault/import", reviewed)?;
    Err("Interruption fixture finished before force-stop".to_string())
}

pub(super) fn run_fixture_full_interruption_import(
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
    let reviewed = reviewed_restore_body(cdp, "interruption backup password", full_b64, false)?;
    invoke_ok(cdp, "POST", "/api/backup/import", reviewed)?;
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
    if !encrypted_bytes.starts_with(b"sshboss-") {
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
    let good = reviewed_restore_body(cdp, backup_password, data_b64, false)?;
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

    let good = reviewed_restore_body(cdp, backup_password, data_b64, false)?;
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
    let reviewed = reviewed_restore_body(cdp, "android roundtrip export password", data_b64, true)?;
    let active_refusal = invoke_err(cdp, "POST", "/api/vault/import", reviewed)?;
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

    let reviewed = reviewed_restore_body(cdp, "android roundtrip export password", data_b64, true)?;
    let restored = invoke_ok(cdp, "POST", "/api/vault/import", reviewed)?;
    if restored.get("success").and_then(Value::as_bool) != Some(true) {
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
            || !exp_bytes.starts_with(b"sshboss-")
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
        let reviewed = reviewed_restore_body(cdp, "portable android backup password", &portable.backup_base64, false)?;
        let restored = invoke_ok(cdp, "POST", "/api/backup/import", reviewed)?;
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
        let reviewed = reviewed_restore_body(cdp, "portable interchange password", sel_b64, true)?;
        let merged = invoke_ok(cdp, "POST", "/api/vault/import", reviewed)?;
        if merged.get("success").and_then(Value::as_bool) != Some(true) {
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


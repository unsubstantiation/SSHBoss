//! Android emulator CDP share-intent, protocol, symlink, monitor, and UI scenarios.

use regex::Regex;

use crate::android_cdp::{encode_uri_component, fetch_cdp_targets};

use super::*;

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
        json!({ "local_dir": parent, "other_local_dir": root }),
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
    // The same conformance table drives the Rust validator and browser
    // precheck. The native bridge must reject every one of these before the
    // Kotlin OS-boundary guard is reached.
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../fixtures/external-uris.json"
    ))
    .map_err(|error| format!("external URI fixture is invalid: {error}"))?;
    for key in ["refused", "native_only_refused"] {
        let cases = fixture[key]
            .as_array()
            .ok_or_else(|| format!("external URI fixture {key} is not an array"))?;
        for uri in cases.iter().filter_map(Value::as_str) {
            if cdp
                .native_invoke("sshboss_open_external_uri", Some(json!({ "uri": uri })))
                .is_ok()
            {
                return Err(format!(
                    "Android external URI bridge accepted an unsafe URI: {uri}"
                ));
            }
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
                 {{ id: '1)\" onmouseover=\"window.__queuePwned=1', status: 'Queued', direction: 'download' }},\n\
                 {{ id: 7, status: 'Running', direction: hostileName, source: hostileName, bytes_total: 10, bytes_done: 1, percent: '0\" onmouseover=\"window.__queuePwned=1' }}\n\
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
                json!({ "local_dir": dir_path, "other_local_dir": root }),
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
        json!({ "local_dir": good_dir, "other_local_dir": root }),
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
        json!({ "local_dir": stale_dir, "other_local_dir": root }),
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
        json!({ "local_dir": root, "other_local_dir": root }),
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
        json!({ "local_dir": sym_dir, "other_local_dir": root }),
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
    let find_link = |cdp: &mut CdpSession, name: &str, expected_target: &str| -> Result<(), String> {
        let entry = entries
            .iter()
            .find(|e| e.get("name").and_then(Value::as_str) == Some(name))
            .ok_or_else(|| format!("missing symlink {name} in {listing}"))?;
        if entry.get("is_symlink").and_then(Value::as_bool) != Some(true)
            || entry.get("broken_link").and_then(Value::as_bool) != Some(false)
        {
            return Err(format!("unexpected symlink metadata for {name}: {entry}"));
        }
        let props = invoke_ok(
            cdp,
            "POST",
            "/api/local/properties",
            json!({ "local_dir": sym_dir, "names": [name] }),
        )?;
        let target = props
            .get("properties")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|row| row.get("link_target"))
            .and_then(Value::as_str);
        if target != Some(expected_target) {
            return Err(format!(
                "unexpected symlink properties for {name}: expected {expected_target}, got {props}"
            ));
        }
        Ok(())
    };
    find_link(cdp, "file-link.txt", "target.txt")?;
    find_link(cdp, "dir-link", "subdir")?;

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

pub(super) fn run_fixture_initial(cdp: &mut CdpSession, ctx: &PhaseContext<'_>) -> Result<Value, String> {
    let caps = cdp.evaluate("window.SSHBossCore.loadHostCapabilities(apiGet)")?;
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
        json!({ "local_dir": format!("{root}/smoke-resume"), "other_local_dir": root }),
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
        json!({ "local_dir": dl_dir, "other_local_dir": root }),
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


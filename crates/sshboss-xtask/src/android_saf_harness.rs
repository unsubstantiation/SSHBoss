//! Pure-Rust Android Storage Access Framework (`DocumentsProvider`) verification
//! harness driven over the WebView Chrome DevTools socket (`android-saf-smoke`).
//!
//! Replaces the retired `tools/android_saf_smoke.mjs` script.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Value};

use crate::android_cdp::{encode_uri_component, AttemptOutcome, CdpSession};

/// Structured outcome of a live `DocumentsProvider` verification pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafSmokeOutcome {
    Skipped {
        skip: String,
        reason: String,
        seen: Vec<String>,
    },
    Passed(SafSmokeReport),
}

/// Report written when a granted `saf_tree` folder is exercised end to end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SafSmokeReport {
    #[serde(rename = "treeUri")]
    pub tree_uri: String,
    pub run: String,
    pub tab: i64,
    pub mtime: i64,
    pub steps: Vec<String>,
    pub notes: Vec<String>,
}

fn attempt_route(
    cdp: &mut CdpSession,
    method: &str,
    route: &str,
    query: Option<&str>,
    body: Value,
) -> Result<AttemptOutcome, String> {
    let full_path = match query {
        Some(q) if !q.is_empty() => format!("{route}?{q}"),
        _ => route.to_string(),
    };
    cdp.attempt(method, &full_path, body)
}

fn fail_step(steps: &[String], message: impl Into<String>) -> String {
    format!(
        "{}\ncompleted before failure:\n  - {}",
        message.into(),
        steps.join("\n  - ")
    )
}

/// Execute the SAF `DocumentsProvider` smoke steps on an already-ready `CdpSession`.
pub fn execute_saf_smoke_session(cdp: &mut CdpSession) -> Result<SafSmokeOutcome, String> {
    let mut steps: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // --- Transport & granted roots ---
    let roots_attempt = attempt_route(cdp, "GET", "/api/local/roots", None, json!({}))?;
    let listed = match roots_attempt {
        AttemptOutcome::Ok(reply) => reply,
        other => {
            return Err(fail_step(
                &steps,
                format!("listing roots failed: {}", other.to_debug_json()),
            ));
        }
    };
    steps.push("SSHBossTransport answers /api/local/roots".to_string());

    let empty_roots = Vec::new();
    let all_roots = listed
        .get("roots")
        .and_then(Value::as_array)
        .unwrap_or(&empty_roots);
    let trees: Vec<&Value> = all_roots
        .iter()
        .filter(|r| r.get("kind").and_then(Value::as_str) == Some("saf_tree"))
        .collect();
    if trees.is_empty() {
        let seen = all_roots
            .iter()
            .map(|r| {
                format!(
                    "{}:{}",
                    r.get("kind").and_then(Value::as_str).unwrap_or(""),
                    r.get("path").and_then(Value::as_str).unwrap_or("")
                )
            })
            .collect();
        return Ok(SafSmokeOutcome::Skipped {
            skip: "no granted folder".to_string(),
            reason: "grant one in the app with the folder switcher, then re-run".to_string(),
            seen,
        });
    }

    let tree = trees[0];
    let tree_uri = tree
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !tree_uri.starts_with("content://") {
        return Err(fail_step(
            &steps,
            format!("granted tree is not a content:// URI: {tree_uri}"),
        ));
    }
    if tree.get("read_only").and_then(Value::as_bool) == Some(true) {
        return Err(fail_step(
            &steps,
            "the granted tree is read-only; the suite needs write access",
        ));
    }
    steps.push("the service enumerates a granted folder as a saf_tree root".to_string());

    // --- Open a local tab on the granted tree ---
    let tab_attempt = attempt_route(
        cdp,
        "POST",
        "/api/tabs/local",
        None,
        json!({ "local_dir": tree_uri, "remote_dir": tree_uri }),
    )?;
    let tab_reply = match tab_attempt {
        AttemptOutcome::Ok(reply) => reply,
        other => {
            return Err(fail_step(
                &steps,
                format!(
                    "opening a local tab on the granted tree failed: {}",
                    other.to_debug_json()
                ),
            ));
        }
    };
    let Some(tab_id) = tab_reply
        .get("tab")
        .and_then(|t| t.get("id"))
        .and_then(Value::as_i64)
    else {
        return Err(fail_step(&steps, format!("no tab id: {tab_reply}")));
    };
    steps.push("a local tab opens on a granted folder".to_string());

    let before_attempt = attempt_route(
        cdp,
        "GET",
        "/api/local/list",
        Some(&format!("tab={tab_id}")),
        json!({}),
    )?;
    let before_entries = match &before_attempt {
        AttemptOutcome::Ok(reply) => reply.get("entries").and_then(Value::as_array),
        AttemptOutcome::Refused(_) => None,
    };
    let Some(before_list) = before_entries else {
        return Err(fail_step(
            &steps,
            format!(
                "listing the granted tree failed: {}",
                before_attempt.to_debug_json()
            ),
        ));
    };
    steps.push(format!(
        "the granted folder lists through the provider ({} entries)",
        before_list.len()
    ));

    // --- Run-scoped leaf folder and file names ---
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let run = format!("sshboss-saf-{millis}");
    let file_name = format!("{run}.txt");
    let text = format!("granted text {run}\n");

    let made = attempt_route(
        cdp,
        "POST",
        "/api/local/mkdir",
        None,
        json!({ "tab": tab_id, "name": run }),
    )?;
    if !made.is_ok() {
        return Err(fail_step(
            &steps,
            format!("mkdir in the granted tree failed: {}", made.to_debug_json()),
        ));
    }
    steps.push("a folder can be created in a granted tree".to_string());

    // --- Editing & mtime conflict guard ---
    let written = attempt_route(
        cdp,
        "POST",
        "/api/local/save",
        None,
        json!({ "tab": tab_id, "path": file_name, "content": text }),
    )?;
    if !written.is_ok() {
        return Err(fail_step(
            &steps,
            format!("creating a document failed: {}", written.to_debug_json()),
        ));
    }
    steps.push("a document can be created in a granted folder".to_string());

    let saved_attempt = attempt_route(
        cdp,
        "GET",
        "/api/local/edit",
        Some(&format!(
            "tab={tab_id}&path={}",
            encode_uri_component(&file_name)
        )),
        json!({}),
    )?;
    let saved = match saved_attempt {
        AttemptOutcome::Ok(reply) => reply,
        other => {
            return Err(fail_step(
                &steps,
                format!(
                    "reading the document back failed: {}",
                    other.to_debug_json()
                ),
            ));
        }
    };
    if saved.get("content").and_then(Value::as_str) != Some(text.as_str()) {
        return Err(fail_step(
            &steps,
            format!(
                "the provider returned different bytes: {}",
                saved.get("content").cloned().unwrap_or(Value::Null)
            ),
        ));
    }
    steps.push("a document round-trips through the provider byte for byte".to_string());

    let info = saved.get("info").cloned().unwrap_or_else(|| json!({}));
    let Some(mtime) = info.get("mtime").and_then(Value::as_i64).filter(|&m| m != 0) else {
        return Err(fail_step(
            &steps,
            format!("the provider stat carries no mtime: {info}"),
        ));
    };
    steps.push(format!("the provider reports an mtime ({mtime})"));

    let stale = attempt_route(
        cdp,
        "POST",
        "/api/local/save",
        None,
        json!({
            "tab": tab_id,
            "path": file_name,
            "content": "lost\n",
            "base_mtime_ns": mtime - 1_000_000_000,
        }),
    )?;
    match stale {
        AttemptOutcome::Ok(_) => {
            return Err(fail_step(
                &steps,
                "a stale save was accepted; the conflict guard did not fire",
            ));
        }
        AttemptOutcome::Refused(err) if err.status != Some(400) => {
            return Err(fail_step(
                &steps,
                format!("a stale save failed with status {:?}", err.status),
            ));
        }
        AttemptOutcome::Refused(_) => {}
    }
    steps.push("a save against a stale mtime is refused".to_string());

    let re_save = attempt_route(
        cdp,
        "POST",
        "/api/local/save",
        None,
        json!({
            "tab": tab_id,
            "path": file_name,
            "content": format!("{text}second\n"),
            "base_mtime_ns": mtime,
        }),
    )?;
    match re_save {
        AttemptOutcome::Ok(_) => {
            steps.push("a save against the current mtime is accepted".to_string());
        }
        AttemptOutcome::Refused(err) => {
            let detail = if err.payload.is_null() {
                Value::String(err.message)
            } else {
                err.payload
            };
            notes.push(format!(
                "re-save with the reported mtime was refused: {detail}"
            ));
        }
    }

    let listed_file = attempt_route(
        cdp,
        "GET",
        "/api/local/list",
        Some(&format!("tab={tab_id}")),
        json!({}),
    )?;
    let names: Vec<String> = match &listed_file {
        AttemptOutcome::Ok(reply) => reply
            .get("entries")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        AttemptOutcome::Refused(_) => Vec::new(),
    };
    if !names.iter().any(|n| n == &file_name) {
        return Err(fail_step(
            &steps,
            format!("the created document is not listed: {names:?}"),
        ));
    }
    steps.push("the created document is listed back".to_string());

    // --- Probe nested subfolder resolution ---
    let nested_dir = format!("{tree_uri}/document/{}", encode_uri_component(&run));
    let nested_tab = attempt_route(
        cdp,
        "POST",
        "/api/tabs/local",
        None,
        json!({ "local_dir": nested_dir, "remote_dir": tree_uri }),
    )?;
    match nested_tab {
        AttemptOutcome::Refused(err) => {
            let detail = if err.payload.is_null() {
                Value::String(err.message)
            } else {
                err.payload
            };
            notes.push(format!("a local tab will not open on a subfolder: {detail}"));
        }
        AttemptOutcome::Ok(nested_reply) => {
            if let Some(nested_id) = nested_reply
                .get("tab")
                .and_then(|t| t.get("id"))
                .and_then(Value::as_i64)
            {
                let inside = attempt_route(
                    cdp,
                    "GET",
                    "/api/local/edit",
                    Some(&format!(
                        "tab={nested_id}&path={}",
                        encode_uri_component(&file_name)
                    )),
                    json!({}),
                )?;
                match inside {
                    AttemptOutcome::Refused(err) => {
                        let detail = if err.payload.is_null() {
                            Value::String(err.message)
                        } else {
                            err.payload
                        };
                        notes.push(format!(
                            "a document inside a subfolder cannot be read: {detail}"
                        ));
                    }
                    AttemptOutcome::Ok(inside_reply) => {
                        if inside_reply.get("content").and_then(Value::as_str)
                            != Some(text.as_str())
                        {
                            notes.push(
                                "a document inside a subfolder reads back different bytes"
                                    .to_string(),
                            );
                        } else {
                            steps.push(
                                "a document inside a subfolder is readable (provider ids resolve)"
                                    .to_string(),
                            );
                        }
                    }
                }
                let _ = attempt_route(
                    cdp,
                    "POST",
                    "/api/tabs/close",
                    None,
                    json!({ "tab": nested_id }),
                );
            }
        }
    }

    // --- Delete created document & cleanup run-scoped folder ---
    let gone = attempt_route(
        cdp,
        "POST",
        "/api/local/delete",
        None,
        json!({ "tab": tab_id, "names": [&file_name] }),
    )?;
    if !gone.is_ok() {
        return Err(fail_step(
            &steps,
            format!("deleting a document failed: {}", gone.to_debug_json()),
        ));
    }
    let remaining = attempt_route(
        cdp,
        "GET",
        "/api/local/list",
        Some(&format!("tab={tab_id}")),
        json!({}),
    )?;
    if let AttemptOutcome::Ok(rem_reply) = remaining {
        if rem_reply
            .get("entries")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|e| e.get("name").and_then(Value::as_str) == Some(file_name.as_str()))
            })
        {
            return Err(fail_step(&steps, "the deleted document is still listed"));
        }
    }
    steps.push("a document can be deleted through the provider".to_string());

    // Leave the granted tree as it was found.
    let _ = attempt_route(
        cdp,
        "POST",
        "/api/local/delete",
        None,
        json!({ "tab": tab_id, "names": [&run] }),
    );

    Ok(SafSmokeOutcome::Passed(SafSmokeReport {
        tree_uri,
        run,
        tab: tab_id,
        mtime,
        steps,
        notes,
    }))
}

/// Connect to the forwarded Android WebView DevTools port (`tcp:9222`), run the SAF
/// `DocumentsProvider` smoke suite, print human + JSON summary lines, and return
/// the process exit code (`0` on pass or no-grant skip, `1` on failure).
pub fn run_saf_smoke_over_cdp(port: u16, report_path: Option<&Path>) -> i32 {
    let mut cdp = match CdpSession::connect_tauri_page(port, 30) {
        Ok(session) => session,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if let Err(e) = cdp.wait_for_tauri_ready() {
        eprintln!("{e}");
        cdp.close();
        return 1;
    }

    let outcome = execute_saf_smoke_session(&mut cdp);
    cdp.close();

    match outcome {
        Err(e) => {
            eprintln!("{e}");
            1
        }
        Ok(SafSmokeOutcome::Skipped { skip, reason, seen }) => {
            println!("Android SAF smoke: skipped - {skip} ({reason})");
            println!(
                "roots seen: {}",
                serde_json::to_string(&seen).unwrap_or_else(|_| "[]".to_string())
            );
            0
        }
        Ok(SafSmokeOutcome::Passed(report)) => {
            if let Some(path) = report_path {
                match serde_json::to_string_pretty(&report) {
                    Ok(serialized) => {
                        if let Err(e) = fs::write(path, serialized) {
                            eprintln!("failed to write SAF report {}: {e}", path.display());
                            return 1;
                        }
                    }
                    Err(e) => {
                        eprintln!("failed to serialize SAF report: {e}");
                        return 1;
                    }
                }
            }
            for step in &report.steps {
                println!("  ok    {step}");
            }
            for note in &report.notes {
                println!("  note  {note}");
            }
            if !report.notes.is_empty() {
                println!();
                println!(
                    "Android SAF smoke finished with {} provider finding(s); the runs above still passed.",
                    report.notes.len()
                );
            } else {
                println!("Android SAF smoke passed on {}", report.tree_uri);
            }
            println!(
                "{}",
                json!({
                    "treeUri": report.tree_uri,
                    "steps": report.steps.len(),
                    "notes": report.notes,
                })
            );
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_cdp::websocket_accept_key;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn accept_ws(listener: &TcpListener) -> TcpStream {
        let (mut ws_conn, _) = listener.accept().unwrap();
        let mut hs = Vec::new();
        let mut byte = [0u8; 1];
        while !hs.ends_with(b"\r\n\r\n") {
            ws_conn.read_exact(&mut byte).unwrap();
            hs.push(byte[0]);
        }
        let hs_str = String::from_utf8_lossy(&hs);
        let key = hs_str
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
            .unwrap()
            .trim();
        let accept = websocket_accept_key(key);
        let upgrade = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        ws_conn.write_all(upgrade.as_bytes()).unwrap();
        ws_conn
    }

    fn read_client_text(stream: &mut TcpStream) -> Value {
        let mut h = [0u8; 2];
        stream.read_exact(&mut h).unwrap();
        let len_code = (h[1] & 0x7F) as usize;
        let len = match len_code {
            0..=125 => len_code,
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).unwrap();
                u16::from_be_bytes(ext) as usize
            }
            _ => panic!("unexpected length code"),
        };
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).unwrap();
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).unwrap();
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        serde_json::from_slice(&data).unwrap()
    }

    fn send_cdp_value(stream: &mut TcpStream, id: u64, value: Value) {
        let body = serde_json::to_vec(&json!({
            "id": id,
            "result": { "result": { "type": "object", "value": value } }
        }))
        .unwrap();
        let mut frame = vec![0x81];
        if body.len() < 126 {
            frame.push(body.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&body);
        stream.write_all(&frame).unwrap();
    }

    #[test]
    fn saf_smoke_skips_cleanly_when_no_saf_tree_is_granted() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let mut ws = accept_ws(&listener);
            let req = read_client_text(&mut ws);
            let id = req["id"].as_u64().unwrap();
            assert!(req["params"]["expression"]
                .as_str()
                .unwrap()
                .contains("/api/local/roots"));
            send_cdp_value(
                &mut ws,
                id,
                json!({
                    "ok": true,
                    "reply": {
                        "roots": [
                            { "kind": "app_storage", "path": "/data/user/0/app.example/files" }
                        ]
                    }
                }),
            );
        });

        let mut cdp =
            CdpSession::connect_ws(&format!("ws://127.0.0.1:{port}/devtools/page/1")).unwrap();
        let outcome = execute_saf_smoke_session(&mut cdp).unwrap();
        assert_eq!(
            outcome,
            SafSmokeOutcome::Skipped {
                skip: "no granted folder".to_string(),
                reason: "grant one in the app with the folder switcher, then re-run".to_string(),
                seen: vec!["app_storage:/data/user/0/app.example/files".to_string()],
            }
        );
        cdp.close();
        server.join().unwrap();
    }
}

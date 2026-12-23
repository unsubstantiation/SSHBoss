//! Android emulator CDP Storage Access Framework (SAF) verification scenarios.

use std::time::Instant;

use regex::Regex;

use crate::android_cdp::encode_uri_component;

use super::*;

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
        json!({ "local_dir": tree, "other_local_dir": root }),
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
        json!({ "local_dir": subdir, "other_local_dir": root }),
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
        json!({ "local_dir": document_dir, "other_local_dir": root }),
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
    // without publishing bytes (`docs/transfers.md`).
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
        json!({ "local_dir": dir, "other_local_dir": root }),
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
        json!({ "local_dir": tree, "other_local_dir": root }),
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
        json!({ "local_dir": root, "other_local_dir": dir }),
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
        json!({ "local_dir": up, "other_local_dir": root }),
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
        json!({ "local_dir": format!("{up}/document/nested"), "other_local_dir": root }),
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
            "other_local_dir": root,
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
        json!({ "local_dir": merge_dir, "other_local_dir": root }),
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
        json!({ "local_dir": merge_up_dir, "other_local_dir": root }),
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
        json!({ "local_dir": root, "other_local_dir": tree }),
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
        json!({ "local_dir": plain, "other_local_dir": tree }),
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
        json!({ "local_dir": format!("{plain}/editor-boundary"), "other_local_dir": tree }),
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
        json!({ "local_dir": local_dir, "other_local_dir": root }),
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
        json!({ "local_dir": format!("{local_dir}/document/from-provider"), "other_local_dir": root }),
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
            "other_local_dir": root,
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
            "other_local_dir": root,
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
        json!({ "local_dir": local_dir, "other_local_dir": root }),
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


//! Android SAF provider, local filesystem, symlink, drag-and-drop, and shell-upload tests.

use super::*;

#[tokio::test]
async fn local_file_copy_is_queued_and_conflicts_are_not_overwritten() {
    let tmp = std::env::temp_dir().join(format!("sshboss-queue-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left");
    let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("data.txt"), b"test content").unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let request = || ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["data.txt"]}) };
    let result = svc.dispatch_async(request()).await;
    assert_eq!(result.status, 200, "{}", result.payload);
    let mut finished = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|v| v["status"].as_str()) == Some("Completed") { finished = true; break; }
        if tasks.first().and_then(|v| v["status"].as_str()) == Some("Failed") { panic!("queue failure: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(finished, "transfer did not complete");
    assert_eq!(std::fs::read(right.join("data.txt")).unwrap(), b"test content");
    std::fs::write(right.join("data.txt"), b"do not overwrite").unwrap();
    let conflict = svc.dispatch_async(request()).await;
    assert_eq!(conflict.status, 202, "{}", conflict.payload);
    assert!(conflict.payload["pending_conflict_operation"].as_str().is_some());
    assert_eq!(std::fs::read(right.join("data.txt")).unwrap(), b"do not overwrite");
    let approved_existing = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["data.txt"], "overwrite": "overwrite"}) }).await;
    assert_eq!(approved_existing.status, 200, "{}", approved_existing.payload);
    let mut overwritten = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(1).and_then(|v| v["status"].as_str()) == Some("Completed") { overwritten = true; break; }
        if tasks.get(1).and_then(|v| v["status"].as_str()) == Some("Failed") { panic!("approved overwrite failure: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(overwritten, "approved overwrite did not complete");
    assert_eq!(std::fs::read(right.join("data.txt")).unwrap(), b"test content");
    let invalid = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["../data.txt"]}) }).await;
    assert_eq!(invalid.status, 400);
    std::fs::write(left.join("later.txt"), b"new data").unwrap();
    svc.queue.pause();
    let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["later.txt"]}) }).await;
    assert_eq!(queued.status, 200);
    std::fs::write(right.join("later.txt"), b"created after queuing").unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(2).and_then(|v| v["status"].as_str()) == Some("Failed") { failed = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed, "new destination should fail without overwrite approval");
    assert_eq!(std::fs::read(right.join("later.txt")).unwrap(), b"created after queuing");
    std::fs::write(left.join("approved-new.txt"), b"queued data").unwrap();
    svc.queue.pause();
    let approved = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["approved-new.txt"], "overwrite": "overwrite"}) }).await;
    assert_eq!(approved.status, 200);
    std::fs::write(right.join("approved-new.txt"), b"concurrent data").unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(3).and_then(|v| v["status"].as_str()) == Some("Failed") { failed = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed, "approval for existing destinations must not apply to new files");
    assert_eq!(std::fs::read(right.join("approved-new.txt")).unwrap(), b"concurrent data");
    let _ = std::fs::remove_dir_all(tmp);
}

/// The automation channel adds reach, not privilege: it runs the same
/// dispatch the window runs, so what it can address is decided here.
#[tokio::test]
async fn automation_envelopes_reach_the_local_api_and_nothing_else() {
    let tmp = std::env::temp_dir().join(format!("sshboss-automation-envelope-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    let (status, payload) = svc.dispatch_automation(r#"{"method":"GET","path":"/api/status"}"#).await;
    assert_eq!(status, 200, "{payload}");
    assert_eq!(serde_json::from_str::<Value>(&payload).unwrap()["status"], 200);

    for (envelope, expected) in [
        (r#"{"method":"GET","path":"/etc/passwd"}"#, 400u16),
        (r#"{"method":"DELETE","path":"/api/sessions/delete"}"#, 400),
        (r#"{"path":"/api/status"}"#, 400),
        ("not json", 400),
    ] {
        let (status, payload) = svc.dispatch_automation(envelope).await;
        assert_eq!(status, expected, "{envelope}: {payload}");
        assert!(payload.contains(r#""success":false"#), "{envelope}: {payload}");
    }

    // An envelope over the cap is refused by size, before anything parses it.
    let huge = format!(
        r#"{{"method":"POST","path":"/api/status","body":"{}"}}"#,
        "a".repeat(CommanderService::AUTOMATION_MAX_ENVELOPE)
    );
    assert_eq!(svc.dispatch_automation(&huge).await.0, 413);

    let _ = std::fs::remove_dir_all(&tmp);
}

/// Both local panes delete through the same reporter, and it names entries
/// the way the remote path does: a partly failed batch answers 200 with
/// `deleted` and `failed` by name, and a batch that deleted nothing stays a
/// 400. Before this, both panes joined every error into one sentence, so the
/// page could not point at the entry that failed.
#[tokio::test]
async fn local_delete_reports_each_failure_by_name() {
    let tmp = std::env::temp_dir().join(format!("sshboss-local-delete-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left");
    let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    for (route, base) in [("/api/local/delete", &left), ("/api/remote/delete", &right)] {
        std::fs::write(base.join("gone.txt"), b"delete me").unwrap();
        let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: route.into(), body: json!({"tab": id, "names": ["gone.txt", "absent.txt"]}) }).await;
        assert_eq!(reply.status, 200, "{route}: {}", reply.payload);
        assert_eq!(reply.payload["deleted"], json!(["gone.txt"]), "{route}: {}", reply.payload);
        assert_eq!(reply.payload["failed"][0]["name"], "absent.txt", "{route}: {}", reply.payload);
        assert!(!base.join("gone.txt").exists(), "{route} left the file behind");

        // Nothing deleted at all is still an error, and it names the entry.
        let nothing = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: route.into(), body: json!({"tab": id, "names": ["absent.txt"]}) }).await;
        assert_eq!(nothing.status, 400, "{route}: {}", nothing.payload);
        assert!(nothing.payload["error"].as_str().unwrap().contains("absent.txt"), "{route}: {}", nothing.payload);
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Replacing a destination must not cost the user that destination when the
/// move fails. The source here does not exist, so the move cannot happen: the
/// entry the rename was asked to replace has to survive untouched, and no
/// parked copy may be left beside it.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn local_rename_overwrite_keeps_the_destination_when_the_move_fails() {
    let tmp = std::env::temp_dir().join(format!("sshboss-rename-keep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("keep.txt"), b"keep me").unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": tmp, "other_local_dir": tmp}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let refused = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/local/rename".into(), body: json!({"tab": id, "old_name": "absent.txt", "new_name": "keep.txt", "overwrite": true}) }).await;
    assert_ne!(refused.status, 200, "{}", refused.payload);
    assert_eq!(std::fs::read(tmp.join("keep.txt")).unwrap(), b"keep me");
    let leftovers: Vec<String> = std::fs::read_dir(&tmp).unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.contains("sshboss-replace"))
        .collect();
    assert!(leftovers.is_empty(), "a parked copy was left behind: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The successful half: the destination ends up holding the source's
/// content, the source is gone, and the parked copy is not left behind.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn local_rename_overwrite_replaces_and_leaves_nothing_parked() {
    let tmp = std::env::temp_dir().join(format!("sshboss-rename-replace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("source.txt"), b"new content").unwrap();
    std::fs::write(tmp.join("target.txt"), b"old content").unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": tmp, "other_local_dir": tmp}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let renamed = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/local/rename".into(), body: json!({"tab": id, "old_name": "source.txt", "new_name": "target.txt", "overwrite": true}) }).await;
    assert_eq!(renamed.status, 200, "{}", renamed.payload);
    assert_eq!(std::fs::read(tmp.join("target.txt")).unwrap(), b"new content");
    assert!(!tmp.join("source.txt").exists());
    let names: Vec<String> = std::fs::read_dir(&tmp).unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name != "config")
        .collect();
    assert_eq!(names, vec!["target.txt".to_string()], "unexpected leftovers: {names:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn local_moves_are_atomic_no_replace() {
    let tmp = std::env::temp_dir().join(format!("sshboss-move-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left"); let right = tmp.join("right");
    std::fs::create_dir_all(left.join("tree")).unwrap(); std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("tree/data"), b"directory data").unwrap();
    std::fs::write(left.join("later"), b"move source").unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let request = |name: &str| ApiEnvelope { method: "POST".into(), path: "/api/transfer/move".into(), body: json!({"tab": id, "direction": "upload", "local_dir": left, "remote_dir": right, "names": [name]}) };
    // Rename in either local pane must not replace another entry.
    std::fs::write(left.join("rename-source"), b"source").unwrap();
    std::fs::write(left.join("rename-target"), b"target").unwrap();
    let rename = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/local/rename".into(), body: json!({"tab": id, "old_name": "rename-source", "new_name": "rename-target"}) }).await;
    assert_ne!(rename.status, 200);
    assert_eq!(std::fs::read(left.join("rename-source")).unwrap(), b"source");
    assert_eq!(std::fs::read(left.join("rename-target")).unwrap(), b"target");
    std::fs::write(right.join("rename-source"), b"source").unwrap();
    std::fs::write(right.join("rename-target"), b"target").unwrap();
    let rename = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/rename".into(), body: json!({"tab": id, "old_name": "rename-source", "new_name": "rename-target"}) }).await;
    assert_ne!(rename.status, 200);
    assert_eq!(std::fs::read(right.join("rename-source")).unwrap(), b"source");
    assert_eq!(std::fs::read(right.join("rename-target")).unwrap(), b"target");
    let moved = svc.dispatch_async(request("tree")).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut complete = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Completed") { complete = true; break; }
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("move failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(complete);
    assert!(!left.join("tree").exists());
    assert_eq!(std::fs::read(right.join("tree/data")).unwrap(), b"directory data");
    svc.queue.pause();
    let queued = svc.dispatch_async(request("later")).await;
    assert_eq!(queued.status, 200);
    std::fs::write(right.join("later"), b"concurrent destination").unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(1).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert_eq!(std::fs::read(left.join("later")).unwrap(), b"move source");
    assert_eq!(std::fs::read(right.join("later")).unwrap(), b"concurrent destination");
    let _ = std::fs::remove_dir_all(tmp);
}

/// Local console commands (`lmkdir`, `find -local`, `lcd`) work on a local
/// tab and persist the new local working directory back into the tab state.
#[tokio::test]
async fn local_console_commands_update_local_tab_and_reply_cwd() {
    let temp = tempfile::tempdir().unwrap();
    let work = temp.path().join("workspace");
    std::fs::create_dir_all(&work).unwrap();
    let svc = CommanderService::new(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let opened = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/local".into(),
        body: json!({
            "local_dir": work.to_string_lossy(),
            "remote_dir": work.to_string_lossy(),
        }),
    });
    assert_eq!(opened.status, 200, "{}", opened.payload);
    let tab_id = opened.payload["tab"]["id"].as_u64().unwrap();

    let mk = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/command/exec".into(),
        body: json!({"command": "lmkdir -parents alpha/beta", "tab": tab_id}),
    }).await;
    assert_eq!(mk.status, 200, "{}", mk.payload);
    assert_eq!(mk.payload["success"], true, "{}", mk.payload);
    assert!(work.join("alpha").join("beta").is_dir());

    std::fs::write(work.join("alpha").join("beta").join("note.txt"), b"hi").unwrap();
    let found = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/command/exec".into(),
        body: json!({"command": "find -local *.txt", "tab": tab_id}),
    }).await;
    assert_eq!(found.status, 200, "{}", found.payload);
    assert_eq!(found.payload["success"], true, "{}", found.payload);
    assert!(found.payload["stdout"].as_str().unwrap_or("").contains("note.txt"));

    let moved = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/command/exec".into(),
        body: json!({"command": "lcd alpha", "tab": tab_id}),
    }).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    assert_eq!(moved.payload["success"], true, "{}", moved.payload);
    assert!(moved.payload["local_dir"].as_str().unwrap_or("").ends_with("alpha"));
    let status = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/status".into(),
        body: json!({}),
    });
    assert!(
        status.payload["tabs"][0]["local_dir"]
            .as_str()
            .unwrap_or("")
            .ends_with("alpha"),
        "{}",
        status.payload
    );
}

/// Opening and saving in a granted main pane go through the bridge: the
/// editor reads the document, a save with a fresh stamp replaces it, a
/// stale stamp is refused, and a new name is created.
#[tokio::test]
async fn saf_editor_reads_and_saves_through_the_bridge() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-edit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("other")).unwrap();
    let bridge = Arc::new(MockBridge::with_file("note.txt", b"granted text\n"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": SAF_GRANTED_DIR, "other_local_dir": tmp.join("other")}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let edit = svc.dispatch(ApiEnvelope { method: "GET".into(), path: format!("/api/local/edit?tab={id}&path=note.txt"), body: json!({}) });
    assert_eq!(edit.status, 200, "{}", edit.payload);
    assert_eq!(edit.payload["content"], json!("granted text\n"), "{}", edit.payload);
    assert_eq!(edit.payload["info"]["mtime"], json!(1_791_875_271), "{}", edit.payload);
    let stamp = 1_791_875_271_000_000_000i64;
    let save = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/local/save".into(), body: json!({"tab": id, "path": "note.txt", "content": "edited\n", "base_mtime_ns": stamp}) });
    assert_eq!(save.status, 200, "{}", save.payload);
    assert_eq!(bridge.bytes_of("note.txt").as_deref(), Some(b"edited\n".as_slice()), "the bridge holds the replacement");
    let stale = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/local/save".into(), body: json!({"tab": id, "path": "note.txt", "content": "lost\n", "base_mtime_ns": stamp - 1}) });
    assert_eq!(stale.status, 400, "{}", stale.payload);
    assert!(stale.payload["error"].as_str().unwrap_or("").contains("changed while it was open"), "{}", stale.payload);
    let created = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/local/save".into(), body: json!({"tab": id, "path": "fresh.txt", "content": "new\n"}) });
    assert_eq!(created.status, 200, "{}", created.payload);
    assert_eq!(bridge.bytes_of("fresh.txt").as_deref(), Some(b"new\n".as_slice()), "a missing document is created");
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn saf_editor_refuses_outside_the_active_pane() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-boundary-{}-{}", std::process::id(), rand::random::<u64>()));
    std::fs::create_dir_all(tmp.join("plain")).unwrap();
    let bridge = Arc::new(MockBridge::with_file("secret.txt", b"outside"));
    let inside = format!("{SAF_GRANTED_DIR}/document/folder");
    let child = format!("{inside}/document/child.txt");
    let sibling = format!("{SAF_GRANTED_DIR}/document/secret.txt");
    let nested = format!("{inside}/document/sub/document/deep.txt");
    bridge.add_dir(&inside);
    bridge.add_file(&child, b"inside");
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let open = |left: String, right: String| ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) };
    let plain = tmp.join("plain").to_string_lossy().into_owned();
    let left = svc.dispatch_async(open(inside.clone(), plain.clone())).await;
    assert_eq!(left.status, 200, "{}", left.payload);
    let left_id = left.payload["tab"]["id"].as_u64().unwrap();
    let right = svc.dispatch_async(open(plain, inside.clone())).await;
    assert_eq!(right.status, 200, "{}", right.payload);
    let right_id = right.payload["tab"]["id"].as_u64().unwrap();
    for (id, side) in [(left_id, "local"), (right_id, "remote")] {
        let get = |path: &str| ApiEnvelope { method: "GET".into(), path: format!("/api/{side}/edit?tab={id}&path={}", tabs::percent_encode_userinfo(path)), body: json!({}) };
        let save = |path: &str| ApiEnvelope { method: "POST".into(), path: format!("/api/{side}/save"), body: json!({"tab": id, "path": path, "content": "replacement"}) };
        let valid = svc.dispatch_async(get(&child)).await;
        assert_eq!(valid.status, 200, "{}", valid.payload);
        for outside in [&sibling, &nested] {
            let read = svc.dispatch_async(get(outside)).await;
            assert_eq!(read.status, 400, "{}", read.payload);
            let write = svc.dispatch_async(save(outside)).await;
            assert_eq!(write.status, 400, "{}", write.payload);
            assert!(write.payload["error"].as_str().unwrap_or("").contains("outside the panel directory"));
        }
    }
    assert_eq!(bridge.bytes_of("secret.txt").as_deref(), Some(b"outside".as_slice()));
    assert_eq!(bridge.bytes_of_uri(&child).as_deref(), Some(b"inside".as_slice()));
    let _ = std::fs::remove_dir_all(tmp);
}

/// The granted other pane edits and reports properties the same way: a
/// leaf opens and saves through the bridge, and the properties rows
/// carry the bridge's stat instead of a refusal.
#[tokio::test]
async fn saf_other_pane_edits_and_reads_properties() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-other-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("left")).unwrap();
    let bridge = Arc::new(MockBridge::with_file("note.txt", b"other text\n"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": tmp.join("left"), "other_local_dir": SAF_GRANTED_DIR}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let edit = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/edit?tab={id}&path=note.txt"), body: json!({}) }).await;
    assert_eq!(edit.status, 200, "{}", edit.payload);
    assert_eq!(edit.payload["content"], json!("other text\n"), "{}", edit.payload);
    let save = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/save".into(), body: json!({"tab": id, "path": "note.txt", "content": "saved\n"}) }).await;
    assert_eq!(save.status, 200, "{}", save.payload);
    assert_eq!(bridge.bytes_of("note.txt").as_deref(), Some(b"saved\n".as_slice()), "save-as reaches the bridge");
    let properties = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/properties".into(), body: json!({"tab": id, "names": ["note.txt"]}) }).await;
    assert_eq!(properties.status, 200, "{}", properties.payload);
    let row = &properties.payload["properties"][0];
    assert_eq!(row["name"], json!("note.txt"), "{}", properties.payload);
    assert_eq!(row["size"], json!(6), "{}", properties.payload);
    assert_eq!(row["is_dir"], json!(false), "{}", properties.payload);
    assert!(row.get("error").is_none(), "{}", properties.payload);
    let _ = std::fs::remove_dir_all(tmp);
}

/// Permissions are the editor-adjacent action that stays refused: with
/// no bridge registered, chmod on a granted main pane and on a granted
/// other pane both carry the bridge's own message.
#[tokio::test]
async fn saf_chmod_still_refuses_granted_folders() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-chmod-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("left")).unwrap();
    std::fs::create_dir_all(tmp.join("right")).unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": SAF_GRANTED_DIR, "other_local_dir": tmp.join("right")}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let chmod = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/local/chmod".into(), body: json!({"tab": id, "name": "note.txt", "permissions": "644"}) });
    assert_eq!(chmod.status, 400, "{}", chmod.payload);
    assert!(chmod.payload["error"].as_str().unwrap_or("").contains("POSIX permissions do not exist"), "{}", chmod.payload);
    let open_other = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": tmp.join("left"), "other_local_dir": SAF_GRANTED_DIR}}) }).await;
    assert_eq!(open_other.status, 200, "{}", open_other.payload);
    let other_id = open_other.payload["tab"]["id"].as_u64().unwrap();
    let chmod_other = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/chmod".into(), body: json!({"tab": other_id, "name": "note.txt", "permissions": "644"}) }).await;
    assert_eq!(chmod_other.status, 400, "{}", chmod_other.payload);
    assert!(chmod_other.payload["error"].as_str().unwrap_or("").contains("POSIX permissions do not exist"), "{}", chmod_other.payload);
    let _ = std::fs::remove_dir_all(tmp);
}

/// Copies across the granted/plain boundary move bytes through the
/// bridge in both directions, and between two granted trees; an
/// over-cap file refuses at enqueue time, and a directory copy keeps
/// the plain panes' refusal word for word.
#[tokio::test]
async fn saf_local_copy_moves_bytes_through_the_bridge() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-copy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left"); let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap(); std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("plain.txt"), b"plain bytes").unwrap();
    let bridge = Arc::new(MockBridge::with_file("note.txt", b"granted bytes"));
    bridge.add_dir(&format!("{SAF_GRANTED_DIR}/document/folder"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": SAF_GRANTED_DIR, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    // Granted pane to plain pane.
    let copy = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": right, "names": ["note.txt"]}) }).await;
    assert_eq!(copy.status, 200, "{}", copy.payload);
    let done = wait_for_task(&svc, "Completed").await;
    assert_eq!(done["bytes_total"], json!(13), "{}", done);
    assert_eq!(std::fs::read(right.join("note.txt")).unwrap(), b"granted bytes".to_vec());
    // Drop requests cannot create provider documents without per-request consent.
    for (path, mut body) in [
        ("/api/local/drop", json!({"local_dir": SAF_GRANTED_DIR, "name": "dropped.txt", "data_base64": "ZHJvcA=="})),
        ("/api/local/drop-dir", json!({"local_dir": SAF_GRANTED_DIR, "relative_path": "empty"})),
    ] {
        let request = |body| ApiEnvelope { method: "POST".into(), path: path.into(), body };
        let denied = svc.dispatch(request(body.clone()));
        assert_eq!(denied.status, 409, "{}", denied.payload);
        assert_eq!(denied.payload["saf_publication_risk"], true);
        body["accept_saf_publication_risk"] = json!(true);
        let accepted = svc.dispatch(request(body));
        assert_eq!(accepted.status, 200, "{}", accepted.payload);
    }
    assert_eq!(bridge.bytes_of("dropped.txt").as_deref(), Some(b"drop".as_slice()));
    // Plain pane to granted pane.
    let open_plain = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": SAF_GRANTED_DIR}}) }).await;
    assert_eq!(open_plain.status, 200, "{}", open_plain.payload);
    let plain_id = open_plain.payload["tab"]["id"].as_u64().unwrap();
    let watch = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/keepuptodate".into(), body: json!({"tab": plain_id, "local_dir": left, "remote_dir": SAF_GRANTED_DIR, "count": 1}) }).await;
    assert_eq!(watch.status, 409, "{}", watch.payload);
    assert_eq!(watch.payload["saf_publication_risk"], true);
    let denied = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": plain_id, "local_dir": left, "remote_dir": SAF_GRANTED_DIR, "names": ["plain.txt"]}) }).await;
    assert_eq!(denied.status, 409, "{}", denied.payload);
    assert_eq!(denied.payload["saf_publication_risk"], true);
    let copy_back = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": plain_id, "local_dir": left, "remote_dir": SAF_GRANTED_DIR, "names": ["plain.txt"], "accept_saf_publication_risk": true}) }).await;
    assert_eq!(copy_back.status, 200, "{}", copy_back.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(bridge.bytes_of("plain.txt").as_deref(), Some(b"plain bytes".as_slice()), "the bridge holds the copy");
    // Granted tree to granted tree.
    let open_other = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": SAF_GRANTED_DIR, "other_local_dir": SAF_OTHER_TREE}}) }).await;
    assert_eq!(open_other.status, 200, "{}", open_other.payload);
    let other_id = open_other.payload["tab"]["id"].as_u64().unwrap();
    let copy_tree = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": other_id, "local_dir": SAF_GRANTED_DIR, "remote_dir": SAF_OTHER_TREE, "names": ["note.txt"], "accept_saf_publication_risk": true}) }).await;
    assert_eq!(copy_tree.status, 200, "{}", copy_tree.payload);
    wait_for_task(&svc, "Completed").await;
    let other_doc = format!("{SAF_OTHER_TREE}/document/note.txt");
    assert_eq!(bridge.bytes_of_uri(&other_doc).as_deref(), Some(b"granted bytes".as_slice()), "the other tree holds the copy");
    // Over the document cap refuses at enqueue time, naming the file.
    let big = vec![0u8; (sshboss_platform::MAX_SAF_DOCUMENT_BYTES + 1) as usize];
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/big.bin"), &big);
    let refused = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": right, "names": ["big.bin"]}) }).await;
    assert_eq!(refused.status, 400, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap_or("").contains("larger than a granted folder can carry"), "{}", refused.payload);
    // A directory copy recursively copies granted directories across the bridge.
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/folder/document/inside.txt"), b"nested bytes");
    let dir_copy = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": right, "names": ["folder"]}) }).await;
    assert_eq!(dir_copy.status, 200, "{}", dir_copy.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right.join("folder").join("inside.txt")).unwrap(), b"nested bytes".to_vec());
    let _ = std::fs::remove_dir_all(tmp);
}

/// Copy remains available; provider-involved moves cannot use ordinary
/// copy/delete as a substitute for version-bound move guarantees.
#[tokio::test]
async fn saf_local_moves_refuse_before_queueing_and_preserve_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let plain = tmp.path().join("plain");
    std::fs::create_dir(&plain).unwrap();
    std::fs::write(plain.join("native.txt"), b"native source").unwrap();
    std::fs::create_dir(plain.join("folder")).unwrap();
    std::fs::write(plain.join("folder/leaf.txt"), b"native leaf").unwrap();
    let bridge = Arc::new(MockBridge::with_file("source.txt", b"provider source"));
    bridge.add_dir(&MockBridge::doc_uri("folder"));
    bridge.add_file(&format!("{}/document/leaf.txt", MockBridge::doc_uri("folder")), b"provider leaf");
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let native = plain.to_string_lossy().into_owned();
    for (left, right, direction, name) in [
        (SAF_GRANTED_DIR, native.as_str(), "upload", "source.txt"),
        (SAF_GRANTED_DIR, SAF_OTHER_TREE, "upload", "source.txt"),
        (native.as_str(), SAF_GRANTED_DIR, "upload", "native.txt"),
        (native.as_str(), SAF_GRANTED_DIR, "download", "source.txt"),
        (SAF_GRANTED_DIR, native.as_str(), "download", "native.txt"),
        (SAF_GRANTED_DIR, SAF_OTHER_TREE, "upload", "folder"),
        (native.as_str(), SAF_OTHER_TREE, "upload", "folder"),
    ] {
        let opened = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(),
            body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
        assert_eq!(opened.status, 200, "{}", opened.payload);
        let tab = opened.payload["tab"]["id"].as_u64().unwrap();
        for consent in [false, true] {
            let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/move".into(),
                body: json!({"tab": tab, "direction": direction, "local_dir": left, "remote_dir": right,
                    "names": [name], "accept_saf_publication_risk": consent}) }).await;
            assert_eq!(reply.status, 400, "{left}/{right}/{direction}: {}", reply.payload);
            assert_eq!(reply.payload["error"], GRANTED_FOLDER_MOVE_UNSUPPORTED);
            assert!(svc.queue.snapshot().0.is_empty());
        }
    }
    assert_eq!(bridge.bytes_of("source.txt").unwrap(), b"provider source");
    assert_eq!(std::fs::read(plain.join("native.txt")).unwrap(), b"native source");
    assert_eq!(std::fs::read(plain.join("folder/leaf.txt")).unwrap(), b"native leaf");
    assert!(!plain.join("source.txt").exists());
    assert!(bridge.bytes_of("native.txt").is_none());
    assert!(bridge.bytes_of_uri(&format!("{SAF_OTHER_TREE}/document/source.txt")).is_none());
}

#[tokio::test]
async fn drop_staging_preserves_protocol_refusals_without_orphaning_batch() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config");
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    let svc = CommanderService::new(cfg.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    let tab = insert_remote_tab(&svc, session.clone(), &local.to_string_lossy());
    for scheme in [ProtocolScheme::Ftp, ProtocolScheme::Sftp, ProtocolScheme::S3] {
        session.set_scheme(scheme);
        let mut body = json!({"tab":tab, "remote_dir":"/", "name":"fixture", "data_base64":BASE64_STD.encode(b"sensitive")});
        if scheme != ProtocolScheme::Ftp { body["resume"] = json!(true); }
        let reply = svc.dispatch_async(ApiEnvelope { method:"POST".into(), path:"/api/transfer/drop".into(), body }).await;
        assert_ne!(reply.status, 200, "{scheme:?}: {}", reply.payload);
        if scheme == ProtocolScheme::Ftp { assert_eq!(reply.payload["ftp_rename_risk"], true); }
        assert!(svc.queue.snapshot().0.is_empty());
        assert!(std::fs::read_dir(cfg.join("drop-staging")).unwrap().next().is_none());
        assert!(session.bytes_of("/fixture").is_none());
    }
}

/// Checksum criteria read the granted side through the bridge: contents
/// that differ plan an upload, while an over-cap file refuses the plan
/// naming the file, before its bytes are read.
#[tokio::test]
async fn saf_sync_checksum_criteria_reads_through_the_bridge() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-sum-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("a.txt", b"aaa"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let session = Arc::new(MockSession::new());
    session.add_file("/a.txt", b"bbb");
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let preview = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/sync/preview".into(), body };
    let planned = svc.dispatch_async(preview(json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "remote", "criteria": "checksum"}))).await;
    assert_eq!(planned.status, 200, "{}", planned.payload);
    let items = planned.payload["plan"]["items"].as_array().unwrap();
    assert!(items.iter().any(|i| i["action"] == "upload" && i["path"] == "a.txt"), "{}", planned.payload);
    // The same contents plan no action.
    session.add_file("/a.txt", b"aaa");
    let clean = svc.dispatch_async(preview(json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "remote", "criteria": "checksum"}))).await;
    assert_eq!(clean.status, 200, "{}", clean.payload);
    assert!(clean.payload["plan"]["items"].as_array().unwrap().iter().any(|i| i["action"] == "unchanged" && i["path"] == "a.txt"), "{}", clean.payload);
    // An over-cap file refuses the plan naming the file.
    let big = vec![0u8; (sshboss_platform::MAX_SAF_DOCUMENT_BYTES + 1) as usize];
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/big.bin"), &big);
    session.add_file("/big.bin", b"small");
    let refused = svc.dispatch_async(preview(json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "remote", "criteria": "checksum"}))).await;
    assert_eq!(refused.status, 400, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap_or("").contains("larger than a granted folder can carry"), "{}", refused.payload);
    let _ = std::fs::remove_dir_all(tmp);
}

/// A provider whose document ids are opaque and whose grant can be
/// withdrawn. The emulator's external-storage provider is neither: there a
/// document id spells the path, so a URI segment reads like a file name, and
/// a grant lasts as long as the app does. Both of these are what a
/// third-party provider does, and both change what a refusal may say and
/// what a synchronization may conclude.
#[tokio::test]
async fn saf_opaque_ids_and_a_revoked_grant_name_the_document_and_never_empty_the_peer() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-opaque-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("small.txt", b"small"));
    // Stored under an id that spells nothing and reported under a name with
    // a space and a '#', so the URI segment and the display name differ in
    // both shape and escaping.
    let opaque = bridge.add_opaque_file("1a2B3c4D5e6F", "budget #1.xlsx", b"spreadsheet bytes");
    let fs: Arc<dyn LocalFs> = Arc::new(NativeLocalFs::with_saf(bridge.clone()));
    let svc = CommanderService::new(tmp.join("config"), fs.clone());
    let session = Arc::new(MockSession::new());
    session.add_file("/small.txt", b"small");
    session.add_file("/budget #1.xlsx", b"different bytes");
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let preview = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/sync/preview".into(), body };
    let request = |criteria: &str, delete: bool| json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "remote", "criteria": criteria, "delete": delete});

    // The document is reachable through the name-based URI the application
    // builds, which is the only handle it ever has: the provider's id
    // appears in no listing, so nothing above the bridge can spell it.
    let by_name = format!(
        "{SAF_GRANTED_DIR}/document/{}",
        sshboss_platform::encode_saf_segment("budget #1.xlsx")
    );
    assert_ne!(by_name, opaque, "the application's URI is not the provider's");
    let listed: Vec<String> = fs.list_dir(SAF_GRANTED_DIR).unwrap().iter().map(|entry| entry.name.clone()).collect();
    assert_eq!(listed, vec!["budget #1.xlsx".to_string(), "small.txt".to_string()], "{listed:?}");
    assert_eq!(fs.read_bytes(&by_name).unwrap(), b"spreadsheet bytes");

    // An over-cap document refuses the plan naming the document the provider
    // reported: neither the id it is stored under nor the escaped form of
    // the name is anything the user can find in their own folder.
    bridge.reported_sizes.lock().expect("m").insert(opaque.clone(), sshboss_platform::MAX_SAF_DOCUMENT_BYTES + 1);
    let refused = svc.dispatch_async(preview(request("checksum", false))).await;
    assert_eq!(refused.status, 400, "{}", refused.payload);
    let message = refused.payload["error"].as_str().unwrap_or("");
    assert!(message.contains("larger than a granted folder can carry"), "{message}");
    assert!(message.contains("budget #1.xlsx"), "{message}");
    assert!(!message.contains("1a2B3c4D5e6F"), "a refusal must not quote a provider id: {message}");
    assert!(!message.contains("%23"), "a refusal must not quote an escaped URI segment: {message}");

    // A withdrawn grant fails every call, and the failure reaches the user
    // as the loss it is. What must not happen is a plan: with deletions
    // enabled, an empty granted folder reads as a folder the user cleared
    // out, and a mirror run would empty the peer to match.
    bridge.revoke();
    assert!(fs.list_dir(SAF_GRANTED_DIR).is_err(), "a revoked grant must not list as an empty folder");
    let revoked = svc.dispatch_async(preview(request("time;size", true))).await;
    assert_ne!(revoked.status, 200, "{}", revoked.payload);
    assert!(
        revoked.payload["error"].as_str().unwrap_or("").contains("taken away"),
        "{}",
        revoked.payload
    );
    let items = revoked.payload["plan"]["items"].as_array();
    assert!(items.map(Vec::is_empty).unwrap_or(true), "a revoked grant must plan nothing: {}", revoked.payload);
    assert_eq!(session.bytes_of("/small.txt").as_deref(), Some(b"small".as_slice()));
    assert_eq!(session.bytes_of("/budget #1.xlsx").as_deref(), Some(b"different bytes".as_slice()));
    let _ = std::fs::remove_dir_all(tmp);
}

/// A host that reports no modification time is undated, not ancient - and a
/// granted folder is the undated side just as often, because
/// `DocumentsContract` guarantees no `LAST_MODIFIED` and a document in a
/// granted folder can never be given the remote's timestamp either (setting
/// one is refused). Every file this mock session serves reports `mtime` 0,
/// the way a host that answers no `MDTM` and lists no times does, so a
/// bidirectional preview used to date one side against nothing and plan a
/// transfer of every file the pair held - again on every run, since no write
/// it could perform would ever make the two timestamps agree.
#[tokio::test]
async fn saf_bidirectional_preview_leaves_a_peer_it_cannot_date_alone() {
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-undated-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("small.txt", b"small"));
    let fs: Arc<dyn LocalFs> = Arc::new(NativeLocalFs::with_saf(bridge.clone()));
    let svc = CommanderService::new(tmp.join("config"), fs.clone());
    let session = Arc::new(MockSession::new());
    session.add_file("/small.txt", b"small");
    assert_eq!(session.mtime_of("/small.txt"), Some(0), "the host reports no modification time");
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let preview = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/sync/preview".into(), body };
    let request = |criteria: &str| json!({
        "tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "both", "criteria": criteria
    });
    let small_of = |payload: &Value| -> Value {
        let items = payload["plan"]["items"]
            .as_array()
            .unwrap_or_else(|| panic!("the plan carries no items: {payload}"));
        items
            .iter()
            .find(|item| item["path"] == "small.txt")
            .cloned()
            .unwrap_or_else(|| panic!("small.txt is missing from {payload}"))
    };

    // The granted folder is the dated side here. With only the time
    // criterion there is no comparison to make, so the pair is left alone
    // instead of being uploaded over a host that cannot answer when its own
    // copy changed.
    let dated = svc.dispatch_async(preview(request("time"))).await;
    assert_eq!(dated.status, 200, "{}", dated.payload);
    assert_eq!(small_of(&dated.payload)["action"], "unchanged", "{}", dated.payload);
    assert_eq!(small_of(&dated.payload)["reason"], "unchanged", "{}", dated.payload);

    // The limitation that comes with it, and the reason a size or checksum
    // criterion exists: a change nobody can date is not a change a time-only
    // bidirectional plan can see, even when the sizes plainly differ.
    session.add_file("/small.txt", b"a different length");
    let blind = svc.dispatch_async(preview(request("time"))).await;
    assert_eq!(blind.status, 200, "{}", blind.payload);
    assert_eq!(small_of(&blind.payload)["action"], "unchanged", "{}", blind.payload);

    // Adding the size criterion sees it, and with no previous
    // synchronization to attribute the change to either side, the pair is
    // reported as the conflict it is rather than resolved by an unknown.
    let sized = svc.dispatch_async(preview(request("time;size"))).await;
    assert_eq!(sized.status, 200, "{}", sized.payload);
    assert_eq!(small_of(&sized.payload)["action"], "conflict", "{}", sized.payload);
    assert_eq!(session.bytes_of("/small.txt").as_deref(), Some(b"a different length".as_slice()));
    assert_eq!(bridge.bytes_of("small.txt").as_deref(), Some(b"small".as_slice()));
    let _ = std::fs::remove_dir_all(tmp);
}

/// Keep-up-to-date polls a granted folder it cannot watch: one pass
/// carries a granted-only file up and the task completes.
#[tokio::test]
async fn saf_keep_up_to_date_polls_a_granted_folder() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-watch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("watch.txt", b"watch me"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let watch = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/keepuptodate".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "count": 1}) }).await;
    assert_eq!(watch.status, 200, "{}", watch.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/watch.txt").as_deref(), Some(b"watch me".as_slice()), "one pass carries the file up");
    let _ = std::fs::remove_dir_all(tmp);
}

/// A granted folder has no native watcher. A mutation made after the
/// initial snapshot must be picked up by the next timed pass, not merely
/// by the initial catch-up pass (which the older one-pass test covered).
#[tokio::test]
async fn saf_keep_up_to_date_rechecks_after_poll_interval() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    use std::time::Duration;
    use sshboss_engine::keepuptodate::{run_keep_up_to_date, KeepUpToDateOptions};
    let bridge = Arc::new(MockBridge::with_file("first.txt", b"first"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let session = MockSession::new();
    let opts = KeepUpToDateOptions { interval_ms: 400, max_passes: 2, install_signal_handlers: false, ..Default::default() };
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let mut pass_one = None;
    let mut statuses = Vec::new();
    let count = run_keep_up_to_date(&session, Path::new(SAF_GRANTED_DIR), "/", Some(&fs), &opts, &mut logger, |status| {
        statuses.push(status.to_string());
        if status.starts_with("Pass 1:") {
            assert_eq!(session.bytes_of("/first.txt").as_deref(), Some(b"first".as_slice()));
            pass_one = Some(std::time::Instant::now());
            bridge.add_file(&MockBridge::doc_uri("later.txt"), b"arrived after the first pass");
        }
    }).await.unwrap();
    assert!(pass_one.unwrap().elapsed() >= Duration::from_millis(350), "the no-watcher path must wait for its poll interval");
    assert!(statuses.iter().any(|s| s.starts_with("Pass 2:")), "{statuses:?}");
    assert!(count >= 2, "both passes must apply their upload");
    assert_eq!(session.bytes_of("/later.txt").as_deref(), Some(b"arrived after the first pass".as_slice()));
}

/// The same no-watcher wait remains cancellable promptly even when its
/// rescan interval is long; the queued task must not perform another pass.
#[tokio::test]
async fn saf_keep_up_to_date_cancels_during_poll_wait() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    use std::time::Duration;
    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("first.txt", b"first"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(fs));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/keepuptodate".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "interval": 60, "count": 0}) }).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    let task_id = reply.payload["task_id"].as_u64().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while session.bytes_of("/first.txt").is_none() {
        assert!(tokio::time::Instant::now() < deadline, "initial synchronization did not finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    bridge.add_file(&MockBridge::doc_uri("late.txt"), b"too late");
    let cancel = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/queue/cancel".into(), body: json!({"task_id": task_id}) });
    assert_eq!(cancel.status, 200, "{}", cancel.payload);
    let task = wait_for_task(&svc, "Cancelled").await;
    assert_eq!(task["id"].as_u64(), Some(task_id));
    assert!(session.bytes_of("/late.txt").is_none());
}

/// Link creation validates before it touches the filesystem, on every
/// platform: the two names must differ and be single leaves, the link
/// name must be free, and a granted folder gets the limitation's name.
#[tokio::test]
async fn local_symlink_validation_refuses_bad_names() {
    let tmp = std::env::temp_dir().join(format!("sshboss-link-validate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left"); let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap(); std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("taken.txt"), b"occupied").unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let link = |target: &str, name: &str| ApiEnvelope { method: "POST".into(), path: "/api/local/link".into(), body: json!({"tab": id, "target": target, "name": name}) };
    let same = svc.dispatch(link("real.txt", "real.txt"));
    assert_eq!(same.status, 400, "{}", same.payload);
    assert!(same.payload["error"].as_str().unwrap_or("").contains("two different names"), "{}", same.payload);
    let separators = svc.dispatch(link("sub/real.txt", "alias.txt"));
    assert_eq!(separators.status, 400, "{}", separators.payload);
    let taken = svc.dispatch(link("real.txt", "taken.txt"));
    assert_eq!(taken.status, 400, "{}", taken.payload);
    assert!(taken.payload["error"].as_str().unwrap_or("").contains("already exists"), "{}", taken.payload);
    let granted = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": SAF_GRANTED_DIR, "other_local_dir": right}}) }).await;
    assert_eq!(granted.status, 200, "{}", granted.payload);
    let granted_id = granted.payload["tab"]["id"].as_u64().unwrap();
    let refused = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/local/link".into(), body: json!({"tab": granted_id, "target": "real.txt", "name": "alias.txt"}) });
    assert_eq!(refused.status, 400, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap_or("").contains("app storage"), "{}", refused.payload);
    let _ = std::fs::remove_dir_all(tmp);
}

/// On Unix both panes link: the main pane through `/api/local/link`,
/// the other pane of a local tab through `/api/remote/link`. Windows
/// creation needs a privilege this suite cannot grant itself, so it
/// stays review-level there while validation runs everywhere.
/// Runs on Windows as well (audit b09a993, H4): GitHub's Windows runner
/// holds the symlink privilege. An account without it is answered with
/// the product's own sentence, and that alone skips the case.
#[cfg(any(unix, windows))]
#[tokio::test]
async fn local_symlink_creation_links_leaves() {
    let tmp = std::env::temp_dir().join(format!("sshboss-link-create-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left"); let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap(); std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("real.txt"), b"target").unwrap();
    std::fs::write(right.join("other.txt"), b"other target").unwrap();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let made = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/local/link".into(), body: json!({"tab": id, "target": "real.txt", "name": "alias.txt"}) });
    #[cfg(windows)]
    {
        let error = made.payload["error"].as_str().unwrap_or("");
        if made.status != 200 && error.contains("may not create symbolic links") {
            eprintln!("this account holds no symlink privilege; the case has nothing to prove here: {error}");
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
    }
    assert_eq!(made.status, 200, "{}", made.payload);
    assert_eq!(std::fs::read_link(left.join("alias.txt")).unwrap().to_string_lossy(), "real.txt");
    let other = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/link".into(), body: json!({"tab": id, "target": "other.txt", "name": "other-alias.txt"}) }).await;
    assert_eq!(other.status, 200, "{}", other.payload);
    assert_eq!(std::fs::read_link(right.join("other-alias.txt")).unwrap().to_string_lossy(), "other.txt");
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn skipped_moves_keep_sources_keepuptodate_cancels_and_saf_special_chars_copy() {
    use std::time::Duration;
    let tmp = tempfile::tempdir().unwrap();
    let local_dir = tmp.path().join("local");
    std::fs::create_dir_all(&local_dir).unwrap();

    let svc = CommanderService::new(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_file("/keep_remote.txt", b"remote line\r\n");
    let tab_id = insert_remote_tab(&svc, session.clone(), &local_dir.to_string_lossy());

    // 1a. Single-file ASCII move download skipped by file_mask must NOT fail on missing stage OR delete remote source!
    let mut dl_flags = sshboss_engine::transfer::TransferFlags::default();
    dl_flags.transfer_mode = sshboss_types::TransferMode::Ascii;
    dl_flags.file_mask = sshboss_engine::filemask::FileMask::parse("|*.txt").unwrap();
    let dl_id = svc.queue.enqueue(
        Some(tab_id),
        "download",
        "Move download".into(),
        "/keep_remote.txt".into(),
        local_dir.join("keep_remote.txt").to_string_lossy().into_owned(),
        13,
        false,
        queue::QueueJob::RemoteDownload {
            session: session.clone(),
            remote_path: "/keep_remote.txt".into(),
            local_dest: local_dir.join("keep_remote.txt"),
            allow_overwrite: false,
            delete_source: true,
            flags: dl_flags,
        },
    );

    // 1b. Single-file move upload skipped by file_mask must NOT delete local source!
    let local_keep = local_dir.join("keep_local.txt");
    std::fs::write(&local_keep, b"local payload\n").unwrap();
    let mut ul_flags = sshboss_engine::transfer::TransferFlags::default();
    ul_flags.file_mask = sshboss_engine::filemask::FileMask::parse("|*.txt").unwrap();
    let ul_id = svc.queue.enqueue(
        Some(tab_id),
        "upload",
        "Move upload".into(),
        local_keep.to_string_lossy().into_owned(),
        "/keep_local.txt".into(),
        14,
        false,
        queue::QueueJob::RemoteUpload {
            session: session.clone(),
            local_src: local_keep.clone(),
            remote_dest: "/keep_local.txt".into(),
            allow_overwrite: false,
            delete_source: true,
            cleanup_path: None,
            flags: ul_flags,
        },
    );

    for _ in 0..80 {
        if !svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (tasks, _) = svc.queue.snapshot();
    let dl_task = tasks.iter().find(|t| t["id"].as_u64() == Some(dl_id)).unwrap();
    let ul_task = tasks.iter().find(|t| t["id"].as_u64() == Some(ul_id)).unwrap();
    assert_eq!(dl_task["status"], "Completed", "{dl_task}");
    assert_eq!(ul_task["status"], "Completed", "{ul_task}");
    assert!(session.bytes_of("/keep_remote.txt").is_some(), "skipped move download must preserve remote source");
    assert!(!local_dir.join("keep_remote.txt").exists());
    assert!(local_keep.is_file(), "skipped move upload must preserve local source");
    assert!(session.bytes_of("/keep_local.txt").is_none());

    // 2. KeepUpToDate in GUI queue (`count: 0`) must be cancellable via `/api/queue/cancel` and tab close.
    let watch_res = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/transfer/keepuptodate".into(),
        body: json!({"tab": tab_id, "local_dir": local_dir, "remote_dir": "/", "interval": 5, "count": 0}),
    }).await;
    assert_eq!(watch_res.status, 200, "{}", watch_res.payload);
    let watch_id = watch_res.payload["task_id"].as_u64().unwrap();

    for _ in 0..80 {
        let (tasks, _) = svc.queue.snapshot();
        let st = tasks.iter()
            .find(|t| t["id"].as_u64() == Some(watch_id))
            .and_then(|t| t["status"].as_str())
            .unwrap_or("");
        if st == "Running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let cancel_res = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/queue/cancel".into(),
        body: json!({"task_id": watch_id}),
    });
    assert_eq!(cancel_res.status, 200, "{}", cancel_res.payload);
    for _ in 0..80 {
        let (tasks, _) = svc.queue.snapshot();
        let st = tasks.iter()
            .find(|t| t["id"].as_u64() == Some(watch_id))
            .and_then(|t| t["status"].as_str())
            .unwrap_or("");
        if st == "Cancelled" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let watch_after = svc.queue.snapshot().0.into_iter()
        .find(|t| t["id"].as_u64() == Some(watch_id)).unwrap();
    assert_eq!(watch_after["status"], "Cancelled", "{watch_after}");

    // Tab close cancels an active KeepUpToDate as well.
    let watch2_res = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/transfer/keepuptodate".into(),
        body: json!({"tab": tab_id, "local_dir": local_dir, "remote_dir": "/", "interval": 5, "count": 0}),
    }).await;
    let watch2_id = watch2_res.payload["task_id"].as_u64().unwrap();
    for _ in 0..80 {
        let (tasks, _) = svc.queue.snapshot();
        let st = tasks.iter()
            .find(|t| t["id"].as_u64() == Some(watch2_id))
            .and_then(|t| t["status"].as_str())
            .unwrap_or("");
        if st == "Running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let closed = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/close".into(),
        body: json!({"tab": tab_id}),
    }).await;
    assert_eq!(closed.status, 200);
    for _ in 0..80 {
        if !svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let watch2_after = svc.queue.snapshot().0.into_iter()
        .find(|t| t["id"].as_u64() == Some(watch2_id)).unwrap();
    assert_eq!(watch2_after["status"], "Cancelled", "{watch2_after}");

    // 3. SAF local queue copy with `ConflictPolicy::Rename` on filenames containing `?`, `#`, and `%`.
    let tricky = "report?v1#final%20.txt";
    let saf_bridge = Arc::new(MockBridge::with_file(tricky, b"new saf copy"));
    saf_bridge.add_dir(&format!("{SAF_GRANTED_DIR}/document/dst"));
    saf_bridge.add_file(
        &format!("{SAF_GRANTED_DIR}/document/dst/document/{}", sshboss_platform::encode_saf_segment(tricky)),
        b"existing saf file",
    );
    let saf_fs: Arc<dyn LocalFs> = Arc::new(NativeLocalFs::with_saf(saf_bridge.clone()));
    let saf_svc = CommanderService::new(tmp.path().join("saf_cfg"), saf_fs);
    let saf_copy_id = saf_svc.queue.enqueue(
        None,
        "local_copy",
        "SAF copy".into(),
        MockBridge::doc_uri(tricky),
        format!("{SAF_GRANTED_DIR}/document/dst/document/{}", sshboss_platform::encode_saf_segment(tricky)),
        12,
        false,
        queue::QueueJob::LocalCopyOrMove {
            source: PathBuf::from(MockBridge::doc_uri(tricky)),
            target: PathBuf::from(format!(
                "{SAF_GRANTED_DIR}/document/dst/document/{}",
                sshboss_platform::encode_saf_segment(tricky)
            )),
            move_item: false,
            policy: queue::ConflictPolicy::Rename,
            flags: sshboss_engine::transfer::TransferFlags::default(),
        },
    );
    for _ in 0..80 {
        if !saf_svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let saf_task = saf_svc.queue.snapshot().0.into_iter()
        .find(|t| t["id"].as_u64() == Some(saf_copy_id)).unwrap();
    assert_eq!(saf_task["status"], "Completed", "{saf_task}");
    let renamed_uri = format!(
        "{SAF_GRANTED_DIR}/document/dst/document/{}",
        sshboss_platform::encode_saf_segment("report?v1#final%20 (1).txt")
    );
    assert_eq!(saf_bridge.bytes_of_uri(&renamed_uri).as_deref(), Some(b"new saf copy".as_slice()));

    // 4. Local copy applies `PresetPermissions::Mode` when configured.
    let perm_src = local_dir.join("perm_src.txt");
    let perm_dst = local_dir.join("perm_dst.txt");
    std::fs::write(&perm_src, b"mode test").unwrap();
    let mut perm_flags = sshboss_engine::transfer::TransferFlags::default();
    perm_flags.permissions = sshboss_engine::presets::PresetPermissions::Mode(0o600);
    let perm_id = svc.queue.enqueue(
        None,
        "local_copy",
        "Perm copy".into(),
        perm_src.to_string_lossy().into_owned(),
        perm_dst.to_string_lossy().into_owned(),
        9,
        false,
        queue::QueueJob::LocalCopyOrMove {
            source: perm_src,
            target: perm_dst.clone(),
            move_item: false,
            policy: queue::ConflictPolicy::Overwrite,
            flags: perm_flags,
        },
    );
    for _ in 0..80 {
        if !svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let perm_task = svc.queue.snapshot().0.into_iter()
        .find(|t| t["id"].as_u64() == Some(perm_id)).unwrap();
    assert_eq!(perm_task["status"], "Completed", "{perm_task}");
    if cfg!(unix) {
        assert_eq!(gui_os::stat_extended(&perm_dst).unwrap().mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn local_and_dual_local_checksum_multi_chmod_properties_and_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let left_dir = tmp.path().join("left");
    let right_dir = tmp.path().join("right");
    std::fs::create_dir_all(left_dir.join("subdir")).unwrap();
    std::fs::create_dir_all(right_dir.join("dest_folder")).unwrap();
    std::fs::write(left_dir.join("alpha.bin"), b"sshboss-checksum-payload").unwrap();
    std::fs::write(left_dir.join("beta.sh"), b"#!/bin/sh\n").unwrap();
    std::fs::write(right_dir.join("r1.sh"), b"echo 1\n").unwrap();
    std::fs::write(right_dir.join("r2.sh"), b"echo 2\n").unwrap();

    let svc = CommanderService::new(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    let opened = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/open".into(),
        body: json!({"session": {"protocol": "local", "local_dir": left_dir, "other_local_dir": right_dir}}),
    }).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    let tab_id = opened.payload["tab"]["id"].as_u64().unwrap();

    // 1. `/api/local/checksum` supports sha-256, sha-1, md5, and crc32, and reports per-item error on directories.
    for alg in ["sha-256", "sha-1", "md5", "crc32"] {
        let parsed = sshboss_crypto::digests::DigestAlgorithm::parse(alg).unwrap();
        let expected = sshboss_crypto::digests::compute_digest_hex(parsed, b"sshboss-checksum-payload");
        let reply = svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/local/checksum".into(),
            body: json!({"tab": tab_id, "local_dir": left_dir, "algorithm": alg, "names": ["alpha.bin", "subdir"]}),
        });
        assert_eq!(reply.status, 200, "{}", reply.payload);
        let results = reply.payload["results"].as_array().unwrap();
        assert_eq!(results[0]["checksum"], expected);
        assert!(results[1]["error"].as_str().unwrap_or("").contains("directory"));
    }

    // 2. Dual-local right pane `/api/remote/checksum` computes local digests on `other_local_dir`.
    let right_cs = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/checksum".into(),
        body: json!({"tab": tab_id, "algorithm": "sha-256", "names": ["r1.sh"]}),
    }).await;
    assert_eq!(right_cs.status, 200, "{}", right_cs.payload);
    assert_eq!(
        right_cs.payload["results"][0]["checksum"],
        sshboss_crypto::digests::sha256_hex(b"echo 1\n")
    );

    // 3. Multi-item chmod (`names` array) works on both `/api/local/chmod` and dual-local `/api/remote/rights`.
    let l_chmod = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/chmod".into(),
        body: json!({"tab": tab_id, "local_dir": left_dir, "names": ["alpha.bin", "beta.sh"], "mode": "750"}),
    });
    assert_eq!(l_chmod.status, 200, "{}", l_chmod.payload);
    let r_chmod = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/rights".into(),
        body: json!({"tab": tab_id, "names": ["r1.sh", "r2.sh"], "mode": "750"}),
    });
    assert_eq!(r_chmod.status, 200, "{}", r_chmod.payload);
    if cfg!(unix) {
        assert_eq!(gui_os::stat_extended(&left_dir.join("alpha.bin")).unwrap().mode & 0o777, 0o750);
        assert_eq!(gui_os::stat_extended(&left_dir.join("beta.sh")).unwrap().mode & 0o777, 0o750);
        assert_eq!(gui_os::stat_extended(&right_dir.join("r1.sh")).unwrap().mode & 0o777, 0o750);
        assert_eq!(gui_os::stat_extended(&right_dir.join("r2.sh")).unwrap().mode & 0o777, 0o750);
    }

    // 4. Dual-local `/api/remote/properties` exposes `path`, `mode`, `mtime`, and `is_link`.
    let props = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/properties".into(),
        body: json!({"tab": tab_id, "names": ["r1.sh"]}),
    }).await;
    assert_eq!(props.status, 200, "{}", props.payload);
    let row = &props.payload["properties"][0];
    assert!(row["path"].as_str().unwrap_or("").ends_with("r1.sh"), "{row}");
    assert!(row["mtime"].is_i64(), "{row}");
    assert_eq!(row["is_link"], false, "{row}");
    if cfg!(unix) {
        assert_eq!(row["mode"].as_u64().unwrap_or(0) & 0o777, 0o750, "{row}");
    }

    // 5. Dual-local `/api/remote/copy` duplicates files by relative leaf and into existing directories, refusing overwrites.
    let r_copy_leaf = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "r1.sh", "destination": "r1.sh.copy"}),
    });
    assert_eq!(r_copy_leaf.status, 200, "{}", r_copy_leaf.payload);
    assert_eq!(std::fs::read(right_dir.join("r1.sh.copy")).unwrap(), b"echo 1\n");

    let r_copy_dir = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "r1.sh", "destination": right_dir.join("dest_folder")}),
    });
    assert_eq!(r_copy_dir.status, 200, "{}", r_copy_dir.payload);
    assert_eq!(std::fs::read(right_dir.join("dest_folder/r1.sh")).unwrap(), b"echo 1\n");

    let r_copy_dup = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "r2.sh", "destination": "r1.sh.copy"}),
    });
    assert_eq!(r_copy_dup.status, 400);
    assert_eq!(std::fs::read(right_dir.join("r1.sh.copy")).unwrap(), b"echo 1\n");
}

#[tokio::test]
async fn drop_batch_isolation_saf_source_uri_and_external_editor_close_and_teardown() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let local_dir = tmp.path().join("local");
    std::fs::create_dir_all(&local_dir).unwrap();

    let svc = CommanderService::new(cfg_dir.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.add_dir("/app1");
    session.add_dir("/app2");
    let tab_id = insert_remote_tab(&svc, session.clone(), &local_dir.to_string_lossy());

    // 1. `/api/local/drop` byte-drop refuses clobbering an existing file with 409 until `overwrite: "overwrite"`.
    std::fs::write(local_dir.join("dup.txt"), b"original").unwrap();
    let byte_conflict = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/drop".into(),
        body: json!({
            "local_dir": local_dir,
            "name": "dup.txt",
            "data_base64": BASE64_STD.encode(b"replacement"),
        }),
    });
    assert_eq!(byte_conflict.status, 409, "{}", byte_conflict.payload);
    assert_eq!(byte_conflict.payload["conflicts"], json!(["dup.txt"]));
    assert_eq!(std::fs::read(local_dir.join("dup.txt")).unwrap(), b"original");

    let byte_approved = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/drop".into(),
        body: json!({
            "local_dir": local_dir,
            "name": "dup.txt",
            "data_base64": BASE64_STD.encode(b"replacement"),
            "overwrite": "overwrite",
        }),
    });
    assert_eq!(byte_approved.status, 200, "{}", byte_approved.payload);
    assert_eq!(std::fs::read(local_dir.join("dup.txt")).unwrap(), b"replacement");

    // 2. Concurrent remote drops with the same filename stay isolated in per-drop batch folders
    //    and delete their staged files + batch dirs once uploaded.
    assert_eq!(svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/queue/pause".into(), body: json!({}) }).status, 200);
    let d1 = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/transfer/drop".into(),
        body: json!({"tab": tab_id, "remote_dir": "/app1", "name": "package.json", "data_base64": BASE64_STD.encode(b"{\"app\":1}")}),
    }).await;
    let d2 = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/transfer/drop".into(),
        body: json!({"tab": tab_id, "remote_dir": "/app2", "name": "package.json", "data_base64": BASE64_STD.encode(b"{\"app\":2}")}),
    }).await;
    assert_eq!(d1.status, 200, "{}", d1.payload);
    assert_eq!(d2.status, 200, "{}", d2.payload);

    let staging_root = cfg_dir.join("drop-staging");
    let staged_batches: Vec<_> = std::fs::read_dir(&staging_root).unwrap().filter_map(Result::ok).collect();
    assert_eq!(staged_batches.len(), 2, "each drop allocates its own batch staging folder");

    assert_eq!(svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/queue/resume".into(), body: json!({}) }).status, 200);
    for _ in 0..80 {
        if !svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(session.bytes_of("/app1/package.json").as_deref(), Some(b"{\"app\":1}".as_slice()));
    assert_eq!(session.bytes_of("/app2/package.json").as_deref(), Some(b"{\"app\":2}".as_slice()));
    let remaining_batches: Vec<_> = std::fs::read_dir(&staging_root)
        .map(|rd| rd.filter_map(Result::ok).collect())
        .unwrap_or_default();
    assert!(remaining_batches.is_empty(), "completed drop uploads must clean up batch staging dirs: {remaining_batches:?}");

    // A partially matched batch must never transfer ownership of only some
    // staged files to the queue: the excluded copies would be orphaned.
    let source_one = local_dir.join("keep.txt");
    let source_two = local_dir.join("skip.bin");
    std::fs::write(&source_one, b"one").unwrap();
    std::fs::write(&source_two, b"two").unwrap();
    let filtered = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/drop".into(),
        body: json!({"tab":tab_id, "remote_dir":"/app1", "source_paths":[source_one, source_two], "filemask":"*.txt"}) }).await;
    assert_ne!(filtered.status, 200, "{}", filtered.payload);
    assert!(std::fs::read_dir(&staging_root).unwrap().next().is_none());
    assert!(session.bytes_of("/app1/keep.txt").is_none());

    // 3. SAF `content://` `source_path` drops decode SAF leaf names and read via `SafBridge`.
    let saf_leaf = "invoice #42.pdf";
    let saf_bridge = Arc::new(MockBridge::with_file(saf_leaf, b"saf-pdf-bytes"));
    let saf_fs: Arc<dyn LocalFs> = Arc::new(NativeLocalFs::with_saf(saf_bridge));
    let saf_svc = CommanderService::new(tmp.path().join("saf_drop_cfg"), saf_fs);
    let saf_local_drop = saf_svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/drop".into(),
        body: json!({
            "local_dir": local_dir,
            "name": "ignored.pdf",
            "source_path": MockBridge::doc_uri(saf_leaf),
        }),
    });
    assert_eq!(saf_local_drop.status, 200, "{}", saf_local_drop.payload);
    assert_eq!(std::fs::read(local_dir.join(saf_leaf)).unwrap(), b"saf-pdf-bytes");

    // 4. External editor close flushes pending edits with preserved permissions, refuses conflicts unless forced,
    //    and tab close / vault lock / `/api/cleanup` wipe staged external-edit buffers.
    session.add_file("/run.sh", b"#!/bin/sh\necho old\n");
    session.set_permissions_str("/run.sh", "-rwxr-xr-x");
    let ext1_dir = cfg_dir.join("external-edit").join("edit-test-1");
    std::fs::create_dir_all(&ext1_dir).unwrap();
    let ext1_file = ext1_dir.join("run.sh");
    std::fs::write(&ext1_file, b"#!/bin/sh\necho old\n").unwrap();
    std::fs::write(&ext1_file, b"#!/bin/sh\necho final-edit\n").unwrap();
    // Even an unchanged timestamp must not hide changed staged contents.
    svc.state.lock().unwrap().external_edits.insert(
        "edit-1".to_string(),
        ExternalEditSession {
            id: "edit-1".to_string(),
            tab_id: Some(tab_id),
            is_remote: true,
            target_path: "/run.sh".to_string(),
            staged_path: ext1_file.clone(),
            staged_dir: Some(ext1_dir.clone()),

            last_content_hash: Some(sshboss_crypto::digests::sha256_hex(b"#!/bin/sh\necho old\n")),
            base_remote_mtime: Some(0),
            base_remote_etag: Some(MockSession::ETAG.into()),
            editor_label: "nvim".to_string(),
            upload_count: 0,
            last_error: None,
            closed: Arc::new(AtomicBool::new(false)),
            operation_lock: Arc::new(tokio::sync::Mutex::new(())),
        },
    );
    let closed_ok = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/editor/external/close".into(),
        body: json!({"id": "edit-1"}),
    }).await;
    assert_eq!(closed_ok.status, 200, "{}", closed_ok.payload);
    assert_eq!(session.bytes_of("/run.sh").as_deref(), Some(b"#!/bin/sh\necho final-edit\n".as_slice()));
    assert_eq!(session.mode_of("/run.sh"), Some(0o755));
    assert!(!ext1_dir.exists(), "staged_dir must be deleted after close sync");

    // Conflict on remote mtime refuses unforced close and preserves staged edits until `force: true`.
    let ext2_dir = cfg_dir.join("external-edit").join("edit-test-2");
    std::fs::create_dir_all(&ext2_dir).unwrap();
    let ext2_file = ext2_dir.join("run.sh");
    std::fs::write(&ext2_file, b"#!/bin/sh\necho conflicting\n").unwrap();
    session.set_mtime("/run.sh", 999).await.unwrap();
    svc.state.lock().unwrap().external_edits.insert(
        "edit-2".to_string(),
        ExternalEditSession {
            id: "edit-2".to_string(),
            tab_id: Some(tab_id),
            is_remote: true,
            target_path: "/run.sh".to_string(),
            staged_path: ext2_file.clone(),
            staged_dir: Some(ext2_dir.clone()),

            last_content_hash: None,
            base_remote_mtime: Some(100),
            base_remote_etag: None,
            editor_label: "nvim".to_string(),
            upload_count: 0,
            last_error: None,
            closed: Arc::new(AtomicBool::new(false)),
            operation_lock: Arc::new(tokio::sync::Mutex::new(())),
        },
    );
    let refused_close = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/editor/external/close".into(),
        body: json!({"id": "edit-2"}),
    }).await;
    assert_eq!(refused_close.status, 400);
    assert!(ext2_file.exists(), "refused close must keep user's unsaved staged buffer");

    let forced_close = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/editor/external/close".into(),
        body: json!({"id": "edit-2", "force": true}),
    }).await;
    assert_eq!(forced_close.status, 200);
    assert!(!ext2_dir.exists());

    // Tab close and vault lock wipe external-edit staging directories and mark sessions closed;
    // `/api/cleanup` inventories `external_edit` and `drop_staging`.
    let ext3_dir = cfg_dir.join("external-edit").join("edit-test-3");
    let ext4_dir = cfg_dir.join("external-edit").join("edit-test-4");
    std::fs::create_dir_all(&ext3_dir).unwrap();
    std::fs::create_dir_all(&ext4_dir).unwrap();
    std::fs::write(ext3_dir.join("secret.txt"), b"tab secret").unwrap();
    std::fs::write(ext4_dir.join("vault.txt"), b"vault secret").unwrap();
    let closed3 = Arc::new(AtomicBool::new(false));
    let closed4 = Arc::new(AtomicBool::new(false));
    {
        let mut st = svc.state.lock().unwrap();
        st.external_edits.insert(
            "edit-3".to_string(),
            ExternalEditSession {
                id: "edit-3".to_string(),
                tab_id: Some(tab_id),
                is_remote: true,
                target_path: "/secret.txt".to_string(),
                staged_path: ext3_dir.join("secret.txt"),
                staged_dir: Some(ext3_dir.clone()),

                last_content_hash: None,
                base_remote_mtime: Some(0),
                base_remote_etag: None,
                editor_label: "nvim".to_string(),
                upload_count: 0,
                last_error: None,
                closed: closed3.clone(),
                operation_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        st.external_edits.insert(
            "edit-4".to_string(),
            ExternalEditSession {
                id: "edit-4".to_string(),
                tab_id: None,
                is_remote: false,
                target_path: local_dir.join("dup.txt").to_string_lossy().into_owned(),
                staged_path: ext4_dir.join("vault.txt"),
                staged_dir: Some(ext4_dir.clone()),

                last_content_hash: None,
                base_remote_mtime: None,
                base_remote_etag: None,
                editor_label: "nvim".to_string(),
                upload_count: 0,
                last_error: None,
                closed: closed4.clone(),
                operation_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
    }
    let inv = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/cleanup".into(), body: json!({}) });
    assert_eq!(inv.status, 200);
    let target_ids: Vec<_> = inv.payload["locations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str())
        .collect();
    assert!(target_ids.contains(&"external_edit") && target_ids.contains(&"drop_staging"), "{target_ids:?}");

    assert_eq!(svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/tabs/close".into(), body: json!({"tab": tab_id}) }).status, 409);
    assert_eq!(svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/lock".into(), body: json!({}) }).status, 409);
    assert!(ext3_dir.exists());
    // The user explicitly discards the preserved external buffer.
    assert_eq!(svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/editor/external/close".into(), body: json!({"id":"edit-3", "force":true}) }).await.status, 200);
    assert_eq!(svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/tabs/close".into(), body: json!({"tab": tab_id}) }).status, 200);
    assert!(closed3.load(Ordering::Relaxed));
    assert!(!ext3_dir.exists());

    assert_eq!(
        svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/lock".into(), body: json!({}) }).status,
        200
    );
    assert!(closed4.load(Ordering::Relaxed));
    assert!(!ext4_dir.exists());
}

#[tokio::test]
async fn local_and_saf_search_prune_excluded_subtrees_and_dav_rename_logs_mv_xml() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let search_root = tmp.path().join("workspace");
    std::fs::create_dir_all(search_root.join("src")).unwrap();
    std::fs::create_dir_all(search_root.join("ignored")).unwrap();
    std::fs::write(search_root.join("src").join("keep.txt"), b"first\nmagic needle here\n").unwrap();
    std::fs::write(search_root.join("ignored").join("skip.txt"), b"magic needle in excluded dir\n").unwrap();

    let svc = CommanderService::new(cfg_dir.clone(), Arc::new(NativeLocalFs::new()));
    let base_prefs = svc
        .dispatch(ApiEnvelope { method: "GET".into(), path: "/api/preferences".into(), body: json!({}) })
        .payload["preferences"]
        .clone();
    let mut prefs = base_prefs;
    prefs["xml_log_enabled"] = json!(true);
    prefs["xml_log_path"] = json!("dav-rename.xml");
    assert_eq!(
        svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/preferences".into(),
            body: json!({"action": "save", "preferences": prefs}),
        })
        .status,
        200
    );

    // 1. `/api/local/search` prunes `|ignored/`, excludes non-matching directories (`src`)
    //    when searching for `*.txt`, and populates `snippet` on content search.
    let by_name = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/search".into(),
        body: json!({
            "path": search_root,
            "pattern": "*.txt|ignored/",
        }),
    });
    assert_eq!(by_name.status, 200, "{}", by_name.payload);
    let name_matches = by_name.payload["matches"].as_array().unwrap();
    assert_eq!(name_matches.len(), 1, "{name_matches:?}");
    assert_eq!(name_matches[0]["name"], "keep.txt");
    assert_eq!(name_matches[0]["is_dir"], false);

    let by_content = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/search".into(),
        body: json!({
            "path": search_root,
            "pattern": "*.txt|ignored/",
            "search_contents": true,
            "content_query": "magic needle",
        }),
    });
    assert_eq!(by_content.status, 200, "{}", by_content.payload);
    let content_matches = by_content.payload["matches"].as_array().unwrap();
    assert_eq!(content_matches.len(), 1, "{content_matches:?}");
    assert_eq!(content_matches[0]["line"], 2);
    assert_eq!(content_matches[0]["snippet"], "magic needle here");

    // 2. SAF `content://` recursive search works via `/api/local/search` and `/api/remote/search`.
    let saf_bridge = Arc::new(MockBridge::with_file("root.md", b"top doc"));
    let nested_dir_uri = MockBridge::doc_uri("notes");
    saf_bridge.add_dir(&nested_dir_uri);
    saf_bridge.add_file(
        &format!("{nested_dir_uri}/document/todo.txt"),
        b"header\nsaf secret token\n",
    );
    let saf_fs: Arc<dyn LocalFs> = Arc::new(NativeLocalFs::with_saf(saf_bridge));
    let saf_svc = CommanderService::new(tmp.path().join("saf_search_cfg"), saf_fs);

    let saf_local = saf_svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/search".into(),
        body: json!({
            "path": SAF_GRANTED_DIR,
            "pattern": "*.txt",
            "search_contents": true,
            "content_query": "saf secret",
        }),
    });
    assert_eq!(saf_local.status, 200, "{}", saf_local.payload);
    let saf_matches = saf_local.payload["matches"].as_array().unwrap();
    assert_eq!(saf_matches.len(), 1, "{saf_matches:?}");
    assert_eq!(saf_matches[0]["name"], "todo.txt");
    assert_eq!(saf_matches[0]["snippet"], "saf secret token");

    let saf_tab = saf_svc.create_local_tab(
        search_root.to_string_lossy().into_owned(),
        SAF_GRANTED_DIR.to_string(),
    );
    assert_eq!(saf_tab.status, 200);
    let saf_tab_id = saf_tab.payload["tab"]["id"].as_u64().unwrap();
    let saf_remote = saf_svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/search".into(),
            body: json!({
                "tab": saf_tab_id,
                "pattern": "*.txt",
                "search_contents": true,
                "content_query": "saf secret",
            }),
        })
        .await;
    assert_eq!(saf_remote.status, 200, "{}", saf_remote.payload);
    assert_eq!(saf_remote.payload["matches"].as_array().unwrap().len(), 1);

    // 3. WebDAV `/api/remote/rename` (`dav_move_if_match`) records `<mv>` in XML action log.
    let session = Arc::new(MockSession::new());
    session.add_file("/draft.txt", b"hello dav");
    let dav_tab = insert_remote_tab(&svc, session.clone(), search_root.to_str().unwrap());
    let renamed = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/rename".into(),
            body: json!({
                "tab": dav_tab,
                "old_name": "draft.txt",
                "new_name": "published.txt",
            }),
        })
        .await;
    assert_eq!(renamed.status, 200, "{}", renamed.payload);
    assert!(session.bytes_of("/published.txt").is_some());
    let xml_reply = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/logs/xml".into(),
        body: json!({}),
    });
    let xml = xml_reply.payload["content"].as_str().unwrap_or("");
    assert!(xml.contains("<mv>") && xml.contains("/published.txt"), "WebDAV rename must log <mv>: {xml}");
}

#[tokio::test]
async fn touch_local_copy_session_rename_workspaces_sync_perms_and_cleanup_work() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let left_dir = tmp.path().join("left");
    let right_dir = tmp.path().join("right");
    std::fs::create_dir_all(&left_dir).unwrap();
    std::fs::create_dir_all(&right_dir).unwrap();

    let svc = CommanderService::new(cfg.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // 1. Local file duplicate (`/api/local/copy`) works offline without an active tab and refuses overwrites.
    std::fs::write(left_dir.join("notes.txt"), b"duplicate me").unwrap();
    let copy_ok = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/copy".into(),
        body: json!({
            "local_dir": left_dir.to_string_lossy(),
            "source": "notes.txt",
            "destination": "notes.txt.copy",
        }),
    });
    assert_eq!(copy_ok.status, 200, "{}", copy_ok.payload);
    assert_eq!(
        std::fs::read(left_dir.join("notes.txt.copy")).unwrap(),
        b"duplicate me"
    );
    let copy_dup = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/copy".into(),
        body: json!({
            "local_dir": left_dir.to_string_lossy(),
            "source": "notes.txt",
            "destination": "notes.txt.copy",
        }),
    });
    assert_eq!(copy_dup.status, 400, "{}", copy_dup.payload);

    // 2. Local & remote `touch` (`set_mtime`), including recursive directory walk.
    let sub_local = left_dir.join("sub");
    std::fs::create_dir_all(&sub_local).unwrap();
    std::fs::write(sub_local.join("child.txt"), b"ts").unwrap();
    let target_ts: i64 = 1_700_123_456;
    let local_touch = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/touch".into(),
        body: json!({
            "local_dir": left_dir.to_string_lossy(),
            "names": ["sub"],
            "mtime": target_ts,
            "recursive": true,
        }),
    });
    assert_eq!(local_touch.status, 200, "{}", local_touch.payload);
    assert_eq!(local_touch.payload["changed"], 2);
    assert_eq!(
        gui_os::stat_extended(&sub_local.join("child.txt")).unwrap().mtime_secs,
        target_ts
    );

    let session = Arc::new(MockSession::new());
    session.add_dir("/srv/tree");
    session.add_file("/srv/tree/inner.txt", b"hello");
    let tab_id = insert_remote_tab(&svc, session.clone(), &left_dir.to_string_lossy());
    {
        let mut g = svc.state.lock().expect("m");
        if let Some(t) = g.tabs.get_mut(&tab_id) {
            t.remote_dir = "/srv".to_string();
        }
    }
    let remote_touch = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/touch".into(),
            body: json!({
                "tab": tab_id,
                "names": ["tree"],
                "mtime": "2026-05-01T12:30:00Z",
                "recursive": true,
            }),
        })
        .await;
    assert_eq!(remote_touch.status, 200, "{}", remote_touch.payload);
    assert_eq!(remote_touch.payload["changed"], 2);
    let st = session.stat("/srv/tree/inner.txt").await.unwrap().unwrap();
    assert_eq!(st.mtime, 1_777_638_600);

    // 3. Session & nested-folder rename (`/api/sessions/rename`) updates saved sites, open tabs, and workspaces.
    let save_s1 = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({
            "name": "Prod/Web/node1",
            "session": {"protocol": "sftp", "host": "10.0.0.10", "port": 22, "username": "ops"},
        }),
    });
    assert_eq!(save_s1.status, 200, "{}", save_s1.payload);
    let save_s2 = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({
            "name": "Prod/Api/node1",
            "session": {"protocol": "sftp", "host": "10.0.0.11", "port": 22, "username": "ops"},
        }),
    });
    assert_eq!(save_s2.status, 200, "{}", save_s2.payload);

    {
        let mut g = svc.state.lock().expect("m");
        if let Some(t) = g.tabs.get_mut(&tab_id) {
            t.name = "Prod/Web/node1".to_string();
            t.site_name = Some("Prod/Web/node1".to_string());
        }
    }
    let ws_saved = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/workspaces/save".into(),
        body: json!({"name": "ops-ws"}),
    });
    assert_eq!(ws_saved.status, 200, "{}", ws_saved.payload);
    assert!(ws_saved.payload["workspace"]["updated"].as_u64().unwrap_or(0) > 0);

    let folder_conflict = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/rename".into(),
        body: json!({"old_name": "Prod/Web", "new_name": "Prod/Api", "folder": true}),
    });
    assert_eq!(folder_conflict.status, 409, "{}", folder_conflict.payload);

    let folder_rename = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/rename".into(),
        body: json!({"old_name": "Prod/Web", "new_name": "Prod/Edge", "folder": true}),
    });
    assert_eq!(folder_rename.status, 200, "{}", folder_rename.payload);
    assert_eq!(folder_rename.payload["renamed"], 1);

    let site_rename = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/rename".into(),
        body: json!({"old_name": "Prod/Edge/node1", "new_name": "Prod/Edge/primary"}),
    });
    assert_eq!(site_rename.status, 200, "{}", site_rename.payload);

    let status_after_rename = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/status".into(),
        body: json!({}),
    });
    assert!(
        status_after_rename.payload["tabs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == tab_id && t["name"] == "Prod/Edge/primary"),
        "{}",
        status_after_rename.payload
    );

    // 4. Workspace rename + `close_existing` tab replacement.
    let ws_renamed = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/workspaces/rename".into(),
        body: json!({"old_name": "ops-ws", "new_name": "edge-ws"}),
    });
    assert_eq!(ws_renamed.status, 200, "{}", ws_renamed.payload);

    let ws_list = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/workspaces".into(),
        body: json!({}),
    });
    assert_eq!(ws_list.status, 200);
    let edge_ws = &ws_list.payload["workspaces"][0];
    assert_eq!(edge_ws["name"], "edge-ws");
    assert_eq!(edge_ws["tabs"][0]["site"], "Prod/Edge/primary");
    assert!(edge_ws["updated"].as_u64().unwrap_or(0) > 0);

    // Save a local-only workspace and verify `close_existing: true` closes the older tab.
    let _ = svc.handle_tabs_close(json!({"tab": tab_id}));
    let local_ws_tab = svc.create_local_tab(
        left_dir.to_string_lossy().into_owned(),
        right_dir.to_string_lossy().into_owned(),
    );
    let first_local_id = local_ws_tab.payload["tab"]["id"].as_u64().unwrap();
    let _ = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/workspaces/save".into(),
        body: json!({"name": "local-ws"}),
    });
    let extra_local = svc.create_local_tab(
        right_dir.to_string_lossy().into_owned(),
        left_dir.to_string_lossy().into_owned(),
    );
    let extra_id = extra_local.payload["tab"]["id"].as_u64().unwrap();
    let ws_opened = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/workspaces/open".into(),
            body: json!({"name": "local-ws", "close_existing": true}),
        })
        .await;
    assert_eq!(ws_opened.status, 200, "{}", ws_opened.payload);
    let open_ids: Vec<u64> = svc.state.lock().expect("m").tabs.keys().copied().collect();
    assert_eq!(open_ids.len(), 1);
    assert!(!open_ids.contains(&first_local_id));
    assert!(!open_ids.contains(&extra_id));

    // 5. Synchronization `permissions` option applies octal mode on uploaded files.
    let sync_src = tmp.path().join("sync_perms_src");
    std::fs::create_dir_all(&sync_src).unwrap();
    std::fs::write(sync_src.join("deploy.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    session.add_dir("/sync_perms_dst");
    let sync_tab = insert_remote_tab(&svc, session.clone(), &sync_src.to_string_lossy());
    let sync_perm_run = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sync/run".into(),
            body: json!({
                "tab": sync_tab,
                "local_dir": sync_src.to_string_lossy(),
                "remote_dir": "/sync_perms_dst",
                "mode": "remote",
                "permissions": "0750",
            }),
        })
        .await;
    assert_eq!(sync_perm_run.status, 200, "{}", sync_perm_run.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.mode_of("/sync_perms_dst/deploy.sh"), Some(0o750));

    // 6. Cleanup catalog exposes presets, sync_state, monitor, and auto_reconnect.
    let cleanup_list = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/cleanup".into(),
        body: json!({}),
    });
    assert_eq!(cleanup_list.status, 200);
    let cleanup_ids: Vec<&str> = cleanup_list.payload["locations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    for expected in ["presets", "sync_state", "monitor", "auto_reconnect"] {
        assert!(
            cleanup_ids.contains(&expected),
            "missing cleanup id {expected} in {cleanup_ids:?}"
        );
    }
}

#[tokio::test]
async fn sha384_sha512_dual_local_keepuptodate_known_hosts_and_url_snippets() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let left_dir = tmp.path().join("watch_src");
    let right_dir = tmp.path().join("watch_dst");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&left_dir).unwrap();
    std::fs::create_dir_all(&right_dir).unwrap();
    std::fs::write(left_dir.join("abc.txt"), b"abc").unwrap();

    let svc = CommanderService::new(cfg_dir.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // 1. SHA-384 & SHA-512 local & remote checksums.
    let cs384 = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/checksum".into(),
        body: json!({
            "local_dir": left_dir.to_string_lossy(),
            "names": ["abc.txt"],
            "algorithm": "sha-384",
        }),
    });
    assert_eq!(cs384.status, 200, "{}", cs384.payload);
    assert_eq!(
        cs384.payload["results"][0]["checksum"],
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    let cs512 = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/checksum".into(),
        body: json!({
            "local_dir": left_dir.to_string_lossy(),
            "names": ["abc.txt"],
            "algorithm": "sha-512",
        }),
    });
    assert_eq!(cs512.status, 200, "{}", cs512.payload);
    assert_eq!(
        cs512.payload["results"][0]["checksum"],
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    // 2. Dual-local Keep Up to Date (`count: 1` single pass + permissions + identical-dir rejection).
    let open_local = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            body: json!({
                "session": {
                    "protocol": "local",
                    "local_dir": left_dir.to_string_lossy(),
                    "other_local_dir": right_dir.to_string_lossy(),
                }
            }),
        })
        .await;
    assert_eq!(open_local.status, 200, "{}", open_local.payload);
    let local_tab = open_local.payload["tab"]["id"].as_u64().unwrap();

    let same_reject = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/keepuptodate".into(),
            body: json!({
                "tab": local_tab,
                "local_dir": left_dir.to_string_lossy(),
                "remote_dir": left_dir.to_string_lossy(),
                "count": 1,
            }),
        })
        .await;
    assert_eq!(same_reject.status, 400);

    let kud_ok = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/keepuptodate".into(),
            body: json!({
                "tab": local_tab,
                "local_dir": left_dir.to_string_lossy(),
                "remote_dir": right_dir.to_string_lossy(),
                "count": 1,
                "interval": 1,
                "permissions": "0640",
            }),
        })
        .await;
    assert_eq!(kud_ok.status, 200, "{}", kud_ok.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right_dir.join("abc.txt")).unwrap(), b"abc");

    // 3. OpenSSH known_hosts import via POST /api/hostkeys.
    let ed_blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
    let import_kh = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/hostkeys".into(),
        body: json!({
            "action": "import_known_hosts",
            "content": format!("deploy.example.test,[deploy.example.test]:2222 ssh-ed25519 {ed_blob}\n|1|hashed=|salt= ssh-ed25519 {ed_blob}\n"),
        }),
    });
    assert_eq!(import_kh.status, 200, "{}", import_kh.payload);
    assert_eq!(import_kh.payload["imported"], 2);
    assert_eq!(import_kh.payload["skipped"], 1);
    assert_eq!(import_kh.payload["entries"].as_array().unwrap().len(), 2);

    // 4. Session URL snippets (`script_snippet` and `openssh_command`) + remote SHA-512 checksum.
    let sftp_mock = Arc::new(MockSession::new());
    sftp_mock.add_dir("/srv/app");
    sftp_mock.add_file("/srv/app/abc.txt", b"abc");
    let rem_tab = insert_remote_tab(&svc, sftp_mock, &left_dir.to_string_lossy());
    {
        let mut g = svc.state.lock().expect("m");
        if let Some(t) = g.tabs.get_mut(&rem_tab) {
            t.remote_dir = "/srv/app".to_string();
            let mut spec = sshboss_engine::url_and_raw::parse_site_url("sftp://alice@host.example.test:2222/srv/app").unwrap();
            spec.session.hostkey = "ssh-ed25519 SHA256:TestPin1".to_string();
            t.spec = Some(spec);
        }
    }
    let url_reply = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/session/url?tab={rem_tab}&password=0"),
        body: json!({}),
    });
    assert_eq!(url_reply.status, 200, "{}", url_reply.payload);
    assert!(url_reply.payload["script_snippet"].as_str().unwrap().contains("-hostkey=\"ssh-ed25519 SHA256:TestPin1\""));
    assert!(url_reply.payload["script_snippet"].as_str().unwrap().contains("\ncd \"/srv/app\""));
    assert_eq!(
        url_reply.payload["openssh_command"],
        "sftp -P 2222 alice@host.example.test:'/srv/app'"
    );

    let rem_cs512 = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/checksum".into(),
            body: json!({"tab": rem_tab, "names": ["abc.txt"], "algorithm": "sha-512"}),
        })
        .await;
    assert_eq!(rem_cs512.status, 200, "{}", rem_cs512.payload);
    assert_eq!(
        rem_cs512.payload["results"][0]["checksum"],
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    // 5. Batch queue retry (`POST /api/queue/retry` with `all: true`).
    let retry_all = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/queue/retry".into(),
        body: json!({"all": true}),
    });
    assert_eq!(retry_all.status, 200, "{}", retry_all.payload);
    assert_eq!(retry_all.payload["retried"], 0);
}

#[tokio::test]
async fn drop_staging_bounds_search_filters_custom_prompts_and_bookmark_reorder() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let local_dir = tmp.path().join("local");
    let drop_src = tmp.path().join("drops");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::create_dir_all(&drop_src).unwrap();

    let svc = CommanderService::new(cfg_dir.clone(), Arc::new(NativeLocalFs::new()))
        .with_drop_staging_limits(2, 1024, 2);
    let session = Arc::new(MockSession::new());
    session.add_dir("/srv");
    let tab_id = insert_remote_tab(&svc, session.clone(), &local_dir.to_string_lossy());
    {
        let mut g = svc.state.lock().expect("m");
        if let Some(t) = g.tabs.get_mut(&tab_id) {
            t.remote_dir = "/srv".to_string();
            t.spec = Some(
                sshboss_engine::url_and_raw::parse_site_url(
                    "sftp://alice@host.example.test:2222/srv",
                )
                .unwrap(),
            );
        }
    }

    // 1. Bounded streaming native drop staging (`gui.native-path-drop`):
    //    enforces byte ceiling, file-count ceiling, and directory depth ceiling,
    //    leaving zero partial staging directories behind on refusal.
    let oversize_dir = drop_src.join("oversize");
    std::fs::create_dir_all(&oversize_dir).unwrap();
    std::fs::write(oversize_dir.join("a.bin"), vec![b'x'; 700]).unwrap();
    std::fs::write(oversize_dir.join("b.bin"), vec![b'y'; 700]).unwrap();
    let over_bytes = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/drop".into(),
            body: json!({
                "tab": tab_id,
                "remote_dir": "/srv",
                "source_paths": [oversize_dir.to_string_lossy()],
                "accept_directory_copy_risk": true,
            }),
        })
        .await;
    assert_eq!(over_bytes.status, 400, "{}", over_bytes.payload);
    assert!(
        over_bytes.payload["error"]
            .as_str()
            .unwrap_or("")
            .contains("staging limit"),
        "{}",
        over_bytes.payload
    );

    let too_many_dir = drop_src.join("toomany");
    std::fs::create_dir_all(&too_many_dir).unwrap();
    for idx in 0..3 {
        std::fs::write(too_many_dir.join(format!("f{idx}.txt")), b"hi").unwrap();
    }
    let over_files = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/drop".into(),
            body: json!({
                "tab": tab_id,
                "remote_dir": "/srv",
                "source_paths": [too_many_dir.to_string_lossy()],
                "accept_directory_copy_risk": true,
            }),
        })
        .await;
    assert_eq!(over_files.status, 400, "{}", over_files.payload);
    assert!(
        over_files.payload["error"]
            .as_str()
            .unwrap_or("")
            .contains("maximum of 2 files"),
        "{}",
        over_files.payload
    );

    let deep_dir = drop_src.join("deep");
    std::fs::create_dir_all(deep_dir.join("l1").join("l2").join("l3")).unwrap();
    std::fs::write(deep_dir.join("l1").join("l2").join("l3").join("leaf.txt"), b"ok").unwrap();
    let over_depth = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/drop".into(),
            body: json!({
                "tab": tab_id,
                "remote_dir": "/srv",
                "source_paths": [deep_dir.to_string_lossy()],
                "accept_directory_copy_risk": true,
            }),
        })
        .await;
    assert_eq!(over_depth.status, 400, "{}", over_depth.payload);
    assert!(
        over_depth.payload["error"]
            .as_str()
            .unwrap_or("")
            .contains("nesting depth"),
        "{}",
        over_depth.payload
    );

    let staging_root = cfg_dir.join("drop-staging");
    let leftover: Vec<_> = std::fs::read_dir(&staging_root)
        .map(|rd| rd.filter_map(Result::ok).collect())
        .unwrap_or_default();
    assert!(leftover.is_empty(), "refused drops must clean up batch staging directories");

    // A single native file must take the same bounded streaming path.
    let single = drop_src.join("single.txt");
    std::fs::write(&single, b"native single").unwrap();
    let single_drop = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(), path: "/api/transfer/drop".into(),
        body: json!({"tab": tab_id, "remote_dir": "/srv", "name": "single.txt",
            "source_path": single.to_string_lossy(), "source_paths": [single.to_string_lossy()]}),
    }).await;
    assert_eq!(single_drop.status, 200, "{}", single_drop.payload);
    for _ in 0..80 {
        if !svc.queue.has_unfinished_work() { break; }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(session.bytes_of("/srv/single.txt").as_deref(), Some(b"native single".as_slice()));
    let oversized_single = drop_src.join("single-too-large");
    std::fs::write(&oversized_single, vec![0; 1025]).unwrap();
    let refused_single = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(), path: "/api/transfer/drop".into(),
        body: json!({"tab": tab_id, "remote_dir": "/srv", "source_paths": [oversized_single.to_string_lossy()]}),
    }).await;
    assert_eq!(refused_single.status, 400, "{}", refused_single.payload);
    assert!(std::fs::read_dir(&staging_root).unwrap().next().is_none());

    let ok_dir = drop_src.join("validpkg");
    std::fs::create_dir_all(ok_dir.join("sub")).unwrap();
    std::fs::write(ok_dir.join("readme.txt"), b"hello").unwrap();
    std::fs::write(ok_dir.join("sub").join("data.txt"), b"world").unwrap();
    let ok_drop = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/drop".into(),
            body: json!({
                "tab": tab_id,
                "remote_dir": "/srv",
                "source_paths": [ok_dir.to_string_lossy()],
                "accept_directory_copy_risk": true,
            }),
        })
        .await;
    assert_eq!(ok_drop.status, 200, "{}", ok_drop.payload);
    for _ in 0..80 {
        if !svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(session.bytes_of("/srv/validpkg/readme.txt").as_deref(), Some(b"hello".as_slice()));
    assert_eq!(session.bytes_of("/srv/validpkg/sub/data.txt").as_deref(), Some(b"world".as_slice()));

    // 2. Search size & modification date bounds (`/api/local/search` & `/api/remote/search`).
    std::fs::write(local_dir.join("small.log"), vec![b'a'; 100]).unwrap();
    std::fs::write(local_dir.join("medium.log"), vec![b'b'; 600]).unwrap();
    std::fs::write(local_dir.join("huge.txt"), vec![b'c'; 2000]).unwrap();
    svc.local_fs
        .set_mtime(&local_dir.join("small.log").to_string_lossy(), 1_700_000_100)
        .unwrap();
    svc.local_fs
        .set_mtime(&local_dir.join("medium.log").to_string_lossy(), 1_700_500_000)
        .unwrap();
    svc.local_fs
        .set_mtime(&local_dir.join("huge.txt").to_string_lossy(), 1_700_500_000)
        .unwrap();

    let bad_bounds = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/search".into(),
        body: json!({
            "local_dir": local_dir,
            "pattern": "*",
            "min_size": 1000,
            "max_size": 500,
        }),
    });
    assert_eq!(bad_bounds.status, 400);

    let local_filtered = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/search".into(),
        body: json!({
            "local_dir": local_dir,
            "pattern": "*.log;*.txt",
            "min_size": 200,
            "max_size": 1000,
            "modified_after": 1_700_100_000u64,
            "modified_before": 1_700_900_000u64,
        }),
    });
    assert_eq!(local_filtered.status, 200, "{}", local_filtered.payload);
    let local_matches = local_filtered.payload["matches"].as_array().unwrap();
    assert_eq!(local_matches.len(), 1, "{local_matches:?}");
    assert_eq!(local_matches[0]["name"], "medium.log");

    session.docs.lock().expect("m").insert(
        "/srv/old.log".to_string(),
        MockRemoteDoc {
            bytes: vec![b'1'; 500],
            is_dir: false,
            mtime: 1_700_000_000,
        },
    );
    session.docs.lock().expect("m").insert(
        "/srv/fresh.log".to_string(),
        MockRemoteDoc {
            bytes: vec![b'2'; 500],
            is_dir: false,
            mtime: 1_700_600_000,
        },
    );
    let remote_filtered = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/search".into(),
            body: json!({
                "tab": tab_id,
                "path": "/srv",
                "pattern": "*.log",
                "min_size": 400,
                "max_size": 800,
                "modified_after": 1_700_500_000u64,
            }),
        })
        .await;
    assert_eq!(remote_filtered.status, 200, "{}", remote_filtered.payload);
    let remote_matches = remote_filtered.payload["matches"].as_array().unwrap();
    assert_eq!(remote_matches.len(), 1, "{remote_matches:?}");
    assert_eq!(remote_matches[0]["name"], "fresh.log");

    // 3. Custom Commands interactive prompt values (`!?prompt?default!`) & `!*` group token.
    assert_eq!(
        svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({
                "action": "save",
                "name": "Make Prompt Dir",
                "command": "mkdir !?Folder name?fallback-dir!",
                "scope": "remote",
            }),
        })
        .status,
        200
    );
    assert_eq!(
        svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({
                "action": "save",
                "name": "Chmod Group Star",
                "command": "chmod 600 !*",
                "scope": "remote",
            }),
        })
        .status,
        200
    );

    let bad_prompt = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({
                "action": "run",
                "tab": tab_id,
                "pane": "remote",
                "name": "Make Prompt Dir",
                "filenames": [],
                "prompt_values": ["evil\nrm /srv/fresh.log"],
            }),
        })
        .await;
    assert_eq!(bad_prompt.status, 400);

    let ok_prompt = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({
                "action": "run",
                "tab": tab_id,
                "pane": "remote",
                "name": "Make Prompt Dir",
                "filenames": [],
                "prompt_values": ["release 2026"],
            }),
        })
        .await;
    assert_eq!(ok_prompt.status, 200, "{}", ok_prompt.payload);
    assert!(session.docs.lock().expect("m").get("/srv/release 2026").is_some_and(|d| d.is_dir));

    let star_run = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({
                "action": "run",
                "tab": tab_id,
                "pane": "remote",
                "name": "Chmod Group Star",
                "filenames": ["old.log", "fresh.log"],
            }),
        })
        .await;
    assert_eq!(star_run.status, 200, "{}", star_run.payload);
    assert_eq!(
        star_run.payload["results"].as_array().unwrap().len(),
        1,
        "`!*` runs once over the whole selection"
    );
    assert_eq!(star_run.payload["results"][0]["success"], true, "{}", star_run.payload);

    // 4. Bookmarks reordering (`POST /api/bookmarks/reorder`).
    for (bm_name, bm_path) in [("alpha", "/tmp/a"), ("beta", "/tmp/b"), ("gamma", "/tmp/c")] {
        assert_eq!(
            svc.dispatch(ApiEnvelope {
                method: "POST".into(),
                path: "/api/bookmarks/save".into(),
                body: json!({"side": "local", "name": bm_name, "path": bm_path}),
            })
            .status,
            200
        );
    }
    let move_up = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/bookmarks/reorder".into(),
        body: json!({"side": "local", "name": "gamma", "direction": "up"}),
    });
    assert_eq!(move_up.status, 200, "{}", move_up.payload);
    let move_down = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/bookmarks/reorder".into(),
        body: json!({"side": "local", "name": "alpha", "direction": "down"}),
    });
    assert_eq!(move_down.status, 200, "{}", move_down.payload);
    let ordered_names: Vec<&str> = move_down.payload["bookmarks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(ordered_names, vec!["gamma", "alpha", "beta"]);
}

#[tokio::test]
async fn force_close_waits_for_an_active_external_editor_operation() {
    let config = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(config.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let stage = config.path().join("stage");
    std::fs::create_dir(&stage).unwrap();
    let path = stage.join("file");
    std::fs::write(&path, b"edited").unwrap();
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    svc.state.lock().unwrap().external_edits.insert("active".into(), ExternalEditSession {
        id: "active".into(), tab_id: None, is_remote: true,
        target_path: "/file".into(), staged_path: path.clone(), staged_dir: Some(stage.clone()),
        last_content_hash: None, base_remote_mtime: None, base_remote_etag: None,
        editor_label: "test".into(), upload_count: 0, last_error: None,
        closed: Arc::new(std::sync::atomic::AtomicBool::new(false)), operation_lock: Arc::clone(&lock),
    });
    let held = lock.lock().await;
    let sync_close = svc.handle_external_editor_close(json!({"id": "active", "force": true}));
    assert_eq!(sync_close.status, 409);
    assert_eq!(std::fs::read(&path).unwrap(), b"edited");
    let svc_clone = svc.clone();
    let mut closing = tokio::spawn(async move {
        svc_clone.close_external_editor_async(json!({"id": "active", "force": true})).await
    });
    assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut closing).await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"edited");
    drop(held);
    assert_eq!(closing.await.unwrap().status, 200);
    assert!(!stage.exists());
}

#[cfg(unix)]
#[test]
fn failed_dropped_folder_replacement_keeps_existing_tree() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let source_parent = root.path().join("incoming");
    let destination = root.path().join("destination");
    std::fs::create_dir(&source_parent).unwrap();
    std::fs::create_dir(&destination).unwrap();
    let source = source_parent.join("folder");
    std::fs::create_dir(&source).unwrap();
    symlink("missing", source.join("unsafe-link")).unwrap();
    let old = destination.join("folder");
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join("important"), b"old data").unwrap();
    let svc = CommanderService::new(root.path().join("config"), Arc::new(NativeLocalFs::new()));
    let reply = svc.save_dropped_paths(&destination.to_string_lossy(), &[source.to_string_lossy().into_owned()], &json!({"overwrite":"overwrite"}));
    assert_ne!(reply.status, 200, "{}", reply.payload);
    assert_eq!(std::fs::read(old.join("important")).unwrap(), b"old data");
    assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 1);
}

#[tokio::test]
async fn granted_folder_rename_restores_destination_if_source_rename_fails() {
    let root = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("source.txt", b"source"));
    bridge.add_file(&MockBridge::doc_uri("target.txt"), b"target");
    *bridge.fail_rename_from.lock().unwrap() = Some(MockBridge::doc_uri("source.txt"));
    let svc = CommanderService::new(root.path().join("config"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol":"local", "local_dir":SAF_GRANTED_DIR, "other_local_dir":root.path()}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/local/rename".into(), body: json!({"tab":id, "old_name":"source.txt", "new_name":"target.txt", "overwrite":true}) }).await;
    assert_ne!(reply.status, 200, "{}", reply.payload);
    assert!(reply.payload["error"].as_str().unwrap_or("").contains("restored"), "{}", reply.payload);
    assert_eq!(bridge.bytes_of("source.txt").as_deref(), Some(b"source".as_slice()));
    assert_eq!(bridge.bytes_of("target.txt").as_deref(), Some(b"target".as_slice()));
    *bridge.fail_rename_from.lock().unwrap() = None;
    let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/local/rename".into(), body: json!({"tab":id, "old_name":"source.txt", "new_name":"target.txt", "overwrite":true}) }).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert!(bridge.bytes_of("source.txt").is_none());
    assert_eq!(bridge.bytes_of("target.txt").as_deref(), Some(b"source".as_slice()));
}

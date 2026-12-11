//! Domain integration tests for `CommanderService`.

use super::*;

#[test]
fn a_script_line_becomes_the_request_it_names() {
    use crate::automation_script::{parse_line, ScriptError};

    let invocation = parse_line("queue-pause").unwrap();
    assert_eq!(invocation.action, "queue-pause");
    assert_eq!(invocation.envelope.method, "POST");
    assert_eq!(invocation.envelope.path, "/api/queue/pause");
    assert_eq!(invocation.envelope.body, json!({}));

    // A JSON object is passed through, and single quotes are what keep its
    // own quotes out of the tokenizer's way.
    let invocation = parse_line(r#"open-tab session='{"protocol":"dav","host":"127.0.0.1","port":8080}'"#).unwrap();
    assert_eq!(invocation.envelope.body["session"]["port"], 8080);
    assert_eq!(invocation.envelope.body["session"]["host"], "127.0.0.1");

    // A GET carries its arguments in the query string, encoded; a quoted
    // value keeps the spaces the tokenizer would otherwise split on.
    let invocation = parse_line("list-remote tab=7 path='/a b'").unwrap();
    assert_eq!(invocation.envelope.path, "/api/remote/list?tab=7&path=%2Fa%20b");
    // Unquoted, the same line is two tokens, and the second is not an
    // assignment - which is a refusal, not a silently shortened path.
    assert!(matches!(parse_line("list-remote tab=7 path=/a b"), Err(ScriptError::NotAnAssignment(_))));
    let invocation = parse_line("vault-unlock password='a passphrase with spaces'").unwrap();
    assert_eq!(invocation.envelope.body["password"], "a passphrase with spaces");

    // A leading zero makes a name, not a number.
    assert_eq!(parse_line("list-local path=007").unwrap().envelope.path, "/api/local/list?path=007");

    assert!(matches!(parse_line("open-the-gate"), Err(ScriptError::UnknownAction(_))));
    assert!(matches!(parse_line("status extra"), Err(ScriptError::NotAnAssignment(_))));
    assert!(matches!(parse_line("status path=a path=b"), Err(ScriptError::RepeatedArgument(_))));
    assert!(matches!(parse_line(r#"list-local path='{"a":1}'"#), Err(ScriptError::NotScalar { .. })));
    assert!(matches!(parse_line("   "), Err(ScriptError::Empty)));
}

/// The runner: a script of ordinary requests, refused as a whole if any line
/// is unknown, and stopped at the line whose route refuses.
#[tokio::test]
async fn a_script_runs_through_the_same_dispatch_as_the_page() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local dir");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(local.join("note.txt"), b"scripted").unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let run = |lines: Vec<String>| {
        let svc = svc.clone();
        async move {
            svc.dispatch_async(ApiEnvelope {
                method: "POST".into(),
                path: "/api/automation/run".into(),
                body: json!({ "lines": lines }),
            })
            .await
        }
    };

    let reply = run(vec![format!("list-local path='{}'", local.to_string_lossy())]).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["success"], true, "{}", reply.payload);
    assert_eq!(reply.payload["results"][0]["action"], "list-local");
    assert_eq!(reply.payload["results"][0]["status"], 200);
    assert_eq!(reply.payload["results"][0]["payload"]["path"], local.to_string_lossy().to_string());
    assert!(reply.payload["results"][0]["payload"]["entries"].to_string().contains("note.txt"), "{}", reply.payload);

    // A typo anywhere runs nothing: the whole script is parsed first.
    let reply = run(vec!["vault-lock".into(), "open-the-gate".into()]).await;
    assert_eq!(reply.status, 400, "{}", reply.payload);
    assert!(reply.payload["error"].as_str().unwrap().contains("Line 2"), "{}", reply.payload);
    let status = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/vault/status".into(), body: json!({}) });
    assert_eq!(status.payload["vault"], "unlocked", "an unknown line must not leave the earlier ones done");

    // A refusal stops the script, and the answer names the line that refused.
    let reply = run(vec!["vault-status".into(), "list-remote tab=99 path=/".into(), "status".into()]).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["success"], false, "{}", reply.payload);
    assert_eq!(reply.payload["stopped_at"], 2, "{}", reply.payload);
    assert_eq!(reply.payload["results"].as_array().unwrap().len(), 2, "{}", reply.payload);
    assert!(reply.payload["results"][1]["status"].as_u64().unwrap() >= 400, "{}", reply.payload);

    // Comments and blank lines are skipped rather than refused, and an empty
    // script is a request the caller made with nothing in it.
    let reply = run(vec!["# a comment".into(), "".into(), "status".into()]).await;
    assert_eq!(reply.payload["results"][0]["action"], "status", "{}", reply.payload);
    let reply = run(vec!["# only a comment".into()]).await;
    assert_eq!(reply.status, 400, "{}", reply.payload);
}

/// Audit 376d5f5, O11: every named action in `automation_script::ACTIONS`
/// runs through `dispatch_automation_async` -> `POST /api/automation/run`
/// against its real backing state (including a live loopback WebDAV server
/// for `open-tab`, `list-remote`, queued transfer control and `close-tab`)
/// and asserts the route's own answer.
#[tokio::test]
async fn every_named_automation_action_runs_against_its_fixture_and_answers_its_route() {
    use std::collections::BTreeSet;
    use sshboss_test_support::{DavServerConfig, DavTestServer};

    let _server = DavTestServer::start(DavServerConfig::default()).await;
    let port = _server.port();

    let tmp = tempfile::tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let local_dir = tmp.path().join("local");
    std::fs::create_dir_all(&local_dir).unwrap();
    let staged_file = local_dir.join("staged-share.txt");
    std::fs::write(&staged_file, b"automation upload bytes").unwrap();
    let manifest = ops::record_shell_upload_manifest(&config_dir, std::slice::from_ref(&staged_file))
        .expect("pending shell manifest");
    let manifest_id = manifest["id"].as_str().expect("manifest id").to_string();

    let svc = CommanderService::new(config_dir.clone(), Arc::new(NativeLocalFs::new()));
    let mut seen_actions: BTreeSet<String> = BTreeSet::new();
    let run_lines = |svc: CommanderService, lines: Vec<String>| async move {
        let wire = serde_json::to_string(&ApiEnvelope {
            method: "POST".into(),
            path: "/api/automation/run".into(),
            body: json!({ "lines": lines }),
        })
        .unwrap();
        let (status, raw) = svc.dispatch_automation_async(&wire).await;
        assert_eq!(status, 200, "{raw}");
        let outer: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(outer["status"], 200, "{outer}");
        assert_eq!(outer["payload"]["success"], true, "{outer}");
        outer["payload"]["results"].as_array().unwrap().clone()
    };

    // 1. vault-status, vault-unlock, status, pending-shares.
    let batch1 = run_lines(
        svc.clone(),
        vec![
            "vault-status".into(),
            "vault-unlock password='correct horse battery staple'".into(),
            "vault-status".into(),
            "status".into(),
            "pending-shares".into(),
        ],
    )
    .await;
    for r in &batch1 {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    assert_eq!(batch1[0]["payload"]["vault"], "setup_required", "{batch1:?}");
    assert_eq!(batch1[1]["payload"]["success"], true, "{batch1:?}");
    assert_eq!(batch1[2]["payload"]["vault"], "unlocked", "{batch1:?}");
    assert_eq!(batch1[3]["payload"]["binary"], "sshboss", "{batch1:?}");
    assert_eq!(batch1[3]["payload"]["connected"], false, "{batch1:?}");
    assert_eq!(batch1[4]["payload"]["pending"][0]["id"], manifest_id, "{batch1:?}");

    // Seed one saved site and one cached SSH host key so `sessions` and
    // `hostkeys` return populated records rather than empty arrays.
    let saved = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({
            "name": "dav-fixture",
            "session": {
                "protocol": "dav",
                "host": "127.0.0.1",
                "port": port,
                "username": "testuser"
            }
        }),
    });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let added_key = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/hostkeys".into(),
        body: json!({
            "action": "add",
            "host": "ssh.example.test",
            "port": 2222,
            "key_type": "ssh-ed25519",
            "fingerprint": "SHA256:0123456789abcdef0123456789abcdef0123456789a"
        }),
    });
    assert_eq!(added_key.status, 200, "{}", added_key.payload);

    // 2. sessions, hostkeys, list-local, open-tab (live WebDAV), queue-pause.
    // 2. sessions, hostkeys, list-local, open-tab (live WebDAV), queue-pause,
    // and scripted `upload` actions (one kept, one cancelled via `queue-cancel`).
    let cancel_file = local_dir.join("cancel-me.txt");
    std::fs::write(&cancel_file, b"cancelled task").unwrap();
    let open_session_json = serde_json::to_string(&json!({
        "protocol": "dav",
        "host": "127.0.0.1",
        "port": port,
        "username": "testuser",
        "password": "testpass",
        "local_dir": local_dir,
    }))
    .unwrap();
    let batch2 = run_lines(
        svc.clone(),
        vec![
            "sessions".into(),
            "hostkeys".into(),
            format!("list-local path='{}'", local_dir.to_string_lossy()),
            format!("open-tab session='{open_session_json}'"),
            "queue-pause".into(),
        ],
    )
    .await;
    for r in &batch2 {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    assert!(
        batch2[0]["payload"]["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "dav-fixture"),
        "{batch2:?}"
    );
    assert!(
        batch2[1]["payload"]["entries"]
            .to_string()
            .contains("ssh.example.test@2222"),
        "{batch2:?}"
    );
    assert!(
        batch2[2]["payload"]["entries"]
            .to_string()
            .contains("staged-share.txt"),
        "{batch2:?}"
    );
    assert_eq!(batch2[3]["payload"]["tab"]["connected"], true, "{batch2:?}");
    let tab_id = batch2[3]["payload"]["tab"]["id"].as_u64().expect("open tab id");
    assert_eq!(batch2[4]["payload"]["success"], true, "{batch2:?}");

    // Queue two real uploads via the `upload` action while the queue is paused,
    // then cancel the second via `queue-cancel` and let the first finish via `queue-resume`.
    let batch_uploads = run_lines(
        svc.clone(),
        vec![
            format!(
                "upload tab={tab_id} local_dir='{}' remote_dir=/ names='[\"staged-share.txt\"]'",
                local_dir.to_string_lossy()
            ),
            format!(
                "upload tab={tab_id} local_dir='{}' remote_dir=/ names='[\"cancel-me.txt\"]'",
                local_dir.to_string_lossy()
            ),
            "transfers".into(),
        ],
    )
    .await;
    for r in &batch_uploads {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    assert_eq!(batch_uploads[2]["payload"]["paused"], true, "{batch_uploads:?}");
    let queued_rows = batch_uploads[2]["payload"]["transfers"].as_array().unwrap();
    assert_eq!(queued_rows.len(), 2, "{batch_uploads:?}");
    let cancel_task_id = queued_rows
        .iter()
        .find(|row| row["source"].as_str().is_some_and(|s| s.contains("cancel-me.txt")))
        .and_then(|row| row["id"].as_u64())
        .expect("cancel-me task id");

    // 3. queue-cancel + queue-resume.
    let batch3 = run_lines(
        svc.clone(),
        vec![
            format!("queue-cancel task_id={cancel_task_id}"),
            "queue-resume".into(),
        ],
    )
    .await;
    for r in &batch3 {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    assert_eq!(batch3[0]["payload"]["success"], true, "{batch3:?}");
    assert_eq!(batch3[1]["payload"]["success"], true, "{batch3:?}");

    for _ in 0..500 {
        if !svc.queue.has_unfinished_work() { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let (done_tasks, _) = svc.queue.snapshot();
    assert_eq!(done_tasks[0]["status"], "Completed", "{done_tasks:?}");
    assert_eq!(done_tasks[1]["status"], "Cancelled", "{done_tasks:?}");

    // 3b. Exercise local/remote folder management, rename, download, and sync actions.
    let dl_dir = tmp.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let sync_local = tmp.path().join("sync-src");
    std::fs::create_dir_all(&sync_local).unwrap();
    std::fs::write(sync_local.join("synced.txt"), b"synced via automation").unwrap();

    let batch_ops = run_lines(
        svc.clone(),
        vec![
            format!("mkdir-local tab={tab_id} name=local-sub"),
            format!("rename-local tab={tab_id} old_name=local-sub new_name=local-sub-2"),
            format!("delete-local tab={tab_id} names='[\"local-sub-2\"]'"),
            format!("mkdir-remote tab={tab_id} name=remote-sub"),
            format!("rename-remote tab={tab_id} old_name=staged-share.txt new_name=renamed-share.txt"),
            format!(
                "download tab={tab_id} local_dir='{}' remote_dir=/ names='[\"renamed-share.txt\"]'",
                dl_dir.to_string_lossy()
            ),
            format!(
                "sync-preview tab={tab_id} mode=remote local_dir='{}' remote_dir=/remote-sub",
                sync_local.to_string_lossy()
            ),
            format!(
                "sync-run tab={tab_id} mode=remote local_dir='{}' remote_dir=/remote-sub",
                sync_local.to_string_lossy()
            ),
        ],
    )
    .await;
    for r in &batch_ops {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    assert!(!local_dir.join("local-sub-2").exists());
    assert_eq!(batch_ops[6]["payload"]["success"], true, "{batch_ops:?}");
    assert!(
        batch_ops[6]["payload"]["plan"].to_string().contains("synced.txt"),
        "{batch_ops:?}"
    );

    for _ in 0..300 {
        if !svc.queue.has_unfinished_work() && dl_dir.join("renamed-share.txt").is_file() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        std::fs::read(dl_dir.join("renamed-share.txt")).unwrap(),
        b"automation upload bytes"
    );

    let batch_del_remote = run_lines(
        svc.clone(),
        vec![format!(
            "delete-remote tab={tab_id} remote_dir=/ names='[\"renamed-share.txt\"]'"
        )],
    )
    .await;
    for r in &batch_del_remote {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    for _ in 0..200 {
        if !svc.queue.has_unfinished_work() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // 4. list-remote (reading back the synced file over live WebDAV),
    // queue-clear, transfers, logs, close-tab, status, vault-lock, vault-status.
    let batch4 = run_lines(
        svc.clone(),
        vec![
            format!("list-remote tab={tab_id} path=/remote-sub"),
            "queue-clear".into(),
            "transfers".into(),
            "logs".into(),
            format!("close-tab tab={tab_id}"),
            "status".into(),
            "vault-lock".into(),
            "vault-status".into(),
        ],
    )
    .await;
    for r in &batch4 {
        seen_actions.insert(r["action"].as_str().unwrap().to_string());
    }
    assert!(
        batch4[0]["payload"]["entries"]
            .to_string()
            .contains("synced.txt"),
        "live WebDAV listing holds the synced file: {batch4:?}"
    );
    assert_eq!(batch4[1]["payload"]["success"], true, "{batch4:?}");
    assert_eq!(batch4[2]["payload"]["paused"], false, "{batch3:?}");
    assert!(batch4[2]["payload"]["transfers"].as_array().unwrap().is_empty(), "{batch4:?}");
    assert!(
        batch4[3]["payload"]["logs"]
            .to_string()
            .contains("Connection completed successfully."),
        "{batch4:?}"
    );
    assert_eq!(batch4[4]["status"], 200, "{batch4:?}");
    assert_eq!(batch4[5]["payload"]["connected"], false, "{batch4:?}");
    assert!(batch4[5]["payload"]["tabs"].as_array().unwrap().is_empty(), "{batch4:?}");
    assert_eq!(batch4[6]["payload"]["success"], true, "{batch4:?}");
    assert_eq!(batch4[7]["payload"]["vault"], "locked", "{batch4:?}");

    let expected: BTreeSet<String> = crate::automation_script::ACTIONS
        .iter()
        .map(|a| a.name.to_string())
        .collect();
    assert_eq!(
        seen_actions, expected,
        "every named action in automation_script::ACTIONS must be exercised"
    );
}


#[cfg(target_os = "linux")]
async fn exercise_remote_delete(svc: &CommanderService, id: u64) {
    let request = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/remote/delete".into(), body };
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    // A PUT of `a/b/c.txt` is not a directory creation on any server, so
    // the tree is made first and then filled the way a batch upload does.
    for dir in ["/delete-tree", "/delete-tree/nested", "/delete-dir"] {
        session.mkdir(dir).await.unwrap();
    }
    for (path, bytes) in [
        ("/delete-file.txt", b"one".as_slice()),
        ("/delete-tree/keep.txt", b"two".as_slice()),
        ("/delete-tree/nested/deep.txt", b"three".as_slice()),
        ("/delete-scoped.txt", b"four".as_slice()),
    ] {
        sshboss_proto::upload_bytes(session.as_ref(), path, bytes, Default::default())
            .await
            .unwrap();
    }
    // A name that is not a leaf is refused per name, and the valid name in
    // the same request still runs: one bad entry does not cancel the drop
    // of the whole selection.
    let mixed = svc.dispatch_async(request(json!({
        "tab": id, "names": ["delete-file.txt", "../escape", ""]
    }))).await;
    assert_eq!(mixed.status, 200, "{}", mixed.payload);
    assert_eq!(mixed.payload["deleted"], json!(["delete-file.txt"]));
    let failed = mixed.payload["failed"].as_array().unwrap();
    assert_eq!(failed.len(), 2, "{}", mixed.payload);
    assert!(session.stat("/delete-file.txt").await.unwrap().is_none());
    // A directory is emptied before it is removed, and its children go too.
    let tree = svc.dispatch_async(request(json!({
        "tab": id, "names": [{"name": "delete-tree", "is_dir": true}]
    }))).await;
    assert_eq!(tree.status, 200, "{}", tree.payload);
    assert_eq!(tree.payload["deleted"], json!(["delete-tree"]));
    assert!(session.stat("/delete-tree").await.unwrap().is_none());
    assert!(session.stat("/delete-tree/nested/deep.txt").await.unwrap().is_none());
    // A name the server no longer has is the state the caller asked for.
    let gone = svc.dispatch_async(request(json!({
        "tab": id, "names": ["delete-file.txt"]
    }))).await;
    assert_eq!(gone.status, 200, "{}", gone.payload);
    assert_eq!(gone.payload["deleted"], json!(["delete-file.txt"]));
    assert!(gone.payload["failed"].as_array().unwrap().is_empty());
    // Nothing selected, and a request that names nothing usable, are
    // refusals rather than an empty success.
    for body in [json!({"tab": id, "names": []}), json!({"tab": id})] {
        assert_eq!(
            svc.dispatch_async(request(body.clone())).await.status,
            400,
            "{body}"
        );
    }
    // A name is resolved against the directory the request names, and a
    // name that only exists elsewhere is left alone: the panel directory is
    // not a suggestion.
    sshboss_proto::upload_bytes(session.as_ref(), "/delete-dir/inner.txt", b"five", Default::default())
        .await
        .unwrap();
    let elsewhere = svc.dispatch_async(request(json!({
        "tab": id, "names": ["inner.txt"], "remote_dir": "/delete-dir"
    }))).await;
    assert_eq!(elsewhere.status, 200, "{}", elsewhere.payload);
    assert!(session.stat("/delete-dir/inner.txt").await.unwrap().is_none());
    let scoped = svc.dispatch_async(request(json!({
        "tab": id, "names": ["delete-scoped.txt"], "remote_dir": "/"
    }))).await;
    assert_eq!(scoped.status, 200, "{}", scoped.payload);
    assert!(session.stat("/delete-scoped.txt").await.unwrap().is_none());
}

#[cfg(target_os = "linux")]
async fn exercise_webdav_local_trees(svc: &CommanderService, id: u64, _local: &Path, downloaded: &Path, session: &dyn sshboss_proto::RemoteSession) {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    // MKCOL must not follow redirects or treat an ambiguous 207 as a
    // confirmed creation of the requested directory.
    assert!(session.mkdir("/mkcol-redirect").await.is_err());
    assert!(session.stat("/mkcol-target").await.unwrap().is_none());
    assert!(session.mkdir("/mkcol-multistatus").await.is_err());
    assert!(session.stat("/mkcol-multistatus").await.unwrap().is_none());
    // WebDAV trees are staged locally; confirmation is required because
    // collection ETags do not make their descendants a snapshot.
    session.mkdir("/tree-download").await.unwrap();
    session.mkdir("/tree-download/nested").await.unwrap();
    session.mkdir("/tree-download/nested/empty").await.unwrap();
    sshboss_proto::upload_bytes(session, "/tree-download/nested/data.txt", b"tree data", Default::default()).await.unwrap();
    let risk = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["tree-download"]}))).await;
    assert_eq!(risk.status, 409, "{}", risk.payload);
    assert_eq!(risk.payload["directory_copy_risk"], true);
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["tree-download"], "accept_directory_copy_risk": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut done = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV tree download failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(downloaded.join("tree-download/nested/data.txt")).unwrap(), b"tree data");
    assert!(downloaded.join("tree-download/nested/empty").is_dir());
    // A merge must preserve existing files, even when publication stops on
    // a conflicting leaf after approval.
    sshboss_proto::upload_bytes(session, "/tree-download/nested/data.txt", b"changed remote", Default::default()).await.unwrap();
    let conflict = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["tree-download"], "accept_directory_copy_risk": true}))).await;
    assert_eq!(conflict.status, 409, "{}", conflict.payload);
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["tree-download"], "accept_directory_copy_risk": true, "merge_directories": ["tree-download"]}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("existing local file was replaced"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(std::fs::read(downloaded.join("tree-download/nested/data.txt")).unwrap(), b"tree data");
}

#[cfg(target_os = "linux")]
async fn exercise_webdav_remote_trees(svc: &CommanderService, id: u64, session: &dyn sshboss_proto::RemoteSession) {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    // Remote-to-remote copies also use a locally staged tree and refuse
    // to replace an existing destination tree.
    session.mkdir("/webdav-copy-dest").await.unwrap();
    let risk = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/webdav-copy-dest", "names": ["tree-download"]}))).await;
    assert_eq!(risk.status, 409, "{}", risk.payload);
    assert_eq!(risk.payload["directory_copy_risk"], true);
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/webdav-copy-dest", "names": ["tree-download"], "accept_directory_copy_risk": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut done = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV remote tree copy failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(sshboss_proto::download_bytes(session, "/webdav-copy-dest/tree-download/nested/data.txt", Default::default()).await.unwrap(), b"changed remote");
    assert!(session.stat("/webdav-copy-dest/tree-download/nested/empty").await.unwrap().unwrap().is_dir);
    assert_eq!(sshboss_proto::download_bytes(session, "/tree-download/nested/data.txt", Default::default()).await.unwrap(), b"changed remote");
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/webdav-copy-dest", "names": ["tree-download"], "accept_directory_copy_risk": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("existing remote WebDAV tree was replaced"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(session, "/webdav-copy-dest/tree-download/nested/data.txt", Default::default()).await.unwrap(), b"changed remote");
}

#[cfg(target_os = "linux")]
async fn exercise_webdav_upload_trees(svc: &CommanderService, id: u64, local: &Path, session: &dyn sshboss_proto::RemoteSession) {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    // Upload a new WebDAV tree, then verify an approved merge cannot
    // replace a file that appeared in the destination.
    std::fs::create_dir_all(local.join("tree-upload/nested/empty")).unwrap();
    std::fs::write(local.join("tree-upload/nested/data.txt"), b"upload tree").unwrap();
    let risk = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["tree-upload"]}))).await;
    assert_eq!(risk.status, 409, "{}", risk.payload);
    assert_eq!(risk.payload["directory_copy_risk"], true);
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["tree-upload"], "accept_directory_copy_risk": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut done = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV tree upload failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(sshboss_proto::download_bytes(session, "/tree-upload/nested/data.txt", Default::default()).await.unwrap(), b"upload tree");
    assert!(session.stat("/tree-upload/nested/empty").await.unwrap().unwrap().is_dir);
    std::fs::write(local.join("tree-upload/nested/data.txt"), b"must not replace").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["tree-upload"], "accept_directory_copy_risk": true, "merge_directories": ["tree-upload"]}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("existing WebDAV file was replaced"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(session, "/tree-upload/nested/data.txt", Default::default()).await.unwrap(), b"upload tree");
}

/// Service routes against an actual loopback WebDAV server: one-way
/// synchronization, encoded editing/search, and a broken TCP delete.
#[tokio::test]
async fn live_webdav_sync_encoding_and_interrupted_delete() {
    if std::env::var_os("SSHBOSS_LIVE_WEBDAV").is_none() { return; }
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir_all(local.join("nested")).unwrap();
    std::fs::write(local.join("nested/file.txt"), b"sync contents").unwrap();
    let _server = DavTestServer::start(DavServerConfig {
        drop_delete: "/partial/b.txt".to_string(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let post = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    session.mkdir("/sync").await.unwrap();
    let sync_body = || json!({"tab": id, "local_dir": local, "remote_dir": "/sync", "mode": "remote", "preserve_time": false});
    let preview = svc.dispatch_async(post("/api/sync/preview", sync_body())).await;
    assert_eq!(preview.status, 200, "{}", preview.payload);
    let run = svc.dispatch_async(post("/api/sync/run", sync_body())).await;
    assert_eq!(run.status, 200, "{}", run.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/sync/nested/file.txt", Default::default()).await.unwrap(), b"sync contents");

    session.mkdir("/text").await.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/text/legacy.txt", b"caf\xe9\r\n", Default::default()).await.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/text/binary.txt", b"caf\xe9\0binary", Default::default()).await.unwrap();
    let get = |suffix: &str| ApiEnvelope { method: "GET".into(), path: format!("/api/remote/edit?tab={id}&path=%2Ftext%2Flegacy.txt{suffix}"), body: json!({}) };
    let invalid = svc.dispatch_async(get("")).await;
    assert_eq!(invalid.status, 400, "{}", invalid.payload);
    let edit = svc.dispatch_async(get("&encoding=windows-1252")).await;
    assert_eq!(edit.status, 200, "{}", edit.payload);
    assert_eq!(edit.payload["content"], "café\r\n");
    assert_eq!(edit.payload["info"]["eol"], "crlf");
    let search = svc.dispatch_async(post("/api/remote/search", json!({"tab": id, "path": "/text", "pattern": "*.txt", "search_contents": true, "content_query": "café", "encoding": "windows-1252"}))).await;
    assert_eq!(search.status, 200, "{}", search.payload);
    assert_eq!(search.payload["matches"].as_array().unwrap().len(), 1);
    assert_eq!(search.payload["matches"][0]["name"], "legacy.txt");
    assert_eq!(search.payload["skipped"], 1);
    // Real server regression: same path changes after the conditional
    // read; the old ETag must not overwrite the competing contents.
    sshboss_proto::upload_bytes(session.as_ref(), "/text/legacy.txt", b"concurrent\r\n", Default::default()).await.unwrap();
    let stale = svc.dispatch_async(post("/api/remote/save", json!({"tab":id, "path":"/text/legacy.txt", "content":"stale", "base_etag": edit.payload["info"]["etag"]}))).await;
    assert_ne!(stale.status, 200, "{}", stale.payload);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/text/legacy.txt", Default::default()).await.unwrap(), b"concurrent\r\n");
    let reloaded = svc.dispatch_async(get("&encoding=windows-1252")).await;
    assert_eq!(reloaded.status, 200, "{}", reloaded.payload);
    let save = svc.dispatch_async(post("/api/remote/save", json!({"tab": id, "path": "/text/legacy.txt", "content": "naïve\n", "encoding": "windows-1252", "eol": "crlf", "base_etag": reloaded.payload["info"]["etag"]}))).await;
    assert_eq!(save.status, 200, "{}", save.payload);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/text/legacy.txt", Default::default()).await.unwrap(), b"na\xefve\r\n");
    let rejected = svc.dispatch_async(post("/api/remote/save", json!({"tab": id, "path": "/text/legacy.txt", "content": "snowman ☃", "encoding": "windows-1252", "base_etag": edit.payload["info"]["etag"]}))).await;
    assert_eq!(rejected.status, 400, "{}", rejected.payload);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/text/legacy.txt", Default::default()).await.unwrap(), b"na\xefve\r\n");

    session.mkdir("/utf16").await.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/utf16/bom.txt", b"\xff\xfeC\0a\0f\0\xe9\0\r\0\n\0", Default::default()).await.unwrap();
    let utf16 = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/edit?tab={id}&path=%2Futf16%2Fbom.txt&encoding=utf-16le"), body: json!({}) }).await;
    assert_eq!(utf16.status, 200, "{}", utf16.payload);
    assert_eq!(utf16.payload["content"], "Café\r\n");
    assert_eq!(utf16.payload["info"]["bom"], true);
    let utf16_search = svc.dispatch_async(post("/api/remote/search", json!({"tab": id, "path": "/utf16", "pattern": "*.txt", "search_contents": true, "content_query": "Café", "encoding": "utf-16le"}))).await;
    assert_eq!(utf16_search.status, 200, "{}", utf16_search.payload);
    assert_eq!(utf16_search.payload["matches"].as_array().unwrap().len(), 1);
    let utf16_save = svc.dispatch_async(post("/api/remote/save", json!({"tab": id, "path": "/utf16/bom.txt", "content": "ok\n", "encoding": "utf-16le", "eol": "crlf", "bom": true, "base_etag": utf16.payload["info"]["etag"]}))).await;
    assert_eq!(utf16_save.status, 200, "{}", utf16_save.payload);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/utf16/bom.txt", Default::default()).await.unwrap(), b"\xff\xfeo\0k\0\r\0\n\0");

    session.mkdir("/partial").await.unwrap();
    for (path, data) in [("/partial/a.txt", b"a".as_slice()), ("/partial/b.txt", b"b".as_slice()), ("/other.txt", b"other".as_slice())] {
        sshboss_proto::upload_bytes(session.as_ref(), path, data, Default::default()).await.unwrap();
    }
    let deleted = svc.dispatch_async(post("/api/remote/delete", json!({"tab": id, "names": ["other.txt", "partial"]}))).await;
    assert_eq!(deleted.status, 200, "{}", deleted.payload);
    assert_eq!(deleted.payload["deleted"], json!(["other.txt"]));
    assert_eq!(deleted.payload["failed"][0]["name"], "partial");
    assert!(deleted.payload["failed"][0]["error"].as_str().unwrap().contains("partially deleted"));
    assert!(session.stat("/partial/a.txt").await.unwrap().is_none());
    assert!(session.stat("/partial/b.txt").await.unwrap().is_some());
    assert!(session.stat("/partial").await.unwrap().is_some());
}

#[cfg(target_os = "linux")]
async fn exercise_webdav_ignored_if_match(svc: &CommanderService, id: u64, downloaded: &Path, session: &dyn RemoteSession) {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    // Even a server that ignores If-Match cannot silently splice a new
    // representation when it returns a different ETag with its range.
    sshboss_proto::upload_bytes(session, "/resume-ignore.txt", b"abcdefghij", Default::default()).await.unwrap();
    std::fs::write(downloaded.join("resume-ignore.txt.filepart"), b"abcd").unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-ignore.txt"], "resume": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    sshboss_proto::upload_bytes(session, "/resume-ignore.txt", b"abcdNEWxyz", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") {
            assert!(tasks[idx]["error"].as_str().unwrap_or_default().contains("ETag"));
            failed = true; break;
        }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("unconfirmed WebDAV representation was published"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("resume-ignore.txt").exists());
    assert_eq!(std::fs::read(downloaded.join("resume-ignore.txt.filepart")).unwrap(), b"abcd");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_webdav_gui_upload_download() {
    if std::env::var_os("SSHBOSS_LIVE_WEBDAV").is_none() { return; }
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-webdav-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local"); let downloaded = tmp.join("downloaded");
    std::fs::create_dir_all(&local).unwrap(); std::fs::create_dir_all(&downloaded).unwrap();
    let server = DavTestServer::start(DavServerConfig {
        get_delay: std::time::Duration::from_millis(5),
        delete_race: true,
        drop_next_get: "/resume-drop.bin".to_string(),
        bad_range: true,
        mkcol_responses: true,
        ignore_if_match: true,
        ..Default::default()
    })
    .await;
    let port = server.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    // Export a real GUI action log for independent XSD validation when
    // explicitly requested by CI. Never write it on ordinary test runs.
    if std::env::var_os("SSHBOSS_XML_LIVE_OUTPUT").is_some() {
        let mut prefs = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/preferences".into(), body: json!({}) }).payload["preferences"].clone();
        prefs["xml_log_enabled"] = json!(true);
        prefs["xml_log_path"] = json!("live-actions.xml");
        let saved = svc.dispatch(request("/api/preferences", json!({"action": "save", "preferences": prefs})));
        assert_eq!(saved.status, 200, "{}", saved.payload);
    }
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    Box::pin(exercise_remote_mkdir(&svc, id)).await;
    std::fs::write(local.join("upload.txt"), b"WebDAV roundtrip").unwrap();
    let upload = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["upload.txt"]}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    for index in 0..2 {
        if index == 1 {
            let download = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["upload.txt"]}))).await;
            assert_eq!(download.status, 200, "{}", download.payload);
        }
        let mut done = false;
        for _ in 0..500 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(index).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
            if tasks.get(index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV transfer failed: {tasks:?}"); }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(done, "WebDAV transfer timed out");
    }
    let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
    assert_eq!(list.status, 200, "{}", list.payload);
    assert!(list.payload["entries"].as_array().unwrap().iter().any(|e| e["name"] == "upload.txt"));
    assert_eq!(std::fs::read(downloaded.join("upload.txt")).unwrap(), b"WebDAV roundtrip");
    if let Some(path) = std::env::var_os("SSHBOSS_XML_LIVE_OUTPUT") {
        let log = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/logs/xml".into(), body: json!({}) });
        assert_eq!(log.status, 200, "{}", log.payload);
        let xml = log.payload["content"].as_str().expect("XML action log");
        assert!(xml.contains("<upload>") && xml.contains("<download>"), "live log must include both operations: {xml}");
        std::fs::write(path, xml).expect("write live XML schema sample");
    }
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    Box::pin(exercise_remote_delete(&svc, id)).await;
    Box::pin(exercise_webdav_local_trees(&svc, id, &local, &downloaded, session.as_ref())).await;
    Box::pin(exercise_webdav_remote_trees(&svc, id, session.as_ref())).await;
    Box::pin(exercise_webdav_upload_trees(&svc, id, &local, session.as_ref())).await;
    std::fs::write(local.join("other.txt"), b"must not replace").unwrap();
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.no_clobber = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let collision = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("other.txt"), "/upload.txt", &flags, &mut logger, None).await;
    assert!(collision.is_err());
    let remote_bytes = sshboss_proto::download_bytes(session.as_ref(), "/upload.txt", Default::default()).await.unwrap();
    assert_eq!(remote_bytes, b"WebDAV roundtrip");
    // Approval captures the ETag; replacing the destination while queued
    // must cause the conditional PUT to fail without changing its contents.
    let conflict_body = || json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["upload.txt"]});
    let conflict = svc.dispatch_async(request("/api/transfer/upload", conflict_body())).await;
    assert_eq!(conflict.status, 202, "{}", conflict.payload);
    let versions = conflict.payload["conflict_versions"].clone();
    assert!(versions["upload.txt"].as_str().is_some());
    svc.queue.pause();
    let race_index = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["upload.txt"], "overwrite": "overwrite", "conflict_versions": versions}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/upload.txt", b"changed after approval", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(race_index).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(race_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("conditional overwrite replaced a changed target"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed, "changed target must reject the overwrite");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/upload.txt", Default::default()).await.unwrap(), b"changed after approval");
    let conflict = svc.dispatch_async(request("/api/transfer/upload", conflict_body())).await;
    let versions = conflict.payload["conflict_versions"].clone();
    let success_index = svc.queue.snapshot().0.len();
    let approved = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["upload.txt"], "overwrite": "overwrite", "conflict_versions": versions}))).await;
    assert_eq!(approved.status, 200, "{}", approved.payload);
    let mut completed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(success_index).and_then(|t| t["status"].as_str()) == Some("Completed") { completed = true; break; }
        if tasks.get(success_index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("unchanged target overwrite failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(completed);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/upload.txt", Default::default()).await.unwrap(), b"WebDAV roundtrip");
    // A remote-to-local WebDAV move pins the source ETag for both GET
    // and DELETE, and publishes locally only with no-replace semantics.
    sshboss_proto::upload_bytes(session.as_ref(), "/move-success.txt", b"move payload", Default::default()).await.unwrap();
    let move_index = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/transfer/move", json!({"tab": id, "direction": "download", "local_dir": downloaded, "remote_dir": "/", "names": ["move-success.txt"], "resume": false}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut complete = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(move_index).and_then(|t| t["status"].as_str()) == Some("Completed") { complete = true; break; }
        if tasks.get(move_index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV move failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(complete);
    assert_eq!(std::fs::read(downloaded.join("move-success.txt")).unwrap(), b"move payload");
    assert!(session.stat("/move-success.txt").await.unwrap().is_none());
    // A successful-looking but incomplete GET must never publish a local
    // destination or delete the remote source during a move.
    for name in ["move-get-accepted.txt", "move-get-short.txt"] {
        let path = format!("/{name}");
        sshboss_proto::upload_bytes(session.as_ref(), &path, b"complete source", Default::default()).await.unwrap();
        let idx = svc.queue.snapshot().0.len();
        let moved = svc.dispatch_async(request("/api/transfer/move", json!({"tab": id, "direction": "download", "local_dir": downloaded, "remote_dir": "/", "names": [name]}))).await;
        assert_eq!(moved.status, 200, "{}", moved.payload);
        let mut failed = false;
        for _ in 0..500 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("incomplete GET completed the move"); }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(failed);
        assert!(!downloaded.join(name).exists());
        assert_eq!(session.stat(&path).await.unwrap().unwrap().size, b"complete source".len() as u64);
    }
    // Exercise cross-server moves against a second independent WebDAV server.
    let dest_server = DavTestServer::start(DavServerConfig {
        accepted_put: true,
        ..Default::default()
    })
    .await;
    let dest_port = dest_server.port();
    let dest_open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": dest_port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(dest_open.status, 200, "{}", dest_open.payload);
    let dest_id = dest_open.payload["tab"]["id"].as_u64().unwrap();
    let dest_session = svc.state.lock().unwrap().tabs.get(&dest_id).unwrap().remote.as_ref().unwrap().clone();
    sshboss_proto::upload_bytes(session.as_ref(), "/cross-success.txt", b"cross server", Default::default()).await.unwrap();
    let risk = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["cross-success.txt"], "operation": "move"}))).await;
    assert_eq!(risk.status, 409);
    assert_eq!(risk.payload["cross_move_risk"], true);
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["cross-success.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("cross-server move failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert!(session.stat("/cross-success.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(dest_session.as_ref(), "/cross-success.txt", Default::default()).await.unwrap(), b"cross server");
    sshboss_proto::upload_bytes(session.as_ref(), "/cross-copy-race.txt", b"original", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["cross-copy-race.txt"], "operation": "copy"}))).await;
    assert_eq!(copied.status, 200, "{}", copied.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/cross-copy-race.txt", b"changed source", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was copied"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(dest_session.stat("/cross-copy-race.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/cross-copy-race.txt", Default::default()).await.unwrap(), b"changed source");
    sshboss_proto::upload_bytes(session.as_ref(), "/cross-conflict.txt", b"source", Default::default()).await.unwrap();
    sshboss_proto::upload_bytes(dest_session.as_ref(), "/cross-conflict.txt", b"existing destination", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["cross-conflict.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("cross-server conflict was overwritten"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/cross-conflict.txt", Default::default()).await.unwrap(), b"source");
    assert_eq!(sshboss_proto::download_bytes(dest_session.as_ref(), "/cross-conflict.txt", Default::default()).await.unwrap(), b"existing destination");
    sshboss_proto::upload_bytes(session.as_ref(), "/cross-changed.txt", b"original", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["cross-changed.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200);
    sshboss_proto::upload_bytes(session.as_ref(), "/cross-changed.txt", b"changed", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was moved"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(dest_session.stat("/cross-changed.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/cross-changed.txt", Default::default()).await.unwrap(), b"changed");
    sshboss_proto::upload_bytes(session.as_ref(), "/move-delete-race.txt", b"original cross copy", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["move-delete-race.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200);
    let mut running_id = None;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if dest_session.stat("/move-delete-race.txt").await.unwrap().is_some() && tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Running") {
            running_id = tasks[idx]["id"].as_u64(); break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    // The fixture holds the conditional DELETE for 500 ms. Allow its
    // request to arrive after the destination becomes visible.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let cancelled = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": running_id.expect("conditional source deletion did not start")}))).await;
    assert_eq!(cancelled.status, 200);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { assert!(tasks[idx]["error"].as_str().unwrap_or("").contains("Move incomplete")); failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was deleted"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(dest_session.as_ref(), "/move-delete-race.txt", Default::default()).await.unwrap(), b"original cross copy");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/move-delete-race.txt", Default::default()).await.unwrap(), b"changed before conditional delete");
    // HTTP 202 does not confirm either a destination write or source
    // deletion; neither may be reported as a completed move.
    for name in ["cross-accepted.txt", "cross-delete-accepted.txt"] {
        sshboss_proto::upload_bytes(session.as_ref(), &format!("/{name}"), b"preserve source", Default::default()).await.unwrap();
        let idx = svc.queue.snapshot().0.len();
        let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": "/", "names": [name], "operation": "move", "accept_cross_move_risk": true}))).await;
        assert_eq!(moved.status, 200, "{}", moved.payload);
        let mut failed = false;
        for _ in 0..500 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("unconfirmed HTTP operation reported success"); }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(failed);
        assert_eq!(sshboss_proto::download_bytes(session.as_ref(), &format!("/{name}"), Default::default()).await.unwrap(), b"preserve source");
        if name == "cross-accepted.txt" { assert!(dest_session.stat(&format!("/{name}")).await.unwrap().is_none()); }
        else { assert_eq!(sshboss_proto::download_bytes(dest_session.as_ref(), &format!("/{name}"), Default::default()).await.unwrap(), b"preserve source"); }
    }
    drop(dest_server);
    // Same-session queued moves use the captured source ETag and an
    // atomic no-replace request against a different remote directory.
    session.mkdir("/archive").await.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/same-copy.txt", b"copy on server", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["same-copy.txt"]}))).await;
    assert_eq!(copied.status, 200, "{}", copied.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("same-session copy failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/same-copy.txt", Default::default()).await.unwrap(), b"copy on server");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/archive/same-copy.txt", Default::default()).await.unwrap(), b"copy on server");
    // Copying again cannot overwrite the existing destination.
    sshboss_proto::upload_bytes(session.as_ref(), "/same-copy.txt", b"changed source", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["same-copy.txt"]}))).await;
    assert_eq!(copied.status, 200);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("copy overwrote the destination"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/same-copy.txt", Default::default()).await.unwrap(), b"changed source");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/archive/same-copy.txt", Default::default()).await.unwrap(), b"copy on server");
    sshboss_proto::upload_bytes(session.as_ref(), "/remote-move.txt", b"move on server", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["remote-move.txt"], "operation": "move"}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("server move failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert!(session.stat("/remote-move.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/archive/remote-move.txt", Default::default()).await.unwrap(), b"move on server");
    sshboss_proto::upload_bytes(session.as_ref(), "/queued-race.txt", b"original", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["queued-race.txt"], "operation": "move"}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/queued-race.txt", b"changed source", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was moved"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(session.stat("/archive/queued-race.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/queued-race.txt", Default::default()).await.unwrap(), b"changed source");
    sshboss_proto::upload_bytes(session.as_ref(), "/queued-target.txt", b"original source", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["queued-target.txt"], "operation": "move"}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/archive/queued-target.txt", b"competing target", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("destination was overwritten"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/queued-target.txt", Default::default()).await.unwrap(), b"original source");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/archive/queued-target.txt", Default::default()).await.unwrap(), b"competing target");
    sshboss_proto::upload_bytes(session.as_ref(), "/queued-cancel.txt", b"cancel source", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["queued-cancel.txt"], "operation": "move"}))).await;
    assert_eq!(moved.status, 200);
    let task = svc.queue.snapshot().0[idx]["id"].as_u64().unwrap();
    let cancelled = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": task}))).await;
    assert_eq!(cancelled.status, 200);
    svc.queue.resume();
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/queued-cancel.txt", Default::default()).await.unwrap(), b"cancel source");
    assert!(session.stat("/archive/queued-cancel.txt").await.unwrap().is_none());
    // Directory moves require explicit acknowledgement because a
    // collection ETag need not describe every descendant.
    session.mkdir("/tree-to-move").await.unwrap();
    session.mkdir("/tree-to-move/nested").await.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/tree-to-move/nested/data.txt", b"nested", Default::default()).await.unwrap();
    let risk = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["tree-to-move"], "operation": "move"}))).await;
    assert_eq!(risk.status, 409);
    assert_eq!(risk.payload["directory_move_risk"], true);
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive", "names": ["tree-to-move"], "operation": "move", "accept_directory_move_risk": true}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    // The collection's ETag does not track nested content: the explicitly
    // acknowledged operation includes this concurrent descendant change.
    sshboss_proto::upload_bytes(session.as_ref(), "/tree-to-move/nested/data.txt", b"changed descendant", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV directory move failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert!(session.stat("/tree-to-move").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/archive/tree-to-move/nested/data.txt", Default::default()).await.unwrap(), b"changed descendant");
    let risk = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "archive", "new_name": "renamed-archive"}))).await;
    assert_eq!(risk.status, 409);
    assert_eq!(risk.payload["directory_move_risk"], true);
    let bad = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/archive/tree-to-move", "names": ["archive"], "operation": "move", "accept_directory_move_risk": true}))).await;
    assert_eq!(bad.status, 400);
    let renamed = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "archive", "new_name": "renamed-archive", "accept_directory_move_risk": true}))).await;
    assert_eq!(renamed.status, 200, "{}", renamed.payload);
    assert!(session.stat("/archive").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/renamed-archive/tree-to-move/nested/data.txt", Default::default()).await.unwrap(), b"changed descendant");
    // Same-session renames are conditional on the source ETag and never
    // replace a destination; failure after a lost response is ambiguous.
    sshboss_proto::upload_bytes(session.as_ref(), "/rename-old.txt", b"rename content", Default::default()).await.unwrap();
    let renamed = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "rename-old.txt", "new_name": "rename-new.txt"}))).await;
    assert_eq!(renamed.status, 200, "{}", renamed.payload);
    assert!(session.stat("/rename-old.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/rename-new.txt", Default::default()).await.unwrap(), b"rename content");
    sshboss_proto::upload_bytes(session.as_ref(), "/rename-dest.txt", b"keep destination", Default::default()).await.unwrap();
    let conflict = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "rename-new.txt", "new_name": "rename-dest.txt"}))).await;
    assert_ne!(conflict.status, 200);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/rename-new.txt", Default::default()).await.unwrap(), b"rename content");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/rename-dest.txt", Default::default()).await.unwrap(), b"keep destination");
    let tag = session.dav_get_etag("/rename-new.txt").await.unwrap().0.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/rename-new.txt", b"changed", Default::default()).await.unwrap();
    assert!(session.dav_move_if_match("/rename-new.txt", "/rename-race.txt", &tag, false).await.is_err());
    assert!(session.stat("/rename-race.txt").await.unwrap().is_none());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/rename-new.txt", Default::default()).await.unwrap(), b"changed");
    // MOVE must not follow redirects to a different source or treat
    // a multi-status response as an unambiguous success.
    sshboss_proto::upload_bytes(session.as_ref(), "/rename-redirect.txt", b"same bytes", Default::default()).await.unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/rename-other.txt", b"same bytes", Default::default()).await.unwrap();
    let redirect = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "rename-redirect.txt", "new_name": "rename-followed.txt"}))).await;
    assert_ne!(redirect.status, 200);
    assert!(session.stat("/rename-other.txt").await.unwrap().is_some());
    assert!(session.stat("/rename-followed.txt").await.unwrap().is_none());
    sshboss_proto::upload_bytes(session.as_ref(), "/rename-multistatus.txt", b"multi", Default::default()).await.unwrap();
    let multistatus = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "rename-multistatus.txt", "new_name": "rename-multi-result.txt"}))).await;
    assert_ne!(multistatus.status, 200);
    assert!(multistatus.payload["error"].as_str().unwrap_or("").contains("may have moved"));
    let invalid = svc.dispatch_async(request("/api/remote/rename", json!({"tab": id, "old_name": "rename-new.txt", "new_name": "../escape"}))).await;
    assert_eq!(invalid.status, 400);
    // A source changed after queueing fails conditional GET without a local publication.
    sshboss_proto::upload_bytes(session.as_ref(), "/move-before-get.txt", b"original", Default::default()).await.unwrap();
    svc.queue.pause();
    let changed_index = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/transfer/move", json!({"tab": id, "direction": "download", "local_dir": downloaded, "remote_dir": "/", "names": ["move-before-get.txt"]}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/move-before-get.txt", b"new source", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(changed_index).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(changed_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was moved"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("move-before-get.txt").exists());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/move-before-get.txt", Default::default()).await.unwrap(), b"new source");
    // A destination appearing after the move was queued must not be
    // replaced, and the remote source must not be deleted.
    sshboss_proto::upload_bytes(session.as_ref(), "/move-dest-race.txt", b"remote source", Default::default()).await.unwrap();
    svc.queue.pause();
    let dest_index = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/transfer/move", json!({"tab": id, "direction": "download", "local_dir": downloaded, "remote_dir": "/", "names": ["move-dest-race.txt"]}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    std::fs::write(downloaded.join("move-dest-race.txt"), b"concurrent local destination").unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(dest_index).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(dest_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("competing destination was overwritten"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(std::fs::read(downloaded.join("move-dest-race.txt")).unwrap(), b"concurrent local destination");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/move-dest-race.txt", Default::default()).await.unwrap(), b"remote source");
    // A source changed between publication and DELETE remains remote,
    // while the downloaded copy remains local and the task reports failure.
    sshboss_proto::upload_bytes(session.as_ref(), "/move-delete-race.txt", b"original copy", Default::default()).await.unwrap();
    let changed_index = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/transfer/move", json!({"tab": id, "direction": "download", "local_dir": downloaded, "remote_dir": "/", "names": ["move-delete-race.txt"]}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut running_id = None;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if downloaded.join("move-delete-race.txt").exists() && tasks.get(changed_index).and_then(|t| t["status"].as_str()) == Some("Running") {
            running_id = tasks[changed_index]["id"].as_u64(); break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancel = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": running_id.expect("conditional delete did not start")}))).await;
    assert_eq!(cancel.status, 200, "{}", cancel.payload);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(changed_index).and_then(|t| t["status"].as_str()) == Some("Failed") {
            assert!(tasks[changed_index]["error"].as_str().unwrap_or_default().contains("Move incomplete"));
            failed = true; break;
        }
        if tasks.get(changed_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was deleted"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(std::fs::read(downloaded.join("move-delete-race.txt")).unwrap(), b"original copy");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/move-delete-race.txt", Default::default()).await.unwrap(), b"changed before conditional delete");
    // Verified resume compares the entire existing partial to the same
    // ETag-pinned source before requesting the remaining range.
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-good.txt", b"abcdefghij", Default::default()).await.unwrap();
    std::fs::write(downloaded.join("resume-good.txt.filepart"), b"abcd").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-good.txt"], "resume": true}))).await;
    assert_eq!(resumed.status, 200, "{}", resumed.payload);
    let mut complete = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { complete = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("verified resume failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(complete);
    assert_eq!(std::fs::read(downloaded.join("resume-good.txt")).unwrap(), b"abcdefghij");
    assert_eq!(std::fs::read(downloaded.join("resume-good.txt.filepart")).unwrap(), b"abcd");
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-bad.txt", b"abcdefghij", Default::default()).await.unwrap();
    std::fs::write(downloaded.join("resume-bad.txt.filepart"), b"xxxx").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-bad.txt"], "resume": true}))).await;
    assert_eq!(resumed.status, 200, "{}", resumed.payload);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("mismatched partial was published"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("resume-bad.txt").exists());
    assert_eq!(std::fs::read(downloaded.join("resume-bad.txt.filepart")).unwrap(), b"xxxx");
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-race.txt", b"abcdefghij", Default::default()).await.unwrap();
    std::fs::write(downloaded.join("resume-race.txt.filepart"), b"abcd").unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-race.txt"], "resume": true}))).await;
    assert_eq!(resumed.status, 200, "{}", resumed.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-race.txt", b"abcdNEWxyz", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed source was resumed"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("resume-race.txt").exists());
    assert_eq!(std::fs::read(downloaded.join("resume-race.txt.filepart")).unwrap(), b"abcd");
    // A server that lies about the returned range cannot cause a splice.
    Box::pin(exercise_webdav_ignored_if_match(&svc, id, &downloaded, session.as_ref())).await;
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-wrong-range.txt", b"abcdefghij", Default::default()).await.unwrap();
    std::fs::write(downloaded.join("resume-wrong-range.txt.filepart"), b"abcd").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-wrong-range.txt"], "resume": true}))).await;
    assert_eq!(resumed.status, 200);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("invalid range was published"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("resume-wrong-range.txt").exists());
    assert_eq!(std::fs::read(downloaded.join("resume-wrong-range.txt.filepart")).unwrap(), b"abcd");
    // Full-length partials are still compared, and symlink partials are
    // rejected rather than followed or removed.
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-full.txt", b"complete", Default::default()).await.unwrap();
    std::fs::write(downloaded.join("resume-full.txt.filepart"), b"complete").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-full.txt"], "resume": true}))).await;
    assert_eq!(resumed.status, 200);
    let mut complete = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { complete = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("full-prefix resume failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(complete);
    assert_eq!(std::fs::read(downloaded.join("resume-full.txt")).unwrap(), b"complete");
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-link.txt", b"complete", Default::default()).await.unwrap();
    std::os::unix::fs::symlink(downloaded.join("resume-full.txt"), downloaded.join("resume-link.txt.filepart")).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-link.txt"], "resume": true}))).await;
    assert_eq!(resumed.status, 200);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("symlink partial was followed"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("resume-link.txt").exists());
    assert_eq!(std::fs::read(downloaded.join("resume-full.txt")).unwrap(), b"complete");
    // A network interruption creates a no-clobber checkpoint; retry
    // verifies it before reusing any bytes and leaves the checkpoint intact.
    let resume_data = vec![42u8; 256 * 1024];
    sshboss_proto::upload_bytes(session.as_ref(), "/resume-drop.bin", &resume_data, Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let first = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-drop.bin"], "resume": true}))).await;
    assert_eq!(first.status, 200, "{}", first.payload);
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("interrupted download unexpectedly completed"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!downloaded.join("resume-drop.bin").exists());
    let checkpoint = downloaded.join("resume-drop.bin.filepart");
    let partial = std::fs::read(&checkpoint).expect("network interruption did not save checkpoint");
    assert!(!partial.is_empty() && partial.len() < resume_data.len());
    let retry_index = svc.queue.snapshot().0.len();
    let retry = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["resume-drop.bin"], "resume": true}))).await;
    assert_eq!(retry.status, 200, "{}", retry.payload);
    let mut complete = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(retry_index).and_then(|t| t["status"].as_str()) == Some("Completed") { complete = true; break; }
        if tasks.get(retry_index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("checkpoint retry failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(complete);
    assert_eq!(std::fs::read(downloaded.join("resume-drop.bin")).unwrap(), resume_data);
    assert_eq!(std::fs::read(checkpoint).unwrap(), partial);
    // Queue a large WebDAV download and cancel it after the first chunk.
    std::fs::write(local.join("slow.bin"), vec![13u8; 4 * 1024 * 1024]).unwrap();
    let upload_index = svc.queue.snapshot().0.len();
    let large_upload = svc.dispatch_async(request("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["slow.bin"]}))).await;
    assert_eq!(large_upload.status, 200, "{}", large_upload.payload);
    let mut uploaded = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(upload_index).and_then(|t| t["status"].as_str()) == Some("Completed") { uploaded = true; break; }
        if tasks.get(upload_index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV upload failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(uploaded);
    let download_index = svc.queue.snapshot().0.len();
    let slow_download = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["slow.bin"]}))).await;
    assert_eq!(slow_download.status, 200);
    let mut task_id = None;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(download_index) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { task_id = task["id"].as_u64(); break; }
            assert_ne!(task["status"], "Completed", "download finished before cancellation");
            assert_ne!(task["status"], "Failed", "{tasks:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancelled = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": task_id.expect("download did not start")}))).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    let mut stopped = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(download_index).and_then(|t| t["status"].as_str()) == Some("Cancelled") { stopped = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped, "WebDAV cancellation was not observed");
    assert!(!downloaded.join("slow.bin").exists());
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")), "cancelled WebDAV download left an owned temporary file");
    assert!(session.stat("/upload.txt").await.unwrap().is_some());
    // Cancellation of a resumable download must not create a new partial.
    let resume_cancel_dir = downloaded.join("resume-cancel-dir");
    std::fs::create_dir_all(&resume_cancel_dir).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let resumed = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": resume_cancel_dir, "remote_dir": "/", "names": ["slow.bin"], "resume": true}))).await;
    assert_eq!(resumed.status, 200, "{}", resumed.payload);
    let mut task_id = None;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(idx) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { task_id = task["id"].as_u64(); break; }
            assert_ne!(task["status"], "Completed", "resumable download finished before cancellation");
            assert_ne!(task["status"], "Failed", "{tasks:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancel = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": task_id.expect("resumable download did not start")}))).await;
    assert_eq!(cancel.status, 200, "{}", cancel.payload);
    let mut stopped = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") { stopped = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped);
    assert!(!resume_cancel_dir.join("slow.bin").exists());
    assert!(!resume_cancel_dir.join("slow.bin.filepart").exists());
    assert!(!std::fs::read_dir(&resume_cancel_dir).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")));
    // An interrupted PUT must not deadlock the queue or report success.
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let callback_flag = Arc::clone(&cancel);
    let progress = move |_: u64, _: u64| callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut cancelling = sshboss_engine::transfer::TransferFlags::default();
    cancelling.no_clobber = true;
    cancelling.cancel_flag = Some(cancel);
    let result = tokio::time::timeout(std::time::Duration::from_secs(15), sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("slow.bin"), "/cancelled.bin", &cancelling, &mut logger, Some(&progress))).await.expect("cancelled PUT hung");
    assert!(result.is_err());
    assert!(session.stat("/upload.txt").await.unwrap().is_some());
    exercise_locked_webdav_upload_cleanup(&local).await;
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
async fn exercise_locked_webdav_upload_cleanup(local: &Path) {
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    for replacement in [false, true] {
        let server = DavTestServer::start(DavServerConfig {
            lock_staging: true,
            lock_replacement: replacement,
            ..Default::default()
        })
        .await;
        let port = server.port();
        let svc = CommanderService::new(local.join(format!("lock-config-{replacement}")), Arc::new(NativeLocalFs::new()));
        let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
        let opened = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
        assert_eq!(opened.status, 200, "{}", opened.payload);
        let id = opened.payload["tab"]["id"].as_u64().unwrap();
        let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
        let mut flags = sshboss_engine::transfer::TransferFlags::default(); flags.no_clobber = true;
        let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
        let input = local.join("lock-upload.bin");
        std::fs::write(&input, vec![67u8; 512 * 1024]).unwrap();
        if !replacement {
            // An UNLOCK token must never be forwarded through a redirect.
            let unlocked = session.dav_unlock("/unlock-redirect-source", Some("opaquelocktoken:private-test")).await;
            assert!(unlocked.is_err(), "UNLOCK redirect must not be followed");
            let state = server.state();
            assert_eq!(state["unlock_redirect_target_count"], 0, "UNLOCK leaked the token through a redirect");
            // A valid Lock-Token header is usable without waiting for a
            // stalled optional response body. XML-only servers still work.
            for (mode, path) in [("slow-body", "/lock-slow-body.bin"), ("xml-only", "/lock-xml-only.bin")] {
                server.set_next_stage_lock(mode);
                let result = tokio::time::timeout(std::time::Duration::from_secs(4), sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, path, &flags, &mut logger, None)).await.expect("staging LOCK waited for a stalled body");
                assert!(result.is_ok(), "{result:?}");
                assert_eq!(sshboss_proto::download_bytes(session.as_ref(), path, Default::default()).await.unwrap().len(), 512 * 1024);
            }
            let completed = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-success.bin", &flags, &mut logger, None).await;
            assert!(completed.is_ok(), "{completed:?}");
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/lock-success.bin", Default::default()).await.unwrap().len(), 512 * 1024);
            assert!(!session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")));
            let conflict = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-success.bin", &flags, &mut logger, None).await;
            assert!(conflict.is_err());
            assert!(!session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")));
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/lock-success.bin", Default::default()).await.unwrap().len(), 512 * 1024);
            // Approved overwrite publishes only if the destination's
            // original ETag still matches at the MOVE itself.
            sshboss_proto::upload_bytes(session.as_ref(), "/lock-overwrite-race.bin", b"approved original", Default::default()).await.unwrap();
            let old = session.dav_get_etag("/lock-overwrite-race.bin").await.unwrap().0.unwrap();
            let mut overwrite = sshboss_engine::transfer::TransferFlags::default();
            overwrite.overwrite_etag = Some(old);
            let raced = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-overwrite-race.bin", &overwrite, &mut logger, None).await;
            assert!(raced.is_err(), "changed destination was replaced");
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/lock-overwrite-race.bin", Default::default()).await.unwrap(), b"changed before MOVE");
            assert!(!session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")));
            sshboss_proto::upload_bytes(session.as_ref(), "/lock-overwrite.bin", b"original", Default::default()).await.unwrap();
            let tag = session.dav_get_etag("/lock-overwrite.bin").await.unwrap().0.unwrap();
            let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let set_cancel = Arc::clone(&cancel);
            let progress = move |_: u64, _: u64| set_cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            overwrite.overwrite_etag = Some(tag.clone());
            overwrite.cancel_flag = Some(cancel);
            let interrupted = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-overwrite.bin", &overwrite, &mut logger, Some(&progress)).await;
            assert!(interrupted.is_err());
            assert!(interrupted.unwrap_err().contains("Locked temporary resource removed"));
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/lock-overwrite.bin", Default::default()).await.unwrap(), b"original");
            overwrite.cancel_flag = None;
            let completed = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-overwrite.bin", &overwrite, &mut logger, None).await;
            assert!(completed.is_ok(), "{completed:?}");
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/lock-overwrite.bin", Default::default()).await.unwrap().len(), 512 * 1024);
            assert!(!session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")));
            for path in ["/lock-redirect.bin", "/lock-multistatus.bin"] {
                let result = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, path, &flags, &mut logger, None).await;
                assert!(result.is_err(), "ambiguous MOVE reported success");
                assert!(session.stat(path).await.unwrap().is_none());
                assert!(session.stat("/lock-other.bin").await.unwrap().is_none());
                assert!(!session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")));
            }
        }
        if !replacement {
            // A transient failure leaves the lock intact and is retried
            // when this session next attempts a staged upload.
            server.reject_next_stage_delete();
            let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let callback_flag = Arc::clone(&cancelled);
            let progress = move |_: u64, _: u64| callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            flags.cancel_flag = Some(cancelled);
            let error = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-retry-cancel.bin", &flags, &mut logger, Some(&progress)).await.unwrap_err();
            assert!(error.contains("will be retried"), "{error}");
            let stages: Vec<_> = session.list_dir("/").await.unwrap().into_iter().filter(|e| e.name.starts_with(".sshboss-lock-")).collect();
            assert_eq!(stages.len(), 1);
            let state = server.state();
            assert!(state["locks"].as_object().unwrap().contains_key(&format!("/{}", stages[0].name)), "failed cleanup must retain the lock: {state}");
            flags.cancel_flag = None;
            let next = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-retry-next.bin", &flags, &mut logger, None).await;
            assert!(next.is_ok(), "{next:?}");
            assert!(!session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")));
            let state = server.state();
            assert!(!state["locks"].as_object().unwrap().contains_key(&format!("/{}", stages[0].name)), "resolved stage should be unlocked: {state}");
            // The background retry also works without starting another
            // transfer in the session.
            server.reject_next_stage_delete();
            let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let callback_flag = Arc::clone(&cancelled);
            let progress = move |_: u64, _: u64| callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            flags.cancel_flag = Some(cancelled);
            let error = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-background-cancel.bin", &flags, &mut logger, Some(&progress)).await.unwrap_err();
            assert!(error.contains("will be retried"), "{error}");
            let mut removed = false;
            for _ in 0..100 {
                if !session.list_dir("/").await.unwrap().iter().any(|e| e.name.starts_with(".sshboss-lock-")) { removed = true; break; }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert!(removed, "background cleanup did not retry the locked stage");
            assert!(session.stat("/lock-background-cancel.bin").await.unwrap().is_none());
        }
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback_flag = Arc::clone(&cancelled);
        let progress = move |_: u64, _: u64| callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        flags.cancel_flag = Some(cancelled);
        let error = tokio::time::timeout(std::time::Duration::from_secs(15), sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-cancel.bin", &flags, &mut logger, Some(&progress))).await.expect("locked upload cancellation hung").unwrap_err();
        let stages: Vec<_> = session.list_dir("/").await.unwrap().into_iter().filter(|e| e.name.starts_with(".sshboss-lock-")).collect();
        assert!(session.stat("/lock-cancel.bin").await.unwrap().is_none());
        if replacement {
            assert!(error.contains("was not removed"), "{error}");
            assert_eq!(stages.len(), 1);
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), &format!("/{}", stages[0].name), Default::default()).await.unwrap(), b"replacement by another actor");
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), &format!("/{}", stages[0].name), Default::default()).await.unwrap(), b"replacement by another actor", "background retry removed a replacement");
            flags.cancel_flag = None;
            let next = sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-replacement-next.bin", &flags, &mut logger, None).await;
            assert!(next.is_ok(), "{next:?}");
            assert_eq!(sshboss_proto::download_bytes(session.as_ref(), &format!("/{}", stages[0].name), Default::default()).await.unwrap(), b"replacement by another actor", "retry removed another actor's replacement");
        } else {
            assert!(error.contains("Locked temporary resource removed"), "{error}");
            assert!(stages.is_empty(), "owned locked stage was not cleaned");
        }
        if !replacement {
            // If the server never supplies a usable token, fail within the
            // body deadline and never attempt path-only cleanup.
            server.set_next_stage_lock("slow-no-header");
            flags.cancel_flag = None;
            let result = tokio::time::timeout(std::time::Duration::from_secs(4), sshboss_engine::transfer::upload_single_file(session.as_ref(), &input, "/lock-no-token.bin", &flags, &mut logger, None)).await.expect("missing token response hung").unwrap_err();
            assert!(result.contains("no usable token"), "{result}");
            assert!(session.stat("/lock-no-token.bin").await.unwrap().is_none());
            let stages: Vec<_> = session.list_dir("/").await.unwrap().into_iter().filter(|e| e.name.starts_with(".sshboss-lock-")).collect();
            assert_eq!(stages.len(), 1, "unconfirmed token must not trigger pathname deletion");
            // A server can also create the lock but never send headers.
            // Honor the connection timeout and leave that unknown stage
            // untouched rather than guessing ownership from its pathname.
            server.set_next_stage_lock("slow-headers");
            let dav = sshboss_proto::webdav::WebDavSession::connect(sshboss_proto::webdav::WebDavConnectConfig {
                scheme: sshboss_types::ProtocolScheme::Dav,
                host: "127.0.0.1".into(), port,
                username: Some("testuser".into()), password: Some(zeroize::Zeroizing::new("testpass".into())),
                timeout: std::time::Duration::from_secs(1), ..Default::default()
            }, None, 0).await.unwrap();
            let result = tokio::time::timeout(std::time::Duration::from_secs(4), sshboss_engine::transfer::upload_single_file(&dav, &input, "/lock-no-headers.bin", &flags, &mut logger, None)).await.expect("staging LOCK did not honor its timeout").unwrap_err();
            assert!(result.contains("LOCK timed out"), "{result}");
            assert!(session.stat("/lock-no-headers.bin").await.unwrap().is_none());
            let stages: Vec<_> = session.list_dir("/").await.unwrap().into_iter().filter(|e| e.name.starts_with(".sshboss-lock-")).collect();
            assert_eq!(stages.len(), 2, "unknown lock token must not cause pathname deletion");
        }
        drop(server);
    }
}

/// A real machine's readings through an authenticated exec channel. The
/// parsers had only recorded text; here the fixture's exec channel runs
/// the probe in a real shell on this host, and the snapshot is compared
/// with the same files and commands read directly (audit 8d1cbc6, G4).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_monitor_reads_this_machine_through_the_exec_channel() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP").is_none() { return; }
    use std::process::Command;
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-monitor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote"); let local = tmp.join("local");
    for p in [&remote, &local] { std::fs::create_dir_all(p).unwrap(); }
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        write_delay: std::time::Duration::from_millis(10),
        read_delay: std::time::Duration::from_millis(5),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 409, "{}", open.payload);
    let challenge = &open.payload["challenge"];
    let id = challenge["tab"].as_u64().unwrap();
    let fingerprint = challenge["fingerprint"].as_str().unwrap().to_string();
    let connected = svc.dispatch_async(request("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);
    let sample = svc.dispatch_async(request("/api/monitor/sample", json!({"tabs": [id]}))).await;
    assert_eq!(sample.status, 200, "{}", sample.payload);
    let reading = &sample.payload["samples"][0];
    assert_eq!(reading["status"], "ok", "{}", sample.payload);
    assert!(reading["error"].as_str().unwrap_or("").is_empty(), "{}", sample.payload);
    let snapshot = &reading["snapshot"];
    // The same files the fixture's shell read for the probe, read directly.
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    let mem_total_kib: u64 = meminfo.lines().find_map(|l| l.strip_prefix("MemTotal:"))
        .map(|rest| rest.trim().trim_end_matches(" kB").trim().parse().unwrap()).unwrap();
    assert_eq!(snapshot["memory"]["total_bytes"].as_u64(), Some(mem_total_kib * 1024), "MemTotal through the channel");
    let stat = std::fs::read_to_string("/proc/stat").unwrap();
    let cpus = stat.lines().filter(|l| l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit)).count() as u64;
    assert_eq!(snapshot["cpu"]["logical_count"].as_u64(), Some(cpus), "/proc/stat through the channel");
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    assert_eq!(snapshot["hostname"].as_str(), Some(hostname.trim()));
    let uptime: f64 = std::fs::read_to_string("/proc/uptime").unwrap().split_whitespace().next().unwrap().parse().unwrap();
    let reported = snapshot["uptime_seconds"].as_f64().unwrap();
    assert!(reported > 0.0 && reported <= uptime + 1.0, "uptime {reported} against /proc/uptime {uptime}");
    if Command::new("lscpu").arg("-p=CPU").output().is_ok_and(|o| o.status.success()) {
        assert!(!snapshot["cpu"]["model"].as_str().unwrap_or("").is_empty(), "lscpu's model name reached the snapshot: {}", snapshot["cpu"]);
    }
    // The root file system as `df -Pk /` names it. The snapshot drops pseudo
    // filesystems by the parser's own list, which this case does not copy:
    // the size is compared where the root is a /dev device and skipped,
    // saying so, anywhere else.
    let df = Command::new("df").args(["-Pk", "/"]).output().unwrap();
    let df_line = String::from_utf8_lossy(&df.stdout).lines().nth(1).expect("df -Pk / printed one line").to_string();
    let df_fields: Vec<&str> = df_line.split_whitespace().collect();
    if df_fields[0].starts_with("/dev/") {
        let total_bytes: u64 = df_fields[1].parse::<u64>().unwrap() * 1024;
        let root = snapshot["disks"].as_array().unwrap().iter().find(|d| d["mount"] == "/")
            .unwrap_or_else(|| panic!("the snapshot lists no root mount: {}", snapshot["disks"]));
        assert_eq!(root["total_bytes"].as_u64(), Some(total_bytes), "df -Pk / through the channel");
    } else {
        eprintln!("the root file system is {}, not a /dev device; its size is not compared", df_fields[0]);
    }
    assert!(reading["latency_ms"].as_u64().unwrap() < 60_000, "{}", reading);
    let _ = std::fs::remove_dir_all(tmp);
}

/// A session carried through a real SOCKS5 proxy and a real HTTP CONNECT
/// proxy, each checking its credential end to end. The upstream suite's
/// `TestProxyServer.py` speaks both (RFC 1928 with RFC 1929 credentials,
/// Basic auth on CONNECT), prints `AUTH`, `CONNECT host:port` and
/// `REJECT wrong-password`, and closes on a bad credential; it was checked
/// against curl before this case was written (200 through the right
/// credential, exits 97 and 56 on the wrong one). The dialler's own cases
/// prove the handshake, the no-downgrade rule and that a failed proxy
/// never falls back to a direct connection; this is the half they cannot
/// produce - a server that refuses (audit b09a993, H1). Since audit
/// 376d5f5 (O5) the case is portable - the fixtures run under the
/// interpreter `python3()` names and no `cfg` holds it back - and the
/// Windows job sets the gate with paramiko installed; its first Windows
/// run is master's Windows job on that merge.
#[tokio::test]
async fn live_proxy_sessions_are_carried_through_socks5_and_http_connect() {
    if std::env::var_os("SSHBOSS_LIVE_PROXY").is_none() { return; }
    use sshboss_test_support::{
        ProxyKind, ProxyServerConfig, ProxyTestServer, SftpServerConfig, SftpTestServer,
    };
    async fn open_through(svc: &CommanderService, method: &str, proxy_port: u16, ssh_port: u16, password: &str) -> ApiReply {
        svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({
            "name": format!("proxied-{method}"),
            "session": {
                "protocol": "sftp", "host": "127.0.0.1", "port": ssh_port, "username": "testuser", "password": "testpass",
                "proxy_method": method, "proxy_host": "127.0.0.1", "proxy_port": proxy_port,
                "proxy_username": "proxyuser", "proxy_password": password, "proxy_localhost": true
            }
        })}).await
    }
    let tmp = std::env::temp_dir().join(format!("sshboss-live-proxy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    let _sftp = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let ssh_port = _sftp.port();
    let socks = ProxyTestServer::start(ProxyServerConfig {
        kind: ProxyKind::Socks5,
        credentials: "proxyuser:proxypass".to_string(),
        ..Default::default()
    })
    .await;
    let socks_port = socks.port();
    let http = ProxyTestServer::start(ProxyServerConfig {
        kind: ProxyKind::Http,
        credentials: "proxyuser:proxypass".to_string(),
        ..Default::default()
    })
    .await;
    let http_port = http.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    for (method, proxy_port, proxy) in [("socks5", socks_port, &socks), ("http", http_port, &http)] {
        // A wrong proxy credential is refused by the proxy itself: no
        // tunnel is ever opened, so the SSH host key is never seen and
        // the open fails as a connection failure, not as a challenge.
        let refused = open_through(&svc, method, proxy_port, ssh_port, "wrongpass").await;
        assert_eq!(refused.status, 400, "{method}: {}", refused.payload);
        let lines = proxy.wait_for_report("REJECT wrong-password", std::time::Duration::from_secs(15)).await;
        assert!(lines.iter().any(|l| l == "REJECT wrong-password"), "{method}: no rejection reported: {lines:?}");
        assert!(!lines.iter().any(|l| l.starts_with("CONNECT ")), "{method}: a wrong credential still opened a tunnel: {lines:?}");
        // The right credential: the proxy authenticates, opens its tunnel
        // to the SSH port, and the SSH handshake behind it reaches the
        // host-key challenge and then a connected, listing tab.
        let open = open_through(&svc, method, proxy_port, ssh_port, "proxypass").await;
        assert_eq!(open.status, 409, "{method}: {}", open.payload);
        let id = open.payload["challenge"]["tab"].as_u64().unwrap();
        let fingerprint = open.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
        let lines = proxy.wait_for_report("CONNECT ", std::time::Duration::from_secs(15)).await;
        assert!(lines.iter().any(|l| l == "AUTH proxyuser"), "{method}: {lines:?}");
        let target = format!("CONNECT 127.0.0.1:{ssh_port}");
        assert_eq!(lines.last().map(String::as_str), Some(target.as_str()), "{method}: {lines:?}");
        let connected = svc.dispatch_async(request("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
        assert_eq!(connected.status, 200, "{method}: {}", connected.payload);
        let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
        assert_eq!(list.status, 200, "{method}: {}", list.payload);
        assert!(list.payload["entries"].is_array(), "{method}: {}", list.payload);
    }
    let _ = std::fs::remove_dir_all(tmp);
}

/// A session carried through a real SOCKS4 proxy in both of its forms,
/// each checking its credential end to end. The upstream suite's
/// `TestProxyServer.py` speaks the classic request (VN 4, CD 1, port,
/// IPv4 address, `userid\0`) and the SOCKS4a form (`0.0.0.1`, then the
/// domain after the userid), answers CD 90 or 91 in an eight-byte reply
/// as a client reads it, and reports `AUTH <userid>`,
/// `CONNECT <name>:<port>` with the name as the client sent it, and
/// `REJECT wrong-userid` without a tunnel; it was checked against curl's
/// own `--socks4` and `--socks4a` before this case was written (a real
/// request through each, exit 97 on a wrong userid). A tab whose host
/// is a name leaves the resolving to the proxy and goes out as SOCKS4a;
/// one whose host is an address goes out as plain SOCKS4 - the proxy's
/// report tells the two apart (`localhost` against `127.0.0.1`). The
/// dialer's own cases cover the handshake and the no-fallback rule; this
/// is the half they cannot produce - a server that refuses (audit
/// 49700ea, L2). Portable since audit 376d5f5 (O5), like its SOCKS5
/// and HTTP twin: the Windows job sets the gate with paramiko installed.
#[tokio::test]
async fn live_proxy_sessions_are_carried_through_socks4_and_socks4a() {
    if std::env::var_os("SSHBOSS_LIVE_PROXY").is_none() { return; }
    use sshboss_test_support::{
        ProxyKind, ProxyServerConfig, ProxyTestServer, SftpServerConfig, SftpTestServer,
    };
    let tmp = std::env::temp_dir().join(format!("sshboss-live-proxy4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    let _sftp = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let ssh_port = _sftp.port();
    let socks = ProxyTestServer::start(ProxyServerConfig {
        kind: ProxyKind::Socks4,
        credentials: "proxyuser".to_string(),
        ..Default::default()
    })
    .await;
    let socks_port = socks.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    // (the tab's host, the name the proxy's report must show)
    for (host, reported) in [("localhost", "localhost"), ("127.0.0.1", "127.0.0.1")] {
        let open_through = |host: &str, username: &str| request("/api/tabs/open", json!({
            "name": format!("proxied-socks4-{host}"),
            "session": {
                "protocol": "sftp", "host": host, "port": ssh_port, "username": "testuser", "password": "testpass",
                "proxy_method": "socks4", "proxy_host": "127.0.0.1", "proxy_port": socks_port,
                "proxy_username": username, "proxy_password": "unused", "proxy_localhost": true
            }
        }));
        // A wrong userid is refused by the proxy itself (CD 91): no tunnel
        // is ever opened, so the SSH host key is never seen and the open
        // fails as a connection failure, not as a challenge.
        let refused = svc.dispatch_async(open_through(host, "intruder")).await;
        assert_eq!(refused.status, 400, "{host}: {}", refused.payload);
        let lines = socks.wait_for_report("REJECT wrong-userid", std::time::Duration::from_secs(15)).await;
        assert!(lines.iter().any(|l| l == "REJECT wrong-userid"), "{host}: no rejection reported: {lines:?}");
        // A tunnel for the wrong userid would show as the proxy
        // authenticating it; a tab opened earlier may dial again on its
        // own account (the proxy then reports that tab's userid and
        // target), and those lines are not this request's.
        assert!(!lines.iter().any(|l| l == "AUTH intruder"), "{host}: the wrong userid was authenticated: {lines:?}");
        let target = format!("CONNECT {host}:{ssh_port}");
        assert!(!lines.iter().any(|l| l == &target), "{host}: a wrong userid still opened a tunnel: {lines:?}");
        // The right userid: the proxy answers CD 90, opens its tunnel to
        // the SSH port, and the SSH handshake behind it reaches the
        // host-key challenge and then a connected, listing tab.
        let open = svc.dispatch_async(open_through(host, "proxyuser")).await;
        assert_eq!(open.status, 409, "{host}: {}", open.payload);
        let id = open.payload["challenge"]["tab"].as_u64().unwrap();
        let fingerprint = open.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
        let lines = socks.wait_for_report("CONNECT ", std::time::Duration::from_secs(15)).await;
        assert!(lines.iter().any(|l| l == "AUTH proxyuser"), "{host}: {lines:?}");
        let target = format!("CONNECT {reported}:{ssh_port}");
        assert_eq!(lines.last().map(String::as_str), Some(target.as_str()), "{host}: {lines:?}");
        let connected = svc.dispatch_async(request("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
        assert_eq!(connected.status, 200, "{host}: {}", connected.payload);
        let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
        assert_eq!(list.status, 200, "{host}: {}", list.payload);
        assert!(list.payload["entries"].is_array(), "{host}: {}", list.payload);
    }
    let _ = std::fs::remove_dir_all(tmp);
}

/// A directory copied over an SCP tab in one `scp -r` stream each way,
/// against the real OpenSSH `scp` in both roles - the upstream suite's
/// `TestSftpServer.py` execs the binary for `scp -f` and `scp -t` as real
/// subprocesses, so the tab's remote directory is the fixture root's own
/// absolute path on this host, and under `SSHBOSS_TEST_EXEC_LOG` it
/// reports every exec, which is how this case tells the stream from the
/// listing walk: one `find` and one `scp -r -f` for the download, one
/// `scp -r -t` and no `mkdir` for the upload. Nested directories, a
/// file spanning several chunks and the `-p` time records land. A
/// local symbolic link refuses the upload
/// before a byte moves; a remote one keeps the download on the walk,
/// which refuses it in its own words (`scp -r` would follow it
/// silently). And straight against the session: a directory record the
/// sink refuses - its name is taken by a file - makes the real source
/// skip the whole subtree and go on with the rest; an upload into an
/// existing destination is refused before it starts, since the peer's
/// sink would replace what it finds (audit 49700ea, L1).

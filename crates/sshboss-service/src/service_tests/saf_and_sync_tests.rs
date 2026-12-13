//! Domain integration tests for `CommanderService`.

use super::*;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_queued_delete_survives_a_server_dropping_mid_delete() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP").is_none() { return; }
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-drop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    let tree = remote.join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    for (name, body) in [("a.txt", "a"), ("b.txt", "b"), ("c.txt", "c"), ("sub/d.txt", "d")] {
        std::fs::write(tree.join(name), body).unwrap();
    }
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        drop_after_remove: 2,
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"name": "drop", "session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 409, "{}", open.payload);
    let id = open.payload["challenge"]["tab"].as_u64().unwrap();
    let fingerprint = open.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
    let connected = svc.dispatch_async(request("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);
    let reply = svc.dispatch_async(request("/api/remote/delete", json!({"tab": id, "names": ["tree"], "recursive": true}))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["queued"], json!(["tree"]), "{}", reply.payload);
    let task_id = reply.payload["task_ids"][0].as_u64().expect("the queued delete names its row");
    // The server goes away on the second removal; whether the client saw
    // that removal's reply is a race, so the count is one or two.
    let failed = wait_for_task(&svc, "Failed").await;
    assert_eq!(failed["direction"], "delete", "{failed}");
    let removed = failed["delete_removed"].as_u64().unwrap_or(0);
    assert!((1..=2).contains(&removed), "a.txt at least, b.txt at most: {failed}");
    let error = failed["error"].as_str().unwrap_or("");
    assert!(error.contains("entries already deleted") && error.contains("retrying continues"), "{error}");
    assert!(failed["retry_blocked_reason"].is_null(), "a stopped delete is retryable: {failed}");
    assert!(!tree.join("a.txt").exists(), "the first removal is not rolled back");
    assert!(tree.join("c.txt").exists() && tree.join("sub").join("d.txt").exists(), "the rest of the tree stays on the server");
    assert!(tree.is_dir(), "the tree itself stays");
    // The tab's connection died with the server's. The reconnect re-binds
    // the tab's queued deletes to the new session, so the retry runs on a
    // live connection and finishes the job.
    let reconnected = svc.dispatch_async(request("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_eq!(reconnected.status, 200, "{}", reconnected.payload);
    assert!(svc.queue.retry(task_id));
    let done = wait_for_task(&svc, "Completed").await;
    let rest = done["delete_removed"].as_u64().unwrap_or(0);
    // Six entries leave the server in all (a, b, c, d, sub, tree), but the
    // removal the drop landed on is one the client never saw acknowledged.
    assert!((5..=6).contains(&(removed + rest)), "five or six removals counted between the two attempts: {failed} {done}");
    assert!(!tree.exists(), "the retry removed the tree");
    let _ = std::fs::remove_dir_all(tmp);
}

/// The same drop over FTP's control connection, which the fixture ends
/// after its second removal (`SSHBOSS_TEST_FTP_DROP_AFTER_DELE`) without
/// answering it: the queued delete fails having counted one removal while
/// two files are gone, the partial tree stays, and a retry before the
/// reconnect fails again on the dead control connection. The reconnect
/// re-binds the job (audit ed3ed0c, J2), and the retry removes the rest
/// and the tree - four more removals, five of the six ever acknowledged,
/// since the one the drop landed on was executed by the server but never
/// answered.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_ftp_queued_delete_survives_a_server_dropping_mid_delete() {
    if std::env::var_os("SSHBOSS_LIVE_FTP").is_none() { return; }
    use sshboss_test_support::{FtpServerConfig, FtpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-ftp-drop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    let tree = remote.join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    for (name, body) in [("a.txt", "a"), ("b.txt", "b"), ("c.txt", "c"), ("sub/d.txt", "d")] {
        std::fs::write(tree.join(name), body).unwrap();
    }
    let _server = FtpTestServer::start(FtpServerConfig {
        root: remote.clone(),
        drop_after_dele: 2,
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let local = tmp.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "ftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local.to_string_lossy(), "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let reply = svc.dispatch_async(request("/api/remote/delete", json!({"tab": id, "names": ["tree"], "recursive": true}))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["queued"], json!(["tree"]), "{}", reply.payload);
    let task_id = reply.payload["task_ids"][0].as_u64().expect("the queued delete names its row");
    // The server removes the second file and then ends the control
    // connection without answering it, so the client counted exactly the
    // first one - whichever two of the three the listing named first are
    // gone, and the third is still there.
    let failed = wait_for_task(&svc, "Failed").await;
    assert_eq!(failed["direction"], "delete", "{failed}");
    assert_eq!(failed["delete_removed"].as_u64().unwrap_or(0), 1, "one acknowledged removal before the drop: {failed}");
    assert!(failed["retry_blocked_reason"].is_null(), "a stopped delete is retryable: {failed}");
    let files_left = ["a.txt", "b.txt", "c.txt"].iter().filter(|name| tree.join(name).exists()).count();
    assert_eq!(files_left, 1, "two files are gone - the first acknowledged, the second executed but never answered - and one stays: {failed}");
    assert!(tree.join("sub").join("d.txt").exists() && tree.is_dir(), "the rest of the tree stays on the server");
    // The control: a retry before the reconnect runs on the dead control
    // connection.
    assert!(svc.queue.retry(task_id));
    wait_for_task(&svc, "Failed").await;
    assert_eq!(["a.txt", "b.txt", "c.txt"].iter().filter(|name| tree.join(name).exists()).count(), 1, "the retry on the dead connection removed nothing");
    let reconnected = svc.dispatch_async(request("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_eq!(reconnected.status, 200, "{}", reconnected.payload);
    assert!(svc.queue.retry(task_id));
    let done = wait_for_task(&svc, "Completed").await;
    let rest = done["delete_removed"].as_u64().unwrap_or(0);
    // The server executed the removal the drop landed on, so four entries
    // remain for the retry; five of the six are ever acknowledged.
    assert_eq!(rest, 4, "the rest of the tree in four removals: {failed} {done}");
    assert!(!tree.exists(), "the retry removed the tree");
    let _ = std::fs::remove_dir_all(tmp);
}

/// WebDAV opens a connection per request, so a server dropping one in
/// the middle of a queued tree delete needs no reconnect before the
/// retry. The fixture breaks the connection on the DELETE of one member
/// (`SSHBOSS_TEST_DROP_DELETE`) without removing it: the queued delete
/// fails having counted the member before it, and the retry alone - on
/// the same session, never reconnected - removes the rest and the
/// collection. The FTP and SFTP cases above need the tab back first;
/// this one is the contrast that says which protocols do.
#[tokio::test]
async fn live_webdav_queued_delete_retries_on_the_same_session() {
    if std::env::var_os("SSHBOSS_LIVE_WEBDAV").is_none() { return; }
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    let _server = DavTestServer::start(DavServerConfig {
        drop_delete: "/partial/b.txt".to_string(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    session.mkdir("/partial").await.unwrap();
    session.mkdir("/partial/sub").await.unwrap();
    for (path, data) in [("/partial/a.txt", b"a".as_slice()), ("/partial/b.txt", b"b".as_slice()), ("/partial/sub/d.txt", b"d".as_slice())] {
        sshboss_proto::upload_bytes(session.as_ref(), path, data, Default::default()).await.unwrap();
    }
    let reply = svc.dispatch_async(request("/api/remote/delete", json!({"tab": id, "names": ["partial"], "recursive": true}))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["queued"], json!(["partial"]), "{}", reply.payload);
    let task_id = reply.payload["task_ids"][0].as_u64().expect("the queued delete names its row");
    // a.txt went; the connection broke on b.txt's DELETE before anything
    // was removed, and nothing after it was attempted.
    let failed = wait_for_task(&svc, "Failed").await;
    assert_eq!(failed["direction"], "delete", "{failed}");
    assert_eq!(failed["delete_removed"].as_u64().unwrap_or(0), 1, "{failed}");
    assert!(failed["retry_blocked_reason"].is_null(), "a stopped delete is retryable: {failed}");
    assert!(session.stat("/partial/a.txt").await.unwrap().is_none());
    assert!(session.stat("/partial/b.txt").await.unwrap().is_some() && session.stat("/partial/sub/d.txt").await.unwrap().is_some());
    // No reconnect: the tab's session is the one that failed, and the
    // retry opens its own connections.
    assert!(svc.queue.retry(task_id));
    let done = wait_for_task(&svc, "Completed").await;
    assert_eq!(done["delete_removed"].as_u64().unwrap_or(0), 4, "b.txt, d.txt, sub and partial: {done}");
    assert!(session.stat("/partial").await.unwrap().is_none(), "the retry removed the collection");
    assert!(Arc::ptr_eq(&session, svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap()), "the tab was never reconnected");
}

/// S3 is per-request like WebDAV, over a signed TLS loopback: the fixture
/// shuts the connection down on the first successful DELETE of a marked
/// key (`SSHBOSS_TEST_DROP_DELETE`), after the store removed the object
/// and before a byte of the reply - so the client counted the removal
/// before it while two objects are gone. The queued delete fails with one
/// removal counted, and the retry alone - on the same session, never
/// reconnected - removes the rest and the folder marker. The fixture was
/// run here against a signed client before the case was written against
/// it: PUT, PUT, the dropped DELETE, a 204 the second time, and a 404 for
/// the object the drop took.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_s3_queued_delete_retries_on_the_same_session() {
    if std::env::var_os("SSHBOSS_LIVE_S3").is_none() { return; }
    use sshboss_test_support::{S3ServerConfig, S3TestServer};
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    let _server = S3TestServer::start(S3ServerConfig {
        seed_photos: true,
        drop_delete: "/photos/partial/b.txt".to_string(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let ca_file = _server.write_ca_cert(tmp.path());
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "s3_access_key": "AKIDTEST", "s3_secret_key": "testsecret42", "s3_region": "us-east-1", "tls_ca_file": ca_file, "local_dir": local.to_string_lossy(), "initial_dir": "/photos"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    session.mkdir("/photos/partial").await.unwrap();
    for (path, data) in [("/photos/partial/a.txt", b"a".as_slice()), ("/photos/partial/b.txt", b"b".as_slice()), ("/photos/partial/c.txt", b"c".as_slice())] {
        sshboss_proto::upload_bytes(session.as_ref(), path, data, Default::default()).await.unwrap();
    }
    let reply = svc.dispatch_async(request("/api/remote/delete", json!({"tab": id, "remote_dir": "/photos", "names": ["partial"], "recursive": true}))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["queued"], json!(["partial"]), "{}", reply.payload);
    let task_id = reply.payload["task_ids"][0].as_u64().expect("the queued delete names its row");
    // a.txt's answer arrived and was counted; b.txt was removed and its
    // answer never came; c.txt was not attempted.
    let failed = wait_for_task(&svc, "Failed").await;
    assert_eq!(failed["direction"], "delete", "{failed}");
    assert_eq!(failed["delete_removed"].as_u64().unwrap_or(0), 1, "{failed}");
    assert!(failed["retry_blocked_reason"].is_null(), "a stopped delete is retryable: {failed}");
    assert!(session.stat("/photos/partial/a.txt").await.unwrap().is_none());
    assert!(session.stat("/photos/partial/b.txt").await.unwrap().is_none(), "the object the drop took is gone from the store");
    assert!(session.stat("/photos/partial/c.txt").await.unwrap().is_some());
    // No reconnect: the tab's session is the one that failed, and the
    // retry signs its own requests over its own connections.
    assert!(svc.queue.retry(task_id));
    let done = wait_for_task(&svc, "Completed").await;
    assert_eq!(done["delete_removed"].as_u64().unwrap_or(0), 2, "c.txt and the folder marker: {done}");
    assert!(session.stat("/photos/partial").await.unwrap().is_none(), "the retry removed the folder");
    assert!(Arc::ptr_eq(&session, svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap()), "the tab was never reconnected");
}

#[test]
fn a_synchronize_acknowledgement_follows_the_guards_scheme_list() {
    for scheme in [ProtocolScheme::Local, ProtocolScheme::Dav, ProtocolScheme::Webdav, ProtocolScheme::S3] {
        let (sftp, ftp) = CommanderService::staged_publish_acknowledgement(&json!({}), scheme).expect("no acknowledgement needed");
        assert!(!sftp && !ftp, "{scheme:?}");
    }
    for scheme in [ProtocolScheme::Sftp, ProtocolScheme::Scp, ProtocolScheme::Ssh, ProtocolScheme::Ftp, ProtocolScheme::Ftps, ProtocolScheme::Ftpes] {
        let refused = match CommanderService::staged_publish_acknowledgement(&json!({}), scheme) {
            Err(reply) => reply,
            Ok(_) => panic!("{scheme:?} is refused without the acknowledgement"),
        };
        assert_eq!(refused.status, 409, "{scheme:?}");
        assert_eq!(refused.payload["staged_publish_risk"], true, "{scheme:?}");
        let error = refused.payload["error"].as_str().unwrap_or_default();
        if matches!(scheme, ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes) {
            assert!(error.starts_with("Publishing over FTP "), "{scheme:?}: {error}");
        } else {
            assert!(error.starts_with("Publishing over SFTP "), "{scheme:?}: {error}");
        }
    }
    for (scheme, expected) in [
        (ProtocolScheme::Sftp, (true, false)),
        (ProtocolScheme::Scp, (true, false)),
        (ProtocolScheme::Ssh, (true, false)),
        (ProtocolScheme::Ftp, (false, true)),
        (ProtocolScheme::Ftps, (false, true)),
        (ProtocolScheme::Ftpes, (false, true)),
    ] {
        let (sftp, ftp) = CommanderService::staged_publish_acknowledgement(&json!({"accept_staged_publish_risk": true}), scheme)
            .unwrap_or_else(|reply| panic!("{scheme:?}: {} {}", reply.status, reply.payload));
        assert_eq!((sftp, ftp), expected, "{scheme:?}");
    }
}

/// Audit 376d5f5, O14: the GUI's synchronize could not upload over SFTP
/// or FTP at all. The queue's plain upload carries the acknowledgement a
/// guarded publish needs (exclusive creation for a new file, the
/// approved overwrite otherwise), but a synchronize run's options never
/// did, so the upload guard refused every one of its uploads since it
/// landed - and no case ran a synchronize over such a session to see it.
/// A run over SFTP now answers 409 with `staged_publish_risk` until the
/// request carries the acceptance, exactly as the granted-folder risk
/// does, and the accepted run publishes through the staged mode; over
/// WebDAV, which the guard does not cover, the same run queues directly.
#[tokio::test]
async fn a_gui_synchronize_over_sftp_is_acknowledged_once_then_publishes_through_the_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let local = tmp.path().join("local");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(local.join("new.txt"), b"new").unwrap();
    std::fs::write(local.join("existing.txt"), b"newer").unwrap();

    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Sftp);
    session.add_dir("/sync");
    session.add_file("/sync/existing.txt", b"old");
    session.set_mtime("/sync/existing.txt", 1).await.unwrap();
    let id = insert_remote_tab(&svc, session.clone(), &local.to_string_lossy());
    let run = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/sync/run".into(), body };
    let body = json!({"tab": id, "local_dir": local, "remote_dir": "/sync", "mode": "remote", "conflict": "local"});

    let refused = svc.dispatch_async(run(body.clone())).await;
    assert_eq!(refused.status, 409, "{}", refused.payload);
    assert_eq!(refused.payload["staged_publish_risk"], true, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap_or_default().starts_with("Publishing over SFTP "), "{}", refused.payload);
    let (tasks, _) = svc.queue.snapshot();
    assert!(tasks.is_empty(), "an unacknowledged run queues nothing: {tasks:?}");
    assert_eq!(session.bytes_of("/sync/new.txt"), None, "nothing was uploaded");
    assert_eq!(session.bytes_of("/sync/existing.txt").as_deref(), Some(b"old".as_slice()));

    let mut accepted = body.clone();
    accepted["accept_staged_publish_risk"] = json!(true);
    let queued = svc.dispatch_async(run(accepted)).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    svc.queue.resume();
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/sync/new.txt").as_deref(), Some(b"new".as_slice()), "the new file landed");
    assert_eq!(session.bytes_of("/sync/existing.txt").as_deref(), Some(b"newer".as_slice()), "the acknowledged overwrite landed");

    // WebDAV is outside the guard: the same run queues without asking and completes.
    let dav = Arc::new(MockSession::new());
    dav.add_dir("/sync");
    let dav_id = insert_remote_tab(&svc, dav.clone(), &local.to_string_lossy());
    let direct = svc.dispatch_async(run(json!({"tab": dav_id, "local_dir": local, "remote_dir": "/sync", "mode": "remote", "conflict": "local"}))).await;
    assert_eq!(direct.status, 200, "{}", direct.payload);
    assert!(direct.payload.get("staged_publish_risk").is_none());
    wait_for_task(&svc, "Completed").await;
    assert_eq!(dav.bytes_of("/sync/new.txt").as_deref(), Some(b"new".as_slice()), "the WebDAV run uploaded without asking");

    // A download over the same SFTP session never uploads, so it is not asked either.
    session.add_file("/sync/remote-only.txt", b"from remote");
    let download = svc.dispatch_async(run(json!({"tab": id, "local_dir": local, "remote_dir": "/sync", "mode": "local"}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    assert!(download.payload.get("staged_publish_risk").is_none());
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(local.join("remote-only.txt")).unwrap(), b"from remote", "the download landed without the acknowledgement");
}

#[tokio::test]
async fn search_and_sync_refuse_unsafe_server_entries_and_bound_remote_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    session.add_file("/normal.txt", b"hello world");
    session.add_file("/large.txt", &vec![b'x'; ops::MAX_GUI_EDIT_BYTES as usize + 1]);
    session.reported_sizes.lock().unwrap().insert("/large.txt".into(), 1);
    *session.listing_injection.lock().unwrap() = Some(("/".into(), "../outside.txt".into()));
    let req = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let search = svc.dispatch_async(req("POST", "/api/remote/search", json!({
        "tab": id, "path": "/", "pattern": "*", "search_contents": true, "content_query": "hello"}))).await;
    assert_eq!(search.status, 200, "{}", search.payload);
    assert_eq!(search.payload["matches"].as_array().unwrap().len(), 1);
    assert_eq!(search.payload["matches"][0]["name"], "normal.txt");
    assert_eq!(search.payload["skipped"], 2);
    let edit = svc.dispatch_async(req("GET", &format!("/api/remote/edit?tab={id}&path=%2Flarge.txt"), json!({}))).await;
    assert_eq!(edit.status, 400, "{}", edit.payload);
    assert!(edit.payload["error"].as_str().unwrap().contains("download limit"));
    let preview = svc.dispatch_async(req("POST", "/api/sync/preview", json!({
        "tab": id, "local_dir": tmp.path().to_string_lossy(), "remote_dir": "/", "mode": "local"}))).await;
    assert_eq!(preview.status, 400, "{}", preview.payload);
    assert!(preview.payload["error"].as_str().unwrap().contains("Invalid remote directory entry name"));
    for name in ["../escape.filepart", "drive:stream"] {
        *session.listing_injection.lock().unwrap() = Some(("/".into(), name.into()));
        let preview = svc.dispatch_async(req("POST", "/api/sync/preview", json!({
            "tab": id, "local_dir": tmp.path().to_string_lossy(), "remote_dir": "/", "mode": "local"}))).await;
        assert_eq!(preview.status, 400, "{name}: {}", preview.payload);
    }
    assert_eq!(session.bytes_of("/normal.txt"), Some(b"hello world".to_vec()));
}

#[cfg(windows)]
#[tokio::test]
async fn sync_preview_refuses_windows_case_aliases_before_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(local.join("Case.txt"), b"keep").unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_file("/case.txt", b"remote");
    let id = insert_remote_tab(&svc, session.clone(), &local.to_string_lossy());
    let preview = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/sync/preview".into(), body: json!({
        "tab": id, "local_dir": local, "remote_dir": "/", "mode": "local", "delete": true
    }) }).await;
    assert_eq!(preview.status, 400, "{}", preview.payload);
    assert!(preview.payload["error"].as_str().unwrap_or("").contains("differ only by case"));
    assert_eq!(std::fs::read(local.join("Case.txt")).unwrap(), b"keep");
    assert_eq!(session.bytes_of("/case.txt"), Some(b"remote".to_vec()));
}

#[tokio::test]
async fn remote_search_charges_failed_oversized_reads_to_total_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    let oversized = vec![b'x'; ops::MAX_SEARCH_FILE_BYTES as usize + 1];
    for index in 0..9 {
        let path = format!("/{index:02}.txt");
        session.add_file(&path, &oversized);
        session.reported_sizes.lock().unwrap().insert(path, 1);
    }
    let result = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/search".into(), body: json!({
        "tab": id, "path": "/", "pattern": "*", "search_contents": true, "content_query": "needle"
    }) }).await;
    assert_eq!(result.status, 200, "{}", result.payload);
    assert_eq!(result.payload["scanned"], 8);
    assert_eq!(result.payload["skipped"], 8);
    assert_eq!(result.payload["bytes_scanned"], ops::MAX_SEARCH_TOTAL_BYTES);
    assert_eq!(result.payload["truncated"], true);
}

#[tokio::test]
async fn remote_delete_reports_partial_failures_and_rejects_unsafe_listing_names() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, Arc::clone(&session), "/");
    session.add_dir("/tree");
    session.add_file("/tree/a.txt", b"a");
    session.add_file("/tree/b.txt", b"b");
    session.add_file("/other.txt", b"other");
    *session.fail_remove.lock().unwrap() = Some("/tree/b.txt".to_string());
    let request = |names: Value| ApiEnvelope {
        method: "POST".into(), path: "/api/remote/delete".into(),
        body: json!({"tab": id, "names": names}),
    };
    let reply = svc.dispatch_async(request(json!(["tree", "other.txt"]))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["deleted"], json!(["other.txt"]));
    assert_eq!(reply.payload["failed"][0]["name"], "tree");
    assert!(reply.payload["failed"][0]["error"].as_str().unwrap().contains("partially deleted"));
    assert!(session.bytes_of("/tree/a.txt").is_none());
    assert_eq!(session.bytes_of("/tree/b.txt"), Some(b"b".to_vec()));
    assert!(session.stat("/tree").await.unwrap().is_some());
    assert!(session.bytes_of("/other.txt").is_none());

    // A malformed child listing must be rejected before deleting even a
    // valid sibling; never join a server-provided traversal to the parent.
    *session.fail_remove.lock().unwrap() = None;
    session.add_dir("/unsafe");
    session.add_file("/unsafe/valid.txt", b"kept");
    session.add_file("/outside.txt", b"outside");
    *session.listing_injection.lock().unwrap() = Some(("/unsafe".into(), "../outside.txt".into()));
    let reply = svc.dispatch_async(request(json!(["unsafe"]))).await;
    assert_eq!(reply.status, 400, "{}", reply.payload);
    assert_eq!(session.bytes_of("/unsafe/valid.txt"), Some(b"kept".to_vec()));
    assert_eq!(session.bytes_of("/outside.txt"), Some(b"outside".to_vec()));
    assert!(session.stat("/unsafe").await.unwrap().is_some());

    // A missing top-level entry still counts as already deleted.
    let reply = svc.dispatch_async(request(json!(["already-gone"]))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["deleted"], json!(["already-gone"]));
}

/* A tree delete is an unknown number of round trips. Held inside the
 * request, one dropped connection lost the whole pass and the user had to
 * start the tree again with no record of what was left. On the queue the
 * failure is a row that says where it stopped and a retry that continues
 * from there; the count is reported per pass, so it never adds a retried
 * pass to the one before it. */
#[tokio::test]
async fn a_queued_tree_delete_reports_where_it_stopped_and_the_retry_finishes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, Arc::clone(&session), "/");
    session.add_dir("/tree");
    session.add_dir("/tree/sub");
    session.add_file("/tree/a.txt", b"a");
    session.add_file("/tree/b.txt", b"b");
    session.add_file("/tree/sub/c.txt", b"c");
    *session.fail_remove.lock().unwrap() = Some("/tree/b.txt".to_string());
    let reply = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(), path: "/api/remote/delete".into(),
        body: json!({"tab": id, "names": ["tree"], "recursive": true}),
    }).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["queued"], json!(["tree"]));
    let task_id = reply.payload["task_ids"][0].as_u64().expect("the queued delete names its row");
    let failed = wait_for_task(&svc, "Failed").await;
    assert_eq!(failed["direction"], "delete");
    assert_eq!(failed["delete_removed"], 1, "a.txt was deleted before b.txt failed");
    let error = failed["error"].as_str().unwrap();
    assert!(error.contains("1 entries already deleted"), "{error}");
    assert!(error.contains("retrying continues"), "{error}");
    assert!(failed["retry_blocked_reason"].is_null(), "a stopped delete is retryable: {failed}");
    assert!(session.bytes_of("/tree/a.txt").is_none());
    assert_eq!(session.bytes_of("/tree/b.txt"), Some(b"b".to_vec()));
    assert!(session.stat("/tree").await.unwrap().is_some());

    // The same tree, once the interruption is gone: the retry deletes what
    // the first pass left and the count starts over instead of summing.
    *session.fail_remove.lock().unwrap() = None;
    assert!(svc.queue.retry(task_id));
    let done = wait_for_task(&svc, "Completed").await;
    assert_eq!(done["delete_removed"], 4, "b.txt, c.txt, sub and tree");
    assert!(session.bytes_of("/tree/b.txt").is_none());
    assert!(session.bytes_of("/tree/sub/c.txt").is_none());
    assert!(session.stat("/tree").await.unwrap().is_none());
}

/// A session-download request body with the WebDAV tree options set.
fn download_body(id: u64, name: &str, accept_risk: bool, merge: bool) -> Value {
    let mut body = json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "names": [name]});
    if accept_risk { body["accept_directory_copy_risk"] = json!(true); }
    if merge { body["merge_directories"] = json!([name]); }
    body
}


#[tokio::test]
async fn saf_session_upload_stages_through_temp_files() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-up-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("up.txt", b"upload bytes"));
    bridge.add_dir(&format!("{SAF_GRANTED_DIR}/document/tree"));
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/tree/document/nested.txt"), b"nested upload");
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let stages_before = saf_stage_names();
    // A file keeps its bytes and its seconds.
    let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "names": ["up.txt"]}) }).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/up.txt").as_deref(), Some(b"upload bytes".as_slice()), "the remote holds the upload");
    assert_eq!(session.mtime_of("/up.txt"), Some(1_791_875_271), "the remote keeps the granted seconds");
    // A tree uploads whole, after the WebDAV risk dance.
    let risk = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "names": ["tree"]}) }).await;
    assert_eq!(risk.status, 409, "{}", risk.payload);
    assert_eq!(risk.payload["directory_copy_risk"], true);
    let queued_tree = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "names": ["tree"], "accept_directory_copy_risk": true}) }).await;
    assert_eq!(queued_tree.status, 200, "{}", queued_tree.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/tree/nested.txt").as_deref(), Some(b"nested upload".as_slice()), "the remote holds the tree");
    assert!(session.stat("/tree").await.unwrap().unwrap().is_dir);
    // An over-cap file refuses at enqueue time, naming the file.
    let big = vec![0u8; (sshboss_platform::MAX_SAF_DOCUMENT_BYTES + 1) as usize];
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/big.bin"), &big);
    let refused = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "names": ["big.bin"]}) }).await;
    assert_eq!(refused.status, 400, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap_or("").contains("larger than a granted folder can carry"), "{}", refused.payload);
    assert!(saf_stage_names().difference(&stages_before).next().is_none(), "a session upload leaked its staging directory");
    let _ = std::fs::remove_dir_all(tmp);
}

/// Downloads into a granted folder land in a stage and publish across
/// the bridge: a file, a fresh tree, and a merge that adds without
/// replacing; an overlapping merge fails, and an over-cap remote file
/// and a resume refuse at enqueue time.
#[tokio::test]
async fn saf_session_download_stages_through_temp_files() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    let tmp = std::env::temp_dir().join(format!("sshboss-saf-down-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("seed.txt", b"seed"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let session = Arc::new(MockSession::new());
    session.add_file("/down.txt", b"download bytes");
    session.add_dir("/tree");
    session.add_file("/tree/a.txt", b"tree a");
    session.add_dir("/tree/sub");
    session.add_file("/tree/sub/b.txt", b"tree b");
    session.add_dir("/mtree");
    session.add_file("/mtree/new.txt", b"merged in");
    session.add_dir("/mtree2");
    session.add_file("/mtree2/x.txt", b"remote x");
    let big = vec![0u8; (sshboss_platform::MAX_SAF_DOCUMENT_BYTES + 1) as usize];
    session.add_file("/huge.bin", &big);
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let stages_before = saf_stage_names();
    let unapproved = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/download".into(), body: download_body(id, "down.txt", false, false) }).await;
    assert_eq!(unapproved.status, 409, "{}", unapproved.payload);
    assert_eq!(unapproved.payload["saf_publication_risk"], true);
    assert!(svc.queue.snapshot().0.is_empty());
    assert!(bridge.bytes_of("down.txt").is_none());
    let download = |mut body: Value| { body["accept_saf_publication_risk"] = json!(true); ApiEnvelope { method: "POST".into(), path: "/api/transfer/download".into(), body } };
    // A file lands across the bridge.
    let queued = svc.dispatch_async(download(download_body(id, "down.txt", false, false))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(bridge.bytes_of("down.txt").as_deref(), Some(b"download bytes".as_slice()), "the granted folder holds the download");
    // A fresh tree publishes whole, after the WebDAV risk dance.
    let risk = svc.dispatch_async(download(download_body(id, "tree", false, false))).await;
    assert_eq!(risk.status, 409, "{}", risk.payload);
    let queued_tree = svc.dispatch_async(download(download_body(id, "tree", true, false))).await;
    assert_eq!(queued_tree.status, 200, "{}", queued_tree.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(bridge.bytes_of_uri(&format!("{SAF_GRANTED_DIR}/document/tree/document/a.txt")).as_deref(), Some(b"tree a".as_slice()));
    assert_eq!(bridge.bytes_of_uri(&format!("{SAF_GRANTED_DIR}/document/tree/document/sub/document/b.txt")).as_deref(), Some(b"tree b".as_slice()));
    // A merge adds without replacing.
    bridge.add_dir(&format!("{SAF_GRANTED_DIR}/document/mtree"));
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/mtree/document/old.txt"), b"stays");
    let merged = svc.dispatch_async(download(download_body(id, "mtree", true, true))).await;
    assert_eq!(merged.status, 200, "{}", merged.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(bridge.bytes_of_uri(&format!("{SAF_GRANTED_DIR}/document/mtree/document/new.txt")).as_deref(), Some(b"merged in".as_slice()));
    assert_eq!(bridge.bytes_of_uri(&format!("{SAF_GRANTED_DIR}/document/mtree/document/old.txt")).as_deref(), Some(b"stays".as_slice()), "the merge keeps granted files");
    // An overlapping merge fails instead of replacing.
    bridge.add_dir(&format!("{SAF_GRANTED_DIR}/document/mtree2"));
    bridge.add_file(&format!("{SAF_GRANTED_DIR}/document/mtree2/document/x.txt"), b"granted x");
    let overlap = svc.dispatch_async(download(download_body(id, "mtree2", true, true))).await;
    assert_eq!(overlap.status, 200, "{}", overlap.payload);
    let failed = wait_for_task(&svc, "Failed").await;
    assert!(failed["error"].as_str().unwrap_or("").contains("already exists"), "{}", failed);
    assert_eq!(bridge.bytes_of_uri(&format!("{SAF_GRANTED_DIR}/document/mtree2/document/x.txt")).as_deref(), Some(b"granted x".as_slice()), "the failed merge keeps the granted file");
    // An over-cap remote file and a resume refuse at enqueue time.
    let refused = svc.dispatch_async(download(download_body(id, "huge.bin", false, false))).await;
    assert_eq!(refused.status, 400, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap_or("").contains("larger than a granted folder can carry"), "{}", refused.payload);
    let mut resume_body = download_body(id, "down.txt", false, false);
    resume_body["resume"] = json!(true);
    let resumed = svc.dispatch_async(download(resume_body)).await;
    assert_eq!(resumed.status, 400, "{}", resumed.payload);
    assert!(resumed.payload["error"].as_str().unwrap_or("").contains("Verified resume is not supported for granted folders"), "{}", resumed.payload);
    assert!(saf_stage_names().difference(&stages_before).next().is_none(), "a session download leaked its staging directory");
    let _ = std::fs::remove_dir_all(tmp);
}

/// Audit 376d5f5, O10: granted-folder `append` downloads stage privately
/// and append across `LocalFs::append_from_file` without truncating
/// existing documents (in binary and ASCII modes and when creating a
/// missing target), require `accept_saf_publication_risk`, enforce the
/// combined `MAX_SAF_DOCUMENT_BYTES` cap, refuse non-chunked bridges with
/// `GRANTED_FOLDER_APPEND_UNSUPPORTED`, and keep verified `resume` refused.
#[tokio::test]
async fn saf_session_append_downloads_in_binary_and_ascii_uploads_from_saf_and_enforces_risk_and_caps() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("log.txt", b"seed"));
    let svc = CommanderService::new(
        tmp.path().join("config"),
        Arc::new(NativeLocalFs::with_saf(bridge.clone())),
    );
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Sftp);
    session.add_file("/log.txt", b"-tail");
    session.add_file("/brand-new.txt", b"created-via-append");
    session.add_file("/mixed.txt", b"one\r\ntwo\n");
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let stages_before = saf_stage_names();

    // 1. Download append into a granted folder still requires publication-risk consent.
    let unapproved = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["log.txt"],
                "append": true
            }),
        })
        .await;
    assert_eq!(unapproved.status, 409, "{}", unapproved.payload);
    assert_eq!(unapproved.payload["saf_publication_risk"], true);
    assert_eq!(bridge.bytes_of("log.txt").as_deref(), Some(b"seed".as_slice()));

    // 2. Approved binary download append extends an existing granted document
    // without asking for overwrite confirmation or truncating `seed`.
    let appended = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["log.txt"],
                "append": true,
                "accept_saf_publication_risk": true
            }),
        })
        .await;
    assert_eq!(appended.status, 200, "{}", appended.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(
        bridge.bytes_of("log.txt").as_deref(),
        Some(b"seed-tail".as_slice()),
        "granted document keeps its prefix and gains the appended tail"
    );

    // 3. Download append onto a missing granted document creates it cleanly.
    let created = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["brand-new.txt"],
                "append": true,
                "accept_saf_publication_risk": true
            }),
        })
        .await;
    assert_eq!(created.status, 200, "{}", created.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(
        bridge.bytes_of("brand-new.txt").as_deref(),
        Some(b"created-via-append".as_slice())
    );

    // 4. ASCII download append converts line endings on the staged tail
    // before appending onto the existing granted document.
    bridge.add_file(&MockBridge::doc_uri("mixed.txt"), b"header:");
    let ascii_appended = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["mixed.txt"],
                "append": true,
                "transfer": "ascii",
                "accept_saf_publication_risk": true
            }),
        })
        .await;
    assert_eq!(ascii_appended.status, 200, "{}", ascii_appended.payload);
    wait_for_task(&svc, "Completed").await;
    let mut expected_mixed = b"header:".to_vec();
    expected_mixed.extend_from_slice(&sshboss_engine::text_mode::convert_eol_bytes(
        b"one\r\ntwo\n",
        sshboss_engine::text_mode::EolStyle::local_native(),
    ));
    assert_eq!(bridge.bytes_of("mixed.txt"), Some(expected_mixed));

    // 5. Combined existing + appended size exceeding MAX_SAF_DOCUMENT_BYTES
    // refuses at enqueue time without mutating the granted document.
    bridge
        .reported_sizes
        .lock()
        .expect("m")
        .insert(MockBridge::doc_uri("log.txt"), sshboss_platform::MAX_SAF_DOCUMENT_BYTES - 2);
    let over_cap = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["log.txt"],
                "append": true,
                "accept_saf_publication_risk": true
            }),
        })
        .await;
    assert_eq!(over_cap.status, 400, "{}", over_cap.payload);
    assert!(
        over_cap.payload["error"]
            .as_str()
            .unwrap_or("")
            .contains("larger than a granted folder can carry"),
        "{}",
        over_cap.payload
    );
    assert_eq!(bridge.bytes_of("log.txt").as_deref(), Some(b"seed-tail".as_slice()));

    // 6. A granted-folder bridge without chunked write support refuses
    // download append with GRANTED_FOLDER_APPEND_UNSUPPORTED.
    struct NonChunkedServiceSaf;
    impl sshboss_platform::android::SafBridge for NonChunkedServiceSaf {
        fn request_tree(&self) -> Result<Option<String>, PlatformError> { Ok(None) }
        fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> { Ok(Vec::new()) }
        fn list_tree(&self, _u: &str) -> Result<Vec<FileEntry>, PlatformError> { Ok(Vec::new()) }
        fn stat_uri(&self, u: &str) -> Result<FileEntry, PlatformError> { Err(PlatformError::UnsupportedUri(u.into())) }
        fn read_uri_bytes(&self, u: &str) -> Result<Vec<u8>, PlatformError> { Err(PlatformError::UnsupportedUri(u.into())) }
        fn write_uri_bytes(&self, _p: &str, _n: &str, _d: &[u8]) -> Result<String, PlatformError> { Ok(String::new()) }
        fn mkdir_uri(&self, _p: &str, _n: &str) -> Result<String, PlatformError> { Ok(String::new()) }
        fn delete_uri(&self, _u: &str) -> Result<(), PlatformError> { Ok(()) }
        fn rename_uri(&self, _u: &str, _n: &str) -> Result<String, PlatformError> { Ok(String::new()) }
    }
    let non_chunked_svc = CommanderService::new(
        tmp.path().join("config-non-chunked"),
        Arc::new(NativeLocalFs::with_saf(Arc::new(NonChunkedServiceSaf))),
    );
    let non_chunked_id = insert_remote_tab(&non_chunked_svc, session.clone(), SAF_GRANTED_DIR);
    let non_chunked_refused = non_chunked_svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": non_chunked_id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["brand-new.txt"],
                "append": true,
                "accept_saf_publication_risk": true
            }),
        })
        .await;
    assert_eq!(non_chunked_refused.status, 400, "{}", non_chunked_refused.payload);
    assert_eq!(
        non_chunked_refused.payload["error"],
        GRANTED_FOLDER_APPEND_UNSUPPORTED
    );

    // 7. Verified resume remains refused for granted folders.
    let resume_refused = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/download".into(),
            body: json!({
                "tab": id,
                "local_dir": SAF_GRANTED_DIR,
                "remote_dir": "/",
                "names": ["brand-new.txt"],
                "resume": true,
                "accept_best_effort_resume_risk": true
            }),
        })
        .await;
    assert_eq!(resume_refused.status, 400, "{}", resume_refused.payload);
    assert_eq!(
        resume_refused.payload["error"],
        VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS
    );
    assert!(
        saf_stage_names().difference(&stages_before).next().is_none(),
        "granted-folder append leaked a staging directory"
    );
}

#[tokio::test]
async fn saf_remote_moves_to_granted_folder_refuse_without_deleting_source() {
    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("seed.txt", b"seed"));
    let svc = CommanderService::new(tmp.path().join("config"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let session = Arc::new(MockSession::new());
    session.add_file("/gone.txt", b"source retained");
    let tab = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    for scheme in [ProtocolScheme::Dav, ProtocolScheme::Davs, ProtocolScheme::Webdav,
        ProtocolScheme::Webdavs, ProtocolScheme::S3, ProtocolScheme::Sftp,
        ProtocolScheme::Ftp, ProtocolScheme::Ftps, ProtocolScheme::Ftpes,
        ProtocolScheme::Scp, ProtocolScheme::Ssh] {
        session.set_scheme(scheme);
        for consent in [false, true] {
            let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/move".into(),
                body: json!({"tab": tab, "direction": "download", "local_dir": SAF_GRANTED_DIR,
                    "remote_dir": "/", "names": ["gone.txt"], "accept_saf_publication_risk": consent}) }).await;
            assert_eq!(reply.status, 400, "{scheme:?}: {}", reply.payload);
            assert_eq!(reply.payload["error"], GRANTED_FOLDER_MOVE_UNSUPPORTED);
            assert!(svc.queue.snapshot().0.is_empty());
            assert_eq!(session.bytes_of("/gone.txt").unwrap(), b"source retained");
            assert!(bridge.bytes_of("gone.txt").is_none());
        }
    }
}

/// Synchronization plans and applies against a granted folder: a preview
/// names the download and the unchanged file while the granted-only
/// files need no action without delete; a run with delete downloads the
/// remote-only file and removes the deleted ones; an upload run carries
/// a granted-only file up.
#[tokio::test]
async fn saf_search_and_sync_reject_provider_path_components() {
    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("safe.txt", b"safe"));
    *bridge.listing_injection.lock().unwrap() = Some("../outside.filepart".to_string());
    let fs = Arc::new(NativeLocalFs::with_saf(bridge.clone()));
    let search = ops::search_saf_bounded_with_encoding(fs.as_ref(), SAF_GRANTED_DIR, &FileMask::default(), None, false, None, 500).unwrap();
    assert_eq!(search.skipped, 1);
    assert_eq!(search.matches.len(), 1);
    assert_eq!(search.matches[0]["name"], "safe.txt");
    let svc = CommanderService::new(tmp.path().join("config"), fs);
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session, SAF_GRANTED_DIR);
    let preview = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/sync/preview".into(), body: json!({
        "tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "remote"
    }) }).await;
    assert_eq!(preview.status, 400, "{}", preview.payload);
    assert!(preview.payload["error"].as_str().unwrap_or("").contains("Invalid directory entry name"));
    assert_eq!(bridge.bytes_of("safe.txt").as_deref(), Some(b"safe".as_slice()));
}

#[test]
fn saf_search_charges_underreported_oversized_documents() {
    let oversized = vec![b'x'; ops::MAX_SEARCH_FILE_BYTES as usize + 1];
    let bridge = Arc::new(MockBridge::with_file("00.txt", &oversized));
    for index in 0..9 {
        let uri = MockBridge::doc_uri(&format!("{index:02}.txt"));
        if index > 0 { bridge.add_file(&uri, &oversized); }
        bridge.reported_sizes.lock().unwrap().insert(uri, 1);
    }
    let fs = NativeLocalFs::with_saf(bridge);
    let stats = ops::search_saf_bounded_with_encoding(&fs, SAF_GRANTED_DIR, &FileMask::default(), Some("needle"), false, None, 500).unwrap();
    assert_eq!(stats.scanned, 8);
    assert_eq!(stats.skipped, 8);
    assert_eq!(stats.bytes_scanned, ops::MAX_SEARCH_TOTAL_BYTES);
    assert!(stats.truncated);
}

#[tokio::test]
async fn saf_sync_preview_and_run_moves_bytes_both_ways() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    // The shared check keeps its plain rules and accepts a granted root.
    assert!(check_sync_local_dir(SAF_GRANTED_DIR).is_ok(), "a granted root passes structurally");
    assert_eq!(check_sync_local_dir("relative/dir").unwrap_err(), "An absolute local directory is required.");
    let plain = std::env::temp_dir().to_string_lossy().into_owned();
    assert!(check_sync_local_dir(&plain).is_ok(), "a plain absolute directory still passes");

    let tmp = std::env::temp_dir().join(format!("sshboss-saf-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let bridge = Arc::new(MockBridge::with_file("up.txt", b"upload me"));
    bridge.add_file(&MockBridge::doc_uri("same.txt"), b"same");
    bridge.add_file(&MockBridge::doc_uri("extra.txt"), b"deleted on remote");
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let svc = CommanderService::new(tmp.join("config"), Arc::new(fs));
    let session = Arc::new(MockSession::new());
    session.add_file("/down.txt", b"download me");
    session.add_file("/same.txt", b"same");
    session.set_mtime("/same.txt", 1_791_875_271).await.unwrap();
    let id = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    let planned = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/sync/preview".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "local"}) }).await;
    assert_eq!(planned.status, 200, "{}", planned.payload);
    let items = planned.payload["plan"]["items"].as_array().unwrap();
    assert!(items.iter().any(|i| i["action"] == "download" && i["path"] == "down.txt"), "{}", planned.payload);
    assert!(items.iter().any(|i| i["action"] == "unchanged" && i["path"] == "same.txt"), "{}", planned.payload);
    assert!(!items.iter().any(|i| i["path"] == "up.txt"), "no delete, no action: {}", planned.payload);
    // A run with delete downloads and removes.
    let denied = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/sync/run".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "local", "delete": true}) }).await;
    assert_eq!(denied.status, 409, "{}", denied.payload);
    assert_eq!(denied.payload["saf_publication_risk"], true);
    let run = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/sync/run".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "local", "delete": true, "accept_saf_publication_risk": true}) }).await;
    assert_eq!(run.status, 200, "{}", run.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(bridge.bytes_of("down.txt").as_deref(), Some(b"download me".as_slice()), "the granted folder holds the download");
    assert!(bridge.bytes_of("extra.txt").is_none() && bridge.bytes_of("up.txt").is_none(), "deleted files are gone from the granted folder");
    // An upload run carries a granted-only file up.
    bridge.add_file(&MockBridge::doc_uri("up2.txt"), b"upload too");
    let run_up = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/sync/run".into(), body: json!({"tab": id, "local_dir": SAF_GRANTED_DIR, "remote_dir": "/", "mode": "remote"}) }).await;
    assert_eq!(run_up.status, 200, "{}", run_up.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/up2.txt").as_deref(), Some(b"upload too".as_slice()), "the remote holds the upload");
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn monitor_routes_validate_selection_and_never_expose_site_secrets() {
    let tmp = std::env::temp_dir().join(format!("sshboss-monitor-routes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let config = tmp.join("config");
    std::fs::create_dir_all(&config).unwrap();
    let svc = CommanderService::new(config.clone(), Arc::new(NativeLocalFs::new()));
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("worker", sshboss_types::ProtocolScheme::Sftp, "worker.example");
    site.username = "alice".into();
    site.password = Some("do-not-list".into());
    store.upsert(site);
    // The site carries a password, so the store encrypts it with the master
    // key, and that only exists while the vault is unlocked. A save into a
    // locked vault fails with "Vault is locked" rather than writing the
    // password in the clear - which is the behaviour asserted below, before
    // the same store is saved for real.
    store.save_to_dir(&config, svc.secret_vault.as_ref())
        .expect_err("a password cannot be saved while the vault is locked");
    unlock_for_test(&svc);
    store.save_to_dir(&config, svc.secret_vault.as_ref()).unwrap();
    let hosts = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: "/api/monitor/hosts".into(), body: json!({}) }).await;
    assert_eq!(hosts.status, 200, "{}", hosts.payload);
    assert_eq!(hosts.payload["sites"][0]["name"], "worker");
    assert!(!hosts.payload.to_string().contains("do-not-list"));
    assert!(!hosts.payload.to_string().contains("alice"));
    let sample = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/monitor/sample".into(), body };
    for body in [json!({"tabs": []}), json!({"tabs": [1, 1]}), json!({"tabs": ["x"]}),
        json!({"tabs": [1], "timeout": 0}), json!({"tabs": [1], "timeout": "5"}),
        json!({"tabs": (0..33).collect::<Vec<u32>>()})] {
        assert_eq!(svc.dispatch_async(sample(body.clone())).await.status, 400, "{body}");
    }
    let test_custom = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/monitor/test-custom".into(), body };
    assert_eq!(svc.dispatch_async(test_custom(json!({"tab": 999}))).await.status, 400);
    assert_eq!(svc.dispatch_async(test_custom(json!({"tab": 999, "approved": true, "metric": {
        "id": "one", "name": "One", "command": "echo 1", "parse": "number", "display": "sparkline", "unit": ""
    }}))).await.status, 400);
    let missing = svc.dispatch_async(sample(json!({"tabs": [999]}))).await;
    assert_eq!(missing.status, 200);
    assert_eq!(missing.payload["samples"][0]["status"], "disconnected");
    // A local tab has two panes, and opening one without its second
    // directory is refused, so both are named here.
    let local = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": tmp, "other_local_dir": tmp}}) }).await;
    assert_eq!(local.status, 200, "{}", local.payload);
    let id = local.payload["tab"]["id"].as_u64().unwrap();
    let unsupported = svc.dispatch_async(sample(json!({"tabs": [id]}))).await;
    assert_eq!(unsupported.payload["samples"][0]["status"], "unsupported");
    for timeout in [json!(0), json!(61), json!("10"), json!(1.5)] {
        let refused = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": tmp}, "connect_timeout": timeout}) }).await;
        assert_eq!(refused.status, 400);
    }
    let settings_get = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: "/api/monitor/settings".into(), body: json!({}) }).await;
    assert_eq!(settings_get.status, 200);
    assert_eq!(settings_get.payload["document"]["settings"]["outage_threshold"], 3);
    let doc = json!({"version": 1, "settings": {"interval_secs": 5.0, "connect_timeout_secs": 10.0,
        "poll_timeout_secs": 10.0, "outage_threshold": 1, "notify_on_outage": true,
        "beep_on_outage": false, "beep_cooldown_secs": 10},
        "hosts": {"site:worker": {"enabled_metrics": ["cpu", "net"], "custom_metrics": [
            {"id": "users", "name": "Users", "command": "who | wc -l", "parse": "number", "display": "sparkline", "unit": ""}
        ], "paused": false}}});
    let saved = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/monitor/settings".into(), body: doc.clone() }).await;
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let reread = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: "/api/monitor/settings".into(), body: json!({}) }).await;
    // Old documents omit resource_alerts; the service fills in the defaults.
    let mut expected = doc.clone();
    expected["hosts"]["site:worker"]["resource_alerts"] = json!({
        "cpu_percent": null, "memory_percent": null, "disk_percent": null,
        "gpu_temperature_c": null, "sustained_seconds": 30, "cooldown_seconds": 300
    });
    assert_eq!(saved.payload["document"], expected);
    assert_eq!(reread.payload["document"], expected);
    let offline = svc.dispatch_async(sample(json!({"tabs": [998]}))).await;
    assert_eq!(offline.payload["samples"][0]["outage_started"], true);
    assert!(svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/logs".into(), body: json!({}) }).payload.to_string().contains("is offline"));
    let mut bad = doc.clone();
    bad["settings"]["outage_threshold"] = json!(0);
    assert_eq!(svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/monitor/settings".into(), body: bad }).await.status, 400);
    let _ = std::fs::remove_dir_all(tmp);
}


#[tokio::test]
async fn sync_does_not_delete_targets_changed_since_planning() {
    use sshboss_engine::sync_planner::{apply_sync_plan, SyncAction, SyncItem, SyncOptions, SyncState};
    let temp = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_file("/remote.txt", b"changed remote bytes");
    let local = temp.path().join("local.txt");
    std::fs::write(&local, b"changed local bytes").unwrap();
    let make = |action, path: &str| SyncItem {
        action, rel_path: path.into(), is_directory: false, local_present: true, remote_present: true, local_size: 2, remote_size: 2,
        local_mtime: 0, remote_mtime: 0, local_mode: 0, remote_mode: 0, reason: "test".into(),
    };
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let opts = SyncOptions { preview_only: false, ..Default::default() };
    for item in [make(SyncAction::DeleteLocal, "local.txt"), make(SyncAction::DeleteRemote, "remote.txt")] {
        let mut state = SyncState::default();
        let error = apply_sync_plan(&session, temp.path(), "/", &[item], &opts, &mut state, &mut logger, None).await.unwrap_err();
        assert!(error.contains("changed since planning"), "{error}");
    }
    assert_eq!(std::fs::read(&local).unwrap(), b"changed local bytes");
    assert_eq!(session.bytes_of("/remote.txt").as_deref(), Some(b"changed remote bytes".as_slice()));
}

#[tokio::test]
async fn corrupt_legacy_monitor_settings_cannot_be_silently_replaced() {
    let config = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(config.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let path = config.path().join("monitor.json");
    std::fs::write(&path, b"{broken").unwrap();
    let get = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: "/api/monitor/settings".into(), body: json!({}) }).await;
    assert_eq!(get.status, 500);
    let post = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/monitor/settings".into(), body: serde_json::to_value(sshboss_types::MonitorSettingsDocument::default()).unwrap() }).await;
    assert_eq!(post.status, 500);
    assert_eq!(std::fs::read(path).unwrap(), b"{broken");
}

#[tokio::test]
async fn directory_deletion_keeps_unplanned_remote_children() {
    use sshboss_engine::sync_planner::{apply_sync_plan, SyncAction, SyncItem, SyncOptions, SyncState};
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    session.add_dir("/collection");
    session.add_file("/collection/in-progress.filepart", b"unfinished");
    let item = SyncItem { action: SyncAction::DeleteRemote, rel_path: "collection".into(),
        is_directory: true, local_present: false, remote_present: true, local_size: 0, remote_size: 0, local_mtime: 0, remote_mtime: 0,
        local_mode: 0, remote_mode: 0, reason: "test".into() };
    let mut state = SyncState::default();
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let (applied, _) = apply_sync_plan(&session, root.path(), "/", &[item], &SyncOptions::default(), &mut state, &mut logger, None).await.unwrap();
    assert_eq!(applied, 0);
    assert_eq!(session.bytes_of("/collection/in-progress.filepart").as_deref(), Some(b"unfinished".as_slice()));
    assert!(session.stat("/collection").await.unwrap().is_some());
}

#[tokio::test]
async fn recursive_download_delete_keeps_masked_remote_children() {
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    session.add_dir("/collection");
    session.add_file("/collection/retain.txt", b"keep this");
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    flags.file_mask = sshboss_engine::filemask::FileMask::parse("|*.txt").unwrap();
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let count = sshboss_engine::transfer::download_directory_recursive(&session, "/collection", root.path(), "", &flags, &mut logger, None).await.unwrap();
    assert_eq!(count, 0);
    assert_eq!(session.bytes_of("/collection/retain.txt").as_deref(), Some(b"keep this".as_slice()));
    assert!(session.stat("/collection").await.unwrap().is_some());
}

#[tokio::test]
async fn local_sync_session_removes_only_empty_native_directories() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("collection");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("keep"), b"important").unwrap();
    let session = sshboss_engine::sync_planner::LocalSyncSession::new(root.path().to_string_lossy().into_owned(), Arc::new(NativeLocalFs::new()));
    assert!(session.remove_dir("/collection").await.is_err());
    assert_eq!(std::fs::read(dir.join("keep")).unwrap(), b"important");
    std::fs::remove_file(dir.join("keep")).unwrap();
    session.remove_dir("/collection").await.unwrap();
    assert!(!dir.exists());
}

#[tokio::test]
async fn sync_preview_retains_directories_containing_transfer_stages() {
    use sshboss_engine::sync_planner::{plan_synchronization, SyncAction, SyncMode, SyncOptions, SyncState};
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_dir("/collection");
    session.add_file("/collection/in-progress.filepart", b"stage");
    let options = SyncOptions { mode: SyncMode::Remote, delete_obsolete: true, ..Default::default() };
    let plan = plan_synchronization(&session, root.path(), "/", &options, &SyncState::default(), None).await.unwrap();
    assert!(!plan.iter().any(|item| item.rel_path == "collection" && item.action == SyncAction::DeleteRemote), "{plan:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_upload_delete_copies_link_targets_without_deleting_them() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let outside = root.path().join("outside");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("data.txt"), b"outside contents").unwrap();
    symlink(&outside, source.join("linked-dir")).unwrap();
    symlink(outside.join("data.txt"), source.join("linked-file")).unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let count = sshboss_engine::transfer::upload_directory_recursive(&session, &source, "/copy", "", &flags, &mut logger, None).await.unwrap();
    assert_eq!(count, 2);
    assert_eq!(session.bytes_of("/copy/linked-dir/data.txt").as_deref(), Some(b"outside contents".as_slice()));
    assert_eq!(session.bytes_of("/copy/linked-file").as_deref(), Some(b"outside contents".as_slice()));
    assert_eq!(std::fs::read(outside.join("data.txt")).unwrap(), b"outside contents");
    assert!(!source.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_upload_retains_a_link_when_its_contents_are_masked() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let outside = root.path().join("outside");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
    symlink(&outside, source.join("linked-dir")).unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    flags.file_mask = sshboss_engine::filemask::FileMask::parse("|*.txt").unwrap();
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let count = sshboss_engine::transfer::upload_directory_recursive(&session, &source, "/copy", "", &flags, &mut logger, None).await.unwrap();
    assert_eq!(count, 0);
    assert!(source.join("linked-dir").symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_upload_detects_symlink_directory_cycles() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    std::fs::create_dir(&source).unwrap();
    symlink(&source, source.join("cycle")).unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::upload_directory_recursive(&session, &source, "/copy", "", &Default::default(), &mut logger, None).await.unwrap_err();
    assert!(error.contains("symbolic-link cycle"), "{error}");
    assert!(source.join("cycle").symlink_metadata().is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn upload_delete_retains_file_link_when_target_changes_during_copy() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let link = root.path().join("link");
    std::fs::write(&target, b"original").unwrap();
    symlink(&target, &link).unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    *session.mutate_local_after_upload.lock().unwrap() = Some(target.clone());
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::upload_single_file(&session, &link, "/copy", &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("target changed"), "{error}");
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"changed while uploading");
    assert_eq!(session.bytes_of("/copy").as_deref(), Some(b"original".as_slice()));
}

#[tokio::test]
async fn console_delete_retains_sources_after_short_successful_transfer() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    std::fs::write(&source, b"source contents").unwrap();
    let session = MockSession::new();
    session.set_scheme(ProtocolScheme::Dav);
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    *session.short_upload.lock().unwrap() = true;
    let error = sshboss_engine::transfer::upload_single_file(&session, &source, "/short-upload", &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("expected bytes"), "{error}");
    assert_eq!(std::fs::read(&source).unwrap(), b"source contents");
    *session.short_upload.lock().unwrap() = false;
    session.add_file("/short-download", b"remote contents");
    *session.short_download.lock().unwrap() = true;
    let error = sshboss_engine::transfer::download_single_file(&session, "/short-download", None, &root.path().join("download"), &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("expected bytes"), "{error}");
    assert_eq!(session.bytes_of("/short-download").as_deref(), Some(b"remote contents".as_slice()));
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_upload_retains_directory_link_when_child_changes_during_copy() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = root.path().join("outside");
    let link = root.path().join("link");
    std::fs::create_dir(&outside).unwrap();
    let file = outside.join("data");
    std::fs::write(&file, b"original").unwrap();
    symlink(&outside, &link).unwrap();
    let session = MockSession::new();
    *session.mutate_local_after_upload.lock().unwrap() = Some(file.clone());
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::upload_directory_recursive(&session, &link, "/copy", "", &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("changed"), "{error}");
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read(file).unwrap(), b"changed while uploading");
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_upload_does_not_collapse_non_unicode_filenames() {
    use std::os::unix::ffi::OsStringExt;
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join(std::ffi::OsString::from_vec(vec![b'f', 0x80]));
    let second = root.path().join(std::ffi::OsString::from_vec(vec![b'f', 0x81]));
    std::fs::write(&first, b"first").unwrap();
    std::fs::write(&second, b"second").unwrap();
    let session = MockSession::new();
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::upload_directory_recursive(&session, root.path(), "/copy", "", &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("not valid Unicode"), "{error}");
    assert_eq!(std::fs::read(first).unwrap(), b"first");
    assert_eq!(std::fs::read(second).unwrap(), b"second");
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_download_blocks_links_outside_destination_but_keeps_internal_links() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("dest");
    let outside = root.path().join("outside");
    std::fs::create_dir(&dest).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("data"), b"untouched").unwrap();
    symlink(&outside, dest.join("linked")).unwrap();
    let session = MockSession::new();
    session.add_dir("/tree");
    session.add_dir("/tree/linked");
    session.add_file("/tree/linked/data", b"downloaded");
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::download_directory_recursive(&session, "/tree", &dest, "", &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("outside the selected directory"), "{error}");
    assert_eq!(std::fs::read(outside.join("data")).unwrap(), b"untouched");
    assert_eq!(session.bytes_of("/tree/linked/data").as_deref(), Some(b"downloaded".as_slice()));
    std::fs::remove_file(dest.join("linked")).unwrap();
    std::fs::create_dir(dest.join("internal")).unwrap();
    symlink(dest.join("internal"), dest.join("linked")).unwrap();
    let count = sshboss_engine::transfer::download_directory_recursive(&session, "/tree", &dest, "", &flags, &mut logger, None).await.unwrap();
    assert_eq!(count, 1);
    assert_eq!(std::fs::read(dest.join("internal/data")).unwrap(), b"downloaded");
    assert!(dest.join("linked").symlink_metadata().unwrap().file_type().is_symlink());
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_download_blocks_file_links_to_outside_destination() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    let target = root.path().join("outside");
    std::fs::write(&target, b"untouched").unwrap();
    symlink(&target, dest.join("data")).unwrap();
    let session = MockSession::new();
    session.add_dir("/tree");
    session.add_file("/tree/data", b"downloaded");
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::download_directory_recursive(&session, "/tree", &dest, "", &Default::default(), &mut logger, None).await.unwrap_err();
    assert!(error.contains("outside the selected directory"), "{error}");
    assert_eq!(std::fs::read(target).unwrap(), b"untouched");
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_download_replaces_hardlink_without_overwriting_other_name() {
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("dest");
    std::fs::create_dir(&dest).unwrap();
    let outside = root.path().join("outside");
    std::fs::write(&outside, b"untouched").unwrap();
    std::fs::hard_link(&outside, dest.join("data")).unwrap();
    let session = MockSession::new();
    session.add_dir("/tree");
    session.add_file("/tree/data", b"downloaded");
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let count = sshboss_engine::transfer::download_directory_recursive(&session, "/tree", &dest, "", &Default::default(), &mut logger, None).await.unwrap();
    assert_eq!(count, 1);
    assert_eq!(std::fs::read(outside).unwrap(), b"untouched");
    assert_eq!(std::fs::read(dest.join("data")).unwrap(), b"downloaded");
}

#[cfg(windows)]
#[tokio::test]
async fn recursive_download_rejects_windows_name_aliases_before_copying() {
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_dir("/tree");
    session.add_file("/tree/Readme", b"first");
    session.add_file("/tree/README", b"second");
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = sshboss_engine::transfer::download_directory_recursive(&session, "/tree", root.path(), "", &flags, &mut logger, None).await.unwrap_err();
    assert!(error.contains("differ only by case"), "{error}");
    assert_eq!(session.bytes_of("/tree/Readme").as_deref(), Some(b"first".as_slice()));
    assert_eq!(session.bytes_of("/tree/README").as_deref(), Some(b"second".as_slice()));
    assert!(!root.path().join("README").exists());
}

#[tokio::test]
async fn recursive_download_delete_does_not_remove_contents_through_remote_links() {
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_dir("/tree");
    session.add_dir("/tree/link");
    session.add_file("/tree/link/data", b"linked content");
    session.add_file("/tree/plain", b"ordinary content");
    session.link_paths.lock().unwrap().insert("/tree/link".into());
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let count = sshboss_engine::transfer::download_directory_recursive(&session, "/tree", root.path(), "", &flags, &mut logger, None).await.unwrap();
    assert_eq!(count, 2);
    assert_eq!(std::fs::read(root.path().join("link/data")).unwrap(), b"linked content");
    assert_eq!(session.bytes_of("/tree/link/data").as_deref(), Some(b"linked content".as_slice()));
    assert!(session.stat("/tree/link").await.unwrap().is_some());
    assert!(session.stat("/tree/plain").await.unwrap().is_none());
    assert!(session.stat("/tree").await.unwrap().is_some());
}

#[tokio::test]
async fn recursive_download_delete_retains_explicit_remote_directory_link_target() {
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_dir("/link");
    session.add_file("/link/data", b"linked content");
    session.link_paths.lock().unwrap().insert("/link".into());
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let count = sshboss_engine::transfer::download_directory_recursive(&session, "/link", root.path(), "", &flags, &mut logger, None).await.unwrap();
    assert_eq!(count, 1);
    assert_eq!(session.bytes_of("/link/data").as_deref(), Some(b"linked content".as_slice()));
    assert!(session.stat("/link").await.unwrap().is_some());
}

#[tokio::test]
async fn download_delete_copies_reported_file_link_without_removing_it() {
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_file("/link", b"linked content");
    session.link_paths.lock().unwrap().insert("/link".into());
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.delete_source = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    assert!(sshboss_engine::transfer::download_single_file(&session, "/link", None, &root.path().join("copy"), &flags, &mut logger, None).await.unwrap());
    assert_eq!(std::fs::read(root.path().join("copy")).unwrap(), b"linked content");
    assert_eq!(session.bytes_of("/link").as_deref(), Some(b"linked content".as_slice()));
}

#[cfg(unix)]
#[tokio::test]
async fn sync_apply_rejects_a_parent_replaced_by_a_symlink() {
    use std::os::unix::fs::symlink;
    use sshboss_engine::sync_planner::{apply_sync_plan, LocalSyncSession, SyncAction, SyncItem, SyncOptions, SyncState};
    let workspace = tempfile::tempdir().unwrap();
    let local = workspace.path().join("local");
    let outside = workspace.path().join("outside");
    std::fs::create_dir(&local).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("data"), b"keep").unwrap();
    symlink(&outside, local.join("folder")).unwrap();
    let session = MockSession::new();
    let item = SyncItem { action: SyncAction::DeleteLocal, rel_path: "folder/data".into(), is_directory: false,
        local_present: true, remote_present: false, local_size: 4, remote_size: 0, local_mtime: 0, remote_mtime: 0,
        local_mode: 0, remote_mode: 0, reason: "planned before replacement".into() };
    let mut state = SyncState::default();
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = apply_sync_plan(&session, &local, "/", &[item], &SyncOptions::default(), &mut state, &mut logger, None).await.unwrap_err();
    assert!(error.contains("symbolic link"), "{error}");
    assert_eq!(std::fs::read(outside.join("data")).unwrap(), b"keep");
    let local_session = LocalSyncSession::new(local.to_string_lossy().into_owned(), Arc::new(NativeLocalFs::new()));
    assert!(local_session.remove_file("/folder/data").await.is_err());
    assert_eq!(std::fs::read(outside.join("data")).unwrap(), b"keep");
}

#[cfg(unix)]
#[tokio::test]
async fn local_sync_preserves_leading_and_trailing_spaces_in_names() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("name"), b"keep").unwrap();
    std::fs::write(root.path().join(" name "), b"remove").unwrap();
    let session = sshboss_engine::sync_planner::LocalSyncSession::new(root.path().to_string_lossy().into_owned(), Arc::new(NativeLocalFs::new()));
    session.remove_file("/ name ").await.unwrap();
    assert_eq!(std::fs::read(root.path().join("name")).unwrap(), b"keep");
    assert!(!root.path().join(" name ").exists());
}

#[tokio::test]
async fn sync_preserves_destination_created_after_planning_on_both_sides() {
    use sshboss_engine::sync_planner::{apply_sync_plan, plan_synchronization, SyncAction, SyncMode, SyncOptions, SyncState};
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let session = MockSession::new();
    session.add_file("/remote.txt", b"remote source");
    let local = tempfile::tempdir().unwrap();
    let opts = SyncOptions { mode: SyncMode::Local, ..Default::default() };
    let mut state = SyncState::default();
    let plan = plan_synchronization(&session, local.path(), "/", &opts, &state, None).await.unwrap();
    assert!(plan.iter().any(|item| item.action == SyncAction::Download && item.rel_path == "remote.txt"));
    std::fs::write(local.path().join("remote.txt"), b"new local data").unwrap();
    let error = apply_sync_plan(&session, local.path(), "/", &plan, &opts, &mut state, &mut logger, None).await.unwrap_err();
    assert!(error.contains("changed since planning"), "{error}");
    assert_eq!(std::fs::read(local.path().join("remote.txt")).unwrap(), b"new local data");

    let session = MockSession::new();
    let local = tempfile::tempdir().unwrap();
    std::fs::write(local.path().join("local.txt"), b"local source").unwrap();
    let opts = SyncOptions { mode: SyncMode::Remote, ..Default::default() };
    let mut state = SyncState::default();
    let plan = plan_synchronization(&session, local.path(), "/", &opts, &state, None).await.unwrap();
    assert!(plan.iter().any(|item| item.action == SyncAction::Upload && item.rel_path == "local.txt"));
    session.add_file("/local.txt", b"new remote data");
    let error = apply_sync_plan(&session, local.path(), "/", &plan, &opts, &mut state, &mut logger, None).await.unwrap_err();
    assert!(error.contains("changed since planning"), "{error}");
    assert_eq!(session.bytes_of("/local.txt").as_deref(), Some(b"new remote data".as_slice()));
}

#[tokio::test]
async fn sync_preserves_saf_destination_created_after_planning() {
    use sshboss_engine::sync_planner::{apply_sync_plan, plan_synchronization, SyncAction, SyncMode, SyncOptions, SyncState};
    let bridge = Arc::new(MockBridge::with_file("existing", b"unchanged"));
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let session = MockSession::new();
    session.add_file("/new.txt", b"remote contents");
    let opts = SyncOptions { mode: SyncMode::Local, ..Default::default() };
    let mut state = SyncState::default();
    let root = std::path::Path::new(SAF_GRANTED_DIR);
    let plan = plan_synchronization(&session, root, "/", &opts, &state, Some(&fs)).await.unwrap();
    assert!(plan.iter().any(|item| item.action == SyncAction::Download && item.rel_path == "new.txt"));
    bridge.add_file(&MockBridge::doc_uri("new.txt"), b"new local data");
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let error = apply_sync_plan(&session, root, "/", &plan, &opts, &mut state, &mut logger, Some(&fs)).await.unwrap_err();
    assert!(error.contains("changed since planning"), "{error}");
    assert_eq!(bridge.bytes_of("new.txt").as_deref(), Some(b"new local data".as_slice()));
}

#[tokio::test]
async fn sync_applies_an_unchanged_planned_download() {
    use sshboss_engine::sync_planner::{apply_sync_plan, plan_synchronization, SyncMode, SyncOptions, SyncState};
    let root = tempfile::tempdir().unwrap();
    let session = MockSession::new();
    session.add_file("/file", b"expected content");
    let options = SyncOptions { mode: SyncMode::Local, ..Default::default() };
    let mut state = SyncState::default();
    let plan = plan_synchronization(&session, root.path(), "/", &options, &state, None).await.unwrap();
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "test").unwrap();
    let (applied, conflicts) = apply_sync_plan(&session, root.path(), "/", &plan, &options, &mut state, &mut logger, None).await.unwrap();
    assert_eq!((applied, conflicts), (1, 0));
    assert_eq!(std::fs::read(root.path().join("file")).unwrap(), b"expected content");
}

#[tokio::test]
async fn sync_preview_rejects_duplicate_granted_folder_display_names() {
    use sshboss_engine::sync_planner::{plan_synchronization, SyncMode, SyncOptions, SyncState};
    let bridge = Arc::new(MockBridge::with_file("unrelated", b"unrelated"));
    let first = bridge.add_opaque_file("id-one", "same.txt", b"first");
    let second = bridge.add_opaque_file("id-two", "same.txt", b"second");
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let session = MockSession::new();
    session.add_file("/same.txt", b"remote");
    let options = SyncOptions { mode: SyncMode::Local, ..Default::default() };
    let error = plan_synchronization(&session, std::path::Path::new(SAF_GRANTED_DIR), "/", &options, &SyncState::default(), Some(&fs)).await.unwrap_err();
    assert!(error.contains("multiple entries named"), "{error}");
    assert_eq!(bridge.bytes_of_uri(&first).as_deref(), Some(b"first".as_slice()));
    assert_eq!(bridge.bytes_of_uri(&second).as_deref(), Some(b"second".as_slice()));
    assert_eq!(session.bytes_of("/same.txt").as_deref(), Some(b"remote".as_slice()));
}

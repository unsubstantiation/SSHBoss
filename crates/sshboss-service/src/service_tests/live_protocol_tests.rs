//! Loopback protocol integration tests (SFTP, SCP, FTP, FTPS, WebDAV, S3, and proxy).

use super::*;

#[tokio::test]
async fn saved_ftp_session_tries_alternate_after_primary_refuses_connection() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let _ = stream.get_mut().write_all(b"220 test ready\r\n").await;
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap_or(0) == 0 { break; }
                    let reply = if line.starts_with("USER ") { "230 logged in\r\n" }
                        else if line.starts_with("FEAT") { "500 unsupported\r\n" }
                        else if line.starts_with("PWD") { "257 \"/\" is current directory\r\n" }
                        else { "200 OK\r\n" };
                    if stream.get_mut().write_all(reply.as_bytes()).await.is_err() { break; }
                }
            });
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let svc = container_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let saved = svc.dispatch(post("/api/sessions/save", json!({"name": "fallback", "session": {
        "protocol": "ftp", "host": "127.0.0.1", "port": dead_port, "username": "user",
        "alt_hostname": "127.0.0.1", "alt_port": port, "alt_fallback": true, "initial_dir": "/"
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let opened = svc.dispatch_async(post("/api/tabs/open", json!({"name": "fallback", "site_name": "fallback", "session": {}}))).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    assert_eq!(opened.payload["tab"]["session"]["host"], "127.0.0.1");
    assert_eq!(opened.payload["tab"]["session"]["port"], port);
    let store = SessionStore::load_from_dir(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("fallback").unwrap().host, "127.0.0.1");
    assert_eq!(store.find("fallback").unwrap().port, dead_port);
    let port_text = port.to_string();
    assert_eq!(store.find("fallback").unwrap().extra_fields.get("alt_port").map(String::as_str), Some(port_text.as_str()));
    assert!(auto_reconnect::load(tmp.path(), svc.secret_vault.as_ref()).unwrap().contains_key("fallback"));
    assert!(svc.state.lock().unwrap().logs.iter().any(|entry| entry["text"].as_str().unwrap_or("").contains(&format!("trying alternate host 127.0.0.1:{port}"))));

    let alt_direct = svc.dispatch_async(post("/api/tabs/open", json!({
        "name": "alt-direct",
        "site_name": "fallback",
        "session": {},
        "use_alt_host": true,
    }))).await;
    assert_eq!(alt_direct.status, 200, "{}", alt_direct.payload);
    assert_eq!(alt_direct.payload["tab"]["session"]["host"], "127.0.0.1");
    assert_eq!(alt_direct.payload["tab"]["session"]["port"], port);
    server.abort();
}

#[tokio::test]
async fn saved_dav_session_tries_alternate_when_primary_refuses_connection() {
    // A WebDAV connect performs no network I/O, so the fallback decision
    // comes from the pre-dial probe: a refused primary switches to the
    // alternate, a reachable primary never does. The alternate endpoint
    // is a real loopback DAV server because opening the tab still asks
    // it for the initial directory.
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    let dav_server = DavTestServer::start(DavServerConfig::default()).await;
    let alt_port = dav_server.port();
    let tmp = tempfile::tempdir().unwrap();
    let svc = container_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let saved = svc.dispatch(post("/api/sessions/save", json!({"name": "dav-fallback", "session": {
        "protocol": "dav", "host": "127.0.0.1", "port": dead_port, "username": "testuser", "password": "testpass",
        "alt_hostname": "127.0.0.1", "alt_port": alt_port, "alt_fallback": true, "initial_dir": "/"
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let opened = svc.dispatch_async(post("/api/tabs/open", json!({"name": "dav-fallback", "site_name": "dav-fallback", "session": {}}))).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    assert_eq!(opened.payload["tab"]["session"]["host"], "127.0.0.1");
    assert_eq!(opened.payload["tab"]["session"]["port"], alt_port);
    let store = SessionStore::load_from_dir(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("dav-fallback").unwrap().port, dead_port, "fallback must not rewrite the saved site");
    assert!(svc.state.lock().unwrap().logs.iter().any(|entry| entry["text"].as_str().unwrap_or("").contains(&format!("trying alternate host 127.0.0.1:{alt_port}"))));

    // A reachable primary is used as-is: no probe verdict, no switch.
    let saved = svc.dispatch(post("/api/sessions/save", json!({"name": "dav-primary-up", "session": {
        "protocol": "dav", "host": "127.0.0.1", "port": alt_port, "username": "testuser", "password": "testpass",
        "alt_hostname": "127.0.0.1", "alt_port": dead_port, "alt_fallback": true, "initial_dir": "/"
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let opened = svc.dispatch_async(post("/api/tabs/open", json!({"name": "dav-primary-up", "site_name": "dav-primary-up", "session": {}}))).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    assert_eq!(opened.payload["tab"]["session"]["port"], alt_port);
}

#[test]
fn s3_secrets_are_not_returned_or_saved_as_plaintext() {
    let root = std::env::temp_dir().join(format!("sshboss-s3-secrets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let svc = container_service(root.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let body = json!({"name": "s3-test", "session": {"protocol": "s3", "host": "example.test", "username": "access", "password": "secret", "s3_session_token": "token"}});
    let (spec, clean) = tabs::parse_gui_session_spec(&body["session"], None, &root, svc.secret_vault.as_ref()).unwrap();
    assert_eq!(spec.session.username, "access");
    assert_eq!(spec.session.password.as_deref(), Some("secret"));
    assert!(clean.get("password").is_none());
    assert!(clean.get("s3_session_token").is_none());
    let reply = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(), body });
    assert_eq!(reply.status, 200, "{}", reply.payload);
    let view = tabs::stored_site_to_gui_json(&tabs::build_stored_site_for_save("old", &spec));
    assert!(view.get("password").is_none());
    assert!(view.get("s3_session_token").is_none());
    let _ = std::fs::remove_dir_all(root);
}

/// A saved STS token is a credential the user opted to remember: it round
/// trips through the sealed session store, is never handed to the page, an
/// absent field keeps it, and an explicit empty value clears it.
#[test]
fn saved_s3_session_token_round_trips_and_clears_explicitly() {
    let root = std::env::temp_dir().join(format!("sshboss-s3-token-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let svc = container_service(root.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let save = |token: Option<&str>| {
        let mut session = json!({"protocol": "s3", "host": "example.test",
            "username": "access", "password": "secret"});
        if let Some(token) = token {
            session["s3_session_token"] = json!(token);
        }
        svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(),
            body: json!({"name": "s3-token", "session": session}) })
    };
    let stored_token = || SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap()
        .find("s3-token")
        .and_then(|site| site.extra_fields.get("s3_session_token").cloned());

    let reply = save(Some("  sts-token-value  "));
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored_token().as_deref(), Some("sts-token-value"));

    let site = SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap()
        .find("s3-token").cloned().expect("saved site");
    let view = tabs::stored_site_to_gui_json(&site);
    assert!(view.get("s3_session_token").is_none(), "the page must never receive the token");
    assert_eq!(view.get("has_s3_session_token").and_then(Value::as_bool), Some(true));

    // Re-saving the form without touching the field keeps the stored token.
    let reply = save(None);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored_token().as_deref(), Some("sts-token-value"));

    // The remember switch sends an empty value when it drops secrets.
    let reply = save(Some(""));
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored_token(), None);
    let _ = std::fs::remove_dir_all(root);
}

/// The token's recorded expiry is stored beside the token, shown to the
/// page (it is not a secret), carried over when a re-save omits it, and
/// dropped with the token; a typed expiry on a non-S3 site is refused.
#[test]
fn saved_s3_session_token_expiry_round_trips_and_follows_the_token() {
    let root = std::env::temp_dir().join(format!("sshboss-s3-expiry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let svc = container_service(root.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let save = |session: Value| {
        svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(),
            body: json!({"name": "s3-expiry", "session": session}) })
    };
    let stored = |key: &str| SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap()
        .find("s3-expiry")
        .and_then(|site| site.extra_fields.get(key).cloned());
    let base = || json!({"protocol": "s3", "host": "example.test",
        "username": "access", "password": "secret", "s3_session_token": "sts-token-value"});

    let mut session = base();
    session["s3_session_token_expires_at"] = json!(1_900_000_000_000u64);
    let reply = save(session);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_session_token_expires_at").as_deref(), Some("1900000000000"));

    let site = SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap().find("s3-expiry").cloned().expect("saved site");
    let view = tabs::stored_site_to_gui_json(&site);
    assert_eq!(view.get("s3_session_token_expires_at").and_then(Value::as_u64), Some(1_900_000_000_000));

    // A re-save that omits the field keeps the stored expiry with the token.
    let reply = save(base());
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_session_token_expires_at").as_deref(), Some("1900000000000"));

    // Explicit null (the form's cleared input) drops it; the token stays.
    let mut session = base();
    session["s3_session_token_expires_at"] = Value::Null;
    let reply = save(session);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_session_token_expires_at"), None);
    assert_eq!(stored("s3_session_token").as_deref(), Some("sts-token-value"));

    // Clearing the token drops the expiry with it.
    let mut session = base();
    session["s3_session_token"] = json!("");
    session["s3_session_token_expires_at"] = json!(1_900_000_000_000u64);
    let reply = save(session);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_session_token"), None);
    assert_eq!(stored("s3_session_token_expires_at"), None);

    // A typed expiry on a non-S3 site is refused like a typed token.
    let reply = save(json!({"protocol": "sftp", "host": "example.test", "username": "u",
        "s3_session_token_expires_at": 1_900_000_000_000u64}));
    assert_eq!(reply.status, 400, "{}", reply.payload);

    // A malformed expiry is refused before anything is stored.
    let mut session = base();
    session["s3_session_token_expires_at"] = json!("not-a-number");
    let reply = save(session);
    assert_eq!(reply.status, 400, "{}", reply.payload);
    let _ = std::fs::remove_dir_all(root);
}

/// STS refresh settings validate strictly; the minted pair (written by a
/// completed refresh, never by the page) is carried beside its token on
/// re-saves, never returned to the page, and invalidated by a manually
/// pasted token or by clearing the token.
#[test]
fn s3_sts_refresh_settings_validate_and_minted_pair_follows_the_token() {
    let root = std::env::temp_dir().join(format!("sshboss-s3-refresh-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let svc = container_service(root.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let save = |session: Value| {
        svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(),
            body: json!({"name": "s3-refresh", "session": session}) })
    };
    let stored = |key: &str| SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap()
        .find("s3-refresh")
        .and_then(|site| site.extra_fields.get(key).cloned());
    let base = || json!({"protocol": "s3", "host": "example.test",
        "username": "access", "password": "secret", "s3_session_token": "sts-token-value",
        "s3_session_token_expires_at": 1_900_000_000_000u64});
    let mint_pair = || {
        let mut store = SessionStore::load_from_dir(&root, svc.secret_vault.as_ref()).unwrap();
        let mut site = store.find("s3-refresh").cloned().expect("saved site");
        site.extra_fields.insert("s3_sts_access_key_id".into(), "ASIAEXAMPLE".into());
        site.extra_fields.insert("s3_sts_secret_access_key".into(), "minted-secret".into());
        store.upsert(site);
        store.save_to_dir(&root, svc.secret_vault.as_ref()).unwrap();
    };

    // Valid refresh settings persist as plain fields.
    let mut session = base();
    session["s3_token_refresh"] = json!("sts");
    session["s3_token_refresh_duration_secs"] = json!(3600);
    session["s3_sts_endpoint"] = json!("https://sts.example.test");
    let reply = save(session);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_token_refresh").as_deref(), Some("sts"));
    assert_eq!(stored("s3_token_refresh_duration_secs").as_deref(), Some("3600"));
    assert_eq!(stored("s3_sts_endpoint").as_deref(), Some("https://sts.example.test"));

    // Invalid shapes are refused before anything is stored.
    let mut session = base();
    session["s3_token_refresh"] = json!("bogus");
    assert_eq!(save(session).status, 400);
    let mut session = base();
    session["s3_token_refresh_duration_secs"] = json!(60);
    assert_eq!(save(session).status, 400);
    let mut session = base();
    session["s3_sts_endpoint"] = json!("http://sts.example.test");
    assert_eq!(save(session).status, 400);

    // A completed refresh stores the minted pair; the page sees only the
    // marker (and the plain refresh settings).
    mint_pair();
    let site = SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap().find("s3-refresh").cloned().expect("saved site");
    let view = tabs::stored_site_to_gui_json(&site);
    assert!(view.get("s3_sts_access_key_id").is_none(), "the page must never receive the minted pair");
    assert!(view.get("s3_sts_secret_access_key").is_none());
    assert_eq!(view.get("has_s3_sts_credentials").and_then(Value::as_bool), Some(true));
    assert_eq!(view.get("s3_token_refresh").and_then(Value::as_str), Some("sts"));

    // A re-save that touches neither the token nor the minted pair (the
    // page sends neither) keeps the minted credentials beside the token.
    // The plain refresh mode round-trips through the form like every
    // other non-secret field.
    let bare = json!({"protocol": "s3", "host": "example.test",
        "username": "access", "password": "secret", "s3_token_refresh": "sts"});
    let reply = save(bare);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_sts_secret_access_key").as_deref(), Some("minted-secret"));
    assert_eq!(stored("s3_token_refresh").as_deref(), Some("sts"));

    // Pasting a fresh token invalidates the pair minted for the old one.
    let mut session = base();
    session["s3_session_token"] = json!("pasted-token");
    let reply = save(session);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_sts_secret_access_key"), None);
    assert_eq!(stored("s3_sts_access_key_id"), None);

    // Clearing the token drops the pair with it.
    mint_pair();
    let mut session = base();
    session["s3_session_token"] = json!("");
    let reply = save(session);
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(stored("s3_sts_secret_access_key"), None);
    assert_eq!(stored("s3_session_token"), None);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn invalid_s3_session_tokens_are_refused_before_anything_is_stored() {
    let root = std::env::temp_dir().join(format!("sshboss-s3-token-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let svc = container_service(root.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let save = |protocol: &str, token: &str| {
        svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(),
            body: json!({"name": "s3-token-bad", "session": {"protocol": protocol,
                "host": "example.test", "username": "access", "password": "secret",
                "s3_session_token": token}}) })
    };
    assert_eq!(save("s3", &"x".repeat(4097)).status, 400);
    assert_eq!(save("s3", "line\nbreak").status, 400);
    assert_eq!(save("sftp", "sts-token-value").status, 400);
    assert!(SessionStore::load_from_dir(&root, svc.secret_vault.as_ref())
        .unwrap()
        .find("s3-token-bad")
        .is_none());
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_s3_editor_conditional_save_rejects_changed_object() {
    if std::env::var_os("SSHBOSS_LIVE_S3").is_none() { return; }
    use sshboss_test_support::{S3ServerConfig, S3TestServer};
    let tmp = tempfile::tempdir().unwrap();
    let server = S3TestServer::start(S3ServerConfig {
        seed_photos: true,
        ..Default::default()
    })
    .await;
    let port = server.port();
    let ca_file = server.write_ca_cert(tmp.path());
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session":{"protocol":"s3", "host":"127.0.0.1", "port":port, "username":"AKIDTEST", "password":"testsecret42", "s3_region":"us-east-1", "ca_certificate_file":ca_file, "local_dir":tmp.path(), "initial_dir":"/photos"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let session = svc.state.lock().unwrap().tabs[&id].remote.as_ref().unwrap().clone();
    let path = "/photos/editor.txt";
    sshboss_proto::upload_bytes(session.as_ref(), path, b"original", Default::default()).await.unwrap();
    let read = || ApiEnvelope { method:"GET".into(), path:format!("/api/remote/edit?tab={id}&path=%2Fphotos%2Feditor.txt"), body:json!({}) };
    let opened = svc.dispatch_async(read()).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    sshboss_proto::upload_bytes(session.as_ref(), path, b"other", Default::default()).await.unwrap();
    let body = |tag: Value| json!({"tab":id,"path":path,"content":"edited","base_etag":tag});
    assert_ne!(svc.dispatch_async(post("/api/remote/save", body(opened.payload["info"]["etag"].clone()))).await.status, 200);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), path, Default::default()).await.unwrap(), b"other");
    let reloaded = svc.dispatch_async(read()).await;
    let saved = svc.dispatch_async(post("/api/remote/save", body(reloaded.payload["info"]["etag"].clone()))).await;
    assert_eq!(saved.status, 200, "{}", saved.payload);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), path, Default::default()).await.unwrap(), b"edited");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_s3_resume_recovery() {
    if std::env::var_os("SSHBOSS_LIVE_S3").is_none() { return; }
    use sshboss_test_support::{S3ServerConfig, S3TestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-s3-resume-recovery-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp); std::fs::create_dir_all(&tmp).unwrap();
    let local = tmp.join("local"); std::fs::create_dir_all(&local).unwrap();
    let server = S3TestServer::start(S3ServerConfig {
        seed_photos: true,
        drop_next_get: "/photos/resume-drop.bin".to_string(),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let ca_file = server.write_ca_cert(&tmp);
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": ca_file, "local_dir": local, "initial_dir": "/photos"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let data = vec![75u8; 128 * 1024];
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/resume-drop.bin", &data, Default::default()).await.unwrap();
    for retry in [false, true] {
        let idx = svc.queue.snapshot().0.len();
        let queued = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["resume-drop.bin"], "resume": true}))).await;
        assert_eq!(queued.status, 200, "{}", queued.payload);
        let mut terminal = false;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if let Some(status) = tasks.get(idx).and_then(|t| t["status"].as_str()) {
                if status == "Completed" || status == "Failed" {
                    assert_eq!(status == "Completed", retry, "{:?}", tasks.get(idx));
                    terminal = true; break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(terminal);
        let checkpoint = std::fs::read(local.join("resume-drop.bin.filepart")).unwrap();
        assert!(!checkpoint.is_empty() && checkpoint.len() < data.len());
        assert_eq!(checkpoint.as_slice(), &data[..checkpoint.len()]);
        if retry { assert_eq!(std::fs::read(local.join("resume-drop.bin")).unwrap(), data); }
        else { assert!(!local.join("resume-drop.bin").exists()); }
    }
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_s3_remote_copy() {
    if std::env::var_os("SSHBOSS_LIVE_S3").is_none() { return; }
    use sshboss_test_support::{DavServerConfig, DavTestServer, S3ServerConfig, S3TestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-s3-copy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp); std::fs::create_dir_all(&tmp).unwrap();
    let s3 = S3TestServer::start(S3ServerConfig {
        seed_photos: true,
        ..Default::default()
    })
    .await;
    let s3_port = s3.port();
    let ca_file = s3.write_ca_cert(&tmp);
    let dav = DavTestServer::start(DavServerConfig::default()).await;
    let dav_port = dav.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let source_tab = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": s3_port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": ca_file, "local_dir": tmp, "initial_dir": "/photos"}}))).await;
    assert_eq!(source_tab.status, 200, "{}", source_tab.payload);
    let source_id = source_tab.payload["tab"]["id"].as_u64().unwrap();
    let dest_tab = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": dav_port, "username": "testuser", "password": "testpass", "local_dir": tmp, "initial_dir": "/"}}))).await;
    assert_eq!(dest_tab.status, 200, "{}", dest_tab.payload);
    let dest_id = dest_tab.payload["tab"]["id"].as_u64().unwrap();
    let source = svc.state.lock().unwrap().tabs.get(&source_id).unwrap().remote.as_ref().unwrap().clone();
    let dest = svc.state.lock().unwrap().tabs.get(&dest_id).unwrap().remote.as_ref().unwrap().clone();
    let copy = |name: &str, target: u64, dir: &str| json!({"tab": source_id, "target": format!("tab:{target}"), "directory": dir, "names": [name]});
    sshboss_proto::upload_bytes(source.as_ref(), "/photos/copy.txt", b"S3 source", Default::default()).await.unwrap();
    for (target, dir, dest_path) in [(dest_id, "/", "/copy.txt"), (source_id, "/photos/sub", "/photos/sub/copy.txt")] {
        let idx = svc.queue.snapshot().0.len();
        let response = svc.dispatch_async(post("/api/remote/transfer", copy("copy.txt", target, dir))).await;
        assert_eq!(response.status, 200, "{}", response.payload);
        let mut done = false;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("S3 copy failed: {:?}", tasks.get(idx)); }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(done);
        let target_session = if target == source_id { source.as_ref() } else { dest.as_ref() };
        assert_eq!(sshboss_proto::download_bytes(target_session, dest_path, Default::default()).await.unwrap(), b"S3 source");
    }
    assert_eq!(sshboss_proto::download_bytes(source.as_ref(), "/photos/copy.txt", Default::default()).await.unwrap(), b"S3 source");
    // The target appeared after enqueue; exclusive creation must not replace it.
    sshboss_proto::upload_bytes(source.as_ref(), "/photos/target-race.txt", b"source", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let response = svc.dispatch_async(post("/api/remote/transfer", copy("target-race.txt", dest_id, "/"))).await;
    assert_eq!(response.status, 200);
    sshboss_proto::upload_bytes(dest.as_ref(), "/target-race.txt", b"other client", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("S3 copy replaced competing destination"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(dest.as_ref(), "/target-race.txt", Default::default()).await.unwrap(), b"other client");
    // The captured source ETag must still match at download time.
    sshboss_proto::upload_bytes(source.as_ref(), "/photos/source-race.txt", b"original", Default::default()).await.unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let response = svc.dispatch_async(post("/api/remote/transfer", copy("source-race.txt", dest_id, "/"))).await;
    assert_eq!(response.status, 200);
    sshboss_proto::upload_bytes(source.as_ref(), "/photos/source-race.txt", b"changed!", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed S3 source was copied"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert!(dest.stat("/source-race.txt").await.unwrap().is_none());
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": source_id, "target": format!("tab:{dest_id}"), "directory": "/", "names": ["copy.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    // Note: `/copy.txt` already exists on `dest` from earlier copy, so exclusive move fails without deleting S3 source!
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("move overwrote existing destination"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert_eq!(sshboss_proto::download_bytes(source.as_ref(), "/photos/copy.txt", Default::default()).await.unwrap(), b"S3 source");
    // Moving to a fresh destination uploads conditionally and deletes the S3 source conditionally.
    dest.mkdir("/moved").await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let moved_ok = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": source_id, "target": format!("tab:{dest_id}"), "directory": "/moved", "names": ["copy.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved_ok.status, 200, "{}", moved_ok.payload);
    let mut done = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("S3 cross-move failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(done);
    assert_eq!(sshboss_proto::download_bytes(dest.as_ref(), "/moved/copy.txt", Default::default()).await.unwrap(), b"S3 source");
    assert!(source.stat("/photos/copy.txt").await.unwrap().is_none());
    drop(s3); drop(dav); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_s3_verified_resume() {
    if std::env::var_os("SSHBOSS_LIVE_S3").is_none() { return; }
    use sshboss_test_support::{S3ServerConfig, S3TestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-s3-resume-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local"); std::fs::create_dir_all(&local).unwrap();
    let server = S3TestServer::start(S3ServerConfig {
        seed_photos: true,
        get_delay: std::time::Duration::from_millis(5),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let ca_file = server.write_ca_cert(&tmp);
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    // The versions dialog queues a version-scoped verified resume and
    // never adopts another version's partial or overwrites a destination.
    let version_bytes = b"original version payload";
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/versioned-resume.bin", version_bytes, Default::default()).await.unwrap();
    let versions = session.s3_list_versions("/photos/versioned-resume.bin").await.unwrap();
    let version_id = versions.iter().find(|v| v.is_latest && !v.is_delete_marker).unwrap().version_id.clone();
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/versioned-resume.bin", b"newest version payload!!", Default::default()).await.unwrap();
    svc.state.lock().unwrap().tabs.get_mut(&id).unwrap().remote_dir = "/photos".into();
    let target = local.join("versioned-copy.bin");
    let checkpoint = sshboss_engine::transfer::local_stage_path(&target, Some(&version_id)).unwrap();
    let other_checkpoint = sshboss_engine::transfer::local_stage_path(&target, Some("unrelated-version")).unwrap();
    std::fs::write(&checkpoint, &version_bytes[..8]).unwrap();
    std::fs::write(&other_checkpoint, b"other version").unwrap();
    let body = json!({"tab": id, "name": "versioned-resume.bin", "version_id": version_id, "local_dir": local, "target_name": "versioned-copy.bin", "resume": true});
    std::fs::write(&target, b"existing destination").unwrap();
    let refusal = svc.dispatch_async(post("/api/s3/version-download", body.clone())).await;
    assert_eq!(refusal.status, 400, "{}", refusal.payload);
    assert_eq!(std::fs::read(&target).unwrap(), b"existing destination");
    std::fs::remove_file(&target).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/s3/version-download", body.clone())).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut complete = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        match tasks.get(idx).and_then(|t| t["status"].as_str()) {
            Some("Completed") => { complete = true; break; }
            Some("Failed") => panic!("version resume failed: {:?}", tasks[idx]),
            _ => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    assert!(complete);
    assert_eq!(std::fs::read(&target).unwrap(), version_bytes);
    assert_eq!(std::fs::read(&checkpoint).unwrap(), &version_bytes[..8]);
    assert_eq!(std::fs::read(&other_checkpoint).unwrap(), b"other version");
    // A changed checkpoint is rejected without publishing a destination.
    std::fs::remove_file(&target).unwrap();
    std::fs::write(&checkpoint, b"stale").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/s3/version-download", body)).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        match tasks.get(idx).and_then(|t| t["status"].as_str()) {
            Some("Failed") => { failed = true; break; }
            Some("Completed") => panic!("stale version checkpoint was published"),
            _ => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
    assert!(failed);
    assert!(!target.exists());
    assert_eq!(std::fs::read(&checkpoint).unwrap(), b"stale");
    let bytes = b"verified S3 resume payload";
    for (name, partial, succeeds) in [
        ("resume-ok.bin", Some(&bytes[..8]), true),
        ("resume-complete.bin", Some(&bytes[..]), true),
        ("resume-fresh.bin", None, true),
        ("resume-mismatch.bin", Some(&b"incorrect"[..]), false),
        ("resume-oversize.bin", Some(&b"this local partial is longer than the source object"[..]), false),
        ("resume-bad-prefix.bin", Some(&bytes[..8]), false),
        ("resume-bad-tail.bin", Some(&bytes[..8]), false),
        ("resume-mid-change.bin", Some(&bytes[..8]), false),
        ("resume-redirect.bin", None, false),
        ("resume-accepted.bin", None, false),
        ("resume-noetag.bin", None, false),
    ] {
        sshboss_proto::upload_bytes(session.as_ref(), &format!("/photos/{name}"), bytes, Default::default()).await.unwrap();
        let checkpoint = local.join(format!("{name}.filepart"));
        if let Some(data) = partial { std::fs::write(&checkpoint, data).unwrap(); }
        let idx = svc.queue.snapshot().0.len();
        let queued = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": [name], "resume": true}))).await;
        assert_eq!(queued.status, 200, "{}", queued.payload);
        let mut terminal = false;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if let Some(status) = tasks.get(idx).and_then(|t| t["status"].as_str()) {
                if status == "Completed" || status == "Failed" {
                    assert_eq!(status == "Completed", succeeds, "{name}: {:?}", tasks.get(idx));
                    terminal = true; break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(terminal, "resume timed out: {name}");
        if succeeds { assert_eq!(std::fs::read(local.join(name)).unwrap(), bytes); }
        else { assert!(!local.join(name).exists()); }
        if let Some(data) = partial { assert_eq!(std::fs::read(checkpoint).unwrap(), data); }
    }
    // Capture the ETag at enqueue, then replace the object before the
    // queued request executes: the conditional GET must fail closed.
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/resume-race.bin", bytes, Default::default()).await.unwrap();
    std::fs::write(local.join("resume-race.bin.filepart"), &bytes[..8]).unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["resume-race.bin"], "resume": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/resume-race.bin", b"changed S3 resume payload!", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed S3 source was resumed"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert!(!local.join("resume-race.bin").exists());
    assert_eq!(std::fs::read(local.join("resume-race.bin.filepart")).unwrap(), &bytes[..8]);
    // Some S3-compatible providers ignore If-Match. Even when the prefix
    // still matches, a different response ETag must prevent publication.
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/resume-ignore.bin", bytes, Default::default()).await.unwrap();
    std::fs::write(local.join("resume-ignore.bin.filepart"), &bytes[..8]).unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["resume-ignore.bin"], "resume": true}))).await;
    assert_eq!(queued.status, 200);
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/resume-ignore.bin", b"verified DIFFERENT payload", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") {
            assert!(tasks[idx]["error"].as_str().unwrap_or("").contains("ETag"), "{:?}", tasks[idx]);
            failed = true; break;
        }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("ignored S3 precondition was accepted"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert!(!local.join("resume-ignore.bin").exists());
    assert_eq!(std::fs::read(local.join("resume-ignore.bin.filepart")).unwrap(), &bytes[..8]);
    Box::pin(exercise_s3_resume_cancellation(&svc, id, &local, session.as_ref())).await;
    assert!(!std::fs::read_dir(&local).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")));
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_s3_gui_download() {
    if std::env::var_os("SSHBOSS_LIVE_S3").is_none() { return; }
    use sshboss_test_support::{S3ServerConfig, S3TestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-s3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local"); std::fs::create_dir_all(&local).unwrap();
    let server = S3TestServer::start(S3ServerConfig {
        seed_photos: true,
        get_delay: std::time::Duration::from_millis(5),
        part_delay: std::time::Duration::from_millis(100),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let ca_file = server.write_ca_cert(&tmp);
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    assert!(open.payload["tab"]["session"].get("password").is_none());
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2Fphotos"), body: json!({}) }).await;
    assert_eq!(list.status, 200, "{}", list.payload);
    assert!(list.payload["entries"].as_array().unwrap().iter().any(|e| e["name"] == "seed.txt"));
    // Existing user partials must not be consumed or removed by a fresh download.
    std::fs::write(local.join("seed.txt.filepart"), b"unrelated partial").unwrap();
    let download = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["seed.txt"]}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("S3 download failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done, "S3 download timed out");
    assert_eq!(std::fs::read(local.join("seed.txt")).unwrap(), b"S3 verified download");
    assert_eq!(std::fs::read(local.join("seed.txt.filepart")).unwrap(), b"unrelated partial");
    assert!(!std::fs::read_dir(&local).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")));
    std::fs::write(local.join("upload.txt"), b"S3 exclusive upload").unwrap();
    let upload = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"]}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    let mut uploaded = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(1).and_then(|t| t["status"].as_str()) == Some("Completed") { uploaded = true; break; }
        if tasks.get(1).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("S3 upload failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(uploaded, "S3 upload timed out");
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let uploaded_bytes = sshboss_proto::download_bytes(session.as_ref(), "/photos/upload.txt", Default::default()).await.unwrap();
    assert_eq!(uploaded_bytes, b"S3 exclusive upload");
    let mut flags = sshboss_engine::transfer::TransferFlags::default(); flags.no_clobber = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let collision = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("upload.txt"), "/photos/seed.txt", &flags, &mut logger, None).await;
    assert!(collision.is_err());
    let seed = sshboss_proto::download_bytes(session.as_ref(), "/photos/seed.txt", Default::default()).await.unwrap();
    assert_eq!(seed, b"S3 verified download");
    // Capture the initial ETag, then change the object while the approved
    // request is queued; If-Match must preserve the concurrent contents.
    let conflict = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"]}))).await;
    assert_eq!(conflict.status, 202, "{}", conflict.payload);
    let versions = conflict.payload["conflict_versions"].clone();
    assert!(versions["upload.txt"].as_str().is_some());
    svc.queue.pause();
    let race_index = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"], "overwrite": "overwrite", "conflict_versions": versions}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/upload.txt", b"changed after approval", Default::default()).await.unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(race_index).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(race_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("conditional S3 overwrite replaced a changed object"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed, "changed object must reject the overwrite");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/upload.txt", Default::default()).await.unwrap(), b"changed after approval");
    let conflict = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"]}))).await;
    let versions = conflict.payload["conflict_versions"].clone();
    let success_index = svc.queue.snapshot().0.len();
    let approved = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"], "overwrite": "overwrite", "conflict_versions": versions}))).await;
    assert_eq!(approved.status, 200, "{}", approved.payload);
    let mut completed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(success_index).and_then(|t| t["status"].as_str()) == Some("Completed") { completed = true; break; }
        if tasks.get(success_index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("unchanged S3 object overwrite failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(completed);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/upload.txt", Default::default()).await.unwrap(), b"S3 exclusive upload");
    // Large conditional uploads use unique multipart upload IDs. A
    // cancelled attempt must abort that ID without deleting an object.
    let multipart_path = local.join("multipart.bin");
    let multipart_bytes = vec![61u8; 17 * 1024 * 1024];
    std::fs::write(&multipart_path, &multipart_bytes).unwrap();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let on_progress = Arc::clone(&cancel);
    let stop = move |_: u64, _: u64| on_progress.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut multipart_flags = sshboss_engine::transfer::TransferFlags::default();
    multipart_flags.no_clobber = true;
    multipart_flags.cancel_flag = Some(cancel);
    let interrupted = sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-cancel.bin", &multipart_flags, &mut logger, Some(&stop)).await;
    assert!(interrupted.is_err(), "multipart cancellation unexpectedly succeeded");
    assert!(interrupted.unwrap_err().contains("Multipart upload was aborted"));
    assert!(session.stat("/photos/multipart-cancel.bin").await.unwrap().is_none());
    assert!(multipart_path.exists());
    // Successful no-replace completion publishes only after all parts.
    multipart_flags.cancel_flag = None;
    let complete = sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-success.bin", &multipart_flags, &mut logger, None).await;
    assert!(complete.is_ok(), "{complete:?}");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/multipart-success.bin", Default::default()).await.unwrap(), multipart_bytes);
    // A competing object cannot be overwritten by conditional completion.
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/multipart-conflict.bin", b"other actor", Default::default()).await.unwrap();
    let conflict = sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-conflict.bin", &multipart_flags, &mut logger, None).await;
    assert!(conflict.is_err());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/multipart-conflict.bin", Default::default()).await.unwrap(), b"other actor");
    // Cancellation via the public queue also preserves the abort result.
    let queued_file = local.join("multipart-queued.bin");
    std::fs::write(&queued_file, vec![63u8; 64 * 1024 * 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["multipart-queued.bin"]}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let task_id = poll_task_running(&svc, idx, 1000, 5, "multipart upload finished before cancellation").await;
    // A second app session sharing the journal must not abort an upload
    // while its originating instance still holds the OS file lock.
    let second = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(second.status, 200, "{}", second.payload);
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("multipart upload did not start")}))).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    let mut stopped = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") {
            assert!(tasks[idx]["error"].as_str().unwrap_or("").contains("Multipart upload was aborted"), "{:?}", tasks[idx]);
            stopped = true; break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped);
    assert!(session.stat("/photos/multipart-queued.bin").await.unwrap().is_none());
    // Multipart overwrite must use the originally approved ETag at
    // completion, not merely check before uploading its parts.
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/multipart-match.bin", b"first version", Default::default()).await.unwrap();
    let old_etag = session.s3_get_etag("/photos/multipart-match.bin").await.unwrap().unwrap();
    sshboss_proto::upload_bytes(session.as_ref(), "/photos/multipart-match.bin", b"changed version", Default::default()).await.unwrap();
    let mut approved = sshboss_engine::transfer::TransferFlags::default();
    approved.overwrite_etag = Some(old_etag);
    let rejected = sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-match.bin", &approved, &mut logger, None).await;
    assert!(rejected.is_err());
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/multipart-match.bin", Default::default()).await.unwrap(), b"changed version");
    approved.overwrite_etag = Some(session.s3_get_etag("/photos/multipart-match.bin").await.unwrap().unwrap());
    let replaced = sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-match.bin", &approved, &mut logger, None).await;
    assert!(replaced.is_ok(), "{replaced:?}");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/multipart-match.bin", Default::default()).await.unwrap(), multipart_bytes);
    let state = server.state();
    assert_eq!(state["active_uploads"], 0, "multipart upload IDs leaked: {state}");
    let history = state["multipart_history"].as_array().unwrap();
    assert!(history.iter().any(|e| e["action"] == "abort" && e["key"] == "multipart-cancel.bin"));
    assert!(history.iter().any(|e| e["action"] == "abort" && e["key"] == "multipart-conflict.bin"));
    assert!(history.iter().any(|e| e["action"] == "abort" && e["key"] == "multipart-queued.bin"));
    assert!(history.iter().any(|e| e["action"] == "abort" && e["key"] == "multipart-match.bin"));
    assert!(history.iter().any(|e| e["action"] == "complete" && e["key"] == "multipart-success.bin"));
    // A server that stalls an abort response must not hang cancellation.
    // The unconfirmed upload ID stays journaled for the next connection.
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trigger = Arc::clone(&cancel);
    let stop = move |_: u64, _: u64| trigger.store(true, std::sync::atomic::Ordering::SeqCst);
    multipart_flags.cancel_flag = Some(cancel);
    let stalled = tokio::time::timeout(std::time::Duration::from_secs(12), sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-abort-stall.bin", &multipart_flags, &mut logger, Some(&stop))).await.expect("stalled S3 abort hung cancellation").unwrap_err();
    assert!(stalled.contains("abort timed out") && stalled.contains("not confirmed"), "{stalled}");
    assert!(session.stat("/photos/multipart-abort-stall.bin").await.unwrap().is_none());
    let journaled = || svc.secret_vault.list_protected_domains(&svc.config_root(), "s3-cleanup:").unwrap();
    assert_eq!(journaled().len(), 1, "unconfirmed abort must remain journaled");
    let retried = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(retried.status, 200, "{}", retried.payload);
    assert!(journaled().is_empty(), "reconnection should resolve the timed-out abort");
    // If abort fails, report the upload ID for later inspection instead of
    // claiming cleanup succeeded or deleting the destination pathname.
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trigger = Arc::clone(&cancel);
    let stop = move |_: u64, _: u64| trigger.store(true, std::sync::atomic::Ordering::SeqCst);
    multipart_flags.cancel_flag = Some(cancel);
    let failed_abort = sshboss_engine::transfer::upload_single_file(session.as_ref(), &multipart_path, "/photos/multipart-abort-failure.bin", &multipart_flags, &mut logger, Some(&stop)).await.unwrap_err();
    assert!(failed_abort.contains("abort was not confirmed"), "{failed_abort}");
    assert!(failed_abort.contains("upload ID"), "{failed_abort}");
    assert!(session.stat("/photos/multipart-abort-failure.bin").await.unwrap().is_none());
    let failed = journaled();
    assert_eq!(failed.len(), 1, "failed abort must be recorded exactly once");
    let record = svc.secret_vault.read_protected(&svc.config_root(), &failed[0]).unwrap().unwrap();
    let journal_text = String::from_utf8(record.to_vec()).unwrap();
    assert!(!journal_text.contains("testsecret42") && !journal_text.contains("AKIDTEST"));
    // Every record is owned through its lock file, as another client's is.
    let add_record = |id: char, change: &dyn Fn(&mut Value)| {
        let id = id.to_string().repeat(32);
        let mut value: Value = serde_json::from_slice(&record).unwrap();
        change(&mut value);
        std::fs::write(svc.config_root().join(format!("s3-conditional-cleanup/upload-{id}.lock")), b"").unwrap();
        let domain = format!("s3-cleanup:{id}");
        svc.secret_vault.write_protected(&svc.config_root(), &domain, &serde_json::to_vec(&value).unwrap()).unwrap();
        domain
    };
    // A record for a different endpoint identity must never be retried.
    let foreign = add_record('a', &|value| value["endpoint"] = json!("different-endpoint"));
    // Seed another client's upload for the same destination key. Only our
    // journaled upload ID may be aborted on reconnect.
    server.seed_unrelated_upload();
    // Reconnecting retries only the recorded upload ID; the fixture now
    // allows the abort. Existing destination objects remain untouched.
    let reopened = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    assert_eq!(journaled(), [foreign.clone()], "only this endpoint's upload is resolved");
    let state = server.state();
    assert_eq!(state["active_uploads"], 1, "reconnect must only abort the recorded upload: {state}");
    assert_eq!(state["active_upload_ids"], json!(["test-unrelated-upload"]), "unrelated upload was modified: {state}");
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/multipart-conflict.bin", Default::default()).await.unwrap(), b"other actor");
    // The upload was already aborted. A later retry must accept the explicit
    // NoSuchUpload response, but not treat an unrelated 404 as confirmation.
    add_record('b', &|_| ());
    let other = add_record('c', &|value| value["upload_id"] = json!("test-other-not-found"));
    let reopened = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "s3", "host": "127.0.0.1", "port": port, "username": "AKIDTEST", "password": "testsecret42", "s3_region": "us-east-1", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    let mut unresolved = journaled();
    unresolved.sort();
    assert_eq!(unresolved, [foreign, other], "NoSuchUpload resolves a record, an unrelated 404 does not");
    // Enforce the supported upper bound (5 TiB S3 object limit) without an unconditional fallback.
    std::fs::OpenOptions::new().write(true).open(local.join("upload.txt")).unwrap().set_len(5u64 * 1024 * 1024 * 1024 * 1024 + 1).unwrap();
    let conflict = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"]}))).await;
    let large_index = svc.queue.snapshot().0.len();
    let large = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["upload.txt"], "overwrite": "overwrite", "conflict_versions": conflict.payload["conflict_versions"]}))).await;
    assert_eq!(large.status, 200, "{}", large.payload);
    let mut large_failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(large_index).and_then(|t| t["status"].as_str()) == Some("Failed") { large_failed = true; break; }
        if tasks.get(large_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("large conditional S3 overwrite unexpectedly succeeded"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(large_failed);
    assert_eq!(sshboss_proto::download_bytes(session.as_ref(), "/photos/upload.txt", Default::default()).await.unwrap(), b"S3 exclusive upload");
    let slow_index = svc.queue.snapshot().0.len();
    let slow = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["slow.bin"]}))).await;
    assert_eq!(slow.status, 200);
    let task_id = poll_task_running(&svc, slow_index, 500, 5, "S3 download finished before cancellation").await;
    let cancel = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("S3 download did not start")}))).await;
    assert_eq!(cancel.status, 200, "{}", cancel.payload);
    assert!(wait_task_status(&svc, slow_index, "Cancelled", 500, 10).await, "S3 cancellation was not observed");
    assert!(!local.join("slow.bin").exists());
    assert_eq!(std::fs::read(local.join("seed.txt.filepart")).unwrap(), b"unrelated partial");
    assert!(!std::fs::read_dir(&local).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")), "cancelled download left an owned temporary file");
    assert!(session.stat("/photos/seed.txt").await.unwrap().is_some());
    exercise_cross_move_destination(&svc, id, "/photos", &local).await;
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_ftpes_gui_download() {
    if std::env::var_os("SSHBOSS_LIVE_FTPES").is_none() { return; }
    use sshboss_test_support::{FtpServerConfig, FtpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-ftpes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote"); let local = tmp.join("local");
    std::fs::create_dir_all(&remote).unwrap(); std::fs::create_dir_all(&local).unwrap();
    std::fs::write(remote.join("download.txt"), b"explicit FTPS download").unwrap();
    let server = FtpTestServer::start(FtpServerConfig {
        root: remote.clone(),
        tls: true,
        ..Default::default()
    })
    .await;
    let port = server.port();
    let ca_file = server.write_ca_cert(&tmp);
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "ftpes", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
    assert_eq!(list.status, 200, "{}", list.payload);
    assert!(list.payload["entries"].as_array().unwrap().iter().any(|e| e["name"] == "download.txt"));
    let download = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["download.txt"]}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("FTPS download failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done, "FTPS download timed out");
    assert_eq!(std::fs::read(local.join("download.txt")).unwrap(), b"explicit FTPS download");
    exercise_ftp_uploads(&svc, id, &local, &remote).await;
    std::fs::write(remote.join("large.bin"), vec![19u8; 4 * 1024 * 1024]).unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let callback_flag = Arc::clone(&cancel);
    let progress = move |_: u64, _: u64| callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.no_clobber = true;
    flags.cleanup_download_stage = true;
    flags.resume_support = sshboss_engine::presets::ResumeSupportMode::On;
    flags.cancel_flag = Some(cancel);
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let interrupted = sshboss_engine::transfer::download_single_file(session.as_ref(), "/large.bin", None, &local.join("large.bin"), &flags, &mut logger, Some(&progress)).await;
    assert!(interrupted.is_err());
    assert!(!local.join("large.bin").exists());
    assert!(!std::fs::read_dir(&local).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")));
    let err = session.stat("/download.txt").await.expect_err("interrupted FTPS control channel must not be reused");
    assert!(err.to_string().contains("reconnect"), "{err}");
    let reopened = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "ftpes", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    let new_id = reopened.payload["tab"]["id"].as_u64().unwrap();
    exercise_ftp_upload_cancellation(&svc, new_id, &local, &remote).await;
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_ftps_implicit_gui_upload() {
    if std::env::var_os("SSHBOSS_LIVE_FTPS_IMPLICIT").is_none() { return; }
    use sshboss_test_support::{FtpServerConfig, FtpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-implicit-ftps-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote"); let local = tmp.join("local");
    std::fs::create_dir_all(&remote).unwrap(); std::fs::create_dir_all(&local).unwrap();
    std::fs::write(remote.join("download.txt"), b"implicit FTPS").unwrap();
    let server = FtpTestServer::start(FtpServerConfig {
        root: remote.clone(),
        tls: true,
        implicit_tls: true,
        ..Default::default()
    })
    .await;
    let port = server.port();
    let ca_file = server.write_ca_cert(&tmp);
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body };
    let open = svc.dispatch_async(request(json!({"session": {"protocol": "ftps", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "ca_certificate_file": &ca_file, "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    exercise_ftp_uploads(&svc, id, &local, &remote).await;
    exercise_ftp_upload_cancellation(&svc, id, &local, &remote).await;
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_ftp_reconnect_close_race() {
    if std::env::var_os("SSHBOSS_LIVE_FTP").is_none() { return; }
    use sshboss_test_support::{FtpServerConfig, FtpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-ftp-reconnect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp); std::fs::create_dir_all(&tmp).unwrap();
    let remote = tmp.join("remote"); std::fs::create_dir_all(&remote).unwrap();
    // The server holds a login until this file exists, so the order these
    // assertions need - a close that lands while the dial is in flight - is
    // the test's to choose instead of the runner's. The first connection is
    // let through; the gate is then removed so the reconnect's login is the
    // one that waits. A gate nobody releases is refused by the server after
    // a bounded wait, so a forgotten release fails here rather than hanging
    // the job until its timeout.
    let gate = tmp.join("login-gate");
    std::fs::write(&gate, b"let the first login through").unwrap();
    let server = FtpTestServer::start(FtpServerConfig {
        root: remote,
        login_gate: Some(gate.clone()),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let opened = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "ftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": tmp, "initial_dir": "/"}}))).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    let id = opened.payload["tab"]["id"].as_u64().unwrap();
    std::fs::remove_file(&gate).unwrap();
    let other = svc.clone();
    let task = tokio::spawn(async move {
        other.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/reconnect".into(), body: json!({"tab": id}) }).await
    });
    let mut started = false;
    for _ in 0..1000 {
        if svc.state.lock().unwrap().pending_connections.contains(&id) { started = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(started, "reconnect did not start");
    let duplicate = svc.dispatch_async(post("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_eq!(duplicate.status, 409);
    // The dial is still waiting at the login, so the close cannot be the
    // call that lost a race: it lands first, by construction, and the
    // reconnect then answers for a tab that is already gone.
    let closed = svc.dispatch_async(post("/api/tabs/close", json!({"tab": id}))).await;
    assert_eq!(closed.status, 200);
    std::fs::write(&gate, b"released").unwrap();
    let response = task.await.unwrap();
    assert_eq!(response.status, 400, "{}", response.payload);
    assert!(response.payload["error"].as_str().unwrap().contains("cancelled"), "{}", response.payload);
    // What the product guarantees is what survives the close, not which call
    // answered first: nothing that belongs to a closed tab is left alive for
    // a completed dial to hand back to it.
    let state = svc.state.lock().unwrap();
    assert!(!state.tabs.contains_key(&id), "the close left the tab behind");
    assert!(!state.pending_connections.contains(&id), "the close left a pending connection behind");
    assert!(!state.pending_sites.contains_key(&id), "the close left a pending site behind");
    assert!(!state.challenges.contains_key(&id), "the close left a host-key challenge behind");
    assert!(!state.x2go.contains_key(&id), "the close left a remote-desktop viewer behind");
    assert!(!state.auto_pending.contains(&id), "the close left an automatic reconnect pending");
    assert!(!state.x2go_pending.contains(&id), "the close left a remote-desktop start pending");
    assert!(!state.terminals.summaries().iter()
        .any(|entry| entry.get("tab").and_then(Value::as_u64) == Some(id)),
        "the close left a terminal behind");
    drop(state);
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_ftp_gui_download() {
    if std::env::var_os("SSHBOSS_LIVE_FTP").is_none() { return; }
    use sshboss_test_support::{FtpServerConfig, FtpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-ftp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote"); let local = tmp.join("local");
    std::fs::create_dir_all(&remote).unwrap(); std::fs::create_dir_all(&local).unwrap();
    std::fs::write(remote.join("download.txt"), b"FTP roundtrip").unwrap();
    std::fs::write(remote.join("slow.bin"), vec![17u8; 4 * 1024 * 1024]).unwrap();
    let server = FtpTestServer::start(FtpServerConfig {
        root: remote.clone(),
        throttle: true,
        ..Default::default()
    })
    .await;
    let port = server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "ftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
    assert_eq!(list.status, 200, "{}", list.payload);
    assert!(list.payload["entries"].as_array().unwrap().iter().any(|e| e["name"] == "download.txt"));
    let download = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["download.txt"]}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("FTP download failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done, "FTP download timed out");
    assert_eq!(std::fs::read(local.join("download.txt")).unwrap(), b"FTP roundtrip");
    exercise_ftp_uploads(&svc, id, &local, &remote).await;
    Box::pin(exercise_saved_remote_workspace(&local, port)).await;
    let slow_index = svc.queue.snapshot().0.len();
    let slow = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["slow.bin"]}))).await;
    assert_eq!(slow.status, 200, "{}", slow.payload);
    let task_id = poll_task_running(&svc, slow_index, 1000, 5, "FTP download finished before cancellation").await;
    let result = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("FTP download did not start")}))).await;
    assert_eq!(result.status, 200, "{}", result.payload);
    let mut cancelled = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(slow_index).and_then(|t| t["status"].as_str()) == Some("Cancelled") {
            assert!(tasks[slow_index]["error"].as_str().unwrap_or_default().contains("Reconnect"));
            cancelled = true; break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(cancelled, "FTP cancellation was not observed");
    assert!(!local.join("slow.bin").exists());
    assert!(!std::fs::read_dir(&local).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")));
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let err = session.stat("/download.txt").await.expect_err("interrupted FTP control channel must not be reused");
    assert!(err.to_string().contains("reconnect"), "{err}");
    let reopened = svc.dispatch_async(post("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    let new_id = reopened.payload["tab"]["id"].as_u64().unwrap();
    assert_eq!(new_id, id);
    let fresh = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    assert!(!Arc::ptr_eq(&session, &fresh));
    assert!(fresh.stat("/download.txt").await.unwrap().is_some());
    // Running FTP uploads must accept cancellation through the public
    // queue, poison the control connection, and retain the reported stage.
    std::fs::write(local.join("queued-ftp-cancel.bin"), vec![43u8; 32 * 1024 * 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": new_id, "local_dir": local, "remote_dir": "/", "names": ["queued-ftp-cancel.bin"], "accept_ftp_rename_risk": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let task_id = poll_task_running(&svc, idx, 1000, 5, "FTP upload finished before cancellation").await;
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("queued FTP upload did not start")}))).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    let mut stopped = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") {
            let error = tasks[idx]["error"].as_str().unwrap_or("");
            assert!(error.contains("Reconnect") && error.contains("temporary file"), "{error}");
            let stage = error.split('\'').nth(1).expect("missing FTP temporary path");
            assert!(remote.join(stage.trim_start_matches('/')).exists());
            stopped = true; break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped, "running FTP upload did not cancel");
    assert!(!remote.join("queued-ftp-cancel.bin").exists());
    let reopened = svc.dispatch_async(post("/api/tabs/reconnect", json!({"tab": new_id}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    let new_id = reopened.payload["tab"]["id"].as_u64().unwrap();
    assert_eq!(new_id, id);
    exercise_ftp_upload_cancellation(&svc, new_id, &local, &remote).await;
    drop(server);
    let failed = svc.dispatch_async(post("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_ne!(failed.status, 200, "offline reconnect must not report success");
    assert_eq!(svc.state.lock().unwrap().tabs.get(&id).unwrap().connected, false);
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn live_webdav_cross_server_trees() {
    if std::env::var_os("SSHBOSS_LIVE_WEBDAV").is_none() { return; }
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-webdav-cross-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let server = DavTestServer::start(DavServerConfig::default()).await;
    let port = server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": tmp, "initial_dir": "/"}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    Box::pin(exercise_cross_move_destination(&svc, id, "/", &tmp)).await;
    drop(server); let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_connection_hostkey_upload_download() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP").is_none() { return; }
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-native-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote"); let local = tmp.join("local"); let downloaded = tmp.join("downloaded");
    for p in [&remote, &local, &downloaded] { std::fs::create_dir_all(p).unwrap(); }
    let server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        write_delay: std::time::Duration::from_millis(10),
        read_delay: std::time::Duration::from_millis(5),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"name": "live", "session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 409, "{}", open.payload);
    let challenge = &open.payload["challenge"];
    let id = challenge["tab"].as_u64().unwrap();
    let fingerprint = challenge["fingerprint"].as_str().unwrap().to_string();
    let bad = svc.dispatch_async(post("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": "wrong"}))).await;
    assert_eq!(bad.status, 400);
    let connected = svc.dispatch_async(post("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);
    assert!(connected.payload["tab"]["session"].get("password").is_none());
    assert!(svc.secret_vault.read_protected(&svc.config_root(), "ssh-host-keys").unwrap().is_none());
    Box::pin(exercise_remote_mkdir(&svc, id)).await;
    let previous = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let reconnected = svc.dispatch_async(post("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_eq!(reconnected.status, 200, "{}", reconnected.payload);
    let current = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    assert!(!Arc::ptr_eq(&previous, &current), "reconnect reused the old connection");
    assert_eq!(reconnected.payload["tab"]["id"], id);
    std::fs::write(local.join("upload.txt"), b"hello from native").unwrap();
    let upload = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["upload.txt"]}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Completed") { break; }
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("upload failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(std::fs::read(remote.join("upload.txt")).unwrap(), b"hello from native");
    let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
    assert_eq!(list.status, 200, "{}", list.payload);
    assert!(list.payload["entries"].as_array().unwrap().iter().any(|e| e["name"] == "upload.txt"));
    let download = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["upload.txt"]}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(1).and_then(|t| t["status"].as_str()) == Some("Completed") { break; }
        if tasks.get(1).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("download failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(std::fs::read(downloaded.join("upload.txt")).unwrap(), b"hello from native");
    // Create a competing destination during the transfer, after preflight.
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let raced_target = downloaded.join("race.txt");
    let callback_target = raced_target.clone();
    let progress = move |_: u64, _: u64| { std::fs::write(&callback_target, b"concurrent data").unwrap(); };
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.no_clobber = true;
    flags.cleanup_download_stage = true;
    flags.resume_support = sshboss_engine::presets::ResumeSupportMode::On;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let race = sshboss_engine::transfer::download_single_file(session.as_ref(), "/upload.txt", None, &raced_target, &flags, &mut logger, Some(&progress)).await;
    assert!(race.is_err(), "concurrent destination must not be replaced");
    assert_eq!(std::fs::read(&raced_target).unwrap(), b"concurrent data");
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-download-")), "failed publication left an owned temporary file");
    // Fresh overwrite downloads must not touch an unrelated stage file,
    // even if it appears after the queue's preflight check.
    let overwrite_target = downloaded.join("overwrite.txt");
    let overwrite_stage = downloaded.join("overwrite.txt.filepart");
    std::fs::write(&overwrite_target, b"old destination").unwrap();
    std::fs::write(&overwrite_stage, b"unrelated stage").unwrap();
    let mut overwrite_flags = sshboss_engine::transfer::TransferFlags::default();
    overwrite_flags.resume_support = sshboss_engine::presets::ResumeSupportMode::On;
    let blocked_stage = sshboss_engine::transfer::download_single_file(session.as_ref(), "/upload.txt", None, &overwrite_target, &overwrite_flags, &mut logger, None).await;
    assert!(blocked_stage.is_err());
    assert_eq!(std::fs::read(&overwrite_stage).unwrap(), b"unrelated stage");
    assert_eq!(std::fs::read(&overwrite_target).unwrap(), b"old destination");
    std::fs::remove_file(&overwrite_stage).unwrap();
    let unrelated = downloaded.join("unrelated.txt");
    std::fs::write(&unrelated, b"unrelated data").unwrap();
    std::os::unix::fs::symlink(&unrelated, &overwrite_stage).unwrap();
    let symlink_stage = sshboss_engine::transfer::download_single_file(session.as_ref(), "/upload.txt", None, &overwrite_target, &overwrite_flags, &mut logger, None).await;
    assert!(symlink_stage.is_err());
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"unrelated data");
    assert_eq!(std::fs::read(&overwrite_target).unwrap(), b"old destination");
    std::fs::remove_file(&overwrite_stage).unwrap();
    let overwrite = sshboss_engine::transfer::download_single_file(session.as_ref(), "/upload.txt", None, &overwrite_target, &overwrite_flags, &mut logger, None).await;
    assert!(overwrite.is_ok(), "{overwrite:?}");
    assert_eq!(std::fs::read(&overwrite_target).unwrap(), b"hello from native");
    assert!(!overwrite_stage.exists());
    // Cancel both directions mid-stream and ensure the session remains usable.
    std::fs::write(remote.join("large.bin"), vec![17u8; 512 * 1024]).unwrap();
    std::fs::write(local.join("large.bin"), vec![29u8; 512 * 1024]).unwrap();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let callback_flag = Arc::clone(&cancel);
    let cancel_on_progress = move |_: u64, _: u64| callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut cancelling = sshboss_engine::transfer::TransferFlags::default();
    cancelling.no_clobber = true;
    cancelling.cancel_flag = Some(Arc::clone(&cancel));
    cancelling.resume_support = sshboss_engine::presets::ResumeSupportMode::On;
    let cancel_overwrite_target = downloaded.join("cancel-overwrite.bin");
    std::fs::write(&cancel_overwrite_target, b"original destination").unwrap();
    cancelling.no_clobber = false;
    let cancelled_overwrite = sshboss_engine::transfer::download_single_file(session.as_ref(), "/large.bin", None, &cancel_overwrite_target, &cancelling, &mut logger, Some(&cancel_on_progress)).await;
    assert!(cancelled_overwrite.is_err());
    assert_eq!(std::fs::read(&cancel_overwrite_target).unwrap(), b"original destination");
    cancel.store(false, std::sync::atomic::Ordering::SeqCst);
    cancelling.no_clobber = true;
    let cancelled_download = sshboss_engine::transfer::download_single_file(session.as_ref(), "/large.bin", None, &downloaded.join("large.bin"), &cancelling, &mut logger, Some(&cancel_on_progress)).await;
    assert!(cancelled_download.is_err());
    assert!(!downloaded.join("large.bin").exists());
    assert!(downloaded.join("large.bin.filepart").exists());
    cancel.store(false, std::sync::atomic::Ordering::SeqCst);
    cancelling.no_clobber = false;
    // An unguarded upload must fail before it can adopt or
    // remove a stage that belongs to another client.
    std::fs::write(remote.join("cancelled.bin.filepart"), b"unrelated partial").unwrap();
    let cancelled_upload = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("large.bin"), "/cancelled.bin", &cancelling, &mut logger, Some(&cancel_on_progress)).await;
    assert!(cancelled_upload.unwrap_err().contains("Unguarded SFTP/FTP uploads are disabled"));
    assert!(!remote.join("cancelled.bin").exists());
    assert_eq!(std::fs::read(remote.join("cancelled.bin.filepart")).unwrap(), b"unrelated partial");
    assert!(session.stat("/upload.txt").await.unwrap().is_some());
    // Exclusive creation must fail without changing a destination that
    // appeared after any earlier conflict check.
    let mut exclusive = sshboss_engine::transfer::TransferFlags::default();
    exclusive.no_clobber = true;
    let collision = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("large.bin"), "/upload.txt", &exclusive, &mut logger, None).await;
    assert!(collision.is_err());
    assert_eq!(std::fs::read(remote.join("upload.txt")).unwrap(), b"hello from native");
    cancel.store(false, std::sync::atomic::Ordering::SeqCst);
    exclusive.cancel_flag = Some(Arc::clone(&cancel));
    let direct_cancel = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("large.bin"), "/exclusive-cancelled.bin", &exclusive, &mut logger, Some(&cancel_on_progress)).await;
    assert!(direct_cancel.is_err());
    let partial = std::fs::metadata(remote.join("exclusive-cancelled.bin")).unwrap();
    assert!(partial.len() < 512 * 1024);
    // A source truncated during an exclusive upload must not be reported
    // as complete or deleted. The partial remote file is left for review,
    // rather than blindly unlinking a path another client may replace.
    let shrinking = local.join("shrinking.bin");
    std::fs::write(&shrinking, vec![31u8; 512 * 1024]).unwrap();
    let source_to_shrink = shrinking.clone();
    let shrink = move |_: u64, _: u64| { let _ = std::fs::OpenOptions::new().write(true).open(&source_to_shrink).and_then(|file| file.set_len(1)); };
    let mut exclusive_shrinking = sshboss_engine::transfer::TransferFlags::default();
    exclusive_shrinking.no_clobber = true;
    let result = sshboss_engine::transfer::upload_single_file(session.as_ref(), &shrinking, "/shrinking.bin", &exclusive_shrinking, &mut logger, Some(&shrink)).await;
    assert!(result.is_err(), "truncated upload was reported complete");
    assert!(shrinking.exists());
    assert!(std::fs::metadata(remote.join("shrinking.bin")).unwrap().len() < 512 * 1024);
    std::fs::write(local.join("another.txt"), b"new data").unwrap();
    std::fs::write(remote.join("another.txt.filepart"), b"unrelated partial").unwrap();
    let blocked = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["another.txt"]}))).await;
    assert_eq!(blocked.status, 200);
    assert!(wait_task_status(&svc, 2, "Failed", 500, 20).await, "an unrelated partial file must block a transfer");
    assert_eq!(std::fs::read(remote.join("another.txt.filepart")).unwrap(), b"unrelated partial");
    assert!(!remote.join("another.txt").exists());
    // Copy a new nested directory in both directions, including an empty folder.
    std::fs::create_dir_all(local.join("tree/nested")).unwrap();
    std::fs::create_dir_all(local.join("tree/empty")).unwrap();
    std::fs::write(local.join("tree/nested/data.txt"), b"directory roundtrip").unwrap();
    let upload_index = svc.queue.snapshot().0.len();
    let tree_up = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["tree"]}))).await;
    assert_eq!(tree_up.status, 200, "{}", tree_up.payload);
    for index in [upload_index, upload_index + 1] {
        if index != upload_index {
            let tree_down = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["tree"]}))).await;
            assert_eq!(tree_down.status, 200, "{}", tree_down.payload);
        }
        let mut done = false;
        for _ in 0..500 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(index).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
            if tasks.get(index).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("directory transfer failed: {tasks:?}"); }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(done, "directory transfer timed out");
    }
    assert_eq!(std::fs::read(downloaded.join("tree/nested/data.txt")).unwrap(), b"directory roundtrip");
    assert!(downloaded.join("tree/empty").is_dir());
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-tree-")));
    // A failed new-tree copy must leave neither its final directory nor
    // its privately staged partial tree, while preserving other data.
    std::fs::create_dir_all(remote.join("bad-tree")).unwrap();
    std::fs::write(remote.join("bad-tree/aaa-file"), b"partial data").unwrap();
    std::os::unix::fs::symlink(remote.join("upload.txt"), remote.join("bad-tree/zzz-link")).unwrap();
    let failed_index = svc.queue.snapshot().0.len();
    let bad_tree = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["bad-tree"]}))).await;
    assert_eq!(bad_tree.status, 200, "{}", bad_tree.payload);
    assert!(wait_task_status(&svc, failed_index, "Failed", 500, 20).await);
    assert!(!downloaded.join("bad-tree").exists());
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-tree-")));
    assert_eq!(std::fs::read(downloaded.join("tree/nested/data.txt")).unwrap(), b"directory roundtrip");
    // Cancellation of an in-progress tree copy also removes its stage.
    std::fs::create_dir_all(remote.join("slow-tree")).unwrap();
    std::fs::write(remote.join("slow-tree/large.bin"), vec![21u8; 4 * 1024 * 1024]).unwrap();
    let slow_tree_index = svc.queue.snapshot().0.len();
    let slow_tree = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["slow-tree"]}))).await;
    assert_eq!(slow_tree.status, 200, "{}", slow_tree.payload);
    let mut tree_task_id = None;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(slow_tree_index) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { tree_task_id = task["id"].as_u64(); break; }
            assert_ne!(task["status"], "Completed", "tree completed before cancellation");
            assert_ne!(task["status"], "Failed", "{tasks:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": tree_task_id.expect("tree download did not start")}))).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    assert!(wait_task_status(&svc, slow_tree_index, "Cancelled", 500, 10).await, "tree cancellation was not observed");
    assert!(!downloaded.join("slow-tree").exists());
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-tree-")));
    assert_eq!(std::fs::metadata(remote.join("slow-tree/large.bin")).unwrap().len(), 4 * 1024 * 1024);
    // Cancelling a merge during its download leaves the pre-existing
    // target tree untouched; only its private stage is discarded.
    std::fs::create_dir_all(remote.join("merge-slow")).unwrap();
    std::fs::write(remote.join("merge-slow/large.bin"), vec![17u8; 4 * 1024 * 1024]).unwrap();
    std::fs::create_dir_all(downloaded.join("merge-slow")).unwrap();
    std::fs::write(downloaded.join("merge-slow/keep"), b"keep merged tree").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["merge-slow"], "merge_directories": ["merge-slow"]}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let task_id = poll_task_running(&svc, idx, 1000, 5, "merge finished before cancellation").await;
    let cancel = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("merge did not start")}))).await;
    assert_eq!(cancel.status, 200);
    assert!(wait_task_status(&svc, idx, "Cancelled", 500, 10).await);
    assert_eq!(std::fs::read(downloaded.join("merge-slow/keep")).unwrap(), b"keep merged tree");
    assert!(!downloaded.join("merge-slow/large.bin").exists());
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-tree-")));
    // A competing destination appearing during the copy must survive
    // atomic no-replace publication; the staged tree is then removed.
    let race_index = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["slow-tree"]}))).await;
    assert_eq!(queued.status, 200);
    let mut started = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(race_index) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { started = true; break; }
            assert_ne!(task["status"], "Completed", "tree completed before race");
            assert_ne!(task["status"], "Failed", "{tasks:?}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(started);
    std::fs::create_dir_all(downloaded.join("slow-tree")).unwrap();
    std::fs::write(downloaded.join("slow-tree/keep"), b"concurrent tree").unwrap();
    let mut race_failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(race_index).and_then(|t| t["status"].as_str()) == Some("Failed") { race_failed = true; break; }
        if tasks.get(race_index).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("competing directory was replaced"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(race_failed);
    assert_eq!(std::fs::read(downloaded.join("slow-tree/keep")).unwrap(), b"concurrent tree");
    assert!(!downloaded.join("slow-tree/large.bin").exists());
    assert!(!std::fs::read_dir(&downloaded).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-tree-")));
    let blocked_merge = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["tree"], "overwrite": "overwrite"}))).await;
    assert_eq!(blocked_merge.status, 409);
    // Merges require a separate, per-root approval and never overwrite files.
    std::fs::create_dir_all(local.join("merge-up/nested")).unwrap();
    std::fs::create_dir_all(remote.join("merge-up/nested")).unwrap();
    std::fs::write(local.join("merge-up/nested/new.txt"), b"new upload").unwrap();
    std::fs::write(remote.join("merge-up/nested/kept.txt"), b"keep remote").unwrap();
    let merge_body = || json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["merge-up"]});
    let ask = svc.dispatch_async(post("/api/transfer/upload", merge_body())).await;
    assert_eq!(ask.status, 409, "{}", ask.payload);
    assert_eq!(ask.payload["directory_conflicts"], json!(["merge-up"]));
    let idx = svc.queue.snapshot().0.len();
    let merged = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["merge-up"], "merge_directories": ["merge-up"]}))).await;
    assert_eq!(merged.status, 200, "{}", merged.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("upload merge failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(remote.join("merge-up/nested/new.txt")).unwrap(), b"new upload");
    assert_eq!(std::fs::read(remote.join("merge-up/nested/kept.txt")).unwrap(), b"keep remote");
    // A file conflict fails and leaves the remote file intact.
    std::fs::write(local.join("merge-up/nested/kept.txt"), b"must not replace").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let conflict = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["merge-up"], "merge_directories": ["merge-up"]}))).await;
    assert_eq!(conflict.status, 200);
    assert!(wait_task_status(&svc, idx, "Failed", 500, 20).await);
    assert_eq!(std::fs::read(remote.join("merge-up/nested/kept.txt")).unwrap(), b"keep remote");
    std::fs::create_dir_all(remote.join("merge-down/nested")).unwrap();
    std::fs::create_dir_all(downloaded.join("merge-down/nested")).unwrap();
    std::fs::write(remote.join("merge-down/nested/new.txt"), b"new download").unwrap();
    std::fs::write(downloaded.join("merge-down/nested/kept.txt"), b"keep local").unwrap();
    let ask = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["merge-down"]}))).await;
    assert_eq!(ask.status, 409, "{}", ask.payload);
    assert_eq!(ask.payload["directory_conflicts"], json!(["merge-down"]));
    let idx = svc.queue.snapshot().0.len();
    let merged = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["merge-down"], "merge_directories": ["merge-down"]}))).await;
    assert_eq!(merged.status, 200, "{}", merged.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("download merge failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(downloaded.join("merge-down/nested/new.txt")).unwrap(), b"new download");
    assert_eq!(std::fs::read(downloaded.join("merge-down/nested/kept.txt")).unwrap(), b"keep local");
    std::fs::write(remote.join("merge-down/nested/kept.txt"), b"must not replace").unwrap();
    let idx = svc.queue.snapshot().0.len();
    let conflict = svc.dispatch_async(post("/api/transfer/download", json!({"tab": id, "local_dir": downloaded, "remote_dir": "/", "names": ["merge-down"], "merge_directories": ["merge-down"]}))).await;
    assert_eq!(conflict.status, 200);
    assert!(wait_task_status(&svc, idx, "Failed", 500, 20).await);
    assert_eq!(std::fs::read(downloaded.join("merge-down/nested/kept.txt")).unwrap(), b"keep local");
    // Approval for other roots must not authorize merging a directory
    // that appears after this transfer was queued.
    std::fs::create_dir_all(local.join("new-root")).unwrap();
    std::fs::write(local.join("new-root/data"), b"source data").unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["new-root"], "merge_directories": ["other-root"]}))).await;
    assert_eq!(queued.status, 200);
    std::fs::create_dir_all(remote.join("new-root")).unwrap();
    std::fs::write(remote.join("new-root/keep"), b"concurrent data").unwrap();
    svc.queue.resume();
    assert!(wait_task_status(&svc, idx, "Failed", 500, 20).await, "a newly created destination must not inherit merge approval");
    assert_eq!(std::fs::read(remote.join("new-root/keep")).unwrap(), b"concurrent data");
    assert!(!remote.join("new-root/data").exists());
    std::fs::create_dir_all(local.join("links")).unwrap();
    std::os::unix::fs::symlink(local.join("upload.txt"), local.join("links/link")).unwrap();
    let link_index = svc.queue.snapshot().0.len();
    let link_up = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["links"]}))).await;
    assert_eq!(link_up.status, 200);
    assert!(wait_task_status(&svc, link_index, "Failed", 500, 20).await, "a directory containing a symlink must be rejected");
    assert!(!remote.join("links/link").exists());
    // Exercise cancellation through the public queue API while SFTP is running.
    std::fs::write(local.join("slow.bin"), vec![19u8; 4 * 1024 * 1024]).unwrap();
    let slow_index = svc.queue.snapshot().0.len();
    let slow = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["slow.bin"]}))).await;
    assert_eq!(slow.status, 200);
    let task_id = poll_task_running(&svc, slow_index, 500, 5, "upload finished before cancellation").await;
    let task_id = task_id.expect("upload did not begin");
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id}))).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    let mut stopped = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(slow_index).and_then(|t| t["status"].as_str()) == Some("Cancelled") {
            assert!(tasks[slow_index]["error"].as_str().unwrap_or("").contains("remote destination"));
            stopped = true; break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped, "cancellation was not observed");
    assert!(std::fs::metadata(remote.join("slow.bin")).unwrap().len() < 4 * 1024 * 1024);
    // Replace the pathname after the server opened our exclusive upload.
    // Cancellation must not unlink the other client's replacement.
    std::fs::write(local.join("replacement-race.bin"), vec![27u8; 4 * 1024 * 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(post("/api/transfer/upload", json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["replacement-race.bin"]}))).await;
    assert_eq!(queued.status, 200);
    let task_id = poll_task_running(&svc, idx, 1000, 5, "upload finished before replacement").await;
    let task_id = task_id.expect("SFTP replacement test did not start");
    std::fs::rename(remote.join("replacement-race.bin"), remote.join("held-sftp-upload")).unwrap();
    std::fs::write(remote.join("replacement-race.bin"), b"replacement by another client").unwrap();
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id}))).await;
    assert_eq!(cancelled.status, 200);
    assert!(wait_task_status(&svc, idx, "Cancelled", 1000, 10).await, "SFTP replacement test did not cancel");
    assert_eq!(std::fs::read(remote.join("replacement-race.bin")).unwrap(), b"replacement by another client", "cancellation must not delete or alter a replacement");
    assert!(remote.join("held-sftp-upload").exists(), "the original partial remains for inspection");
    assert!(session.stat("/upload.txt").await.unwrap().is_some());
    // SFTP-to-SFTP file and tree copies require explicit acceptance of
    // source/path races and never replace an existing destination.
    std::fs::create_dir_all(remote.join("copy-target")).unwrap();
    std::fs::create_dir_all(remote.join("copy-tree/nested/empty")).unwrap();
    std::fs::write(remote.join("copy-file.txt"), b"source file").unwrap();
    std::fs::write(remote.join("copy-tree/nested/data"), b"tree data").unwrap();
    let no_risk = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-tree"]}))).await;
    assert_eq!(no_risk.status, 409);
    assert_eq!(no_risk.payload["sftp_copy_risk"], true);
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-file.txt", "copy-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(copied.status, 200, "{}", copied.payload);
    let mut done = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") || tasks.get(idx + 1).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("SFTP copy failed: {tasks:?}"); }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") && tasks.get(idx + 1).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(remote.join("copy-target/copy-file.txt")).unwrap(), b"source file");
    assert_eq!(std::fs::read(remote.join("copy-target/copy-tree/nested/data")).unwrap(), b"tree data");
    assert!(remote.join("copy-target/copy-tree/nested/empty").is_dir());
    assert_eq!(std::fs::read(remote.join("copy-tree/nested/data")).unwrap(), b"tree data");
    let idx = svc.queue.snapshot().0.len();
    let conflict = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(conflict.status, 200);
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("directory conflict was replaced"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(std::fs::read(remote.join("copy-target/copy-tree/nested/data")).unwrap(), b"tree data");
    std::fs::create_dir_all(remote.join("copy-link-tree")).unwrap();
    std::os::unix::fs::symlink(remote.join("copy-file.txt"), remote.join("copy-link-tree/link")).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copy = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-link-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(copy.status, 200);
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("symlink tree copied"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert!(!remote.join("copy-target/copy-link-tree").exists());
    // Repeat against an independent SFTP server/session, not merely two
    // directories on one connection.
    let remote2 = tmp.join("remote2");
    std::fs::create_dir_all(&remote2).unwrap();
    let second = SftpTestServer::start(SftpServerConfig {
        root: remote2.clone(),
        ..Default::default()
    })
    .await;
    let port2 = second.port();
    let opened = svc.dispatch_async(post("/api/tabs/open", json!({"session": {"protocol": "sftp", "host": "127.0.0.1", "port": port2, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(opened.status, 409, "{}", opened.payload);
    let target_id = opened.payload["challenge"]["tab"].as_u64().unwrap();
    let key = opened.payload["challenge"]["fingerprint"].as_str().unwrap();
    let verified = svc.dispatch_async(post("/api/tabs/verify", json!({"tab": target_id, "role": "destination", "fingerprint": key, "remember": false}))).await;
    assert_eq!(verified.status, 200, "{}", verified.payload);
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{target_id}"), "directory": "/", "names": ["copy-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(copied.status, 200, "{}", copied.payload);
    let mut done = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("cross-server SFTP tree copy failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(remote2.join("copy-tree/nested/data")).unwrap(), b"tree data");
    assert!(remote2.join("copy-tree/nested/empty").is_dir());
    assert_eq!(std::fs::read(remote.join("copy-tree/nested/data")).unwrap(), b"tree data");
    drop(second);
    std::fs::create_dir_all(remote.join("copy-cancel-tree")).unwrap();
    std::fs::write(remote.join("copy-cancel-tree/slow.bin"), vec![37u8; 4 * 1024 * 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copy = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-cancel-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(copy.status, 200);
    let task_id = poll_task_running(&svc, idx, 1000, 5, "tree copied before cancellation").await;
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("tree download did not start")}))).await;
    assert_eq!(cancelled.status, 200);
    assert!(wait_task_status(&svc, idx, "Cancelled", 1000, 10).await);
    assert!(!remote.join("copy-target/copy-cancel-tree").exists());
    assert_eq!(std::fs::metadata(remote.join("copy-cancel-tree/slow.bin")).unwrap().len(), 4 * 1024 * 1024);
    // Cancellation after publication begins must not remove the remote
    // pathname blindly: another actor could have replaced it.
    std::fs::create_dir_all(remote.join("copy-publish-tree")).unwrap();
    std::fs::write(remote.join("copy-publish-tree/slow.bin"), vec![41u8; 4 * 1024 * 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-publish-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(copied.status, 200);
    let target = remote.join("copy-target/copy-publish-tree/slow.bin");
    let mut task_id = None;
    for _ in 0..2000 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(idx) {
            if task["status"] == "Running" && std::fs::metadata(&target).is_ok_and(|m| m.len() > 0) { task_id = task["id"].as_u64(); break; }
            assert_ne!(task["status"], "Failed", "{task:?}");
            assert_ne!(task["status"], "Completed", "tree uploaded before cancellation");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancelled = svc.dispatch_async(post("/api/queue/cancel", json!({"task_id": task_id.expect("tree publication did not start")}))).await;
    assert_eq!(cancelled.status, 200);
    let mut stopped = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") {
            assert!(tasks[idx]["error"].as_str().unwrap_or("").contains("remote destination"));
            stopped = true; break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped);
    assert!(std::fs::metadata(&target).unwrap().len() < 4 * 1024 * 1024);
    assert_eq!(std::fs::metadata(remote.join("copy-publish-tree/slow.bin")).unwrap().len(), 4 * 1024 * 1024);
    std::fs::create_dir_all(remote.join("copy-shrinking-tree")).unwrap();
    let changing = remote.join("copy-shrinking-tree/large.bin");
    std::fs::write(&changing, vec![39u8; 4 * 1024 * 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(post("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{id}"), "directory": "/copy-target", "names": ["copy-shrinking-tree"], "accept_sftp_copy_risk": true}))).await;
    assert_eq!(copied.status, 200);
    let mut downloading = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(idx) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { downloading = true; break; }
            assert_ne!(task["status"], "Failed", "{task:?}");
            assert_ne!(task["status"], "Completed", "tree copied before source change");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(downloading);
    std::fs::OpenOptions::new().write(true).open(&changing).unwrap().set_len(1).unwrap();
    let mut failed = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("truncated source tree was published"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed);
    assert!(!remote.join("copy-target/copy-shrinking-tree").exists());
    assert_eq!(std::fs::metadata(changing).unwrap().len(), 1);
    exercise_cross_move_destination(&svc, id, "/", &local).await;
    drop(server);
    let _ = std::fs::remove_dir_all(tmp);
}

/// A session that connects because of a raw setting read at connect time:
/// the client key. The rawsettings row's settings are each applied and
/// found under the key the connection reads; this drives one of them into
/// a real handshake. `ssh-keygen` makes an ed25519 key, the fixture
/// authorizes it from `ROOT/.ssh/authorized_keys` and refuses every
/// password but its own, so a tab opened with `keyfile` set and a wrong
/// password connects only through the key, and the same tab without
/// `keyfile` is refused.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_session_connects_with_the_client_key_raw_setting_in_force() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP").is_none() { return; }
    use std::process::{Command, Stdio};
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-keyfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    std::fs::create_dir_all(remote.join(".ssh")).unwrap();
    let key = tmp.join("client_ed25519");
    let generated = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "sshboss-live", "-f"]).arg(&key).stderr(Stdio::null()).status().unwrap();
    assert!(generated.success(), "ssh-keygen could not make the client key");
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    std::fs::write(remote.join(".ssh").join("authorized_keys"), format!("{}\n", public.trim())).unwrap();
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    // The wrong password is the control. The host-key challenge comes
    // before any authentication, so the keyless open answers 409 like any
    // first connect; the password is judged only once the key is verified,
    // and without the key the server refuses it there.
    let control = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({
        "name": "no-key", "session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "wrongpass", "initial_dir": "/"}
    })}).await;
    assert_eq!(control.status, 409, "{}", control.payload);
    let control_id = control.payload["challenge"]["tab"].as_u64().unwrap();
    let control_fingerprint = control.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
    let refused = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/verify".into(), body: json!({"tab": control_id, "role": "destination", "fingerprint": control_fingerprint, "remember": false}) }).await;
    assert_eq!(refused.status, 400, "without the key the wrong password is refused: {}", refused.payload);
    // With `keyfile` in force the same wrong password does not matter:
    // the key is read at connect time and carries the handshake as far
    // as the host-key challenge, then a connected tab.
    let challenge = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({
        "name": "with-key", "session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "wrongpass",
            "keyfile": key.to_str().unwrap(), "initial_dir": "/"}
    })}).await;
    assert_eq!(challenge.status, 409, "{}", challenge.payload);
    let id = challenge.payload["challenge"]["tab"].as_u64().unwrap();
    let fingerprint = challenge.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
    let connected = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/verify".into(), body: json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}) }).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);
    let list = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/remote/list?tab={id}&path=%2F"), body: json!({}) }).await;
    assert_eq!(list.status, 200, "{}", list.payload);
    let _ = std::fs::remove_dir_all(tmp);
}

/// A real remote shell, end to end, as far as the service: the bridge's
/// half. The paramiko fixture accepts a PTY and a shell request, prints
/// `TEST-SHELL> `, answers `pwd` with its working directory - the root it
/// was started with, `os.chdir` - and anything else as unknown; it echoes
/// nothing, so each prompt and its answer share a row. An SFTP tab is
/// opened through the host-key flow, a terminal on it
/// (`/api/session/terminal`) receives `hello` and `pwd` through
/// `/api/terminal/input`, and both the relayed bytes
/// (`/api/terminal/output`) and the rendered screen
/// (`/api/terminal/frame`, rebuilt from its cells) show the prompts and
/// the answers - the bridge's own `cd` to the tab's directory first, then
/// the two the case typed - with the cursor on the row after them.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_terminal_relays_a_real_shell_end_to_end() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP").is_none() { return; }
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-terminal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"name": "shell", "session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 409, "{}", open.payload);
    let tab = open.payload["challenge"]["tab"].as_u64().unwrap();
    let fingerprint = open.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
    let connected = svc.dispatch_async(post("/api/tabs/verify", json!({"tab": tab, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);
    let terminal = svc.dispatch_async(post("/api/session/terminal", json!({"tab": tab, "cols": 80, "rows": 24}))).await;
    assert_eq!(terminal.status, 200, "{}", terminal.payload);
    let id = terminal.payload["terminal"].as_str().unwrap().to_string();
    let write = |data: &str| ApiEnvelope { method: "POST".into(), path: "/api/terminal/input".into(), body: json!({"terminal": id.as_str(), "data": BASE64_STD.encode(data)}) };
    assert_eq!(svc.dispatch_async(write("hello\r\n")).await.status, 200);
    assert_eq!(svc.dispatch_async(write("pwd\r\n")).await.status, 200);
    // The relayed bytes, read incrementally until the shell has answered
    // twice (three prompts) - or the wait runs out and the text says so.
    let mut text = String::new();
    let mut offset = 0u64;
    for _ in 0..300 {
        let read = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/terminal/output?terminal={id}&after={offset}"), body: json!({}) }).await;
        assert_eq!(read.status, 200, "{}", read.payload);
        let data = BASE64_STD.decode(read.payload["data"].as_str().unwrap_or("")).unwrap();
        text.push_str(&String::from_utf8_lossy(&data));
        offset = read.payload["offset"].as_u64().unwrap_or(offset);
        if text.contains("unknown command: hello") && text.matches("TEST-SHELL> ").count() >= 3 { break; }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(text.contains("unknown command: hello"), "the shell's answer to an unknown command is relayed: {text:?}");
    let cwd = remote.to_string_lossy().to_string();
    assert!(text.contains(&cwd), "pwd is answered with the fixture's working directory, its root: {text:?}");
    let frame = svc.dispatch_async(ApiEnvelope { method: "GET".into(), path: format!("/api/terminal/frame?terminal={id}"), body: json!({}) }).await;
    assert_eq!(frame.status, 200, "{}", frame.payload);
    let frame = &frame.payload["frame"];
    let columns = frame["columns"].as_u64().unwrap() as usize;
    let rows: Vec<String> = frame["cells"].as_array().unwrap().chunks(columns).map(|row| {
        row.iter().map(|cell| {
            cell["text"].as_array().map(|points| points.iter().filter_map(|p| char::from_u32(p.as_u64()? as u32)).collect::<String>()).unwrap_or_default()
        }).collect::<String>()
    }).collect();
    let screen = rows.join("\n");
    // The bridge's own first command - a cd into the tab's directory,
    // padded to a fixed width - is answered before anything the case typed.
    let trimmed: Vec<String> = rows.iter().map(|row| row.trim_end().to_string()).collect();
    assert!(trimmed.iter().any(|row| row.starts_with("TEST-SHELL> unknown command: cd -- ")), "the bridge's own cd is the first thing the shell is asked: {screen:?}");
    assert!(trimmed.iter().any(|row| row == "TEST-SHELL> unknown command: hello"), "the prompt and the answer share a row on the screen: {screen:?}");
    assert!(trimmed.iter().any(|row| row.as_str() == format!("TEST-SHELL> {cwd}")), "pwd's answer sits after a prompt: {screen:?}");
    assert!(frame["cursor"]["line"].as_u64().unwrap() >= 3, "the cursor is past the cd, hello and pwd rows: {}", frame["cursor"]["line"]);
    let _ = std::fs::remove_dir_all(tmp);
}

/// A real server drops the connection in the middle of a queued download,
/// and the retry after the reconnect finishes it with the file's exact
/// bytes. The fixture closes its transport after its second read that
/// returned data (`SSHBOSS_TEST_DROP_AFTER_READ`): the download of a
/// 200 KB file in 32 KB chunks gets one chunk and then a dead connection,
/// so the row fails and the destination holds nothing - the download
/// stages privately and cleans up. The control: a retry *now* fails again,
/// on the session the job was queued with, and still publishes nothing.
/// Then the tab is reconnected, which re-binds every side of the tab's
/// jobs, and the retry
/// completes with the bytes the server holds - a fresh download, since
/// nothing of the first attempt was kept to resume from.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_queued_download_retries_on_the_reconnected_session() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP").is_none() { return; }
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let tmp = std::env::temp_dir().join(format!("sshboss-live-drop-read-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    let local = tmp.join("local");
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    // A pattern that repeats every 251 bytes, so a download that resumed
    // or skipped a chunk could not match by accident.
    let body: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(remote.join("blob.bin"), &body).unwrap();
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        drop_after_read: 2,
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(post("/api/tabs/open", json!({"name": "drop-read", "session": {"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass"}}))).await;
    assert_eq!(open.status, 409, "{}", open.payload);
    let id = open.payload["challenge"]["tab"].as_u64().unwrap();
    let fingerprint = open.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
    let connected = svc.dispatch_async(post("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint, "remember": false}))).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);
    let queued = svc.dispatch_async(post("/api/transfer/download", json!({
        "tab": id, "local_dir": local.to_string_lossy(), "remote_dir": "/", "names": ["blob.bin"],
    }))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let task_id = svc.queue.snapshot().0.last().and_then(|task| task["id"].as_u64()).expect("the download is queued");
    // The server goes away on the second read: one chunk arrived, the rest
    // of the file never did.
    let failed = wait_for_task(&svc, "Failed").await;
    assert_eq!(failed["direction"], "download", "{failed}");
    assert!(failed["retry_blocked_reason"].is_null(), "a dropped download is retryable: {failed}");
    assert!(!local.join("blob.bin").exists(), "the failed download published nothing: {:?}", std::fs::read_dir(&local).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>());
    // The control: a retry before the reconnect runs on the dead session.
    assert!(svc.queue.retry(task_id));
    wait_for_task(&svc, "Failed").await;
    assert!(!local.join("blob.bin").exists(), "the retry on the dead session published nothing either");
    // The reconnect re-binds the tab's jobs to the new session, so this
    // retry is a fresh download over a live connection.
    let reconnected = svc.dispatch_async(post("/api/tabs/reconnect", json!({"tab": id}))).await;
    assert_eq!(reconnected.status, 200, "{}", reconnected.payload);
    assert!(svc.queue.retry(task_id));
    let done = wait_for_task(&svc, "Completed").await;
    assert_eq!(done["bytes_done"].as_u64().unwrap_or(0), body.len() as u64, "{done}");
    assert_eq!(std::fs::read(local.join("blob.bin")).unwrap(), body, "the retried download is the server's file, byte for byte");
    let _ = std::fs::remove_dir_all(tmp);
}

/// A directory moves within one SFTP session by a server-side rename that
/// replaces nothing: no risk confirmation is asked, because one atomic
/// request has no copy to leave half done and no delete to get wrong; a
/// taken or unlookable destination is refused before anything is queued;
/// a cancel before the request leaves the tree untouched; the job is one
/// no-replace rename that carries the children; and every other shape
/// keeps its refusal - cross-server, and every protocol but WebDAV and
/// SFTP. The SFTP rename dialog sends the same request.
#[tokio::test]
async fn an_sftp_directory_moves_within_its_session_by_a_no_replace_server_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Sftp);
    session.add_dir("/tree");
    session.add_file("/tree/nested/data.txt", b"nested");
    session.add_dir("/other");
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    let other = Arc::new(MockSession::new());
    other.set_scheme(ProtocolScheme::Sftp);
    let mut second = svc.state.lock().expect("state mutex").tabs.get(&id).cloned().unwrap();
    second.id = 8;
    second.remote = Some(other.clone());
    svc.state.lock().expect("state mutex").tabs.insert(8, second);
    let move_body = |target: u64, name: &str, extra: Value| {
        let mut body = json!({"tab": id, "target": format!("tab:{target}"), "directory": "/archive", "names": [name], "operation": "move"});
        for (key, value) in extra.as_object().cloned().unwrap_or_default() { body[key] = value; }
        ApiEnvelope { method: "POST".into(), path: "/api/remote/transfer".into(), body }
    };
    let renames = || session.no_replace_renames.lock().expect("m").clone();
    async fn wait_status(svc: &CommanderService, index: usize) -> String {
        for _ in 0..500 {
            let (tasks, _) = svc.queue.snapshot();
            if let Some(status) = tasks.get(index).and_then(|t| t["status"].as_str()) {
                if status != "Queued" && status != "Running" { return status.to_string(); }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the queue never answered");
    }

    // Cross-server, and the two protocols that have no no-replace request
    // of their own, keep the refusal - before anything is queued.
    let queued_before = svc.queue.snapshot().0.len();
    let cross = svc.dispatch_async(move_body(8, "tree", json!({"accept_cross_move_risk": true}))).await;
    assert_eq!(cross.status, 501, "{}", cross.payload);
    assert!(cross.payload["error"].as_str().unwrap().contains("cross-server"), "{}", cross.payload);
    session.set_scheme(ProtocolScheme::Ftp);
    assert_eq!(svc.dispatch_async(move_body(id, "tree", json!({"accept_directory_move_risk": true}))).await.status, 501);
    session.set_scheme(ProtocolScheme::Scp);
    assert_eq!(svc.dispatch_async(move_body(id, "tree", json!({}))).await.status, 501);
    session.set_scheme(ProtocolScheme::Sftp);
    assert_eq!(svc.queue.snapshot().0.len(), queued_before, "a refused move queued nothing");
    assert!(renames().is_empty());

    // A taken destination is a refusal at the route, not a failed row.
    session.add_dir("/archive/other");
    let taken = svc.dispatch_async(move_body(id, "other", json!({}))).await;
    assert_eq!(taken.status, 409, "{}", taken.payload);
    assert_eq!(taken.payload["error"], "/archive/other already exists.");
    // So is one that cannot be looked at.
    *session.fail_stat.lock().expect("m") = Some("/archive/other".to_string());
    let unlookable = svc.dispatch_async(move_body(id, "other", json!({}))).await;
    assert_eq!(unlookable.status, 400, "{}", unlookable.payload);
    assert!(unlookable.payload["error"].as_str().unwrap().contains("Cannot check whether '/archive/other' already exists"), "{}", unlookable.payload);
    *session.fail_stat.lock().expect("m") = None;
    assert_eq!(svc.queue.snapshot().0.len(), queued_before);
    assert!(renames().is_empty());

    // Cancelled before its request: the tree is exactly as it was.
    svc.queue.pause();
    let index = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(move_body(id, "tree", json!({}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    assert_eq!(svc.queue.snapshot().0[index]["direction"], "move");
    assert_eq!(svc.queue.snapshot().0[index]["status"], "Queued");
    let task = svc.queue.snapshot().0[index]["id"].as_u64().unwrap();
    assert_eq!(svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/queue/cancel".into(), body: json!({"task_id": task}) }).await.status, 200);
    svc.queue.resume();
    assert_ne!(wait_status(&svc, index).await, "Completed");
    assert!(session.stat("/tree").await.unwrap().expect("the cancelled move left the tree").is_dir);
    assert!(session.stat("/archive/tree").await.unwrap().is_none());
    assert!(renames().is_empty(), "a cancelled move sent no request: {:?}", renames());

    // The move: one request, the source gone, the children under the
    // destination, and no download or upload in between.
    let index = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(move_body(id, "tree", json!({}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    assert_eq!(wait_status(&svc, index).await, "Completed");
    assert!(session.stat("/tree").await.unwrap().is_none(), "the source is gone");
    assert!(session.stat("/archive/tree").await.unwrap().expect("the directory is at its destination").is_dir);
    assert!(session.stat("/archive/tree/nested/data.txt").await.unwrap().is_some(), "the children came along");
    assert_eq!(renames(), vec![("/tree".to_string(), "/archive/tree".to_string())]);
    assert!(other.no_replace_renames.lock().expect("m").is_empty(), "the other session was never asked");

    // The rename dialog on SFTP sends the same request, after its own
    // destination check: a taken name is refused there, a free one renamed.
    session.add_file("/free.txt", b"free");
    session.add_file("/taken.txt", b"taken");
    let rename = |old: &str, new: &str| ApiEnvelope { method: "POST".into(), path: "/api/remote/rename".into(), body: json!({"tab": id, "old_name": old, "new_name": new}) };
    let before = renames().len();
    assert_eq!(svc.dispatch_async(rename("free.txt", "taken.txt")).await.status, 400);
    assert_eq!(renames().len(), before, "the route's own check refused it first");
    assert_eq!(svc.dispatch_async(rename("free.txt", "renamed.txt")).await.status, 200);
    assert_eq!(renames().last().unwrap(), &("/free.txt".to_string(), "/renamed.txt".to_string()));
    assert_eq!(session.bytes_of("/renamed.txt").as_deref(), Some(b"free".as_slice()));
    assert_eq!(session.bytes_of("/taken.txt").as_deref(), Some(b"taken".as_slice()));
}

/// A version-specific S3 copy still requires publication-risk consent;
/// consent does not authorize a provider-involved move.
#[tokio::test]
async fn saf_s3_version_download_requires_publication_risk_consent() {
    let _leak_lock = SAF_STAGE_LEAK_LOCK.lock().expect("saf stage lock");
    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("seed.txt", b"seed"));
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::S3);
    session.s3_versions.lock().unwrap().insert(("/version.txt".into(), "v1".into()), b"version bytes".to_vec());
    session.add_file("/version.txt", b"version bytes");
    let id = insert_remote_tab(&svc, session, SAF_GRANTED_DIR);
    let mut body = json!({"tab": id, "name": "version.txt", "version_id": "v1", "local_dir": SAF_GRANTED_DIR});
    let request = |body| ApiEnvelope { method: "POST".into(), path: "/api/s3/version-download".into(), body };
    let rejected = svc.dispatch_async(request(body.clone())).await;
    assert_eq!(rejected.status, 409, "{}", rejected.payload);
    assert_eq!(rejected.payload["saf_publication_risk"], true);
    assert!(svc.queue.snapshot().0.is_empty());
    body["accept_saf_publication_risk"] = json!(true);
    let accepted = svc.dispatch_async(request(body)).await;
    assert_eq!(accepted.status, 200, "{}", accepted.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(bridge.bytes_of("version.txt").unwrap(), b"version bytes");
}

#[tokio::test]
async fn s3_dav_and_x2go_routes_validate_and_track_state() {
    let temp = tempfile::tempdir().unwrap();
    let svc = container_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // S3 versioning, WebDAV lock/property, and X2Go session/suspend/clipboard routes
    // fail closed when disconnected or on a local tab.
    for path in [
        "/api/s3/versions",
        "/api/s3/version-download",
        "/api/s3/version-delete",
        "/api/dav/lock",
        "/api/dav/unlock",
        "/api/dav/property",
        "/api/dav/etag",
        "/api/x2go/sessions",
        "/api/x2go/suspend",
        "/api/x2go/terminate",
        "/api/x2go/clipboard",
    ] {
        let reply = svc
            .dispatch_async(ApiEnvelope {
                method: "POST".into(),
                path: path.into(),
                body: json!({"tab": 1, "name": "item.txt", "generation": "1"}),
            })
            .await;
        assert_eq!(reply.status, 400, "{path}: {}", reply.payload);
    }
}

#[tokio::test]
async fn sftp_resume_requires_explicit_per_request_risk_approval() {
    let temp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSshInstallSession { executed: Mutex::new(Vec::new()) });
    let tab = TabRuntime { id: 42, name: "test".into(), site_name: None, is_local: false, connected: true,
        local_dir: temp.path().to_string_lossy().into_owned(), remote_dir: "/".into(), other_local_dir: String::new(),
        observed_hostkey: String::new(), hostkey_role: "destination".into(), hostkey_changed: false, error: String::new(),
        spec: None, session_json: json!({"protocol": "sftp"}), remote: Some(session) };
    svc.state.lock().unwrap().tabs.insert(42, tab);
    let request = |accept: bool| ApiEnvelope { method: "POST".into(), path: "/api/transfer/download".into(),
        body: json!({"tab": 42, "local_dir": temp.path(), "remote_dir": "/", "names": ["missing"], "resume": true, "accept_best_effort_resume_risk": accept}) };
    let refused = svc.dispatch_async(request(false)).await;
    assert_eq!(refused.status, 409, "{}", refused.payload);
    assert_eq!(refused.payload["best_effort_resume_risk"], true);
    assert!(svc.queue.snapshot().0.is_empty());
    let approved = svc.dispatch_async(request(true)).await;
    assert_eq!(approved.status, 400, "{}", approved.payload); // The mock reports no source.
    assert!(approved.payload.get("best_effort_resume_risk").is_none());
    let again = svc.dispatch_async(request(false)).await;
    assert_eq!(again.status, 409); // Approval was not persisted.
}

#[tokio::test]
async fn dual_local_sync_s3_restore_dav_property_remove_and_last_used_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let left_dir = tmp.path().join("left_sync");
    let right_dir = tmp.path().join("right_sync");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(left_dir.join("nested")).unwrap();
    std::fs::create_dir_all(&right_dir).unwrap();
    std::fs::write(left_dir.join("nested").join("alpha.txt"), b"alpha-v1").unwrap();
    std::fs::write(right_dir.join("beta.txt"), b"beta-v1").unwrap();

    let svc = container_service(cfg_dir.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // 1. Saved local site connection stamps `last_used` and `/api/sessions` exposes it.
    let save_local_site = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({
            "name": "Local/Pair",
            "session": {
                "protocol": "local",
                "local_dir": left_dir.to_string_lossy(),
                "other_local_dir": right_dir.to_string_lossy(),
            },
        }),
    });
    assert_eq!(save_local_site.status, 200, "{}", save_local_site.payload);
    let open_local_site = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            body: json!({ "site_name": "Local/Pair" }),
        })
        .await;
    assert_eq!(open_local_site.status, 200, "{}", open_local_site.payload);
    let local_tab_id = open_local_site.payload["tab"]["id"].as_u64().unwrap();
    let listed_sites = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/sessions".into(),
        body: json!({}),
    });
    let pair_json = listed_sites.payload["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Local/Pair")
        .expect("Local/Pair in /api/sessions");
    assert!(
        pair_json["last_used"].as_u64().is_some_and(|ts| ts > 0),
        "expected positive last_used in {pair_json}"
    );

    // 2. Dual-local sync rejects identical/nested directories and executes bidirectional ('both') sync.
    let nested_reject = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sync/preview".into(),
            body: json!({
                "tab": local_tab_id,
                "local_dir": left_dir.to_string_lossy(),
                "remote_dir": left_dir.join("nested").to_string_lossy(),
                "mode": "both",
            }),
        })
        .await;
    assert_eq!(nested_reject.status, 400, "{}", nested_reject.payload);

    let preview_both = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sync/preview".into(),
            body: json!({
                "tab": local_tab_id,
                "local_dir": left_dir.to_string_lossy(),
                "remote_dir": right_dir.to_string_lossy(),
                "mode": "both",
                "criteria": "either",
            }),
        })
        .await;
    assert_eq!(preview_both.status, 200, "{}", preview_both.payload);
    assert!(
        !preview_both.payload["plan"]["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected non-empty sync plan items: {}",
        preview_both.payload
    );

    let run_both = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sync/run".into(),
            body: json!({
                "tab": local_tab_id,
                "local_dir": left_dir.to_string_lossy(),
                "remote_dir": right_dir.to_string_lossy(),
                "mode": "both",
                "criteria": "either",
            }),
        })
        .await;
    assert_eq!(run_both.status, 200, "{}", run_both.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(
        std::fs::read(right_dir.join("nested").join("alpha.txt")).unwrap(),
        b"alpha-v1"
    );
    assert_eq!(
        std::fs::read(left_dir.join("beta.txt")).unwrap(),
        b"beta-v1"
    );

    // Checksum-based dual-local preview detects content edits of identical byte length.
    std::fs::write(left_dir.join("beta.txt"), b"BETA-V2").unwrap();
    let preview_cs = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sync/preview".into(),
            body: json!({
                "tab": local_tab_id,
                "local_dir": left_dir.to_string_lossy(),
                "remote_dir": right_dir.to_string_lossy(),
                "mode": "remote",
                "criteria": "checksum",
            }),
        })
        .await;
    assert_eq!(preview_cs.status, 200, "{}", preview_cs.payload);
    assert!(
        preview_cs.payload["plan"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["path"] == "beta.txt" && item["action"] == "upload"),
        "checksum preview should detect modified beta.txt: {}",
        preview_cs.payload
    );

    // 3. WebDAV active lock token query (`action: "get"`) & dead property removal (`action: "remove"`).
    let dav_session = Arc::new(MockSession::new());
    dav_session.add_file("/report.xml", b"<doc/>");
    let dav_tab = insert_remote_tab(&svc, dav_session.clone(), &left_dir.to_string_lossy());
    {
        let mut g = svc.state.lock().expect("m");
        if let Some(t) = g.tabs.get_mut(&dav_tab) {
            t.session_json = json!({"protocol": "webdav", "host": "dav.example.test"});
        }
    }
    let targets_reply = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/remote/transfer/targets?tab={dav_tab}"),
        body: json!({}),
    });
    assert_eq!(targets_reply.status, 200);
    assert_eq!(targets_reply.payload["targets"][0]["host"], "dav.example.test");

    let lock_res = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/dav/lock".into(),
            body: json!({"tab": dav_tab, "name": "report.xml", "timeout_secs": 120}),
        })
        .await;
    assert_eq!(lock_res.status, 200, "{}", lock_res.payload);
    let tok = lock_res.payload["token"].as_str().unwrap().to_string();
    let get_lock = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/dav/lock".into(),
            body: json!({"tab": dav_tab, "name": "report.xml", "action": "get"}),
        })
        .await;
    assert_eq!(get_lock.status, 200, "{}", get_lock.payload);
    assert_eq!(get_lock.payload["token"], tok);

    let set_prop = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/dav/property".into(),
            body: json!({"tab": dav_tab, "name": "report.xml", "action": "set", "property": "owner_tag", "value": "qa"}),
        })
        .await;
    assert_eq!(set_prop.status, 200, "{}", set_prop.payload);
    let rm_prop = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/dav/property".into(),
            body: json!({"tab": dav_tab, "name": "report.xml", "action": "remove", "property": "owner_tag"}),
        })
        .await;
    assert_eq!(rm_prop.status, 200, "{}", rm_prop.payload);
    assert_eq!(rm_prop.payload["removed"], true);
    let get_prop = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/dav/property".into(),
            body: json!({"tab": dav_tab, "name": "report.xml", "action": "get", "property": "owner_tag"}),
        })
        .await;
    assert_eq!(get_prop.status, 200);
    assert!(get_prop.payload["value"].is_null());

    // 4. S3 object version restore (`POST /api/s3/version-restore`).
    let s3_session = Arc::new(MockSession::new());
    s3_session.set_scheme(ProtocolScheme::S3);
    s3_session.add_dir("/bucket");
    s3_session.add_file("/bucket/config.json", b"{\"v\":2}");
    s3_session
        .s3_versions
        .lock()
        .expect("m")
        .insert(("/bucket/config.json".to_string(), "ver-1".to_string()), b"{\"v\":1}".to_vec());
    let s3_tab = insert_remote_tab(&svc, s3_session.clone(), &left_dir.to_string_lossy());
    {
        let mut g = svc.state.lock().expect("m");
        if let Some(t) = g.tabs.get_mut(&s3_tab) {
            t.remote_dir = "/bucket".to_string();
        }
    }
    let restore_res = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/s3/version-restore".into(),
            body: json!({"tab": s3_tab, "name": "config.json", "version_id": "ver-1"}),
        })
        .await;
    assert_eq!(restore_res.status, 200, "{}", restore_res.payload);
    assert_eq!(s3_session.bytes_of("/bucket/config.json").as_deref(), Some(b"{\"v\":1}".as_slice()));
}

/// A Telnet endpoint, end to end through the service: opening the tab dials
/// the server and keeps the stream; the terminal route attaches to that same
/// stream (no second login), relays typed bytes to the server, shows what the
/// server writes, and Telnet's absent directory service is refused rather
/// than answered with an empty listing.
#[tokio::test]
async fn telnet_tab_relays_its_stream_and_has_no_file_listing() {
    use tokio::io::AsyncWriteExt;

    /// A Telnet server's reading of a chunk: the data bytes with every command
    /// sequence dropped, and any incomplete sequence at the end of the chunk
    /// held for the next one. A real server consumes `IAC` commands and never
    /// echoes them back as text.
    #[derive(Default)]
    struct DataOnly {
        pending: Vec<u8>,
    }

    impl DataOnly {
        fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
            const IAC: u8 = 255;
            self.pending.extend_from_slice(chunk);
            let bytes = std::mem::take(&mut self.pending);
            let mut out = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] != IAC {
                    out.push(bytes[i]);
                    i += 1;
                    continue;
                }
                // A command needs at least the byte after IAC.
                let Some(&code) = bytes.get(i + 1) else { break };
                match code {
                    // Subnegotiation runs to IAC SE.
                    250 => {
                        let mut end = None;
                        let mut j = i + 2;
                        while j + 1 < bytes.len() {
                            if bytes[j] == IAC && bytes[j + 1] == 240 {
                                end = Some(j);
                                break;
                            }
                            j += 1;
                        }
                        match end {
                            Some(j) => i = j + 2,
                            None => break,
                        }
                    }
                    251..=254 => {
                        if i + 2 >= bytes.len() {
                            break;
                        }
                        i += 3;
                    }
                    240..=249 => i += 2,
                    _ => i += 2,
                }
            }
            self.pending = bytes[i..].to_vec();
            out
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heard = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let heard_by_server = Arc::clone(&heard);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"welcome\r\nlogin: ").await.unwrap();
        let mut reader = DataOnly::default();
        let mut buf = [0u8; 64];
        loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if let Ok(mut seen) = heard_by_server.lock() {
                seen.extend_from_slice(&buf[..n]);
            }
            // A Telnet server reads commands and shows the data: echoing the
            // negotiation back would be a protocol error, not a reply.
            let data = reader.push(&buf[..n]);
            if data.is_empty() { continue; }
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&data);
            if socket.write_all(&reply).await.is_err() { break; }
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let opened = svc.dispatch_async(post("/api/tabs/open", json!({
        "name": "telnet box",
        "session": {"protocol": "telnet", "host": "127.0.0.1", "port": port, "username": "alice", "password": "secret"}
    }))).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    let tab = opened.payload["tab"]["id"].as_u64().unwrap();
    assert_eq!(opened.payload["tab"]["session"]["protocol"], "telnet");
    // Telnet has no transport security: the reply that opens the tab says so
    // before the session is used, in the reply and once in the log.
    let warning = opened.payload["warning"].as_str().unwrap_or("");
    assert!(
        warning.contains("Telnet is unencrypted"),
        "the connect reply carries the cleartext warning: {}",
        opened.payload
    );
    assert!(
        svc.state
            .lock()
            .unwrap()
            .logs
            .iter()
            .any(|entry| entry["text"].as_str().unwrap_or("").contains("Telnet is unencrypted")),
        "the cleartext warning reaches the log too"
    );

    // The tab's stored credentials are written when the stream opens, and the
    // terminal shown is the same stream the tab dialled.
    let terminal = svc.dispatch_async(post("/api/session/terminal", json!({"tab": tab, "cols": 80, "rows": 24}))).await;
    assert_eq!(terminal.status, 200, "{}", terminal.payload);
    assert_eq!(terminal.payload["transport"], "telnet");
    let terminal_id = terminal.payload["terminal"].as_str().unwrap().to_string();

    let mut output = String::new();
    for _ in 0..100 {
        let read = svc.dispatch_async(ApiEnvelope {
            method: "GET".into(),
            path: format!("/api/terminal/output?terminal={terminal_id}&after=0"),
            body: json!({}),
        }).await;
        assert_eq!(read.status, 200, "{}", read.payload);
        let data = BASE64_STD.decode(read.payload["data"].as_str().unwrap_or("")).unwrap();
        output = String::from_utf8_lossy(&data).to_string();
        if output.contains("echo:alice\r\nsecret\r\n") && output.contains("welcome") { break; }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(output.contains("welcome"), "the server's first bytes reach the terminal: {output:?}");
    assert!(output.contains("echo:alice\r\nsecret\r\n"), "the site's login is written to the stream once: {output:?}");
    // The stream opens with the client's option offer (RFC 1143: the offers
    // name every option the client will use, and the server answers them).
    let offered = heard.lock().unwrap().clone();
    assert!(
        offered.starts_with(&[255, 251, 3, 255, 251, 0, 255, 251, 31, 255, 251, 24]),
        "the client offers SGA, binary, NAWS and terminal type before any text: {offered:?}"
    );
    assert!(
        offered
            .windows(5)
            .any(|w| w == [255u8, 253, 1, b'a', b'l'].as_slice()),
        "the login follows the offer on the same stream: {offered:?}"
    );

    let typed = svc.dispatch_async(post("/api/terminal/input", json!({
        "terminal": terminal_id, "data": BASE64_STD.encode("typed\r\n")
    }))).await;
    assert_eq!(typed.status, 200, "{}", typed.payload);
    let mut echoed = String::new();
    for _ in 0..100 {
        let read = svc.dispatch_async(ApiEnvelope {
            method: "GET".into(),
            path: format!("/api/terminal/output?terminal={terminal_id}&after=0"),
            body: json!({}),
        }).await;
        let data = BASE64_STD.decode(read.payload["data"].as_str().unwrap_or("")).unwrap();
        echoed = String::from_utf8_lossy(&data).to_string();
        if echoed.contains("echo:typed\r\n") { break; }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(echoed.contains("echo:typed\r\n"), "typed bytes travel to the server and its answer comes back: {echoed:?}");
    // What the operator typed reached the server as NVT data, not as commands.
    let heard_after_typing = heard.lock().unwrap().clone();
    assert!(
        heard_after_typing.ends_with(b"typed\r\n"),
        "typed input arrives as plain NVT bytes: {heard_after_typing:?}"
    );

    // Telnet has no directory service: the listing is refused, not faked.
    let listed = svc.dispatch_async(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/remote/list?tab={tab}&path=%2F"),
        body: json!({}),
    }).await;
    assert_eq!(listed.status, 501, "{}", listed.payload);
    assert_ne!(listed.payload["success"], true);
    let error = listed.payload["error"].as_str().unwrap_or("");
    assert!(
        error.contains("list_dir") && error.contains("Telnet"),
        "the refusal names the unsupported capability and the protocol: {error}"
    );
    server.abort();
}

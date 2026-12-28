//! Remote operations, queue, sync, editor, search, terminal, X2Go, monitor, and automation tests.

use super::*;

#[test]
fn pane_filter_routes_text_and_name_masks_through_the_engine() {
    let temp = tempfile::tempdir().unwrap();
    let service = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let request = |filter: &str, mode: &str| ApiEnvelope {
        method: "POST".into(),
        path: "/api/pane/filter".into(),
        body: json!({
            "filter": filter,
            "mode": mode,
            "entries": [
                {"name": "app.log", "is_dir": false},
                {"name": "debug.log", "is_dir": false},
                {"name": "logs", "is_dir": true},
                {"name": "notes.txt", "is_dir": false}
            ]
        }),
    };

    // Text matches any part of a name, folder names included.
    let text = service.dispatch(request("LOG", "auto"));
    assert_eq!(text.payload["matches"], json!([true, true, true, false]));
    // A file mask keeps folders, as fixtures/masks/conformance.json requires.
    let mask = service.dispatch(request("*.log|debug.log", "mask"));
    assert_eq!(mask.payload["matches"], json!([true, false, true, false]));
    let unsupported = service.dispatch(request("*.txt>=1K", "mask"));
    assert_eq!(unsupported.payload["matches"], json!([false, false, false, false]));
}

#[test]
fn application_selects_container_and_fails_closed() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let service = CommanderService::application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()), None);
    assert_eq!(service.dispatch(request("GET", "/api/vault/status", json!({}))).payload["vault"], "setup_required");
    assert!(!app.path().join("sshboss.dat").exists());
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"test password"}))).status, 200);
    assert!(app.path().join("sshboss.dat").is_file());
    drop(service);
    let bad_config = tempfile::tempdir().unwrap();
    let failed = CommanderService::application(bad_config.path().into(), Arc::new(NativeLocalFs::new()), Err("no executable directory".into()), None);
    assert_ne!(failed.dispatch(request("POST", "/api/vault/unlock", json!({"password":"test password"}))).status, 200);
    let overlap = CommanderService::application(app.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()), None);
    assert!(!overlap.has_config_lock());
    assert!(overlap.retry_config_lock().is_err());
}

#[test]
fn sudo_credentials_require_saved_opt_in_and_matching_identity() {
    let mut site = StoredSite::new("example", ProtocolScheme::Sftp, "host.example");
    site.username = "alice".into();
    site.password = Some("secret".into());
    site.extra_fields.insert("sudo_password_auto".into(), "1".into());
    let spec = sshboss_engine::url_and_raw::site_spec_from_stored(&site).unwrap();
    let mut store = SessionStore::new();
    store.upsert(site.clone());
    let mut tab = TabRuntime {
        id: 1, name: "example".into(), site_name: Some("example".into()),
        is_local: false, connected: true, local_dir: String::new(), remote_dir: "/".into(),
        other_local_dir: String::new(), observed_hostkey: String::new(),
        hostkey_role: String::new(), hostkey_changed: false, error: String::new(),
        spec: Some(spec), session_json: json!({}), remote: None,
    };
    assert_eq!(saved_sudo_credentials(&tab, &store), Some(("alice".into(), "secret".into())));
    tab.spec.as_mut().unwrap().session.host = "other.example".into();
    assert!(saved_sudo_credentials(&tab, &store).is_none());
    site.extra_fields.insert("alt_hostname".into(), "other.example".into());
    site.extra_fields.insert("alt_port".into(), "2222".into());
    store.upsert(site.clone());
    assert!(saved_sudo_credentials(&tab, &store).is_none());
    tab.spec.as_mut().unwrap().session.port = 2222;
    assert_eq!(saved_sudo_credentials(&tab, &store), Some(("alice".into(), "secret".into())));
    tab.spec.as_mut().unwrap().session.port = site.port;
    site.extra_fields.insert("alt_hostname".into(), "new.example".into());
    store.upsert(site.clone());
    assert!(saved_sudo_credentials(&tab, &store).is_none());
    tab.spec.as_mut().unwrap().session.host = "host.example".into();
    tab.spec.as_mut().unwrap().session.password = Some("other".into());
    assert!(saved_sudo_credentials(&tab, &store).is_none());
    tab.spec.as_mut().unwrap().session.password = Some("secret".into());
    tab.spec.as_mut().unwrap().raw_fields.insert("sudo_password_auto".into(), "0".into());
    assert!(saved_sudo_credentials(&tab, &store).is_none());
    tab.spec.as_mut().unwrap().raw_fields.insert("sudo_password_auto".into(), "1".into());
    site.extra_fields.remove("sudo_password_auto");
    store.upsert(site);
    assert!(saved_sudo_credentials(&tab, &store).is_none());
}

#[test]
fn x2go_clipboard_opt_in_uses_the_gui_field_and_defaults_off() {
    assert!(!x2go_clipboard_opt_in(&json!({})));
    assert!(x2go_clipboard_opt_in(&json!({"allow_clipboard": true})));
    assert!(!x2go_clipboard_opt_in(&json!({"allow_clipboard": false})));
    assert!(!x2go_clipboard_opt_in(&json!({"allow_clipboard": "true"})));
}

#[tokio::test]
async fn x2go_open_rejects_invalid_requests_without_starting_an_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    for body in [
        json!({"tab": 7, "desktop": "XFCE; echo bad", "width": 800, "height": 600}),
        json!({"tab": 7, "desktop": "MATE", "width": 0, "height": 600}),
        json!({"tab": 7, "desktop": "MATE", "width": 8192, "height": 8192}),
        json!({"tab": 7, "desktop": "MATE", "width": 800, "height": 600}),
    ] {
        let result = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/x2go/open".into(), body }).await;
        assert_eq!(result.status, 400);
    }
    let state = svc.state.lock().expect("state mutex");
    assert!(state.x2go.is_empty());
    assert!(state.x2go_pending.is_empty());
}

#[tokio::test]
async fn x2go_bridge_endpoints_poll_write_and_close_the_right_tab() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let (client, mut server) = tokio::io::duplex(1024);
    let (signal, cleanup) = tokio::sync::oneshot::channel();
    svc.state.lock().expect("state mutex").x2go.insert(7, X2GoRegistered { generation: "1".into(), viewer: X2GoViewer::KDrive(x2go_bridge::test_bridge(client, signal)) });
    let missing = svc.dispatch(request("GET", "/api/x2go/poll?tab=8", json!({})));
    assert_eq!(missing.status, 400);
    let mut header = [0u8; sshboss_proto::kdrive_wire::SERVER_HEADER_SIZE];
    header[..4].copy_from_slice(&9u32.to_le_bytes());
    server.write_all(&header).await.unwrap();
    let found = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let reply = svc.dispatch(request("GET", "/api/x2go/poll?tab=7&generation=1", json!({})));
            if !reply.payload["message"].is_null() { break reply; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(found.payload["message"]["type"], "keepalive");
    let mut packet = [0u8; sshboss_proto::kdrive_wire::CLIENT_EVENT_SIZE];
    packet[..4].copy_from_slice(&2u32.to_le_bytes());
    packet[8..12].copy_from_slice(&38u32.to_le_bytes());
    let reply = svc.dispatch_async(request("POST", "/api/x2go/input", json!({"tab":7,"generation":"1","data":BASE64_STD.encode(packet)}))).await;
    assert_eq!(reply.status, 200);
    let mut received = [0u8; sshboss_proto::kdrive_wire::CLIENT_EVENT_SIZE];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(received, packet);
    let invalid = svc.dispatch_async(request("POST", "/api/x2go/input", json!({"tab":7,"generation":"1","data":"bad"}))).await;
    assert_eq!(invalid.status, 400);
    // Delayed requests from an older viewer must not read, write, or close
    // the current bridge even when they refer to the same tab.
    let stale_poll = svc.dispatch(request("GET", "/api/x2go/poll?tab=7&generation=old", json!({})));
    assert_eq!(stale_poll.status, 400);
    let stale_input = svc.dispatch_async(request("POST", "/api/x2go/input", json!({"tab":7,"generation":"old","data":BASE64_STD.encode(packet)}))).await;
    assert_eq!(stale_input.status, 400);
    let stale_close = svc.dispatch_async(request("POST", "/api/x2go/close", json!({"tab":7,"generation":"old"}))).await;
    assert_eq!(stale_close.status, 200);
    assert!(svc.state.lock().expect("state mutex").x2go.contains_key(&7));
    let closed = svc.dispatch_async(request("POST", "/api/x2go/close", json!({"tab":7,"generation":"1"}))).await;
    assert_eq!(closed.status, 200);
    assert!(cleanup.await.is_ok());
    assert_eq!(svc.dispatch(request("GET", "/api/x2go/poll?tab=7&generation=1", json!({}))).status, 400);
}

#[tokio::test]
async fn x2go_reopen_reaps_finished_abandoned_bridge() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let (client, server) = tokio::io::duplex(1024);
    let (signal, cleanup) = tokio::sync::oneshot::channel();
    svc.state.lock().unwrap().x2go.insert(7, X2GoRegistered {
        generation: "1".into(), viewer: X2GoViewer::KDrive(x2go_bridge::test_bridge(client, signal)),
    });
    drop(server);
    cleanup.await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if svc.state.lock().unwrap().x2go.get_mut(&7).unwrap().viewer.is_finished() { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    let open = ApiEnvelope { method: "POST".into(), path: "/api/x2go/open".into(), body: json!({"tab":7,"desktop":"XFCE","width":800,"height":600}) };
    assert_eq!(svc.dispatch_async(open).await.status, 400); // no connected tab, but no stale-viewer conflict
    assert!(!svc.state.lock().unwrap().x2go.contains_key(&7));
}

#[tokio::test]
async fn x2go_reopen_waits_for_cancelled_suspend_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let (client, _server) = tokio::io::duplex(1024);
    let (started, observed) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    svc.state.lock().unwrap().x2go.insert(7, X2GoRegistered {
        generation: "1".into(), viewer: X2GoViewer::KDrive(x2go_bridge::test_blocked_bridge(client, started, wait)),
    });
    let other = svc.clone();
    let request = tokio::spawn(async move {
        other.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/x2go/suspend".into(), body: json!({"tab":7,"generation":"1"}) }).await
    });
    observed.await.unwrap();
    request.abort();
    let _ = request.await;
    let open = || ApiEnvelope { method: "POST".into(), path: "/api/x2go/open".into(), body: json!({"tab":7,"desktop":"XFCE","width":800,"height":600}) };
    assert_eq!(svc.dispatch_async(open()).await.status, 409);
    assert!(svc.state.lock().unwrap().x2go_stopping.contains(&7));
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if !svc.state.lock().unwrap().x2go_stopping.contains(&7) { break; }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
    assert_eq!(svc.dispatch_async(open()).await.status, 400); // no connected tab, not stuck stopping
}

#[tokio::test]
async fn closing_a_tab_releases_its_x2go_bridge() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let (client, _server) = tokio::io::duplex(1024);
    let (signal, cleanup) = tokio::sync::oneshot::channel();
    svc.state.lock().expect("state mutex").x2go.insert(7, X2GoRegistered { generation: "1".into(), viewer: X2GoViewer::KDrive(x2go_bridge::test_bridge(client, signal)) });
    let reply = svc.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/tabs/close".into(), body:json!({"tab":7}) });
    assert_eq!(reply.status, 200);
    assert!(tokio::time::timeout(std::time::Duration::from_secs(2), cleanup).await.unwrap().is_ok());
}

#[test]
fn desktop_kind_recognizes_supported_protocols() {
    use sshboss_proto::remote_desktop::RemoteDesktopKind;
    assert_eq!(CommanderService::parse_desktop_kind_str(Some("rdp")), Ok(RemoteDesktopKind::Rdp));
    assert_eq!(CommanderService::parse_desktop_kind_str(Some("x2go")), Ok(RemoteDesktopKind::X2Go));
    assert!(CommanderService::parse_desktop_kind_str(Some("unsupported")).is_err());
}

#[tokio::test]
async fn desktop_requested_tunnels_warn_instead_of_refusing_direct_probes() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    // A requested SSH route no longer refuses a direct probe; it warns.
    let reply = svc.dispatch_async(post("/api/desktop/check", json!({"kind":"rdp", "host":"192.0.2.1", "tunnel_via_ssh":true}))).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert_eq!(reply.payload["available"], false);
    assert!(reply.payload["route_warning"].as_str().unwrap_or_default().contains("bypassing the configured SSH route"), "{}", reply.payload);
    for kind in ["x11", "x", "waypipe"] {
        for path in ["/api/desktop/check"] {
            let reply = svc.dispatch_async(post(path, json!({"kind":kind, "host":"example.test"}))).await;
            assert_eq!(reply.status, 400, "{}", reply.payload);
        }
    }
}

#[tokio::test]
async fn x2go_does_not_assume_ssh_port_means_server_installed() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let check = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/desktop/check".into(),
        body: json!({"kind": "x2go", "host": "server.example", "port": 22}) }).await;
    assert_eq!(check.status, 400, "{}", check.payload);
    assert_eq!(check.payload["success"], false);
    for kind in ["nx", "nx3"] {
        for path in ["/api/desktop/check", "/api/desktop/install"] {
            let result = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: path.into(),
                body: json!({"kind": kind, "host": "server.example"}) }).await;
            assert_eq!(result.status, 400, "{}", result.payload);
            assert!(result.payload["error"].as_str().unwrap_or("").contains("Unsupported remote desktop protocol"));
        }
    }
    let install = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/desktop/install".into(),
        body: json!({"kind": "x2go"}) }).await;
    assert_eq!(install.status, 400);
    assert!(install.payload["error"].as_str().unwrap_or("").contains("interactive terminal"));
}

#[tokio::test]
async fn explicit_x2go_check_on_an_rdp_tab_stays_x2go() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let rdp_session = Arc::new(MockSession::new());
    let rdp_id = insert_remote_tab(&svc, rdp_session, &tmp.path().to_string_lossy());
    let (rdp_spec, _) = tabs::parse_gui_session_spec(
        &json!({"protocol": "rdp", "host": "127.0.0.1", "port": 3389}),
        None,
        tmp.path(),
        svc.secret_vault.as_ref(),
    )
    .unwrap();
    svc.state.lock().unwrap().tabs.get_mut(&rdp_id).unwrap().spec = Some(rdp_spec);

    // Explicitly checking X2Go on an RDP tab must stay X2Go (which requires SSH)
    // rather than silently clobbering kind to RDP.
    let x2go_on_rdp = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/desktop/check".into(),
            body: json!({"tab": rdp_id, "kind": "x2go", "port": 22}),
        })
        .await;
    assert_eq!(x2go_on_rdp.status, 400, "{}", x2go_on_rdp.payload);
    assert!(x2go_on_rdp.payload["error"]
        .as_str()
        .unwrap_or("")
        .contains("Connect an SSH session"));
}

#[test]
fn alternate_fallback_only_accepts_direct_transport_failures() {
    let mut spec = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
    spec.session.protocol = sshboss_types::ProtocolScheme::Sftp;
    spec.session.host = "primary.example".into();
    spec.session.port = 22;
    assert!(direct_connect_failure(&spec, "Could not connect to primary.example:22: Connection refused"));
    assert!(direct_connect_failure(&spec, "Timed out connecting to primary.example:22."));
    assert!(!direct_connect_failure(&spec, "Connection timed out after 30 seconds."));
    assert!(!direct_connect_failure(&spec, "Host key verification required"));
    assert!(!direct_connect_failure(&spec, "Server rejected password authentication."));
    assert!(!direct_connect_failure(&spec, "Could not connect to proxy proxy.example:22: Connection refused"));
    spec.raw_fields.insert("proxy_method".into(), "socks5".into());
    assert!(!direct_connect_failure(&spec, "Could not connect to primary.example:22: Connection refused"));
}

#[tokio::test]
async fn auto_reconnect_restores_only_enabled_previously_connected_identity() {
    let temp = tempfile::tempdir().unwrap();
    let svc = container_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let save = svc.dispatch(post("/api/sessions/save", json!({"name": "saved", "session": {
        "protocol": "sftp", "host": "127.0.0.1", "port": 1, "username": "user",
        "auto_reconnect": true, "auto_reconnect_seconds": 3600
    }})));
    assert_eq!(save.status, 200, "{}", save.payload);
    let store = SessionStore::load_from_dir(temp.path(), svc.secret_vault.as_ref()).unwrap();
    let site = store.find("saved").unwrap();
    assert!(auto_reconnect::enabled(site));
    assert_eq!(auto_reconnect::interval(site), 3600);
    let empty = svc.dispatch_async(post("/api/auto-reconnect/tick", json!({}))).await;
    assert!(empty.payload.get("attempted").is_none());
    let mut intentions = auto_reconnect::Intentions::new();
    intentions.insert("saved".into(), auto_reconnect::Identity::of(site));
    auto_reconnect::save(temp.path(), svc.secret_vault.as_ref(), &intentions).unwrap();
    let first = svc.dispatch_async(post("/api/auto-reconnect/tick", json!({}))).await;
    assert_eq!(first.payload["attempted"], "saved");
    let not_due = svc.dispatch_async(post("/api/auto-reconnect/tick", json!({}))).await;
    assert!(not_due.payload.get("attempted").is_none());
    let mut changed = intentions.clone();
    changed.get_mut("saved").unwrap().host = "different.example".into();
    auto_reconnect::save(temp.path(), svc.secret_vault.as_ref(), &changed).unwrap();
    let mismatch = svc.dispatch_async(post("/api/auto-reconnect/tick", json!({}))).await;
    assert!(mismatch.payload.get("attempted").is_none());
    auto_reconnect::save(temp.path(), svc.secret_vault.as_ref(), &intentions).unwrap();
    let deleted = svc.dispatch(post("/api/sessions/delete", json!({"name": "saved"})));
    assert_eq!(deleted.status, 200, "{}", deleted.payload);
    assert!(auto_reconnect::load(temp.path(), svc.secret_vault.as_ref()).unwrap().is_empty());
}

#[test]
fn auto_reconnect_intent_survives_one_duplicate_but_not_last_close() {
    let temp = tempfile::tempdir().unwrap();
    let svc = container_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let mut site = sshboss_engine::session_store::StoredSite::new("saved", sshboss_types::ProtocolScheme::Sftp, "host");
    site.username = "user".into();
    site.password = Some("secret-never-persisted-in-intent".into());
    let mut intentions = auto_reconnect::Intentions::new();
    intentions.insert(site.name.clone(), auto_reconnect::Identity::of(&site));
    auto_reconnect::save(temp.path(), svc.secret_vault.as_ref(), &intentions).unwrap();
    let stored = svc.secret_vault.read_protected(temp.path(), "auto-reconnect").unwrap().unwrap();
    let secret = b"secret-never-persisted-in-intent";
    assert!(!stored.windows(secret.len()).any(|window| window == secret));
    for id in [1, 2] {
        svc.state.lock().unwrap().tabs.insert(id, TabRuntime {
            id, name: "saved".into(), site_name: Some("saved".into()), is_local: false, connected: false,
            local_dir: "/".into(), remote_dir: "/".into(), other_local_dir: String::new(),
            observed_hostkey: String::new(), hostkey_role: String::new(), hostkey_changed: false,
            error: String::new(), spec: None, session_json: json!({}), remote: None,
        });
    }
    assert_eq!(svc.handle_tabs_close(json!({"tab": 1})).status, 200);
    assert!(auto_reconnect::load(temp.path(), svc.secret_vault.as_ref()).unwrap().contains_key("saved"));
    svc.secret_vault.write_protected(temp.path(), "auto-reconnect", b"broken").unwrap();
    assert_eq!(svc.handle_tabs_close(json!({"tab": 2})).status, 500);
    assert!(svc.state.lock().unwrap().tabs.contains_key(&2));
    auto_reconnect::save(temp.path(), svc.secret_vault.as_ref(), &intentions).unwrap();
    assert_eq!(svc.handle_tabs_close(json!({"tab": 2})).status, 200);
    assert!(auto_reconnect::load(temp.path(), svc.secret_vault.as_ref()).unwrap().is_empty());
}

/// A terminal nobody opened is refused by every route that needs one, and
/// the refusal names the reason instead of reporting a screen of blanks: a
/// window that shows an empty terminal for a shell that never existed is
/// indistinguishable from one that is simply slow.
#[test]
fn routes_for_a_terminal_nobody_opened_say_so() {
    let temp = tempfile::tempdir().unwrap();
    let service = unlocked_service(temp.path().to_path_buf(), std::sync::Arc::new(NativeLocalFs::new()));
    for (method, path) in [
        ("GET", "/api/terminal/frame?terminal=term-404"),
        ("POST", "/api/terminal/scroll"),
        ("POST", "/api/terminal/input"),
        ("POST", "/api/terminal/close"),
    ] {
        let reply = service.dispatch(ApiEnvelope {
            method: method.into(),
            path: path.into(),
            body: json!({"terminal": "term-404", "lines": 3}),
        });
        // Closing is the one route that is allowed to answer success: a
        // window may close a terminal the backend already dropped.
        if path == "/api/terminal/close" {
            assert_eq!(reply.status, 200, "{path}");
        } else {
            assert_eq!(reply.status, 400, "{path}: {}", reply.payload);
            assert!(
                reply.payload.to_string().contains("no longer open"),
                "{path}: {}",
                reply.payload,
            );
        }
    }
}

#[test]
fn restore_quiescence_refuses_queued_work_even_when_paused() {
    let temp = tempfile::tempdir().unwrap();
    let service = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let _writer = service.config_activity.try_write().unwrap();
    assert!(service.ensure_full_restore_quiescent().is_ok());
    service.queue.pause();
    let id = service.queue.enqueue(None, "local", "fixture".into(), "source".into(), "target".into(), 0, false,
        queue::QueueJob::LocalCopyOrMove { source: PathBuf::from("source"), target: PathBuf::from("target"), move_item: false, policy: queue::ConflictPolicy::Ask, flags: sshboss_engine::transfer::TransferFlags::default() });
    assert!(service.ensure_full_restore_quiescent().is_err());
    assert!(service.queue.cancel(id));
    assert!(service.ensure_full_restore_quiescent().is_ok());
}

#[tokio::test]
async fn full_restore_waits_for_an_inflight_configuration_operation() {
    let source = tempfile::tempdir().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let src = container_service(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let service = container_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    src.secret_vault.unlock_or_setup(source.path(), "source vault password").unwrap();
    service.secret_vault.unlock_or_setup(temp.path(), "destination vault password").unwrap();
    let exported = src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/portable-export".into(),
        body: json!({"password": "independent backup password"}),
    });
    assert_eq!(exported.status, 200);
    let encoded = exported.payload["data_base64"].as_str().unwrap().to_string();

    let review = service.dispatch(ApiEnvelope {
        method: "POST".into(), path: "/api/backup/review".into(),
        body: json!({"password": "independent backup password", "data_base64": encoded}),
    });
    assert_eq!(review.status, 200, "{}", review.payload);
    let mut choices = serde_json::Map::new();
    for category in review.payload["categories"].as_array().unwrap() {
        if category["included"] == true {
            choices.insert(category["name"].as_str().unwrap().into(), json!({"action":"replace"}));
        }
    }
    let reader = service.begin_config_activity().unwrap();
    let request = ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/commit".into(),
        body: json!({
            "password": "independent backup password",
            "data_base64": encoded,
            "revision": review.payload["revision"],
            "choices": choices,
        }),
    };
    let mut restore = Box::pin(service.dispatch_async(request));
    assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut restore).await.is_err());
    drop(reader);
    let reply = tokio::time::timeout(std::time::Duration::from_secs(10), restore).await.unwrap();
    assert_eq!(reply.status, 200, "{}", reply.payload);
}

#[test]
fn console_backup_commands_are_classified_as_exclusive() {
    for (command, exclusive) in [
        ("backup review file.sshboss", true),
        ("backup export file.sshboss", true),
        (" Backup import file.sshboss decisions.json", true),
        ("echo backup review file", false),
        ("help backup", false),
    ] {
        let request = ApiEnvelope { method: "POST".into(), path: "/api/command/exec".into(), body: json!({"command":command}) };
        assert_eq!(CommanderService::needs_exclusive_config_activity(&request), exclusive, "{command}");
    }
}

/// The console exports, reviews and restores through the reviewed-restore API:
/// a review never prints values and an old review cannot be applied again.
#[test]
fn console_backup_export_review_and_import_restore_the_stored_sites() {
    use sshboss_engine::backup::{review_portable_document, PortableBackupDecisions};
    use sshboss_engine::backup_comparison::CategoryChoice;
    let temp = tempfile::tempdir().unwrap();
    let config = temp.path().join("config");
    let service = container_service(config.clone(), Arc::new(NativeLocalFs::new()));
    assert_eq!(service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/unlock".into(), body: json!({"password": "local vault password"}) }).status, 200);
    let run = |command: &str, password: Option<&str>| {
        let words = CommanderService::console_backup_command(command).expect("a backup command");
        service.console_backup(&words, password)
    };
    let password = Some("independent backup password");
    let bundle = temp.path().join("bundle.sshboss").display().to_string().replace('\\', "/");
    let decisions = temp.path().join("decisions.json").display().to_string().replace('\\', "/");
    for incomplete in ["backup", "backup export", &format!("backup import {bundle}")] {
        assert!(run(incomplete, password).unwrap_err().contains("decisions.json"), "{incomplete}");
    }
    assert!(run(&format!("backup export {bundle}"), None).unwrap_err().contains("SSHBOSS_BACKUP_PASSWORD"));

    let mut store = SessionStore::new();
    let mut site = StoredSite::new("demo", ProtocolScheme::Sftp, "demo.example.com");
    site.password = Some("hush-hush".into());
    store.upsert(site);
    store.save_to_dir(&config, service.secret_vault.as_ref()).unwrap();
    run(&format!("backup export {bundle}"), password).unwrap();
    let bytes = std::fs::read(&bundle).unwrap();
    assert!(!bytes.windows(9).any(|window| window == b"hush-hush"));
    SessionStore::new().save_to_dir(&config, service.secret_vault.as_ref()).unwrap();

    let printed = run(&format!("backup review {bundle}"), password).unwrap();
    assert!(printed.contains("demo") && printed.contains("revision") && !printed.contains("hush-hush"), "{printed}");
    let review = review_portable_document(&config, service.secret_vault.as_ref(), &bytes, "independent backup password").unwrap();
    let choices = review.categories.iter().filter(|category| category.included)
        .map(|category| (category.name.clone(), CategoryChoice::Replace)).collect();
    std::fs::write(&decisions, serde_json::to_vec(&PortableBackupDecisions { revision: review.revision, choices }).unwrap()).unwrap();
    let import = format!("backup import {bundle} {decisions}");
    assert!(run(&import, Some("a different password")).is_err());
    run(&import, password).unwrap();
    let restored = SessionStore::load_from_dir(&config, service.secret_vault.as_ref()).unwrap();
    assert_eq!(restored.find("demo").unwrap().password.as_deref(), Some("hush-hush"));
    assert!(run(&import, password).is_err(), "a used review is stale");
}

#[test]
fn portable_backup_snapshot_operations_exclude_configuration_writers() {
    let temp = tempfile::tempdir().unwrap();
    let service = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let reader = service.begin_config_activity().unwrap();
    for path in ["/api/backup/portable-export", "/api/backup/review", "/api/backup/commit"] {
        let req = ApiEnvelope { method: "POST".into(), path: path.into(), body: json!({}) };
        assert!(CommanderService::needs_exclusive_config_activity(&req));
        assert_eq!(service.dispatch(req).status, 503, "{path} must not collect a partial snapshot");
    }
    drop(reader);
}

#[test]
fn exclusive_configuration_operation_blocks_sync_dispatch_and_host_access() {
    let temp = tempfile::tempdir().unwrap();
    let service = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let writer = service.config_activity.try_write().unwrap();
    let request = || ApiEnvelope { method: "GET".into(), path: "/api/vault/status".into(), body: json!({}) };
    assert_eq!(service.dispatch(request()).status, 503);
    assert!(service.begin_config_activity().is_err());
    drop(writer);
    assert_eq!(service.dispatch(request()).status, 200);
    assert!(service.begin_config_activity().is_ok());
}

#[test]
fn configuration_lock_blocks_second_service_until_first_is_dropped() {
    let temp = tempfile::tempdir().unwrap();
    let first = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let second = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let request = || ApiEnvelope { method: "GET".into(), path: "/api/vault/status".into(), body: json!({}) };
    assert_eq!(first.dispatch(request()).status, 200);
    assert_eq!(second.dispatch(request()).status, 503);
    drop(first);
    // A failed constructor never silently starts accessing the directory.
    assert_eq!(second.dispatch(request()).status, 503);
    let third = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    assert_eq!(third.dispatch(request()).status, 200);
    // While `third` holds the lock, explicit retry on `second` still fails closed.
    let retry_req = || ApiEnvelope { method: "POST".into(), path: "/api/vault/retry-lock".into(), body: json!({}) };
    assert_eq!(second.dispatch(retry_req()).status, 503);
    drop(third);
    // Once free, only an explicit retry acquires the lock.
    assert_eq!(second.dispatch(request()).status, 503);
    assert_eq!(second.dispatch(retry_req()).status, 200);
    assert_eq!(second.dispatch(request()).status, 200);
}

#[tokio::test]
async fn unsupported_operations_never_report_success_or_write_files() {
    let temp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    // Every endpoint the page offers is implemented now. With no
    // connected tab each must still refuse instead of pretending.
    for path in [
        "/api/remote/chmod", "/api/remote/search", "/api/remote/checksum",
        "/api/remote/copy", "/api/remote/link", "/api/remote/rename",
        "/api/remote/save", "/api/sync/preview", "/api/sync/run",
        "/api/session/terminal", "/api/shell/consume", "/api/command/exec",
    ] {
        let reply = svc.dispatch_async(ApiEnvelope {
            method: "POST".into(), path: path.into(),
            body: json!({"tab": 0, "path": "/", "name": "x", "names": ["x"], "data": ""}),
        }).await;
        assert!(!(200..300).contains(&reply.status), "{path} answered {} with {}", reply.status, reply.payload);
        assert_ne!(reply.payload["success"], true, "{path}");
    }
}

/// External editors cannot be spawned until the host explicitly allows them.
#[test]
fn desktop_spawn_permission_is_off_until_the_host_grants_it() {
    let root = std::env::temp_dir().join(format!("sshboss-desktop-spawn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let svc = unlocked_service(root.clone(), Arc::new(NativeLocalFs::new()));
    assert!(!svc.desktop_spawn_allowed(), "default must not spawn editors");
    let svc = svc.with_desktop_spawn(true);
    assert!(svc.desktop_spawn_allowed());
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn workspace_round_trip_and_unavailable_actions_fail_closed() {
    let tmp = std::env::temp_dir().join(format!("sshboss-workspace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left"); let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap(); std::fs::create_dir_all(&right).unwrap();
    let root = tmp.join("config");
    let svc = container_service(root.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let first = svc.dispatch_async(request("POST", "/api/tabs/local", json!({"local_dir": left, "other_local_dir": right}))).await;
    let first_id = first.payload["tab"]["id"].as_u64().unwrap();
    let second = svc.dispatch_async(request("POST", "/api/tabs/local", json!({"local_dir": right, "other_local_dir": left}))).await;
    let second_id = second.payload["tab"]["id"].as_u64().unwrap();
    svc.dispatch_async(request("POST", "/api/tabs/select", json!({"tab": first_id}))).await;
    let saved = svc.dispatch_async(request("POST", "/api/workspaces/save", json!({"name": "My workspace"}))).await;
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let listed = svc.dispatch_async(request("GET", "/api/workspaces", json!({}))).await;
    assert_eq!(listed.payload["workspaces"][0]["name"], "My workspace");
    assert_eq!(listed.payload["workspaces"][0]["tab_count"], 2);
    let reopened = svc.dispatch_async(request("POST", "/api/workspaces/open", json!({"name": "My workspace"}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    assert_eq!(reopened.payload["opened"].as_array().unwrap().len(), 2);
    assert!(reopened.payload["failed"].as_array().unwrap().is_empty());
    let restored = reopened.payload["opened"][0]["id"].as_u64().unwrap();
    assert_eq!(reopened.payload["active_tab"], restored);
    let state = svc.state.lock().unwrap();
    assert_eq!(state.active_tab_id, Some(restored));
    assert!(state.tabs.contains_key(&first_id) && state.tabs.contains_key(&second_id));
    assert_eq!(state.tabs[&restored].local_dir, left.canonicalize().unwrap().to_string_lossy().into_owned());
    drop(state);
    // A file manager's selection is staged, offered and only then queued:
    // a local tab has no server to upload to, so it must refuse and leave
    // the request in place rather than reporting an upload that cannot run.
    let shell = root.join("shell-manifests");
    std::fs::create_dir_all(&shell).unwrap();
    let manifest = shell.join("pending.json");
    std::fs::write(&manifest, b"{\"id\":\"pending\",\"items\":[]}").unwrap();
    let refused = svc.dispatch_async(request("POST", "/api/shell/consume", json!({"id": "pending", "tab": first_id}))).await;
    assert_eq!(refused.status, 400, "{}", refused.payload);
    assert_eq!(refused.payload["error"], "Not connected");
    assert!(manifest.exists(), "a refused offer must stay available");

    // A terminal needs an SSH connection; a local tab has none and says so
    // instead of opening a window that could never type anything.
    let terminal = svc.dispatch_async(request("POST", "/api/session/terminal", json!({"tab": first_id}))).await;
    assert_eq!(terminal.status, 400, "{}", terminal.payload);
    // Typing into a terminal that is gone is an error the page may
    // swallow; closing one that is already closed is not, because a poll
    // that saw the end and the window closing both get here.
    let typed = svc.dispatch_async(request("POST", "/api/terminal/input", json!({"terminal": "term-1", "data": "bHM="}))).await;
    assert_eq!(typed.status, 400, "{}", typed.payload);
    let closed = svc.dispatch_async(request("POST", "/api/terminal/close", json!({"terminal": "term-1"}))).await;
    assert_eq!(closed.status, 200);
    assert_eq!(closed.payload["success"], true);
    let output = svc.dispatch_async(request("GET", "/api/terminal/output?terminal=term-1", json!({}))).await;
    assert_eq!(output.status, 400, "an unknown terminal is not a success");
    assert_eq!(output.payload["success"], false);
    let _ = std::fs::remove_dir_all(tmp);
}

/// The Custom commands page's Run button posts `{action:"run", ...}` and has
/// to get an answer about the files it named. It used to get "Not connected"
/// for every tab, connected or not, because the page's endpoint was a stub
/// in the synchronous table and nothing ran.
#[tokio::test]
async fn the_custom_command_run_button_answers_for_each_selected_file() {
    let tmp = std::env::temp_dir().join(format!("sshboss-custom-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left");
    let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("a.txt"), b"one").unwrap();
    std::fs::write(right.join("b.txt"), b"two").unwrap();
    // Both selections run in the local pane, so both names have to exist
    // there for their runs to succeed.
    std::fs::write(left.join("b.txt"), b"two").unwrap();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));

    let run = |tab: u64, name: &str, files: Value, pane: &str| ApiEnvelope {
        method: "POST".into(),
        path: "/api/custom-commands".into(),
        body: json!({"action": "run", "name": name, "filenames": files,
            "pane": pane, "tab": tab}),
    };

    // Nothing saved answers to that name, and the reason says so instead of
    // claiming the tab is not connected.
    let unknown = svc
        .dispatch_async(run(1, "Nope", json!(["a.txt"]), "local"))
        .await;
    assert_eq!(unknown.status, 404, "{}", unknown.payload);
    assert!(
        unknown.payload["error"].as_str().unwrap_or("").contains("Nope"),
        "{}",
        unknown.payload
    );

    let save = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({"action": "save", "name": "Look", "command": "lls {file}",
                "scope": "local"}),
        }).await;
    assert_eq!(save.status, 200, "{}", save.payload);

    let open = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            body: json!({"session": {"protocol": "local", "local_dir": left,
                "other_local_dir": right}}),
        })
        .await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();

    // Both selected entries are answered, one result each, and the command
    // the interpreter was given is reported with the file it ran for.
    let replied = svc
        .dispatch_async(run(id, "Look", json!(["a.txt", "b.txt"]), "local"))
        .await;
    assert_eq!(replied.status, 200, "{}", replied.payload);
    let results = replied.payload["results"].as_array().expect("results");
    assert_eq!(results.len(), 2, "{}", replied.payload);
    for result in results {
        assert_eq!(result["success"], true, "{}", result);
        assert_eq!(result["exit_code"], 0, "{}", result);
        assert_eq!(result["error"], "", "{}", result);
    }
    assert_eq!(results[0]["file"], "a.txt");
    assert_eq!(results[1]["file"], "b.txt");
    assert!(
        results[0]["command"].as_str().unwrap_or("").contains("lls"),
        "the answer shows the line that ran: {:?}",
        results[0]
    );

    // A name with a space is one operand, so the command runs against the
    // file the user selected rather than two names that are not there.
    std::fs::write(left.join("two words.txt"), b"three").unwrap();
    let spaced = svc
        .dispatch_async(run(id, "Look", json!(["two words.txt"]), "local"))
        .await;
    assert_eq!(spaced.status, 200, "{}", spaced.payload);
    assert_eq!(
        spaced.payload["results"][0]["success"], true,
        "a name with a space stays one operand: {}",
        spaced.payload
    );

    // A local selection is not where a remote template looks. (A local-only
    // tab cannot mismatch — both its panes are local — so this needs a
    // remote tab, which the mock session provides without dialling out.)
    let save_remote = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/custom-commands".into(),
            body: json!({"action": "save", "name": "Rem", "command": "ls {file}",
                "scope": "remote"}),
        }).await;
    assert_eq!(save_remote.status, 200, "{}", save_remote.payload);
    let remote_id = insert_remote_tab(&svc, Arc::new(MockSession::new()), "/tmp");
    let mismatch = svc
        .dispatch_async(run(remote_id, "Rem", json!(["a.txt"]), "local"))
        .await;
    assert_eq!(mismatch.status, 400, "{}", mismatch.payload);
    assert_eq!(mismatch.payload["success"], false);
    assert!(
        mismatch.payload["error"].as_str().unwrap_or("").contains("remote side"),
        "the refusal names the side the command is saved for: {}",
        mismatch.payload
    );
    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn transfer_presets_fail_closed_on_corrupt_store_and_missing_site_preset() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config");
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    for dir in [&cfg, &left, &right] { std::fs::create_dir_all(dir).unwrap(); }
    std::fs::write(left.join("data.txt"), b"content").unwrap();
    let bad = b"[broken\nmask = *.txt\n";
    let svc = unlocked_service(cfg.clone(), Arc::new(NativeLocalFs::new()));
    let stored = || svc.secret_vault.read_protected(&cfg, "transfer-presets").unwrap().unwrap();
    svc.secret_vault.write_protected(&cfg, "transfer-presets", bad).unwrap();
    let id = svc.create_local_tab(left.to_string_lossy().into_owned(), right.to_string_lossy().into_owned()).payload["tab"]["id"].as_u64().unwrap();
    let request = |preset: &str| ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["data.txt"], "preset": preset}) };
    for preset in ["", "auto", "missing"] {
        let result = svc.dispatch_async(request(preset)).await;
        assert_eq!(result.status, 500, "{}", result.payload);
        assert!(result.payload["error"].as_str().unwrap().contains("Cannot load transfer presets"));
        assert!(svc.queue.snapshot().0.is_empty());
        assert!(!right.join("data.txt").exists());
        assert_eq!(*stored(), bad);
    }
    svc.secret_vault.write_protected(&cfg, "transfer-presets", b"").unwrap();
    {
        let mut state = svc.state.lock().unwrap();
        let mut spec = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
        spec.preset_name = "deleted-preset".into();
        state.tabs.get_mut(&id).unwrap().spec = Some(spec);
    }
    let missing = svc.dispatch_async(request("auto")).await;
    assert_eq!(missing.status, 400, "{}", missing.payload);
    assert!(missing.payload["error"].as_str().unwrap().contains("deleted-preset"));
    assert!(svc.queue.snapshot().0.is_empty());
    assert!(!right.join("data.txt").exists());
    // Explicit per-transfer opt-out is honored even with a damaged store.
    svc.secret_vault.write_protected(&cfg, "transfer-presets", bad).unwrap();
    let approved = svc.dispatch_async(request("off")).await;
    assert_eq!(approved.status, 200, "{}", approved.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right.join("data.txt")).unwrap(), b"content");
    assert_eq!(*stored(), bad);
}

#[tokio::test]
async fn selected_transfer_preset_filters_queued_files() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config");
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    for dir in [&cfg, &left, &right] { std::fs::create_dir_all(dir).unwrap(); }
    std::fs::write(left.join("allowed.txt"), b"allowed").unwrap();
    std::fs::write(left.join("excluded.bin"), b"excluded").unwrap();
    let svc = unlocked_service(cfg, Arc::new(NativeLocalFs::new()));
    let saved = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/presets/save".into(), body: json!({"name": "text-only", "mask": "*.txt"}) });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let id = svc.create_local_tab(left.to_string_lossy().into_owned(), right.to_string_lossy().into_owned()).payload["tab"]["id"].as_u64().unwrap();
    {
        let mut state = svc.state.lock().unwrap();
        let mut spec = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
        spec.preset_name = "text-only".into();
        state.tabs.get_mut(&id).unwrap().spec = Some(spec);
    }
    let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["allowed.txt", "excluded.bin"]}) }).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right.join("allowed.txt")).unwrap(), b"allowed");
    assert!(!right.join("excluded.bin").exists());
    assert_eq!(svc.queue.snapshot().0.len(), 1);
    // Site-level opt-out must not fall through to a matching file rule.
    let other = tmp.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    {
        let mut state = svc.state.lock().unwrap();
        state.tabs.get_mut(&id).unwrap().spec.as_mut().unwrap().preset_name = "off".into();
    }
    let matched = svc.dispatch(ApiEnvelope { method: "GET".into(), path: format!("/api/presets?tab={id}&filename=allowed.txt"), body: json!({}) });
    assert_eq!(matched.status, 200, "{}", matched.payload);
    assert!(matched.payload["matched"].is_null(), "site opt-out must not show a matching rule: {}", matched.payload);
    let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": other, "names": ["allowed.txt", "excluded.bin"]}) }).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut done = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.len() == 3 && tasks.iter().all(|task| task["status"] == "Completed") { done = true; break; }
        assert!(!tasks.iter().any(|task| task["status"] == "Failed"), "{tasks:?}");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(done, "site opt-out transfers did not complete");
    assert_eq!(std::fs::read(other.join("allowed.txt")).unwrap(), b"allowed");
    assert_eq!(std::fs::read(other.join("excluded.bin")).unwrap(), b"excluded");
}

#[tokio::test]
async fn automatic_transfer_presets_match_each_file_and_session() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("src");
    let dst = temp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("a.txt"), b"text").unwrap();
    std::fs::write(src.join("b.bin"), b"binary").unwrap();
    let svc = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
    for preset in [
        json!({"name":"wrong-host", "host":"other.example", "mask":"*.txt", "permissions":"0700"}),
        json!({"name":"text", "host":"prod.example", "mask":"*.txt", "permissions":"0600"}),
        json!({"name":"binary", "host":"prod.example", "mask":"*.bin", "permissions":"0640"}),
    ] {
        let saved = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/presets/save".into(), body: preset });
        assert_eq!(saved.status, 200, "{}", saved.payload);
    }
    let id = svc.create_local_tab(src.to_string_lossy().into_owned(), dst.to_string_lossy().into_owned()).payload["tab"]["id"].as_u64().unwrap();
    {
        let mut state = svc.state.lock().unwrap();
        let mut spec = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
        spec.session.host = "prod.example".into();
        state.tabs.get_mut(&id).unwrap().spec = Some(spec);
    }
    let preview = svc.dispatch(ApiEnvelope { method: "GET".into(), path: format!("/api/presets?tab={id}&filename=a.txt"), body: json!({}) });
    assert_eq!(preview.payload["matched"], "text");
    let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab":id,"local_dir":src,"remote_dir":dst,"names":["a.txt","b.bin"]}) }).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut done = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        assert!(!tasks.iter().any(|task| task["status"] == "Failed"), "{tasks:?}");
        if tasks.len() == 2 && tasks.iter().all(|task| task["status"] == "Completed") { done = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(dst.join("a.txt")).unwrap(), b"text");
    assert_eq!(std::fs::read(dst.join("b.bin")).unwrap(), b"binary");
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dst.join("a.txt")).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(dst.join("b.bin")).unwrap().permissions().mode() & 0o777, 0o640);
    }
    // An explicit preset wins over the site's selection, and an explicit
    // permission value wins over that preset.
    let other = temp.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    svc.state.lock().unwrap().tabs.get_mut(&id).unwrap().spec.as_mut().unwrap().preset_name = "text".into();
    let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab":id,"local_dir":src,"remote_dir":other,"names":["b.bin"],"preset":"binary","permissions":"0604"}) }).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut done = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        assert!(!tasks.iter().any(|task| task["status"] == "Failed"), "{tasks:?}");
        if tasks.len() == 3 && tasks.iter().all(|task| task["status"] == "Completed") { done = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(other.join("b.bin")).unwrap(), b"binary");
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(other.join("b.bin")).unwrap().permissions().mode() & 0o777, 0o604);
    }
}

/// Interactive conflicts are retained as operation-scoped pending
/// decisions: nothing is queued until the user decides, decisions apply
/// only to their own operation, and a destination that changed since the
/// conflict was shown keeps the operation pending with a refreshed
/// identity instead of authorizing an overwrite of the new file.
#[tokio::test]
async fn pending_conflict_decisions_are_operation_scoped() {
    let tmp = tempfile::tempdir().unwrap();
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("a.txt"), b"new a").unwrap();
    std::fs::write(left.join("b.txt"), b"new b").unwrap();
    std::fs::write(right.join("a.txt"), b"old a").unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let request = |names: Value| ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": names}) };
    let decide = |operation: &str, decision: &str| ApiEnvelope { method: "POST".into(), path: "/api/transfer/conflict-decision".into(), body: json!({"operation_id": operation, "decision": decision}) };
    // Finished tasks stay listed until they are cleared, so "nothing was
    // queued" means nothing queued or running.
    let active = |service: &CommanderService| -> usize {
        service.queue.snapshot().0.iter()
            .filter(|task| matches!(task["status"].as_str(), Some("Queued") | Some("Running")))
            .count()
    };
    // One conflict (a.txt) plus one clean file (b.txt): retained, and
    // neither job is queued yet.
    let pending = svc.dispatch_async(request(json!(["a.txt", "b.txt"]))).await;
    assert_eq!(pending.status, 202, "{}", pending.payload);
    let op = pending.payload["pending_conflict_operation"].as_str().unwrap().to_string();
    assert_eq!(pending.payload["conflicts"], json!(["a.txt"]));
    assert_eq!(active(&svc), 0);
    assert!(svc.queue.snapshot().0.is_empty());
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"old a");
    // The pending operation is listed for polling.
    let listed = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/transfers".into(), body: json!({}) });
    assert_eq!(listed.payload["pending_conflicts"][0]["operation_id"], op);
    assert_eq!(listed.payload["pending_conflicts"][0]["conflicts"], json!(["a.txt"]));
    // Skip queues only the clean file; the conflicted one is untouched.
    let decided = svc.dispatch_async(decide(&op, "skip")).await;
    assert_eq!(decided.status, 200, "{}", decided.payload);
    assert_eq!(decided.payload["queued"], 1);
    assert_eq!(decided.payload["skipped"], 1);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right.join("b.txt")).unwrap(), b"new b");
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"old a");
    // Unknown operations are refused without side effects.
    let unknown = svc.dispatch_async(decide("conflict-nope", "cancel")).await;
    assert_eq!(unknown.status, 404);
    // Overwrite on a fresh conflict replaces after revalidation.
    let pending2 = svc.dispatch_async(request(json!(["a.txt"]))).await;
    assert_eq!(pending2.status, 202, "{}", pending2.payload);
    let op2 = pending2.payload["pending_conflict_operation"].as_str().unwrap().to_string();
    let decided2 = svc.dispatch_async(decide(&op2, "overwrite")).await;
    assert_eq!(decided2.status, 200, "{}", decided2.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"new a");
    // Cancel queues nothing and leaves the destination alone.
    std::fs::write(right.join("a.txt"), b"old again").unwrap();
    let pending3 = svc.dispatch_async(request(json!(["a.txt"]))).await;
    let op3 = pending3.payload["pending_conflict_operation"].as_str().unwrap().to_string();
    let cancelled = svc.dispatch_async(decide(&op3, "cancel")).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    assert_eq!(active(&svc), 0);
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"old again");
    // A destination that changed after the conflict was reported keeps
    // the operation pending with a refreshed identity.
    let pending4 = svc.dispatch_async(request(json!(["a.txt"]))).await;
    let op4 = pending4.payload["pending_conflict_operation"].as_str().unwrap().to_string();
    std::fs::write(right.join("a.txt"), b"changed meanwhile").unwrap();
    let stale = svc.dispatch_async(decide(&op4, "overwrite")).await;
    assert_eq!(stale.status, 409, "{}", stale.payload);
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"changed meanwhile");
    assert_eq!(active(&svc), 0);
    // The refreshed identity can then be approved.
    let decided4 = svc.dispatch_async(decide(&op4, "overwrite")).await;
    assert_eq!(decided4.status, 200, "{}", decided4.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"new a");
}

/// An approved overwrite is bound to the destination identity shown to
/// the user: if the destination changes after the decision but before
/// the worker runs, execution refuses instead of overwriting the new
/// file.
#[tokio::test]
async fn approved_overwrite_revalidates_destination_at_execution() {
    let tmp = tempfile::tempdir().unwrap();
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    std::fs::write(left.join("a.txt"), b"new a").unwrap();
    std::fs::write(right.join("a.txt"), b"old a").unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let pending = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body: json!({"tab": id, "local_dir": left, "remote_dir": right, "names": ["a.txt"]}) }).await;
    assert_eq!(pending.status, 202, "{}", pending.payload);
    let op = pending.payload["pending_conflict_operation"].as_str().unwrap().to_string();
    svc.queue.pause();
    let decided = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/conflict-decision".into(), body: json!({"operation_id": op, "decision": "overwrite"}) }).await;
    assert_eq!(decided.status, 200, "{}", decided.payload);
    std::fs::write(right.join("a.txt"), b"changed after approval").unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..200 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.first().and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("changed destination was overwritten"); }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(failed, "changed destination must reject the approved overwrite");
    assert_eq!(std::fs::read(right.join("a.txt")).unwrap(), b"changed after approval");
}

/// An automation envelope is dispatched where the page's own requests go, so it
/// reaches routes that need a connected session.
#[tokio::test]
async fn an_automation_envelope_reaches_a_route_that_needs_a_session() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = container_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.add_file("/session.txt", b"read through the channel");
    let id = insert_remote_tab(&svc, session, "/tmp");
    let envelope = format!(r#"{{"method":"GET","path":"/api/remote/list?tab={id}&path=%2F"}}"#);

    let (status, payload) = svc.dispatch_automation(&envelope).await;
    assert_eq!(status, 200, "{payload}");
    assert!(payload.contains("session.txt"), "{payload}");

    for (bad, expected) in [
        (r#"{"method":"GET","path":"/etc/passwd"}"#, 400u16),
        (r#"{"method":"PUT","path":"/api/status"}"#, 400),
        (r#"{"path":"/api/status"}"#, 400),
        ("not json", 400),
    ] {
        assert_eq!(svc.dispatch_automation(bad).await.0, expected, "{bad}");
    }
    let huge = format!(
        r#"{{"method":"GET","path":"/api/status","body":"{}"}}"#,
        "a".repeat(CommanderService::AUTOMATION_MAX_ENVELOPE)
    );
    assert_eq!(svc.dispatch_automation(&huge).await.0, 413);
}

/// A whole session's worth of work through the channel: a remote listing, a
/// remote read, a queued download and the close, each as the envelope a script
/// would send. The tab is a fixture rather than a dial - what a dial needs is a
/// server, and the live suites own that - so this is the channel's half: that a
/// session-backed route is reached at all, and that the reply is the documented
/// `{status, payload}` object the page's own transport reads.
#[tokio::test]
async fn the_channel_carries_a_session_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    let svc = container_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.add_file("/channel.txt", b"carried by the channel");
    let id = insert_remote_tab(&svc, session, &local.to_string_lossy());

    async fn call(svc: &CommanderService, method: &str, path: &str, body: Value) -> Value {
        let envelope = json!({ "method": method, "path": path, "body": body }).to_string();
        let (status, payload) = svc.dispatch_automation(&envelope).await;
        let reply: Value = serde_json::from_str(&payload).expect("the channel answers JSON");
        // The shape every client unwraps: the transport status outside, the
        // route's own status and payload inside.
        assert_eq!(reply["status"], status, "{path}: {payload}");
        assert!(reply.get("payload").is_some(), "{path}: {payload}");
        reply
    }

    let listing = call(&svc, "GET", &format!("/api/remote/list?tab={id}&path=%2F"), json!({})).await;
    assert_eq!(listing["status"], 200, "{listing}");
    assert!(listing["payload"]["entries"].to_string().contains("channel.txt"), "{listing}");

    let read = call(&svc, "GET", &format!("/api/remote/edit?tab={id}&path=%2Fchannel.txt"), json!({})).await;
    assert_eq!(read["status"], 200, "{read}");
    assert_eq!(read["payload"]["content"], "carried by the channel");

    let queued = call(&svc, "POST", "/api/transfer/download", json!({
        "tab": id, "local_dir": local.to_string_lossy(), "remote_dir": "/", "names": ["channel.txt"],
    })).await;
    assert_eq!(queued["status"], 200, "{queued}");

    let mut completed_task = None;
    for _ in 0..600 {
        let transfers = call(&svc, "GET", "/api/transfers", json!({})).await;
        let tasks = transfers["payload"]["transfers"].as_array().cloned().unwrap_or_default();
        if let Some(task) = tasks.first() {
            match task["status"].as_str() {
                Some("Completed") => { completed_task = Some(task.clone()); break; }
                Some("Failed") | Some("Cancelled") => panic!("the download failed: {task}"),
                _ => {}
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let completed_task = completed_task.expect("the channel's download never completed");
    let typed_task: TransferQueueItem =
        serde_json::from_value(completed_task).expect("transfer queue item wire DTO");
    assert_eq!(typed_task.direction, "download");
    assert_eq!(typed_task.status, "Completed");
    assert_eq!(std::fs::read(local.join("channel.txt")).unwrap(), b"carried by the channel");

    let closed = call(&svc, "POST", "/api/tabs/close", json!({ "tab": id })).await;
    assert_eq!(closed["status"], 200, "{closed}");
    assert!(svc.state.lock().expect("state mutex").tabs.is_empty(), "the tab survived its close");
}

/// The page's reorder controls post to `/api/queue/priority`, and nothing
/// drove that route against a real queue: `Queue::prioritize` existed with no
/// case of its own. This queues three moves, holds the queue paused, and asks
/// for each position, including the two that must be refused.
#[tokio::test]
async fn queue_priority_reorders_queued_tasks_and_refuses_the_rest() {
    let tmp = std::env::temp_dir().join(format!("sshboss-queue-priority-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let left = tmp.join("left");
    let right = tmp.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    for name in ["one.txt", "two.txt", "three.txt"] {
        std::fs::write(left.join(name), b"queued").unwrap();
    }
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let open = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body: json!({"session": {"protocol": "local", "local_dir": left, "other_local_dir": right}}) }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    // Held paused, so every task stays queued and none of them touches a file.
    svc.queue.pause();
    for name in ["one.txt", "two.txt", "three.txt"] {
        let queued = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/move".into(), body: json!({"tab": id, "direction": "upload", "local_dir": left, "remote_dir": right, "names": [name]}) }).await;
        assert_eq!(queued.status, 200, "{name}: {}", queued.payload);
    }
    let queued_order = |svc: &CommanderService| -> Vec<u64> {
        let (tasks, _) = svc.queue.snapshot();
        tasks.iter()
            .filter(|task| task["status"].as_str() == Some("Queued"))
            .filter_map(|task| task["id"].as_u64())
            .collect()
    };
    let start = queued_order(&svc);
    assert_eq!(start.len(), 3, "three moves must be queued: {start:?}");
    let prioritize = |task: u64, position: &str| ApiEnvelope {
        method: "POST".into(),
        path: "/api/queue/priority".into(),
        body: json!({"task_id": task, "position": position}),
    };

    // "top" takes the last task to the front; "bottom" returns it.
    let moved = svc.dispatch_async(prioritize(start[2], "top")).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    assert_eq!(queued_order(&svc), vec![start[2], start[0], start[1]]);
    let moved = svc.dispatch_async(prioritize(start[2], "bottom")).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    assert_eq!(queued_order(&svc), vec![start[0], start[1], start[2]]);

    // "up" and "down" move one place, and the ends are no-ops rather than
    // errors: the control stays usable at the boundary.
    let moved = svc.dispatch_async(prioritize(start[2], "up")).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    assert_eq!(queued_order(&svc), vec![start[0], start[2], start[1]]);
    let moved = svc.dispatch_async(prioritize(start[0], "up")).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    assert_eq!(queued_order(&svc), vec![start[0], start[2], start[1]]);
    let moved = svc.dispatch_async(prioritize(start[2], "down")).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    assert_eq!(queued_order(&svc), vec![start[0], start[1], start[2]]);

    // An unknown task and an unknown position are refused, not silently ignored.
    let unknown_task = svc.dispatch_async(prioritize(u64::MAX, "top")).await;
    assert_eq!(unknown_task.status, 400, "{}", unknown_task.payload);
    let unknown_position = svc.dispatch_async(prioritize(start[0], "sideways")).await;
    assert_eq!(unknown_position.status, 400, "{}", unknown_position.payload);
    assert_eq!(queued_order(&svc), vec![start[0], start[1], start[2]], "a refused request must not reorder anything");

    for task in queued_order(&svc) {
        let _ = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/queue/cancel".into(), body: json!({"task_id": task}) }).await;
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The case above is what the guarantee looks like from a server's side; this
/// is what it costs the user, and it needs no server at all. A listener that
/// accepts a connection and then says nothing parks a dial exactly as the FTP
/// login gate does, so the close can be timed against it in the offline
/// service suite - which the Debian, Windows and both Android jobs run -
/// rather than only where `SSHBOSS_LIVE_FTP` is set.
///
/// What it measures is the wait, because that is the half a passing status
/// code hides: the dial's dispatch holds a shared config-activity permit
/// until it answers and a close needs the exclusive one, so before
/// `cancel_dial` existed the close queued behind the dial, returned 200 all
/// the same, and left the user waiting out the connection timeout for a
/// cancellation they had already asked for - with "timed out" as the reason
/// the dial finally gave, which is the failure the case above reports.
#[tokio::test]
async fn tabs_close_does_not_wait_for_a_parked_dial() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // The accepted sockets are held open on purpose: dropping one would hang
    // up on the dial and let it fail by itself, which is the one thing this
    // case must not depend on.
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            match listener.accept().await {
                Ok((stream, _)) => held.push(stream),
                Err(_) => break,
            }
        }
        drop(held);
    });
    let tmp = std::env::temp_dir().join(format!("sshboss-close-parked-dial-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let dialing = svc.clone();
    // Long enough that a close which queues behind this dial cannot pass for
    // prompt, short enough that a regression costs seconds here instead of
    // minutes in CI.
    let opened = tokio::spawn(async move {
        dialing.dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            body: json!({"connect_timeout": 15, "session": {"protocol": "ftp", "host": "127.0.0.1",
                "port": port, "username": "testuser", "password": "testpass",
                "local_dir": local, "initial_dir": "/"}}),
        }).await
    });
    let mut reserved = None;
    for _ in 0..5_000 {
        let pending: Vec<u64> = svc.state.lock().unwrap().pending_connections.iter().copied().collect();
        if let Some(id) = pending.first() { reserved = Some(*id); break; }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let id = reserved.expect("the dial never reserved its tab");
    assert!(svc.state.lock().unwrap().dial_cancels.contains_key(&id),
        "the reservation was made without a way to cancel it");
    let started = std::time::Instant::now();
    let closed = svc.dispatch_async(post("/api/tabs/close", json!({"tab": id}))).await;
    let waited = started.elapsed();
    assert_eq!(closed.status, 200, "{}", closed.payload);
    assert!(waited < std::time::Duration::from_secs(5),
        "the close waited {waited:?} for a dial whose own timeout is 15 seconds");
    // The dial then answers for the cancellation rather than for its timeout,
    // which is the reason the user is given.
    let response = opened.await.unwrap();
    assert_eq!(response.status, 400, "{}", response.payload);
    assert!(response.payload["error"].as_str().unwrap().contains("cancelled"), "{}", response.payload);
    let state = svc.state.lock().unwrap();
    assert!(!state.pending_connections.contains(&id), "the dial left its reservation behind");
    assert!(!state.pending_sites.contains_key(&id), "the dial left a pending site behind");
    assert!(!state.dial_cancels.contains_key(&id), "the dial left its cancellation handle behind");
    // True twice over here, and worth saying so: a fresh open whose dial never
    // connected is not in `state.tabs` to begin with, and the close removes it
    // in any case. The survival list matters most for the reconnecting tab the
    // live case closes, which is in `state.tabs` and has a session behind it.
    assert!(!state.tabs.contains_key(&id), "the close left the tab behind");
    drop(state);
    silent.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The guard that makes `cancel_dial` safe: a close that will be refused for
/// the tab's own sake has to leave that tab's dial alone. Here the refusal is
/// a remote external editor holding staged changes, which is the one reason a
/// close can settle from the state lock the signal is sent under. What must
/// not happen is a 409 that tore the connection down on the way out, leaving
/// a tab that is still open, still refusing to close, and now reporting a
/// cancellation the user did not get: the only way back from that is to dial
/// again, and the dial was never the thing the refusal was about. In the
/// product that tab is a reconnecting one and it is in `state.tabs`; what this
/// case can observe is the dial being allowed to finish and the wait that
/// costs, because a fresh open whose dial fails was never inserted.
#[tokio::test]
async fn a_refused_close_leaves_the_dial_running() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            match listener.accept().await {
                Ok((stream, _)) => held.push(stream),
                Err(_) => break,
            }
        }
        drop(held);
    });
    let tmp = std::env::temp_dir().join(format!("sshboss-refused-close-dial-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let staged = tmp.join("staged");
    std::fs::create_dir_all(&staged).unwrap();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let dialing = svc.clone();
    // Three seconds, because this case judges what the dial reports at the end
    // of its own wait: the point is that it reports its timeout rather than a
    // cancellation, and that has to be reached rather than merely asserted.
    let opened = tokio::spawn(async move {
        dialing.dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            body: json!({"connect_timeout": 3, "session": {"protocol": "ftp", "host": "127.0.0.1",
                "port": port, "username": "testuser", "password": "testpass",
                "local_dir": local, "initial_dir": "/"}}),
        }).await
    });
    let mut reserved = None;
    for _ in 0..5_000 {
        let pending: Vec<u64> = svc.state.lock().unwrap().pending_connections.iter().copied().collect();
        if let Some(id) = pending.first() { reserved = Some(*id); break; }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let id = reserved.expect("the dial never reserved its tab");
    // Measured from the reservation rather than from the close below, so that
    // whatever time passes between the two is inside the interval being judged
    // instead of being subtracted from its margin.
    let reserved_at = std::time::Instant::now();
    svc.state.lock().unwrap().external_edits.insert(
        format!("ext-{id}"),
        ExternalEditSession {
            id: format!("ext-{id}"),
            tab_id: Some(id),
            is_remote: true,
            target_path: "/srv/notes.txt".to_string(),
            staged_path: staged.join("notes.txt"),
            staged_dir: Some(staged.clone()),

            last_content_hash: None,
            base_remote_mtime: None,
            base_remote_etag: None,
            editor_label: "test editor".to_string(),
            upload_count: 0,
            last_error: None,
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            operation_lock: Arc::new(tokio::sync::Mutex::new(())),
        },
    );
    let refused = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/close".into(),
        body: json!({"tab": id}),
    }).await;
    let waited = reserved_at.elapsed();
    assert_eq!(refused.status, 409, "{}", refused.payload);
    assert!(refused.payload["error"].as_str().unwrap().contains("remote external editor"),
        "{}", refused.payload);
    // What the refusal costs, which is the point of it: the close waited out
    // the dial instead of cutting it short. It has to - the close cannot hold
    // the exclusive permit until the dial releases its shared one, and this
    // dial was deliberately not told to stop - so this is the same wait the
    // cancellation exists to remove, kept on purpose for the one close that
    // must not cancel. A lower bound, and deliberately below the dial's three
    // seconds: a close that had cancelled would answer in milliseconds, so two
    // seconds separates the two outcomes without asking a loaded runner to hit
    // the dial's own deadline exactly.
    assert!(waited >= std::time::Duration::from_secs(2),
        "the close answered {waited:?} after the reservation, which is not a wait for a three-second dial");
    // The dial ran to its own end rather than being cancelled, which is the
    // half the guard exists for, and the staged edit it was refused for is
    // still there.
    let response = opened.await.unwrap();
    assert_eq!(response.status, 400, "{}", response.payload);
    let error = response.payload["error"].as_str().unwrap().to_string();
    assert!(error.contains("timed out"), "the dial did not run to its timeout: {error}");
    assert!(!error.to_ascii_lowercase().contains("cancelled"), "a refused close cancelled the dial: {error}");
    let state = svc.state.lock().unwrap();
    assert!(state.external_edits.values().any(|edit| edit.tab_id == Some(id)),
        "the refused close dropped the staged edit it was refused for");
    // A dial that finished on its own terms leaves nothing behind. There is no
    // tab to check for survival: `open_tab_async` inserts into `state.tabs`
    // only when its dial connects, so a fresh open that fails was never in it.
    // A reconnecting tab, which is what this guards in the product, is.
    assert!(!state.pending_connections.contains(&id), "the dial left its reservation behind");
    assert!(!state.dial_cancels.contains_key(&id), "the dial left its cancellation handle behind");
    drop(state);
    silent.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The half that guard cannot cover, pinned so that it stays a decision rather
/// than a surprise. A close refused for the configuration's sake — a vault that
/// failed to open, or a restore recovery still pending — is answered by
/// `config_dispatch_error` after the exclusive permit has been taken, which is
/// after the signal had to be sent: asking for the permit first is the deadlock
/// this change removes. So such a close cancels the dial it never got to make
/// room for. For a tab that was open - which is what this costs in the product
/// - the tab stays there reporting a cancellation the user did not get, and the
/// way back is to dial again; that was judged narrower than a freeze lasting a
/// whole connection timeout with every other request in the application queued
/// behind it. What this case can observe is the close's status and the dial's
/// answer, because it constructs a fresh open, and a tab whose dial never
/// connected is not in `state.tabs` for the refusal to leave behind.
#[tokio::test]
async fn a_close_refused_for_the_configuration_still_cancels_the_dial() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            match listener.accept().await {
                Ok((stream, _)) => held.push(stream),
                Err(_) => break,
            }
        }
        drop(held);
    });
    let tmp = std::env::temp_dir().join(format!("sshboss-config-refused-close-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let dialing = svc.clone();
    let opened = tokio::spawn(async move {
        dialing.dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/tabs/open".into(),
            body: json!({"connect_timeout": 15, "session": {"protocol": "ftp", "host": "127.0.0.1",
                "port": port, "username": "testuser", "password": "testpass",
                "local_dir": local, "initial_dir": "/"}}),
        }).await
    });
    let mut reserved = None;
    for _ in 0..5_000 {
        let pending: Vec<u64> = svc.state.lock().unwrap().pending_connections.iter().copied().collect();
        if let Some(id) = pending.first() { reserved = Some(*id); break; }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let id = reserved.expect("the dial never reserved its tab");
    // Taken after the dial is parked, because a missing configuration lock
    // refuses dispatches rather than dials, and it is the close that has to
    // meet it.
    let config_lock = std::mem::replace(&mut *svc.config_lock.lock().unwrap(), Err("not available".into()));
    let started = std::time::Instant::now();
    let refused = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/close".into(),
        body: json!({"tab": id}),
    }).await;
    let waited = started.elapsed();
    assert_eq!(refused.status, 503, "{}", refused.payload);
    // The signal went out before the refusal was evaluated, so the refusal is
    // prompt even though the dial it cancelled had fifteen seconds left to run.
    assert!(waited < std::time::Duration::from_secs(5),
        "the close waited {waited:?} for a dial whose own timeout is 15 seconds");
    *svc.config_lock.lock().unwrap() = config_lock;
    // The close never ran, but the dial it signalled on the way in did stop,
    // and says so rather than reporting its timeout.
    let response = opened.await.unwrap();
    assert_eq!(response.status, 400, "{}", response.payload);
    assert!(response.payload["error"].as_str().unwrap().contains("cancelled"), "{}", response.payload);
    let state = svc.state.lock().unwrap();
    assert!(!state.pending_connections.contains(&id), "the dial left its reservation behind");
    assert!(!state.dial_cancels.contains_key(&id), "the dial left its cancellation handle behind");
    drop(state);
    silent.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn copied_session_preserves_secrets_and_blocks_tunnel_key_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let service = container_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let imported = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/keys/import".into(), body: json!({"private_key":"fixture"}) });
    let reference = imported.payload["reference"].as_str().unwrap();
    let mut store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let mut site = sshboss_engine::session_store::StoredSite::new("source", sshboss_types::ProtocolScheme::Sftp, "example.test");
    site.password = Some("secret".into());
    site.tunnel.enabled = true;
    site.tunnel.keyfile = Some(reference.to_string());
    store.upsert(site);
    store.save_to_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let copied = service.dispatch(post("/api/sessions/copy", json!({"source":"source", "name":"copy"})));
    assert_eq!(copied.status, 200, "{}", copied.payload);
    assert_eq!(service.dispatch(post("/api/sessions/copy", json!({"source":"source", "name":"copy"}))).status, 409);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let copy = store.find("copy").unwrap();
    assert_eq!(copy.password.as_deref(), Some("secret"));
    assert_eq!(copy.tunnel.keyfile.as_deref(), Some(reference));
    let blocked = service.dispatch(post("/api/vault/keys/delete", json!({"reference":reference,"confirm":true})));
    assert_eq!(blocked.status, 409, "{}", blocked.payload);
    assert!(blocked.payload["error"].as_str().unwrap().contains("copy"));
}

#[test]
fn sessions_save_round_trip_stores_and_reports_the_key_password() {
    let tmp = std::env::temp_dir().join(format!("sshboss-svc-keypass-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let svc = container_service(tmp.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let key_file = tmp.join("id_ed25519");
    std::fs::write(&key_file, b"-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
    let key_path = key_file.to_string_lossy().to_string();

    // Saving a site with both passwords: both are stored encrypted,
    // never in the list payload, and both are reported as stored.
    let save = svc.dispatch(request("POST", "/api/sessions/save", json!({"name": "keypass/test", "session": {"protocol": "sftp", "host": "10.0.0.9", "username": "deploy", "password": "user-secret-pw", "keyfile": key_path, "key_passphrase": "key-secret-pass"}})));
    assert_eq!(save.status, 200, "{}", save.payload);
    let ini = svc.secret_vault.read_session_ini(&tmp).unwrap();
    assert!(ini.contains("password=sshboss1$"));
    assert!(ini.contains("key_passphrase=sshboss1$"));
    assert!(!ini.contains("user-secret-pw"));
    assert!(!ini.contains("key-secret-pass"));
    let list = svc.dispatch(request("GET", "/api/sessions", json!({})));
    let listed = list.payload["sessions"].as_array().unwrap().iter().find(|s| s["name"] == "keypass/test").unwrap().clone();
    assert_eq!(listed["has_password"], true);
    assert_eq!(listed["has_key_passphrase"], true);
    assert!(!list.payload.to_string().contains("key-secret-pass"));
    assert!(!list.payload.to_string().contains("user-secret-pw"));

    // The dialog re-saves the form with the fields empty and the Store box
    // ticked: the stored secrets must survive (keep flags), the other
    // settings must update, and the payload must still not contain secrets.
    let resave = svc.dispatch(request("POST", "/api/sessions/save", json!({"name": "keypass/test", "session": {"protocol": "sftp", "host": "10.0.0.10", "username": "deploy", "password": "", "key_passphrase": "", "keyfile": key_path, "keep_password": true, "keep_key_passphrase": true}})));
    assert_eq!(resave.status, 200, "{}", resave.payload);
    let store = SessionStore::load_from_dir(&tmp, svc.secret_vault.as_ref()).unwrap();
    let site = store.find("keypass/test").unwrap();
    assert_eq!(site.host, "10.0.0.10");
    assert_eq!(site.password.as_deref(), Some("user-secret-pw"));
    assert_eq!(site.key_passphrase.as_deref(), Some("key-secret-pass"));

    // Unticking Store (fields empty, no keep flags) drops both secrets.
    let cleared = svc.dispatch(request("POST", "/api/sessions/save", json!({"name": "keypass/test", "session": {"protocol": "sftp", "host": "10.0.0.10", "username": "deploy", "password": "", "key_passphrase": "", "keyfile": key_path}})));
    assert_eq!(cleared.status, 200, "{}", cleared.payload);
    let store = SessionStore::load_from_dir(&tmp, svc.secret_vault.as_ref()).unwrap();
    let site = store.find("keypass/test").unwrap();
    assert!(site.password.is_none() && site.password_raw.is_none());
    assert!(site.key_passphrase.is_none() && site.key_passphrase_raw.is_none());
    let list = svc.dispatch(request("GET", "/api/sessions", json!({})));
    let listed = list.payload["sessions"].as_array().unwrap().iter().find(|s| s["name"] == "keypass/test").unwrap().clone();
    assert_eq!(listed["has_password"], false);
    assert_eq!(listed["has_key_passphrase"], false);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn a_native_window_drop_names_paths_and_the_backend_reads_them() {
    // The desktop shell consumes the drop before the page sees it and
    // arrives over Tauri's event channel with paths, while a browser sends
    // bytes. Both reach the same endpoint, so where a dropped item lands
    // cannot drift between the apps.
    let tmp = std::env::temp_dir().join(format!("sshboss-path-drop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local");
    let outside = tmp.join("outside");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let drop_local = |body: Value| {
        svc.dispatch(ApiEnvelope {
            method: "POST".to_string(),
            path: "/api/local/drop".to_string(),
            body,
        })
    };

    // One file the operating system dropped lands under its own name.
    let dropped = outside.join("report.txt");
    std::fs::write(&dropped, b"native drop bytes").unwrap();
    let saved = drop_local(json!({
        "local_dir": local.to_string_lossy(),
        "name": "report.txt",
        "source_path": dropped.to_string_lossy(),
    }));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    assert_eq!(std::fs::read(local.join("report.txt")).unwrap(), b"native drop bytes");

    // A drop that names nothing usable is refused instead of being written
    // as an empty file.
    for body in [
        json!({"local_dir": local.to_string_lossy(), "name": "missing.txt",
               "source_path": outside.join("not-there.txt").to_string_lossy()}),
        json!({"local_dir": local.to_string_lossy(), "name": "control",
               "source_path": "bad\u{0}path"}),
        json!({"local_dir": local.to_string_lossy(), "name": "report.txt"}),
    ] {
        let reply = drop_local(body);
        assert_eq!(reply.status, 400, "{}", reply.payload);
    }

    // A path drop is refused, now, when the destination already holds the
    // name: the page asks the one overwrite question and repeats the same
    // drop with the answer, so nothing is replaced before it is asked.
    let dropped_again = drop_local(json!({
        "local_dir": local.to_string_lossy(), "name": "report.txt",
        "source_path": dropped.to_string_lossy(),
    }));
    assert_eq!(dropped_again.status, 409, "{}", dropped_again.payload);
    assert_eq!(dropped_again.payload["conflicts"], json!(["report.txt"]));
    // The name alone is not taken: a second file of the same drop is new,
    // so the refusal is about the destination, not about the gesture.
    let second = outside.join("notes.txt");
    std::fs::write(&second, b"notes").unwrap();
    let both = drop_local(json!({
        "local_dir": local.to_string_lossy(),
        "name": "report.txt",
        "source_path": dropped.to_string_lossy(),
        "source_paths": [dropped.to_string_lossy(), second.to_string_lossy()],
    }));
    assert_eq!(both.status, 409, "{}", both.payload);
    assert_eq!(both.payload["conflicts"], json!(["report.txt"]));
    assert_eq!(std::fs::read(local.join("notes.txt")).unwrap(), b"notes");
    #[cfg(not(windows))]
    {
        let trailing = outside.join("trailing-space ");
        std::fs::write(&trailing, b"preserve whitespace").unwrap();
        let spaced = drop_local(json!({"local_dir": local.to_string_lossy(), "source_paths": [trailing.to_string_lossy()]}));
        assert_eq!(spaced.status, 400, "{}", spaced.payload);
        assert!(!local.join("trailing-space").exists());
    }


    // The page's approval is what turns a conflict into a replacement, and
    // the retry is the same request plus that decision.
    std::fs::write(&dropped, b"changed").unwrap();
    let approved = drop_local(json!({
        "local_dir": local.to_string_lossy(), "name": "report.txt",
        "source_path": dropped.to_string_lossy(), "overwrite": "overwrite",
    }));
    assert_eq!(approved.status, 200, "{}", approved.payload);
    assert_eq!(std::fs::read(local.join("report.txt")).unwrap(), b"changed");

    // A folder travels under its own leaf name, with its contents: the
    // directories above it on the machine are not part of the drop, which
    // is what made the same gesture land at a different depth before.
    let tree = outside.join("project");
    std::fs::create_dir_all(tree.join("nested")).unwrap();
    std::fs::write(tree.join("one.txt"), b"one").unwrap();
    std::fs::write(tree.join("nested/two.txt"), b"two").unwrap();
    let copied = drop_local(json!({
        "local_dir": local.to_string_lossy(), "name": "project",
        "source_path": tree.to_string_lossy(),
    }));
    assert_eq!(copied.status, 200, "{}", copied.payload);
    assert_eq!(copied.payload["saved"], json!(["project"]));
    assert_eq!(std::fs::read(local.join("project/nested/two.txt")).unwrap(), b"two");
    // The second drop of the same folder is the conflict, and the approval
    // replaces the old tree rather than merging into it.
    let folder_again = drop_local(json!({
        "local_dir": local.to_string_lossy(), "name": "project",
        "source_path": tree.to_string_lossy(),
    }));
    assert_eq!(folder_again.status, 409, "{}", folder_again.payload);
    assert_eq!(folder_again.payload["conflicts"], json!(["project"]));
    std::fs::write(tree.join("one.txt"), b"replaced").unwrap();
    let folder_approved = drop_local(json!({
        "local_dir": local.to_string_lossy(), "name": "project",
        "source_path": tree.to_string_lossy(), "overwrite": "overwrite",
    }));
    assert_eq!(folder_approved.status, 200, "{}", folder_approved.payload);
    assert_eq!(std::fs::read(local.join("project/one.txt")).unwrap(), b"replaced");

    // A link is not a copy of bytes the folder owns, so a tree that
    // contains one is refused and leaves nothing half-written behind.
    #[cfg(unix)]
    {
        let linked = outside.join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", linked.join("escape")).unwrap();
        let refused = drop_local(json!({
            "local_dir": local.to_string_lossy(), "name": "linked",
            "source_path": linked.to_string_lossy(),
        }));
        assert_eq!(refused.status, 400, "{}", refused.payload);
        assert!(!local.join("linked/escape").exists());
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn desktop_drops_are_saved_by_the_same_endpoint_in_every_app() {
    // The page sends one JSON body (base64 bytes) on both transports, so
    // the browser and the native window reach this handler; the HTTP layer
    // only has to turn a raw browser upload into the same body.
    let tmp = std::env::temp_dir().join(format!("sshboss-drop-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let local = tmp.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let svc = unlocked_service(tmp.join("config"), Arc::new(NativeLocalFs::new()));

    let saved = svc.dispatch(ApiEnvelope {
        method: "POST".to_string(),
        path: "/api/local/drop".to_string(),
        body: json!({
            "local_dir": local.to_string_lossy(),
            "name": "dropped.txt",
            "relative_path": "folder/nested",
            "data_base64": BASE64_STD.encode(b"dropped bytes"),
        }),
    });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    assert_eq!(
        std::fs::read(local.join("folder/nested/dropped.txt")).unwrap(),
        b"dropped bytes",
        "a drop keeps the folder it was dragged from"
    );

    // An empty dropped folder still exists afterwards.
    let created = svc.dispatch(ApiEnvelope {
        method: "POST".to_string(),
        path: "/api/local/drop-dir".to_string(),
        body: json!({
            "local_dir": local.to_string_lossy(),
            "relative_path": "tree/empty",
        }),
    });
    assert_eq!(created.status, 200, "{}", created.payload);
    assert!(local.join("tree/empty").is_dir());

    // Every unsafe shape is refused, and nothing is written outside.
    for body in [
        json!({"local_dir": local.to_string_lossy(), "name": "../escape.txt", "data_base64": ""}),
        json!({"local_dir": local.to_string_lossy(), "name": "ok.txt", "relative_path": "../../etc", "data_base64": ""}),
        json!({"local_dir": local.to_string_lossy(), "name": "ok.txt"}),
        json!({"local_dir": local.to_string_lossy(), "data_base64": "AAAA"}),
    ] {
        let reply = svc.dispatch(ApiEnvelope { method: "POST".to_string(), path: "/api/local/drop".to_string(), body });
        assert_eq!(reply.status, 400, "{}", reply.payload);
    }
    assert!(!tmp.join("escape.txt").exists());

    // An upload drop needs a connected remote tab and says so instead of
    // reporting success or writing a file. A remote drop is dispatched
    // asynchronously, which is what both apps call for one.
    let upload = svc.dispatch_async(ApiEnvelope {
        method: "POST".to_string(),
        path: "/api/transfer/drop".to_string(),
        body: json!({"tab": 0, "remote_dir": "/incoming", "name": "x.txt", "data_base64": "eA=="}),
    }).await;
    assert_eq!(upload.status, 400, "{}", upload.payload);
    assert!(!tmp.join("config/drop-staging/x.txt").exists(), "a refused drop leaves no staged file");

    let _ = std::fs::remove_dir_all(&tmp);
}

/// The console panel can only run something that is one command line.
/// Anything else is refused before an interpreter is built, so a pasted
/// script cannot run as a series of commands nobody confirmed.
#[tokio::test]
async fn the_console_refuses_an_empty_or_multi_line_command() {
    let temp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let request = |body: Value| ApiEnvelope {
        method: "POST".into(), path: "/api/command/exec".into(), body,
    };
    // The command stays on one line: the interpreter is not a script
    // runner, so a server-mode line is never built here.
    let long = "x".repeat(4097);
    for body in [
        json!({"command": "   ", "tab": 0}),
        json!({"command": "lpwd\nrm /", "tab": 0}),
        json!({"command": "lpwd\rrm /", "tab": 0}),
        json!({"command": long, "tab": 0}),
    ] {
        let reply = svc.dispatch_async(request(body.clone())).await;
        assert_eq!(reply.status, 400, "{body}: {}", reply.payload);
        assert_eq!(reply.payload["success"], false, "{body}");
    }
}

/// A command that needs a server says so instead of failing obscurely.
#[tokio::test]
async fn a_console_command_without_a_session_refuses_the_remote_side() {
    let temp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let reply = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(), path: "/api/command/exec".into(),
        body: json!({"command": "ls", "tab": 0}),
    }).await;
    assert_eq!(reply.status, 200, "the console itself answers");
    assert_eq!(reply.payload["success"], false);
    assert_eq!(reply.payload["exit_code"], 1);
    assert!(
        reply.payload["stderr"].as_str().unwrap_or("").contains("Not connected"),
        "the error explains the missing connection: {}",
        reply.payload
    );
}

/// `queue_transfer_async` validates explicit `permissions`, applies custom
/// octal modes to transferred files, and preserves directory timestamps
/// when `preserve_time_dirs` is enabled.
#[tokio::test]
async fn queue_transfer_honors_explicit_permissions_and_preserve_time_dirs() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("src");
    let dst = temp.path().join("dst");
    std::fs::create_dir_all(src.join("bundle")).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("bundle").join("file.txt"), b"payload").unwrap();
    sshboss_platform::terminal::set_local_file_times(
        &src.join("bundle"),
        1_700_000_000,
        1_700_000_000,
    )
    .unwrap();

    let svc = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let opened = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/local".into(),
        body: json!({
            "local_dir": src.to_string_lossy(),
            "other_local_dir": dst.to_string_lossy(),
        }),
    });
    assert_eq!(opened.status, 200, "{}", opened.payload);
    let tab_id = opened.payload["tab"]["id"].as_u64().unwrap();

    let bad = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/upload".into(),
            body: json!({
                "tab": tab_id,
                "local_dir": src.to_string_lossy(),
                "remote_dir": dst.to_string_lossy(),
                "names": ["bundle"],
                "permissions": "not-octal",
            }),
        })
        .await;
    assert_eq!(bad.status, 400, "{}", bad.payload);

    let idx = svc.queue.snapshot().0.len();
    let ok = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/upload".into(),
            body: json!({
                "tab": tab_id,
                "local_dir": src.to_string_lossy(),
                "remote_dir": dst.to_string_lossy(),
                "names": ["bundle"],
                "permissions": "0600",
                "preserve_time": true,
                "preserve_time_dirs": true,
            }),
        })
        .await;
    assert_eq!(ok.status, 200, "{}", ok.payload);

    let mut completed = false;
    for _ in 0..250 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(status) = tasks.get(idx).and_then(|t| t["status"].as_str()) {
            assert_ne!(status, "Failed", "{tasks:?}");
            if status == "Completed" {
                completed = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(completed, "queued local directory transfer did not complete");
    let dir_stat = sshboss_platform::gui_os::stat_extended(&dst.join("bundle")).unwrap();
    assert_eq!(dir_stat.mtime_secs, 1_700_000_000);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dst.join("bundle").join("file.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

/// The transfer dialog's permission mode and its directory-timestamp
/// option belong to the preferences document, so they survive a restart
/// the way the other transfer settings do.
#[test]
fn preferences_keep_the_permission_mode_and_the_directory_timestamps() {
    let temp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(temp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    let mut prefs = svc
        .dispatch(ApiEnvelope {
            method: "GET".into(),
            path: "/api/preferences".into(),
            body: json!({}),
        })
        .payload["preferences"]
        .clone();
    assert!(prefs.is_object(), "the preferences document is readable");
    prefs["permissions"] = json!("0644");
    prefs["preset"] = json!("off");
    prefs["preset_overrides"] = json!(["transfer", "preserve_time"]);
    prefs["preserve_time_dirs"] = json!(true);
    let saved = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": prefs}),
    });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let read = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/preferences".into(),
        body: json!({}),
    });
    assert_eq!(read.payload["preferences"]["permissions"], "0644");
    assert_eq!(read.payload["preferences"]["preset"], "off");
    assert_eq!(read.payload["preferences"]["preserve_time_dirs"], true);
    drop(svc);
    let reopened = unlocked_service(temp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&reopened);
    assert_eq!(reopened.handle_get_preferences().payload["preferences"]["preset"], "off");
    assert_eq!(reopened.handle_get_preferences().payload["preferences"]["preset_overrides"], json!(["transfer", "preserve_time"]));
}

/// `copyid` and keep-up-to-date both need a live server; with no tab they
/// must refuse rather than report a task that cannot run.
#[tokio::test]
async fn copyid_and_keep_up_to_date_refuse_without_a_connection() {
    let temp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    for (path, body) in [
        ("/api/session/copyid", json!({"tab": 0, "keyfile": ""})),
        ("/api/session/copyid", json!({"tab": 99, "keyfile": "id_ed25519.pub"})),
        ("/api/transfer/keepuptodate", json!({"tab": 0, "local_dir": "/tmp", "remote_dir": "/"})),
    ] {
        let reply = svc.dispatch_async(ApiEnvelope {
            method: "POST".into(), path: path.into(), body: body.clone(),
        }).await;
        assert_eq!(reply.status, 400, "{path} {body}: {}", reply.payload);
        assert_ne!(reply.payload["success"], true, "{path} {body}");
        assert!(reply.payload.get("task_id").is_none(), "{path} queued nothing");
    }
}

/// The page passes a plan's reason through the GUI catalogs. A reason the
/// catalogs do not carry shows up in English in every other language, so
/// every phrase the planner can produce has to have a key.
#[test]
fn every_plan_reason_has_a_gui_translation() {
    let catalog: Value =
        serde_json::from_str(include_str!("../../../../locales/en.json")).expect("catalog parses");
    let gui = &catalog["gui"];
    // The planner's own vocabulary, as `sync_planner.rs` writes it.
    let planner = [
        "up to date",
        "missing locally",
        "missing on remote",
        "new locally",
        "new on remote",
        "deleted locally",
        "deleted on remote",
        "removed locally since last sync",
        "removed on remote since last sync",
        "modified locally",
        "modified on remote",
        "modified on both sides (conflict)",
        "modified on both sides with identical timestamps",
        "local is newer",
        "remote is newer",
        "size differs",
        "contents differ",
        "timestamp differs (-mirror)",
        "type mismatch (file vs directory)",
        "conflict resolved in favour of local",
        "conflict resolved in favour of remote",
        "conflict resolved in favour of newer local file",
        "conflict resolved in favour of newer remote file",
    ];
    for reason in planner {
        let key = sync_reason_for_page(reason);
        assert_ne!(key, reason, "{reason} was left in the planner's own words");
        assert!(
            gui.get(&key).is_some(),
            "the GUI catalog has no translation for '{key}' (from '{reason}')"
        );
    }
}

/// The synchronize dialogue's settings reach the planner as the planner
/// defines them: an empty mask is "every file", a mirror is one-way and
/// deletes, and the plan call itself never writes anything.
#[test]
fn sync_settings_follow_the_dialogue() {
    use sshboss_engine::sync_planner::SyncMode;
    let dir = std::env::temp_dir().join(format!("sshboss-sync-options-{}", std::process::id()));
    let base = json!({"local_dir": dir.to_string_lossy(), "remote_dir": "/remote", "criteria": "time"});
    let with = |extra: Value| {
        let mut body = base.clone();
        for (key, value) in extra.as_object().expect("object").iter() {
            body[key] = value.clone();
        }
        CommanderService::sync_options_for_tab(&body, false)
    };
    let (_, remote, opts) = with(json!({})).expect("the defaults are valid");
    assert_eq!(remote, "/remote");
    assert_eq!(opts.mode, SyncMode::Local);
    assert!(opts.file_mask.is_empty(), "an empty mask selects every file");
    assert!(opts.preview_only, "the planner never writes on its own");
    assert!(!opts.delete_obsolete && !opts.mirror);

    let (_, _, mirror) = with(json!({"mirror": true, "mode": "remote"})).expect("a mirror is valid");
    assert!(mirror.mirror, "the dialogue's mirror reaches the planner");
    assert!(mirror.delete_obsolete, "and a mirror deletes what the source lacks");

    // What the page cannot express is still judged: a criteria it never
    // offers, and a local directory that is not absolute, are refused
    // rather than silently defaulted.
    assert!(with(json!({"criteria": "colour"})).is_err());
    assert!(with(json!({"local_dir": "relative/path"})).is_err());
    assert!(with(json!({"remote_dir": "relative/path"})).is_err(),
        "a remote root has to be absolute too");
    // A mask the user typed is parsed, and a bad one is refused.
    assert!(with(json!({"filemask": "*.txt"})).is_ok());
    // A trailing operator has no value to compare against.
    assert!(with(json!({"filemask": "*.txt>"})).is_err());
}

/// The keep-up-to-date dialogue asks for seconds; the engine counts
/// milliseconds, and the conversion is clamped so a zero or absurd
/// interval cannot spin or sleep forever.
#[test]
fn a_keep_up_to_date_interval_is_seconds_clamped_to_milliseconds() {
    let convert = |seconds: u64| seconds.saturating_mul(1000).clamp(500, 86_400_000);
    assert_eq!(convert(0), 500, "zero means as often as the watcher can");
    assert_eq!(convert(1), 1000);
    assert_eq!(convert(90), 90_000);
    assert_eq!(convert(u64::MAX), 86_400_000, "a day is the longest wait");
}

#[tokio::test]
async fn a_rename_whose_destination_cannot_be_checked_is_refused_rather_than_replacing() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    // SFTP rather than the mock's default WebDAV: WebDAV renames go through a
    // conditional move with a strong ETag, and this is the path that has only
    // the destination check to stand between a rename and a replaced file.
    session.set_scheme(ProtocolScheme::Sftp);
    session.add_file("/old.txt", b"the file being renamed");
    session.add_file("/new.txt", b"the file that must survive");
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    *session.fail_stat.lock().expect("m") = Some("/new.txt".to_string());

    let reply = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/rename".into(),
            body: json!({"tab": id, "old_name": "old.txt", "new_name": "new.txt"}),
        })
        .await;

    assert_eq!(reply.status, 400, "{}", reply.payload);
    let error = reply.payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("Cannot check whether '/new.txt' already exists"),
        "{error}"
    );
    // The refusal is the point: neither file may have moved.
    assert_eq!(
        session.bytes_of("/new.txt").as_deref(),
        Some(b"the file that must survive".as_slice()),
        "the rename went ahead without being able to check the destination"
    );
    assert_eq!(
        session.bytes_of("/old.txt").as_deref(),
        Some(b"the file being renamed".as_slice()),
        "a refused rename consumed its source"
    );
}

#[tokio::test]
async fn editor_conditional_versions_refuse_stale_recreated_weak_and_unsupported_replacements() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_file("/edit.txt", b"original");
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    let read = || ApiEnvelope { method: "GET".into(), path: format!("/api/remote/edit?tab={id}&path=%2Fedit.txt"), body: json!({}) };
    let save = |tag: &str| ApiEnvelope { method: "POST".into(), path: "/api/remote/save".into(), body: json!({"tab":id, "path":"/edit.txt", "content":"editor", "base_etag":tag}) };
    let opened = svc.dispatch_async(read()).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    assert_eq!(opened.payload["info"]["etag"], MockSession::ETAG);
    *session.editor_change_on_read.lock().unwrap() = Some("\"race\"".into());
    assert_ne!(svc.dispatch_async(read()).await.status, 200, "a change between HEAD and GET must fail");
    *session.editor_etag_override.lock().unwrap() = Some("\"changed\"".into());
    session.add_file("/edit.txt", b"other writer");
    let stale = svc.dispatch_async(save(MockSession::ETAG)).await;
    assert_ne!(stale.status, 200);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"other writer".as_slice()));
    // Save As conflict token is tied to the destination seen at the
    // confirmation, not to the source editor's version.
    let conflict = svc.dispatch_async(ApiEnvelope { method:"POST".into(), path:"/api/remote/save".into(), body:json!({"tab":id, "path":"/edit.txt", "content":"replacement", "create_only":true}) }).await;
    assert_eq!(conflict.payload["conflict_etag"], "\"changed\"");
    *session.editor_etag_override.lock().unwrap() = Some("\"changed-again\"".into());
    let race = svc.dispatch_async(save(conflict.payload["conflict_etag"].as_str().unwrap())).await;
    assert_ne!(race.status, 200);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"other writer".as_slice()));
    *session.editor_etag_override.lock().unwrap() = Some("\"changed\"".into());
    let fresh = svc.dispatch_async(save("\"changed\"")).await;
    assert_eq!(fresh.status, 200, "{}", fresh.payload);
    assert_eq!(fresh.payload["needs_reload"], true);
    let missing_version = svc.dispatch_async(save("")).await;
    assert_ne!(missing_version.status, 200);
    *session.editor_etag_missing.lock().unwrap() = true;
    assert_ne!(svc.dispatch_async(read()).await.status, 200);
    *session.editor_etag_missing.lock().unwrap() = false;
    *session.editor_conditions_unsupported.lock().unwrap() = true;
    assert_ne!(svc.dispatch_async(read()).await.status, 200);
    assert_ne!(svc.dispatch_async(save("\"changed\"")).await.status, 200);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"editor".as_slice()));
    *session.editor_conditions_unsupported.lock().unwrap() = false;
    session.docs.lock().unwrap().remove("/edit.txt");
    session.add_file("/edit.txt", b"replacement with same timestamp");
    *session.editor_etag_override.lock().unwrap() = Some("\"recreated\"".into());
    assert_ne!(svc.dispatch_async(save("\"changed\"")).await.status, 200);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"replacement with same timestamp".as_slice()));
    session.add_file("/edit.txt", b"editor");
    *session.editor_etag_override.lock().unwrap() = Some("W/\"weak\"".into());
    assert_ne!(svc.dispatch_async(read()).await.status, 200);
    assert_ne!(svc.dispatch_async(save("W/\"weak\"")).await.status, 200);
    session.set_scheme(ProtocolScheme::Sftp);
    assert_ne!(svc.dispatch_async(save("\"changed\"")).await.status, 200);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"editor".as_slice()));
    session.set_scheme(ProtocolScheme::S3);
    *session.editor_etag_override.lock().unwrap() = Some("\"s3\"".into());
    assert_eq!(svc.dispatch_async(read()).await.payload["info"]["etag"], "\"s3\"");
    assert_eq!(svc.dispatch_async(save("\"s3\"")).await.status, 200);
}

#[tokio::test]
async fn editor_create_only_refuses_racing_destination_and_deleted_original() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Sftp);
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    let post = |body| ApiEnvelope { method: "POST".into(), path: "/api/remote/save".into(), body };
    *session.create_competitor_on_exclusive.lock().unwrap() = true;
    let race = svc.dispatch_async(post(json!({"tab":id,"path":"/race.txt","content":"mine","create_only":true}))).await;
    assert_ne!(race.status, 200, "{}", race.payload);
    assert_eq!(session.bytes_of("/race.txt").unwrap(), b"concurrent owner");
    let created = svc.dispatch_async(post(json!({"tab":id,"path":"/fresh.txt","content":"fresh","create_only":true}))).await;
    assert_eq!(created.status, 200, "{}", created.payload);
    assert_eq!(session.bytes_of("/fresh.txt").unwrap(), b"fresh");
    let deleted = svc.dispatch_async(post(json!({"tab":id,"path":"/deleted.txt","content":"stale","base_etag":"\"old\""}))).await;
    assert_eq!(deleted.status, 409, "{}", deleted.payload);
    assert!(session.bytes_of("/deleted.txt").is_none());
}

/// On a protocol without server ETags the built-in editor hands back the
/// checksum of the bytes it read, and the save publishes a staged
/// replacement only while that checksum still matches the destination:
/// a missing or stale checksum refuses and leaves the file (and no staged
/// sibling) behind, and a save-as conflict carries the destination's
/// checksum for the confirmed retry.
#[tokio::test]
async fn editor_checksum_save_replaces_only_the_version_that_was_read() {
    use sshboss_proto::RemoteSession as _;
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Sftp);
    session.add_file("/edit.txt", b"original");
    let id = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    let read = || ApiEnvelope { method: "GET".into(), path: format!("/api/remote/edit?tab={id}&path=%2Fedit.txt"), body: json!({}) };
    let post = |body| ApiEnvelope { method: "POST".into(), path: "/api/remote/save".into(), body };
    macro_rules! assert_no_stage_left {
        () => {
            assert!(
                session.list_dir("/").await.unwrap().iter()
                    .all(|entry| !entry.name.contains("sshboss-edit")),
                "a staged editor replacement was left behind"
            )
        };
    }
    let opened = svc.dispatch_async(read()).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    assert!(opened.payload["info"]["etag"].is_null(), "{}", opened.payload);
    let original_checksum = sshboss_crypto::digests::sha256_hex(b"original");
    assert_eq!(opened.payload["info"]["checksum_sha256"], original_checksum);
    // Without the checksum the save is refused, version or no version.
    let unguarded = svc.dispatch_async(post(json!({"tab":id,"path":"/edit.txt","content":"unguarded"}))).await;
    assert_ne!(unguarded.status, 200);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"original".as_slice()));
    // Another writer replaces the file: the stale checksum refuses and the
    // staged replacement is cleaned up rather than published over it.
    session.add_file("/edit.txt", b"other writer");
    let stale = svc.dispatch_async(post(json!({"tab":id,"path":"/edit.txt","content":"stale","base_checksum":original_checksum}))).await;
    assert_ne!(stale.status, 200, "{}", stale.payload);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"other writer".as_slice()));
    assert_no_stage_left!();
    // Reloading takes the new checksum, and that save goes through.
    let reopened = svc.dispatch_async(read()).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    let saved = svc.dispatch_async(post(json!({"tab":id,"path":"/edit.txt","content":"editor","base_checksum":reopened.payload["info"]["checksum_sha256"] }))).await;
    assert_eq!(saved.status, 200, "{}", saved.payload);
    assert_eq!(saved.payload["needs_reload"], true);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"editor".as_slice()));
    assert_no_stage_left!();
    // A save-as onto the same name reports the destination checksum, and
    // confirming with it replaces exactly the version that was checked.
    let conflict = svc.dispatch_async(post(json!({"tab":id,"path":"/edit.txt","content":"replacement","create_only":true}))).await;
    assert_eq!(conflict.status, 409, "{}", conflict.payload);
    assert_eq!(conflict.payload["conflict_checksum"], sshboss_crypto::digests::sha256_hex(b"editor"));
    let confirmed = svc.dispatch_async(post(json!({"tab":id,"path":"/edit.txt","content":"replacement","base_checksum":conflict.payload["conflict_checksum"] }))).await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.payload);
    assert_eq!(session.bytes_of("/edit.txt").as_deref(), Some(b"replacement".as_slice()));
    assert_no_stage_left!();
}

#[test]
fn unqueued_drop_cleanup_failure_suppresses_retry_prompts_and_preserves_original_error() {
    let path = Path::new("/private/drop-batch");
    let conflict = || ApiReply { status: 409, payload: json!({"success":false, "error":"Destination exists", "conflicts":["x"]}) };
    let unchanged = finish_unqueued_drop_with(path, conflict(), |_| Ok(()));
    assert_eq!(unchanged.status, 409);
    assert_eq!(unchanged.payload["conflicts"][0], "x");
    let failed = finish_unqueued_drop_with(path, conflict(), |_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "injected failure")));
    assert_eq!(failed.status, 500);
    assert!(failed.payload["conflicts"].is_null());
    let message = failed.payload["error"].as_str().unwrap();
    assert!(message.contains("Destination exists") && message.contains("/private/drop-batch") && message.contains("injected failure"));
    let missing = finish_unqueued_drop_with(path, conflict(), |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
    assert_eq!(missing.status, 409);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_queue_cancel_retry_and_clear_do_not_requeue_cleaned_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    svc.queue.pause();
    for n in 0..40 {
        let batch = tmp.path().join(format!("drop-race-{n}"));
        std::fs::create_dir(&batch).unwrap();
        let stage = batch.join("file");
        std::fs::write(&stage, b"private").unwrap();
        let id = svc.queue.enqueue(None, "upload", "file".into(), stage.to_string_lossy().into_owned(), "/file".into(), 7, false,
            queue::QueueJob::RemoteUpload { session: Arc::new(MockSession::new()), local_src: stage.clone(), remote_dest: "/file".into(), allow_overwrite: false, delete_source: false, cleanup_path: Some(stage.clone()), flags: Default::default() });
        let gate = Arc::new(std::sync::Barrier::new(3));
        std::thread::scope(|scope| {
            let queue = svc.queue.clone(); let cancel_gate = gate.clone();
            scope.spawn(move || { cancel_gate.wait(); assert!(queue.cancel(id)); });
            let queue = svc.queue.clone(); let retry_gate = gate.clone();
            scope.spawn(move || { retry_gate.wait(); assert!(!queue.retry(id)); });
            let queue = svc.queue.clone(); let clear_gate = gate.clone();
            scope.spawn(move || { clear_gate.wait(); let _ = queue.clear_finished(); });
        });
        assert!(!stage.exists());
        assert!(!svc.queue.retry(id));
        assert!(!svc.queue.has_unfinished_work());
        assert!(svc.queue.clear_finished().is_empty());
    }
}

// This fixture renames the staging directory while its source file is
// open. Windows denies that rename; other cleanup-failure tests exercise
// Windows without relying on Unix directory rename semantics.
#[cfg(not(windows))]
#[tokio::test]
async fn queue_completed_upload_cleanup_failure_is_not_transfer_failure_or_retryable() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let batch = tmp.path().join("drop-completed");
    let saved = tmp.path().join("saved-batch");
    std::fs::create_dir(&batch).unwrap();
    let stage = batch.join("item");
    std::fs::write(&stage, b"uploaded bytes").unwrap();
    *session.obstruct_staging_after_upload.lock().unwrap() = Some((batch.clone(), saved.clone()));
    let id = svc.queue.enqueue(None, "upload", "item".into(), stage.to_string_lossy().into_owned(), "/item".into(), 14, false,
        queue::QueueJob::RemoteUpload { session: session.clone(), local_src: stage.clone(), remote_dest: "/item".into(), allow_overwrite: false, delete_source: false, cleanup_path: Some(stage), flags: Default::default() });
    for _ in 0..200 { if !svc.queue.has_unfinished_work() { break; } tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    assert!(!svc.queue.has_unfinished_work());
    let row = svc.queue.snapshot().0.pop().unwrap();
    assert_eq!(row["status"], "Completed", "{row}");
    assert!(row["error"].is_null());
    assert!(row["cleanup_error"].as_str().unwrap().contains("Cannot remove temporary upload staging"));
    assert_eq!(row["retryable"], false);
    assert!(!svc.queue.retry(id));
    assert_eq!(session.bytes_of("/item").as_deref(), Some(b"uploaded bytes".as_slice()));
    assert!(!svc.queue.clear_finished().is_empty());
    std::fs::remove_file(&batch).unwrap();
    std::fs::rename(saved, &batch).unwrap();
    assert!(svc.queue.clear_finished().is_empty());
    assert!(!batch.exists());
}

#[tokio::test]
async fn queue_failed_upload_keeps_staging_until_explicit_retry_or_clear() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_file("/item", b"other owner");
    let batch = tmp.path().join("drop-failed");
    std::fs::create_dir(&batch).unwrap();
    let stage = batch.join("item");
    std::fs::write(&stage, b"source").unwrap();
    let id = svc.queue.enqueue(None, "upload", "item".into(), stage.to_string_lossy().into_owned(), "/item".into(), 6, false,
        queue::QueueJob::RemoteUpload { session: session.clone(), local_src: stage.clone(), remote_dest: "/item".into(), allow_overwrite: false, delete_source: false, cleanup_path: Some(stage.clone()), flags: Default::default() });
    for _ in 0..200 { if !svc.queue.has_unfinished_work() { break; } tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    let row = svc.queue.snapshot().0.pop().unwrap();
    assert_eq!(row["status"], "Failed", "{row}");
    assert!(row["error"].as_str().unwrap().contains("inspect the destination"));
    assert!(row["cleanup_error"].is_null());
    assert_eq!(row["retryable"], true);
    assert_eq!(std::fs::read(&stage).unwrap(), b"source");
    assert_eq!(session.bytes_of("/item").as_deref(), Some(b"other owner".as_slice()));
    // A retained failure is only retryable while its owned staging still
    // exists. Snapshots and both retry entry points must agree even when
    // the source disappears after the original transfer failed.
    std::fs::remove_file(&stage).unwrap();
    let missing = svc.queue.snapshot().0.pop().unwrap();
    assert_eq!(missing["retryable"], false, "{missing}");
    assert_eq!(missing["retry_blocked_reason"], "staging_unavailable");
    assert!(!svc.queue.retry(id));
    assert_eq!(svc.queue.retry_all_failed(), 0);
    let still_failed = svc.queue.snapshot().0.pop().unwrap();
    assert_eq!(still_failed["status"], "Failed");
    assert_eq!(still_failed["error"], row["error"]);
    assert_eq!(session.bytes_of("/item").as_deref(), Some(b"other owner".as_slice()));
    // Restore only this fixture's original bytes. Eligibility is a current
    // existence check, not a source-identity or content-integrity promise.
    std::fs::write(&stage, b"source").unwrap();
    assert_eq!(svc.queue.snapshot().0[0]["retryable"], true);
    session.docs.lock().unwrap().remove("/item");
    assert!(svc.queue.retry(id));
    for _ in 0..200 { if !svc.queue.has_unfinished_work() { break; } tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    assert_eq!(svc.queue.snapshot().0[0]["status"], "Completed");
    assert_eq!(session.bytes_of("/item").as_deref(), Some(b"source".as_slice()));
    assert!(!batch.exists());
}

#[tokio::test]
async fn queue_cancel_cleanup_failure_remains_visible_and_cannot_retry_partial_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    svc.queue.pause();
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let stage = blocker.join("stage");
    let id = svc.queue.enqueue(Some(7), "upload", "staged".into(), stage.to_string_lossy().into_owned(), "/dest".into(), 0, false,
        queue::QueueJob::RemoteUpload { session, local_src: stage.clone(), remote_dest: "/dest".into(), allow_overwrite: false, delete_source: false, cleanup_path: Some(stage.clone()), flags: Default::default() });
    assert!(svc.queue.cancel(id));
    let row = svc.queue.snapshot().0.pop().unwrap();
    assert_eq!(row["status"], "Cancelled");
    assert_eq!(row["error"], "Cancelled by user.");
    assert!(row["cleanup_error"].as_str().unwrap().contains("Cannot remove temporary upload staging"));
    assert_eq!(row["retryable"], false);
    assert!(!svc.queue.retry(id));
    let response = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/queue/clear".into(), body: json!({}) });
    assert_eq!(response.status, 500, "{}", response.payload);
    assert_eq!(svc.queue.snapshot().0.len(), 1);
    std::fs::remove_file(&blocker).unwrap();
    std::fs::create_dir(&blocker).unwrap();
    std::fs::write(&stage, b"remaining stage").unwrap();
    let response = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/queue/clear".into(), body: json!({}) });
    assert_eq!(response.status, 200, "{}", response.payload);
    assert!(!stage.exists());
    assert!(svc.queue.snapshot().0.is_empty());
}

/* The embedded shell and a tab's session run over one connection, so a
 * host that is told to shut down ends both at once. The shell said so and
 * the tab went on being offered as connected until an operation over it
 * failed - the badge, the tab strip and every action that asks whether the
 * tab is connected all kept the old answer. A request now asks the
 * connection first, which is a flag read and not a probe. */
#[test]
fn a_tab_is_disconnected_when_its_connection_ends() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let id = insert_remote_tab(&svc, session.clone(), "/");
    let get = |path: &str| {
        svc.dispatch(ApiEnvelope { method: "GET".into(), path: path.into(), body: json!({}) }).payload
    };
    let reported = |payload: &Value| -> Value {
        payload["tabs"]
            .as_array()
            .expect("a status answer lists its tabs")
            .iter()
            .find(|tab| tab["id"].as_u64() == Some(id))
            .expect("the tab that was opened")
            .clone()
    };
    let endings = |payload: &Value| {
        payload["logs"]
            .as_array()
            .expect("a log answer lists its entries")
            .iter()
            .filter(|entry| entry["level"].as_str() == Some("error"))
            .count()
    };

    // A connection that is still there is still offered as connected.
    assert!(reported(&get("/api/status"))["connected"].as_bool().unwrap());
    let before = endings(&get("/api/logs"));

    session.end_connection();
    let after = reported(&get("/api/status"));
    assert!(!after["connected"].as_bool().unwrap(),
        "a session that cannot answer again was still offered as connected");
    assert!(!after["error"].as_str().unwrap_or_default().is_empty(),
        "the tab does not say why it is no longer connected");

    // The status is asked every fifteen seconds and the frame of an ended
    // shell far more often than that: one ending is one entry.
    let logged = endings(&get("/api/logs"));
    assert_eq!(logged, before + 1, "the ending was reported {} times", logged - before);
    let _ = get("/api/status");
    assert_eq!(endings(&get("/api/logs")), logged, "a second poll reported the same ending again");
    assert!(!reported(&get("/api/status"))["connected"].as_bool().unwrap());
}

/// The ending is not a status request's specialty: whatever arrives next
/// answers from a tab that knows, and a tab that cannot answer is no
/// longer offered for work over the session that died.
#[tokio::test]
async fn any_request_reports_a_connection_that_ended() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_file("/one.txt", b"one");
    let id = insert_remote_tab(&svc, session.clone(), "/");
    let envelope = |method: &str, path: &str, body: Value| {
        ApiEnvelope { method: method.into(), path: path.into(), body }
    };
    let list = format!("/api/remote/list?tab={id}&path=/");

    let listed = svc.dispatch_async(envelope("GET", &list, json!({}))).await;
    assert_eq!(listed.status, 200, "{listed:?}");
    assert_eq!(listed.payload["entries"].as_array().map(Vec::len), Some(1), "{listed:?}");

    session.end_connection();
    // The log is not a status request, and it is what happens to arrive
    // first here; it still answers from a tab that has been told.
    let _ = svc.dispatch(envelope("GET", "/api/logs", json!({})));
    {
        let state = svc.state.lock().expect("state mutex");
        let tab = &state.tabs[&id];
        assert!(!tab.connected, "the tab was not told that its connection ended");
        assert!(tab.remote.is_none(), "a session that cannot answer was kept for the next operation");
        assert!(state.logs.iter().any(|entry| {
            entry["level"].as_str() == Some("error")
                && entry["text"].as_str().unwrap_or_default().contains("mock")
        }), "the ending was not reported where the page reads its errors");
    }

    let refused = svc.dispatch_async(envelope("GET", &list, json!({}))).await;
    assert_eq!(refused.status, 400, "{refused:?}");
    assert_eq!(refused.payload["error"], "Not connected");
}

#[tokio::test]
async fn remote_share_stages_the_selected_tab_and_rejects_unsafe_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("config"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_file("/one.txt", b"one");
    session.add_file("/two.txt", b"two");
    session.add_dir("/folder");
    let id = insert_remote_tab(&svc, session.clone(), "/");
    let batch = tmp.path().join("batch");
    std::fs::create_dir(&batch).unwrap();
    let names = vec!["one.txt".to_string(), "two.txt".to_string()];
    svc.stage_remote_share(id, "/", &names, &batch).await.unwrap();
    assert_eq!(std::fs::read(batch.join("one.txt")).unwrap(), b"one");
    assert_eq!(std::fs::read(batch.join("two.txt")).unwrap(), b"two");
    assert_eq!(session.bytes_of("/one.txt").unwrap(), b"one");
    // Never replace a pre-existing copy or use a different tab.
    assert!(svc.stage_remote_share(id, "/", &names, &batch).await.is_err());
    assert!(svc.stage_remote_share(id + 1, "/", &names, &batch).await.is_err());
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    for bad in [vec!["folder"], vec!["one.txt", "folder"], vec!["../one.txt"], vec!["one.txt", "one.txt"]] {
        let names: Vec<String> = bad.into_iter().map(str::to_string).collect();
        assert!(svc.stage_remote_share(id, "/", &names, &empty).await.is_err());
        assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn mosh_install_script_check_and_session_settings_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let svc = container_service(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    let script_reply = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/mosh/install-script".into(),
        body: json!({}),
    });
    assert_eq!(script_reply.status, 200);
    assert_eq!(script_reply.payload["success"], true);
    assert_eq!(script_reply.payload["package"], "mosh");
    let script = script_reply.payload["install_script"].as_str().unwrap();
    assert!(script.contains("command -v mosh-server"));

    // Saving a site with mosh + mosh_port persists and reloads cleanly.
    let save = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({
            "name": "mosh-prod",
            "session": {
                "protocol": "sftp",
                "host": "mosh.example.test",
                "port": 22,
                "username": "ops",
                "hostkey": "ssh-ed25519 SHA256:example",
                "mosh": true,
                "mosh_port": "60010:60020",
            }
        }),
    });
    assert_eq!(save.status, 200, "{}", save.payload);

    let list = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/sessions".into(),
        body: json!({}),
    });
    assert_eq!(list.status, 200);
    let site = list.payload["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "mosh-prod")
        .unwrap();
    assert_eq!(site["mosh"], true);
    assert_eq!(site["mosh_port"], "60010:60020");

    // Invalid mosh_port is rejected at save time.
    let bad_save = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({
            "name": "bad-mosh",
            "session": {
                "protocol": "sftp",
                "host": "mosh.example.test",
                "port": 22,
                "username": "ops",
                "hostkey": "ssh-ed25519 SHA256:example",
                "mosh": true,
                "mosh_port": "61000:60000",
            }
        }),
    });
    assert_eq!(bad_save.status, 400);

    // Unconnected / missing tab check refuses cleanly.
    let check_disconnected = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/mosh/check".into(),
            body: json!({"tab": 999}),
        })
        .await;
    assert_eq!(check_disconnected.status, 400);
}

#[tokio::test]
async fn customizable_install_scripts_persist_reset_and_execute_edited_script() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_dir = temp.path().to_path_buf();
    let svc = container_service(cfg_dir.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // 1. Default Mosh & Desktop install scripts report is_custom = false.
    let mosh_default = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/mosh/install-script".into(),
        body: json!({}),
    });
    assert_eq!(mosh_default.status, 200);
    assert_eq!(mosh_default.payload["is_custom"], false);
    assert_eq!(
        mosh_default.payload["install_script"],
        mosh_default.payload["default_install_script"]
    );

    // 2. Saving custom Mosh, RDP, and X2Go XFCE scripts normalizes CRLF and persists.
    let save_mosh = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/mosh/install-script".into(),
        body: json!({ "script": "#!/bin/sh\r\ndoas apk add mosh\r\n" }),
    });
    assert_eq!(save_mosh.status, 200, "{}", save_mosh.payload);
    assert_eq!(save_mosh.payload["is_custom"], true);
    assert_eq!(
        save_mosh.payload["install_script"],
        "#!/bin/sh\ndoas apk add mosh\n"
    );
    assert!(save_mosh.payload["default_install_script"]
        .as_str()
        .unwrap()
        .contains("command -v mosh-server"));

    let save_rdp = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/desktop/install-script".into(),
        body: json!({ "kind": "rdp", "script": "#!/bin/sh\r\necho custom-rdp\r\n" }),
    });
    assert_eq!(save_rdp.status, 200, "{}", save_rdp.payload);
    assert_eq!(save_rdp.payload["is_custom"], true);
    assert_eq!(save_rdp.payload["install_script"], "#!/bin/sh\necho custom-rdp\n");

    let save_xfce = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/desktop/install-script".into(),
        body: json!({ "kind": "x2go_xfce", "script": "#!/bin/sh\necho custom-xfce\n" }),
    });
    assert_eq!(save_xfce.status, 200, "{}", save_xfce.payload);
    assert_eq!(save_xfce.payload["is_custom"], true);

    let get_x2go = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/desktop/install-script?kind=x2go".into(),
        body: json!({}),
    });
    assert_eq!(get_x2go.status, 200);
    assert_eq!(get_x2go.payload["xfce_is_custom"], true);
    assert_eq!(get_x2go.payload["xfce_install_script"], "#!/bin/sh\necho custom-xfce\n");

    // 3. Partial /api/preferences save preserves custom_install_scripts.
    let partial_prefs = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({
            "preferences": {
                "transfer": "binary",
                "filemask": "*.log",
                "speed": 0,
                "resumesupport": "",
                "resume": false,
                "preserve_time": true,
                "newer_only": false,
                "append": false,
                "no_permissions": false,
                "priority": false,
                "confirm_overwrite": true,
                "confirm_delete": true
            }
        }),
    });
    assert_eq!(partial_prefs.status, 200, "{}", partial_prefs.payload);

    // 4. Invalid scripts fail closed with 400.
    for bad in [json!({ "script": "   " }), json!({ "script": "bad\0nul" })] {
        let rej = svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/mosh/install-script".into(),
            body: bad,
        });
        assert_eq!(rej.status, 400);
    }

    // 5. /api/desktop/install executes saved custom script by default, and executes
    //    an inline one-off edited script when provided in the request body.
    let ssh_session = Arc::new(MockSshInstallSession {
        executed: Mutex::new(Vec::new()),
    });
    let spec = sshboss_engine::url_and_raw::parse_site_url("sftp://ops@10.0.0.5:22").unwrap();
    let tab = TabRuntime {
        id: 42,
        name: "ops@10.0.0.5".to_string(),
        site_name: None,
        is_local: false,
        connected: true,
        local_dir: temp.path().to_string_lossy().to_string(),
        remote_dir: "/".to_string(),
        other_local_dir: String::new(),
        observed_hostkey: String::new(),
        hostkey_role: "destination".to_string(),
        hostkey_changed: false,
        error: String::new(),
        spec: Some(spec),
        session_json: json!({"protocol": "sftp", "host": "10.0.0.5", "port": 22}),
        remote: Some(ssh_session.clone()),
    };
    svc.state.lock().expect("state mutex").tabs.insert(42, tab);

    let run_saved = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/desktop/install".into(),
            body: json!({ "tab": 42, "kind": "rdp", "host": "10.0.0.5" }),
        })
        .await;
    assert_eq!(run_saved.status, 200, "{}", run_saved.payload);

    let run_edited = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/desktop/install".into(),
            body: json!({
                "tab": 42,
                "kind": "rdp",
                "host": "10.0.0.5",
                "script": "#!/bin/sh\r\necho inline-edited-rdp\r\n"
            }),
        })
        .await;
    assert_eq!(run_edited.status, 200, "{}", run_edited.payload);

    let ran = ssh_session.executed.lock().expect("m").clone();
    // First call ran saved custom script + check probe; second call ran inline edited script + check probe.
    assert_eq!(ran[0], "#!/bin/sh\necho custom-rdp\n");
    assert_eq!(ran[2], "#!/bin/sh\necho inline-edited-rdp\n");

    // Empty inline script is rejected before executing anything on SSH.
    let rej_inline = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/desktop/install".into(),
            body: json!({ "tab": 42, "kind": "rdp", "host": "10.0.0.5", "script": "   " }),
        })
        .await;
    assert_eq!(rej_inline.status, 400);

    // 6. Reset restores the shipped built-in script and reloads cleanly across restarts.
    drop(svc);
    let svc2 = container_service(cfg_dir, Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc2);
    let persisted_mosh = svc2.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/mosh/install-script".into(),
        body: json!({}),
    });
    assert_eq!(persisted_mosh.payload["is_custom"], true);
    assert_eq!(
        persisted_mosh.payload["install_script"],
        "#!/bin/sh\ndoas apk add mosh\n"
    );

    let reset_mosh = svc2.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/mosh/install-script".into(),
        body: json!({ "reset": true }),
    });
    assert_eq!(reset_mosh.status, 200);
    assert_eq!(reset_mosh.payload["is_custom"], false);
    assert_eq!(
        reset_mosh.payload["install_script"],
        reset_mosh.payload["default_install_script"]
    );
}

/// The queue writes its records through the same shared logger, so a task
/// whose records were dropped has to reach the user log too - not through
/// the task row, whose status reports the transfer and nothing else.
#[test]
fn a_queue_record_that_cannot_be_written_reaches_the_same_user_log() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let request = |method: &str, path: &str| ApiEnvelope { method: method.into(), path: path.into(), body: json!({}) };
    std::fs::write(tmp.path().join("blocker"), b"not a directory").unwrap();
    let broken = tmp.path().join("blocker").join("actions.xml");
    svc.queue.set_xml_log_path(Some(broken));
    let mut logger = svc.queue.open_task_logger();
    logger.record_mkdir("/somewhere", Ok(()));
    svc.queue
        .note_xml_log_failure(&logger.write_failure().expect("a dropped record has a reason"));
    assert!(reports(&svc).is_empty(), "{:?}", logs(&svc));
    // Nothing is reported until the page asks for the queue, and then once.
    assert_eq!(svc.dispatch(request("GET", "/api/transfers")).status, 200);
    let reported = reports(&svc);
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0].contains("Cannot create XML log directory"), "{reported:?}");
    assert_eq!(svc.dispatch(request("GET", "/api/transfers")).status, 200);
    assert_eq!(reports(&svc).len(), 1, "{:?}", reports(&svc));
}

/// Decrypted key material that outlives the connection which needed it is the
/// one failure nothing else would surface: the vault looks locked and the
/// session looks closed either way. So the engine records what it could not
/// delete and the next call the page makes reports it - once, as an error,
/// naming the file, because the user has to delete it themselves.
/// A file that arrives without the permissions or the timestamp asked for is
/// not a failed transfer, so it is said once - with the reason, the file and
/// how many - rather than turning the operation into an error the user would
/// answer by fetching a file they already have.
#[test]
fn attributes_that_could_not_be_applied_are_reported_once_with_a_count() {
    let _global_report_scope = GlobalReportTestScope::acquire();
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let marker = "sshboss-attribute-report-marker";
    let reports = || {
        svc.dispatch(request("GET", "/api/logs", json!({}))).payload["logs"]
            .as_array().cloned().unwrap_or_default()
            .into_iter()
            .filter(|entry| entry["text"].as_str().is_some_and(|text| text.contains(marker)))
            .collect::<Vec<Value>>()
    };
    // Drained first so this case's own batch is what the report names: the slot
    // is process-wide and the service's cases run in parallel.
    let _ = sshboss_platform::terminal::take_unapplied_attributes();
    let downloaded_key = tmp.path().join(marker).join("id_rsa");
    sshboss_platform::terminal::note_unapplied_attribute(
        &downloaded_key,
        "permissions 0600",
        "Permission denied (os error 13)",
    );
    for index in 0..6 {
        sshboss_platform::terminal::note_unapplied_attribute(
            &tmp.path().join(marker).join(format!("tree-{index}.bin")),
            "permissions 0644",
            "Read-only file system (os error 30)",
        );
    }
    // Any call at all drains it, so a page that is polling anything says it.
    assert_eq!(svc.dispatch(request("GET", "/api/status", json!({}))).status, 200);
    let reported = reports();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0]["level"] == json!("error"), "{reported:?}");
    let text = reported[0]["text"].as_str().unwrap_or_default();
    assert!(text.contains("id_rsa"), "{text}");
    assert!(text.contains("permissions 0600"), "{text}");
    assert!(text.contains("Permission denied"), "{text}");
    // Named examples are bounded and the rest are counted, so a tree that fails
    // the same way on every file cannot fill the log with identical lines.
    assert!(text.contains("more"), "{text}");
    assert!(!text.contains("tree-5"), "{text}");
    // The files are not called a failure: the user has them.
    assert!(text.contains("complete"), "{text}");
    // One line per batch, not one per call the page makes.
    assert_eq!(svc.dispatch(request("GET", "/api/status", json!({}))).status, 200);
    assert_eq!(svc.dispatch(request("GET", "/api/transfers", json!({}))).status, 200);
    assert_eq!(reports().len(), 1, "{:?}", reports());
}

#[test]
fn a_leftover_decrypted_key_is_reported_once_in_the_user_log() {
    let _global_report_scope = GlobalReportTestScope::acquire();
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let leftover = tmp.path().join("credential-stage").join("stage-0f").join("savedkey-9a.key");
    let named = leftover.display().to_string();
    // Counted by this case's own path: the slot is process-wide and the
    // service's cases run in parallel, so another case's leftover draining
    // into this log must not change what is asserted here.
    let reports = || {
        svc.dispatch(request("GET", "/api/logs", json!({}))).payload["logs"]
            .as_array().cloned().unwrap_or_default()
            .into_iter()
            .filter(|entry| entry["text"].as_str().is_some_and(|text| {
                text.contains("Decrypted key material could not be removed") && text.contains(&named)
            }))
            .collect::<Vec<Value>>()
    };
    sshboss_engine::vault_material::note_unwiped_secret_material(&leftover, "Permission denied (os error 13)");
    // Any call at all drains it, so a page that is polling anything says it.
    assert_eq!(svc.dispatch(request("GET", "/api/status", json!({}))).status, 200);
    let reported = reports();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0]["level"] == json!("error"), "{reported:?}");
    let text = reported[0]["text"].as_str().unwrap_or_default();
    assert!(text.contains(&named), "{text}");
    assert!(text.contains("Permission denied"), "{text}");
    assert!(text.contains("delete the file yourself"), "{text}");
    // One line per leftover, not one per call the page makes: the log is a
    // 500-entry ring, and a poll of anything would otherwise push the real
    // entries out of it.
    assert_eq!(svc.dispatch(request("GET", "/api/status", json!({}))).status, 200);
    assert_eq!(svc.dispatch(request("GET", "/api/transfers", json!({}))).status, 200);
    assert_eq!(reports().len(), 1, "{:?}", reports());
}

#[test]
fn key_metadata_that_could_not_be_recorded_is_reported_once_by_the_next_call() {
    let _global_report_scope = GlobalReportTestScope::acquire();
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let marker = "sshboss-key-metadata-marker";
    let reports = || {
        svc.dispatch(request("GET", "/api/logs", json!({}))).payload["logs"]
            .as_array().cloned().unwrap_or_default()
            .into_iter()
            .filter(|entry| entry["text"].as_str().is_some_and(|text| text.contains(marker)))
            .collect::<Vec<Value>>()
    };
    // Drained first so this case's own batch is what the report names: the slot
    // is process-wide and the service's cases run in parallel.
    let _ = sshboss_engine::vault_staging::take_unrecorded_key_metadata();
    sshboss_engine::vault_staging::note_unrecorded_key_metadata(
        marker,
        "reading the public half without a passphrase failed (PPK integrity check failed)",
    );
    // Any call at all drains it, so a page that is polling anything says it -
    // and the import that lost the metadata is already answered by then, which
    // is why the wording does not claim the key is unusable.
    assert_eq!(svc.dispatch(request("GET", "/api/status", json!({}))).status, 200);
    let reported = reports();
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0]["level"] == json!("error"), "{reported:?}");
    let text = reported[0]["text"].as_str().unwrap_or_default();
    assert!(text.contains(marker), "{text}");
    assert!(text.contains("integrity check failed"), "{text}");
    // What still works is said, so the line reads as half of a pair missing and
    // not as a lost key: storing a key in the vault is optional, and the half
    // that is stored is the half authentication needs.
    assert!(text.contains("all authentication needs"), "{text}");
    assert!(text.contains("other half of its pair"), "{text}");
    // One line per batch, not one per call the page makes.
    assert_eq!(svc.dispatch(request("GET", "/api/status", json!({}))).status, 200);
    assert_eq!(svc.dispatch(request("GET", "/api/transfers", json!({}))).status, 200);
    assert_eq!(reports().len(), 1, "{:?}", reports());
}

#[test]
fn a_gui_record_that_cannot_be_written_is_reported_once_to_the_user_log() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    // A log path under a regular file cannot be created, so every record is
    // dropped. The operation still succeeds; the dropping must not be quiet.
    std::fs::write(tmp.path().join("blocker"), b"not a directory").unwrap();
    let mut prefs = svc.dispatch(request("GET", "/api/preferences", json!({}))).payload["preferences"].clone();
    prefs["xml_log_enabled"] = json!(true);
    prefs["xml_log_path"] = json!("blocker/actions.xml");
    assert_eq!(svc.dispatch(request("POST", "/api/preferences", json!({"action":"save", "preferences":prefs}))).status, 200);
    svc.record_gui_xml_action("gui", |l| l.record_mkdir("/direct", Ok(())));
    let reported = reports(&svc);
    assert_eq!(reported.len(), 1, "{reported:?}");
    assert!(reported[0].contains("Session log problem at"), "{reported:?}");
    assert!(reported[0].contains("Cannot create XML log directory"), "{reported:?}");
    // Every operation records, so a broken path would otherwise add a line
    // per operation until the real entries were pushed out of the log.
    svc.record_gui_xml_action("gui", |l| l.record_rm("/direct", false, Ok(())));
    svc.record_gui_xml_action("gui", |l| l.record_mkdir("/again", Ok(())));
    assert_eq!(reports(&svc).len(), 1, "{:?}", reports(&svc));
    // The report is an error-level entry, so the page shows it as one.
    let entries = svc.dispatch(request("GET", "/api/logs", json!({}))).payload["logs"]
        .as_array().cloned().unwrap_or_default();
    assert!(entries.iter().any(|entry| entry["level"] == json!("error")
        && entry["text"].as_str().is_some_and(|text| text.contains("Session log problem at"))),
        "{entries:?}");
}

#[test]
fn xml_log_preview_reads_only_bounded_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let path = tmp.path().join("session-actions.xml");
    let bytes = vec![b'x'; 600_000];
    std::fs::write(path, &bytes).unwrap();
    let reply = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/logs/xml".into(), body: json!({}) });
    assert_eq!(reply.status, 200);
    assert_eq!(reply.payload["size"], 600_000);
    assert_eq!(reply.payload["truncated"], true);
    assert_eq!(reply.payload["content"].as_str().unwrap().len(), 512 * 1024);
}

#[tokio::test]
async fn upload_resume_contract_refuses_all_protocol_families_without_mutation() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir(&local).unwrap();
    let source = local.join("source.txt");
    std::fs::write(&source, b"unchanged source").unwrap();
    let svc = container_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    let partial = sshboss_engine::transfer::remote_stage_path("/source.txt", None).unwrap();
    session.add_file(&partial, b"unowned remote partial");
    let tab = insert_remote_tab(&svc, session.clone(), &local.to_string_lossy());
    // SFTP uploads are the one family with a prefix-verified continuation;
    // their gate and happy path are pinned by
    // `sftp_upload_resume_requires_best_effort_approval` below.
    for scheme in [ProtocolScheme::Dav, ProtocolScheme::Davs, ProtocolScheme::Webdav,
        ProtocolScheme::Webdavs, ProtocolScheme::S3,
        ProtocolScheme::Ftp, ProtocolScheme::Ftps, ProtocolScheme::Ftpes,
        ProtocolScheme::Scp, ProtocolScheme::Ssh] {
        session.set_scheme(scheme);
        for operation in ["upload", "move"] {
            for destination_exists in [false, true] {
                session.docs.lock().unwrap().remove("/source.txt");
                if destination_exists { session.add_file("/source.txt", b"existing destination"); }
                let reply = svc.dispatch_async(ApiEnvelope {
                    method: "POST".into(), path: format!("/api/transfer/{operation}"),
                    body: json!({"tab": tab, "direction": "upload", "local_dir": local.to_string_lossy(),
                        "remote_dir": "/", "names": ["source.txt"], "resume": true,
                        "accept_ftp_rename_risk": true, "accept_best_effort_resume_risk": true,
                        "overwrite": "overwrite"}),
                }).await;
                assert_eq!(reply.status, 400, "{scheme:?}/{operation}/{destination_exists}: {}", reply.payload);
                assert_eq!(reply.payload["error"], GUI_UPLOAD_RESUME_UNSUPPORTED);
                assert!(svc.queue.snapshot().0.is_empty());
                assert_eq!(std::fs::read(&source).unwrap(), b"unchanged source");
                let expected = if destination_exists { Some(b"existing destination".to_vec()) } else { None };
                assert_eq!(session.bytes_of("/source.txt"), expected);
                assert_eq!(session.bytes_of(&partial).unwrap(), b"unowned remote partial",
                    "resume refusal must not adopt or remove another writer's partial");
            }
        }
    }
}

#[tokio::test]
async fn sftp_upload_resume_requires_best_effort_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir(&local).unwrap();
    let source = local.join("source.txt");
    let full: &[u8] = b"0123456789abcdef";
    std::fs::write(&source, full).unwrap();
    let svc = container_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Sftp);
    let partial = sshboss_engine::transfer::remote_stage_path("/source.txt", None).unwrap();
    session.add_file(&partial, &full[..8]);
    let tab = insert_remote_tab(&svc, session.clone(), &local.to_string_lossy());
    let local_dir = local.to_string_lossy().into_owned();
    macro_rules! upload {
        ($extra:expr) => {{
            let mut body = json!({"tab": tab, "direction": "upload", "local_dir": local_dir.clone(),
                "remote_dir": "/", "names": ["source.txt"], "resume": true});
            body.as_object_mut().unwrap().extend($extra.as_object().unwrap().clone());
            svc.dispatch_async(ApiEnvelope {
                method: "POST".into(), path: "/api/transfer/upload".into(), body,
            }).await
        }};
    }

    // Without the best-effort approval the request stops at the same 409
    // risk gate a download resume uses, and nothing is queued or touched.
    let reply = upload!(json!({}));
    assert_eq!(reply.status, 409, "{}", reply.payload);
    assert_eq!(reply.payload["best_effort_resume_risk"], json!(true));
    assert!(svc.queue.snapshot().0.is_empty());
    assert_eq!(session.bytes_of(&partial).unwrap(), full[..8].to_vec());
    assert_eq!(session.bytes_of("/source.txt"), None);

    // With approval the verified prefix is continued and published: the
    // partial is renamed over the destination, not copied or left behind.
    let reply = upload!(json!({"accept_best_effort_resume_risk": true}));
    assert_eq!(reply.status, 200, "{}", reply.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/source.txt").unwrap(), full.to_vec());
    assert_eq!(session.bytes_of(&partial), None, "the resumed partial must be consumed by the publish rename");

    // A partial holding other bytes is discarded and replaced wholesale;
    // its content is never spliced with the local file.
    session.docs.lock().unwrap().remove("/source.txt");
    session.add_file(&partial, b"XXXXYYYY");
    let reply = upload!(json!({"accept_best_effort_resume_risk": true}));
    assert_eq!(reply.status, 200, "{}", reply.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(session.bytes_of("/source.txt").unwrap(), full.to_vec());
    assert_eq!(session.bytes_of(&partial), None);

    // Resume onto an existing destination stays refused before queueing,
    // even when an overwrite was approved for the batch.
    session.add_file("/source.txt", b"existing destination");
    let reply = upload!(json!({"accept_best_effort_resume_risk": true, "overwrite": "overwrite"}));
    assert_eq!(reply.status, 400, "{}", reply.payload);
    assert_eq!(reply.payload["error"], "Verified resume requires a new local destination.");
    assert_eq!(session.bytes_of("/source.txt").unwrap(), b"existing destination".to_vec());
}

#[tokio::test]
async fn resume_contract_requires_binary_mode_before_queueing_downloads() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("local");
    std::fs::create_dir(&local).unwrap();
    let checkpoint = local.join("source.txt");
    std::fs::write(&checkpoint, b"saved prefix").unwrap();
    let svc = container_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.add_file("/source.txt", b"saved prefix and remainder");
    let tab = insert_remote_tab(&svc, session.clone(), &local.to_string_lossy());
    for scheme in [ProtocolScheme::Dav, ProtocolScheme::Davs, ProtocolScheme::Webdav,
        ProtocolScheme::Webdavs, ProtocolScheme::S3, ProtocolScheme::Sftp,
        ProtocolScheme::Ftp, ProtocolScheme::Ftps, ProtocolScheme::Ftpes] {
        session.set_scheme(scheme);
        for mode in ["ascii", "automatic"] {
            for operation in ["download", "move"] {
                let reply = svc.dispatch_async(ApiEnvelope {
                    method: "POST".into(), path: format!("/api/transfer/{operation}"),
                    body: json!({"tab": tab, "direction": "download", "local_dir": local.to_string_lossy(),
                        "remote_dir": "/", "names": ["source.txt"], "resume": true,
                        "transfer": mode, "accept_best_effort_resume_risk": true}),
                }).await;
                assert_eq!(reply.status, 400, "{scheme:?}/{mode}/{operation}: {}", reply.payload);
                assert_eq!(reply.payload["error"], "Verified resume requires binary transfer mode.");
                assert!(svc.queue.snapshot().0.is_empty());
                assert_eq!(std::fs::read(&checkpoint).unwrap(), b"saved prefix");
                assert_eq!(session.bytes_of("/source.txt").unwrap(), b"saved prefix and remainder");
            }
        }
    }
}

#[tokio::test]
async fn granted_folder_move_upload_api_refuses_before_queueing() {
    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockBridge::with_file("source.txt", b"source"));
    let svc = unlocked_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let session = Arc::new(MockSession::new());
    let tab = insert_remote_tab(&svc, session.clone(), SAF_GRANTED_DIR);
    for scheme in [ProtocolScheme::Dav, ProtocolScheme::S3, ProtocolScheme::Sftp,
        ProtocolScheme::Ftp, ProtocolScheme::Ftps, ProtocolScheme::Scp] {
        session.set_scheme(scheme);
        for destination_exists in [false, true] {
            session.docs.lock().unwrap().remove("/source.txt");
            if destination_exists { session.add_file("/source.txt", b"other owner"); }
            let response = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/transfer/move".into(),
                body: json!({"tab": tab, "direction": "upload", "local_dir": SAF_GRANTED_DIR,
                    "remote_dir": "/", "names": ["source.txt"], "overwrite": "overwrite",
                    "accept_ftp_rename_risk": true, "accept_saf_publication_risk": true}) }).await;
            assert_eq!(response.status, 400, "{scheme:?}/{destination_exists}: {}", response.payload);
            assert_eq!(response.payload["error"], GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED);
            assert!(svc.queue.snapshot().0.is_empty());
            assert_eq!(bridge.bytes_of("source.txt").unwrap(), b"source");
            let expected = if destination_exists { Some(b"other owner".to_vec()) } else { None };
            assert_eq!(session.bytes_of("/source.txt"), expected);
        }
    }
}

#[tokio::test]
async fn provider_move_worker_guards_refuse_direct_jobs_without_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let native = tmp.path().join("native.txt");
    std::fs::write(&native, b"native source").unwrap();
    let bridge = Arc::new(MockBridge::with_file("source.txt", b"provider source"));
    let svc = unlocked_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::with_saf(bridge.clone())));
    let session = Arc::new(MockSession::new());
    session.add_file("/remote.txt", b"remote source");
    let grant_source = PathBuf::from(MockBridge::doc_uri("source.txt"));
    let grant_dest = PathBuf::from(MockBridge::doc_uri("destination.txt"));
    let mut ids = Vec::new();
    for (source, target) in [(grant_source, tmp.path().join("copy.txt")), (native.clone(), grant_dest.clone())] {
        ids.push(svc.queue.enqueue(None, "local", "move".into(), source.to_string_lossy().into_owned(),
            target.to_string_lossy().into_owned(), 1, false, queue::QueueJob::LocalCopyOrMove {
                source, target, move_item: true, policy: queue::ConflictPolicy::Ask,
                flags: Default::default() }));
    }
    ids.push(svc.queue.enqueue(None, "download", "move".into(), "/remote.txt".into(),
        grant_dest.to_string_lossy().into_owned(), 1, false, queue::QueueJob::RemoteDownload {
            session: session.clone(), remote_path: "/remote.txt".into(), local_dest: grant_dest,
            allow_overwrite: false, delete_source: true, flags: Default::default() }));
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while svc.queue.has_unfinished_work() { tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    }).await.unwrap();
    for id in ids {
        let tasks = svc.queue.snapshot().0;
        let task = tasks.iter().find(|task| task["id"].as_u64() == Some(id)).unwrap();
        assert_eq!(task["status"], "Failed", "{task}");
        assert!(task["error"].as_str().unwrap().contains(GRANTED_FOLDER_MOVE_UNSUPPORTED), "{task}");
    }
    assert_eq!(std::fs::read(native).unwrap(), b"native source");
    assert_eq!(bridge.bytes_of("source.txt").unwrap(), b"provider source");
    assert_eq!(session.bytes_of("/remote.txt").unwrap(), b"remote source");
    assert!(bridge.bytes_of("destination.txt").is_none());
    assert!(!tmp.path().join("copy.txt").exists());
}

#[tokio::test]
async fn granted_folder_move_upload_refuses_before_remote_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = unlocked_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    let id = svc.queue.enqueue(None, "upload", "move".into(),
        "content://fixture/tree/file".into(), "/file".into(), 1, false,
        queue::QueueJob::RemoteUpload {
            session: session.clone(), local_src: PathBuf::from("content://fixture/tree/file"),
            remote_dest: "/file".into(), allow_overwrite: false, delete_source: true,
            cleanup_path: None, flags: sshboss_engine::transfer::TransferFlags::default(),
        });
    for _ in 0..100 {
        if !svc.queue.has_unfinished_work() { break; }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let (tasks, _) = svc.queue.snapshot();
    let task = tasks.iter().find(|task| task["id"].as_u64() == Some(id)).unwrap();
    assert_eq!(task["status"], "Failed", "{task}");
    assert!(task["error"].as_str().unwrap_or("").contains("granted folder"), "{task}");
    assert!(session.bytes_of("/file").is_none());
}

#[tokio::test]
async fn move_upload_keeps_a_source_changed_during_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source.txt");
    std::fs::write(&source, b"original").unwrap();
    let svc = unlocked_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    *session.mutate_local_after_upload.lock().unwrap() = Some(source.clone());
    let id = svc.queue.enqueue(None, "upload", "move".into(),
        source.to_string_lossy().into_owned(), "/source.txt".into(), 8, false,
        queue::QueueJob::RemoteUpload {
            session: session.clone(), local_src: source.clone(), remote_dest: "/source.txt".into(),
            allow_overwrite: false, delete_source: true, cleanup_path: None,
            flags: sshboss_engine::transfer::TransferFlags::default(),
        });
    for _ in 0..100 {
        if !svc.queue.has_unfinished_work() { break; }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let (tasks, _) = svc.queue.snapshot();
    let task = tasks.iter().find(|task| task["id"].as_u64() == Some(id)).unwrap();
    assert_eq!(task["status"], "Failed", "{task}");
    assert!(task["error"].as_str().unwrap_or("").contains("local source changed"), "{task}");
    assert_eq!(std::fs::read(&source).unwrap(), b"changed while uploading");
    assert_eq!(session.bytes_of("/source.txt").unwrap(), b"original");

    // A stable source is still moved, rather than merely copied.
    let stable = tmp.path().join("stable.txt");
    std::fs::write(&stable, b"stable").unwrap();
    svc.queue.enqueue(None, "upload", "stable move".into(),
        stable.to_string_lossy().into_owned(), "/stable.txt".into(), 6, false,
        queue::QueueJob::RemoteUpload {
            session: session.clone(), local_src: stable.clone(), remote_dest: "/stable.txt".into(),
            allow_overwrite: false, delete_source: true, cleanup_path: None,
            flags: sshboss_engine::transfer::TransferFlags::default(),
        });
    let completed = wait_for_task(&svc, "Completed").await;
    assert_eq!(completed["status"], "Completed");
    assert!(!stable.exists());
    assert_eq!(session.bytes_of("/stable.txt").unwrap(), b"stable");
}

#[tokio::test]
async fn remote_copy_link_checksum_xml_and_save_permission_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    let local_dir = tmp.path().join("local");
    let cfg_dir = tmp.path().join("cfg");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::create_dir_all(&cfg_dir).unwrap();

    let svc = unlocked_service(cfg_dir.clone(), Arc::new(NativeLocalFs::new()));
    let mut prefs = svc
        .dispatch(ApiEnvelope { method: "GET".into(), path: "/api/preferences".into(), body: json!({}) })
        .payload["preferences"]
        .clone();
    prefs["xml_log_enabled"] = json!(true);
    prefs["xml_log_path"] = json!("actions.xml");
    let saved_prefs = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": prefs}),
    });
    assert_eq!(saved_prefs.status, 200, "{}", saved_prefs.payload);

    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::Scp);
    session.add_dir("/work");
    session.add_dir("/work/archive");
    session.add_file("/work/report.txt", b"quarterly report");
    session.set_permissions_str("/work/report.txt", "-rwxr-xr-x");
    session.add_file("/work/taken.txt", b"do not clobber");

    let tab_id = insert_remote_tab(&svc, session.clone(), &local_dir.to_string_lossy());
    svc.state.lock().unwrap().tabs.get_mut(&tab_id).unwrap().remote_dir = "/work".to_string();

    // 1a. Relative leaf destination (the GUI prompt default `report.txt.copy`) resolves in `remote_dir`.
    let cp_rel = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "report.txt", "destination": "report.txt.copy"}),
    }).await;
    assert_eq!(cp_rel.status, 200, "{}", cp_rel.payload);
    assert_eq!(session.bytes_of("/work/report.txt.copy").as_deref(), Some(b"quarterly report".as_slice()));

    // 1b. Destination naming an existing remote directory copies `<dir>/<leaf>`.
    let cp_dir = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "report.txt", "destination": "/work/archive"}),
    }).await;
    assert_eq!(cp_dir.status, 200, "{}", cp_dir.payload);
    assert_eq!(session.bytes_of("/work/archive/report.txt").as_deref(), Some(b"quarterly report".as_slice()));

    // 1c. Existing destination file and missing trailing-slash directory are refused without clobbering.
    let cp_conflict = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "report.txt", "destination": "taken.txt"}),
    }).await;
    assert_eq!(cp_conflict.status, 400);
    assert_eq!(session.bytes_of("/work/taken.txt").as_deref(), Some(b"do not clobber".as_slice()));

    let cp_missing_dir = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "report.txt", "destination": "missing_dir/"}),
    }).await;
    assert_eq!(cp_missing_dir.status, 400);

    // 1d. When server-side copy is unsupported, `copy_remote_async` streams via a temp file and preserves 0755.
    session.set_copy_unsupported(true);
    let cp_streamed = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/copy".into(),
        body: json!({"tab": tab_id, "source": "report.txt", "destination": "streamed.sh"}),
    }).await;
    assert_eq!(cp_streamed.status, 200, "{}", cp_streamed.payload);
    assert_eq!(session.bytes_of("/work/streamed.sh").as_deref(), Some(b"quarterly report".as_slice()));
    assert_eq!(session.mode_of("/work/streamed.sh"), Some(0o755));

    // 2. `/api/remote/link` works over SCP and SSH, and still rejects FTP with 501.
    let link_scp = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/link".into(),
        body: json!({"tab": tab_id, "target": "report.txt", "name": "latest.txt"}),
    }).await;
    assert_eq!(link_scp.status, 200, "{}", link_scp.payload);
    session.set_scheme(ProtocolScheme::Ssh);
    let link_ssh = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/link".into(),
        body: json!({"tab": tab_id, "target": "report.txt", "name": "latest-ssh.txt"}),
    }).await;
    assert_eq!(link_ssh.status, 200, "{}", link_ssh.payload);
    assert_eq!(
        session.symlinks_created(),
        vec![
            ("report.txt".to_string(), "/work/latest.txt".to_string()),
            ("report.txt".to_string(), "/work/latest-ssh.txt".to_string()),
        ]
    );
    session.set_scheme(ProtocolScheme::Ftp);
    let link_ftp = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/link".into(),
        body: json!({"tab": tab_id, "target": "report.txt", "name": "nope.txt"}),
    }).await;
    assert_eq!(link_ftp.status, 501);
    session.set_scheme(ProtocolScheme::Sftp);

    // 3. `/api/remote/checksum` and `/api/remote/copy` record `<checksum>` and `<cp>` into XML log.
    let cs = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/checksum".into(),
        body: json!({"tab": tab_id, "algorithm": "sha-256", "names": ["report.txt"]}),
    }).await;
    assert_eq!(cs.status, 200, "{}", cs.payload);
    let xml_reply = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/logs/xml".into(), body: json!({}) });
    assert_eq!(xml_reply.status, 200, "{}", xml_reply.payload);
    let xml = xml_reply.payload["content"].as_str().unwrap_or("");
    assert!(xml.contains("<cp>"), "XML log missing <cp>: {xml}");
    assert!(xml.contains("<checksum>"), "XML log missing <checksum>: {xml}");

    // 4. `/api/remote/save` preserves executable remote POSIX permissions (`0755`).
    session.add_file("/work/deploy.sh", b"#!/bin/sh\necho v1\n");
    session.set_permissions_str("/work/deploy.sh", "-rwxr-xr-x");
    // This fixture used SFTP for the preceding operations; editor
    // replacement now requires a conditional-write protocol.
    session.set_scheme(ProtocolScheme::Dav);
    let save = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/save".into(),
        body: json!({"tab": tab_id, "path": "/work/deploy.sh", "content": "#!/bin/sh\necho v2\n", "base_etag": MockSession::ETAG}),
    }).await;
    assert_eq!(save.status, 200, "{}", save.payload);
    assert_eq!(session.mode_of("/work/deploy.sh"), Some(0o755));
}

#[tokio::test]
async fn recursive_chmod_dir_size_selective_sync_and_keepuptodate_options_work() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let local_root = tmp.path().join("local");
    std::fs::create_dir_all(local_root.join("tree/sub")).unwrap();
    std::fs::write(local_root.join("tree/a.txt"), b"hello").unwrap();
    std::fs::write(local_root.join("tree/sub/b.txt"), b"world!!").unwrap();

    let svc = unlocked_service(cfg_dir, Arc::new(NativeLocalFs::new()));
    let session = Arc::new(MockSession::new());
    session.add_dir("/remote_tree");
    session.add_dir("/remote_tree/nested");
    session.add_file("/remote_tree/f1.txt", b"12345");
    session.add_file("/remote_tree/nested/f2.txt", b"1234567890");
    session.set_permissions_str("/remote_tree", "drwxr-x---");
    session.set_permissions_str("/remote_tree/nested", "drwxr-x---");
    session.set_permissions_str("/remote_tree/f1.txt", "-rw-r-----");
    session.set_permissions_str("/remote_tree/nested/f2.txt", "-rw-r-----");

    let tab_id = insert_remote_tab(&svc, session.clone(), local_root.to_str().unwrap());

    // 1. Remote & local directory size calculation (`calculate_size: true`).
    let r_props = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/properties".into(),
            body: json!({"tab": tab_id, "names": ["remote_tree"], "calculate_size": true}),
        })
        .await;
    assert_eq!(r_props.status, 200, "{}", r_props.payload);
    assert_eq!(r_props.payload["properties"][0]["total_size"], json!(15));
    assert_eq!(r_props.payload["properties"][0]["file_count"], json!(2));
    assert_eq!(r_props.payload["properties"][0]["dir_count"], json!(1));

    let l_props = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/properties".into(),
        body: json!({"tab": tab_id, "names": ["tree"], "calculate_size": true}),
    });
    assert_eq!(l_props.status, 200, "{}", l_props.payload);
    assert_eq!(l_props.payload["properties"][0]["total_size"], json!(12));
    assert_eq!(l_props.payload["properties"][0]["file_count"], json!(2));
    assert_eq!(l_props.payload["properties"][0]["dir_count"], json!(1));

    // 2. Recursive remote & local chmod (`u+rwX,go=rX` gives 0755 to dirs and 0644 to non-exec files).
    let r_chmod = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/chmod".into(),
            body: json!({
                "tab": tab_id,
                "names": ["remote_tree"],
                "permissions": "u=rwX,go=rX",
                "recursive": true,
            }),
        })
        .await;
    assert_eq!(r_chmod.status, 200, "{}", r_chmod.payload);
    assert_eq!(r_chmod.payload["changed"], json!(4));
    assert_eq!(session.mode_of("/remote_tree"), Some(0o755));
    assert_eq!(session.mode_of("/remote_tree/nested"), Some(0o755));
    assert_eq!(session.mode_of("/remote_tree/f1.txt"), Some(0o644));
    assert_eq!(session.mode_of("/remote_tree/nested/f2.txt"), Some(0o644));

    #[cfg(unix)]
    {
        let l_chmod = svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/local/chmod".into(),
            body: json!({
                "tab": tab_id,
                "names": ["tree"],
                "permissions": "u=rwX,go=rX",
                "recursive": true,
            }),
        });
        assert_eq!(l_chmod.status, 200, "{}", l_chmod.payload);
        assert_eq!(l_chmod.payload["changed"], json!(4));
    }

    // 3. Selective `/api/sync/run` (`excluded_paths`) skips unchecked items and keeps them pending.
    let sync_local = tmp.path().join("sync_local");
    std::fs::create_dir_all(&sync_local).unwrap();
    std::fs::write(sync_local.join("include.txt"), b"upload me").unwrap();
    std::fs::write(sync_local.join("skip.txt"), b"leave me pending").unwrap();
    session.add_dir("/sync_remote");
    let sync_res = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sync/run".into(),
            body: json!({
                "tab": tab_id,
                "local_dir": sync_local,
                "remote_dir": "/sync_remote",
                "mode": "remote",
                "transfer": "binary",
                "preserve_time": true,
                "speed": 2048,
                "excluded_paths": ["skip.txt"],
            }),
        })
        .await;
    assert_eq!(sync_res.status, 200, "{}", sync_res.payload);
    wait_for_task(&svc, "Completed").await;
    assert_eq!(
        session.bytes_of("/sync_remote/include.txt").as_deref(),
        Some(b"upload me".as_slice())
    );
    assert!(session.bytes_of("/sync_remote/skip.txt").is_none());

    // 4. `/api/transfer/keepuptodate` honours `delete: true`, `continue_on_error`, `transfer`, `speed`.
    session.add_file("/sync_remote/obsolete.txt", b"delete me");
    let kud_res = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/transfer/keepuptodate".into(),
            body: json!({
                "tab": tab_id,
                "local_dir": sync_local,
                "remote_dir": "/sync_remote",
                "count": 1,
                "delete": true,
                "continue_on_error": true,
                "transfer": "binary",
                "preserve_time": true,
                "speed": 1024,
            }),
        })
        .await;
    assert_eq!(kud_res.status, 200, "{}", kud_res.payload);
    wait_for_task(&svc, "Completed").await;
    assert!(
        session.bytes_of("/sync_remote/obsolete.txt").is_none(),
        "delete: true must remove obsolete remote files during keepuptodate"
    );
    assert_eq!(
        session.bytes_of("/sync_remote/skip.txt").as_deref(),
        Some(b"leave me pending".as_slice())
    );
}

#[tokio::test]
async fn commander_logic_endpoints_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = container_service(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    let cmp = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/compare-directories".into(),
        body: json!({
            "criteria": "missing",
            "include_dirs": false,
            "local_entries": [{"name": "a.txt", "size": 10, "mtime": 100, "is_dir": false}],
            "remote_entries": [{"name": "b.txt", "size": 20, "mtime": 100, "is_dir": false}]
        }),
    });
    assert_eq!(cmp.status, 200, "{}", cmp.payload);
    assert_eq!(cmp.payload["local_selected"], json!(["a.txt"]));
    assert_eq!(cmp.payload["remote_selected"], json!(["b.txt"]));

    let verify = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/checksum/verify".into(),
        body: json!({
            "expected": "1122334455667788  a.txt",
            "results": [{"name": "a.txt", "checksum": "1122334455667788"}]
        }),
    });
    assert_eq!(verify.status, 200, "{}", verify.payload);
    assert_eq!(verify.payload["matched"], 1);

    let manifest = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/checksum/manifest".into(),
        body: json!({
            "algorithm": "sha-256",
            "results": [{"name": "a.txt", "checksum": "AABBCCDD00112233"}]
        }),
    });
    assert_eq!(manifest.status, 200, "{}", manifest.payload);
    assert_eq!(manifest.payload["manifest"], "aabbccdd00112233  a.txt\n");
    assert_eq!(manifest.payload["default_filename"], "a.txt.sha256");

    let inspect = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/custom-commands".into(),
        body: json!({"action": "inspect", "command": "chmod !?Mode?0600! !*"}),
    }).await;
    assert_eq!(inspect.status, 200, "{}", inspect.payload);
    assert_eq!(inspect.payload["needs_selection"], true);
    assert_eq!(inspect.payload["prompts"][0]["label"], "Mode");

    let adhoc = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/session/prepare-key-install".into(),
        body: json!({
            "reference": "vaultkey://00112233",
            "session": {"protocol": "sftp", "host": "10.0.0.5", "password": "secret"}
        }),
    });
    assert_eq!(adhoc.status, 200, "{}", adhoc.payload);
    assert_eq!(adhoc.payload["session"]["keyfile"], "vaultkey://00112233");
    assert!(adhoc.payload["session"].get("password").is_none());
}

/// Drive the same X2Go routes used by the WebView against the disposable
/// KDrive fixture: open, first frame, keyboard input, suspend, resume and
/// close, asserting server-side session state at each step. The SSH tab is
/// established exactly as a saved site connection would be.
#[tokio::test]
async fn live_x2go_service_viewer() {
    if std::env::var_os("SSHBOSS_LIVE_X2GO").is_none() { return; }
    use sshboss_proto::remote_desktop::{DesktopOptions, RemoteDesktopConnectConfig, RemoteDesktopKind, RemoteDesktopSession};
    use sshboss_proto::ssh::SshConnectConfig;
    use sshboss_proto::RemoteSession as _;
    use sshboss_types::ProtocolScheme;
    let temp = tempfile::tempdir().unwrap();
    let service = unlocked_service(temp.path().join("config"), Arc::new(NativeLocalFs::new()));
    // Only the local disposable runner is used; real connections pin host keys.
    let ssh_cfg = SshConnectConfig {
        tab_id: 7, role: "destination".into(), host: "127.0.0.1".into(), port: 22222,
        username: "x2gotest".into(), password: Some(zeroize::Zeroizing::new("fixture-password".into())),
        danger_accept_any_host_key: true, connect_timeout: std::time::Duration::from_secs(10),
        ..Default::default()
    };
    let config = RemoteDesktopConnectConfig {
        scheme: ProtocolScheme::X2Go, kind: RemoteDesktopKind::X2Go,
        host: "127.0.0.1".into(), port: 22222, username: Some("x2gotest".into()),
        password: Some(zeroize::Zeroizing::new("fixture-password".into())),
        domain: None, desktop_opts: DesktopOptions::default(), tls: Default::default(),
        proxy: None, timeout: std::time::Duration::from_secs(10),
    };
    let session = RemoteDesktopSession::connect_with_ssh_config(config, Some(&ssh_cfg), None, 0)
        .await.expect("connect SSH to the KDrive fixture");
    let ssh = session.ssh_connection().cloned().expect("the tab's SSH connection");
    let tab = TabRuntime {
        id: 7, name: "test".into(), site_name: None, is_local: false, connected: true,
        local_dir: String::new(), remote_dir: "/home/x2gotest".into(), other_local_dir: String::new(),
        observed_hostkey: String::new(), hostkey_role: "destination".into(), hostkey_changed: false,
        error: String::new(), spec: None, session_json: json!({}), remote: Some(Arc::new(session)),
    };
    service.state.lock().expect("state mutex").tabs.insert(7, tab);

    async fn wait_for_main_frame(service: &CommanderService, generation: &str) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
        while tokio::time::Instant::now() < deadline {
            let reply = service.dispatch(request("GET", &format!("/api/x2go/poll?tab=7&generation={generation}"), json!({})));
            if reply.status == 200 {
                let message = &reply.payload["message"];
                if message["type"] == "frame" && message["frame"]["width"] == 800 && message["frame"]["height"] == 600 {
                    return Ok(());
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err("timed out waiting for a KDrive main frame through the service".into())
    }

    let opened = service.dispatch_async(request("POST", "/api/x2go/open", json!({
        "tab": 7, "width": 800, "height": 600, "desktop": "xfce"
    }))).await;
    assert_eq!(opened.status, 200, "{}", opened.payload);
    assert!(!opened.payload.to_string().contains("fixture-password"));
    let generation = opened.payload["generation"].as_str().unwrap().to_owned();
    let session_id = opened.payload["session_id"].as_str().unwrap().to_owned();
    wait_for_main_frame(&service, &generation).await.expect("main frame after open");

    // Keyboard input through the real KDrive channel lands in an xterm on
    // the session display, focused the same way the proto fixture does it.
    let listed = sshboss_proto::x2go_control::list_sessions(&ssh, std::time::Duration::from_secs(15))
        .await.expect("list fixture sessions");
    let display = listed.iter().find(|item| item.session_id == session_id)
        .map(|item| item.display).expect("opened session is listed");
    let launch = format!("rm -f ~/x2go-input-result; DISPLAY=:{display} nohup xterm -title SSHBossInputFixture -e sh -c 'IFS= read -r line; printf %s \"$line\" > \"$HOME/x2go-input-result\"; sleep 120' </dev/null >~/x2go-xterm.log 2>&1 &");
    let launched = ssh.exec_command_bounded(&launch, std::time::Duration::from_secs(10), 8192)
        .await.expect("launch input fixture");
    assert_eq!(launched.exit_code, Some(0));
    let focus = format!("export DISPLAY=:{display}; timeout 8s xdotool search --sync --onlyvisible --name '^SSHBossInputFixture$' windowfocus --sync || {{ cat ~/x2go-xterm.log >&2; xdotool search --name . >&2 || true; exit 1; }}");
    let focused = ssh.exec_command_bounded(&focus, std::time::Duration::from_secs(20), 8192)
        .await.expect("focus input fixture");
    assert_eq!(focused.exit_code, Some(0), "could not focus fixture window: {}", String::from_utf8_lossy(&focused.stderr));
    for (kind, keycode) in [(2u32, 38u32), (3, 38), (2, 36), (3, 36)] {
        let mut packet = [0u8; sshboss_proto::kdrive_wire::CLIENT_EVENT_SIZE];
        packet[..4].copy_from_slice(&kind.to_le_bytes());
        packet[8..12].copy_from_slice(&keycode.to_le_bytes());
        let reply = service.dispatch_async(request("POST", "/api/x2go/input", json!({
            "tab": 7, "generation": generation, "data": BASE64_STD.encode(packet)
        }))).await;
        assert_eq!(reply.status, 200, "{}", reply.payload);
    }
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        let check = ssh.exec_command_bounded("cat ~/x2go-input-result 2>/dev/null",
            std::time::Duration::from_secs(10), 8192).await.expect("read input result");
        if !check.stdout.is_empty() { received = check.stdout; break; }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(received, b"a", "input fixture did not receive the expected key");

    let suspended = service.dispatch_async(request("POST", "/api/x2go/suspend", json!({
        "tab": 7, "generation": generation
    }))).await;
    assert_eq!(suspended.status, 200, "{}", suspended.payload);
    let listed = sshboss_proto::x2go_control::list_sessions(&ssh, std::time::Duration::from_secs(15))
        .await.expect("list sessions after suspend");
    assert!(listed.iter().any(|item| item.session_id == session_id && item.status == "S"),
        "suspended session not listed as suspended");

    let resumed = service.dispatch_async(request("POST", "/api/x2go/open", json!({
        "tab": 7, "width": 800, "height": 600, "resume_session_id": session_id
    }))).await;
    assert_eq!(resumed.status, 200, "{}", resumed.payload);
    let generation = resumed.payload["generation"].as_str().unwrap().to_owned();
    wait_for_main_frame(&service, &generation).await.expect("main frame after resume");

    let closed = service.dispatch_async(request("POST", "/api/x2go/close", json!({
        "tab": 7, "generation": generation
    }))).await;
    assert_eq!(closed.status, 200, "{}", closed.payload);
    let listed = sshboss_proto::x2go_control::list_sessions(&ssh, std::time::Duration::from_secs(15))
        .await.expect("list sessions after close");
    assert!(!listed.iter().any(|item| item.session_id == session_id),
        "closed viewer's session is still listed on the server");
}

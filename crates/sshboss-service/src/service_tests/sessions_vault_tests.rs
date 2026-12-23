//! Session store, encrypted container, vault, backup/restore, and interchange tests.

use super::*;

#[test]
fn preferences_reject_transfer_speeds_above_service_limit() {
    let temp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let mut preferences = UserPreferences::default();
    preferences.speed = 100_000_001;
    let reply = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": preferences}),
    });
    assert_eq!(reply.status, 400);
    assert!(reply.payload["error"].as_str().unwrap().contains("100000000"));
    assert_eq!(service.state.lock().unwrap().preferences.speed, 0);

    let mut preferences = UserPreferences::default();
    preferences.resumesupport = "-4096".into();
    let reply = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": preferences}),
    });
    assert_eq!(reply.status, 400);
    assert!(reply.payload["error"].as_str().unwrap().contains("Invalid resumesupport"));
    assert!(service.state.lock().unwrap().preferences.resumesupport.is_empty());

    let mut preferences = UserPreferences::default();
    preferences.permissions = "0899".into();
    let reply = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": preferences}),
    });
    assert_eq!(reply.status, 400);
    assert!(reply.payload["error"].as_str().unwrap().contains("octal mode"));
    assert!(service.state.lock().unwrap().preferences.permissions.is_empty());
}

/// Build an explicit whole-category restore from the current review. Tests
/// that exercise individual conflict decisions should construct them directly.
fn reviewed_replace_request(service: &CommanderService, path: &str, password: &str, data: &str) -> ApiEnvelope {
    let review = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/backup/review".into(),
        body: json!({"password":password, "data_base64":data}) });
    assert_eq!(review.status, 200, "{}", review.payload);
    let mut choices = serde_json::Map::new();
    for category in review.payload["categories"].as_array().unwrap() {
        if category["included"] == true {
            choices.insert(category["name"].as_str().unwrap().into(), json!({"action":"replace"}));
        }
    }
    ApiEnvelope { method: "POST".into(), path: path.into(),
        body: json!({"password":password, "data_base64":data, "revision":review.payload["revision"], "choices":choices}) }
}

#[test]
fn desktop_container_preferences_are_locked_and_survive_restart() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let mut prefs = UserPreferences::default();
    prefs.custom_install_scripts.insert("mosh".into(), "echo unique-secret-settings".into());
    let saved = service.dispatch(request("POST", "/api/preferences", json!({"preferences":prefs})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let bytes = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!bytes.windows(b"unique-secret-settings".len()).any(|w| w == b"unique-secret-settings"));
    assert!(!config.path().join("preferences.json").exists());
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert!(service.state.lock().unwrap().preferences.custom_install_scripts.is_empty());
    let failed = service.dispatch(request("POST", "/api/preferences", json!({"preferences":prefs})));
    assert_ne!(failed.status, 200);
    assert_eq!(std::fs::read(app.path().join("sshboss.dat")).unwrap(), bytes);
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert!(service.state.lock().unwrap().preferences.custom_install_scripts.is_empty());
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    assert_eq!(service.state.lock().unwrap().preferences.custom_install_scripts.get("mosh").unwrap(), "echo unique-secret-settings");
}

#[test]
fn desktop_container_bookmarks_are_encrypted_and_locked() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let saved = service.dispatch(request("POST", "/api/bookmarks/save", json!({"side":"local", "name":"sensitive bookmark", "path":"/some/private/path"})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let bytes = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!bytes.windows(b"sensitive bookmark".len()).any(|w| w == b"sensitive bookmark"));
    assert!(!config.path().join("bookmarks.json").exists());
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert_ne!(service.dispatch(request("GET", "/api/bookmarks", json!({}))).status, 200);
    assert_ne!(service.dispatch(request("POST", "/api/bookmarks/save", json!({"side":"local", "name":"other", "path":"/tmp"}))).status, 200);
    assert_eq!(std::fs::read(app.path().join("sshboss.dat")).unwrap(), bytes);
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let bookmarks = service.dispatch(request("GET", "/api/bookmarks", json!({})));
    assert_eq!(bookmarks.status, 200, "{}", bookmarks.payload);
    assert_eq!(bookmarks.payload["bookmarks"]["local"][0]["name"], "sensitive bookmark");
}

#[test]
fn desktop_container_sync_baselines_survive_restart_and_lock() {
    use sshboss_engine::sync_planner::{SyncState, SyncStateEntry};
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let file = SyncState::state_path(config.path(), "account and paths");
    let other = SyncState::state_path(config.path(), "second account");
    let mut state = SyncState::default();
    state.update("sensitive filename".into(), SyncStateEntry { local_time: 1, remote_time: 2, size: 3 });
    state.save(&file, service.secret_vault.as_ref()).unwrap();
    state.save(&other, service.secret_vault.as_ref()).unwrap();
    assert!(!file.exists());
    assert!(!config.path().join("sync").exists());
    let bytes = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!bytes.windows(b"sensitive filename".len()).any(|w| w == b"sensitive filename"));
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert!(SyncState::load(&file, service.secret_vault.as_ref()).is_err());
    assert!(state.save(&file, service.secret_vault.as_ref()).is_err());
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    assert_eq!(SyncState::load(&file, service.secret_vault.as_ref()).unwrap().lookup("sensitive filename").unwrap().size, 3);
    assert_eq!(SyncState::load(&other, service.secret_vault.as_ref()).unwrap().lookup("sensitive filename").unwrap().remote_time, 2);
    sshboss_engine::protected_file::write(&file, &format!("sync:{}", SyncState::hash_key("account and paths")), service.secret_vault.as_ref(), b"corrupt record").unwrap();
    assert!(SyncState::load(&file, service.secret_vault.as_ref()).is_err());
}

#[tokio::test]
async fn desktop_container_sync_queue_saves_baseline_and_blocks_lock() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let local = tempfile::tempdir().unwrap();
    let remote = tempfile::tempdir().unwrap();
    std::fs::write(local.path().join("private-name.txt"), b"payload").unwrap();
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    let req = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let opened = service.create_local_tab(local.path().to_string_lossy().into_owned(), remote.path().to_string_lossy().into_owned());
    let id = opened.payload["tab"]["id"].as_u64().unwrap();
    service.queue.pause();
    let body = json!({"tab": id, "local_dir": local.path(), "remote_dir": remote.path(), "mode": "both"});
    let run = service.dispatch_async(req("/api/sync/run", body.clone())).await;
    assert_eq!(run.status, 200, "{}", run.payload);
    assert_eq!(service.dispatch(req("/api/vault/lock", json!({}))).status, 409);
    assert_eq!(service.dispatch(req("/api/cleanup", json!({"confirm":true, "ids":["sync_state"]}))).status, 409);
    service.queue.resume();
    wait_for_task(&service, "Completed").await;
    assert_eq!(std::fs::read(remote.path().join("private-name.txt")).unwrap(), b"payload");
    assert!(!config.path().join("sync").exists());
    let preview = service.dispatch_async(req("/api/sync/preview", body)).await;
    assert_eq!(preview.status, 200, "{}", preview.payload);
    let cleaned = service.dispatch(req("/api/cleanup", json!({"confirm":true, "ids":["sync_state"]})));
    assert_eq!(cleaned.status, 200, "{}", cleaned.payload);
}

#[test]
fn desktop_container_s3_checkpoint_virtual_record_is_private() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let req = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let hash = "a".repeat(64);
    let path = config.path().join(format!("s3-resume-{hash}.record"));
    let domain = format!("s3-resume:{hash}");
    assert!(service.secret_vault.write_protected_file(&path, &domain, b"private upload id").unwrap());
    assert!(!path.exists());
    let encrypted = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!encrypted.windows(b"private upload id".len()).any(|v| v == b"private upload id"));
    assert!(service.secret_vault.read_protected_file(&config.path().join("wrong.record"), &domain).is_err());
    assert_eq!(service.dispatch(req("/api/vault/lock", json!({}))).status, 200);
    assert!(service.secret_vault.remove_protected_file(&path, &domain).is_err());
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    match service.secret_vault.read_protected_file(&path, &domain).unwrap() {
        sshboss_platform::ProtectedFileRead::Plaintext(bytes) => assert_eq!(&*bytes, b"private upload id"),
        _ => panic!("missing checkpoint"),
    }
    assert!(service.secret_vault.remove_protected_file(&path, &domain).unwrap());
    assert!(matches!(service.secret_vault.read_protected_file(&path, &domain).unwrap(), sshboss_platform::ProtectedFileRead::Missing));
}

#[test]
fn desktop_container_s3_cleanup_record_is_listed_and_private() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let req = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let id = "b".repeat(32);
    let path = config.path().join("s3-conditional-cleanup").join(format!("upload-{id}.lock"));
    let domain = format!("s3-cleanup:{id}");
    assert!(service.secret_vault.write_protected_file(&path, &domain, b"private cleanup id").unwrap());
    assert_eq!(service.secret_vault.list_protected_domains(config.path(), "s3-cleanup:").unwrap().unwrap(), vec![domain.clone()]);
    assert!(!path.exists());
    let encrypted = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!encrypted.windows(b"private cleanup id".len()).any(|v| v == b"private cleanup id"));
    assert_eq!(service.dispatch(req("/api/vault/lock", json!({}))).status, 200);
    assert!(service.secret_vault.list_protected_domains(config.path(), "s3-cleanup:").is_err());
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    assert_eq!(service.secret_vault.list_protected_domains(config.path(), "s3-cleanup:").unwrap().unwrap(), vec![domain.clone()]);
    assert!(service.secret_vault.remove_protected_file(&path, &domain).unwrap());
    assert!(service.secret_vault.list_protected_domains(config.path(), "s3-cleanup:").unwrap().unwrap().is_empty());
}

#[test]
fn desktop_container_cleanup_is_atomic_and_survives_restart() {
    use sshboss_engine::sync_planner::{SyncState, SyncStateEntry};
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let req = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let saved = service.dispatch(req("POST", "/api/sessions/save", json!({"name":"site", "session":{"protocol":"sftp", "host":"example.test", "password":"secret"}})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let key = service.dispatch(req("POST", "/api/vault/keys/import", json!({"name":"fixture", "private_key":"private fixture"})));
    assert_eq!(key.status, 200, "{}", key.payload);
    let reference = key.payload["reference"].as_str().unwrap().to_owned();
    let mut prefs = UserPreferences::default();
    prefs.custom_install_scripts.insert("mosh".into(), "echo cleanup fixture".into());
    assert_eq!(service.dispatch(req("POST", "/api/preferences", json!({"preferences":prefs}))).status, 200);
    assert_eq!(service.dispatch(req("POST", "/api/bookmarks/save", json!({"side":"local", "name":"keep", "path":"/some/path"}))).status, 200);
    let path = SyncState::state_path(config.path(), "cleanup fixture");
    let mut baseline = SyncState::default();
    baseline.update("file".into(), SyncStateEntry { local_time: 1, remote_time: 2, size: 3 });
    baseline.save(&path, service.secret_vault.as_ref()).unwrap();
    let catalog = service.dispatch(req("GET", "/api/cleanup", json!({})));
    assert_eq!(catalog.status, 200, "{}", catalog.payload);
    let entries = catalog.payload["locations"].as_array().unwrap();
    assert!(!entries.iter().any(|item| item["id"] == "passwords"));
    for id in ["sessions", "preferences", "bookmarks", "sync_state"] {
        assert_eq!(entries.iter().find(|item| item["id"] == id).unwrap()["exists"], true);
    }
    let before = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    let invalid = service.dispatch(req("POST", "/api/cleanup", json!({"confirm":true, "ids":["sessions", "not-real"]})));
    assert_ne!(invalid.status, 200);
    let mixed = service.dispatch(req("POST", "/api/cleanup", json!({"confirm":true, "ids":["sessions", "shell"]})));
    assert_ne!(mixed.status, 200);
    assert_eq!(std::fs::read(app.path().join("sshboss.dat")).unwrap(), before);
    let cleaned = service.dispatch(req("POST", "/api/cleanup", json!({"confirm":true, "ids":["sessions", "preferences", "sync_state"]})));
    assert_eq!(cleaned.status, 200, "{}", cleaned.payload);
    assert!(cleaned.payload["removed"].as_array().unwrap().iter().all(|item| item["removed"] == true));
    assert!(service.state.lock().unwrap().preferences.custom_install_scripts.is_empty());
    assert!(SyncState::load(&path, service.secret_vault.as_ref()).unwrap().lookup("file").is_none());
    assert!(SessionStore::load_from_dir(config.path(), service.secret_vault.as_ref()).unwrap().sites().is_empty());
    assert!(matches!(service.secret_vault.read_vault_material(config.path(), sshboss_platform::VaultMaterialKind::SshPrivate, reference.strip_prefix("vaultkey://").unwrap()).unwrap(), sshboss_platform::VaultMaterialRead::Plaintext(_)));
    assert_eq!(service.dispatch(req("POST", "/api/vault/lock", json!({}))).status, 200);
    assert_ne!(service.dispatch(req("GET", "/api/cleanup", json!({}))).status, 200);
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    assert!(SessionStore::load_from_dir(config.path(), service.secret_vault.as_ref()).unwrap().sites().is_empty());
    assert!(service.state.lock().unwrap().preferences.custom_install_scripts.is_empty());
    let bookmarks = service.dispatch(req("GET", "/api/bookmarks", json!({})));
    assert_eq!(bookmarks.payload["bookmarks"]["local"][0]["name"], "keep");
    assert!(SyncState::load(&path, service.secret_vault.as_ref()).unwrap().lookup("file").is_none());
}

#[test]
fn desktop_container_password_change_survives_restart() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let req = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"old vault password"}))).status, 200);
    assert_eq!(service.dispatch(req("/api/sessions/save", json!({"name":"saved", "session":{"protocol":"sftp", "host":"example.test", "password":"secret"}}))).status, 200);
    let path = app.path().join("sshboss.dat");
    let before = std::fs::read(&path).unwrap();
    assert_ne!(service.dispatch(req("/api/vault/change-password", json!({"current_password":"incorrect", "new_password":"new vault password"}))).status, 200);
    assert_ne!(service.dispatch(req("/api/vault/change-password", json!({"current_password":"old vault password", "new_password":"short"}))).status, 200);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let result = service.dispatch(req("/api/vault/change-password", json!({"current_password":"old vault password", "new_password":"new vault password"})));
    assert_eq!(result.status, 200, "{}", result.payload);
    assert_ne!(std::fs::read(&path).unwrap(), before);
    assert_eq!(service.dispatch(req("/api/vault/lock", json!({}))).status, 200);
    assert_ne!(service.dispatch(req("/api/vault/unlock", json!({"password":"old vault password"}))).status, 200);
    drop(service);
    let reopened = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(reopened.dispatch(req("/api/vault/unlock", json!({"password":"new vault password"}))).status, 200);
    assert_eq!(SessionStore::load_from_dir(config.path(), reopened.secret_vault.as_ref()).unwrap().sites().len(), 1);
}

#[test]
fn desktop_container_full_backup_restores_settings_and_preserves_device_recovery() {
    use sshboss_engine::sync_planner::{SyncState, SyncStateEntry};
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let source = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(source.dispatch(request("POST", "/api/vault/unlock", json!({"password":"source vault password"}))).status, 200);
    let key = source.dispatch(request("POST", "/api/vault/keys/import", json!({"name":"test key", "private_key":"private fixture"})));
    let reference = key.payload["reference"].as_str().unwrap().to_owned();
    assert_eq!(source.dispatch(request("POST", "/api/sessions/save", json!({"name":"saved site", "session":{"protocol":"sftp", "host":"example.test", "password":"hidden session password", "keyfile":reference}}))).status, 200);
    assert_eq!(source.dispatch(request("POST", "/api/bookmarks/save", json!({"side":"local", "name":"important bookmark", "path":"/private"}))).status, 200);
    let mut prefs = UserPreferences::default();
    prefs.custom_install_scripts.insert("mosh".into(), "echo backup settings".into());
    assert_eq!(source.dispatch(request("POST", "/api/preferences", json!({"preferences":prefs}))).status, 200);
    assert_eq!(source.dispatch(request("POST", "/api/presets/save", json!({"name":"backup preset", "mask":"*.txt"}))).status, 200);
    source.write_workspace_store(&json!({"workspaces":{"saved workspace":{"tabs":[],"active":0}}})).unwrap();
    let commands = vec![json!({"name":"saved command", "command":"echo saved"})];
    sshboss_engine::custom_commands::save(config.path(), source.secret_vault.as_ref(), &commands).unwrap();
    monitor::save_settings(config.path(), source.secret_vault.as_ref(), sshboss_types::MonitorSettingsDocument::default()).unwrap();
    let source_sync = SyncState::state_path(config.path(), "source baseline");
    let mut baseline = SyncState::default();
    baseline.update("fixture".into(), SyncStateEntry { local_time: 1, remote_time: 2, size: 3 });
    baseline.save(&source_sync, source.secret_vault.as_ref()).unwrap();
    let source_cleanup_domain = format!("s3-cleanup:{}", "b".repeat(32));
    let source_cleanup_path = config.path().join("s3-conditional-cleanup").join(format!("upload-{}.lock", "b".repeat(32)));
    source.secret_vault.write_protected_file(&source_cleanup_path, &source_cleanup_domain, b"source device record").unwrap();
    let exported = source.dispatch(request("POST", "/api/backup/portable-export", json!({"password":"independent backup password"})));
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let backup = exported.payload["data_base64"].as_str().unwrap();
    let encrypted = BASE64_STD.decode(backup).unwrap();
    assert!(!encrypted.windows(b"hidden session password".len()).any(|w| w == b"hidden session password"));
    assert!(sshboss_engine::portable_backup_envelope::has_header(&encrypted));
    let second = source.dispatch(request("POST", "/api/backup/portable-export", json!({"password":"independent backup password"})));
    assert_eq!(second.status, 200, "{}", second.payload);
    let second = BASE64_STD.decode(second.payload["data_base64"].as_str().unwrap()).unwrap();
    use sshboss_engine::portable_backup_envelope::{BUILD_NAME_LEN, SALT_LEN, HEADER_LEN};
    assert_ne!(&encrypted[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN], &second[BUILD_NAME_LEN..BUILD_NAME_LEN + SALT_LEN], "fresh salt");
    assert_ne!(&encrypted[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN], &second[BUILD_NAME_LEN + SALT_LEN..HEADER_LEN], "fresh nonce");
    for offset in [0, BUILD_NAME_LEN, BUILD_NAME_LEN + SALT_LEN] {
        let mut changed = encrypted.clone();
        changed[offset] ^= 1;
        assert!(sshboss_engine::portable_backup_document::open(&changed, "independent backup password").is_err());
    }
    let target_app = tempfile::tempdir().unwrap();
    let target_config = tempfile::tempdir().unwrap();
    let target = CommanderService::desktop_application(target_config.path().into(), Arc::new(NativeLocalFs::new()), Ok(target_app.path().into()));
    assert_eq!(target.dispatch(request("POST", "/api/vault/unlock", json!({"password":"target vault password"}))).status, 200);
    assert_eq!(target.dispatch(request("POST", "/api/sessions/save", json!({"name":"old", "session":{"protocol":"sftp", "host":"old.test"}}))).status, 200);
    let target_sync = SyncState::state_path(target_config.path(), "target baseline");
    baseline.save(&target_sync, target.secret_vault.as_ref()).unwrap();
    let target_cleanup_domain = format!("s3-cleanup:{}", "c".repeat(32));
    let target_cleanup_path = target_config.path().join("s3-conditional-cleanup").join(format!("upload-{}.lock", "c".repeat(32)));
    target.secret_vault.write_protected_file(&target_cleanup_path, &target_cleanup_domain, b"target device record").unwrap();
    let before = std::fs::read(target_app.path().join("sshboss.dat")).unwrap();
    assert_eq!(std::fs::read(target_app.path().join("sshboss.dat")).unwrap(), before);
    let import = |password: &str, data: &str| request("POST", "/api/backup/commit", json!({"password":password,"data_base64":data}));
    assert_ne!(target.dispatch(import("wrong backup password", backup)).status, 200);
    assert_ne!(target.dispatch(import("independent backup password", backup)).status, 200);
    let mut tampered = encrypted.clone(); let last = tampered.len() - 1; tampered[last] ^= 1;
    assert_ne!(target.dispatch(import("independent backup password", &BASE64_STD.encode(tampered))).status, 200);
    let snapshot = sshboss_engine::portable_backup_document::open(&encrypted, "independent backup password").unwrap();
    let document = sshboss_engine::portable_backup_document::encode(&snapshot).unwrap();
    let mut forged: Value = serde_json::from_slice(&document).unwrap();
    forged["categories"]["monitor"]["settings"]["outage_threshold"] = json!(0);
    let forged_bytes = sshboss_engine::portable_backup_envelope::seal(&serde_json::to_vec(&forged).unwrap(),
        "independent backup password", sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES).unwrap();
    let forged_data = BASE64_STD.encode(forged_bytes);
    assert_ne!(target.dispatch(reviewed_replace_request(&target, "/api/backup/commit", "independent backup password", &forged_data)).status, 200);
    assert_eq!(std::fs::read(target_app.path().join("sshboss.dat")).unwrap(), before);
    target.queue.pause();
    let job = target.queue.enqueue(None, "local", "fixture".into(), "source".into(), "target".into(), 0, false,
        queue::QueueJob::LocalCopyOrMove { source: "source".into(), target: "target".into(), move_item: false, policy: queue::ConflictPolicy::Ask, flags: sshboss_engine::transfer::TransferFlags::default() });
    assert_eq!(target.dispatch(reviewed_replace_request(&target, "/api/backup/commit", "independent backup password", backup)).status, 409);
    assert_eq!(std::fs::read(target_app.path().join("sshboss.dat")).unwrap(), before);
    assert!(target.queue.cancel(job));
    // A cleanup failure survives a successful restore as a cleanup-only
    // diagnostic, without retaining the remote session across restore/lock.
    let blocker = target_config.path().join("cleanup-blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let staged = blocker.join("stage");
    let remote = Arc::new(MockSession::new());
    let weak = Arc::downgrade(&remote);
    let staged_id = target.queue.enqueue(None, "upload", "staged".into(), staged.to_string_lossy().into_owned(), "/item".into(), 0, false,
        queue::QueueJob::RemoteUpload { session: remote.clone(), local_src: staged.clone(), remote_dest: "/item".into(), allow_overwrite: false, delete_source: false, cleanup_path: Some(staged), flags: Default::default() });
    drop(remote);
    assert!(target.queue.cancel(staged_id));
    assert!(weak.upgrade().is_none(), "cleanup-only entries must release their remote session");
    let restored = target.dispatch(reviewed_replace_request(&target, "/api/backup/commit", "independent backup password", backup));
    assert_eq!(restored.status, 200, "{}", restored.payload);
    let diagnostic = target.queue.snapshot().0;
    assert_eq!(diagnostic.len(), 1);
    assert_eq!(diagnostic[0]["status"], "Cancelled");
    assert!(diagnostic[0]["cleanup_error"].as_str().unwrap().contains("cleanup-blocker"));
    assert!(!target.queue.retry(staged_id));
    let sessions = SessionStore::load_from_dir(target_config.path(), target.secret_vault.as_ref()).unwrap();
    assert_eq!(sessions.find("saved site").unwrap().password.as_deref(), Some("hidden session password"));
    assert!(sessions.find("old").is_none());
    assert!(matches!(target.secret_vault.read_vault_material(target_config.path(), sshboss_platform::VaultMaterialKind::SshPrivate, reference.strip_prefix("vaultkey://").unwrap()).unwrap(), sshboss_platform::VaultMaterialRead::Plaintext(_)));
    assert_eq!(target.state.lock().unwrap().preferences.custom_install_scripts.get("mosh").unwrap(), "echo backup settings");
    assert_eq!(target.dispatch(request("GET", "/api/bookmarks", json!({}))).payload["bookmarks"]["local"][0]["name"], "important bookmark");
    assert!(sshboss_engine::presets::TransferPresetStore::load(target_config.path(), target.secret_vault.as_ref()).unwrap().find("backup preset").is_some());
    assert!(target.read_workspace_store().unwrap()["workspaces"].get("saved workspace").is_some());
    assert_eq!(sshboss_engine::custom_commands::load(target_config.path(), target.secret_vault.as_ref()).unwrap(), commands);
    assert_eq!(monitor::load_settings(target_config.path(), target.secret_vault.as_ref()).unwrap(), sshboss_types::MonitorSettingsDocument::default());
    // Synchronization state is device-local and is not replaced by a portable document.
    assert!(SyncState::load(&target_sync, target.secret_vault.as_ref()).unwrap().lookup("fixture").is_some());
    assert!(matches!(target.secret_vault.read_protected_file(&target_cleanup_path, &target_cleanup_domain).unwrap(), sshboss_platform::ProtectedFileRead::Plaintext(_)));
    let foreign = target_config.path().join("s3-conditional-cleanup").join(format!("upload-{}.lock", "b".repeat(32)));
    assert!(matches!(target.secret_vault.read_protected_file(&foreign, &source_cleanup_domain).unwrap(), sshboss_platform::ProtectedFileRead::Missing));
    assert_eq!(target.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert_eq!(target.queue.snapshot().0.len(), 1, "lock keeps the cleanup diagnostic");
    assert!(weak.upgrade().is_none());
    std::fs::remove_file(&blocker).unwrap();
    assert!(target.queue.clear_finished().is_empty());
    assert_eq!(target.dispatch(import("independent backup password", backup, true)).status, 423);
    drop(target);
    let target = CommanderService::desktop_application(target_config.path().into(), Arc::new(NativeLocalFs::new()), Ok(target_app.path().into()));
    assert_ne!(target.dispatch(request("POST", "/api/vault/unlock", json!({"password":"source vault password"}))).status, 200);
    assert_eq!(target.dispatch(request("POST", "/api/vault/unlock", json!({"password":"target vault password"}))).status, 200);
    assert!(SessionStore::load_from_dir(target_config.path(), target.secret_vault.as_ref()).unwrap().find("saved site").is_some());
}

#[test]
fn container_service_dispatch_lifecycle_and_key_session_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let app = tempfile::tempdir().unwrap();
    let path = app.path().join("sshboss.dat");
    let service = CommanderService::desktop_application(dir.path().to_path_buf(), Arc::new(NativeLocalFs::new()), Ok(app.path().to_path_buf()));
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    assert_eq!(service.dispatch(request("GET", "/api/vault/status", json!({}))).payload["vault"], "setup_required");
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"correct password"}))).status, 200);
    let key = service.dispatch(request("POST", "/api/vault/keys/import", json!({"name":"fixture", "private_key":"private fixture"})));
    assert_eq!(key.status, 200, "{}", key.payload);
    let reference = key.payload["reference"].as_str().unwrap().to_string();
    let saved = service.dispatch(request("POST", "/api/sessions/save", json!({"name":"site", "session":{
        "protocol":"sftp", "host":"example.test", "username":"alice", "password":"hidden password", "keyfile":reference
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let blocked = service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference,"confirm":true})));
    assert_eq!(blocked.status, 409, "{}", blocked.payload);
    let full_backup = service.dispatch(request("POST", "/api/backup/portable-export", json!({"password":"long backup password"})));
    assert_eq!(full_backup.status, 200, "{}", full_backup.payload);
    let exported = service.dispatch(request("POST", "/api/backup/portable-export", json!({"selective":true, "password":"backup password"})));
    assert_eq!(exported.status, 200, "{}", exported.payload);
    assert!(!BASE64_STD.decode(exported.payload["data_base64"].as_str().unwrap()).unwrap().windows(b"private fixture".len()).any(|b| b == b"private fixture"));
    let before = std::fs::read(&path).unwrap();
    assert!(!before.windows(b"hidden password".len()).any(|b| b == b"hidden password"));
    assert!(!dir.path().join("sessions.key").exists());
    assert!(!dir.path().join("sessions.ini").exists());
    assert!(!dir.path().join("keys").exists());
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert_eq!(service.dispatch(request("GET", "/api/vault/status", json!({}))).payload["vault"], "locked");
    assert_ne!(service.dispatch(request("GET", "/api/sessions", json!({}))).status, 200);
    assert_ne!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"wrong password"}))).status, 200);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"correct password"}))).status, 200);
    let list = service.dispatch(request("GET", "/api/sessions", json!({})));
    assert_eq!(list.status, 200, "{}", list.payload);
    assert_eq!(list.payload["sessions"][0]["private_key"], reference);
    let store = SessionStore::load_from_dir(dir.path(), service.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("site").unwrap().password.as_deref(), Some("hidden password"));
}

#[tokio::test]
async fn desktop_container_console_session_survives_restart_and_rejects_tampering() {
    let config = tempfile::tempdir().unwrap();
    let app = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let key = source.path().join("client.key");
    std::fs::write(&key, b"private fixture from console").unwrap();
    let container = app.path().join("sshboss.dat");
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"correct password"}))).status, 200);
    let command = format!("savesession console sftp://alice:console-secret@example.test -privatekey=\"{}\"", key.display());
    let saved = service.dispatch_async(request("POST", "/api/command/exec", json!({"command":command}))).await;
    assert_eq!(saved.status, 200, "{}", saved.payload);
    assert_eq!(saved.payload["success"], true, "{}", saved.payload);
    let store = SessionStore::load_from_dir(config.path(), service.secret_vault.as_ref()).unwrap();
    let site = store.find("console").unwrap();
    let reference = site.private_key.as_ref().unwrap();
    assert!(reference.starts_with("vaultkey://"));
    assert_eq!(site.password.as_deref(), Some("console-secret"));
    let original = std::fs::read(&container).unwrap();
    assert!(!original.windows(b"console-secret".len()).any(|w| w == b"console-secret"));
    assert!(!original.windows(b"private fixture from console".len()).any(|w| w == b"private fixture from console"));
    assert!(!config.path().join("sessions.ini").exists());
    assert!(!config.path().join("sessions.key").exists());
    assert!(!config.path().join("keys").exists());
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("GET", "/api/vault/status", json!({}))).payload["vault"], "locked");
    assert_ne!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"wrong password"}))).status, 200);
    assert_eq!(std::fs::read(&container).unwrap(), original);
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"correct password"}))).status, 200);
    let store = SessionStore::load_from_dir(config.path(), service.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("console").unwrap().password.as_deref(), Some("console-secret"));
    drop(service);
    let mut corrupted = original.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    std::fs::write(&container, &corrupted).unwrap();
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_ne!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"correct password"}))).status, 200);
    assert_eq!(std::fs::read(&container).unwrap(), corrupted);
}

#[test]
fn desktop_container_key_session_interchange_roundtrip() {
    let app1 = tempfile::tempdir().unwrap();
    let cfg1 = tempfile::tempdir().unwrap();
    let app2 = tempfile::tempdir().unwrap();
    let cfg2 = tempfile::tempdir().unwrap();
    let source = CommanderService::desktop_application(cfg1.path().into(), Arc::new(NativeLocalFs::new()), Ok(app1.path().into()));
    let target = CommanderService::desktop_application(cfg2.path().into(), Arc::new(NativeLocalFs::new()), Ok(app2.path().into()));
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    for svc in [&source, &target] {
        let r = svc.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"})));
        assert_eq!(r.status, 200, "{}", r.payload);
    }
    let key = source.dispatch(request("POST", "/api/vault/keys/import", json!({"name":"portable key", "private_key":"private ssh material"})));
    assert_eq!(key.status, 200, "{}", key.payload);
    let preset = source.dispatch(request("POST", "/api/presets/save", json!({"name":"portable preset", "mask":"*.txt"})));
    assert_eq!(preset.status, 200, "{}", preset.payload);
    assert!(!cfg1.path().join("transfer-presets.ini").exists());
    let saved = source.dispatch(request("POST", "/api/sessions/save", json!({"name":"portable", "session":{
        "protocol":"sftp", "host":"example.test", "username":"alice", "password":"session secret", "keyfile":key.payload["reference"], "preset":"portable preset"
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let export = source.dispatch(request("POST", "/api/backup/portable-export", json!({"selective":true, "password":"interchange password", "include_vault_keys":true})));
    assert_eq!(export.status, 200, "{}", export.payload);
    let data = export.payload["data_base64"].as_str().unwrap();
    let target_path = app2.path().join("sshboss.dat");
    let before = std::fs::read(&target_path).unwrap();
    let bad = target.dispatch(request("POST", "/api/backup/commit", json!({"password":"wrong password", "data_base64":data})));
    assert_ne!(bad.status, 200);
    assert_eq!(std::fs::read(&target_path).unwrap(), before);
    let imported = target.dispatch(reviewed_replace_request(&target, "/api/backup/commit", "interchange password", data));
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let store = SessionStore::load_from_dir(cfg2.path(), target.secret_vault.as_ref()).unwrap();
    let site = store.find("portable").unwrap();
    assert_eq!(site.password.as_deref(), Some("session secret"));
    assert_eq!(site.preset, "portable preset");
    let presets = sshboss_engine::presets::TransferPresetStore::load(cfg2.path(), target.secret_vault.as_ref()).unwrap();
    assert_eq!(presets.find("portable preset").unwrap().mask, "*.txt");
    assert!(!cfg2.path().join("transfer-presets.ini").exists());
    let id = site.private_key.as_deref().unwrap().strip_prefix("vaultkey://").unwrap();
    match target.secret_vault.read_vault_material(cfg2.path(), sshboss_platform::VaultMaterialKind::SshPrivate, id).unwrap() {
        sshboss_platform::VaultMaterialRead::Plaintext(bytes) => assert_eq!(bytes.as_slice(), b"private ssh material"),
        _ => panic!("Imported SSH key is missing"),
    }
    assert!(!cfg2.path().join("sessions.ini").exists());
    assert!(!cfg2.path().join("keys").exists());
}

#[test]
fn container_session_staging_commits_atomically() {
    use sshboss_engine::container_credentials::ContainerSessionVault;
    use sshboss_platform::{ServiceSecretVault, VaultMaterialKind, VaultMaterialRead};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let key_path = dir.path().join("id_key");
    std::fs::write(&key_path, b"private ssh material").unwrap();
    let bridge = ContainerSessionVault::new_locked(dir.path(), &path).unwrap();
    bridge.unlock_or_setup(dir.path(), "test password").unwrap();
    let mut site = StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
    site.private_key = Some(key_path.to_string_lossy().into_owned());
    site.tunnel.keyfile = site.private_key.clone();
    site.extra_fields.insert("tunnel_prior_hops".into(), json!([{"host":"jump", "keyfile":key_path.to_string_lossy()}]).to_string());
    let mut staged = Vec::new();
    stage_session_ssh_keys(&mut site, &mut staged).unwrap();
    assert_eq!(staged.len(), 1);
    assert_eq!(site.private_key, site.tunnel.keyfile);
    let jump_keys = sshboss_engine::jump_keys::jump_keyfiles(&site.extra_fields["tunnel_prior_hops"]).unwrap();
    assert_eq!(Some(jump_keys[0].as_str()), site.private_key.as_deref());
    let id = staged[0].id.clone();
    let mut store = SessionStore::new();
    site.extra_fields.insert("tls_certificate_key_file".into(), "vaulttls://22222222222222222222222222222222".into());
    store.upsert(site.clone());
    let materials: Vec<_> = staged.iter().map(StagedSessionKey::as_import).collect();
    let before = std::fs::read(&path).unwrap();
    assert!(store.save_with_materials(dir.path(), &bridge, &materials).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    site.extra_fields.remove("tls_certificate_key_file");
    store.upsert(site);
    store.save_with_materials(dir.path(), &bridge, &materials).unwrap();
    let VaultMaterialRead::Plaintext(stored) = bridge.read_vault_material(dir.path(), VaultMaterialKind::SshPrivate, &id).unwrap() else { panic!("missing key") };
    assert_eq!(stored.as_slice(), b"private ssh material");
    assert!(SessionStore::load_from_dir(dir.path(), &bridge).unwrap().find("site").is_some());
    assert!(!dir.path().join("keys").exists());
    assert!(!dir.path().join("sessions.ini").exists());
}

#[test]
fn container_key_materialization_uses_container_and_cleans_stages() {
    use sshboss_engine::container_credentials::ContainerSessionVault;
    use sshboss_platform::{ServiceSecretVault, VaultMaterialImport};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let bridge = ContainerSessionVault::new_locked(dir.path(), &path).unwrap();
    bridge.unlock_or_setup(dir.path(), "test password").unwrap();
    let ssh_id = "11111111111111111111111111111111";
    let tls_id = "22222222222222222222222222222222";
    let key = VaultMaterialImport::Ssh { id: ssh_id, private: b"private SSH material", label: "key", public_key: "ssh-ed25519 public" };
    let tls = VaultMaterialImport::Tls { id: tls_id, data: b"private TLS material" };
    SessionStore::new().save_with_materials(dir.path(), &bridge, &[key, tls]).unwrap();
    let mut spec = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
    spec.session.keyfile = Some(format!("vaultkey://{ssh_id}"));
    spec.raw_fields.insert("tunnel_prior_hops".into(), json!([{"host":"jump", "keyfile":format!("vaultkey://{ssh_id}")}]).to_string());
    spec.raw_fields.insert("tls_certificate_key_file".into(), format!("vaulttls://{tls_id}"));
    let staged = materialize_vault_key_paths(&mut spec, dir.path(), &bridge).unwrap();
    let hop_keys = sshboss_engine::jump_keys::jump_keyfiles(&spec.raw_fields["tunnel_prior_hops"]).unwrap();
    let hop_path = PathBuf::from(&hop_keys[0]);
    assert_eq!(std::fs::read(&hop_path).unwrap(), b"private SSH material");
    let ssh_path = PathBuf::from(spec.session.keyfile.as_ref().unwrap());
    let pub_path = PathBuf::from(format!("{}.pub", ssh_path.display()));
    let tls_path = PathBuf::from(spec.raw_fields.get("tls_certificate_key_file").unwrap());
    assert_eq!(std::fs::read(&ssh_path).unwrap(), b"private SSH material");
    assert_eq!(std::fs::read(&pub_path).unwrap(), b"ssh-ed25519 public");
    assert_eq!(std::fs::read(&tls_path).unwrap(), b"private TLS material");
    assert!(!dir.path().join("keys").exists());
    drop(staged);
    assert!(!ssh_path.exists() && !pub_path.exists() && !tls_path.exists() && !hop_path.exists());
    let mut missing = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
    missing.session.keyfile = Some("vaultkey://ffffffffffffffffffffffffffffffff".into());
    assert!(materialize_vault_key_paths(&mut missing, dir.path(), &bridge).is_err());
    let mut missing_hop = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
    missing_hop.raw_fields.insert("tunnel_prior_hops".into(), json!([{"host":"jump", "keyfile":"vaultkey://ffffffffffffffffffffffffffffffff"}]).to_string());
    assert!(materialize_vault_key_paths(&mut missing_hop, dir.path(), &bridge).is_err(), "missing hop material must not be ignored");
    bridge.lock().unwrap();
    let mut locked = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
    locked.session.keyfile = Some(format!("vaultkey://{ssh_id}"));
    assert!(materialize_vault_key_paths(&mut locked, dir.path(), &bridge).is_err());
}

#[test]
fn pasted_url_errors_do_not_expose_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    for url in ["sftp://alice:distinct-secret@example.com:bad/", "sftp://alice:distinct-secret%@example.com/"] {
        let reply = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/session/url".into(), body: json!({"url":url}) });
        assert_eq!(reply.status, 400);
        assert!(!reply.payload.to_string().contains("distinct-secret"), "{}", reply.payload);
    }
}

#[test]
fn corrupt_bookmarks_and_workspaces_are_not_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let bookmark = tmp.path().join("bookmarks.json");
    std::fs::write(&bookmark, "{broken").unwrap();
    let reply = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/bookmarks/save".into(), body: json!({"side":"local", "name":"x", "path":"/tmp"}) });
    assert_eq!(reply.status, 500);
    assert_eq!(std::fs::read_to_string(&bookmark).unwrap(), "{broken");
    let workspace = tmp.path().join("workspaces.json");
    std::fs::write(&workspace, "{broken").unwrap();
    let reply = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/workspaces".into(), body: json!({}) });
    assert_eq!(reply.status, 500);
    assert_eq!(std::fs::read_to_string(&workspace).unwrap(), "{broken");
}

#[test]
fn saved_proxy_password_is_kept_without_exposing_it() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let mut session = json!({"protocol":"sftp", "host":"example.test", "proxy_method":"HTTP", "proxy_host":"proxy.test", "proxy_password":"secret"});
    assert_eq!(svc.dispatch(request("POST", "/api/sessions/save", json!({"name":"site", "session":session}))).status, 200);
    let list = svc.dispatch(request("GET", "/api/sessions", json!({})));
    assert_eq!(list.payload["sessions"][0]["has_proxy_password"], true);
    assert!(!list.payload.to_string().contains("secret"));
    session["proxy_password"] = json!("");
    let (spec, _) = tabs::parse_gui_session_spec(&session, Some("site"), tmp.path(), svc.secret_vault.as_ref()).unwrap();
    assert_eq!(spec.raw_fields.get("proxy_password").map(String::as_str), Some("secret"));
    session["keep_proxy_password"] = json!(true);
    assert_eq!(svc.dispatch(request("POST", "/api/sessions/save", json!({"name":"site", "session":session}))).status, 200);
    let store = SessionStore::load_from_dir(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("site").unwrap().proxy_password.as_deref(), Some("secret"));
    session["keep_proxy_password"] = json!(false);
    assert_eq!(svc.dispatch(request("POST", "/api/sessions/save", json!({"name":"site", "session":session}))).status, 200);
    let store = SessionStore::load_from_dir(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    assert!(store.find("site").unwrap().proxy_password.is_none());
}

#[test]
fn full_restore_rejects_active_queue_and_locked_vault() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let src = CommanderService::new(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst = CommanderService::new(destination.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    src.secret_vault.unlock_or_setup(source.path(), "source vault password").unwrap();
    dst.secret_vault.unlock_or_setup(destination.path(), "destination vault password").unwrap();
    let exported = src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/portable-export".into(),
        body: json!({"password": "independent backup password"}),
    });
    let encoded = exported.payload["data_base64"].as_str().unwrap().to_string();
    let restore_req = || ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/commit".into(),
        body: json!({
            "password": "independent backup password",
            "data_base64": encoded,
        }),
    };

    dst.queue.pause();
    let job_id = dst.queue.enqueue(
        None,
        "local",
        "fixture".into(),
        "source".into(),
        "target".into(),
        0,
        false,
        queue::QueueJob::LocalCopyOrMove {
            source: PathBuf::from("source"),
            target: PathBuf::from("target"),
            move_item: false,
            policy: queue::ConflictPolicy::Ask,
            flags: sshboss_engine::transfer::TransferFlags::default(),
        },
    );
    assert_eq!(dst.dispatch(restore_req()).status, 409);
    assert!(dst.queue.cancel(job_id));

    dst.secret_vault.lock().unwrap();
    assert_eq!(dst.dispatch(restore_req()).status, 423);
}

#[tokio::test]
async fn vault_unlock_waits_for_config_activity_before_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let reader = service.begin_config_activity().unwrap();
    let request = || ApiEnvelope { method: "POST".into(), path: "/api/vault/unlock?source=test".into(), body: json!({"password":"destination vault password"}) };
    assert_eq!(service.dispatch(request()).status, 503);
    let mut unlock = Box::pin(service.dispatch_async(request()));
    assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut unlock).await.is_err());
    drop(reader);
    let reply = tokio::time::timeout(std::time::Duration::from_secs(10), unlock).await.unwrap();
    assert_eq!(reply.status, 200, "{}", reply.payload);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn startup_blocks_mixed_configuration_until_vault_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    vault.unlock_or_setup(root, "destination vault password").unwrap();
    let mut sites = SessionStore::new();
    sites.upsert(StoredSite::new("original", ProtocolScheme::Sftp, "original.example"));
    sites.save_to_dir(root, &vault).unwrap();
    let mut prefs = UserPreferences::default();
    prefs.speed = 27;
    PreferencesStore::save(root, &vault, &prefs).unwrap();
    let names = ["sessions.ini", "workspaces.json", "bookmarks.json", "preferences.json", "sshhostkeys", "custom-commands.json", "monitor.json", "transfer-presets.ini", "auto-reconnect.json"];
    let mut journal = zeroize::Zeroizing::new(b"SSHBoss full restore undo journal v1\n".to_vec());
    journal.extend_from_slice(&(names.len() as u32).to_le_bytes());
    for name in names {
        journal.extend_from_slice(&(name.len() as u16).to_le_bytes());
        journal.extend_from_slice(name.as_bytes());
        match std::fs::read(root.join(name)) {
            Ok(bytes) => { journal.push(1); journal.extend_from_slice(&(bytes.len() as u64).to_le_bytes()); journal.extend_from_slice(&bytes); },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => journal.push(0),
            Err(error) => panic!("fixture: {error}"),
        }
    }
    std::fs::write(root.join(".full-restore-journal"), vault.seal_session_store(&journal).unwrap()).unwrap();
    std::fs::write(root.join("sessions.ini"), b"interrupted").unwrap();
    std::fs::write(root.join("preferences.json"), b"interrupted").unwrap();
    drop(vault);
    let service = CommanderService::new(root.to_path_buf(), Arc::new(NativeLocalFs::new()));
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    assert_eq!(service.state.lock().unwrap().preferences.speed, 0);
    assert_eq!(service.dispatch(request("GET", "/api/preferences", json!({}))).status, 503);
    assert_eq!(service.dispatch(request("GET", "/api/vault/status", json!({}))).payload["vault"], "locked");
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"wrong password"}))).status, 400);
    assert!(root.join(".full-restore-journal").exists());
    let reply = service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"destination vault password"})));
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert!(!root.join(".full-restore-journal").exists());
    assert_eq!(service.dispatch(request("GET", "/api/preferences", json!({}))).payload["preferences"]["speed"], 27);
    assert!(SessionStore::load_from_dir(root, service.secret_vault.as_ref()).unwrap().find("original").is_some());
}

#[test]
fn pending_recovery_never_creates_a_replacement_vault_key() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join(".full-restore-journal"), b"unfinished").unwrap();
    let service = CommanderService::new(temp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let reply = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/unlock".into(), body: json!({"password":"password for vault"}) });
    assert_eq!(reply.status, 503);
    assert!(!temp.path().join("sessions.key").exists());
    assert!(temp.path().join(".full-restore-journal").exists());
}

#[test]
fn full_backup_api_requires_unlocked_vault_and_explicit_restore_confirmation() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let src = CommanderService::new(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst = CommanderService::new(destination.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let password = "independent backup password";
    let export = || ApiEnvelope { method: "POST".into(), path: "/api/backup/portable-export".into(), body: json!({"password": password}) };
    assert_ne!(src.dispatch(export()).status, 200);
    src.secret_vault.unlock_or_setup(source.path(), "source vault password").unwrap();
    dst.secret_vault.unlock_or_setup(destination.path(), "destination vault password").unwrap();

    let imported_key = src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/keys/import".into(),
        body: json!({"name": "deploy_ed25519", "private_key": "fixture ssh private key"}),
    });
    assert_eq!(imported_key.status, 200);
    let key_ref = imported_key.payload["reference"].as_str().unwrap().to_string();

    assert_eq!(src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({"name": "prod", "protocol": "sftp", "host": "prod.example", "port": 22, "username": "deploy", "password": "secret-password", "private_key": key_ref}),
    }).status, 200);
    let prefs_to_save = UserPreferences {
        filemask: "*.tar.gz".into(),
        confirm_overwrite: false,
        xml_log_enabled: true,
        xml_log_path: "restored-actions.xml".into(),
        ..UserPreferences::default()
    };
    assert_eq!(src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"preferences": prefs_to_save}),
    }).status, 200);

    assert_eq!(dst.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/save".into(),
        body: json!({"name": "stale", "protocol": "sftp", "host": "stale.example", "port": 22, "username": "old"}),
    }).status, 200);

    let reply = src.dispatch(export());
    assert_eq!(reply.status, 200);
    let encoded = reply.payload["data_base64"].as_str().unwrap();
    let bytes = BASE64_STD.decode(encoded).unwrap();
    assert!(sshboss_engine::portable_backup_envelope::has_header(&bytes));
    let before = std::fs::read(destination.path().join("sessions.key")).unwrap();
    let restore = |pass: &str| ApiEnvelope { method: "POST".into(), path: "/api/backup/commit".into(), body: json!({"password": pass, "data_base64": encoded}) };
    assert_eq!(dst.dispatch(restore(password)).status, 400);
    assert_eq!(dst.dispatch(restore("incorrect backup password")).status, 400);
    assert_eq!(std::fs::read(destination.path().join("sessions.key")).unwrap(), before);

    // Staging a shell upload manifest from a separate call works alongside
    // the lifetime config lock and survives a configuration restore.
    let staged_file = destination.path().join("upload-me.txt");
    std::fs::write(&staged_file, b"hello").unwrap();
    assert_eq!(cli_actions::shell_upload(destination.path(), &[staged_file]).exit_code, 0);

    assert_eq!(dst.dispatch(reviewed_replace_request(&dst, "/api/backup/commit", password, encoded)).status, 200);
    dst.queue.note_xml_log_failure("test restored queue logging");
    assert_eq!(dst.queue.take_xml_log_failure().unwrap().0, destination.path().join("restored-actions.xml"));
    assert_eq!(std::fs::read(destination.path().join("sessions.key")).unwrap(), before);
    assert!(!sshboss_engine::backup::restore_recovery_required(destination.path()).unwrap());
    let sessions = dst.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/sessions".into(), body: json!({}) });
    assert_eq!(sessions.status, 200);
    let names: Vec<&str> = sessions.payload["sessions"].as_array().unwrap().iter().filter_map(|s| s["name"].as_str()).collect();
    assert_eq!(names, vec!["prod"]);
    let keys = dst.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/vault/keys".into(), body: json!({}) });
    assert_eq!(keys.payload["keys"][0]["reference"], key_ref);
    let prefs = dst.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/preferences".into(), body: json!({}) });
    assert_eq!(prefs.payload["preferences"]["filemask"], "*.tar.gz");
    assert_eq!(ops::list_shell_manifests(destination.path()).len(), 1);
}

// CI transfers only this encrypted backup and disposable public key to a
// runner on the other OS. No production keys or vaults are involved.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn cross_os_interchange_export_fixture() {
    let Some(output) = std::env::var_os("SSHBOSS_CROSS_EXPORT_DIR") else { return; };
    let output = PathBuf::from(output);
    std::fs::create_dir_all(&output).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let key_path = scratch.path().join("fixture-key");
    let generated = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key_path).status().unwrap();
    assert!(generated.success(), "Cannot generate disposable SSH fixture key");
    let public = std::fs::read(scratch.path().join("fixture-key.pub")).unwrap();
    std::fs::write(output.join("authorized_keys"), public).unwrap();
    std::fs::write(output.join("source-os.txt"), std::env::consts::OS).unwrap();
    let private = zeroize::Zeroizing::new(std::fs::read_to_string(&key_path).unwrap());
    let cfg = tempfile::tempdir().unwrap();
    let app = tempfile::tempdir().unwrap();
    let service = CommanderService::desktop_application(cfg.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let unlock = service.dispatch(request("/api/vault/unlock", json!({"password":"disposable local vault password"})));
    assert_eq!(unlock.status, 200, "{}", unlock.payload);
    let key = service.dispatch(request("/api/vault/keys/import", json!({"name":"cross-os fixture", "private_key":private.as_str()})));
    assert_eq!(key.status, 200, "{}", key.payload);
    let saved = service.dispatch(request("/api/sessions/save", json!({"name":"portable-cross-os", "session":{"protocol":"sftp", "host":"127.0.0.1", "port":22, "username":"testuser", "keyfile":key.payload["reference"]}})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let exported = service.dispatch(request("/api/backup/portable-export", json!({"selective":true, "password":"disposable backup password"})));
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let bytes = BASE64_STD.decode(exported.payload["data_base64"].as_str().unwrap()).unwrap();
    assert!(!bytes.windows(private.len()).any(|part| part == private.as_bytes()));
    std::fs::write(output.join("interchange.bin"), bytes).unwrap();
    let full = service.dispatch(request("/api/backup/portable-export", json!({"password":"disposable backup password"})));
    assert_eq!(full.status, 200, "{}", full.payload);
    let bytes = BASE64_STD.decode(full.payload["data_base64"].as_str().unwrap()).unwrap();
    assert!(sshboss_engine::portable_backup_envelope::has_header(&bytes));
    assert!(!bytes.windows(private.len()).any(|part| part == private.as_bytes()));
    std::fs::write(output.join("full-backup.bin"), bytes).unwrap();
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn cross_os_interchange_import_authenticates_after_restart() {
    let Some(input) = std::env::var_os("SSHBOSS_CROSS_IMPORT_DIR") else { return; };
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let input = PathBuf::from(input);
    let source_os = std::fs::read_to_string(input.join("source-os.txt")).unwrap();
    assert_ne!(source_os, std::env::consts::OS, "fixture must originate on the other OS");
    let temp = tempfile::tempdir().unwrap();
    let remote = temp.path().join("remote");
    std::fs::create_dir_all(remote.join(".ssh")).unwrap();
    std::fs::copy(input.join("authorized_keys"), remote.join(".ssh/authorized_keys")).unwrap();
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    for full in [false, true] {
        let cfg = tempfile::tempdir().unwrap();
        let app = tempfile::tempdir().unwrap();
        let make = || CommanderService::desktop_application(cfg.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
        let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
        let service = make();
        let unlock = service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"destination vault password"})));
        assert_eq!(unlock.status, 200, "{}", unlock.payload);
        let encrypted = std::fs::read(input.join(if full { "full-backup.bin" } else { "interchange.bin" })).unwrap();
        let container = app.path().join("sshboss.dat");
        let original = std::fs::read(&container).unwrap();
        let import = |password: &str, bytes: &[u8]| request("POST", if full { "/api/backup/commit" } else { "/api/backup/commit" },
            json!({"password":password, "data_base64":BASE64_STD.encode(bytes)}));
        assert_ne!(service.dispatch(import("wrong password", &encrypted)).status, 200);
        let mut damaged = encrypted.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert_ne!(service.dispatch(import("disposable backup password", &damaged)).status, 200);
        assert_eq!(std::fs::read(&container).unwrap(), original);
        let imported = service.dispatch(reviewed_replace_request(&service,
            if full { "/api/backup/commit" } else { "/api/backup/commit" },
            "disposable backup password", &BASE64_STD.encode(&encrypted)));
        assert_eq!(imported.status, 200, "full={full}: {}", imported.payload);
        // The disposable fixture server gets an ephemeral port on each runner.
        // Update only that device-local endpoint, retaining the restored key.
        let mut store = SessionStore::load_from_dir(cfg.path(), service.secret_vault.as_ref()).unwrap();
        let mut site = store.find("portable-cross-os").unwrap().clone();
        assert!(site.private_key.as_deref().is_some_and(|r| r.starts_with("vaultkey://")));
        site.port = port;
        store.upsert(site);
        store.save_to_dir(cfg.path(), service.secret_vault.as_ref()).unwrap();
        drop(service);
        let service = make();
        let unlock = service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"destination vault password"})));
        assert_eq!(unlock.status, 200, "{}", unlock.payload);
        let opened = service.dispatch_async(request("POST", "/api/tabs/open", json!({"site_name":"portable-cross-os"}))).await;
        assert_eq!(opened.status, 409, "{}", opened.payload);
        let challenge = &opened.payload["challenge"];
        let connected = service.dispatch_async(request("POST", "/api/tabs/verify", json!({"tab":challenge["tab"], "role":"destination", "fingerprint":challenge["fingerprint"], "remember":false}))).await;
        assert_eq!(connected.status, 200, "full={full}: {}", connected.payload);
        assert_eq!(connected.payload["tab"]["connected"], true);
        let id = connected.payload["tab"]["id"].as_u64().unwrap();
        let listing = service.dispatch_async(request("GET", &format!("/api/remote/list?tab={id}&path=%2F"), json!({}))).await;
        assert_eq!(listing.status, 200, "{}", listing.payload);
        service.dispatch(request("POST", "/api/tabs/close", json!({"tab":id})));
    }
}

/// Real loopback public-key authentication after interchange in both
/// directions between the desktop container and the file backend.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_sftp_restored_interchange_authenticates_across_backends() {
    if std::env::var_os("SSHBOSS_LIVE_SFTP_BACKUP").is_none() { return; }
    use std::process::Command;
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    let temp = tempfile::tempdir().unwrap();
    let remote = temp.path().join("remote");
    std::fs::create_dir_all(remote.join(".ssh")).unwrap();
    let key_path = temp.path().join("key");
    assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key_path).status().unwrap().success());
    std::fs::copy(temp.path().join("key.pub"), remote.join(".ssh/authorized_keys")).unwrap();
    let private = std::fs::read_to_string(&key_path).unwrap();
    let _server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let port = _server.port();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    for desktop_source in [true, false] {
        let source_cfg = tempfile::tempdir().unwrap();
        let source_app = tempfile::tempdir().unwrap();
        let target_cfg = tempfile::tempdir().unwrap();
        let target_app = tempfile::tempdir().unwrap();
        let make = |cfg: &Path, app: &Path, desktop: bool| {
            if desktop { CommanderService::desktop_application(cfg.into(), Arc::new(NativeLocalFs::new()), Ok(app.into())) }
            else { CommanderService::new(cfg.into(), Arc::new(NativeLocalFs::new())) }
        };
        let source = make(source_cfg.path(), source_app.path(), desktop_source);
        let target = make(target_cfg.path(), target_app.path(), !desktop_source);
        for service in [&source, &target] {
            let unlock = service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local vault password"})));
            assert_eq!(unlock.status, 200, "{}", unlock.payload);
        }
        let key = source.dispatch(request("POST", "/api/vault/keys/import", json!({"name":"test", "private_key":private})));
        assert_eq!(key.status, 200, "{}", key.payload);
        let local_folder = source_cfg.path().join("local-folder");
        std::fs::create_dir(&local_folder).unwrap();
        let saved = source.dispatch(request("POST", "/api/sessions/save", json!({"name":"portable", "session":{"protocol":"sftp", "host":"127.0.0.1", "port":port, "username":"testuser", "keyfile":key.payload["reference"], "local_dir":local_folder}})));
        assert_eq!(saved.status, 200, "{}", saved.payload);
        let backup = source.dispatch(request("POST", "/api/backup/portable-export", json!({"selective":true, "password":"backup password"})));
        assert_eq!(backup.status, 200, "{}", backup.payload);
        let imported = target.dispatch(reviewed_replace_request(&target, "/api/backup/commit", "backup password", backup.payload["data_base64"].as_str().unwrap()));
        assert_eq!(imported.status, 200, "{}", imported.payload);
        std::fs::remove_dir(&local_folder).unwrap();
        drop(target);
        let target = make(target_cfg.path(), target_app.path(), !desktop_source);
        let unlock = target.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local vault password"})));
        assert_eq!(unlock.status, 200, "{}", unlock.payload);
        let opened = target.dispatch_async(request("POST", "/api/tabs/open", json!({"site_name":"portable"}))).await;
        assert_eq!(opened.status, 409, "{}", opened.payload);
        assert!(opened.payload.get("warning").is_none(), "{}", opened.payload);
        let challenge = &opened.payload["challenge"];
        let connected = target.dispatch_async(request("POST", "/api/tabs/verify", json!({"tab":challenge["tab"], "role":"destination", "fingerprint":challenge["fingerprint"], "remember":false}))).await;
        assert_eq!(connected.status, 200, "{}", connected.payload);
        assert_eq!(connected.payload["tab"]["connected"], true);
        let id = connected.payload["tab"]["id"].as_u64().unwrap();
        let list = target.dispatch_async(request("GET", &format!("/api/remote/list?tab={id}&path=%2F"), json!({}))).await;
        assert_eq!(list.status, 200, "{}", list.payload);
        target.dispatch(request("POST", "/api/tabs/close", json!({"tab":id})));
    }
}

#[test]
fn key_session_backup_includes_unreferenced_vault_keys_and_restores_without_fake_sites() {
    let source = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    let src = CommanderService::new(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst = CommanderService::new(dest.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&src);
    unlock_for_test(&dst);
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let key = "standalone fixture private key";
    let added = src.dispatch(request("POST", "/api/vault/keys/import", json!({"name":"my spare key", "private_key":key})));
    assert_eq!(added.status, 200, "{}", added.payload);
    let reference = added.payload["reference"].as_str().unwrap();
    let id = reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX).unwrap();
    let pubkey = "ssh-ed25519 AAAATEST standalone@example";
    std::fs::write(source.path().join("keys").join(format!("{id}.pub")), pubkey).unwrap();
    let encoded = src.dispatch(request("POST", "/api/backup/portable-export", json!({"selective":true, "password":"backup password", "sessions":[], "include_vault_keys":true})));
    assert_eq!(encoded.status, 200, "{}", encoded.payload);
    let data = encoded.payload["data_base64"].as_str().unwrap();
    let sealed = BASE64_STD.decode(data).unwrap();
    assert!(!sealed.windows(key.len()).any(|window| window == key.as_bytes()));
    let scanned = dst.dispatch(request("POST", "/api/backup/review", json!({"password":"backup password", "data_base64":data})));
    assert_eq!(scanned.status, 200, "{}", scanned.payload);
    let keys = scanned.payload["categories"].as_array().unwrap().iter().find(|item| item["name"] == "ssh_keys").unwrap();
    assert_eq!(keys["items"].as_array().unwrap().len(), 1);
    let restored = dst.dispatch(reviewed_replace_request(&dst, "/api/backup/commit", "backup password", data));
    assert_eq!(restored.status, 200, "{}", restored.payload);
    let sites = SessionStore::load_from_dir(dest.path(), dst.secret_vault.as_ref()).unwrap();
    assert!(sites.sites().is_empty());
    let listed = dst.dispatch(request("GET", "/api/vault/keys", json!({})));
    assert_eq!(listed.payload["keys"].as_array().unwrap().len(), 1);
    assert_eq!(listed.payload["keys"][0]["label"], "my spare key");
    let restored_id = listed.payload["keys"][0]["reference"].as_str().unwrap().strip_prefix(LOCAL_VAULT_KEY_PREFIX).unwrap();
    let ciphertext = std::fs::read(dest.path().join("keys").join(format!("{restored_id}.key.vault"))).unwrap();
    assert_eq!(dst.secret_vault.open_local_blob(&ciphertext).unwrap().as_slice(), key.as_bytes());
    assert_eq!(std::fs::read_to_string(dest.path().join("keys").join(format!("{restored_id}.pub"))).unwrap(), pubkey);
    let reimport = dst.dispatch(reviewed_replace_request(&dst, "/api/backup/commit", "backup password", data));
    assert_eq!(reimport.status, 200, "{}", reimport.payload);
    assert_eq!(dst.dispatch(request("GET", "/api/vault/keys", json!({}))).payload["keys"].as_array().unwrap().len(), 1);
}

/// The second half of the Commander's "install a vault key on this server"
/// button: the public half is on the server by now, and what is left is
/// making a stored session use the key. That is a one-field edit on purpose.
/// The tab's own session JSON reaches the page with its secrets redacted, so
/// re-saving it through `/api/sessions/save` would wipe a stored password
/// nobody asked to remove - which is what this case pins down.
#[test]
fn a_stored_session_can_be_pointed_at_a_vault_key_without_losing_its_secrets() {
    let root = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(root.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    // Two keys, not one: the site starts on the first and is moved to the
    // second, so the answer can name what it replaced. Saving a site whose
    // keyfile is a path is no substitute - `protect_one_ssh_key` refuses a
    // path it cannot read and vault-imports one it can, so a path here would
    // test the import rather than this route.
    let import = |name: &str, key: &str| {
        let reply = svc.dispatch(request("POST", "/api/vault/keys/import",
            json!({"name": name, "private_key": key})));
        assert_eq!(reply.status, 200, "{}", reply.payload);
        reply.payload["reference"].as_str().unwrap().to_owned()
    };
    let first = import("first fixture", "first fixture private key");
    let reference = import("second fixture", "second fixture private key");
    assert_ne!(first, reference, "both fixtures landed on one vault id");
    let saved = svc.dispatch(request("POST", "/api/sessions/save", json!({
        "name": "install target",
        "session": {"protocol":"sftp", "host":"example.test", "port":22, "username":"deploy",
            "password":"stored session password", "keyfile": first,
            "key_passphrase":"stored key passphrase"}})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let loaded = |name: &str| {
        let store = SessionStore::load_from_dir(root.path(), svc.secret_vault.as_ref()).unwrap();
        store.find(name).cloned().unwrap()
    };
    assert_eq!(loaded("install target").private_key.as_deref(), Some(first.as_str()));

    let used = svc.dispatch(request("POST", "/api/vault/keys/use",
        json!({"site":"install target", "reference": reference})));
    assert_eq!(used.status, 200, "{}", used.payload);
    assert_eq!(used.payload["previous"].as_str(), Some(first.as_str()));
    let site = loaded("install target");
    assert_eq!(site.private_key.as_deref(), Some(reference.as_str()));
    // Neither secret was part of the request, and neither is gone: the route
    // writes one field and re-serializes the store around it.
    assert_eq!(site.password.as_deref(), Some("stored session password"));
    assert_eq!(site.key_passphrase.as_deref(), Some("stored key passphrase"));
    // The rewrite kept them encrypted on disk rather than leaking them into
    // the file it just wrote. An unlocked vault seals the whole store, so
    // nothing of this site is in those bytes: not the two secrets, and not
    // the vault reference either. What the file holds has to be read back
    // through the vault, which is where the reference is asserted - the
    // bytes on disk can only say that they are sealed and that they carry
    // nothing in the clear.
    let raw = std::fs::read_to_string(root.path().join("sessions.ini")).unwrap();
    assert!(raw.starts_with("SSHBOSS-SESSION-VAULT-1$"), "the rewritten store is not sealed");
    assert!(!raw.contains("stored session password"), "a sealed store carried a password in the clear");
    assert!(!raw.contains("stored key passphrase"), "a sealed store carried a passphrase in the clear");
    assert!(!raw.contains(reference.as_str()), "a sealed store carried a vault reference in the clear");
    // `private_key` is not a field the store encodes per field, so the
    // reference is in the decrypted text verbatim, while both secrets are
    // still only their ciphertext there.
    let sealed = SessionStore::read_ini_text(root.path(), svc.secret_vault.as_ref())
        .expect("the rewritten store could not be read back through the vault")
        .expect("the rewritten store read back as missing");
    let stored_reference = format!("private_key={reference}");
    assert!(sealed.contains(stored_reference.as_str()), "the rewrite lost the vault reference");
    assert!(!sealed.contains("stored session password"), "the rewrite stored the password in the clear");
    assert!(!sealed.contains("stored key passphrase"), "the rewrite stored the passphrase in the clear");

    // Installing the same key twice is one change, and the second answer says
    // it changed nothing rather than reporting a fresh edit.
    let again = svc.dispatch(request("POST", "/api/vault/keys/use",
        json!({"site":"install target", "reference": reference})));
    assert_eq!(again.status, 200, "{}", again.payload);
    assert_eq!(again.payload["unchanged"].as_bool(), Some(true));

    // A reference the vault has never held is refused instead of stored: a
    // site naming a missing key would fail at its next connection, far from
    // the click that broke it.
    let never_stored = format!("{}0123456789abcdef0123456789abcdef", LOCAL_VAULT_KEY_PREFIX);
    let unknown = svc.dispatch(request("POST", "/api/vault/keys/use",
        json!({"site":"install target", "reference": never_stored})));
    assert_eq!(unknown.status, 404, "{}", unknown.payload);
    assert_eq!(loaded("install target").private_key.as_deref(), Some(reference.as_str()));

    for bad in ["vaultkey://../../sessions.ini", "vaultkey://not-a-key-id",
                "other://0123456789abcdef0123456789abcdef", ""] {
        let refused = svc.dispatch(request("POST", "/api/vault/keys/use",
            json!({"site":"install target", "reference": bad})));
        assert_eq!(refused.status, 400, "{bad}: {}", refused.payload);
    }
    let missing_site = svc.dispatch(request("POST", "/api/vault/keys/use",
        json!({"site":"no such site", "reference": reference})));
    assert_eq!(missing_site.status, 404, "{}", missing_site.payload);
    let unnamed = svc.dispatch(request("POST", "/api/vault/keys/use", json!({"reference": reference})));
    assert_eq!(unnamed.status, 400, "{}", unnamed.payload);
    assert_eq!(loaded("install target").private_key.as_deref(), Some(reference.as_str()));
}

#[test]
fn local_vault_requires_setup_then_unlock_and_can_be_locked() {
    let root = std::env::temp_dir().join(format!("sshboss-service-vault-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let service = CommanderService::new(root.clone(), Arc::new(NativeLocalFs::new()));
    let status = |service: &CommanderService| service.dispatch(ApiEnvelope {
        method: "GET".into(), path: "/api/vault/status".into(), body: json!({}),
    });
    assert_eq!(status(&service).payload["vault"], "setup_required");
    let too_short = service.dispatch(ApiEnvelope {
        method: "POST".into(), path: "/api/vault/unlock".into(), body: json!({"password": "1234567"}),
    });
    assert_eq!(too_short.status, 400);
    let minimum_length = service.dispatch(ApiEnvelope {
        method: "POST".into(), path: "/api/vault/unlock".into(), body: json!({"password": "12345678"}),
    });
    assert_eq!(minimum_length.status, 200, "{}", minimum_length.payload);
    assert_eq!(status(&service).payload["vault"], "unlocked");
    let wrapped_key = std::fs::read(root.join("sessions.key")).unwrap();
    assert!(wrapped_key.starts_with(b"SSHBVLT1"));
    let locked = service.dispatch(ApiEnvelope {
        method: "POST".into(), path: "/api/vault/lock".into(), body: json!({}),
    });
    assert_eq!(locked.status, 200);
    assert_eq!(status(&service).payload["vault"], "locked");
    let locked_key_list = service.dispatch(ApiEnvelope {
        method: "GET".into(), path: "/api/vault/keys".into(), body: json!({}),
    });
    assert_eq!(locked_key_list.status, 423);
    let unlocked_again = service.dispatch(ApiEnvelope {
        method: "POST".into(), path: "/api/vault/unlock".into(), body: json!({"password": "12345678"}),
    });
    assert_eq!(unlocked_again.status, 200, "{}", unlocked_again.payload);
    assert_eq!(status(&service).payload["vault"], "unlocked");
    let private_key = "fixture private key contents";
    let imported = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/keys/import".into(),
        body: json!({"name": "id_ed25519", "private_key": private_key}),
    });
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let reference = imported.payload["reference"].as_str().unwrap();
    assert!(reference.starts_with("vaultkey://"));
    let key_id = reference.strip_prefix("vaultkey://").unwrap();
    let encrypted = std::fs::read(root.join("keys").join(format!("{key_id}.key.vault"))).unwrap();
    assert!(!encrypted.windows(private_key.len()).any(|window| window == private_key.as_bytes()));
    let listed = service.dispatch(ApiEnvelope {
        method: "GET".into(), path: "/api/vault/keys".into(), body: json!({}),
    });
    assert_eq!(listed.status, 200);
    assert_eq!(listed.payload["keys"][0]["reference"], reference);
    assert_eq!(listed.payload["keys"][0]["label"], "id_ed25519");
    let _ = std::fs::remove_dir_all(root);
}

/// Reopening in a fresh service tests the actual on-disk vault, not just
/// an already-unlocked in-memory key. A corrupt ciphertext must not be
/// interpreted as an empty store and overwritten by a subsequent save.
#[test]
fn saved_site_vault_reopens_and_rejects_wrong_password_and_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let body = json!({"name":"secret-site", "session":{"protocol":"sftp", "host":"private.example", "username":"alice", "password":"unique-password-value"}});
    let saved = service.dispatch(request("POST", "/api/sessions/save", body.clone()));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let encrypted = std::fs::read(tmp.path().join("sessions.ini")).unwrap();
    assert!(encrypted.starts_with(b"SSHBOSS-SESSION-VAULT-1$"));
    for secret in ["secret-site", "private.example", "unique-password-value"] {
        assert!(!encrypted.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
    assert!(std::fs::read(tmp.path().join("sessions.key")).unwrap().starts_with(b"SSHBVLT1"));
    drop(service);
    let reopened = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    assert!(SessionStore::load_from_dir(tmp.path(), reopened.secret_vault.as_ref()).is_err());
    let wrong = reopened.dispatch(request("POST", "/api/vault/unlock", json!({"password":"not the right password"})));
    assert_eq!(wrong.status, 400, "{}", wrong.payload);
    assert_eq!(std::fs::read(tmp.path().join("sessions.ini")).unwrap(), encrypted);
    unlock_for_test(&reopened);
    let store = SessionStore::load_from_dir(tmp.path(), reopened.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("secret-site").unwrap().password.as_deref(), Some("unique-password-value"));
    let listed = reopened.dispatch(request("GET", "/api/sessions", json!({})));
    assert_eq!(listed.status, 200);
    assert!(!listed.payload.to_string().contains("unique-password-value"));

    let mut tampered = encrypted.clone();
    let i = tampered.len() / 2;
    tampered[i] = if tampered[i] == b'A' { b'B' } else { b'A' };
    std::fs::write(tmp.path().join("sessions.ini"), &tampered).unwrap();
    assert!(SessionStore::load_from_dir(tmp.path(), reopened.secret_vault.as_ref()).is_err());
    let refused = reopened.dispatch(request("POST", "/api/sessions/save", body));
    assert_ne!(refused.status, 200, "{}", refused.payload);
    assert_eq!(std::fs::read(tmp.path().join("sessions.ini")).unwrap(), tampered);
}

#[test]
fn vault_encrypts_full_session_and_reconnect_state() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let mut original = SessionStore::new();
    let mut site = StoredSite::new("private-site", sshboss_types::ProtocolScheme::Sftp, "primary.example");
    site.extra_fields.insert("alt_hostname".into(), "alternate.example".into());
    site.extra_fields.insert("auto_reconnect_seconds".into(), "77".into());
    site.password = Some("secret-password".into());
    original.upsert(site.clone());
    original.save_to_dir(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    let mut intentions = auto_reconnect::Intentions::new();
    intentions.insert(site.name.clone(), auto_reconnect::Identity::of(&site));
    auto_reconnect::save(tmp.path(), svc.secret_vault.as_ref(), &intentions).unwrap();
    for path in ["sessions.ini", "auto-reconnect.json"] {
        let data = std::fs::read(tmp.path().join(path)).unwrap();
        for secret in ["private-site", "primary.example", "alternate.example", "secret-password", "auto_reconnect_seconds"] {
            assert!(!data.windows(secret.len()).any(|part| part == secret.as_bytes()));
        }
    }
    let restored = SessionStore::load_from_dir(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    let restored = restored.find("private-site").unwrap();
    assert_eq!(restored.extra_fields.get("alt_hostname").unwrap(), "alternate.example");
    assert_eq!(restored.extra_fields.get("auto_reconnect_seconds").unwrap(), "77");
    assert_eq!(restored.password.as_deref(), Some("secret-password"));
    assert_eq!(auto_reconnect::load(tmp.path(), svc.secret_vault.as_ref()).unwrap(), intentions);
    svc.secret_vault.lock().unwrap();
    assert!(SessionStore::load_from_dir(tmp.path(), svc.secret_vault.as_ref()).is_err());
    assert!(auto_reconnect::load(tmp.path(), svc.secret_vault.as_ref()).is_err());
}

#[test]
fn plaintext_stores_are_refused_and_left_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let stores: [(&str, &[u8]); 4] = [
        ("sessions.ini", b"[site]\nprotocol=sftp\nhost=example.test\n"),
        ("workspaces.json", br#"{"workspaces":{}}"#),
        ("sshhostkeys", b"example.test@22 ssh-ed25519 SHA256:fingerprint\n"),
        ("auto-reconnect.json", b"{}"),
    ];
    for (name, bytes) in stores { std::fs::write(tmp.path().join(name), bytes).unwrap(); }
    let vault = svc.secret_vault.as_ref();
    assert!(SessionStore::load_from_dir(tmp.path(), vault).is_err());
    assert!(svc.read_workspace_store().is_err());
    assert!(sshboss_engine::hostkeys::HostKeyCache::load(tmp.path(), vault).is_err());
    assert!(auto_reconnect::load(tmp.path(), vault).is_err());
    for (name, bytes) in stores { assert_eq!(std::fs::read(tmp.path().join(name)).unwrap(), bytes, "{name}"); }
}

#[test]
fn vault_protects_workspaces_and_hostkeys_and_wipes_logs_on_lock() {
    use sshboss_engine::hostkeys::HostKeyCache;
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspaces.json");
    let hostkeys = tmp.path().join("sshhostkeys");
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let direct = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/workspaces".into(), body: json!({"workspaces": {"private-workspace": {"tabs": [], "active": 0}}}) });
    assert_eq!(direct.status, 200, "{}", direct.payload);
    let mut cache = HostKeyCache::new();
    cache.upsert("private-host", 22, "ssh-ed25519", "SHA256:fingerprint").unwrap();
    cache.save(tmp.path(), svc.secret_vault.as_ref()).unwrap();
    for (path, secret) in [(&workspace, "private-workspace"), (&hostkeys, "private-host")] {
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes.windows(secret.len()).any(|part| part == secret.as_bytes()));
    }
    assert_eq!(svc.handle_get_workspaces().payload["workspaces"][0]["name"], "private-workspace");
    assert_eq!(HostKeyCache::load(tmp.path(), svc.secret_vault.as_ref()).unwrap().lookup("private-host", 22, "ssh-ed25519"), Some("SHA256:fingerprint"));
    let protected_hostkeys = std::fs::read(&hostkeys).unwrap();
    let mut tampered = protected_hostkeys.clone();
    *tampered.last_mut().unwrap() ^= 1;
    std::fs::write(&hostkeys, tampered).unwrap();
    assert!(HostKeyCache::load(tmp.path(), svc.secret_vault.as_ref()).is_err());
    std::fs::write(&hostkeys, protected_hostkeys).unwrap();
    svc.add_log("private log entry", "info");
    assert_eq!(svc.handle_vault_lock().status, 200);
    assert!(svc.handle_logs().payload["logs"].as_array().unwrap().is_empty());
    assert!(HostKeyCache::load(tmp.path(), svc.secret_vault.as_ref()).is_err());
    assert_eq!(svc.handle_get_workspaces().status, 500);
}

#[test]
fn session_save_refuses_an_unreadable_store_before_importing_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let ini = tmp.path().join("sessions.ini");
    let invalid = [0xff, 0xfe, 0x00];
    std::fs::write(&ini, invalid).unwrap();
    let source_key = tmp.path().join("private-key");
    std::fs::write(&source_key, "fixture").unwrap();
    let save = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/sessions/save".into(),
        body:json!({"name":"new", "session":{"protocol":"sftp", "host":"example.test", "keyfile":source_key.to_string_lossy(), "keep_password":true}}) });
    assert_eq!(save.status, 500, "{}", save.payload);
    assert_eq!(std::fs::read(&ini).unwrap(), invalid);
    assert!(!tmp.path().join("keys").exists());
}

#[test]
fn session_folder_deletion_keeps_same_named_site_and_other_folders() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let mut store = SessionStore::new();
    for name in ["team", "team/one", "team/nested/two", "teamwork/other"] {
        store.upsert(StoredSite::new(name, sshboss_types::ProtocolScheme::Sftp, "example.test"));
    }
    store.save_to_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let request = |body| ApiEnvelope { method:"POST".into(), path:"/api/sessions/delete".into(), body };
    let malformed = service.dispatch(request(json!({"name":"team", "folder":"true"})));
    assert_eq!(malformed.status, 400);
    let missing = service.dispatch(request(json!({"name":"missing", "folder":true})));
    assert_eq!(missing.status, 400);
    let result = service.dispatch(request(json!({"name":"team", "folder":true})));
    assert_eq!(result.status, 200, "{}", result.payload);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    assert!(store.find("team").is_some());
    assert!(store.find("teamwork/other").is_some());
    assert!(store.find("team/one").is_none());
    assert!(store.find("team/nested/two").is_none());
}

#[test]
fn session_import_scans_without_secrets_checks_source_and_saves_selected_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let path = tmp.path().join("sites.xml");
    let xml = r#"<FileZilla3><Servers><Server><Name>prod</Name><Host>example.test</Host><Protocol>1</Protocol><User>alice</User><Pass encoding="base64">c2VjcmV0</Pass></Server><Server><Name>other</Name><Host>other.test</Host><Protocol>1</Protocol></Server></Servers></FileZilla3>"#;
    std::fs::write(&path, xml).unwrap();
    let path_text = path.to_string_lossy().into_owned();
    let scan = service.dispatch(ApiEnvelope { method:"GET".into(), path:format!("/api/sessions/import?source=filezilla&path={path_text}"), body:json!({}) });
    assert_eq!(scan.status, 200, "{}", scan.payload);
    assert_eq!(scan.payload["sources"][0]["entries"].as_array().unwrap().len(), 2);
    assert!(!scan.payload.to_string().contains("secret"));
    let fingerprint = scan.payload["sources"][0]["fingerprint"].as_str().unwrap().to_string();
    let post = |fingerprint: &str, names: Value, overwrite: bool| ApiEnvelope { method:"POST".into(), path:"/api/sessions/import".into(), body:json!({"source":"filezilla", "path":path_text, "names":names, "overwrite":overwrite, "fingerprint":fingerprint}) };
    assert_eq!(service.dispatch(post("wrong", json!(["prod"]), false)).status, 409);
    assert_eq!(service.dispatch(post(&fingerprint, json!(["prod", "missing"]), false)).status, 400);
    assert!(!tmp.path().join("sessions.ini").exists());
    let imported = service.dispatch(post(&fingerprint, json!(["prod"]), false));
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("prod").unwrap().password.as_deref(), Some("secret"));
    assert!(store.find("other").is_none());
    let ini = std::fs::read_to_string(tmp.path().join("sessions.ini")).unwrap();
    assert!(!ini.contains("secret"));
    let skipped = service.dispatch(post(&fingerprint, json!(["prod"]), false));
    assert_eq!(skipped.payload["imported"].as_array().unwrap().len(), 0);
    assert_eq!(skipped.payload["skipped"].as_array().unwrap().len(), 1);
    std::fs::write(&path, xml.replace("example.test", "changed.test")).unwrap();
    assert_eq!(service.dispatch(post(&fingerprint, json!(["prod"]), true)).status, 409);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    assert_eq!(store.find("prod").unwrap().host, "example.test");
}

#[test]
fn openssh_import_skips_unsupported_patterns_and_protects_selected_private_key() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let key = tmp.path().join("identity");
    std::fs::write(&key, "private fixture").unwrap();
    let config = tmp.path().join("sshconfig");
    std::fs::write(&config, format!("Host *\n User ignored\nHost prod\n HostName example.test\n User deploy\n IdentityFile {}\n", key.display())).unwrap();
    let path = config.to_string_lossy().into_owned();
    let scan = service.dispatch(ApiEnvelope { method:"GET".into(), path:format!("/api/sessions/import?source=openssh&path={path}"), body:json!({}) });
    assert_eq!(scan.status, 200, "{}", scan.payload);
    assert_eq!(scan.payload["sources"][0]["skipped"].as_array().unwrap().len(), 1);
    let fingerprint = scan.payload["sources"][0]["fingerprint"].as_str().unwrap();
    let imported = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/sessions/import".into(), body:json!({"source":"openssh", "path":path, "names":["prod"], "fingerprint":fingerprint}) });
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let reference = store.find("prod").unwrap().private_key.as_deref().unwrap();
    assert!(reference.starts_with(LOCAL_VAULT_KEY_PREFIX));
    assert_eq!(std::fs::read_to_string(key).unwrap(), "private fixture");
}

#[test]
fn openssh_explicit_chain_import_requires_pins_before_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let config = "Host prod\n HostName target.example\n ProxyJump alice@first.example,bob@second.example\n";
    let scan = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/import".into(),
        body: json!({"source":"openssh", "file_name":"config", "content":config, "scan_only":true}) });
    assert_eq!(scan.status, 200, "{}", scan.payload);
    assert_eq!(scan.payload["sources"][0]["entries"][0]["needs_jump_hostkeys"], true);
    let fingerprint = scan.payload["sources"][0]["fingerprint"].as_str().unwrap();
    let imported = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/import".into(),
        body: json!({"source":"openssh", "file_name":"config", "content":config, "fingerprint":fingerprint, "names":["prod"]}) });
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let site = store.find("prod").unwrap();
    assert_eq!(site.tunnel.host, "second.example");
    let mut spec = sshboss_engine::url_and_raw::site_spec_from_stored(site).unwrap();
    assert!(sshboss_engine::url_and_raw::validate_ssh_gssapi_policy(&spec).is_err(), "an unverified hop must block dialing");
    let mut hops: Value = serde_json::from_str(&spec.raw_fields["tunnel_prior_hops"]).unwrap();
    hops[0]["hostkey"] = json!("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    spec.raw_fields.insert("tunnel_prior_hops".into(), hops.to_string());
    assert!(sshboss_engine::url_and_raw::validate_ssh_gssapi_policy(&spec).is_ok(), "a configured pin permits the normal host-key check");
}

#[test]
fn openssh_chain_identity_is_staged_only_for_local_config() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let key_path = tmp.path().join("jump-key");
    std::fs::write(&key_path, "test private key").unwrap();
    let config_text = format!("Host app\n ProxyJump first,second\nHost first\n IdentityFile {}\nHost second\n", key_path.display());
    let config_path = tmp.path().join("sshconfig");
    std::fs::write(&config_path, &config_text).unwrap();
    let path = config_path.to_string_lossy().into_owned();
    let scan = service.dispatch(ApiEnvelope { method:"GET".into(), path:format!("/api/sessions/import?source=openssh&path={path}"), body:json!({}) });
    assert_eq!(scan.status, 200, "{}", scan.payload);
    let fingerprint = scan.payload["sources"][0]["fingerprint"].as_str().unwrap();
    let imported = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/sessions/import".into(),
        body:json!({"source":"openssh", "path":path, "names":["app"], "fingerprint":fingerprint}) });
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let keys = sshboss_engine::jump_keys::jump_keyfiles(&store.find("app").unwrap().extra_fields["tunnel_prior_hops"]).unwrap();
    assert!(keys[0].starts_with("vaultkey://"));
    let uploaded_scan = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/sessions/import".into(),
        body:json!({"source":"openssh", "file_name":"config", "content":config_text, "scan_only":true}) });
    assert_eq!(uploaded_scan.payload["sources"][0]["entries"][0]["has_external_jump_key"], true);
    let uploaded_fp = uploaded_scan.payload["sources"][0]["fingerprint"].as_str().unwrap();
    let uploaded = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/sessions/import".into(),
        body:json!({"source":"openssh", "file_name":"config", "content":config_text, "fingerprint":uploaded_fp, "names":["app"], "overwrite":true}) });
    assert_eq!(uploaded.status, 400, "{}", uploaded.payload);
    assert!(uploaded.payload["error"].as_str().unwrap().contains("preceding jump"));
}

#[test]
fn session_import_uploaded_content_scans_imports_and_omits_external_host_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let config_text = "Host mobile-prod\n HostName prod.example.test\n User ops\n IdentityFile /nonexistent/laptop/id_ed25519\n";
    let scan = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "openssh",
            "file_name": "ssh_config",
            "content": config_text,
            "scan_only": true,
        }),
    });
    assert_eq!(scan.status, 200, "{}", scan.payload);
    assert_eq!(scan.payload["sources"][0]["path"].as_str(), Some("ssh_config"));
    assert_eq!(scan.payload["sources"][0]["entries"][0]["has_external_key"].as_bool(), Some(true));
    let fingerprint = scan.payload["sources"][0]["fingerprint"].as_str().unwrap().to_string();
    let imported = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "openssh",
            "file_name": "ssh_config",
            "content": config_text,
            "fingerprint": fingerprint,
            "names": ["mobile-prod"],
        }),
    });
    assert_eq!(imported.status, 200, "{}", imported.payload);
    assert_eq!(imported.payload["omitted_keys"], json!(["mobile-prod"]));
    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let site = store.find("mobile-prod").unwrap();
    assert_eq!(site.host, "prod.example.test");
    assert_eq!(site.username, "ops");
    assert!(site.private_key.is_none());
}

#[test]
fn session_import_supports_putty_reg_and_rclone_configs() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);

    let reg_text = "\
Windows Registry Editor Version 5.00\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Edge%20Gateway]\r\n\
\"HostName\"=\"admin@edge.example.test\"\r\n\
\"Protocol\"=\"ssh\"\r\n\
\"PortNumber\"=dword:000008ae\r\n";
    let mut utf16le = vec![0xFFu8, 0xFE];
    for unit in reg_text.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let reg_file = tmp.path().join("putty-sessions.reg");
    std::fs::write(&reg_file, &utf16le).unwrap();
    let reg_path = reg_file.to_string_lossy().into_owned();

    let scan_putty = service.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/sessions/import?source=putty&path={reg_path}"),
        body: json!({}),
    });
    assert_eq!(scan_putty.status, 200, "{}", scan_putty.payload);
    let fp_putty = scan_putty.payload["sources"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let import_putty = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "putty",
            "path": reg_path,
            "names": ["Edge Gateway"],
            "fingerprint": fp_putty,
        }),
    });
    assert_eq!(import_putty.status, 200, "{}", import_putty.payload);

    let rclone_text = "\
[docs-davs]\n\
type = webdav\n\
url = https://dav.example.test:8443/files\n\
user = alice\n";
    let scan_rclone = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "rclone",
            "file_name": "rclone.conf",
            "content": rclone_text,
            "scan_only": true,
        }),
    });
    assert_eq!(scan_rclone.status, 200, "{}", scan_rclone.payload);
    let fp_rclone = scan_rclone.payload["sources"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let import_rclone = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "rclone",
            "file_name": "rclone.conf",
            "content": rclone_text,
            "fingerprint": fp_rclone,
            "names": ["docs-davs"],
        }),
    });
    assert_eq!(import_rclone.status, 200, "{}", import_rclone.payload);

    let store = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let edge = store.find("Edge Gateway").unwrap();
    assert_eq!(edge.host, "edge.example.test");
    assert_eq!(edge.port, 2222);
    assert_eq!(edge.username, "admin");
    let dav = store.find("docs-davs").unwrap();
    assert_eq!(dav.host, "dav.example.test");
    assert_eq!(dav.port, 8443);
    assert_eq!(dav.remote_directory, "/files");

    let ini_text = "\
[Sessions\\Bastion%20App]\n\
FSProtocol=0\n\
HostName=app.internal.test\n\
PortNumber=2202\n\
UserName=deploy\n\
PasswordPlain=my%20secret\n\
RemoteDirectory=/srv/app\n\
Tunnel=1\n\
TunnelHostName=jump.example.test\n\
TunnelPortNumber=2222\n\
TunnelUserName=jumpuser\n";
    let scan_ini = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "ini",
            "file_name": "sessions.ini",
            "content": ini_text,
            "scan_only": true,
        }),
    });
    assert_eq!(scan_ini.status, 200, "{}", scan_ini.payload);
    let fp_ini = scan_ini.payload["sources"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let import_ini = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "ini",
            "file_name": "sessions.ini",
            "content": ini_text,
            "fingerprint": fp_ini,
            "names": ["Bastion App"],
        }),
    });
    assert_eq!(import_ini.status, 200, "{}", import_ini.payload);

    let store2 = SessionStore::load_from_dir(tmp.path(), service.secret_vault.as_ref()).unwrap();
    let ini_site = store2.find("Bastion App").unwrap();
    assert_eq!(ini_site.host, "app.internal.test");
    assert_eq!(ini_site.port, 2202);
    assert_eq!(ini_site.username, "deploy");
    assert_eq!(ini_site.remote_directory, "/srv/app");
    assert!(ini_site.tunnel.enabled);
    assert_eq!((ini_site.tunnel.host.as_str(), ini_site.tunnel.port), ("jump.example.test", 2222));
}

#[test]
fn vault_key_deletion_requires_unlock_and_confirmation_and_keeps_saved_sites() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let imported = service.dispatch(request("POST", "/api/vault/keys/import", json!({"name":"old.ppk", "private_key":"test-only key"})));
    assert_eq!(imported.status, 200);
    let reference = imported.payload["reference"].as_str().unwrap().to_string();
    let id = reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX).unwrap();
    let dir = tmp.path().join("keys");
    let key = dir.join(format!("{id}.key.vault"));
    let label = dir.join(format!("{id}.label"));
    let public = dir.join(format!("{id}.pub"));
    std::fs::write(&public, "test public metadata").unwrap();
    let saved = service.dispatch(request("POST", "/api/sessions/save", json!({"name":"uses-key", "session": {
        "protocol":"sftp", "host":"example.test", "username":"user", "keyfile":reference
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let no_confirm = service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference})));
    assert_eq!(no_confirm.status, 400);
    for bad in ["vaultkey://../../sessions.ini", "vaultkey://0123456789abcdef0123456789abcde/", "other://0123456789abcdef0123456789abcdef"] {
        assert_eq!(service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":bad,"confirm":true}))).status, 400);
    }
    assert!(key.exists() && label.exists() && public.exists());
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert_eq!(service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference,"confirm":true}))).status, 423);
    assert!(key.exists());
    unlock_for_test(&service);
    let blocked = service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference,"confirm":true})));
    assert_eq!(blocked.status, 409, "{}", blocked.payload);
    assert!(blocked.payload["error"].as_str().unwrap().contains("uses-key"));
    assert!(key.exists() && label.exists() && public.exists());
    let sessions = service.dispatch(request("GET", "/api/sessions", json!({})));
    assert_eq!(sessions.payload["sessions"][0]["private_key"], reference);
    assert_eq!(service.dispatch(request("POST", "/api/sessions/delete", json!({"name":"uses-key"}))).status, 200);
    let hops = json!([{"host":"first.example", "port":22, "username":"alice", "hostkey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "keyfile":reference}]).to_string();
    let saved = service.dispatch(request("POST", "/api/sessions/save", json!({"name":"uses-hop-key", "session": {
        "protocol":"sftp", "host":"example.test", "username":"user", "tunnel_enabled":true,
        "tunnel_host":"last.example", "tunnel_prior_hops":hops
    }})));
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let blocked = service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference,"confirm":true})));
    assert_eq!(blocked.status, 409, "{}", blocked.payload);
    assert!(blocked.payload["error"].as_str().unwrap().contains("uses-hop-key"));
    assert_eq!(service.dispatch(request("POST", "/api/sessions/delete", json!({"name":"uses-hop-key"}))).status, 200);
    let deleted = service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference,"confirm":true})));
    assert_eq!(deleted.status, 200, "{}", deleted.payload);
    assert!(!key.exists() && !label.exists() && !public.exists());
    assert_eq!(service.dispatch(request("POST", "/api/vault/keys/delete", json!({"reference":reference,"confirm":true}))).status, 404);
    let listed = service.dispatch(request("GET", "/api/vault/keys", json!({})));
    assert!(listed.payload["keys"].as_array().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn both_backup_formats_reject_symlinked_vault_key_metadata() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let imported = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/keys/import".into(), body: json!({"name": "fixture", "private_key": "fixture private key"}) });
    assert_eq!(imported.status, 200);
    let id = imported.payload["reference"].as_str().unwrap().strip_prefix(LOCAL_VAULT_KEY_PREFIX).unwrap();
    let dir = tmp.path().join("keys");
    let target = tmp.path().join("outside");
    std::fs::write(&target, "outside value").unwrap();
    let public = dir.join(format!("{id}.pub"));
    let label = dir.join(format!("{id}.label"));
    let export = |selective: bool| service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/backup/portable-export".into(), body: json!({"password": "backup-password", "selective": selective, "include_vault_keys": true}) });
    assert_eq!(export(true).status, 200);
    assert_eq!(export(false).status, 200);
    symlink(&target, &public).unwrap();
    assert_ne!(export(true).status, 200);
    assert_ne!(export(false).status, 200);
    std::fs::remove_file(&public).unwrap();
    std::fs::remove_file(&label).unwrap();
    symlink(&target, &label).unwrap();
    assert_ne!(export(true).status, 200);
    assert_ne!(export(false).status, 200);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "outside value");
}

#[test]
fn vault_key_deletion_reports_partial_metadata_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let imported = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/vault/keys/import".into(), body:json!({"private_key":"fixture"}) });
    let reference = imported.payload["reference"].as_str().unwrap();
    let id = reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX).unwrap();
    std::fs::create_dir(tmp.path().join("keys").join(format!("{id}.pub"))).unwrap();
    let deleted = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/vault/keys/delete".into(), body:json!({"reference":reference,"confirm":true}) });
    assert_eq!(deleted.status, 500);
    assert_eq!(deleted.payload["deleted"], true);
    assert!(!tmp.path().join("keys").join(format!("{id}.key.vault")).exists());
}

#[cfg(unix)]
#[test]
fn vault_key_deletion_rejects_symlinks() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let keys = tmp.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let target = tmp.path().join("untouched");
    std::fs::write(&target, "untouched").unwrap();
    let id = "0123456789abcdef0123456789abcdef";
    symlink(&target, keys.join(format!("{id}.key.vault"))).unwrap();
    let result = service.dispatch(ApiEnvelope { method:"POST".into(), path:"/api/vault/keys/delete".into(), body:json!({"reference":format!("vaultkey://{id}"),"confirm":true}) });
    assert_eq!(result.status, 400);
    assert_eq!(std::fs::read_to_string(target).unwrap(), "untouched");
}

#[test]
fn service_dispatches_status_roots_sessions_and_importers() {
    let tmp = std::env::temp_dir().join(format!("sshboss-svc-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let svc = CommanderService::new(tmp.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let roots_reply = svc.dispatch(ApiEnvelope { method: "GET".to_string(), path: "/api/local/roots".to_string(), body: json!({}) });
    assert_eq!(roots_reply.status, 200);
    assert!(!roots_reply.payload["roots"].as_array().unwrap().is_empty());
    let save_reply = svc.dispatch(ApiEnvelope { method: "POST".to_string(), path: "/api/sessions/save".to_string(), body: serde_json::to_value(SessionConfig { name: "prod/web".to_string(), protocol: ProtocolScheme::Sftp, host: "10.0.0.8".to_string(), port: 22, username: "deploy".to_string(), password: Some("vault-secret".to_string()), keyfile: None, hostkey: "SHA256:xyz".to_string(), initial_dir: "/srv/www".to_string(), local_dir: String::new(), tunnel: None }).unwrap() });
    assert_eq!(save_reply.status, 200);
    assert!(tmp.join("sessions.key").exists());
    let stored_sessions = std::fs::read_to_string(tmp.join("sessions.ini")).unwrap();
    assert!(!stored_sessions.contains("vault-secret"), "saved passwords must be encrypted at rest");
    let list_reply = svc.dispatch(ApiEnvelope { method: "GET".to_string(), path: "/api/sessions".to_string(), body: json!({}) });
    assert_eq!(list_reply.status, 200);
    assert_eq!(list_reply.payload["sessions"][0]["name"], "prod/web");
    assert_eq!(list_reply.payload["sessions"][0]["has_password"], true);
    assert_eq!(list_reply.payload["folders"][0], "prod");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn vault_ssh_key_import_rejects_public_keys_and_deduplicates_private_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let service = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);

    for public_sample in [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti user@host\n",
        "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"ed25519\"\nAAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti\n---- END SSH2 PUBLIC KEY ----\n",
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n",
    ] {
        let rejected = service.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/vault/keys/import".into(),
            body: json!({"name": "id_ed25519.pub", "private_key": public_sample}),
        });
        assert_eq!(rejected.status, 400, "{}", rejected.payload);
        assert!(
            rejected.payload["error"].as_str().unwrap_or("").contains("not a public key"),
            "{}",
            rejected.payload
        );
    }

    let first = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/keys/import".into(),
        body: json!({"name": "work-ed25519", "private_key": "shared-private-key-material"}),
    });
    assert_eq!(first.status, 200, "{}", first.payload);
    let first_ref = first.payload["reference"].as_str().unwrap().to_string();

    let duplicate = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/keys/import".into(),
        body: json!({"name": "duplicate-upload", "private_key": "shared-private-key-material"}),
    });
    assert_eq!(duplicate.status, 200, "{}", duplicate.payload);
    assert_eq!(duplicate.payload["reference"], first_ref);
    assert_eq!(duplicate.payload["deduplicated"], true);
    assert_eq!(duplicate.payload["label"], "work-ed25519");

    let listed = service.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/vault/keys".into(),
        body: json!({}),
    });
    assert_eq!(listed.payload["keys"].as_array().unwrap().len(), 1);
}

#[test]
fn key_session_backup_supports_standalone_vault_keys_fingerprint_and_deduplicated_replace() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let src = CommanderService::new(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst = CommanderService::new(destination.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&src);
    unlock_for_test(&dst);

    let session_key = src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/keys/import".into(),
        body: json!({"name": "prod-deploy-key", "private_key": "prod-private-key-bytes"}),
    });
    assert_eq!(session_key.status, 200);
    let session_key_ref = session_key.payload["reference"].as_str().unwrap().to_string();

    assert_eq!(
        src.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/sessions/save".into(),
            body: json!({
                "name": "prod",
                "protocol": "sftp",
                "host": "prod.example.test",
                "port": 22,
                "username": "deploy",
                "private_key": session_key_ref,
            }),
        })
        .status,
        200
    );

    let exported = src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/portable-export".into(),
        body: json!({
            "selective": true,
            "password": "backup-password",
            "sessions": ["prod"],
        }),
    });
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let exported_b64 = exported.payload["data_base64"].as_str().unwrap().to_string();

    let scanned = dst.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/review".into(),
        body: json!({"password": "backup-password", "data_base64": exported_b64}),
    });
    assert_eq!(scanned.status, 200, "{}", scanned.payload);
    let session_category = scanned.payload["categories"].as_array().unwrap().iter().find(|category| category["name"] == "sessions").unwrap();
    assert_eq!(session_category["items"].as_array().unwrap().len(), 1);
    assert_eq!(scanned.payload["revision"].as_str().unwrap().len(), 64);

    // A stale review token must never publish the backup.
    let mut bad = reviewed_replace_request(&dst, "/api/backup/commit", "backup-password", &exported_b64);
    bad.body["revision"] = json!("0".repeat(64));
    let bad_fp = dst.dispatch(bad);
    assert_eq!(bad_fp.status, 409, "{}", bad_fp.payload);

    // Repeated reviewed replacements preserve the managed key identity.
    for _ in 0..2 {
        let res = dst.dispatch(reviewed_replace_request(&dst, "/api/backup/commit", "backup-password", &exported_b64));
        assert_eq!(res.status, 200, "{}", res.payload);
    }
    let dst_keys = dst.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/vault/keys".into(), body: json!({}) });
    assert_eq!(dst_keys.payload["keys"].as_array().unwrap().len(), 1);
    assert_eq!(dst_keys.payload["keys"][0]["label"], "prod-deploy-key");
}

#[tokio::test]
async fn presets_encodings_xml_logs_and_openssh_proxy_import_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    let svc = CommanderService::new(cfg.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // 1. /api/status exposes gssapi_available and supported_encodings.
    let st = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/status".into(),
        body: json!({}),
    });
    assert_eq!(st.status, 200);
    assert!(st.payload.get("gssapi_available").and_then(Value::as_bool).is_some());
    assert!(st.payload["supported_encodings"].as_array().unwrap().iter().any(|v| v == "windows-1252"));
    assert_eq!(st.payload["protocol_default_ports"]["sftp"], 22);
    assert_eq!(st.payload["protocol_default_ports"]["ftps"], 990);
    assert_eq!(st.payload["protocol_default_ports"]["dav"], 80);
    assert_eq!(st.payload["protocol_default_ports"]["webdav"], 443);
    assert_eq!(st.payload["protocol_default_ports"]["rdp"], 3389);

    // 2. /api/presets CRUD round-trips into transfer-presets.ini.
    let save_p = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/presets/save".into(),
        body: json!({
            "name": "TextLogs",
            "transfer": "ascii",
            "preserve_time": "on",
            "newer_only": true,
            "speed": 512,
            "mask": "*.log",
        }),
    });
    assert_eq!(save_p.status, 200, "{}", save_p.payload);
    let list_p = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/presets".into(),
        body: json!({}),
    });
    assert_eq!(list_p.status, 200);
    assert_eq!(list_p.payload["presets"][0]["name"], "TextLogs");
    assert_eq!(list_p.payload["presets"][0]["transfer"], "ascii");
    let del_p = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/presets/delete".into(),
        body: json!({"name": "TextLogs"}),
    });
    assert_eq!(del_p.status, 200);

    // 3. Non-UTF-8 local edit/save (ISO-8859-1 + CRLF) and UTF-16LE round-trip.
    let latin_file = work.join("latin.txt");
    std::fs::write(&latin_file, b"caf\xe9\r\nline2\r\n").unwrap();
    let open_tab = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/local".into(),
        body: json!({"local_dir": work.to_string_lossy(), "remote_dir": work.to_string_lossy()}),
    });
    let tab_id = open_tab.payload["tab"]["id"].as_u64().unwrap();
    let read_latin = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/local/edit?tab={tab_id}&path=latin.txt&encoding=iso-8859-1"),
        body: json!({}),
    });
    assert_eq!(read_latin.status, 200, "{}", read_latin.payload);
    assert_eq!(read_latin.payload["content"], "caf\u{00e9}\r\nline2\r\n");
    assert_eq!(read_latin.payload["info"]["encoding"], "iso-8859-1");
    assert_eq!(read_latin.payload["info"]["eol"], "crlf");
    let save_latin = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/save".into(),
        body: json!({
            "tab": tab_id,
            "path": "latin.txt",
            "content": "na\u{00ef}ve\nsecond\n",
            "encoding": "iso-8859-1",
            "eol": "crlf",
        }),
    });
    assert_eq!(save_latin.status, 200, "{}", save_latin.payload);
    assert_eq!(std::fs::read(&latin_file).unwrap(), b"na\xefve\r\nsecond\r\n");

    // Local search with non-UTF-8 encoding finds ISO-8859-1 content.
    let search_latin = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/search".into(),
            body: json!({
                "tab": tab_id,
                "pattern": "*.txt",
                "search_contents": true,
                "content_query": "na\u{00ef}ve",
                "encoding": "iso-8859-1",
            }),
        })
        .await;
    assert_eq!(search_latin.status, 200, "{}", search_latin.payload);
    assert_eq!(search_latin.payload["matches"].as_array().unwrap().len(), 1);

    // 4. XML action log preference validation and /api/logs/xml.
    let base_prefs = svc
        .dispatch(ApiEnvelope {
            method: "GET".into(),
            path: "/api/preferences".into(),
            body: json!({}),
        })
        .payload["preferences"]
        .clone();
    let mut bad_prefs = base_prefs.clone();
    bad_prefs["xml_log_enabled"] = json!(true);
    bad_prefs["xml_log_path"] = json!("../escape.xml");
    let bad_xml_pref = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": bad_prefs}),
    });
    assert_eq!(bad_xml_pref.status, 400);
    assert!(bad_xml_pref.payload["error"].as_str().unwrap_or("").contains(".."));
    let mut ok_prefs = base_prefs;
    ok_prefs["xml_log_enabled"] = json!(true);
    ok_prefs["xml_log_path"] = json!("actions.xml");
    let ok_xml_pref = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/preferences".into(),
        body: json!({"action": "save", "preferences": ok_prefs}),
    });
    assert_eq!(ok_xml_pref.status, 200, "{}", ok_xml_pref.payload);
    svc.record_gui_xml_action("unit-test", |logger| {
        logger.record_mkdir("/srv/releases", Ok(()));
    });
    let xml_reply = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/logs/xml".into(),
        body: json!({}),
    });
    assert_eq!(xml_reply.status, 200);
    assert_eq!(xml_reply.payload["exists"], true);
    let xml_text = xml_reply.payload["content"].as_str().unwrap();
    assert!(xml_text.contains("<mkdir>") && xml_text.contains("</session>"), "{xml_text}");

    // 5. OpenSSH import persists supported jump and command routes separately.
    // A host with both directives is intentionally skipped as order is ambiguous.
    let ssh_cfg_path = tmp.path().join("ssh_config_import");
    std::fs::write(
        &ssh_cfg_path,
        "Host jump\n  HostName 198.51.100.10\n  User bastion\n  Port 2202\n\nHost internal\n  HostName 10.20.30.40\n  User ubuntu\n  ProxyJump jump\n\nHost via-command\n  HostName 10.20.30.40\n  ProxyCommand ssh -W %h:%p proxy.example\n\nHost ambiguous\n  ProxyJump jump\n  ProxyCommand ssh -W %h:%p proxy.example\n",
    )
    .unwrap();
    let preview = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/sessions/import?source=openssh&path={}", tabs::percent_encode_userinfo(&ssh_cfg_path.to_string_lossy())),
        body: json!({}),
    });
    assert_eq!(preview.status, 200, "{}", preview.payload);
    let fp = preview.payload["sources"][0]["fingerprint"].as_str().unwrap().to_string();
    let rejected = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({"source": "openssh", "path": ssh_cfg_path.to_string_lossy(),
            "fingerprint": fp, "names": ["ambiguous"]}),
    });
    assert_eq!(rejected.status, 400, "{}", rejected.payload);
    let imported = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/sessions/import".into(),
        body: json!({
            "source": "openssh",
            "path": ssh_cfg_path.to_string_lossy(),
            "fingerprint": fp,
            "names": ["jump", "internal", "via-command"],
        }),
    });
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let sessions = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/sessions".into(),
        body: json!({}),
    });
    let internal = sessions.payload["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "internal")
        .unwrap();
    assert_eq!(internal["tunnel"], true);
    assert_eq!(internal["tunnel_host"], "198.51.100.10");
    assert_eq!(internal["tunnel_port"], 2202);
    assert_eq!(internal["tunnel_username"], "bastion");
    let command = sessions.payload["sessions"].as_array().unwrap().iter()
        .find(|s| s["name"] == "via-command").unwrap();
    assert_eq!(command["proxy_method"], "CMD");
    assert_eq!(command["proxy_command"], "ssh -W 10.20.30.40:22 proxy.example");
}

#[tokio::test]
async fn local_and_dual_local_navigation_editor_conflict_rename_overwrite_and_backup_save_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    let left_root = tmp.path().join("left");
    let left_sub = left_root.join("sub");
    let right_root = tmp.path().join("right");
    let right_sub = right_root.join("sub");
    let export_dir = tmp.path().join("exports");
    for d in [&cfg, &left_sub, &right_sub, &export_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let _ = sshboss_platform::terminal::set_local_permissions(&export_dir, 0o755);
    let export_dir_mode_before = gui_os::stat_extended(&export_dir).unwrap().mode & 0o777;

    let svc = CommanderService::new(cfg, Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);

    // 1. Navigating before opening any tab updates `current_local_dir`, so `mkdir`
    //    and `rename` (with `overwrite: true`) act in the listed folder.
    let list_no_tab = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/local/list?path={}&tab=", tabs::percent_encode_userinfo(&left_sub.to_string_lossy())),
        body: json!({}),
    });
    assert_eq!(list_no_tab.status, 200, "{}", list_no_tab.payload);
    let mk_no_tab = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/mkdir".into(),
        body: json!({"tab": "", "name": "created-here"}),
    });
    assert_eq!(mk_no_tab.status, 200, "{}", mk_no_tab.payload);
    assert!(left_sub.join("created-here").is_dir());
    assert!(!left_root.join("created-here").exists());

    std::fs::write(left_sub.join("src.txt"), b"winner").unwrap();
    std::fs::write(left_sub.join("dst.txt"), b"old").unwrap();
    let conflict_ren = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/rename".into(),
        body: json!({"tab": "", "old_name": "src.txt", "new_name": "dst.txt"}),
    });
    assert_eq!(conflict_ren.status, 400);
    assert_eq!(conflict_ren.payload["conflict"], true);
    let confirmed_ren = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/rename".into(),
        body: json!({"tab": "", "old_name": "src.txt", "new_name": "dst.txt", "overwrite": true}),
    });
    assert_eq!(confirmed_ren.status, 200, "{}", confirmed_ren.payload);
    assert!(!left_sub.join("src.txt").exists(), "source must be moved, not left behind");
    assert_eq!(std::fs::read(left_sub.join("dst.txt")).unwrap(), b"winner");

    // 2. Local-to-local tab: navigating both panes into subfolders updates both
    //    `tab.local_dir` and `tab.other_local_dir`; GUI joined-path edits & saves
    //    work on BOTH panes and enforce string `base_mtime_ns` conflict checks.
    let open = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/open".into(),
        body: json!({"session": {"protocol": "local", "local_dir": left_root, "other_local_dir": right_root}}),
    }).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let tab_id = open.payload["tab"]["id"].as_u64().unwrap();

    assert_eq!(svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/local/list?path={}&tab={tab_id}", tabs::percent_encode_userinfo(&left_sub.to_string_lossy())),
        body: json!({}),
    }).status, 200);
    assert_eq!(svc.dispatch_async(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/remote/list?path={}&tab={tab_id}", tabs::percent_encode_userinfo(&right_sub.to_string_lossy())),
        body: json!({}),
    }).await.status, 200);

    let left_joined = format!("{}/dst.txt", left_sub.to_string_lossy());
    let left_edit = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/local/edit?tab={tab_id}&path={}", tabs::percent_encode_userinfo(&left_joined)),
        body: json!({}),
    });
    assert_eq!(left_edit.status, 200, "{}", left_edit.payload);
    let mtime_ns_str = left_edit.payload["info"]["mtime_ns"].as_str().unwrap().to_string();
    let stale_ns_str = (mtime_ns_str.parse::<i128>().unwrap() - 1).to_string();

    // String `base_mtime_ns` (as sent by the GUI) must reject stale saves!
    let stale_save = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/save".into(),
        body: json!({"tab": tab_id, "path": left_joined, "content": "stale\n", "base_mtime_ns": stale_ns_str}),
    });
    assert_eq!(stale_save.status, 400, "{}", stale_save.payload);
    assert!(stale_save.payload["error"].as_str().unwrap_or("").contains("changed while it was open"));

    let good_save = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/save".into(),
        body: json!({"tab": tab_id, "path": left_joined, "content": "fresh-left\n", "base_mtime_ns": mtime_ns_str}),
    });
    assert_eq!(good_save.status, 200, "{}", good_save.payload);
    assert_eq!(std::fs::read(left_sub.join("dst.txt")).unwrap(), b"fresh-left\n");

    // Right pane of local-to-local tab (`/api/remote/edit` + `/api/remote/save` on non-SAF OS dir).
    std::fs::write(right_sub.join("right.txt"), b"right-initial\n").unwrap();
    let right_joined = format!("{}/right.txt", right_sub.to_string_lossy());
    let right_edit = svc.dispatch_async(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/remote/edit?tab={tab_id}&path={}", tabs::percent_encode_userinfo(&right_joined)),
        body: json!({}),
    }).await;
    assert_eq!(right_edit.status, 200, "{}", right_edit.payload);
    let right_mtime_ns = right_edit.payload["info"]["mtime_ns"].as_str().unwrap().to_string();

    let right_save = svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/save".into(),
        body: json!({"tab": tab_id, "path": right_joined, "content": "right-saved\n", "base_mtime_ns": right_mtime_ns}),
    }).await;
    assert_eq!(right_save.status, 200, "{}", right_save.payload);
    assert_eq!(std::fs::read(right_sub.join("right.txt")).unwrap(), b"right-saved\n");

    // Outside-directory path must still be rejected.
    let outside = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: format!("/api/local/edit?tab={tab_id}&path={}", tabs::percent_encode_userinfo(&right_joined)),
        body: json!({}),
    });
    assert_eq!(outside.status, 400);

    // 3. `/api/backup/portable-export` with `save_dir` writes directly to disk without altering `export_dir` mode.
    let exported = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/portable-export".into(),
        body: json!({"password": "strong-backup-passphrase", "save_dir": export_dir}),
    });
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let saved_path = PathBuf::from(exported.payload["saved_path"].as_str().expect("saved_path"));
    assert!(saved_path.is_file());
    let export_dir_mode_after = gui_os::stat_extended(&export_dir).unwrap().mode & 0o777;
    assert_eq!(export_dir_mode_after, export_dir_mode_before);
}

#[tokio::test]
async fn hostkeys_session_url_paired_bookmarks_and_create_only_save_work() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let left_dir = tmp.path().join("left");
    let right_dir = tmp.path().join("right");
    std::fs::create_dir_all(&left_dir).unwrap();
    std::fs::create_dir_all(&right_dir).unwrap();
    std::fs::write(left_dir.join("existing.txt"), b"keep").unwrap();
    std::fs::write(right_dir.join("right_existing.txt"), b"keep-right").unwrap();

    let svc = CommanderService::new(cfg_dir, Arc::new(NativeLocalFs::new()));

    // 1. `/api/hostkeys` requires an unlocked vault, then adds, lists, deletes, and clears entries.
    let locked = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/hostkeys".into(),
        body: json!({}),
    });
    assert_eq!(locked.status, 423, "{}", locked.payload);
    unlock_for_test(&svc);

    let added = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/hostkeys".into(),
        body: json!({
            "action": "add",
            "host": "Prod.Example.Test",
            "port": 2222,
            "key_type": "ssh-ed25519",
            "fingerprint": "SHA256:TestKeyFp123",
        }),
    });
    assert_eq!(added.status, 200, "{}", added.payload);
    assert_eq!(added.payload["entries"].as_array().unwrap().len(), 1);
    assert_eq!(added.payload["entries"][0]["host_port"], "prod.example.test@2222");
    assert_eq!(
        added.payload["entries"][0]["pin"],
        "ssh-ed25519 SHA256:TestKeyFp123"
    );

    let listed = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/hostkeys".into(),
        body: json!({}),
    });
    assert_eq!(listed.status, 200);
    assert_eq!(listed.payload["entries"].as_array().unwrap().len(), 1);

    let deleted = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/hostkeys".into(),
        body: json!({
            "action": "delete",
            "host_port": "prod.example.test@2222",
            "key_type": "ssh-ed25519",
        }),
    });
    assert_eq!(deleted.status, 200, "{}", deleted.payload);
    assert!(deleted.payload["entries"].as_array().unwrap().is_empty());

    // 2. `GET /api/session/url` (`password=0` vs `password=1` + live `remote_dir`) and `POST /api/session/url`.
    let session = Arc::new(MockSession::new());
    session.add_file("/srv/app/existing.txt", b"remote-keep");
    let parsed_spec = sshboss_engine::url_and_raw::parse_site_url(
        "sftp://deploy:secret%20pw@box.example.test:2222/home/deploy",
    )
    .unwrap();
    let tab = TabRuntime {
        id: 41,
        name: "box".to_string(),
        site_name: None,
        is_local: false,
        connected: true,
        local_dir: left_dir.to_string_lossy().into_owned(),
        remote_dir: "/srv/app".to_string(),
        other_local_dir: String::new(),
        observed_hostkey: String::new(),
        hostkey_role: "destination".to_string(),
        hostkey_changed: false,
        error: String::new(),
        spec: Some(parsed_spec),
        session_json: json!({"protocol": "sftp"}),
        remote: Some(session.clone()),
    };
    svc.state.lock().expect("state mutex").tabs.insert(41, tab);

    let url_no_pw = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/session/url?tab=41&password=0".into(),
        body: json!({}),
    });
    assert_eq!(url_no_pw.status, 200, "{}", url_no_pw.payload);
    assert_eq!(
        url_no_pw.payload["url"],
        "sftp://deploy@box.example.test:2222/srv/app"
    );
    assert_eq!(url_no_pw.payload["has_password"], true);
    assert_eq!(url_no_pw.payload["include_password"], false);
    assert_eq!(
        url_no_pw.payload["open_command"],
        "open sftp://deploy@box.example.test:2222/srv/app"
    );

    let url_with_pw = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/session/url?tab=41&password=1".into(),
        body: json!({}),
    });
    assert_eq!(url_with_pw.status, 200, "{}", url_with_pw.payload);
    assert_eq!(
        url_with_pw.payload["url"],
        "sftp://deploy:secret%20pw@box.example.test:2222/srv/app"
    );
    assert_eq!(url_with_pw.payload["include_password"], true);

    let parsed_url = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/session/url".into(),
        body: json!({"url": "ftpes://alice:top%20secret@ftp.example.test:2121/pub/docs"}),
    });
    assert_eq!(parsed_url.status, 200, "{}", parsed_url.payload);
    assert_eq!(parsed_url.payload["session"]["protocol"], "ftpes");
    assert_eq!(parsed_url.payload["session"]["host"], "ftp.example.test");
    assert_eq!(parsed_url.payload["session"]["port"], 2121);
    assert_eq!(parsed_url.payload["session"]["username"], "alice");
    assert_eq!(parsed_url.payload["session"]["password"], "top secret");
    assert_eq!(parsed_url.payload["session"]["ftps"], "explicit");
    assert_eq!(parsed_url.payload["session"]["initial_dir"], "/pub/docs");

    // 3. Paired bookmarks (`side: "both"`) and `old_name` atomic rename.
    let save_pair = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/bookmarks/save".into(),
        body: json!({
            "side": "both",
            "name": "release-pair",
            "local_path": "/srv/build",
            "remote_path": "/var/www/html",
        }),
    });
    assert_eq!(save_pair.status, 200, "{}", save_pair.payload);

    let rename_pair = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/bookmarks/save".into(),
        body: json!({
            "side": "both",
            "old_name": "release-pair",
            "name": "prod-pair",
            "local_path": "/srv/build",
            "remote_path": "/var/www/html",
        }),
    });
    assert_eq!(rename_pair.status, 200, "{}", rename_pair.payload);

    let get_pairs = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/bookmarks?side=both".into(),
        body: json!({}),
    });
    assert_eq!(get_pairs.status, 200);
    assert_eq!(get_pairs.payload["bookmarks"].as_array().unwrap().len(), 1);
    assert_eq!(get_pairs.payload["bookmarks"][0]["name"], "prod-pair");

    let del_pair = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/bookmarks/delete".into(),
        body: json!({"side": "both", "name": "prod-pair"}),
    });
    assert_eq!(del_pair.status, 200);

    // 4. `create_only: true` refuses clobbering existing files with 409, creates new files,
    //    and dual-local tabs support synchronous `/api/remote/save` (+ Unix `/api/remote/link`).
    let conflict_local = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/save".into(),
        body: json!({
            "tab": 41,
            "path": left_dir.join("existing.txt").to_string_lossy(),
            "content": "clobber",
            "create_only": true,
        }),
    });
    assert_eq!(conflict_local.status, 409, "{}", conflict_local.payload);
    assert_eq!(conflict_local.payload["exists"], true);
    assert_eq!(std::fs::read(left_dir.join("existing.txt")).unwrap(), b"keep");

    let created_local = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/local/save".into(),
        body: json!({
            "tab": 41,
            "path": left_dir.join("brand_new.txt").to_string_lossy(),
            "content": "fresh local\n",
            "create_only": true,
        }),
    });
    assert_eq!(created_local.status, 200, "{}", created_local.payload);
    assert_eq!(
        std::fs::read(left_dir.join("brand_new.txt")).unwrap(),
        b"fresh local\n"
    );

    let conflict_remote = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/save".into(),
            body: json!({
                "tab": 41,
                "path": "/srv/app/existing.txt",
                "content": "clobber",
                "create_only": true,
            }),
        })
        .await;
    assert_eq!(conflict_remote.status, 409, "{}", conflict_remote.payload);
    assert_eq!(conflict_remote.payload["exists"], true);

    let created_remote = svc
        .dispatch_async(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/save".into(),
            body: json!({
                "tab": 41,
                "path": "/srv/app/new_remote.txt",
                "content": "fresh remote\n",
                "create_only": true,
            }),
        })
        .await;
    assert_eq!(created_remote.status, 200, "{}", created_remote.payload);
    assert_eq!(
        session.bytes_of("/srv/app/new_remote.txt").as_deref(),
        Some(b"fresh remote\n".as_slice())
    );

    let open_local_tab = svc.create_local_tab(
        left_dir.to_string_lossy().into_owned(),
        right_dir.to_string_lossy().into_owned(),
    );
    assert_eq!(open_local_tab.status, 200, "{}", open_local_tab.payload);
    let dual_id = open_local_tab.payload["tab"]["id"].as_u64().unwrap();

    let dual_save = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/remote/save".into(),
        body: json!({
            "tab": dual_id,
            "path": "dual_created.txt",
            "content": "right pane save",
            "create_only": true,
        }),
    });
    assert_eq!(dual_save.status, 200, "{}", dual_save.payload);
    assert_eq!(
        std::fs::read(right_dir.join("dual_created.txt")).unwrap(),
        b"right pane save"
    );

    #[cfg(unix)]
    {
        let dual_link = svc.dispatch(ApiEnvelope {
            method: "POST".into(),
            path: "/api/remote/link".into(),
            body: json!({
                "tab": dual_id,
                "target": "dual_created.txt",
                "name": "dual_alias.txt",
            }),
        });
        assert_eq!(dual_link.status, 200, "{}", dual_link.payload);
        assert!(right_dir.join("dual_alias.txt").symlink_metadata().unwrap().file_type().is_symlink());
    }
}

#[test]
fn desktop_vault_stage_recovery_requires_confirmation_and_rechecks_the_stage() {
    use std::io::Write;
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let req = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_ne!(service.dispatch(req("/api/vault/stages/inspect", json!({}))).status, 200);
    assert_eq!(service.dispatch(req("/api/vault/unlock", json!({"password":"test vault password"}))).status, 200);
    let name = ".sshboss-container-11111111111111111111111111111111.tmp";
    let stage = app.path().join(name);
    let encrypted = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    let mut file = sshboss_platform::create_private_file(&stage).unwrap();
    file.write_all(&encrypted).unwrap();
    drop(file);
    let inspected = service.dispatch(req("/api/vault/stages/inspect", json!({})));
    assert_eq!(inspected.status, 200, "{}", inspected.payload);
    assert_eq!(inspected.payload["stages"][0]["status"], "duplicate");
    assert_ne!(service.dispatch(req("/api/vault/stages/remove", json!({"name":name}))).status, 200);
    assert_ne!(service.dispatch(req("/api/vault/stages/remove", json!({"name":"../sshboss.dat", "confirm":true}))).status, 200);
    assert!(stage.exists());
    // Classification is advisory: a changed stage is authenticated again.
    std::fs::write(&stage, b"corrupt or changed").unwrap();
    assert_ne!(service.dispatch(req("/api/vault/stages/remove", json!({"name":name, "confirm":true}))).status, 200);
    assert!(stage.exists());
    let inspected = service.dispatch(req("/api/vault/stages/inspect", json!({})));
    assert_eq!(inspected.payload["stages"][0]["status"], "unreadable");
    std::fs::write(&stage, &encrypted).unwrap();
    assert_eq!(service.dispatch(req("/api/vault/stages/remove", json!({"name":name, "confirm":true}))).status, 200);
    assert!(!stage.exists());
    assert_eq!(std::fs::read(app.path().join("sshboss.dat")).unwrap(), encrypted);
    assert_eq!(service.dispatch(req("/api/vault/lock", json!({}))).status, 200);
    assert_ne!(service.dispatch(req("/api/vault/stages/inspect", json!({}))).status, 200);
}

#[test]
fn renaming_site_updates_container_workspace_without_a_sidecar() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    assert_eq!(service.dispatch(request("/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let mut store = SessionStore::new();
    store.upsert(StoredSite::new("old", sshboss_types::ProtocolScheme::Sftp, "example.test"));
    store.save_to_dir(config.path(), service.secret_vault.as_ref()).unwrap();
    let path = config.path().join("workspaces.json");
    service.write_workspace_store(&json!({"workspaces":{"one":{"tabs":[{"name":"old","site":"old"}]}}})).unwrap();
    assert!(!path.exists());
    let result = service.dispatch(request("/api/sessions/rename", json!({"old_name":"old","new_name":"new"})));
    assert_eq!(result.status, 200, "{}", result.payload);
    let workspaces = service.read_workspace_store().unwrap();
    assert_eq!(workspaces["workspaces"]["one"]["tabs"][0]["site"], "new");
}

#[test]
fn session_rename_preserves_names_when_workspaces_are_corrupt() {
    let config = tempfile::tempdir().unwrap();
    let service = CommanderService::new(config.path().into(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&service);
    let mut store = SessionStore::new();
    store.upsert(StoredSite::new("old", sshboss_types::ProtocolScheme::Sftp, "example.test"));
    store.save_to_dir(config.path(), service.secret_vault.as_ref()).unwrap();
    std::fs::write(config.path().join("workspaces.json"), b"{broken").unwrap();
    let result = service.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/rename".into(), body: json!({"old_name":"old","new_name":"new"}) });
    assert_eq!(result.status, 500, "{}", result.payload);
    let after = SessionStore::load_from_dir(config.path(), service.secret_vault.as_ref()).unwrap();
    assert!(after.find("old").is_some());
    assert!(after.find("new").is_none());
    assert_eq!(std::fs::read(config.path().join("workspaces.json")).unwrap(), b"{broken");
}

#[test]
fn backup_scan_reports_unreadable_existing_sessions_instead_of_hiding_collisions() {
    let source = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    let src = CommanderService::new(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst = CommanderService::new(dest.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&src);
    unlock_for_test(&dst);
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let key = src.dispatch(request("/api/vault/keys/import", json!({"name":"test", "private_key":"test fixture"})));
    assert_eq!(key.status, 200, "{}", key.payload);
    let backup = src.dispatch(request("/api/backup/portable-export", json!({"selective":true, "password":"backup password", "sessions":[], "include_vault_keys":true})));
    assert_eq!(backup.status, 200, "{}", backup.payload);
    let path = dest.path().join("sessions.ini");
    if path.is_file() { std::fs::remove_file(&path).unwrap(); }
    std::fs::create_dir(&path).unwrap();
    let scanned = dst.dispatch(request("/api/backup/review", json!({"password":"backup password", "data_base64":backup.payload["data_base64"]})));
    assert_ne!(scanned.status, 200, "{}", scanned.payload);
    assert!(scanned.payload["error"].as_str().is_some_and(|error| !error.is_empty()));
    assert!(path.is_dir());
}

#[test]
fn unreadable_preferences_are_not_silently_replaced_on_save() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("preferences.json");
    std::fs::write(&path, b"{broken preferences").unwrap();
    let svc = CommanderService::new(root.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let get = svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/preferences".into(), body: json!({}) });
    assert_eq!(get.status, 500, "{}", get.payload);
    let save = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/preferences".into(), body: json!({"preferences":UserPreferences::default()}) });
    assert_eq!(save.status, 500, "{}", save.payload);
    let script = svc.mutate_custom_install_script("mosh", &json!({"script":"echo test"}));
    assert!(script.is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"{broken preferences");
}

#[tokio::test]
async fn local_folders_of_remote_sessions_are_ignored() {
    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("device-folder").to_string_lossy().into_owned();
    let svc = CommanderService::new(root.path().join("config"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let mut store = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
    let mut site = StoredSite::new("site", sshboss_types::ProtocolScheme::Ftp, "127.0.0.1");
    site.port = 1;
    site.username = "test".into();
    site.local_directory = local.clone();
    store.upsert(site);
    store.save_to_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
    let request = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body };
    for session in [json!({}), json!({"local_dir":local})] {
        let opened = svc.dispatch_async(request(json!({"site_name":"site", "session":session, "connect_timeout":1}))).await;
        assert!(!opened.payload["error"].as_str().unwrap_or("").contains("local_dir"), "{}", opened.payload);
        assert!(opened.payload.get("warning").is_none(), "{}", opened.payload);
    }
    let explicit = root.path().join("another-missing-folder");
    let opened = svc.dispatch_async(request(json!({"site_name":"site", "session":{"local_dir":explicit}, "connect_timeout":1}))).await;
    assert!(!opened.payload["error"].as_str().unwrap_or("").contains("local_dir"), "{}", opened.payload);
    assert!(opened.payload.get("warning").is_none(), "{}", opened.payload);
    let (spec, _) = tabs::parse_gui_session_spec(&json!({"local_dir":explicit}), Some("site"), &svc.config_root(), svc.secret_vault.as_ref()).unwrap();
    assert!(spec.session.local_dir.is_empty());
}

#[test]
fn remote_session_does_not_save_local_folder() {
    let root = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(root.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let default = root.path().join("custom-folder");
    let saved = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(), body: json!({
        "name":"default local folder", "session":{"protocol":"sftp", "host":"example.com", "username":"test", "local_dir":default}
    }) });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let store = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
    assert!(store.find("default local folder").unwrap().local_directory.is_empty());
}

#[test]
fn plaintext_key_session_backups_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(root.path().into(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let data = BASE64_STD.encode(br#"[{"type":"PASSWORD","label":"example"}]"#);
    for path in ["/api/backup/review", "/api/backup/commit"] {
        let reply = svc.dispatch(ApiEnvelope { method: "POST".into(), path: path.into(), body: json!({"password":"backup-password", "data_base64":data}) });
        assert_eq!(reply.status, 400, "{path}: {}", reply.payload);
    }
}

#[test]
fn backup_exports_do_not_overwrite_same_hour_filename() {
    let root = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(root.path().into(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let export = || ApiEnvelope { method: "POST".into(), path: "/api/backup/portable-export".into(), body: json!({"password":"backup-password", "save_dir":dest.path()}) };
    let first = svc.dispatch(export());
    assert_eq!(first.status, 200, "{}", first.payload);
    let path = first.payload["saved_path"].as_str().unwrap();
    let original = std::fs::read(path).unwrap();
    let second = svc.dispatch(export());
    assert_ne!(second.status, 200, "{}", second.payload);
    let saved = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(), body: json!({"name":"example", "session":{"protocol":"sftp", "host":"example.test", "username":"test"}}) });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let selective = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/backup/portable-export".into(), body: json!({"selective":true, "password":"backup-password", "save_dir":dest.path()}) });
    assert_ne!(selective.status, 200, "{}", selective.payload);
    assert_eq!(std::fs::read(path).unwrap(), original);
}

#[test]
fn selective_import_conflicts_require_each_choice_and_reject_stale_review() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    for desktop in [false, true] {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let src_app = tempfile::tempdir().unwrap();
        let dst_app = tempfile::tempdir().unwrap();
        let make = |dir: &Path, app: &Path| {
            if desktop { CommanderService::desktop_application(dir.into(), Arc::new(NativeLocalFs::new()), Ok(app.into())) }
            else { CommanderService::new(dir.into(), Arc::new(NativeLocalFs::new())) }
        };
        let src = make(src_dir.path(), src_app.path());
        let dst = make(dst_dir.path(), dst_app.path());
        unlock_for_test(&src);
        unlock_for_test(&dst);
        let save = |service: &CommanderService, name: &str, host: &str| {
            let result = service.dispatch(request("/api/sessions/save", json!({"name": name, "session": {"protocol":"sftp", "host":host, "port":22, "username":"user"}})));
            assert_eq!(result.status, 200, "{}", result.payload);
        };
        save(&src, "keep", "incoming-keep.example");
        save(&src, "replace", "incoming-replace.example");
        save(&src, "new", "incoming-new.example");
        save(&dst, "keep", "original-keep.example");
        save(&dst, "replace", "original-replace.example");
        let exported = src.dispatch(request("/api/backup/portable-export", json!({"selective":true, "password":"backup password", "sessions":["keep", "replace", "new"]})));
        assert_eq!(exported.status, 200, "{}", exported.payload);
        let data = exported.payload["data_base64"].clone();
        let scan = || dst.dispatch(request("/api/backup/review", json!({"password":"backup password", "data_base64":data})));
        let review = scan();
        assert_eq!(review.status, 200, "{}", review.payload);
        let revision = review.payload["revision"].clone();
        let import = |revision: Value, choices: Value| dst.dispatch(request("/api/backup/commit", json!({
            "password":"backup password", "data_base64":data, "revision":revision,
            "choices":{"sessions":{"action":"merge", "conflicts":choices}}
        })));
        let bypass = dst.dispatch(request("/api/backup/commit", json!({
            "password":"backup password", "data_base64":data, "sessions":["keep", "replace", "new"], "replace":true
        })));
        assert_eq!(bypass.status, 400, "{}", bypass.payload);
        let missing = import(revision.clone(), json!({"keep":"keep_existing"}));
        assert_eq!(missing.status, 409, "{}", missing.payload);
        save(&dst, "other", "changed.example");
        let stale = import(revision, json!({"keep":"keep_existing", "replace":"use_imported"}));
        assert_eq!(stale.status, 409, "{}", stale.payload);
        let review = scan();
        assert_eq!(review.status, 200, "{}", review.payload);
        let result = import(review.payload["revision"].clone(), json!({"keep":"keep_existing", "replace":"use_imported"}));
        assert_eq!(result.status, 200, "{}", result.payload);
        let store = SessionStore::load_from_dir(&dst.config_root(), dst.secret_vault.as_ref()).unwrap();
        assert_eq!(store.find("keep").unwrap().host, "original-keep.example");
        assert_eq!(store.find("replace").unwrap().host, "incoming-replace.example");
        assert_eq!(store.find("new").unwrap().host, "incoming-new.example");
        assert_eq!(store.find("other").unwrap().host, "changed.example");
    }
}

#[test]
fn full_backup_drops_local_folders_of_remote_sessions() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    for desktop in [false, true] {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let src_app = tempfile::tempdir().unwrap();
        let dst_app = tempfile::tempdir().unwrap();
        let make = |dir: &Path, app: &Path| {
            if desktop { CommanderService::desktop_application(dir.into(), Arc::new(NativeLocalFs::new()), Ok(app.into())) }
            else { CommanderService::new(dir.into(), Arc::new(NativeLocalFs::new())) }
        };
        let src = make(src_dir.path(), src_app.path());
        let dst = make(dst_dir.path(), dst_app.path());
        unlock_for_test(&src);
        unlock_for_test(&dst);
        let mut store = SessionStore::new();
        let mut remote = StoredSite::new("remote", ProtocolScheme::Sftp, "example.test");
        remote.local_directory = "/device/folder".into();
        remote.password = Some("session secret".into());
        let mut local = StoredSite::new("local", ProtocolScheme::Local, "");
        local.local_directory = "/local/keep".into();
        store.upsert(remote);
        store.upsert(local);
        store.save_to_dir(&src.config_root(), src.secret_vault.as_ref()).unwrap();
        let exported = src.dispatch(request("/api/backup/portable-export", json!({"password":"backup password"})));
        assert_eq!(exported.status, 200, "{}", exported.payload);
        let encrypted = BASE64_STD.decode(exported.payload["data_base64"].as_str().unwrap()).unwrap();
        let document = sshboss_engine::portable_backup_document::open(&encrypted, "backup password").unwrap();
        assert_eq!(document.categories()["sessions"]["remote"]["local_directory"], "");
        assert_eq!(document.categories()["sessions"]["local"]["local_directory"], "/local/keep");
        let restored = dst.dispatch(reviewed_replace_request(&dst, "/api/backup/commit", "backup password", &BASE64_STD.encode(&encrypted)));
        assert_eq!(restored.status, 200, "{}", restored.payload);
        let restored = SessionStore::load_from_dir(&dst.config_root(), dst.secret_vault.as_ref()).unwrap();
        assert!(restored.find("remote").unwrap().local_directory.is_empty());
        assert!(!restored.find("remote").unwrap().extra_fields.contains_key("other_local_dir"));
        assert_eq!(restored.find("remote").unwrap().password.as_deref(), Some("session secret"));
        assert_eq!(restored.find("local").unwrap().local_directory, "/local/keep");
    }
}

#[test]
fn portable_review_accepts_one_document_on_both_backends_without_exposing_secrets() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let file_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let file = CommanderService::new(file_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&file);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("Production", ProtocolScheme::Sftp, "example.test");
    site.password = Some("secret-not-for-preview".into());
    store.upsert(site);
    let snapshot = sshboss_engine::backup_comparison::normalized_sessions(&store).unwrap();
    let bytes = sshboss_engine::portable_backup_document::seal(&snapshot, "backup password").unwrap();
    for service in [&file, &desktop] {
        let body = json!({"password":"backup password", "data_base64":BASE64_STD.encode(&bytes)});
        let reviewed = service.dispatch(request("/api/backup/review", body));
        assert_eq!(reviewed.status, 200, "{}", reviewed.payload);
        assert!(reviewed.payload["revision"].as_str().is_some_and(|v| v.len() == 64));
        let sessions = reviewed.payload["categories"].as_array().unwrap().iter().find(|v| v["name"] == "sessions").unwrap();
        assert_eq!(sessions["included"], true);
        assert_eq!(sessions["items"][0]["kind"], "added");
        assert!(!reviewed.payload.to_string().contains("secret-not-for-preview"));
        let rejected = service.dispatch(request("/api/backup/review", json!({"password":"wrong password", "data_base64":BASE64_STD.encode(&bytes)})));
        assert_eq!(rejected.status, 400);
    }
}

#[test]
fn both_backends_use_portable_documents_and_require_review() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let file_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let file = CommanderService::new(file_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&file);
    unlock_for_test(&desktop);
    for source in [&file, &desktop] {
        let mut sites = SessionStore::new();
        let mut site = StoredSite::new("saved", ProtocolScheme::Sftp, "example.test");
        site.password = Some("private-test-secret".into());
        sites.upsert(site);
        sites.save_to_dir(&source.config_root(), source.secret_vault.as_ref()).unwrap();
        for selective in [false, true] {
            let body = json!({"password":"backup password", "selective":selective, "sessions":["saved"], "include_vault_keys":false});
            let result = source.dispatch(request("/api/backup/portable-export", body));
            assert_eq!(result.status, 200, "{}", result.payload);
            let data = result.payload["data_base64"].as_str().unwrap();
            let bytes = BASE64_STD.decode(data).unwrap();
            let doc = sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap();
            assert_eq!(doc.categories()["sessions"].len(), 1);
            let mut tampered = bytes.clone();
            *tampered.last_mut().unwrap() ^= 1;
            let tampered_data = BASE64_STD.encode(&tampered);
            let invalid = source.dispatch(request("/api/backup/review", json!({"password":"backup password", "data_base64":tampered_data})));
            assert_ne!(invalid.status, 200, "review must authenticate ciphertext");
            let review = source.dispatch(request("/api/backup/review", json!({"password":"backup password", "data_base64":data})));
            assert_eq!(review.status, 200, "{}", review.payload);
            assert!(!review.payload.to_string().contains("private-test-secret"));
            let refused = source.dispatch(request("/api/backup/commit", json!({"password":"backup password", "data_base64":data})));
            assert_ne!(refused.status, 200, "import must require a review and explicit choices");
        }
    }
}

#[test]
fn selective_export_ignores_unselected_device_local_key_paths_on_both_backends() {
    for desktop in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let app = tempfile::tempdir().unwrap();
        let svc = if desktop {
            CommanderService::desktop_application(root.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()))
        } else {
            CommanderService::new(root.path().into(), Arc::new(NativeLocalFs::new()))
        };
        unlock_for_test(&svc);
        let mut store = SessionStore::new();
        store.upsert(StoredSite::new("portable", ProtocolScheme::Sftp, "good.example"));
        let mut local_key = StoredSite::new("external", ProtocolScheme::Sftp, "other.example");
        local_key.private_key = Some("/device-only/private-key".into());
        store.upsert(local_key);
        store.save_to_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        let export = |names: Value| svc.dispatch(ApiEnvelope {
            method: "POST".into(), path: "/api/backup/portable-export".into(),
            body: json!({"password":"backup password", "selective":true, "sessions":names, "include_vault_keys":false}),
        });
        let selected = export(json!(["portable"]));
        assert_eq!(selected.status, 200, "{}", selected.payload);
        let bytes = BASE64_STD.decode(selected.payload["data_base64"].as_str().unwrap()).unwrap();
        let document = sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap();
        assert!(document.categories()["sessions"].contains_key("portable"));
        assert!(!document.categories()["sessions"].contains_key("external"));
        assert_ne!(export(json!(["external"])).status, 200);
        let after = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        assert_eq!(after.find("external").unwrap().private_key.as_deref(), Some("/device-only/private-key"));
    }
}

#[test]
fn portable_exports_embed_external_ssh_and_tls_files_on_both_backends() {
    for desktop in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let app = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        let private = files.path().join("key");
        let public = files.path().join("key.pub");
        let cert = files.path().join("client.pem");
        let pin = files.path().join("key.der");
        let ca_dir = files.path().join("ca");
        std::fs::create_dir_all(&ca_dir).unwrap();
        std::fs::write(&private, b"disposable private key").unwrap();
        std::fs::write(&public, b"ssh-ed25519 disposable").unwrap();
        std::fs::write(&cert, b"disposable certificate").unwrap();
        let mut der = vec![0u8; 24]; der[0] = 0x30;
        std::fs::write(&pin, der).unwrap();
        std::fs::write(ca_dir.join("abcd.0"), b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n").unwrap();
        let svc = if desktop {
            CommanderService::desktop_application(root.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()))
        } else { CommanderService::new(root.path().into(), Arc::new(NativeLocalFs::new())) };
        unlock_for_test(&svc);
        let mut store = SessionStore::new();
        let mut site = StoredSite::new("portable", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(private.to_string_lossy().into_owned());
        site.extra_fields.insert("tls_certificate_file".into(), cert.to_string_lossy().into_owned());
        site.extra_fields.insert("ca_certificate_dir".into(), ca_dir.to_string_lossy().into_owned());
        site.extra_fields.insert("pinned_public_key".into(), pin.to_string_lossy().into_owned());
        store.upsert(site);
        store.save_to_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        for selective in [false, true] {
            let reply = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/backup/portable-export".into(),
                body: json!({"password":"backup password", "selective":selective, "sessions":["portable"], "include_vault_keys":false}) });
            assert_eq!(reply.status, 200, "{}", reply.payload);
            let bytes = BASE64_STD.decode(reply.payload["data_base64"].as_str().unwrap()).unwrap();
            let document = sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap();
            let site = &document.categories()["sessions"]["portable"];
            let key = site["private_key"].as_str().unwrap().strip_prefix("vaultkey://").unwrap();
            assert_eq!(document.categories()["ssh_keys"][key]["public_key"], "ssh-ed25519 disposable");
            assert!(site["extra_fields"]["tls_certificate_file"].as_str().unwrap().starts_with("vaulttls://"));
            assert!(site["extra_fields"]["ca_certificate_file"].as_str().unwrap().starts_with("vaulttls://"));
            assert!(site["extra_fields"].get("ca_certificate_dir").is_none());
            assert!(site["extra_fields"]["pinned_public_key"].as_str().unwrap().starts_with("sha256//"));
            let dest_root = tempfile::tempdir().unwrap();
            let dest_app = tempfile::tempdir().unwrap();
            let target = if desktop {
                CommanderService::new(dest_root.path().into(), Arc::new(NativeLocalFs::new()))
            } else {
                CommanderService::desktop_application(dest_root.path().into(), Arc::new(NativeLocalFs::new()), Ok(dest_app.path().into()))
            };
            unlock_for_test(&target);
            let mut existing_store = SessionStore::new();
            let mut existing = StoredSite::new("unchanged", ProtocolScheme::Sftp, "old.example");
            existing.private_key = Some("/local/destination-key".into());
            existing_store.upsert(existing);
            existing_store.save_to_dir(&target.config_root(), target.secret_vault.as_ref()).unwrap();
            let data = reply.payload["data_base64"].as_str().unwrap();
            let review = target.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/backup/review".into(),
                body: json!({"password":"backup password", "data_base64":data}) });
            assert_eq!(review.status, 200, "{}", review.payload);
            let mut choices = serde_json::Map::new();
            for category in review.payload["categories"].as_array().unwrap() {
                if category["included"] == true {
                    let name = category["name"].as_str().unwrap();
                    let choice = if name == "sessions" { json!({"action":"merge", "conflicts":{}}) }
                        else { json!({"action":"replace"}) };
                    choices.insert(name.into(), choice);
                }
            }
            let imported = target.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/backup/commit".into(),
                body: json!({"password":"backup password", "data_base64":data, "revision":review.payload["revision"], "choices":choices}) });
            assert_eq!(imported.status, 200, "{}", imported.payload);
            let restored = SessionStore::load_from_dir(&target.config_root(), target.secret_vault.as_ref()).unwrap();
            assert_eq!(restored.find("unchanged").unwrap().private_key.as_deref(), Some("/local/destination-key"));
            let restored = restored.find("portable").unwrap();
            assert!(restored.private_key.as_deref().unwrap().starts_with("vaultkey://"));
            assert!(restored.extra_fields["tls_certificate_file"].starts_with("vaulttls://"));
        }
        let after = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        assert_eq!(after.find("portable").unwrap().private_key.as_deref(), Some(private.to_str().unwrap()));
    }
}

#[test]
fn portable_exports_from_both_backends_share_one_document_format() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let file_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let file = CommanderService::new(file_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&file);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("saved", ProtocolScheme::Sftp, "example.test");
    site.password = Some("private password".into());
    store.upsert(site);
    store.save_to_dir(&file.config_root(), file.secret_vault.as_ref()).unwrap();
    store.save_to_dir(&desktop.config_root(), desktop.secret_vault.as_ref()).unwrap();
    let mut decoded = Vec::new();
    for source in [&file, &desktop] {
        let export = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password"})));
        assert_eq!(export.status, 200, "{}", export.payload);
        assert!(export.payload["filename"].as_str().unwrap().starts_with("keys-"));
        let bytes = BASE64_STD.decode(export.payload["data_base64"].as_str().unwrap()).unwrap();
        decoded.push(sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap());
        // Selecting every category and saved session must produce the same
        // contents as the existing all-content export, on both vault backends.
        let all = source.dispatch(request("/api/backup/portable-export", json!({
            "password":"backup password", "sessions":["saved"], "ssh_keys":[],
            "categories":["sessions", "ssh_keys", "public_keys", "tls_material", "ssh_host_keys", "transfer_presets", "preferences", "workspaces", "bookmarks", "custom_commands", "monitor"]
        })));
        assert_eq!(all.status, 200, "{}", all.payload);
        let all_bytes = BASE64_STD.decode(all.payload["data_base64"].as_str().unwrap()).unwrap();
        let all_doc = sshboss_engine::portable_backup_document::open(&all_bytes, "backup password").unwrap();
        assert_eq!(all_doc.categories(), decoded.last().unwrap().categories());
        let configured = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password", "categories":["sessions", "preferences"], "sessions":["saved"], "ssh_keys":[]})));
        assert_eq!(configured.status, 200, "{}", configured.payload);
        let bytes = BASE64_STD.decode(configured.payload["data_base64"].as_str().unwrap()).unwrap();
        let combined = sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap();
        assert_eq!(combined.categories()["sessions"].len(), 1);
        assert!(combined.categories().contains_key("preferences"));
        assert!(!combined.categories().contains_key("bookmarks"));
        let empty = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password", "categories":["sessions"], "sessions":[], "ssh_keys":[]})));
        assert_eq!(empty.status, 200, "{}", empty.payload);
        let bytes = BASE64_STD.decode(empty.payload["data_base64"].as_str().unwrap()).unwrap();
        assert!(sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap().categories()["sessions"].is_empty());
        let invalid = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password", "categories":["sessions"], "sessions":["missing"], "ssh_keys":[]})));
        assert_ne!(invalid.status, 200);
        let selection = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password", "selective":true, "sessions":["saved"], "include_vault_keys":false})));
        assert_eq!(selection.status, 200, "{}", selection.payload);
        let bytes = BASE64_STD.decode(selection.payload["data_base64"].as_str().unwrap()).unwrap();
        let subset = sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap();
        assert_eq!(subset.categories()["sessions"].len(), 1);
        assert!(!subset.categories().contains_key("preferences"));
    }
    assert!(sshboss_engine::backup_comparison::compare(decoded[0].categories(), decoded[1].categories()).categories.iter().flat_map(|c| &c.items).all(|item| item.kind == sshboss_engine::backup_comparison::ChangeKind::Unchanged));
}

#[test]
fn shared_review_and_commit_use_the_same_document_on_both_backends() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let file_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let file = CommanderService::new(file_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&file);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("restored", ProtocolScheme::Sftp, "example.test");
    site.password = Some("private secret".into());
    store.upsert(site);
    let incoming = sshboss_engine::backup_comparison::normalized_sessions(&store).unwrap();
    let bytes = sshboss_engine::portable_backup_document::seal(&incoming, "backup password").unwrap();
    for service in [&file, &desktop] {
        let data = BASE64_STD.encode(&bytes);
        let review = service.dispatch(request("/api/backup/review", json!({"password":"backup password","data_base64":data})));
        assert_eq!(review.status, 200, "{}", review.payload);
        let revision = review.payload["revision"].as_str().unwrap();
        let body = json!({"password":"backup password", "data_base64":data, "revision":revision,
            "choices":{"sessions":{"action":"replace"}}});
        let commit = service.dispatch(request("/api/backup/commit", body.clone()));
        assert_eq!(commit.status, 200, "{}", commit.payload);
        let restored = SessionStore::load_from_dir(&service.config_root(), service.secret_vault.as_ref()).unwrap();
        assert_eq!(restored.find("restored").unwrap().password.as_deref(), Some("private secret"));
        let stale = service.dispatch(request("/api/backup/commit", body));
        assert_eq!(stale.status, 409, "{}", stale.payload);
    }
}

#[test]
fn review_baselines_of_both_storage_backends_are_equal() {
    use sshboss_engine::backup_comparison::{compare, ChangeKind};
    use sshboss_engine::config_stores::PreferencesStore;
    use sshboss_engine::protected_file::write_store;
    use sshboss_platform::VaultMaterialImport;
    let file_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let file = CommanderService::new(file_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&file);
    unlock_for_test(&desktop);
    let baseline = |service: &CommanderService| {
        let snapshot = sshboss_engine::backup::portable_review_baseline(&service.config_root(), service.secret_vault.as_ref())?;
        sshboss_engine::portable_backup_document::seal(&snapshot, "backup password")
            .and_then(|sealed| sshboss_engine::portable_backup_document::open(&sealed, "backup password"))
    };

    let key_id = "11111111111111111111111111111111";
    let tls_id = "22222222222222222222222222222222";
    let public_id = "33333333333333333333333333333333";
    let private = b"private test material";
    let tls = b"private TLS material";
    let public = "ssh-ed25519 AAAATEST public@example";
    let keys = file.config_root().join("keys");
    let seal = |bytes: &[u8]| file.secret_vault.seal_session_store(bytes).unwrap();
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join(format!("{key_id}.key.vault")), seal(private)).unwrap();
    std::fs::write(keys.join(format!("{key_id}.label")), "shared label").unwrap();
    std::fs::write(keys.join(format!("{key_id}.pub")), public).unwrap();
    std::fs::write(keys.join(format!("{tls_id}.tls.vault")), seal(tls)).unwrap();
    std::fs::write(keys.join(format!("{public_id}.pub")), public).unwrap();
    let materials = [
        VaultMaterialImport::Ssh { id: key_id, private, label: "shared label", public_key: public },
        VaultMaterialImport::Tls { id: tls_id, data: tls },
        VaultMaterialImport::PublicKey { id: public_id, public_key: public },
    ];
    assert!(desktop.secret_vault.write_session_ini_with_materials(&desktop.config_root(), "", &materials, &[]).unwrap());

    let mut sessions = SessionStore::new();
    let mut session = StoredSite::new("Production", ProtocolScheme::Sftp, "example.test");
    session.password = Some("private backup secret".into());
    sessions.upsert(session);
    let mut prefs = UserPreferences::default();
    prefs.speed = 42;
    let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
    hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:example").unwrap();
    let workspaces = json!({"workspaces":{"Dev":{"tabs":[{"name":"prod","kind":"remote","site":"prod","local_dir":"/local","remote_dir":"/remote"}],"active":0,"updated":0}}});
    let bookmarks = json!({"local":[{"name":"Project","session_name":"prod","path":"/local"}],"remote":[{"name":"Project","session_name":"prod","path":"/remote"}]});
    let commands = json!({"version":1,"commands":[{"name":"Inspect","command":"echo ok"}]});
    let monitor = serde_json::to_value(sshboss_types::MonitorSettingsDocument::default()).unwrap();
    for service in [&file, &desktop] {
        let root = service.config_root();
        let vault = service.secret_vault.as_ref();
        sessions.save_to_dir(&root, vault).unwrap();
        PreferencesStore::save(&root, vault, &prefs).unwrap();
        hostkeys.save(&root, vault).unwrap();
        for (domain, value) in [("workspaces", &workspaces), ("bookmarks", &bookmarks), ("custom-commands", &commands), ("monitor", &monitor)] {
            write_store(&root, domain, vault, &serde_json::to_vec(value).unwrap()).unwrap();
        }
        write_store(&root, "transfer-presets", vault, b"[Fast]\ntransfer=binary\n[Slow]\nspeed=10\n").unwrap();
    }
    let a = baseline(&file).unwrap();
    let b = baseline(&desktop).unwrap();
    assert_eq!(a.categories(), b.categories());
    let same = compare(a.categories(), b.categories());
    assert!(same.categories.iter().flat_map(|c| &c.items).all(|i| i.kind == ChangeKind::Unchanged));
    let preview = serde_json::to_string(&same.categories).unwrap();
    for secret in ["private backup secret", "private test material", "private TLS material"] { assert!(!preview.contains(secret)); }
    for material in ["ssh_keys", "public_keys", "tls_material"] { assert_eq!(a.categories()[material].len(), 1, "{material}"); }
    assert_eq!(a.categories()["workspaces"]["Dev"], workspaces["workspaces"]["Dev"]);
    assert_eq!(a.categories()["bookmark_order"]["local"], json!(["Project"]));
    assert_eq!(a.categories()["custom_command_order"]["order"], json!(["Inspect"]));
    assert_eq!(a.categories()["transfer_preset_order"]["order"], json!(["fast", "slow"]));
    assert!(a.categories()["monitor"].contains_key("settings"));
    for field in ["xml_log_path", "preset_overrides", "custom_install_scripts"] { assert!(a.categories()["preferences"].contains_key(field), "{field}"); }

    // One edit per kind of store is reported against the matching item only.
    let root = file.config_root();
    let vault = file.secret_vault.as_ref();
    write_store(&root, "transfer-presets", vault, b"[Slow]\nspeed=10\n[Fast]\ntransfer=binary\n").unwrap();
    prefs.speed = 43;
    PreferencesStore::save(&root, vault, &prefs).unwrap();
    std::fs::write(keys.join(format!("{key_id}.key.vault")), seal(b"different private key")).unwrap();
    let changed = baseline(&file).unwrap();
    let comparison = compare(changed.categories(), b.categories());
    let conflicts: Vec<_> = comparison.categories.iter()
        .flat_map(|c| c.items.iter().filter(|i| i.kind != ChangeKind::Unchanged).map(move |i| (c.name.as_str(), i.name.as_str())))
        .collect();
    let expected: Vec<(&str, &str)> = vec![("preferences", "speed"), ("ssh_keys", key_id), ("transfer_preset_order", "order")];
    assert_eq!(conflicts, expected);

    let duplicated = b"example.test@22 ssh-ed25519 SHA256:one\nexample.test@22 ssh-ed25519 SHA256:two\n";
    write_store(&root, "ssh-host-keys", vault, duplicated).unwrap();
    assert!(baseline(&file).is_err());
}

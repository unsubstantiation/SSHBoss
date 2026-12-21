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
    state.save_with_vault(&file, service.secret_vault.as_ref()).unwrap();
    state.save_with_vault(&other, service.secret_vault.as_ref()).unwrap();
    assert!(!file.exists());
    assert!(!config.path().join("sync").exists());
    let bytes = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!bytes.windows(b"sensitive filename".len()).any(|w| w == b"sensitive filename"));
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert!(SyncState::load_with_vault(&file, service.secret_vault.as_ref()).is_err());
    assert!(state.save_with_vault(&file, service.secret_vault.as_ref()).is_err());
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    assert_eq!(SyncState::load_with_vault(&file, service.secret_vault.as_ref()).unwrap().lookup("sensitive filename").unwrap().size, 3);
    assert_eq!(SyncState::load_with_vault(&other, service.secret_vault.as_ref()).unwrap().lookup("sensitive filename").unwrap().remote_time, 2);
    sshboss_engine::protected_file::write(&file, &format!("sync:{}", SyncState::hash_key("account and paths")), service.secret_vault.as_ref(), b"corrupt record").unwrap();
    assert!(SyncState::load_with_vault(&file, service.secret_vault.as_ref()).is_err());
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
    baseline.save_with_vault(&path, service.secret_vault.as_ref()).unwrap();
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
    assert!(SyncState::load_with_vault(&path, service.secret_vault.as_ref()).unwrap().lookup("file").is_none());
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
    assert!(SyncState::load_with_vault(&path, service.secret_vault.as_ref()).unwrap().lookup("file").is_none());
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
    source.write_workspace_store(&config.path().join("workspaces.json"), &json!({"workspaces":{"saved workspace":{"tabs":[],"active":0}}})).unwrap();
    let commands = vec![json!({"name":"saved command", "command":"echo saved"})];
    ops::write_custom_commands_with_vault(config.path(), source.secret_vault.as_ref(), &commands).unwrap();
    monitor::save_settings_with_vault(config.path(), source.secret_vault.as_ref(), sshboss_types::MonitorSettingsDocument::default()).unwrap();
    let source_sync = SyncState::state_path(config.path(), "source baseline");
    let mut baseline = SyncState::default();
    baseline.update("fixture".into(), SyncStateEntry { local_time: 1, remote_time: 2, size: 3 });
    baseline.save_with_vault(&source_sync, source.secret_vault.as_ref()).unwrap();
    let source_cleanup_domain = format!("s3-cleanup:{}", "b".repeat(32));
    let source_cleanup_path = config.path().join("s3-conditional-cleanup").join(format!("upload-{}.lock", "b".repeat(32)));
    source.secret_vault.write_protected_file(&source_cleanup_path, &source_cleanup_domain, b"source device record").unwrap();
    let exported = source.dispatch(request("POST", "/api/backup/export", json!({"password":"independent backup password"})));
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let backup = exported.payload["data_base64"].as_str().unwrap();
    let encrypted = BASE64_STD.decode(backup).unwrap();
    assert!(!encrypted.windows(b"hidden session password".len()).any(|w| w == b"hidden session password"));
    assert!(sshboss_engine::portable_backup_envelope::has_header(&encrypted));
    let second = source.dispatch(request("POST", "/api/backup/export", json!({"password":"independent backup password"})));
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
    baseline.save_with_vault(&target_sync, target.secret_vault.as_ref()).unwrap();
    let target_cleanup_domain = format!("s3-cleanup:{}", "c".repeat(32));
    let target_cleanup_path = target_config.path().join("s3-conditional-cleanup").join(format!("upload-{}.lock", "c".repeat(32)));
    target.secret_vault.write_protected_file(&target_cleanup_path, &target_cleanup_domain, b"target device record").unwrap();
    let before = std::fs::read(target_app.path().join("sshboss.dat")).unwrap();
    assert!(sshboss_engine::backup::export_backup_to_file(target_config.path(), &target_app.path().join("sshboss.dat"), target.secret_vault.as_ref(), "independent backup password").is_err());
    assert!(sshboss_engine::backup::export_backup_to_file(target_config.path(), &target_app.path().join("sshboss.dat.lock"), target.secret_vault.as_ref(), "independent backup password").is_err());
    let unsupported_export = target_app.path().join("unreviewed-container-backup.sshbossbak");
    assert!(sshboss_engine::backup::export_backup_to_file(target_config.path(), &unsupported_export, target.secret_vault.as_ref(), "independent backup password").is_err());
    assert!(!unsupported_export.exists());
    assert_eq!(std::fs::read(target_app.path().join("sshboss.dat")).unwrap(), before);
    let import = |password: &str, data: &str, confirm: bool| request("POST", "/api/backup/import", json!({"password":password,"data_base64":data,"confirm_replace":confirm}));
    assert_ne!(target.dispatch(import("wrong backup password", backup, true)).status, 200);
    assert_ne!(target.dispatch(import("independent backup password", backup, false)).status, 200);
    let mut tampered = encrypted.clone(); let last = tampered.len() - 1; tampered[last] ^= 1;
    assert_ne!(target.dispatch(import("independent backup password", &BASE64_STD.encode(tampered), true)).status, 200);
    let snapshot = sshboss_engine::portable_backup_document::open(&encrypted, "independent backup password").unwrap();
    let document = sshboss_engine::portable_backup_document::encode(&snapshot).unwrap();
    let mut forged: Value = serde_json::from_slice(&document).unwrap();
    forged["categories"]["monitor"]["settings"]["outage_threshold"] = json!(0);
    let forged_bytes = sshboss_engine::portable_backup_envelope::seal(&serde_json::to_vec(&forged).unwrap(),
        "independent backup password", sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES).unwrap();
    let forged_data = BASE64_STD.encode(forged_bytes);
    assert_ne!(target.dispatch(reviewed_replace_request(&target, "/api/backup/import", "independent backup password", &forged_data)).status, 200);
    assert_eq!(std::fs::read(target_app.path().join("sshboss.dat")).unwrap(), before);
    target.queue.pause();
    let job = target.queue.enqueue(None, "local", "fixture".into(), "source".into(), "target".into(), 0, false,
        queue::QueueJob::LocalCopyOrMove { source: "source".into(), target: "target".into(), move_item: false, policy: queue::ConflictPolicy::Ask, flags: sshboss_engine::transfer::TransferFlags::default() });
    assert_eq!(target.dispatch(reviewed_replace_request(&target, "/api/backup/import", "independent backup password", backup)).status, 409);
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
    let restored = target.dispatch(reviewed_replace_request(&target, "/api/backup/import", "independent backup password", backup));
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
    assert!(sshboss_engine::presets::TransferPresetStore::load_with_vault(target_config.path(), target.secret_vault.as_ref()).unwrap().find("backup preset").is_some());
    assert!(target.read_workspace_store(&target_config.path().join("workspaces.json")).unwrap()["workspaces"].get("saved workspace").is_some());
    assert_eq!(ops::read_custom_commands_with_vault(target_config.path(), target.secret_vault.as_ref()).unwrap(), commands);
    assert_eq!(monitor::load_settings_with_vault(target_config.path(), target.secret_vault.as_ref()).unwrap(), sshboss_types::MonitorSettingsDocument::default());
    // Synchronization state is device-local and is not replaced by a portable document.
    assert!(SyncState::load_with_vault(&target_sync, target.secret_vault.as_ref()).unwrap().lookup("fixture").is_some());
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
    let full_backup = service.dispatch(request("POST", "/api/backup/export", json!({"password":"long backup password"})));
    assert_eq!(full_backup.status, 200, "{}", full_backup.payload);
    let exported = service.dispatch(request("POST", "/api/vault/export", json!({"password":"backup password"})));
    assert_eq!(exported.status, 200, "{}", exported.payload);
    assert!(!BASE64_STD.decode(exported.payload["data_base64"].as_str().unwrap()).unwrap().windows(b"private fixture".len()).any(|b| b == b"private fixture"));
    let before = std::fs::read(&path).unwrap();
    {
        let guard = service.config_lock.lock().unwrap();
        let lock = guard.as_ref().unwrap();
        let restore = sshboss_engine::backup::import_backup_transactional(dir.path(), &sshboss_engine::backup::BackupBundle::default(), service.secret_vault.as_ref(), lock);
        assert!(restore.unwrap_err().contains("not supported"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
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
    let export = source.dispatch(request("POST", "/api/vault/export", json!({"password":"interchange password", "include_vault_keys":true})));
    assert_eq!(export.status, 200, "{}", export.payload);
    let data = export.payload["data_base64"].as_str().unwrap();
    let target_path = app2.path().join("sshboss.dat");
    let before = std::fs::read(&target_path).unwrap();
    let bad = target.dispatch(request("POST", "/api/vault/import", json!({"password":"wrong password", "data_base64":data})));
    assert_ne!(bad.status, 200);
    assert_eq!(std::fs::read(&target_path).unwrap(), before);
    let imported = target.dispatch(reviewed_replace_request(&target, "/api/vault/import", "interchange password", data));
    assert_eq!(imported.status, 200, "{}", imported.payload);
    let store = SessionStore::load_from_dir(cfg2.path(), target.secret_vault.as_ref()).unwrap();
    let site = store.find("portable").unwrap();
    assert_eq!(site.password.as_deref(), Some("session secret"));
    assert_eq!(site.preset, "portable preset");
    let presets = sshboss_engine::presets::TransferPresetStore::load_with_vault(cfg2.path(), target.secret_vault.as_ref()).unwrap();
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
fn container_offlineotp_import_is_atomic_for_sessions_and_materials() {
    use sshboss_engine::container_credentials::{ContainerSessionVault, CredentialContainer, NewSshKey, NewTlsMaterial};
    let source_dir = tempfile::tempdir().unwrap();
    let source_file = CredentialContainer::acquire(&source_dir.path().join("vault.dat")).unwrap();
    source_file.create("test password").unwrap();
    let source = ContainerSessionVault::new(source_dir.path(), source_file.unlock("test password").ok().unwrap()).unwrap();
    let key_id = "11111111111111111111111111111111";
    let tls_id = "22222222222222222222222222222222";
    let mut site = StoredSite::new("site", ProtocolScheme::Sftp, "example.test");
    site.private_key = Some(format!("vaultkey://{key_id}"));
    site.extra_fields.insert("tls_certificate_key_file".into(), format!("vaulttls://{tls_id}"));
    let mut sessions = SessionStore::new();
    sessions.upsert(site);
    source.save_sessions_with_materials(&sessions,
        &[NewSshKey { id: key_id, private: b"private material", label: "key", public_key: "ssh-ed25519 public" }],
        &[NewTlsMaterial { id: tls_id, data: b"tls private" }], &[]).unwrap();
    let entries = offlineotp_entries_from_sessions(&sessions, source_dir.path(), &source, None, true).unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    let target_path = target_dir.path().join("vault.dat");
    let target_file = CredentialContainer::acquire(&target_path).unwrap();
    target_file.create("test password").unwrap();
    let target = ContainerSessionVault::new(target_dir.path(), target_file.unlock("test password").ok().unwrap()).unwrap();
    let mut bad = entries.clone();
    for entry in &mut bad {
        if let CredentialEntry::Login(login) = entry { login.metadata.insert(OFFLINEOTP_TLS_KEY_B64.into(), "invalid base64".into()); }
    }
    let before = std::fs::read(&target_path).unwrap();
    assert!(import_offlineotp_entries(target_dir.path(), SessionStore::new(), offlineotp_vault::ImportedCredentialVault { entries: bad, ignored_entries: 0 }, &target, None, false).is_err());
    assert_eq!(std::fs::read(&target_path).unwrap(), before);
    let mut unsupported = entries.clone();
    let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
    hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:AbCdEf123").unwrap();
    for entry in &mut unsupported {
        if let CredentialEntry::Login(login) = entry { login.metadata.insert(OFFLINEOTP_CACHED_HOSTKEYS_B64.into(), BASE64_STD.encode(hostkeys.serialize())); }
    }
    let result = import_offlineotp_entries(target_dir.path(), SessionStore::new(), offlineotp_vault::ImportedCredentialVault { entries: unsupported, ignored_entries: 0 }, &target, None, false).unwrap();
    assert_eq!(result.0, 1);
    let imported_hostkeys = sshboss_engine::hostkeys::HostKeyCache::load_protected(&target_dir.path().join("sshhostkeys"), &target).unwrap();
    assert_eq!(imported_hostkeys.lookup("example.test", 22, "ssh-ed25519"), Some("SHA256:AbCdEf123"));
    assert!(!target_dir.path().join("sshhostkeys").exists());
    let loaded = SessionStore::load_from_dir(target_dir.path(), &target).unwrap();
    let saved = loaded.find("site").unwrap();
    let reference = saved.private_key.as_deref().unwrap();
    assert_eq!(read_offlineotp_keypair(reference, target_dir.path(), &target).unwrap().1, "private material");
    let tls_ref = saved.extra_fields.get("tls_certificate_key_file").unwrap();
    assert_eq!(read_tls_blob_for_export(tls_ref, target_dir.path(), &target, "TLS key").unwrap(), b"tls private");
    assert!(!target_dir.path().join("keys").exists());
    assert!(!target_dir.path().join("sessions.ini").exists());
    let mut intentions = auto_reconnect::Intentions::new();
    intentions.insert("site".into(), auto_reconnect::Identity::of(saved));
    auto_reconnect::save(target_dir.path(), &target, &intentions).unwrap();
    import_offlineotp_entries(target_dir.path(), loaded, offlineotp_vault::ImportedCredentialVault { entries, ignored_entries: 0 }, &target, None, true).unwrap();
    assert!(auto_reconnect::load(target_dir.path(), &target).unwrap().is_empty());
    assert!(!target_dir.path().join("auto-reconnect.json").exists());
}

#[test]
fn container_offlineotp_import_preserves_standalone_keys_without_sessions() {
    use sshboss_engine::container_credentials::{ContainerSessionVault, CredentialContainer};
    let dir = tempfile::tempdir().unwrap();
    let file = CredentialContainer::acquire(&dir.path().join("vault.dat")).unwrap();
    file.create("test password").unwrap();
    let vault = ContainerSessionVault::new(dir.path(), file.unlock("test password").ok().unwrap()).unwrap();
    let key = SshKeyRecord { label: format!("{OFFLINEOTP_VAULT_KEY_PREFIX}11111111111111111111111111111111:My key"), public_key: "ssh-ed25519 public".into(), private_key: "private key".into(), host: String::new(), port: 0, username: String::new(), password: String::new() };
    let imported = offlineotp_vault::ImportedCredentialVault { entries: vec![CredentialEntry::SshKey(key)], ignored_entries: 0 };
    assert_eq!(import_offlineotp_entries(dir.path(), SessionStore::new(), imported.clone(), &vault, None, false).unwrap().0, 0);
    let path = dir.path().join("vault.dat");
    let before = std::fs::read(&path).unwrap();
    assert_eq!(import_offlineotp_entries(dir.path(), SessionStore::new(), imported.clone(), &vault, None, false).unwrap().0, 0);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let mut conflicting = imported;
    if let CredentialEntry::SshKey(key) = &mut conflicting.entries[0] { key.label = format!("{OFFLINEOTP_VAULT_KEY_PREFIX}11111111111111111111111111111111:Different label"); }
    assert!(import_offlineotp_entries(dir.path(), SessionStore::new(), conflicting, &vault, None, false).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let exported = offlineotp_entries_from_sessions(&SessionStore::new(), dir.path(), &vault, None, true).unwrap();
    assert_eq!(exported.len(), 1);
    match &exported[0] {
        CredentialEntry::SshKey(key) => { assert_eq!(key.private_key, "private key"); assert!(key.label.ends_with(":My key")); },
        _ => panic!("Expected a standalone key"),
    }
    assert!(!dir.path().join("keys").exists());
}

#[test]
fn container_offlineotp_export_reads_material_without_legacy_fallback() {
    use sshboss_engine::container_credentials::{ContainerSessionVault, CredentialContainer, NewSshKey, NewPublicKey, NewTlsMaterial};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let file = CredentialContainer::acquire(&path).unwrap();
    file.create("test password").unwrap();
    let bridge = ContainerSessionVault::new(dir.path(), file.unlock("test password").ok().unwrap()).unwrap();
    let key_id = "11111111111111111111111111111111";
    let pub_id = "22222222222222222222222222222222";
    let tls_id = "33333333333333333333333333333333";
    bridge.save_sessions_with_materials(&SessionStore::new(),
        &[NewSshKey { id: key_id, private: b"private text", label: "my key", public_key: "ssh-ed25519 public" }],
        &[NewTlsMaterial { id: tls_id, data: b"private tls" }],
        &[NewPublicKey { id: pub_id, public_key: "ssh-ed25519 publiconly" }]).unwrap();
    let (public, private) = read_offlineotp_keypair(&format!("vaultkey://{key_id}"), dir.path(), &bridge).unwrap();
    assert_eq!(public, "ssh-ed25519 public");
    assert_eq!(private, "private text");
    assert_eq!(read_offlineotp_keypair(&format!("vaultpub://{pub_id}"), dir.path(), &bridge).unwrap().0, "ssh-ed25519 publiconly");
    assert_eq!(read_tls_blob_for_export(&format!("vaulttls://{tls_id}"), dir.path(), &bridge, "TLS key").unwrap(), b"private tls");
    let entries = offlineotp_entries_from_sessions(&SessionStore::new(), dir.path(), &bridge, None, true).unwrap();
    assert_eq!(entries.len(), 2);
    let keydir = dir.path().join("keys");
    std::fs::create_dir(&keydir).unwrap();
    let missing = "44444444444444444444444444444444";
    std::fs::write(keydir.join(format!("{missing}.pub")), b"legacy material").unwrap();
    assert!(read_offlineotp_keypair(&format!("vaultpub://{missing}"), dir.path(), &bridge).is_err());
    bridge.lock().unwrap();
    assert!(read_offlineotp_keypair(&format!("vaultkey://{key_id}"), dir.path(), &bridge).is_err());
    assert!(offlineotp_entries_from_sessions(&SessionStore::new(), dir.path(), &bridge, None, true).is_err());
}

#[test]
fn container_session_staging_commits_atomically() {
    use sshboss_engine::container_credentials::{ContainerSessionVault, CredentialContainer};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let key_path = dir.path().join("id_key");
    std::fs::write(&key_path, b"private ssh material").unwrap();
    let file = CredentialContainer::acquire(&path).unwrap();
    file.create("test password").unwrap();
    let bridge = ContainerSessionVault::new(dir.path(), file.unlock("test password").ok().unwrap()).unwrap();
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
    assert_eq!(bridge.read_ssh_key(&id).unwrap().as_slice(), b"private ssh material");
    assert!(SessionStore::load_from_dir(dir.path(), &bridge).unwrap().find("site").is_some());
    assert!(!dir.path().join("keys").exists());
    assert!(!dir.path().join("sessions.ini").exists());
}

#[test]
fn container_key_materialization_uses_container_and_cleans_stages() {
    use sshboss_engine::container_credentials::{ContainerSessionVault, CredentialContainer, NewSshKey, NewTlsMaterial};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.dat");
    let vault = CredentialContainer::acquire(&path).unwrap();
    vault.create("test password").unwrap();
    let unlocked = vault.unlock("test password").ok().unwrap();
    let bridge = ContainerSessionVault::new(dir.path(), unlocked).unwrap();
    let ssh_id = "11111111111111111111111111111111";
    let tls_id = "22222222222222222222222222222222";
    let key = NewSshKey { id: ssh_id, private: b"private SSH material", label: "key", public_key: "ssh-ed25519 public" };
    let tls = NewTlsMaterial { id: tls_id, data: b"private TLS material" };
    bridge.save_sessions_with_materials(&SessionStore::new(), &[key], &[tls], &[]).unwrap();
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
fn legacy_sync_baseline_requires_review() {
    use sshboss_engine::sync_planner::SyncState;
    let tmp = tempfile::tempdir().unwrap();
    let local = Path::new("/local");
    let legacy = SyncState::state_path(tmp.path(), &SyncState::make_key("host:22", "/local", "/remote"));
    SyncState::default().save(&legacy).unwrap();
    assert!(CommanderService::sync_state_path(tmp.path(), "new-key", "host:22", local, "/remote").is_err());
    std::fs::remove_file(&legacy).unwrap();
    assert!(CommanderService::sync_state_path(tmp.path(), "new-key", "host:22", local, "/remote").is_ok());
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_merge_hostkey_publication_failure_rolls_back_sessions_and_restart() {
    use sshboss_platform::PlatformError;
    struct FailingHostKeyVault<'a>(&'a sshboss_platform::password_vault::PasswordSecretVault);
    impl SecretVault for FailingHostKeyVault<'_> {
        fn load_master_key(&self, dir: &Path) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, PlatformError> { self.0.load_master_key(dir) }
        fn load_or_create_master_key(&self, dir: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> { self.0.load_or_create_master_key(dir) }
        fn protects_session_store(&self) -> bool { true }
        fn seal_session_store(&self, bytes: &[u8]) -> Result<Vec<u8>, PlatformError> {
            if bytes.starts_with(b"SSHBoss protected file: ssh-host-keys\n") {
                return Err(PlatformError::SecretVault("injected host key write failure".into()));
            }
            self.0.seal_session_store(bytes)
        }
        fn open_session_store(&self, bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, PlatformError> { self.0.open_session_store(bytes) }
    }
    impl sshboss_platform::ServiceSecretVault for FailingHostKeyVault<'_> {
        fn status(&self, dir: &Path) -> Result<&'static str, PlatformError> { self.0.status(dir) }
        fn unlock_or_setup(&self, dir: &Path, password: &str, legacy: &dyn SecretVault) -> Result<(), PlatformError> { self.0.unlock_or_setup(dir, password, legacy) }
        fn lock(&self) -> Result<(), PlatformError> { self.0.lock() }
    }
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let src = sshboss_platform::password_vault::PasswordSecretVault::new();
    let dst = sshboss_platform::password_vault::PasswordSecretVault::new();
    src.unlock_or_setup(source.path(), "source vault password", &NativeSecretVault::new()).unwrap();
    dst.unlock_or_setup(target.path(), "target vault password", &NativeSecretVault::new()).unwrap();
    let mut sites = SessionStore::new();
    let source_key = source.path().join("import-key");
    std::fs::write(&source_key, b"private fixture").unwrap();
    std::fs::write(source.path().join("import-key.pub"), b"ssh-ed25519 fixture").unwrap();
    let mut imported_site = StoredSite::new("new", ProtocolScheme::Sftp, "example.test");
    imported_site.private_key = Some(source_key.to_string_lossy().into_owned());
    sites.upsert(imported_site);
    let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
    hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:new").unwrap();
    hostkeys.save_protected(&source.path().join("sshhostkeys"), &src).unwrap();
    let entries = offlineotp_entries_from_sessions(&sites, source.path(), &src, None, false).unwrap();
    let mut original = SessionStore::new();
    original.upsert(StoredSite::new("old", ProtocolScheme::Sftp, "old.test"));
    original.save_to_dir(target.path(), &dst).unwrap();
    let before = std::fs::read(target.path().join("sessions.ini")).unwrap();
    let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(target.path()).unwrap();
    let imported = offlineotp_vault::ImportedCredentialVault { entries, ignored_entries: 0 };
    let error = backup::import_legacy_key_sessions_transactional(target.path(), original, imported, &FailingHostKeyVault(&dst), None, false, &lock).unwrap_err();
    assert!(error.contains("injected host key write failure"), "{error}");
    assert!(error.contains("rolled back"), "{error}");
    assert_eq!(std::fs::read(target.path().join("sessions.ini")).unwrap(), before);
    assert!(!sshboss_engine::backup::restore_recovery_required(target.path()).unwrap());
    assert_eq!(std::fs::read_dir(target.path().join("keys")).unwrap().count(), 0,
        "failure after session publication must roll back journal-owned material");
    drop(lock);
    drop(dst);
    let reopened = sshboss_platform::password_vault::PasswordSecretVault::new();
    reopened.unlock_or_setup(target.path(), "target vault password", &NativeSecretVault::new()).unwrap();
    let reopened_store = SessionStore::load_from_dir(target.path(), &reopened).unwrap();
    assert!(reopened_store.find("old").is_some());
    assert!(reopened_store.find("new").is_none());
}

#[test]
fn unpublished_import_cleanup_reports_failures_and_continues_in_reverse_order() {
    let paths: Vec<PathBuf> = ["private.key.vault", "private.label", "private.pub"]
        .iter().map(PathBuf::from).collect();
    let mut attempted = Vec::new();
    let error = cleanup_unpublished_import_files(&paths, |path| {
        attempted.push(path.to_path_buf());
        if path == paths[1].as_path() {
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fixture refusal"))
        } else { Ok(()) }
    }).unwrap_err();
    assert_eq!(attempted, paths.iter().rev().cloned().collect::<Vec<_>>());
    assert!(error.contains("1 staged material file(s)"), "{error}");
    assert!(error.contains("private.label: fixture refusal"), "{error}");
    assert!(error.contains("before retrying"), "{error}");
    assert!(error.contains("No session publication was attempted"), "{error}");
}

#[test]
fn unpublished_import_cleanup_preserves_unowned_files_and_tolerates_absence() {
    let root = tempfile::tempdir().unwrap();
    let existing = root.path().join("existing.key.vault");
    let created = root.path().join("new.pub");
    let absent = root.path().join("already-removed.label");
    std::fs::write(&existing, b"existing encrypted bytes").unwrap();
    std::fs::write(&created, b"new public bytes").unwrap();
    cleanup_unpublished_import_files(&[created.clone(), absent], |path| std::fs::remove_file(path)).unwrap();
    assert!(!created.exists());
    assert_eq!(std::fs::read(existing).unwrap(), b"existing encrypted bytes");
    cleanup_unpublished_import_files(&[], |_| panic!("empty cleanup must not remove anything")).unwrap();
}

#[test]
fn import_completion_only_cleans_failed_unpublished_material_and_keeps_original_error() {
    let paths = [PathBuf::from("owned.pub")];
    let error = finish_offlineotp_import(Err("invalid imported host key".into()), false, &paths, |_| {
        Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fixture refusal"))
    }).unwrap_err();
    assert!(error.starts_with("invalid imported host key"), "{error}");
    assert!(error.contains("Import cleanup could not remove"), "{error}");
    assert_eq!(finish_offlineotp_import(Err("invalid import".into()), false, &paths, |_| Ok(())).unwrap_err(), "invalid import");
    assert_eq!(finish_offlineotp_import(Err("publication uncertain".into()), true, &paths,
        |_| panic!("material may already be referenced; do not delete")).unwrap_err(), "publication uncertain");
    assert_eq!(finish_offlineotp_import(Ok((1, 2, 3)), false, &paths,
        |_| panic!("successful standalone key import must retain its material")).unwrap(), (1, 2, 3));
}

#[test]
fn unpublished_import_cleanup_bounds_details_but_counts_every_failure() {
    let paths: Vec<PathBuf> = (0..12).map(|n| PathBuf::from(format!("staged-{n}"))).collect();
    let mut attempts = 0;
    let error = cleanup_unpublished_import_files(&paths, |_| {
        attempts += 1;
        Err(std::io::Error::new(std::io::ErrorKind::Other, "fixture refusal"))
    }).unwrap_err();
    assert_eq!(attempts, 12);
    assert!(error.contains("12 staged material file(s)"), "{error}");
    assert_eq!(error.matches("fixture refusal").count(), 8);
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_merge_conflict_removes_backfilled_existing_key_metadata() {
    let source = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir().unwrap();
    let src = sshboss_platform::password_vault::PasswordSecretVault::new();
    let dst = sshboss_platform::password_vault::PasswordSecretVault::new();
    src.unlock_or_setup(source.path(), "source password", &NativeSecretVault::new()).unwrap();
    dst.unlock_or_setup(target.path(), "target password", &NativeSecretVault::new()).unwrap();
    let key_file = source.path().join("fixture-key");
    std::fs::write(&key_file, b"private fixture").unwrap();
    std::fs::write(source.path().join("fixture-key.pub"), b"ssh-ed25519 public").unwrap();
    let mut site = StoredSite::new("new", ProtocolScheme::Sftp, "example.test");
    site.private_key = Some(key_file.to_string_lossy().into_owned());
    let mut source_store = SessionStore::new();
    source_store.upsert(site);
    let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
    hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:source").unwrap();
    hostkeys.save_protected(&source.path().join("sshhostkeys"), &src).unwrap();
    let entries = offlineotp_entries_from_sessions(&source_store, source.path(), &src, None, false).unwrap();
    let dir = target.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    let id = "1234567890abcdef1234567890abcdef";
    let key_path = dir.join(format!("{id}.key.vault"));
    let original_key = dst.seal_local_blob(b"private fixture").unwrap();
    std::fs::write(&key_path, &original_key).unwrap();
    let mut conflicting = sshboss_engine::hostkeys::HostKeyCache::new();
    conflicting.upsert("example.test", 22, "ssh-ed25519", "SHA256:other").unwrap();
    conflicting.save_protected(&target.path().join("sshhostkeys"), &dst).unwrap();
    let old_hostkeys = std::fs::read(target.path().join("sshhostkeys")).unwrap();
    let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(target.path()).unwrap();
    let error = backup::import_legacy_key_sessions_transactional(target.path(), SessionStore::new(), offlineotp_vault::ImportedCredentialVault { entries, ignored_entries: 0 }, &dst, None, false, &lock).unwrap_err();
    assert!(error.contains("host key"), "{error}");
    assert_eq!(std::fs::read(key_path).unwrap(), original_key);
    assert_eq!(std::fs::read(target.path().join("sshhostkeys")).unwrap(), old_hostkeys);
    assert!(!dir.join(format!("{id}.label")).exists());
    assert!(!dir.join(format!("{id}.pub")).exists());
    assert!(!sshboss_engine::backup::restore_recovery_required(target.path()).unwrap());
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_shared_private_key_rejects_conflicting_public_metadata_before_backfill() {
    let root = tempfile::tempdir().unwrap();
    let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    vault.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
    let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root.path()).unwrap();
    let dir = ensure_import_key_directory(root.path()).unwrap();
    let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let private = dir.join(format!("{id}.key.vault"));
    let public = dir.join(format!("{id}.pub"));
    let encrypted = vault.seal_local_blob(b"same private fixture").unwrap();
    std::fs::write(&private, &encrypted).unwrap();
    std::fs::write(&public, b"ssh-ed25519 existing-public").unwrap();
    sshboss_engine::backup::prepare_selective_merge(root.path(), &vault, &lock).unwrap();
    let before = std::fs::read(root.path().join(".full-restore-journal")).unwrap();
    let mut key = SshKeyRecord { label: "new label".into(), public_key: "ssh-ed25519 conflicting-public".into(),
        private_key: "same private fixture".into(), host: String::new(), port: 0,
        username: String::new(), password: String::new() };
    let mut created = Vec::new();
    let error = stage_offlineotp_key(root.path(), &key, &vault, &mut created, Some(&lock)).unwrap_err();
    assert!(error.contains("conflicting public keys"), "{error}");
    assert!(created.is_empty());
    assert!(!dir.join(format!("{id}.label")).exists());
    assert_eq!(std::fs::read(&private).unwrap(), encrypted);
    assert_eq!(std::fs::read(&public).unwrap(), b"ssh-ed25519 existing-public");
    assert_eq!(std::fs::read(root.path().join(".full-restore-journal")).unwrap(), before);
    // Matching public metadata still allows a missing label to be filled,
    // with ownership limited to the new label, not the shared key pair.
    key.public_key = "ssh-ed25519 existing-public".into();
    stage_offlineotp_key(root.path(), &key, &vault, &mut created, Some(&lock)).unwrap();
    assert_eq!(created, vec![dir.join(format!("{id}.label"))]);
    assert!(sshboss_engine::backup::recover_interrupted_restore(root.path(), &vault, &lock).unwrap());
    assert!(!dir.join(format!("{id}.label")).exists());
    assert_eq!(std::fs::read(private).unwrap(), encrypted);
    assert_eq!(std::fs::read(public).unwrap(), b"ssh-ed25519 existing-public");
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_ssh_tls_and_public_only_staging_recover_after_vault_reopen() {
    let root = tempfile::tempdir().unwrap();
    let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    vault.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
    let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root.path()).unwrap();
    std::fs::write(root.path().join("sessions.ini"), b"original sessions").unwrap();
    sshboss_engine::backup::prepare_selective_merge(root.path(), &vault, &lock).unwrap();
    let key = SshKeyRecord { label: "imported".into(), public_key: "ssh-ed25519 public".into(), private_key: "private fixture".into(), host: String::new(), port: 0, username: String::new(), password: String::new() };
    let mut created = Vec::new();
    stage_offlineotp_key(root.path(), &key, &vault, &mut created, Some(&lock)).unwrap();
    let mut public = key.clone();
    public.private_key.clear();
    public.public_key = "ssh-ed25519 public-only".into();
    stage_offlineotp_key(root.path(), &public, &vault, &mut created, Some(&lock)).unwrap();
    stage_offlineotp_tls_blob(root.path(), &BASE64_STD.encode(b"TLS fixture"), &vault,
        &mut created, "TLS client certificate", Some(&lock)).unwrap();
    assert_eq!(created.len(), 5);
    assert!(created.iter().all(|path| path.is_file()));
    drop(vault);
    let reopened = sshboss_platform::password_vault::PasswordSecretVault::new();
    reopened.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
    assert!(sshboss_engine::backup::recover_interrupted_restore(root.path(), &reopened, &lock).unwrap());
    assert!(created.iter().all(|path| !path.exists()));
    assert_eq!(std::fs::read(root.path().join("sessions.ini")).unwrap(), b"original sessions");
    assert!(!sshboss_engine::backup::restore_recovery_required(root.path()).unwrap());
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_material_publication_requires_prepared_journal_and_matching_lock() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    vault.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
    let dir = ensure_import_key_directory(root.path()).unwrap();
    let files = [(dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub"), zeroize::Zeroizing::new(b"public fixture".to_vec()))];
    let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root.path()).unwrap();
    let wrong = sshboss_platform::ConfigDirectoryLock::try_acquire(other.path()).unwrap();
    let mut created = Vec::new();
    assert!(publish_import_material(root.path(), &vault, None, &files, &mut created).is_err());
    assert!(publish_import_material(root.path(), &vault, Some(&lock), &files, &mut created).is_err());
    sshboss_engine::backup::prepare_selective_merge(root.path(), &vault, &lock).unwrap();
    assert!(publish_import_material(root.path(), &vault, Some(&wrong), &files, &mut created).is_err());
    assert!(created.is_empty());
    assert!(!files[0].0.exists());
    publish_import_material(root.path(), &vault, Some(&lock), &files, &mut created).unwrap();
    assert_eq!(created.len(), 1);
    sshboss_engine::backup::commit_selective_merge(root.path(), &vault, &lock).unwrap();
    assert_eq!(std::fs::read(&files[0].0).unwrap(), b"public fixture");
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_material_write_and_directory_barrier_failures_leave_recoverable_owned_paths() {
    for failure in ["partial-write", "keys-sync", "config-sync"] {
        let root = tempfile::tempdir().unwrap();
        let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root.path()).unwrap();
        let dir = ensure_import_key_directory(root.path()).unwrap();
        let first = dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key.vault");
        let second = dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.label");
        let files = [(first.clone(), zeroize::Zeroizing::new(b"encrypted fixture".to_vec())),
                     (second.clone(), zeroize::Zeroizing::new(b"fixture label".to_vec()))];
        sshboss_engine::backup::prepare_selective_merge(root.path(), &vault, &lock).unwrap();
        let mut created = Vec::new();
        let mut syncs = Vec::new();
        let result = publish_import_material_with(root.path(), &vault, Some(&lock), &files, &mut created,
            |file, bytes| {
                use std::io::Write as _;
                if failure == "partial-write" {
                    file.write_all(&bytes[..1]).unwrap();
                    return Err("injected partial write".into());
                }
                file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| e.to_string())
            },
            |path| {
                syncs.push(path.to_path_buf());
                if (failure == "keys-sync" && path == dir.as_path())
                    || (failure == "config-sync" && path == root.path()) {
                    return Err("injected directory barrier".into());
                }
                sshboss_platform::sync_directory(path).map_err(|e| e.to_string())
            });
        assert!(result.unwrap_err().contains("injected"));
        assert_eq!(created.len(), if failure == "partial-write" { 1 } else { 2 });
        assert!(first.is_file());
        if failure == "partial-write" {
            assert_eq!(std::fs::read(&first).unwrap().len(), 1);
            assert!(!second.exists());
            assert!(syncs.is_empty());
        } else if failure == "keys-sync" {
            assert_eq!(syncs, vec![dir.clone()]);
        } else {
            assert_eq!(syncs, vec![dir.clone(), root.path().to_path_buf()]);
        }
        assert!(sshboss_engine::backup::restore_recovery_required(root.path()).unwrap());
        assert!(sshboss_engine::backup::recover_interrupted_restore(root.path(), &vault, &lock).unwrap());
        assert!(!first.exists());
        assert!(!second.exists());
    }
}

#[test]
fn key_session_import_refuses_shared_preset_and_hostkey_conflicts() {
    let src = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let source_vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    let dest_vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    source_vault.unlock_or_setup(src.path(), "source passphrase", &NativeSecretVault::new()).unwrap();
    dest_vault.unlock_or_setup(dst.path(), "destination passphrase", &NativeSecretVault::new()).unwrap();
    let mut source = SessionStore::new();
    let mut site = StoredSite::new("imported", ProtocolScheme::Sftp, "example.test");
    site.preset = "shared".into();
    source.upsert(site);
    let mut presets = sshboss_engine::presets::TransferPresetStore::default();
    presets.add_or_update(sshboss_engine::presets::TransferPreset { name: "shared".into(), newer_only: Some(true), ..Default::default() }).unwrap();
    presets.save_to_dir(src.path()).unwrap();
    let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
    hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:source").unwrap();
    hostkeys.save_protected(&src.path().join("sshhostkeys"), &source_vault).unwrap();
    let entries = offlineotp_entries_from_sessions(&source, src.path(), &source_vault, None, false).unwrap();
    let backup = offlineotp_vault::seal(&entries, "backup passphrase").unwrap();
    let opened = || offlineotp_vault::open(&backup, "backup passphrase").unwrap();
    let mut other = sshboss_engine::presets::TransferPresetStore::default();
    other.add_or_update(sshboss_engine::presets::TransferPreset { name: "SHARED".into(), newer_only: Some(false), ..Default::default() }).unwrap();
    other.save_to_dir(dst.path()).unwrap();
    for replace in [false, true] {
        let err = import_offlineotp_entries(dst.path(), SessionStore::new(), opened(), &dest_vault, None, replace).unwrap_err();
        assert!(err.contains("preset") || err.contains("host key"), "{err}");
        assert!(SessionStore::load_from_dir(dst.path(), &dest_vault).unwrap().find("imported").is_none());
    }
    presets.save_to_dir(dst.path()).unwrap();
    let mut conflicting = sshboss_engine::hostkeys::HostKeyCache::new();
    conflicting.upsert("example.test", 22, "ssh-ed25519", "SHA256:other").unwrap();
    conflicting.save_protected(&dst.path().join("sshhostkeys"), &dest_vault).unwrap();
    for replace in [false, true] {
        let err = import_offlineotp_entries(dst.path(), SessionStore::new(), opened(), &dest_vault, None, replace).unwrap_err();
        assert!(err.contains("host key"), "{err}");
        assert!(SessionStore::load_from_dir(dst.path(), &dest_vault).unwrap().find("imported").is_none());
    }
}

#[test]
fn legacy_key_pairing_uses_port_and_rejects_ambiguous_matches() {
    let login = |name: &str, port: u16| CredentialEntry::Login(LoginRecord {
        label: name.into(), url: format!("sftp://example.test:{port}"), username: "alice".into(),
        password: String::new(), metadata: BTreeMap::new(),
    });
    let key = CredentialEntry::SshKey(SshKeyRecord {
        label: "legacy-key".into(), public_key: "ssh-ed25519 AAAATEST".into(),
        private_key: "private fixture".into(), host: "EXAMPLE.TEST".into(), port: 2222,
        username: "alice".into(), password: String::new(),
    });
    let planned = plan_offlineotp_import(offlineotp_vault::ImportedCredentialVault {
        entries: vec![login("standard", 22), login("alternate", 2222), key.clone()], ignored_entries: 0,
    }, None).unwrap();
    assert!(planned.sites.iter().find(|site| site.site.name == "standard").unwrap().ssh_key.is_none());
    assert_eq!(planned.sites.iter().find(|site| site.site.name == "alternate").unwrap().ssh_key.as_ref().unwrap().label, "legacy-key");
    let ambiguous = plan_offlineotp_import(offlineotp_vault::ImportedCredentialVault {
        entries: vec![login("one", 2222), login("two", 2222), key], ignored_entries: 0,
    }, None);
    assert!(ambiguous.err().unwrap().contains("multiple saved sessions"));
}

#[test]
fn key_session_replacement_removes_case_variant_and_old_unreadable_secrets() {
    let root = tempfile::tempdir().unwrap();
    let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    vault.unlock_or_setup(root.path(), "local vault password", &NativeSecretVault::new()).unwrap();
    let key = root.path().join("source-key");
    std::fs::write(&key, "private key fixture").unwrap();
    let mut source = SessionStore::new();
    let mut incoming = StoredSite::new("example", ProtocolScheme::Sftp, "new.example");
    incoming.private_key = Some(key.to_string_lossy().into_owned());
    source.upsert(incoming);
    let entries = offlineotp_entries_from_sessions(&source, root.path(), &vault, None, false).unwrap();
    let mut existing = SessionStore::new();
    let mut old = StoredSite::new("EXAMPLE", ProtocolScheme::Sftp, "old.example");
    old.key_passphrase_raw = Some("sshboss1$unreadable".into());
    existing.upsert(old);
    existing.save_to_dir(root.path(), &vault).unwrap();
    let result = import_offlineotp_entries(root.path(), existing, offlineotp_vault::ImportedCredentialVault {
        entries, ignored_entries: 0,
    }, &vault, None, true).unwrap();
    assert_eq!(result.0, 1);
    let saved = SessionStore::load_from_dir(root.path(), &vault).unwrap();
    assert_eq!(saved.sites().len(), 1);
    let site = saved.find("example").unwrap();
    assert_eq!(site.name, "example");
    assert_eq!(site.host, "new.example");
    assert!(site.private_key.as_deref().unwrap().starts_with("vaultkey://"));
    assert!(site.key_passphrase_raw.is_none());
}

#[test]
fn offlineotp_vault_round_trip_restores_login_and_ssh_key_without_source_paths() {
    let temp = tempfile::tempdir().unwrap();
    let source_key = temp.path().join("original-id_ed25519");
    let source_public = temp.path().join("original-id_ed25519.pub");
    std::fs::write(&source_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
    std::fs::write(&source_public, "ssh-ed25519 AAAATEST user@example\n").unwrap();

    let mut source = SessionStore::new();
    let mut site = StoredSite::new("primary", ProtocolScheme::Sftp, "sftp.example.test");
    site.username = "deploy".into();
    site.password = Some("login-secret".into());
    site.private_key = Some(source_key.to_string_lossy().into_owned());
    site.local_directory = temp.path().join("local-source").to_string_lossy().into_owned();
    source.upsert(site);

    let _source_path = source_key.to_string_lossy().into_owned();
    let config_root = temp.path().join("config");
    std::fs::create_dir_all(&config_root).unwrap();
    let secret_vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    secret_vault.unlock_or_setup(&config_root, "correct horse battery staple", &NativeSecretVault::new()).unwrap();
    let mut entries = offlineotp_entries_from_sessions(&source, &config_root, &secret_vault, None, false).unwrap();
    assert!(entries.iter().any(|entry| match entry {
        CredentialEntry::Login(login) => {
            let raw_json = &login.metadata[OFFLINEOTP_SESSION_JSON];
            let decoded: StoredSite = serde_json::from_str(raw_json).unwrap();
            !raw_json.contains("original-id_ed25519")
                && decoded.private_key.is_none()
                && decoded.local_directory.is_empty()
        }
        _ => false,
    }));
    // Simulate an older backup that did contain a remote local folder.
    for entry in &mut entries {
        if let CredentialEntry::Login(login) = entry {
            let raw = login.metadata.get_mut(OFFLINEOTP_SESSION_JSON).unwrap();
            let mut legacy: StoredSite = serde_json::from_str(raw).unwrap();
            legacy.local_directory = "/old/home".into();
            *raw = serde_json::to_string(&legacy).unwrap();
        }
    }
    let encrypted = offlineotp_vault::seal(&entries, "correct horse battery staple").unwrap();
    let opened = offlineotp_vault::open(&encrypted, "correct horse battery staple").unwrap();
    let (imported, skipped, ignored) = import_offlineotp_entries(
        &config_root,
        SessionStore::new(),
        opened,
        &secret_vault,
        None,
        false,
    ).unwrap();
    assert_eq!((imported, skipped, ignored), (1, 0, 0));

    let restored = SessionStore::load_from_dir(&config_root, &secret_vault).unwrap();
    let restored = restored.find("primary").unwrap();
    assert_eq!(restored.username, "deploy");
    assert!(restored.local_directory.is_empty());
    assert_eq!(restored.password.as_deref(), Some("login-secret"));
    let restored_key_ref = restored.private_key.as_deref().unwrap();
    let restored_key_id = restored_key_ref.strip_prefix(LOCAL_VAULT_KEY_PREFIX).unwrap();
    let restored_key = config_root.join("keys").join(format!("{restored_key_id}.key.vault"));
    let ciphertext = std::fs::read(&restored_key).unwrap();
    assert!(!ciphertext.windows(b"OPENSSH PRIVATE KEY".len()).any(|window| window == b"OPENSSH PRIVATE KEY"));
    let opened_private = secret_vault.open_local_blob(&ciphertext).unwrap();
    let source_private = std::fs::read(&source_key).unwrap();
    assert_eq!(opened_private.as_slice(), source_private.as_slice());
    let mut connect_spec = sshboss_engine::url_and_raw::ParsedSiteSpec::default();
    connect_spec.session.keyfile = Some(restored_key_ref.to_string());
    let temporary = materialize_vault_key_paths(&mut connect_spec, &config_root, &secret_vault).unwrap();
    let temporary_path = PathBuf::from(connect_spec.session.keyfile.as_deref().unwrap());
    assert_eq!(std::fs::read(&temporary_path).unwrap(), source_private);
    drop(temporary);
    assert!(!temporary_path.exists());
    let sessions_ini = std::fs::read_to_string(config_root.join("sessions.ini")).unwrap();
    assert!(!sessions_ini.contains("login-secret"));
    assert!(!sessions_ini.contains(source_key.to_string_lossy().as_ref()));
}

#[tokio::test]
async fn key_session_export_import_preserves_all_stored_session_aspects() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let src_svc = CommanderService::new(src_dir.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst_svc = CommanderService::new(dst_dir.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    src_svc.secret_vault.unlock_or_setup(src_dir.path(), "source vault passphrase", &NativeSecretVault::new()).unwrap();
    dst_svc.secret_vault.unlock_or_setup(dst_dir.path(), "destination vault passphrase", &NativeSecretVault::new()).unwrap();

    let main_key_file = src_dir.path().join("id_ed25519");
    let main_pub_file = src_dir.path().join("id_ed25519.pub");
    let tun_key_file = src_dir.path().join("bastion_ed25519");
    let pub_only_file = src_dir.path().join("agent_only.pub");
    std::fs::write(&main_key_file, "-----BEGIN OPENSSH PRIVATE KEY-----\nmain-private\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
    std::fs::write(&main_pub_file, "ssh-ed25519 AAAAMAIN deploy@prod\n").unwrap();
    std::fs::write(&tun_key_file, "-----BEGIN OPENSSH PRIVATE KEY-----\nbastion-private\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
    std::fs::write(&pub_only_file, "ssh-ed25519 AAAAPUBONLY agent@host\n").unwrap();

    let ca_file = src_dir.path().join("root-ca.pem");
    let ca_dir = src_dir.path().join("ca-dir");
    std::fs::create_dir_all(&ca_dir).unwrap();
    let ca_extra = ca_dir.join("01234567.0");
    let tls_cert = src_dir.path().join("client.crt");
    let tls_key = src_dir.path().join("client.key");
    let pin_pub = src_dir.path().join("server-spki.pub");
    std::fs::write(&ca_file, "-----BEGIN CERTIFICATE-----\nCA-ONE\n-----END CERTIFICATE-----\n").unwrap();
    std::fs::write(&ca_extra, "-----BEGIN CERTIFICATE-----\nCA-TWO\n-----END CERTIFICATE-----\n").unwrap();
    std::fs::write(&tls_cert, "-----BEGIN CERTIFICATE-----\nCLIENT-CERT\n-----END CERTIFICATE-----\n").unwrap();
    std::fs::write(&tls_key, "-----BEGIN PRIVATE KEY-----\nCLIENT-SECRET-KEY\n-----END PRIVATE KEY-----\n").unwrap();
    let mut spki_der = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    spki_der.extend_from_slice(&[0x5au8; 32]);
    std::fs::write(
        &pin_pub,
        format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", BASE64_STD.encode(&spki_der)),
    ).unwrap();

    let mut preset_store = sshboss_engine::presets::TransferPresetStore::default();
    let preset = sshboss_engine::presets::TransferPreset {
        name: "NightlySync".into(),
        transfer_mode: Some(sshboss_types::TransferMode::Binary),
        newer_only: Some(true),
        speed_kbytes_per_sec: Some(4096),
        mask: "*.tar.gz|*.tmp".into(),
        ..Default::default()
    };
    preset_store.add_or_update(preset).unwrap();
    preset_store.save_to_dir(src_dir.path()).unwrap();

    let mut hk_cache = sshboss_engine::hostkeys::HostKeyCache::new();
    hk_cache.upsert("prod.example.test", 2222, "ssh-ed25519", "SHA256:PrimaryKeyFp").unwrap();
    hk_cache.upsert("dr.example.test", 2223, "ssh-ed25519", "SHA256:AltKeyFp").unwrap();
    hk_cache.upsert("bastion.example.test", 2200, "ssh-ed25519", "SHA256:BastionKeyFp").unwrap();
    hk_cache.upsert("unrelated.example.test", 22, "ssh-ed25519", "SHA256:UnrelatedKeyFp").unwrap();
    hk_cache.save_protected(&src_dir.path().join("sshhostkeys"), src_svc.secret_vault.as_ref()).unwrap();

    let mut store = SessionStore::new();

    // 1. Rich SFTP session with folder path in name, note, color, sudo_password_auto, proxy, jump-host, alt-host, preset, hostkeys
    let mut sftp = StoredSite::new("Production/ClusterA/Prod Bastion SFTP", ProtocolScheme::Sftp, "prod.example.test");
    sftp.port = 2222;
    sftp.username = "DOMAIN\\alice smith".into();
    sftp.password = Some("sftp-pass".into());
    sftp.private_key = Some(main_key_file.to_string_lossy().into_owned());
    sftp.key_passphrase = Some("main-key-pass".into());
    sftp.hostkey = Some("ssh-ed25519 255 SHA256:PrimaryKeyFp".into());
    sftp.remote_directory = "/srv/releases".into();
    sftp.local_directory = "/var/staging/releases".into();
    sftp.preset = "NightlySync".into();
    sftp.last_used = Some(1_795_176_000);
    sftp.proxy_method = "3".into();
    sftp.proxy_host = "proxy.internal.test".into();
    sftp.proxy_port = 8080;
    sftp.proxy_username = "proxy-user".into();
    sftp.proxy_password = Some("proxy-secret".into());
    sftp.proxy_dns = "2".into();
    sftp.proxy_localhost = true;
    sftp.proxy_exclude = "*.local;127.0.0.1".into();
    sftp.tunnel.enabled = true;
    sftp.tunnel.host = "bastion.example.test".into();
    sftp.tunnel.port = 2200;
    sftp.tunnel.username = "jump user".into();
    sftp.tunnel.password = Some("jump-pass".into());
    sftp.tunnel.keyfile = Some(tun_key_file.to_string_lossy().into_owned());
    sftp.tunnel.local_port = 12222;
    sftp.tunnel.hostkey = "ssh-ed25519 255 SHA256:BastionKeyFp".into();
    sftp.tunnel_passphrase = Some("jump-key-pass".into());
    sftp.extra_fields.insert("color".into(), "#22aa88".into());
    sftp.extra_fields.insert("note".into(), "Primary release node".into());
    sftp.extra_fields.insert("sudo_password_auto".into(), "1".into());
    sftp.extra_fields.insert("alt_hostname".into(), "dr.example.test".into());
    sftp.extra_fields.insert("alt_port".into(), "2223".into());
    sftp.extra_fields.insert("alt_fallback".into(), "1".into());
    sftp.extra_fields.insert("auto_reconnect".into(), "1".into());
    sftp.extra_fields.insert("auto_reconnect_seconds".into(), "45".into());
    sftp.extra_fields.insert("auth_gssapi".into(), "1".into());
    sftp.extra_fields.insert("gssapi_fwd_tgt".into(), "1".into());
    store.upsert(sftp);

    // 2. FTPS mTLS session with CA file + CA dir + client cert + client key + file-based SPKI pin
    let mut ftps = StoredSite::new("Vault FTPS mTLS", ProtocolScheme::Ftp, "ftps.example.test");
    ftps.port = 990;
    ftps.username = "ftps-client".into();
    ftps.password = Some("ftps-secret".into());
    ftps.remote_directory = "/incoming".into();
    ftps.local_directory = "/var/outgoing".into();
    ftps.extra_fields.insert("ftps".into(), "1".into());
    ftps.extra_fields.insert("ftp_pasv_mode".into(), "1".into());
    ftps.extra_fields.insert("ftp_use_mlsd".into(), "1".into());
    ftps.extra_fields.insert("min_tls_version".into(), "12".into());
    ftps.extra_fields.insert("max_tls_version".into(), "13".into());
    ftps.extra_fields.insert("ca_certificate_file".into(), ca_file.to_string_lossy().into_owned());
    ftps.extra_fields.insert("ca_certificate_dir".into(), ca_dir.to_string_lossy().into_owned());
    ftps.extra_fields.insert("tls_certificate_file".into(), tls_cert.to_string_lossy().into_owned());
    ftps.extra_fields.insert("tls_certificate_key_file".into(), tls_key.to_string_lossy().into_owned());
    ftps.extra_fields.insert("pinned_public_key".into(), pin_pub.to_string_lossy().into_owned());
    store.upsert(ftps);

    // 3. Dual-local workspace session
    let left_local = dst_dir.path().join("pane-left");
    let right_local = dst_dir.path().join("pane-right");
    std::fs::create_dir_all(&left_local).unwrap();
    std::fs::create_dir_all(&right_local).unwrap();
    let mut local_site = StoredSite::new("Workspaces/Dual Local Workspace", ProtocolScheme::Local, "");
    local_site.local_directory = left_local.to_string_lossy().into_owned();
    local_site.extra_fields.insert("other_local_dir".into(), right_local.to_string_lossy().into_owned());
    store.upsert(local_site);

    // 4. S3 session + 5. Public-only SSH key session
    let mut s3_site = StoredSite::new("Object Archive S3", ProtocolScheme::S3, "s3.amazonaws.com");
    s3_site.port = 443;
    s3_site.remote_directory = "/archive-bucket/prefix".into();
    s3_site.extra_fields.insert("s3_access_key".into(), "AKIAEXAMPLE123".into());
    s3_site.extra_fields.insert("s3_secret_key".into(), "s3-super-secret".into());
    s3_site.extra_fields.insert("s3_region".into(), "ap-southeast-1".into());
    s3_site.extra_fields.insert("s3_url_style".into(), "path".into());
    s3_site.extra_fields.insert("s3_sse".into(), "aws:kms".into());
    s3_site.extra_fields.insert("s3_kms_key".into(), "alias/sshboss".into());
    store.upsert(s3_site);

    let mut pub_site = StoredSite::new("Agent Public Only", ProtocolScheme::Sftp, "agent.example.test");
    pub_site.username = "ops".into();
    pub_site.private_key = Some(pub_only_file.to_string_lossy().into_owned());
    store.upsert(pub_site);

    store.save_to_dir(src_dir.path(), src_svc.secret_vault.as_ref()).unwrap();

    // Export via /api/vault/export and scan + import into destination via /api/vault/scan & /api/vault/import
    let export_reply = src_svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/export".into(),
        body: json!({"password": "interchange-password-123"}),
    });
    assert_eq!(export_reply.status, 200, "{}", export_reply.payload);
    let backup_b64 = export_reply.payload["data_base64"].as_str().unwrap().to_string();

    let scan_reply = dst_svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/scan".into(),
        body: json!({"password": "interchange-password-123", "data_base64": backup_b64}),
    });
    assert_eq!(scan_reply.status, 200, "{}", scan_reply.payload);
    let sessions = scan_reply.payload["categories"].as_array().unwrap().iter().find(|category| category["name"] == "sessions").unwrap();
    assert_eq!(sessions["items"].as_array().unwrap().len(), 5);

    // Seed a stale auto-reconnect intention on destination for a session we will overwrite with replace=true
    let mut stale_store = SessionStore::new();
    let stale_site = StoredSite::new("Production/ClusterA/Prod Bastion SFTP", ProtocolScheme::Sftp, "old.example.test");
    let mut stale_intentions = auto_reconnect::Intentions::new();
    stale_intentions.insert("Production/ClusterA/Prod Bastion SFTP".into(), auto_reconnect::Identity::of(&stale_site));
    stale_store.upsert(stale_site);
    stale_store.save_to_dir(dst_dir.path(), dst_svc.secret_vault.as_ref()).unwrap();
    auto_reconnect::save(dst_dir.path(), dst_svc.secret_vault.as_ref(), &stale_intentions).unwrap();

    // The destination changed after the first scan: review it again before
    // confirming the individual replacement.
    let reviewed = dst_svc.dispatch(ApiEnvelope {
        method: "POST".into(), path: "/api/vault/scan".into(),
        body: json!({"password": "interchange-password-123", "data_base64": backup_b64}),
    });
    assert_eq!(reviewed.status, 200, "{}", reviewed.payload);
    let import_reply = dst_svc.dispatch(reviewed_replace_request(&dst_svc, "/api/vault/import", "interchange-password-123", &backup_b64));
    assert_eq!(import_reply.status, 200, "{}", import_reply.payload);

    // Stale auto-reconnect intention for overwritten site was cleaned up
    assert!(auto_reconnect::load(dst_dir.path(), dst_svc.secret_vault.as_ref()).unwrap().is_empty());

    let restored_store = SessionStore::load_from_dir(dst_dir.path(), dst_svc.secret_vault.as_ref()).unwrap();

    // Verify 1: SFTP session + hostkeys + preset
    let r_sftp = restored_store.find("Production/ClusterA/Prod Bastion SFTP").unwrap();
    assert_eq!(r_sftp.username, "DOMAIN\\alice smith");
    assert_eq!(r_sftp.password.as_deref(), Some("sftp-pass"));
    assert_eq!(r_sftp.key_passphrase.as_deref(), Some("main-key-pass"));
    assert_eq!(r_sftp.remote_directory, "/srv/releases");
    assert!(r_sftp.local_directory.is_empty());
    assert_eq!(r_sftp.preset, "NightlySync");
    assert_eq!(r_sftp.last_used, Some(1_795_176_000));
    assert_eq!(r_sftp.proxy_password.as_deref(), Some("proxy-secret"));
    assert!(r_sftp.proxy_localhost);
    assert_eq!(r_sftp.tunnel.username, "jump user");
    assert_eq!(r_sftp.tunnel.password.as_deref(), Some("jump-pass"));
    assert_eq!(r_sftp.tunnel_passphrase.as_deref(), Some("jump-key-pass"));
    assert!(r_sftp.tunnel.keyfile.as_deref().unwrap().starts_with(LOCAL_VAULT_KEY_PREFIX));
    assert_eq!(r_sftp.extra_fields.get("color").map(String::as_str), Some("#22aa88"));
    assert_eq!(r_sftp.extra_fields.get("note").map(String::as_str), Some("Primary release node"));
    assert_eq!(r_sftp.extra_fields.get("sudo_password_auto").map(String::as_str), Some("1"));
    assert_eq!(r_sftp.extra_fields.get("alt_hostname").map(String::as_str), Some("dr.example.test"));
    assert_eq!(r_sftp.extra_fields.get("alt_port").map(String::as_str), Some("2223"));
    assert_eq!(r_sftp.extra_fields.get("alt_fallback").map(String::as_str), Some("1"));
    assert_eq!(r_sftp.extra_fields.get("auto_reconnect").map(String::as_str), Some("1"));
    assert_eq!(r_sftp.extra_fields.get("auto_reconnect_seconds").map(String::as_str), Some("45"));

    let dst_hk = sshboss_engine::hostkeys::HostKeyCache::load_protected(
        &dst_dir.path().join("sshhostkeys"),
        dst_svc.secret_vault.as_ref(),
    ).unwrap();
    assert_eq!(dst_hk.lookup("prod.example.test", 2222, "ssh-ed25519"), Some("SHA256:PrimaryKeyFp"));
    assert_eq!(dst_hk.lookup("dr.example.test", 2223, "ssh-ed25519"), Some("SHA256:AltKeyFp"));
    assert_eq!(dst_hk.lookup("bastion.example.test", 2200, "ssh-ed25519"), Some("SHA256:BastionKeyFp"));
    assert_eq!(dst_hk.lookup("unrelated.example.test", 22, "ssh-ed25519"), None);

    let dst_presets = sshboss_engine::presets::TransferPresetStore::load_from_dir(dst_dir.path()).unwrap();
    let restored_preset = dst_presets.find("NightlySync").unwrap();
    assert_eq!(restored_preset.speed_kbytes_per_sec, Some(4096));
    assert_eq!(restored_preset.mask, "*.tar.gz|*.tmp");

    // Verify 2: FTPS mTLS session + vaulttls:// materialization + SPKI pin normalization
    let r_ftps = restored_store.find("Vault FTPS mTLS").unwrap();
    assert!(r_ftps.extra_fields.get("ca_certificate_file").unwrap().starts_with(LOCAL_VAULT_TLS_PREFIX));
    assert!(!r_ftps.extra_fields.contains_key("ca_certificate_dir"));
    assert!(r_ftps.extra_fields.get("tls_certificate_file").unwrap().starts_with(LOCAL_VAULT_TLS_PREFIX));
    assert!(r_ftps.extra_fields.get("tls_certificate_key_file").unwrap().starts_with(LOCAL_VAULT_TLS_PREFIX));
    assert!(r_ftps.extra_fields.get("pinned_public_key").unwrap().starts_with("sha256//"));
    let mut tls_spec = sshboss_engine::url_and_raw::site_spec_from_stored(r_ftps).unwrap();
    let temp_tls = materialize_vault_key_paths(&mut tls_spec, dst_dir.path(), dst_svc.secret_vault.as_ref()).unwrap();
    let mat_ca = std::fs::read_to_string(tls_spec.raw_fields.get("ca_certificate_file").unwrap()).unwrap();
    assert!(mat_ca.contains("CA-ONE") && mat_ca.contains("CA-TWO"));
    let mat_key_path = PathBuf::from(tls_spec.raw_fields.get("tls_certificate_key_file").unwrap());
    assert!(std::fs::read_to_string(&mat_key_path).unwrap().contains("CLIENT-SECRET-KEY"));
    drop(temp_tls);
    assert!(!mat_key_path.exists());

    // Verify 3: Dual-local session opens directly as a local dual-pane tab
    let r_local = restored_store.find("Workspaces/Dual Local Workspace").unwrap();
    assert_eq!(r_local.local_directory, left_local.to_string_lossy());
    assert_eq!(r_local.extra_fields.get("other_local_dir").map(String::as_str), Some(right_local.to_string_lossy().as_ref()));
    let open_local = dst_svc.dispatch_async(ApiEnvelope {
        method: "POST".into(),
        path: "/api/tabs/open".into(),
        body: json!({"site_name": "Workspaces/Dual Local Workspace", "session": {"protocol": "local"}}),
    }).await;
    assert_eq!(open_local.status, 200, "{}", open_local.payload);
    assert_eq!(open_local.payload["tab"]["is_local"], true);
    assert_eq!(
        std::fs::canonicalize(open_local.payload["tab"]["local_dir"].as_str().unwrap()).unwrap(),
        std::fs::canonicalize(&left_local).unwrap(),
    );
    assert_eq!(
        std::fs::canonicalize(open_local.payload["tab"]["other_local_dir"].as_str().unwrap()).unwrap(),
        std::fs::canonicalize(&right_local).unwrap(),
    );

    // Verify 4 & 5: S3 credentials and re-export of public-only SSH key + vaulttls:// blobs
    let r_s3 = restored_store.find("Object Archive S3").unwrap();
    assert_eq!(r_s3.extra_fields.get("s3_access_key").map(String::as_str), Some("AKIAEXAMPLE123"));
    assert_eq!(r_s3.extra_fields.get("s3_secret_key").map(String::as_str), Some("s3-super-secret"));
    assert_eq!(r_s3.extra_fields.get("s3_region").map(String::as_str), Some("ap-southeast-1"));

    let reexport = dst_svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/export".into(),
        body: json!({"password": "second-hop-password"}),
    });
    assert_eq!(reexport.status, 200, "{}", reexport.payload);
    let third_dir = tempfile::tempdir().unwrap();
    let third_svc = CommanderService::new(third_dir.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    third_svc.secret_vault.unlock_or_setup(third_dir.path(), "third vault passphrase", &NativeSecretVault::new()).unwrap();
    let third_import = third_svc.dispatch(reviewed_replace_request(&third_svc, "/api/vault/import", "second-hop-password", reexport.payload["data_base64"].as_str().unwrap()));
    assert_eq!(third_import.status, 200, "{}", third_import.payload);
    let third_store = SessionStore::load_from_dir(third_dir.path(), third_svc.secret_vault.as_ref()).unwrap();
    let third_pub = third_store.find("Agent Public Only").unwrap();
    assert!(third_pub.extra_fields.get("sshboss_public_key_file").unwrap().starts_with(LOCAL_VAULT_PUBLIC_KEY_PREFIX));

    // Full portable backup also round-trips vaulttls:// blobs cleanly
    let full_bak = dst_svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/export".into(),
        body: json!({"password": "full-backup-password"}),
    });
    assert_eq!(full_bak.status, 200, "{}", full_bak.payload);
    let fourth_dir = tempfile::tempdir().unwrap();
    let fourth_svc = CommanderService::new(fourth_dir.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    fourth_svc.secret_vault.unlock_or_setup(fourth_dir.path(), "fourth vault passphrase", &NativeSecretVault::new()).unwrap();
    let full_restore = fourth_svc.dispatch(reviewed_replace_request(&fourth_svc, "/api/backup/import", "full-backup-password", full_bak.payload["data_base64"].as_str().unwrap()));
    assert_eq!(full_restore.status, 200, "{}", full_restore.payload);
    let full_store = SessionStore::load_from_dir(fourth_dir.path(), fourth_svc.secret_vault.as_ref()).unwrap();
    let full_public = full_store.find("Agent Public Only").unwrap().extra_fields.get("sshboss_public_key_file").unwrap();
    let id = full_public.strip_prefix(LOCAL_VAULT_PUBLIC_KEY_PREFIX).unwrap();
    assert_eq!(std::fs::read_to_string(fourth_dir.path().join("keys").join(format!("{id}.pub"))).unwrap(), "ssh-ed25519 AAAAPUBONLY agent@host\n");

    // Security checks: reject cross-host sshhostkeys poisoning and local-path pinned_public_key injection
    let poisoned_hk = BASE64_STD.encode("evil.example.test@22 ssh-ed25519 SHA256:EvilFp\n");
    let poisoned_vault = offlineotp_vault::seal(&[CredentialEntry::Login(LoginRecord {
        label: "Poisoned".into(),
        url: "sftp://good.example.test:22".into(),
        username: "alice".into(),
        password: String::new(),
        metadata: BTreeMap::from([(OFFLINEOTP_CACHED_HOSTKEYS_B64.into(), poisoned_hk)]),
    })], "password").unwrap();
    let opened_poisoned = offlineotp_vault::open(&poisoned_vault, "password").unwrap();
    assert!(plan_offlineotp_import(opened_poisoned, None).is_err());

    let mut bad_pin_site = StoredSite::new("BadPin", ProtocolScheme::Ftp, "ftp.example.test");
    bad_pin_site.extra_fields.insert("pinned_public_key".into(), ca_file.to_string_lossy().into_owned());
    assert!(validate_imported_site(&bad_pin_site).is_err());
}

#[test]
fn full_restore_rejects_active_queue_and_locked_vault() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let src = CommanderService::new(source.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let dst = CommanderService::new(destination.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    src.secret_vault.unlock_or_setup(source.path(), "source vault password", &NativeSecretVault::new()).unwrap();
    dst.secret_vault.unlock_or_setup(destination.path(), "destination vault password", &NativeSecretVault::new()).unwrap();
    let exported = src.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/export".into(),
        body: json!({"password": "independent backup password"}),
    });
    let encoded = exported.payload["data_base64"].as_str().unwrap().to_string();
    let restore_req = || ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/import".into(),
        body: json!({
            "password": "independent backup password",
            "data_base64": encoded,
            "confirm_replace": true,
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
async fn vault_unlock_waits_for_config_activity_before_recovery_or_migration() {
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
    vault.unlock_or_setup(root, "destination vault password", &NativeSecretVault::new()).unwrap();
    let mut sites = SessionStore::new();
    sites.upsert(StoredSite::new("original", ProtocolScheme::Sftp, "original.example"));
    sites.save_to_dir(root, &vault).unwrap();
    let mut prefs = UserPreferences::default();
    prefs.speed = 27;
    PreferencesStore::save(root, &prefs).unwrap();
    let names = ["sessions.ini", "workspaces.json", "bookmarks.json", "preferences.json", "accounts.ini", "sshhostkeys", "explorer-commands.json", "custom-commands.json", "monitor.json", "transfer-presets.ini", "auto-reconnect.json"];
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
    let export = || ApiEnvelope { method: "POST".into(), path: "/api/backup/export".into(), body: json!({"password": password}) };
    assert_ne!(src.dispatch(export()).status, 200);
    src.secret_vault.unlock_or_setup(source.path(), "source vault password", &NativeSecretVault::new()).unwrap();
    dst.secret_vault.unlock_or_setup(destination.path(), "destination vault password", &NativeSecretVault::new()).unwrap();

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
    let restore = |pass: &str, confirmed: bool| ApiEnvelope { method: "POST".into(), path: "/api/backup/import".into(), body: json!({"password": pass, "data_base64": encoded, "confirm_replace": confirmed}) };
    assert_eq!(dst.dispatch(restore(password, false)).status, 400);
    assert_eq!(dst.dispatch(restore("incorrect backup password", true)).status, 400);
    assert_eq!(std::fs::read(destination.path().join("sessions.key")).unwrap(), before);

    // Staging a shell upload manifest from a separate call works alongside
    // the lifetime config lock and survives a configuration restore.
    let staged_file = destination.path().join("upload-me.txt");
    std::fs::write(&staged_file, b"hello").unwrap();
    assert_eq!(cli_actions::shell_upload(destination.path(), &[staged_file]).exit_code, 0);

    assert_eq!(dst.dispatch(reviewed_replace_request(&dst, "/api/backup/import", password, encoded)).status, 200);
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

#[test]
fn key_session_backup_selection_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let config_root = temp.path().join("config");
    std::fs::create_dir_all(&config_root).unwrap();
    let secret_vault = sshboss_platform::password_vault::PasswordSecretVault::new();
    secret_vault.unlock_or_setup(&config_root, "correct horse battery staple", &NativeSecretVault::new()).unwrap();

    let mut source = SessionStore::new();
    let mut primary = StoredSite::new("primary", ProtocolScheme::Sftp, "sftp.example.test");
    primary.username = "deploy".into();
    primary.password = Some("login-secret".into());
    primary.key_passphrase = Some("key-secret".into());
    source.upsert(primary);
    let mut secondary = StoredSite::new("secondary", ProtocolScheme::Sftp, "other.example.test");
    secondary.username = "ops".into();
    secondary.password = Some("second-secret".into());
    source.upsert(secondary);

    // Export everything, then re-import only one of the two sites.
    let entries = offlineotp_entries_from_sessions(&source, &config_root, &secret_vault, None, false).unwrap();
    assert_eq!(entries.iter().filter(|entry| matches!(entry, CredentialEntry::Login(_))).count(), 2);
    let sealed = offlineotp_vault::seal(&entries, "correct horse battery staple").unwrap();
    let opened = offlineotp_vault::open(&sealed, "correct horse battery staple").unwrap();
    let only_primary = std::collections::HashSet::from(["primary".to_string()]);
    let (imported, skipped, ignored) = import_offlineotp_entries(
        &config_root,
        SessionStore::new(),
        opened,
        &secret_vault,
        Some(&only_primary),
        false,
    ).unwrap();
    assert_eq!((imported, skipped, ignored), (1, 0, 0));
    let restored = SessionStore::load_from_dir(&config_root, &secret_vault).unwrap();
    assert!(restored.find("primary").is_some());
    assert!(restored.find("secondary").is_none());
    assert_eq!(restored.find("primary").unwrap().key_passphrase.as_deref(), Some("key-secret"));

    // replace=true overwrites a selected same-named session but still
    // never touches sessions outside the selection.
    let mut replacement = StoredSite::new("primary", ProtocolScheme::Sftp, "moved.example.test");
    replacement.username = "deploy".into();
    replacement.password = Some("rotated-secret".into());
    let mut rotated = SessionStore::new();
    rotated.upsert(replacement);
    let entries = offlineotp_entries_from_sessions(&rotated, &config_root, &secret_vault, None, false).unwrap();
    let sealed = offlineotp_vault::seal(&entries, "correct horse battery staple").unwrap();
    let opened = offlineotp_vault::open(&sealed, "correct horse battery staple").unwrap();
    let only_primary = std::collections::HashSet::from(["primary".to_string()]);
    let existing = SessionStore::load_from_dir(&config_root, &secret_vault).unwrap();
    let (imported, skipped, ignored) = import_offlineotp_entries(
        &config_root,
        existing,
        opened,
        &secret_vault,
        Some(&only_primary),
        true,
    ).unwrap();
    assert_eq!((imported, skipped, ignored), (1, 0, 0));
    let restored = SessionStore::load_from_dir(&config_root, &secret_vault).unwrap();
    assert_eq!(restored.find("primary").unwrap().host, "moved.example.test");
    assert_eq!(restored.find("primary").unwrap().password.as_deref(), Some("rotated-secret"));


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
    let exported = service.dispatch(request("/api/vault/export", json!({"password":"disposable backup password"})));
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let bytes = BASE64_STD.decode(exported.payload["data_base64"].as_str().unwrap()).unwrap();
    assert!(!bytes.windows(private.len()).any(|part| part == private.as_bytes()));
    std::fs::write(output.join("interchange.bin"), bytes).unwrap();
    let full = service.dispatch(request("/api/backup/export", json!({"password":"disposable backup password"})));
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
        let import = |password: &str, bytes: &[u8]| request("POST", if full { "/api/backup/import" } else { "/api/vault/import" },
            json!({"password":password, "data_base64":BASE64_STD.encode(bytes), "confirm_replace":true}));
        assert_ne!(service.dispatch(import("wrong password", &encrypted)).status, 200);
        let mut damaged = encrypted.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert_ne!(service.dispatch(import("disposable backup password", &damaged)).status, 200);
        assert_eq!(std::fs::read(&container).unwrap(), original);
        let imported = service.dispatch(reviewed_replace_request(&service,
            if full { "/api/backup/import" } else { "/api/vault/import" },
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
/// directions between the desktop container and legacy file backend.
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
        let former_folder = source_cfg.path().join("former-local-folder");
        std::fs::create_dir(&former_folder).unwrap();
        let saved = source.dispatch(request("POST", "/api/sessions/save", json!({"name":"portable", "session":{"protocol":"sftp", "host":"127.0.0.1", "port":port, "username":"testuser", "keyfile":key.payload["reference"], "local_dir":former_folder}})));
        assert_eq!(saved.status, 200, "{}", saved.payload);
        // Simulate a backup created before remote local folders were ignored.
        let mut store = SessionStore::load_from_dir(&source.config_root(), source.secret_vault.as_ref()).unwrap();
        let mut legacy = store.find("portable").unwrap().clone();
        legacy.local_directory = former_folder.to_string_lossy().into_owned();
        store.upsert(legacy);
        store.save_to_dir(&source.config_root(), source.secret_vault.as_ref()).unwrap();
        let backup = source.dispatch(request("POST", "/api/vault/export", json!({"password":"backup password"})));
        assert_eq!(backup.status, 200, "{}", backup.payload);
        let imported = target.dispatch(reviewed_replace_request(&target, "/api/vault/import", "backup password", backup.payload["data_base64"].as_str().unwrap()));
        assert_eq!(imported.status, 200, "{}", imported.payload);
        std::fs::remove_dir(&former_folder).unwrap();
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
    let encoded = src.dispatch(request("POST", "/api/vault/export", json!({"password":"backup password", "sessions":[], "include_vault_keys":true})));
    assert_eq!(encoded.status, 200, "{}", encoded.payload);
    let data = encoded.payload["data_base64"].as_str().unwrap();
    let sealed = BASE64_STD.decode(data).unwrap();
    assert!(!sealed.windows(key.len()).any(|window| window == key.as_bytes()));
    let scanned = dst.dispatch(request("POST", "/api/vault/scan", json!({"password":"backup password", "data_base64":data})));
    assert_eq!(scanned.status, 200, "{}", scanned.payload);
    let keys = scanned.payload["categories"].as_array().unwrap().iter().find(|item| item["name"] == "ssh_keys").unwrap();
    assert_eq!(keys["items"].as_array().unwrap().len(), 1);
    let restored = dst.dispatch(reviewed_replace_request(&dst, "/api/vault/import", "backup password", data));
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
    let reimport = dst.dispatch(reviewed_replace_request(&dst, "/api/vault/import", "backup password", data));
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
fn key_session_export_refuses_unrepresentable_paths_and_missing_presets() {
    let root = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(root.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("test", ProtocolScheme::Sftp, "example.test");
    site.extra_fields.insert("future_config_file".into(), "/home/user/sensitive".into());
    store.upsert(site.clone());
    assert!(offlineotp_entries_from_sessions(&store, root.path(), svc.secret_vault.as_ref(), None, false).unwrap_err().contains("future_config_file"));
    site.extra_fields.clear();
    site.preset = "missing preset".into();
    store.upsert(site);
    assert!(offlineotp_entries_from_sessions(&store, root.path(), svc.secret_vault.as_ref(), None, false).unwrap_err().contains("missing preset"));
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
fn vault_migrates_and_encrypts_full_session_and_reconnect_state() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy = NativeSecretVault::new();
    let mut original = SessionStore::new();
    let mut site = StoredSite::new("private-site", sshboss_types::ProtocolScheme::Sftp, "primary.example");
    site.extra_fields.insert("alt_hostname".into(), "alternate.example".into());
    site.extra_fields.insert("auto_reconnect_seconds".into(), "77".into());
    site.password = Some("secret-password".into());
    original.upsert(site.clone());
    original.save_to_dir(tmp.path(), &legacy).unwrap();
    let mut intentions = auto_reconnect::Intentions::new();
    intentions.insert(site.name.clone(), auto_reconnect::Identity::of(&site));
    std::fs::write(tmp.path().join("auto-reconnect.json"), serde_json::to_vec(&intentions).unwrap()).unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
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
    assert!(original.save_to_dir(tmp.path(), &legacy).is_err());
}

#[test]
fn vault_protects_legacy_workspace_and_hostkeys_and_wipes_logs_on_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspaces.json");
    let hostkeys = tmp.path().join("sshhostkeys");
    std::fs::write(&workspace, r#"{"workspaces":{"private-workspace":{"tabs":[],"active":0}}}"#).unwrap();
    std::fs::write(&hostkeys, "private-host@22 ssh-ed25519 SHA256:fingerprint\n").unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    for (path, secret) in [(&workspace, "private-workspace"), (&hostkeys, "private-host")] {
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes.windows(secret.len()).any(|part| part == secret.as_bytes()));
    }
    assert_eq!(svc.handle_get_workspaces().payload["workspaces"][0]["name"], "private-workspace");
    assert_eq!(sshboss_engine::hostkeys::HostKeyCache::load_protected(&hostkeys, svc.secret_vault.as_ref()).unwrap().lookup("private-host", 22, "ssh-ed25519"), Some("SHA256:fingerprint"));
    let protected_hostkeys = std::fs::read(&hostkeys).unwrap();
    let mut tampered = protected_hostkeys.clone();
    *tampered.last_mut().unwrap() ^= 1;
    std::fs::write(&hostkeys, tampered).unwrap();
    assert!(sshboss_engine::hostkeys::HostKeyCache::load_protected(&hostkeys, svc.secret_vault.as_ref()).is_err());
    std::fs::write(&hostkeys, protected_hostkeys).unwrap();
    let direct = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/workspaces".into(), body: json!({"workspaces": {"direct-private": {"tabs": [], "active": 0}}}) });
    assert_eq!(direct.status, 200, "{}", direct.payload);
    let saved = std::fs::read(&workspace).unwrap();
    assert!(!saved.windows(14).any(|part| part == b"direct-private"));
    svc.add_log("private log entry", "info");
    assert_eq!(svc.handle_vault_lock().status, 200);
    assert!(svc.handle_logs().payload["logs"].as_array().unwrap().is_empty());
    assert!(sshboss_engine::hostkeys::HostKeyCache::load_protected(&hostkeys, svc.secret_vault.as_ref()).is_err());
    assert_eq!(svc.handle_get_workspaces().status, 500);
}

#[test]
fn plaintext_key_backup_export_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    assert_eq!(svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/export".into(), body: json!({"plain_text": true}) }).status, 400);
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
    let export = |path: &str| service.dispatch(ApiEnvelope { method: "POST".into(), path: path.into(), body: json!({"password": "backup-password", "include_vault_keys": true}) });
    assert_eq!(export("/api/vault/export").status, 200);
    assert_eq!(export("/api/backup/export").status, 200);
    symlink(&target, &public).unwrap();
    assert_ne!(export("/api/vault/export").status, 200);
    assert_ne!(export("/api/backup/export").status, 200);
    std::fs::remove_file(&public).unwrap();
    std::fs::remove_file(&label).unwrap();
    symlink(&target, &label).unwrap();
    assert_ne!(export("/api/vault/export").status, 200);
    assert_ne!(export("/api/backup/export").status, 200);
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
        path: "/api/vault/export".into(),
        body: json!({
            "password": "backup-password",
            "sessions": ["prod"],
        }),
    });
    assert_eq!(exported.status, 200, "{}", exported.payload);
    let exported_b64 = exported.payload["data_base64"].as_str().unwrap().to_string();

    let scanned = dst.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/scan".into(),
        body: json!({"password": "backup-password", "data_base64": exported_b64}),
    });
    assert_eq!(scanned.status, 200, "{}", scanned.payload);
    let session_category = scanned.payload["categories"].as_array().unwrap().iter().find(|category| category["name"] == "sessions").unwrap();
    assert_eq!(session_category["items"].as_array().unwrap().len(), 1);
    assert_eq!(scanned.payload["revision"].as_str().unwrap().len(), 64);

    // A stale review token must never publish the backup.
    let mut bad = reviewed_replace_request(&dst, "/api/vault/import", "backup-password", &exported_b64);
    bad.body["revision"] = json!("0".repeat(64));
    let bad_fp = dst.dispatch(bad);
    assert_eq!(bad_fp.status, 409, "{}", bad_fp.payload);

    // Repeated reviewed replacements preserve the managed key identity.
    for _ in 0..2 {
        let res = dst.dispatch(reviewed_replace_request(&dst, "/api/vault/import", "backup-password", &exported_b64));
        assert_eq!(res.status, 200, "{}", res.payload);
    }
    let dst_keys = dst.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/vault/keys".into(), body: json!({}) });
    assert_eq!(dst_keys.payload["keys"].as_array().unwrap().len(), 1);
    assert_eq!(dst_keys.payload["keys"][0]["label"], "prod-deploy-key");

    // Retired interchange documents are not accepted by portable backup routes.
    let key_records = offlineotp_vault::seal(&[
        CredentialEntry::SshKey(SshKeyRecord {
            label: "bastion-host-key".into(),
            public_key: String::new(),
            private_key: "bastion-private-bytes".into(),
            host: "bastion.example.test".into(),
            port: 2222,
            username: "ops".into(),
            password: String::new(),
        }),
        CredentialEntry::SshKey(SshKeyRecord {
            label: "portable-laptop-key".into(),
            public_key: String::new(),
            private_key: "laptop-private-bytes".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
        }),
    ], "backup-password")
    .unwrap();
    let scan_keys = dst.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/scan".into(),
        body: json!({"password": "backup-password", "data_base64": BASE64_STD.encode(&key_records)}),
    });
    assert_ne!(scan_keys.status, 200, "Retired documents must not bypass portable review");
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

    // 3. `/api/backup/export` with `save_dir` writes directly to disk without altering `export_dir` mode.
    let exported = svc.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/backup/export".into(),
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
    service.write_workspace_store(&path, &json!({"workspaces":{"one":{"tabs":[{"name":"old","site":"old"}]}}})).unwrap();
    assert!(!path.exists());
    let result = service.dispatch(request("/api/sessions/rename", json!({"old_name":"old","new_name":"new"})));
    assert_eq!(result.status, 200, "{}", result.payload);
    let workspaces = service.read_workspace_store(&path).unwrap();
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
    let backup = src.dispatch(request("/api/vault/export", json!({"password":"backup password", "sessions":[], "include_vault_keys":true})));
    assert_eq!(backup.status, 200, "{}", backup.payload);
    let path = dest.path().join("sessions.ini");
    if path.is_file() { std::fs::remove_file(&path).unwrap(); }
    std::fs::create_dir(&path).unwrap();
    let scanned = dst.dispatch(request("/api/vault/scan", json!({"password":"backup password", "data_base64":backup.payload["data_base64"]})));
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
async fn old_and_explicit_remote_folders_are_ignored() {
    let root = tempfile::tempdir().unwrap();
    let local = root.path().join("old-device-folder").to_string_lossy().into_owned();
    let svc = CommanderService::new(root.path().join("config"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let mut store = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
    let mut site = StoredSite::new("legacy", sshboss_types::ProtocolScheme::Ftp, "127.0.0.1");
    site.port = 1;
    site.username = "test".into();
    site.local_directory = local.clone();
    store.upsert(site);
    store.save_to_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
    let request = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/tabs/open".into(), body };
    for session in [json!({}), json!({"local_dir":local})] {
        let opened = svc.dispatch_async(request(json!({"site_name":"legacy", "session":session, "connect_timeout":1}))).await;
        assert!(!opened.payload["error"].as_str().unwrap_or("").contains("local_dir"), "{}", opened.payload);
        assert!(opened.payload.get("warning").is_none(), "{}", opened.payload);
    }
    let explicit = root.path().join("another-missing-folder");
    let opened = svc.dispatch_async(request(json!({"site_name":"legacy", "session":{"local_dir":explicit}, "connect_timeout":1}))).await;
    assert!(!opened.payload["error"].as_str().unwrap_or("").contains("local_dir"), "{}", opened.payload);
    assert!(opened.payload.get("warning").is_none(), "{}", opened.payload);
    let (spec, _) = tabs::parse_gui_session_spec(&json!({"local_dir":explicit}), Some("legacy"), &svc.config_root(), svc.secret_vault.as_ref()).unwrap();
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
fn unlock_removes_remote_folders_and_preserves_local_sessions() {
    for desktop in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let app = tempfile::tempdir().unwrap();
        let make = || if desktop {
            CommanderService::desktop_application(root.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()))
        } else {
            CommanderService::new(root.path().into(), Arc::new(NativeLocalFs::new()))
        };
        let svc = make();
        unlock_for_test(&svc);
        let mut store = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        let mut remote = StoredSite::new("remote", ProtocolScheme::Sftp, "example.test");
        remote.local_directory = "/old/home".into();
        remote.extra_fields.insert("other_local_dir".into(), "/old/other".into());
        remote.username = "user".into();
        remote.password = Some("secret".into());
        let mut local = StoredSite::new("local", ProtocolScheme::Local, "");
        local.local_directory = "/local/one".into();
        local.extra_fields.insert("other_local_dir".into(), "/local/two".into());
        store.upsert(remote);
        store.upsert(local);
        store.save_to_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        drop(svc);
        let svc = make();
        unlock_for_test(&svc);
        let store = SessionStore::load_from_dir(&svc.config_root(), svc.secret_vault.as_ref()).unwrap();
        let remote = store.find("remote").unwrap();
        assert!(remote.local_directory.is_empty());
        assert!(!remote.extra_fields.contains_key("other_local_dir"));
        assert_eq!(remote.password.as_deref(), Some("secret"));
        let local = store.find("local").unwrap();
        assert_eq!(local.local_directory, "/local/one");
        assert_eq!(local.extra_fields.get("other_local_dir").map(String::as_str), Some("/local/two"));
    }
}

#[test]
fn plaintext_key_session_backups_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(root.path().into(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let data = BASE64_STD.encode(br#"[{"type":"PASSWORD","label":"example"}]"#);
    for path in ["/api/vault/inspect-backup", "/api/vault/scan", "/api/vault/import"] {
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
    let export = || ApiEnvelope { method: "POST".into(), path: "/api/backup/export".into(), body: json!({"password":"backup-password", "save_dir":dest.path()}) };
    let first = svc.dispatch(export());
    assert_eq!(first.status, 200, "{}", first.payload);
    let path = first.payload["saved_path"].as_str().unwrap();
    let original = std::fs::read(path).unwrap();
    let second = svc.dispatch(export());
    assert_ne!(second.status, 200, "{}", second.payload);
    let saved = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/sessions/save".into(), body: json!({"name":"example", "session":{"protocol":"sftp", "host":"example.test", "username":"test"}}) });
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let selective = svc.dispatch(ApiEnvelope { method: "POST".into(), path: "/api/vault/export".into(), body: json!({"password":"backup-password", "save_dir":dest.path()}) });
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
        let exported = src.dispatch(request("/api/vault/export", json!({"password":"backup password", "sessions":["keep", "replace", "new"]})));
        assert_eq!(exported.status, 200, "{}", exported.payload);
        let data = exported.payload["data_base64"].clone();
        let scan = || dst.dispatch(request("/api/vault/scan", json!({"password":"backup password", "data_base64":data})));
        let review = scan();
        assert_eq!(review.status, 200, "{}", review.payload);
        let revision = review.payload["revision"].clone();
        let import = |revision: Value, choices: Value| dst.dispatch(request("/api/vault/import", json!({
            "password":"backup password", "data_base64":data, "revision":revision,
            "choices":{"sessions":{"action":"merge", "conflicts":choices}}
        })));
        let bypass = dst.dispatch(request("/api/vault/import", json!({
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
fn full_backup_normalizes_remote_local_folders_at_export_and_restore() {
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
        // Inject an old-style saved path after unlock to exercise backup itself,
        // rather than relying on the unlock migration.
        let mut store = SessionStore::new();
        let mut remote = StoredSite::new("remote", ProtocolScheme::Sftp, "example.test");
        remote.local_directory = "/old/device/folder".into();
        remote.password = Some("session secret".into());
        let mut local = StoredSite::new("local", ProtocolScheme::Local, "");
        local.local_directory = "/local/keep".into();
        store.upsert(remote);
        store.upsert(local);
        store.save_to_dir(&src.config_root(), src.secret_vault.as_ref()).unwrap();
        let exported = src.dispatch(request("/api/backup/export", json!({"password":"backup password"})));
        assert_eq!(exported.status, 200, "{}", exported.payload);
        let encrypted = BASE64_STD.decode(exported.payload["data_base64"].as_str().unwrap()).unwrap();
        let document = sshboss_engine::portable_backup_document::open(&encrypted, "backup password").unwrap();
        assert_eq!(document.categories()["sessions"]["remote"]["local_directory"], "");
        assert_eq!(document.categories()["sessions"]["local"]["local_directory"], "/local/keep");
        let mut old: Value = serde_json::from_slice(&sshboss_engine::portable_backup_document::encode(&document).unwrap()).unwrap();
        old["categories"]["sessions"]["remote"]["local_directory"] = json!("/old/device/folder");
        old["categories"]["sessions"]["remote"]["extra_fields"]["other_local_dir"] = json!("/old/device/other");
        let forged = sshboss_engine::portable_backup_envelope::seal(&serde_json::to_vec(&old).unwrap(),
            "backup password", sshboss_engine::portable_backup_document::MAX_DOCUMENT_BYTES).unwrap();
        let restored = dst.dispatch(reviewed_replace_request(&dst, "/api/backup/import", "backup password", &BASE64_STD.encode(&forged)));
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
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("Production", ProtocolScheme::Sftp, "example.test");
    site.password = Some("secret-not-for-preview".into());
    store.upsert(site);
    let snapshot = sshboss_engine::backup_comparison::normalized_sessions(&store).unwrap();
    let bytes = sshboss_engine::portable_backup_document::seal(&snapshot, "backup password").unwrap();
    for service in [&legacy, &desktop] {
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
fn legacy_service_names_use_portable_documents_and_require_review() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    for source in [&legacy, &desktop] {
        let mut sites = SessionStore::new();
        let mut site = StoredSite::new("saved", ProtocolScheme::Sftp, "example.test");
        site.password = Some("private-test-secret".into());
        sites.upsert(site);
        sites.save_to_dir(&source.config_root(), source.secret_vault.as_ref()).unwrap();
        for (export, import) in [("/api/backup/export", "/api/backup/import"), ("/api/vault/export", "/api/vault/import")] {
            let body = json!({"password":"backup password", "sessions":["saved"], "include_vault_keys":false});
            let result = source.dispatch(request(export, body));
            assert_eq!(result.status, 200, "{}", result.payload);
            let data = result.payload["data_base64"].as_str().unwrap();
            let bytes = BASE64_STD.decode(data).unwrap();
            let doc = sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap();
            assert_eq!(doc.categories()["sessions"].len(), 1);
            // Inspect performs only a header check; review authenticates the file.
            let inspect = source.dispatch(request("/api/vault/inspect-backup", json!({"data_base64":data})));
            assert_eq!(inspect.status, 200, "{}", inspect.payload);
            assert_eq!(inspect.payload["encrypted"], true);
            let mut tampered = bytes.clone();
            *tampered.last_mut().unwrap() ^= 1;
            let tampered_data = BASE64_STD.encode(&tampered);
            let inspect = source.dispatch(request("/api/vault/inspect-backup", json!({"data_base64":tampered_data})));
            assert_eq!(inspect.status, 200, "inspection must not claim authentication");
            let invalid = source.dispatch(request("/api/vault/scan", json!({"password":"backup password", "data_base64":tampered_data})));
            assert_ne!(invalid.status, 200, "review must authenticate ciphertext");
            let review = source.dispatch(request("/api/vault/scan", json!({"password":"backup password", "data_base64":data})));
            assert_eq!(review.status, 200, "{}", review.payload);
            assert!(!review.payload.to_string().contains("private-test-secret"));
            let refused = source.dispatch(request(import, json!({"password":"backup password", "data_base64":data, "confirm_replace":true})));
            assert_ne!(refused.status, 200, "import must require a review and explicit choices");
        }
        for export in ["/api/backup/export", "/api/vault/export"] {
            let refused = source.dispatch(request(export, json!({"password":"backup password", "plain_text":true})));
            assert_ne!(refused.status, 200);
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
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("saved", ProtocolScheme::Sftp, "example.test");
    site.password = Some("private password".into());
    store.upsert(site);
    store.save_to_dir(&legacy.config_root(), legacy.secret_vault.as_ref()).unwrap();
    store.save_to_dir(&desktop.config_root(), desktop.secret_vault.as_ref()).unwrap();
    let mut decoded = Vec::new();
    for source in [&legacy, &desktop] {
        let export = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password"})));
        assert_eq!(export.status, 200, "{}", export.payload);
        assert!(export.payload["filename"].as_str().unwrap().starts_with("keys-"));
        let bytes = BASE64_STD.decode(export.payload["data_base64"].as_str().unwrap()).unwrap();
        decoded.push(sshboss_engine::portable_backup_document::open(&bytes, "backup password").unwrap());
        // Selecting every category and saved session must produce the same
        // contents as the existing all-content export, on both vault backends.
        let all = source.dispatch(request("/api/backup/portable-export", json!({
            "password":"backup password", "sessions":["saved"], "ssh_keys":[],
            "categories":["sessions", "ssh_keys", "public_keys", "tls_material", "ssh_host_keys", "transfer_presets", "preferences", "workspaces", "bookmarks", "custom_commands", "monitor", "accounts", "explorer_commands"]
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
fn portable_legacy_categories_round_trip_through_both_backends() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    std::fs::write(legacy_dir.path().join("accounts.ini"), b"[Alice]\nhash=secret-hash\n[Bob]\nhash=bob-hash\n").unwrap();
    std::fs::write(legacy_dir.path().join("explorer-commands.json"), br#"[{"name":"Open","command":"private command"}]"#).unwrap();
    let transfer = |source: &CommanderService, target: &CommanderService| {
        let exported = source.dispatch(request("/api/backup/portable-export", json!({"password":"backup password"})));
        assert_eq!(exported.status, 200, "{}", exported.payload);
        let data = exported.payload["data_base64"].as_str().unwrap();
        let review = target.dispatch(request("/api/backup/review", json!({"password":"backup password", "data_base64":data})));
        assert_eq!(review.status, 200, "{}", review.payload);
        assert!(!review.payload.to_string().contains("secret-hash"));
        assert!(!review.payload.to_string().contains("private command"));
        let categories = review.payload["categories"].as_array().unwrap();
        let mut choices = serde_json::Map::new();
        for category in categories.iter().filter(|c| c["included"] == true) {
            let name = category["name"].as_str().unwrap();
            choices.insert(name.into(), json!({"action":if ["accounts", "explorer_commands", "explorer_command_order"].contains(&name) { "replace" } else { "skip" }}));
        }
        let commit = target.dispatch(request("/api/backup/commit", json!({"password":"backup password", "data_base64":data, "revision":review.payload["revision"], "choices":choices})));
        assert_eq!(commit.status, 200, "{}", commit.payload);
    };
    transfer(&legacy, &desktop);
    let container = desktop.secret_vault.export_container_snapshot(&desktop.config_root()).unwrap().unwrap();
    let snapshot = sshboss_engine::container_credentials::normalized_backup_settings(&container).unwrap();
    let accounts = sshboss_engine::backup_comparison::encode_resolved_legacy_accounts(&snapshot).unwrap().unwrap();
    assert!(accounts.contains("secret-hash") && accounts.contains("bob-hash"));
    let explorer = sshboss_engine::backup_comparison::encode_resolved_explorer_commands(&snapshot).unwrap().unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&explorer).unwrap(), json!([{"name":"Open","command":"private command"}]));
    assert!(!std::fs::read(desktop_app.path().join("sshboss.dat")).unwrap().windows(b"secret-hash".len()).any(|w| w == b"secret-hash"));
    std::fs::write(legacy_dir.path().join("accounts.ini"), b"[old]\nhash=old\n").unwrap();
    transfer(&desktop, &legacy);
    let restored = std::fs::read_to_string(legacy_dir.path().join("accounts.ini")).unwrap();
    assert!(restored.contains("secret-hash") && restored.contains("bob-hash") && !restored.contains("hash=old"));
    let explorer = std::fs::read(legacy_dir.path().join("explorer-commands.json")).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&explorer).unwrap(), json!([{"name":"Open","command":"private command"}]));
}

#[test]
fn shared_review_and_commit_use_the_same_document_on_both_backends() {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut site = StoredSite::new("restored", ProtocolScheme::Sftp, "example.test");
    site.password = Some("private secret".into());
    store.upsert(site);
    let incoming = sshboss_engine::backup_comparison::normalized_sessions(&store).unwrap();
    let bytes = sshboss_engine::portable_backup_document::seal(&incoming, "backup password").unwrap();
    for service in [&legacy, &desktop] {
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
fn full_backup_session_comparison_normalizes_both_storage_backends() {
    use sshboss_engine::backup_comparison::{compare, ChangeKind};
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    let mut store = SessionStore::new();
    let mut session = StoredSite::new("Production", ProtocolScheme::Sftp, "example.test");
    session.password = Some("private backup secret".into());
    store.upsert(session);
    store.save_to_dir(&legacy.config_root(), legacy.secret_vault.as_ref()).unwrap();
    store.save_to_dir(&desktop.config_root(), desktop.secret_vault.as_ref()).unwrap();
    let bundle = sshboss_engine::backup::export_backup(&legacy.config_root(), legacy.secret_vault.as_ref()).unwrap();
    let container = desktop.secret_vault.export_container_snapshot(&desktop.config_root()).unwrap().unwrap();
    let a = sshboss_engine::backup::normalized_backup_sessions(&bundle).unwrap();
    let b = sshboss_engine::container_credentials::normalized_backup_sessions(&container).unwrap();
    let comparison = compare(a.categories(), b.categories());
    assert_eq!(comparison.categories.len(), 1);
    assert_eq!(comparison.categories[0].items.len(), 1);
    assert_eq!(comparison.categories[0].items[0].kind, ChangeKind::Unchanged);
    assert!(!serde_json::to_string(&comparison.categories).unwrap().contains("private backup secret"));
}

#[test]
fn full_backup_material_comparison_normalizes_backend_ciphertexts() {
    use sshboss_engine::backup_comparison::{compare, ChangeKind};
    use sshboss_platform::VaultMaterialImport;
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    let key_id = "11111111111111111111111111111111";
    let tls_id = "22222222222222222222222222222222";
    let public_id = "33333333333333333333333333333333";
    let private = b"private test material";
    let tls = b"private TLS material";
    let public = "ssh-ed25519 AAAATEST public@example";
    let keys = legacy_dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join(format!("{key_id}.key.vault")), legacy.secret_vault.seal_session_store(private).unwrap()).unwrap();
    std::fs::write(keys.join(format!("{key_id}.label")), "shared label").unwrap();
    std::fs::write(keys.join(format!("{key_id}.pub")), public).unwrap();
    std::fs::write(keys.join(format!("{tls_id}.tls.vault")), legacy.secret_vault.seal_session_store(tls).unwrap()).unwrap();
    std::fs::write(keys.join(format!("{public_id}.pub")), public).unwrap();
    let materials = [
        VaultMaterialImport::Ssh { id: key_id, private, label: "shared label", public_key: public },
        VaultMaterialImport::Tls { id: tls_id, data: tls },
        VaultMaterialImport::PublicKey { id: public_id, public_key: public },
    ];
    assert!(desktop.secret_vault.write_session_ini_with_materials(&desktop.config_root(), "", &materials, &[]).unwrap());
    let mut bundle = sshboss_engine::backup::export_backup(&legacy.config_root(), legacy.secret_vault.as_ref()).unwrap();
    let container = desktop.secret_vault.export_container_snapshot(&desktop.config_root()).unwrap().unwrap();
    let a = sshboss_engine::backup::normalized_backup_materials(&bundle).unwrap();
    let b = sshboss_engine::container_credentials::normalized_backup_materials(&container).unwrap();
    let comparison = compare(a.categories(), b.categories());
    assert_eq!(comparison.categories.len(), 4);
    assert!(comparison.categories.iter().flat_map(|category| &category.items).all(|item| item.kind == ChangeKind::Unchanged));
    let preview = serde_json::to_string(&comparison.categories).unwrap();
    assert!(!preview.contains("private test material") && !preview.contains("private TLS material"));
    bundle.vault_keys[0].encrypted_b64 = BASE64_STD.encode(legacy.secret_vault.seal_session_store(b"different private key").unwrap());
    let changed = sshboss_engine::backup::normalized_backup_materials(&bundle).unwrap();
    let comparison = compare(changed.categories(), b.categories());
    let key = comparison.categories.iter().find(|category| category.name == "ssh_keys").unwrap();
    assert_eq!(key.items[0].kind, ChangeKind::Conflict);
    let duplicate = bundle.vault_keys[0].clone();
    bundle.vault_keys.push(duplicate);
    assert!(sshboss_engine::backup::normalized_backup_materials(&bundle).is_err());
    bundle.vault_keys.pop();
    bundle.vault_tls_blobs[0].encrypted_b64 = BASE64_STD.encode(b"corrupt ciphertext");
    assert!(sshboss_engine::backup::normalized_backup_materials(&bundle).is_err());
}

#[test]
fn full_backup_settings_comparison_uses_shared_defaults_and_host_key_identities() {
    use sshboss_engine::backup_comparison::{compare, ChangeKind};
    let legacy_dir = tempfile::tempdir().unwrap();
    let desktop_dir = tempfile::tempdir().unwrap();
    let desktop_app = tempfile::tempdir().unwrap();
    let legacy = CommanderService::new(legacy_dir.path().into(), Arc::new(NativeLocalFs::new()));
    let desktop = CommanderService::desktop_application(desktop_dir.path().into(), Arc::new(NativeLocalFs::new()), Ok(desktop_app.path().into()));
    unlock_for_test(&legacy);
    unlock_for_test(&desktop);
    let mut prefs = UserPreferences::default();
    prefs.speed = 42;
    sshboss_engine::config_stores::PreferencesStore::save(&legacy.config_root(), &prefs).unwrap();
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&prefs).unwrap());
    sshboss_engine::protected_file::write(&desktop.config_root().join("preferences.json"), "preferences", desktop.secret_vault.as_ref(), &encoded).unwrap();
    let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
    hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:example").unwrap();
    hostkeys.save_protected(&legacy.config_root().join("sshhostkeys"), legacy.secret_vault.as_ref()).unwrap();
    hostkeys.save_protected(&desktop.config_root().join("sshhostkeys"), desktop.secret_vault.as_ref()).unwrap();
    let legacy_workspace = json!([{"name":"Dev","tabs":[{"session_name":"prod","local_dir":"/local","remote_dir":"/remote"}],"active_index":0}]);
    let modern_workspace = json!({"workspaces":{"Dev":{"tabs":[{"name":"prod","kind":"remote","site":"prod","local_dir":"/local","remote_dir":"/remote"}],"active":0,"updated":0}}});
    sshboss_engine::protected_file::write(&legacy.config_root().join("workspaces.json"), "workspaces", legacy.secret_vault.as_ref(), &serde_json::to_vec(&legacy_workspace).unwrap()).unwrap();
    sshboss_engine::protected_file::write(&desktop.config_root().join("workspaces.json"), "workspaces", desktop.secret_vault.as_ref(), &serde_json::to_vec(&modern_workspace).unwrap()).unwrap();
    let legacy_bookmarks = json!([{"name":"Project","session_name":"prod","local_dir":"/local","remote_dir":"/remote"}]);
    let modern_bookmarks = json!({"local":[{"name":"Project","session_name":"prod","path":"/local"}],"remote":[{"name":"Project","session_name":"prod","path":"/remote"}]});
    std::fs::write(legacy.config_root().join("bookmarks.json"), serde_json::to_vec(&legacy_bookmarks).unwrap()).unwrap();
    sshboss_engine::protected_file::write(&desktop.config_root().join("bookmarks.json"), "bookmarks", desktop.secret_vault.as_ref(), &serde_json::to_vec(&modern_bookmarks).unwrap()).unwrap();
    let commands = json!([{"name":"Inspect","command":"echo ok"}]);
    std::fs::write(legacy.config_root().join("custom-commands.json"), serde_json::to_vec(&commands).unwrap()).unwrap();
    let modern_commands = json!({"version":1,"commands":commands});
    sshboss_engine::protected_file::write(&desktop.config_root().join("custom-commands.json"), "custom-commands", desktop.secret_vault.as_ref(), &serde_json::to_vec(&modern_commands).unwrap()).unwrap();
    let monitor = sshboss_types::MonitorSettingsDocument::default();
    let monitor_bytes = serde_json::to_vec(&monitor).unwrap();
    std::fs::write(legacy.config_root().join("monitor.json"), &monitor_bytes).unwrap();
    sshboss_engine::protected_file::write(&desktop.config_root().join("monitor.json"), "monitor", desktop.secret_vault.as_ref(), &monitor_bytes).unwrap();
    let presets = "[Fast]\ntransfer=binary\n[Slow]\nspeed=10\n";
    std::fs::write(legacy.config_root().join("transfer-presets.ini"), presets).unwrap();
    sshboss_engine::protected_file::write(&desktop.config_root().join("transfer-presets.ini"), "transfer-presets", desktop.secret_vault.as_ref(), presets.as_bytes()).unwrap();
    let mut bundle = sshboss_engine::backup::export_backup(&legacy.config_root(), legacy.secret_vault.as_ref()).unwrap();
    let container = desktop.secret_vault.export_container_snapshot(&desktop.config_root()).unwrap().unwrap();
    let a = sshboss_engine::backup::normalized_backup_settings(&bundle).unwrap();
    let b = sshboss_engine::container_credentials::normalized_backup_settings(&container).unwrap();
    let same = compare(a.categories(), b.categories());
    assert!(same.categories.iter().flat_map(|c| &c.items).all(|i| i.kind == ChangeKind::Unchanged));
    // Both normalized representations use the same authenticated category
    // document, without a backend marker.
    let from_legacy = sshboss_engine::portable_backup_document::seal(&a, "backup password").unwrap();
    let from_desktop = sshboss_engine::portable_backup_document::seal(&b, "backup password").unwrap();
    let reopened_legacy = sshboss_engine::portable_backup_document::open(&from_legacy, "backup password").unwrap();
    let reopened_desktop = sshboss_engine::portable_backup_document::open(&from_desktop, "backup password").unwrap();
    let cross = compare(reopened_legacy.categories(), reopened_desktop.categories());
    assert!(cross.categories.iter().flat_map(|c| &c.items).all(|i| i.kind == ChangeKind::Unchanged));
    assert_eq!(a.categories()["workspaces"]["Dev"], modern_workspace["workspaces"]["Dev"]);
    assert_eq!(a.categories()["bookmark_order"]["local"], json!(["Project"]));
    assert_eq!(a.categories()["bookmark_order"]["remote"], json!(["Project"]));
    assert_eq!(a.categories()["custom_command_order"]["order"], json!(["Inspect"]));
    assert!(a.categories()["monitor"].contains_key("settings"));
    assert!(a.categories()["preferences"].contains_key("xml_log_path"));
    assert!(a.categories()["preferences"].contains_key("preset_overrides"));
    assert!(a.categories()["preferences"].contains_key("custom_install_scripts"));
    assert_eq!(a.categories()["transfer_preset_order"]["order"], json!(["fast", "slow"]));
    bundle.transfer_presets_ini = Some("[Slow]\nspeed=10\n[Fast]\ntransfer=binary\n".into());
    let reordered = sshboss_engine::backup::normalized_backup_settings(&bundle).unwrap();
    let order_comparison = compare(reordered.categories(), b.categories());
    let preset_items = order_comparison.categories.iter().find(|c| c.name == "transfer_presets").unwrap();
    assert!(preset_items.items.iter().all(|i| i.kind == ChangeKind::Unchanged));
    let order = order_comparison.categories.iter().find(|c| c.name == "transfer_preset_order").unwrap();
    assert_eq!(order.items[0].kind, ChangeKind::Conflict);
    bundle.preferences.xml_log_path = "/different/path".into();
    let changed = sshboss_engine::backup::normalized_backup_settings(&bundle).unwrap();
    let comparison = compare(changed.categories(), b.categories());
    let prefs = comparison.categories.iter().find(|c| c.name == "preferences").unwrap();
    assert_eq!(prefs.items.iter().find(|i| i.name == "xml_log_path").unwrap().kind, ChangeKind::Conflict);
    bundle.sshhostkeys = Some("example.test@22 ssh-ed25519 SHA256:one\nexample.test@22 ssh-ed25519 SHA256:two\n".into());
    assert!(sshboss_engine::backup::normalized_backup_settings(&bundle).is_err());
    bundle.sshhostkeys = None;
    let absent = sshboss_engine::backup::normalized_backup_settings(&bundle).unwrap();
    assert!(!absent.categories().contains_key("ssh_host_keys"));
    bundle.sshhostkeys = Some(String::new());
    let empty = sshboss_engine::backup::normalized_backup_settings(&bundle).unwrap();
    assert!(empty.categories()["ssh_host_keys"].is_empty());
}

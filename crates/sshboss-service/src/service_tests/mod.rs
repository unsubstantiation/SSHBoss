//! Integration and unit test suite for `sshboss-service`, organized by domain.

use super::*;
#[allow(unused_imports)]
use async_trait::async_trait;
#[allow(unused_imports)]
use sshboss_platform::PlatformError;
#[allow(unused_imports)]
use sshboss_proto::{ProgressCallback, ProtoError, RemoteSession, TransferRequest};
#[allow(unused_imports)]
use sshboss_types::{FileEntry, LocalRootEntry, ProtocolScheme, SessionConfig, TabSummary, TransferQueueItem};
#[allow(unused_imports)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

mod live_protocol_tests;
mod remote_and_desktop_tests;
mod saf_and_local_tests;
mod automation_and_webdav_tests;
mod saf_and_sync_tests;
mod sessions_vault_tests;

#[test]
fn desktop_container_monitor_and_commands_are_encrypted_and_locked() {
    let app = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    let commands = vec![json!({"name":"secret-command", "command":"echo secret-command"})];
    ops::write_custom_commands_with_vault(config.path(), service.secret_vault.as_ref(), &commands).unwrap();
    let monitor = sshboss_types::MonitorSettingsDocument::default();
    monitor::save_settings_with_vault(config.path(), service.secret_vault.as_ref(), monitor.clone()).unwrap();
    assert!(!config.path().join("custom-commands.json").exists());
    assert!(!config.path().join("monitor.json").exists());
    let bytes = std::fs::read(app.path().join("sshboss.dat")).unwrap();
    assert!(!bytes.windows(b"secret-command".len()).any(|w| w == b"secret-command"));
    assert_eq!(service.dispatch(request("POST", "/api/vault/lock", json!({}))).status, 200);
    assert!(ops::read_custom_commands_with_vault(config.path(), service.secret_vault.as_ref()).is_err());
    assert!(monitor::load_settings_with_vault(config.path(), service.secret_vault.as_ref()).is_err());
    drop(service);
    let service = CommanderService::desktop_application(config.path().into(), Arc::new(NativeLocalFs::new()), Ok(app.path().into()));
    assert_eq!(service.dispatch(request("POST", "/api/vault/unlock", json!({"password":"local password"}))).status, 200);
    assert_eq!(ops::read_custom_commands_with_vault(config.path(), service.secret_vault.as_ref()).unwrap(), commands);
    assert_eq!(monitor::load_settings_with_vault(config.path(), service.secret_vault.as_ref()).unwrap(), monitor);
}

fn unlock_for_test(service: &CommanderService) {
    let reply = service.dispatch(ApiEnvelope {
        method: "POST".into(),
        path: "/api/vault/unlock".into(),
        body: json!({"password": "correct horse battery staple"}),
    });
    assert_eq!(reply.status, 200, "{}", reply.payload);
}

#[test]
fn legacy_staged_existing_key_metadata_is_tracked_for_rollback() {
    use std::io::{BufRead, Write};
    const ENV: &str = "SSHBOSS_BACKFILL_CRASH_ROOT";
    const ID: &str = "1234567890abcdef1234567890abcdef";
    if let Ok(root) = std::env::var(ENV) {
        let root = Path::new(&root);
        let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
        vault.unlock_or_setup(root, "test passphrase", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        sshboss_engine::backup::prepare_selective_merge(root, &vault, &lock).unwrap();
        let stage = std::env::var("SSHBOSS_BACKFILL_CRASH_STAGE").unwrap();
        let boundary = match stage.as_str() {
            "reserved" => "reserved",
            "created-first" | "created-second" => "created",
            "written-first" | "written-second" => "written",
            "keys-synced" => "keys-synced",
            "material-synced" | "committed" => "material-synced",
            _ => panic!("unknown backfill stage"),
        };
        if stage != "committed" {
            LEGACY_IMPORT_CRASH_STOP.with(|stop| stop.set(Some(boundary)));
            LEGACY_IMPORT_CRASH_SKIP.with(|remaining| remaining.set(usize::from(stage.ends_with("second"))));
        }
        let key = SshKeyRecord { label: "imported".into(), public_key: "ssh-ed25519 public".into(),
            private_key: "private fixture".into(), host: String::new(), port: 0,
            username: String::new(), password: String::new() };
        let mut created = Vec::new();
        let (private, public) = stage_offlineotp_key(root, &key, &vault, &mut created, Some(&lock)).unwrap();
        assert_eq!(private.unwrap(), format!("{LOCAL_VAULT_KEY_PREFIX}{ID}"));
        assert_eq!(public.unwrap(), format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{ID}"));
        assert_eq!(created.len(), 2);
        assert_eq!(stage, "committed", "backfill crash boundary not reached");
        sshboss_engine::backup::commit_selective_merge(root, &vault, &lock).unwrap();
        println!("SSHBOSS_SERVICE_IMPORT_READY");
        std::io::stdout().flush().unwrap();
        loop { std::thread::park(); }
    }
    for stage in ["reserved", "created-first", "written-first", "created-second",
        "written-second", "keys-synced", "material-synced", "committed"] {
        let root = tempfile::tempdir().unwrap();
        let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
        let dir = root.path().join("keys");
        std::fs::create_dir(&dir).unwrap();
        let private = dir.join(format!("{ID}.key.vault"));
        let public = dir.join(format!("{ID}.pub"));
        let label = dir.join(format!("{ID}.label"));
        let encrypted = vault.seal_local_blob(b"private fixture").unwrap();
        std::fs::write(&private, &encrypted).unwrap();
        let original = b"unchanged sessions";
        std::fs::write(root.path().join("sessions.ini"), original).unwrap();
        drop(vault);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::legacy_staged_existing_key_metadata_is_tracked_for_rollback", "--nocapture"])
            .env(ENV, root.path()).env("SSHBOSS_BACKFILL_CRASH_STAGE", stage)
            .stdout(std::process::Stdio::piped()).spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                match line {
                    Ok(line) if line.contains("SSHBOSS_SERVICE_IMPORT_READY") => { let _ = send.send(true); return; },
                    Ok(_) => {},
                    Err(_) => break,
                }
            }
            let _ = send.send(false);
        });
        let ready = receive.recv_timeout(std::time::Duration::from_secs(90)).unwrap_or(false);
        let _ = child.kill();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        assert!(ready, "backfill child failed at {stage}: {status}");
        let count = match stage { "reserved" => 1, "created-first" | "written-first" => 2, _ => 3 };
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), count, "{stage}");
        if stage.starts_with("created") {
            let empty = if stage.ends_with("first") { &public } else { &label };
            assert_eq!(std::fs::metadata(empty).unwrap().len(), 0, "{stage}");
        }
        let reopened = sshboss_platform::password_vault::PasswordSecretVault::new();
        reopened.unlock_or_setup(root.path(), "test passphrase", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root.path()).unwrap();
        assert_eq!(sshboss_engine::backup::recover_interrupted_restore(root.path(), &reopened, &lock).unwrap(), stage != "committed");
        assert_eq!(std::fs::read(&private).unwrap(), encrypted, "{stage}");
        assert_eq!(std::fs::read(root.path().join("sessions.ini")).unwrap(), original);
        if stage == "committed" {
            let (public_bytes, private_bytes) = read_offlineotp_keypair(&format!("{LOCAL_VAULT_KEY_PREFIX}{ID}"), root.path(), &reopened).unwrap();
            assert_eq!(public_bytes, "ssh-ed25519 public");
            assert_eq!(private_bytes, "private fixture");
            assert_eq!(std::fs::read(&label).unwrap(), b"imported");
        } else {
            assert!(!public.exists());
            assert!(!label.exists());
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        assert!(!sshboss_engine::backup::recover_interrupted_restore(root.path(), &reopened, &lock).unwrap());
    }
}

#[cfg(any(target_os = "linux", target_os = "android", windows))]
#[test]
fn legacy_import_process_death_recovers_service_publication_boundaries() {
    use std::io::BufRead;
    const ENV: &str = "SSHBOSS_SERVICE_IMPORT_CRASH_ROOT";
    const SHARED_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHARED: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key.vault";
    const SHARED_PUBLIC: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub";
    const SHARED_LABEL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.label";
    const TLS: [(&str, &str); 3] = [
        ("ca_certificate_file", "CA fixture"),
        ("tls_certificate_file", "client certificate fixture"),
        ("tls_certificate_key_file", "client private key fixture"),
    ];
    const STAGES: [&str; 11] = ["reserved", "created", "written", "keys-synced",
        "material-synced", "sessions-published", "hostkeys-published", "presets-published", "reconnect-published", "before-commit", "committed"];
    if let Ok(root) = std::env::var(ENV) {
        let root = Path::new(&root);
        let requested = std::env::var("SSHBOSS_SERVICE_IMPORT_CRASH_STAGE").unwrap();
        let stage = STAGES.into_iter().find(|stage| *stage == requested.as_str()).unwrap();
        let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
        vault.unlock_or_setup(root, "crash fixture password", &NativeSecretVault::new()).unwrap();
        // Keep child-owned plaintext under the parent fixture root so a
        // forced kill cannot leak its temporary source directory.
        let source = tempfile::tempdir_in(root).unwrap();
        let key = source.path().join("fixture-key");
        std::fs::write(&key, b"new private fixture").unwrap();
        std::fs::write(source.path().join("fixture-key.pub"), b"ssh-ed25519 new-public").unwrap();
        let mut site = StoredSite::new("imported", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(key.to_string_lossy().into_owned());
        site.preset = "imported-preset".into();
        let mut presets = sshboss_engine::presets::TransferPresetStore::default();
        presets.add_or_update(sshboss_engine::presets::TransferPreset {
            name: "imported-preset".into(), newer_only: Some(true), ..Default::default()
        }).unwrap();
        presets.save_to_dir(source.path()).unwrap();
        let mut store = SessionStore::new();
        store.upsert(site);
        let mut tls_site = StoredSite::new("tls-imported", ProtocolScheme::Ftps, "tls.example.test");
        for (field, bytes) in TLS {
            let path = source.path().join(field);
            std::fs::write(&path, bytes.as_bytes()).unwrap();
            tls_site.extra_fields.insert(field.into(), path.to_string_lossy().into_owned());
        }
        store.upsert(tls_site);
        let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
        hostkeys.upsert("example.test", 22, "ssh-ed25519", "SHA256:imported").unwrap();
        hostkeys.save_protected(&source.path().join("sshhostkeys"), &vault).unwrap();
        let entries = offlineotp_entries_from_sessions(&store, source.path(), &vault, None, false).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        LEGACY_IMPORT_CRASH_STOP.with(|stop| stop.set(Some(stage)));
        let skip: usize = std::env::var("SSHBOSS_SERVICE_IMPORT_CRASH_SKIP").unwrap().parse().unwrap();
        LEGACY_IMPORT_CRASH_SKIP.with(|remaining| remaining.set(skip));
        let existing = SessionStore::load_from_dir(root, &vault).unwrap();
        backup::import_legacy_key_sessions_transactional(root, existing,
            offlineotp_vault::ImportedCredentialVault { entries, ignored_entries: 0 },
            &vault, None, true, &lock).unwrap();
        panic!("service crash boundary was not reached: {stage}");
    }
    let mut cases: Vec<(&str, usize)> = STAGES.into_iter().map(|stage| (stage, 0)).collect();
    // Three SSH files share a reservation/sync batch; each TLS file has
    // its own batch. Exercise every file create/write and every batch.
    for stage in ["created", "written"] {
        cases.extend((1..6).map(|skip| (stage, skip)));
    }
    for stage in ["reserved", "keys-synced", "material-synced"] {
        cases.extend((1..4).map(|skip| (stage, skip)));
    }
    for (stage, skip) in cases {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
        vault.unlock_or_setup(root, "crash fixture password", &NativeSecretVault::new()).unwrap();
        let mut existing = SessionStore::new();
        let mut original_site = StoredSite::new("original", ProtocolScheme::Sftp, "original.test");
        original_site.private_key = Some(format!("{LOCAL_VAULT_KEY_PREFIX}{SHARED_ID}"));
        original_site.extra_fields.insert("sshboss_public_key_file".into(),
            format!("{LOCAL_VAULT_PUBLIC_KEY_PREFIX}{SHARED_ID}"));
        existing.upsert(original_site);
        let replaced = StoredSite::new("imported", ProtocolScheme::Sftp, "old-imported.test");
        existing.upsert(replaced.clone());
        existing.save_to_dir(root, &vault).unwrap();
        let mut intentions = auto_reconnect::Intentions::new();
        intentions.insert("imported".into(), auto_reconnect::Identity::of(&replaced));
        auto_reconnect::save(root, &vault, &intentions).unwrap();
        let original_reconnect = std::fs::read(root.join("auto-reconnect.json")).unwrap();
        let mut presets = sshboss_engine::presets::TransferPresetStore::default();
        presets.add_or_update(sshboss_engine::presets::TransferPreset {
            name: "original-preset".into(), ..Default::default()
        }).unwrap();
        presets.save_to_dir(root).unwrap();
        let original_presets = std::fs::read(root.join("transfer-presets.ini")).unwrap();
        let mut hostkeys = sshboss_engine::hostkeys::HostKeyCache::new();
        hostkeys.upsert("original.test", 22, "ssh-ed25519", "SHA256:original").unwrap();
        hostkeys.save_protected(&root.join("sshhostkeys"), &vault).unwrap();
        let original_hostkeys = std::fs::read(root.join("sshhostkeys")).unwrap();
        let original = std::fs::read(root.join("sessions.ini")).unwrap();
        std::fs::create_dir(root.join("keys")).unwrap();
        let shared = vault.seal_local_blob(b"unrelated shared material").unwrap();
        std::fs::write(root.join("keys").join(SHARED), &shared).unwrap();
        let shared_public = b"ssh-ed25519 shared-public";
        let shared_label = b"Shared original key";
        std::fs::write(root.join("keys").join(SHARED_PUBLIC), shared_public).unwrap();
        std::fs::write(root.join("keys").join(SHARED_LABEL), shared_label).unwrap();
        drop(vault);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::legacy_import_process_death_recovers_service_publication_boundaries", "--nocapture"])
            .env(ENV, root).env("SSHBOSS_SERVICE_IMPORT_CRASH_STAGE", stage)
            .env("SSHBOSS_SERVICE_IMPORT_CRASH_SKIP", skip.to_string())
            .stdout(std::process::Stdio::piped()).spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                match line {
                    Ok(line) if line.contains("SSHBOSS_SERVICE_IMPORT_READY") => { let _ = send.send(true); return; },
                    Ok(_) => {},
                    Err(_) => break,
                }
            }
            let _ = send.send(false);
        });
        let ready = receive.recv_timeout(std::time::Duration::from_secs(90)).unwrap_or(false);
        let _ = child.kill();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        assert!(ready, "service child failed at {stage}, skip={skip}: {status}");
        let reopened = sshboss_platform::password_vault::PasswordSecretVault::new();
        reopened.unlock_or_setup(root, "crash fixture password", &NativeSecretVault::new()).unwrap();
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        // Check the persisted boundary before recovery can conceal a
        // misplaced stop hook or a fixture that never published stores.
        assert_eq!(sshboss_engine::backup::restore_recovery_required(root).unwrap(),
            stage != "committed", "pending journal at {stage}");
        let sessions_published = matches!(stage, "sessions-published" | "hostkeys-published" | "presets-published" | "reconnect-published" | "before-commit" | "committed");
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap() != original,
            sessions_published, "session boundary at {stage}");
        let hostkeys_published = matches!(stage, "hostkeys-published" | "presets-published" | "reconnect-published" | "before-commit" | "committed");
        assert_eq!(std::fs::read(root.join("sshhostkeys")).unwrap() != original_hostkeys,
            hostkeys_published, "host-key boundary at {stage}");
        assert_eq!(std::fs::read(root.join("transfer-presets.ini")).unwrap() != original_presets,
            matches!(stage, "presets-published" | "reconnect-published" | "before-commit" | "committed"), "preset boundary at {stage}");
        assert_eq!(std::fs::read(root.join("auto-reconnect.json")).unwrap() != original_reconnect,
            matches!(stage, "reconnect-published" | "before-commit" | "committed"), "reconnect boundary at {stage}");
        let new_files: Vec<_> = std::fs::read_dir(root.join("keys")).unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| ![SHARED, SHARED_PUBLIC, SHARED_LABEL].iter()
                .any(|name| path.file_name().unwrap() == std::ffi::OsStr::new(name))).collect();
        let expected: usize = match stage {
            "reserved" if skip == 0 => 0,
            "reserved" => skip + 2,
            "created" | "written" => skip + 1,
            "keys-synced" | "material-synced" => skip + 3,
            _ => 6,
        };
        assert_eq!(new_files.len(), expected, "material boundary {stage}, skip={skip}");
        let tls_files = new_files.iter().filter(|path| path.file_name().unwrap()
            .to_string_lossy().ends_with(".tls.vault")).count();
        assert_eq!(tls_files, expected.saturating_sub(3), "TLS ownership at {stage}, skip={skip}");
        let empty = new_files.iter().filter(|path| std::fs::metadata(path).unwrap().len() == 0).count();
        assert_eq!(empty, usize::from(stage == "created"), "material bytes at {stage}, skip={skip}");
        if skip > 0 {
            assert!(!sessions_published, "material staging must precede session publication");
        }
        let recovered = sshboss_engine::backup::recover_interrupted_restore(root, &reopened, &lock).unwrap();
        assert_eq!(recovered, stage != "committed", "{stage}");
        assert_eq!(std::fs::read(root.join("keys").join(SHARED)).unwrap(), shared, "{stage}");
        let store = SessionStore::load_from_dir(root, &reopened).unwrap();
        let original_site = store.find("original").expect("original session survives");
        let reference = original_site.private_key.as_deref().expect("shared private reference");
        assert_eq!(reference, format!("{LOCAL_VAULT_KEY_PREFIX}{SHARED_ID}"));
        let (public, private) = read_offlineotp_keypair(reference, root, &reopened).unwrap();
        assert_eq!(private, "unrelated shared material", "shared private bytes at {stage}");
        assert_eq!(public.as_bytes(), shared_public, "shared public bytes at {stage}");
        assert_eq!(std::fs::read(root.join("keys").join(SHARED_PUBLIC)).unwrap(), shared_public);
        assert_eq!(std::fs::read(root.join("keys").join(SHARED_LABEL)).unwrap(), shared_label);
        if stage == "committed" {
            let imported = store.find("imported").expect("committed session must reopen");
            assert_eq!(imported.host, "example.test");
            let tls_site = store.find("tls-imported").expect("committed TLS session");
            for (field, bytes) in TLS {
                let reference = tls_site.extra_fields.get(field).expect("TLS vault reference");
                assert!(reference.starts_with(LOCAL_VAULT_TLS_PREFIX));
                assert_eq!(read_tls_blob_for_export(reference, root, &reopened, field).unwrap(), bytes.as_bytes());
            }
            assert!(auto_reconnect::load(root, &reopened).unwrap().is_empty());
            let presets = sshboss_engine::presets::TransferPresetStore::load_from_dir(root).unwrap();
            assert!(presets.find("original-preset").is_some());
            assert!(presets.find("imported-preset").is_some());
            let reference = imported.private_key.as_deref().expect("imported private key reference");
            assert!(reference.starts_with(LOCAL_VAULT_KEY_PREFIX));
            let (public, private) = read_offlineotp_keypair(reference, root, &reopened).unwrap();
            assert_eq!(private, "new private fixture");
            assert_eq!(public, "ssh-ed25519 new-public");
            assert_ne!(std::fs::read(root.join("sshhostkeys")).unwrap(), original_hostkeys);
            assert_ne!(std::fs::read(root.join("sessions.ini")).unwrap(), original);
            assert!(std::fs::read_dir(root.join("keys")).unwrap().count() > 1);
        } else {
            assert!(store.find("tls-imported").is_none(), "{stage}");
            assert_eq!(store.find("imported").unwrap().host, "old-imported.test", "{stage}");
            assert_eq!(std::fs::read(root.join("transfer-presets.ini")).unwrap(), original_presets, "{stage}");
            assert_eq!(std::fs::read(root.join("auto-reconnect.json")).unwrap(), original_reconnect, "{stage}");
            assert_eq!(std::fs::read(root.join("sshhostkeys")).unwrap(), original_hostkeys, "{stage}");
            assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), original, "{stage}");
            assert_eq!(std::fs::read_dir(root.join("keys")).unwrap().count(), 3, "{stage}");
        }
        assert!(!sshboss_engine::backup::recover_interrupted_restore(root, &reopened, &lock).unwrap());
    }
}

/// A script line is a request, typed the way a script author writes one.
#[cfg(target_os = "linux")]
async fn exercise_s3_resume_cancellation(svc: &CommanderService, id: u64, local: &Path, session: &dyn sshboss_proto::RemoteSession) {
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    sshboss_proto::upload_bytes(session, "/photos/resume-slow.bin", &vec![74u8; 4 * 1024 * 1024], Default::default()).await.unwrap();
    std::fs::write(local.join("resume-slow.bin.filepart"), vec![74u8; 1024]).unwrap();
    let idx = svc.queue.snapshot().0.len();
    let queued = svc.dispatch_async(request("/api/transfer/download", json!({"tab": id, "local_dir": local, "remote_dir": "/photos", "names": ["resume-slow.bin"], "resume": true}))).await;
    assert_eq!(queued.status, 200, "{}", queued.payload);
    let mut task_id = None;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(idx) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 1024 { task_id = task["id"].as_u64(); break; }
            assert_ne!(task["status"], "Failed", "{task:?}");
            assert_ne!(task["status"], "Completed", "S3 download finished before cancellation");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancelled = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": task_id.expect("S3 resume did not start")}))).await;
    assert_eq!(cancelled.status, 200, "{}", cancelled.payload);
    let mut stopped = false;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") { stopped = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped);
    assert!(!local.join("resume-slow.bin").exists());
    assert_eq!(std::fs::read(local.join("resume-slow.bin.filepart")).unwrap(), vec![74u8; 1024]);
}

/// Portable with the live WebDAV cases (audit 23b3acc, K2): it spawns the
/// stdlib fixture itself, and its S3 branch is chosen by the destination
/// directory at run time, not by the platform.
async fn exercise_cross_move_destination(svc: &CommanderService, dest_id: u64, dest_dir: &str, local: &Path) {
    use sshboss_test_support::{DavServerConfig, DavTestServer};
    let server = DavTestServer::start(DavServerConfig {
        get_delay: std::time::Duration::from_millis(5),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "dav", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": local, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let id = open.payload["tab"]["id"].as_u64().unwrap();
    let source = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let dest = svc.state.lock().unwrap().tabs.get(&dest_id).unwrap().remote.as_ref().unwrap().clone();
    sshboss_proto::upload_bytes(source.as_ref(), "/cross-proto.txt", b"cross-protocol content", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["cross-proto.txt"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200, "{}", moved.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("cross-protocol move failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert!(source.stat("/cross-proto.txt").await.unwrap().is_none());
    let target = format!("{}/cross-proto.txt", dest_dir.trim_end_matches('/'));
    assert_eq!(sshboss_proto::download_bytes(dest.as_ref(), &target, Default::default()).await.unwrap(), b"cross-protocol content");
    if dest_dir == "/photos" {
        // Neither an asynchronous acceptance nor a redirect confirms an
        // S3 destination; retain the WebDAV source and do not follow the
        // redirect to another object.
        for name in ["cross-s3-accepted.txt", "cross-s3-redirect.txt"] {
            let source_path = format!("/{name}");
            sshboss_proto::upload_bytes(source.as_ref(), &source_path, b"preserve source", Default::default()).await.unwrap();
            let idx = svc.queue.snapshot().0.len();
            let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": [name], "operation": "move", "accept_cross_move_risk": true}))).await;
            assert_eq!(moved.status, 200, "{}", moved.payload);
            let mut failed = false;
            for _ in 0..500 {
                let (tasks, _) = svc.queue.snapshot();
                if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
                if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("unconfirmed S3 write completed the move"); }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(failed);
            assert_eq!(sshboss_proto::download_bytes(source.as_ref(), &source_path, Default::default()).await.unwrap(), b"preserve source");
            assert!(dest.stat(&format!("{dest_dir}/{name}")).await.unwrap().is_none());
        }
        assert!(dest.stat("/photos/cross-s3-redirect-target.txt").await.unwrap().is_none());
    }
    // Copying to another protocol is conditional on the captured source
    // and exclusively creates the target, but never deletes the source.
    sshboss_proto::upload_bytes(source.as_ref(), "/cross-copy.txt", b"copy source", Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["cross-copy.txt"]}))).await;
    assert_eq!(copied.status, 200, "{}", copied.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("cross-protocol copy failed: {:?}", tasks.get(idx)); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(sshboss_proto::download_bytes(source.as_ref(), "/cross-copy.txt", Default::default()).await.unwrap(), b"copy source");
    assert_eq!(sshboss_proto::download_bytes(dest.as_ref(), &format!("{}/cross-copy.txt", dest_dir.trim_end_matches('/')), Default::default()).await.unwrap(), b"copy source");
    if dest_dir == "/" {
        source.mkdir("/dav-copy-tree").await.unwrap();
        source.mkdir("/dav-copy-tree/nested").await.unwrap();
        source.mkdir("/dav-copy-tree/nested/empty").await.unwrap();
        sshboss_proto::upload_bytes(source.as_ref(), "/dav-copy-tree/nested/data", b"WebDAV tree", Default::default()).await.unwrap();
        let risk = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["dav-copy-tree"]}))).await;
        assert_eq!(risk.status, 409, "{}", risk.payload);
        assert_eq!(risk.payload["directory_copy_risk"], true);
        let idx = svc.queue.snapshot().0.len();
        let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["dav-copy-tree"], "accept_directory_copy_risk": true}))).await;
        assert_eq!(copied.status, 200, "{}", copied.payload);
        let mut done = false;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("WebDAV tree copy failed: {:?}", tasks.get(idx)); }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(done);
        assert_eq!(sshboss_proto::download_bytes(dest.as_ref(), "/dav-copy-tree/nested/data", Default::default()).await.unwrap(), b"WebDAV tree");
        assert!(dest.stat("/dav-copy-tree/nested/empty").await.unwrap().unwrap().is_dir);
        assert_eq!(sshboss_proto::download_bytes(source.as_ref(), "/dav-copy-tree/nested/data", Default::default()).await.unwrap(), b"WebDAV tree");
        let idx = svc.queue.snapshot().0.len();
        let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["dav-copy-tree"], "accept_directory_copy_risk": true}))).await;
        assert_eq!(copied.status, 200);
        let mut failed = false;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("existing remote tree was replaced"); }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(failed);
        assert_eq!(sshboss_proto::download_bytes(dest.as_ref(), "/dav-copy-tree/nested/data", Default::default()).await.unwrap(), b"WebDAV tree");
        // Files without a strong ETag cannot be staged as a trusted
        // conditional copy, even when their collection has an ETag.
        for (dir, file) in [("dav-weak-tree", "weak.txt"), ("dav-missing-tree", "missing.txt")] {
            source.mkdir(&format!("/{dir}")).await.unwrap();
            sshboss_proto::upload_bytes(source.as_ref(), &format!("/{dir}/{file}"), b"unsafe version", Default::default()).await.unwrap();
            let idx = svc.queue.snapshot().0.len();
            let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": [dir], "accept_directory_copy_risk": true}))).await;
            assert_eq!(copied.status, 200, "{}", copied.payload);
            let mut failed = false;
            for _ in 0..1000 {
                let (tasks, _) = svc.queue.snapshot();
                if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
                if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("unversioned file tree was copied"); }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(failed);
            assert!(dest.stat(&format!("/{dir}")).await.unwrap().is_none());
            assert!(source.stat(&format!("/{dir}/{file}")).await.unwrap().is_some());
        }
        source.mkdir("/dav-cancel-tree").await.unwrap();
        sshboss_proto::upload_bytes(source.as_ref(), "/dav-cancel-tree/slow.bin", &vec![53u8; 4 * 1024 * 1024], Default::default()).await.unwrap();
        let idx = svc.queue.snapshot().0.len();
        let copied = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["dav-cancel-tree"], "accept_directory_copy_risk": true}))).await;
        assert_eq!(copied.status, 200);
        let mut task_id = None;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if let Some(task) = tasks.get(idx) {
                if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { task_id = task["id"].as_u64(); break; }
                assert_ne!(task["status"], "Completed", "tree copied before cancellation");
                assert_ne!(task["status"], "Failed", "{task:?}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let cancel = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": task_id.expect("tree download did not begin")}))).await;
        assert_eq!(cancel.status, 200);
        let mut stopped = false;
        for _ in 0..1000 {
            let (tasks, _) = svc.queue.snapshot();
            if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") { stopped = true; break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(stopped);
        assert!(dest.stat("/dav-cancel-tree").await.unwrap().is_none());
        assert!(source.stat("/dav-cancel-tree/slow.bin").await.unwrap().is_some());
    }
    // Cancellation during the first stage leaves source and destination alone.
    let stages_before: std::collections::BTreeSet<_> = std::fs::read_dir(std::env::temp_dir()).unwrap().filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("sshboss-cross-move-"))
        .map(|entry| entry.file_name()).collect();
    sshboss_proto::upload_bytes(source.as_ref(), "/cross-slow.bin", &vec![47u8; 4 * 1024 * 1024], Default::default()).await.unwrap();
    let idx = svc.queue.snapshot().0.len();
    let moved = svc.dispatch_async(request("/api/remote/transfer", json!({"tab": id, "target": format!("tab:{dest_id}"), "directory": dest_dir, "names": ["cross-slow.bin"], "operation": "move", "accept_cross_move_risk": true}))).await;
    assert_eq!(moved.status, 200);
    let mut task_id = None;
    for _ in 0..1000 {
        let (tasks, _) = svc.queue.snapshot();
        if let Some(task) = tasks.get(idx) {
            if task["status"] == "Running" && task["bytes_done"].as_u64().unwrap_or(0) > 0 { task_id = task["id"].as_u64(); break; }
            assert_ne!(task["status"], "Failed", "{task:?}");
            assert_ne!(task["status"], "Completed", "cross move finished before cancellation");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let cancelled = svc.dispatch_async(request("/api/queue/cancel", json!({"task_id": task_id.expect("cross move did not start")}))).await;
    assert_eq!(cancelled.status, 200);
    let mut stopped = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Cancelled") { stopped = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped);
    assert!(source.stat("/cross-slow.bin").await.unwrap().is_some());
    assert!(dest.stat(&format!("{}/cross-slow.bin", dest_dir.trim_end_matches('/'))).await.unwrap().is_none());
    let mut stages_clean = false;
    for _ in 0..200 { let after: std::collections::BTreeSet<_> = std::fs::read_dir(std::env::temp_dir()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().starts_with("sshboss-cross-move-")).map(|e| e.file_name()).collect(); if after.difference(&stages_before).next().is_none() { stages_clean = true; break; } tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    assert!(stages_clean, "cancelled cross move leaked its local temporary directory");
    let _ = &stages_before;
    drop(server);
}

#[cfg(target_os = "linux")]
async fn exercise_remote_mkdir(svc: &CommanderService, id: u64) {
    let request = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/remote/mkdir".into(), body };
    for name in ["", ".", "..", "../escape", "nested/name", "bad\\name", "bad\nname"] {
        let response = svc.dispatch_async(request(json!({"tab": id, "name": name}))).await;
        assert_eq!(response.status, 400, "accepted invalid name {name:?}: {}", response.payload);
    }
    let created = svc.dispatch_async(request(json!({"tab": id, "name": "gui-new-folder"}))).await;
    assert_eq!(created.status, 200, "{}", created.payload);
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    assert!(session.stat("/gui-new-folder").await.unwrap().unwrap().is_dir);
    let duplicate = svc.dispatch_async(request(json!({"tab": id, "name": "gui-new-folder"}))).await;
    assert_ne!(duplicate.status, 200, "existing directory was reported as newly created");
    let properties = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/properties".into(), body: json!({"tab": id, "names": ["gui-new-folder", "not-here"]}) }).await;
    assert_eq!(properties.status, 200, "{}", properties.payload);
    assert_eq!(properties.payload["properties"][0]["name"], "gui-new-folder");
    assert_eq!(properties.payload["properties"][0]["path"], "/gui-new-folder");
    assert_eq!(properties.payload["properties"][0]["is_dir"], true);
    assert!(properties.payload["properties"][1]["error"].is_string());
    let invalid = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/remote/properties".into(), body: json!({"tab": id, "names": ["../escape"]}) }).await;
    assert_eq!(invalid.status, 400);
}

#[cfg(target_os = "linux")]
async fn exercise_ftp_uploads(svc: &CommanderService, id: u64, local: &Path, remote: &Path) {
    let request = |body: Value| ApiEnvelope { method: "POST".into(), path: "/api/transfer/upload".into(), body };
    Box::pin(exercise_remote_mkdir(svc, id)).await;
    std::fs::write(local.join("up.txt"), b"FTP upload payload").unwrap();
    // Direct callers must not bypass the FTP risk acknowledgment or fall
    // through ASCII conversion to an unguarded STOR.
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    std::fs::write(remote.join("unsafe.txt.filepart"), b"unrelated partial").unwrap();
    let unguarded = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("up.txt"), "/unsafe.txt", &sshboss_engine::transfer::TransferFlags::default(), &mut logger, None).await;
    assert!(unguarded.unwrap_err().contains("Unguarded SFTP/FTP uploads are disabled"));
    assert_eq!(std::fs::read(remote.join("unsafe.txt.filepart")).unwrap(), b"unrelated partial");
    assert!(!remote.join("unsafe.txt").exists());
    let mut ascii = sshboss_engine::transfer::TransferFlags::default();
    ascii.ftp_risky_publish = true;
    ascii.transfer_mode = sshboss_types::TransferMode::Ascii;
    let staged = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("up.txt"), "/ascii-staged.txt", &ascii, &mut logger, None).await;
    assert!(staged.is_ok(), "acknowledged FTP ASCII upload should use staged publication: {staged:?}");
    assert_eq!(std::fs::read(remote.join("ascii-staged.txt")).unwrap(), b"FTP upload payload");
    assert!(!std::fs::read_dir(remote).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-upload-")), "FTP ASCII upload left a staging file");
    let no_consent = svc.dispatch_async(request(json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["up.txt"]}))).await;
    assert_eq!(no_consent.status, 409);
    assert_eq!(no_consent.payload["ftp_rename_risk"], true);
    assert!(!remote.join("up.txt").exists());
    let idx = svc.queue.snapshot().0.len();
    let upload = svc.dispatch_async(request(json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["up.txt"], "accept_ftp_rename_risk": true}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("FTP upload failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(remote.join("up.txt")).unwrap(), b"FTP upload payload");
    assert!(!std::fs::read_dir(remote).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with(".sshboss-upload-")));
    std::fs::write(local.join("up.txt"), b"replacement").unwrap();
    let conflict = svc.dispatch_async(request(json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["up.txt"], "accept_ftp_rename_risk": true}))).await;
    assert_eq!(conflict.status, 202, "{}", conflict.payload);
    assert_eq!(conflict.payload["conflicts"], json!(["up.txt"]));
    let idx = svc.queue.snapshot().0.len();
    let upload = svc.dispatch_async(request(json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["up.txt"], "accept_ftp_rename_risk": true, "overwrite": "overwrite"}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    let mut done = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { done = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { panic!("FTP overwrite failed: {tasks:?}"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(done);
    assert_eq!(std::fs::read(remote.join("up.txt")).unwrap(), b"replacement");
    // A destination appearing while STOU is writing is caught by the
    // final check. The remaining check-to-rename race is explicitly warned.
    std::fs::write(local.join("during-upload.txt"), b"upload content").unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let competing = remote.join("during-upload.txt");
    let competing_for_progress = competing.clone();
    let progress = move |_: u64, _: u64| { std::fs::write(&competing_for_progress, b"concurrent content").unwrap(); };
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.no_clobber = true; flags.ftp_risky_publish = true;
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let raced = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("during-upload.txt"), "/during-upload.txt", &flags, &mut logger, Some(&progress)).await;
    assert!(raced.is_err());
    assert_eq!(std::fs::read(&competing).unwrap(), b"concurrent content");
    assert!(std::fs::read_dir(remote).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with(".sshboss-upload-")));
    std::fs::write(local.join("new-race.txt"), b"source").unwrap();
    svc.queue.pause();
    let idx = svc.queue.snapshot().0.len();
    let upload = svc.dispatch_async(request(json!({"tab": id, "local_dir": local, "remote_dir": "/", "names": ["new-race.txt"], "accept_ftp_rename_risk": true}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    std::fs::write(remote.join("new-race.txt"), b"competing data").unwrap();
    svc.queue.resume();
    let mut failed = false;
    for _ in 0..500 {
        let (tasks, _) = svc.queue.snapshot();
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Failed") { failed = true; break; }
        if tasks.get(idx).and_then(|t| t["status"].as_str()) == Some("Completed") { panic!("queued FTP race overwrote destination"); }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(failed);
    assert_eq!(std::fs::read(remote.join("new-race.txt")).unwrap(), b"competing data");
}

#[cfg(target_os = "linux")]
async fn exercise_ftp_upload_cancellation(svc: &CommanderService, id: u64, local: &Path, remote: &Path) {
    std::fs::write(local.join("cancel-upload.bin"), vec![23u8; 4 * 1024 * 1024]).unwrap();
    let session = svc.state.lock().unwrap().tabs.get(&id).unwrap().remote.as_ref().unwrap().clone();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let callback_flag = Arc::clone(&cancel);
    let existing: std::collections::HashSet<_> = std::fs::read_dir(remote).unwrap().filter_map(Result::ok).map(|e| e.file_name()).collect();
    let remote_dir = remote.to_path_buf();
    let replacement = Arc::new(std::sync::Mutex::new(None::<PathBuf>));
    let observed = Arc::clone(&replacement);
    // Simulate a second client replacing the server-generated STOU path
    // while the original data connection still writes to its open file.
    let progress = move |_: u64, _: u64| {
        let mut observed = observed.lock().unwrap();
        if observed.is_none() {
            let stage = std::fs::read_dir(&remote_dir).unwrap().filter_map(Result::ok)
                .find(|e| e.file_name().to_string_lossy().starts_with(".sshboss-upload-") && !existing.contains(&e.file_name()))
                .expect("server did not create unique stage").path();
            std::fs::rename(&stage, remote_dir.join("held-ftp-upload")).unwrap();
            std::fs::write(&stage, b"replacement by another client").unwrap();
            *observed = Some(stage);
        }
        callback_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    };
    let mut flags = sshboss_engine::transfer::TransferFlags::default();
    flags.no_clobber = true;
    flags.ftp_risky_publish = true;
    flags.cancel_flag = Some(cancel);
    let mut logger = sshboss_engine::xml_log::SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let result = sshboss_engine::transfer::upload_single_file(session.as_ref(), &local.join("cancel-upload.bin"), "/cancel-upload.bin", &flags, &mut logger, Some(&progress)).await;
    let error = result.expect_err("FTP upload should be interrupted");
    assert!(error.contains("temporary file"));
    assert!(!remote.join("cancel-upload.bin").exists());
    let stage = error.split('\'').nth(1).expect("missing temporary path in cancellation error");
    let stage_path = remote.join(stage.trim_start_matches('/'));
    assert_eq!(replacement.lock().unwrap().as_ref(), Some(&stage_path), "error must identify the untrusted path");
    assert_eq!(std::fs::read(&stage_path).unwrap(), b"replacement by another client", "cancellation must not delete or alter a replacement");
    assert!(remote.join("held-ftp-upload").exists(), "the original partial is left for inspection");
    let err = session.stat("/download.txt").await.expect_err("cancelled FTP upload must poison control channel");
    assert!(err.to_string().contains("reconnect"), "{err}");
}

#[cfg(target_os = "linux")]
async fn exercise_saved_remote_workspace(root: &Path, port: u16) {
    let config = root.join("workspace-config");
    let svc = CommanderService::new(config.clone(), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let save = svc.dispatch_async(request("/api/sessions/save", json!({"name": "Saved FTP", "session": {"protocol": "ftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": root, "initial_dir": "/"}}))).await;
    assert_eq!(save.status, 200, "{}", save.payload);
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"site_name": "Saved FTP", "name": "Saved FTP", "session": {"local_dir": root, "initial_dir": "/"}}))).await;
    assert_eq!(open.status, 200, "{}", open.payload);
    let original = open.payload["tab"]["id"].as_u64().unwrap();
    let saved = svc.dispatch_async(request("/api/workspaces/save", json!({"name": "FTP workspace"}))).await;
    assert_eq!(saved.status, 200, "{}", saved.payload);
    let serialized = std::fs::read(config.join("workspaces.json")).unwrap();
    for secret in ["testpass", "FTP workspace", "Saved FTP"] {
        assert!(!serialized.windows(secret.len()).any(|part| part == secret.as_bytes()));
    }
    let reopened = svc.dispatch_async(request("/api/workspaces/open", json!({"name": "FTP workspace"}))).await;
    assert_eq!(reopened.status, 200, "{}", reopened.payload);
    assert!(reopened.payload["failed"].as_array().unwrap().is_empty(), "{}", reopened.payload);
    let restored = reopened.payload["opened"][0]["id"].as_u64().unwrap();
    assert_ne!(restored, original);
    assert_eq!(reopened.payload["active_tab"], restored);
    let session = svc.state.lock().unwrap().tabs.get(&restored).unwrap().remote.as_ref().unwrap().clone();
    assert!(session.stat("/gui-new-folder").await.unwrap().is_some());
    // Workspaces do not persist transient credentials; an unsaved remote
    // session must not be silently saved in an unrecoverable form.
    let unsaved = svc.dispatch_async(request("/api/tabs/open", json!({"session": {"protocol": "ftp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass", "local_dir": root, "initial_dir": "/"}}))).await;
    assert_eq!(unsaved.status, 200, "{}", unsaved.payload);
    let rejected = svc.dispatch_async(request("/api/workspaces/save", json!({"name": "unsaved"}))).await;
    assert_eq!(rejected.status, 400);
    assert!(rejected.payload["error"].as_str().unwrap().contains("saved"));
}

/// Deletes through the session, which is what the panes' Delete does.
///
/// Every path here went wrong at some point: a name that is not a leaf, a
/// link that pointed out of the tree, a directory that is not empty, a name
/// the server no longer has, and a delete mixed with one refusal.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp() {
    if std::env::var_os("SSHBOSS_LIVE_SCP").is_none() { return; }
    use sshboss_proto::scp::{ScpExisting, ScpSession, ScpTreeBounds, ScpTreeOptions, ScpTreeStats};
    use sshboss_proto::ssh::SshConnectConfig;
    use sshboss_test_support::{SftpServerConfig, SftpTestServer};
    use zeroize::Zeroizing;
    /// The queue's size now, so `settle` can tell the task a request is
    /// about to queue from the finished ones the queue keeps.
    fn queued(svc: &CommanderService) -> usize { svc.queue.snapshot().0.len() }
    /// Waits for the task queued after `before` to settle; `(status, the task)`.
    async fn settle(svc: &CommanderService, server: &SftpTestServer, before: usize) -> (String, Value) {
        for _ in 0..3000 {
            let (tasks, _) = svc.queue.snapshot();
            if let Some(task) = tasks.get(before) {
                let status = task["status"].as_str().unwrap_or("").to_string();
                if status == "Completed" || status == "Failed" { return (status, task.clone()); }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let (tasks, _) = svc.queue.snapshot();
        let field = |name: &str| tasks.get(before).and_then(|t| t[name].as_str()).map(str::to_string).unwrap_or_default();
        let status = field("status");
        let error = field("error");
        let detail = field("detail");
        let drained = server.drain_reports().await;
        panic!("the transfer task did not settle within 60 s; status={status} detail={detail} error={error}; the fixture reported: {drained:#?}");
    }
    let tmp = std::env::temp_dir().join(format!("sshboss-live-scp-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let remote = tmp.join("remote");
    let local = tmp.join("local");
    std::fs::create_dir_all(remote.join("pkg/sub/deeper")).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(remote.join("pkg/top.txt"), b"top").unwrap();
    std::fs::write(remote.join("pkg/sub/mid.bin"), vec![0xabu8; 64 * 1024 + 5]).unwrap();
    std::fs::write(remote.join("pkg/sub/deeper/leaf.txt"), b"leaf").unwrap();
    let stamp = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::File::open(remote.join("pkg/top.txt")).unwrap().set_modified(stamp).unwrap();
    let server = SftpTestServer::start(SftpServerConfig {
        root: remote.clone(),
        ..Default::default()
    })
    .await;
    let port = server.port();
    let svc = CommanderService::new(tmp.join("config"), Arc::new(NativeLocalFs::new()));
    let request = |path: &str, body: Value| ApiEnvelope { method: "POST".into(), path: path.into(), body };
    let root = remote.to_string_lossy().into_owned();
    let open = svc.dispatch_async(request("/api/tabs/open", json!({"name": "live-scp", "session": {
        "protocol": "scp", "host": "127.0.0.1", "port": port, "username": "testuser", "password": "testpass",
        "local_dir": local, "initial_dir": root}}))).await;
    assert_eq!(open.status, 409, "{}", open.payload);
    let id = open.payload["challenge"]["tab"].as_u64().unwrap();
    let fingerprint = open.payload["challenge"]["fingerprint"].as_str().unwrap().to_string();
    let connected = svc.dispatch_async(request("/api/tabs/verify", json!({"tab": id, "role": "destination", "fingerprint": fingerprint.clone(), "remember": false}))).await;
    assert_eq!(connected.status, 200, "{}", connected.payload);

    // Download: the whole tree in one `scp -r -f`, nested directories,
    // a multi-chunk file and the file's time all landing.
    let before = queued(&svc);
    let download = svc.dispatch_async(request("/api/transfer/download", json!({
        "tab": id, "local_dir": local, "remote_dir": root, "names": ["pkg"], "transfer": "binary"}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    let (status, task) = settle(&svc, &server, before).await;
    assert_eq!(status, "Completed", "{task}");
    assert_eq!(std::fs::read(local.join("pkg/top.txt")).unwrap(), b"top");
    assert_eq!(std::fs::read(local.join("pkg/sub/mid.bin")).unwrap().len(), 64 * 1024 + 5);
    assert_eq!(std::fs::read(local.join("pkg/sub/deeper/leaf.txt")).unwrap(), b"leaf");
    assert!(!local.join("pkg/sub/mid.bin.filepart").exists(), "no stage is left behind");
    let landed = std::fs::metadata(local.join("pkg/top.txt")).unwrap().modified().unwrap();
    assert_eq!(landed.duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_secs(), 1_700_000_000);
    let lines = server.wait_for_report("-r -f -- ", std::time::Duration::from_secs(60)).await;
    let streamed = lines.last().map(String::as_str).unwrap_or("");
    assert!(streamed.starts_with("EXEC scp ") && streamed.contains("/pkg"), "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("EXEC find ") && l.contains("/pkg") && l.contains("-type l")), "no link check: {lines:?}");
    assert!(!lines.iter().any(|l| l.contains(" -f -- ") && !l.contains("-r -f -- ")), "a file was walked: {lines:?}");

    // Upload: the whole tree in one `scp -r -t`. The walk would make
    // every directory itself; the stream makes only the destination,
    // and the sink makes the nested ones from the stream's records.
    let outgoing = tmp.join("outgoing");
    std::fs::create_dir_all(outgoing.join("tree/nested")).unwrap();
    std::fs::write(outgoing.join("tree/a.txt"), b"alpha").unwrap();
    std::fs::write(outgoing.join("tree/nested/b.bin"), vec![0x5au8; 70_000]).unwrap();
    let before = queued(&svc);
    let upload = svc.dispatch_async(request("/api/transfer/upload", json!({
        "tab": id, "local_dir": outgoing, "remote_dir": root, "names": ["tree"], "transfer": "binary"}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    let (status, task) = settle(&svc, &server, before).await;
    assert_eq!(status, "Completed", "{task}");
    assert_eq!(std::fs::read(remote.join("tree/a.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(remote.join("tree/nested/b.bin")).unwrap().len(), 70_000);
    let lines = server.wait_for_report("-r -t -- ", std::time::Duration::from_secs(60)).await;
    let streamed = lines.last().map(String::as_str).unwrap_or("");
    assert!(streamed.starts_with("EXEC scp ") && streamed.contains("/tree"), "{lines:?}");
    let made: Vec<&String> = lines.iter().filter(|l| l.contains("EXEC mkdir ")).collect();
    assert_eq!(made.len(), 1, "one mkdir, the destination's, and none for a nested directory: {lines:?}");
    assert!(made[0].contains("/tree"), "{lines:?}");

    // A local symbolic link refuses the upload before anything is made
    // or sent remotely: no mkdir of its directory, no stream.
    std::fs::create_dir_all(outgoing.join("linked")).unwrap();
    std::fs::write(outgoing.join("linked/keep.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink(outgoing.join("tree/a.txt"), outgoing.join("linked/link")).unwrap();
    let before = queued(&svc);
    let upload = svc.dispatch_async(request("/api/transfer/upload", json!({
        "tab": id, "local_dir": outgoing, "remote_dir": root, "names": ["linked"], "transfer": "binary"}))).await;
    assert_eq!(upload.status, 200, "{}", upload.payload);
    let (status, task) = settle(&svc, &server, before).await;
    assert_eq!(status, "Failed", "{task}");
    assert!(task.to_string().contains("symbolic link"), "{task}");
    assert!(!remote.join("linked/keep.txt").exists());

    // A remote symbolic link keeps the download on the walk, which
    // refuses the tree rather than follow it.
    std::os::unix::fs::symlink("top.txt", remote.join("pkg/link")).unwrap();
    let refused_dir = tmp.join("refused-download");
    std::fs::create_dir_all(&refused_dir).unwrap();
    let before = queued(&svc);
    let download = svc.dispatch_async(request("/api/transfer/download", json!({
        "tab": id, "local_dir": refused_dir, "remote_dir": root, "names": ["pkg"], "transfer": "binary"}))).await;
    assert_eq!(download.status, 200, "{}", download.payload);
    let (status, task) = settle(&svc, &server, before).await;
    assert_eq!(status, "Failed", "{task}");
    assert!(task.to_string().contains("remote symlink"), "{task}");
    // Everything the fixture reported since the upload before it: the
    // linked tree reached neither a mkdir nor a stream (its `stat` is
    // the destination check, and the only exec naming it), and the link
    // check is all the refused download ran beyond the listing.
    let lines = server.wait_for_report("find ", std::time::Duration::from_secs(60)).await;
    assert!(!lines.iter().any(|l| l.contains("/linked") && (l.contains("mkdir ") || l.contains(" -t -- "))),
        "the linked tree was streamed or its directory made: {lines:?}");
    let checked = lines.last().map(String::as_str).unwrap_or("");
    assert!(checked.starts_with("EXEC find ") && checked.contains("/pkg") && checked.contains("-type l"), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains(" -f -- ")), "the linked tree was streamed: {lines:?}");
    assert!(!refused_dir.join("pkg/top.txt").exists(), "nothing of the linked tree was published");

    // Straight against the session, pinned to the key the tab accepted.
    let cfg = SshConnectConfig {
        tab_id: id, role: "destination".to_string(), host: "127.0.0.1".to_string(), port,
        username: "testuser".to_string(), password: Some(Zeroizing::new("testpass".to_string())),
        pinned_host_key: Some(fingerprint), ..Default::default()
    };
    let scp = ScpSession::connect(&cfg, None, 0).await.expect("connect to the fixture");
    let options = ScpTreeOptions {
        bounds: ScpTreeBounds::default(), existing: ScpExisting::Refuse, preserve_time: true,
        preserve_directory_times: true, speed_kbytes_per_sec: 0, cancel: None, accept: None, progress: None,
    };
    // A tree with a link is the walk's: `Ok(None)`.
    let walked = tmp.join("walked/pkg");
    std::fs::create_dir_all(&walked).unwrap();
    let pkg = format!("{root}/pkg");
    assert_eq!(scp.download_tree(&pkg, &walked, &options).await.unwrap(), None);
    assert!(!walked.join("top.txt").exists());
    std::fs::remove_file(remote.join("pkg/link")).unwrap();
    // A directory record the sink refuses - its name is taken by a file -
    // makes the real source skip that subtree and go on with the rest.
    let refused = tmp.join("refused/pkg");
    std::fs::create_dir_all(&refused).unwrap();
    std::fs::write(refused.join("sub"), b"not a directory").unwrap();
    let stats = scp.download_tree(&pkg, &refused, &options).await.unwrap().expect("no link in the tree");
    assert_eq!(stats, ScpTreeStats { files: 1, directories: 0, bytes: 3, skipped: 1 });
    assert_eq!(std::fs::read(refused.join("top.txt")).unwrap(), b"top");
    assert_eq!(std::fs::read(refused.join("sub")).unwrap(), b"not a directory");
    // An upload lands its tree with the times of its directories, and is
    // refused into a destination that already exists.
    let direct = tmp.join("direct/tree/inner");
    std::fs::create_dir_all(&direct).unwrap();
    std::fs::write(tmp.join("direct/tree/c.txt"), b"c").unwrap();
    std::fs::write(direct.join("d.txt"), b"d").unwrap();
    let direct_remote = format!("{root}/direct");
    let stats = scp.upload_tree(&tmp.join("direct/tree"), &direct_remote, &options).await.unwrap();
    assert_eq!(stats, ScpTreeStats { files: 2, directories: 1, bytes: 2, skipped: 0 });
    assert_eq!(std::fs::read(remote.join("direct/inner/d.txt")).unwrap(), b"d");
    let local_dir_time = std::fs::metadata(&direct).unwrap().modified().unwrap().duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let remote_dir_time = std::fs::metadata(remote.join("direct/inner")).unwrap().modified().unwrap().duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_secs();
    assert_eq!(remote_dir_time, local_dir_time, "the directory's time travelled with it");
    assert!(scp.upload_tree(&tmp.join("direct/tree"), &direct_remote, &options).await.is_err());
    assert_eq!(std::fs::read(remote.join("direct/c.txt")).unwrap(), b"c");
    drop(server);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A real server drops the connection in the middle of a recursive
/// delete, and the queued path's retry finishes the job. The fixture
/// closes its transport on its second removal
/// (`SSHBOSS_TEST_DROP_AFTER_REMOVE`): the queued delete of a four-file
/// tree fails with the count of what it did remove and the sentence that
/// says retrying continues, the server holds the partial tree, and once
/// the tab is reconnected the retry removes the rest and the tree itself.
/// Nothing rolls the first removals back - the non-transactional warning
/// stays true on a real server. The retry used to run on the session the
/// job was queued with, long dead after a drop; the reconnect route now
/// re-binds the tab's queued deletes first (audit a94e9f8, I3).

/// A structurally valid granted-folder URI, the same shape the platform
/// tests use for the mock bridge. The editor tests below register a
/// bridge over it; the chmod test registers none, proving the message
/// comes from the `content://` branch and not from any provider.
const SAF_GRANTED_DIR: &str = "content://mock.tree/tree/primary%3ADownload";

/// In-memory `SafBridge` for the granted-folder tests: documents are
/// keyed by full URI, writes create-or-replace like the Kotlin plugin
/// (and refuse a file over a directory, as the provider does), and a
/// missing document errors like a provider that cannot find it. One
/// bridge serves every tree, as the real adapter does.
struct MockDoc {
    bytes: Option<Vec<u8>>,
}

struct MockBridge {
    docs: Mutex<HashMap<String, MockDoc>>,
    mtime: i64,
    listing_injection: Mutex<Option<String>>,
    reported_sizes: Mutex<HashMap<String, u64>>,
    /// Display names a provider reports that are not the URI's leaf, which
    /// is every provider whose document ids are opaque. Without this the
    /// fixture could only ever be the external-storage shape, where the id
    /// happens to spell the path.
    reported_names: Mutex<HashMap<String, String>>,
    fail_rename_from: Mutex<Option<String>>,
    /// The user withdrew the grant from system settings while the app was
    /// running. Every call then fails, because that is what the provider
    /// does; the dangerous alternative is an empty listing, which reads to a
    /// mirror synchronization as a folder the user cleared out.
    revoked: std::sync::atomic::AtomicBool,
}

/// A second granted tree, so cross-tree copies and moves have somewhere
/// to go without leaving the one mock bridge.
const SAF_OTHER_TREE: &str = "content://mock.tree/tree/primary%3APictures";

impl MockBridge {
    fn with_file(name: &str, content: &[u8]) -> Self {
        let bridge = MockBridge { docs: Mutex::new(HashMap::new()), mtime: 1_791_875_271, listing_injection: Mutex::new(None), reported_sizes: Mutex::new(HashMap::new()), reported_names: Mutex::new(HashMap::new()), fail_rename_from: Mutex::new(None), revoked: std::sync::atomic::AtomicBool::new(false) };
        bridge.add_file(&Self::doc_uri(name), content);
        bridge
    }

    fn doc_uri(name: &str) -> String {
        format!(
            "{SAF_GRANTED_DIR}/document/{}",
            sshboss_platform::encode_saf_segment(name)
        )
    }

    /// Stores a document under an opaque id, the way every provider except
    /// external storage does, and reports `name` for it. Nothing in the URI
    /// then spells the name, so a caller that builds a message or a child
    /// URI out of a URI segment is wrong in exactly the way a real
    /// third-party provider exposes.
    fn add_opaque_file(&self, id: &str, name: &str, content: &[u8]) -> String {
        let uri = format!(
            "{SAF_GRANTED_DIR}/document/{}",
            sshboss_platform::encode_saf_segment(id)
        );
        self.add_file(&uri, content);
        self.reported_names.lock().expect("m").insert(uri.clone(), name.to_string());
        uri
    }

    fn add_file(&self, uri: &str, content: &[u8]) {
        self.docs.lock().expect("m").insert(uri.to_string(), MockDoc { bytes: Some(content.to_vec()) });
    }

    /// Withdraws the grant, as the user revoking it from system settings
    /// does while a transfer, a listing or a synchronization is in flight.
    fn revoke(&self) {
        self.revoked.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The refusal a revoked grant produces. It is an error and never an
    /// empty listing or a zero size: either of those would tell a mirror
    /// synchronization that the user emptied the folder, and it would delete
    /// the other side to match.
    fn revoked(&self, uri: &str) -> Option<PlatformError> {
        self.revoked.load(std::sync::atomic::Ordering::SeqCst).then(|| {
            PlatformError::Unsupported(format!(
                "The permission for '{uri}' was taken away; grant the folder again."
            ))
        })
    }

    fn add_dir(&self, uri: &str) {
        self.docs.lock().expect("m").insert(uri.to_string(), MockDoc { bytes: None });
    }

    fn leaf_of(uri: &str) -> String {
        sshboss_platform::parse_saf_document_uri(uri)
            .map(|p| p.leaf_name())
            .unwrap_or_else(|_| uri.rsplit("/document/").next().unwrap_or("").to_string())
    }

    fn parent_of(uri: &str) -> String {
        uri.rsplit_once("/document/").map(|(parent, _)| parent.to_string()).unwrap_or_default()
    }

    /// The name the provider reports for a stored URI, falling back to the
    /// URI's own leaf - which is the external-storage case, where the
    /// document id happens to spell the path.
    fn reported_name(&self, uri: &str) -> String {
        self.reported_names.lock().expect("m").get(uri).cloned()
            .unwrap_or_else(|| Self::leaf_of(uri))
    }

    /// Resolves a URI to the stored document the way the Kotlin adapter's
    /// `resolveDocument` does: an exact id match wins, and otherwise the
    /// leaf is taken as a display name and matched against the siblings the
    /// provider lists. This is what makes an opaque id usable at all, and
    /// what makes two siblings sharing a display name indistinguishable.
    fn resolve_uri(&self, uri: &str) -> Option<String> {
        {
            let docs = self.docs.lock().expect("m");
            if docs.contains_key(uri) {
                return Some(uri.to_string());
            }
        }
        let wanted = Self::leaf_of(uri);
        let parent = Self::parent_of(uri);
        if parent.is_empty() {
            return None;
        }
        let docs = self.docs.lock().expect("m");
        docs.keys()
            .filter(|key| Self::parent_of(key) == parent)
            .find(|key| self.reported_name(key) == wanted)
            .cloned()
    }

    fn entry_for_uri(&self, uri: &str, doc: &MockDoc) -> FileEntry {
        let size = self.reported_sizes.lock().expect("m").get(uri).copied()
            .unwrap_or_else(|| doc.bytes.as_ref().map(|bytes| bytes.len() as u64).unwrap_or(0));
        FileEntry { name: self.reported_name(uri), size, is_dir: doc.bytes.is_none(), is_symlink: false, broken_link: false, date: String::new(), mtime: self.mtime, permissions: String::new(), owner: None, group: None }
    }

    fn bytes_of(&self, name: &str) -> Option<Vec<u8>> {
        self.bytes_of_uri(&Self::doc_uri(name))
    }

    fn bytes_of_uri(&self, uri: &str) -> Option<Vec<u8>> {
        self.docs.lock().expect("m").get(uri).and_then(|doc| doc.bytes.clone())
    }
}

impl sshboss_platform::android::SafBridge for MockBridge {
    fn request_tree(&self) -> Result<Option<String>, PlatformError> { Ok(None) }
    fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
        // A revoked grant disappears from the roots the app offers. That is
        // not an error: the app has to render the loss, not fail to list.
        Ok(Vec::new())
    }
    fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
        if let Some(error) = self.revoked(tree_uri) { return Err(error); }
        let docs = self.docs.lock().expect("m");
        let uris: Vec<String> = docs.keys().filter(|uri| Self::parent_of(uri) == tree_uri).cloned().collect();
        let mut entries: Vec<FileEntry> = uris.iter().map(|uri| self.entry_for_uri(uri, &docs[uri])).collect();
        // The adapter sorts the listing by display name, which is not the
        // order opaque ids happen to be stored in.
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        if let Some(name) = self.listing_injection.lock().expect("m").as_ref() {
            let mut injected = self.entry_for_uri(tree_uri, &MockDoc { bytes: Some(Vec::new()) });
            injected.name = name.clone();
            entries.push(injected);
        }
        Ok(entries)
    }
    fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError> {
        if let Some(error) = self.revoked(uri) { return Err(error); }
        if let Some(stored) = self.resolve_uri(uri) {
            let docs = self.docs.lock().expect("m");
            if let Some(doc) = docs.get(&stored) {
                return Ok(self.entry_for_uri(&stored, doc));
            }
        }
        // A tree root (no `/document/` segment) always stats as a
        // directory, like the plugin's tree-to-document conversion.
        if !uri.contains("/document/") {
            return Ok(self.entry_for_uri(uri, &MockDoc { bytes: None }));
        }
        Err(PlatformError::Unsupported(format!("Unknown document: {uri}")))
    }
    fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
        if let Some(error) = self.revoked(uri) { return Err(error); }
        self.resolve_uri(uri)
            .and_then(|stored| self.bytes_of_uri(&stored))
            .ok_or_else(|| PlatformError::Unsupported(format!("Unknown document: {uri}")))
    }
    fn write_uri_bytes(&self, parent_uri: &str, name: &str, data: &[u8]) -> Result<String, PlatformError> {
        let uri = format!(
            "{parent_uri}/document/{}",
            sshboss_platform::encode_saf_segment(name)
        );
        if let Some(error) = self.revoked(parent_uri) { return Err(error); }
        // The adapter looks the name up among the parent's own children and
        // replaces the document it finds, whatever id the provider gave it,
        // and only creates when there is none.
        let target = self.resolve_uri(&uri).unwrap_or_else(|| uri.clone());
        let mut docs = self.docs.lock().expect("m");
        if docs.get(&target).is_some_and(|doc| doc.bytes.is_none()) {
            return Err(PlatformError::Unsupported(format!("Cannot replace the directory: {target}")));
        }
        docs.insert(target.clone(), MockDoc { bytes: Some(data.to_vec()) });
        Ok(uri)
    }
    fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
        if let Some(error) = self.revoked(uri) { return Err(error); }
        let stored = self.resolve_uri(uri)
            .ok_or_else(|| PlatformError::Unsupported(format!("Unknown document: {uri}")))?;
        let mut docs = self.docs.lock().expect("m");
        let Some(doc) = docs.get_mut(&stored) else {
            return Err(PlatformError::Unsupported(format!("Unknown document: {uri}")));
        };
        let Some(bytes) = doc.bytes.as_mut() else {
            return Err(PlatformError::Unsupported(format!("Cannot append to directory: {uri}")));
        };
        bytes.extend_from_slice(data);
        Ok(())
    }
    fn supports_chunked_write(&self) -> bool {
        true
    }
    fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        if let Some(error) = self.revoked(parent_uri) { return Err(error); }
        let uri = format!(
            "{parent_uri}/document/{}",
            sshboss_platform::encode_saf_segment(name)
        );
        let target = self.resolve_uri(&uri).unwrap_or_else(|| uri.clone());
        let mut docs = self.docs.lock().expect("m");
        if docs.get(&target).is_some_and(|doc| doc.bytes.is_some()) {
            return Err(PlatformError::Unsupported(format!("Cannot make a directory over the file: {target}")));
        }
        docs.insert(target, MockDoc { bytes: None });
        Ok(uri)
    }
    fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
        if let Some(error) = self.revoked(uri) { return Err(error); }
        let target = self.resolve_uri(uri).unwrap_or_else(|| uri.to_string());
        let prefix = format!("{target}/document/");
        self.docs.lock().expect("m").retain(|key, _| key.as_str() != target && !key.as_str().starts_with(prefix.as_str()));
        self.reported_names.lock().expect("m").remove(&target);
        Ok(())
    }
    fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
        if let Some(error) = self.revoked(uri) { return Err(error); }
        if self.fail_rename_from.lock().expect("m").as_deref() == Some(uri) {
            return Err(PlatformError::Unsupported("Simulated rename failure".into()));
        }
        let target = self.resolve_uri(uri).unwrap_or_else(|| uri.to_string());
        let new_uri = format!(
            "{}/document/{}",
            Self::parent_of(&target),
            sshboss_platform::encode_saf_segment(new_name)
        );
        let old_prefix = format!("{target}/document/");
        let new_prefix = format!("{new_uri}/document/");
        let mut docs = self.docs.lock().expect("m");
        let mut moved: HashMap<String, MockDoc> = HashMap::new();
        docs.retain(|key, doc| {
            if key.as_str() == target {
                moved.insert(new_uri.clone(), MockDoc { bytes: doc.bytes.clone() });
                false
            } else if let Some(tail) = key.as_str().strip_prefix(old_prefix.as_str()) {
                moved.insert(format!("{new_prefix}{tail}"), MockDoc { bytes: doc.bytes.clone() });
                false
            } else {
                true
            }
        });
        docs.extend(moved);
        // The renamed document reports its new name from its own leaf, so an
        // opaque id it was stored under no longer applies.
        self.reported_names.lock().expect("m").remove(&target);
        Ok(new_uri)
    }
}

/// Waits for the newest queue task to land on `want` (`Completed` or
/// `Failed`) and returns its row; the other terminal state panics with
/// the task's own error, so a failure never reads as a timeout.
async fn wait_for_task(service: &CommanderService, want: &str) -> Value {
    for _ in 0..500 {
        let (tasks, _) = service.queue.snapshot();
        if let Some(task) = tasks.last() {
            let status = task["status"].as_str().unwrap_or("");
            if status == want {
                return task.clone();
            }
            if status == "Completed" || status == "Failed" {
                panic!("task landed on {status}, wanted {want}: {}", task["error"]);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no task reached {want}");
}

/// One in-memory remote file or directory for the session-transfer tests.
struct MockRemoteDoc {
    bytes: Vec<u8>,
    is_dir: bool,
    mtime: i64,
}

/// In-memory `RemoteSession` for the session-transfer tests: paths are
/// absolute `/`-joined names, uploads record the offered mtime so the
/// tests see the staged stamps, and unneeded operations fail like a
/// server that refuses them.
struct MockSession {
    docs: Mutex<HashMap<String, MockRemoteDoc>>,
    /// Whether the connection this session runs on is gone, which is what
    /// a host that was told to shut down leaves behind.
    lost: Mutex<bool>,
    scheme_override: Mutex<Option<ProtocolScheme>>,
    editor_etag_override: Mutex<Option<String>>,
    editor_change_on_read: Mutex<Option<String>>,
    editor_etag_missing: Mutex<bool>,
    editor_conditions_unsupported: Mutex<bool>,
    copy_unsupported: Mutex<bool>,
    create_competitor_on_exclusive: Mutex<bool>,
    mutate_local_after_upload: Mutex<Option<PathBuf>>,
    short_upload: Mutex<bool>,
    short_download: Mutex<bool>,
    obstruct_staging_after_upload: Mutex<Option<(PathBuf, PathBuf)>>,
    fail_remove: Mutex<Option<String>>,
    /// One path whose `stat` fails, which is how a case asks for a check that
    /// could not be made rather than an absent file.
    fail_stat: Mutex<Option<String>>,
    /// The scope a live S3 session is captured under. The retained-upload
    /// routes bind their listing, reconcile and retire to it, so a case that
    /// exercises those routes has to put a scope on the session the way a
    /// real S3 session carries one. Unset means "no verified scope", which is
    /// the refusal the route makes.
    captured_scope: Mutex<Option<String>>,
    listing_injection: Mutex<Option<(String, String)>>,
    reported_sizes: Mutex<HashMap<String, u64>>,
    link_paths: Mutex<std::collections::HashSet<String>>,
    perms: Mutex<HashMap<String, String>>,
    modes: Mutex<HashMap<String, u32>>,
    symlinks: Mutex<Vec<(String, String)>>,
    /// Every no-replace rename the session was asked for, in order: the
    /// request a same-session SFTP directory move and the SFTP rename
    /// dialog send (audit f4bf01d, E2).
    no_replace_renames: Mutex<Vec<(String, String)>>,
    locks: Mutex<HashMap<String, String>>,
    props: Mutex<HashMap<(String, String), String>>,
    s3_versions: Mutex<HashMap<(String, String), Vec<u8>>>,
}

impl MockSession {
    /// The strong ETag every mock document answers to.
    const ETAG: &'static str = "\"mock-etag\"";

    fn new() -> Self {
        let session = MockSession {
            docs: Mutex::new(HashMap::new()),
            lost: Mutex::new(false),
            scheme_override: Mutex::new(None),
            editor_etag_override: Mutex::new(None),
            editor_change_on_read: Mutex::new(None),
            editor_etag_missing: Mutex::new(false),
            editor_conditions_unsupported: Mutex::new(false),
            copy_unsupported: Mutex::new(false),
            create_competitor_on_exclusive: Mutex::new(false),
            mutate_local_after_upload: Mutex::new(None),
            short_upload: Mutex::new(false),
            short_download: Mutex::new(false),
            obstruct_staging_after_upload: Mutex::new(None),
            fail_remove: Mutex::new(None),
            fail_stat: Mutex::new(None),
            captured_scope: Mutex::new(None),
            listing_injection: Mutex::new(None),
            reported_sizes: Mutex::new(HashMap::new()),
            link_paths: Mutex::new(std::collections::HashSet::new()),
            perms: Mutex::new(HashMap::new()),
            modes: Mutex::new(HashMap::new()),
            symlinks: Mutex::new(Vec::new()),
            no_replace_renames: Mutex::new(Vec::new()),
            locks: Mutex::new(HashMap::new()),
            props: Mutex::new(HashMap::new()),
            s3_versions: Mutex::new(HashMap::new()),
        };
        session.add_dir("/");
        session
    }

    fn set_scheme(&self, scheme: ProtocolScheme) {
        *self.scheme_override.lock().expect("m") = Some(scheme);
    }

    /// The verified scope an S3 session is captured under, as the retained
    /// upload routes read it.
    fn set_captured_upload_scope(&self, scope: &str) {
        *self.captured_scope.lock().expect("m") = Some(scope.to_string());
    }

    fn set_copy_unsupported(&self, unsupported: bool) {
        *self.copy_unsupported.lock().expect("m") = unsupported;
    }

    fn set_permissions_str(&self, path: &str, perms: &str) {
        self.perms.lock().expect("m").insert(path.to_string(), perms.to_string());
    }

    fn mode_of(&self, path: &str) -> Option<u32> {
        self.modes.lock().expect("m").get(path).copied()
    }

    fn symlinks_created(&self) -> Vec<(String, String)> {
        self.symlinks.lock().expect("m").clone()
    }

    /// Ends the connection the way a host that shut down does: the session
    /// object is still there, and nothing will answer over it again.
    fn end_connection(&self) {
        *self.lost.lock().expect("m") = true;
    }

    fn add_file(&self, path: &str, content: &[u8]) {
        self.docs.lock().expect("m").insert(path.to_string(), MockRemoteDoc { bytes: content.to_vec(), is_dir: false, mtime: 0 });
    }

    fn add_dir(&self, path: &str) {
        self.docs.lock().expect("m").insert(path.to_string(), MockRemoteDoc { bytes: Vec::new(), is_dir: true, mtime: 0 });
    }

    fn bytes_of(&self, path: &str) -> Option<Vec<u8>> {
        self.docs.lock().expect("m").get(path).filter(|doc| !doc.is_dir).map(|doc| doc.bytes.clone())
    }

    fn mtime_of(&self, path: &str) -> Option<i64> {
        self.docs.lock().expect("m").get(path).map(|doc| doc.mtime)
    }

    fn leaf_of(path: &str) -> &str {
        path.rsplit('/').next().unwrap_or(path)
    }

    fn parent_of(path: &str) -> &str {
        match path.rsplit_once('/') {
            Some(("", _)) | None => "/",
            Some((parent, _)) => parent,
        }
    }

    fn entry_for(path: &str, doc: &MockRemoteDoc) -> FileEntry {
        FileEntry { name: Self::leaf_of(path).to_string(), size: doc.bytes.len() as u64, is_dir: doc.is_dir, is_symlink: false, broken_link: false, date: String::new(), mtime: doc.mtime, permissions: String::new(), owner: None, group: None }
    }

    fn missing(path: &str) -> ProtoError {
        ProtoError::Transport(format!("No such file or directory: '{path}'."))
    }

    async fn serve(&self, path: &str, offset: u64, sink: &mut (dyn AsyncWrite + Unpin + Send), progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        let mut bytes = self.bytes_of(path).ok_or_else(|| Self::missing(path))?;
        if *self.short_download.lock().expect("m") { bytes.truncate(bytes.len().saturating_sub(1)); }
        let from = offset.min(bytes.len() as u64) as usize;
        sink.write_all(&bytes[from..]).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
        let sent = (bytes.len() - from) as u64;
        if let Some(report) = progress { report(sent, bytes.len() as u64); }
        Ok(sent)
    }

    async fn store(&self, path: &str, opts: TransferRequest, source: &mut (dyn AsyncRead + Unpin + Send), progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        let mut bytes = Vec::new();
        source.read_to_end(&mut bytes).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
        if *self.short_upload.lock().expect("m") { bytes.truncate(bytes.len().saturating_sub(1)); }
        let sent = bytes.len() as u64;
        let mtime = if opts.preserve_time { opts.mtime.unwrap_or(0) } else { 0 };
        if let Some(mode) = opts.permissions {
            self.modes.lock().expect("m").insert(path.to_string(), mode);
        }
        {
            let mut docs = self.docs.lock().expect("m");
            if opts.append {
                if let Some(existing) = docs.get_mut(path).filter(|doc| !doc.is_dir) {
                    existing.bytes.extend_from_slice(&bytes);
                    existing.mtime = mtime;
                } else {
                    docs.insert(path.to_string(), MockRemoteDoc { bytes, is_dir: false, mtime });
                }
            } else {
                docs.insert(path.to_string(), MockRemoteDoc { bytes, is_dir: false, mtime });
            }
        }
        if let Some(local) = self.mutate_local_after_upload.lock().expect("m").take() {
            std::fs::write(local, b"changed while uploading").expect("mutate local fixture");
        }
        if let Some((batch, saved)) = self.obstruct_staging_after_upload.lock().unwrap().take() {
            std::fs::rename(&batch, saved).unwrap();
            std::fs::write(batch, b"not a directory").unwrap();
        }
        if let Some(report) = progress { report(sent, sent); }
        Ok(sent)
    }
}

#[async_trait]
impl RemoteSession for MockSession {
    fn scheme(&self) -> ProtocolScheme {
        self.scheme_override.lock().expect("m").unwrap_or(ProtocolScheme::Dav)
    }

    fn captured_upload_scope(&self) -> Option<String> {
        self.captured_scope.lock().expect("m").clone()
    }

    fn connection_lost(&self) -> bool { *self.lost.lock().expect("m") }

    async fn pwd(&self) -> Result<String, ProtoError> { Ok("/".to_string()) }

    async fn stat(&self, remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        if self.fail_stat.lock().expect("m").as_deref() == Some(remote_path) {
            return Err(ProtoError::Transport(format!(
                "stat '{remote_path}' was obstructed: simulated interruption"
            )));
        }
        let docs = self.docs.lock().expect("m");
        let perms = self.perms.lock().expect("m");
        Ok(docs.get(remote_path).map(|doc| {
            let mut entry = Self::entry_for(remote_path, doc);
            entry.is_symlink = self.link_paths.lock().unwrap().contains(remote_path);
            if let Some(size) = self.reported_sizes.lock().unwrap().get(remote_path) { entry.size = *size; }
            if let Some(p) = perms.get(remote_path) {
                entry.permissions = p.clone();
            }
            entry
        }))
    }

    async fn list_dir(&self, remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        let docs = self.docs.lock().expect("m");
        let perms = self.perms.lock().expect("m");
        let mut paths: Vec<String> = docs.keys()
            .filter(|path| Self::parent_of(path) == remote_path && path.as_str() != remote_path)
            .cloned().collect();
        paths.sort();
        let mut entries: Vec<FileEntry> = paths
            .iter()
            .map(|path| {
                let mut entry = Self::entry_for(path, &docs[path]);
                entry.is_symlink = self.link_paths.lock().unwrap().contains(path);
                if let Some(size) = self.reported_sizes.lock().unwrap().get(path) { entry.size = *size; }
                if let Some(p) = perms.get(path) {
                    entry.permissions = p.clone();
                }
                entry
            })
            .collect();
        if let Some((dir, name)) = self.listing_injection.lock().expect("m").as_ref() {
            if dir == remote_path {
                let doc = MockRemoteDoc { bytes: Vec::new(), is_dir: false, mtime: 0 };
                let mut entry = Self::entry_for(name, &doc);
                entry.name = name.clone();
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    async fn mkdir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let mut docs = self.docs.lock().expect("m");
        if docs.contains_key(remote_path) {
            return Err(ProtoError::Transport(format!("Cannot create directory '{remote_path}': it already exists.")));
        }
        docs.insert(remote_path.to_string(), MockRemoteDoc { bytes: Vec::new(), is_dir: true, mtime: 0 });
        Ok(())
    }

    async fn remove_file(&self, remote_path: &str) -> Result<(), ProtoError> {
        if self.fail_remove.lock().expect("m").as_deref() == Some(remote_path) {
            return Err(ProtoError::Transport(format!("Not found while deleting '{remote_path}': simulated interruption")));
        }
        let mut docs = self.docs.lock().expect("m");
        match docs.get(remote_path) {
            Some(doc) if !doc.is_dir => { docs.remove(remote_path); Ok(()) }
            _ => Err(Self::missing(remote_path)),
        }
    }

    async fn remove_dir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let prefix = format!("{}/", remote_path.trim_end_matches('/'));
        let mut docs = self.docs.lock().expect("m");
        if !docs.contains_key(remote_path) { return Err(Self::missing(remote_path)); }
        docs.retain(|key, _| key.as_str() != remote_path && !key.as_str().starts_with(prefix.as_str()));
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let mut docs = self.docs.lock().expect("m");
        let doc = docs.remove(from).ok_or_else(|| Self::missing(from))?;
        docs.insert(to.to_string(), doc);
        Ok(())
    }

    /// A server rename carries a directory's children with it, which the
    /// plain `rename` above never had to: it is asked for one file at a
    /// time. The destination is refused before anything moves.
    async fn rename_no_replace(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        self.no_replace_renames.lock().expect("m").push((from.to_string(), to.to_string()));
        let mut docs = self.docs.lock().expect("m");
        if docs.contains_key(to) {
            return Err(ProtoError::Transport(format!("'{to}' already exists; the move would replace it.")));
        }
        let prefix = format!("{from}/");
        let moved: Vec<String> = docs.keys().filter(|key| key.as_str() == from || key.starts_with(&prefix)).cloned().collect();
        if moved.is_empty() { return Err(Self::missing(from)); }
        for key in moved {
            let doc = docs.remove(&key).expect("the key came from this map");
            docs.insert(format!("{to}{}", &key[from.len()..]), doc);
        }
        Ok(())
    }

    async fn copy_file(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        if *self.copy_unsupported.lock().expect("m") {
            return Err(ProtoError::UnsupportedCapability("copy-data", self.scheme()));
        }
        let mut docs = self.docs.lock().expect("m");
        let doc = docs.get(from).ok_or_else(|| Self::missing(from))?;
        if doc.is_dir { return Err(ProtoError::Transport(format!("Cannot copy directory '{from}' as a file."))); }
        let bytes = doc.bytes.clone();
        let mtime = doc.mtime;
        docs.insert(to.to_string(), MockRemoteDoc { bytes, is_dir: false, mtime });
        Ok(())
    }

    async fn symlink(&self, target: &str, link_path: &str) -> Result<(), ProtoError> {
        match self.scheme() {
            ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh => {
                self.symlinks
                    .lock()
                    .expect("m")
                    .push((target.to_string(), link_path.to_string()));
                Ok(())
            }
            other => Err(ProtoError::UnsupportedCapability("symlink", other)),
        }
    }

    async fn chmod(&self, remote_path: &str, mode: u32) -> Result<(), ProtoError> {
        self.modes.lock().expect("m").insert(remote_path.to_string(), mode);
        Ok(())
    }

    async fn set_mtime(&self, remote_path: &str, mtime: i64) -> Result<(), ProtoError> {
        let mut docs = self.docs.lock().expect("m");
        let doc = docs.get_mut(remote_path).ok_or_else(|| Self::missing(remote_path))?;
        doc.mtime = mtime;
        Ok(())
    }

    async fn checksum(&self, algorithm: &str, remote_path: &str) -> Result<String, ProtoError> {
        let bytes = self.bytes_of(remote_path).ok_or_else(|| Self::missing(remote_path))?;
        let alg = sshboss_crypto::digests::DigestAlgorithm::parse(algorithm)
            .unwrap_or(sshboss_crypto::digests::DigestAlgorithm::Sha256);
        Ok(sshboss_crypto::digests::compute_digest_hex(alg, &bytes))
    }

    async fn download(&self, remote_path: &str, opts: TransferRequest, sink: &mut (dyn AsyncWrite + Unpin + Send), progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        self.serve(remote_path, opts.resume_offset, sink, progress).await
    }

    async fn download_if_match(&self, remote_path: &str, etag: &str, opts: TransferRequest, sink: &mut (dyn AsyncWrite + Unpin + Send), progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        if *self.editor_conditions_unsupported.lock().unwrap() { return Err(ProtoError::UnsupportedCapability("conditional download", self.scheme())); }
        if let Some(changed) = self.editor_change_on_read.lock().unwrap().take() {
            *self.editor_etag_override.lock().unwrap() = Some(changed);
        }
        let tag = self.editor_etag_override.lock().unwrap().clone().unwrap_or_else(|| Self::ETAG.to_string());
        if etag != tag { return Err(ProtoError::Transport(format!("Remote file '{remote_path}' changed; conditional download refused."))); }
        self.serve(remote_path, opts.resume_offset, sink, progress).await
    }

    async fn dav_stat_with_etag(&self, remote_path: &str) -> Result<(Option<FileEntry>, Option<String>), ProtoError> {
        Ok((self.stat(remote_path).await?, Some(Self::ETAG.to_string())))
    }

    async fn dav_move_if_match(&self, from: &str, to: &str, etag: &str, _is_dir: bool) -> Result<(), ProtoError> {
        if etag != Self::ETAG {
            return Err(ProtoError::Transport(format!(
                "Remote file '{from}' changed; conditional move refused."
            )));
        }
        self.rename(from, to).await
    }

    async fn dav_get_etag(&self, remote_path: &str) -> Result<(Option<String>, bool), ProtoError> {
        if *self.editor_etag_missing.lock().unwrap() { return Ok((None, false)); }
        let tag = self.editor_etag_override.lock().unwrap().clone().unwrap_or_else(|| Self::ETAG.to_string());
        Ok((Some(tag), !self.docs.lock().unwrap().contains_key(remote_path)))
    }

    async fn s3_get_etag(&self, remote_path: &str) -> Result<Option<String>, ProtoError> {
        if !self.docs.lock().unwrap().contains_key(remote_path) { return Ok(None); }
        Ok(Some(self.editor_etag_override.lock().unwrap().clone().unwrap_or_else(|| Self::ETAG.to_string())))
    }

    async fn dav_lock(&self, remote_path: &str, _timeout_secs: u32) -> Result<String, ProtoError> {
        let tok = format!("opaquelocktoken:mock:{}", remote_path.trim_matches('/'));
        self.locks.lock().expect("m").insert(remote_path.to_string(), tok.clone());
        Ok(tok)
    }

    async fn dav_unlock(&self, remote_path: &str, token: Option<&str>) -> Result<(), ProtoError> {
        let mut locks = self.locks.lock().expect("m");
        match locks.get(remote_path).cloned() {
            Some(held) if token.is_none_or(|t| t == held) => {
                locks.remove(remote_path);
                Ok(())
            }
            _ => Err(ProtoError::Transport("No matching WebDAV lock token.".to_string())),
        }
    }

    async fn dav_active_lock_token(&self, remote_path: &str) -> Result<Option<String>, ProtoError> {
        Ok(self.locks.lock().expect("m").get(remote_path).cloned())
    }

    async fn dav_set_property(
        &self,
        remote_path: &str,
        name: &str,
        value: &str,
    ) -> Result<(), ProtoError> {
        self.props
            .lock()
            .expect("m")
            .insert((remote_path.to_string(), name.to_string()), value.to_string());
        Ok(())
    }

    async fn dav_get_property(
        &self,
        remote_path: &str,
        name: &str,
    ) -> Result<Option<String>, ProtoError> {
        Ok(self
            .props
            .lock()
            .expect("m")
            .get(&(remote_path.to_string(), name.to_string()))
            .cloned())
    }

    async fn dav_remove_property(
        &self,
        remote_path: &str,
        name: &str,
    ) -> Result<(), ProtoError> {
        self.props
            .lock()
            .expect("m")
            .remove(&(remote_path.to_string(), name.to_string()));
        Ok(())
    }

    async fn s3_stat_version(&self, remote_path: &str, version_id: &str) -> Result<Option<FileEntry>, ProtoError> {
        let versions = self.s3_versions.lock().expect("m");
        Ok(versions.get(&(remote_path.to_string(), version_id.to_string())).map(|bytes| {
            Self::entry_for(remote_path, &MockRemoteDoc { bytes: bytes.clone(), is_dir: false, mtime: 0 })
        }))
    }

    async fn s3_restore_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        let bytes = self
            .s3_versions
            .lock()
            .expect("m")
            .get(&(remote_path.to_string(), version_id.to_string()))
            .cloned()
            .ok_or_else(|| {
                ProtoError::Transport(format!("Missing S3 version '{version_id}' for '{remote_path}'."))
            })?;
        self.docs.lock().expect("m").insert(
            remote_path.to_string(),
            MockRemoteDoc {
                bytes,
                is_dir: false,
                mtime: 1_777_000_000,
            },
        );
        Ok(())
    }

    async fn remove_if_match(&self, remote_path: &str, etag: &str) -> Result<(), ProtoError> {
        if etag != Self::ETAG { return Err(ProtoError::Transport(format!("Remote file '{remote_path}' changed; conditional delete refused."))); }
        self.remove_file(remote_path).await
    }

    async fn upload(&self, remote_path: &str, opts: TransferRequest, source: &mut (dyn AsyncRead + Unpin + Send), _total_size: Option<u64>, progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        self.store(remote_path, opts, source, progress).await
    }

    async fn upload_if_match(&self, remote_path: &str, etag: &str, opts: TransferRequest, source: &mut (dyn AsyncRead + Unpin + Send), _total_size: Option<u64>, progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        if *self.editor_conditions_unsupported.lock().unwrap() { return Err(ProtoError::UnsupportedCapability("conditional overwrite", self.scheme())); }
        let tag = self.editor_etag_override.lock().unwrap().clone().unwrap_or_else(|| Self::ETAG.to_string());
        if etag != tag || !self.docs.lock().unwrap().contains_key(remote_path) {
            return Err(ProtoError::Transport("Conditional upload refused: target changed or disappeared.".into()));
        }
        self.store(remote_path, opts, source, progress).await
    }

    async fn upload_exclusive(&self, remote_path: &str, opts: TransferRequest, source: &mut (dyn AsyncRead + Unpin + Send), _total_size: Option<u64>, progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        if std::mem::take(&mut *self.create_competitor_on_exclusive.lock().expect("m")) {
            self.add_file(remote_path, b"concurrent owner");
        }
        if self.docs.lock().expect("m").contains_key(remote_path) {
            return Err(ProtoError::Transport(format!("Remote file '{remote_path}' already exists.")));
        }
        self.store(remote_path, opts, source, progress).await
    }
}

/// Opens a remote tab against `session` without dialling anywhere: the
/// tab row is inserted directly, so session transfers run the real
/// preflight and worker against the mock.
fn insert_remote_tab(service: &CommanderService, session: Arc<MockSession>, local_dir: &str) -> u64 {
    let mut state = service.state.lock().expect("state mutex");
    let id = state.tabs.keys().max().copied().unwrap_or(6).max(6) + 1;
    let tab = TabRuntime { id, name: "mock".to_string(), site_name: None, is_local: false, connected: true, local_dir: local_dir.to_string(), remote_dir: "/".to_string(), other_local_dir: String::new(), observed_hostkey: String::new(), hostkey_role: "destination".to_string(), hostkey_changed: false, error: String::new(), spec: None, session_json: json!({"protocol": "dav"}), remote: Some(session) };
    state.tabs.insert(id, tab);
    id
}

/// The acknowledgement follows the guard's scheme list: nothing for a
/// scheme the guard does not cover, the family's own flag when the
/// request accepts, and a 409 naming the protocol and the risk when it
/// does not - the shape the granted-folder risk uses.
/// Serializes the tests that stage granted transfers: the leak checks
/// below scan the shared temporary directory, so a stage from a
/// parallel test would read as a leak. Every test that runs a
/// session transfer against a granted folder holds this lock.
static SAF_STAGE_LEAK_LOCK: Mutex<()> = Mutex::new(());

/// The granted-transfer staging directories currently in the system
/// temporary directory, for before/after leak checks. Only the two
/// stage prefixes count: the tests' own `sshboss-saf-<name>-<pid>`
/// scratch directories share the family prefix but are not stages.
fn saf_stage_names() -> std::collections::BTreeSet<std::ffi::OsString> {
    std::fs::read_dir(std::env::temp_dir()).map(|entries| {
        entries.filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .filter(|name| {
                let name = name.to_string_lossy();
                name.starts_with("sshboss-saf-upload-") || name.starts_with("sshboss-saf-download-")
            })
            .collect()
    }).unwrap_or_default()
}

/// Uploads from a granted folder stage through temporary files: a file
/// keeps its bytes and its seconds, a tree uploads whole, an over-cap
/// file refuses at enqueue time naming the file, and no stage leaks.
struct MockSshInstallSession {
    executed: Mutex<Vec<String>>,
}

#[async_trait]
impl RemoteSession for MockSshInstallSession {
    fn scheme(&self) -> ProtocolScheme {
        ProtocolScheme::Sftp
    }
    async fn pwd(&self) -> Result<String, ProtoError> {
        Ok("/".to_string())
    }
    async fn stat(&self, _remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        Ok(None)
    }
    async fn list_dir(&self, _remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        Ok(Vec::new())
    }
    async fn mkdir(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn remove_file(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn remove_dir(&self, _remote_path: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn rename(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), ProtoError> {
        Ok(())
    }
    async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, ProtoError> {
        Ok(String::new())
    }
    async fn download(
        &self,
        _remote_path: &str,
        _opts: TransferRequest,
        _sink: &mut (dyn AsyncWrite + Unpin + Send),
        _progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Ok(0)
    }
    async fn upload(
        &self,
        _remote_path: &str,
        _opts: TransferRequest,
        _source: &mut (dyn AsyncRead + Unpin + Send),
        _total_size: Option<u64>,
        _progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        Ok(0)
    }
    async fn exec_command(&self, command: &str) -> Result<sshboss_proto::ssh::ExecOutput, ProtoError> {
        self.executed.lock().expect("m").push(command.to_string());
        Ok(sshboss_proto::ssh::ExecOutput {
            exit_code: Some(0),
            stdout: b"custom-ok\n".to_vec(),
            stderr: Vec::new(),
        })
    }
}

/// The user-log lines that report a dropped XML record.
fn reports(svc: &CommanderService) -> Vec<String> {
    logs(svc)
        .iter()
        .filter(|line| line.contains("Session log problem at"))
        .cloned()
        .collect()
}

/// Every line in the user log, as text.
fn logs(svc: &CommanderService) -> Vec<String> {
    let reply = svc.dispatch(ApiEnvelope {
        method: "GET".into(),
        path: "/api/logs".into(),
        body: json!({}),
    });
    reply.payload["logs"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry["text"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn queue_and_gui_xml_records_share_a_lock_and_preserve_existing_log() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().to_path_buf(), Arc::new(NativeLocalFs::new()));
    let request = |method: &str, path: &str, body: Value| ApiEnvelope { method: method.into(), path: path.into(), body };
    let mut prefs = svc.dispatch(request("GET", "/api/preferences", json!({}))).payload["preferences"].clone();
    prefs["xml_log_enabled"] = json!(true);
    prefs["xml_log_path"] = json!("actions.xml");
    assert_eq!(svc.dispatch(request("POST", "/api/preferences", json!({"action":"save", "preferences":prefs}))).status, 200);
    // Keep a queue logger alive across a direct operation, as happens while
    // a network transfer is pending. Each record must survive both writes.
    let mut task_logger = svc.queue.open_task_logger();
    svc.record_gui_xml_action("gui", |l| l.record_mkdir("/direct", Ok(())));
    task_logger.record_transfer(true, "/local", "/remote", Some(5), Ok(()));
    svc.record_gui_xml_action("gui", |l| l.record_rm("/old", false, Ok(())));
    drop(task_logger);
    let reply = svc.dispatch(request("GET", "/api/logs/xml", json!({})));
    let xml = reply.payload["content"].as_str().unwrap();
    assert_eq!(xml.matches("<mkdir>").count(), 1, "{xml}");
    assert_eq!(xml.matches("<upload>").count(), 1, "{xml}");
    assert_eq!(xml.matches("<rm>").count(), 1, "{xml}");
    assert_eq!(xml.matches("</session>").count(), 1, "{xml}");
    assert!(xml.ends_with("</session>\n"), "{xml}");
    if let Some(path) = std::env::var_os("SSHBOSS_XML_SERVICE_OUTPUT") {
        std::fs::write(path, xml).expect("write GUI XML schema sample");
    }
    // An unfinished existing log is never erased by a subsequent operation.
    let path = tmp.path().join("actions.xml");
    std::fs::write(&path, b"<session>unfinished").unwrap();
    svc.record_gui_xml_action("gui", |l| l.record_mkdir("/lost", Ok(())));
    assert_eq!(std::fs::read(path).unwrap(), b"<session>unfinished");
    // ... and the record it refused to append is reported, not dropped
    // silently: the file being left alone is the safe half of the behaviour,
    // and saying so is the other half.
    assert_eq!(reports(&svc).len(), 1, "{:?}", logs(&svc));
}

#[tokio::test]
async fn retained_upload_routes_filter_scope_require_confirmation_and_preserve_unknown() {
    use sshboss_engine::upload_operation::UploadTarget;
    use sshboss_engine::upload_snapshot::UploadSnapshot;
    use sshboss_crypto::digests::sha256_hex;
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::S3);
    // The route filters retained records by the live session's scope, so the
    // session carries the same scope the fixture records were captured under.
    session.set_captured_upload_scope(&sha256_hex(b"fixture session scope"));
    let tab = insert_remote_tab(&svc, session.clone(), &tmp.path().to_string_lossy());
    let request = |action: &str, identity: &str, confirm: bool| ApiEnvelope {
        method: "POST".into(), path: format!("/api/uploads/recovery/{action}"),
        body: json!({"tab": tab, "identity": identity, "confirm": confirm}),
    };
    let empty = svc.dispatch_async(request("list", "", false)).await;
    assert_eq!(empty.status, 200);
    assert_eq!(empty.payload["records"], json!([]));
    let root = svc.config_root().join("upload-recovery");
    sshboss_platform::create_private_dir(&root).unwrap();
    sshboss_platform::sync_directory(&svc.config_root()).unwrap();
    let target = UploadTarget { session_scope: sha256_hex(b"fixture session scope"),
        remote_path: "/bucket/retained".into(), nonce: sha256_hex(b"retained route fixture") };
    let identity = target.identity().unwrap();
    let snapshot = UploadSnapshot::capture(&mut &b"captured"[..], 10, || false).unwrap();
    let mut operation = sshboss_engine::upload_recovery::create(&root, &target, snapshot, svc.secret_vault.clone()).unwrap();
    operation.begin_publication().unwrap();
    drop(operation);
    let mut other = target.clone();
    other.session_scope = sha256_hex(b"different account/endpoint");
    drop(sshboss_engine::upload_recovery::create(&root, &other,
        UploadSnapshot::capture(&mut &b"other"[..], 10, || false).unwrap(), svc.secret_vault.clone()).unwrap());
    let listing = svc.dispatch_async(request("list", "", false)).await;
    assert_eq!(listing.status, 200, "{}", listing.payload);
    assert_eq!(listing.payload["records"].as_array().unwrap().len(), 1);
    assert_eq!(listing.payload["records"][0]["state"], "unknown");
    assert!(listing.payload["records"][0].get("nonce").is_none());
    let path = root.join(format!("{identity}.upload"));
    let before = std::fs::read(&path).unwrap();
    assert_eq!(svc.dispatch_async(request("reconcile", &identity, false)).await.status, 400);
    assert_eq!(svc.dispatch_async(request("retire", &identity, true)).await.status, 409);
    assert_eq!(svc.dispatch_async(request("retire", &other.identity().unwrap(), true)).await.status, 409);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    session.set_scheme(ProtocolScheme::Sftp);
    assert_eq!(svc.dispatch_async(request("reconcile", &identity, true)).await.status, 400);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn retained_upload_retirement_keeps_tombstone_but_frees_capture_and_index() {
    use sshboss_engine::upload_operation::UploadTarget;
    use sshboss_engine::upload_snapshot::UploadSnapshot;
    use sshboss_crypto::digests::sha256_hex;
    let tmp = tempfile::tempdir().unwrap();
    let svc = CommanderService::new(tmp.path().join("cfg"), Arc::new(NativeLocalFs::new()));
    unlock_for_test(&svc);
    let session = Arc::new(MockSession::new());
    session.set_scheme(ProtocolScheme::S3);
    session.set_captured_upload_scope(&sha256_hex(b"fixture session scope"));
    let tab = insert_remote_tab(&svc, session, &tmp.path().to_string_lossy());
    let root = svc.config_root().join("upload-recovery");
    sshboss_platform::create_private_dir(&root).unwrap();
    sshboss_platform::sync_directory(&svc.config_root()).unwrap();
    let target = UploadTarget { session_scope: sha256_hex(b"fixture session scope"), remote_path: "/bucket/retained".into(), nonce: sha256_hex(b"retirement route fixture") };
    let id = target.identity().unwrap();
    let mut operation = sshboss_engine::upload_recovery::create(&root, &target,
        UploadSnapshot::capture(&mut &b"captured"[..], 10, || false).unwrap(), svc.secret_vault.clone()).unwrap();
    operation.begin_publication().unwrap();
    operation.finish_publication(true).unwrap(); // Fixture-confirmed publication.
    drop(operation);
    let reply = svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/uploads/recovery/retire".into(), body: json!({"tab": tab, "identity": id, "confirm": true}) }).await;
    assert_eq!(reply.status, 200, "{}", reply.payload);
    assert!(!root.join(format!("{id}.upload")).exists());
    assert!(!root.join(format!("{id}.target")).exists());
    assert!(root.join(format!("{id}.retired")).exists());
    assert!(root.join(format!("{id}.lock")).exists());
}

#[tokio::test]
async fn captured_upload_queue_reports_publication_and_refuses_unknown_retry() {
    use sshboss_engine::upload_operation::{UploadOperation, UploadTarget, PublicationState};
    use sshboss_engine::upload_snapshot::UploadSnapshot;
    use sshboss_crypto::digests::sha256_hex;
    for competitor in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let vault = sshboss_platform::password_vault::PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "captured queue fixture", &sshboss_platform::NativeSecretVault::new()).unwrap();
        let target = UploadTarget { session_scope: sha256_hex(b"fixture session scope"),
            remote_path: "/bucket/captured.bin".into(), nonce: sha256_hex(b"fixture nonce") };
        let identity = target.identity().unwrap();
        let snapshot = UploadSnapshot::capture(&mut &b"captured queue bytes"[..], 100, || false).unwrap();
        let operation = Arc::new(tokio::sync::Mutex::new(UploadOperation::create(root.path(), &identity, snapshot, Arc::new(vault)).unwrap()));
        let session = Arc::new(MockSession::new());
        session.set_scheme(ProtocolScheme::S3);
        // Publication checks the live scope as well, so the session has to
        // carry the fixture's scope even though no route is involved here.
        session.set_captured_upload_scope(&sha256_hex(b"fixture session scope"));
        *session.create_competitor_on_exclusive.lock().unwrap() = competitor;
        let queue = queue::QueueManager::new(tokio::sync::broadcast::channel(4).0,
            Arc::new(NativeLocalFs::new()));
        let id = queue.enqueue(None, "upload", "captured fixture".into(), "capture".into(),
            target.remote_path.clone(), 20, false, queue::QueueJob::CapturedUpload {
                session: session.clone(), target: target.clone(), operation: operation.clone() });
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let rows = queue.snapshot().0;
                if let Some(row) = rows.into_iter().find(|r| r["id"] == id && matches!(r["status"].as_str(), Some("Completed" | "Failed"))) {
                    break row;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        assert_eq!(result["retryable"], false);
        if competitor {
            assert_eq!(result["status"], "Failed");
            assert_eq!(result["upload_publication_state"], "unknown");
            assert_eq!(result["retry_blocked_reason"], "captured_upload_requires_review");
            assert!(!queue.retry(id));
            assert_eq!(operation.lock().await.state(), PublicationState::Unknown);
            assert_eq!(session.bytes_of(&target.remote_path).unwrap(), b"concurrent owner");
        } else {
            assert_eq!(result["status"], "Completed");
            assert_eq!(result["upload_publication_state"], "published");
            assert_eq!(session.bytes_of(&target.remote_path).unwrap(), b"captured queue bytes");
        }
        assert!(root.path().join(format!("{identity}.upload")).is_file());
    }
}

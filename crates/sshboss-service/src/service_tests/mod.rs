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
        let bridge = MockBridge { docs: Mutex::new(HashMap::new()), mtime: 1_791_875_271, listing_injection: Mutex::new(None), reported_sizes: Mutex::new(HashMap::new()), reported_names: Mutex::new(HashMap::new()), revoked: std::sync::atomic::AtomicBool::new(false) };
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
            obstruct_staging_after_upload: Mutex::new(None),
            fail_remove: Mutex::new(None),
            fail_stat: Mutex::new(None),
            captured_scope: Mutex::new(None),
            listing_injection: Mutex::new(None),
            reported_sizes: Mutex::new(HashMap::new()),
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
        let bytes = self.bytes_of(path).ok_or_else(|| Self::missing(path))?;
        let from = offset.min(bytes.len() as u64) as usize;
        sink.write_all(&bytes[from..]).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
        let sent = (bytes.len() - from) as u64;
        if let Some(report) = progress { report(sent, bytes.len() as u64); }
        Ok(sent)
    }

    async fn store(&self, path: &str, opts: TransferRequest, source: &mut (dyn AsyncRead + Unpin + Send), progress: Option<&ProgressCallback>) -> Result<u64, ProtoError> {
        let mut bytes = Vec::new();
        source.read_to_end(&mut bytes).await.map_err(|e| ProtoError::Transport(e.to_string()))?;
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
    assert_eq!(reread.payload["document"], doc);
    let offline = svc.dispatch_async(sample(json!({"tabs": [998]}))).await;
    assert_eq!(offline.payload["samples"][0]["outage_started"], true);
    assert!(svc.dispatch(ApiEnvelope { method: "GET".into(), path: "/api/logs".into(), body: json!({}) }).payload.to_string().contains("is offline"));
    let mut bad = doc.clone();
    bad["settings"]["outage_threshold"] = json!(0);
    assert_eq!(svc.dispatch_async(ApiEnvelope { method: "POST".into(), path: "/api/monitor/settings".into(), body: bad }).await.status, 400);
    let _ = std::fs::remove_dir_all(tmp);
}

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

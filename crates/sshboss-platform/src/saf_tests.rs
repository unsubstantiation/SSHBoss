//! Unit tests for configuration locks, SAF provider operations, and automation loopback IPC.

use super::*;

#[test]
fn configuration_lock_excludes_other_handles_until_released() {
    let root = std::env::temp_dir().join(format!("sshboss-config-lock-{}-{}", std::process::id(), rand::random::<u64>()));
    let first = ConfigDirectoryLock::try_acquire(&root).unwrap();
    assert!(ConfigDirectoryLock::try_acquire(&root).is_err());
    drop(first);
    let next = ConfigDirectoryLock::try_acquire(&root).unwrap();
    drop(next);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn configuration_lock_rejects_non_regular_lock_file() {
    let root = std::env::temp_dir().join(format!("sshboss-config-lock-bad-{}-{}", std::process::id(), rand::random::<u64>()));
    std::fs::create_dir_all(root.join(".configuration.lock")).unwrap();
    assert!(ConfigDirectoryLock::try_acquire(&root).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn single_instance_server_activates_callback_and_cleans_up_on_drop() {
    let root = std::env::temp_dir().join(format!(
        "sshboss-single-instance-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    assert!(!try_signal_running_instance(&root));
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_cb = hits.clone();
    let server = SingleInstanceServer::start(&root, move || {
        hits_cb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    assert!(try_signal_running_instance(&root));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    drop(server);
    assert!(!try_signal_running_instance(&root));
    let _ = std::fs::remove_dir_all(root);
}

/// The automation command is the documented protocol: an authenticated
/// envelope in, one status and one payload out. This case drives it over a
/// real loopback socket, the way a wrapper in another language would.
#[test]
fn automation_requests_round_trip_and_refuse_a_wrong_token() {
    let root = std::env::temp_dir().join(format!(
        "sshboss-automation-{}-{}", std::process::id(), rand::random::<u64>()
    ));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = seen.clone();
    let server = SingleInstanceServer::start_with_automation(
        &root,
        |_url| true,
        move |envelope| {
            captured.lock().unwrap().push(envelope.to_string());
            (200, r#"{"status":200,"payload":{"ok":true}}"#.to_string())
        },
    )
    .unwrap();
    let (status, payload) = automation_request(&root, r#"{"method":"GET","path":"/api/status"}"#).unwrap();
    assert_eq!(status, 200);
    assert_eq!(payload, r#"{"status":200,"payload":{"ok":true}}"#);
    assert_eq!(*seen.lock().unwrap(), vec![r#"{"method":"GET","path":"/api/status"}"#.to_string()]);

    // A wrong token gets no answer at all, so a process that cannot read the
    // endpoint file cannot learn whether the channel is there.
    let record = std::fs::read_to_string(root.join(INSTANCE_IPC_FILE)).unwrap();
    let addr: std::net::SocketAddr = record.split_whitespace().next().unwrap().parse().unwrap();
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.write_all(b"REQUEST deadbeef {\"method\":\"GET\"}\n").unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
    assert!(reply.is_empty());
    assert_eq!(seen.lock().unwrap().len(), 1);

    drop(server);
    // With the endpoint gone there is no instance to address, which the
    // client reports instead of connecting to a stale address.
    assert!(automation_request(&root, r#"{"method":"GET","path":"/api/status"}"#).is_err());
    let _ = std::fs::remove_dir_all(root);
}

/// A server started for activation alone answers nothing to a request: the
/// token is right, and the build still has no automation channel.
#[test]
fn a_server_without_a_handler_reports_unsupported_instead_of_dropping() {
    let root = std::env::temp_dir().join(format!(
        "sshboss-automation-absent-{}-{}", std::process::id(), rand::random::<u64>()
    ));
    let server = SingleInstanceServer::start(&root, || {}).unwrap();
    let error = automation_request(&root, r#"{"method":"GET","path":"/api/status"}"#).unwrap_err();
    assert!(error.to_string().contains("no automation channel"), "{error}");
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}

/// An envelope the transport cannot read is refused before any handler runs,
/// and the client is told which of the two refusals it received.
#[test]
fn an_unreadable_envelope_never_reaches_the_handler() {
    let root = std::env::temp_dir().join(format!(
        "sshboss-automation-bad-{}-{}", std::process::id(), rand::random::<u64>()
    ));
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let server = SingleInstanceServer::start_with_automation(
        &root,
        |_url| true,
        move |_envelope| {
            counted.fetch_add(1, Ordering::SeqCst);
            (200, "{}".to_string())
        },
    )
    .unwrap();
    let record = std::fs::read_to_string(root.join(INSTANCE_IPC_FILE)).unwrap();
    let mut parts = record.split_whitespace();
    let addr: std::net::SocketAddr = parts.next().unwrap().parse().unwrap();
    let token = parts.next().unwrap();
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.write_all(format!("REQUEST {token} not-base64!\n").as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
    assert_eq!(reply.trim(), "ERR bad-envelope");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn single_instance_delivers_urls_only_to_authenticated_listener() {
    let root = std::env::temp_dir().join(format!("sshboss-url-ipc-{}-{}", std::process::id(), rand::random::<u64>()));
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = received.clone();
    let server = SingleInstanceServer::start_with_urls(&root, move |url| {
        captured.lock().unwrap().push(url);
        true
    }).unwrap();
    let url = "sftp://user:secret@example.test/path%20name";
    assert!(try_signal_running_instance_with_url(&root, Some(url)));
    assert!(!try_signal_running_instance_with_url(&root, Some("javascript://evil")));
    assert_eq!(*received.lock().unwrap(), vec![Some(url.to_string())]);
    let record = std::fs::read_to_string(root.join(INSTANCE_IPC_FILE)).unwrap();
    assert!(!record.contains("secret"));
    let addr: std::net::SocketAddr = record.split_whitespace().next().unwrap().parse().unwrap();
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.write_all(b"ACTIVATE wrong c2Z0cDovL2V4YW1wbGUudGVzdA==\n").unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = String::new();
    std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
    assert!(reply.is_empty());
    assert_eq!(received.lock().unwrap().len(), 1);
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}

/// In-memory SAF tree. It is deliberately strict: a name containing a
/// separator is refused, so a caller that passes a path instead of a single
/// component fails the test instead of silently creating a document id.
#[derive(Default)]
struct MockSaf {
    documents: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
}

impl android::SafBridge for MockSaf {
    fn request_tree(&self) -> Result<Option<String>, PlatformError> {
        Ok(Some(
            "content://mock.tree/tree/primary%3ADownload".to_string(),
        ))
    }
    fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
        Ok(vec![LocalRootEntry {
            path: "content://mock.tree/tree/primary%3ADownload".to_string(),
            label: "Downloads (SAF)".to_string(),
            kind: "saf_tree".to_string(),
            read_only: false,
        }])
    }
    fn list_tree(&self, _tree_uri: &str) -> Result<Vec<sshboss_types::FileEntry>, PlatformError> {
        Ok(self
            .documents
            .lock()
            .unwrap()
            .iter()
            .map(|(uri, data)| sshboss_types::FileEntry {
                name: uri.rsplit('/').next().unwrap_or_default().to_string(),
                size: data.len() as u64,
                is_dir: false,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: String::new(),
                owner: None,
                group: None,
            })
            .collect())
    }
    fn stat_uri(&self, uri: &str) -> Result<sshboss_types::FileEntry, PlatformError> {
        self.documents
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == uri)
            .map(|(_, data)| sshboss_types::FileEntry {
                name: uri.rsplit('/').next().unwrap_or_default().to_string(),
                size: data.len() as u64,
                is_dir: false,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: String::new(),
                owner: None,
                group: None,
            })
            .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))
    }
    fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
        self.documents
            .lock()
            .unwrap()
            .iter()
            .find(|(name, _)| name == uri)
            .map(|(_, data)| data.clone())
            .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))
    }
    fn write_uri_bytes(
        &self,
        parent_uri: &str,
        name: &str,
        data: &[u8],
    ) -> Result<String, PlatformError> {
        if name.is_empty() || name.contains('/') || name.contains(char::is_control) {
            return Err(PlatformError::UnsupportedUri(name.to_string()));
        }
        // The real adapter builds the URI it reports with `Uri.appendPath`,
        // so a name is stored escaped; a fixture that spliced the raw name
        // in would hide a caller's encoding mistake instead of catching it.
        let uri = format!("{parent_uri}/document/{}", encode_saf_segment(name));
        let mut docs = self.documents.lock().unwrap();
        if let Some((_, existing)) = docs.iter_mut().find(|(n, _)| n == &uri) {
            *existing = data.to_vec();
        } else {
            docs.push((uri.clone(), data.to_vec()));
        }
        Ok(uri)
    }
    fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
        let mut docs = self.documents.lock().unwrap();
        let Some((_, existing)) = docs.iter_mut().find(|(n, _)| n == uri) else {
            return Err(PlatformError::UnsupportedUri(uri.to_string()));
        };
        existing.extend_from_slice(data);
        Ok(())
    }
    fn supports_chunked_write(&self) -> bool {
        true
    }
    fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        if name.is_empty() || name.contains('/') {
            return Err(PlatformError::UnsupportedUri(name.to_string()));
        }
        Ok(format!("{parent_uri}/document/{}", encode_saf_segment(name)))
    }
    fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
        self.documents.lock().unwrap().retain(|(name, _)| name != uri);
        Ok(())
    }
    fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
        if new_name.contains('/') {
            return Err(PlatformError::UnsupportedUri(new_name.to_string()));
        }
        let mut documents = self.documents.lock().unwrap();
        let Some((name, _)) = documents.iter_mut().find(|(name, _)| name == uri) else {
            return Err(PlatformError::UnsupportedUri(uri.to_string()));
        };
        let parent = name.rsplit_once('/').map(|(parent, _)| parent).unwrap_or_default().to_string();
        *name = format!("{parent}/document/{new_name}");
        Ok(name.clone())
    }
}

#[test]
fn saf_trees_are_local_roots_and_support_the_whole_file_lifecycle() {
    let bridge = std::sync::Arc::new(MockSaf::default());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let roots = fs.list_roots().unwrap();
    assert!(
        roots.iter().any(|root| root.kind == "saf_tree"),
        "a granted tree has to appear next to the app's own roots: {roots:?}"
    );

    let tree = "content://mock.tree/tree/primary%3ADownload";
    let created = format!("{tree}/document/photos");
    fs.mkdir_all(&created).expect("mkdir inside a granted tree");

    let file = format!("{created}/document/note.txt");
    let bytes = b"granted folder bytes";
    fs.write_bytes_atomic(&file, bytes).expect("write");
    assert_eq!(fs.read_bytes(&file).unwrap(), bytes);
    // A size is bytes, so it comes from the fixture instead of a hand count.
    assert_eq!(fs.stat(&file).unwrap().size, bytes.len() as u64);

    // A rename inside a granted tree names one entry: `LocalFs` accepts a
    // bare new name and nothing else, so a name carrying a path cannot
    // escape the directory the caller is looking at.
    assert!(fs.rename(&file, "photos/escaped.txt").is_err());
    assert!(fs.rename(&file, "..").is_err());
    // The move itself is the provider's, and the bridge reports the id the
    // document has afterwards. The claim worth asserting is that the
    // document is at the returned id and the previous id no longer
    // resolves - not a guess at how a provider spells a document id.
    let renamed_uri = android::SafBridge::rename_uri(&*bridge, &file, "renamed.txt")
        .expect("the bridge renames a document inside a granted tree");
    assert_eq!(fs.read_bytes(&renamed_uri).unwrap(), bytes);
    assert!(fs.stat(&file).is_err(), "the renamed document's old id must be gone");
    assert!(
        fs.read_bytes("renamed.txt").is_err(),
        "a bare name is not a document id; LocalFs takes URIs or paths"
    );

    fs.remove_file(&renamed_uri).unwrap();
    assert!(fs.stat(&renamed_uri).is_err());

    // An encoded separator in the leaf decodes to a path, so it is refused
    // before it can reach the bridge as a document name - and the
    // POSIX-only attributes fail closed instead of pretending to work.
    assert!(fs.write_bytes_atomic(&format!("{created}/document/evil%2Fname.txt"), b"x").is_err());
    assert!(fs.write_bytes_atomic(tree, b"x").is_err(), "a granted tree is not a file");
    assert!(fs.set_mtime(&file, 1_700_000_000).is_err());
    assert!(fs.set_permissions_mode(&file, 0o644).is_err());
}

#[test]
fn atomic_private_write_and_local_fs_operations_round_trip() {
    let dir = std::env::temp_dir().join(format!(
        "sshboss-platform-test-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let fs = NativeLocalFs::new();
    fs.mkdir_all(&dir.to_string_lossy()).unwrap();

    let target = dir.join("sessions.ini");
    write_private_file_atomic(&target, b"[demo]\nhost=example.com\n").expect("write v1");
    write_private_file_atomic(&target, b"[demo]\nhost=updated.example.com\n")
        .expect("replace v2");

    let body = fs.read_bytes(&target.to_string_lossy()).expect("read back");
    assert_eq!(body, b"[demo]\nhost=updated.example.com\n");

    fs.set_mtime(&target.to_string_lossy(), 1_700_000_000)
        .expect("set mtime");
    let st = fs.stat(&target.to_string_lossy()).expect("stat");
    assert_eq!(st.mtime, 1_700_000_000);
    assert!(!st.date.is_empty(), "local stat must format modification date");
    #[cfg(unix)]
    {
        assert!(st.owner.is_some() && st.group.is_some());
        let sub = dir.join("real_subdir");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("inside.txt"), b"keep").unwrap();
        let dir_link = dir.join("subdir_link");
        std::os::unix::fs::symlink(&sub, &dir_link).unwrap();
        let link_st = fs.stat(&dir_link.to_string_lossy()).unwrap();
        assert!(link_st.is_symlink && link_st.is_dir && !link_st.broken_link);
        fs.remove_file(&dir_link.to_string_lossy()).unwrap();
        assert!(!dir_link.exists());
        assert!(sub.join("inside.txt").exists(), "unlinking a directory symlink must keep target intact");
    }

    // Exclusive private write refuses to overwrite an existing file
    let excl_err = write_exclusive_private_file(&target, b"clobber").unwrap_err();
    assert!(matches!(excl_err, PlatformError::AlreadyExists(_)));

    // SecretVault round-trip
    let vault = NativeSecretVault::new();
    let k1 = vault.load_or_create_master_key(&dir).expect("create master key");
    let k2 = vault.load_master_key(&dir).expect("load master key").unwrap();
    assert_eq!(*k1, *k2);

    fs.remove_dir_all(&dir.to_string_lossy()).unwrap();
}

#[test]
fn no_replace_publication_never_overwrites_and_reports_a_conflict() {
    let dir = std::env::temp_dir().join(format!(
        "sshboss-publish-test-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let staged = dir.join("staged");
    std::fs::write(&staged, b"new bytes").unwrap();
    let target = dir.join("target");

    publish_no_replace(&staged, &target).expect("fresh destination is published");
    assert_eq!(std::fs::read(&target).unwrap(), b"new bytes");

    // A second publication onto the same name is refused, not merged, and
    // the bytes already there stay untouched.
    std::fs::write(&staged, b"replacement").unwrap();
    let error = publish_no_replace(&staged, &target).unwrap_err();
    assert!(matches!(error, PlatformError::AlreadyExists(_)), "{error}");
    assert_eq!(std::fs::read(&target).unwrap(), b"new bytes");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn remove_private_file_if_same_removes_only_the_opened_file_and_spares_a_replacement() {
    let dir = std::env::temp_dir().join(format!(
        "sshboss-same-file-test-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let checkpoint = dir.join("checkpoint.filepart");
    std::fs::write(&checkpoint, b"01234").unwrap();
    let opened = open_private_file_no_follow(&checkpoint).unwrap();
    let id = file_identity(&opened).expect("file identity");
    drop(opened);

    // When the pathname still names the opened file, it is removed.
    remove_private_file_if_same(&checkpoint, id);
    assert!(!checkpoint.exists());

    // When a replacement took the pathname after the handle closed,
    // its new identity does not match and the replacement is spared.
    std::fs::write(&checkpoint, b"01234").unwrap();
    let first = open_private_file_no_follow(&checkpoint).unwrap();
    let first_id = file_identity(&first).expect("first identity");
    drop(first);
    std::fs::remove_file(&checkpoint).unwrap();
    std::fs::write(&checkpoint, b"xxxxx").unwrap();
    remove_private_file_if_same(&checkpoint, first_id);
    assert_eq!(std::fs::read(&checkpoint).unwrap(), b"xxxxx");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn saf_document_uris_split_into_tree_parent_and_leaf() {
    let tree = parse_saf_document_uri(
        "content://com.android.externalstorage.documents/tree/primary%3ADownload",
    )
    .unwrap();
    assert_eq!(tree.authority, "com.android.externalstorage.documents");
    assert_eq!(tree.tree, "primary%3ADownload");
    assert!(tree.documents.is_empty());
    assert_eq!(tree.leaf(), "primary%3ADownload");
    assert_eq!(tree.tree_uri(), "content://com.android.externalstorage.documents/tree/primary%3ADownload");

    let nested = parse_saf_document_uri(
        "content://com.android.externalstorage.documents/tree/primary%3ADownload/document/primary%3ADownload%2Fphotos/document/inner",
    )
    .unwrap();
    assert_eq!(nested.documents, vec!["primary%3ADownload%2Fphotos", "inner"]);
    assert_eq!(nested.leaf(), "inner");
    // The parent keeps the encoded document id exactly as Android wrote it.
    assert_eq!(
        nested.parent_uri(),
        "content://com.android.externalstorage.documents/tree/primary%3ADownload/document/primary%3ADownload%2Fphotos"
    );
    assert_eq!(nested.leaf_name(), "inner");
}

#[test]
fn saf_document_uris_reject_non_tree_and_traversal_forms() {
    for bad in [
        "file:///sdcard/Download",
        "content://authority/document/only",
        "content://authority/tree/",
        "content://authority/tree/primary%3ADownload/document/",
        "content://authority/tree/primary%3ADownload/../../etc",
        "content://authority/tree/primary%3ADownload/document/a\0b",
    ] {
        assert!(
            parse_saf_document_uri(bad).is_err(),
            "{bad} must not be accepted as a SAF tree"
        );
    }
}

#[test]
fn ssh_agent_missing_message_names_platform_and_key_fallback() {
    assert!(SSH_AGENT_MISSING_MESSAGE.contains("Android"));
    assert!(SSH_AGENT_MISSING_MESSAGE.contains("private key"));
    #[cfg(not(target_os = "android"))]
    assert_eq!(ssh_agent_missing_reason(), None);
    #[cfg(target_os = "android")]
    assert_eq!(
        ssh_agent_missing_reason(),
        Some(SSH_AGENT_MISSING_MESSAGE)
    );
}

#[test]
fn saf_chunked_stage_publish_and_streamed_copy_across_multi_chunk_payload() {
    let bridge = std::sync::Arc::new(MockSaf::default());
    let fs = NativeLocalFs::with_saf(bridge);
    let dir = std::env::temp_dir().join(format!(
        "sshboss-saf-chunk-test-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // 2.5 MiB payload crosses three 1 MiB SAF chunks (`SAF_CHUNK_BYTES`).
    let total = android::SAF_CHUNK_BYTES * 2 + (512 * 1024);
    let payload: Vec<u8> = (0..total).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let local_src = dir.join("source.bin");
    std::fs::write(&local_src, &payload).unwrap();

    let tree = "content://mock.tree/tree/primary%3ADownload";
    let saf_a = format!("{tree}/document/multi_a.bin");
    let saf_b = format!("{tree}/document/multi_b.bin");

    let published = fs.publish_from_file(&local_src, &saf_a).expect("chunked publish");
    assert_eq!(published, total as u64);
    assert_eq!(fs.stat(&saf_a).unwrap().size, total as u64);

    let copied = fs.copy_streamed(&saf_a, &saf_b).expect("streamed SAF->SAF copy");
    assert_eq!(copied, total as u64);
    assert_eq!(fs.stat(&saf_b).unwrap().size, total as u64);

    let local_roundtrip = dir.join("roundtrip.bin");
    let staged = fs.stage_to_file(&saf_b, &local_roundtrip).expect("chunked stage");
    assert_eq!(staged, total as u64);
    assert_eq!(std::fs::read(&local_roundtrip).unwrap(), payload);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn saf_uri_parser_allows_double_dots_in_names_and_rejects_traversal_and_raw_providers() {
    let tree = "content://mock.tree/tree/primary%3ADownload";
    // Legitimate filenames containing consecutive dots must not be rejected.
    let double_dot = format!("{tree}/document/notes..txt");
    assert_eq!(
        parse_saf_document_uri(&double_dot).unwrap().leaf_name(),
        "notes..txt"
    );
    // Special URI characters round-trip through encode_saf_segment -> leaf_name.
    let tricky = "budget_50%#1?.csv";
    let encoded_uri = format!("{tree}/document/{}", encode_saf_segment(tricky));
    assert_eq!(
        parse_saf_document_uri(&encoded_uri).unwrap().leaf_name(),
        tricky
    );

    // Actual dot-segment traversal (literal or percent-encoded) must be rejected.
    assert!(parse_saf_document_uri(&format!("{tree}/document/..")).is_err());
    assert!(parse_saf_document_uri(&format!("{tree}/document/%2e%2e")).is_err());
    assert!(parse_saf_document_uri(&format!("{tree}/document/sub%2F..%2Fsecret")).is_err());
    assert!(parse_saf_document_uri("content://com.android.contacts/contacts/1").is_err());

    // NativeLocalFs refuses non-tree providers and refuses deleting/renaming the tree root.
    let fs = NativeLocalFs::with_saf(std::sync::Arc::new(MockSaf::default()));
    assert!(fs.stat("content://com.android.contacts/contacts/1").is_err());
    assert!(fs.read_bytes("content://com.android.contacts/contacts/1").is_err());
    assert!(fs.remove_file(tree).is_err());
    assert!(fs.remove_dir_all(tree).is_err());
    assert!(fs.rename(tree, "renamed").is_err());
}

#[test]
fn write_owner_only_file_atomic_preserves_parent_directory_permissions() {
    let dir = std::env::temp_dir().join(format!(
        "sshboss-owner-file-test-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let target = dir.join("export.sshbossbak");
    write_owner_only_file_atomic(&target, b"encrypted-payload").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"encrypted-payload");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o755, "parent folder mode must not be tightened to 0700");
        assert_eq!(file_mode, 0o600, "exported file itself must remain 0600");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two granted trees on one provider, so cross-tree work has two separate
/// grants to be wrong about rather than one bridge that serves everything.
const OPAQUE_TREE_A: &str = "content://opaque.provider.test/tree/grant%3Aone";
const OPAQUE_TREE_B: &str = "content://opaque.provider.test/tree/grant%3Atwo";

struct ProviderDoc {
    /// The display name the provider reports: what a listing and a `stat`
    /// show, and what no caller is allowed to invent from a URI.
    display_name: String,
    /// `None` is a folder.
    bytes: Option<Vec<u8>>,
    /// A provider that reports no timestamp reports `0`, which a caller has
    /// to treat as unknown rather than as the epoch.
    mtime: i64,
    /// A size the provider reports that disagrees with the bytes it hands
    /// over, which no caller can detect without reading the document.
    reported_size: Option<u64>,
}

/// A DocumentsProvider fixture with the properties the emulator's
/// external-storage provider does not have, so the paths only a different
/// provider reaches can be exercised without a device:
///
/// * document ids are opaque tokens unrelated to names, and both an id URI
///   and a display-name URI resolve - by id first, then by name among the
///   parent's own children with the first match winning, exactly as the
///   adapter's `resolveDocument` does. The walk is parent by parent, so an
///   id only ever resolves for a direct child of the grant and a descendant's
///   id is refused, which is what keeps a URI inside its pane;
/// * what a create or a listing hands back is therefore a URI built from the
///   display name, never from an id, so no caller above the bridge can hold
///   the provider's own handle on a nested document;
/// * two children may share one display name, which no name can separate;
/// * a grant can be revoked mid-operation, and every call then fails
///   instead of answering with an empty listing or a zero size;
/// * a document may be listed and then refused when it is opened;
/// * a create whose name a concurrent writer took between the adapter's
///   lookup and the provider's create is stored under a different display
///   name, the way `createDocument` renames it;
/// * metadata the provider does not report is absent, not invented.
///
/// Like the real adapter it truncates on `begin_write_uri`, so a caller that
/// creates a destination before it knows its source is readable destroys the
/// destination whether or not the copy then succeeds.
#[derive(Default)]
struct ProviderSaf {
    docs: std::sync::Mutex<std::collections::HashMap<String, ProviderDoc>>,
    /// Parent key to child ids in creation order. The parent key of a tree
    /// root is the tree URI itself, which keeps the two grants apart.
    children: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
    next_id: std::sync::Mutex<u64>,
    revoked: std::sync::atomic::AtomicBool,
    /// Ids a read or write refuses: a provider that lists a document and
    /// then will not open it.
    unreadable: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Names a concurrent writer took after the caller's listing, so the
    /// adapter's lookup misses and the provider's create renames.
    contested: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Whole-document reads served: the call whose peak resident set is the
    /// size of the document, which a streamed path must never fall back to.
    whole_reads: std::sync::atomic::AtomicUsize,
    /// The largest chunk any caller asked for, which is the bound on what a
    /// streamed transfer holds at one time.
    largest_chunk: std::sync::atomic::AtomicUsize,
}

impl ProviderSaf {
    fn new() -> Self {
        let bridge = ProviderSaf::default();
        for tree in [OPAQUE_TREE_A, OPAQUE_TREE_B] {
            bridge.children.lock().unwrap().insert(tree.to_string(), Vec::new());
        }
        bridge
    }

    fn revoked_error(uri: &str) -> PlatformError {
        PlatformError::Unsupported(format!(
            "The permission for '{uri}' was taken away; grant the folder again."
        ))
    }

    fn is_revoked(&self) -> bool {
        self.revoked.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Withdraws the grant, as the user revoking it from system settings
    /// does while an operation is in flight.
    fn revoke(&self) {
        self.revoked.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn new_id(&self) -> String {
        let mut next = self.next_id.lock().unwrap();
        *next += 1;
        // Deliberately unrelated to any name, and not a path either.
        format!("{:08x}{:08x}", *next, 0x5a5a_5a5au64 ^ *next)
    }

    fn mark_unreadable(&self, uri: &str) {
        let id = self.resolve(uri).expect("the document is there to be refused");
        self.unreadable.lock().unwrap().insert(id);
    }

    /// Records that another writer took `name` after the caller last looked,
    /// so a create under it is stored as `name (1)`.
    fn contest_name(&self, name: &str) {
        self.contested.lock().unwrap().insert(name.to_string());
    }

    fn is_contested(&self, name: &str) -> bool {
        self.contested.lock().unwrap().contains(name)
    }

    fn set_reported_size(&self, uri: &str, size: u64) {
        let id = self.resolve(uri).expect("the document is there to be sized");
        self.docs.lock().unwrap().get_mut(&id).unwrap().reported_size = Some(size);
    }

    fn set_mtime(&self, uri: &str, mtime: i64) {
        let id = self.resolve(uri).expect("the document is there to be dated");
        self.docs.lock().unwrap().get_mut(&id).unwrap().mtime = mtime;
    }

    fn bytes_of(&self, uri: &str) -> Option<Vec<u8>> {
        let id = self.resolve(uri).ok()?;
        self.docs.lock().unwrap().get(&id)?.bytes.clone()
    }

    /// Reads a document by the display name the provider gave it, without
    /// resolving a URI or consulting the grant: the oracle a test uses to
    /// see where bytes actually landed when the caller's own handle cannot.
    fn stored(&self, display_name: &str) -> Option<Vec<u8>> {
        self.docs
            .lock()
            .unwrap()
            .values()
            .find(|doc| doc.display_name == display_name)
            .and_then(|doc| doc.bytes.clone())
    }

    /// How many whole-document reads were served.
    fn whole_reads(&self) -> usize {
        self.whole_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The largest chunk length any caller asked for.
    fn largest_chunk(&self) -> usize {
        self.largest_chunk.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn child_count(&self, parent: &str) -> usize {
        self.children.lock().unwrap().get(parent).map(|kids| kids.len()).unwrap_or(0)
    }

    /// Adds a document under `parent` (a tree URI or a folder URI) and
    /// returns the URI the application holds for it, which is built from the
    /// display name: a listing reports names, never ids, so a name chain is
    /// the only handle anything above the bridge ever has.
    fn seed(&self, parent: &str, name: &str, bytes: Option<Vec<u8>>) -> String {
        let id = self.new_id();
        self.seed_with_id(parent, &id, name, bytes)
    }

    /// Seed a document whose id the fixture did not choose. A provider is
    /// free to hand out an id that spells a path, a query or a percent
    /// escape, and each of those has to arrive as one escaped segment of a
    /// URI and resolve to exactly that document.
    fn seed_with_id(
        &self,
        parent: &str,
        id: &str,
        name: &str,
        bytes: Option<Vec<u8>>,
    ) -> String {
        self.docs.lock().unwrap().insert(
            id.to_string(),
            ProviderDoc { display_name: name.to_string(), bytes, mtime: 0, reported_size: None },
        );
        let parent_key = self.parent_key(parent);
        self.children.lock().unwrap().entry(parent_key).or_default().push(id.to_string());
        Self::name_uri(parent, name)
    }

    fn seed_file(&self, parent: &str, name: &str, bytes: &[u8]) -> String {
        self.seed(parent, name, Some(bytes.to_vec()))
    }

    fn seed_folder(&self, parent: &str, name: &str) -> String {
        let uri = self.seed(parent, name, None);
        let id = self.resolve(&uri).unwrap();
        // A folder is also a parent, keyed by its own id.
        self.children.lock().unwrap().insert(id, Vec::new());
        uri
    }

    /// The key a folder's children are filed under: the tree URI for a
    /// grant, the document id for a folder.
    fn parent_key(&self, parent: &str) -> String {
        let is_grant = { self.children.lock().unwrap().contains_key(parent) };
        if is_grant {
            parent.to_string()
        } else {
            self.resolve(parent).expect("the parent folder exists")
        }
    }

    /// The provider's own URI for a document id: the granted tree plus that
    /// id, with none of the parent chain in it, because an opaque id has no
    /// chain to spell. `resolveDocument` builds exactly this, and so does
    /// `DocumentsContract.renameDocument`. It is *not* what a create returns
    /// to the application, and for a document that is not a direct child of
    /// the grant it does not resolve at all: the walk is parent by parent,
    /// so a descendant's id cannot be used to jump the pane boundary.
    fn uri_for(&self, anywhere_in_tree: &str, id: &str) -> String {
        let parsed = parse_saf_document_uri(anywhere_in_tree).expect("a granted tree URI");
        format!("{}/document/{}", parsed.tree_uri(), encode_saf_segment(id))
    }

    /// The provider's own URI for the document an application URI addresses,
    /// which is the handle the application can never build for itself.
    fn id_uri(&self, uri: &str) -> String {
        let id = self.resolve(uri).expect("the document is there to be identified");
        self.uri_for(uri, &id)
    }

    /// The provider's own URI for the `nth` child of `parent` that reports
    /// `name`. Two children may report one display name, and then the id is
    /// the only way to tell them apart - which is why the fixture offers it
    /// and the application cannot.
    fn nth_id_uri(&self, parent: &str, name: &str, nth: usize) -> String {
        let key = self.parent_key(parent);
        let kids = self.children.lock().unwrap().get(&key).cloned().unwrap_or_default();
        let id = {
            let docs = self.docs.lock().unwrap();
            kids.iter()
                .filter(|id| docs.get(*id).map(|doc| doc.display_name == name).unwrap_or(false))
                .nth(nth)
                .cloned()
        }
        .unwrap_or_else(|| panic!("no document named '{name}' under '{parent}'"));
        self.uri_for(parent, &id)
    }

    /// The name-based URI the application builds for a child, which is what
    /// every caller in this repository passes around.
    fn name_uri(parent_uri: &str, name: &str) -> String {
        format!("{}/document/{}", parent_uri, encode_saf_segment(name))
    }

    /// Resolves a URI - id-based or name-based - to the provider's document
    /// id, walking from the granted tree down. A name is only ever matched
    /// among the children of the folder it was reached through, so a
    /// descendant's id cannot be used to jump the pane boundary.
    fn resolve(&self, uri: &str) -> Result<String, PlatformError> {
        if self.is_revoked() {
            return Err(Self::revoked_error(uri));
        }
        let parsed = parse_saf_document_uri(uri)?;
        let tree = parsed.tree_uri();
        let granted = { self.children.lock().unwrap().contains_key(&tree) };
        if !granted {
            return Err(PlatformError::Unsupported(format!("No grant for '{tree}'")));
        }
        let mut parent = tree;
        for segment in &parsed.documents {
            let wanted = percent_decode_saf(segment);
            let kids = self.children.lock().unwrap().get(&parent).cloned().unwrap_or_default();
            let found = {
                let docs = self.docs.lock().unwrap();
                kids.iter()
                    .find(|id| id.as_str() == wanted)
                    .or_else(|| {
                        kids.iter().find(|id| {
                            docs.get(*id).map(|doc| doc.display_name == wanted).unwrap_or(false)
                        })
                    })
                    .cloned()
            };
            parent = found.ok_or_else(|| {
                PlatformError::Unsupported(format!("no document named '{wanted}' in this folder"))
            })?;
        }
        Ok(parent)
    }

    fn entry_for(&self, id: &str) -> Result<FileEntry, PlatformError> {
        let docs = self.docs.lock().unwrap();
        let doc = docs
            .get(id)
            .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
        Ok(FileEntry {
            name: doc.display_name.clone(),
            size: doc
                .reported_size
                .unwrap_or_else(|| doc.bytes.as_ref().map(|bytes| bytes.len() as u64).unwrap_or(0)),
            is_dir: doc.bytes.is_none(),
            is_symlink: false,
            broken_link: false,
            // No provider reports POSIX attributes, an owner or a formatted
            // date through `DocumentsContract`, so none are invented here.
            date: String::new(),
            mtime: doc.mtime,
            permissions: String::new(),
            owner: None,
            group: None,
        })
    }

    /// Creates a document under `parent_key`, honouring a contested name the
    /// way `createDocument` does: the bytes are stored, under a display name
    /// that is not the one that was asked for. Returns the provider's id.
    fn create(&self, parent_key: &str, name: &str, bytes: Option<Vec<u8>>) -> String {
        let stored = if self.is_contested(name) {
            // `createDocument` does not fail on a collision: it picks the
            // next free name, so a second writer gets `(1)` and a third
            // `(2)`, and the caller is told about neither.
            let taken: std::collections::HashSet<String> =
                self.docs.lock().unwrap().values().map(|doc| doc.display_name.clone()).collect();
            (1u32..)
                .map(|n| format!("{name} ({n})"))
                .find(|candidate| !taken.contains(candidate))
                .unwrap_or_else(|| name.to_string())
        } else {
            name.to_string()
        };
        let id = self.new_id();
        let is_folder = bytes.is_none();
        self.docs.lock().unwrap().insert(
            id.clone(),
            ProviderDoc { display_name: stored, bytes, mtime: 0, reported_size: None },
        );
        self.children.lock().unwrap().entry(parent_key.to_string()).or_default().push(id.clone());
        if is_folder {
            self.children.lock().unwrap().insert(id.clone(), Vec::new());
        }
        id
    }

    fn find_child(&self, parent_key: &str, name: &str) -> Option<String> {
        let kids = self.children.lock().unwrap().get(parent_key).cloned().unwrap_or_default();
        let docs = self.docs.lock().unwrap();
        kids.iter()
            .find(|id| docs.get(*id).map(|doc| doc.display_name == name).unwrap_or(false))
            .cloned()
    }
}

impl android::SafBridge for ProviderSaf {
    fn request_tree(&self) -> Result<Option<String>, PlatformError> {
        Ok(Some(OPAQUE_TREE_A.to_string()))
    }
    fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
        if self.is_revoked() {
            // A revoked grant disappears from the roots the app offers. That
            // is not an error: the app has to render the loss, not fail.
            return Ok(Vec::new());
        }
        Ok([OPAQUE_TREE_A, OPAQUE_TREE_B]
            .iter()
            .map(|tree| LocalRootEntry {
                path: tree.to_string(),
                label: format!("Grant {}", if *tree == OPAQUE_TREE_A { "one" } else { "two" }),
                kind: "saf_tree".to_string(),
                read_only: false,
            })
            .collect())
    }
    fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
        let parent = self.resolve(tree_uri)?;
        let kids = self.children.lock().unwrap().get(&parent).cloned().unwrap_or_default();
        let mut entries: Vec<FileEntry> = kids.iter().map(|id| self.entry_for(id)).collect::<Result<_, _>>()?;
        // The adapter sorts a listing by display name, which is not the
        // order the provider's ids happen to be stored in.
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }
    fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError> {
        self.entry_for(&self.resolve(uri)?)
    }
    fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
        self.whole_reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id = self.resolve(uri)?;
        if self.unreadable.lock().unwrap().contains(&id) {
            return Err(PlatformError::Unsupported(format!(
                "The provider refused to open '{uri}'."
            )));
        }
        self.docs
            .lock()
            .unwrap()
            .get(&id)
            .and_then(|doc| doc.bytes.clone())
            .ok_or_else(|| PlatformError::Unsupported(format!("'{uri}' is not a document")))
    }
    /// Answers one chunk without materialising the document, which is what
    /// the real adapter does with `openInputStream` and a skip: the default
    /// implementation buffers the whole file to slice it, and that is the
    /// difference between a copy that fits in memory and one that does not.
    fn read_uri_chunk(&self, uri: &str, offset: u64, length: usize) -> Result<Vec<u8>, PlatformError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        self.largest_chunk.fetch_max(length, std::sync::atomic::Ordering::Relaxed);
        let id = self.resolve(uri)?;
        if self.unreadable.lock().unwrap().contains(&id) {
            return Err(PlatformError::Unsupported(format!(
                "The provider refused to open '{uri}'."
            )));
        }
        let docs = self.docs.lock().unwrap();
        let doc = docs
            .get(&id)
            .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
        let bytes = doc
            .bytes
            .as_ref()
            .ok_or_else(|| PlatformError::Unsupported(format!("'{uri}' is not a document")))?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= bytes.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(length).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }
    fn write_uri_bytes(&self, parent_uri: &str, name: &str, data: &[u8]) -> Result<String, PlatformError> {
        let parent = self.resolve(parent_uri)?;
        // A contested name is the race: the adapter looked, saw nothing, and
        // the provider's create then collided with the other writer's.
        let existing = if self.is_contested(name) {
            None
        } else {
            self.find_child(&parent, name)
        };
        if let Some(id) = existing {
            let is_folder = {
                let mut docs = self.docs.lock().unwrap();
                let doc = docs
                    .get_mut(&id)
                    .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
                if doc.bytes.is_none() {
                    true
                } else {
                    // Replacing a document keeps its id and its display name.
                    doc.bytes = Some(data.to_vec());
                    false
                }
            };
            if is_folder {
                return Err(PlatformError::Unsupported(format!(
                    "a folder already has that name: {name}"
                )));
            }
        } else {
            self.create(&parent, name, Some(data.to_vec()));
        }
        // The adapter returns the app's own parent-relative URI, not the
        // provider's flattened document id, so that the chunk appends that
        // follow resolve through the same parent. What it therefore reports
        // is the name that was asked for, whether or not the provider used
        // it - see `a_concurrent_creator_takes_the_name…`.
        Ok(Self::name_uri(parent_uri, name))
    }
    fn begin_write_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        // Opening a granted document for writing truncates it, which is what
        // the provider's "wt" output stream does.
        self.write_uri_bytes(parent_uri, name, &[])
    }
    fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
        let id = self.resolve(uri)?;
        if self.unreadable.lock().unwrap().contains(&id) {
            return Err(PlatformError::Unsupported(format!(
                "The provider refused to write '{uri}'."
            )));
        }
        let mut docs = self.docs.lock().unwrap();
        let doc = docs
            .get_mut(&id)
            .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
        let bytes = doc
            .bytes
            .as_mut()
            .ok_or_else(|| PlatformError::Unsupported("cannot append to a folder".to_string()))?;
        bytes.extend_from_slice(data);
        Ok(())
    }
    fn supports_chunked_write(&self) -> bool {
        true
    }
    fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        let parent = self.resolve(parent_uri)?;
        let existing = self.find_child(&parent, name);
        if let Some(id) = existing {
            let is_file = {
                self.docs.lock().unwrap().get(&id).map(|doc| doc.bytes.is_some()).unwrap_or(false)
            };
            if is_file {
                return Err(PlatformError::Unsupported(format!(
                    "an item already has that name: {name}"
                )));
            }
        } else {
            self.create(&parent, name, None);
        }
        // As with a write: the adapter keeps the structured parent chain so
        // nested operations below this folder still resolve.
        Ok(Self::name_uri(parent_uri, name))
    }
    fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
        let id = self.resolve(uri)?;
        let mut children = self.children.lock().unwrap();
        for kids in children.values_mut() {
            kids.retain(|kid| *kid != id);
        }
        // Drop the document and everything below it.
        let mut pending = vec![id];
        let mut doomed: Vec<String> = Vec::new();
        while let Some(current) = pending.pop() {
            if let Some(kids) = children.remove(&current) {
                pending.extend(kids);
            }
            doomed.push(current);
        }
        let mut docs = self.docs.lock().unwrap();
        for gone in &doomed {
            docs.remove(gone);
        }
        Ok(())
    }
    fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
        let id = self.resolve(uri)?;
        self.docs.lock().unwrap().get_mut(&id).unwrap().display_name = new_name.to_string();
        // `DocumentsContract.renameDocument` answers with the provider's own
        // tree-based URI for the renamed document, and a provider is free to
        // give it a new id: shared storage does, because there the id *is*
        // the path. This one keeps its id, which no caller may assume
        // either way. Nothing above the bridge uses the answer - `saf_rename`
        // discards it - because the app's next URI for this document is the
        // one it builds from the new display name.
        Ok(self.uri_for(uri, &id))
    }
}

/// The display names a listing reports, in the order the adapter sorted
/// them. Ids never appear here, which is the whole point: nothing above the
/// bridge can build one.
fn names(fs: &NativeLocalFs, uri: &str) -> Vec<String> {
    fs.list_dir(uri).unwrap().iter().map(|entry| entry.name.clone()).collect()
}

/// A provider whose ids are opaque still has to be usable through the
/// name-based URIs the application builds, and every user-facing message has
/// to name the document the provider reported rather than an id.
#[test]
fn an_opaque_provider_resolves_names_and_ids_and_never_leaks_its_ids_into_messages() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());

    // What a listing gives the application to hold: a URI built from the
    // display name, because a listing reports names and never ids.
    let by_name = bridge.seed_file(OPAQUE_TREE_A, "budget.xlsx", b"spreadsheet");
    assert_eq!(by_name, ProviderSaf::name_uri(OPAQUE_TREE_A, "budget.xlsx"));
    assert_eq!(fs.read_bytes(&by_name).unwrap(), b"spreadsheet");
    assert_eq!(fs.stat(&by_name).unwrap().name, "budget.xlsx");

    // The provider's own handle on the same document carries an id with
    // nothing of the name in it, and it resolves too - a direct child's id
    // is listed under the grant, which is the shared-storage shape winning.
    let by_id = bridge.id_uri(&by_name);
    assert!(by_id.contains("/document/"), "{by_id}");
    assert!(!by_id.contains("budget"), "{by_id}");
    assert_eq!(fs.read_bytes(&by_id).unwrap(), b"spreadsheet");

    // A nested document is reachable the same way a listing reaches it: one
    // name segment per level, each resolved against that folder's children.
    let folder = bridge.seed_folder(OPAQUE_TREE_A, "2026");
    let nested = bridge.seed_file(&folder, "january.pdf", b"report");
    assert_eq!(fs.read_bytes(&nested).unwrap(), b"report");
    let listed = fs.list_dir(&folder).unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "january.pdf");

    // Its id does not resolve. The walk is parent by parent, so a
    // descendant's opaque id is not a child of the grant and the adapter
    // refuses it: that refusal is what keeps a URI from jumping the pane
    // boundary, and it is why nothing above the bridge can hold an id URI
    // for a nested document at all.
    let nested_id = bridge.id_uri(&nested);
    assert!(!nested_id.contains("2026"), "an opaque id spells no chain: {nested_id}");
    assert!(
        fs.stat(&nested_id).is_err(),
        "a descendant's id is not a child of the grant: {nested_id}"
    );

    // Every message about an over-cap document names the display name, and
    // falls back to the decoded URI leaf only when the provider gave none.
    bridge.set_reported_size(&by_name, MAX_SAF_DOCUMENT_BYTES + 1);
    let info = fs.stat(&by_name).unwrap();
    let refusal = saf_document_too_large(&saf_display_name(&info.name, &by_name), info.size);
    assert!(refusal.contains("budget.xlsx"), "{refusal}");
    assert!(!refusal.contains("/document/"), "a refusal must not quote an id: {refusal}");
    let nameless = saf_display_name("", &by_id);
    assert_eq!(nameless, by_id.rsplit('/').next().unwrap(), "the fallback is the decoded leaf");
    // A name the provider tainted with a control character is not usable in
    // a message either: it reaches a dialog or a log line, and nothing
    // obliges a provider to keep either printable. The decoded URI leaf
    // stands in for it, and the parser has already refused any leaf that
    // carries a control character of its own.
    assert_eq!(saf_display_name("budget\u{7}.xlsx", &by_name), "budget.xlsx");
}

/// A grant withdrawn mid-operation has to fail closed on every call. The
/// dangerous answer is not an error but an empty listing or a zero size: a
/// synchronizer reading either one concludes the user emptied the folder,
/// and a mirror run deletes the other side to match.
#[test]
fn a_revoked_grant_fails_closed_on_every_operation_instead_of_reporting_an_empty_folder() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    bridge.seed_file(OPAQUE_TREE_A, "keep.txt", b"still here");
    let file = ProviderSaf::name_uri(OPAQUE_TREE_A, "keep.txt");
    let folder = ProviderSaf::name_uri(OPAQUE_TREE_A, "anything");
    let stage = std::env::temp_dir().join(format!(
        "sshboss-revoked-stage-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&stage);

    assert_eq!(
        fs.list_roots().unwrap().iter().filter(|root| root.kind == "saf_tree").count(),
        2,
        "both grants are offered as local roots"
    );
    assert!(fs.stat(&file).is_ok());

    bridge.revoke();

    // The grants are gone from the roots the app offers.
    assert!(
        !fs.list_roots().unwrap().iter().any(|root| root.kind == "saf_tree"),
        "a revoked tree must not still be offered as a local root"
    );
    // And nothing answers as if the folder were merely empty.
    let listing = fs.list_dir(OPAQUE_TREE_A).unwrap_err().to_string();
    assert!(listing.contains("taken away"), "{listing}");
    let across = ProviderSaf::name_uri(OPAQUE_TREE_B, "copy.txt");
    for attempt in [
        fs.stat(&file).map(|_| ()),
        fs.read_bytes(&file).map(|_| ()),
        fs.write_bytes_atomic(&file, b"replacement").map(|_| ()),
        fs.mkdir_all(&folder).map(|_| ()),
        fs.remove_file(&file),
        fs.remove_dir_all(&folder),
        fs.rename(&file, "moved.txt"),
        fs.copy_streamed(&file, &across).map(|_| ()),
        fs.stage_to_file(&file, &stage).map(|_| ()),
        fs.publish_from_file(&stage, &across).map(|_| ()),
    ] {
        let error = attempt.unwrap_err().to_string();
        assert!(error.contains("taken away"), "a revoked grant must say so: {error}");
    }
    // The document was never touched, and staging it left no bytes behind.
    assert_eq!(bridge.stored("keep.txt").as_deref(), Some(b"still here".as_slice()));
    assert_eq!(bridge.child_count(OPAQUE_TREE_B), 0, "nothing was created in the other grant");
    assert_eq!(
        std::fs::metadata(&stage).map(|meta| meta.len()).unwrap_or(0),
        0,
        "a refused stage is empty, not a short read published as a whole file"
    );
    let _ = std::fs::remove_file(&stage);
}

/// A provider may list a document and then refuse to open it. The refusal
/// has to reach the caller as an error: a short read published as a complete
/// file is worse than no file.
#[test]
fn a_document_that_is_listed_and_then_refused_fails_the_whole_read() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let payload: Vec<u8> = (0..android::SAF_CHUNK_BYTES * 2).map(|index| (index % 251) as u8).collect();
    bridge.seed_file(OPAQUE_TREE_A, "large.bin", &payload);
    let source = ProviderSaf::name_uri(OPAQUE_TREE_A, "large.bin");
    assert_eq!(fs.list_dir(OPAQUE_TREE_A).unwrap()[0].name, "large.bin");
    assert_eq!(fs.stat(&source).unwrap().size, payload.len() as u64);

    bridge.mark_unreadable(&source);
    let error = fs.read_bytes(&source).unwrap_err().to_string();
    assert!(error.contains("refused to open"), "{error}");

    // A copy through the same refusal creates nothing at the destination,
    // in this grant or the other one.
    let dest = ProviderSaf::name_uri(OPAQUE_TREE_B, "large.bin");
    let copy = fs.copy_streamed(&source, &dest).unwrap_err().to_string();
    assert!(copy.contains("refused to open"), "{copy}");
    assert!(fs.stat(&dest).is_err(), "a failed copy must not create a destination document");
    assert_eq!(bridge.child_count(OPAQUE_TREE_B), 0, "the other grant stays empty");
}

/// The ordering that protects a destination: a SAF write truncates the
/// document it opens, so a source that turns out to be unreadable has to fail
/// *before* the destination is created. Otherwise a failed copy leaves an
/// empty document where the previous one was, which reads to the user as a
/// copy that destroyed their file.
#[test]
fn a_copy_whose_source_cannot_be_read_leaves_the_destination_it_was_going_to_replace() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    bridge.seed_file(OPAQUE_TREE_A, "source.bin", b"fresh bytes");
    let source = ProviderSaf::name_uri(OPAQUE_TREE_A, "source.bin");
    let dest = ProviderSaf::name_uri(OPAQUE_TREE_A, "previous.bin");
    bridge.seed_file(OPAQUE_TREE_A, "previous.bin", b"what the user already had");

    bridge.mark_unreadable(&source);
    let error = fs.copy_streamed(&source, &dest).unwrap_err().to_string();
    assert!(error.contains("refused to open"), "{error}");
    assert_eq!(
        bridge.bytes_of(&dest).as_deref(),
        Some(b"what the user already had".as_slice()),
        "the destination keeps its bytes when the source cannot be read"
    );

    // The same ordering holds for publishing a staged download: a stage that
    // vanished must not truncate the document it was meant to fill.
    let staged = std::env::temp_dir().join(format!(
        "sshboss-missing-stage-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&staged);
    let publish = fs.publish_from_file(&staged, &dest).unwrap_err();
    assert!(matches!(&publish, PlatformError::Io(_)), "{publish}");
    assert_eq!(
        bridge.bytes_of(&dest).as_deref(),
        Some(b"what the user already had".as_slice()),
        "a missing stage must not empty the destination document"
    );

    // And a stage that is readable still publishes whole, so the reordering
    // did not turn the streamed path into a one-chunk copy.
    let real = std::env::temp_dir().join(format!(
        "sshboss-real-stage-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let payload: Vec<u8> = (0..android::SAF_CHUNK_BYTES * 2 + 4096).map(|index| (index % 199) as u8).collect();
    std::fs::write(&real, &payload).unwrap();
    let fresh = ProviderSaf::name_uri(OPAQUE_TREE_B, "published.bin");
    assert_eq!(fs.publish_from_file(&real, &fresh).unwrap(), payload.len() as u64);
    assert_eq!(bridge.bytes_of(&fresh).unwrap(), payload);
    let _ = std::fs::remove_file(&real);
}

/// The other side of the same ordering: once the destination *is* opened,
/// nothing protects it. The provider's output stream truncates on open and
/// there is no rollback, so a write that fails part way through leaves a
/// document holding neither the bytes it had nor the bytes it was being
/// given. Reading the source first narrows that window to the write itself;
/// it cannot close it, which is why granted-folder publication is documented
/// as not atomic rather than as a staged replacement.
#[test]
fn a_write_that_fails_after_the_destination_is_opened_leaves_it_holding_neither_version() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let dest = bridge.seed_file(OPAQUE_TREE_A, "target.bin", b"the bytes the user had");
    let stage = std::env::temp_dir().join(format!(
        "sshboss-interrupted-publish-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let payload: Vec<u8> = (0..android::SAF_CHUNK_BYTES + 4096).map(|index| (index % 211) as u8).collect();
    std::fs::write(&stage, &payload).unwrap();

    // The provider accepts the create and then refuses its own stream, as
    // one that runs out of space or loses access mid-write does.
    bridge.mark_unreadable(&dest);
    let error = fs.publish_from_file(&stage, &dest).unwrap_err().to_string();
    assert!(error.contains("refused to write"), "{error}");
    assert_eq!(
        bridge.stored("target.bin").as_deref(),
        Some(b"".as_slice()),
        "the document was truncated when it was opened and nothing rolled it back"
    );
    // The folder still lists the document afterwards, at the size the
    // truncation left it: what the user sees is an empty file with the name
    // of the file they had, and the error is the only thing that says why.
    let listed = fs.list_dir(OPAQUE_TREE_A).unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "target.bin");
    assert_eq!(listed[0].size, 0);
    let _ = std::fs::remove_file(&stage);
}

/// What bounds the heap for a granted-folder transfer is not a measurement
/// of the process but the size of the requests it makes: a streamed path
/// asks the provider for one chunk at a time and never for the whole
/// document. Both halves matter. The default `read_uri_chunk` buffers the
/// entire document in order to slice it, so a bridge that does not override
/// it turns every streamed copy into a whole-file read, and a caller that
/// reaches for `read_uri_bytes` instead does the same directly - which is
/// what a fixture delegating its own chunk override to `read_uri_bytes`
/// did here until the delegation was removed.
#[test]
fn a_streamed_transfer_asks_for_one_chunk_at_a_time_and_never_for_the_whole_document() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let payload: Vec<u8> =
        (0..android::SAF_CHUNK_BYTES * 3 + 17).map(|index| (index % 251) as u8).collect();
    let source = bridge.seed_file(OPAQUE_TREE_A, "large.bin", &payload);
    let stage = std::env::temp_dir().join(format!(
        "sshboss-chunk-bound-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&stage);

    // The three streamed paths: a granted copy across two grants, staging a
    // granted source in a private file, and publishing that file back.
    let across = ProviderSaf::name_uri(OPAQUE_TREE_B, "large.bin");
    assert_eq!(fs.copy_streamed(&source, &across).unwrap(), payload.len() as u64);
    assert_eq!(fs.stage_to_file(&source, &stage).unwrap(), payload.len() as u64);
    let published = ProviderSaf::name_uri(OPAQUE_TREE_B, "published.bin");
    assert_eq!(fs.publish_from_file(&stage, &published).unwrap(), payload.len() as u64);

    assert_eq!(
        bridge.whole_reads(),
        0,
        "a streamed path must not read the whole document to move it"
    );
    assert_eq!(
        bridge.largest_chunk(),
        android::SAF_CHUNK_BYTES,
        "one chunk is the most any caller asked the provider for"
    );
    assert_eq!(bridge.bytes_of(&across).unwrap(), payload);
    assert_eq!(bridge.bytes_of(&published).unwrap(), payload);
    let _ = std::fs::remove_file(&stage);
}

/// Metadata a provider does not report stays absent. Inventing a size, a
/// timestamp or an owner would put a claim in the properties dialog and in
/// the synchronizer's comparison criteria that nothing measured.
#[test]
fn metadata_a_provider_does_not_report_is_absent_rather_than_invented() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let by_name = bridge.seed_file(OPAQUE_TREE_A, "notes.txt", b"0123456789A");
    // The same document under the provider's own handle: both have to carry
    // exactly the metadata the provider reports, and no more.
    let by_id = bridge.id_uri(&by_name);

    for uri in [&by_id, &by_name] {
        let info = fs.stat(uri).unwrap();
        assert_eq!(info.name, "notes.txt", "the display name is the provider's");
        assert_eq!(info.size, 11, "a real size is the document's own length");
        assert_eq!(info.mtime, 0, "a provider that reports no date reports none");
        assert!(info.date.is_empty(), "{:?}", info.date);
        assert!(info.permissions.is_empty(), "{:?}", info.permissions);
        assert!(info.owner.is_none() && info.group.is_none());
        assert!(!info.is_symlink && !info.broken_link && !info.is_dir);
    }

    // A size the provider reports wrongly is undetectable without reading the
    // document, so it is the cap check's business and nobody else's: callers
    // judge on the reported size before they spend the memory.
    bridge.set_reported_size(&by_name, MAX_SAF_DOCUMENT_BYTES + 1);
    assert_eq!(fs.stat(&by_name).unwrap().size, MAX_SAF_DOCUMENT_BYTES + 1);
    assert_eq!(bridge.bytes_of(&by_name).unwrap().len(), 11);

    // A timestamp the provider does report is carried unchanged, because the
    // synchronizer's time criteria compares it against the peer's.
    bridge.set_mtime(&by_name, 1_791_875_271);
    assert_eq!(fs.stat(&by_name).unwrap().mtime, 1_791_875_271);

    // A folder reports as one, with no size to misread as a document's.
    let folder = ProviderSaf::name_uri(OPAQUE_TREE_A, "archive");
    fs.mkdir_all(&folder).unwrap();
    let info = fs.stat(&folder).unwrap();
    assert!(info.is_dir && info.size == 0, "{info:?}");
}

/// Two children of one folder may share a display name, which no provider
/// contract forbids. A name then addresses only the first of them, so the
/// second is unreachable by name and a name-based caller silently works on
/// the wrong document. That is a limit to record, not something to paper
/// over with a rename.
#[test]
fn duplicate_display_names_resolve_to_the_first_document_and_the_second_is_unreachable_by_name() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    bridge.seed_file(OPAQUE_TREE_A, "report.pdf", b"the first report");
    bridge.seed_file(OPAQUE_TREE_A, "report.pdf", b"the second report");
    // The ids are the only handles that tell them apart, and a listing - the
    // only place a caller could get an id from - reports names.
    let first = bridge.nth_id_uri(OPAQUE_TREE_A, "report.pdf", 0);
    let second = bridge.nth_id_uri(OPAQUE_TREE_A, "report.pdf", 1);
    assert_ne!(first, second, "the provider gave them different ids");
    let fs = NativeLocalFs::with_saf(bridge.clone());

    let by_name = ProviderSaf::name_uri(OPAQUE_TREE_A, "report.pdf");
    assert_eq!(
        fs.read_bytes(&by_name).unwrap(),
        b"the first report",
        "a name resolves to the first matching child, like the adapter's findChild"
    );
    // The id is the only handle on the second one, and an id is only
    // reachable from a listing - which reports names, not ids.
    assert_eq!(fs.read_bytes(&second).unwrap(), b"the second report");
    assert_eq!(
        names(&fs, OPAQUE_TREE_A),
        vec!["report.pdf".to_string(), "report.pdf".to_string()],
        "a listing cannot tell them apart either"
    );
    // Writing by name replaces the first and leaves the second alone: what
    // the user sees is a save that did not save the file they meant.
    fs.write_bytes_atomic(&by_name, b"replacement").unwrap();
    assert_eq!(bridge.bytes_of(&first).as_deref(), Some(b"replacement".as_slice()));
    assert_eq!(bridge.bytes_of(&second).as_deref(), Some(b"the second report".as_slice()));
}

/// A create whose name a concurrent writer took between the adapter's lookup
/// and the provider's create is stored under a display name nobody asked for,
/// while the adapter reports the name it requested. The caller therefore
/// believes it wrote the document it named, and reading that name back hands
/// it the other writer's bytes. This pins the divergence as the known
/// outcome: nothing in SAF lets Rust detect it, which is why granted-folder
/// publication is documented as neither atomic nor exactly once.
#[test]
fn a_concurrent_creator_takes_the_name_and_the_requested_uri_then_reads_the_other_writers_document() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    // The other writer's document, created after our last listing.
    bridge.seed_file(OPAQUE_TREE_A, "fresh.dat", b"what the other writer stored");
    bridge.contest_name("fresh.dat");
    let by_name = ProviderSaf::name_uri(OPAQUE_TREE_A, "fresh.dat");

    // The adapter's lookup missed it, so the provider renamed ours - and a
    // create still reports the name that was asked for, because the URI it
    // hands back is the app's own parent-relative one, not the provider's.
    let reported =
        android::SafBridge::write_uri_bytes(&*bridge, OPAQUE_TREE_A, "fresh.dat", b"our bytes")
            .unwrap();
    assert_eq!(reported, by_name, "a create reports the name it was asked for");

    assert_eq!(
        fs.read_bytes(&by_name).unwrap(),
        b"what the other writer stored",
        "the name the caller wrote to now resolves to the other writer's document"
    );
    assert_eq!(bridge.stored("fresh.dat (1)").as_deref(), Some(b"our bytes".as_slice()));
    assert_eq!(
        names(&fs, OPAQUE_TREE_A),
        vec!["fresh.dat".to_string(), "fresh.dat (1)".to_string()],
        "both documents are visible, and only one of them is ours"
    );

    // The streamed path a download takes makes the divergence worse. The
    // adapter returns the app's name URI from `begin_write_uri` so that the
    // appends that follow resolve through the same parent, and each of them
    // therefore resolves the contested name afresh: the chunks land in the
    // other writer's document, while the one the provider created for this
    // publication keeps the empty bytes `begin_write_uri` truncated it to.
    let stage = std::env::temp_dir().join(format!(
        "sshboss-contested-stage-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&stage, b"published bytes").unwrap();
    assert_eq!(fs.publish_from_file(&stage, &by_name).unwrap(), 15);
    assert_eq!(
        bridge.stored("fresh.dat").as_deref(),
        Some(b"what the other writer storedpublished bytes".as_slice()),
        "the appends resolved the contested name to the other writer's document"
    );
    assert_eq!(
        bridge.stored("fresh.dat (1)").as_deref(),
        Some(b"our bytes".as_slice()),
        "the earlier write is untouched: it is a different document again"
    );
    assert_eq!(
        bridge.stored("fresh.dat (2)").as_deref(),
        Some(b"".as_slice()),
        "the document this publication created is the one that stayed empty"
    );
    assert_eq!(
        names(&fs, OPAQUE_TREE_A),
        vec![
            "fresh.dat".to_string(),
            "fresh.dat (1)".to_string(),
            "fresh.dat (2)".to_string()
        ],
        "three documents are visible and nothing above the bridge can say which one was written"
    );
    let _ = std::fs::remove_file(&stage);
}

/// A provider chooses its own document ids, and nothing says they have to
/// look like anything. An id that spells a path, a query or a percent escape
/// is legal, so what has to hold is that it stays *one* document: the adapter
/// escapes it into a single segment, it resolves to itself and to nothing
/// else, and one decode is exactly what it takes to get it back. A display
/// name is escaped the same way, which is what makes a name that spells a
/// traversal a refusal rather than an address above the grant.
#[test]
fn an_id_that_spells_a_path_a_query_or_a_percent_is_still_one_document() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let hostile = [
        ("primary:Download/secret.txt", "spelled-path.pdf", &b"the path-shaped id"[..]),
        ("doc?version=2#fragment", "spelled-query.pdf", &b"the query-shaped id"[..]),
        ("100%25", "spelled-percent.pdf", &b"the percent-shaped id"[..]),
    ];
    for (id, name, bytes) in hostile {
        bridge.seed_with_id(OPAQUE_TREE_A, id, name, Some(bytes.to_vec()));
    }

    // A listing reports display names. None of the ids is visible in it, and
    // none of them leaked into a segment boundary: sorted by name.
    assert_eq!(
        names(&fs, OPAQUE_TREE_A),
        vec![
            "spelled-path.pdf".to_string(),
            "spelled-percent.pdf".to_string(),
            "spelled-query.pdf".to_string()
        ]
    );

    for (id, name, bytes) in hostile {
        let provider_uri = bridge.uri_for(OPAQUE_TREE_A, id);
        let parsed = parse_saf_document_uri(&provider_uri).unwrap_or_else(|error| {
            panic!("the provider's own URI for '{id}' is refused: {error}")
        });
        assert_eq!(parsed.tree_uri(), OPAQUE_TREE_A, "id {id}");
        assert_eq!(
            parsed.documents.len(),
            1,
            "an id is one segment, not a chain: {provider_uri}"
        );
        assert_eq!(percent_decode_saf(parsed.documents[0]), id, "one decode returns the id");
        assert_eq!(fs.read_bytes(&provider_uri).unwrap(), bytes, "id {id}");
        assert_eq!(
            fs.read_bytes(&ProviderSaf::name_uri(OPAQUE_TREE_A, name)).unwrap(),
            bytes,
            "the name URI the application builds reaches the same document"
        );
    }

    // One decode is what an id means, and the id space is not closed under
    // re-escaping: decoding the percent-shaped id twice names a document the
    // provider does not have, so the read fails instead of finding a sibling.
    let twice = percent_decode_saf("100%25");
    assert_eq!(twice, "100%");
    assert!(fs
        .read_bytes(&ProviderSaf::name_uri(OPAQUE_TREE_A, &twice))
        .is_err());

    // The same escaping is what keeps a hostile *name* inside the grant.
    let before = bridge.child_count(OPAQUE_TREE_A);
    let escape = ProviderSaf::name_uri(OPAQUE_TREE_A, "../escape.pdf");
    assert!(parse_saf_document_uri(&escape).is_err(), "{escape} parsed");
    assert!(fs.write_bytes_atomic(&escape, b"above the grant").is_err());
    assert!(fs.read_bytes(&escape).is_err());
    assert!(fs.remove_file(&escape).is_err());
    assert_eq!(bridge.child_count(OPAQUE_TREE_A), before, "nothing was created");
    assert_eq!(
        bridge.stored("spelled-path.pdf").as_deref(),
        Some(b"the path-shaped id".as_slice())
    );
}

/// A URI carrying a raw character the parser refuses - a question mark, a
/// fragment, a NUL, a control character - is not a document URI, and none of
/// them can be repaired into one. The answer has to be a refusal on every
/// operation rather than a guess: nothing is read, nothing is written, and
/// no document appears anywhere in the grant.
#[test]
fn a_uri_carrying_a_raw_character_the_parser_refuses_changes_nothing() {
    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    let seeded = bridge.seed_file(OPAQUE_TREE_A, "keep.pdf", b"original");
    let provider_uri = bridge.id_uri(&seeded);
    let name_uri = ProviderSaf::name_uri(OPAQUE_TREE_A, "keep.pdf");

    for raw in ["?", "#", "\0", "\u{7}"] {
        // Appended to a URI that was valid, and concatenated by a caller
        // that built a document URI without escaping the name.
        let unescaped = format!("{OPAQUE_TREE_A}/document/new{raw}name.pdf");
        for uri in [format!("{provider_uri}{raw}"), format!("{name_uri}{raw}"), unescaped] {
            assert!(parse_saf_document_uri(&uri).is_err(), "{uri:?} parsed");
            assert!(fs.read_bytes(&uri).is_err(), "read {uri:?}");
            assert!(fs.write_bytes_atomic(&uri, b"replacement").is_err(), "write {uri:?}");
            assert!(fs.remove_file(&uri).is_err(), "remove {uri:?}");
            assert!(fs.stat(&uri).is_err(), "stat {uri:?}");
            assert!(fs.list_dir(&uri).is_err(), "list {uri:?}");
        }
    }

    assert_eq!(
        bridge.stored("keep.pdf").as_deref(),
        Some(b"original".as_slice()),
        "the document no malformed URI addressed is untouched"
    );
    assert_eq!(names(&fs, OPAQUE_TREE_A), vec!["keep.pdf".to_string()]);
    assert_eq!(bridge.child_count(OPAQUE_TREE_A), 1);
}

/// Audit 376d5f5, O10: `LocalFs::append_from_file` streams multi-chunk
/// appends onto an existing granted document (by name or opaque provider
/// id) without truncating or whole-file reading, creates a missing
/// document via `begin_write_uri` + `append_uri_chunk`, enforces the
/// combined `MAX_SAF_DOCUMENT_BYTES` cap naming the display name, and
/// fails closed on folders, unreadable documents, revoked grants and
/// non-chunked bridges.
#[test]
fn saf_chunked_append_streams_onto_existing_and_creates_missing_without_whole_reads() {
    use std::sync::atomic::Ordering;

    let tmp = std::env::temp_dir().join(format!("sshboss-saf-append-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let bridge = std::sync::Arc::new(ProviderSaf::new());
    let fs = NativeLocalFs::with_saf(bridge.clone());
    assert!(fs.supports_saf_append());

    // 1. Multi-chunk append (> SAF_CHUNK_BYTES) onto an existing opaque-id
    // document preserves the prefix and performs zero whole-document reads.
    let seeded_id = bridge.seed_file(OPAQUE_TREE_A, "log.bin", b"HEAD:");
    let opaque_uri = bridge.id_uri(&seeded_id);
    let tail_len = android::SAF_CHUNK_BYTES + 1024;
    let tail: Vec<u8> = (0..tail_len).map(|i| (i % 251) as u8).collect();
    let stage = tmp.join("tail.stage");
    std::fs::write(&stage, &tail).unwrap();

    let written = fs.append_from_file(&stage, &opaque_uri).unwrap();
    assert_eq!(written, tail_len as u64);
    assert_eq!(bridge.whole_reads.load(Ordering::Relaxed), 0);
    let stored = bridge.stored("log.bin").expect("stored log.bin");
    assert_eq!(stored.len(), 5 + tail_len);
    assert_eq!(&stored[..5], b"HEAD:");
    assert_eq!(&stored[5..], tail.as_slice());

    // 2. Appending to a document name that does not exist yet creates it
    // cleanly when the parent grant is valid.
    let small_stage = tmp.join("created.stage");
    std::fs::write(&small_stage, b"first-chunk").unwrap();
    let fresh_uri = ProviderSaf::name_uri(OPAQUE_TREE_A, "created.txt");
    assert_eq!(fs.append_from_file(&small_stage, &fresh_uri).unwrap(), 11);
    assert_eq!(
        bridge.stored("created.txt").as_deref(),
        Some(b"first-chunk".as_slice())
    );

    // 3. Combined size exceeding MAX_SAF_DOCUMENT_BYTES refuses naming the
    // provider's display name (not the opaque id) and keeps existing bytes.
    let near_cap_id = bridge.seed_file(OPAQUE_TREE_A, "journal.log", b"keep-me");
    let near_cap_uri = bridge.id_uri(&near_cap_id);
    bridge.set_reported_size(&near_cap_uri, MAX_SAF_DOCUMENT_BYTES - 4);
    let err = fs
        .append_from_file(&small_stage, &near_cap_uri)
        .unwrap_err()
        .to_string();
    assert!(err.contains("journal.log"), "refusal must name display_name: {err}");
    assert!(!err.contains(&near_cap_id), "refusal must not expose opaque id: {err}");
    assert!(err.contains("larger than a granted folder can carry"), "{err}");
    assert_eq!(
        bridge.stored("journal.log").as_deref(),
        Some(b"keep-me".as_slice()),
        "an over-cap append leaves the existing document untouched"
    );

    // 4. Appending to a folder or an unreadable document fails closed
    // without truncating existing bytes.
    let folder_uri = fs.mkdir_all(&ProviderSaf::name_uri(OPAQUE_TREE_A, "subdir"));
    assert!(folder_uri.is_ok());
    assert!(fs
        .append_from_file(&small_stage, &ProviderSaf::name_uri(OPAQUE_TREE_A, "subdir"))
        .is_err());

    bridge.mark_unreadable(&fresh_uri);
    let unreadable_err = fs
        .append_from_file(&small_stage, &fresh_uri)
        .unwrap_err()
        .to_string();
    assert!(unreadable_err.contains("refused to write"), "{unreadable_err}");
    assert_eq!(
        bridge.stored("created.txt").as_deref(),
        Some(b"first-chunk".as_slice()),
        "a refused append never truncates the existing document"
    );

    // 5. A revoked grant fails closed rather than treating the parent as
    // empty and attempting creation.
    bridge.revoke();
    let revoked_err = fs
        .append_from_file(&small_stage, &ProviderSaf::name_uri(OPAQUE_TREE_A, "after-revoke.txt"))
        .unwrap_err()
        .to_string();
    assert!(
        revoked_err.contains("was taken away") || revoked_err.contains("No grant"),
        "{revoked_err}"
    );

    // 6. A bridge without chunked write support fails closed.
    struct NonChunkedSaf;
    impl android::SafBridge for NonChunkedSaf {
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
    let non_chunked = NativeLocalFs::with_saf(std::sync::Arc::new(NonChunkedSaf));
    assert!(!non_chunked.supports_saf_append());
    let unsupported = non_chunked
        .append_from_file(
            &small_stage,
            "content://com.android.externalstorage.documents/tree/primary%3ADocuments/document/a.txt",
        )
        .unwrap_err()
        .to_string();
    assert!(unsupported.contains("Chunked SAF append is not implemented"), "{unsupported}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn automation_send_raw_enforces_method_path_and_size_guards_before_opening_a_socket() {
    let missing = std::env::temp_dir().join(format!(
        "sshboss-automation-guards-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let path_err = automation_send_raw(&missing, "GET", "/etc/passwd", None).unwrap_err();
    assert!(
        path_err
            .to_string()
            .contains("Automation requests address the local API only (/api/...)."),
        "{path_err}"
    );
    let method_err = automation_send_raw(&missing, "DELETE", "/api/status", None).unwrap_err();
    assert!(
        method_err
            .to_string()
            .contains("An automation request must use GET or POST."),
        "{method_err}"
    );
    let big_body = format!("\"{}\"", "x".repeat(AUTOMATION_MAX_REQUEST));
    let size_err =
        automation_send_raw(&missing, "POST", "/api/status", Some(&big_body)).unwrap_err();
    assert!(
        size_err
            .to_string()
            .contains("An automation request must be 1 MiB or smaller."),
        "{size_err}"
    );

    let root = std::env::temp_dir().join(format!(
        "sshboss-automation-send-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = seen.clone();
    let server = SingleInstanceServer::start_with_automation(
        &root,
        |_url| true,
        move |envelope| {
            captured.lock().unwrap().push(envelope.to_string());
            (200, r#"{"status":200,"payload":{"success":true}}"#.to_string())
        },
    )
    .unwrap();
    let (status, payload) = automation_send_raw(&root, "get", "/api/status", None).unwrap();
    assert_eq!(status, 200);
    assert_eq!(payload, r#"{"status":200,"payload":{"success":true}}"#);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![r#"{"method":"GET","path":"/api/status","body":null}"#.to_string()]
    );
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}

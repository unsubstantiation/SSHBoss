//! Unit tests for `QueueManager`, retry eligibility, XML log reporting, and local/newer-only safety.

#[cfg(test)]
mod xml_log_reporting {
    use super::super::*;

    /// A queue task writes through the same shared logger a GUI operation does,
    /// so a record it cannot write has to be as visible as one a GUI operation
    /// cannot write: the queue keeps the reason and hands it over exactly once.
    #[test]
    fn a_queue_record_that_cannot_be_written_is_kept_for_the_service_to_report() {
        let tmp = tempfile::tempdir().unwrap();
        // A parent that is a regular file: the log directory cannot be created,
        // so every record the task writes is dropped.
        std::fs::write(tmp.path().join("blocker"), b"not a directory").unwrap();
        let queue = QueueManager::new(
            tokio::sync::broadcast::channel(4).0,
            Arc::new(sshboss_platform::NativeLocalFs::new()),
        );
        let broken = tmp.path().join("blocker").join("actions.xml");
        queue.set_xml_log_path(Some(broken.clone()));
        assert!(queue.take_xml_log_failure().is_none());
        let mut logger = queue.open_task_logger();
        logger.record_mkdir("/somewhere", Ok(()));
        let reason = logger.write_failure().expect("the logger keeps the reason");
        queue.note_xml_log_failure(&reason);
        let (path, reported) = queue
            .take_xml_log_failure()
            .expect("the queue hands the reason to the service");
        assert_eq!(path, broken);
        assert!(reported.contains("Cannot create XML log directory"), "{reported}");
        assert!(queue.take_xml_log_failure().is_none(), "a reason is handed over once");
    }
}

#[cfg(test)]
mod retry_eligibility_tests {
    use super::super::*;

    #[test]
    fn retry_requires_failed_or_cancelled_status_and_untouched_cleanup() {
        for status in ["queued", "running", "completed", "failed", "cancelled", "unknown"] {
            for cleanup in [false, true] {
                assert_eq!(transfer_retryable(status, cleanup, None),
                    matches!(status, "failed" | "cancelled") && !cleanup, "{status}/{cleanup}");
                let expected = if !matches!(status, "failed" | "cancelled") {
                    Some("task_not_failed_or_cancelled")
                } else if cleanup { Some("cleanup_started") } else { None };
                assert_eq!(transfer_retry_blocked_reason(status, cleanup, None), expected);
            }
        }
    }

    #[test]
    fn owned_staging_must_still_exist_and_cleanup_cannot_be_reversed() {
        let temp = tempfile::tempdir().unwrap();
        let stage = temp.path().join("stage");
        assert!(!transfer_retryable("failed", false, Some(&stage)));
        assert_eq!(transfer_retry_blocked_reason("failed", false, Some(&stage)), Some("staging_unavailable"));
        assert_eq!(transfer_retry_blocked_reason("failed", true, Some(&stage)), Some("cleanup_started"));
        std::fs::write(&stage, b"staged bytes").unwrap();
        assert!(transfer_retryable("failed", false, Some(&stage)));
        assert!(transfer_retryable("cancelled", false, Some(&stage)));
        assert!(!transfer_retryable("failed", true, Some(&stage)));
        std::fs::remove_file(&stage).unwrap();
        assert!(!transfer_retryable("failed", false, Some(&stage)));
    }

    #[test]
    fn queue_snapshot_reports_the_same_lifecycle_eligibility() {
        let mut task = QueuedTransferTask {
            id: 1, tab_id: None, direction: "local".into(), label: "fixture".into(),
            source: "source".into(), destination: "target".into(), status: "queued".into(),
            bytes_done: 0, bytes_total: 0, speed_bps: 0, error: None,
            cleanup_started: false, cleanup_stage_removed: false, cleanup_done: false,
            cleanup_error: None, cancel_flag: Arc::new(AtomicBool::new(false)),
            job: QueueJob::LocalCopyOrMove { source: "source".into(), target: "target".into(),
                move_item: false, policy: ConflictPolicy::Ask, flags: TransferFlags::default() },
        };
        for status in ["queued", "running", "completed", "failed", "cancelled"] {
            task.status = status.into();
            assert_eq!(task.as_json()["retryable"], matches!(status, "failed" | "cancelled"));
            let row = task.as_json();
            if matches!(status, "failed" | "cancelled") {
                assert!(row["retry_blocked_reason"].is_null());
            } else {
                assert_eq!(row["retry_blocked_reason"], "task_not_failed_or_cancelled");
            }
        }
        task.cleanup_started = true;
        assert_eq!(task.as_json()["retryable"], false);
        assert_eq!(task.as_json()["retry_blocked_reason"], "cleanup_started");
    }
}

#[cfg(test)]
mod transfer_safety_tests {
    use super::super::*;

    #[test]
    fn staging_cleanup_reports_both_file_and_directory_failures() {
        let path = Path::new("drop-fixture/item");
        let mut removed = false;
        let error = cleanup_staging_path_with(path, &mut removed,
            |_| Err("simulated file failure".into()),
            |_| panic!("must not remove parent after stage failure")).unwrap_err();
        assert!(error.contains("drop-fixture/item") && error.contains("simulated file failure"), "{error}");
        assert!(!removed);
        let error = cleanup_staging_path_with(path, &mut removed,
            |_| Ok(()), |_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated parent failure"))).unwrap_err();
        assert!(removed);
        assert!(error.contains("drop-fixture") && error.contains("simulated parent failure"), "{error}");
        // A directory cleanup retry must not delete a different file that
        // appeared at the former staging pathname after the first attempt.
        cleanup_staging_path_with(path, &mut removed,
            |_| panic!("stage was already removed"), |_| Ok(())).unwrap();
        let mut removed = false;
        cleanup_staging_path_with(path, &mut removed, |_| Ok(()),
            |_| Err(std::io::Error::from(std::io::ErrorKind::DirectoryNotEmpty))).unwrap();
        assert!(removed);
    }

    #[test]
    fn staging_cleanup_distinguishes_missing_from_inaccessible_path() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-directory");
        std::fs::write(&blocker, b"keep").unwrap();
        assert!(remove_path_any(&blocker.join("stage")).is_err());
        assert!(remove_path_any(&dir.path().join("absent")).is_ok());
        assert_eq!(std::fs::read(blocker).unwrap(), b"keep");
    }

    #[test]
    fn staging_cleanup_keeps_shared_batches_and_does_not_redelete_stage() {
        let dir = tempfile::tempdir().unwrap();
        let batch = dir.path().join("drop-shared");
        std::fs::create_dir(&batch).unwrap();
        let first = batch.join("first");
        let second = batch.join("second");
        std::fs::write(&first, b"one").unwrap();
        std::fs::write(&second, b"two").unwrap();
        let mut removed = false;
        cleanup_staging_path(&first, &mut removed).unwrap();
        assert!(!first.exists());
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
        std::fs::write(&first, b"new owner").unwrap();
        cleanup_staging_path(&first, &mut removed).unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), b"new owner");
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
    }

    #[test]
    fn move_source_change_detection_rejects_modified_and_replaced_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source");
        std::fs::write(&path, b"original").unwrap();
        let before = std::fs::symlink_metadata(&path).unwrap();
        assert!(ensure_move_source_unchanged(&path, &before).is_ok());
        std::fs::write(&path, b"changed contents").unwrap();
        assert!(ensure_move_source_unchanged(&path, &before).is_err());
        let before = std::fs::symlink_metadata(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(ensure_move_source_unchanged(&path, &before).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("other", &path).unwrap();
            assert!(ensure_move_source_unchanged(&path, &before).is_err());
        }
    }

    #[test]
    fn sync_failure_reports_partial_work_and_baseline_save_errors() {
        let dir = tempfile::tempdir().unwrap();
        let state = SyncState::default();
        let saved = sync_apply_failure("transfer interrupted", state.save(&dir.path().join("state")));
        assert!(saved.contains("transfer interrupted"));
        assert!(saved.contains("some file operations may have already completed"));
        assert!(!saved.contains("baseline save failed"));
        // A directory at the state path makes atomic replacement fail even
        // under a privileged test runner, without relying on chmod.
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        let failed = sync_apply_failure("Synchronization cancelled.", state.save(&blocked));
        assert!(failed.starts_with("Synchronization baseline save failed"), "{failed}");
        assert!(failed.contains("Synchronization cancelled."));
        assert!(failed.contains("Baseline error:"));
        assert!(failure_requires_attention(&failed));
        assert!(failure_requires_attention("Move incomplete: source remains"));
        assert!(!failure_requires_attention(&saved));
    }

    #[test]
    fn cancellation_preserves_error_and_warns_about_partial_local_work() {
        let job = QueueJob::LocalCopyOrMove {
            source: PathBuf::from("source"), target: PathBuf::from("target"),
            move_item: false, policy: ConflictPolicy::Ask, flags: TransferFlags::default(),
        };
        let message = cancellation_message(&job, "provider failed during publication");
        assert!(message.contains("provider failed during publication"));
        assert!(message.contains("may have left changes"));
        assert!(!cancellation_message(&job, "Cancelled by user.").contains("Details:"));
    }

    #[test]
    fn unfinished_work_includes_queued_tasks_and_worker_cleanup() {
        let queue = QueueManager::new(tokio::sync::broadcast::channel(4).0, Arc::new(sshboss_platform::NativeLocalFs::new()));
        assert!(!queue.has_unfinished_work());
        // This synchronous test has no Tokio runtime, so the task stays queued.
        let id = queue.enqueue(None, "local", "fixture".into(), "source".into(), "target".into(), 0, false,
            QueueJob::LocalCopyOrMove { source: PathBuf::from("source"), target: PathBuf::from("target"), move_item: false, policy: ConflictPolicy::Ask, flags: TransferFlags::default() });
        assert!(queue.has_unfinished_work());
        assert!(queue.cancel(id));
        assert!(!queue.has_unfinished_work());
        queue.inner.lock().unwrap().worker_active = true;
        assert!(queue.has_unfinished_work());
        queue.inner.lock().unwrap().worker_active = false;
        assert!(!queue.has_unfinished_work());
    }

    #[test]
    fn tree_names_cannot_escape_destination() {
        for name in ["", ".", "..", "a/b", "a\\b", "c:d", "bad\nname"] {
            assert!(safe_tree_name(name).is_err(), "accepted {name:?}");
        }
        assert!(safe_tree_name("safe.txt").is_ok());
    }

    #[test]
    fn local_copy_does_not_replace_destination_created_during_copy() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source");
        let target = dir.join("target");
        std::fs::write(&source, vec![42u8; 1024 * 1024]).unwrap();
        let target_for_callback = target.clone();
        let progress = move |_: u64, _: u64| {
            if !target_for_callback.exists() {
                std::fs::write(&target_for_callback, b"concurrent data").unwrap();
            }
        };
        assert!(execute_local_item(&source, &target, false, ConflictPolicy::Ask, &AtomicBool::new(false), &progress).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"concurrent data");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_copy_cancellation_does_not_publish_partial_file() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source");
        let target = dir.join("target");
        std::fs::write(&source, vec![42u8; 1024 * 1024]).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let progress = move |_: u64, _: u64| flag.store(true, Ordering::SeqCst);
        assert!(execute_local_item(&source, &target, false, ConflictPolicy::Ask, &cancel, &progress).is_err());
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::write(&target, b"original").unwrap();
        cancel.store(false, Ordering::SeqCst);
        assert!(execute_local_item(&source, &target, false, ConflictPolicy::Overwrite, &cancel, &progress).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A destination whose existence could not be checked is refused rather than
    /// read as an empty one. The conflict policy, the refusal to write through a
    /// symlink and - for a move - the deletion of the source all sit behind that
    /// stat, so guessing "nothing there" is what turns a read error into lost
    /// data. `ENOTDIR` stands in for the failure because a runner cannot be made
    /// to refuse a permission: a regular file where a directory has to be answers
    /// the same way, and it is not `NotFound`.
    ///
    /// That holds on every platform but Windows, which answers the same shape
    /// with `ERROR_PATH_NOT_FOUND` - a `NotFound` - so the shape cannot reach the
    /// guard there and the Windows arm below provokes it with a name the platform
    /// refuses instead. The Windows arm also records what the shape does on that
    /// platform, because the difference is a blind spot rather than a detail.
    ///
    /// Both copies here run over OS paths, including the `LocalFs` one, which
    /// production only reaches when a side is a `content://` path. That is the
    /// point rather than a shortcut: a granted folder's bridge answers a missing
    /// document and an unreadable one the same way, so no SAF target can be made
    /// to fail this check, and the refusal the `LocalFs` arms now carry is
    /// reachable only from the OS side of them.
    #[test]
    #[cfg(not(windows))]
    fn local_copy_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-unchecked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let target = blocker.join("target.txt");
        let fs = sshboss_platform::NativeLocalFs::new();
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let from = source.to_string_lossy().into_owned();
        let to = target.to_string_lossy().into_owned();
        for policy in [ConflictPolicy::Ask, ConflictPolicy::Overwrite, ConflictPolicy::Skip, ConflictPolicy::Rename] {
            let error = execute_local_item_fs(&fs, &from, &to, false, policy, &cancel, &progress)
                .expect_err("an unchecked destination was read as an empty one");
            assert!(error.contains("Cannot check whether"), "{policy:?}: {error}");
        }
        // The move is the version that costs data on both sides: it refuses
        // before the copy starts, so the source is still there afterwards.
        let move_error = execute_local_item_fs(&fs, &from, &to, true, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("a move replaced a destination it could not check");
        assert!(move_error.contains("Cannot check whether"), "{move_error}");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        // The OS-path copy runs its own checks - `execute_local_item`'s policy
        // gate and then `local_copy_recursive`'s file branch - and both used to
        // read this as an empty destination.
        let plain_error = execute_local_item(&source, &target, false, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("an unchecked destination was read as an empty one");
        assert!(plain_error.contains("Cannot check whether"), "{plain_error}");
        // The preflight the `Ask` policy is supposed to raise a question from
        // cannot invent one either.
        let preflight = check_local_conflicts_and_overlap(&[source.clone()], &blocker, ConflictPolicy::Ask);
        match preflight {
            Err(error) => assert!(error.message.contains("Cannot check whether"), "{}", error.message),
            Ok(()) => panic!("the ask passed with a destination it could not check"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same guarantee on Windows, provoked with a shape Windows can answer.
    ///
    /// A regular file where a directory has to be is `ERROR_PATH_NOT_FOUND`
    /// here, which is `NotFound`, so the arm the other platforms run reads that
    /// destination as an empty one and never reaches the guard. A name the
    /// platform will not accept at all is answered with `ERROR_INVALID_NAME`,
    /// which is not `NotFound`, and that is the failure the guard exists for: a
    /// destination whose existence could not be checked.
    ///
    /// The preflight the other arm ends on cannot be provoked here at all: it
    /// takes a destination directory and derives every name it checks from a
    /// real source file, so on Windows each of its stats answers `NotFound` and
    /// it reports no conflict. That is the same blind spot, and no caller would
    /// notice it either way - `check_local_conflicts_and_overlap` has none
    /// outside this module.
    #[test]
    #[cfg(windows)]
    fn local_copy_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-unchecked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let target = dir.join("target<invalid>.txt");
        let fs = sshboss_platform::NativeLocalFs::new();
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let from = source.to_string_lossy().into_owned();
        let to = target.to_string_lossy().into_owned();
        for policy in [ConflictPolicy::Ask, ConflictPolicy::Overwrite, ConflictPolicy::Skip, ConflictPolicy::Rename] {
            let error = execute_local_item_fs(&fs, &from, &to, false, policy, &cancel, &progress)
                .expect_err("an unchecked destination was read as an empty one");
            assert!(error.contains("Cannot check whether"), "{policy:?}: {error} - a name Windows refuses stopped answering as anything but NotFound, so this arm has to assert that the copy fails instead, and the guard's unreachability belongs in the ledger's queue-destination rows");
        }
        // The move is the version that costs data on both sides: it refuses
        // before the copy starts, so the source is still there afterwards.
        let move_error = execute_local_item_fs(&fs, &from, &to, true, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("a move replaced a destination it could not check");
        assert!(move_error.contains("Cannot check whether"), "{move_error}");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        // The OS-path copy runs its own checks - `execute_local_item`'s policy
        // gate and then `local_copy_recursive`'s file branch - and both used to
        // read this as an empty destination.
        let plain_error = execute_local_item(&source, &target, false, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("an unchecked destination was read as an empty one");
        assert!(plain_error.contains("Cannot check whether"), "{plain_error}");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");

        // The shape the other platforms use, kept here as the blind spot it is
        // on this one. The destination reads as missing, the guard does not
        // fire, and the copy fails on its own instead - today with a raw
        // `Filesystem error: Cannot create a file when that file already exists.
        // (os error 183)` rather than an explanation. What that costs is the
        // reason the user is given, not the data: a copy that fails never
        // reaches the deletion of a move's source. Only that much is asserted,
        // so this arm does not fail if Windows ever starts answering the shape
        // the way the others do.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let under_a_file = blocker.join("target.txt").to_string_lossy().into_owned();
        let blind = execute_local_item_fs(&fs, &from, &under_a_file, false, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("a copy whose destination sits under a regular file succeeded");
        assert!(!blind.is_empty(), "the copy failed without saying why");
        assert!(!blocker.join("target.txt").exists(), "the copy published a file under a regular file");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The refusal above is only honest if a destination that really is missing
    /// still copies. `NotFound` is the answer every one of these checks proceeds
    /// on, and reading it as a failure instead would fail the first copy into
    /// every folder that has nothing in it yet - which on a granted folder is
    /// every copy there ever is, because the bridge cannot tell the two apart.
    /// These run over OS paths for the same reason the refusal above does.
    #[test]
    fn local_copy_still_publishes_to_a_destination_that_is_missing() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let target = dir.join("target.txt");
        let fs = sshboss_platform::NativeLocalFs::new();
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        for policy in [ConflictPolicy::Ask, ConflictPolicy::Overwrite, ConflictPolicy::Skip, ConflictPolicy::Rename] {
            let _ = std::fs::remove_file(&target);
            execute_local_item_fs(&fs, &source.to_string_lossy(), &target.to_string_lossy(),
                false, policy, &cancel, &progress)
                .unwrap_or_else(|error| panic!("{policy:?} refused a destination nothing was in: {error}"));
            assert_eq!(std::fs::read(&target).unwrap(), b"payload", "{policy:?}");
        }
        // The directory branch has a check of its own, and a missing destination
        // there means `mkdir_all` rather than a refusal.
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("nested")).unwrap();
        std::fs::write(tree.join("nested").join("leaf.txt"), b"leaf").unwrap();
        let copied_tree = dir.join("tree-copy");
        execute_local_item_fs(&fs, &tree.to_string_lossy(), &copied_tree.to_string_lossy(),
            false, ConflictPolicy::Ask, &cancel, &progress)
            .unwrap_or_else(|error| panic!("a directory copy refused a destination nothing was in: {error}"));
        assert_eq!(std::fs::read(copied_tree.join("nested").join("leaf.txt")).unwrap(), b"leaf");
        // Same on the OS-path copy, whose checks are a separate set of arms.
        let plain_target = dir.join("plain-target.txt");
        execute_local_item(&source, &plain_target, false, ConflictPolicy::Ask, &cancel, &progress)
            .unwrap_or_else(|error| panic!("an OS-path copy refused a destination nothing was in: {error}"));
        assert_eq!(std::fs::read(&plain_target).unwrap(), b"payload");
        // And its preflight reports no conflict for a destination that is free.
        // The destination is a folder of its own: pointed at the source's own
        // parent it would trip the identical-path refusal before the check ran.
        let dest = dir.join("destination");
        std::fs::create_dir_all(&dest).unwrap();
        check_local_conflicts_and_overlap(&[source.clone()], &dest, ConflictPolicy::Ask)
            .unwrap_or_else(|error| panic!("a free destination was reported as a conflict: {}", error.message));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn filter_excluded_sync_items_preserves_baseline_and_kept_parent_dirs() {
        let mk = |action: SyncAction, rel: &str, is_dir: bool| SyncItem {
            action,
            rel_path: rel.to_string(),
            is_directory: is_dir,
            local_present: true,
            remote_present: true,
            local_size: 10,
            remote_size: 10,
            local_mtime: 100,
            remote_mtime: 100,
            local_mode: 0o644,
            remote_mode: 0o644,
            reason: String::new(),
        };
        let plan = vec![
            mk(SyncAction::None, "same.txt", false),
            mk(SyncAction::Conflict, "clash.txt", false),
            mk(SyncAction::Upload, "docs", true),
            mk(SyncAction::Upload, "docs/ready.txt", false),
            mk(SyncAction::Upload, "docs/draft.txt", false),
            mk(SyncAction::DeleteRemote, "old/keep.txt", false),
            mk(SyncAction::DeleteRemote, "old/remove.txt", false),
            mk(SyncAction::DeleteRemote, "old", true),
        ];
        let excluded: BTreeSet<String> = ["docs/draft.txt", "old/keep.txt"]
            .into_iter()
            .map(String::from)
            .collect();
        let filtered = filter_excluded_sync_items(plan, &excluded);
        let rels: Vec<&str> = filtered.iter().map(|i| i.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec!["same.txt", "clash.txt", "docs", "docs/ready.txt", "old/remove.txt"]
        );

        let dir_excluded: BTreeSet<String> = ["docs"].into_iter().map(String::from).collect();
        let dir_filtered = filter_excluded_sync_items(filtered, &dir_excluded);
        let dir_rels: Vec<&str> = dir_filtered.iter().map(|i| i.rel_path.as_str()).collect();
        assert_eq!(dir_rels, vec!["same.txt", "clash.txt", "old/remove.txt"]);
    }

    fn extended_stat(mtime_secs: i64, is_dir: bool) -> sshboss_platform::gui_os::ExtendedLocalStat {
        sshboss_platform::gui_os::ExtendedLocalStat {
            size: 12,
            mtime_secs,
            mtime_ns: mtime_secs as i128 * 1_000_000_000,
            is_dir,
            is_symlink: false,
            broken_link: false,
            permissions: "-rw-r--r--".to_string(),
            mode: 0o644,
            owner: "1000".to_string(),
            group: "1000".to_string(),
            link_target: None,
            date: String::new(),
        }
    }

    fn remote_entry(mtime: i64, is_dir: bool) -> sshboss_types::FileEntry {
        sshboss_types::FileEntry {
            name: "notes.txt".to_string(),
            size: 12,
            is_dir,
            is_symlink: false,
            broken_link: false,
            date: String::new(),
            mtime,
            permissions: "-rw-r--r--".to_string(),
            owner: None,
            group: None,
        }
    }

    fn unreadable_local() -> Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError> {
        Err(sshboss_platform::PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "simulated refusal",
        )))
    }

    fn missing_local() -> Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError> {
        Err(sshboss_platform::PlatformError::Io(std::io::Error::from(
            std::io::ErrorKind::NotFound,
        )))
    }

    /// "Only if newer" wrapped both of its timestamps in `if let (Ok(..), Ok(..))`
    /// at three of the four sites that apply it, so a read the operating system
    /// refused made the comparison vanish and the file transferred: the filter
    /// became "every file" exactly when it could not be evaluated. These drive the
    /// decision those three sites now share. The two remote sites need a session
    /// double to reach and this module has none - the doubles live in the service
    /// crate's own - so what is covered here is the classification, and the wiring
    /// at each site is a reading of the source.
    #[test]
    fn newer_only_refuses_a_timestamp_it_could_not_read() {
        let readable = Ok(extended_stat(1_000, false));
        let source_reason = match newer_only_decision(
            newer_only_source(&unreadable_local()),
            newer_only_local_destination(&readable),
        ) {
            NewerCheck::Refuse(reason) => reason,
            other => panic!("an unreadable source did not refuse the filter: {other:?}"),
        };
        assert!(source_reason.contains("source timestamp"), "{source_reason}");
        assert!(source_reason.contains("simulated refusal"), "{source_reason}");
        match newer_only_decision(
            newer_only_source(&readable),
            newer_only_local_destination(&unreadable_local()),
        ) {
            NewerCheck::Refuse(reason) => {
                assert!(reason.contains("destination timestamp"), "{reason}");
                assert!(reason.contains("simulated refusal"), "{reason}");
            }
            other => panic!("an unreadable destination did not refuse the filter: {other:?}"),
        }
        // The remote side refuses the same way, whatever the protocol called the
        // failure: a poisoned control connection is the shape FTP reports.
        let poisoned: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Err(
            sshboss_proto::ProtoError::Transport(
                "FTP control connection is unusable after an interrupted transfer; reconnect."
                    .to_string(),
            ),
        );
        match newer_only_decision(
            newer_only_source(&readable),
            newer_only_remote_destination(&poisoned),
        ) {
            NewerCheck::Refuse(reason) => {
                assert!(reason.contains("destination timestamp"), "{reason}");
                assert!(reason.contains("reconnect"), "{reason}");
            }
            other => panic!("a poisoned control connection did not refuse the filter: {other:?}"),
        }
        // The sentence a user gets names the file and the operating system's
        // reason, and nothing else.
        let message = unchecked_newer_only("notes.txt", &source_reason);
        assert!(
            message.contains("Cannot check whether 'notes.txt' is newer than its destination"),
            "{message}"
        );
        assert!(message.contains(source_reason.as_str()), "{message}");
    }

    /// The refusal above is only honest if the filter still filters: a destination
    /// that is at least as new as the source is left alone, which is what a second
    /// run over an unchanged tree is for, and one that is older still copies.
    #[test]
    fn newer_only_still_skips_a_destination_that_is_up_to_date() {
        let source = Ok(extended_stat(1_000, false));
        for at in [1_000i64, 2_000] {
            let local = Ok(extended_stat(at, false));
            assert!(
                matches!(
                    newer_only_decision(
                        newer_only_source(&source),
                        newer_only_local_destination(&local)
                    ),
                    NewerCheck::Skip
                ),
                "a local destination at {at} was not left alone"
            );
            // The error type has to be named. An `Ok` says nothing about it and
            // `newer_only_remote_destination` is generic over anything displayable,
            // so there is nothing for inference to hold on to - two of these
            // bindings failed to compile for exactly that reason (E0282) once a
            // toolchain looked at them. `ProtoError` is what the ASCII upload path
            // passes in production, so this is the instantiation that matters.
            let remote: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(at, false)));
            assert!(
                matches!(
                    newer_only_decision(
                        newer_only_source(&source),
                        newer_only_remote_destination(&remote)
                    ),
                    NewerCheck::Skip
                ),
                "a remote destination at {at} was not left alone"
            );
        }
        // A download's pairing: the listing answers the source side and the local
        // filesystem the destination.
        let entry = remote_entry(1_000, false);
        let local = Ok(extended_stat(1_000, false));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_entry_side(&entry),
                    newer_only_local_destination(&local)
                ),
                NewerCheck::Skip
            ),
            "a download did not leave a local file of the same age alone"
        );
        let older = Ok(extended_stat(500, false));
        assert!(
            matches!(
                newer_only_decision(newer_only_source(&source), newer_only_local_destination(&older)),
                NewerCheck::Transfer
            ),
            "an older local destination was skipped"
        );
        let older_remote: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(500, false)));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&older_remote)
                ),
                NewerCheck::Transfer
            ),
            "an older remote destination was skipped"
        );
    }

    /// And the shapes that are not a refusal: a destination that is not there, a
    /// directory, and a timestamp of zero all still transfer. Zero is what an FTP
    /// server without `MDTM` and an S3 prefix answer for a file they do have, and
    /// what `stat_extended` answers when a filesystem will not date a file, so
    /// reading it as "older" would skip files that have to be copied and reading
    /// it as a failure would refuse a working configuration.
    #[test]
    fn newer_only_transfers_when_there_is_nothing_to_compare() {
        let source = Ok(extended_stat(1_000, false));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_local_destination(&missing_local())
                ),
                NewerCheck::Transfer
            ),
            "a destination that is not there was refused"
        );
        let absent: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(None);
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&absent)
                ),
                NewerCheck::Transfer
            ),
            "a remote destination that is not there was refused"
        );
        // A source that is not there transfers too, so the copy fails on its own
        // terms rather than blaming a filter it never reached.
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&missing_local()),
                    newer_only_local_destination(&source)
                ),
                NewerCheck::Transfer
            ),
            "a missing source was reported as a filter failure"
        );
        let directory = Ok(extended_stat(9_000, true));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_local_destination(&directory)
                ),
                NewerCheck::Transfer
            ),
            "a directory destination was compared against a file"
        );
        let remote_directory: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(9_000, true)));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&remote_directory)
                ),
                NewerCheck::Transfer
            ),
            "a remote directory destination was compared against a file"
        );
        let undated = Ok(extended_stat(0, false));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&undated),
                    newer_only_local_destination(&directory)
                ),
                NewerCheck::Transfer
            ),
            "a source with no usable timestamp was refused"
        );
        let zero_remote: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(0, false)));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&zero_remote)
                ),
                NewerCheck::Transfer
            ),
            "a remote timestamp of zero was refused"
        );
    }

    /// The classifier above is the policy; this is a site that applies it. A
    /// local-to-local copy with the filter set asks for both timestamps, and a
    /// destination under a regular file answers `ENOTDIR` on this platform, which
    /// is not "not there": the copy used to transfer anyway.
    #[test]
    #[cfg(not(windows))]
    fn local_copy_with_newer_only_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-newer-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let target = blocker.join("target.txt");
        let mut flags = TransferFlags::default();
        flags.newer_only = true;
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let mut copied = 0u64;
        let error = local_copy_recursive_with_flags(
            &source, &target, ConflictPolicy::Ask, &flags, &cancel, &mut copied, 1, &progress,
        )
        .expect_err("a copy applied a filter it could not evaluate");
        assert!(
            error.contains("Cannot check whether 'source.txt' is newer than its destination"),
            "{error}"
        );
        assert_eq!(copied, 0, "the copy moved bytes after refusing the filter");
        assert!(!target.exists(), "the copy published a file under a regular file");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Windows shape of the same site. A destination under a regular file
    /// answers `ERROR_PATH_NOT_FOUND` here, so that shape stays the blind spot it
    /// is for every other check on this platform; an invalid name is the one
    /// destination Windows answers with something else, which is the same bet the
    /// destination-guard case above makes and shares its risk.
    #[test]
    #[cfg(windows)]
    fn local_copy_with_newer_only_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-newer-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let target = dir.join("target<invalid>.txt");
        let mut flags = TransferFlags::default();
        flags.newer_only = true;
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let mut copied = 0u64;
        let error = local_copy_recursive_with_flags(
            &source, &target, ConflictPolicy::Ask, &flags, &cancel, &mut copied, 1, &progress,
        )
        .expect_err("a copy applied a filter it could not evaluate");
        assert!(
            error.contains("Cannot check whether 'source.txt' is newer than its destination"),
            "{error}"
        );
        assert_eq!(copied, 0, "the copy moved bytes after refusing the filter");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Chunk 1 left the wiring at the two remote sites as a reading of the
    /// source, because reaching them needs a session double and this module
    /// had none. The upload site decides its newer check from `stat` alone, so
    /// the smallest honest double does reach it: `stat` answers from a preset
    /// and every other method panics, which turns "the case touched something
    /// it should not" into a test failure rather than a transfer.
    struct StatOnlySession {
        stat: Mutex<Result<Option<sshboss_types::FileEntry>, String>>,
    }

    #[async_trait::async_trait]
    impl RemoteSession for StatOnlySession {
        fn scheme(&self) -> ProtocolScheme {
            ProtocolScheme::Ftp
        }
        async fn pwd(&self) -> Result<String, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not ask a session for its directory")
        }
        async fn stat(&self, _remote_path: &str) -> Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> {
            self.stat.lock().expect("m").clone().map_err(sshboss_proto::ProtoError::Transport)
        }
        async fn list_dir(&self, _remote_path: &str) -> Result<Vec<sshboss_types::FileEntry>, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not list a directory")
        }
        async fn mkdir(&self, _remote_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not create a directory")
        }
        async fn remove_file(&self, _remote_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not remove a file")
        }
        async fn remove_dir(&self, _remote_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not remove a directory")
        }
        async fn rename(&self, _from: &str, _to: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not rename")
        }
        async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not copy")
        }
        async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not symlink")
        }
        async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not chmod")
        }
        async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not set a timestamp")
        }
        async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not checksum")
        }
        async fn download(
            &self,
            _remote_path: &str,
            _opts: sshboss_proto::TransferRequest,
            _sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            _progress: Option<&ProgressCallback>,
        ) -> Result<u64, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not download")
        }
        async fn upload(
            &self,
            _remote_path: &str,
            _opts: sshboss_proto::TransferRequest,
            _source: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
            _total_size: Option<u64>,
            _progress: Option<&ProgressCallback>,
        ) -> Result<u64, sshboss_proto::ProtoError> {
            panic!("a skipped or refused upload still uploaded")
        }
    }

    /// The upload site's newer check, end to end: a control connection the
    /// protocol cannot read a remote timestamp through is not an answer, so
    /// the site refuses and names the leaf and the protocol's reason; and the
    /// same wiring still filters, skipping a destination at least as new as
    /// the source without asking the session for a single byte — the double's
    /// `upload` panics if that skip ever leaks into a transfer.
    #[test]
    fn ascii_upload_with_newer_only_reaches_the_remote_site() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("notes.txt");
        std::fs::write(&source, b"payload\n").unwrap();
        let flags = TransferFlags {
            newer_only: true,
            transfer_mode: TransferMode::Ascii,
            ..Default::default()
        };
        let mut logger = SessionLogger::open(None, 0, false, None, None, false, "newer-only").unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let session = StatOnlySession {
            stat: Mutex::new(Err(
                "FTP control connection is unusable after an interrupted transfer; reconnect."
                    .to_string(),
            )),
        };
        let error = runtime
            .block_on(upload_staged_or_binary_file(
                &session,
                &source,
                "/remote/notes.txt",
                &flags,
                &mut logger,
                None,
            ))
            .expect_err("an unreadable remote timestamp transferred instead of refusing");
        assert!(
            error.contains("Cannot check whether 'notes.txt' is newer than its destination"),
            "{error}"
        );
        assert!(error.contains("reconnect"), "{error}");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let session = StatOnlySession {
            stat: Mutex::new(Ok(Some(remote_entry(now + 60, false)))),
        };
        let skipped = runtime
            .block_on(upload_staged_or_binary_file(
                &session,
                &source,
                "/remote/notes.txt",
                &flags,
                &mut logger,
                None,
            ))
            .expect("a destination newer than the source did not answer at all");
        assert!(!skipped, "an up-to-date destination transferred anyway");
    }

    /// A reconnect re-points every side of the tab's queued jobs at the new
    /// session (audit ed3ed0c, J2): the one session of a download, and the
    /// source side of a transfer between two sessions, whose row is the source
    /// tab's - while its target side belongs to the tab it names, so a
    /// reconnect of *that* tab re-binds it and nothing else. Before this the
    /// retry after a drop ran on the session the job was queued with.
    #[test]
    fn a_reconnect_rebinds_every_side_of_the_tabs_jobs() {
        let queue = QueueManager::new(tokio::sync::broadcast::channel(4).0, Arc::new(sshboss_platform::NativeLocalFs::new()));
        let double = || -> Arc<dyn RemoteSession> { Arc::new(StatOnlySession { stat: Mutex::new(Ok(None)) }) };
        let (dead_a, dead_b, live_a, live_b) = (double(), double(), double(), double());
        // This synchronous test has no Tokio runtime, so both tasks stay queued.
        queue.enqueue(Some(1), "download", "a".into(), "/a".into(), "a".into(), 0, false,
            QueueJob::RemoteDownload {
                session: Arc::clone(&dead_a), remote_path: "/a".into(), local_dest: PathBuf::from("a"),
                allow_overwrite: false, delete_source: false, flags: TransferFlags::default(),
            });
        queue.enqueue(Some(1), "copy", "b".into(), "/b".into(), "/b".into(), 0, false,
            QueueJob::StagedRemoteTransfer {
                source_session: Arc::clone(&dead_a), target_session: Arc::clone(&dead_b), target_tab: Some(2),
                source: "/b".into(), target: "/b".into(), etag: None, source_entry: remote_entry(0, false),
                move_item: false, target_ftp_risky_publish: false,
            });
        let sides = |queue: &QueueManager| {
            let g = queue.inner.lock().unwrap();
            let download = match &g.tasks[0].job { QueueJob::RemoteDownload { session, .. } => Arc::clone(session), _ => panic!("the first task is not the download the case enqueued") };
            let (source, target) = match &g.tasks[1].job {
                QueueJob::StagedRemoteTransfer { source_session, target_session, .. } => (Arc::clone(source_session), Arc::clone(target_session)),
                _ => panic!("the second task is not the two-session transfer the case enqueued"),
            };
            (download, source, target)
        };
        assert_eq!(queue.rebind_jobs(2, Arc::clone(&live_b)), 1, "only the target side is tab 2's");
        let (download, source, target) = sides(&queue);
        assert!(Arc::ptr_eq(&target, &live_b), "the target side follows its own tab's reconnect");
        assert!(Arc::ptr_eq(&download, &dead_a) && Arc::ptr_eq(&source, &dead_a), "nothing of tab 1 moved on tab 2's reconnect");
        assert_eq!(queue.rebind_jobs(1, Arc::clone(&live_a)), 2, "the download and the source side are tab 1's");
        let (download, source, target) = sides(&queue);
        assert!(Arc::ptr_eq(&download, &live_a) && Arc::ptr_eq(&source, &live_a) && Arc::ptr_eq(&target, &live_b));
        assert_eq!(queue.rebind_jobs(3, Arc::clone(&live_a)), 0, "a tab with no jobs re-binds nothing");
    }
}

#[tokio::test]
async fn enqueue_and_resume_retain_wakeups_before_worker_waits() {
    use super::*;
    let queue = QueueManager::new(
        tokio::sync::broadcast::channel(4).0,
        Arc::new(sshboss_platform::NativeLocalFs::new()),
    );
    // Model the worker just after inspecting an empty queue, but before it
    // creates its wait future. Prevent this test from spawning another worker.
    queue.inner.lock().unwrap().worker_started = true;
    queue.enqueue(None, "cleanup", "test".into(), String::new(), String::new(), 0, false,
        QueueJob::CleanupOnly { path: PathBuf::from("unused") });
    tokio::time::timeout(Duration::from_millis(100), queue.notify.notified())
        .await.expect("enqueue must retain a wakeup for the worker");
    queue.pause();
    queue.resume();
    tokio::time::timeout(Duration::from_millis(100), queue.notify.notified())
        .await.expect("resume must retain a wakeup for the worker");
}

#[cfg(unix)]
#[test]
fn local_link_copy_preserves_source_target_and_non_unicode_link_text() {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = tempfile::tempdir().unwrap();
    let destination_of_link = root.path().join(std::ffi::OsString::from_vec(vec![b't', 0x80]));
    std::fs::write(&destination_of_link, b"outside").unwrap();
    std::fs::set_permissions(&destination_of_link, std::fs::Permissions::from_mode(0o644)).unwrap();
    let source = root.path().join("source-link");
    symlink(&destination_of_link, &source).unwrap();
    let progress = |_: u64, _: u64| {};
    let cancel = AtomicBool::new(false);
    assert!(execute_local_item(&source, &source, false, ConflictPolicy::Overwrite, &cancel, &progress).is_err());
    assert_eq!(std::fs::read_link(&source).unwrap(), destination_of_link);
    let target = root.path().join("target");
    std::fs::write(&target, b"previous").unwrap();
    let mut flags = TransferFlags::default();
    flags.permissions = sshboss_engine::presets::PresetPermissions::Mode(0o600);
    flags.preserve_time = false;
    execute_local_item_with_flags(&source, &target, false, ConflictPolicy::Overwrite, &flags, &cancel, &progress).unwrap();
    assert_eq!(std::fs::read_link(&target).unwrap(), destination_of_link);
    assert_eq!(std::fs::metadata(&destination_of_link).unwrap().permissions().mode() & 0o777, 0o644);
    assert_eq!(std::fs::read(destination_of_link).unwrap(), b"outside");
}

#[cfg(unix)]
#[test]
fn local_copy_attributes_follow_the_copied_name_and_not_skipped_files() {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let target = root.path().join("target");
    std::fs::write(&source, b"new").unwrap();
    std::fs::write(&target, b"old").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    let flags = TransferFlags { permissions: sshboss_engine::presets::PresetPermissions::Mode(0o600), ..Default::default() };
    let progress = |_: u64, _: u64| {};
    let cancel = AtomicBool::new(false);
    let mut copied = 0;
    local_copy_recursive_with_flags(&source, &target, ConflictPolicy::Skip, &flags, &cancel, &mut copied, 3, &progress).unwrap();
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o644);
    local_copy_recursive_with_flags(&source, &target, ConflictPolicy::Rename, &flags, &cancel, &mut copied, 3, &progress).unwrap();
    assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o644);
    let renamed = root.path().join("target (1)");
    assert_eq!(std::fs::read(&renamed).unwrap(), b"new");
    assert_eq!(std::fs::metadata(renamed).unwrap().permissions().mode() & 0o777, 0o600);
}

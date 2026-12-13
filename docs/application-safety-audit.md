# Application safety audit (in progress)

Scope: source review of the application at commit `77fb156634bb7f8b07aa4fdbb61bb1bf652acaf2`, prioritizing data loss and credential exposure. This is not a completed application-wide audit or proof of safety. No user data was accessed or changed. Rust tests and builds were not run locally. Historical CI results are not evidence that untested failure cases are safe.

## Confirmed findings from source

### High: local metadata failures can lead to peer deletion

`collect_local_tree` in `crates/sshboss-engine/src/sync_planner.rs` calls `stat_local_path`. That helper in `crates/sshboss-platform/src/terminal.rs` converts metadata errors into a default record, which the scanner treats as a non-regular entry and omits. In a deletion-enabled plan, a corresponding remote file can therefore be treated as absent locally and selected for deletion. A file disappearing during the scan produces the same ambiguity. The scanner now propagates metadata errors rather than treating them as absence. This change has not been compiled or exercised by CI; a deterministic scan-failure regression is still needed.

### High: synchronization deletions are not bound to planned versions

`apply_sync_plan` deletes paths in `crates/sshboss-engine/src/sync_planner.rs` without revalidating the file identity or version recorded by planning. A concurrent writer can change or replace a file after planning, and the changed file can be deleted. The apply path now compares type, size and available modification time against the plan before deletion and reports failed local deletions. This narrows but does not close the race: same-metadata changes and replacements after the check remain vulnerable. Conditional-delete support is needed for stronger guarantees. An authored regression tests changed-size targets; Rust and live race tests remain unrun.

### High: console transfer `-delete` bypasses queue move safeguards

The GUI command panel executes the shared script interpreter (`exec_cli_command_async` in `crates/sshboss-service/src/desktop_and_terminal.rs`). Its `get` and `put` parser accepts `-delete`, passing `delete_source` to the engine. In `crates/sshboss-engine/src/transfer.rs`, successful transfers can then delete the source by pathname without the queue's source-identity or conditional-delete checks. If another writer replaces or changes that source during a transfer, the newer source may be deleted. The GUI queue's move restrictions do not cover this command path. The engine now checks local source snapshots or remote size and modification time before source deletion. These checks are best effort, not atomic, and do not prove that bytes did not change. For important data copy, verify, and delete manually. The local snapshot regression is authored but unrun; remote, recursive and race tests remain needed.

### Medium: session rename can silently leave stale references

`handle_rename_session` in `crates/sshboss-service/src/sessions_and_stores.rs` saves the renamed sessions first, then ignores errors loading or saving auto-reconnect intentions and workspaces. A later failure can return success while references still use the old name. The source does not establish that session credentials themselves are lost. The handler now preflights both stores, updates container-backed workspaces, and reports post-rename failures as partial outcomes. The updates are not transactional; failure-injection tests and CI verification remain needed.

### Medium: legacy monitor settings errors can appear as defaults

`load_settings` in `crates/sshboss-service/src/monitor.rs` treats read, parse and validation errors as an empty default document on legacy vault backends. A later settings save can replace the previous file with defaults. The container-backed reader returns errors instead. Legacy reads now report errors, the settings route refuses to replace unreadable settings, and the UI refuses saves when loading failed. The UI regression passed; Rust tests and broader error cases remain unverified.

### Medium: external-editor automatic uploads stop after an hour

The watcher in `crates/sshboss-service/src/local_and_drop_ops.rs` used to stop silently after 3,600 polls. It now continues until closed. The watcher now compares bounded staged content hashes instead of relying only on modification time. A stage may still change concurrently; explicitly sync and verify. The changes have not been compiled or verified in a long-duration lifecycle test.

### Medium: failed local sync deletions can be reported as applied

The apply path now reports local stat, listing and removal errors, and leaves nonempty local directories in place without counting them as deleted. The changes are uncompiled; provider and failure-injection regression tests remain needed.

## Checks and boundaries observed

- Full restore requires confirmation and quiescent remote work; the legacy path uses an authenticated recovery journal. These are source observations, not a power-loss or recovery audit.
- Transfer staging, exclusive creation and protocol-specific risk acknowledgements exist; documented Android granted-folder and concurrent-writer limitations remain. This review did not establish safety for every transfer path or server.
- Merged PR CI reported a service test failure because the backward-compatible monitor settings response includes default `resource_alerts`. The test now asserts those defaults and the round trip. A separate Windows portable-artifact invariant still expected an executable upload after the workflow changed to a ZIP; it now checks the packaged executable and uploaded ZIP path. Neither change has been verified by CI.
- The same PR also reported a Windows vault smoke failure (`Native Open dialog was not found`) and Android emulator failures (`SAF transfer timed out` and a DevTools disconnect). The available annotations do not identify their causes. The Windows harness now waits for asynchronous dialog creation and recognizes both standard picker titles; these changes have not been verified on Windows. The Android helper reports pending conflicts and queue state, and the backup fixture stages keys in smaller checked batches. The queue wakeup fix below may address the SAF timeout; the DevTools disconnect cause remains unconfirmed. These changes require CI verification.
- UI typecheck and 162 JavaScript tests passed using a manually assembled test page and bundles. This is not the Rust xtask build and does not exercise Rust filesystem behavior.

## Remaining audit work

Trace and test all transfer, move, queue retry and cancellation paths; sync planning/apply and baseline persistence under errors and races; vault setup, migration, password changes and key deletion; full and selective restore under interruption; editor and local-file operations; host-key and reconnect trust; monitor custom command boundaries; IPC authentication and cross-platform publication; and workflow/test coverage. Include deterministic fault injection and disposable fixtures, then targeted platform/server tests where feasible. Do not interpret this partial list of findings as a clean bill of health for other subsystems.

### Custom monitoring commands

Custom metric text previously appeared directly inside the generated shell wrapper: unmatched shell syntax could escape its intended output pipe and disrupt later metrics. Each command is now quoted as an argument to a separate shell; an unrun Unix regression covers quoting and malformed syntax. This isolates shell syntax, not authority: approved commands still execute remotely with the connected account's permissions, and ordinary shell metacharacters retain their intended meaning.

### Transfer queue wakeup

The queue worker checked for work before registering a `notify_waiters` wait. Enqueue or resume in that gap could lose the notification and leave work queued until another event. The single-worker queue now uses `notify_one`, which retains a permit, with an unrun deterministic regression for enqueue and resume. This defect could explain the Android SAF timeout, but the old CI annotation did not capture queue state and cannot confirm that diagnosis.

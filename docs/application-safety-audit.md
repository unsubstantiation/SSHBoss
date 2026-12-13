# Application safety audit (in progress)

Scope: ongoing source review of the application, based on merged commit `0b2d26eb9a58b80b6bda5234911c881e3141cb03` plus current uncommitted changes, prioritizing data loss and credential exposure. This is not a completed application-wide audit or proof of safety. No user data was accessed or changed. Rust tests and builds were not run locally. Historical CI results cover the merged commit, not the current changes or untested failure cases.

## Confirmed findings from source

### High: local metadata failures can lead to peer deletion

`collect_local_tree` in `crates/sshboss-engine/src/sync_planner.rs` calls `stat_local_path`. That helper in `crates/sshboss-platform/src/terminal.rs` converts metadata errors into a default record, which the scanner treats as a non-regular entry and omits. In a deletion-enabled plan, a corresponding remote file can therefore be treated as absent locally and selected for deletion. A file disappearing during the scan produces the same ambiguity. The scanner now propagates metadata errors rather than treating them as absence. The merged PR passed CI; a deterministic scan-failure regression is still needed.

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

The apply path now reports local stat, listing and removal errors, and leaves nonempty local directories in place without counting them as deleted. The merged PR passed CI; additional provider and failure-injection regression tests remain needed.

## Checks and boundaries observed

- Full restore requires confirmation and quiescent remote work; the legacy path uses an authenticated recovery journal. These are source observations, not a power-loss or recovery audit.
- Transfer staging, exclusive creation and protocol-specific risk acknowledgements exist; documented Android granted-folder and concurrent-writer limitations remain. This review did not establish safety for every transfer path or server.
- The earlier monitor-default and Windows ZIP packaging assertion fixes passed in PR checks [run 49081819802](https://github.com/unsubstantiation/SSHBoss/actions/runs/49081819802).
- The Windows picker and Android emulator smokes subsequently passed in PR checks [run 49081819802](https://github.com/unsubstantiation/SSHBoss/actions/runs/49081819802). The earlier timeout and DevTools disconnect causes remain unconfirmed; a passing rerun does not establish the underlying cause. The merged Debian, Windows and Android builds also passed.
- UI typecheck and 162 JavaScript tests passed using a manually assembled test page and bundles. This is not the Rust xtask build and does not exercise Rust filesystem behavior.

## Remaining audit work

Trace and test all transfer, move, queue retry and cancellation paths; sync planning/apply and baseline persistence under errors and races; vault setup, migration, password changes and key deletion; full and selective restore under interruption; editor and local-file operations; host-key and reconnect trust; monitor custom command boundaries; IPC authentication and cross-platform publication; and workflow/test coverage. Include deterministic fault injection and disposable fixtures, then targeted platform/server tests where feasible. Do not interpret this partial list of findings as a clean bill of health for other subsystems.

### Custom monitoring commands

Custom metric text previously appeared directly inside the generated shell wrapper: unmatched shell syntax could escape its intended output pipe and disrupt later metrics. Each command is now quoted as an argument to a separate shell; an unrun Unix regression covers quoting and malformed syntax. This isolates shell syntax, not authority: approved commands still execute remotely with the connected account's permissions, and ordinary shell metacharacters retain their intended meaning.

### Transfer queue wakeup

The queue worker checked for work before registering a `notify_waiters` wait. Enqueue or resume in that gap could lose the notification and leave work queued until another event. The single-worker queue now uses `notify_one`, which retains a permit, with a deterministic regression for enqueue and resume that passed in the merged PR checks. This defect could explain the Android SAF timeout, but the old CI annotation did not capture queue state and cannot confirm that diagnosis.

### High: directory deletion can remove skipped or new children

WebDAV collection DELETE and Android provider directory deletion can remove
all descendants, unlike POSIX `rmdir`. Recursive console downloads used to
delete the source directory even when a mask left children behind; sync could
also remove a directory containing ignored transfer stages or children created
after planning. Sync now retains stage ancestors during planning and re-lists
remote directories before deletion; recursive downloads re-list before source
removal. Native dual-local sync uses nonrecursive `remove_dir`. Tests for
masked children, unplanned children and native nonempty directories are authored
but not run. These checks cannot atomically bind emptiness to WebDAV or SAF
provider deletion; a child created after the final check can still be lost.
Avoid concurrent writers and retain backups.

### External-editor concurrency and identifiers

Watcher uploads, manual uploads and asynchronous close could previously run
simultaneously using the same cached remote version. Closing with force could
remove staging while an upload was still in progress. A per-session async lock
now serializes these operations; close waits for active uploads before cleanup.
Synchronous close uses a nonblocking check of the same lock. Routed cleanup
uses the exclusive configuration-activity permit, which excludes watcher and
manual uploads. A staged file can still change during reads or after the final
close check. The lock regression is authored but unrun. Local editor IDs used millisecond clocks,
so two launches in the same millisecond could overwrite the tracked session;
local and remote sessions now use 128-bit random IDs.

### High: console recursive upload followed directory links when deleting sources

`upload_directory_recursive` followed directory symlinks and applied `-delete`
to their targets, including descendants outside the selected tree. It now copies
through the link without deleting target contents, removes only the link after a
complete copy, and retains it when a mask or transfer skips contents. File links
are copied and then unlinked only after best-effort target and link rechecks.
Canonical ancestor tracking detects symlink cycles. The added Rust regressions
are unrun. These pathname checks are not atomic; a concurrent replacement can
still race with inspection or unlinking. Use trusted directories and avoid
concurrent writers.

### Backup import preview

Key/session backup scanning previously treated any existing-session read error as
an empty store and could show colliding site names as new. The scan now reports
the read error rather than presenting an incorrect collision preview; the import
still performs its own store load. An unreadable-store regression is authored but
unrun. This finding alone does not establish that a backup was overwritten.

### Short transfer reporting before source deletion

The ordinary binary upload path ignored the byte count returned by the protocol,
then could delete its local source. Unconditional downloads with `-delete` also
could delete a remote source after a short successful read. Upload now checks the
reported byte count; delete-source downloads compare the received count or
buffer length with the planned size before publication or deletion. Authored
short-transfer regressions remain unrun. A matching count does not prove byte
identity, and unreliable server metadata can still cause a partial operation to
be reported for inspection.

### Restored transfer logging

Legacy full restore updated in-memory preferences without updating the queue's
XML-log destination. Subsequent queued actions could therefore use the previous
configuration's log path. The queue now adopts the restored setting; an invalid
or unusable path disables queue logging and is reported in the application log.
The service uses the committed bundle's preferences rather than silently
substituting defaults after a failed reread. A restore regression was extended but
is unrun.

For recursive uploads through a directory link, source metadata is also checked
for copied children and directories before removing the link. This catches some
changes made during copying; it is not an atomic tree snapshot and cannot catch
all changes or pathname races. The mutation regression is unrun.

### Preferences load failures

Legacy startup could fall back to default preferences after a read or parse
failure, while the preferences endpoint returned those defaults as if loaded.
An ordinary save could then replace the unreadable file. Preferences reads and
normal saves now preflight the saved store and report failures without replacing
it; an explicit reset remains available. This does not make external concurrent
edits transactional. The corrupt-file regression is authored but unrun.

The custom installer-script save path now performs the same preferences preflight.
Preferences and installer-script writes share the session-key lock, so those two
in-process update paths cannot interleave their read/modify/write sequences. A
full preferences save can still intentionally replace values supplied by an
older client; external changes are not transactionally merged.

Recursive upload previously converted non-Unicode local names lossily, so two
different names could map to the same remote name and overwrite one another.
The path abstraction represents remote names as Unicode strings, so it now
reports such an entry rather than silently changing its name; that limitation
requires a raw-byte-capable protocol/path API to support those names faithfully.
An unrun Unix regression checks that both originals are retained.

### Recursive download through local links

The console recursive download path could follow pre-existing local links outside
the destination tree. It now checks resolved child and parent paths against the
selected root, while retaining support for links resolved inside it and for an
explicitly selected root link. Outside or unresolvable links are reported and
left intact; regressions are authored but unrun. These pathname checks are not
atomic with later filesystem operations and cannot defeat a concurrent writer
replacing paths. Fresh recursive downloads to regular files use private staging
and replacement, so another hard link is not overwritten; append, resume and
followed in-tree links retain their existing semantics and can still affect a
shared inode. Avoid recursive downloads into directories writable by untrusted
parties and inspect existing links first.

Console downloads now preflight colliding listing-selected destinations and, on
Windows, unsupported or case-colliding names within recursive listings. This
prevents distinct remote names from knowingly overwriting one local path. The
case check is conservative and not a complete model of filesystem-specific name
normalization; the Windows regression is unrun.

### Remote links during recursive download with source deletion

A recursive `get -delete` could follow a remote directory link and remove its
target's children. The transfer now copies through reported links without
source deletion for that link's subtree, leaving the link and target intact.
An explicitly selected remote directory link receives the same treatment.
Traversal is bounded to limit link cycles. The protection depends on the server
reporting links accurately; source-path races remain. Mock regressions are
unrun, and retained links may require separate cleanup by the user.

### Sync path replacement and whitespace

Sync planning skips links, but a local directory could be replaced by a link
before apply, redirecting a subsequent operation outside the planned tree. Apply
and the dual-local adapter now recheck local path components for links; those
checks remain subject to check/use races. The dual-local adapter also trimmed
leading or trailing whitespace from paths, potentially addressing a different
file; it now preserves valid whitespace. Unix regressions are authored but
unrun.

### Sync transfer destinations changed after planning

A planned synchronization upload or download could overwrite a destination
created or modified after planning. Plan entries now retain whether each side
existed, and apply rechecks remote paths and native and SAF local paths for presence,
kind, size and available modification time before transferring. Native sync
downloads stage before replacement, protecting other hard links to the old
file. A regression covering newly created destinations on both sides is authored
but unrun. The SAF check uses a fresh parent listing. Metadata checks are not atomic, do not prove identical bytes and can
miss same-metadata changes. This is not transactional conflict detection.

Sync planning also rejects duplicate sibling names reported by a granted-folder
provider or remote listing. Previously the tree map could silently keep one
entry while later operations resolved the ambiguous name to another. The
provider duplicate-name regression is authored but unrun; ambiguous entries
need distinct names before they can be synchronized reliably.

### Local copies and replacement parking

A symlink overwrite removed the destination before overlap checks or link
creation; copying a link onto itself could delete the source link, and failed
creation could lose an existing destination. Link replacements are now created
first and parked/replaced using no-replace renames, and link targets retain their
original OS path bytes. Copy attributes are no longer applied through symlinks,
to skipped files, or to the old name when a collision is renamed. Replacement
parking also uses an atomic no-replace rename instead of trusting that a random
name remained free. Regressions are authored but unrun. Parking and cleanup are
not a transactional defense against a hostile writer in the same directory.

Native dropped-folder overwrite previously deleted the existing destination
before reading the incoming tree. It now stages the tree beside the destination
and publishes only after copying succeeds; a failed-copy regression is authored
but unrun. Successful replacement still depends on filesystem rename behavior
and is not transactional against concurrent writers.

Granted-folder rename overwrite previously deleted the destination before
asking the provider to rename the source. Both local-pane routes now park the
old entry first, attempt restoration after a failed source rename, and report a
recovery name when the outcome is uncertain. A simulated provider failure
regression is authored but unrun. Provider renames are not atomic conditional
transactions: collisions, ambiguous outcomes, concurrent writers and recursive
cleanup can still require manual recovery.

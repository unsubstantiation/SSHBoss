# The incomplete-feature audit of `376d5f5`

Cycle 12 opens on master `376d5f5`, the merge of #221. Its five master
runs: Windows 47884354281, Debian 47884353777, Cross-OS 47884353714 and
Android 47884353719 green; X2Go 47884353839 red in its apt install step,
the second red in a row (O2). Two steps ran for the first time and passed:
the Android job's live SCP case on the signed host, and the Debian job's
workspace test step with cycle 11's engine cases on that host.

## 1. Method

The ledger is `docs/upstream-parity.json` - 119 capability rows (73
verified, 43 partial, 3 missing) and 13 addition rows (11 verified, 2
partial: `etag`, `lock / unlock / property`). Every partial row's `gap`
was read whole for this audit, beside the product's own markers of what it
does not do (`Not available in this build`, `not implemented`, the
console's refusals). A row moves to `verified` only when a case that runs
in CI shows the thing the gap names; a gap that needs a device, a
third-party server or a person is recorded as such and is not a chunk.

The question of cycle 12 is twofold: which gaps are still development -
something the product does not do yet - and which are evidence a run in
this repository can still produce. Development comes first, because
evidence about a feature that is not there is worth nothing.

## 2. The chunks, by priority

| # | Chunk | Kind | Why here |
|---|-------|------|----------|
| O1 | Record what `376d5f5`'s runs showed: the live SCP step's first run, the moved emulator phase, the Windows harness's session-backed route, the Debian host's first run of the engine cases | ledger | Four rows say "its first run is the next master job"; that job has run and passed. The ledger must not carry a stale promise. |
| O2 | The X2Go apt install step hangs (613 s twice, the step's whole ceiling, after nine runs of 71-143 s): bound each attempt under the ceiling so the retry gets its turn, deny dpkg a terminal, give apt acquire timeouts, and split the package set so a hang names which half | workflow | A whole workflow is red on master for an infrastructure reason; nothing in `desktop.remote` has run since. The job is master-only, so its validation is master's next run. |
| O3 | A completed ordinary resume leaves the checkpoint it consumed beside the finished file (`get -resume` in the console, and whatever the GUI's best-effort path does with it) | product | User-visible clutter that then blocks the next resume with "Cannot safely resume"; cycle 11 recorded it as an owner's decision - this cycle takes it. |
| O4 | `etag -nomatch=`, `-clear`, a recorded precondition reaching a request's If header through the command, the 405 of a server that implements none of LOCK/UNLOCK/PROPPATCH, and a delete or move under a lock | tests | The two partial additions; the fixture enforces locks on every mutating verb and answers a failed If-Match with 412, so all of it is schedulable. |
| O5 | The SOCKS4/5 and HTTP proxy live cases outside Linux | tests | `sessions.proxy-settings` names exactly this; whether it is the python path or paramiko on the Windows host decides the size. |
| O6 | `option resume off` / `on` / `size N` through the interpreter against a dropping server | tests | `transfer.resume-modes`: the engine API has the cases, the interpreter's modes have not met a real stage. |
| O7 | An edit round trip through FTP with the real fixture | tests | `editing.encoding-policy` names FTP and SCP; FTP has a fixture, SCP has no stat to date a change check on. |
| O8 | The i18n plural API cannot express every CLDR category | development | `locale.translations`: zero/one/two/few/many/other is a shape the catalogs of more than four languages need. |
| O9 | Expired tickets and cross-realm trust against the isolated KDC | tests | `security.gssapi-and-tunnels`; the Debian job has the fixture, so the first run is on master. |
| O10 | Chunked SAF append is not implemented by the Android bridge | development | `platform.android-saf-*`: it is what refuses resume and append in a granted folder; host fixtures are the only evidence available here. |
| O11 | `automation.literal-gui-command`: a case per action against a session-backed route; aliases, abbreviations and argument completion | development | The row's own list; scoped after the vocabulary is read. |
| O12 | `commands.option`: a transfer preset driving an ASCII upload against a WebDAV server and loading with the site, in a runnable suite | development | Found in O7's second lane: the behaviour exists only in the retired `live-dav` Python suite; the loopback DAV fixture and the interpreter can carry it. |
| O14 | GUI and service synchronize over SFTP/SCP/SSH/FTP(S) never asked for the upload guard's acknowledgement: every upload in such a run was refused | product | Found in O7's second lane, once `ftp_risky_publish` reached the planner: the queue's plain upload carries the acknowledgement, a synchronize run's options never did, and no case ran a synchronize over a guarded session. |
| O13 | `locale.translations`: the CLI catalog coverage check parses C++ only and is a no-op in the Rust tree | development | Found in O7's second lane: the `edit` help key drifted out of all four catalogs unnoticed; the check must read the Rust `tr`/`trp` literals and the help table. Taken with O8. |

Not chunks, recorded: physical devices, third-party servers and proxies,
a real KDC in production, RDP/VNC/SPICE/X2Go servers beyond the loopback
fixture, a real desktop drag session, translators beyond the four
catalogs, the consumed-checkpoint question for the *verified* resume (the
service suite pins it, O3 is the ordinary one), and the three `missing`
rows, which are exclusions.

## 3. Records

### O1 - what `376d5f5`'s runs showed

Six rows carried a promise of a first run that has since happened. The
ledger now names the runs: `scp.curl-file-transfer` (the live SCP case's
first run on the signed Android host, step `Run the live SCP tree case
against the real scp on this host`, 47884353719), `sessions.site-manager`
(the moved `verifyAndroidKeySessionRoundTrip` phase, every Android job
since), `automation.dotnet` and `automation.powershell` (the harness's
session-backed half, 47859375766 and 47884354281 - the script throws when
the fixture is not READY or a client does not see the session, so a pass
is the half having run; their opening sentence, which said no session-backed
automation had been exercised, said the opposite of their own last
paragraph and is rewritten), `editing.encoding-policy` (the three editor
cases on Windows, the Windows job's `cargo test --workspace`) and
`gui.local-symlink` (link creation on the Windows runner). One typo in
`platform.terminal-and-console` ("and and") is gone. The Debian job's
workspace test step ran cycle 11's engine cases on that host for the first
time and its live step ran the proxy, Kerberos, SFTP and WebDAV live cases;
both green.

### O2 - the X2Go apt install

Nine runs installed the fixture in 71-143 s; `32e1974` and `376d5f5` each
hung for 613 s - the step's ten-minute ceiling, killed by the step timeout,
with the log on a host this workspace cannot read. A hang defeats the
retry loop the step already had: attempt 1 never returns, so attempt 2
never starts. Now each attempt runs under `timeout -k 10` with a budget
that keeps two attempts inside the step's ceiling (150 s each in a
six-minute step for the X2Go and KDrive servers, 210 s each in an
eight-minute step for `xfce4`), `dpkg --configure -a` repairs an attempt
that died mid-package before the next one, `-o Dpkg::Use-Pty=0` denies
dpkg a terminal, and `-o Acquire::{http,https}::Timeout=30` with
`Acquire::Retries=3` bounds a stalled download. The package set is two
steps so the next hang names which half. The job runs on master only, so
its validation is the next master run: a green one shows either that the
hang was transient or that the retry cured it; a red one names its half.

### O3 - the consumed checkpoint

`download_ordinary_resume` copies the checkpoint into a private stage,
continues it there and renames the stage over the destination; the
checkpoint itself was never touched, so after a completed resume a
full-size `.filepart` stayed beside the finished file. That is not only
clutter: the routine refuses a checkpoint that is no longer smaller than
the source, so with the finished file moved or removed, the next
`get -resume` of the same path was refused - "Cannot safely resume from
existing staging file" - with nothing wrong. The checkpoint now goes after publication, and only when the pathname still
names the exact file `open_private_file_no_follow` opened (`remove_private_file_if_same`
in `sshboss-platform` - lane 7's `swap_partial` case in `ordinary_conditional_resume`
caught that an unconditional unlink by pathname deleted a replacement created
while the copy was being verified; on Unix a cloned descriptor keeps `st_ino`
from being recycled until the identity comparison finishes): a replacement is
spared, a resume that failed keeps every byte it had, and a resume that adopted
the destination as its partial replaced it. The verified resume keeps its
checkpoint, as before - the service suite pins that, and it is the GUI's own
partial to show. Pinned across the suites: the interpreter's `-versionid=` case
asserts no checkpoint after the completed resume and then downloads the same
version again from nothing, and the engine's ordinary-resume cases (`ftp_staged_ascii`,
`ordinary_conditional_resume` and `sftp_live_cases`) assert the consumed
checkpoint is gone while `swap_partial` keeps its substitute.
Lane 8 (`47987540250`) ran `ordinary_conditional_resume` green and compiled
the Android target cleanly.

### O4 - `etag` and `lock` verified

One case, `test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405`
(`engine-script`), drives what the first case left for a server to answer:
a stale `-match=` earns the fixture's 412 on an upload and on a delete and
`-clear` forgets it; the current tag (re-read after the unconditioned
upload bumps `write_seq`) under `-nomatch=` refuses the
overwrite while a stale one is allowed; a delete and a move under the
interpreter's own lock go through with the token, a stranger's move under
it meets 423, and the interpreter's delete and move under the stranger's
lock meet 423; and a fixture started with `SSHBOSS_TEST_NO_LOCK=1`
answers 405 to `lock`, `unlock -token=...` (supplying an explicit token so
the client sends `UNLOCK` to the server rather than stopping locally on no
held token) and `property -set`, each said by the
command. The fixture's answers were probed from this workspace before the
case was written (a plain HTTP client against `TestDavServer.py`), so the
412s, the 405s and the three 423s are known to be the server's. Both
additions are `verified` - all thirteen are - and cite only suites that
run: the retired `live-dav`, `live-sftp` and `unit` citations, which were
pointers, are gone from their rows. First run after the lane-8 ETag/token
fix: the next pull request lane.

### O6 - the interpreter's resume modes

`test_option_resume_modes_decide_staging_through_the_interpreter`
(`engine-script`) runs `option resume off`, a threshold above the object
(`option resume 1024`) and `on` through the interpreter against the S3
fixture, which gained `SSHBOSS_TEST_DROP_EVERY`: every GET of one object
is cut after 32 KiB, resumed ranges included. `off` and the high threshold
leave neither a partial nor a destination (lane 8 `47987540250` caught that
`download_ordinary_resume` saved a fresh checkpoint under `-resume` without
checking `ResumeSupportMode::Smart(threshold)` against `info.size`; fresh
partial publication now respects `stage_fresh` while existing `.filepart`
adoption remains enabled); `on` leaves the partial under
the checkpoint name, a resumed attempt cut again keeps it as it was (a
checkpoint is only ever copied), and a whole object under `on` leaves no
checkpoint. First run after the `stage_fresh` fix: the next pull request
lane.

### O5 - the proxy live cases outside Linux

The two proxy cases were Linux-only for one reason: the Windows runner has
Python but not paramiko, which the SFTP fixture behind the proxy fixture
needs. The cases are portable now - the fixtures spawn through the shared
`python3()` name and no `cfg` holds them back - and the Windows job
installs paramiko and sets `SSHBOSS_LIVE_PROXY` on its workspace test
step. The SOCKS4 pin, which asserted the `cfg`, now asserts its absence,
the gate and the dependency; the Windows portability pin's count of
`python3()` spawns went from four to six. The Windows job runs on master
only, so the cases' first Windows run is master's Windows job on this
merge - the same shape every Windows-only half of this ledger has had.

### O7 - the edit round trip over FTP

`live_edit_round_trips_a_windows_1252_file_through_ftp` (`engine-editor`)
runs the SFTP case's round trip through an `FtpSession` to the pyftpdlib
fixture: the seed upload, the refused save without the acknowledgement
(the guard names SFTP and FTP alike), the untouched read-back, the round
trip with it, and a second session reading Windows-1252 with CRLF back
over the FTP wire. A `live_` case because the fixture is pyftpdlib: it
runs where `SSHBOSS_LIVE_FTP` is set (the pull request lane, the Debian
job) and the Android job skips `live_` cases. SCP keeps its place in the
gap: its sessions have no stat to date a change check on.

#### O7, second lane - the acknowledgement the FTP edit case found missing

The case failed in its first run for a reason the case was right about:
the editor could not save an existing file over FTP at all. The engine
refuses `sftp_risky_publish` on an FTP session by name ("The acknowledged
staged publish is for SFTP/SCP sessions"), and neither the editor nor the
console had an FTP switch to give - `option ftpriskypublish` did not
exist, so a console `put` over FTP hit the same wall, and the guard's
refusal said only "FTP: accept the FTP rename risk". The deferred item
"FTP acknowledgement for console edits" was this, and it is closed:
`ftp_risky_publish` on the editor and keep-up-to-date options,
`option ftpriskypublish on` threaded to put, edit, synchronize and
keepuptodate exactly like its SFTP twin (the shared `base_transfer_flags`
plus the edit and keep-up-to-date constructions), a guard refusal that
names the switch, the `edit` help and the option list in the interpreter
and in all four catalogs. Two things that ride along: the `edit` help
key in the catalogs had been stale since #221 lengthened the Rust text
(the CLI coverage check only ever parsed the C++ sources and is a no-op
in the Rust tree, which is how it drifted - a gap for O8 to close), and
the bare option prefix `f` now names two options, as `s` already did;
`fa` and `ft` stay unique.

Two cases cover it and are cited by `editing.encoding-policy` and
`commands.option`:
`console_put_over_ftp_takes_its_acknowledgement_from_option_ftpriskypublish`
(`engine-ftp-ascii`) adopts an `FtpSession` into the interpreter against
the loopback fixture - the first console case over FTP - and drives the
refusal naming the switch, the by-name refusal of the SFTP switch, the
read-back of the option and the acknowledged publish; and
`option_ftpriskypublish_takes_on_and_off_and_reads_back`
(`engine-script-unit`, a suite registered in this lane for the
interpreter's `console_sink_tests` module, which had no citable suite)
drives the parse. The FTP edit case now asserts the by-name refusal
before the publish. The `commands.option` row, whose `verified_on` cited
the retired `script` and `live-dav` suites, cites the three runnable
suites; what keeps it `partial` is that a preset driving an ASCII upload
against a real WebDAV server exists only in the retired Python suite -
listed below as O12. First run: the pull request lane.

### O13 - the CLI coverage check reads the Rust console

Found in O7's second lane: changing the `edit` help text left four stale
catalog keys behind, and nothing noticed - `check_cli_coverage` parsed
`source/linux/*.cpp` and returned early when none existed, so since the
C++ retirement no console message had been checked against the catalogs at
all. The check now reads the Rust sources that reach the CLI catalog
(`script.rs` through `tr`/`trp`, `url_and_raw.rs` through `translate`,
and the `SCRIPT_COMMAND_HELPS` table, whose texts reach `tr` through a
variable): the key is the first argument's adjacent literals, concatenated
and unescaped the way rustc does, and anything in the tests module is left
out. A file is picked up by naming `CatalogDomain::Cli` or defining the
`tr` shorthand, so a new console source cannot escape it. Run against the
tree it found 16 uncatalogued messages - the `backup`, `edit` and `option`
help texts and the remote-desktop, backup-export and panel messages - which
are now in all four catalogs with translations. The synthetic case in
`test_translations.py` pins the reading (adjacent literals, escapes, the
four call shapes, the help table, the tests-module cut), the real-tree case
pins that both sources are found and that every es/de/fr catalog carries
every console key; `update_translations.py --check` runs the check in the
Debian job and the tools tests run it everywhere they run. First run: the
pull request lane's tools step and the Debian job.

### O14 - the acknowledgement a synchronize never asked for

The gap was found in O7's second lane, once `ftp_risky_publish` had
reached the planner: `upload_single_file`'s guard refuses every upload
over SFTP, SCP, SSH, FTP, FTPS and FTPES that carries neither
acknowledgement nor exclusive creation nor an approved overwrite
precondition, the queue's plain upload sets `sftp_risky_publish` for an
acknowledged overwrite but a synchronize run's `SyncOptions` arrived
with both flags false - and so every upload in a GUI synchronize over
such a session was refused with "Unguarded SFTP/FTP uploads are
disabled". No case noticed: the planner's test session reports `Local`,
the service suite's `MockSession` defaults to WebDAV, and the queue's
test double reports FTP but never runs a synchronize. It outranks O9-O12
because it is a product path that cannot work at all.

One list of guarded schemes now lives beside the guard -
`staged_publish_for` in `transfer.rs` - and both the guard and the
service's new check read it. `sync_run_async` asks it after the
granted-folder risk, and only for a direction that uploads - a
download (`local`) never produces an `Upload` action, so it is not
asked: outside the list, nothing changes; inside it and without the
acceptance, a 409 carrying `staged_publish_risk` and a message naming
the protocol, the shape the granted-folder reply uses; with the
acceptance, `sftp_risky_publish` for SFTP/SCP/SSH or
`ftp_risky_publish` for FTP(S) is set on the run's options, and the
queue's unchanged apply path publishes through the guard. The page's
`runSynchronization` handles the signal exactly as it handles
`saf_publication_risk`: confirm, set `accept_staged_publish_risk`, post
again. The confirm string is in all four catalogs.

Two service cases cover it: the helper's scheme list and reply shape
(`a_synchronize_acknowledgement_follows_the_guards_scheme_list`), and
the run itself - SFTP without the acceptance queues nothing and uploads
nothing, with it a new file lands and an existing one is overwritten,
the same run over WebDAV queues without asking and completes, and a
download over the SFTP session queues without asking and lands
(`a_gui_synchronize_over_sftp_is_acknowledged_once_then_publishes_through_the_guard`).
The row `sync.one-way` cites them through `service`; it stays `partial`
for the reasons it already recorded. First run: the pull request lane.

### O8 - the plural API

The gap said the singular/other API cannot express every CLDR plural
category. It can now: `PluralCategory` names the six categories,
`PluralOperands` carries what a CLDR rule reads (`n`, `i`, `v`, `w`, `f`,
`t`) from an integer count or a printed decimal, `plural_category` selects
by the locale's language subtag, and `translate_plural_forms` picks the
form for the category - the exact one, else `other`, else `one`, else the
first - and translates it like any message. `is_singular` and
`translate_plural` are the two-form shorthand of the same rules and behave
as before for the four shipped languages (`fr` 0 and 1, `es` 1 in any
spelling, `en`/`de` a whole 1), which the cases check count by count
against a one/other table.

The rules were transcribed from CLDR's own data - `cldr-core`'s
`supplemental/plurals.json` in `unicode-org/cldr-json`, cardinal type -
not from memory, with `e = 0` since a count is never read in compact
notation. The shipped four are there, plus Russian, Ukrainian, Polish,
Czech, Slovak, Arabic, Hebrew, Romanian, Slovenian, Welsh, Lithuanian and
Irish, so that `two`, `few`, `many` and `zero` are each reachable by a
case, and the "other only" languages (Japanese among them) by one. A
language without a rule reads like English. The suite `i18n-plurals` is
registered for the crate's unit cases, which the pull request lane, the
Debian job and the Windows job's workspace run already exercise; the
Android job's host steps name the crates they run, so `-p sshboss-i18n`
was added to both - its first Android run is master's job on the merge.
What keeps the row `partial` is unchanged: four catalogs, and the
review of dynamic errors and assistive technology a person has to do.
First run: the pull request lane.

### O9 - expired tickets and cross-realm trust

`tools/live_kerberos_ci.sh` now provisions three loopback MIT realms
served by one `krb5kdc` (`-r SSHBOSS.TEST -r PARTNER.TEST -r UNTRUSTED.TEST`):
`PARTNER.TEST` shares `krbtgt/SSHBOSS.TEST@PARTNER.TEST` with `SSHBOSS.TEST`
under the same principal name, salt and password and `[capaths]` marks the
direct trust, while `UNTRUSTED.TEST` has the same `[realms]`, `[capaths]`
and `auth_to_local` rule without any `krbtgt/SSHBOSS.TEST@UNTRUSTED.TEST`
principal. `sshd`'s `auth_to_local` rule in `SSHBOSS.TEST` maps only
`${fixture_user}@PARTNER.TEST` (and `${fixture_user}@UNTRUSTED.TEST`) to
the disposable account so `otherprincipal@PARTNER.TEST` stays unmapped,
and `expired.ccache` holds a `kinit -l 1s` TGT verified expired via
`! klist -s` before the test binary starts.

`live_kerberos_expired_ticket_and_cross_realm_trust` in
`crates/sshboss-engine/tests/live_kerberos.rs` (serialized with the
primary-realm case under `env_lock()` and `--test-threads=1`) proves:
an expired ticket cache on disk is refused while the valid primary cache
still logs in; a live TGT in `UNTRUSTED.TEST` is refused for lack of the
cross-realm `krbtgt` key; a live TGT for `otherprincipal@PARTNER.TEST`
is refused by `auth_to_local`; and `${fixture_user}@PARTNER.TEST`
authenticates across the trust, leaves `krbtgt/SSHBOSS.TEST@PARTNER.TEST`
and `host/sshboss-fixture.invalid@SSHBOSS.TEST` in its cache, delegates
no TGT by default, and delegates `krbtgt/PARTNER.TEST@PARTNER.TEST` when
`gssapi_fwd_tgt=1` is set. `security.gssapi-and-tunnels` cites both cases
under `engine-kerberos` and stays `partial` for production KDCs, Windows
SSPI end-to-end authentication, Android's absent provider, unsupported
GSSAPI key exchange and jump-host GSSAPI, and delegation review.
Validation: `debian-build.yml` (`Exercise isolated Kerberos and SSH delegation`)
plus the pull request lane compiling the test binary.

### O12 - WebDAV preset ASCII round trip and site preset fail-closed

`open_slot_from_spec` in `crates/sshboss-engine/src/script.rs` previously
copied any non-empty `spec.preset_name` verbatim into `active_preset_name`
without treating `"off"` as preset opt-out or checking that a named preset
still existed in `presets.ini`, `base_transfer_flags` swallowed unreadable
preset stores with `if let Ok(store)` and silently dropped a missing
`active_preset_name`, and `cmd_get`/`cmd_put` mutated one `flags` struct
across the item loop via `store.match_mask` so an earlier file's mask
preset leaked onto later files and overrode explicit command switches.

`open_slot_from_spec` now maps `-preset=off` to `presets_disabled = true`
and validates named presets against `TransferPresetStore::load_with_vault`
using the existing catalog key `"There is no transfer preset named '{name}'
in '{path}'."`; `base_transfer_flags` propagates corrupt-store errors,
fails closed on a missing `active_preset_name`, and combines session and
filename rules via `store.match_transfer`; and `cmd_get`/`cmd_put` build
per-item `TransferFlags` via `parse_transfer_command_args_for_item` so
explicit switches win over presets and mask matches never leak across
siblings. `test_transfer_preset_drives_ascii_and_loads_with_the_site_over_webdav`
in `crates/sshboss-engine/tests/script_engine_cases.rs` exercises named
ASCII/binary presets, automatic per-item host+mask matching, stored-site
`-preset=` loading via `sessions`, and fail-closed refusal after
`rmspreset` against loopback `TestDavServer.py`, turning `commands.option`
`verified` and replacing the retired `live-dav` pointer on
`transfer.ascii-automatic` and `transfer.presets`. Validation: the pull
request lane (`engine-script`), Debian, Windows and Android host jobs.

### O11 - per-action automation script execution against session-backed state

Reading `crates/sshboss-service/src/automation_script.rs`,
`docs/automation-channel.md` and `automation.literal-gui-command`'s own
`acceptance` confirms that aliases, abbreviations and argument completion
are deliberately excluded by design (`lookup` resolves exact case-insensitive
names in `ACTIONS` so script tokens never collide as new actions are added,
and callers wanting completion read the documented 16-action vocabulary).
What remained open was per-action runtime evidence through the automation
runner rather than parser-only resolution.

`every_named_automation_action_runs_against_its_fixture_and_answers_its_route`
in `crates/sshboss-service/src/lib.rs` starts loopback `TestDavServer.py`,
seeds a pending shell-upload manifest, a saved session and an SSH host-key
record, and drives all sixteen actions in `automation_script::ACTIONS`
(`vault-status`, `vault-unlock`, `status`, `pending-shares`, `sessions`,
`hostkeys`, `list-local`, `open-tab`, `queue-pause`, `transfers`,
`queue-resume`, `list-remote`, `queue-clear`, `logs`, `close-tab` and
`vault-lock`) through `CommanderService::dispatch_automation_async` ->
`POST /api/automation/run`, asserting each route's own answer and checking
set equality between the executed actions and `automation_script::ACTIONS`.
Driving all sixteen actions through `POST /api/automation/run` also exposed a
reentrant `config_activity` deadlock in `CommanderService::dispatch_async`:
`/api/automation/run` previously held a shared `config_activity.read()`
permit across `handle_automation_run`, so every script step in
`needs_exclusive_config_activity` (`vault-unlock`, `vault-lock`, `close-tab`)
deadlocked waiting for `config_activity.write()` against the outer runner's
own read guard. `dispatch_async` now dispatches
`("POST", "/api/automation/run")` before acquiring `config_activity` so each
step acquires and releases its own shared or exclusive permit.
`automation.literal-gui-command` stays `partial` because names still address
API routes rather than GUI gestures and no packaged-window smoke drives
`/api/automation/run` over `.instance-ipc`. Validation: the pull request
lane (`service`), Debian, Windows and Android host jobs.

### O10 - chunked SAF append in granted folders

`SSHBossAndroidPlugin.kt` (`appendUriChunk` opening `"wa"`, falling back to
`openFileDescriptor(..., "rw")` positioned at `channel.size()`) and
`MobileBridge` (`supports_chunked_write() -> true`) already implemented the
Kotlin/JNI chunk-append primitive, while `LocalFs` exposed only
`publish_from_file` (which unconditionally called `begin_write_uri`,
truncating existing documents via `"wt"`) and the service refused `append`
whenever the local path was `content://` — blocking both remote-to-SAF
download append and SAF-to-remote upload append.

`LocalFs` in `crates/sshboss-platform/src/lib.rs` now adds
`supports_saf_append` and `append_from_file`: on `content://` destinations
it requires `bridge.supports_chunked_write()`, opens and validates the
staged regular file before touching the provider, streams `SAF_CHUNK_BYTES`
chunks straight into `append_uri_chunk` without `begin_write_uri` when
`stat_uri` finds an existing file (preserving existing bytes and enforcing
`existing.size + staged.len() <= MAX_SAF_DOCUMENT_BYTES` with
`saf_display_name`), and when `stat_uri` fails calls `list_tree` on the
parent first so revoked grants and unreadable existing children fail closed
while genuinely missing documents are created via `begin_write_uri` +
`append_uri_chunk`. `append_staged_file_to_saf` in
`crates/sshboss-engine/src/transfer.rs` and the queue/service handlers in
`crates/sshboss-service/src/{lib,queue}.rs` wire download append (requiring
`accept_saf_publication_risk`, staging fresh bytes with `sf.append = false`
before optional EOL conversion and SAF chunked append), refuse bridges whose
`supports_chunked_write()` is `false` (`GRANTED_FOLDER_APPEND_UNSUPPORTED`),
and keep verified `resume` refused
(`VERIFIED_RESUME_UNSUPPORTED_FOR_GRANTED_FOLDERS`) because SAF offers no
atomic checkpoint rename or conditional replace. Covered by
`saf_chunked_append_streams_onto_existing_and_creates_missing_without_whole_reads`
(`platform-saf`) and
`saf_session_append_downloads_in_binary_and_ascii_uploads_from_saf_and_enforces_risk_and_caps`
(`service`). Validation: the pull request lane, Debian, Windows and Android
host jobs.




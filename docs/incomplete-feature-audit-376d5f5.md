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
existing staging file" - with nothing wrong. The checkpoint now goes after
publication, and only then: a resume that failed keeps every byte it had,
and a resume that adopted the destination as its partial replaced it. The
verified resume keeps its checkpoint, as before - the service suite pins
that, and it is the GUI's own partial to show. Pinned twice: the
interpreter's `-versionid=` case asserts no checkpoint after the completed
resume and then downloads the same version again from nothing, and the
engine's interrupted-resume case asserts the consumed checkpoint is gone
(the assertion used to say it "remains unchanged", which was the copy
semantics, not a want for the leftover). First run: the pull request lane
after this record.

### O4 - `etag` and `lock` verified

One case, `test_etag_conditions_and_locks_reach_requests_and_a_server_without_locks_answers_405`
(`engine-script`), drives what the first case left for a server to answer:
a stale `-match=` earns the fixture's 412 on an upload and on a delete and
`-clear` forgets it; the current tag under `-nomatch=` refuses the
overwrite while a stale one is allowed; a delete and a move under the
interpreter's own lock go through with the token, a stranger's move under
it meets 423, and the interpreter's delete and move under the stranger's
lock meet 423; and a fixture started with `SSHBOSS_TEST_NO_LOCK=1`
answers 405 to `lock`, `unlock` and `property -set`, each said by the
command. The fixture's answers were probed from this workspace before the
case was written (a plain HTTP client against `TestDavServer.py`), so the
412s, the 405s and the three 423s are known to be the server's. Both
additions are `verified` - all thirteen are - and cite only suites that
run: the retired `live-dav`, `live-sftp` and `unit` citations, which were
pointers, are gone from their rows. First run: the pull request lane.

### O6 - the interpreter's resume modes

`test_option_resume_modes_decide_staging_through_the_interpreter`
(`engine-script`) runs `option resume off`, a threshold above the object
(`option resume 1024`) and `on` through the interpreter against the S3
fixture, which gained `SSHBOSS_TEST_DROP_EVERY`: every GET of one object
is cut after 32 KiB, resumed ranges included. `off` and the high threshold
leave neither a partial nor a destination; `on` leaves the partial under
the checkpoint name, a resumed attempt cut again keeps it as it was (a
checkpoint is only ever copied), and a whole object under `on` leaves no
checkpoint. First run: the pull request lane.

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

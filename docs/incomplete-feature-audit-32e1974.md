# Incomplete-feature audit of `32e1974` (cycle 11)

Baseline: master `32e1974`, the merge of #220 (M5 of audit 6908e41). Read
`docs/incomplete-feature-audit-6908e41.md` for the cycle that produced this
tree; this document audits what it left and what it found.

Method, as in the earlier cycles: the ledger's 119 capability rows and 13
addition entries (`docs/upstream-parity.json`) read in full, every `partial`
and `missing` gap's last sentence taken as the row's own claim of what
remains; the product scanned for admitted-incomplete markers (`todo!`,
`unimplemented!`, `TODO`, `FIXME`, "not implemented", "unsupported"); the
workflow files read for which suite runs in which job, because that decides
what evidence a chunk can collect from this workspace; and master's runs on
`5559c87` and `32e1974` read where they had finished.

## 1. What master said about the cycle 10 tree (read first)

Cycle 10's record was cut off before its §5 was written: the branch the
cycle worked on lost remote access with #220 open and its lane green, and
the platform's message named no reason that could be checked. #220 was
still open when this cycle began (merged here as `32e1974`, head `2a78c48`
unchanged, lane 47852567363 green). Closing that record is N1.

Master on `5559c87` (#219: M2, M3, M4, M6):

- **Windows 47851544159 green** - the first green Windows build since #216.
  Its "Run the Rust workspace unit tests" step passed, which is the fact
  M2 was written for: the proto fixture (`scp.rs:2070`) that failed every
  Windows run from `811c4db` to `fe4b22f` passes, and because cargo stops at
  the first failing binary, the engine, platform and service test binaries
  after it got their first Windows run since #216 in the same step.
- **Android 47851543823 green** - M1's first device run. The signed job's
  release-launch check decided on its first try; the fourth coin-toss
  note in cycle 10 §1 is closed by a mechanism, not by a fifth toss.
- X2Go 47851543921 and Cross-OS 47851544037 green; Debian 47851544095 was
  still running when this was written (§5 has its end).

Master on `32e1974` (#220: M5): the Windows job is the first run of the
rewritten `tools/windows_automation_smoke.ps1` - the fixture start, the
seed, both clients' session-backed open, list and close. §5 has it.

## 2. The chunk list, by priority

### N1 (P1) — close cycle 10's record, and read the M5 smoke's first run

`docs/incomplete-feature-audit-6908e41.md` ends at "§5. Final state -
Written when the cycle closes", and its M7 is a placeholder. Write both
from the runs above. Then the `32e1974` Windows run: if the smoke is red,
its fix is this cycle's P1 and comes before everything below; if green,
`automation.powershell`, `automation.dotnet` and
`automation.command-interpreter` say "its first run is master's Windows
run after the merge" and get the run's number and result.

### N2 (P2) — `sessions.proxy-settings`: the Telnet and local-command kinds meet a relay

The row's last sentence: "Telnet and local-command proxies have no live
server here". Both kinds are implemented in `crates/sshboss-proto/src/proxy.rs`
- `Telnet` writes the command template (`connect %host %port` by default)
and relays; `LocalCommand` spawns the template and uses its stdio as the
tunnel (`connect_stream_maybe_proxied`) - and nothing has ever answered
either. A relay that reads the connect line, a relay script the dialer
spawns, and an echo server as the target, all in the proto crate's
`proto-proxy` suite, which runs in every job; then one engine session
through a local-command proxy to the mock SSH server, so an SFTP listing
arrives through a spawned command.

### N3 (P2) — `editing.encoding-policy`: the edit round trip through an SFTP session

L5's case (`edit_round_trips_a_windows_1252_file_through_webdav`) proved the
round trip against a WebDAV server; the row says the SFTP, FTP and SCP
round trips "use the local session double" - `LocalSyncSession` over a
scratch directory, in `editor.rs`. The mock SSH server the engine's own
SFTP cases use speaks the SFTP wire (`start_mock_ssh_server_with`,
`MemFs`), so the same round trip runs through a real `SftpSession`: the
file arrives as Windows-1252 with CRLF, the editor is given UTF-8 with LF
and refuses anything else, the upload goes back encoded with its endings
preserved, and a second session reads the bytes back. `engine-editor`,
every job.

### N4 (P2) — the console interpreter's command wiring, and the additions' stale notes

Twelve of the thirteen `sshboss_additions` entries are `partial`, and
eleven of them for one reason, in the entry's own words: "What no runnable
suite drives is the command wiring this entry is about - script.rs's
cmd_lock, cmd_unlock and cmd_property". Reading `script_engine_cases.rs`
shows three of those sentences are no longer true: `savesession`,
`rmsession` and `sessions` run through `run_line` (7 + 1 + 3 lines),
`savepreset` and `rmspreset` too, and `scp_engine_cases.rs` drives `ls`,
`get`, `rm`, `mkdir`, `rmdir`, `chmod`, `checksum`, `cd`, `pwd` and `call`
through the same interpreter against the mock SSH server. The entries'
notes predate those cases. What has no case: `lock`, `unlock`, `property`
and `etag` (session-backed; the stdlib WebDAV fixture implements LOCK,
UNLOCK and PROPPATCH, so the engine can drive them against a real
server), `show`, `attr`, the seven aliases (`del`, `md`, `sync`, `quit`,
`end`, `?`, `delsession`), `backup`, and `versions` (S3). The cases go
where the harness is; the notes are corrected to what runs.

### N5 (P3) — `scp.curl-file-transfer`: the live SCP case on the Android job's host

The row's `verified_on` has no `android` key at all: the Android job runs
the proto and engine suites on its host but skips every `live_` service
case (`--skip live_`), and the live SCP case is one of them. The fixture
needs `/usr/bin/python3` and OpenSSH `scp`, which that host has. One
dedicated step (`--require-one-test`, `SSHBOSS_LIVE_SCP=1`) runs the case
there, the row gains Android for `service`, and the gap narrows to
Windows citing the unit cases only.

### N6 (P3) — `docs/resume-capability-contract.md` says SFTP upload resume is refused; L4 made it resumable

The contract's matrix row "Guarded FTP/SFTP upload resume" reads "Refused"
under SFTP. Since audit 49700ea (L4) an acknowledged SFTP publish asked to
resume stages under `<destination>.filepart` and continues a found stage
under the explicit approval. The document is the resume design's stated
invariants; a reader designing the FTP twin from it would start from the
wrong row. The matrix gets L4's row and the FTP publish's own reason (its
stage is the server's to name - `STOU`), which is also the decision N9
records.

### N7 (P3) — `gui.native-path-drop`: the warning that has never been produced

The row: "no case can make a webview refuse an emit ... so the warning
that now exists has never been produced". The warning is an `eprintln!`
inside the Tauri drag-drop closure (`sshboss-tauri/src/lib.rs` :738), the
only channel left when the emit that is the whole delivery fails. The
delivery and its warning move into a function that takes the emit as an
argument; the closure passes the window's, and a case passes one that
refuses and reads the warning - the count and the reason, never a path.
The handler's call is pinned by name.

### N8 (P3) — `security.proxy-isolation`: isolation observed end to end, on loopback

The dialer's decisions are asserted (`host_bypassed_by_proxy`,
`proxy_bypass_uses_real_loopback_and_actual_jump_endpoint`); "what remains
is isolation observed end to end - traffic through a real SOCKS relay and
a real HTTP CONNECT proxy with the bypass list honoured". The upstream
suite's `TestProxyServer.py` is both relays and reports what it was asked;
a loopback target and a policy whose exclude list names the target under
one spelling and not the other make the proxy's report the witness: a
direct connection leaves no row, a proxied one leaves the request. In
`engine-url-raw`, every job; the third-party server stays in §3.

### N9 (P3) — decisions, and what stays carried

Decisions taken while the chunks closed:

- **A product seam for a case.** `ScriptInterpreter::set_backup_password` is
  an embedder-facing addition made so the `backup` case does not set a
  process-wide variable every other test in the binary shares. It is kept
  because an embedder that already holds the password in memory should not
  have to write it into the environment to use the command; the environment
  variable stays the documented route and the fallback.
- **Observed where it can be observed.** N8's relay case drives the engine's
  own dialer with an SFTP session, not the reqwest-based protocols, because
  the HTTP proxy fixture answers `CONNECT` only and reqwest sends
  absolute-form requests for a plain-`http` destination; the row says so
  rather than implying WebDAV's HTTP leg was seen. No product change: a
  proxy that refuses absolute-form plain HTTP is a proxy configuration, not
  an SSHBoss defect.
- **A claim that waits for its run.** N5's step exists and is pinned, but its
  first run is the master Android job after this pull request merges. The
  `scp.curl-file-transfer` row cites `service` under android now, with the
  gap text naming that the step has not run; the next cycle reads that run,
  and if the step fails the citation is withdrawn until it passes.
- **Reading before pushing.** This workspace has no Rust compiler; every
  compile error costs a lane of about twenty-five minutes. Before lane 4 the
  new cases were read against the code they drive and four runtime slips
  were found without a run (a host name inside a listing another assertion
  expected absent, a row filter counting the header, a `starts_with` on
  console output, and an HTTP-CONNECT pairing that could not pass). The
  read is kept as a gate.
- **A completed resume keeps its checkpoint - by design.** The `-versionid=`
  case expected the consumed `.filepart.v<sha>` to be gone after a
  successful resume; it stays, because neither resume routine deletes a
  checkpoint and the service suite pins that for the verified resume. For
  the console that means a finished `get -resume` leaves `file.filepart…`
  beside the file, and a later resume of a changed source is refused on it
  until the user removes it. Whether the console should remove a checkpoint
  it just consumed is an owner's decision against a pinned design; it is
  recorded here, not changed.
- **The X2Go failure on `32e1974` is infrastructure.** Nothing of X2Go's ran:
  `apt-get install` outran its ten-minute ceiling, and a re-run from this
  workspace is refused (403). The next master push's X2Go job is the next
  observation; nothing between `5559c87` and `32e1974` touches X2Go.

What stays carried, none of it schedulable from this workspace: a
third-party SCP, SOCKS, HTTP, WebDAV, S3, FTP, RDP or VNC server; a Telnet
relay with a real server behind it; a Kerberos KDC outside the Debian job;
the Windows machine for the M5 smoke on a later master run and for a user's
editor opening an edited file; a desktop session that drags a file into a
real window; a device's own network for the proxy bypass and the loopback
WebDAV; a GPU host; translators beyond the four catalogs that ship; an
independent reviewer. The SFTP v3 empty-directory-replace window, the runner
symlink and console refusals, and the workflow re-run from the workspace stay
recorded exclusions.

## 3. What no chunk here can schedule

PowerShell, a Windows machine, or the Windows workflow in the pull request
lane (the M5 smoke runs only in master's Windows job); the Android workflow
in the pull request lane, an emulator or a physical device; a re-run of a
master workflow from this workspace (the token is refused, 403 "Resource not
accessible by integration", so a failed job waits for the next master push);
a third-party SCP, SOCKS, WebDAV, S3, FTP, RDP or VNC server; a KDC outside the Debian
job; an independent reviewer; run logs (annotations only, and a green run
keeps none); translators for a catalog beyond the four that ship (`en`,
`de`, `es`, `fr`); a GPU host; a desktop session that drags a real file into
a real window; a SAF provider outside the emulator's.

## 4. Execution record

### N1 — cycle 10's record closed; the M5 smoke's first run

The `32e1974` Windows job (run 47859375766) is green: step 17, "Smoke test
native vault placement, permissions and unlock", and step 18, "Run both
automation clients against the running window", both succeeded - the M5
harness's first run on a packaged window, with the route it drove
session-backed. The 32e1974 Android (47859376014) and Debian (47859375986)
jobs are still running; the X2Go job (47859376205) failed in "Install the
KDrive fixture packages" - `apt-get install` outran the step's ten-minute
ceiling, so nothing of X2Go's own ran. A re-run of that job from this
workspace is refused (403, "Resource not accessible by integration"), so the
next observation of X2Go is the job the next master push starts; the five
X2Go runs before it, back to `49700ea`, are green, and nothing between
`5559c87` and `32e1974` touches X2Go. The `5559c87` Debian run 47851544095
was cancelled by #220's merge and is recorded as such in the cycle 10 doc's
§5. The Cross-OS run 47859375983 and the Android run 47859376014 are green;
the Debian run 47859375986 was still running when this was written.
### N2 — the Telnet and local-command kinds meet a relay

`proto-proxy` gained `a_telnet_proxy_is_sent_the_connect_line_and_relays_both_ways`
(a relay reads the one line the dialer writes - the default template and a given
one, each with the target filled in - and the echo through it is the dialer's
stream both ways) and `a_local_command_proxy_carries_the_stream_through_the_command_it_spawns`
(the spawned command is a relay written for the case; the echo through its stdio
is the stream; a host with shell syntax in it is refused before anything is
spawned). `engine-sftp` gained `test_an_sftp_session_runs_through_a_local_command_proxy`
(the SSH handshake, the authentication, the subsystem request and a listing all
cross a spawned command's stdio, then the interpreter lists through it). The
row's gap names what stays: a third-party proxy product, and a Telnet relay
the dialer meets with a real server behind it. Lane 1 (47861944600, `9aa0c92`)
failed on three compile errors in the proto cases - two `[u8; N]` buffers one
byte long, `expect_err` on a `Box<dyn AsyncStream>` that has no `Debug` - all
fixed in `52d0be1`.

### N3 — the edit round trip through an SFTP session

`engine-editor` gained `edit_round_trips_a_windows_1252_file_through_sftp`: a
`SftpClientSession` to the mock SSH server seeds a Windows-1252 CRLF file over
SFTP, `edit_remote_file` downloads it, the editor double refuses anything but
UTF-8 with LF and appends a non-ASCII line, and a second session reads the
re-encoded CRLF bytes back over SFTP. Lane 4 (47868943210, `f976141`) ran
it and it failed - and found a regression no local-session case could: the
save is an upload of an existing path, and since L4 (`7eb5161`) the upload
guard refuses one over SFTP without the acknowledgement a `put` needs
(`option sftpriskypublish on`), which the console `edit` had no way to
give, so every save of an existing file over SFTP was refused. The option
now reaches the edit's upload through `EditOptions::sftp_risky_publish`,
the help line says so, a refused save names where the edited copy is kept
(as the two neighbouring refusals already did), and the case drives both
halves: without the acknowledgement the guard's refusal with the file
untouched, with it the round trip. The row's gap keeps its remaining
aspects: the editor double is not a user's editor, and no Windows job has
opened one. `edit_refuses_a_file_over_editmaxsize_unless_forced` was added
under N4 (below) for the limit the row names. Everything else in the engine
lib binary passed in lane 4 (157 of 158), which is the first run of N8's
relay case; the lane stops at the first failing binary, so the proto, tauri
and integration suites had not run yet.

### N4 — the console interpreter's commands have cases; the additions say which

Five cases in `engine-script` and `engine-sftp` and one in `engine-editor`:
`test_the_help_exit_and_delsession_aliases_and_the_show_answer` (`?`/`man`
read the same text `help` does; `quit`/`end`/`bye` set the run loop's exit
flag; `delsession` is `rmsession` on the store; a `savesession` password is
not in `sessions.ini` in the clear and comes back under `sessions.key`; `show`
is refused with its reason), `test_lock_unlock_property_and_etag_run_against_a_webdav_server`
(the stdlib WebDAV fixture with LOCK, UNLOCK and PROPPATCH: the lock is taken
and named; a second session's tokenless write meets the server's 423 while the
interpreter's own upload - carrying the token it kept - succeeds; a second lock
is refused; a dead property is set and read back; the ETag is read and recorded
as a precondition; the unlock frees the path), `test_the_md_del_and_sync_aliases_and_attr_run_against_a_server`
(`md` makes the directory, `attr` prints the block, `del` removes, and `sync`
prints exactly what `synchronize` prints), `test_open_by_name_resolves_a_stored_site_to_the_mock_server`
(`savesession` then `open <name>` ends in a session that lists; a name nothing
stored is refused by name), `edit_refuses_a_file_over_editmaxsize_unless_forced`
(the exact refusal, and `-force` edits anyway),
`backup_export_then_import_restores_the_stored_sites_under_the_backup_password`
(the syntax line; the refusal without the independent password; the export's
bundle with no password in the clear; a restore under another password
refused; the restore bringing the stored site back with its password),
`versions_lists_an_s3_objects_versions_through_the_interpreter` (the S3
fixture through the interpreter: the S3-only refusal, the syntax line, the
empty answer, two uploads of one object listed newest first with the latest
marked and the URL-hostile version ids as they are) and
`get_and_rm_honour_versionid_and_two_versions_keep_separate_resume_stages`
(`-versionid=` on `get` downloads the version as it was and the plain
download gets the newest; a version that is not there is refused as such;
two versions of one object downloaded to one destination with `-resume`
keep separate stages - the fixture drops the first version's download once
after 32 KiB, the second version's download neither continues nor consumes
that partial, and the first version's next download resumes from its own
stage; `rm -versionid=` deletes one version alone and the other is then the
latest; a plain `rm`'s delete marker is listed first with no size). With
that the `S3 object versions` addition is `verified`: 11 verified, 2
partial (`lock / unlock / property`, `etag`). Lane 6 (47873026570,
`95cb119`) was the first lane where the integration suites ran: the engine
lib binary passed whole (158), the scp cases passed (19), and the script
cases 28 of 30 - the help/exit/delsession case, the WebDAV lock case and
the `versions` case among them. The two that failed were the two newest:
the backup case had given the interpreter no password vault, which a
restore requires (`An unlocked password vault is required to restore a full
backup.`) - the case now unlocks one as the embedding app does, and checks
the standalone refusal first; and the `-versionid=` case expected a
completed resume to remove its checkpoint, where the resume routines
deliberately never delete one (the service suite pins that for the
verified resume) - the case now asserts the consumed checkpoint stays,
untouched. `ScriptInterpreter`
gained `set_backup_password`, which `backup` prefers to
`SSHBOSS_BACKUP_PASSWORD`, so a case does not set a process-wide variable
every other test in the binary shares. The additions' entries for `edit`,
`show`, the aliases, `attr`, `backup`, `savesession / rmsession`, `sessions`
and the presets are `verified` and say which suites cover them; `lock / unlock
/ property` and `etag` stay `partial` with their notes narrowed to what
still has no case (the 405 a server with no lock support gives, a delete or
a move under a lock; `-nomatch=` and `-clear`, and a recorded precondition
reaching a real request's `If` header through the command). Lane 2
(47863458944, `52d0be1`) failed on a tuple where an array was needed in the
alias case; lane 3 (47865771974, `48cb00c`) on N7's closure (below). Before
lane 4 the cases were read again against the code and three runtime slips
fixed: a stored site whose host contained the name another assertion expected
absent, a row filter that counted the listing's header, and a `starts_with`
on console output.

### N5 — the live SCP case on the Android job's host

The signed Android job (`android-build.yml`, the `build` job that runs on
master) gained a step after its paramiko install:
`--require-one-test cargo test -p sshboss-service --lib tests::live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp -- --exact`
with `SSHBOSS_LIVE_SCP=1`. The `scp.curl-file-transfer` row cites `service`
under android and its gap says so; Windows stays the platform citing the unit
cases only. The step's first run is the next master Android run after this
pull request merges; until then the row's Android evidence for the live case
is a step that has not run, which is why the row's text names the run.

### N6 — the resume contract's matrix

`docs/resume-capability-contract.md` said "Guarded FTP/SFTP upload resume |
Refused | Refused" while L4 had made the acknowledged SFTP publish resumable.
The row now says why the FTP publish refuses (the stage is the server's to
name through `STOU`, so a retry cannot find it) and a new row names the SFTP
publish resume with its conditions - the `<destination>.filepart` stage, the
prefix comparison through `verify_prefix_if_match`, a mismatching stage
discarded - and the paragraph under the matrix says what the approval is bound
to and what nothing pins, which is why the mode is explicit and best-effort.

### N7 — the drop hand-off's warning has a case

The window handler's delivery and its warning are one function,
`deliver_drop_paths(emit, paths, position)`, which takes the emit as an
argument; the handler passes its own, and
`a_refused_drop_hand_off_is_reported_with_the_count_and_the_reason_and_never_a_path`
passes one that refuses. The warning is compared whole - the count and the
reason, never a path - and a willing emit receives the lossy paths with the
position. `gui.native-path-drop` cites `shell-bridge` for Linux and Windows;
no run has made a real webview refuse one. Lane 3 failed on the first form of
the case (`&str` escaping the closure); fixed in `f976141`.

### N8 — isolation observed through a real relay

`engine-url-raw` gained `a_proxied_sites_traffic_is_seen_by_the_relay_and_a_bypassed_spelling_is_not`:
the upstream proxy fixture as a SOCKS5 relay and again as an HTTP CONNECT
relay, the mock SSH server as the target. A site whose policy names the relay
gets an SFTP session through `build_proxy_config`'s `ProxyConfig` and lists
through it; the relay's report holds `AUTH proxyuser` and then `CONNECT
127.0.0.1:<port>`; the same server under its other spelling, excluded by
name, gets a direct session while the relay hears nothing; and that spelling
when not excluded goes through the relay as `CONNECT localhost:<port>`. The
first form of the case used the stdlib WebDAV fixture as the target; that
could not have passed for the HTTP kind, because reqwest sends absolute-form
requests to an HTTP proxy for a plain-`http` destination and the fixture
answers `CONNECT` only - so the row now says that the reqwest-based protocols'
HTTP leg is the proto suite's dialer case, not this one.

## 5. Final state

**Chunks.** N1 closed: cycle 10's M7 and §5 are in the `6908e41` doc, and
the M5 smoke's first run is read (green, `32e1974` Windows 47859375766,
steps 17–18). N2–N8 are done: the Telnet and local-command proxy kinds meet
a relay (`proto-proxy`, `engine-sftp`); the SFTP edit round trip runs
through a real session (`engine-editor`) and found and fixed a regression -
the console `edit` could not save an existing file over SFTP since L4, and
`option sftpriskypublish on` now reaches its upload; the interpreter's
commands have cases (`engine-script`, `engine-sftp`, `engine-editor`:
help/exit/delsession/show, lock/unlock/property/etag against the WebDAV
fixture, md/del/sync/attr, open-by-name, editmaxsize, backup, versions,
`-versionid=` with the per-version stage); the live SCP case has a step on
the signed Android job (first run: the next master Android run); the resume
contract's matrix says what L4 made possible; the drop hand-off's warning is
produced by a case (`shell-bridge`); proxy isolation is observed through a
real SOCKS5 and HTTP CONNECT relay with the bypass silent
(`engine-url-raw`). N9 is the decisions above.

**Ledger.** Capabilities 73 verified / 43 partial / 3 missing (119,
unchanged counts; six rows' gaps narrowed: `sessions.proxy-settings`,
`editing.encoding-policy`, `scp.curl-file-transfer`,
`gui.native-path-drop`, `security.proxy-isolation`,
`backup.full-export-import`). Additions 11 verified / 2 partial
(`lock / unlock / property`, `etag`), from 10 / 3. Every changed row cites
cases that ran in lane 7 and says which suites cover what. Pins:
`test_the_telnet_and_command_proxy_kinds_are_pinned`,
`test_the_sftp_edit_round_trip_is_pinned`,
`test_the_console_command_wiring_is_pinned`,
`test_the_live_scp_case_on_the_android_host_is_pinned`,
`test_the_refused_drop_hand_off_is_pinned`,
`test_the_proxy_isolation_end_to_end_is_pinned`.

**Product changes.** `ScriptInterpreter::set_backup_password`; the `edit`
save carries the interpreter's `sftpriskypublish` acknowledgement through
`EditOptions::sftp_risky_publish` into the upload flags, its help line says
so, and a refused save names where the edited copy is kept;
`deliver_drop_paths` extracted from the window handler; the signed Android
job's live SCP step.

**Lanes.** 47861944600 (`9aa0c92`) proto compile errors; 47863458944
(`52d0be1`) a tuple for an array; 47865771974 (`48cb00c`) a borrowed
`&str` escaping a closure; 47868943210 (`f976141`) the first run of the
engine lib binary - 157 of 158, the SFTP edit round trip on the L4 guard;
47872032375 (`ac243f1`) the save helper's missing parameter;
47873026570 (`95cb119`) the first run of the integration suites - 28 of 30
script cases, the backup case without a password vault and the checkpoint a
completed resume keeps by design; **47875876396 (`e7ea85d`) green**: every
Rust suite, the Python harness (458 tests, 13 skipped), hygiene and the CI
execution check (866 test attributes). Seven lanes for one green one is the
price of a workspace with no compiler; the pre-push read (N9) found four
runtime slips without a run and is kept.

**Master on `32e1974`.** Windows 47859375766 green (M5 smoke first run),
Android 47859376014 green, Cross-OS 47859375983 green, Debian 47859375986
green; X2Go 47859376205 failed in its apt install step (infrastructure, no
X2Go step ran; a re-run is refused from here). The runs this pull request's
merge starts on master - the Windows job, the Debian job with the new
cases, and the Android job with the live SCP step's first run - are the
next cycle's N1, as this cycle read cycle 10's.

**Carried.** §2's N9 list, unchanged.

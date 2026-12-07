# Incomplete-feature audit — `6908e41`

Baseline: `6908e41` (master, the merge of PR #217, which fixed the L5
Windows editor double and wrote the final state of
[the 49700ea audit](incomplete-feature-audit-49700ea.md)). Branch
`arena/bd9500c0-sshboss`. This is a source-level audit of what is incomplete
*at this baseline*, a prioritized list of workable chunks, and the record of
executing them. Rows the earlier audits closed stay closed unless the
evidence shows they are not; the ledger's three `missing` rows are recorded
decisions, not work.

Method as before: read the tree and the ledger, not the older documents'
claims about them; read what master's own workflows reported for the
baseline's parent and for the baseline, job by job through the jobs API and
the annotations its steps wrote; run every repository gate that runs without
a Rust toolchain; use the `pull-request-checks` workflow as the only Rust
compiler. No physical device, emulator, third-party server, real desktop
session, Windows machine or independent reviewer exists in this workspace,
and the Windows and Android workflows run on master pushes only
(`windows-build.yml` and `android-build.yml`: `on: push: branches: [master]`),
so a change to either of them is validated by the master run after its merge
and by nothing before it. Where a check's own source decides the question it
is read line by line first (`tools/android_release_launch_check.sh` for M1,
as `scp.c` was for L1).

## 1. What master said about `811c4db` (read first)

**PR #216's merge was green everywhere but Windows and the Android signed
job, and both refusals were the audit's own to fix.**

- Debian 47823194295: SUCCESS - both jobs. The live step ran the SCP case
  against the real `scp` with `SSHBOSS_LIVE_SCP=1` on a second image, and the
  package build ran the whole workspace suite a second time, so L6's
  measurement ran twice and `unlocked_session_keeps_lock_and_commits_without_password`,
  which failed the baseline's Debian run at `49700ea`, passed both times.
- X2Go 47823194398 and Cross-OS 47823194349: SUCCESS.
- Windows 47823194363: FAILURE, one case - L5's Windows editor double was a
  Python `SyntaxError` (`import(sys)`). Fixed in #217 (`__import__('sys')`,
  one whitespace-free token; run here against a clean and a CR-bearing file).
  Cargo stops at the first failing binary, so the proto and service test
  binaries after the engine did not run on Windows at `811c4db` although
  #216 changed both crates: **master's Windows run on `6908e41` is their
  first Windows run**, and nothing here can compile them for that target.
  Its result (47839026132, job 146697463158): the engine lib's 151 cases
  pass - the #217 fix held - and the proto lib fails one,
  `scp::tests::tree_source_and_sink_round_trip_a_nested_tree_with_times`,
  on its own fixture: `File::open(..).set_modified(..)` through a read-only
  handle, which Windows refuses (`Os { code: 5, PermissionDenied }`) and
  Unix allows. The service lib did not run; cargo had stopped at the proto.
  The service binary's first Windows run is therefore still ahead.
- Android 47823194601: FAILURE in the signed job's release-launch check,
  with the user-build job green beside it - the second such refusal (the
  first was 47743563060 at `94b05e1`, user-build job 146394960144 green
  there too), with 47752191088 green at `49700ea` between them and no GUI
  change in any of those merges. On this baseline (`6908e41`, 47839026191,
  read after §1 was first written) the Android build was green again with
  no GUI change: the fourth toss of the same coin, and which way it landed
  is unreadable - a green run keeps no annotations.

**Why the Android check refuses nondeterministically, from its source.**
`tools/android_release_launch_check.sh` finds the release process's WebView
DevTools socket row (`webview_devtools_remote_<pid>`), proves it process-owned
by force-stopping the app and watching the row go (:192-204), and then at
:214 decides: `if [[ $foreign_sockets -gt 0 && $ro_debuggable == 1 ]]` the
row is *reported* - "this image gives a WebView host such a socket whether
its own code asked or not" - and the check passes; otherwise it is *refused*
and the script exits 1 (:226-227), with the notice the two red runs carry:
"refused: release-process WebView socket; foreign rows 0, ro.debuggable 1;
artifact-only cause remains unproven on a debuggable image".

The image property is `ro.debuggable`, which the script reads itself (:93);
`foreign_sockets` is a count of *other* processes that happened to hold such
a row at that moment - whether the Google search box or any other WebView
host was alive with its socket open. So the same APK on the same image is
refused or passed by a race on other apps, and the refusal text concedes the
point: on a debuggable image the cause is unprovable either way. The
workflow already names the run that can prove it - `android-build.yml` :484,
"A debuggable image cannot settle artifact-only socket attribution" - and
runs it: the `user-build` job drives the same APK by digest on a Play Store
image with `SSHBOSS_REQUIRE_USER_BUILD=1`, where the script's guard (:23)
refuses anything but `ro.debuggable 0` and :214's `else` branch refuses any
process-owned socket outright. That job was green beside both refusals.

The check's verdict on the debuggable image is therefore not evidence about
the artifact in either direction; it is a coin flip that fails master's
Android workflow half the time. The fix is not to loosen the user-build
check but to let the signed job's check say what it knows - reported, the
user-build job decides - on the image where it cannot decide, and to refuse
everywhere it can.

## 2. The chunk list, by priority

### M1 (P1) — the Android launch check decides where it can, reports where it cannot

`tools/android_release_launch_check.sh` :214: a process-owned socket on an
image with `ro.debuggable 1` is reported, not refused, whatever the foreign
row count (the count is printed as the observation it is); the notice names
the user-build job as the decider of that leg and the digest it will drive.
On `ro.debuggable 0` or unreadable the refusal is unchanged. Everything
before :214 - install, start, stays alive, no fatal exception, package and
data directory, `run-as` refused, the listener audit, the force-stop
attribution - is unchanged and still fails the job. The script has no
stand-in test today (`tools/tests` names it only in the signing tests'
workflow assertions), so the chunk adds one: a fake `adb` on `PATH` that
answers every query the script and `tools/check_android_listeners.py` make,
driven through the matrix - debuggable image with a process-owned socket
(refused before, reported after), debuggable image with a surviving row
(still refused), user image with a socket (still refused), no socket (passes
on both), `SSHBOSS_REQUIRE_USER_BUILD=1` on a debuggable image (the guard).
Validated by the stand-in here and by master's Android run after merge.

### M2 (P1) — what master's Windows job says about `6908e41`

The proto and service test binaries' first Windows run since #216 (M1 of
the record above). Read the job's annotations job by job; fix forward
whatever it shows with the same discipline as the double (the fix proven
here as far as the workspace allows, the Windows-only half stated as such);
record. If green, the chunk is the record.

### M3 (P2) — `sessions.rawsettings`: the CA directory and file at connect time

`build_tls_settings` (`crates/sshboss-engine/src/url_and_raw.rs` :1784)
reads `CaCertificateFile` as one PEM and `CaCertificateDir` as every file in
the directory that holds a `-----BEGIN ` block, into one bundle (:1820-1850),
at connect time; `sshboss_proto::tls` (:400-415) adds that bundle to the
root store beside the system roots. The ledger row says what no case has
driven: a session that connects with those values in force. The client key
was done at H3; the CA directory "stays unread at connect time in CI: no
fixture here signs a host key for it" - and none is needed, because the
setting is TLS, not SSH. The chunk: an engine case that starts a `davs://`
loopback server with the test PKI (`sshboss-test-support::generate_test_tls_pki`,
already a dev-dependency, so no certificate leaves the process), writes the
CA's PEM into a directory, opens the site through `connect_gui_site_spec`
with `CaCertificateDir` applied by `apply_raw_settings`, and lists it; the
same with `CaCertificateFile`; and the two refusals - an empty directory
(the bundle stays empty, the system roots do not know the test CA) and a
directory holding another test CA - each refused by the handshake with the
verifier's own words. Runs on every platform that runs the engine crate.

### M4 (P2) — `editing.non-utf8-encodings`: an explicit encoding is consulted before the binary refusal

`edit_remote_file` (`crates/sshboss-engine/src/editor.rs` :177) refuses any
file holding a NUL byte as binary before it looks at `opts.encoding`, and
UTF-16 is the one encoding family in which NUL bytes *are* the text: the
`edit` script command given `-encoding=utf-16le` answers "appears to be a
binary file (contains NUL bytes); pass '-binary' to edit anyway" unless
`-binary` is passed as well - the explicit encoding is never consulted. The
chunk: when an explicit encoding is given, the strict decode decides - it
succeeds and the file is text in that encoding, or it fails and the error
names the encoding; the raw NUL heuristic stays for the no-encoding path. A
local-session editor case (no editor, shell or server): a UTF-16LE file
without a BOM round-trips through the editor double as UTF-16LE with its
endings; a true binary under an 8-bit encoding is refused by the decode, not
misreported as text; the row's wording. The browser editor's own path is the
page's and is not touched.

### M5 (P2) — `automation.powershell` and `automation.dotnet`: a session-backed route through both wrappers

Both rows say the same thing: "No session-backed automation has been
exercised: the harness reads `/api/status`, sets the vault up through one
client and reads that state through the other, so a route that needs a live
session, a grant or a remote server is still unproven through this channel."
The Windows job has what the route needs: Python on the runner (the Rust
live WebDAV cases run there under `SSHBOSS_LIVE_WEBDAV=1`) and the portable
`source/linux/tests/TestDavServer.py` fixture that the service's own live
cases start with `SSHBOSS_TEST_PORT=0` and a `READY <port>` line. The chunk:
`tools/windows_automation_smoke.ps1` starts that fixture, and each client -
the PowerShell module and the .NET client - opens a `dav://` tab to it
through the channel (`POST /api/tabs/open`), lists its root through the tab
(`GET /api/ls`), reads a file back, and closes the tab; the harness reports
the tab id and the listing the fixture served, and the fixture's own log is
compared with what the clients asked for. Validated by master's Windows run
after merge (the pull request lane has no Windows); the wrappers' pin suite
(`tools/tests/test_automation_wrappers.py`) pins the new lines.

### M6 (P3) — `platform.terminal-and-console`: the page's half of a resize

The row's last open sentence is "A resize repainting remains the page's
half": the terminal crate repaints a frame for a new size and the service
bridge forwards a resize, but no case drives the page from a resized
element to the request it sends and the frame it repaints. The chunk: a
jsdom case in the UI suite (Node is in this workspace) that resizes the
terminal's element, asserts the resize request carries the new rows and
columns, and asserts that the next frame's cells are painted at the new
width; plus whatever the page lacks to make that true. Scope is read from
the page's code before anything is written; if the page already does it, the
chunk is the case and the record.

### M7 (P3) — decisions, and what stays carried

Written as the chunks close (§4) and summarized in §5.

## 3. What no chunk here can schedule

PowerShell, a Windows machine or the Windows workflow in the pull request
lane; the Android workflow in the pull request lane, an emulator or a
physical device; a re-run of a master workflow from this workspace (the
token is refused); a third-party SCP, SOCKS, WebDAV, S3, RDP or VNC server;
a KDC outside the Debian job; an independent reviewer; run logs (annotations
only). A green master run keeps no annotations, so *why* the Android check
passed at `49700ea` - no socket row, or a foreign row present - is not
readable from here, and M1 does not depend on which it was.

## 4. Execution record

### M1 — the launch check decides where it can, reports where it cannot

`tools/android_release_launch_check.sh` :214 reads `if [[ $ro_debuggable == 1 ]]`
now: a process-owned socket on a debuggable image is reported and the check
goes on to its success line, whose verdict sentence names the decider ("the
WebView socket this image gives every host was reported rather than charged to
this build (the user-build job decides that leg)"). The foreign row count is
still read and still printed, as the observation it is - one notice when other
live processes hold such a row, another when none does, each saying that the
count is timing and `ro.debuggable` is the attribution. The `else` branch
refuses as before, on a user image with the reason stated ("a user image does
not hand a host that socket, so the row is this build's") and on an unreadable
one with its own; the survivor probe, the `run-as` refusal, the listener audit,
the guard for `SSHBOSS_REQUIRE_USER_BUILD=1` and everything before them are
untouched. `bash -n` passes; the script is run here against a stand-in.

The stand-in existed already - `test_release_socket_verdicts_execute_against_device_fixtures`
drives the whole script with a fake `adb` and a fake `sleep` on `PATH` - and
its matrix had the old decision encoded as `debug-own-only → 1`. It now has
nine cells: the five old ones with that cell turned to 0, plus `debug-no-socket`
(the shape of the green `49700ea` run, whichever it was), `debug-stale-row`
(a row that survives the force-stop is refused on a debuggable image too) and
`unreadable-own-socket` (`ro.debuggable` empty → refused, "nothing excuses the
row"). Each cell asserts the exit code, and the socket cells assert their
verdict text: the reported ones carry "reported rather than charged to this
build" and "the user-build job decides that leg" on the success line, the
refused ones carry "refused: release-process WebView socket" and never the
reported sentence. Nine cells run in 0.9 s with the fake `sleep`. Against the
script as it was, the new matrix fails on three cells; against the script as
it is, it passes.

The static pins in `test_android_release_signing.py` followed: the old
condition string is asserted *absent* ("the foreign row count is timing, not
attribution, and must not decide"), the new one present, the unreadable-image
refusal present, the old refusal text absent, and the deferral's other half
pinned where it lives - `android_emulator_ci.py` still sets
`SSHBOSS_REQUIRE_USER_BUILD=1` for the user-release target, and the script's
guard still reads it - so a later edit that dropped either would fail a suite
rather than silently decide the leg nowhere. Both files compile; the two
modules run 55 tests, OK.

What this does not claim: that the release APK exposes no DevTools socket.
That is the user-build job's verdict, green beside both refusals, and it is
unchanged. The signed job's check on a debuggable image no longer pretends to
decide it; whether the refusal was the artifact's on that image stays
unprovable, as its own text said. M1 landed as PR #218 (lane 47841388041
green: the workspace compile and the offline tests, the GUI crate for the
Android target; the Python harness suite ran the nine-cell matrix there) and
master is `fe4b22f`; master's Android run on it is the first run of the
changed verdict on a device, and its result is recorded in §5.

### M2 — what master's Windows job said about `6908e41`

Read above (§1): one case, the L1 round trip's fixture. Two things came out
of reading the sink beside it. The first is the fixture itself: a time set
through a read-only handle, which Windows refuses - it opens the file for
writing now, with the reason in a comment beside the line. The second is
that the sink had the same mistake in its best-effort directory path:
`apply_directory_time` opened the directory with `File::open`, which on
Windows is refused for a directory (`FILE_FLAG_BACKUP_SEMANTICS` is needed),
and the `let _ =` in front of `set_modified` dropped whatever went wrong - so
a tree downloaded over an SCP tab on Windows got its files' times (the stage
is opened for writing) and not its directories'. The platform crate already
had the right opener for exactly this, `open_path_for_set_times` (`write(true)`
plus `FILE_FLAG_BACKUP_SEMANTICS` on Windows, `File::open` elsewhere), behind
`set_local_file_times`; the chunk adds the mtime-only pair beside it -
`set_local_file_mtime` / `apply_local_file_mtime`, since `scp -p` carries one
time - and the sink calls that, so a refusal is recorded by the platform's
recorder rather than dropped. A platform case,
`a_modification_time_lands_on_a_file_and_on_a_directory`, sets the time on a
file and on a directory and reads both back, on every host that runs the
platform crate; the Windows half of it is the point, and it first runs on
master after the merge. Nothing here compiles for Windows; the lane compiles
the Linux half.

What is still ahead: the service lib's first Windows run since #216 (it is
after the proto in cargo's order). Its result is recorded in §5.

### M4 — an explicit UTF-16 encoding is consulted before the binary refusal

Two defects in `edit_remote_file`, not one. The first is the one the chunk
named: `editor.rs` :177 refused any file holding a NUL byte as binary before
looking at `opts.encoding`, and UTF-16 is the one encoding family in which
NUL bytes are the text - so `edit -encoding=utf-16le` answered "appears to be
a binary file (contains NUL bytes); pass '-binary' to edit anyway" unless
`-binary` was passed as well. The second was hiding behind it: the
line-ending style was read from the raw bytes (`uses_pure_crlf(&original_wire_bytes)`),
where a UTF-16 `\r\n` is `0D 00 0A 00`, so even with `-binary` a CRLF file
came back with LF under `eol=preserve`.

The change: the file is decoded once when an encoding is explicit; for a
UTF-16 label (`is_utf16_label`, in `text_mode.rs`: utf-16, utf-16le, utf-16be
and the ucs-2 spellings) the strict decode decides whether the file is text
instead of the NUL heuristic, and the line-ending style is read from the
decoded text whenever there is one (for an 8-bit encoding the two agree).
Every other explicit encoding keeps the heuristic, because in those a NUL is
a NUL; the no-encoding path is untouched.

The case, `edit_reads_a_utf16_file_through_its_explicit_encoding`
(`engine-editor`, Linux and Windows through the platform's editor double):
"café\r\n" as UTF-16LE without a BOM round-trips and comes back as UTF-16LE
with its CRLF and the appended line in UTF-16; the same text with a BOM gets
the BOM back; a NUL under `windows-1252` is refused as binary as before; an
odd number of bytes under `utf-16le` is refused by the decode, which names
the encoding and does not say "binary". The ledger row cites the case for both
platforms and says what changed; the pin
`test_the_utf16_edit_encoding_case_is_pinned` holds the heuristic's guard,
the decoded-text read, the case's byte-for-byte assertion and the row's
wording. The lane is the first compile.

### M3 — the CA directory and file at connect time, through a handshake

The setting is TLS (`ca_certificate_file` / `ca_certificate_dir`, refused for
SSH sessions at `url_and_raw.rs` :1012-1031), so "no fixture here signs a host
key for it" was the wrong obstacle: what it needed was a TLS server whose
certificate a private CA signs. The test-support crate already generates one
in process (`generate_test_tls_pki`: a root CA, a leaf valid for `localhost`
and `127.0.0.1`, and a `ServerConfig`), so no certificate leaves the process
and none is checked in.

`a_davs_site_connects_through_the_ca_directory_and_file_raw_settings`
(`engine-url-raw`, cited for Linux, Windows and Android): a TLS loopback
server - `webdavs_with_pki`, `tokio-rustls` over a `TcpListener`, answering
`PROPFIND` with the one-file multistatus the editor's fixture uses and 405 to
anything else, a connection the handshake refuses simply ending - and a site
opened through `connect_gui_site_spec` with `apply_raw_settings`, the same
path the GUI and the script `open` take. With `CaCertificateDir=<dir>` (the
CA's PEM beside a file that is no certificate, which the bundle skips) the
session lists `notes.txt`; with `CaCertificateFile=<pem>` likewise; with an
empty directory, with a directory holding another test CA, and with no CA
setting at all, `list_dir` is refused with "certificate" in the error and
never a connection error - the verifier's words for a signer it does not
hold. The engine crate gains `rustls` and `tokio-rustls` as dev-dependencies
for the acceptor; both were already in the lock through the proto crate, so
the lock changes only in the engine's own dependency list. The pin
`test_the_ca_directory_at_connect_time_is_pinned` holds the case, the server,
the two raw settings, the three refusals' word, the manifest and lock lines,
and the row's citation and wording. The lane is the first compile.

### M6 — the page's half of a resize

Read first, as the chunk said to: the request half was already driven
(`the session reports its initial window grid and later window resizes in
order`, `a container-only layout change updates the PTY on the next frame`,
`ResizeObserver on the terminal container updates PTY columns immediately`),
and the canvas backing store's new width with it; the renderer's own
`takeResize` has its case. What no case asserted is the repaint:
`TerminalSession.handleViewportChange` resizes the backing store, sends the
grid if it changed, and then calls `renderer.repaint()`, so the frame already
held is drawn again at the new size - the prompt stays on the screen while
the shell catches up instead of blanking or leaving stale pixels.

The case, `a resize repaints the last frame at the new size before any new
frame arrives` (`ui/tests/TerminalRenderer.test.mjs`, jsdom, the page's own
`TerminalSession`): a frame with "hello" on its first row is painted once;
the container doubles in width and the window fires `resize`; the calls the
canvas context recorded *synchronously after the event* - the handler's own,
with no frame fetched to cause them - are the word's glyphs drawn again and
a clear 180 wide and never one 90 wide; then the PTY request carries
`[20, 4]` after the initial `[10, 2]` and the canvas is 180x72. The first
case written here waited a fixed 20 ms for the first frame and found none:
`poll()` schedules the first fetch one interval after `start()`, so the case
waits for the frame's GET instead. Run here with the UI toolchain this
workspace has (Node 22; `npm ci`, typecheck, build, the suite): 166 tests,
165 pass, none fail; the two page suites (`ClientTest.js`,
`LocalizationTest.js`) pass. The row cites the case under
`ui-terminal-renderer` for Linux, Windows and Android, and the pin
`test_the_terminal_resize_repaint_is_pinned` holds the case's assertions, the
handler's order (resize request before repaint) and the row's wording.

M2, M3, M4 and M6 landed together as PR #219 on lane 47847067118 (green:
the workspace compile, the offline unit tests - the proto round trip's
fixture, the platform's directory time, the engine's TLS handshake and UTF-16
cases among them - the UI suite, and the ledger and repo-state suites), master
`5559c87`. Master's Windows job on `fe4b22f` (47846785933, before this merge)
failed on the same proto fixture again, as expected; the Windows run on
`5559c87` is the first with the fix and the first to reach the service lib.

### M5 — a session-backed route through both wrappers

Both rows said the same thing, and reading the harness confirmed it:
`tools/windows_automation_smoke.ps1` read `/api/status`, set the vault up by
POST, had a path outside `/api/` refused, and the .NET client read the vault
state the module had written - a read, a write and a guard, none needing a
session. What a session needs was already on the runner: Python, and the
portable `source/linux/tests/TestDavServer.py` the Rust step of the same
Windows job starts under `SSHBOSS_LIVE_WEBDAV=1` (port 0, `READY <port>`,
Basic auth `testuser`/`testpass`, files in memory). The channel reaches
`dispatch_async` (`sshboss-tauri/src/lib.rs` :130), so the remote listing
route answers through it.

The harness now starts that fixture the same way, seeds one file into it by
a direct PUT (the fixture is the server; the claim under test is the
service's own session to it), and each client - the PowerShell module and
the .NET client - opens a `dav` tab with the body the service's live WebDAV
case opens one with, lists the root through the tab and has to find the
seeded file's name among the entries, and closes the tab. Both new calls that
can meet a busy service go through `Invoke-WhenReady`; the .NET program
prints `open=`, `list=`, `entries=` and `close=` before it decides, so a red
run's annotation says which half failed. The fixture is killed in `finally`.
The pin `test_the_harness_drives_a_session_backed_route_through_both_clients`
holds the fixture start, the seeded file, both clients' open, list and close,
the retry count (now four) and the body's agreement with the live case's.

No PowerShell exists in this workspace, so the script's syntax is checked by
reading it twice and by the Windows job on master after the merge; the pin
suite checks its text. That first run's result is in §5.

### M7 — decisions, and what stays carried

**Decided this cycle, with the evidence that decided it:**

- *A debuggable image's process-owned socket is reported, not refused*
  (M1). The refusal punished the image for a property of the test
  environment, and four green runs at `49700ea`, `3e11224`, `94b05e1` and
  `6908e41` were coin tosses the check could not explain. The check now
  says what it saw, and the user-build job decides the leg it can decide.
  Master's Android run on `5559c87` (47851543823) is the first under the
  new rule and was green at the first attempt.
- *A directory's time is the platform's to set* (M2). The SCP sink opened
  the directory itself and Windows refused silently; the platform's
  `apply_local_file_mtime` opens it for writing and is proven by a case
  that runs wherever the platform crate runs. No sink opens a directory
  for its time again.
- *The CA directory and file are consulted by the handshake, not by a
  verifier's text match* (M3). A `davs` site whose signer the directory
  holds connects and lists; one whose signer is absent is refused with the
  verifier's own words. A signing fixture for an SSH host key was the
  first idea and is not what the raw settings mean.
- *The automation wrappers' session-backed route uses the stdlib WebDAV
  fixture as its server* (M5). The claim under test is the service's own
  session through the automation channel, so a loopback server is the
  right witness and a third-party server would test the server.
- *The binary heuristic yields to an explicit UTF-16 encoding* (M4), and
  *the page repaints on resize* (M6) - both narrowings, no design left open.

**What stays carried** (from cycle 9's list, minus what this cycle
closed): Kerberos cross-realm, expired tickets and Windows SSPI; RDP, VNC,
SPICE and X11/Waypipe against real servers; third-party servers of every
protocol; physical devices and a SAF provider outside the emulator's; a
Kotlin compile in the pull request lane; the SFTP v3
empty-directory-replace window; runners refusing symlink privilege or a
console; a workflow re-run from this workspace; loopback WebDAV on
Android's device half; `live_webdav_gui_upload_download` on Windows;
whether the Debian package build should re-run the whole workspace test
suite. Closed by this cycle and so off the list: the Windows
session-backed automation route (M5, with its first run in §5), the CA
directory at connect time (M3), the Windows sink time (M2), the launch
check's ambiguity (M1).

## 5. Final state

**Pulled from the runs, not predicted.** Three lanes, all green at their
heads: 47841388041 on `d3186e1` (M1, PR #218), 47847067118 on `5cf52ec`
(M2-M4, M6, PR #219) and 47852567363 on `2a78c48` (M5, PR #220). The
record's own branch lost remote access with #220 open and green; the
merge was made from the next cycle's branch with the head unchanged.

**Merged:** #218 → `fe4b22f`, #219 → `5559c87`, #220 → `32e1974`.

**Master on `fe4b22f` (M1 alone):** X2Go 47846785944 and Cross-OS
47846786103 green; Windows 47846785933 red on the proto fixture
(`tree_source_and_sink_round_trip_a_nested_tree_with_times`, `scp.rs:2070`)
that M2 fixes - the same sentence as every Windows run since `811c4db`,
and nothing else; Android 47846785957 and Debian 47846786471 were
cancelled by the `5559c87` push before they finished, so M1's first
device run is the next Android run.

**Master on `5559c87` (M1-M4, M6):** Windows 47851544159 **green** - the
first since #216; its workspace-test step passed with the fixture M2
fixed and carried the engine, platform and service binaries past it for
their first Windows run in the same span. Android 47851543823 **green**
under M1's rule, decided at the first attempt. X2Go 47851543921 and
Cross-OS 47851544037 green. Debian 47851544095 was still running when
this record was written from the next cycle's branch; its end is in
[the 32e1974 audit](incomplete-feature-audit-32e1974.md) §1.

**Master on `32e1974` (M5):** the Windows job is the rewritten smoke's
first run. Its result is recorded in
[the 32e1974 audit](incomplete-feature-audit-32e1974.md) §4 (N1), which
was written after it ended; this record does not predict it.

**No run covers:** a third-party WebDAV server for the wrappers' route; a
device's own SAF path for the UTF-16 edit; an SSH host-key signing
fixture, which is not what the CA settings mean.

**Ledger:** 73 verified / 43 partial / 3 missing (119 rows) at the close,
unchanged by this cycle - six rows narrowed (`scp.curl-file-transfer`,
`sessions.rawsettings`, `editing.non-utf8-encodings`,
`platform.terminal-and-console`, `automation.powershell`,
`automation.dotnet`), none flipped; the three `missing` rows are the
recorded exclusions of cycles 1-9.

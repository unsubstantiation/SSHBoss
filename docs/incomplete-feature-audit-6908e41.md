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
- Android 47823194601: FAILURE in the signed job's release-launch check,
  with the user-build job green beside it - the second such refusal (the
  first was 47743563060 at `94b05e1`, user-build job 146394960144 green
  there too), with 47752191088 green at `49700ea` between them and no GUI
  change in any of those merges.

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
unprovable, as its own text said. Master's Android run after the merge is the
first run of the changed verdict on a device; its result is recorded in §5.

## 5. Final state

Written when the cycle closes.

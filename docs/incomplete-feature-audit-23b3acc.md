# Incomplete-feature audit — `23b3acc`

> **Superseded on 2026-12-07 by [the audit at 49700ea](incomplete-feature-audit-49700ea.md).** This document stays for its records; the current chunk list and its execution record live there.

Baseline: `23b3acc` (master, the merge of PR #212, which executed every chunk
of [the ed3ed0c audit](incomplete-feature-audit-ed3ed0c.md)). Branch
`arena/77c81f59-sshboss`, pull requests #213 and #214 (the follow-up that
made K2's cross-server helper portable). This is a source-level audit of
what is incomplete *at this baseline*, a prioritized list of workable chunks,
and the record of executing them. Rows the earlier audits closed stay closed
unless the evidence shows they are not.

Method: read the tree and the ledger, not the older documents' claims about
them; read what master's own workflows reported for the baseline commit, step
by step through the jobs API and the annotations its steps wrote; run every
repository gate that runs without a Rust toolchain; and use the
`pull-request-checks` workflow as the only available Rust compiler, the
Windows job the only PowerShell. No physical device, emulator, third-party
server, real desktop session or independent reviewer exists in this
workspace, and nothing below claims their evidence. Where a fixture is
stdlib-only, it was run here against a real client before a case was written
against it. `docs/linux-feature-inventory.md` embeds the line number of every
cited case, so it is regenerated as the last step before any commit that
touches a cited source.

## 1. What master said about the baseline (read first)

**Every workflow green, and the two things the previous audit left waiting
were answered.** Windows 47687130699: the Rust step (18:56-19:11Z) green,
which is J2's re-bind case on Windows; the new step "Self-test the Windows
listener audit against stand-in processes" ran for the first time and passed
in five seconds (19:19:32-19:19:37Z) - six stand-ins, each outcome the one it
was built for, on a script written without a PowerShell to try it in; the vault
smoke after it took one minute forty-seven and the automation and Explorer
smokes followed, all green. Debian 47687130655: both jobs green, the live
step (19:06-19:08Z) carrying J2's SFTP drop and J3's FTP and WebDAV drops.
Android 47687130628, X2Go 47687130682 and cross-OS 47687130635: green.

**The ledger's own word for what is missing:** three capabilities are
`missing` - `desktop.launcher-prefix`, `platform.prefix-lookup`,
`automation.upstream-xml-compatibility` - and each records an exclusion, not
debt: there is no separate core to look up, and the XML log carries this
program's namespace by decision. The one product gap the ledger names is
`scp.curl-file-transfer`'s recursive D/E wire streams, deferred pending a
design for untrusted records and partial-tree cleanup; it stays deferred. So
this audit's chunks are the carried list again, in the order the previous one
left them.

## 2. The chunk list, by priority

### K1 (P1) — `gui.remote-delete`: S3's real server drops a queued delete

FTP and WebDAV have real-server drop cases since J3; S3 keeps a mock-only one
for the tree delete, and its fixture drops only a GET. The S3 fixture's one
response path gets the WebDAV fixture's hook: on the first successful DELETE
of a marked key, after the store has removed the object and before a byte of
the reply is written, it shuts the connection down. The case is the WebDAV
case's shape over S3's signed, TLS loopback: the queued delete fails with one
removal counted while two objects are gone, and the retry *alone* removes the
rest and the folder marker - the tab never reconnected, its session the same
object. *Acceptance:* the lane and the Debian live step green with the case.

### K2 (P2) — the live WebDAV cases run on the Windows runner

`sync.one-way` says "Windows service evidence uses the mock provider; the
live WebDAV case is Linux-only", and `editing.non-utf8-encodings` says the
same in its words (`transfer.ascii-automatic` was listed here as a third and
is not: it cites the engine's loopback cases and never cited the service's
live one - corrected while editing the ledger). The four live WebDAV
cases name `/usr/bin/python3` and carry a Linux-only `cfg`; the fixture is
stdlib and the Windows job has `python`. Three of them are self-contained
protocol-level cases (cross-server trees, encoding + interrupted delete, the
J3 queued-delete drop) and go portable: a shared `python3()` picks `python`
where that path does not exist, the `cfg` comes off (the gate still decides
whether a case runs), and the Windows job's workspace test step sets
`SSHBOSS_LIVE_WEBDAV=1`. The fourth (`live_webdav_gui_upload_download`) keeps
a Unix symlink arm and stays Linux-only - carried.
*Acceptance:* the Windows job green with the three portable cases in its
Rust step; a red step names the case and the panic.

### K3 (P2) — `security.gui-api-token`: the Windows walk gets its sampling window

The Linux walk "samples that tree for three seconds as well as at the idle
moment, so a listener a child opens just after the window appears is caught";
the PowerShell walk is one call, and J1 left that as the row's gap. The
audit gets `-Watch <seconds>`: the tree walk and the routable-address check
repeat every quarter second for the window, and any routable listener seen at
any sample refuses. The self-test grows the case that proves the window: a
stand-in whose child starts a listener on `0.0.0.0` *after* the first sample,
which a single call passes and a `-Watch` call refuses. The smoke's three call
sites pass the window. *Acceptance:* the Windows job's self-test step green
with the late listener refused, and the smoke green with the window.

### K4 (P3) — decisions, and what stays carried

The recursive SCP D/E wire streams stay deferred with their design list. The
Windows session-backed automation route, the CA directory at connect time,
SOCKS4/Telnet/local-command proxies, Kerberos cross-realm, RDP/VNC/SPICE,
third-party servers, physical devices, a Kotlin compile in the pull request
lane: carried as before. Loopback WebDAV on Android's device half stays out:
the Android job runs the service crate on its Linux host and the emulator
smoke drives the installed app, which has no Python to spawn.

## 3. What no chunk here can schedule

PowerShell or a Windows machine in this workspace (K2 and K3 are written
blind and read through step conclusions and failure annotations); a re-run of
a master workflow from this workspace (the token is refused); an emulator; a
physical device; a third-party server; a KDC outside the Debian job; an
independent reviewer.

## 4. Execution record

### K1 — S3's real server drops a DELETE; the same session retries

`TestS3Server.py` gets `SSHBOSS_TEST_DROP_DELETE=<url path>`, the WebDAV
hook's shape on the fixture's one response path: `send_bytes` checks the
mark before the status line goes out, on a DELETE answered 204 - after the
store removed the object - and shuts the connection down without a byte of
reply; once only, the mark is cleared. The fixture is TLS-only and verifies
real SigV4 before routing (an unsigned curl gets 403 on every method, plain
HTTP nothing), so it was probed by importing the module and signing with its
own helpers over `http.client.HTTPSConnection` with the fixture's CA: PUT,
PUT, the marked DELETE met `RemoteDisconnected` with the object gone, a
second DELETE was answered 204, a GET of the dropped object 404.
`live_s3_queued_delete_retries_on_the_same_session` queues a recursive
delete of `/photos/partial` (a, b, c; the mark on b): the row fails with
exactly one removal counted while a and b are gone and c stands, retryable;
the retry alone - the tab's session the same `Arc`, never reconnected -
completes with two removals, c and the folder marker (`remove_dir` lists
the prefix empty, then DELETEs `<key>/`; the client and the fixture both
exclude a directory's own marker from its listing, and the listing is a
`BTreeMap`, so a is acknowledged before b is dropped), and the folder is
gone. The lane (`SSHBOSS_LIVE_S3=1` at the job level) and the Debian live
step carry it. First run: the lane on this branch, run 47734152853 on
`1905944`, green - the workspace unit test step carried the case under the
job-level `SSHBOSS_LIVE_S3=1` on its first run, with no fix needed. On the
merge `3e11224` the Debian job's "Exercise live protocol integration tests"
step (run 47738660608, 03:16:26-03:17:48Z) carried it green as well. That
run's other job, the .deb packaging, failed its "Smoke test the native
window" step - the `SSHBoss` window belonged to the right pid and never
mapped in 120 s, where the same step took nine seconds on the previous
merge (47687130655); nothing in this cycle is in the binary (every Rust
change is test code), so it is read as a runner flake and the Debian run on
the follow-up merge (47743563029) is its re-test.

### K2 — the live WebDAV cases on the Windows runner

Three of the four live WebDAV cases are self-contained protocol-level cases
(cross-server trees, sync encoding + interrupted delete, the J3
queued-delete drop); they lose their Linux-only `cfg` and spawn the fixture
through a shared `python3()` - `/usr/bin/python3` where that exists, `python`
otherwise, the name the Windows runner has. `live_webdav_gui_upload_download`
keeps a Unix symlink arm (the `.filepart` symlink resume case) and stays
Linux-only: carried. The Windows job's "Run the Rust workspace unit tests"
step sets `SSHBOSS_LIVE_WEBDAV=1`. The fixture was read for Windows hazards
rather than assumed portable: no POSIX-only API, the delete hook keys on the
URL path (no `normpath`), the cases' names are Windows-safe. The pull
request lane is Linux-only, so the first Windows run of these is the master
job on the merge. The ledger: `sync.one-way` and `editing.non-utf8-encodings`
said the live case was Linux-only and now say what runs where. First run:
the Windows job on the merge `3e11224` (run 47738660683) failed to compile
the service crate's tests, and the Cross-OS job's Windows export
(47738660621) on the same error: `live_webdav_cross_server_trees` calls
`exercise_cross_move_destination`, which kept its own Linux-only cfg - the
lane is Linux, so it could not see what Windows would; my scan of the
cases' helpers had covered the four `exercise_webdav_*` ones and missed
this. The helper is portable too: it spawns the stdlib fixture itself
through `python3()`, and its S3 branch is chosen by the destination
directory at run time. The pin now walks every test-module function the
three cases reach, through helpers, and refuses a target-os cfg or a bare
`/usr/bin/python3` spawn in any of them. Second run: the Windows job on the
follow-up merge `94b05e1` (run 47743563016) - the compile step that had
caught it green in nine minutes, "Run the Rust workspace unit tests" green
03:48:40-04:03:36Z with the three cases in it under `SSHBOSS_LIVE_WEBDAV=1`,
their first run on a Windows runner, no fix needed; the Cross-OS job's
Windows export (47743563083) green with all four of its jobs.

### K3 — the Windows walk samples a window

`Assert-GuiListeners` takes `-Watch <seconds>`: the tree walk
(`Get-ProcessTree`, the BFS it did inline before) and the routable-address
check repeat every quarter second until a deadline, at least once; a
routable listener at any sample is the same refusal as before, the listener
query stays the one copy inside the loop, and the verdict names its samples
(`over N sample(s)`). The record, own-listener and probe checks stay once,
as the Linux walk's do. The smoke's three call sites pass `-Watch 3`. The
self-test's new case starts a stand-in with `-LateChild`: its child exists
at once - in the tree - but has `-LateStart` and binds nothing until
`<port file>.go` appears; the idle call passes it, the go-file is written,
and `-Watch 8` refuses it at a later sample. The inventory test pins the
window, the call sites, the two-copies rule and the rows. Written blind (no
PowerShell here). First run: the Windows job on `94b05e1` (run 47743563016) -
"Self-test the Windows listener audit against stand-in processes" green
04:11:29-04:11:35Z, six seconds in which the idle call passed the late
stand-in and the `-Watch 8` window refused it; "Smoke test native vault
placement, permissions and unlock" green 04:11:35-04:13:30Z with its three
`-Watch 3` audits, eight seconds longer than the last run without the
window; the automation, Explorer and URL smokes after it green. No fix
needed.

## 5. Final state

Every chunk of this audit is merged: K1 in pull request #213 (`3e11224`),
the K2 helper fix in #214 (`94b05e1`), K3 in #213. Master on `94b05e1`:
Windows build 47743563016 green (Rust step 03:48:40-04:03:36Z with K2's
three cases; self-test 04:11:29-04:11:35Z and smoke 04:11:35-04:13:30Z with
K3's window; automation, Explorer and URL smokes green); Debian build
47743563029 green (live step 03:59:20-04:00:42Z with K1's S3 case and the
J2/J3 drops; the packaging smoke that had flaked on `3e11224` green in
eight seconds); Cross-OS backup portability 47743563083 green on all four
export/import jobs; X2Go KDrive integration 47743563011 green; Android
build 47743563060 red on its signed-APK job alone, and not on anything this
cycle changed: step 25's release launch check refused the release process's
WebView DevTools socket with no foreign row alive on the debuggable
`google_apis` image (`ro.debuggable 1`, foreign rows 0) - the ambiguity
docs/android.md records, where a WebView host gets such a socket whether or
not its code asked and the check refuses whenever this build is the only
process holding one. The same step passed on 23b3acc (47687130628) with a
foreign row present; nothing here is in the APK (sha256 56b3a960...); and
the `user-build` job, the non-debuggable image that can attribute the
socket, is green on that APK. The signed job's check deferring to that job
on a debuggable image is a candidate for the next audit. The ledger rows `gui.remote-delete`,
`sync.one-way`, `editing.non-utf8-encodings` and `security.gui-api-token`
say what runs where, and the inventory test pins it: the S3 fixture's hook
and the Linux-only S3 case, the three portable cases and every helper they
reach free of a target-os cfg and of a bare `/usr/bin/python3`, the Windows
Rust step's gate, the audit's window and the smoke's three call sites.

Carried, unchanged: the recursive SCP D/E wire streams with their design
list, the Windows session-backed automation route, the CA directory at
connect time, SOCKS4/Telnet/local-command proxies, Kerberos cross-realm,
RDP/VNC/SPICE, third-party servers, physical devices, a Kotlin compile in
the pull request lane, X11/Waypipe over a jump host, the SFTP v3
empty-directory-replace window, runners refusing symlink privilege or a
console, a workflow re-run from this workspace, loopback WebDAV on
Android's device half - and, new here, `live_webdav_gui_upload_download`'s
Unix symlink arm.

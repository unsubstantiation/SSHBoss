# Incomplete-feature audit — `8d1cbc6`

> **Superseded on 2026-12-06 by [the audit at b09a993](incomplete-feature-audit-b09a993.md).** This document stays for its records; the current chunk list and its execution record live there.

Baseline: `8d1cbc658e3050e8e42a741eacc31286ca8d08f0` (master, the merge of PR #208,
which executed every chunk of [the 80f5367 audit](incomplete-feature-audit-80f5367.md)).
Branch `arena/5f10a7e1-sshboss`, pull request #209. This is a source-level audit
of what is incomplete *at this baseline*, a prioritized list of workable chunks,
and the record of executing them. Rows the earlier audits closed stay closed
unless the evidence shows they are not; two are (G1 by the emulator, G2 by the
Windows job's own step list), and both are below.

Method: read the tree and the ledger, not the older documents' claims about
them; read what master's own workflows reported for the baseline commit, step
by step through the jobs API and the one annotation the Android smoke wrote;
run every repository gate that runs without a Rust toolchain; and use the
`pull-request-checks` workflow as the only available Rust compiler. No physical
device, emulator, third-party server, real desktop session or independent
reviewer exists in this workspace, and nothing below claims their evidence.

## 1. What master said about the baseline (read first)

**Every workflow ran with jobs, and four of the five were green.** Debian
47619120452: both jobs green — the Linux checks (live protocol, Kerberos,
schema, tools suite) and the `.deb` package with its custom-prefix and
desktop-action smokes; the first Debian package since `f4bf01d`. Windows
47619120481: green — the portable Tauri application built, the vault placement
and unlock smoke, both automation clients against the running window, the
Explorer action and the URL registration; the first MSVC build since `f4bf01d`.
X2Go 47619120431 and cross-OS backup 47619120405: green.

**Android 47619120453 was red at the smoke step only.** The signed APK was
built ("Build signed release APK", 06:55–07:01Z — the C8 Kotlin compiled),
verified, uploaded, and the user-image job is green. The smoke's annotation
names the cause, and it is the previous audit's own F4: the filter, the sort
and the OpenSSH import passed, and the key/session import inside the `initial`
phase returned 409 — "Disconnect remote sessions, close terminals, and wait for
connection attempts to finish before restoring". The import is a restore-class
route (`ensure_full_restore_quiescent`) and `initial` keeps a remote tab
connected by the time the site manager runs. The round trip was in the wrong
phase; no local gate could have seen it. That is G1.

Nothing here is ship-blocking: the three build workflows load, the package
builds, and the Android smoke's remaining failure has a named cause. The rest
of the list is about evidence that exists but is not read, a suite that runs
nowhere, and the platforms a host-only case leaves out.

## 2. The chunk list, by priority

### G1 (P0) — `sessions.site-manager`: the key/session round trip moves to the backup path (from the emulator's verdict)

- **Done when:** `verifyAndroidSiteManager` keeps filter, sort and the
  OpenSSH import and cleans up its sites; the key/session export → delete →
  import → fields round trip is `verifyAndroidKeySessionRoundTrip`, run by
  `restart_and_run backup-roundtrip` on the backup-only path, where the
  restarted process has the vault locked and no tab; the phase asserts the 409
  itself with a tab open before it completes the round trip; the ledger row,
  the triage, the plan and the previous audit record the run, the refusal and
  the move; the inventory case pins the split.
- **Verified here:** the generated expression compiles under the template case;
  the suite and the gates. **Not provable here:** the moved phase's own run —
  it is master's Android job on this pull request's merge.

### G2 (P1) — `security.gui-api-token`: the ledger says nothing audits the Windows tree; a Windows tree audit runs on every master push

- **Found:** the row's gap ends "nothing audits Windows or Android this way
  (the Android smoke checks the app's own listeners but not a tree)", and the
  triage row says "Windows's and Android's trees are still unaudited".
  `tools/check_windows_native_listeners.ps1` is the Windows counterpart of
  `tools/check_native_listeners.py`: it reads the activation record (owner-only
  DACL, 127.0.0.1 endpoint, 64-hex token), walks the GUI's process tree through
  `Win32_Process` parent links, requires the window to own exactly one listener
  on that loopback port, refuses any tree process listening on a non-loopback
  address, and sends the unauthenticated HTTP and wrong-token ACTIVATE probes
  expecting silence. `tools/windows_container_gui_smoke.ps1` invokes it at
  three points of the "Smoke test native vault placement, permissions and
  unlock" step, green in master run 47619120481. On Android,
  `tools/check_android_listeners.py` attributes every listening socket in
  `/proc/net/tcp{,6}` by UID and requires the app's UID to own none: every
  process the app can spawn inherits that UID, and the WebView's sandboxed
  renderers hold isolated UIDs without the INTERNET permission, so the UID
  check is the tree on Android by construction — the row's "but not a tree"
  is wrong in both directions.
- **Done when:** the row's gap and acceptance and the triage row say what runs
  on each of the three platforms and name the run; the Android tool enumerates
  the processes that hold the UID and names them in its line, so the tree it
  covered is in the evidence rather than in a comment; the residual is stated
  plainly (the Windows audit has no live-child case and no single-call sampling
  window, nothing on any platform establishes IPC isolation, an active
  session's sockets are observed only at the sampled moments).
- **Verified here:** both scripts read line by line against the Linux one; the
  Windows step's conclusion through the jobs API; the Android tool's tests.
  **Not provable here:** a Windows or Android run of anything changed.

### G3 (P1) — the live SFTP suite runs on pull requests, and one of its cases runs at all

- **Found:** the service crate's live cases are gated by `SSHBOSS_LIVE_*`
  variables that only the Debian job's "Exercise live protocol integration
  tests" step sets, and the pull request lane skips every `live_` test. One
  case, `live_sftp_restored_interchange_authenticates_across_backends`, is
  gated by `SSHBOSS_LIVE_SFTP_BACKUP`, which no workflow, script or document
  sets: it has never run in CI. The fixture the SFTP live cases need is
  `source/linux/tests/TestSftpServer.py` (paramiko) and `ssh-keygen`, both
  within reach of the pull request lane, which already installs packages.
- **Done when:** the pull request lane installs `python3-paramiko`, sets
  `SSHBOSS_LIVE_SFTP` and `SSHBOSS_LIVE_SFTP_BACKUP`, and skips only the live
  families whose fixtures it lacks (`live_s3`, `live_ftp`, `live_ftpes`,
  `live_ftps`, `live_webdav`); the Debian step sets the backup variable too;
  the triggers test pins the lane; a `ci_test_execution` rule refuses a
  `SSHBOSS_LIVE_*` gate that no workflow sets, so a case cannot be silent
  again.
- **Verified here:** the gates test and the workflow tests; the pull request
  run is the first CI run of the interchange case and of the SFTP live cases
  in this lane. **Not provable here:** nothing — this is the point of the
  chunk.

### G4 (P1) — `gui.server-monitor`: a real machine's readings through an authenticated exec channel

- **Found:** the row says no case has read a real server's `/proc/stat`,
  `/proc/meminfo`, `lscpu`, `df -Pk` through an authenticated SSH exec channel;
  the parsers are unit-tested against recorded text. The SFTP fixture's
  `check_channel_exec_request` runs the command in a real shell on the runner
  and streams stdout, stderr and the exit status — the monitor's probe
  (`PROBE_COMMAND`, a plain `sh` line ending in `true`) runs through it
  unchanged, and `MonitorRegistry::sample` needs only a connected SFTP tab.
- **Done when:** a `live_sftp_monitor_*` case starts the fixture, opens a tab
  through the host-key flow, requests `POST /api/monitor/sample`, and
  cross-checks the parsed snapshot against the runner's own files: `MemTotal`
  from `/proc/meminfo`, the CPU count from `lscpu`, the root mount's size from
  `df -Pk /`, the hostname and an uptime no greater than `/proc/uptime`. The
  row names the case and the step it runs in.
- **Verified here:** G3's lane runs it before merge; the first run is that
  lane's, and a failure names the assertion.

### G5 (P2) — `editing.encoding-policy`: the three end-to-end cases run on Windows

- **Found:** the row says the three cases that drive a download, an edit and
  an upload as one round trip are `#[cfg(unix)]` because their editor double
  is a shell command. `spawn_editor_process` on Windows splits the editor on
  whitespace, runs the program directly with the path appended and no shell —
  so a double must be a real program whose code fits one whitespace-free
  token: `python -c` with a space-free expression
  (`open(__import__('sys').argv[1],'a').write('x')`, a delayed rename-save, a
  server change then a save). The Windows job runs Python already.
- **Done when:** the three cases are `cfg(any(unix, windows))` with the
  platform's double; the row says Windows drives the round trip and names the
  Windows job's step.
- **Verified here:** the lane compiles the cases (they are Unix there). **Not
  provable here:** the Windows run — only master's Windows job runs them, and
  a failure there names the test and its message.

### G6 (P2) — `platform.terminal-and-console`: a PTY's own output in the rendered screen

- **Found:** the row says the screen, the key path and the polling are each
  covered on their own and what is missing is a PTY's own output arriving in
  the rendered screen. `TerminalScreen::advance` is the parser-to-screen path
  and `libc` is already a dependency: a Unix case can `openpty`, run `sh` under
  the slave with an 80×24 window, feed the master's bytes to the screen and
  read `all_text()`, then resize the PTY to 40 columns and read a long line
  wrapped across three rows.
- **Done when:** the case exists, runs in every Linux job (the pull request
  lane included), and the row names it.
- **Verified here:** the pull request lane runs it.

### G7 (P3) — Decisions, and what stays carried

- Kerberos cross-realm and expired-credential cases would extend the Debian
  job's isolated KDC fixture, which only master runs; Windows SSPI has no KDC
  on the runner; delegation review needs an independent reviewer. Recorded,
  not attempted.
- `transfer.filepart-resume` is a product decision the row already states
  correctly; `scp.curl-file-transfer` (recursive D/E streams) waits on a design
  for untrusted records; `locale.translations` waits on speakers and a CLDR
  plural design.
- Carried unchanged: X11/Waypipe viewers, the Windows session-backed
  automation route, physical devices, E2's SFTP v3 window, a Kotlin compile in
  the pull request lane.

## 3. What no chunk here can schedule

An emulator (master's Android job only); a physical device; a third-party
server; a real desktop session; a KDC outside the Debian job; a Windows runner
outside master's Windows job; an independent security reviewer.

## 4. Execution record

### G1 — the round trip moved to the backup path (done; `8664f1c`)

The site manager phase keeps filter, sort and the OpenSSH import and deletes
its two imported sites at its end. `verifyAndroidKeySessionRoundTrip` runs
after `backup-restore` through `restart_and_run`, asserts the vault is locked,
exports the two round-trip sites, is refused with 400 on another password,
opens a tab and is refused with 409, closes the tab, deletes both sites,
imports the export back (`imported: 2`, no skips), checks `HostName`, `Port`
and `User` on both (one defaulted to 22) and deletes them again. The export is
asserted to carry no plaintext site name — it is `offlineotp_vault::seal`
ciphertext, AES-GCM over the whole JSON with only the file magic clear. The
row, the triage row, the plan and the previous audit name both phases and the
refusing run; the inventory case pins the split. Tools suite 433 green, gates
green. The moved phase's first run is master's Android job on this pull
request's merge; a failure names the phase in its annotation.

### G2 — the row names both audits; the Android tool names its tree (done)

The row's gap now says what runs where: the Windows walk
(`check_windows_native_listeners.ps1`, three call sites in the vault smoke,
run 47619120481), the Android UID attribution as the tree by construction, and
the residual (IPC isolation, a transferring session's sockets, no live-child
case or single-call sampling window on Windows). The Android tool reads
`ps -A -o PID,UID,NAME`, names every process holding the UID in its line and
refuses a table that shows none; two host cases cover it. Two suites joined the
checker's registry so the citations are verified against source:
`windows-native-listeners` (its cases are the script's seven refusals, each a
`throw`) and `android-listeners` (the tool's nine host cases). The inventory
case pins the walk, the call sites, the naming and the row. Triage row, plan
and inventory regenerated.

### G3 — the live SFTP cases run on pull requests; the silent gate is a rule (done)

`check_ci_test_execution.py` refuses a `SSHBOSS_LIVE_*` gate no workflow sets.
Red on the real tree for exactly `SSHBOSS_LIVE_SFTP_BACKUP` before the fix (a
first draft also flagged `SSHBOSS_LIVE_X2GO`, which the X2Go job sets
single-quoted: the rule reads either quote style, and a case pins that). The
pull request lane installs `python3-paramiko`, sets both SFTP gates on its
test step and skips `live_s3`, `live_ftp` and `live_webdav` by name instead
of every `live_` case; the Debian step sets the backup gate too. The triggers
test pins the lane; the backup row cites the interchange case.

**The lane's first run of them (47626116475) aborted:** the step had the
Debian live step's gates but not its stack - `RUST_MIN_STACK=16777216` is set
only there - and `live_sftp_connection_hostkey_upload_download` overflowed its
thread's default stack, so the whole test binary died with SIGABRT before any
later case ran; the annotation's last line names the thread and the signal.
The lane now sets the same stack size and the triggers test pins it. The
interchange case's verdict is the next run's.

### G4 — a real machine's readings through the exec channel (done; first run is the lane's)

`live_sftp_monitor_reads_this_machine_through_the_exec_channel`: the paramiko
fixture's exec channel runs the probe in a real shell on the runner; the case
opens a tab through the host-key flow, requests `/api/monitor/sample`, requires
`status: ok` with an empty error, and compares the snapshot's `MemTotal`, CPU
count, hostname and uptime with `/proc/meminfo`, `/proc/stat`,
`/proc/sys/kernel/hostname` and `/proc/uptime`, the CPU model with `lscpu`
where it exists, and the root disk's size with `df -Pk /` where the root is a
`/dev` device (it says so and skips otherwise rather than copying the parser's
pseudo-filesystem list). The row and the triage row say what now runs and what
stays recorded-text (the vendor paths, the deadline and the cap).

### G5 — the three editor cases run on Windows (done; first run is master's Windows job)

`cfg(any(unix, windows))` with a platform double: Unix keeps its shell command;
Windows, whose spawn splits on whitespace with no shell, gets `python -c` with
code that is one whitespace-free token reading the path from `argv[1]` - an
append, a delayed rename-save, a server change then a save (the server path
spelled with forward slashes, since a backslash in a Python literal is an
escape, and refused by name if it holds whitespace). Three slips in writing
that block blind were caught by reading the bytes back: a Python-escaped
backslash produced a char literal holding an escaped quote, which compiles and
tests the wrong character.

### G6 — a PTY's own output in the rendered screen (done)

`a_real_pty_output_reaches_the_rendered_screen` in the terminal crate:
util-linux's `script -q -e -f -c … /dev/null` runs `sh` under a fresh PTY and
relays the master's bytes, which the case asserts arrive with CR LF - turned
by the line discipline, not written by the case - and feeds to
`TerminalScreen::advance`; the screen shows the line as written, a
200-column line wrapped over three rows, nothing after it, and the cursor on
the row after. A first draft opened the PTY with `libc::openpty` as a
dev-dependency of the terminal crate; the hygiene gate's crate-boundary rule
refused it (OS bindings belong to `sshboss-platform`), and `script` needs no
binding at all. Linux jobs only, the pull request lane included.


### Final state

**Pulled from the runs, not predicted:** the host-key live case needs the
Debian live step's stack (`RUST_MIN_STACK=16777216`, now in the lane and pinned
by a test); the PTY case's first run failed on two counting assertions of mine
(all_text trims the trailing newline, so nothing follows the line; the first
line holds row 0, so the 200 columns fill rows 1 to 3 and the newline lands
the cursor on row 4) - corrected in `eb3537f`, green in the lane on that
commit.

**G1:** the first run of `verifyAndroidKeySessionRoundTrip` is master's
Android job on this merge (the `backup-roundtrip` phase, no tab open).

**G2:** the two new checker suites and the pin test are green in the lane
(47626116475, 47628229647). The Windows script itself runs only in master's
Windows job (three invocations in the vault smoke, green at the baseline in
47619120481); on Android the UID attribution is the tree by construction.

**G state:** the host-key case is green in the lane on `eb3537f` (47629563910,
job 146018713784) and passed in master's Debian live step at the baseline; the
interchange case and G4's monitor case got their first CI run there, in the
same green job. The lane skips live_s3/live_ftp/live_webdav by name, and those
three plus the SFTP cases are the service crate's live cases, so the lane's
live run is exactly the SFTP suite.

**G4:** first run green in the lane on `eb3537f`; it also runs in master's
Debian live step.

**G5:** the Unix side is green in the lane on `eb3537f`; the Windows doubles'
semantics were checked here by running the same Python one-liners on this
machine (append after CRLF, a delayed rename-save, a server change then a
save) - the cases themselves first run in master's Windows job on this merge.

**G6:** green in the lane on `eb3537f` after the counting fix; Linux only
(`#[cfg(unix)]`, util-linux `script`).

**G7:** decisions recorded above; nothing to run.

**Deferred class** (unchanged): Kerberos cross-realm/expired credentials, the
SAF rows, the GSSAPI review, `desktop.remote` RDP/VNC/SPICE,
`scp.curl-file-transfer` recursive streams, physical devices, a Kotlin compile
in the pull request lane, X11/Waypipe over a jump host, the Windows
session-backed automation route, the SFTP v3 empty-directory-replace window.
The ledger's capabilities section stands at 73 verified / 43 partial / 3 missing (119 rows); across all 187 entries the checker counts 79 verified.

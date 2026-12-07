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

Written as the chunks close (§4) and summarized in §5.

## 3. What no chunk here can schedule

PowerShell, a Windows machine, or the Windows workflow in the pull request
lane (the M5 smoke runs only in master's Windows job); the Android workflow
in the pull request lane, an emulator or a physical device; a third-party
SCP, SOCKS, WebDAV, S3, FTP, RDP or VNC server; a KDC outside the Debian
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
ceiling, so nothing of X2Go's own ran; it will be re-run once the pull
request lane has ended, and its result recorded here. The `5559c87` Debian
run 47851544095 was cancelled by #220's merge and is recorded as such in the
cycle 10 doc's §5. The Cross-OS run 47859375983 is green.
## 5. Final state

Written when the cycle closes.

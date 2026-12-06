# Incomplete-feature audit — `a94e9f8`

> **Superseded on 2026-12-06 by [the audit at ed3ed0c](incomplete-feature-audit-ed3ed0c.md).** This document stays for its records; the current chunk list and its execution record live there.

Baseline: `a94e9f8` (master, the merge of PR #210, which executed every chunk of
[the b09a993 audit](incomplete-feature-audit-b09a993.md)). Branch
`arena/c4246153-sshboss`, pull request #211. This is a source-level audit of
what is incomplete *at this baseline*, a prioritized list of workable chunks,
and the record of executing them. Rows the earlier audits closed stay closed
unless the evidence shows they are not.

Method: read the tree and the ledger, not the older documents' claims about
them; read what master's own workflows reported for the baseline commit, step
by step through the jobs API and the annotations its steps wrote; run every
repository gate that runs without a Rust toolchain; and use the
`pull-request-checks` workflow as the only available Rust compiler. No physical
device, emulator, third-party server, real desktop session or independent
reviewer exists in this workspace, and nothing below claims their evidence.
Where a fixture is stdlib-only, it was run here against a real client before a
case was written against it. `docs/linux-feature-inventory.md` embeds the line
number of every cited case, so it is regenerated as the last step before any
commit that touches a cited source.

## 1. What master said about the baseline (read first)

**Four workflows green, one step red - and that step is a UI wait.** Debian
47648535685: both jobs green; the live step ran with every family and the new
proxy gate, so H1's case and H3's passed there too. Android 47648535628: the
signed APK, the user image and the smoke green. X2Go 47648535626 and cross-OS
47648535629: green.

**Windows 47648535632: the Rust tests passed and the vault smoke did not.**
"Run the Rust workspace unit tests" (12:30-12:44Z) was green, which is the
first Windows run of H4 and H5: the symlink creation case created and read
back both links through the product's path on a runner that holds the
privilege, and `install_cli_signal_handlers` reported no refused console
handler - the row's question is answered *granted*. Then "Smoke test native
vault placement, permissions and unlock" (12:53-12:56Z) failed with "Timed out
waiting for password change": the smoke drives the vault's password-change
dialog through UI Automation and waits ninety seconds for the vault file's
hash to change (`windows_container_gui_smoke.ps1:304`). The step was green at
`b09a993` two hours earlier and at `8d1cbc6`, and this merge changed no
product code and no smoke code - test cases, other jobs' gates and documents -
so the first reading is a UI-automation timeout on a loaded runner, not a
regression. The token in this workspace cannot re-run or dispatch a workflow
run (403 on both), so the next master push is the re-run; a second failure is
then a defect to chase, and the message it fails with should say what the
window showed. That is I1.

Nothing here is ship-blocking in the sense of a built artifact: the Windows
portable application built and was uploaded before the smoke failed. But a
master workflow that is red without a named cause is the first thing the next
reader sees, so it goes first.

## 2. The chunk list, by priority

### I1 (P0) — the Windows vault smoke's timeout says what the window showed

`Wait-Condition` throws "Timed out waiting for <message>" and nothing else.
For the password-change wait, the only fact a reader gets from a red run is
that the vault's hash did not change in ninety seconds. The throw for that
wait will carry what the window showed at the timeout - the names of the
visible text and edit controls under the main window and any open dialog,
bounded - gathered inside a `try`, so a failure of the diagnostic never
masks the timeout. The next master push (this pull request's merge) re-runs
the step. *Acceptance:* the Windows job on this merge: green, or red with an
annotation that names the dialog's state.

### I2 (P1) — `platform.terminal-and-console`: a real remote shell end to end, the bridge's half

The row's remaining sentence: "a real remote shell end to end remains the
bridge's". The paramiko fixture accepts a PTY and a shell request and answers
`pwd` with its working directory between `TEST-SHELL> ` prompts. The case
opens an SFTP tab through the host-key flow, opens a terminal on it
(`POST /api/session/terminal`), writes `pwd` through `/api/terminal/input`,
and reads the frame and the raw output: the prompt, the echoed command and
the fixture's working directory are on the rendered screen; an unknown
command is answered as such. The page's half (xterm.js, resize repainting)
stays where it is. *Acceptance:* green in the lane and the Debian live step;
the row cites the case on Linux.

### I3 (P1) — `gui.remote-delete`: a real server drops the connection mid-delete

The row: "What remains is one real server per protocol family dropping the
connection mid-delete, and the non-transactional warning that no amount of
retrying removes." The fixture gets a hook - after N removals the SFTP
server closes its transport - and a live case deletes a directory of files
through the queued path, sees the transfer fail with the partial tree on the
server, retries, and finds the remaining files gone and the directory
removed. One protocol family (SFTP) is one more than none. *Acceptance:*
green in the lane; the row cites the case on Linux and names the families
that remain.

### I4 (P2) — `security.gui-api-token`: the Windows listener audit walks real sockets

The Linux walk "is exercised against real sockets as well as a synthetic
`/proc`"; the PowerShell counterpart "has no live-child case and no
single-call sampling window". The script gets a `-SelfTest` mode that
spawns a child listening on loopback (reported) and one on `0.0.0.0`
(refused), runs its own checks against them and fails if either verdict is
wrong; the Windows job runs it as its own step. *Acceptance:* the Windows job
on this merge, green.

### I5 (P3) — decisions, and what stays carried

Loopback WebDAV on the Windows runner is a candidate, not a chunk: the live
cases name `/usr/bin/python3`, the Windows job calls `python`, and the
encoding rows' Windows half would need a per-interpreter spawn and a
Windows run nobody can read but through a step conclusion. Kerberos,
RDP/VNC/SPICE, recursive SCP streams, the Windows session-backed automation
route, the CA directory at connect time, SOCKS4/Telnet/local-command
proxies, third-party servers, physical devices, a Kotlin compile in the pull
request lane: carried as before.

## 3. What no chunk here can schedule

A re-run of a master workflow from this workspace (the token is refused); an
emulator; a physical device; a third-party server; a KDC outside the Debian
job; a Windows account without the symlink privilege; an independent
reviewer.

## 4. Execution record

### I1 — the smoke's timeout explains itself (`bfa8ed0`)

`Wait-Condition` in `tools/windows_container_gui_smoke.ps1` now throws with
`. Visible controls: …` appended: every visible control's type and name under
the main window (bounded at thirty; a field's value is never read), each
element read inside its own `try` because the WebView accessibility tree can
be rebuilt under the walk, the whole walk best-effort so it can never replace
the timeout it explains. No PowerShell exists in this workspace, so the
change was read, not run; the Windows job on this merge is its first run,
beside being the re-run of the failed step.

### I2 — the remote shell, end to end (`b7e7c3a`, corrected in the same
commit as I3)

`live_sftp_terminal_relays_a_real_shell_end_to_end` beside the other live
cases, `cfg(target_os = "linux")`, gated on `SSHBOSS_LIVE_SFTP`. It opens an
SFTP tab through the host-key flow, a terminal on it with 80 columns and 24
rows, writes `hello` and `pwd` (CR LF) through `/api/terminal/input` as
base64, reads `/api/terminal/output` incrementally by `after`/`offset` until
the shell has answered twice, and rebuilds the screen from `/api/terminal/
frame`'s cells (each a vector of code points) in rows of `columns`: row 0 is
`TEST-SHELL> unknown command: hello`, row 1 is the prompt and the fixture's
working directory, the cursor is past both. Two facts the fixture's source
settled before the first run: it echoes nothing (so prompt and answer share a
row), and `main()` runs `os.chdir(ROOT)`, so `pwd` answers with the fixture's
root - an earlier draft of the case named the crate directory and would have
failed. Its first run (47653163552) showed the bridge doing something the
case had not counted: before anything the case typed, the bridge itself
sends `cd -- '<tab directory>' 2>/dev/null`, padded to a fixed width, and
the fixture answers it as unknown - so the screen's first row is that,
and the case now finds its rows by content and expects the cursor past
three answered rows.

### I3 — a real server drops mid-delete, and the retry runs on a live
connection (this commit)

The fixture (`source/linux/tests/TestSftpServer.py`) gets
`SSHBOSS_TEST_DROP_AFTER_REMOVE=n`: the interface now receives the session's
transport, counts successful removals under a lock and, on exactly the nth,
closes the transport - a server vanishing with the client's replies still in
flight; later removals do not trip it, so the retry can proceed. The case
`live_sftp_queued_delete_survives_a_server_dropping_mid_delete` queues the
recursive delete of `tree/{a,b,c}.txt` and `tree/sub/d.txt` with the drop on
the second removal: the task fails with `delete_removed` one or two (whether
the client saw the second reply is a race), the "entries already deleted …
retrying continues" sentence and a retryable row; the server keeps the
partial tree; the tab is reconnected; `queue.retry` then completes with the
rest, six removals in all, and the tree is gone.

Writing it found a defect the mock case could not: `QueueJob::RemoteTreeDelete`
carries the session it was queued with, and the worker runs the job on that
one, so after a real drop the retry ran on a dead connection and would have
failed again however often it was retried. The reconnect route now calls
`queue.rebind_deletes(tab, session)` once the tab has its new session - only
the tab's queued deletes, only after the state lock is released, and not from
the automatic reconnect path; a transfer between two sessions would have to
know which side the tab is before it could be re-bound, and stays as it is.
The `gui.remote-delete` row cites the case on Linux and says all of this.
Its first run (47653163552) ran the whole path on the real drop - the task
failed with "SFTP packet header read failed: early eof" and one entry
removed, the partial tree stayed, the reconnect re-bound the job and the
retry completed with four - and failed only on my sum: the removal the
drop landed on is executed by the server but never acknowledged to the
client, so the two attempts count five removals, not six; the case now
accepts five or six.

### I4 — not attempted in this pull request

The PowerShell self-test is blind twice over here (no PowerShell, no
Windows), and the smoke's diagnostic (I1) already changes a script the same
job runs; two blind PowerShell changes in one merge would make a red Windows
step ambiguous between them. Carried to the next audit with its design as
written in §2.

### Final state

**What the runs taught, not predicted:** the bridge sends its own `cd` into
the tab's directory before anything typed, so the remote shell's first row is
not the case's (I2); a removal the drop lands on is executed but never
acknowledged, so the two attempts count five removals, not six (I3); a job
runs on the session it was queued with, so a retry after a real drop needed
the reconnect to re-bind it - a defect the mock could not show, fixed in the
reconnect route (I3); and a `&String` has no equality with a `String` (one
lane run, `b622baa`'s predecessor). Each was caught by the lane before merge.

**The lane on `b622baa` (47657469631) is green** with I2's and I3's cases in
it beside every case of the previous cycle: every live family, nothing
skipped. The fixture's drop hook is one environment variable and does nothing
unless it is set, so no other case sees it.

**Waiting for master's Windows job on this merge:** I1, both as the re-run of
the vault smoke that timed out at the baseline and as the first run of the
timeout's diagnostic - green, or red with the window's state in its
annotation. I4 (the listener audit's self-test) is carried, as recorded above.

**Deferred, unchanged:** the Windows listener self-test (I4), loopback WebDAV
on the Windows runner, transfers' retry after a drop and the automatic
reconnect path's re-binding, Kerberos cross-realm, RDP/VNC/SPICE, recursive
SCP streams, the Windows session-backed automation route, the CA directory at
connect time, SOCKS4/Telnet/local-command proxies, third-party servers,
physical devices, a Kotlin compile in the pull request lane. The ledger's
capabilities section stands at 73 verified / 43 partial / 3 missing (119
rows); across all 187 entries the checker counts 79 verified.

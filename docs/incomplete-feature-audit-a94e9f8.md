# Incomplete-feature audit — `a94e9f8`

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

(records are appended as each chunk lands)

### Final state

(written after the runs)

# Incomplete-feature audit — `ed3ed0c`

> **Superseded on 2026-12-07 by [the audit at 23b3acc](incomplete-feature-audit-23b3acc.md).** This document stays for its records; the current chunk list and its execution record live there.

Baseline: `ed3ed0c` (master, the merge of PR #211, which executed every chunk
of [the a94e9f8 audit](incomplete-feature-audit-a94e9f8.md) but I4, carried).
Branch `arena/0e005a1b-sshboss`, pull request #212. This is a source-level
audit of what is incomplete *at this baseline*, a prioritized list of workable
chunks, and the record of executing them. Rows the earlier audits closed stay
closed unless the evidence shows they are not.

Method: read the tree and the ledger, not the older documents' claims about
them; read what master's own workflows reported for the baseline commit, step
by step through the jobs API and the annotations its steps wrote; run every
repository gate that runs without a Rust toolchain; and use the
`pull-request-checks` workflow as the only available Rust compiler. No physical
device, emulator, third-party server, real desktop session, PowerShell or
Windows machine exists in this workspace, and nothing below claims their
evidence. Where a fixture is stdlib-only, it was run here against a real client
before a case was written against it. `docs/linux-feature-inventory.md` embeds
the line number of every cited case, so it is regenerated as the last step
before any commit that touches a cited source.

## 1. What master said about the baseline (read first)

**Every workflow green, nothing to explain.** Debian 47662884486: both jobs
green, and the live step (15:20-15:22Z) ran I2's remote shell and I3's
dropped-mid-delete case on master with every other live family. Windows
47662884504: the Rust step (14:54-15:03Z) green, the symlink probe reported a
directory link created and read back, and the vault smoke - the step that was
red at `a94e9f8` with "Timed out waiting for password change" - took one minute
forty-five seconds (15:08-15:09Z) with I1's diagnostic in place and not
firing: the baseline's timeout was a UI-automation wait on a loaded runner,
and the script now says what the window showed if it ever does it again.
Android 47662884369: the signed APK, the user image and the smoke green. X2Go
47662884543 and cross-OS 47662884400: green.

So this audit has no red step to chase. Its chunks are the carried list, in
the order the previous audit left them: I4 first, because its design is
written and its acceptance is one Windows step; then the defect class I3
opened and closed only for deletes - a job runs on the session it was queued
with - for every other job the queue holds; then the two protocols whose
drop behaviour no real server has shown in a queued case.

## 2. The chunk list, by priority

### J1 (P1) — `security.gui-api-token`: the Windows listener audit walks stand-in processes

The Linux walk "is exercised against real sockets as well as a synthetic
`/proc`" (`tools/tests/test_native_listeners.py`); the PowerShell counterpart
had no live-child case: its three call sites in the vault smoke are its only
runs, and a refusal there is read as the product's. The script's checks move
into one function, and a `-SelfTest` mode drives that function against child
processes it spawns itself: a clean one (loopback listener, silent - the audit
must pass and name the port), one whose *child* listens on `0.0.0.0` (refused,
naming the routable address - the tree walk, not the GUI's own listener), one
that answers unauthenticated requests (refused, quoting the reply), and three
records - an inherited DACL, a port that is not the listener's, no record at all
- each refused for its own reason. The Windows job runs it as its own step
before the smoke. *Acceptance:* the Windows job on this merge, green with the
step; a red step names the stand-in and the outcome it got.

### J2 (P1) — `transfer.desktop-queue`: a retry after a dropped connection, for every job the queue holds

I3 found that a queued job holds the session it was enqueued with, so a retry
after the server dropped the connection ran on a dead one, and fixed it for
`RemoteTreeDelete` alone. Eight more variants carry one session and one carries
two: a download, an upload, a captured upload, a WebDAV move, a session move, a
synchronization, a keep-up-to-date watcher, and the staged transfer between
two tabs. `rebind_deletes` becomes `rebind_jobs`, re-pointing every side of
the tab's jobs at the tab's new session on reconnect; the two-session job
records which tab its target side belongs to (`target_tab`), since its row is
tagged with the source tab and a target-side drop would otherwise be missed.
A real SFTP server drops its connection on the second read of a download
(`SSHBOSS_TEST_DROP_AFTER_READ`): the task fails and leaves nothing at the
destination; a retry *before* the reconnect fails again on the dead session -
the control that shows what the re-bind changes; the reconnect re-binds, and
the retry completes with the file's exact bytes. The automatic reconnect path
needs no hook of its own: it reconnects through the same route.
*Acceptance:* the lane green with the case; the retry's three outcomes as
described.

### J3 (P2) — `gui.remote-delete`: a dropped connection on FTP and WebDAV, in a queued case

FTP holds a control connection the way SFTP holds a transport, so a server
dropping it mid-delete is the same class as I3's case and the FTP fixture has
no hook for it: it gets `SSHBOSS_TEST_FTP_DROP_AFTER_DELE`, and a live case
runs the SFTP case's shape over FTP - fail, partial tree stays, reconnect,
retry, rest gone. WebDAV opens a connection per request, so the same drop
needs no reconnect: the fixture's `SSHBOSS_TEST_DROP_DELETE` is aimed at a
member of a queued tree, the task fails with the count it removed, and the
retry alone finishes it. Together they say which protocols a retry after a
drop needs the tab back for, and which it does not. *Acceptance:* the lane and
the Debian live step green with both cases.

### J4 (P3) — decisions, and what stays carried

Loopback WebDAV on the Windows runner stays a candidate, not a chunk, for the
reason the previous audit gave: the live cases name `/usr/bin/python3`, the
Windows job calls `python`, and a Windows run nobody can read but through a
step conclusion is a poor first proof. The single-call sampling window of the
Windows listener walk (`--watch` on Linux) stays a gap after J1; the self-test
proves the checks, not the window. Kerberos cross-realm, RDP/VNC/SPICE,
recursive SCP streams, the Windows session-backed automation route, the CA
directory at connect time, SOCKS4/Telnet/local-command proxies, third-party
servers, physical devices, a Kotlin compile in the pull request lane: carried
as before.

## 3. What no chunk here can schedule

PowerShell or a Windows machine in this workspace (J1 is written blind and
read through a step conclusion); a re-run of a master workflow from this
workspace (the token is refused); an emulator; a physical device; a
third-party server; a KDC outside the Debian job; an independent reviewer.

## 4. Execution record

### J1 — the audit's checks, one function; stand-ins to refuse (`eb8caa6`)

`tools/check_windows_native_listeners.ps1`: the checks moved into
`Assert-GuiListeners`, which throws on the first refusal and returns the
verdict line; the audit path prints it as before, so the smoke's three call
sites see the same output. `-SelfTest` starts stand-in PowerShell processes
from a script it writes: each is one loopback listener (or `0.0.0.0` with
`-EveryAddress`) that reports its port to a file and lives as long as the file
does; `-ChildOnEveryAddress` starts a child of its own first, so the tree walk
has a grandchild to find; `-Replies` answers every request. The record is
written as the GUI writes it (`127.0.0.1:<port> <64 hex>`, protected DACL,
one OWNER RIGHTS ACE). Six outcomes: the clean stand-in passes and is named
by its port; an inherited DACL, a wrong port and a missing record are refused
against it; a child on `0.0.0.0` is refused by the tree walk naming the
address; a stand-in that answers is refused by the first probe quoting the
reply. Each is polled until its outcome matches, so a listener still settling
is not read as the wrong refusal. The Windows job runs it as its own step
before the vault smoke. `test_parity_inventory` pins the single copy of the
checks, the mode, the step and its place before the smoke, and the row names
exactly the audit's refusals beside the self-test's own. The row
`security.gui-api-token` says what now runs and keeps the sampling window as
its gap. First run: the Windows job on this merge.

### J2 — every side of the tab's jobs, and a real drop mid-download

`queue.rs`: `rebind_deletes` is `rebind_jobs`. The eight one-session variants
are re-bound when the row is the tab's; `StagedRemoteTransfer` gets a
`target_tab` (the destination tab's id, known where the job is built), and
its source side follows the row's tab while its target side follows the tab
it names - so a reconnect of the *destination* tab re-binds a cross-tab
transfer's target after a drop, which the row's tab would never have matched.
`RemoteToRemote` is matched for its source side and noted as built nowhere.
A unit case in the queue module pins the rule with session doubles: tab 2's
reconnect moves one side (the target) and nothing of tab 1's; tab 1's moves
two; a tab with no jobs moves none. It runs in the service suite on Linux
and Windows, so the rule is proven where the live case cannot run.

The live case `live_sftp_queued_download_retries_on_the_reconnected_session`
(Linux, `SSHBOSS_LIVE_SFTP`): the fixture gets
`SSHBOSS_TEST_DROP_AFTER_READ=n`, which closes the transport after the nth
read that returned data (the handle is handed its transport at `open`). A
200 KB file in a 251-byte pattern, drop on the second read: the queued
download fails retryable with nothing at the destination (a private stage,
cleaned up); the control retry on the dead session fails the same way; the
reconnect re-binds, and the retry completes with the file byte for byte.
Before J2 that last retry would have run on the dead session and failed
again - the control shows exactly that failure. The row
`transfer.desktop-queue` cites both cases; `gui.remote-delete`'s sentence
about what is not re-bound is rewritten to what is. Its first lane run
(47674468071) passed it whole: the drop on the second read, the retryable
row with nothing at the destination, the control retry failing on the dead
session, and the retry after the reconnect completing byte for byte.

### J3 — FTP needs the tab back; WebDAV does not

The FTP fixture gets `SSHBOSS_TEST_FTP_DROP_AFTER_DELE=n`: a handler subclass
whose `ftp_DELE`/`ftp_RMD` remove through the server's own
`run_as_current_user`, count successes under a lock, and on exactly the nth
call `close()` the control connection without a reply (pyftpdlib 2.0.1's
`FTPHandler.close` disconnects without answering; the lane runs ubuntu-24.04).
`live_ftp_queued_delete_survives_a_server_dropping_mid_delete` is the SFTP
case's shape over FTP: one acknowledged removal before the drop while two
files are gone - the fixture removes the second and then closes, so the
listing's order decides which two, and the case counts the files left (its
first run, 47674468071, found my count off by that one: the server executed
the removal whose answer it then dropped; its second, 47677750201, reached
the final retry - reconnect, re-bind, two more removals - and stopped on my
fixture's own reply: I had answered RMD with 257, MKD's code, where pyftpdlib
answers 250 and the client insists on it; pyftpdlib 2 also hands the handler
a path already translated to the filesystem, which is why that reply named a
local path) - the tree stays,
the control retry on the dead connection fails again, the reconnect re-binds,
the retry removes the four remaining entries - five of six ever acknowledged.

The WebDAV fixture's `SSHBOSS_TEST_DROP_DELETE` used to break the connection
on *every* DELETE of the marked path, which a retry would have tripped again;
it now does so once, through the store object the fixture already keeps its
"drop the next GET" in. Run here against curl before the case was written
against it: the marked DELETE met an empty reply, the second was answered
204, the collection's DELETE was refused 409 with a member still inside.
`live_webdav_queued_delete_retries_on_the_same_session` queues a tree delete
of a three-member collection: the row fails with one removal counted and
`b.txt` still on the server; the retry *alone* completes with four removals,
and the tab's session is the same object it was - never reconnected. That is
the contrast the two protocols needed: a control connection or a transport
has to come back before a retry can run, a per-request HTTP connection does
not. S3 is per-request like WebDAV and keeps its mock-only case; the row says
so. Lane runs: 47674468071 passed the WebDAV case whole and found the FTP
case's file count; 47677750201 found the fixture's reply; 47680856417 passed
both.

### Final state

**What the runs taught, not predicted:** four lane runs went red before the
fifth went green, and every one was a fault in what I wrote, never in the
product: `QueueJob` implements no `Debug` (a panic arm formatted it);
`str::as_slice` is not stable (a byte slice was meant); the FTP fixture
removes the second file *before* it closes, so two files are gone after the
drop, not one; and pyftpdlib answers RMD with 250 - 257 is MKD's code - while
handing its handlers a path already translated, which is why my reply had
named a local path. Each cost one lane run of about five minutes; the two
that ran the cases to the end show the product doing what the cases assert:
the SFTP drop, the reconnect and the re-bound retry, the FTP drop through to
its last `RMD`, and the WebDAV retry with no reconnect at all.

**The lane on `4322422` (47680856417) is green** with every case of J1's pins,
J2 and J3 in it beside the previous cycles': the queue module's re-bind case
on the Linux lane (and, through the same crate's suite, on Windows and the
Android job's host run), the three live drops in the lane's test step and in
the Debian job's live step on master. Its test step took about twenty-five
minutes against the fifteen of the previous cycle's green runs; four more
live cases with a server each explain a minute or two of that, and the rest
is the runner's hour - the next cycle reads the step's duration first.

**Waiting for master on this merge:** the Windows job's new step, J1's first
run of the self-test - green with the step, or red naming the stand-in and
the outcome it got; and the Debian live step carrying J2's and J3's cases.

**Deferred, unchanged:** the Windows listener walk's single-call sampling
window (J1 proves the checks, not the window); loopback WebDAV on the Windows
runner; S3's real-server drop case; Kerberos cross-realm; RDP/VNC/SPICE;
recursive SCP streams; the Windows session-backed automation route; the CA
directory at connect time; SOCKS4/Telnet/local-command proxies; third-party
servers; physical devices; a Kotlin compile in the pull request lane. The
ledger's capabilities stand at 73 verified / 43 partial / 3 missing (119
rows); across all 187 entries the checker counts 79 verified.


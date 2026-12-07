# Incomplete-feature audit — `49700ea`

Baseline: `49700ea` (master, the merge of PR #215, which closed the records of
[the 23b3acc audit](incomplete-feature-audit-23b3acc.md)). Branch
`arena/045ad58f-sshboss`. This is a source-level audit of what is incomplete
*at this baseline*, a prioritized list of workable chunks, and the record of
executing them. Rows the earlier audits closed stay closed unless the
evidence shows they are not; the ledger's three `missing` rows are recorded
decisions, not work.

Method: read the tree and the ledger, not the older documents' claims about
them; read what master's own workflows reported for the baseline commit, job
by job through the jobs API and the annotations its steps wrote; run every
repository gate that runs without a Rust toolchain; and use the
`pull-request-checks` workflow as the only available Rust compiler, the
Windows job the only PowerShell. No physical device, emulator, third-party
server, real desktop session or independent reviewer exists in this
workspace, and nothing below claims their evidence. Run logs are not
readable from here; a step's annotations are, and a green run keeps none.
Where a protocol's own source was needed it was read from the pinned
upstream (`scp.c` from openssh-portable), line by line, before a client was
written against it. `docs/linux-feature-inventory.md` embeds the line number
of every cited case, so it is regenerated as the last step before any commit
that touches a cited source.

## 1. What master said about the baseline (read first)

**The Android ambiguity resolved green; Debian is red on a test that has
nothing to do with the merge.** Android 47752190888: SUCCESS - the signed-APK
job's release-launch check, which refused on the debuggable image at
`94b05e1` (foreign rows 0, audit 23b3acc §5), passed this time with no
product change, which is what "a documented ambiguity" predicted. X2Go
47752191031 and Cross-OS 47752191063: SUCCESS. Windows 47752190975 was still
running when this was written (it started 04:51:50Z; the job takes about 35
minutes); its result is recorded in §5.

Debian 47752191094: FAILURE, in the `Build the binary package` job's step
of the same name (04:51:50Z-05:05:17Z), on a merge that changed only
documentation. The step runs the workspace tests again under
`dpkg-buildpackage`; the engine crate's binary reported `147 passed; 1
failed` in 172 s, and the one failure was
`container_credentials::tests::unlocked_session_keeps_lock_and_commits_without_password`,
panicking at `crates/sshboss-engine/src/container_credentials.rs:1248:60`
with `Cannot acquire container lock: lock acquisition failed because the
operation would block`. The same crate had passed minutes earlier in the
job's `Linux checks & unit tests` job (which completed 05:27:23Z, green), and
the pull request lane for #215 had run it green too. The line is the test's
last re-acquire of its own vault, after `drop(locked)` and a wrong-password
unlock whose guard was dropped with its error; the lock is a non-blocking
`try_lock` on a sidecar file that the `ContainerFile` holds by value and
releases on drop, every test in the module uses its own `tempfile::tempdir()`,
and nothing in either crate clones the handle, spawns a thread or keeps a
registry. The holder is not identifiable from the tree, and this workspace
cannot run the test; it is recorded as L6 below rather than patched blind.

## 2. The chunk list, by priority

### L1 (P1) — `scp.curl-file-transfer`: the recursive D/E stream, both roles

The ledger row has said "recursive SCP D/E wire streams are not implemented"
since the first audit, deferred "pending demonstrated product need and a
design for untrusted records, containment, no-overwrite, symlinks, bounds,
cancellation and partial-tree cleanup". The need is demonstrated by the row
itself: a directory over an SCP tab is copied today by the listing walk, one
`stat` and one `scp -f`/`-t` exec per file, where the protocol's own `scp -r`
carries the tree in one exec - and no case in the repository has ever driven
`ScpSession` against the real `scp`, only against the in-process mock. The
design, from `scp.c` line by line: the source reads nothing before its first
record and answers nothing; the sink writes one NUL before reading and one
byte per record; byte 1 refuses the entry (a refused `D` takes its whole
subtree with it, no `E`; a refused `C` its bytes), byte 2 is fatal.

What the chunk builds: `ScpSession::download_tree` (`find <dir> -type l`, then
`scp -p -r -f`) and `upload_tree` (`scp -p -r -t` into a destination that does
not exist, created first - that is what makes the real sink land every record
*under* it rather than at it), a pure `ScpDownloadPlan` that decides each
record (names validated before any path is joined, depth 64 / 100,000 entries
/ 1 TiB by declared sizes - the queue's own tree rules - an existing
destination refused, a refused record answered in kind so the peer skips it),
a sink and a source driver generic over the stream, and a defaulted
`RemoteSession::download_tree_stream`/`upload_tree_stream` that every other
session leaves `None`. The queue's two tree walks offer the stream at the root
of a fresh stage in binary mode and keep the walk otherwise: text-mode trees
(the walk converts line endings per file), merges, a tree with a remote
symbolic link (`scp -r` follows one silently; the walk refuses it), a peer
without `find`. A failed stream removes the stage in hand and the
directories it made; a cancel flag is honoured between records. *Acceptance:*
unit cases for the record rules and both drivers at each other over a duplex
on every platform, and a Linux service case against the real OpenSSH binary
through the upstream fixture's exec, reading the fixture's exec log
(`SSHBOSS_TEST_EXEC_LOG`, new) to show one `scp -r` ran and no per-file exec
did - nested directories, a multi-chunk file and `-p` times landing, both
refusal paths (a local link before any byte; a directory record the sink
refuses, which the real source skips), and the existing-destination refusal.

### L2 (P2) — `sessions.proxy-settings`: a real SOCKS4/4a server

SOCKS5 and HTTP CONNECT have carried a live session since H1 through the
upstream suite's `TestProxyServer.py`, whose own report is the evidence.
SOCKS4 and SOCKS4a have no live server: the dialer's handshake
(`proxy.rs`: VN 4, CD 1, port, IPv4 address or the `0.0.0.1 + userid\0 +
domain\0` 4a form, reply VN 0 CD 90/91) is cited only from cases that drive
the dialer itself. The chunk gives the fixture a `socks4` kind that speaks
the protocol (including the 4a domain form and a `CD 91` refusal on a wrong
userid), and writes the H1 case's shape for it: a carried session through
each, the proxy's `CONNECT`/`REJECT` report as evidence, and a wrong
credential that never opens a tunnel. *Acceptance:* the lane and the Debian
live step green with the case; the ledger row names it.

### L3 (P2) — `automation.xml-action-log`: secret redaction

"Secret redaction is not exhaustive" is the row's last gap sentence. The
writer is `SessionLogger` (`crates/sshboss-engine/src/xml_log.rs`), whose
`log_text` censors diagnostics and whose `record_*` methods write file
names, destinations, commands and error strings as parameters. The chunk
enumerates what every record can carry (a proxy credential in a dialer's
error, a `password=` in a URL or a `call` command, an `Authorization` header
in an FTP/WebDAV/S3 failure), extends the censor to those shapes with a case
per shape, and keeps the rule that a record never fails its operation.
*Acceptance:* unit cases per shape on every platform, the schema check still
green, and the row's gap narrowed to what remains (a tamper-proof trail is
not claimed, by decision).

### L4 (P2) — `transfer.filepart-resume`: guarded SFTP/FTP upload resume

"Guarded SFTP/FTP uploads still cannot resume" (`sftp.rs`: "Exclusive upload
cannot resume or append"; `transfer.rs`: SCP/SSH cannot resume at all). A
guarded upload stages to a temporary name and renames over the destination
only once complete, which is what makes an interrupted upload's partial safe
to leave - and the chunk would let the next attempt *verify* that partial
(prefix comparison against the local source, as the download side already
does for SFTP/FTP) and continue it under the same explicit best-effort
consent the download side requires, or refuse it in the protocol's words.
*Acceptance:* mock-server cases for the continuation and the stale-prefix
refusal per protocol, and the row narrowed.

### L5 (P3) — `editing.encoding-policy`: a real edit round trip

The row's remaining gap is a download-edit-upload round trip against a real
server with a chosen encoding and line ending; the live WebDAV fixture is a
real server and the editor's download/upload paths are the service's. The
chunk writes a Linux loopback WebDAV case: download Windows-1252 with CRLF,
edit through the engine's `edit` policy (UTF-8, LF), upload, and read the
bytes back through a second session. *Acceptance:* the case green in the
lane; the row narrowed to third-party servers.

### L6 (P3) — the container-lock re-acquire, diagnosed from evidence

§1 records the one red step on the baseline and what the source rules out.
The chunk is a diagnosis with the tools that exist: the engine test run with
`--test-threads=1` and with the default, in the pull request lane, several
times, with the test extended to retry its last acquire for up to a few
seconds and report which attempt succeeded *and at what delay* - so a
synchronous release shows as "first attempt" every time and a lagging one is
measured. Only a measured lag justifies a product change; an unmeasured one
is left alone. *Acceptance:* the evidence recorded, and either the test made
robust against a measured lag or the flake left as a runner artefact with
its one occurrence on record.

### L7 (P3) — decisions, and what stays carried

The Windows session-backed automation route, the CA directory at connect
time, Kerberos cross-realm, RDP/VNC/SPICE, third-party servers, physical
devices, a Kotlin compile in the pull request lane, X11/Waypipe over a jump
host, the SFTP v3 empty-directory-replace window, runners refusing symlink
privilege or a console, a workflow re-run from this workspace, loopback
WebDAV on Android's device half, `live_webdav_gui_upload_download` on
Windows: carried as before. The Android signed job's release-launch check on
a debuggable image stays a documented ambiguity (green at `49700ea`, red at
`94b05e1` and again at `811c4db` with the user-build job green beside it, no
GUI change between); its candidate fix - the signed job's check deferring to
`user-build` on a debuggable image - stays a candidate.
The Debian package build running the whole workspace test suite a second
time after the lane's job is what exposed L6; whether that second run should
test at all is a workflow decision left open, not taken here.

## 3. What no chunk here can schedule

PowerShell or a Windows machine in this workspace; a re-run of a master
workflow from this workspace (the token is refused); an emulator; a physical
device; a third-party SCP, SOCKS or WebDAV server; a KDC outside the Debian
job; an independent reviewer; run logs (annotations only).

## 4. Execution record

### L1 — the recursive stream, both roles, against the real `scp`

Built as §2 describes. `crates/sshboss-proto/src/scp.rs` gains
`ScpTreeBounds`, `ScpExisting`, `ScpTreeStats`, `ScpTreeOptions` (with the
accept rule seeing an entry's name, directory flag, size and mtime - the
facts the walk's file mask sees), `ScpDownloadPlan` (the record rules,
untrusted-input first), `read_scp_answer` (acknowledgement, refusal or
fatal), the sink (`receive_scp_tree`, landing under the root the queue's
stage provides, a `.filepart` stage per file renamed into place after the
source's trailing byte was read) and the source (`send_scp_tree`, sorted
children like the walk, a refused `D` skipping its subtree with no `E`, a
refused `C` its bytes, `T` records under `preserve_time`), and the two
`ScpSession` entry points. The mode a local entry carries on the wire is the
platform's `stat_local_path` reading, never a `cfg` in this crate (the
hygiene gate refuses one). `crates/sshboss-proto/src/lib.rs` gains the two
defaulted trait methods; `crates/sshboss-engine/src/transfer.rs` the two
public bridges that build the options from `TransferFlags`;
`crates/sshboss-service/src/queue.rs` the two dispatches, each logging one
`record_transfer` for the tree. `source/linux/tests/TestSftpServer.py`
reports `EXEC <command>` under `SSHBOSS_TEST_EXEC_LOG`. The lane
(`pull-request-checks.yml`) and the Debian job set `SSHBOSS_LIVE_SCP`.

Cases: proto unit - `tree_download_plan_holds_the_untrusted_record_rules`,
`tree_source_and_sink_round_trip_a_nested_tree_with_times`,
`tree_source_skips_what_the_sink_refuses`,
`tree_sink_stops_at_an_unsafe_record_and_leaves_nothing_outside`,
`a_cancelled_stream_stops_before_it_starts`; service, Linux -
`live_scp_recursive_streams_carry_trees_between_the_real_openssh_scp`; pin -
`test_the_recursive_scp_stream_is_pinned`. The run that first executed them
is recorded in §5.

Two things the lane runs taught, both in `6474ab9`. First, the service's
lost-connection poll (`note_lost_connections`) read an idle `ScpSession` as
dead: the session dials again for every call and disconnects its probe by
design, storing the destination config pinned to the observed fingerprint,
so `connection_lost()` now answers `self.dest_cfg.is_none() &&
self.ssh.is_closed()` - false for an idle per-call session, true for a
closed persistent one - and the trait's contract (request-per-call sessions
answer false) is what the service relied on all along. The live case's
second request had failed with `400 Not connected` for that reason alone
(run 47768195233, 310 passed / 1 failed). Second, a tree the sink would
refuse - a symbolic link, a non-plain entry, a tree past the depth, entry
or size bounds - is now refused by `preflight_local_tree` before the
destination's `mkdir` and before any `scp` exec, so nothing remote is left
behind (`tree_upload_preflight_refuses_a_past_bounds_tree_before_anything_is_sent`).
The three earlier lane failures (47757037725, 47757591293, 47758278191) were
the unit cases' own stream shapes, not the drivers: a stray brace, paths
moved into tasks, and a source paired with my sink's single-root
expectation. The same run showed the live case's `settle` reading the
queue's oldest task, which the queue keeps after completion, so from the
second transfer on it would have returned the first one's status; `settle`
now waits for the task queued after a recorded count, and a transfer that
does not settle within 60 s names the queue and every exec the fixture
had reported.

That panic then showed the download arm's task at `Running` with nothing
exec'd, lane after lane (47788220122, 47795713265, 47802747671 - the
first and last of these also cost a round each to a type error in the
panic itself). The collector had been the blind spot: it only saw lines a
`reports()` call read, and no call precedes the first `settle`, so the
empty list was the harness's, not the fixture's. Reproduced locally
against the fixture with its own venv (paramiko 5.1, OpenSSH 9.2 `scp`),
the arm has two causes, one in each house. The fixture's `handle()`
accepted the connection's first channel, waited for that one channel to
close and then closed the transport: the SCP tab's handler-side `ls`
closed its channel, the fixture dropped the connection, and the queue's
next `open_session_channel` went out on a dying transport - the
"connection_lost" L1 saw. SFTP tabs never met it (one subsystem channel
for the session's life). The connection is the client's to close now, as
with `sshd`. And the product: upstream `scp -f` reads one byte before it
sends anything (`response()` ahead of `source()` in `scp.c`), the byte
`sink()` writes first; `download_tree` never wrote it, so the real source
and my sink waited on each other for good - the unit cases had the
handshake in their own harness, which is why they were green. It writes
it now, as `upload_tree` has always read it. With both in place the real
`scp -O -r -p` client moves the tree through the fixture both ways with
the times intact, which is the reference the live case measures the Rust
sink against. The next lane (47812515437) took the download arm through
every file, size and time assertion, and stopped on the report's shape:
under current paramiko the fixture printed each exec as a Python bytes
literal (`EXEC b"scp -p -r -f -- ..."`), which no `starts_with("EXEC …")`
read can accept; the fixture decodes the command now, so the line is the
command. The case's collector is a reader thread now: a transfer
that does not settle names every exec so far, and a missing report fails
in 60 s instead of blocking the case for good.

### L2 — SOCKS4/4a through a real proxy

`source/linux/tests/TestProxyServer.py` gains the SOCKS4 and SOCKS4a
request forms beside its SOCKS5 and HTTP CONNECT modes: `04 01 <port BE>
<IPv4> <userid>\0` for the classic form, `00 00 00 01` + userid + domain
for 4a, reply byte `0x5a`; the report line names the destination as the
client sent it, so the 4a form shows the name and the classic form the
address. The dialer's userid is the session's username and `proxy_dns`
off selects the plain form. The service case
`live_proxy_sessions_are_carried_through_socks4_and_socks4a`
(`crates/sshboss-service/src/lib.rs`, Linux, `SSHBOSS_LIVE_PROXY`, which
the lane and the Debian job set) carries a session through each form: a
wrong userid is rejected and the tab reports it; the right one ends in the
fingerprint challenge and an open session whose report line shows
`AUTH proxyuser` and `CONNECT <reported>:<port>`. Ledger row
`sessions.proxy-settings`; pin - the case's name and the fixture's 4a
report line. The lane's run of `7eb5161` taught the case something about
its own reader: the proxy's report is a stream the case consumes up to a
needle, and a tab an earlier iteration opened may dial again on its own
account before the next request - that run read `AUTH proxyuser` and
`CONNECT localhost:<port>` ahead of the second iteration's `REJECT
wrong-userid`. The wrong userid's own exchange is what the case asserts
now (the rejection reported, the wrong userid never authenticated, no
tunnel to that iteration's target), not the absence of every line the
proxy printed since. Whether an idle, verified tab re-dials through its
proxy without a request is an observation recorded here, not a finding:
the session it carries is persistent and the service's dispatches poll
for lost connections, and this workspace cannot time it.

### L3 — the action log redacts secrets by name

`crates/sshboss-engine/src/script_params.rs` gains the by-name rule the
log uses everywhere: `secret_key_words` (the vault import's own markers -
`password`, `passwd`, `passphrase`, `secret`, `token`, `credential`,
`api_key`, a private key - plus `Authorization`, whose value is two words),
`secret_setting_at` / `bare_secret_setting_at` (a name made of setting
characters, then `=` or `:`, then the value - a quoted value through its
closing quote, an unterminated one to the end of the text; or a bare
switch and the word after it), `censored_for_log` (token-wise, for a script
line) and `redact_diagnostic_secrets` (for prose: only at a token
boundary, so a sentence that merely mentions a password is left alone).
`crates/sshboss-engine/src/xml_log.rs` routes every failure reason and
status message through `censor_log_reason` and `record_call`'s output and
error through the same redaction; the session store's malformed-line
message no longer echoes the line. The lane's first compile of this
(47771956776, 150 passed / 1 failed) failed on one expectation of mine:
`prefixProxyPassword=` is censored, because a name that contains a secret
word is a secret's name under the vault's rule, and the two must not
disagree; the expectation was corrected and a prose line added. The
redaction cases live at the end of `xml_log.rs`'s tests (the cited file);
the store case is pinned by shape. Pin -
`test_the_action_log_redaction_is_pinned`.

### L4 — the acknowledged SFTP publish can resume, verified

The first cut (`e4f1897`) verified the continuation in the plain
`.filepart` path, and the lane showed that path is unreachable for SFTP
and FTP: a plain SFTP/FTP/SCP/SSH upload is refused outright
("Unguarded SFTP/FTP uploads are disabled"), `no_clobber` returns before
it, and both acknowledged publish modes stage under a name a retry cannot
find again (nanoseconds for SFTP, the server's `STOU` name for FTP). So
the guarded uploads could not resume at all, and the fix belongs in the
publish mode (`7eb5161`). An acknowledged SFTP publish asked to resume
(`-resume` under `option sftpriskypublish on`) stages under
`<destination>.filepart`; a found smaller plain stage is continued only
after `verify_partial_prefix` has read it back through the session's own
`verify_prefix_if_match` - the stage's size and time as its identity tag -
and compared every byte with the local source, and only under the explicit
best-effort approval a download resume needs, because nothing pins the
stage or the source against changing during the rest of the upload; a
stage of other bytes, or one that is no smaller plain file, is discarded
with a log line and the whole file is written again; a fresh stage is still
created exclusively. SCP/SSH publishes refuse a resume in their own words
and the FTP publish keeps its fresh-copy refusal, because its stage is the
server's to name. The plain path - WebDAV and S3 in practice - never
continues a stage now but removes it, which also stops a stale WebDAV
stage from failing every retry (its PUT refuses an offset). The mock SSH
server counts the bytes its WRITE requests carry, so the SFTP cases
(`sftp_live_cases.rs`: continuation writes 5 of 10, a foreign stage 10,
no approval 0 and the stage untouched) tell continuation from a rewrite;
the FTP case pins the refusal. Ledger row `transfer.filepart-resume`
narrowed; pin - `test_the_staged_sftp_publish_resume_is_verified_against_the_local_source`.

### L5 — a real edit round trip through WebDAV

`crates/sshboss-engine/src/editor.rs` gains, beside the local-session
cases, a WebDAV server on loopback (`webdav_with`: PROPFIND answers the
file's size, a fixed time and an ETag derived from its bytes; GET returns
them; PUT replaces them) and the case
`edit_round_trips_a_windows_1252_file_through_webdav`: the file arrives as
Windows-1252 with CRLF, the editor double (`utf8_appending_editor`, a
shell one on Unix and a whitespace-free `python -c` one on Windows)
refuses what it is given unless it is UTF-8 with LF and appends a line
with a non-ASCII letter, the upload goes back encoded with the endings
preserved (`caf\xe9\r\nn\xe9w\r\n`), and a second session reads those
bytes back. The case runs in the `engine-editor` suite, which Linux,
Windows and the Android job cite. Ledger row `editing.encoding-policy`
narrowed to third-party servers, with the case cited under that suite (it
has no pin of its own; a draft of this record named one that was never
written). Its first lane run (47774686521) failed to compile on a
`str::rsplit` given a limit; fixed. The Windows double's first run anywhere
was master's Windows job on the merge (47823194363): a SyntaxError
(`import(sys)`; the other doubles spell `__import__('sys')`), fixed to that
and run here against a clean and a CR-bearing file - §5.

### L6 — the container-lock re-acquire, measured

§1's occurrence was read again against the tree before anything was
measured. The lock is a non-blocking `flock` (`File::try_lock`) on a
`<vault>.lock` sidecar, held by value in `ContainerFile` and released when
the guard drops; the failing line re-acquires after `drop(locked)` and after
a wrong-password `unlock` whose own guard was dropped with its error. Every
test in the module uses its own `tempfile::tempdir()`, so no other thread or
process of the workspace run can name the same lock file; nothing in either
crate clones the handle or keeps a registry; and the only child processes
the engine's tests spawn (`restore_journal`, `upload_operation`,
`vault_material`) are the test binary itself under `--exact`, through
`Command`, whose descriptors Rust opens close-on-exec - so a child cannot
inherit the guard's description either. No holder is reachable from the
tree; a one-off under `dpkg-buildpackage` is all the evidence there is.

So the chunk measures rather than patches:
`container_lock_release_never_lags_across_many_parallel_cycles`
(`crates/sshboss-engine/src/container_credentials.rs`) runs the failed
sequence first - a wrong-password unlock, then the re-acquire - and then
cycles the guard two thousand times on each of eight threads, each vault in
its own directory, retrying a blocked acquire for about a second and
reporting any release that lagged with its attempts and delay; the case
fails on a measured lag, with the measurement in its message, and passes
only when every release was immediate. Every lane run of this branch and
every Debian run of a merge executes it (the numbers are in §5). A lag
never having been measured, no product change is made; the one occurrence
stays on record as a runner artefact with this analysis beside it. Pin -
`test_the_container_lock_release_measurement_is_pinned`.

## 5. Final state

**Pulled from the runs, not predicted.** The lane that closed the cycle is
47818397225 on `bc61404` (job 146626487708: the workspace compile, the
offline unit tests, the ledger and repo-state suites; Android GUI job
146626488211). Thirteen lanes went red before it, each read where it failed:
47757037725, 47757591293, 47758278191 and 47768195233 were the unit cases'
own shapes and the SCP tab's `connection_lost`; 47773976444 (E0061),
47774686521 (E0308), 47793307920 (E0277) and 47801308629 (E0308) were type
errors in test-side code, which a local toolchain catches in seconds - there
is none here, and a test-side compile error runs no test at all; 47775382798
showed L4 v1's path unreachable; 47788220122 the proxy case's stale lines
and the SCP case's first `settle`; 47795713265 and 47802747671 the download
arm's hang behind diagnostics that could not see it; 47812515437 took that
arm green and found the report's `b"..."` shape; 47817895807 was cancelled
by the push that fixed the remote-link arm's wording.

**L1-L5:** green in the lane on `bc61404`, both live cases included. Master
on `811c4db` (PR #216): X2Go 47823194398, Cross-OS 47823194349 and Debian
47823194295 green - the Debian job's live step, where `SSHBOSS_LIVE_SCP` is
set since this merge, ran the SCP case against the real `scp` on a second
image. Windows 47823194363 is red on one case: L5's Windows editor double
(`edit_round_trips_a_windows_1252_file_through_webdav`) is a `python -c`
one-liner that opened with `import(sys)`, a SyntaxError - the other Windows
doubles spell `__import__('sys')` - and nothing here runs Windows, so the
double first ran there. It reads `__import__('sys')` now, still one
whitespace-free token (the spawn splits on whitespace), run here against a
clean file (it appends) and a CR-bearing one (it refuses); it lands with
this record, and since cargo stops at the first failing binary, the proto
and service test binaries after it get their Windows run then too.

**L6:** `container_lock_release_never_lags_across_many_parallel_cycles` ran
for the first time in the closing lane and twice on Debian (the checks job's
offline step and the package build's `debian/rules`): 16,000 cycles, no
lagging release. `unlocked_session_keeps_lock_and_commits_without_password`,
which failed master's Debian run at the baseline (47752191094,
`container_credentials.rs:1248`), passed both times. The lock itself is
unchanged: nothing measured a lag.

**Android on `811c4db`** (47823194601): the user-build-image job, the one
that can prove the artifact, is green; the signed job's release-launch check
refused the release process's own WebView DevTools socket on the debuggable
image (`ro.debuggable 1`) - the ambiguity L7 carries, red at `94b05e1`, green
at `49700ea`, red again here with no GUI change in this cycle.

**No run covers:** my source against a refusing real sink. The live case
drives my sink against a real source that skips a refused subtree, and the
duplex unit case pairs my two halves; a real `scp -t` refusing one of my
`D` records - a name taken by a file on the peer - has no live case.

**Deferred class** (carried, unchanged): the Windows session-backed
automation route, the CA directory at connect time, Kerberos cross-realm,
RDP/VNC/SPICE, third-party servers, physical devices, a Kotlin compile in the
pull request lane, X11/Waypipe over a jump host, the SFTP v3
empty-directory-replace window, runners refusing symlink privilege or a
console, a workflow re-run from this workspace, loopback WebDAV on Android's
device half, `live_webdav_gui_upload_download` on Windows, the Android signed
job's release-launch check on a debuggable image; whether the Debian package
build should re-run the whole workspace test suite. The ledger's capabilities
section stands at 73 verified / 43 partial / 3 missing (119 rows); across all
187 entries the checker counts 79 verified.

# Incomplete-feature audit — `b09a993`

> **Superseded on 2026-12-06 by [the audit at a94e9f8](incomplete-feature-audit-a94e9f8.md).** This document stays for its records; the current chunk list and its execution record live there.

Baseline: `b09a9937b20d8335532d9ff7ed32e918b3193094` (master, the merge of PR #209,
which executed every chunk of [the 8d1cbc6 audit](incomplete-feature-audit-8d1cbc6.md)).
Branch `arena/c4246153-sshboss`, pull request #210. This is a source-level audit
of what is incomplete *at this baseline*, a prioritized list of workable chunks,
and the record of executing them. Rows the earlier audits closed stay closed
unless the evidence shows they are not.

Method: read the tree and the ledger, not the older documents' claims about
them; read what master's own workflows reported for the baseline commit, step
by step through the jobs API and the notices its steps wrote; run every
repository gate that runs without a Rust toolchain; and use the
`pull-request-checks` workflow as the only available Rust compiler. No physical
device, emulator, third-party server, real desktop session or independent
reviewer exists in this workspace, and nothing below claims their evidence.
Where a fixture is stdlib-only, it was run here against a real client before a
case was written against it. `docs/linux-feature-inventory.md` embeds the
line number of every cited case, so it is regenerated as the last step before
any commit that touches a cited source - one commit here learned that
(`e03b8fd`, after the lane's parity step went red on a stale inventory).

## 1. What master said about the baseline (read first)

**All five workflows were green, and every first run that #209 deferred to
master passed.** Android 47633993483: the signed APK built, and the smoke step
("Exercise the WebView, Rust IPC and WebDAV transfers…", 10:11–10:26Z) passed
with the key/session round trip in its `backup-roundtrip` phase - the G1 move
holds. Windows 47633993421: "Run the Rust workspace unit tests" (09:46–09:58Z)
ran the three editor cases on Windows for the first time through the G5
doubles, and the vault, automation-client, Explorer-action and URL smokes were
green. Debian 47633993434: the Linux checks ran the live protocol step (the
interchange case's first master run beside the host-key and monitor cases) and
the package job built. X2Go 47633993371 and cross-OS backup 47633993478: green.

One notice from the Windows job matters for the list below: its symlink probe
step wrote "this Windows runner created a directory symbolic link in a plain
directory, and it reads back as D:\a\_temp\sshboss-symlink-probe-target". The
`gui.local-symlink` row says creation is proven only on Unix because the
privilege "this suite cannot grant" - the runner has it, so the product's own
creation path can run there (H4).

Nothing is ship-blocking. The list is about halves of rows that a loopback
fixture can produce and nobody had asked to, a lane that ran one live family
out of six, and two Windows paths that have never executed on any runner.

## 2. The chunk list, by priority

### H1 (P1) — `sessions.proxy-settings`: the live half, through a real proxy

The row says no host test can produce "a session carried through a real SOCKS5
proxy and a real HTTP CONNECT proxy, with a wrong proxy credential refused end
to end", and that the retired live-sftp cases need a `sshboss` binary. But the
upstream suite's proxy server is still in the tree: `source/linux/tests/
TestProxyServer.py` speaks SOCKS5 (RFC 1928 with RFC 1929 credentials) and
HTTP CONNECT with Basic auth, is stdlib-only, reports `AUTH`, `CONNECT
host:port` and `REJECT wrong-password` on stdout and closes on a bad
credential. Checked here against curl first (200 through the right credential;
exits 97 and 56 on the wrong one). The case opens an SFTP tab through one
proxy of each kind with `proxy_localhost` set (loopback is bypassed by
default): the wrong password fails the open as a 400 with no tunnel in the
proxy's report, the right one authenticates, tunnels to the SSH port, reaches
the host-key challenge and lists through the tunnel. New gate
`SSHBOSS_LIVE_PROXY`, set by the pull request lane and the Debian live step,
pinned by the triggers test. *Acceptance:* green in the lane; the row cites the
case and its gap says what runs and what remains (SOCKS4, Telnet, local-command
proxies; a third-party proxy; Windows and Android).

### H2 (P1) — the lane runs every live family with a loopback fixture

The lane skipped `live_s3`, `live_ftp` and `live_webdav` by name and left them
to the Debian job, although `TestDavServer.py` and `TestS3Server.py` are
stdlib and `TestFtpServer.py` needs only `python3-pyftpdlib`, which the Debian
job installs on the same runner image. The lane installs it, sets the Debian
live step's five other gates and runs the service crate's tests with no skip.
*Acceptance:* green in the lane with every live family in it; the triggers
test pins the gates, the install and that nothing is skipped.

### H3 (P2) — `sessions.rawsettings`: a session that connects with the client key in force

The row's remaining sentence is exact: "no case of this row drives is a session
that connects with those values in force - the CA directory and the client key
are read at connect time, not when they are applied." The paramiko fixture
authorizes keys from `ROOT/.ssh/authorized_keys` and refuses every password but
its own. The case generates an ed25519 key with `ssh-keygen`, authorizes it,
and opens a tab with `keyfile` set and a *wrong* password: the connection
succeeds only because the key was read at connect time; without `keyfile` the
same open fails. *Acceptance:* green in the lane and the Debian live step; the
row cites the case on Linux.

### H4 (P2) — `gui.local-symlink`: creation proven on Windows, or the refusal named

`local_symlink_creation_links_leaves` is `cfg(unix)` because Windows needs the
symbolic-link privilege. GitHub's Windows runner has it (the notice above). The
case becomes `cfg(any(unix, windows))` and, on Windows, skips only when the
route answers with the product's own privilege sentence - any other failure
still fails - and otherwise reads the links back as on Unix. *Acceptance:*
master's Windows job on this merge: either green with the links read back, or
a red step whose annotation is the refusal sentence, which is itself the
answer the row asks for.

### H5 (P2) — `platform.posix-runtime-services`: the Windows console half runs on a runner

"Whether the handler is granted or refused in a watch loop, and what the user
is told either way - has never run on any runner." `install_cli_signal_handlers`
returns one sentence per handler it could not install. A `cfg(windows)` case
calls it and asserts the vector is empty: a green Windows job means granted;
a red one prints the sentence in its annotation, which is the refusal's own
wording. Either outcome closes the question; neither can be produced here.
*Acceptance:* master's Windows job on this merge, read through its step
conclusion and annotations.

### H6 (P3) — `platform.terminal-and-console`: an interactive shell's prompt and echoed input

G6 put a PTY's bytes into the rendered screen with a non-interactive `sh`. An
interactive `sh -i` under the same `script` prints a `$ ` prompt and the line
discipline echoes what is typed; the order of prompt and echo depends on
timing (checked here: three identical runs, but not guaranteed), so the case
asserts only the timing-free facts - an output line that ends with the text
and does not start with `echo`, and a `$ ` prompt on the screen - and the
cursor only after the final prompt. *Acceptance:* green in the lane's Linux
job; the row says which half remains the page's (resize repainting).

### H7 (P3) — decisions, and what stays carried

Kerberos cross-realm and expired credentials stay with the Debian job's KDC;
the SAF rows and the Android share row stay with the emulator; RDP/VNC/SPICE,
recursive SCP streams and the Windows session-backed automation route stay
design work; the Windows symlink privilege is now exercised rather than
assumed (H4). A Kotlin compile in the pull request lane stays carried: the
Android job compiles it on every master push, and the lane has no Android SDK.

## 3. What no chunk here can schedule

An emulator; a physical device; a third-party proxy, SFTP or S3 server; a
KDC outside the Debian job; a Windows account *without* the symlink privilege
or *with* a refusing console; an independent security reviewer.

## 4. Execution record

### H1 — the proxy live half (`984759b`)

`live_proxy_sessions_are_carried_through_socks5_and_http_connect` in
`crates/sshboss-service/src/lib.rs`, `cfg(target_os = "linux")`, gated on
`SSHBOSS_LIVE_PROXY`. Three fixtures are spawned - the paramiko SFTP server,
a SOCKS5 proxy and an HTTP CONNECT proxy, each `TestProxyServer.py` process
with `proxyuser:proxypass` - and a tab is opened through each proxy in turn.
The fixture was run here against curl first, since it needs nothing but the
stdlib: SOCKS5 gave 200 through the right credential and exit 97 on the wrong
one, HTTP CONNECT gave 200 and exit 56, and the report lines were `AUTH
proxyuser`, `CONNECT 127.0.0.1:<port>` and, alone, `REJECT wrong-password`.
Loopback is bypassed by default (`host_bypassed_by_proxy`), so the case sets
`proxy_localhost`; the dialer's HTTP path sends its Basic credential on the
first CONNECT, which is what the fixture judges. The gate is set by the lane
and the Debian live step and the triggers test pins it there and in the
registry; the `sessions.proxy-settings` row cites the case on Linux and its
gap says what runs and what remains. First run: the lane on this pull request.

### H2 — every live family in the lane (`76b9fff`)

`python3-pyftpdlib` joins the lane's install line; `SSHBOSS_LIVE_WEBDAV`,
`SSHBOSS_LIVE_FTP`, `SSHBOSS_LIVE_FTPES`, `SSHBOSS_LIVE_FTPS_IMPLICIT` and
`SSHBOSS_LIVE_S3` join its env; the service line loses its three `--skip`s.
The fixtures were read before the change: `TestDavServer.py` and
`TestS3Server.py` import nothing outside the stdlib, `TestFtpServer.py` needs
`pyftpdlib` and reads its certificate from `source/linux/tests/fixtures`; the
Debian job, green at the baseline, installs the same package for the same
step. The triggers test now pins that nothing is skipped. First run: the lane
on this pull request.

### H3 — the client key in force (`4006f12`)

`live_sftp_session_connects_with_the_client_key_raw_setting_in_force` beside
H1's case, gated on `SSHBOSS_LIVE_SFTP`. `ssh-keygen -t ed25519 -N ""` makes
the key; the public half goes to `ROOT/.ssh/authorized_keys`, which the
fixture's `check_auth_publickey` reads; the private path is the session's
`keyfile`, which `parse_gui_session_spec` carries and `sshboss-proto` reads at
connect time (`private_key_path`), trying the key before the agent and the
password. The control opens the same session without `keyfile` and with
`wrongpass` - the fixture's `check_auth_password` accepts nothing else - and
expects a 400; the keyed open expects the 409 challenge, then a connected,
listing tab. The `sessions.rawsettings` row cites it on Linux.

The lane's first run of it (47640927657) failed on the control, and the
message was the lesson: the keyless open answered 409, not 400, because the
host-key challenge precedes authentication - the password is judged only once
the key is verified, on the verify route (`beecc6e`). In that same run H1's
proxy case and every WebDAV, FTP, FTPES, FTPS and S3 case the lane newly runs
passed: 302 passed, 1 failed.

### H4 — symlink creation on Windows (`4006f12`)

`local_symlink_creation_links_leaves` becomes `cfg(any(unix, windows))`. On
Windows a `cfg(windows)` block after the first `/api/local/link` call skips
the case only when the reply carries the product's own sentence ("may not
create symbolic links", from `explained_symlink_refusal`; the route returns it
as a 400 with the text under `error`); every other failure still fails the
case, and a granted runner reads both links back as on Unix. The baseline's
Windows notice is the reason: that runner created a directory link in a plain
directory. First Windows run: master's Windows job on this merge.

### H5 — the Windows console half (this commit)

`crates/sshboss-platform/tests/console_handling.rs`, `#![cfg(windows)]`, with
`windows_console_control_handler_is_granted_for_watch_loops`: it calls
`install_cli_signal_handlers()` and asserts the sentence vector is empty. It
is a new ledger suite, `platform-console`, with a `CASE_SOURCES` entry, a
place in the suite regex list and a description under the Windows platform;
the `platform.posix-runtime-services` row cites it on Windows and its gap
says what the first run answers either way. First run: master's Windows job
on this merge - green means granted, red prints the refusal's sentence.

### H6 — the interactive shell's prompt (this commit)

`an_interactive_shell_prompt_and_echoed_input_reach_the_rendered_screen` at
the end of `crates/sshboss-terminal/src/lib.rs`, `cfg(unix)`: `script -q -e
-f -c "sh -i" /dev/null` with `echo …` and `exit` on stdin. Run here three
times: the output was identical each time (`echo …`, `exit`, `$ hello from the
interactive shell`, `$ `), but the prompt/echo order is a race between the
line discipline and the shell, so the case asserts only an output line that
ends with the text and never contains `echo `, and a `$ ` or `# ` prompt; the
cursor is deliberately not asserted. The `platform.terminal-and-console` row
cites it beside G6's case. First run: the lane's Linux job on this pull
request.

### H7 — decisions

Recorded in §2; no code. The Windows symlink privilege is now exercised
rather than assumed, and a runner that refuses it - or refuses a console -
remains nobody's to test here.

### Final state

**What the runs taught, not predicted:** the host-key challenge precedes
authentication, so a control built on a wrong password has to pass through
`/api/tabs/verify` before it can see the refusal (H3, `beecc6e`); and the
inventory embeds the line numbers of the cases it cites, so a Rust edit
anywhere above a cited case stales it unless `--write-report` runs last
(`e03b8fd`). Both were caught by the lane before merge.

**The lane on `e03b8fd` (47643924330) is green with everything this cycle
added in it:** H1's proxy case, H3's client-key case, the whole service
suite with no live family skipped (302 service cases in the run before it,
one failure, the H3 control), G6's and H6's PTY cases in the terminal crate,
and the empty-on-Linux `console_handling` target compiled. The test step
takes about the same time as before H2 (13 minutes against 15), since
compilation dominates it.

**Waiting for master's Windows job on this merge:** H4, the symlink creation
case on a runner that holds the privilege, and H5, the console handler
install, which answers a question no runner has been asked. Their verdicts
are the next audit's §1.

**Deferred, unchanged:** Kerberos cross-realm and expired credentials (the
Debian job's KDC), the SAF rows and the Android share row (the emulator),
RDP/VNC/SPICE and recursive SCP streams (design), the Windows session-backed
automation route, the CA directory at connect time (no fixture signs a host
key for it), SOCKS4/Telnet/local-command proxies, a third-party proxy, SFTP
or S3 server, a Kotlin compile in the pull request lane, and any runner that
refuses the symlink privilege or the console. The ledger's capabilities
section stands at 73 verified / 43 partial / 3 missing (119 rows); across all
187 entries the checker counts 79 verified.

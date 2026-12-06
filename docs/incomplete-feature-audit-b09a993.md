# Incomplete-feature audit — `b09a993`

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
case was written against it.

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

(records are appended as each chunk lands)

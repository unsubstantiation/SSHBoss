# Synchronization and editing

**Data-loss risks:** keep independent backups before using mirror or
deletion-enabled synchronization. The local scanner propagates metadata
errors, and deletion checks the planned target type, size, and available
modification time — but these checks are not atomic: same-metadata
changes or replacement after the check can still be deleted. Avoid
concurrent writers and review both sides before running.

Before removing directories, synchronization checks for retained
children, including transfer-stage files. WebDAV collection deletion and
Android provider deletion can remove descendants recursively, however: a
child created after the empty check can still be deleted. Native local
directory deletion is non-recursive. Avoid concurrent writers on either
side during deletion-enabled synchronization.

Synchronization rejects unsafe names returned by remote listings and
granted-folder providers before building paths, as well as non-UTF-8
local names. On Windows it also rejects reserved device names, several
aliasing or invalid characters, and case-colliding paths; colon-bearing
names are refused on all platforms. The case check is conservative and
is not a complete model of all Windows filesystem aliases.

Timestamps are optional. `DocumentsContract` guarantees no
`LAST_MODIFIED`, a granted document can never be given the remote's time
(setting one on a SAF document is refused), and a host that answers no
`MDTM` and lists no modification times reports none. An unreported
timestamp is therefore not the epoch: the bidirectional planner applies
the time criterion only when both sides report one. Reading `0` as 1970
made a first bidirectional run download over whatever an undated granted
folder held and re-upload everything to an undated host on every run.
The cost: a change nobody can date is invisible to a time-only
bidirectional plan even when sizes plainly differ, so the size or
checksum criterion must be enabled to see it; with no previous
synchronization to attribute a difference to either side, the pair is
reported as a conflict rather than resolved by an unknown.

A granted folder can lose its permission while a synchronization is in
flight, and the withdrawal has to fail every call. A revoked grant that
answered with an empty listing or a zero size would read to a mirror run
as a folder the user cleared out, and the run would delete the other side
to match. The grant also leaves the roots the app offers, and a preview
over it refuses naming the loss and plans nothing. This is pinned by
host fixtures against a model of the provider contract, not against a
real `DocumentsProvider`, so no provider's own revocation behavior is
confirmed.

## Editing

Remote editor, external-editor staging, and content search enforce
download limits while streaming, even if server metadata understates a
file's size. Edited external staging files are also read with a 16 MiB
limit. Search rejects unsafe remote and granted-provider listing names.
Local searches read from files with a per-file bound; failed and
oversized reads are charged to the search budget. Granted-folder searches
still read entire documents through the provider bridge, which has a
separate, larger document limit. The browser can retry an undecodable
file using an explicitly selected encoding without replacing the
currently open editor; backend encoding names are matched
case-insensitively. Invalid sequences and unrepresentable output remain
errors, and binary detection is heuristic.

The built-in remote editor reads WebDAV and S3 objects using a strong
ETag and a conditional GET, then saves existing objects using
`If-Match`; a missing, weak, or unusable validator is refused. A Save As
collision is confirmed against the destination's own ETag, not the
source's. New files use exclusive creation, without an overwriting
fallback. FTP/SFTP and other protocols lacking conditional replacement
may be read, but existing remote files cannot be replaced by the editor:
save to a new name instead. A successful built-in remote save requires a
reload before another save; a separate HEAD after the write cannot
safely identify the editor's version. Encodings, BOM, and line endings
are handled before upload; permissions are passed where the protocol
supports them.

Remote external editors also require WebDAV/S3 conditional reads and
writes. The automatic upload watcher runs until the session closes and
compares staged content hashes, including changes that retain a
timestamp. Explicitly sync and verify long-running edits; concurrent
edits during a read can still require another pass. After an upload the
service fetches an ETag and conditionally re-reads that version and
compares its bytes before adopting a new ETag. If verification fails,
preserve the staged copy and inspect the remote destination. An active
remote external editor must be closed before its tab or vault can be
closed; close failures retain its staged file unless the user explicitly
discards it. Explicit cleanup, application crashes, or external tools
can still remove or change staging. The local staging directory is
plaintext and must be trusted.

These protections rely on servers enforcing preconditions and returning
accurate validators; an uncooperative server can ignore a conditional
write, and ETags can be reused or identify equal bytes rather than
unique object generations. Lost replies may mean the write succeeded,
and even a failed exclusive create can leave a partial file. Local,
provider, and external file-system races are not made atomic by remote
ETags.

Watcher uploads, manual sync, and asynchronous close for one
external-edit session are serialized; synchronous close checks the same
lock without waiting. Before closing a remote external-editor session,
SSHBoss rechecks staged content after synchronization and keeps the
session open if it changed — this narrows, but cannot eliminate, races
with an editor writing or replacing the staged file during a read or
after the final check. Wait for saves to finish before closing; force
close can discard unsynchronized changes.

Before a planned upload or download, synchronization rechecks whether
each side still exists and compares its kind, size, and available
modification time. Native paths are also checked for newly introduced
links; native downloads use a private stage. These checks preserve
common changed-destination cases but are not atomic and cannot detect
every same-metadata change.

## Failure reporting

Recursive remote deletion is not transactional: a connection failure may
leave a partially deleted tree. The response identifies failed top-level
items and warns that a tree may be partial; inspect the server before
retrying.

On a failed or cancelled synchronization, the queue reports that some
file operations may already have completed. It attempts to save the
updated baseline; if that save also fails, the task is reported as
failed and includes both errors. Inspect both sides and the baseline
before retrying. This does not make synchronization or its baseline a
transaction: an interruption or crash can still leave partial work or
stale state.

## Evidence

Host regressions on Linux and Windows cover the watcher, bounded reads,
listing validation, partial remote-delete reporting, case-alias refusal,
oversized-search budgets, and malicious provider listings; the live
loopback WebDAV fixture covers nested one-way upload, Windows-1252 and
BOM-bearing UTF-16LE read/search/save, binary and unrepresentable-output
refusal, and a TCP connection deliberately dropped on the second child
deletion. A packaged Android emulator run exercised remote editing,
search, and SAF synchronization against that fixture. These are
controlled fixtures: they do not prove behavior of other servers,
watcher behavior on other providers, physical devices, broader
live-server encoding compatibility, or real power-loss outcomes.

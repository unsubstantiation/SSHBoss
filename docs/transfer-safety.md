# Transfer safety

Transfers and directory operations are protocol-specific and **not
transactional**: failed or cancelled operations can leave partial files,
trees, temporary objects, or duplicates. Directory merges and cross-server
moves are not atomic. Use trusted local destination directories and avoid
concurrent writers; verify results independently before deleting sources.

## Staging and publication

Uploads and downloads stage through private, owner-restricted temporary
files and publish by rename. A destination already present in the default
"ask" policy is not refused or approved silently: the service retains the
prepared jobs as one pending operation and returns its identifier. Nothing
is queued or written until the user answers in the queue panel (overwrite,
skip, cancel, or rename for local-pane copies). The decision revalidates
each destination's size/mtime/kind, so a destination that changed since the
conflict was reported keeps the operation pending. An approved overwrite
carries that identity into the queue and is refused at execution if the
destination changed again; approvals stay bound to their queued task, so
retries re-check the same identity. Pending operations expire after
15 minutes and are dropped with their tab. Directory conflicts, merge
approvals, granted-folder publication risk, and FTP rename risk keep their
separate confirmations.

Console downloads whose names come from a remote listing check that
existing local links resolve within the chosen destination directory;
fresh recursive and listing-named regular-file downloads use a private
stage and replacement, so a pre-existing hard link's other name is not
overwritten. Append, resume, and followed links have different semantics.
These are pathname checks, not an atomic confinement boundary: concurrent
local changes can race them.

## Android granted folders (SAF)

Android file access goes through the Storage Access Framework, not raw
paths. Every operation resolves through parent listings before touching
the provider, so a stale or foreign document URI is never acted on
directly. Writes are staged through child-document creation and then
committed; a failed write leaves no partial file visible. Granted folders
persist across reboots and are revalidated on use; a revoked grant fails
closed rather than falling back to a raw path.

A provider that stores bytes under a different name than requested still
reports the name it was asked for. Avoid concurrent writers and do not
rely on no-clobber guarantees in granted folders. Opening a granted
document for writing truncates it, so the order matters: a granted copy
reads its source, and a staged download opens its stage, **before** the
destination document is opened. A source that was deleted, whose grant was
withdrawn, or whose provider refuses the read then fails while the
destination still holds its previous bytes. Once the destination is open
there is no rollback: a provider refusing its stream partway leaves a
document holding neither the old nor the new bytes. Remote-session
downloads, S3 version downloads, local-pane copies, desktop drops,
synchronization runs, and local-to-local keep-up-to-date jobs require
explicit per-request acknowledgement when they can publish into a granted
folder. Native path drops into a granted folder are refused; use byte
drops or copy from a local pane instead. This does not make publication
atomic, and editor saves are not covered by this confirmation. Verified
resume is refused in granted folders (see [Resume](#resume)).

All transfer moves involving a granted folder on either side are refused
before queueing (with worker guards against direct jobs); publication-risk
consent cannot enable them. The bridge offers neither atomic version-bound
source deletion nor atomic destination publication: copy and verify before
manually deleting the source. Explicit manual delete and same-pane rename
are unchanged.

## Uploads and overwrite

- **No-overwrite SFTP, WebDAV, S3 uploads** use exclusive creation. An S3
  conditional upload is one buffered PUT up to 16 MiB, multipart above
  that; it is refused above the 5 TiB object maximum and with resume or
  append requested. Queued WebDAV/S3 overwrites require a strong ETag and
  server-enforced conditions; unsupported overwrites are refused.
- **FTP/FTPS uploads** require explicit acceptance of a destination rename
  race and a server supporting STOU with an RFC 1123 FILE response. A
  competing target can be overwritten after the check; a failure can leave
  a temporary file. Existing destinations need separate overwrite
  approval. Do not use this mode where no-clobber guarantees are required.
- **FTP/SFTP** cannot safely identify an interrupted upload for deletion
  by pathname, so SSHBoss leaves it for inspection rather than deleting a
  file a different client may have replaced. The GUI queue uses staged
  SFTP publication for approved overwrites; synchronization asks
  separately for staged-publish risk acceptance.
- **WebDAV lock-null resources:** new uploads can stage under a random
  locked name and attempt lock-conditional cleanup. Failed cleanup is
  retried in memory, not durably; locks can expire. Servers without this
  support fall back to direct exclusive or conditional PUT. Approved
  lock-capable overwrites depend on source-lock and destination-ETag
  conditions being enforced by the server.
- **S3 multipart** (over 16 MiB) uses upload IDs. Abort or initiation can
  be unconfirmed, in-flight parts can survive an abort, and a lost
  completion reply can mean the object exists. Known IDs are journaled
  for later retries using file locks; a crash before recording the ID
  cannot be recovered this way. Configure a lifecycle rule for abandoned
  multipart uploads.

Recursive console uploads follow directory links to copy their contents;
with `-delete`, targets are retained and the link is removed only after a
complete copy (masked or skipped contents retain the link). Cycles are
reported instead of recursed indefinitely. Link and target checks are not
atomic — avoid concurrent local writers. Recursive console downloads with
`-delete` re-list a source directory before removing it, preserving masked
or newly observed children; a WebDAV DELETE can still remove descendants
recursively, so a child created after the listing may be lost.

**Console warning:** do not use `get -delete` or `put -delete`. These use
the script engine rather than the transfer queue. Source metadata is
checked before deletion, but this is not an atomic identity-bound delete:
changes with identical metadata or a replacement after the check can
still be deleted. Copy, verify, then delete manually when these risks are
unacceptable. For `get -delete`, reported remote links are copied without
deleting the link or its target; other successfully copied sources can
still be removed. Remote recursion is limited to 256 levels.

A local-to-remote file move uploads first, then checks the local source's
metadata before deleting it. A detected change or replacement leaves the
source in place and reports an incomplete move. This is best effort, not
atomic: metadata can miss changes, and the pathname can change between
the check and deletion. A remote-to-local move checks cancellation before
attempting source deletion, but cancellation during an already-started
delete cannot reverse it.

Loopback fixture tests cover selected SFTP, WebDAV, FTP/FTPS, and S3
operations; they do not certify all third-party servers. See
[capabilities and verification](capabilities.md) for verification scope.

## Resume

Resume is not a general guarantee that a file is a stable snapshot. Use a
trusted local destination directory and avoid modifying the partial,
destination, or remote source during a transfer. Design and acceptance
criteria for future extensions: [resume capability
contract](transfer-contracts.md#resume-capability-contract). This does
not enable currently refused modes.

- **Verified download resume** copies an existing checkpoint into an
  owner-restricted temporary directory, verifies the copied prefix, and
  writes the remainder to that isolated stage. It never appends to,
  renames, or deletes the original checkpoint, which remains available
  after success or failure; remove it manually when no longer needed.
  Ordinary resume can replace the destination; GUI verified resume
  publishes without replacing an existing destination. This does not
  defend against a process with the same account's privileges modifying
  the private stage, or a hostile actor able to rename the staging
  directory or its parent. Publication still uses pathnames, so the
  destination directory and its ancestors must be trusted.
- **WebDAV and S3** require a strong ETag and a server that honors
  conditional requests; versioned S3 also requires version confirmation.
  **FTP and SFTP** cannot pin an atomic source snapshot. Their resume is
  refused by default and offered only with explicit per-transfer
  best-effort approval. Concurrent remote changes can still corrupt the
  result even when size and modification time match.
- **Uploads:** guarded FTP/SFTP uploads use fresh stages and refuse
  resume rather than adopting an untrusted remote partial. The GUI
  refuses upload resume for all protocols; the refusal does not reuse or
  remove existing remote partial files. Retry a fresh upload; do not
  assume a remote partial is safe to reuse. Conditional WebDAV/S3
  capabilities do not imply GUI upload-resume support.
- Resume with ASCII conversion is refused: byte offsets in converted text
  do not reliably correspond to source offsets. Select binary mode or
  restart without resume. Direct ordinary downloads also refuse existing
  complete, oversized, or unsafe destination files instead of silently
  overwriting them.
- **Android granted folders** do not support verified resume. Restart as
  a fresh transfer; the provider bridge does not supply the required
  safe partial-file semantics.

The internal non-GUI S3 multipart path stores a SHA-256 digest with each
confirmed part and only reuses it when the retry supplies matching bytes,
scopes checkpoints by endpoint/account, and rejects source length
changes. This is not GUI upload resume: GUI conditional uploads still
start fresh. Old bucket/key-only checkpoint records are not adopted;
their unfinished uploads may remain, so an S3 lifecycle rule is still
needed.

Linux and Windows loopback suites cover checkpoint substitution and
interrupted recovery. Provider behavior, third-party server
interoperability, and physical Android devices remain open validation
work.

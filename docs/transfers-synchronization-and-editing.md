# Transfers, synchronization and editing

## Transfer safety

Transfers and directory operations have protocol-specific restrictions.
Failed or cancelled operations can leave partial files, trees, temporary
objects or duplicates; directory merges and cross-server moves are not
transactional. Use trusted local destination directories. Detailed rules
are in [transfer safety](transfer-safety.md); design contracts for future
extensions are in [transfer contracts](transfer-contracts.md).

### Protocol boundaries

- WebDAV/S3 verified download resume relies on server-enforced conditions.
- FTP/SFTP resume is refused unless explicitly approved as best-effort:
  neither protocol pins an atomic source snapshot.
- Upload resume and verified resume to Android granted folders are
  unsupported.
- FTP/FTPS uploads require an explicit rename-race warning: a competing
  target may be overwritten, and a temporary file can remain. Never use
  this mode when no-clobber guarantees are required.
- SFTP/FTP interrupted uploads are not blindly deleted by pathname.
- WebDAV/S3 conditional writes depend on server enforcement; an unchanged
  ETag is not necessarily a unique version.
- An S3 conditional upload is one buffered PUT up to 16 MiB, multipart
  above that; append, resume and anything over the 5 TiB object maximum
  are refused. Interrupted multipart uploads may leave remote parts;
  configure a lifecycle rule for abandoned uploads.

### Cleanup

Cleanup removes only files the application created for the operation and
only when the operation's ownership marker is intact. A file that another
process touched in the meantime is left alone. Cleanup failures are
reported, not hidden.

## Resume

Resume is protocol-specific and conservative. A download resumes only when
the server can pin the source snapshot and enforce the range condition;
WebDAV and S3 support verified resume under those conditions. FTP and SFTP
do not pin an atomic source snapshot, so resume there is refused unless
explicitly approved as best-effort. Upload resume is unsupported, and
verified resume to Android granted folders is unsupported. A resumed
transfer that cannot verify its snapshot restarts rather than appending to
unverified content.

## Synchronization and editing

### Synchronization

Synchronization compares two directory trees and applies the differences
according to the chosen direction and conflict policy. It is not a
transaction: a failure part-way leaves the applied changes in place, and
the report names what was and was not done. Directory merges are not
transactional, and cross-server moves can leave duplicates if the delete
leg fails after the copy leg succeeds. Conflict policies are explicit:
overwrite, skip, rename, or abort. There is no silent default that
overwrites a newer remote file. See
[synchronization and editing](synchronization-editing.md) for deletion,
editor, watcher and granted-folder safety rules.

### Editing

Remote files are edited by downloading to a temporary local copy, editing
it, and uploading it back. The upload is a new write; it does not preserve
the original file's identity or any server-side versioning beyond what the
protocol provides. An edit that fails to upload leaves the local copy for
recovery and does not touch the remote file. Editing requires a writable
local temporary directory, and the temporary copy is removed only after a
successful upload.

## Transfer presets and precedence

See [transfer presets](transfer-presets.md). Presets do not bypass
guarded-upload, no-overwrite, or Android granted-folder restrictions.

## S3 folder-marker creation

Creating a folder in S3 creates a zero-byte object whose key ends in `/`
(the "folder marker"), a one-way, single-PUT operation. The default mode
is marker only; multipart creation is opt-in per session, refused for
buckets with default encryption, and validated only against the local S3
mock. See [S3 folder-marker creation](s3-folder-creation.md) for the
publication contract and test status.

See [SSH jump hosts](ssh-tunnels.md) for how transfers route through jump
hosts, and [security](security.md) for the S3 session-token lifecycle.

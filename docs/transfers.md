# Transfers, synchronization and editing

Transfers are **not transactional**. A failed or cancelled operation can leave partial files
or trees, temporary objects or duplicates, and checks made before a write or delete are not
atomic with it. Use trusted destinations, avoid concurrent writers, check results yourself
before deleting a source, and keep an independent backup before a mirror or a sync that deletes.

"Conditional" means the server enforces the condition. A server that ignores it removes the
protection. An unchanged ETag does not prove an unchanged object version.

## Overwrites

By default SSHBoss asks. An existing destination holds the whole operation as pending: nothing
is queued or written until you choose overwrite, skip, cancel or, for local copies, rename. Size,
time and kind are rechecked when you answer and when the job runs; a change stops the overwrite.
Pending operations expire after 15 minutes and close with their tab.

| Protocol | New file | Overwrite |
| --- | --- | --- |
| SFTP | Exclusive creation | Staged publication after approval |
| WebDAV | Exclusive creation, via a locked temporary name where supported | Needs a strong ETag; refused otherwise |
| S3 | Conditional PUT up to 16 MiB, multipart above; 5 TiB maximum | Needs a strong ETag; refused otherwise |
| FTP/FTPS | Needs `STOU` and your acceptance of a rename race | Separate approval |

- FTP/FTPS can overwrite a file that appears after the check, and a failure can leave a
  temporary file. Do not use it where nothing may be overwritten.
- FTP and SFTP partial uploads are left for you to inspect. SSHBoss cannot prove a file at that
  path is its own.
- Interrupted S3 multipart uploads can leave parts on the server. Set a lifecycle rule that
  removes abandoned uploads.

Downloads go to a private temporary file, then move into place.

## Resume

| Path | WebDAV, S3 | FTP, SFTP | Android granted folder |
| --- | --- | --- | --- |
| Download | Needs a strong ETag and conditional requests | Refused unless you approve best effort | Refused |
| Upload in the GUI | Refused | SFTP only, with best-effort approval | Refused |
| ASCII mode or whole directory | Refused | Refused | Refused |

- A verified resume copies the partial file to a private directory, checks it against the
  server, and continues there. The original is kept; delete it yourself. A failed check refuses
  the resume.
- Best-effort FTP and SFTP resume can corrupt the file if the source changed, even when size and
  time match.
- SFTP upload resume works in the GUI (with best-effort approval) and in the script engine
  (`-resume` with `sftpriskypublish`). The remote `.filepart` continues only after every byte of
  its prefix matches the local file; otherwise it is discarded and the upload starts over.
  Nothing pins the partial or the source meanwhile, hence the approval. A file staged from an
  Android granted folder is read in full first, so resume continues the staged copy.

## Moves

| Move | Behavior |
| --- | --- |
| Local to local | Same filesystem, new destination only |
| Local file to remote | Uploads, rechecks the local file, then deletes it. A detected change keeps the source |
| Local folder to remote | Uploads the tree, then deletes each entry that still matches the snapshot taken before the upload. Needs approval |
| Remote file to local | Downloads, then deletes. Cancelling cannot undo a delete that has started |
| Remote folder to local | Downloads the tree, then deletes each entry that still matches the snapshot taken before the download. Needs approval |
| Within one WebDAV session | Server-side, no overwrite. A directory needs approval |
| SFTP directory within one session | One server rename to a path that must not exist |
| Other remote files (same session or another server) | Copied through this computer, then the source is deleted. Not atomic. Another server needs approval |
| Other remote folders (same session or another server) | Refused: move the files, then remove the folder separately |
| To or from an Android granted folder | Refused: copy, check, then delete |
| With overwrite or a file mask | Refused |

A folder move is a copy followed by deletion, never one transaction. Each entry is deleted only
while it still matches the snapshot taken before the copy: conditional on its strong ETag for
WebDAV and S3 files, and on size and modification time for SFTP, SCP and FTP, where a change
that keeps both is not seen. Entries checked by size and time are all verified before the first
delete; a changed entry is kept and the task reports the move incomplete. Deletion is not atomic:
a failed condition or remove stops the move and leaves what is left in place. Cancelling before
the deletion starts keeps the source; a delete that has started is not undone. **Do not use
`get -delete` or `put -delete`** in the console unless you accept that a file changed after the
check can still be deleted.

## Android granted folders

- Opening a document for writing empties it, and a later failure can leave neither the old nor
  the new content. So the source is read and a download fully staged before the destination
  opens. An unreadable source leaves the destination intact.
- Writes into a granted folder ask for confirmation each time. Editor saves do not.
- A revoked grant fails the operation. It is never treated as an empty folder.

## Synchronization

Directions are local, remote or both. A conflict is skipped by default. You can instead keep the
local, remote or newer side.

- Each target is rechecked before it is replaced or deleted. A change that keeps the same size
  and time is not seen.
- WebDAV and Android folder deletion can remove a child created after the directory was found
  empty. Local directory deletion is never recursive.
- A missing timestamp is unknown, not 1970. If either side lacks one, also compare by size or
  checksum, or the change is missed.
- Unsafe names in a listing are refused, as are reserved, aliased or case-colliding names on
  Windows, and names containing a colon on any platform.
- After a failure or cancellation, some operations may already have run. Inspect both sides
  before retrying. A failed recursive remote delete can leave a partial tree; the result names
  the items that failed.

## Editing

| | WebDAV, S3 | Other protocols |
| --- | --- | --- |
| Open in the built-in editor | Yes | Yes |
| Save over the original | Only if unchanged (`If-Match`) | Yes, when the server answers a SHA-256 checksum: staged replacement, rechecked before the rename |
| External editor | Yes | Refused |

- Reload before saving again.
- On SFTP, SCP and FTP, the checksum check and the rename are two requests, so a change between
  them can still be overwritten. If the check fails, the staged replacement is removed and the
  original is left alone.
- An external editor's file uploads when it changes. It is staged as plaintext in a local
  directory you must trust, and read up to 16 MiB. Wait for the editor to finish saving before
  closing the session; a forced close can discard unsent changes.
- If a save cannot be confirmed, it may still have succeeded. Keep the staged copy and check the server.

## Presets

Each selected item gets one preset, in this order:

1. The one named in the request. `off` or `none` disables presets.
2. The site's preset, or the site's `off`/`none`.
3. The first matching filename rule in stored order, then the first matching session rule. A
   rule's host, user and directory conditions must also match.

A directory's children use the directory's preset, and per-transfer options override it. In the
GUI an untouched control inherits from the preset. Editing it, even back to the default, counts
as an override. Presets never bypass the overwrite, resume or granted-folder rules.

## S3 folders

Creating a folder writes an empty object whose key ends in `/`, only if that key does not exist.
HTTP 412 and 409 are reported as conflicts. An unconfirmed result means look before retrying. This
protects that one key only; it does not reserve `folder` or anything below `folder/`.

## For developers

New resume or move routes must:

- bind approvals to the exact source, destination, mode and validator;
- refuse a missing or weak validator. Equal size and time do not prove equal content, and there is
  no silent fallback to best effort. A folder move captures one validator per child before it
  copies anything, and the directory-move approval covers that weaker per-child check;
- never change the original partial file, or publish or delete after a failed check;
- delete a source only with proof that it is the copied version; otherwise keep it and report an
  incomplete move;
- report a lost reply as unknown, not retry blindly;
- test replaced sources, ignored conditions, lost replies and cancellation at each step. Android
  changes need a physical device.

The engine has an encrypted record for S3 uploads up to 16 MiB (`upload_operation.rs`,
`upload_recovery.rs`). The queue panel can list, compare and retire those records, but no public
route creates them. GUI upload resume is only the staged SFTP path above, a different mechanism.

## Verification

CI covers these paths against local SFTP, WebDAV, FTP/FTPS and S3 test servers. No real S3
provider, other third-party server or physical Android device has been verified.

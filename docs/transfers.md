# Transfers, synchronization and editing

Transfers are **not transactional**. A failed or cancelled operation can leave
partial files or trees, temporary objects or duplicates, and checks made before
a write or delete are not atomic with it. Use trusted destination directories,
avoid concurrent writers, check the result yourself before deleting a source,
and keep an independent backup before a mirror or deletion-enabled sync.

"Conditional" means the server enforces the condition. A server that ignores it
removes the protection, and an unchanged ETag does not prove an unchanged object
version.

## Overwrites

By default SSHBoss asks. An existing destination holds the whole operation as
pending — nothing is queued or written until you choose overwrite, skip, cancel
or (local copies only) rename. Size, time and kind are rechecked when you answer
and again when the job runs; a change stops the overwrite. Pending operations
expire after 15 minutes and close with their tab.

| Protocol | New file | Overwrite |
| --- | --- | --- |
| SFTP | Exclusive creation | Staged publication after approval |
| WebDAV | Exclusive creation, via a locked temporary name where supported | Needs a strong ETag; refused otherwise |
| S3 | Conditional PUT up to 16 MiB, multipart above; 5 TiB maximum | Needs a strong ETag; refused otherwise |
| FTP/FTPS | Needs `STOU` and your acceptance of a rename race | Separate approval |

- FTP/FTPS can overwrite a file that appears after the check, and a failure can
  leave a temporary file. Do not use it where nothing may be overwritten.
- FTP/SFTP partial uploads are left for you to inspect; SSHBoss cannot prove a
  file at that path is its own.
- Interrupted S3 multipart uploads can leave parts on the server. Set a lifecycle
  rule that removes abandoned uploads.

Downloads go through a private temporary file, then move into place.

## Resume

| Path | WebDAV, S3 | FTP, SFTP | Android granted folder |
| --- | --- | --- | --- |
| Download | Needs a strong ETag and conditional requests | Refused unless you approve best effort for that transfer | Refused |
| Upload in the GUI | Refused | SFTP only, with best-effort approval | Refused |
| ASCII mode or whole directory | Refused | Refused | Refused |

- A verified resume copies the partial file to a private directory, checks it
  against the server and continues there; the original is kept — delete it
  yourself. If the check fails, resume is refused.
- Best-effort FTP/SFTP resume can produce a corrupt file if the source changed,
  even when size and time match.
- An SFTP upload can resume in the GUI (with the same best-effort approval
  as a download resume) and in the script engine (`-resume` with
  `sftpriskypublish`): the remote `.filepart` partial is read back and
  continued only after every byte is compared with the local file's prefix;
  a partial holding other bytes is discarded and the upload starts over.
  Nothing pins the partial or the source during the remainder, hence the
  approval. A file staged out of an Android granted folder is read in full
  first, so resuming it continues the staged copy.

## Moves

| Move | Behavior |
| --- | --- |
| Local to local | Same filesystem, new destination only |
| Local file to remote | Uploads, rechecks the local file, then deletes it. A detected change keeps the source |
| Remote file to local | Downloads, then deletes. Cancelling cannot undo a delete that has started |
| Within one WebDAV session | Server-side, no overwrite. A directory needs approval |
| SFTP directory within one session | One server rename to a path that must not exist |
| Any other remote file, in one session or to another server | Copied through this computer, then the source is deleted. Not atomic. Another server needs approval |
| Any other remote directory | Refused |
| Anything to or from an Android granted folder | Refused: copy, check, then delete |
| With overwrite or a file mask | Refused |

A WebDAV or S3 source is deleted only if its ETag still matches; for SFTP, SCP
and FTP only size and time are compared. **Do not use `get -delete` or
`put -delete`** in the console unless you accept that a file changed after the
check can still be deleted.

## Android granted folders

- Opening a document for writing empties it; a later failure can leave neither
  the old nor the new content. So the source is read and a download fully staged
  before the destination opens — an unreadable source leaves it intact.
- Writes into a granted folder ask for confirmation each time; editor saves do not.
- A revoked grant fails the operation; it is never treated as an empty folder.

## Synchronization

Directions are local, remote or both. A conflict is skipped by default; you can
choose the local, remote or newer side instead.

- Each target is rechecked before it is replaced or deleted, but a change that
  keeps the same size and time is not seen.
- WebDAV and Android folder deletion can remove a child created after the
  directory was found empty. Local directory deletion is never recursive.
- A missing timestamp is unknown, not 1970: if either side has none, compare by
  size or checksum too, or the change is missed.
- Unsafe names in a listing are refused, as are reserved, aliased or
  case-colliding names on Windows and names with a colon everywhere.
- After a failure or cancellation some operations may already have run — inspect
  both sides before retrying. A failed recursive remote delete can leave a
  partial tree; the result names the items that failed.

## Editing

| | WebDAV, S3 | Other protocols |
| --- | --- | --- |
| Open in the built-in editor | Yes | Yes |
| Save over the original | Only if unchanged (`If-Match`) | Yes, when the server answers a SHA-256 checksum: staged replacement, rechecked before the rename (below) |
| External editor | Yes | Refused |

- After a save, reload before saving again.
- On SFTP, SCP and FTP the checksum check and rename are two requests: a change
  between them can still be overwritten. When the check fails, the staged
  replacement is removed and the original left alone.
- An external editor's file uploads when it changes. It is staged as plaintext
  in a local directory you must trust, read up to 16 MiB. Wait for the editor to
  finish saving before closing the session, or a forced close can discard
  unsent changes.
- If a save cannot be confirmed it may still have succeeded: keep the staged
  copy and check the server.

## Presets

Each selected item gets one preset, in this order:

1. The one named in the request; `off` or `none` disables presets.
2. The site's preset, or the site's `off`/`none`.
3. The first matching filename rule in stored order, then the first matching
   session rule. A rule's host, user and directory conditions must match too.

A directory's children use the directory's preset, and per-transfer options
override it. In the GUI an untouched control inherits from the preset; editing
it — even back to its default — counts as an override. Presets never bypass the
overwrite, resume or granted-folder rules above.

## S3 folders

Creating a folder writes an empty object whose key ends in `/`, only if that key
does not exist; HTTP 412 and 409 are reported as conflicts, and an unconfirmed
result means look before retrying. This protects that one key — it does not
reserve `folder` or anything below `folder/`.

## For developers extending this

New resume or move routes must: bind approvals to the exact source, destination,
mode and validator; refuse on a missing or weak validator (equal size and time
do not prove equal content, and there is no silent fallback to best effort);
never change the original partial file or publish/delete after a failed check;
delete a source only with proof it is the version copied, otherwise keep it and
report an incomplete move; report a lost reply as unknown rather than retrying
blindly; and test replaced sources, ignored conditions, lost replies and
cancellation at each step — Android changes on a physical device.

The engine also has an encrypted record for S3 uploads up to 16 MiB
(`upload_operation.rs`, `upload_recovery.rs`); the queue panel can list, compare
and retire those records, but no public route creates them. (GUI upload resume
exists only for the staged SFTP path above, which is a different mechanism.)

## Verification

CI covers these paths against local SFTP, WebDAV, FTP/FTPS and S3 test servers.
No real S3 provider, other third-party server or physical Android device has
been verified.

# Transfers, synchronization and editing

A transfer that fails or is cancelled can leave partial files or trees, temporary objects or
duplicates. Checks made before a write or delete run separately from it. Conditions are enforced
by the server that receives them, and an unchanged ETag can still mean a different object
version.

## Overwrites

An existing destination holds the whole operation as pending: nothing is queued or written
until you choose overwrite, skip, cancel or, for local copies, rename. Size, time and kind are
rechecked when you answer and when the job runs; a change stops the overwrite. Pending
operations expire after 15 minutes and close with their tab.

| Protocol | New file | Overwrite |
| --- | --- | --- |
| SFTP | Exclusive creation | Staged publication after approval |
| WebDAV | Exclusive creation, via a locked temporary name where supported | Needs a strong ETag; refused otherwise |
| S3 | Conditional PUT up to 16 MiB, multipart above; 5 TiB maximum | Needs a strong ETag; refused otherwise |
| FTP/FTPS | Needs `STOU` and your approval of the rename race | Separate approval |

- FTP/FTPS overwrite uses `STOU` and a rename; a failure can leave a temporary file.
- FTP and SFTP partial uploads stay in place.
- An interrupted S3 multipart upload can leave parts on the server.

Downloads go to a private temporary file, then move into place.

## Resume

| Path | WebDAV, S3 | FTP, SFTP | Android granted folder |
| --- | --- | --- | --- |
| Download | Needs a strong ETag and conditional requests | With best-effort approval | Not available |
| Upload in the GUI | Not available | SFTP only, with best-effort approval | Not available |
| ASCII mode or whole directory | Not available | Not available | Not available |

- A verified resume copies the partial file to a private directory, checks it against the
  server, and continues there. The original is kept. A failed check stops the resume.
- Best-effort FTP and SFTP resume continues from the partial file when size and time match.
- SFTP upload resume runs in the GUI (with best-effort approval) and in the script engine
  (`-resume` with `sftpriskypublish`). The remote `.filepart` continues after every byte of its
  prefix matches the local file; otherwise it is discarded and the upload starts over. A file
  staged from an Android granted folder is read in full first, so resume continues the staged
  copy.

## Moves

| Move | Behavior |
| --- | --- |
| Local to local | Same filesystem, new destination only |
| Local file to remote | Uploads, rechecks the local file, then deletes it. A detected change keeps the source |
| Local folder to remote | Uploads the tree, then deletes each entry that still matches the snapshot taken before the upload. Approval required |
| Remote file to local | Downloads, then deletes. Cancelling does not undo a delete that has started |
| Remote folder to local | Downloads the tree, then deletes each entry that still matches the snapshot taken before the download. Approval required |
| Within one WebDAV session | Server-side, no overwrite. A directory needs approval |
| SFTP directory within one session | One server rename to a path that does not exist |
| Other remote files (same session or another server) | Copied through this computer, then the source is deleted. Another server needs approval |
| Other remote folders (same session or another server) | Downloaded through this computer, uploaded to the destination, then the source tree is deleted while it still matches the snapshot taken before the download. Approval required |
| To or from an Android granted folder | Refused: copy, check, then delete |
| With overwrite or a file mask | Refused |

A folder move is a copy followed by deletion. Each entry is deleted while it still matches the
snapshot taken before the copy: conditional on its strong ETag for WebDAV and S3 files, and on
size and modification time for SFTP, SCP and FTP. Entries checked by size and time are all
verified before the first delete; a changed entry is kept and the task reports the move
incomplete. A failed condition or remove stops the move and leaves what is left in place.
Cancelling before the deletion starts keeps the source; a delete that has started runs to
completion.

## Android granted folders

- Opening a document for writing empties it, and a later failure can leave neither the old nor
  the new content. The source is read and a download fully staged before the destination opens.
  An unreadable source leaves the destination intact.
- Writes into a granted folder ask for confirmation each time. Editor saves do not.
- A revoked grant fails the operation; it is not treated as an empty folder.

## Synchronization

Directions are local, remote or both. A conflict is skipped by default; you can instead keep
the local, remote or newer side.

- Each target is rechecked before it is replaced or deleted. A change that keeps the same size
  and time is not seen.
- WebDAV and Android folder deletion can remove a child created after the directory was found
  empty. Local directory deletion removes one directory and is not recursive.
- A missing timestamp is unknown, not 1970. Without a timestamp on either side, compare by size
  or checksum.
- Unsafe names in a listing are refused, as are reserved, aliased or case-colliding names on
  Windows, and names containing a colon on any platform.
- After a failure or cancellation, some operations may have run. A failed recursive remote
  delete can leave a partial tree; the result names the items that failed.

## Editing

| | WebDAV, S3 | Other protocols |
| --- | --- | --- |
| Open in the built-in editor | Yes | Yes |
| Save over the original | If unchanged (`If-Match`) | With a server SHA-256 checksum: staged replacement, rechecked before the rename |
| External editor | Yes | Refused |

- Reload before saving again.
- On SFTP, SCP and FTP, the checksum check and the rename are two requests, so a change between
  them can be overwritten. If the check fails, the staged replacement is removed and the
  original is left alone.
- An external editor's file uploads when it changes. It is staged as plaintext in a local
  directory and read up to 16 MiB. Wait for the editor to finish saving before closing the
  session; a forced close discards unsent changes.
- If a save cannot be confirmed, check the staged copy and the server.

## Presets

Each selected item gets one preset, in this order:

1. The one named in the request. `off` or `none` disables presets.
2. The site's preset, or the site's `off`/`none`.
3. The first matching filename rule in stored order, then the first matching session rule. A
   rule's host, user and directory conditions must also match.

A directory's children use the directory's preset, and per-transfer options override it. In the
GUI an untouched control inherits from the preset. Editing it, even back to the default, counts
as an override. Presets apply within the overwrite, resume and granted-folder rules.

## S3 folders

Creating a folder writes an empty object whose key ends in `/`, only if that key does not exist.
HTTP 412 and 409 are reported as conflicts. This covers that one key; it does not reserve
`folder` or anything below `folder/`.

## Engine records

The engine keeps an encrypted record for S3 uploads up to 16 MiB. The queue panel lists,
compares and retires those records. GUI upload resume uses the staged SFTP path above.

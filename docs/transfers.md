# Transfers, synchronization and editing

Transfers are **not transactional**. A failed or cancelled operation can leave
partial files, partial trees, temporary objects or duplicates. Checks made
before a write or delete are not atomic with it. So:

- use trusted local destination directories and avoid concurrent writers;
- check the result yourself before deleting a source;
- keep an independent backup before a mirror or deletion-enabled
  synchronization.

"Conditional" below means the server enforces the condition. A server that
ignores it removes the protection, and an unchanged ETag does not prove an
unchanged object version.

## Overwrites

By default SSHBoss asks. An existing destination holds the whole operation as
pending: nothing is queued or written until you choose overwrite, skip, cancel
or (for local copies) rename. The destination's size, time and kind are checked
again when you answer and when the job runs; a change stops the overwrite.
Pending operations expire after 15 minutes and close with their tab.

| Protocol | New file | Overwrite |
| --- | --- | --- |
| SFTP | Exclusive creation | Staged publication after approval |
| WebDAV | Exclusive creation, through a locked temporary name where supported | Needs a strong ETag; refused otherwise |
| S3 | Conditional PUT up to 16 MiB, multipart above that; 5 TiB maximum | Needs a strong ETag; refused otherwise |
| FTP/FTPS | Needs `STOU` support and your acceptance of a rename race | Separate approval |

- **FTP/FTPS** can overwrite a file that appears after the check, and a failure
  can leave a temporary file. Do not use it where nothing may be overwritten.
- **FTP/SFTP** partial uploads are left for you to inspect. SSHBoss cannot prove
  that a file at that path is its own.
- **S3 multipart** uploads that are interrupted can leave parts on the server.
  Set a lifecycle rule that removes abandoned uploads.

Downloads go through a private temporary file and are then moved into place.

## Resume

| Path | WebDAV, S3 | FTP, SFTP | Android granted folder |
| --- | --- | --- | --- |
| Download | Needs a strong ETag and conditional requests | Refused unless you approve best effort for that transfer | Refused |
| Upload in the GUI | Refused | Refused | Refused |
| ASCII mode or whole directory | Refused | Refused | Refused |

- A verified resume copies the partial file to a private directory, checks it
  against the server and continues there. The original partial file is kept;
  delete it yourself.
- If the check fails, the resume is refused.
- Best-effort FTP/SFTP resume can produce a corrupt file if the source changes,
  even when its size and time match.
- The script engine can also resume an acknowledged staged SFTP upload
  (`-resume` with `sftpriskypublish`). It continues a `.filepart` only after
  comparing every byte with the local file.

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

A WebDAV or S3 source is deleted only if its ETag still matches. For SFTP, SCP
and FTP, only its size and time are compared.

**Do not use `get -delete` or `put -delete`** in the console unless you accept
the risk: a file changed after the check can still be deleted.

## Android granted folders

- Opening a document for writing empties it. A failure after that point can
  leave neither the old nor the new content.
- The source is read, and a download fully staged, before the destination is
  opened. A source that cannot be read leaves the destination intact.
- Writes into a granted folder ask for confirmation each time. Editor saves do
  not.
- A revoked grant fails the operation. It is never treated as an empty folder.

## Synchronization

Directions are local, remote or both. A conflict is skipped by default; you can
choose the local, remote or newer side instead.

- Each target is checked again before it is replaced or deleted, but a change
  that keeps the same size and time is not seen.
- WebDAV and Android folder deletion can remove a child created after the
  directory was found empty. Local directory deletion is never recursive.
- A missing timestamp is unknown, not 1970. If either side has none, compare by
  size or checksum too, or the change is missed.
- Unsafe names in a listing are refused. So are reserved, aliased or
  case-colliding names on Windows, and names with a colon everywhere.
- After a failure or cancellation, some operations may already have run.
  Inspect both sides before retrying.
- A failed recursive remote delete can leave a partial tree. The result names
  the items that failed.

## Editing

| | WebDAV, S3 | Other protocols |
| --- | --- | --- |
| Open in the built-in editor | Yes | Yes |
| Save over the original | Only if it has not changed (`If-Match`) | Refused; save under a new name |
| External editor | Yes | Refused |

- After a save, reload before saving again.
- On SFTP, SCP and FTP the checksum check and the rename are two requests:
  a change between them can still be overwritten. When the check fails, the
  staged replacement is removed and the original is left alone.
- An external editor's file is uploaded when it changes. It is staged as
  plaintext in a local directory you must trust, and read up to 16 MiB.
- Wait for the editor to finish saving before you close the session. A forced
  close can discard changes that were not uploaded.
- If a save cannot be confirmed, it may still have succeeded. Keep the staged
  copy and check the server.

## Presets

Each selected item gets one preset, in this order:

1. The one named in the request; `off` or `none` disables presets.
2. The site's preset, or the site's `off`/`none`.
3. The first matching filename rule in stored order, then the first matching
   session rule. A rule's host, user and directory conditions must match too.

A directory's children use the directory's preset. Options set for one transfer
override the preset. In the GUI, a control you have not touched inherits from
the preset; editing it, even back to its default, counts as an override. Presets
never bypass the overwrite, resume or granted-folder rules above.

## S3 folders

Creating a folder writes an empty object whose key ends in `/`, only if that key
does not exist. HTTP 412 and 409 are reported as conflicts, and an unconfirmed
result means you should look before retrying. This protects that one key; it
does not reserve `folder` or anything below `folder/`.

## Rules for extending this

These hold for any new resume or move route:

1. Bind an approval to the exact source, destination, mode and validator.
2. Refuse when the validator is missing or weak. Equal size and time do not
   prove equal content, and there is no silent fallback to best effort.
3. Never change the original partial file. Never publish or delete a source
   after a failed check.
4. Delete a source only with proof that it is the version that was copied.
   Otherwise keep it and report an incomplete move.
5. Report a lost reply as unknown. Do not retry it blindly.
6. Test replaced sources, ignored conditions, lost replies and cancellation at
   each step. Test Android changes on a physical device.

The engine also has an encrypted record for S3 uploads of up to 16 MiB
(`upload_operation.rs`, `upload_recovery.rs`). The queue panel can list, compare
and retire those records, but no public route creates them. It does not provide
GUI upload resume.

## Verification

CI covers these paths against local SFTP, WebDAV, FTP/FTPS and S3 test servers.
No real S3 provider, other third-party server or physical Android device has
been verified.

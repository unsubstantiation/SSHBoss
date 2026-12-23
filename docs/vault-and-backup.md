# The local credential vault and backups

The Commander UI requires a local-vault password at each launch; the
password is not saved. Desktop uses an encrypted application container
(`sshboss.dat`); Android and legacy file storage use `sessions.key` and
`sessions.ini`. There is no password-reset mechanism: losing the
password means the wrapped master key cannot be opened, and recovery
requires a separate usable backup. Keep the backup password separately.

**Cryptographic parameters, stated once.** Vault and backup formats use
Argon2id (64 MiB memory, three iterations, one lane, 16-byte random
salt, version 0x13) to derive wrapping keys and AES-256-GCM for
sealing. New vault and backup passwords require at least 8 Unicode
characters and at most 1024 UTF-16 units; existing vaults may still
accept their original password. A random 256-bit data key is held in
memory only after unlock.

## Desktop container (`sshboss.dat`)

A single encrypted file beside the executable, with sidecar lock
`sshboss.dat.lock` and sometimes temporary encrypted files. Copying it
is a complete vault backup, but it is encrypted, not a plaintext
credential store. The application never changes directory permissions:
do not use a directory writable by untrusted users, or run as
administrator to bypass a permissions error.

### Format and writes

The `SSHBDAT1` envelope holds an 8-byte magic/version, 16-byte random
salt, 12-byte random nonce, and AES-256-GCM ciphertext/tag; the entire
36-byte header is authenticated and plaintext is bounded at 16 MiB.
Password-based seals use a fresh salt and nonce; an unlocked session
retains the existing salt and derived key and generates a fresh random
nonce per save. Decrypted bytes are returned in a zeroizing buffer.
KDF parameters are fixed for this version; changes need a new format
version, never an unauthenticated fallback. The container holds the
vault envelope and the encrypted stores below.

`ContainerFile::try_acquire(path)` takes a nonblocking exclusive OS
lock on the persistent sibling `<filename>.lock`; keep the guard for
each read/modify/write operation. `create` publishes only if the target
does not exist. `save` authenticates the existing target with the
supplied password before replacing it, so corrupt data or a wrong
password does not become an empty vault. `unlock` consumes the file
guard and returns a session retaining a zeroizing derived key, not the
password; `lock` erases that key while retaining the file lock. While
unlocked, the session authenticates the old file and refuses a
different salt before every replacement.

Writes create a random same-directory file exclusively, encrypt in
memory, flush the temporary file, publish atomically, and flush the
parent directory. Windows creates files with a protected owner-rights
DACL at creation; Unix uses mode `0600`. Neither changes parent
permissions. If the final directory flush fails, the new file may
already be published but durability is unconfirmed: reload and
reconcile instead of assuming no change. Publication failures report
this uncertainty and, if cleanup fails, the temporary path.

### Stages and password change

A crash before publication can leave an encrypted temporary file
(`.sshboss-container-<random>.tmp`). Stages are never automatically
promoted or removed. The unlocked platform API
`UnlockedContainer::remove_verified_duplicate_stage` authenticates both
the current container and the stage with the session key and removes
the stage only if their plaintexts match exactly; changed, damaged,
unrecognized, linked, or differently encrypted stages are retained. In
the packaged app: unlock, open Preferences, choose **Inspect vault
recovery stages** — recognized names (at most 256 candidates) are
classified as authenticated duplicates, different authenticated
contents, or unreadable, and only duplicates offer an individually
confirmed removal, each re-authenticating both files immediately before
removal. It never promotes a stage or removes a different/unreadable
one. Alternatively, from the source tree, while holding the vault lock:

```sh
cargo xtask cleanup-container-stage /path/to/sshboss.dat .sshboss-container-0123456789abcdef0123456789abcdef.tmp
```

Use the actual container path and exact stage **basename**; it requires
an interactive terminal and prompts for the password — never put
passwords in command arguments.

Password change authenticates the old password and current envelope,
validates the credential document, then atomically publishes a fresh
salt and key. It requires quiescence and retains the unlocked session
only on confirmed success; if publication reports an error the session
locks (replacement may have occurred) — unlock and inspect with the new
or previous password. Existing backups and copies are not re-encrypted
and retain their original passwords.

### Recovery and relocation

Close **all** instances before moving the executable and `sshboss.dat`
together to another writable, trusted directory. Keep a separate
encrypted backup and its password. The stable `.lock` file need not be
moved but must never be deleted while any instance could be using it.
Copying between filesystems or computers may change permissions —
check the copied vault's permissions and destination trust yourself.
Other device-local configuration and temporary files do not
necessarily move with the vault.

After a crash or publication failure: close all instances, preserve a
separate copy of `sshboss.dat`, and confirm the actual vault unlocks
with the expected data (it may already contain the new data). Only
then inspect or remove a known leftover temporary file; never remove an
unknown file merely because its name matches the pattern. Encrypted
stages can contain older sensitive data, and deletion is not guaranteed
physical erasure. If permissions or ownership are unclear, seek local
administrator help rather than running SSHBoss elevated.

The parent must already exist, be writable, and be trusted against
arbitrary renames by other users. The advisory sidecar lock only
coordinates cooperating processes; it does not stop a hostile writer
replacing files in a shared directory. Vault and lock paths are checked
as ordinary singly linked files without following the final link;
atomic replacement does not secure a hostile containing directory.

### Container API and protected domains

Only the vault module accesses the container; callers never read or
write `sshboss.dat` directly. Unlock, lock, and re-wrap (password
change) are the only operations touching the envelope, and the master
key exists in memory only between unlock and lock. The service holds an
advisory `config.lock` (`ConfigDirectoryLock`) for its lifetime,
preventing another participating service or restore from modifying the
same configuration directory concurrently; it cannot stop external
editors or older binaries that do not acquire `config.lock` — do not
edit configuration files externally while SSHBoss is running.

- `ContainerSessionVault` implements optional `SecretVault` session and
  protected-file hooks, so session, workspace, and SSH host-key APIs use
  the container without separate files. Atomic imports cover SSH
  private keys, public-only SSH keys, and TLS materials, with
  reference checks before publication and deletion; SSH imports
  deduplicate against existing and staged keys and reject conflicting
  standalone-key metadata (repeated TLS imports may still duplicate
  material). Reconnect intentions use this backend without a separate
  `auto-reconnect.json`; connection-time materialization resolves
  keys/TLS material through this backend while still using short-lived
  private staging files. An atomic transaction hook stages SSH keys
  (and, for session saves, referenced TLS files) with sessions; missing
  or oversized files abort the save. Protected-domain updates use
  snapshot comparisons to reject concurrent changes.
- New stages use per-operation owner locks and a stable coordinator
  lock; unlock removes abandoned stages without deleting active
  cooperating processes' files. Legacy PID-only directories cannot be
  safely identified as abandoned and are left for manual inspection.
  Cleanup and deletion do not guarantee physical erasure.
- Protected domains: desktop preferences, bookmarks, transfer presets,
  custom commands, monitor settings, synchronization baselines, S3
  multipart checkpoints, and conditional-upload cleanup records.
  Conditional-upload ownership still uses empty per-record OS lock
  files under the configuration root (no upload metadata, reused after
  resolution; missing ownership locks fail recovery closed). Resumable
  uploads retain checkpoints if an abort cannot be confirmed. The
  vault refuses locking while queued work remains, so a queued
  synchronization can persist its baseline. Container-aware cleanup
  lists and atomically removes selected settings, saved sessions, or
  synchronization baselines after confirming sessions and queued work
  are quiescent; managed key material is retained when sessions are
  removed. The master-key cleanup entry is unavailable because
  deleting it would make all remaining records unreadable; encrypted
  settings and temporary filesystem cleanup must be requested
  separately.
- Legacy full-backup restore and recovery are separate and rejected by
  the container backend. When locked, used with another configuration
  root, or given a mismatched protected-file name and domain, it fails
  rather than falling back to legacy files. The application directory
  must be writable and trusted; failures do not fall back to the legacy
  secret store. Configuring the legacy settings directory to be the
  executable directory is refused, because its file-writing helpers
  would otherwise alter application-directory permissions. Legacy
  recovery journals fail closed instead of being applied to the
  container. The desktop console is service-backed and uses the
  container; a library embedder constructing a script interpreter
  without injecting a vault still uses the legacy backend.

Platform tests cover an authenticated-encryption vector, wrong
passwords and tampering, create/no-overwrite, replacement,
file/parent permissions, concurrent locking and release on process
termination, hard-link refusal, and reopening after an abandoned
stage; the Windows ACL test verifies the sole ACE is owner-rights, the
file DACL is protected from inheritance, and the parent DACL is
unchanged. These are targeted tests, not a full power-loss or
hostile-filesystem audit. Linux/Windows native-window smokes create
the vault via the GUI, check file/parent modes/DACLs, restart, reject
an incorrect password without changing the vault, and verify correct
unlock (Windows also exercises site editing, backup/restore, and
password change; a Linux AT-SPI smoke covers export, restore, and GUI
password change). Portable-relocation tests reopened a copied
executable and vault after backup/restore and rekey. Copying across
filesystems/operating systems and independently configured Windows
native instances were not covered.

## Vault: keys and stored secrets

For legacy file storage, the random 256-bit data key is held in memory
only after unlock and wrapped in `sessions.key` with AES-256-GCM using
the parameters above. Older legacy keys are upgraded without changing
the data key.

Saved session passwords are encrypted by the active vault. The Site
Manager has two separate entries, both stored encrypted under that key
when "store the passwords" is ticked: `User Password` (server login)
and `Key Password` (passphrase decrypting an encrypted OpenSSH private
key). The option is ticked by default for new SSH sessions; untick it
to keep passwords only for the current connection. An empty field with
the option ticked keeps the secret already stored, so re-saving does
not wipe saved passwords; unticking on save removes them. SSH
private-key files selected with the browse button are imported into
the vault and encrypted with AES-256-GCM under the in-memory key;
their session values are opaque `vaultkey://` references, and existing
vault keys can be selected with the key-picker button. SSHBoss does
not modify the source key file. For an SSH connection it creates a
private, short-lived temporary key file and removes it when the
connection attempt returns. Locking disconnects sessions and drops the
in-memory key; process exit also drops it.

This does not encrypt original key files selected from elsewhere;
SSHBoss does not overwrite or delete user-owned source files. It
protects SSHBoss's own saved copy. Public keys are not secret and may
remain plaintext.

### Saved-session store, workspaces, and host keys

When unlocked, the application encrypts the entire saved session store
(including names, primary and alternate hosts, reconnect settings, and
other fields) with the vault key using authenticated encryption, and
encrypts reconnect restore intentions as well. Existing plaintext
stores are validated and atomically replaced on unlock; an unreadable
store fails unlock rather than being overwritten. Locking prevents
reading or writing these files. Older clients that do not unlock the
local password vault cannot read them and must not be used to edit
those files. Migration cannot erase plaintext from old backups,
filesystem snapshots, deleted blocks, or pre-migration copies.

Workspaces and SSH host-key records are also encrypted under the
unlocked vault key, with different authenticated contexts. Legacy
plaintext files are validated and atomically migrated on unlock; older
clients cannot read them, and plaintext left in old backups, snapshots,
or deleted disk blocks is not erased. Bookmarks and other
configuration stores are not covered and may still reveal identifying
information.

The Commander log panel is held in process and browser memory rather
than intentionally persisted; owned backend log strings are wiped on
eviction, vault lock, and normal service destruction. Browser/runtime
copies, clipboard copies, swap, OS crash dumps, forced termination,
and external process logs cannot be guaranteed securely erased. Old
log files and copies made by other software are not automatically
removed.

### Vault keys and Install key

Vault SSH key imports reject accidental public-key uploads,
opportunistically derive public metadata for supported unencrypted
private keys, and preserve labels. Key/session backups can also carry
public-only keys. Vault-key deletion checks stored sessions, including
tunnel keys, under an in-process lock and refuses keys currently
referenced by them. Original key files and backups are not deleted by
the vault picker.

**Install key** (toolbar, only on a connected SSH, SFTP, or SCP
session) picks a key from the same list the session dialog uses and
runs the console's own `copyid`, so GUI and console cannot install a
key differently: the `vaultkey://` reference travels, the key text
does not, and the public line is appended to `~/.ssh/authorized_keys`
idempotently, with directory `0700` and file `0600`. The stored
session behind the tab is then pointed at the key by
`POST /api/vault/keys/use`, which rewrites that site's `private_key`
and nothing else. That narrowness is the point: the tab's session JSON
reaches the page with secrets redacted, so saving it back through
`/api/sessions/save` would wipe a stored password nobody asked to
remove, and a site's key passphrase is left as it was because a vault
key can hold an encrypted PEM that still needs it. Install goes first
and the store second, because the reverse would leave a site naming a
key the server has never heard of; a refused install changes no stored
session, and a session that could not be changed is reported beside
the install that worked, since the key is on the server either way. A
connection not opened from a stored session has nothing to change, so
the second half is an offer to save one naming the key — built from
the same redacted session, so a password typed into a quick-connect
bar for one connection does not become a stored secret.

Choose a strong, unique vault password and keep a separate encrypted
backup. Malware running as the same user (or administrator/root) can
read credentials from process memory or intercept them while the vault
is unlocked; this design protects data at rest, not an actively
compromised account.

## Backups: one shared encrypted format

Full and key/session backups use the same authenticated Argon2id/
AES-256-GCM category document and an independent password. GUI backup
plaintext is limited to 16 MiB. Active connections, queues, and
reconnect intentions are not exported. WebView downloads,
particularly on Android, require device verification.

Both import dialogs compare included categories against the unlocked
vault. Choose merge, replace, or skip per category, and make an
explicit choice for each merge conflict. Replace removes
destination-only items in that category; an absent category does not
change the destination. Restore requires an up-to-date review and
quiescent connections and queues.

`/api/backup/export` and `/api/backup/portable-export` route to the
portable exporter; `/api/backup/review` produces the review and
`/api/backup/commit` applies it. `/api/backup/import` is an alias for
the reviewed commit, requiring the review revision and explicit
choices; the old confirm-and-replace request is not supported. Legacy
engine file helpers remain for legacy vaults only and reject
container-backed vaults. Backups are GUI-only (no separate backup
command-line tool). Review is bound to the destination revision — if
it changes, review again. An included empty category is distinct from
an omitted category. Selected sessions include referenced SSH/TLS
material and required related records; external key/certificate paths
are materialized into the backup, with destination-local references
retained only for unchanged sessions.

Container vaults publish the resolved restore in one protected
container update. Legacy vaults publish through an encrypted undo
journal and require recovery if interrupted. If publication durability
is uncertain, unlock and inspect the destination before retrying.
Advisory locks do not protect against external writers that ignore
them.

| Action | What it does | What it does not do |
| --- | --- | --- |
| Export full | Writes sessions, keys, workspaces, bookmarks, settings, and host-key records into one encrypted `.sshboss` file | Export live connections, queues, reconnect intentions, or plaintext key material |
| Export keys/sessions | Writes only the selected sessions and their required vault keys | Include unrelated sessions or keys |
| Import | Decrypts the file, compares each category with the unlocked vault, and applies merge/replace/skip choices | Overwrite anything silently, or import while connections or queues are active |
| Restore | Applies an import after an up-to-date review, with quiescent connections and queues | Restore from a backup whose password is unknown, or guarantee the destination was clean before import |

Plaintext key export is refused. S3 session tokens are refused at
save/export. Import requires an unlocked vault and explicit
confirmation. The backup-portability workflow (export, import,
merge/replace/skip, conflict resolution) is exercised in CI; the
exact revision and coverage are in the workflow, not asserted here.
Automated tests do not establish power-loss safety on every
filesystem or certify physical Android devices or third-party
servers; a passing run validates only that revision.

## Historical: the OfflineOTP interchange prototype

The **Backup and restore** screen creates a single encrypted category
document (the shared format above). There is currently no claim of
OfflineOTP interoperability. The prototype below is a historical
experimental codec retained in
`crates/sshboss-engine/src/offlineotp_vault.rs`; it is design history,
not instructions for the current UI, service routes, or shared backup
document.

### Encrypted file

Prototype files are named `keys-YY-MM-DD-HH.sshboss` (UTC, ASCII
numbers), the same convention as a full backup:

```
[19-byte ASCII exporting build name: "sshboss-YY-MM-DD-HH"]
[16-byte random Argon2id salt]
[12-byte random AES-GCM nonce]
[ciphertext || 16-byte GCM authentication tag]
```

The password derives a 256-bit AES key with the Argon2id parameters
above. AES-256-GCM authenticates the complete header (build name,
salt, nonce). The importing build need not match the exporting build.
The decrypted document is UTF-8 JSON using the entry conventions
below. The password is not saved. The envelope is distinct from
OfflineOTP's existing backup encryption. Both import and export
require an encrypted backup and a password satisfying the current
policy; plaintext backup import/export are not supported. Full and
key/session backups share a filename convention but their internal
formats remain distinct. Direct saves refuse an existing filename;
rename the existing backup or choose another folder for another
export in the same hour.

### Entry mapping

An SSH key is an OfflineOTP `SSH_KEY` entry. Its `secret` is padded
uppercase Base32 of (UTF-8 byte counts, big-endian):

```
[u32 public-key byte length][public-key bytes]
[u32 private-key byte length][private-key bytes]
```

Either key may be empty, but not both; each is bounded to 32 KiB.
Optional connection fields use OfflineOTP's `ssh_host`, `ssh_port`,
`ssh_username`, and `ssh_password` properties. `ssh_password` means
the server login password, not the private-key passphrase. SSHBoss
never invents or exports a private-key passphrase as a login password.

A login is an OfflineOTP `PASSWORD` entry. Its `secret` is padded
uppercase Base32 of OfflineOTP's `PasswordMaterial` framing:

```
[u32 0x50574431: "PWD1"][u32 field count]
repeat field count times:
    [u32 UTF-8 name length][name][u32 UTF-8 value length][value]
```

The first fields are `url`, `username`, and `password`.
SSHBoss-specific fields use the `sshboss_` prefix, so OfflineOTP's
password-entry model preserves them as ordinary additional columns:

- `sshboss_session_json`: the complete portable saved-session record
  (including folder, protocol, remote directory, local directories
  for dual-local sessions, proxy/jump-host configuration and
  credentials, the saved key password, `sudo_password_auto`,
  alternate host/port/fallback, auto-reconnect, S3/FTP/TLS/GSSAPI
  options, color, note, preset name, and `last_used`). Key/certificate
  file paths and unreadable ciphertext are omitted; SSH key material
  is carried in sibling `SSH_KEY` entries, TLS certificate/key
  material in Base64 metadata columns below, and any file-based
  `pinned_public_key` is normalized to inline `sha256//<base64>`
  SPKI pins. Export refuses settings containing credentials SSHBoss
  cannot safely restore.
- `sshboss_ssh_key_label` and `sshboss_tunnel_key_label`, when
  present, identify the separate `SSH_KEY` entries carrying the main
  and jump-host key material (including public-only `vaultpub://` or
  `.pub` keys).
- `sshboss_ca_cert_b64`, `sshboss_tls_cert_b64`, and
  `sshboss_tls_key_b64`, when present, carry Base64-encoded CA bundle,
  TLS certificate, and TLS private-key material.

The remaining prototype details (import/export rules, duplicate handling,
and error behavior) live in the source file above; this
section is retained only as design history.

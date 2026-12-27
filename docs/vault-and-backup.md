# Vault and backup

SSHBoss asks for the vault password at each start. **There is no reset.** If you
lose the password, only a backup whose password you know can recover your sites.
A new password needs at least 8 characters; use a strong, unique one and store
the backup password somewhere else.

## Where data is kept

| Platform | Location |
| --- | --- |
| Linux, Windows | `sshboss.dat` beside the executable, lock file `sshboss.dat.lock` |
| Linux, Windows (installed, executable directory not writable and no vault beside it yet) | `sshboss.dat` in a `vault` subdirectory of the configuration directory |
| Android | `sshboss.dat` in the application's private directory, with the same lock file |

The vault holds sites, passwords, private keys, host keys, workspaces, bookmarks,
presets, custom commands and settings, all encrypted.

On Android the file also needs a key held by the device's `AndroidKeyStore`; a
copy does not open on another device or after uninstall — use a
[backup](#backups) to move your data.

- Keep the executable in a writable directory untrusted users cannot change.
  SSHBoss never changes that directory's permissions; do not run it as
  administrator to get past an error.
- Never delete the lock file while SSHBoss is running, and do not edit
  configuration files while it is running.

## Passwords and keys

- **Store the passwords** is on for new SSH sites. An empty field keeps the
  stored password; turning the option off and saving removes it.
- `User Password` logs in to the server; `Key Password` unlocks the private key.
- A private key you choose is copied into the vault (the original is unchanged);
  a connection uses a short-lived private copy. A key a site still uses cannot
  be deleted.
- **Install key** adds a public key to the server's `authorized_keys`, then sets
  the site to use it; if installation fails, the site is not changed.
- **Change password** (while unlocked) builds a new vault from the unlocked
  data under the new password with a fresh salt, atomically replaces
  `sshboss.dat`, and you stay unlocked. Copies of the old file and `.sshboss`
  backups still use the old password. Biometric enrollment keeps the previous
  password until you disable and re-enable it
  ([below](#biometric-unlock-and-recovery)).
- Locking the vault disconnects every session and is refused while queued work
  remains.

## Moving the application

Close every window, then move the executable and `sshboss.dat` together to
another trusted, writable directory and check the copy's permissions. (An
installed build whose vault fell back to the configuration directory moves
by backup instead: that `sshboss.dat` is not beside the executable.) On Linux
and Windows a copy of `sshboss.dat` is a complete encrypted backup; changing the
vault password does not change existing copies' passwords.

## After a crash or failed save

SSHBoss writes a new encrypted file, then swaps it in, so an interruption can
leave `.sshboss-container-<random>.tmp` beside the vault.

1. Close every window and copy `sshboss.dat` somewhere safe.
2. Unlock the vault and check your data — it may already include the last change.
   If a password change was interrupted, try both passwords.
3. Open **Preferences → Inspect vault recovery stages**. Only exact duplicates
   of the vault can be removed there; keep anything else.

From a source checkout, `cargo xtask cleanup-container-stage <sshboss.dat>
<file name>` does the same and asks for the password interactively.

## Backups

**Backup and restore** writes one encrypted `.sshboss` file with its own password.

| Action | Includes |
| --- | --- |
| Full backup | Sites, keys, workspaces, bookmarks, settings and host keys |
| Keys and sessions | The selected sites and the keys they need |

Neither includes open connections, queued transfers or reconnect state. Keys are
never exported as plaintext. The limit is 16 MiB.

To restore, unlock the vault, close connections and finish or cancel queued
work, then choose merge, replace or skip per category and settle each conflict.

- **Replace** removes items not in the backup; a category the backup does not
  contain is left alone.
- If the vault changes during review, you review again. If a restore ends
  uncertain, unlock and check before retrying.

## Format

For developers; `crates/sshboss-platform` is the reference.

- **Key derivation:** Argon2id, version 0x13, 64 MiB, 3 iterations, 1 lane,
  16-byte salt. **Encryption:** AES-256-GCM, new nonce per save.
- **`sshboss.dat`:** 36-byte header (`SSHBDAT1`, salt, 12-byte nonce), then the
  ciphertext. The header is authenticated; the plaintext limit is 16 MiB.
- **`sshboss.dat` on Android:** `SSHBDEV1`, salt, 2-byte length, a random 32-byte
  secret wrapped by `AndroidKeyStore`, 12-byte nonce, then the ciphertext. The
  secret is Argon2id's secret input and the whole header is authenticated; each
  platform refuses the other's format.
- **Changing parameters** needs a new format version, never an unauthenticated
  fallback.
- **Writes:** temporary file, flush, atomic replace, directory flush. Files are
  `0600` on Unix; on Windows only the owner has access. If the last flush fails,
  the outcome is unknown and reported as such.
- **Locks** coordinate SSHBoss processes; they do not stop another program from
  replacing a file.

## Biometric unlock and recovery

On desktop the optional biometric envelope is `biometric-vault-v1` in the SSHBoss
**configuration directory** (`~/.config/sshboss` on Linux, `%APPDATA%\SSHBoss` on
Windows, unless overridden); Linux also creates `biometric-vault-v1.key` there.
Both are separate from `sshboss.dat` beside the executable. Android keeps its
envelope in the app-private `no_backup` directory. See
[security](security.md#biometric-unlock-is-an-application-gate) for what these
mechanisms do and do not guarantee.

Portable `.sshboss` backups contain normalized vault categories only — no
desktop biometric files, no Android envelope/key — and a restore does not
replace an existing biometric enrollment on the destination. An envelope can
therefore hold the password of a different or older vault after a restore or
password change. To recover:

1. Lock the vault (or restart) and choose **Disable biometric unlock** at the
   password gate.
2. At that gate, check **Enable biometric unlock on this device**, enter the
   current vault password, and unlock. Enrollment happens only after the
   password succeeds; to enroll on a later gate, lock again and repeat.

Do not copy `biometric-vault-v1` or `biometric-vault-v1.key` between machines or
user accounts. Linux needs `fprintd` running, a fingerprint enrolled with the
OS, and D-Bus access for your user; without them SSHBoss offers password unlock.
Windows uses the user's existing Windows Hello enrollment.

CI tests wrong passwords, tampering, locking, permissions, Linux↔Windows backup
moves and biometric-file exclusion/preservation. Power loss on every filesystem,
physical biometric devices and physical Android devices are not verified.

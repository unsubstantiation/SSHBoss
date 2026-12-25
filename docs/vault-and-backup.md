# Vault and backup

SSHBoss asks for the vault password at each start. **There is no reset.** If you
lose the password, only a backup whose password you know can recover your sites.

A new password needs at least 8 characters. Use a strong, unique one, and store
the backup password somewhere else.

## Where data is kept

| Platform | Location |
| --- | --- |
| Linux, Windows | `sshboss.dat` beside the executable, with a lock file `sshboss.dat.lock` |
| Android | `sshboss.dat` in the application's private directory, with the same lock file |

The vault holds sites, passwords, private keys, host keys, workspaces, bookmarks,
presets, custom commands and settings, all encrypted.

On Android the file also needs a key held by the device's `AndroidKeyStore`. A
copy does not open on another device, or after the application is uninstalled:
use a [backup](#backups) to move your data.

- Keep the executable in a writable directory that untrusted users cannot
  change. SSHBoss never changes that directory's permissions; do not run it as
  administrator to get past an error.
- Never delete the lock file while SSHBoss is running.
- Do not edit configuration files while it is running.

## Passwords and keys

- **Store the passwords** is on for new SSH sites. An empty field keeps the
  stored password. Turning the option off and saving removes it.
- `User Password` logs in to the server. `Key Password` unlocks the private key.
- A private key you choose is copied into the vault. The original file is not
  changed or removed. A connection uses a short-lived private copy.
- A key that a site still uses cannot be deleted.
- **Install key** adds a public key to the server's `authorized_keys`, then sets
  the site to use it. If the installation fails, the site is not changed.
- Locking the vault disconnects every session. It is refused while queued work
  remains.

## Moving the application

Close every window, then move the executable and `sshboss.dat` together to
another trusted, writable directory. Check the permissions of the copy.

On Linux and Windows a copy of `sshboss.dat` is a complete, encrypted backup of
the vault. Changing the vault password does not change the password of existing copies.

## After a crash or failed save

SSHBoss writes a new encrypted file, then swaps it in. An interruption can leave
`.sshboss-container-<random>.tmp` beside the vault.

1. Close every window and copy `sshboss.dat` somewhere safe.
2. Unlock the vault and check your data. It may already include the last change.
   If a password change was interrupted, try both passwords.
3. Open **Preferences** and choose **Inspect vault recovery stages**. Only exact
   duplicates of the vault can be removed there. Keep anything else.

From a source checkout, `cargo xtask cleanup-container-stage <sshboss.dat>
<file name>` does the same and asks for the password.

## Backups

**Backup and restore** writes one encrypted `.sshboss` file with its own
password.

| Action | Includes |
| --- | --- |
| Full backup | Sites, keys, workspaces, bookmarks, settings and host keys |
| Keys and sessions | The selected sites and the keys they need |

Neither includes open connections, queued transfers or reconnect state. Keys are
never exported as plaintext. The limit is 16 MiB.

To restore, unlock the vault, close connections and finish or cancel queued work.
Then choose merge, replace or skip for each category, and settle each conflict.

- **Replace** removes items that are not in the backup. A category the backup
  does not contain is left alone.
- If the vault changes during the review, you review again.
- If a restore ends with an uncertain result, unlock and check before retrying.

## Format

For developers; `crates/sshboss-platform` is the reference.

- **Key derivation:** Argon2id, version 0x13, 64 MiB, 3 iterations, 1 lane,
  16-byte salt. **Encryption:** AES-256-GCM with a new nonce for each save.
- **`sshboss.dat`:** a 36-byte header (`SSHBDAT1`, salt, 12-byte nonce), then the
  ciphertext. The header is authenticated and the plaintext limit is 16 MiB.
- **`sshboss.dat` on Android:** `SSHBDEV1`, salt, 2-byte length, a random 32-byte
  secret wrapped by `AndroidKeyStore`, 12-byte nonce, then the ciphertext. The
  secret is Argon2id's secret input, and the whole header is authenticated. Each
  platform refuses the other's format.
- **Changing parameters** needs a new format version, never an unauthenticated
  fallback.
- **Writes:** temporary file, flush, atomic replace, directory flush. Files are
  `0600` on Unix; on Windows only the owner has access. If the last flush fails,
  the outcome is unknown and is reported as such.
- **Locks** coordinate SSHBoss processes. They do not stop another program from
  replacing a file.

## Biometric unlock and recovery

On desktop, the optional biometric envelope is `biometric-vault-v1` in the
SSHBoss **configuration directory** (`~/.config/sshboss` by default on Linux and
`%APPDATA%\SSHBoss` on Windows, unless overridden). Linux also creates
`biometric-vault-v1.key` there. These are separate from `sshboss.dat` beside the
executable. Android keeps its envelope in the app-private `no_backup` directory.

Portable `.sshboss` backups contain normalized vault categories only. They do
not include either desktop biometric file or the Android envelope/key, and a
restore does not replace an existing biometric enrollment on the destination.
Consequently, a biometric envelope can contain the password for a different or
older vault after a restore or password change:

1. Lock the vault (or restart SSHBoss) and choose **Disable biometric unlock**
   at the password gate. Password unlock remains available if the prompt fails.
2. At that gate, check **Enable biometric unlock on this device**, enter the
   current vault password, and unlock. Enrollment happens only after the
   password succeeds. If you unlock without enrolling, lock again and repeat
   this step at the next password gate.

Do not copy `biometric-vault-v1` or `biometric-vault-v1.key` between machines or
user accounts. On Linux, install and start `fprintd`, enroll a fingerprint with
the operating system, and allow the desktop user to verify through D-Bus. Without
fprintd, a default device, or an enrolled fingerprint, SSHBoss simply offers
password unlock. Windows uses the Windows Hello enrollment already configured
for that user.

The desktop files are protected against accidental disclosure and casual
copying, not same-user malware; see [Security](security.md#biometric-unlock-is-an-application-gate).

CI tests wrong passwords, tampering, locking, permissions, moving backups
between Linux and Windows, and exclusion/preservation of biometric sentinel
files. Power loss on every filesystem, physical biometric devices, and physical
Android devices are not verified.

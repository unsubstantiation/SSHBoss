# Vault and backup

SSHBoss asks for the vault password at each start. The vault password has no reset: recovery of
sites uses a backup whose password you know. A new password needs at least 8 characters.

## Where data is kept

| Platform | Location |
| --- | --- |
| Linux, Windows | `sshboss.dat` beside the executable, with lock file `sshboss.dat.lock` |
| Linux, Windows (installed build whose folder is not writable, with no vault beside it yet) | `sshboss.dat` in a `vault` subdirectory of the configuration directory |
| Android | `sshboss.dat` in the app's private directory, with the same lock file |

The vault holds sites, passwords, private keys, host keys, workspaces, bookmarks, presets,
custom commands and settings, all encrypted. The vault is **portable**: every build writes and
opens the same `SSHBDAT1` format, keyed only by the password and a random salt, so a copy of
`sshboss.dat` opens on any build with the same password. A [backup](#backups) moves data between
devices or after uninstall.

- Keep the executable in a writable directory that other users cannot change.
- The lock file stays in place while SSHBoss runs, and configuration files are edited while it
  is closed.

## Passwords and keys

- **Store the passwords** is on for new SSH sites. An empty field keeps the stored password.
  Turning the option off and saving removes it.
- `User Password` logs in to the server. `Key Password` unlocks the private key.
- A private key you choose is copied into the vault; the original is unchanged. Connections
  use a short-lived private copy. A key in use by a site is refused for deletion.
- **Install key** adds a public key to the server's `authorized_keys`, then points the site at
  it. If installation fails, the site is unchanged.
- **Change password** (while unlocked) rebuilds the vault under the new password with a fresh
  salt and replaces `sshboss.dat` atomically. Copies of the old file and `.sshboss` backups keep
  the old password. Biometric enrollment keeps its previous password until enrollment is disabled
  and re-enabled ([below](#biometric-unlock-and-recovery)).
- Locking disconnects every session. It is refused while queued work remains.

## Moving the application

Close every window, then move the executable and `sshboss.dat` together to another writable
directory. The same `sshboss.dat` opens on any build with the same password. A build whose vault
fell back to the configuration directory moves by backup instead. On Linux and Windows, a copy
of `sshboss.dat` is a complete encrypted backup.

## After a crash or failed save

SSHBoss writes a new encrypted file, then swaps it in. An interruption can leave
`.sshboss-container-<random>.tmp` beside the vault.

1. Close every window and copy `sshboss.dat` somewhere safe.
2. Unlock and check your data. It may already include the last change. If a password change
   was interrupted, try both passwords.
3. Open **Preferences → Inspect vault recovery stages**. Only exact duplicates of the vault can
   be removed there. Keep anything else.

From a source checkout, `cargo xtask cleanup-container-stage <sshboss.dat> <file name>` does the
same and asks for the password interactively.

## Backups

**Backup and restore** writes one encrypted `.sshboss` file with its own password.

| Action | Includes |
| --- | --- |
| Full backup | Sites, keys, workspaces, bookmarks, settings and host keys |
| Keys and sessions | The selected sites and the keys they need |

Neither includes open connections, queued transfers or reconnect state. Keys stay encrypted.
The limit is 16 MiB.

To restore, unlock, close connections, and finish or cancel queued work. Then choose merge,
replace or skip for each category, and settle each conflict.

- **Replace** removes items that are not in the backup. A category the backup lacks is left alone.
- If the vault changes during review, review again. If a restore ends uncertain, unlock and
  check before retrying.

## Format

`crates/sshboss-platform` keeps the vault format.

- **Key derivation:** Argon2id, version 0x13, 64 MiB, 3 iterations, 1 lane, 16-byte salt.
  **Encryption:** AES-256-GCM, with a new nonce per save.
- **`sshboss.dat`:** a 36-byte authenticated header (`SSHBDAT1`, salt, 12-byte nonce), then the
  ciphertext. The plaintext limit is 16 MiB. This is the one format on every build - Linux,
  Windows and Android - so a copy of the vault opens anywhere with the password.
- **Changing parameters** uses a new format version.
- **Writes:** temporary file, flush, atomic replace, directory flush. Files are `0600` on Unix;
  on Windows only the owner has access. A failed last flush is reported as an unknown outcome.
- **Locks** coordinate SSHBoss processes.

## Biometric unlock and recovery

On desktop, the optional envelope is `biometric-vault-v1` in the SSHBoss **configuration
directory**: `$XDG_CONFIG_HOME/sshboss` (default `~/.config/sshboss`) on Linux, or
`%APPDATA%\SSHBoss` on Windows, unless overridden. Linux also creates `biometric-vault-v1.key`
there. Both are separate from the vault file. Android keeps its envelope in the app-private
`no_backup` directory. See [security](security.md#biometric-unlock-is-an-application-gate).

Portable `.sshboss` backups hold normalized vault categories: desktop biometric files and the
Android envelope and key stay out of them. A restore keeps the destination's existing enrollment, so
an envelope can hold the password of a different or older vault. To recover:

1. Lock the vault (or restart) and choose **Disable biometric unlock** at the password gate.
2. At that gate, check **Enable biometric unlock on this device**, enter the current password,
   and unlock. Enrollment happens only after the password succeeds. To enroll at a later gate,
   lock again and repeat.

Linux needs `fprintd` running, a fingerprint enrolled with the OS, and D-Bus access for your user;
without them the password gate offers password unlock. Windows uses your existing Windows Hello
enrollment.

# Local credential vault

SSHBoss's Commander UI requires a local-vault password at each launch; the
password is not saved. Desktop uses an encrypted application container
(`sshboss.dat`); Android and legacy file storage use `sessions.key` and
`sessions.ini`. See [backup portability](backup-portability.md) for backend and
restore differences. For legacy file storage, a random 256-bit data key is
held in memory only after unlock and wrapped in `sessions.key` with AES-256-GCM.
The password-derived wrapping key uses Argon2id (64 MiB, three iterations, one
lane) and a random salt. Older legacy keys are upgraded without changing the
data key.

Saved session passwords are encrypted by the active vault. The Site Manager has two separate entries,
both stored encrypted under that key when the "store the passwords" option is
ticked: `User Password`, the login password for the server (terminal and
permissions access), and `Key Password`, the passphrase that decrypts an
encrypted OpenSSH private key. The option is ticked by default for new SSH
sessions; uncheck it to keep the passwords only for the current connection.
An empty field with the option ticked keeps the secret already stored for the
site, so re-saving a session does not wipe its saved passwords; unchecking
the box on save removes them. SSH private-key files selected with
the browse button are imported into the vault and encrypted with AES-256-GCM
under that same in-memory key. Their session values are opaque `vaultkey://`
references; existing vault keys can be selected with the key-picker button.
SSHBoss does not modify the source key file. For an SSH connection it creates a
private, short-lived temporary key file and removes it when the connection
attempt returns. Explicitly locking the
vault disconnects sessions and drops the in-memory key. Process exit also drops
the key.

This does not encrypt original key files selected from elsewhere on the
computer; SSHBoss does not overwrite or delete user-owned source files. It
protects SSHBoss's own saved copy. Public keys are not secret and may remain
plaintext. Both full and selected key/session `.sshboss` backups use the shared encrypted
backup format and an independent export/import passphrase. The historical
OfflineOTP prototype is not the current backup format.
Full and key/session backups use the same authenticated Argon2id/AES-256-GCM
category document and an independent password. New backup passwords and backup
imports require at least 8 Unicode characters and at most 1024 UTF-16 units;
existing application vaults may still accept their original vault password.
GUI backup plaintext is limited to 16 MiB. Active connections, queues and
reconnect intentions are not exported. WebView downloads, particularly on
Android, require device verification.

Both import dialogs compare included categories against the unlocked vault.
Choose merge, replace or skip per category, and make an explicit choice for
each merge conflict. Replace removes destination-only items in that category;
an absent category does not change the destination. Restore requires an
up-to-date review and quiescent connections and queues. Historical validation
and its limits are summarized in [backup portability](backup-portability.md);
check CI for the exact revision and test a recovery copy before relying on a
backup.

Vault SSH key imports reject accidental public-key uploads, opportunistically
derive public metadata for supported unencrypted private keys, and preserve
labels. Key/session backups can also carry public-only keys.

Installing a vault key on a connected server (**Install key** in the toolbar,
offered only on a connected SSH, SFTP or SCP session) picks a key from the same
list the session dialog uses and runs the console's own `copyid`, so the GUI and
the console cannot install a key differently: the `vaultkey://` reference
travels, the key text does not, and the public line is appended to
`~/.ssh/authorized_keys` idempotently, with the directory `0700` and the file
`0600`. The stored session behind the tab is then pointed at the key by
`POST /api/vault/keys/use`, which rewrites that site's `private_key` and nothing
else. That narrowness is the point: the tab's session JSON reaches the page with
its secrets redacted, so saving it back through `/api/sessions/save` would wipe a
stored password nobody asked to remove, and a site's key passphrase is left as it
was because a vault key can hold an encrypted PEM that still needs it. The install
goes first and the store second, because the reverse would leave a site naming a
key the server has never heard of; a refused install changes no stored session,
and a session that could not be changed is reported beside the install that
worked, since the key is on the server either way. A connection that was not
opened from a stored session has nothing to change, so the second half is an offer
to save one naming the key - built from the same redacted session, so a password
typed into a quick-connect bar for one connection does not become a stored secret.

Console `backup export <file>`, `backup review <file>`, and
`backup import <file> <decisions.json>` use `SSHBOSS_BACKUP_PASSWORD` from the
application environment. Do not put passwords in command arguments or shell
history; environment variables may be visible to privileged or child
processes. Keep the backup password separately: without it, the backup cannot
be opened. See [backup portability](backup-portability.md) for the decisions
file, journal and recovery boundaries.

Choose a strong, unique vault password and keep a separate encrypted backup.
There is no password-reset mechanism: losing the password means the wrapped
master key cannot be opened; recovery requires a separate usable backup. Malware running as the
same user (or an administrator/root process) can read credentials from process
memory or intercept them while the vault is unlocked; this design protects data
at rest, not an actively compromised account.

## Concurrent instances

`CommanderService` holds an advisory `config.lock` (`ConfigDirectoryLock`) for
its lifetime, preventing another participating service or restore operation from
modifying the same configuration directory concurrently.
Vault-key deletion also checks stored sessions, including tunnel keys, under an
in-process lock and refuses keys currently referenced by them. Advisory locking
cannot stop external editors or older binaries that do not acquire
`config.lock`; do not edit configuration files externally while SSHBoss is
running. Original key files and backups are not deleted by the vault picker.

### Saved-session metadata and migration

When the local password vault is unlocked, the application encrypts the entire
saved session store (including names, primary and alternate hosts, reconnect
settings, and other fields) with the vault key using authenticated encryption.
Reconnect restore intentions are encrypted as well. Existing plaintext stores
are validated and atomically replaced on unlock; an unreadable store causes
unlock to fail rather than being overwritten. Locking prevents reading or
writing these encrypted files. Older clients that do not unlock the local
password vault cannot read them and must not be used to edit
those files. Migration cannot erase plaintext from old backups, filesystem
snapshots, deleted blocks, or copies made before migration.

Workspaces and SSH host-key records are also encrypted under the unlocked
vault key, with different authenticated contexts. Legacy plaintext files are
validated and atomically migrated on unlock. Older clients cannot read them;
plaintext left in old backups, snapshots or deleted disk blocks is not erased.
Bookmarks and other configuration stores are not covered by this protection and
may still reveal identifying information.

The Commander log panel is held in process and browser memory rather than
intentionally persisted; owned backend log strings are wiped on eviction, vault
lock and normal service destruction. Browser/runtime copies, clipboard copies,
swap, operating-system crash dumps, forced termination and external process logs
cannot be guaranteed to be securely erased. Old log files and copies made by other
software are not automatically removed.

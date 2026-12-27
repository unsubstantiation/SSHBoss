# Security

This describes the design. It is not an independent review. See
[what has not been verified](#not-verified).

## The boundary

**Your user account is the trust boundary.** SSHBoss protects stored data against other
users, remote servers and accidents. It cannot stop malware running as you, or an
administrator, from reading memory or intercepting a password.

Three rules apply everywhere:

1. **Fail closed.** A refused tunnel, unsupported authentication mechanism or unreadable
   vault is an error, never a weaker path.
2. **Secrets stay out of command lines and logs**, and live only in the vault. Treat action
   logs as sensitive anyway.
3. **You control deletion.** No timer expires credentials, sites or backups.

## Vault

The vault password is never stored. The key derived from it lives in memory until you lock
the vault or exit. Preferences can auto-lock after 0–1440 idle minutes (0 = never). Locking,
by hand or automatically, disconnects every session. It waits while transfers or a remote
external-editor upload are pending.

Changing the vault password rebuilds the vault under the new password with a fresh salt. The
old file is replaced atomically, and you stay unlocked. Old copies still open with the old
password. See [vault and backup](vault-and-backup.md) for formats and recovery.

| Risk | What limits it | What remains |
| --- | --- | --- |
| Stolen vault or backup | Argon2id (64 MiB, 3 passes) and AES-256-GCM. On Android the key also needs a secret wrapped by the `AndroidKeyStore` | A weak password can be guessed offline |
| Password changed after a theft | The vault is re-encrypted under the new password | The old copy still opens with the old password |
| Key files staged for a connection | Private, short-lived, cleaned up at the next unlock | A crash or power loss can leave one until then |
| Locked or corrupt vault | An error, never an empty vault | |

**If a vault is stolen:** change every credential stored in it at the server, then change
the vault password (this re-keys the live vault, not the stolen copy), and make a new backup.

### Biometric unlock is an application gate

Biometric unlock is opt-in. The native host recovers the vault password and submits it to
the ordinary vault endpoint, so the WebView never receives it. Enrolling requires an unlocked
vault and revalidates the password. A cancelled, unavailable or failed prompt always leaves
password unlock available.

Unlike Android's Keystore, the desktop mechanisms have **no** hardware-bound key release:

- **Linux:** fprintd verifies a fingerprint over the system D-Bus. The password is encrypted
  with AES-256-GCM under a random key in `biometric-vault-v1.key`, beside the
  `biometric-vault-v1` envelope in the configuration directory. Both files are owner-only,
  but another process running as you can read them and bypass the prompt.
- **Windows:** Windows Hello consent is parented to the SSHBoss window, and the password is
  protected with user-scope DPAPI in `biometric-vault-v1`. Other code running as you can also
  call DPAPI.

This matches the user-account boundary above and gives no protection against same-user
malware. Android uses its Keystore and a private `no_backup` directory
([Android](android.md#biometric-unlock)). For recovery after a password change or restore, see
[vault and backup](vault-and-backup.md#biometric-unlock-and-recovery).

Hardware security keys are not supported as a password alternative. The password stays the
portable way in on every platform.

## Application interface

- The service runs inside the application. The page receives sites with secrets removed.
- The window loads only the application's own page and bundled scripts. The content security
  policy forbids inline scripts and inline event handlers. Server text is always rendered as
  plain text.
- Automation listens on `127.0.0.1` and needs a token from a file only you can read. Any
  process running as you can use it. See [automation](automation-channel.md).
- File-manager uploads, imports and restores need confirmation before anything is sent or replaced.

## Connections

- **Host keys:** the first connection asks you to accept the key, and a changed key is
  refused. Nothing skips verification. A pin or known-hosts entry written as an **MD5**
  fingerprint is still accepted, with a log warning, because MD5 is weak. Pin the SHA-256
  fingerprint instead.
- **TLS** is verified for FTPS, WebDAV, S3 and RDP.
- **Jump hosts** are mandatory when configured. The jump never gets the destination's
  credentials, but it sees traffic metadata and the content of unencrypted protocols.
- **Proxy exclusions** and local proxy rules can allow direct connections. Review them.

| Risk | What limits it | What remains |
| --- | --- | --- |
| Another process uses the file-transfer relay | Loopback only, random 32-byte password per relay, 10-second handshake, 128 connections | A process that can read SSHBoss's memory |
| Another process uses a local tunnel port | Accepts only the client's own source port | A process running as you can take that port first and block the tunnel |
| Another process uses the RDP connection | No listening port; bound to one tab | |
| A forgotten viewer stays connected | It expires, and closing the tab ends it | The server may keep the desktop session |

## S3 session tokens

- A token is saved only if you keep it on a site. It is then in the vault and in full backups.
  The session interchange export refuses it.
- If you record the token's expiry, SSHBoss refuses S3 operations with a clear error after
  that moment, instead of failing with provider 403s. It does not renew the token. Paste a
  renewed token and its expiry to continue. Without a recorded expiry, the token is used until
  the provider rejects it.
- A running transfer or pending conflict can still hold the token after you close its tab.
  Finish or cancel those, or revoke the token at the provider.

## Not verified

- No independent review of credential handling or log redaction.
- S3 tokens are not tested against a live token service.
- Physical Android devices, Android share providers and most third-party servers.

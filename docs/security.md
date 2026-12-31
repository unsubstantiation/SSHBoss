# Security

## Boundary

SSHBoss protects stored data against other users, remote servers and accidents.

1. **Fail closed.** A refused tunnel, unsupported authentication mechanism or unreadable vault
   is an error.
2. **Secrets stay out of command lines and logs**, and live only in the vault. Treat action
   logs as sensitive.
3. **You control deletion.** No timer expires credentials, sites or backups.

## Vault

The vault password is not stored. The key derived from it lives in memory until you lock the
vault or exit. Preferences can auto-lock after 0–1440 idle minutes (0 = never). Locking, by
hand or automatically, disconnects every session. It waits while transfers or a remote
external-editor upload are pending.

Changing the vault password rebuilds the vault under the new password with a fresh salt. The
old file is replaced atomically, and you stay unlocked. Old copies open with the old password.
See [vault and backup](vault-and-backup.md) for formats and recovery.

| Risk | What limits it |
| --- | --- |
| Stolen vault or backup | Argon2id (64 MiB, 3 passes) and AES-256-GCM; the vault is portable and keyed only by the password on every platform. A weak password can be guessed offline |
| Password changed after a theft | The vault is re-encrypted under the new password; the old copy still opens with the old password |
| Key files staged for a connection | Private, short-lived, cleaned up at the next unlock; a crash or power loss can leave one until then |
| Locked or corrupt vault | Reported as an error |

**If a vault is stolen:** change every credential stored in it at the server, then change the
vault password (this re-keys the live vault, not the stolen copy), and make a new backup.

### Biometric unlock is an application gate

Biometric unlock is opt-in. The native host recovers the vault password and submits it to
the ordinary vault endpoint, so the WebView does not receive it. Enrolling requires an unlocked
vault and revalidates the password. A cancelled, unavailable or failed prompt leaves password
unlock available.

On desktop the password is kept under a local key:

- **Linux:** fprintd verifies a fingerprint over the system D-Bus. The password is encrypted
  with AES-256-GCM under a random key in `biometric-vault-v1.key`, beside the
  `biometric-vault-v1` envelope in the configuration directory. Both files are owner-only;
  another process running as you can read them.
- **Windows:** Windows Hello consent is parented to the SSHBoss window, and the password is
  protected with user-scope DPAPI in `biometric-vault-v1`. Other code running as you can also
  call DPAPI.

Android uses its Keystore and a private `no_backup` directory
([Android](android.md#biometric-unlock)). For recovery after a password change or restore, see
[vault and backup](vault-and-backup.md#biometric-unlock-and-recovery).

## Application interface

- The service runs inside the application. The page receives sites with secrets removed.
- The window loads only the application's own page and bundled scripts. The content security
  policy forbids inline scripts and inline event handlers. Server text is rendered as plain
  text.
- Automation listens on `127.0.0.1` and uses a token from a file only you can read; any
  process running as you can use it. See [automation](automation-channel.md).
- File-manager uploads, imports and restores ask for confirmation before anything is sent or
  replaced.

## Connections

- **Host keys:** the first connection asks you to accept the key, and a changed key is
  refused. Host-key verification is always enforced. A pin or known-hosts entry written as an
  **MD5** fingerprint is accepted with a log warning; pin the SHA-256 fingerprint instead.
- **Security-key SSH logins:** an `sk-` security-key credential offered by your SSH agent
  authenticates to servers like any other agent key, including on jump hops. It protects the
  server login and does not unlock the local vault.
- **Telnet is unencrypted.** A Telnet session sends the login name, the password and everything
  typed in cleartext, and nothing authenticates the server. SSHBoss offers it as a terminal
  (no file operations) and refuses TLS settings on it. An SSH jump host carries the stream, but
  the Telnet leg from the jump host to the server (or the direct leg) is plain TCP.
- **TLS** is verified for FTPS, WebDAV, S3 and RDP. RDP's standard security mode (`rdp`) is
  unencrypted: the client library supports the no-encryption variant only. Every such
  connection is logged and warned about in the viewer. NLA and TLS modes do not fall back to
  it.
- **Jump hosts** are mandatory when configured. The jump receives no destination credentials,
  and sees traffic metadata and the content of unencrypted protocols. Each preceding hop can
  have its own password or key passphrase; those are stored encrypted in the vault record like
  the destination's own secrets, are bound to the hop's host, port and username, and are kept
  out of the stored jump list, the settings page, plaintext exports and logs.
- **Proxy exclusions** and local proxy rules allow direct connections.

| Resource | Access control |
| --- | --- |
| File-transfer relay | Loopback only, random 32-byte password per relay, 10-second handshake, 128 connections |
| Local tunnel port | Accepts only the client's own source port |
| RDP connection | No listening port; bound to one tab |
| A viewer left open | Expires; closing the tab ends it. The server may keep the desktop session |

## S3 session tokens

- A token is saved only if you keep it on a site. It is then in the vault and in full backups.
  The plaintext session interchange format does not carry it.
- If you record the token's expiry, SSHBoss refuses S3 operations after that moment, instead of
  failing with provider 403s. Without a recorded expiry, the token is used until the provider
  rejects it.
- A site can opt in to automatic renewal (**Auto-refresh token (STS)** in the Site Manager).
  With the site's long-term access key and secret, SSHBoss calls the provider's STS
  `GetSessionToken` when the stored token is expired or within five minutes of expiring,
  stores the minted credentials beside the token (encrypted like every other stored secret),
  and uses that pair to sign S3 requests. Renewal requests are always signed with the
  long-term credentials. If renewal fails, the connection is refused instead of falling back to
  the expired token. The minted pair is bound to its token: pasting a new token, clearing the
  token, or converting the site away from S3 discards it. Renewal uses AWS endpoints by
  default; a custom STS endpoint must use HTTPS (plain HTTP is accepted only for localhost test
  doubles).
- A running transfer or pending conflict can hold the token after you close its tab. Finish or
  cancel those, or revoke the token at the provider.

# Security

This describes the design; it is not an independent review. See
[what has not been verified](#not-verified).

## The boundary

**Your user account is the trust boundary.** SSHBoss protects stored data and
stops other users, remote servers and accidents. It cannot stop malware running
as you, or an administrator, from reading memory or intercepting a password.

Three rules apply everywhere:

1. **Fail closed.** A refused tunnel, unsupported Kerberos mechanism or
   unreadable vault is an error, never a weaker path.
2. **Secrets stay out of command lines and logs** and are stored only in the
   vault. Treat action logs as sensitive anyway.
3. **You control deletion.** No timer expires credentials, sites or backups.

## Vault

The vault password is never stored. The vault's key is derived from it and held
in memory only until you lock the vault or exit. Preferences can lock the vault
automatically after 0–1440 idle minutes (0 = never): the lock applies on the next
request once the limit passes and, like locking by hand, disconnects every
session; while transfers or a remote external-editor upload are pending it waits
until they finish. See [vault and backup](vault-and-backup.md) for formats and
recovery.

Changing the vault password (Preferences, while unlocked) builds a new vault
from the unlocked data under the new password: a fresh salt means a new derived
key, the old file is atomically replaced, and you stay unlocked. A key derived
from the old password cannot open the new file, but old copies still open with
the old password, and the secrets inside them are unchanged.

| Risk | What limits it | What remains |
| --- | --- | --- |
| Stolen vault or backup | Argon2id (64 MiB, 3 passes) and AES-256-GCM. On Android the key also depends on a secret wrapped by the `AndroidKeyStore`, so the file alone is not enough | A weak password can be guessed offline |
| Password changed after a theft | The vault is encrypted again under the new password | The old copy still opens with the old password |
| Key files staged for a connection | Private, short-lived, cleaned up at the next unlock | A crash or power loss can leave one until then |
| Locked or corrupt vault | An error, never an empty vault | |

**If a vault is stolen:** change every credential stored in it at the server,
then change the vault password — it re-keys the live vault, not the stolen
copy — and make a new backup.

### Biometric unlock is an application gate

Biometric unlock is opt-in. The native host recovers the vault password and
submits it to the ordinary vault endpoint; the WebView never receives that
password. Enrollment requires an unlocked vault and revalidates its password.
A cancelled, unavailable or failed prompt always leaves password unlock
available.

The desktop mechanisms do **not** have Android Keystore's hardware-bound key
release guarantee:

- **Linux:** fprintd verifies a fingerprint over the system D-Bus. The vault
  password is encrypted with AES-256-GCM under a random key in
  `biometric-vault-v1.key` beside the `biometric-vault-v1` envelope in the SSHBoss
  configuration directory. Both files are owner-only, but another process
  running as the same user can read them and bypass the fingerprint prompt.
- **Windows:** Windows Hello consent is parented to the SSHBoss window and the
  password is protected with user-scope DPAPI in `biometric-vault-v1`. DPAPI can
  also be called by other code running as that user on that machine, so Hello is
  an application gate, not hardware-bound key release.

This matches the user-account boundary above; it is not protection against
same-user malware. Android separately uses its Keystore and private `no_backup`
directory ([Android](android.md#biometric-unlock)). For file exclusion and
recovery after a password change or restore, see
[vault and backup](vault-and-backup.md#biometric-unlock-and-recovery).

Hardware security keys are not supported as a password alternative yet. The
password remains the portable way in on every platform; biometric unlock is a
local convenience on top of it.

## Application interface

- The service runs inside the application; the page receives sites with secrets
  removed.
- The window loads only the application's own page and bundled scripts. The
  content security policy allows no inline script or inline event handlers,
  so injected markup cannot run code; text from a server is still always
  rendered as plain text (escaped), as defense in depth.
- Automation listens on `127.0.0.1` and needs a token from a file only you can
  read. Any process running as you can use it. See [automation](automation-channel.md).
- File-manager uploads, imports and restores need confirmation before anything
  is sent or replaced.

## Connections

- **Host keys:** the first connection asks you to accept the key; a changed key
  is refused. Nothing skips verification.
- **TLS** is verified for FTPS, WebDAV, S3 and RDP.
- **Jump hosts** are mandatory when configured. The jump never receives the
  destination's credentials, but it sees traffic metadata and the content of
  protocols that are not encrypted themselves.
- **Proxy exclusions** and local proxy rules can allow direct connections.
  Review them.

| Risk | What limits it | What remains |
| --- | --- | --- |
| Another process uses the file-transfer relay | Loopback only, random 32-byte password per relay, 10-second handshake, 128 connections | A process that can read SSHBoss's memory |
| Another process uses a local tunnel port | Accepts only the client's own source port | A process running as you can take that port first and block the tunnel |
| Another process uses the RDP connection | No listening port; bound to one tab | |
| A forgotten viewer stays connected | It expires, and closing the tab ends it | The server may keep the desktop session |

## Kerberos

SSHBoss uses the system's tickets: it never asks for a Kerberos password and
never stores, copies or renews a ticket; an expired one means a new connection.

- **Delegation** is off by default. A server you delegate to can act as you
  until the ticket expires.
- Mutual authentication is required.
- GSSAPI key exchange (RFC 4462, `AuthGSSAPIKEX`) is supported where a Kerberos
  runtime exists, refused on Android, and negotiated only when you turn it on;
  a server that does not offer it falls back to ordinary key exchange. The GSS
  context authenticates the server and the exchange hash; a host key presented
  during the exchange is still checked as usual, and every supported host-key
  algorithm except the Kerberos-only `null` one requires it. Group-exchange
  GSS methods and the `gssapi-keyex` auth method are not implemented; after a
  GSSAPI key exchange, log in with `gssapi-with-mic` or another method as usual.
- `LogicalHostName` changes the service name, not the address. SSHBoss does not
  warn when the two differ.

## S3 session tokens

- A token is saved only if you choose to keep it on a site; it is then in the
  vault and in full backups. The session interchange export refuses it.
- You can record when the token expires on the site settings. SSHBoss then
  refuses S3 operations with a clear error once that moment passes instead of
  failing with provider 403s — but it does not renew the token: paste a renewed
  token (and its expiry) to continue. A token with no recorded expiry is used
  until the provider rejects it.
- After you close a tab, a running transfer or pending conflict can still hold
  the token. Finish or cancel those, or revoke the token at the provider.

## Not verified

- No independent review of credential handling, delegation or log redaction.
- Kerberos is tested against an isolated Linux KDC only — not Active Directory,
  a production KDC or cross-realm trust.
- S3 tokens are not tested against a live token service.
- Physical Android devices, Android share providers and most third-party servers.
